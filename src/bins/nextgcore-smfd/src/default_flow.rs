//! A GBR QoS flow as the default QoS flow of a session (#2741).
//!
//! Which 5QI the default QoS flow has is the PCF's decision (TS 29.512 §4.2.6.3.3), which
//! gives the bit rates of a GBR one with it. Without dynamic PCC the subscribed 5QI, which is
//! never a GBR one, applies, unless `smf.policy.gbr_default_flows` has an entry for the DNN
//! (TS 23.501 §5.7.2.7). The NG-RAN, the UE and the UPF are told the rates: without them a GBR
//! flow can be described to none of them.
//!
//! At the UPF such a flow has a QER of its own, since the Session-AMBR is not for GBR flows
//! (TS 23.501 §5.7.1.8).

use std::sync::RwLock;

use serde_json::Value;

use crate::n4_build::{QerParams, SessionModificationParams};
use crate::pcc_sdf::FlowRefs;
use crate::policy::{parse_bitrate, PolicyDecision};
use crate::qos_flow::{is_gbr, FlowRates};
use crate::{context, gsm_build, transport_marking, udm};

/// The QER of the Session-AMBR, and that of a GBR default QoS flow.
const SESSION_QER_ID: u32 = 1;
const GBR_QER_ID: u32 = 2;
/// The highest bit rate that NGAP can carry (TS 38.413 §9.3.1.4), in bit/s.
const MAX_BIT_RATE: u64 = 4_000_000_000_000;

/// The bit rates that `authDefQos` gives, in bit/s (TS 29.512 Table 5.6.2.34-1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DefaultRates {
    gbr_ul: Option<u64>,
    gbr_dl: Option<u64>,
    maxbr_ul: Option<u64>,
    maxbr_dl: Option<u64>,
}

impl DefaultRates {
    /// Take over the rates `auth_def_qos` has; one that it leaves out stays, and `null`
    /// removes it.
    pub fn merge(&mut self, auth_def_qos: &Value) {
        for (member, held) in [
            ("gbrUl", &mut self.gbr_ul),
            ("gbrDl", &mut self.gbr_dl),
            ("maxbrUl", &mut self.maxbr_ul),
            ("maxbrDl", &mut self.maxbr_dl),
        ] {
            if let Some(rate) = auth_def_qos.get(member) {
                *held = rate.as_str().and_then(parse_bitrate);
            }
        }
    }

    /// The rates of a default flow with `five_qi`. `None` for a non-GBR 5QI, and for a GBR
    /// one without a guaranteed rate.
    ///
    /// The PCF gives the rates of the uplink "and/or" of the downlink (TS 29.512 §4.2.6.3.3).
    /// In a direction without any, nothing is guaranteed and the Session-AMBR (`ambr`, uplink
    /// and downlink) is the maximum.
    fn of_flow(&self, five_qi: u8, ambr: (u64, u64)) -> Option<FlowRates> {
        if is_gbr(five_qi) != Some(true) {
            return None;
        }
        let direction = |guaranteed: Option<u64>, maximum: Option<u64>, ambr: u64| {
            let gfbr = guaranteed.unwrap_or(0);
            let otherwise = if gfbr > 0 { gfbr } else { ambr };
            (gfbr, maximum.unwrap_or(otherwise).max(gfbr))
        };
        let (gfbr_ul, mfbr_ul) = direction(self.gbr_ul, self.maxbr_ul, ambr.0);
        let (gfbr_dl, mfbr_dl) = direction(self.gbr_dl, self.maxbr_dl, ambr.1);
        let rates = FlowRates {
            gfbr_ul,
            gfbr_dl,
            mfbr_ul,
            mfbr_dl,
        };
        // An MBR of 0 is no limit at the UPF.
        (gfbr_ul.max(gfbr_dl) > 0 && mfbr_ul.min(mfbr_dl) > 0).then_some(rates)
    }
}

impl PolicyDecision {
    /// The bit rates of the default QoS flow, when it is a GBR one.
    pub fn default_flow_rates(&self) -> Option<FlowRates> {
        let ambr = (self.sess_ambr_ul_bps, self.sess_ambr_dl_bps);
        self.def_rates.of_flow(self.def_five_qi, ambr)
    }

    /// The default 5QI is a GBR one and the flow's bit rates are not known.
    pub fn default_flow_lacks_rates(&self) -> bool {
        is_gbr(self.def_five_qi) == Some(true) && self.default_flow_rates().is_none()
    }
}

impl context::PolicyBinding {
    /// The bit rates of the default QoS flow, when it is a GBR one.
    pub fn default_flow_rates(&self) -> Option<FlowRates> {
        let ambr = (self.ambr_ul_bps, self.ambr_dl_bps);
        self.default_rates.of_flow(self.five_qi, ambr)
    }

    /// `ebi` for the NG-RAN, the UE and the AMF. `None` as long as the default QoS flow is a GBR
    /// one: such a session does not move to EPS (TS 23.501 §5.7.2.7 NOTE 3).
    pub(crate) fn unless_gbr_default_flow(&self, ebi: Option<u8>) -> Option<u8> {
        ebi.filter(|_| is_gbr(self.five_qi) != Some(true))
    }

    /// The contents of the Mapped EPS bearer contexts IE that gives the UE the context of this
    /// session (#3483, TS 24.501 §6.3.2.2), whatever it has: created, which replaces one with
    /// the same identity, or deleted when the default flow has none, which the UE also takes
    /// without one (§6.3.2.4 a)). Empty for a session that is not mapped.
    pub(crate) fn mapped_context(&self) -> Vec<u8> {
        let Some(ebi) = self.mapped_eps_bearer_id else {
            return Vec::new();
        };
        self.unless_gbr_default_flow(Some(ebi))
            .and_then(|ebi| gsm_build::encode_mapped_eps_bearer_context(ebi, self.five_qi))
            .unwrap_or_else(|| gsm_build::delete_mapped_eps_bearer_context(ebi))
    }

    /// Change the binding with `change`. When that gives the default flow another 5QI or other
    /// bit rates, the UE is to be told until it has confirmed it (#3658).
    pub(crate) fn change_default_flow(&mut self, change: impl FnOnce(&mut Self)) {
        let of = |b: &Self| (b.five_qi, b.default_flow_rates());
        let before = of(self);
        change(self);
        self.qos_unsynced.ue_default_flow |= of(self) != before;
    }
}

/// One entry of `smf.policy.gbr_default_flows`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GbrDefaultFlowYaml {
    dnn: String,
    five_qi: u8,
    /// The subscribed one, without this.
    arp_priority_level: Option<u8>,
    gfbr_ul: String,
    gfbr_dl: String,
    mfbr_ul: String,
    mfbr_dl: String,
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GbrDefaultFlow {
    dnn: String,
    five_qi: u8,
    arp_priority_level: Option<u8>,
    rates: DefaultRates,
}

/// Check `smf.policy.gbr_default_flows`.
pub fn checked(entries: Vec<GbrDefaultFlowYaml>) -> anyhow::Result<Vec<GbrDefaultFlow>> {
    let mut flows: Vec<GbrDefaultFlow> = Vec::new();
    for e in entries {
        let dnn = e.dnn.trim().to_string();
        let what = format!("smf.policy.gbr_default_flows, DNN {dnn:?}");
        anyhow::ensure!(!dnn.is_empty(), "{what}: the DNN is empty");
        anyhow::ensure!(
            !flows.iter().any(|f| f.dnn.eq_ignore_ascii_case(&dnn)),
            "{what}: an entry before is for the same DNN"
        );
        anyhow::ensure!(
            is_gbr(e.five_qi) == Some(true),
            "{what}: {} is not a standardised GBR 5QI",
            e.five_qi
        );
        anyhow::ensure!(
            e.arp_priority_level.is_none_or(|p| (1..=15).contains(&p)),
            "{what}: arp_priority_level is 1 to 15"
        );
        let rate = |name: &str, text: &str| {
            parse_bitrate(text)
                .filter(|bps| (1..=MAX_BIT_RATE).contains(bps))
                .ok_or_else(|| anyhow::anyhow!("{what}: {name} {text:?} is not a bit rate"))
        };
        let rates = DefaultRates {
            gbr_ul: Some(rate("gfbr_ul", &e.gfbr_ul)?),
            gbr_dl: Some(rate("gfbr_dl", &e.gfbr_dl)?),
            maxbr_ul: Some(rate("mfbr_ul", &e.mfbr_ul)?),
            maxbr_dl: Some(rate("mfbr_dl", &e.mfbr_dl)?),
        };
        anyhow::ensure!(
            rates.gbr_ul <= rates.maxbr_ul && rates.gbr_dl <= rates.maxbr_dl,
            "{what}: a guaranteed bit rate is above the maximum one"
        );
        flows.push(GbrDefaultFlow {
            dnn,
            five_qi: e.five_qi,
            arp_priority_level: e.arp_priority_level,
            rates,
        });
    }
    Ok(flows)
}

static CONFIGURED: RwLock<Vec<GbrDefaultFlow>> = RwLock::new(Vec::new());

pub fn configure(flows: Vec<GbrDefaultFlow>) {
    for f in &flows {
        log::info!(
            "smf.policy.gbr_default_flows: without a PCF the default QoS flow of DNN {} has 5QI {}",
            f.dnn,
            f.five_qi
        );
    }
    *CONFIGURED.write().unwrap_or_else(|e| e.into_inner()) = flows;
}

#[cfg(test)]
pub(crate) fn configured() -> Vec<GbrDefaultFlow> {
    CONFIGURED.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The policy of this SMF for a session to `dnn`, without dynamic PCC: the subscribed values
/// over the built-in ones, and the configured GBR default flow over both.
pub fn local_decision(dnn: &str, subscribed: Option<&udm::SubscribedSmData>) -> PolicyDecision {
    let mut decision = PolicyDecision::config_default();
    if let Some(subscribed) = subscribed {
        decision.apply_subscribed_baseline(subscribed);
    }
    let flows = CONFIGURED.read().unwrap_or_else(|e| e.into_inner());
    if let Some(flow) = flows.iter().find(|f| f.dnn.eq_ignore_ascii_case(dnn)) {
        decision.def_five_qi = flow.five_qi;
        decision.def_rates = flow.rates;
        if let Some(level) = flow.arp_priority_level {
            decision.arp_priority_level = level;
        }
    }
    decision
}

/// The QER and QFI at the UPF of a new session's default QoS flow with `qfi`.
pub(crate) fn refs(qfi: u8, rates: Option<FlowRates>) -> FlowRefs {
    FlowRefs {
        qer_id: if rates.is_some() {
            GBR_QER_ID
        } else {
            SESSION_QER_ID
        },
        qfi,
    }
}

/// Those of a session that had `flow`, once the UPF enforces `decision`. A flow with a QER of
/// its own keeps it.
pub(crate) fn refs_after(flow: FlowRefs, decision: &PolicyDecision) -> FlowRefs {
    match decision.default_flow_rates() {
        Some(_) => refs(flow.qfi, decision.default_flow_rates()),
        None => flow,
    }
}

/// The QER of a default QoS flow that has its own: its rates, or the Session-AMBR (`ambr`,
/// uplink and downlink) once it is a non-GBR one.
fn own_qer(qfi: u8, rates: Option<FlowRates>, ambr: (u64, u64)) -> QerParams {
    let (mbr, gbr) = match rates {
        Some(r) => ((r.mfbr_ul, r.mfbr_dl), (r.gfbr_ul, r.gfbr_dl)),
        None => (ambr, (0, 0)),
    };
    QerParams {
        qer_id: GBR_QER_ID,
        gate_status: (0, 0),
        mbr: Some(mbr),
        gbr: Some(gbr),
        averaging_window: None,
        qfi: Some(qfi),
    }
}

/// The QER to create with a session whose default QoS flow `qfi` is a GBR one.
pub(crate) fn qer(qfi: u8, rates: Option<FlowRates>) -> Option<QerParams> {
    rates.map(|_| own_qer(qfi, rates, (0, 0)))
}

/// The Session Modification that puts the Session-AMBR and the default QoS of `decision` in
/// force at the UPF, on a session that has them as `enforced` says, when that is known. `qfi`
/// is that of the default flow.
pub(crate) fn modification(
    enforced: Option<&context::PolicyBinding>,
    decision: &PolicyDecision,
    qfi: u8,
) -> SessionModificationParams {
    let ambr = (decision.sess_ambr_ul_bps, decision.sess_ambr_dl_bps);
    let marking = enforced.and_then(|b| {
        transport_marking::changed(b, decision.def_five_qi, decision.arp_priority_level)
    });
    let mut change = SessionModificationParams {
        update_qers: vec![QerParams {
            qer_id: SESSION_QER_ID,
            gate_status: (0, 0), // Both gates open
            mbr: Some(ambr),
            gbr: None,
            averaging_window: None,
            qfi: Some(qfi),
        }],
        far_dscp: marking
            .map(|dscp| (crate::DL_FAR_ID, dscp))
            .into_iter()
            .collect(),
        ..Default::default()
    };
    // Unknown for a session moved from EPS.
    let Some((binding, flow)) = enforced.and_then(|b| Some((b, b.pcc_sdf_flow?))) else {
        return change;
    };
    let rates = decision.default_flow_rates();
    let own = own_qer(flow.qfi, rates, ambr);
    if flow.qer_id == GBR_QER_ID {
        change.update_qers.push(own);
    } else if rates.is_some() {
        change.create_qers.push(own);
        change.update_pdr_qers = vec![
            (crate::UL_PDR_ID, vec![GBR_QER_ID]),
            (crate::DL_PDR_ID, vec![GBR_QER_ID]),
        ];
        if let Some(ethernet) = &binding.ethernet {
            ethernet.change_proxy_rules(&mut change.update_pdr_qers);
        }
        for rule in binding.pcc_sdf.iter().filter(|r| r.flow.is_none()) {
            for pdr in rule.dl_pdr_ids.iter().chain(&rule.ul_pdr_ids) {
                let qers = vec![rule.qer_id, GBR_QER_ID];
                change.update_pdr_qers.push((*pdr, qers));
            }
        }
    }
    change
}

#[cfg(test)]
#[path = "tests/default_flow_tests.rs"]
mod tests;
