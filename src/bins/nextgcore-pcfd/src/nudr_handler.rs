//! NUDR Handler Implementation
//!
//! Port of src/pcf/nudr-handler.c - UDR policy/subscription data types and
//! lookups used by the live handlers in `app`. The C port's FSM-routed
//! `pcf_nudr_dr_handle_query_*` handlers were unreachable (#655) and deleted.

/// Run a subscriber-store read so it does not hold a tokio worker (#1457 review).
///
/// nextgcore-dbi reads through `mongodb::sync`, which blocks the calling thread for
/// the whole round trip -- up to the server-selection timeout when the store is
/// down. Called from an SBI handler on a runtime worker, that froze every other task
/// on the worker (SM/AM requests, the heartbeat, `/metrics`). On the multi-thread
/// runtime pcfd runs on, `block_in_place` hands the worker's other tasks to another
/// thread for the duration. A current-thread runtime (unit tests) cannot do that and
/// runs the read inline; with no runtime there is nothing to protect.
pub(crate) fn off_runtime<T>(read: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(read)
        }
        _ => read(),
    }
}

/// SM Policy Data from UDR
#[derive(Debug, Clone, Default)]
pub struct SmPolicyData {
    pub sm_policy_snssai_data: Vec<SmPolicySnssaiData>,
}

/// SM Policy S-NSSAI Data
#[derive(Debug, Clone, Default)]
pub struct SmPolicySnssaiData {
    pub snssai: crate::context::SNssai,
    pub sm_policy_dnn_data: Vec<SmPolicyDnnData>,
}

/// SM Policy DNN Data
#[derive(Debug, Clone, Default)]
pub struct SmPolicyDnnData {
    pub dnn: String,
    pub allowed_services: Vec<String>,
    pub subscribed_charging_data: Option<SubscribedChargingData>,
}

/// Subscribed Charging Data
#[derive(Debug, Clone, Default)]
pub struct SubscribedChargingData {
    pub charging_method: ChargingMethod,
}

/// Charging Method
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChargingMethod {
    #[default]
    Online,
    Offline,
    OnlineOffline,
}

/// A PCC rule of the subscriber store, with the QoS of its own (#2850).
///
/// A flow without a description, or with an Ethernet one that is wrong, names no traffic and is
/// left out (#2851, #3545). `None` when the rule
/// has no other: without any flow it would not be the rule that was meant.
fn provisioned_rule(r: &nextgcore_dbi::NextgcorePccRule) -> Option<PccRule> {
    let id = r.id.clone()?;
    let flows: Vec<FlowDescription> = r.flow.iter().filter_map(provisioned_flow).collect();
    let left_out = r.flow.len() - flows.len();
    if left_out > 0 {
        let what = match flows.is_empty() {
            true => "the rule is not used",
            false => "the rule is used without them",
        };
        log::warn!(
            "provisioned PCC rule {id}: {left_out} flow(s) have no valid description, {what}"
        );
        if flows.is_empty() {
            return None;
        }
    }
    // Rates and priorities that are not provisioned are 0 in the store's model.
    let rate = |bps: u64| (bps > 0).then_some(bps);
    Some(PccRule {
        id,
        precedence: r.precedence as u32,
        monitoring_key: r.monitoring_key.clone(),
        qos_index: r.qos.index,
        arp: (r.qos.arp.priority_level > 0).then_some(crate::npcf_handler::QosArp {
            priority_level: r.qos.arp.priority_level,
            preempt_cap: r.qos.arp.pre_emption_capability != 0,
            preempt_vuln: r.qos.arp.pre_emption_vulnerability != 0,
        }),
        mbr_uplink: rate(r.qos.mbr.uplink),
        mbr_downlink: rate(r.qos.mbr.downlink),
        gbr_uplink: rate(r.qos.gbr.uplink),
        gbr_downlink: rate(r.qos.gbr.downlink),
        flow_status: crate::npcf_handler::FlowStatus::Enabled,
        flows,
    })
}

fn provisioned_flow(f: &nextgcore_dbi::NextgcoreFlow) -> Option<FlowDescription> {
    let description = f.description.clone().filter(|d| !d.trim().is_empty());
    let (description, ethernet) = match (description, &f.ethernet) {
        (Some(description), None) => (description, None),
        (None, Some(ethernet)) => {
            let read = serde_json::from_str(ethernet).map_err(|e| e.to_string());
            let flow = read.and_then(|v| crate::eth_flow::EthFlow::read(&v));
            let flow = flow.inspect_err(|e| log::warn!("provisioned Ethernet flow: {e}"));
            (String::new(), Some(flow.ok()?))
        }
        // None, or two that would be two flows.
        _ => return None,
    };
    let direction = match f.direction {
        1 => FlowDirection::Downlink,
        2 => FlowDirection::Uplink,
        _ => (ethernet.as_ref()).map_or(FlowDirection::Bidirectional, |e| e.direction),
    };
    Some(FlowDescription {
        direction,
        description,
        ethernet: ethernet.map(|e| e.description),
    })
}

/// Read a subscriber's session data from the database via nextgcore-dbi, REPORTING
/// a failure (invalid SUPI, unknown subscriber or DNN, DB down) as `Err` rather
/// than answering a default.
///
/// #1383: what a RE-evaluation of a live session reads (the UpdateNotify, the GET).
/// A default there is not a decision for the subscriber but a reset of it, so the
/// caller has to be able to tell "the DB says" from "the DB failed".
pub fn pcf_read_session_data(
    supi: &str,
    s_nssai: &crate::context::SNssai,
    dnn: &str,
) -> Result<SessionData, String> {
    log::debug!("Getting session data for SUPI={supi}, S-NSSAI={s_nssai:?}, DNN={dnn}");

    let nextgcore_snssai = nextgcore_dbi::NextgcoreSNssai::new(s_nssai.sst, s_nssai.sd);

    match off_runtime(|| {
        nextgcore_dbi::nextgcore_dbi_session_data(supi, Some(&nextgcore_snssai), dnn)
    }) {
        Ok(sess_data) => {
            let qos = &sess_data.session.qos;
            let ambr = &sess_data.session.ambr;

            let pcc_rules = sess_data
                .pcc_rule
                .iter()
                .filter_map(provisioned_rule)
                .collect();

            log::debug!(
                "[{}] Session data: 5QI={}, ARP={}, AMBR up={} down={}, {} PCC rules",
                supi,
                qos.index,
                qos.arp.priority_level,
                ambr.uplink,
                ambr.downlink,
                sess_data.num_of_pcc_rule
            );

            Ok(SessionData {
                qos_index: qos.index,
                arp_priority_level: qos.arp.priority_level,
                arp_preempt_cap: qos.arp.pre_emption_capability != 0,
                arp_preempt_vuln: qos.arp.pre_emption_vulnerability != 0,
                ambr_uplink: ambr.uplink,
                ambr_downlink: ambr.downlink,
                pcc_rules,
            })
        }
        // These two have the SUPI in their text, and the callers log it (#3549).
        Err(nextgcore_dbi::mongoc::DbiError::SubscriberNotFound(_)) => {
            Err("no such subscriber".to_string())
        }
        Err(nextgcore_dbi::mongoc::DbiError::InvalidSupi(_)) => {
            Err("the SUPI is not valid".to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Get session data from database via nextgcore-dbi, falling back to the local
/// default (5QI 9, 100/100 Mbps) when the read fails.
/// In C: pcf_get_session_data()
///
/// For the CREATE only, where there is no previous decision and the documented
/// fallback is the session's first one. A re-evaluation of a live session reads
/// [`pcf_read_session_data`] instead (#1383).
pub fn pcf_get_session_data(
    supi: &str,
    _plmn_id: Option<&crate::context::PlmnId>,
    s_nssai: &crate::context::SNssai,
    dnn: &str,
) -> Option<SessionData> {
    match pcf_read_session_data(supi, s_nssai, dnn) {
        Ok(sd) => Some(sd),
        Err(e) => {
            log::warn!(
                "[{ue}] Failed to query session data from DB: {e}, using defaults",
                ue = nextgcore_sbi::log_redact::log_ue(supi)
            );
            // Fallback to default values when DB is unavailable
            Some(SessionData::local_default())
        }
    }
}

/// Session Data from database
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SessionData {
    pub qos_index: u8,
    pub arp_priority_level: u8,
    pub arp_preempt_cap: bool,
    pub arp_preempt_vuln: bool,
    pub ambr_uplink: u64,
    pub ambr_downlink: u64,
    pub pcc_rules: Vec<PccRule>,
}

impl SessionData {
    /// The local default a session's first decision is built from when there is no
    /// session data (5QI 9, ARP 8 not pre-empting and pre-emptable, 100/100 Mbps):
    /// the create's fallback, and what [`crate::npcf_handler::authorised_default_arp`]
    /// reads when nothing is stored.
    pub fn local_default() -> Self {
        SessionData {
            qos_index: 9,
            arp_priority_level: 8,
            arp_preempt_cap: false,
            arp_preempt_vuln: true,
            ambr_uplink: 100_000_000,
            ambr_downlink: 100_000_000,
            pcc_rules: vec![],
        }
    }
}

/// PCC Rule
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PccRule {
    pub id: String,
    pub precedence: u32,
    /// The usage limit its traffic counts for (#2873).
    #[serde(default)]
    pub monitoring_key: Option<String>,
    pub qos_index: u8,
    /// Its own ARP. `None`: that of the session (#2850).
    #[serde(default)]
    pub arp: Option<crate::npcf_handler::QosArp>,
    /// The maximum and the guaranteed bit rates in bits per second, if any.
    #[serde(default)]
    pub mbr_uplink: Option<u64>,
    #[serde(default)]
    pub mbr_downlink: Option<u64>,
    #[serde(default)]
    pub gbr_uplink: Option<u64>,
    #[serde(default)]
    pub gbr_downlink: Option<u64>,
    pub flow_status: crate::npcf_handler::FlowStatus,
    pub flows: Vec<FlowDescription>,
}

/// Flow Description
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FlowDescription {
    pub direction: FlowDirection,
    /// Empty for an Ethernet flow.
    pub description: String,
    /// An `EthFlowDescription`, as for the downlink (#3545).
    #[serde(default)]
    pub ethernet: Option<serde_json::Value>,
}

/// Flow Direction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum FlowDirection {
    #[default]
    Bidirectional,
    Uplink,
    Downlink,
}

impl FlowDirection {
    /// The TS 29.512 `FlowDirection`.
    pub fn as_wire(self) -> &'static str {
        match self {
            FlowDirection::Bidirectional => "BIDIRECTIONAL",
            FlowDirection::Uplink => "UPLINK",
            FlowDirection::Downlink => "DOWNLINK",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2850: a provisioned rule reaches the QosData with its own rates and ARP.
    #[test]
    fn a_provisioned_rule_keeps_its_rates_and_arp_2850() {
        let decided = |index: u8, own_arp: u8, mbr: u64, gbr: u64| {
            let mut stored = nextgcore_dbi::NextgcorePccRule {
                id: Some("r".to_string()),
                ..Default::default()
            };
            stored.qos.index = index;
            stored.qos.arp.priority_level = own_arp;
            stored.qos.arp.pre_emption_capability = 1;
            (stored.qos.mbr.uplink, stored.qos.mbr.downlink) = (mbr, 2 * mbr);
            (stored.qos.gbr.uplink, stored.qos.gbr.downlink) = (gbr, 2 * gbr);
            let data = SessionData {
                arp_priority_level: 8,
                arp_preempt_vuln: true,
                pcc_rules: provisioned_rule(&stored).into_iter().collect(),
                ..Default::default()
            };
            let decision = crate::sm_policy_build::build_sm_policy_decision("p", &data);
            decision.qos_decs["QosDec-pcc-r"].clone()
        };
        let own = serde_json::json!({
            "priorityLevel": 2, "preemptCap": "MAY_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE",
        });
        let session = serde_json::json!({
            "priorityLevel": 8, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE",
        });
        assert_eq!(
            decided(1, 2, 256_000, 128_000),
            serde_json::json!({
                "qosId": "QosDec-pcc-r", "5qi": 1, "arp": own,
                "maxbrUl": "256 Kbps", "maxbrDl": "512 Kbps",
                "gbrUl": "128 Kbps", "gbrDl": "256 Kbps",
            })
        );
        // The maximum of a GBR rule is mandatory: without one it is the guaranteed rate.
        assert_eq!(decided(1, 0, 0, 128_000)["maxbrDl"], "256 Kbps");
        // A rate limit without a guarantee, and the ARP of the session.
        assert_eq!(
            decided(9, 0, 1_000_000, 5),
            serde_json::json!({
                "qosId": "QosDec-pcc-r", "5qi": 9, "arp": session,
                "maxbrUl": "1 Mbps", "maxbrDl": "2 Mbps",
            })
        );
    }

    #[test]
    fn test_session_data_default() {
        let data = SessionData::default();
        assert_eq!(data.qos_index, 0);
        assert!(data.pcc_rules.is_empty());
    }

    /// #3549: the texts of these errors go into the log.
    #[test]
    fn a_subscriber_the_store_does_not_have_is_not_named_3549() {
        let s_nssai = crate::context::SNssai { sst: 1, sd: None };
        nextgcore_dbi::test_store::provision_subscriber_document("imsi-001010000035490", {
            nextgcore_dbi::mongodb::bson::doc! { "slice": [] }
        });
        for (supi, text) in [
            ("imsi-001010000035491", "no such subscriber"),
            ("001010000035491", "the SUPI is not valid"),
        ] {
            let error = pcf_read_session_data(supi, &s_nssai, "internet").unwrap_err();
            assert_eq!(error, text);
        }
    }

    #[test]
    fn test_pcf_get_session_data() {
        let s_nssai = crate::context::SNssai { sst: 1, sd: None };
        let data = pcf_get_session_data("imsi-001010000000001", None, &s_nssai, "internet");
        assert!(data.is_some());
        let data = data.unwrap();
        assert!(data.qos_index > 0);
    }

    #[test]
    fn test_charging_method_default() {
        let method = ChargingMethod::default();
        assert_eq!(method, ChargingMethod::Online);
    }
}
