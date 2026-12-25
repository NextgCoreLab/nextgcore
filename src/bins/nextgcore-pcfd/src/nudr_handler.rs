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

/// Subscription Data from database
#[derive(Debug, Clone, Default)]
pub struct SubscriptionData {
    pub ambr_uplink: u64,
    pub ambr_downlink: u64,
}

/// Read a subscriber's UE-AMBR from the subscriber store via nextgcore-dbi,
/// REPORTING a failure as `Err` rather than answering a default (#1460).
///
/// `Err` when there is no UE-AMBR to authorise: no store configured, an unknown or
/// invalid SUPI, the store down, or a subscriber document with no `ambr` (dbi reads
/// that as 0/0, and a 0 bps UE-AMBR in both directions is not a subscription, it is
/// the absence of one), or with only one direction of it. The AM policy then carries no `ueAmbr` (TS 29.507 §4.2.2.2
/// item c: the PCF answers the UE-AMBR it authorises; there is nothing to
/// authorise), and the AMF keeps the one it has. Before #1460 every failure here
/// answered 1 Gbps in both directions, a UE-AMBR no subscription carried.
pub fn pcf_read_subscription_data(supi: &str) -> Result<SubscriptionData, String> {
    log::debug!("Querying subscription data for SUPI: {supi}");

    let sub_data = off_runtime(|| nextgcore_dbi::nextgcore_dbi_subscription_data(supi))
        .map_err(|e| format!("reading the subscriber failed: {e}"))?;
    if sub_data.ambr.uplink == 0 && sub_data.ambr.downlink == 0 {
        return Err("the subscriber carries no ambr".to_string());
    }
    // #1526 review: half an ambr is no UE-AMBR either. TS 29.571 Table 5.5.4.2-1
    // (29571-k00 l.8341-8349) makes both `uplink` and `downlink` of an Ambr
    // mandatory, so the only way to send one is to invent "0 bps" for the missing
    // direction, which is the #1460 defect for one direction. dbi reads an absent
    // direction as 0.
    if sub_data.ambr.uplink == 0 || sub_data.ambr.downlink == 0 {
        return Err(format!(
            "the subscriber's ambr has only one direction (uplink {} bps, downlink {} bps); \
             an Ambr needs both (TS 29.571 Table 5.5.4.2-1)",
            sub_data.ambr.uplink, sub_data.ambr.downlink
        ));
    }
    log::debug!(
        "[{}] Subscription data: AMBR up={}, down={}",
        supi,
        sub_data.ambr.uplink,
        sub_data.ambr.downlink
    );
    Ok(SubscriptionData {
        ambr_uplink: sub_data.ambr.uplink,
        ambr_downlink: sub_data.ambr.downlink,
    })
}

/// A PCC rule of the subscriber store, with the QoS of its own (#2850).
fn provisioned_rule(r: &nextgcore_dbi::NextgcorePccRule) -> PccRule {
    // Rates and priorities that are not provisioned are 0 in the store's model.
    let rate = |bps: u64| (bps > 0).then_some(bps);
    PccRule {
        id: r.id.clone().expect("value expected"),
        precedence: r.precedence as u32,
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
        flows: r
            .flow
            .iter()
            .map(|f| FlowDescription {
                direction: match f.direction {
                    1 => FlowDirection::Downlink,
                    2 => FlowDirection::Uplink,
                    3 => FlowDirection::Bidirectional,
                    _ => FlowDirection::Bidirectional,
                },
                description: f.description.clone().expect("value expected"),
            })
            .collect(),
    }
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

            let pcc_rules = sess_data.pcc_rule.iter().map(provisioned_rule).collect();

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
            log::warn!("[{supi}] Failed to query session data from DB: {e}, using defaults");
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
    pub description: String,
}

/// Flow Direction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum FlowDirection {
    #[default]
    Bidirectional,
    Uplink,
    Downlink,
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
                pcc_rules: vec![provisioned_rule(&stored)],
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
    fn test_subscription_data_default() {
        let data = SubscriptionData::default();
        assert_eq!(data.ambr_uplink, 0);
        assert_eq!(data.ambr_downlink, 0);
    }

    #[test]
    fn test_session_data_default() {
        let data = SessionData::default();
        assert_eq!(data.qos_index, 0);
        assert!(data.pcc_rules.is_empty());
    }

    /// #1460: with no subscriber store the read is a failure, not 1 Gbps.
    #[test]
    fn a_subscription_read_with_no_store_is_an_error_not_a_default() {
        let err = pcf_read_subscription_data("imsi-001010000021460")
            .expect_err("no store is open in a unit test");
        assert!(err.starts_with("reading the subscriber failed"), "{err}");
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
