//! The service attributes a consumer gives an MBS session: the QoS flows its MBS
//! Service Information asks for, the MBS service area, and the changes a PATCH
//! makes to them (TS 23.247 §7.1.1.2 step 13, TS 29.532 §5.3.2.3, TS 29.571).

use crate::context::{MbsSession, MbsSessionState};
use serde::Deserialize;
use serde_json::{json, Map, Value};

/// QFIs a session can hand out: `INTEGER (0..63)` in NGAP, 0 left unused.
const MAX_QOS_FLOWS: u8 = 63;

/// The largest rate NGAP expresses (TS 38.413 §9.3.1.4).
const MAX_BIT_RATE: u64 = nextgcore_ngap_gen::BIT_RATE_MAX;

/// A service attribute the MB-SMF does not take: a 400 with `cause`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub detail: String,
    pub cause: &'static str,
}

/// TS 29.532 Table 6.2.7.3-1.
fn bad_info(detail: impl Into<String>) -> Refusal {
    Refusal {
        detail: detail.into(),
        cause: "INVALID_MBS_SERVICE_INFO",
    }
}

/// TS 29.500 Table 5.2.7.2-1.
fn bad_ie(detail: impl Into<String>) -> Refusal {
    Refusal {
        detail: detail.into(),
        cause: "OPTIONAL_IE_INCORRECT",
    }
}

/// Allocation and Retention Priority (TS 23.501 §5.7.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arp {
    pub priority_level: u8,
    pub may_preempt: bool,
    pub preemptable: bool,
}

impl Default for Arp {
    fn default() -> Self {
        Self {
            priority_level: 8,
            may_preempt: false,
            preemptable: false,
        }
    }
}

/// The bit rates of a GBR QoS flow, in bit/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GbrRates {
    pub guaranteed: u64,
    pub maximum: u64,
    /// Averaging window in ms, when the consumer gave one.
    pub averaging_window: Option<u16>,
}

/// One MBS QoS flow of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbsQosFlow {
    /// `mbsMedCompNum` of the media component it carries; `None` for the flow of
    /// a session whose consumer gave no service information.
    pub component: Option<u64>,
    pub qfi: u8,
    pub five_qi: u8,
    pub arp: Arp,
    /// Present for a GBR flow only.
    pub gbr: Option<GbrRates>,
}

impl MbsQosFlow {
    /// A non-GBR flow with the default ARP.
    pub fn non_gbr(qfi: u8, five_qi: u8) -> Self {
        Self {
            component: None,
            qfi,
            five_qi,
            arp: Arp::default(),
            gbr: None,
        }
    }
}

/// The flows of a session without MBS Service Information: one, best effort.
pub fn default_flows() -> Vec<MbsQosFlow> {
    vec![MbsQosFlow::non_gbr(1, 9)]
}

/// Standardized GBR and delay-critical GBR 5QIs (TS 23.501 Table 5.7.4-1).
fn is_gbr_5qi(five_qi: u8) -> bool {
    matches!(five_qi, 1..=4 | 65..=67 | 71..=76 | 82..=90)
}

/// Standardized non-GBR 5QIs (TS 23.501 Table 5.7.4-1).
fn is_non_gbr_5qi(five_qi: u8) -> bool {
    matches!(five_qi, 5..=10 | 69 | 70 | 79 | 80)
}

/// `MbsQoSReq` (TS 29.571).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MbsQosReq {
    #[serde(rename = "5qi")]
    five_qi: u8,
    guar_bit_rate: Option<String>,
    max_bit_rate: Option<String>,
    aver_window: Option<u16>,
    req_mbs_arp: Option<ArpReq>,
}

/// `Arp` (TS 29.571).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArpReq {
    priority_level: u8,
    preempt_cap: String,
    preempt_vuln: String,
}

/// A TS 29.571 `BitRate` (`^\d+(\.\d+)? (bps|Kbps|Mbps|Gbps|Tbps)$`) in bit/s.
pub fn parse_bit_rate(text: &str) -> Option<u64> {
    let (number, unit) = text.split_once(' ')?;
    let scale: u128 = match unit {
        "bps" => 1,
        "Kbps" => 1_000,
        "Mbps" => 1_000_000,
        "Gbps" => 1_000_000_000,
        "Tbps" => 1_000_000_000_000,
        _ => return None,
    };
    let (whole, fraction) = match number.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (number, None),
    };
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || !fraction.is_none_or(digits) {
        return None;
    }
    // Below 1 bit/s nothing is left after 12 decimals of the largest unit.
    let fraction: String = fraction.unwrap_or("").chars().take(12).collect();
    let of_fraction = match fraction.len() {
        0 => 0,
        n => fraction.parse::<u128>().ok()? * scale / 10u128.pow(n as u32),
    };
    let bits = whole
        .parse::<u128>()
        .ok()?
        .checked_mul(scale)?
        .checked_add(of_fraction)?;
    u64::try_from(bits).ok()
}

/// The rate member `name` of `mbsQoSReq`.
fn rate(name: &str, text: Option<&String>) -> Result<Option<u64>, Refusal> {
    let Some(text) = text else { return Ok(None) };
    match parse_bit_rate(text) {
        Some(bits) if (1..=MAX_BIT_RATE).contains(&bits) => Ok(Some(bits)),
        _ => Err(bad_info(format!(
            "{name} '{text}' is not a bit rate from 1 bps to 4 Tbps"
        ))),
    }
}

/// The flow of media component `number`, on `qfi`.
fn flow_of(number: u64, component: &Value, qfi: u8) -> Result<MbsQosFlow, Refusal> {
    let mut flow = MbsQosFlow {
        component: Some(number),
        ..MbsQosFlow::non_gbr(qfi, 9)
    };
    let Some(request) = component.get("mbsQoSReq") else {
        // TS 29.571 `qosRef` names a QoS profile pre-defined in the operator's
        // policies. None is configured here, so none can be honoured.
        return match component.get("qosRef") {
            Some(_) => Err(bad_info(format!(
                "media component {number}: its qosRef is not known"
            ))),
            None => Ok(flow),
        };
    };
    let request = MbsQosReq::deserialize(request)
        .map_err(|e| bad_info(format!("media component {number}: mbsQoSReq: {e}")))?;
    flow.five_qi = request.five_qi;
    if let Some(arp) = &request.req_mbs_arp {
        if !(1..=15).contains(&arp.priority_level) {
            return Err(bad_info(format!(
                "media component {number}: ARP priorityLevel {} is not 1 to 15",
                arp.priority_level
            )));
        }
        flow.arp = Arp {
            priority_level: arp.priority_level,
            may_preempt: arp.preempt_cap == "MAY_PREEMPT",
            preemptable: arp.preempt_vuln == "PREEMPTABLE",
        };
    }
    let guaranteed = rate("guarBitRate", request.guar_bit_rate.as_ref())?;
    let maximum = rate("maxBitRate", request.max_bit_rate.as_ref())?;
    if let Some(window) = request.aver_window {
        if !(1..=4095).contains(&window) {
            return Err(bad_info(format!(
                "media component {number}: averWindow {window} is not 1 to 4095"
            )));
        }
    }
    if guaranteed.is_some() && is_non_gbr_5qi(flow.five_qi) {
        return Err(bad_info(format!(
            "media component {number}: 5QI {} is non-GBR and has no guarBitRate",
            flow.five_qi
        )));
    }
    // An operator-specific 5QI is a GBR one when a rate is to be guaranteed.
    if is_gbr_5qi(flow.five_qi) || guaranteed.is_some() {
        let (Some(guaranteed), Some(maximum)) = (guaranteed.or(maximum), maximum.or(guaranteed))
        else {
            return Err(bad_info(format!(
                "media component {number}: GBR 5QI {} needs guarBitRate or maxBitRate",
                flow.five_qi
            )));
        };
        if guaranteed > maximum {
            return Err(bad_info(format!(
                "media component {number}: guarBitRate is above maxBitRate"
            )));
        }
        flow.gbr = Some(GbrRates {
            guaranteed,
            maximum,
            averaging_window: request.aver_window,
        });
    }
    Ok(flow)
}

/// The QoS flows for `info` (TS 29.571 `MbsServiceInfo`), one per media
/// component, in the order of the component numbers (TS 23.247 §7.1.1.2 step 13:
/// the MB-SMF derives the QoS from the MBS Service Information).
///
/// A component keeps the QFI it has in `current`, so a change of one component
/// does not renumber the flows the NG-RAN already has.
pub fn qos_flows(info: &Value, current: &[MbsQosFlow]) -> Result<Vec<MbsQosFlow>, Refusal> {
    let components = info
        .get("mbsMediaComps")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| bad_info("mbsServInfo needs at least one entry in mbsMediaComps"))?;
    if let Some(ambr) = info.get("mbsSessionAmbr") {
        if ambr.as_str().and_then(parse_bit_rate).is_none() {
            return Err(bad_info("mbsSessionAmbr is not a bit rate"));
        }
    }
    let mut numbered = Vec::with_capacity(components.len());
    for (key, component) in components {
        // `MbsMediaCompRm`: null removes the component.
        if component.is_null() {
            continue;
        }
        let number = component
            .get("mbsMedCompNum")
            .and_then(Value::as_u64)
            .filter(|n| n.to_string() == *key)
            .ok_or_else(|| {
                bad_info(format!(
                    "mbsMediaComps['{key}'] needs the mbsMedCompNum it is keyed by"
                ))
            })?;
        numbered.push((number, component));
    }
    if numbered.is_empty() {
        return Ok(default_flows());
    }
    if numbered.len() > usize::from(MAX_QOS_FLOWS) {
        return Err(bad_info(format!(
            "an MBS session has at most {MAX_QOS_FLOWS} media components"
        )));
    }
    numbered.sort_by_key(|(n, _)| *n);
    let kept = |number: u64| {
        current
            .iter()
            .find(|f| f.component == Some(number))
            .map(|f| f.qfi)
    };
    let mut used: Vec<u8> = numbered.iter().filter_map(|(n, _)| kept(*n)).collect();
    let mut flows = Vec::with_capacity(numbered.len());
    for (number, component) in numbered {
        let qfi = match kept(number) {
            Some(qfi) => qfi,
            None => {
                let free = (1..=MAX_QOS_FLOWS)
                    .find(|q| !used.contains(q))
                    .ok_or_else(|| bad_info("no QFI is left for the media components"))?;
                used.push(free);
                free
            }
        };
        flows.push(flow_of(number, component, qfi)?);
    }
    Ok(flows)
}

/// The `mbsFlowDescs` (IPFilterRules) of the media component `flow` carries.
pub fn flow_descriptions(info: Option<&Value>, flow: &MbsQosFlow) -> Vec<String> {
    let component = flow.component.map(|n| n.to_string());
    info.and_then(|i| i.get("mbsMediaComps")?.get(component?)?.get("mbsFlowDescs"))
        .and_then(Value::as_array)
        .map(|all| {
            all.iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// TS 29.532 `QosInfo` for the change from `old` to `new`: the flows to add or
/// modify, and the QFIs to release. `None` when nothing changed.
pub fn qos_info(old: &[MbsQosFlow], new: &[MbsQosFlow]) -> Option<Value> {
    let bit_rate = |bits: u64| format!("{bits} bps");
    let changed: Vec<Value> = new
        .iter()
        .filter(|f| !old.contains(f))
        .map(|f| {
            let mut profile = json!({
                "5qi": f.five_qi,
                "arp": {
                    "priorityLevel": f.arp.priority_level,
                    "preemptCap": if f.arp.may_preempt { "MAY_PREEMPT" } else { "NOT_PREEMPT" },
                    "preemptVuln": if f.arp.preemptable { "PREEMPTABLE" } else { "NOT_PREEMPTABLE" },
                },
            });
            if let Some(gbr) = f.gbr {
                profile["gbrQosFlowInfo"] = json!({
                    "maxFbrDl": bit_rate(gbr.maximum),
                    "guaFbrDl": bit_rate(gbr.guaranteed),
                });
                if let Some(window) = gbr.averaging_window {
                    profile["nonDynamic5Qi"] = json!({ "averWindow": window });
                }
            }
            json!({ "qfi": f.qfi, "qosFlowProfile": profile })
        })
        .collect();
    let released: Vec<u8> = old
        .iter()
        .map(|f| f.qfi)
        .filter(|q| !new.iter().any(|f| f.qfi == *q))
        .collect();
    let mut info = Map::new();
    if !changed.is_empty() {
        info.insert("qosFlowsAddModRequestList".into(), changed.into());
    }
    if !released.is_empty() {
        info.insert("qosFlowsRelRequestList".into(), json!(released));
    }
    (!info.is_empty()).then_some(Value::Object(info))
}

/// The state a session is created in: `activityStatus`, active when absent. An inactive
/// one is activated by its consumer or by the first media (TS 23.247 §7.2.5.2).
pub fn initial_state(activity_status: Option<&str>) -> MbsSessionState {
    match activity_status {
        Some("INACTIVE") => MbsSessionState::Suspended,
        _ => MbsSessionState::Created,
    }
}

/// Check a TS 29.571 `MbsServiceArea`: a list of tracking areas, of cells with
/// their tracking area, or both.
pub fn check_service_area(area: &Value) -> Result<(), Refusal> {
    fn is_hex(v: &Value, name: &str, lengths: &[usize]) -> bool {
        v.get(name)
            .and_then(Value::as_str)
            .is_some_and(|t| lengths.contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit()))
    }
    fn has_plmn(v: &Value) -> bool {
        let digits = |name: &str, lengths: &[usize]| {
            v.pointer(&format!("/plmnId/{name}"))
                .and_then(Value::as_str)
                .is_some_and(|t| {
                    lengths.contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit())
                })
        };
        digits("mcc", &[3]) && digits("mnc", &[2, 3])
    }
    let is_tai = |v: &Value| has_plmn(v) && is_hex(v, "tac", &[4, 6]);
    let is_cell = |v: &Value| has_plmn(v) && is_hex(v, "nrCellId", &[9]);
    let every = |list: &Value, ok: &dyn Fn(&Value) -> bool| {
        list.as_array()
            .is_some_and(|l| !l.is_empty() && l.iter().all(ok))
    };
    let tais = area.get("taiList");
    let cells = area.get("ncgiList");
    if tais.is_none() && cells.is_none() {
        return Err(bad_ie("mbsServiceArea needs a taiList or an ncgiList"));
    }
    if tais.is_some_and(|l| !every(l, &is_tai)) {
        return Err(bad_ie("mbsServiceArea.taiList is not a list of Tai"));
    }
    if cells.is_some_and(|l| {
        !every(l, &|entry| {
            entry.get("tai").is_some_and(is_tai)
                && entry.get("cellList").is_some_and(|c| every(c, &is_cell))
        })
    }) {
        return Err(bad_ie("mbsServiceArea.ncgiList is not a list of NcgiTai"));
    }
    Ok(())
}

/// The attributes of a session a PATCH may change here (TS 29.532 §5.3.2.3).
const MODIFIABLE: [&str; 4] = [
    "mbsServiceArea",
    "mbsServInfo",
    "activityStatus",
    "mbsSecurityContext",
];

/// Apply the RFC 6902 `patch` to `session`, all of it or nothing.
///
/// An operation on an attribute this MB-SMF does not model changes nothing.
/// This MB-SMF never serves less than the area it was given, so the answer to a
/// change is 204: the 200 with a `redMbsServArea` is for an area the MB-SMF
/// could not cover entirely (TS 29.532 §5.3.2.3).
pub fn apply_patch(session: &mut MbsSession, patch: &Value) -> Result<(), Refusal> {
    let operations = patch
        .as_array()
        .filter(|ops| !ops.is_empty())
        .ok_or_else(|| bad_ie("PatchData is a list of at least one PatchItem"))?;
    let attribute = |op: &Value| {
        op.get("path")
            .and_then(Value::as_str)
            .and_then(|p| p.split('/').nth(1))
            .unwrap_or_default()
            .to_string()
    };
    let (known, unknown): (Vec<_>, Vec<_>) = operations
        .iter()
        .cloned()
        .partition(|op| MODIFIABLE.contains(&attribute(op).as_str()));
    if !unknown.is_empty() {
        log::warn!(
            "MBS session {} PATCH: {} operation(s) on attributes this MB-SMF does not modify \
             are ignored",
            session.id,
            unknown.len()
        );
    }
    if known.is_empty() {
        return Ok(());
    }
    // Every modifiable attribute is there, null when the session has none, so a
    // `replace` works on one the consumer has not set yet.
    let or_null = |v: &Option<Value>| v.clone().unwrap_or(Value::Null);
    let mut document = Value::Object(Map::from_iter([
        ("mbsServiceArea".to_string(), or_null(&session.service_area)),
        ("mbsServInfo".to_string(), or_null(&session.serv_info)),
        (
            "activityStatus".to_string(),
            json!(activity_status(session.state)),
        ),
        (
            "mbsSecurityContext".to_string(),
            or_null(&session.security_context.0),
        ),
    ]));
    let touched = |name: &str| known.iter().any(|op| attribute(op) == name);
    nextgcore_sbi::json_patch::apply_patch(&mut document, &Value::Array(known.clone()))
        .map_err(|e| bad_ie(format!("PatchData: {e}")))?;
    let mut changed = |name: &str| {
        document
            .get_mut(name)
            .map(Value::take)
            .filter(|v| !v.is_null())
    };

    let area = changed("mbsServiceArea");
    if let Some(area) = &area {
        check_service_area(area)?;
    }
    let info = changed("mbsServInfo");
    let flows = match &info {
        Some(info) => qos_flows(info, &session.qos_flows)?,
        None => default_flows(),
    };
    let state = match changed("activityStatus").as_ref().and_then(Value::as_str) {
        _ if !touched("activityStatus") => session.state,
        Some("ACTIVE") => MbsSessionState::Active,
        Some("INACTIVE") => MbsSessionState::Deactivated,
        _ => return Err(bad_ie("activityStatus is ACTIVE or INACTIVE")),
    };
    session.security_context.0 = changed("mbsSecurityContext");
    session.service_area = area;
    session.serv_info = info;
    session.qos_flows = flows;
    session.state = state;
    Ok(())
}

/// `MbsSessionActivityStatus` (TS 29.571) of a session in `state`.
pub fn activity_status(state: MbsSessionState) -> &'static str {
    match state {
        MbsSessionState::Suspended | MbsSessionState::Deactivated | MbsSessionState::Released => {
            "INACTIVE"
        }
        MbsSessionState::Created | MbsSessionState::Active => "ACTIVE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{MbsSessionType, Tmgi};

    fn info(components: Value) -> Value {
        json!({ "mbsMediaComps": components })
    }

    fn qos(number: u64, request: Value) -> Value {
        json!({ "mbsMedCompNum": number, "mbsQoSReq": request })
    }

    #[test]
    fn a_bit_rate_is_read_as_ts_29_571_writes_it_3110() {
        for (text, bits) in [
            ("1 bps", Some(1)),
            ("2.5 Mbps", Some(2_500_000)),
            ("0.064 Kbps", Some(64)),
            ("4 Tbps", Some(4_000_000_000_000)),
            ("5 mbps", None),
            ("5Mbps", None),
            ("-5 Mbps", None),
            ("5. Mbps", None),
            ("5", None),
            ("99999999999999999999999999999999999999 Tbps", None),
        ] {
            assert_eq!(parse_bit_rate(text), bits, "{text}");
        }
    }

    /// #3110: one flow per media component, with the QoS it asks for.
    #[test]
    fn each_media_component_gets_the_flow_it_asks_for_3110() {
        let flows = qos_flows(
            &info(json!({
                "10": qos(10, json!({ "5qi": 7 })),
                "2": qos(2, json!({
                    "5qi": 2, "guarBitRate": "3 Mbps", "maxBitRate": "5 Mbps", "averWindow": 1000,
                    "reqMbsArp": { "priorityLevel": 3, "preemptCap": "MAY_PREEMPT",
                                   "preemptVuln": "NOT_PREEMPTABLE" }
                })),
                "4": { "mbsMedCompNum": 4 },
                "5": null,
            })),
            &[],
        )
        .unwrap();
        assert_eq!(
            flows,
            [
                MbsQosFlow {
                    component: Some(2),
                    qfi: 1,
                    five_qi: 2,
                    arp: Arp {
                        priority_level: 3,
                        may_preempt: true,
                        preemptable: false
                    },
                    gbr: Some(GbrRates {
                        guaranteed: 3_000_000,
                        maximum: 5_000_000,
                        averaging_window: Some(1000)
                    }),
                },
                MbsQosFlow {
                    component: Some(4),
                    ..MbsQosFlow::non_gbr(2, 9)
                },
                MbsQosFlow {
                    component: Some(10),
                    ..MbsQosFlow::non_gbr(3, 7)
                },
            ]
        );

        // Component 2 goes and 1 comes: 4 and 10 keep their QFI.
        let changed = qos_flows(
            &info(json!({
                "1": qos(1, json!({ "5qi": 8 })),
                "4": { "mbsMedCompNum": 4 },
                "10": qos(10, json!({ "5qi": 7 })),
            })),
            &flows,
        )
        .unwrap();
        let qfis: Vec<_> = changed.iter().map(|f| (f.component, f.qfi)).collect();
        assert_eq!(qfis, [(Some(1), 1), (Some(4), 2), (Some(10), 3)]);
    }

    #[test]
    fn service_information_out_of_range_is_refused_3110() {
        for bad in [
            json!({}),
            json!({ "mbsQoSReq": { "5qi": 7 } }),
            info(json!({})),
            info(json!({ "1": qos(1, json!({ "5qi": 256 })) })),
            info(json!({ "1": qos(1, json!({ "maxBitRate": "1 Mbps" })) })),
            info(json!({ "1": qos(2, json!({ "5qi": 7 })) })),
            info(json!({ "1": qos(1, json!({ "5qi": 1 })) })),
            info(json!({ "1": qos(1, json!({ "5qi": 1, "guarBitRate": 5 })) })),
            info(json!({ "1": qos(1, json!({ "5qi": 1, "guarBitRate": "5 Tbps" })) })),
            info(json!({ "1": qos(1, json!({ "5qi": 1, "guarBitRate": "0 bps" })) })),
            info(
                json!({ "1": qos(1, json!({ "5qi": 1, "guarBitRate": "2 Mbps", "maxBitRate": "1 Mbps" })) }),
            ),
            info(json!({ "1": qos(1, json!({ "5qi": 9, "guarBitRate": "2 Mbps" })) })),
            info(
                json!({ "1": qos(1, json!({ "5qi": 9, "reqMbsArp": { "priorityLevel": 16, "preemptCap": "MAY_PREEMPT", "preemptVuln": "PREEMPTABLE" } })) }),
            ),
            info(
                json!({ "1": qos(1, json!({ "5qi": 1, "maxBitRate": "1 Mbps", "averWindow": 0 })) }),
            ),
            info(json!({ "1": { "mbsMedCompNum": 1, "qosRef": "gold" } })),
        ] {
            let refused = qos_flows(&bad, &[]).expect_err(&bad.to_string());
            assert_eq!(refused.cause, "INVALID_MBS_SERVICE_INFO", "{bad}");
        }
    }

    fn tai(tac: &str) -> Value {
        json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac })
    }

    #[test]
    fn a_service_area_is_a_list_of_tais_or_cells_3110() {
        let cell = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "nrCellId": "000000001" });
        for good in [
            json!({ "taiList": [tai("000001"), tai("0a0b")] }),
            json!({ "ncgiList": [{ "tai": tai("000001"), "cellList": [cell] }] }),
        ] {
            assert_eq!(check_service_area(&good), Ok(()), "{good}");
        }
        for bad in [
            json!([1, 2, 3]),
            json!({}),
            json!({ "taiList": [] }),
            json!({ "taiList": [tai("xyz")] }),
            json!({ "taiList": [{ "tac": "000001" }] }),
            json!({ "ncgiList": [cell] }),
            json!({ "taiList": [tai("000001")], "ncgiList": [] }),
        ] {
            assert!(check_service_area(&bad).is_err(), "{bad}");
        }
    }

    fn session() -> MbsSession {
        MbsSession::new(1, Tmgi::default(), MbsSessionType::Multicast)
    }

    /// #3110: the document is patched, down to one member of one component.
    #[test]
    fn a_patch_changes_what_its_paths_name_3110() {
        let mut s = session();
        apply_patch(
            &mut s,
            &json!([
                { "op": "replace", "path": "/mbsServiceArea", "value": { "taiList": [tai("000001")] } },
                { "op": "add", "path": "/mbsServInfo",
                  "value": info(json!({ "1": qos(1, json!({ "5qi": 7 })) })) },
                { "op": "add", "path": "/mbsSecurityContext", "value": { "keyList": ["k1"] } },
            ]),
        )
        .unwrap();
        assert_eq!(s.service_area, Some(json!({ "taiList": [tai("000001")] })));
        assert_eq!((s.qos_flows[0].qfi, s.qos_flows[0].five_qi), (1, 7));
        assert_eq!(s.security_context.0, Some(json!({ "keyList": ["k1"] })));
        assert_eq!(s.state, MbsSessionState::Created, "not named by the patch");

        apply_patch(
            &mut s,
            &json!([
                { "op": "replace", "path": "/mbsServInfo/mbsMediaComps/1/mbsQoSReq/5qi", "value": 6 },
                { "op": "add", "path": "/mbsServiceArea/taiList/-", "value": tai("000002") },
                { "op": "replace", "path": "/activityStatus", "value": "INACTIVE" },
                { "op": "replace", "path": "/somethingElse", "value": 1 },
            ]),
        )
        .unwrap();
        assert_eq!(s.qos_flows[0].five_qi, 6);
        assert_eq!(
            s.service_area,
            Some(json!({ "taiList": [tai("000001"), tai("000002")] }))
        );
        assert_eq!(s.state, MbsSessionState::Deactivated);
        assert!(s.security_context.0.is_some(), "kept");

        apply_patch(
            &mut s,
            &json!([{ "op": "remove", "path": "/mbsServiceArea" }]),
        )
        .unwrap();
        assert_eq!(s.service_area, None);
    }

    /// #3110: a patch with one refused operation changes nothing.
    #[test]
    fn a_refused_patch_changes_nothing_3110() {
        let mut s = session();
        let before = s.qos_flows.clone();
        let good = json!({ "op": "add", "path": "/mbsServInfo",
                           "value": info(json!({ "1": qos(1, json!({ "5qi": 7 })) })) });
        for bad in [
            json!({ "op": "replace", "path": "/mbsServiceArea", "value": [1, 2, 3] }),
            json!({ "op": "replace", "path": "/activityStatus", "value": "PAUSED" }),
            json!({ "op": "test", "path": "/activityStatus", "value": "INACTIVE" }),
            json!({ "op": "replace", "path": "/mbsServInfo/mbsMediaComps/1/mbsQoSReq/5qi",
                    "value": 300 }),
        ] {
            assert!(apply_patch(&mut s, &json!([good, bad])).is_err(), "{bad}");
            assert_eq!(s.qos_flows, before, "{bad}");
            assert_eq!(s.serv_info, None, "{bad}");
        }
        assert!(apply_patch(&mut s, &json!([])).is_err());
    }
}
