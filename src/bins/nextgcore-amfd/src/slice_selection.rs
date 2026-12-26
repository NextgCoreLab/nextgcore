//! The slices of a UE (TS 23.501 §5.15.5.2.1, TS 24.501 §5.5.1.2.4 and §5.4.5.2):
//! - which S-NSSAIs of a registration are allowed and which are rejected ([`select`]);
//! - the NSSF query for a slice this AMF does not serve ([`ask_nssf`]);
//! - the S-NSSAI of a PDU session ([`session_slice`]).

use crate::context::{PlmnId, SNssai, Tai5gs};
use crate::sbi_path::{SbiError, SbiResult};

/// The most S-NSSAIs an Allowed NSSAI, and a Requested NSSAI, has (TS 24.501 §9.11.3.37).
pub const MAX_ALLOWED: usize = 8;

/// The SD value that stands for "no SD value associated with the SST" (TS 23.003 §28.4.2).
const NO_SD: u32 = 0xFF_FFFF;

/// `s`, with no SD where its SD says there is none.
pub fn normal(s: &SNssai) -> SNssai {
    SNssai {
        sst: s.sst,
        sd: s.sd.filter(|sd| *sd != NO_SD),
    }
}

fn holds(list: &[SNssai], s: &SNssai) -> bool {
    list.iter().any(|x| normal(x) == normal(s))
}

/// Whether `a` and `b` name the same slices, in any order.
pub fn same_slices(a: &[SNssai], b: &[SNssai]) -> bool {
    a.iter().all(|s| holds(b, s)) && b.iter().all(|s| holds(a, s))
}

/// Whether a PDU session on `slice` goes on after a registration update that asked for
/// `requested` and was given `allowed`. TS 23.501 §5.15.5.2.2: one on a slice that was not
/// requested, or is no longer available, is released.
pub fn session_goes_on(slice: &SNssai, requested: &[SNssai], allowed: &[SNssai]) -> bool {
    holds(requested, slice) && holds(allowed, slice)
}

/// `list` for a log: `1, 2/00000a`.
pub fn shown(list: &[SNssai]) -> String {
    let one = |s: &SNssai| match normal(s).sd {
        Some(sd) => format!("{}/{sd:06x}", s.sst),
        None => s.sst.to_string(),
    };
    list.iter().map(one).collect::<Vec<_>>().join(", ")
}

/// The value part of an S-NSSAI IE (TS 24.501 §9.11.2.8). The mapped HPLMN S-NSSAI is not
/// kept. `None` for a length the table does not have.
pub fn parse_snssai_value(value: &[u8]) -> Option<SNssai> {
    let sd = match value.len() {
        1 | 2 => None,
        4 | 5 | 8 => Some(u32::from_be_bytes([0, value[1], value[2], value[3]])),
        _ => return None,
    };
    Some(normal(&SNssai { sst: value[0], sd }))
}

/// A Subscribed S-NSSAI (TS 23.501 §5.15.3).
#[derive(Debug, Clone, PartialEq)]
pub struct Subscribed {
    pub s_nssai: SNssai,
    /// It is marked as default.
    pub default: bool,
}

/// The Subscribed S-NSSAIs of a TS 29.503 `Nssai` (§6.1.6.2.2): the default ones first.
pub fn subscribed_from_json(nssai: &serde_json::Value) -> Vec<Subscribed> {
    let mut out: Vec<Subscribed> = Vec::new();
    for (member, default) in [("defaultSingleNssais", true), ("singleNssais", false)] {
        for s_nssai in nssai[member].as_array().into_iter().flatten() {
            let Some(s_nssai) = snssai_from_json(s_nssai) else {
                continue;
            };
            if !out.iter().any(|x| x.s_nssai == s_nssai) {
                out.push(Subscribed { s_nssai, default });
            }
        }
    }
    out
}

/// A TS 29.571 `Snssai`. An SD that is not a hex string makes it no S-NSSAI: without its SD
/// it would be another slice.
pub(crate) fn snssai_from_json(v: &serde_json::Value) -> Option<SNssai> {
    let sst = u8::try_from(v["sst"].as_u64()?).ok()?;
    let sd = match v.get("sd").filter(|sd| !sd.is_null()) {
        Some(sd) => Some(u32::from_str_radix(sd.as_str()?, 16).ok()?),
        None => None,
    };
    Some(normal(&SNssai { sst, sd }))
}

/// The same, to be sent.
pub(crate) fn snssai_to_json(s: &SNssai) -> serde_json::Value {
    match normal(s).sd {
        Some(sd) => serde_json::json!({ "sst": s.sst, "sd": format!("{sd:06x}") }),
        None => serde_json::json!({ "sst": s.sst }),
    }
}

/// The outcome of a slice selection.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Selection {
    /// The Allowed NSSAI, before network slice admission control.
    pub allowed: Vec<SNssai>,
    /// Requested and not subscribed: rejected for the current PLMN.
    pub rejected_in_plmn: Vec<SNssai>,
    /// Requested and subscribed, and not served here: rejected for the registration area.
    pub rejected_in_area: Vec<SNssai>,
}

impl Selection {
    /// Allow `slice` whatever the subscription says (TS 23.502 §4.12.2.3, the emergency
    /// S-NSSAI). It is then not a rejected one.
    pub fn allow_for_emergency(&mut self, slice: SNssai) {
        self.rejected_in_plmn
            .retain(|s| normal(s) != normal(&slice));
        self.rejected_in_area
            .retain(|s| normal(s) != normal(&slice));
        self.allowed.push(slice);
    }
}

/// Select the slices of a registration (TS 23.501 §5.15.5.2.1).
///
/// The Allowed NSSAI is the `requested` S-NSSAIs that are `subscribed` and `supported`. It is
/// the default Subscribed S-NSSAIs that are supported when nothing was requested, or nothing
/// that was requested can be allowed. `add_subscribed` (local policy) adds the other
/// Subscribed S-NSSAIs to it. An empty `supported` is an AMF without slice configuration,
/// which restricts nothing. With no subscribed S-NSSAI at all the supported ones stand for
/// them.
pub fn select(
    requested: &[SNssai],
    subscribed: &[Subscribed],
    supported: &[SNssai],
    add_subscribed: bool,
) -> Selection {
    let of_the_plmn: Vec<Subscribed>;
    let subscribed = if subscribed.is_empty() {
        of_the_plmn = supported
            .iter()
            .map(|s| Subscribed {
                s_nssai: normal(s),
                default: true,
            })
            .collect();
        &of_the_plmn
    } else {
        subscribed
    };
    let served = |s: &SNssai| supported.is_empty() || holds(supported, s);
    let mut out = Selection::default();
    for s in requested.iter().map(normal) {
        let list = if !subscribed.iter().any(|x| normal(&x.s_nssai) == s) {
            &mut out.rejected_in_plmn
        } else if !served(&s) {
            &mut out.rejected_in_area
        } else {
            &mut out.allowed
        };
        if !list.contains(&s) {
            list.push(s);
        }
    }
    let nothing_requested_is_allowed = out.allowed.is_empty();
    for s in subscribed {
        let wanted = add_subscribed || (nothing_requested_is_allowed && s.default);
        let s = normal(&s.s_nssai);
        if wanted && served(&s) && !out.allowed.contains(&s) {
            out.allowed.push(s);
        }
    }
    out.allowed.truncate(MAX_ALLOWED);
    out
}

/// What the NSSF answered to a registration's slice selection (TS 29.531 §6.1.6.2.2).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NssfAnswer {
    pub allowed: Vec<SNssai>,
    pub rejected_in_plmn: Vec<SNssai>,
    pub rejected_in_ta: Vec<SNssai>,
}

impl NssfAnswer {
    fn from_json(v: &serde_json::Value) -> Self {
        let list = |member: &str| {
            v[member]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(snssai_from_json)
                .collect()
        };
        Self {
            // This AMF asks about 3GPP access only.
            allowed: v["allowedNssaiList"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|per_access| per_access["allowedSnssaiList"].as_array())
                .flatten()
                .filter_map(|s| snssai_from_json(&s["allowedSnssai"]))
                .collect(),
            rejected_in_plmn: list("rejectedNssaiInPlmn"),
            rejected_in_ta: list("rejectedNssaiInTa"),
        }
    }
}

/// Apply the NSSF's answer to the selection it was asked for. This AMF stays the serving
/// one, so of the NSSF's Allowed NSSAI it takes what it serves itself. When that is nothing,
/// its own selection stands.
pub fn apply_nssf(mut own: Selection, answer: &NssfAnswer) -> Selection {
    let mut dropped = Vec::new();
    if own.allowed.iter().any(|s| holds(&answer.allowed, s)) {
        own.allowed.retain(|s| {
            let kept = holds(&answer.allowed, s);
            if !kept {
                dropped.push(s.clone());
            }
            kept
        });
    }
    // Only a slice the NSSF names as rejected is told to the UE: one it left out may be a
    // default one the UE did not ask for.
    dropped.retain(|s| holds(&answer.rejected_in_plmn, s) || holds(&answer.rejected_in_ta, s));
    for s in std::mem::take(&mut own.rejected_in_area)
        .into_iter()
        .chain(dropped)
    {
        if holds(&answer.rejected_in_plmn, &s) {
            own.rejected_in_plmn.push(s);
        } else {
            own.rejected_in_area.push(s);
        }
    }
    own
}

/// The request target of the Nnssf_NSSelection Get for a registration (TS 29.531
/// §5.2.2.2.2, Table 6.1.3.2.3.1-1).
fn nssf_target(
    nf_id: &str,
    requested: &[SNssai],
    subscribed: &[Subscribed],
    tai: &Tai5gs,
) -> String {
    let requested: Vec<_> = requested
        .iter()
        .take(MAX_ALLOWED)
        .map(snssai_to_json)
        .collect();
    let subscribed: Vec<_> = subscribed
        .iter()
        .map(|s| {
            serde_json::json!({
                "subscribedSnssai": snssai_to_json(&s.s_nssai),
                "defaultIndication": s.default,
            })
        })
        .collect();
    let info = serde_json::json!({ "requestedNssai": requested, "subscribedNssai": subscribed });
    let tai = serde_json::json!({
        "plmnId": { "mcc": tai.plmn_id.mcc(), "mnc": tai.plmn_id.mnc() },
        "tac": format!("{:06x}", tai.tac),
    });
    let encode = |v: &serde_json::Value| {
        nextgcore_sbi::uri_encode::encode_query_value(&v.to_string()).to_string()
    };
    format!(
        "/nnssf-nsselection/v2/network-slice-information?nf-type=AMF&nf-id={nf_id}\
         &slice-info-request-for-registration={}&tai={}",
        encode(&info),
        encode(&tai)
    )
}

/// Nnssf_NSSelection_Get for a registration, at `nssf`.
pub async fn ask_nssf(
    nssf: &nextgcore_sbi::delegated::Producer,
    nf_id: &str,
    requested: &[SNssai],
    subscribed: &[Subscribed],
    tai: &Tai5gs,
) -> SbiResult<NssfAnswer> {
    let client = crate::sbi_path::producer_client(nssf, nextgcore_sbi::types::NfType::Nssf);
    let response = client
        .get(&nssf_target(nf_id, requested, subscribed, tai))
        .await
        .map_err(|e| SbiError::RequestFailed(format!("Nnssf_NSSelection failed: {e}")))?;
    if !response.is_success() {
        return Err(crate::sbi_path::peer_status("Nnssf_NSSelection", &response));
    }
    response
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .map(|v| NssfAnswer::from_json(&v))
        .ok_or_else(|| SbiError::RequestFailed("Nnssf_NSSelection: no JSON body".to_string()))
}

/// The S-NSSAIs this AMF serves in `plmn`: those configured for it, else for its first PLMN.
pub fn supported_in(ctx: &crate::context::AmfContext, plmn: &PlmnId) -> Vec<SNssai> {
    ctx.plmn_support
        .iter()
        .find(|p| p.plmn_id == *plmn)
        .or_else(|| ctx.plmn_support.first())
        .map(|p| p.s_nssai.clone())
        .unwrap_or_default()
}

/// The S-NSSAI of a new PDU session (TS 24.501 §5.4.5.2.3 and §5.4.5.2.5).
///
/// It is the one the UE named, when that is in the Allowed NSSAI: `None` when it is not, and
/// the message goes to no SMF. For a UE that named none it is a default Subscribed S-NSSAI
/// that is allowed, else the first allowed one.
pub fn session_slice(
    named: Option<&SNssai>,
    allowed: &[SNssai],
    subscribed: &[Subscribed],
) -> Option<SNssai> {
    match named {
        Some(s) => allowed.iter().find(|a| normal(a) == normal(s)).cloned(),
        None => Some(
            subscribed
                .iter()
                .filter(|s| s.default)
                .find_map(|s| allowed.iter().find(|a| normal(a) == normal(&s.s_nssai)))
                .or_else(|| allowed.first())
                .cloned()
                .unwrap_or(SNssai { sst: 1, sd: None }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(sst: u8) -> SNssai {
        SNssai { sst, sd: None }
    }

    fn sd(sst: u8, sd: u32) -> SNssai {
        SNssai { sst, sd: Some(sd) }
    }

    fn subscribed(default: &[SNssai], other: &[SNssai]) -> Vec<Subscribed> {
        let mark = |list: &[SNssai], default| {
            list.iter()
                .map(|s| Subscribed {
                    s_nssai: s.clone(),
                    default,
                })
                .collect::<Vec<_>>()
        };
        [mark(default, true), mark(other, false)].concat()
    }

    /// #2794: a requested slice that is subscribed and not default is allowed, and only it.
    #[test]
    fn a_requested_non_default_slice_is_allowed() {
        let sub = subscribed(&[s(1)], &[sd(2, 0xA)]);
        let got = select(&[sd(2, 0xA)], &sub, &[s(1), sd(2, 0xA)], false);
        assert_eq!(got.allowed, vec![sd(2, 0xA)]);
        assert!(got.rejected_in_plmn.is_empty() && got.rejected_in_area.is_empty());
    }

    /// #2794: a slice that is not subscribed is rejected; with nothing left of the request
    /// the default ones are allowed.
    #[test]
    fn an_unsubscribed_slice_is_rejected_for_the_plmn() {
        let sub = subscribed(&[s(1)], &[s(2)]);
        let all = [s(1), s(2), s(3)];
        let got = select(&[s(2), s(3)], &sub, &all, false);
        assert_eq!(got.allowed, vec![s(2)]);
        assert_eq!(got.rejected_in_plmn, vec![s(3)]);
        let got = select(&[s(3)], &sub, &all, false);
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_plmn, vec![s(3)]);
    }

    /// #2794: no request gives the default slices that are served here.
    #[test]
    fn no_request_gives_the_default_slices() {
        let sub = subscribed(&[s(1), s(4)], &[s(2)]);
        let got = select(&[], &sub, &[s(1), s(2)], false);
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_area, vec![]);
        // Local policy adds the other subscribed ones.
        assert_eq!(select(&[], &sub, &[], true).allowed, [s(1), s(4), s(2)]);
        // Nothing subscribed: the slices of the PLMN.
        assert_eq!(select(&[], &[], &[s(5)], false).allowed, vec![s(5)]);
        assert!(select(&[], &[], &[], false).allowed.is_empty());
    }

    /// #2794: a slice this AMF does not serve is not allowed.
    #[test]
    fn an_unsupported_slice_is_rejected_for_the_registration_area() {
        let sub = subscribed(&[s(1)], &[s(2)]);
        let got = select(&[s(1), s(2)], &sub, &[s(1)], false);
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_area, vec![s(2)]);
        assert!(select(&[], &sub, &[s(3)], false).allowed.is_empty());
    }

    /// The emergency slice is allowed although the subscription refuses it, and is then not
    /// a rejected one too.
    #[test]
    fn the_emergency_slice_is_not_a_rejected_one() {
        let sub = subscribed(&[s(3)], &[s(1)]);
        let mut got = select(&[sd(1, NO_SD), s(3), s(9)], &sub, &[s(2)], false);
        assert_eq!(got.rejected_in_area, vec![s(1), s(3)]);
        got.allow_for_emergency(s(1));
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_area, vec![s(3)]);
        got.allow_for_emergency(s(9));
        assert!(got.rejected_in_plmn.is_empty());
    }

    /// TS 23.501 §5.15.5.2.2: a session goes on when its slice is requested and allowed.
    #[test]
    fn a_session_ends_with_its_slice() {
        assert!(session_goes_on(&sd(1, NO_SD), &[s(1)], &[s(1), s(2)]));
        assert!(!session_goes_on(&s(2), &[s(1)], &[s(1), s(2)]));
        assert!(!session_goes_on(&s(1), &[s(1)], &[s(2)]));
        assert!(!session_goes_on(&sd(1, 7), &[s(1)], &[s(1)]));
    }

    #[test]
    fn the_order_and_an_absent_sd_do_not_make_other_slices() {
        assert!(same_slices(&[s(1), sd(2, NO_SD)], &[s(2), s(1), s(1)]));
        assert!(!same_slices(&[s(1)], &[s(1), s(2)]));
        assert!(!same_slices(&[s(1), s(2)], &[s(1)]));
        assert!(!same_slices(&[sd(1, 7)], &[s(1)]));
    }

    /// #2794, TS 24.501 §9.11.3.37 NOTE 2.
    #[test]
    fn nine_slices_give_eight() {
        let nine: Vec<_> = (1..=9).map(s).collect();
        let got = select(&[], &subscribed(&nine, &[]), &nine, false);
        assert_eq!(got.allowed, nine[..8]);
    }

    /// TS 23.003 §28.4.2: SD FFFFFF is no SD.
    #[test]
    fn an_sd_of_all_ones_is_no_sd() {
        let sub = subscribed(&[s(1)], &[]);
        assert_eq!(
            select(&[sd(1, NO_SD)], &sub, &[sd(1, NO_SD)], false).allowed,
            vec![s(1)]
        );
        assert_eq!(parse_snssai_value(&[1, 0xFF, 0xFF, 0xFF]), Some(s(1)));
        assert_eq!(parse_snssai_value(&[1, 0, 0, 5]), Some(sd(1, 5)));
        assert_eq!(parse_snssai_value(&[1, 7]), Some(s(1)));
        assert_eq!(parse_snssai_value(&[1, 0, 0]), None);
        assert_eq!(parse_snssai_value(&[]), None);
    }

    /// #2794: both subscribed lists are read, and the default mark is kept.
    #[test]
    fn both_subscribed_lists_are_read() {
        let got = subscribed_from_json(&serde_json::json!({
            "defaultSingleNssais": [{ "sst": 1 }],
            "singleNssais": [{ "sst": 1 }, { "sst": 2, "sd": "00000A" }, { "sst": 3, "sd": "x" }],
        }));
        assert_eq!(got, subscribed(&[s(1)], &[sd(2, 0xA)]));
    }

    /// #2793: the slice the UE named, or a refusal; without one the default.
    #[test]
    fn the_slice_of_a_session() {
        let sub = subscribed(&[s(2)], &[s(1), s(3)]);
        let allowed = [s(1), s(2)];
        assert_eq!(session_slice(Some(&s(1)), &allowed, &sub), Some(s(1)));
        assert_eq!(session_slice(Some(&s(3)), &allowed, &sub), None);
        assert_eq!(session_slice(None, &allowed, &sub), Some(s(2)));
        assert_eq!(session_slice(None, &[s(1)], &sub), Some(s(1)));
    }

    /// #2815: the NSSF's rejection for the PLMN is taken over, and a slice it allows that is
    /// not served here stays rejected for the registration area.
    #[test]
    fn the_nssf_answer_is_applied() {
        let own = Selection {
            allowed: vec![s(1), s(4)],
            rejected_in_plmn: vec![],
            rejected_in_area: vec![s(2), s(3)],
        };
        let answer = NssfAnswer::from_json(&serde_json::json!({
            "allowedNssaiList": [{
                "allowedSnssaiList": [
                    { "allowedSnssai": { "sst": 1 } },
                    { "allowedSnssai": { "sst": 3 } },
                ],
                "accessType": "3GPP_ACCESS",
            }],
            "rejectedNssaiInPlmn": [{ "sst": 2 }],
            "rejectedNssaiInTa": [{ "sst": 4 }],
        }));
        let got = apply_nssf(own.clone(), &answer);
        assert_eq!(got.allowed, vec![s(1)]);
        assert_eq!(got.rejected_in_plmn, vec![s(2)]);
        assert_eq!(got.rejected_in_area, vec![s(3), s(4)]);
        // An answer that allows nothing served here changes nothing.
        assert_eq!(apply_nssf(own.clone(), &NssfAnswer::default()), own);
    }
}
