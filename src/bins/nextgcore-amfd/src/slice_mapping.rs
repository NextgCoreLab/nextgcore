//! The S-NSSAIs of the home PLMN that the slices of a UE of another PLMN stand for (TS 23.501
//! §5.15.4.1 and §5.15.6, #4011). The UE uses the S-NSSAIs of this PLMN, and its subscription
//! has those of its own.
//!
//! The mapping is what the NSSF, or the AMF that the UE comes from, says. What the UE says of a
//! slice counts where they say nothing of it.

use serde_json::Value;

use crate::context::{AmfUe, PlmnId, SNssai};
use crate::slice_selection::{holds, normal, snssai_from_json, snssai_to_json, Subscribed};

/// The most slices that are kept of what a UE says: those of a Configured NSSAI (TS 24.501
/// §9.11.3.37).
const MAX_NAMED: usize = 16;

/// An S-NSSAI of the serving PLMN, and the one of the home PLMN that it stands for.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MappedSlice {
    pub s_nssai: SNssai,
    pub home: SNssai,
}

/// The mapping that is known for a UE in `plmn`.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SliceMapping {
    plmn: PlmnId,
    /// From the NSSF, or another AMF.
    given: Vec<MappedSlice>,
    /// From the UE, with its Requested NSSAI or the S-NSSAI of a PDU session.
    named: Vec<MappedSlice>,
}

fn find<'a>(list: &'a [MappedSlice], s: &SNssai) -> Option<&'a SNssai> {
    let found = list.iter().find(|m| normal(&m.s_nssai) == normal(s));
    found.map(|m| &m.home)
}

/// The mapping of `ue`, for one of another PLMN, in the PLMN that it was made for.
fn of_roamer(ue: &AmfUe) -> Option<&SliceMapping> {
    let held = &ue.slice_mapping;
    (held.plmn == ue.nr_tai.plmn_id && crate::operator_barring::is_roaming(ue)).then_some(held)
}

/// The mapping of `ue`, to change it. One for another serving PLMN is of no use any more.
fn in_serving_plmn(ue: &mut AmfUe) -> &mut SliceMapping {
    let held = &mut ue.slice_mapping;
    if held.plmn != ue.nr_tai.plmn_id {
        *held = SliceMapping {
            plmn: ue.nr_tai.plmn_id.clone(),
            ..Default::default()
        };
    }
    held
}

/// The S-NSSAI of the home PLMN that `s` stands for. `None` for a UE at home, and where it is
/// not known. One that only the UE names has to be subscribed. Without a mapping `s` stands for
/// itself when it is subscribed as it is (#4041).
pub(crate) fn home_slice(ue: &AmfUe, s: &SNssai) -> Option<SNssai> {
    let held = of_roamer(ue)?;
    if let Some(home) = find(&held.given, s) {
        return Some(home.clone());
    }
    let home = normal(find(&held.named, s).unwrap_or(s));
    let nssai = &ue.am_data.as_ref()?["nssai"];
    let subscribed = crate::slice_selection::subscribed_from_json(nssai);
    let mut subscribed = subscribed.iter().map(|x| normal(&x.s_nssai));
    subscribed.any(|x| x == home).then_some(home)
}

/// [`home_slice`] for a slice of `selected`, which is not on the record of `ue` yet.
pub(crate) fn home_of_selected(
    ue: &AmfUe,
    selected: &crate::slice_selection::Selection,
    subscription: &crate::slice_selection::Subscription,
    s: &SNssai,
) -> Option<SNssai> {
    let home = find(&selected.mapping, s).map(normal);
    home.or_else(|| {
        let named = of_roamer(ue).and_then(|held| find(&held.named, s));
        let home = normal(named.unwrap_or(s));
        let mut subscribed = subscription.slices.iter();
        subscribed
            .any(|x| normal(&x.s_nssai) == home)
            .then_some(home)
    })
}

/// [`home_slice`] for a slice of `selected`, which is not on the record of `ue` yet. One without
/// a mapping that is subscribed as it is stands for itself.
pub(crate) fn home_of_selected(
    ue: &AmfUe,
    selected: &crate::slice_selection::Selection,
    subscription: &crate::slice_selection::Subscription,
    s: &SNssai,
) -> Option<SNssai> {
    let home = find(&selected.mapping, s).map(normal);
    home.or_else(|| {
        let named = of_roamer(ue).and_then(|held| find(&held.named, s));
        let home = normal(named.unwrap_or(s));
        let mut subscribed = subscription.slices.iter();
        subscribed
            .any(|x| normal(&x.s_nssai) == home)
            .then_some(home)
    })
}

/// The S-NSSAI that the subscription of `ue` has for `s`.
pub(crate) fn as_subscribed(ue: &AmfUe, s: &SNssai) -> SNssai {
    home_slice(ue, s).unwrap_or_else(|| s.clone())
}

/// The slices of `allowed` that are in `subscribed`, in the order of that one, and with the
/// S-NSSAI of this PLMN.
pub(crate) fn subscribed_of(
    ue: &AmfUe,
    allowed: &[SNssai],
    subscribed: &[Subscribed],
) -> Vec<Subscribed> {
    let of_one = |x: &Subscribed| -> Vec<Subscribed> {
        let mut here = allowed.to_vec();
        here.retain(|s| normal(&as_subscribed(ue, s)) == normal(&x.s_nssai));
        let named = here.into_iter().map(|s_nssai| Subscribed {
            s_nssai,
            ..x.clone()
        });
        named.collect()
    };
    subscribed.iter().flat_map(of_one).collect()
}

/// What is known of the slices that `ue` requests, to ask the NSSF. The UE names the ones that
/// it has from its configuration, so what it says goes first.
pub(crate) fn of_requested(ue: &AmfUe) -> Vec<MappedSlice> {
    let Some(held) = of_roamer(ue) else {
        return Vec::new();
    };
    let requested = ue.requested_nssai.iter().map(normal);
    let mapped = requested.filter_map(|s_nssai| {
        let home = find(&held.named, &s_nssai).or_else(|| find(&held.given, &s_nssai))?;
        Some(MappedSlice {
            home: home.clone(),
            s_nssai,
        })
    });
    mapped.collect()
}

/// [`of_requested`] for the slices whose home S-NSSAI is in `subscription`. Behind them each
/// subscribed one stands for itself.
pub(crate) fn subscribed_only(
    ue: &AmfUe,
    subscription: &crate::slice_selection::Subscription,
) -> Vec<MappedSlice> {
    let is_subscribed = |m: &MappedSlice| {
        let mut all = subscription.slices.iter();
        all.any(|x| normal(&x.s_nssai) == normal(&m.home))
    };
    let mut mapped = of_requested(ue);
    mapped.retain(is_subscribed);
    mapped.extend(subscription.slices.iter().map(|x| MappedSlice {
        s_nssai: x.s_nssai.clone(),
        home: x.s_nssai.clone(),
    }));
    mapped
}

/// Whether `ue` requests a slice that stands for another S-NSSAI at home: to compare it with
/// the subscription as it is says nothing.
pub(crate) fn requests_another(ue: &AmfUe) -> bool {
    let mut mapped = of_requested(ue).into_iter();
    mapped.any(|m| normal(&m.home) != m.s_nssai)
}

/// What the NSSF, or another AMF, gave for `ue`.
pub(crate) fn given(ue: &AmfUe) -> Vec<MappedSlice> {
    of_roamer(ue).map_or_else(Vec::new, |held| held.given.clone())
}

/// Put what the NSSF, or another AMF, says of the slices of `ue` on its record.
pub(crate) fn put(ue: &mut AmfUe, given: Vec<MappedSlice>) {
    in_serving_plmn(ue).given = given;
}

/// The Requested NSSAI of `ue` names these home S-NSSAIs. It replaces the ones that `ue` named
/// before.
pub(crate) fn request_names(ue: &mut AmfUe, mut named: Vec<MappedSlice>) {
    named.truncate(MAX_NAMED);
    in_serving_plmn(ue).named = named;
}

/// The request of a PDU session names this one.
pub(crate) fn session_names(ue: &mut AmfUe, one: MappedSlice) {
    let named = &mut in_serving_plmn(ue).named;
    named.retain(|m| normal(&m.s_nssai) != normal(&one.s_nssai));
    named.insert(0, one);
    named.truncate(MAX_NAMED);
}

/// The `nssaiMappingList` of an `MmContext` for the slices that `ue` is allowed (TS 29.518
/// §6.1.6.2.34).
pub(crate) fn for_another_amf(ue: &AmfUe) -> Vec<Value> {
    let one = |s: &SNssai| {
        let home = home_slice(ue, s)?;
        Some(serde_json::json!({
            "mappedSnssai": snssai_to_json(s),
            "hSnssai": snssai_to_json(&home),
        }))
    };
    ue.allowed_nssai.iter().filter_map(one).collect()
}

/// Take the `nssaiMappingList` of an `MmContext` over to `ue`, whose tracking area is known. An
/// entry that is malformed is left out.
pub(crate) fn take_over(ue: &mut AmfUe, mm_context: &Value) {
    let list = mm_context["nssaiMappingList"].as_array();
    let mut given: Vec<MappedSlice> = Vec::new();
    for entry in list.into_iter().flatten() {
        let s_nssai = snssai_from_json(&entry["mappedSnssai"]);
        let Some((s_nssai, home)) = s_nssai.zip(snssai_from_json(&entry["hSnssai"])) else {
            continue;
        };
        if find(&given, &s_nssai).is_none() {
            given.push(MappedSlice { s_nssai, home });
        }
    }
    if !given.is_empty() {
        put(ue, given);
    }
}

/// Whether `ue` is allowed a slice that is not in `subscribed`. For a UE of another PLMN only
/// one whose S-NSSAI at home is known says it.
pub(crate) fn has_unsubscribed(ue: &AmfUe, subscribed: &[SNssai]) -> bool {
    let home = crate::operator_barring::home_plmn(ue);
    let at_home = home.is_some_and(|home| home == ue.nr_tai.plmn_id);
    let is_gone = |s: &SNssai| match home_slice(ue, s) {
        Some(home) => !holds(subscribed, &home),
        None => at_home && !holds(subscribed, s),
    };
    ue.allowed_nssai.iter().any(is_gone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn s(sst: u8) -> SNssai {
        SNssai { sst, sd: None }
    }

    fn mapped(s_nssai: u8, home: u8) -> MappedSlice {
        MappedSlice {
            s_nssai: s(s_nssai),
            home: s(home),
        }
    }

    /// A UE of PLMN 999-70 in 001-01, subscribed to SST 1 and 2 and allowed SST 5 and 6.
    fn roamer() -> AmfUe {
        let mut ue = AmfUe::default();
        ue.home_plmn_id = PlmnId::new("999", "70");
        ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        ue.am_data = Some(json!({
            "nssai": { "defaultSingleNssais": [{ "sst": 1 }], "singleNssais": [{ "sst": 2 }] },
        }));
        ue.allowed_nssai = vec![s(5), s(6)];
        ue
    }

    /// What the NSSF says of a slice goes first. What the UE says counts for the others, when
    /// it is subscribed.
    #[test]
    fn the_home_slice_is_that_of_the_nssf_or_of_the_ue_4011() {
        let mut ue = roamer();
        request_names(&mut ue, vec![mapped(5, 2), mapped(6, 2), mapped(7, 9)]);
        put(&mut ue, vec![mapped(5, 1)]);
        let home = |ue: &AmfUe| [5, 6, 7, 8, 2].map(|sst| home_slice(ue, &s(sst)).map(|h| h.sst));
        // #4041: SST 2 is subscribed as it is.
        assert_eq!(home(&ue), [Some(1), Some(2), None, None, Some(2)]);
        assert_eq!(as_subscribed(&ue, &s(6)), s(2));
        assert_eq!(as_subscribed(&ue, &s(7)), s(7));
        let no_sd = SNssai {
            sst: 5,
            sd: Some(0xFF_FFFF),
        };
        assert_eq!(home_slice(&ue, &no_sd), Some(s(1)));

        // Not while the subscription is not known.
        let mut unknown = ue.clone();
        unknown.am_data = None;
        assert_eq!(home(&unknown), [Some(1), None, None, None, None]);
        // Not in another PLMN, nor at home.
        let mut moved = ue.clone();
        moved.nr_tai.plmn_id = PlmnId::new("001", "02");
        assert_eq!(home(&moved), [None; 5]);
        assert_eq!(given(&moved), []);
        put(&mut moved, vec![mapped(8, 2)]);
        assert_eq!(home(&moved), [None, None, None, Some(2), Some(2)]);
        let mut at_home = ue;
        at_home.home_plmn_id = at_home.nr_tai.plmn_id.clone();
        assert_eq!(home(&at_home), [None; 5]);
        assert_eq!(for_another_amf(&at_home), [Value::Null; 0]);
    }

    /// The question to the NSSF has what the UE says first, also of a slice that is not
    /// subscribed: the NSSF decides that.
    #[test]
    fn the_question_is_about_the_requested_slices_4011() {
        let mut ue = roamer();
        ue.requested_nssai = vec![s(5), s(6), s(7), s(8)];
        put(&mut ue, vec![mapped(5, 1), mapped(6, 1), mapped(9, 1)]);
        assert_eq!(of_requested(&ue), [mapped(5, 1), mapped(6, 1)]);
        request_names(&mut ue, vec![mapped(6, 2), mapped(7, 9)]);
        let wanted = [mapped(5, 1), mapped(6, 2), mapped(7, 9)];
        assert_eq!(of_requested(&ue), wanted);
        assert!(requests_another(&ue));
        ue.requested_nssai = vec![s(1), s(8)];
        request_names(&mut ue, vec![mapped(1, 1)]);
        assert!(!requests_another(&ue), "the same one, and an unknown one");
        request_names(&mut ue, vec![mapped(1, 2)]);
        assert!(requests_another(&ue));
        ue.home_plmn_id = ue.nr_tai.plmn_id.clone();
        assert!(!requests_another(&ue) && of_requested(&ue).is_empty());
    }

    /// A session request adds to what the UE has said, and replaces it for its slice. It is
    /// bounded.
    #[test]
    fn what_the_ue_says_is_bounded_4011() {
        let mut ue = roamer();
        request_names(&mut ue, (0..40).map(|sst| mapped(sst, 1)).collect());
        assert_eq!(ue.slice_mapping.named.len(), MAX_NAMED);
        for sst in 100..140 {
            session_names(&mut ue, mapped(sst, 2));
        }
        assert_eq!(ue.slice_mapping.named.len(), MAX_NAMED);
        assert_eq!(home_slice(&ue, &s(139)), Some(s(2)));
        session_names(&mut ue, mapped(139, 1));
        assert_eq!(home_slice(&ue, &s(139)), Some(s(1)));
        assert_eq!(ue.slice_mapping.named.len(), MAX_NAMED);
    }

    /// The list of the `MmContext` arrives as it was sent, for the allowed slices. An entry
    /// that is malformed is left out, and a context without one changes nothing.
    #[test]
    fn the_mapping_goes_to_another_amf_4011() {
        let mut ue = roamer();
        let with_sd = MappedSlice {
            s_nssai: s(6),
            home: SNssai {
                sst: 2,
                sd: Some(0xA),
            },
        };
        put(&mut ue, vec![mapped(5, 1), with_sd.clone(), mapped(7, 1)]);
        let list = for_another_amf(&ue);
        let wanted = json!([
            { "mappedSnssai": { "sst": 5 }, "hSnssai": { "sst": 1 } },
            { "mappedSnssai": { "sst": 6 }, "hSnssai": { "sst": 2, "sd": "00000a" } },
        ]);
        assert_eq!(json!(list), wanted);

        let mut read = roamer();
        let mut context = json!({ "nssaiMappingList": list });
        take_over(&mut read, &context);
        assert_eq!(given(&read), [mapped(5, 1), with_sd.clone()]);
        for other in [json!({}), json!({ "nssaiMappingList": 7 })] {
            take_over(&mut read, &other);
            assert_eq!(given(&read).len(), 2);
        }
        context["nssaiMappingList"] = json!([
            7,
            { "mappedSnssai": { "sst": 6 } },
            { "mappedSnssai": { "sst": 6 }, "hSnssai": { "sst": 300 } },
            { "mappedSnssai": { "sst": 6, "sd": "x" }, "hSnssai": { "sst": 1 } },
            { "mappedSnssai": { "sst": 6 }, "hSnssai": { "sst": 1 } },
            { "mappedSnssai": { "sst": 6 }, "hSnssai": { "sst": 2 } },
        ]);
        take_over(&mut read, &context);
        assert_eq!(given(&read), [mapped(6, 1)]);
    }

    /// The subscribed slices as they are named here, the default one marked.
    #[test]
    fn the_subscription_in_the_words_of_this_plmn_4011() {
        let mut ue = roamer();
        let subscribed = |ue: &AmfUe| {
            let nssai = &ue.am_data.as_ref().expect("data")["nssai"];
            let subscribed = crate::slice_selection::subscribed_from_json(nssai);
            let here = subscribed_of(ue, &ue.allowed_nssai, &subscribed);
            let here = here.iter().map(|x| (x.s_nssai.sst, x.default));
            here.collect::<Vec<_>>()
        };
        assert_eq!(subscribed(&ue), []);
        put(&mut ue, vec![mapped(5, 2), mapped(6, 1)]);
        assert_eq!(subscribed(&ue), [(6, true), (5, false)]);
        assert!(!has_unsubscribed(&ue, &[s(1), s(2)]));
        assert!(has_unsubscribed(&ue, &[s(1)]));
        // Nothing is known of SST 7.
        ue.allowed_nssai = vec![s(6), s(7)];
        assert!(!has_unsubscribed(&ue, &[s(1)]));
        ue.home_plmn_id = ue.nr_tai.plmn_id.clone();
        ue.allowed_nssai = vec![s(1)];
        assert_eq!(subscribed(&ue), [(1, true)]);
        assert!(!has_unsubscribed(&ue, &[s(1)]));
        assert!(has_unsubscribed(&ue, &[s(2)]));
    }
}
