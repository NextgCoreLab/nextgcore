//! The operator determined barring of packet services (TS 23.015), which the UDM has as
//! `odbPacketServices` (TS 29.503 §6.1.6.2.4, TS 29.571 §5.7.3.2).

use crate::context::{AmfUe, PlmnId};
use crate::gmm_build::GmmCause;
use serde_json::Value;

/// The member of the Access and Mobility Subscription data.
pub(crate) const MEMBER: &str = "odbPacketServices";

/// What a bar is for a UE where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bar {
    /// All packet services: it may not be registered.
    Registration,
    /// The access points of the visited network that it is in: it may have no PDU session, as
    /// this AMF has none routed to the home network.
    Sessions,
}

/// Whether `ue` is in another PLMN than its own.
pub(crate) fn is_roaming(ue: &AmfUe) -> bool {
    home_plmn(ue).is_some_and(|home| home != ue.nr_tai.plmn_id)
}

/// The PLMN of `ue`: the one of its SUCI, else of its SUPI, for a UE that came from another
/// AMF and gave this one no SUCI. `None` when it is not known.
pub(crate) fn home_plmn(ue: &AmfUe) -> Option<PlmnId> {
    if ue.home_plmn_id != PlmnId::default() {
        return Some(ue.home_plmn_id.clone());
    }
    let serving = &ue.nr_tai.plmn_id;
    let imsi = ue.supi.as_deref()?.strip_prefix("imsi-")?;
    let is_known = *serving != PlmnId::default() && imsi.bytes().all(|b| b.is_ascii_digit());
    if !is_known || imsi.len() < 6 {
        return None;
    }
    if imsi.starts_with(&format!("{}{}", serving.mcc(), serving.mnc())) {
        return Some(serving.clone());
    }
    let (mcc, rest) = imsi.split_at(3);
    Some(PlmnId::new(mcc, &rest[..mnc_digits(mcc)]))
}

/// How many digits the MNCs of `mcc` have (ITU-T E.212 assignments). An IMSI does not say it.
fn mnc_digits(mcc: &str) -> usize {
    match mcc {
        "302" | "310" | "311" | "312" | "313" | "314" | "315" | "316" | "334" | "338" | "342"
        | "344" | "346" | "348" | "352" | "354" | "356" | "358" | "360" | "365" | "366" | "376"
        | "708" | "722" | "732" | "750" => 3,
        _ => 2,
    }
}

impl Bar {
    /// The bar for `ue` in `am_data`, its Access and Mobility Subscription data.
    pub(crate) fn of(ue: &AmfUe, am_data: Option<&Value>) -> Option<Self> {
        match &am_data?[MEMBER] {
            Value::Null => None,
            Value::String(bar) if bar == "ALL_PACKET_SERVICES" => Some(Self::Registration),
            Value::String(bar) if bar == "ROAMER_ACCESS_VPLMN_AP" => {
                is_roaming(ue).then_some(Self::Sessions)
            }
            Value::String(bar) if bar == "ROAMER_ACCESS_HPLMN_AP" => None,
            _ => {
                log::warn!("UE {}: unknown value of {MEMBER}: not applied", ue.id);
                None
            }
        }
    }
}

/// The 5GMM cause for a barred UE. TS 24.501 names barring under #11 alone, which a UE does
/// not expect from its home PLMN; there it is #15, as TS 29.272 Annex A has it for the EPS.
pub(crate) fn cause(ue: &AmfUe) -> GmmCause {
    if is_roaming(ue) {
        GmmCause::PlmnNotAllowed
    } else {
        GmmCause::NoSuitableCellsInTrackingArea
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_bar_is_read_for_where_the_ue_is_2973() {
        let home = PlmnId::new("001", "01");
        let mut at_home = AmfUe::default();
        at_home.home_plmn_id = home.clone();
        at_home.nr_tai.plmn_id = home;
        let mut roaming = at_home.clone();
        roaming.nr_tai.plmn_id = PlmnId::new("999", "70");
        for (value, in_home, abroad) in [
            (
                json!("ALL_PACKET_SERVICES"),
                Some(Bar::Registration),
                Some(Bar::Registration),
            ),
            (json!("ROAMER_ACCESS_VPLMN_AP"), None, Some(Bar::Sessions)),
            (json!("ROAMER_ACCESS_HPLMN_AP"), None, None),
            (json!("SOME_LATER_VALUE"), None, None),
            (json!(1), None, None),
            (json!(null), None, None),
        ] {
            let data = json!({ MEMBER: value });
            assert_eq!(Bar::of(&at_home, Some(&data)), in_home, "{data}");
            assert_eq!(Bar::of(&roaming, Some(&data)), abroad, "{data}");
        }
        assert_eq!(Bar::of(&at_home, None), None);
        assert_eq!(cause(&at_home) as u8, 15);
        assert_eq!(cause(&roaming) as u8, 11);
        // One whose home network is not known is not taken for a roamer.
        roaming.home_plmn_id = PlmnId::default();
        assert_eq!(cause(&roaming) as u8, 15);
    }

    /// #4003: a UE that came from another AMF gave no SUCI here. Its SUPI says where it is
    /// from.
    #[test]
    fn the_home_plmn_is_that_of_the_suci_or_of_the_supi_4003() {
        let (none, here) = (PlmnId::default(), PlmnId::new("001", "01"));
        let other = PlmnId::new("999", "70");
        for (suci, supi, serving, home) in [
            (&none, "imsi-001010000000001", &here, Some(here.clone())),
            (&none, "imsi-999700000000001", &here, Some(other.clone())),
            (&other, "imsi-001010000000001", &here, Some(other.clone())),
            // Three digits, by the country and by the serving PLMN.
            (
                &none,
                "imsi-310260000000001",
                &here,
                Some(PlmnId::new("310", "260")),
            ),
            (
                &none,
                "imsi-999700000000001",
                &PlmnId::new("999", "700"),
                Some(PlmnId::new("999", "700")),
            ),
            // Not known.
            (&none, "imsi-999700000000001", &none, None),
            (&none, "nai-user@example.com", &here, None),
            (&none, "imsi-99970", &here, None),
            (&none, "imsi-99970x000000001", &here, None),
        ] {
            let mut ue = AmfUe::default();
            ue.home_plmn_id = suci.clone();
            ue.supi = Some(supi.to_string());
            ue.nr_tai.plmn_id = serving.clone();
            assert_eq!(home_plmn(&ue), home, "{supi}");
            let roams = home.is_some_and(|home| home != *serving);
            assert_eq!(is_roaming(&ue), roams, "{supi}");
        }
    }
}
