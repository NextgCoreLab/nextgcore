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
    ue.home_plmn_id != PlmnId::default() && ue.home_plmn_id != ue.nr_tai.plmn_id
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
}
