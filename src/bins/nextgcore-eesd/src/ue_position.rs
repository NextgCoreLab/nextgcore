//! Where a UE is, compared with a service area: for the choice of an EES by the ECS role,
//! and of an EAS or a T-EAS by the EES (TS 24.558 §5.3.2.2.2 d), #3044).

use serde_json::{json, Value};

use crate::types::{LocationArea5G, ServiceArea};

/// Where a UE is, as far as a request or the network says. The default says nothing.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct UePosition {
    plmns: Vec<Value>,
    tais: Vec<Value>,
    ncgis: Vec<Value>,
    ecgis: Vec<Value>,
}

impl UePosition {
    /// A TS 29.122 `LocationInfo`: its `userLocation`, or `trackingAreaId`, `cellId` and
    /// `plmnId`.
    pub fn of_location_info(info: &Value) -> Self {
        let mut ue = Self::default();
        for access in ["nrLocation", "eutraLocation"] {
            let Some(at) = info.get("userLocation").and_then(|l| l.get(access)) else {
                continue;
            };
            ue.plmns.extend(at.pointer("/tai/plmnId").cloned());
            ue.tais.extend(at.get("tai").cloned());
            ue.ncgis.extend(at.get("ncgi").cloned());
            ue.ecgis.extend(at.get("ecgi").cloned());
        }
        ue.add_identities(info);
        ue
    }

    /// The members that are strings: MCC, MNC, and the TAC or the cell identity (TS 23.003
    /// §19.6, §28.6). Only `plmnId` tells how long the MNC is.
    fn add_identities(&mut self, info: &Value) {
        let text = |name: &str| info.get(name).and_then(Value::as_str);
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        let Some(plmn) = text("plmnId").filter(|p| matches!(p.len(), 5 | 6) && digits(p)) else {
            return;
        };
        let id = json!({"mcc": plmn[..3], "mnc": plmn[3..]});
        let in_plmn = |name: &str| text(name)?.strip_prefix(plmn);
        if let Some(tac) = in_plmn("trackingAreaId") {
            self.tais.push(json!({"plmnId": id, "tac": tac}));
        }
        if let Some(cell) = in_plmn("cellId") {
            // 36 bits in NR, 28 in E-UTRA (TS 29.571 §5.4.2).
            match cell.len() {
                9 => self.ncgis.push(json!({"plmnId": id, "nrCellId": cell})),
                7 => self.ecgis.push(json!({"plmnId": id, "eutraCellId": cell})),
                _ => {}
            }
        }
        self.plmns.push(id);
    }

    /// A `LocationArea5G`: the UE is somewhere in it.
    pub fn of_area(area: LocationArea5G) -> Self {
        let area = area.nw_area_info.unwrap_or_default();
        let tais = area.tais.unwrap_or_default();
        Self {
            plmns: tais
                .iter()
                .filter_map(|t| t.get("plmnId").cloned())
                .collect(),
            tais,
            ncgis: area.ncgis.unwrap_or_default(),
            ecgis: area.ecgis.unwrap_or_default(),
        }
    }

    /// An `ExpectedLocationArea` (TS 24.558 §6.5.5.2.6).
    pub fn of_expected(expected: &Value) -> Self {
        if let Some(info) = expected.get("locInfo") {
            return Self::of_location_info(info);
        }
        let area = expected.get("svcArea").cloned();
        area.and_then(|a| serde_json::from_value(a).ok())
            .map(Self::of_area)
            .unwrap_or_default()
    }

    /// The UE is also in the network `plmn`.
    pub fn add_plmns(&mut self, plmns: impl IntoIterator<Item = Value>) {
        self.plmns.extend(plmns);
    }

    /// Whether it says nothing that a service area can be compared with.
    pub fn is_unknown(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the UE is outside the service area, whose EES or EAS then shall not serve it
    /// (TS 29.558 §9.1.5.2.3). An area and a position that cannot be compared, such as a
    /// geographical one, exclude nothing.
    pub fn is_outside(&self, area: Option<&ServiceArea>) -> bool {
        self.is_in(area) == Some(false)
    }

    /// Whether the UE is in the service area. `None` without one, or if it cannot be told.
    pub fn is_in(&self, area: Option<&ServiceArea>) -> Option<bool> {
        let area = area?;
        let top = area.top_serv_ar.as_ref()?;
        let mut comparable = area.geo_serv_ar.is_none();
        let mut compared = false;
        for (served, ue) in [
            (&top.plmn_ids, &self.plmns),
            (&top.tais, &self.tais),
            (&top.ncgis, &self.ncgis),
            (&top.ecgis, &self.ecgis),
        ] {
            let Some(served) = served else { continue };
            if ue.iter().any(|at| served.iter().any(|s| same_id(s, at))) {
                return Some(true);
            }
            comparable &= !ue.is_empty();
            compared = true;
        }
        (comparable && compared).then_some(false)
    }
}

/// The same identity: hexadecimal digits have no case.
fn same_id(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(a), Value::String(b)) => a.eq_ignore_ascii_case(b),
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(name, a)| b.get(name).is_some_and(|b| same_id(a, b)))
        }
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(area: Value) -> ServiceArea {
        serde_json::from_value(area).unwrap()
    }

    fn plmn() -> Value {
        json!({"mcc": "999", "mnc": "70"})
    }

    /// The two forms of a `LocationInfo` say the same, and what is no identity says nothing.
    #[test]
    fn a_location_info_is_read_in_both_forms_3044() {
        let nr = json!({"nrLocation": {
            "tai": {"plmnId": plmn(), "tac": "00000a"},
            "ncgi": {"plmnId": plmn(), "nrCellId": "00000001b"},
        }});
        let nr = UePosition::of_location_info(&json!({"userLocation": nr}));
        let strings = json!({
            "plmnId": "99970", "trackingAreaId": "9997000000a", "cellId": "9997000000001b",
        });
        assert_eq!(nr, UePosition::of_location_info(&strings));
        let eutra = json!({"plmnId": "99970", "cellId": "999700000001"});
        let eutra = UePosition::of_location_info(&eutra);
        let ecgi = json!({"plmnId": plmn(), "eutraCellId": "0000001"});
        assert_eq!(eutra.ecgis, [ecgi]);
        for unknown in [
            json!({}),
            json!({"trackingAreaId": "9997000000a", "cellId": "9997000000001b"}),
            json!({"plmnId": "9997x", "trackingAreaId": "9997x00000a"}),
            json!({"plmnId": "\u{e9}\u{e9}9", "trackingAreaId": "1"}),
        ] {
            assert!(UePosition::of_location_info(&unknown).is_unknown());
        }
    }

    #[test]
    fn a_ue_is_in_an_area_or_outside_or_it_cannot_be_told_3044() {
        let tai = |tac: &str| json!({"plmnId": plmn(), "tac": tac});
        let cell = |id: &str| json!({"plmnId": plmn(), "nrCellId": id});
        let in_ta = json!({"plmnId": "99970", "trackingAreaId": "9997000000a"});
        let in_ta = UePosition::of_location_info(&in_ta);
        for (topological, geographical, inside) in [
            (
                json!({"tais": [tai("00000b"), tai("00000A")]}),
                None,
                Some(true),
            ),
            (json!({"tais": [tai("00000b")]}), None, Some(false)),
            (json!({"plmnIds": [plmn()]}), None, Some(true)),
            (
                json!({"plmnIds": [{"mcc": "999", "mnc": "71"}]}),
                None,
                Some(false),
            ),
            // The cell of the UE is not known.
            (json!({"ncgis": [cell("00000001b")]}), None, None),
            (
                json!({"tais": [tai("00000b")], "ncgis": [cell("00000001b")]}),
                None,
                None,
            ),
            // An area on a map may have it.
            (
                json!({"tais": [tai("00000b")]}),
                Some(json!({"geoArs": [{}]})),
                None,
            ),
            (json!({}), None, None),
        ] {
            let mut both = json!({"topServAr": topological});
            if let Some(geographical) = geographical {
                both["geoServAr"] = geographical;
            }
            assert_eq!(in_ta.is_in(Some(&area(both.clone()))), inside, "{both}");
            let nowhere = UePosition::default();
            assert_eq!(nowhere.is_in(Some(&area(both.clone()))), None, "{both}");
        }
        assert_eq!(in_ta.is_in(None), None);
    }
}
