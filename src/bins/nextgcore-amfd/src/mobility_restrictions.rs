//! The mobility restrictions of a UE, from its Access and Mobility Subscription data
//! (TS 23.501 §5.3.4.1.1, TS 29.503 §6.1.6.2.4).

use serde_json::Value;

use crate::context::{AmfUe, RatType, Tai5gs};
use crate::gmm_build::{registration_type, GmmCause};

/// The most TAIs the UE keeps of a Service area list (TS 24.501 §9.11.3.49).
const MAX_LISTED: usize = 16;

/// The service area restriction: the tracking areas in which the UE may use services, or may
/// not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceArea {
    /// The areas are the allowed ones, else the non-allowed ones.
    pub allowed: bool,
    pub tacs: Vec<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restrictions {
    /// The forbidden areas in the 5GS.
    pub forbidden_tacs: Vec<u32>,
    pub service_area: Option<ServiceArea>,
    /// The most tracking areas that a limited allowed area may have, of which the AMF assigns
    /// the ones that are not in `service_area` ([`Self::assign`]).
    most_allowed: Option<usize>,
    /// The restricted RATs, as primary RAT where the subscription tells that apart.
    pub rats: Vec<String>,
    /// The ones restricted as secondary RAT, where the subscription tells the two apart.
    pub secondary_rats: Option<Vec<String>>,
    /// Access to the EPC is restricted. The value for the 5GC is deprecated and discarded
    /// (TS 29.503 Table 6.1.6.2.4-1).
    pub epc: bool,
    /// The members with a value that the AMF cannot read, and so leaves out: an area
    /// given by an operator's area code or with a malformed TAC, an unknown type or RAT.
    pub unreadable: Vec<&'static str>,
}

const FORBIDDEN_AREAS: &str = "forbiddenAreas";
const SERVICE_AREA: &str = "serviceAreaRestriction";
const PRIMARY_RATS: &str = "primaryRatRestrictions";
const SECONDARY_RATS: &str = "secondaryRatRestrictions";
const RATS: &str = "ratRestrictions";
const CORE_NETWORKS: &str = "coreNetworkTypeRestrictions";

/// The members of the Access and Mobility Subscription data that restrict the mobility.
pub(crate) const MEMBERS: [&str; 6] = [
    FORBIDDEN_AREAS,
    SERVICE_AREA,
    PRIMARY_RATS,
    SECONDARY_RATS,
    RATS,
    CORE_NETWORKS,
];

/// The most tracking areas of a `ServiceAreaRestriction` (TS 29.571 Table 5.4.4.18-1), by
/// whether its areas are the allowed ones. Without areas either is used.
const LIMITS: [(&str, bool); 2] = [
    ("maxNumOfTAs", true),
    ("maxNumOfTAsForNotAllowedAreas", false),
];

/// The values of `RatType` (TS 29.571 §5.4.3.2). Those that are not for the UE's access are
/// read too: they restrict another one.
const RAT_TYPES: [&str; 34] = [
    "NR",
    "EUTRA",
    "WLAN",
    "VIRTUAL",
    "NBIOT",
    "WIRELINE",
    "WIRELINE_CABLE",
    "WIRELINE_BBF",
    "LTE-M",
    "NR_U",
    "EUTRA_U",
    "TRUSTED_N3GA",
    "TRUSTED_WLAN",
    "UTRA",
    "GERA",
    "NR_LEO",
    "NR_MEO",
    "NR_GEO",
    "NR_OTHER_SAT",
    "NR_REDCAP",
    "WB_E_UTRAN_LEO",
    "WB_E_UTRAN_MEO",
    "WB_E_UTRAN_GEO",
    "WB_E_UTRAN_OTHERSAT",
    "NB_IOT_LEO",
    "NB_IOT_MEO",
    "NB_IOT_GEO",
    "NB_IOT_OTHERSAT",
    "LTE_M_LEO",
    "LTE_M_MEO",
    "LTE_M_GEO",
    "LTE_M_OTHERSAT",
    "NR_EREDCAP",
    "HSPA_EVOLUTION",
];

fn strings(list: &Value) -> impl Iterator<Item = &str> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn plmn_octets(tai: &Tai5gs) -> [u8; 3] {
    let p = &tai.plmn_id;
    [
        (p.mcc2 << 4) | p.mcc1,
        (p.mnc3 << 4) | p.mcc3,
        (p.mnc2 << 4) | p.mnc1,
    ]
}

/// Whether `list` is absent, or an array of `values` only.
fn all_are(list: &Value, values: &[&str]) -> bool {
    let is_one = |v: &Value| v.as_str().is_some_and(|v| values.contains(&v));
    list.is_null() || list.as_array().is_some_and(|l| l.iter().all(is_one))
}

/// A `Tac` (TS 29.571 §5.4.2): 4 or 6 hexadecimal digits.
fn tac(text: &str) -> Option<u32> {
    let valid = matches!(text.len(), 4 | 6) && text.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| u32::from_str_radix(text, 16).ok()).flatten()
}

impl Restrictions {
    /// The restrictions in `am_data`; none without it.
    pub fn of(am_data: Option<&Value>) -> Self {
        let mut found = Self::default();
        let Some(data) = am_data else {
            return found;
        };
        found.forbidden_tacs = found.tacs(FORBIDDEN_AREAS, &data[FORBIDDEN_AREAS]);
        found.take_service_area(&data[SERVICE_AREA]);
        // TS 29.503 Table 6.1.6.2.4-1, NOTE 2: the one for the primary RAT comes first.
        let (name, rats) = match &data[PRIMARY_RATS] {
            Value::Null => (RATS, &data[RATS]),
            primary => (PRIMARY_RATS, primary),
        };
        found.note(name, all_are(rats, &RAT_TYPES));
        found.rats = strings(rats).map(str::to_string).collect();
        let secondary = &data[SECONDARY_RATS];
        found.note(SECONDARY_RATS, all_are(secondary, &RAT_TYPES));
        found.secondary_rats = (!data[PRIMARY_RATS].is_null() || !secondary.is_null())
            .then(|| strings(secondary).map(str::to_string).collect());
        let types = &data[CORE_NETWORKS];
        found.note(CORE_NETWORKS, all_are(types, &["5GC", "EPC"]));
        found.epc = strings(types).any(|t| t == "EPC");
        found
    }

    /// The restrictions of `ue` in use: the service area that the PCF decided on takes the
    /// place of the subscribed one (TS 23.501 §5.3.4.1.2). The tracking area that `ue` is in
    /// is one of a limited allowed area as soon as the limit lets it be.
    pub fn in_use(ue: &AmfUe) -> Self {
        let mut found = Self::chosen(ue);
        found.assign(ue);
        found
    }

    /// [`Self::in_use`], before the AMF assigns tracking areas.
    fn chosen(ue: &AmfUe) -> Self {
        let mut found = Self::of(ue.am_data.as_ref());
        if let Some(area) = crate::am_policy::service_area(ue) {
            found.unreadable.retain(|member| *member != SERVICE_AREA);
            found.take_service_area(area);
        }
        found
    }

    /// Take a `ServiceAreaRestriction` (TS 29.571 §5.4.4.18).
    fn take_service_area(&mut self, area: &Value) {
        let allowed = match area["restrictionType"].as_str() {
            Some("ALLOWED_AREAS") => Some(true),
            Some("NOT_ALLOWED_AREAS") => Some(false),
            _ => None,
        };
        // The type is there if and only if the areas are (TS 29.571 Table 5.4.4.18-1).
        let has_neither = area["restrictionType"].is_null() && area["areas"].is_null();
        let is_readable = match allowed {
            Some(_) => area["areas"].is_array(),
            None => has_neither && (area.is_null() || area.is_object()),
        };
        self.note(SERVICE_AREA, is_readable);
        self.most_allowed = None;
        for (member, for_allowed) in LIMITS {
            if area[member].is_null() {
                continue;
            }
            let limit = area[member]
                .as_u64()
                .filter(|_| allowed.is_none_or(|allowed| allowed == for_allowed));
            self.note(SERVICE_AREA, limit.is_some());
            let limit = limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
            self.most_allowed = self.most_allowed.into_iter().chain(limit).min();
        }
        self.service_area = allowed.map(|allowed| ServiceArea {
            allowed,
            tacs: self.tacs(SERVICE_AREA, &area["areas"]),
        });
    }

    /// Make the service area with a limit the allowed area that it is for `ue` now: the areas
    /// given, if the limit allows them all, and the ones assigned (TS 29.507 §4.2.2.3.1). The
    /// assigned ones are those that the UE visited, for as long as the limit is not reached
    /// (TS 23.501 §5.3.4.1.2). They are returned, `None` without a limit.
    fn assign(&mut self, ue: &AmfUe) -> Option<Vec<u32>> {
        let limit = self.most_allowed.take()?;
        let given = self.service_area.take().map(|mut area| {
            area.tacs.sort_unstable();
            area.tacs.dedup();
            area
        });
        let (mut tacs, only_given) = match &given {
            Some(area) if area.allowed && area.tacs.len() <= limit => (area.tacs.clone(), false),
            Some(area) => (Vec::new(), area.allowed),
            None => (Vec::new(), false),
        };
        let first = tacs.len();
        for tac in ue.assigned_tacs.iter().chain([&ue.nr_tai.tac]) {
            let is_given = given.as_ref().is_some_and(|area| area.tacs.contains(tac));
            if tacs.len() < limit && !tacs.contains(tac) && is_given == only_given {
                tacs.push(*tac);
            }
        }
        let assigned = tacs[first..].to_vec();
        let allowed = true;
        self.service_area = Some(ServiceArea { allowed, tacs });
        Some(assigned)
    }

    /// Keep the name of a member with a value that is not readable, once.
    fn note(&mut self, member: &'static str, is_readable: bool) {
        if !is_readable && !self.unreadable.contains(&member) {
            self.unreadable.push(member);
        }
    }

    fn tacs(&mut self, member: &'static str, areas: &Value) -> Vec<u32> {
        self.note(member, areas.is_null() || areas.is_array());
        let mut known = Vec::new();
        for area in areas.as_array().into_iter().flatten() {
            let before = known.len();
            known.extend(strings(&area["tacs"]).filter_map(tac));
            let named = area["tacs"].as_array().map_or(0, Vec::len);
            self.note(member, named != 0 && known.len() - before == named);
        }
        known
    }

    fn restricts(&self, rat: &str) -> bool {
        self.rats.iter().any(|r| r == rat)
    }

    /// Why the UE may not be registered in tracking area `tac` over `rat`.
    ///
    /// #15 has the UE look for another tracking area, where another RAT can be. With no RAT
    /// of the 5GS left there is none, and #27 has it leave the 5GS (TS 24.501 §5.5.1.2.5).
    pub fn refusal(&self, tac: u32, rat: RatType, redcap: bool) -> Option<GmmCause> {
        let (nr, eutra) = (self.restricts("NR"), self.restricts("EUTRA"));
        let restricted = match rat {
            RatType::Nr => nr || (redcap && self.restricts("NR_REDCAP")),
            RatType::Eutra => eutra,
            // The areas are those of the 3GPP access.
            RatType::Wlan | RatType::Virtual => return None,
        };
        if restricted && nr && eutra {
            return Some(GmmCause::N1ModeNotAllowed);
        }
        (restricted || self.forbidden_tacs.contains(&tac))
            .then_some(GmmCause::NoSuitableCellsInTrackingArea)
    }

    /// Whether the UE may not move to the EPS: "restriction for Core Network Type (EPC) and
    /// RAT restriction for E-UTRA" (TS 23.501 §5.17.2.2.1). The forbidden areas are those of the
    /// 5GS, and say nothing about the EPS.
    pub fn refuses_eps(&self) -> bool {
        self.epc || self.restricts("EUTRA")
    }

    /// Whether tracking area `tac` is in a non-allowed area, or not in an allowed one.
    pub fn service_is_restricted(&self, tac: u32) -> bool {
        let area = self.service_area.as_ref();
        area.is_some_and(|area| area.tacs.contains(&tac) != area.allowed)
    }

    /// The service area as a UE in `tai` and its NG-RAN node are told it, `None` when all
    /// areas are allowed. Both keep `MAX_LISTED` tracking areas. The registration area is
    /// `tai` alone, so both get a new list in the next one: `tai` is always among the listed.
    pub fn listed_service_area(&self, tai: &Tai5gs) -> Option<ServiceArea> {
        let area = self.service_area.as_ref()?;
        let mut tacs = area.tacs.clone();
        let mut allowed = area.allowed;
        if tacs.is_empty() {
            if !allowed {
                return None;
            }
            // Allowed nowhere has no coding of its own.
            allowed = false;
            tacs.push(tai.tac);
        }
        tacs.sort_by_key(|tac| (*tac != tai.tac, *tac));
        tacs.dedup();
        tacs.truncate(MAX_LISTED);
        Some(ServiceArea { allowed, tacs })
    }

    /// The value of the Service area list IE for a UE in `tai` (TS 24.501 §9.11.3.49).
    pub fn service_area_list(&self, tai: &Tai5gs) -> Option<Vec<u8>> {
        let ServiceArea { allowed, tacs } = self.listed_service_area(tai)?;
        let mut value = vec![(u8::from(!allowed) << 7) | (tacs.len() as u8 - 1)];
        value.extend(plmn_octets(tai));
        for tac in tacs {
            value.extend_from_slice(&tac.to_be_bytes()[1..]);
        }
        Some(value)
    }
}

/// Whether the AMF can enforce all of a `ServiceAreaRestriction`: it knows the tracking areas
/// and their number.
pub(crate) fn service_area_is_enforceable(area: &Value) -> bool {
    let mut found = Restrictions::default();
    found.take_service_area(area);
    area.is_object() && found.unreadable.is_empty()
}

/// `ue` is a registered UE that was where it is now: keep its tracking area as one of its
/// limited allowed area, if that has room.
pub(crate) fn note_visit(ue: &mut AmfUe) {
    if is_for_emergency(ue) {
        return;
    }
    if let Some(assigned) = Restrictions::chosen(ue).assign(ue) {
        ue.assigned_tacs = assigned;
    }
}

/// Why `ue`, which is registered over `rat`, may not be where it is any more
/// ([`Restrictions::refusal`]).
pub(crate) fn refusal(ue: &AmfUe, rat: RatType) -> Option<GmmCause> {
    Restrictions::of(ue.am_data.as_ref()).refusal(ue.nr_tai.tac, rat, ue.redcap_indication)
}

/// Whether the UE is registered, or registers, for emergency services: no restriction is for
/// it (TS 23.502 §4.12.2.3).
fn is_for_emergency(ue: &AmfUe) -> bool {
    ue.registration_type == registration_type::EMERGENCY || ue.unauthenticated_emergency
}

/// Whether `ue` is where it may not use services. A UE with a priority subscription is exempt
/// (TS 23.501 §5.3.4.1.1; TS 24.501 §5.4.5.2.5 a) 15) leaves that to the operator).
pub fn service_is_restricted(ue: &AmfUe) -> bool {
    !is_for_emergency(ue)
        && !ue.priority_subscription
        && Restrictions::in_use(ue).service_is_restricted(ue.nr_tai.tac)
}

/// The Service area list IE's value for `ue`.
pub fn service_area_list(ue: &AmfUe) -> Option<Vec<u8>> {
    if is_for_emergency(ue) {
        return None;
    }
    Restrictions::in_use(ue).service_area_list(&ue.nr_tai)
}

/// The Service area list IE's value for a UE whose restriction ended: "All TAIs belonging to
/// the PLMNs in the registration area are in the allowed area" (TS 24.501 §9.11.3.49).
pub fn all_areas_allowed(ue: &AmfUe) -> Vec<u8> {
    let mut value = vec![0x60];
    value.extend(plmn_octets(&ue.nr_tai));
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn of(data: Value) -> Restrictions {
        Restrictions::of(Some(&data))
    }

    fn tai(tac: u32) -> Tai5gs {
        Tai5gs {
            plmn_id: crate::context::PlmnId::new("001", "01"),
            tac,
        }
    }

    #[test]
    fn a_forbidden_area_is_refused_2805() {
        let r = of(
            json!({ "forbiddenAreas": [{ "tacs": ["000001", "0002"] }, { "tacs": ["00000a"] }] }),
        );
        let refusal = |tac| r.refusal(tac, RatType::Nr, false);
        for tac in [1, 2, 10] {
            assert_eq!(refusal(tac), Some(GmmCause::NoSuitableCellsInTrackingArea));
        }
        assert_eq!(refusal(3), None);
        assert_eq!(r.refusal(1, RatType::Wlan, false), None);
        assert!(r.unreadable.is_empty());
        // Areas without a tracking area are told apart, and are nowhere.
        for area in [
            json!({"areaCode": "x"}),
            json!({"tacs": ["1"]}),
            json!({"tacs": ["zzzz"]}),
        ] {
            let r = of(json!({ "forbiddenAreas": [area.clone()] }));
            assert!(r.forbidden_tacs.is_empty(), "{area}");
            assert_eq!(r.unreadable, [FORBIDDEN_AREAS], "{area}");
        }
        for none in [json!({}), json!({"forbiddenAreas": []})] {
            assert_eq!(of(none), Restrictions::default());
        }
        assert_eq!(Restrictions::of(None), Restrictions::default());
    }

    #[test]
    fn a_restricted_rat_is_refused_2805() {
        const OTHER_CELL: Option<GmmCause> = Some(GmmCause::NoSuitableCellsInTrackingArea);
        const NO_5GS: Option<GmmCause> = Some(GmmCause::N1ModeNotAllowed);
        let (nr, eutra) = (RatType::Nr, RatType::Eutra);
        for (data, on_nr, on_redcap, on_eutra) in [
            (
                json!({"ratRestrictions": ["NR"]}),
                OTHER_CELL,
                OTHER_CELL,
                None,
            ),
            (
                json!({"ratRestrictions": ["EUTRA"]}),
                None,
                None,
                OTHER_CELL,
            ),
            (
                json!({"ratRestrictions": ["NR_REDCAP"]}),
                None,
                OTHER_CELL,
                None,
            ),
            (
                json!({"ratRestrictions": ["NR", "EUTRA"]}),
                NO_5GS,
                NO_5GS,
                NO_5GS,
            ),
            (
                json!({"ratRestrictions": ["WLAN", "UTRA", 7]}),
                None,
                None,
                None,
            ),
            (
                json!({"ratRestrictions": ["NR"], "primaryRatRestrictions": ["EUTRA"]}),
                None,
                None,
                OTHER_CELL,
            ),
            (
                json!({"ratRestrictions": ["NR"], "secondaryRatRestrictions": ["EUTRA"]}),
                OTHER_CELL,
                OTHER_CELL,
                None,
            ),
        ] {
            let r = of(data.clone());
            let all = (
                r.refusal(1, nr, false),
                r.refusal(1, nr, true),
                r.refusal(1, eutra, false),
            );
            assert_eq!(all, (on_nr, on_redcap, on_eutra), "{data}");
        }
    }

    /// What the AMF cannot read is told by its member, and nothing else is.
    #[test]
    fn an_unreadable_value_is_told_2805() {
        let service = |area: Value| json!({ "serviceAreaRestriction": area });
        for (data, unreadable) in [
            (json!({ "forbiddenAreas": 1 }), &[FORBIDDEN_AREAS][..]),
            (
                json!({ "forbiddenAreas": [{ "tacs": ["000001", "1"] }, {}] }),
                &[FORBIDDEN_AREAS],
            ),
            (service(json!(1)), &[SERVICE_AREA]),
            (
                service(json!({ "restrictionType": "X", "areas": [] })),
                &[SERVICE_AREA],
            ),
            (service(json!({ "areas": [] })), &[SERVICE_AREA]),
            (
                service(json!({ "restrictionType": "ALLOWED_AREAS" })),
                &[SERVICE_AREA],
            ),
            (
                service(json!({ "restrictionType": "ALLOWED_AREAS", "areas": [{}] })),
                &[SERVICE_AREA],
            ),
            (json!({ "ratRestrictions": "NR" }), &[RATS]),
            (json!({ "ratRestrictions": ["NR", 7] }), &[RATS]),
            (
                json!({ "primaryRatRestrictions": ["X"], "ratRestrictions": 1 }),
                &[PRIMARY_RATS],
            ),
            (
                json!({ "coreNetworkTypeRestrictions": ["6GC"] }),
                &[CORE_NETWORKS],
            ),
            // A limit that is no number, and one that is not for the areas given.
            (service(json!({ "maxNumOfTAs": "3" })), &[SERVICE_AREA]),
            (service(json!({ "maxNumOfTAs": -1 })), &[SERVICE_AREA]),
            (
                service(
                    json!({ "restrictionType": "NOT_ALLOWED_AREAS", "areas": [], "maxNumOfTAs": 3 }),
                ),
                &[SERVICE_AREA],
            ),
            (
                service(json!({ "restrictionType": "ALLOWED_AREAS", "areas": [],
                    "maxNumOfTAsForNotAllowedAreas": 3 })),
                &[SERVICE_AREA],
            ),
            (service(json!({})), &[]),
            (service(json!({ "maxNumOfTAs": 3 })), &[]),
            (service(json!({ "maxNumOfTAsForNotAllowedAreas": 3 })), &[]),
            (
                service(json!({ "restrictionType": "NOT_ALLOWED_AREAS", "areas": [] })),
                &[],
            ),
            (json!({ "ratRestrictions": ["NR_LEO", "LTE-M"] }), &[]),
            (json!({ "coreNetworkTypeRestrictions": ["5GC"] }), &[]),
        ] {
            assert_eq!(of(data.clone()).unreadable, unreadable, "{data}");
        }
        // The rest of the list counts.
        let r = of(json!({ "ratRestrictions": ["NR", 7], "forbiddenAreas":
            [{ "tacs": ["000001", "1"] }] }));
        assert!(r.restricts("NR") && r.forbidden_tacs == [1]);
        assert_eq!(r.unreadable, [FORBIDDEN_AREAS, RATS]);
    }

    #[test]
    fn the_core_network_type_5gc_is_discarded_2805() {
        let r = |types: Value| of(json!({ "coreNetworkTypeRestrictions": types }));
        assert_eq!(r(json!(["5GC"])), Restrictions::default());
        assert!(r(json!(["5GC", "EPC"])).epc);
    }

    #[test]
    fn a_service_area_is_enforced_and_listed_2805() {
        let area = |kind: &str, areas: Value| {
            of(json!({ "serviceAreaRestriction": { "restrictionType": kind, "areas": areas } }))
        };
        let listed = |r: &Restrictions, tac| r.service_area_list(&tai(tac));
        let plmn = [0x00, 0xF1, 0x10];
        let value = |first: u8, tacs: &[u8]| {
            let tacs = tacs.iter().flat_map(|t| [0, 0, *t]);
            Some(
                [first]
                    .into_iter()
                    .chain(plmn)
                    .chain(tacs)
                    .collect::<Vec<u8>>(),
            )
        };

        let allowed = area("ALLOWED_AREAS", json!([{ "tacs": ["000001", "000002"] }]));
        assert!(!allowed.service_is_restricted(2) && allowed.service_is_restricted(3));
        assert_eq!(listed(&allowed, 2), value(0x01, &[2, 1]));
        assert_eq!(listed(&allowed, 3), value(0x01, &[1, 2]));

        let not = area("NOT_ALLOWED_AREAS", json!([{ "tacs": ["000001"] }]));
        assert!(not.service_is_restricted(1) && !not.service_is_restricted(3));
        assert_eq!(listed(&not, 3), value(0x80, &[1]));

        // No area at all: allowed nowhere, and restricted nowhere.
        let nowhere = area("ALLOWED_AREAS", json!([]));
        assert!(nowhere.service_is_restricted(7));
        assert_eq!(listed(&nowhere, 7), value(0x80, &[7]));
        let everywhere = area("NOT_ALLOWED_AREAS", json!([]));
        assert!(!everywhere.service_is_restricted(7));
        assert_eq!(listed(&everywhere, 7), None);

        // More than the UE keeps: the one it is in stays.
        let tacs: Vec<String> = (1..=20).map(|t| format!("{t:06x}")).collect();
        let many = area("NOT_ALLOWED_AREAS", json!([{ "tacs": tacs }]));
        let list = listed(&many, 20).expect("a list");
        assert_eq!((list.len(), list[0], list[6]), (4 + 3 * 16, 0x8F, 20));

        for data in [
            json!({}),
            json!({ "serviceAreaRestriction": {} }),
            json!({ "serviceAreaRestriction": { "restrictionType": "X", "areas": [] } }),
        ] {
            let r = of(data.clone());
            assert!(!r.service_is_restricted(1), "{data}");
            assert_eq!(listed(&r, 1), None, "{data}");
        }
    }

    /// TS 29.507 §4.2.2.3.1: which tracking areas a UE that visits 5, 6, 7 and 5 again may use
    /// services in.
    #[test]
    fn a_limited_area_grows_up_to_its_limit_3474() {
        let limited = |kind: Option<&str>, tacs: &[&str], limits: Value| {
            let mut area = limits;
            if let Some(kind) = kind {
                area["restrictionType"] = json!(kind);
                area["areas"] = json!([{ "tacs": tacs }]);
            }
            json!({ "serviceAreaRestriction": area })
        };
        let at_most = |n: u32| json!({ "maxNumOfTAs": n });
        let outside = |n: u32| json!({ "maxNumOfTAsForNotAllowedAreas": n });
        let (allowed, not) = (Some("ALLOWED_AREAS"), Some("NOT_ALLOWED_AREAS"));
        for (data, in_use, assigned) in [
            (limited(None, &[], at_most(2)), vec![5, 6], vec![5, 6]),
            (limited(None, &[], outside(1)), vec![5], vec![5]),
            (limited(None, &[], at_most(0)), vec![], vec![]),
            (limited(None, &[], at_most(9)), vec![5, 6, 7], vec![5, 6, 7]),
            (
                limited(
                    None,
                    &[],
                    json!({ "maxNumOfTAs": 2, "maxNumOfTAsForNotAllowedAreas": 1 }),
                ),
                vec![5],
                vec![5],
            ),
            // More than the areas given: others are added to them.
            (
                limited(allowed, &["000001", "000006"], at_most(3)),
                vec![1, 6, 5],
                vec![5],
            ),
            (limited(allowed, &["000001"], at_most(1)), vec![1], vec![]),
            // One area given twice is one.
            (
                limited(allowed, &["000001", "0001"], at_most(2)),
                vec![1, 5],
                vec![5],
            ),
            // Less than the areas given: only of them.
            (
                limited(allowed, &["000001", "000006", "000007"], at_most(1)),
                vec![6],
                vec![6],
            ),
            // Only outside of the non-allowed area.
            (limited(not, &["000005"], outside(1)), vec![6], vec![6]),
            (
                limited(not, &["000005"], outside(5)),
                vec![6, 7],
                vec![6, 7],
            ),
        ] {
            let mut ue = AmfUe::default();
            ue.am_data = Some(data.clone());
            for visited in [5, 6, 7, 5] {
                ue.nr_tai = tai(visited);
                // The one it is in counts before it is noted.
                let before = Restrictions::in_use(&ue);
                note_visit(&mut ue);
                assert_eq!(Restrictions::in_use(&ue), before, "{data}, in {visited}");
            }
            let area = Restrictions::in_use(&ue).service_area.expect("an area");
            assert!(area.allowed);
            assert_eq!(
                (area.tacs, &ue.assigned_tacs),
                (in_use, &assigned),
                "{data}"
            );
        }

        // No limit: nothing is assigned, and what was stays.
        let mut ue = AmfUe::default();
        ue.assigned_tacs = vec![5];
        ue.am_data = Some(limited(allowed, &["000001"], json!({})));
        note_visit(&mut ue);
        assert_eq!(ue.assigned_tacs, [5]);
        assert_eq!(
            Restrictions::in_use(&ue).service_area.expect("one").tacs,
            [1]
        );
        // Nor for an emergency registration.
        ue.am_data = Some(limited(None, &[], at_most(2)));
        ue.nr_tai = tai(6);
        ue.registration_type = registration_type::EMERGENCY;
        note_visit(&mut ue);
        assert_eq!(ue.assigned_tacs, [5]);
    }

    #[test]
    fn emergency_and_priority_are_exempt_2805() {
        let mut ue = AmfUe::default();
        ue.nr_tai = tai(1);
        ue.am_data = Some(json!({ "serviceAreaRestriction": {
            "restrictionType": "NOT_ALLOWED_AREAS", "areas": [{ "tacs": ["000001"] }] } }));
        assert!(service_is_restricted(&ue) && service_area_list(&ue).is_some());
        ue.priority_subscription = true;
        assert!(!service_is_restricted(&ue));
        ue.priority_subscription = false;
        ue.registration_type = registration_type::EMERGENCY;
        assert!(!service_is_restricted(&ue) && service_area_list(&ue).is_none());
    }
}
