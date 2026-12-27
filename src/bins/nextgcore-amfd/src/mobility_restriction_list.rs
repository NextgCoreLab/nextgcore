//! The Mobility Restriction List (TS 38.413 §9.3.1.85): what the NG-RAN node of a UE is told
//! about where the UE may go (TS 23.501 §5.3.4.1.1).

use nextgcore_ngap_gen::generated as ngap_gen;

use crate::context::{AmfUe, PlmnId};
use crate::mobility_restrictions::{Restrictions, ServiceArea};
use crate::ngap_asn1::{encode_plmn_id, low_bits};

/// `maxnoofForbTACs` (TS 38.413 §9.3.1.85).
const MAX_FORBIDDEN: usize = 4096;

/// The positions of the RATs in RAT Restriction Information and in the Primary RAT
/// Restriction (TS 38.413 §9.3.1.85, §9.3.1.126), the first one the most significant.
const PRIMARY: [&str; 7] = [
    "EUTRA",
    "NR",
    "NR_U",
    "NR_LEO",
    "NR_MEO",
    "NR_GEO",
    "NR_OTHER_SAT",
];
/// The ones in the Secondary RAT Restriction (§9.3.1.126).
const SECONDARY: [&str; 4] = ["EUTRA", "NR", "EUTRA_U", "NR_U"];

/// The bitmap of `rats` with those `positions`. A RAT without one cannot be told.
fn bitmap(rats: &[String], positions: &[&str]) -> u8 {
    let restricted = |rat: &&str| rats.iter().any(|r| r == rat);
    let set = positions.iter().enumerate();
    set.filter(|(_, rat)| restricted(rat))
        .fold(0, |bits, (n, _)| bits | (0x80 >> n))
}

/// The list for one UE.
///
/// The subscription is the one for the serving PLMN. Its restrictions of RATs and of the EPC are
/// for the equivalent PLMNs too, or a handover to one would end them. Its tracking areas are
/// those of the serving PLMN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobilityRestrictionList {
    serving_plmn: PlmnId,
    /// As in the UE's REGISTRATION ACCEPT.
    equivalent_plmns: Vec<PlmnId>,
    /// The NID of the serving SNPN (TS 23.501 §5.30).
    serving_nid: Option<String>,
    /// RAT Restriction Information. An NG-RAN node that knows `rats_by_role` ignores it.
    rats: u8,
    /// The restrictions as primary and as secondary RAT, where the subscription tells them
    /// apart.
    rats_by_role: Option<(u8, u8)>,
    forbidden_tacs: Vec<u32>,
    /// With the same tracking areas as the UE's Service area list.
    service_area: Option<ServiceArea>,
    epc_forbidden: bool,
}

impl MobilityRestrictionList {
    /// The list for `ue` in `serving_plmn`. No restriction is for one `for_emergency`
    /// services (TS 23.502 §4.12.2.3).
    pub fn of(ue: &AmfUe, serving_plmn: PlmnId, for_emergency: bool) -> Self {
        let found = if for_emergency {
            Restrictions::default()
        } else {
            Restrictions::in_use(ue)
        };
        let rats = bitmap(&found.rats, &PRIMARY);
        let secondary = found.secondary_rats.as_ref();
        let mut forbidden_tacs = found.forbidden_tacs.clone();
        forbidden_tacs.sort_unstable();
        forbidden_tacs.dedup();
        if forbidden_tacs.len() > MAX_FORBIDDEN {
            log::warn!(
                "UE {}: {} forbidden tracking areas, the NG-RAN node is told the first {MAX_FORBIDDEN}",
                ue.id,
                forbidden_tacs.len()
            );
            forbidden_tacs.truncate(MAX_FORBIDDEN);
        }
        let mut service_area = found.listed_service_area(&ue.nr_tai);
        if let (Some(listed), Some(all)) = (&mut service_area, &found.service_area) {
            listed.tacs.sort_unstable();
            let left_out = |tac: &&u32| !listed.tacs.contains(tac);
            let left_out = all.tacs.iter().filter(left_out).count();
            if left_out != 0 {
                log::warn!(
                    "UE {}: {left_out} tracking areas of its service area restriction are told \
                     neither to it nor to the NG-RAN node, as the lists have room for {}",
                    ue.id,
                    listed.tacs.len()
                );
            }
        }
        Self {
            equivalent_plmns: crate::context::equivalent_plmns(ue, &serving_plmn),
            serving_plmn,
            serving_nid: ue.snpn_nid.clone().filter(|nid| !nid.trim().is_empty()),
            rats,
            rats_by_role: secondary
                .map(|secondary| (rats, bitmap(secondary, &SECONDARY)))
                .filter(|both| *both != (0, 0)),
            forbidden_tacs,
            service_area,
            epc_forbidden: found.epc,
        }
    }

    pub fn serving_plmn(&self) -> &PlmnId {
        &self.serving_plmn
    }

    /// Whether the list says more than the serving PLMN. Without a list the NG-RAN node takes
    /// it that no restriction applies (TS 38.413 §8.3.1.2).
    pub fn is_needed(&self) -> bool {
        *self
            != Self {
                serving_plmn: self.serving_plmn.clone(),
                equivalent_plmns: Vec::new(),
                serving_nid: None,
                rats: 0,
                rats_by_role: None,
                forbidden_tacs: Vec::new(),
                service_area: None,
                epc_forbidden: false,
            }
    }

    /// The IE's value.
    pub(crate) fn to_ngap(&self) -> ngap_gen::MobilityRestrictionList {
        use ngap_gen::MobilityRestrictionListIE_Extensions_EntryExtensionValue as Extension;
        let identity = |plmn: &PlmnId| ngap_gen::PLMNIdentity(encode_plmn_id(plmn).to_vec());
        let plmn = || identity(&self.serving_plmn);
        let equivalent = || self.equivalent_plmns.iter().map(identity);
        let tacs = |tacs: &[u32]| -> Vec<ngap_gen::TAC> {
            let octets = tacs.iter().map(|tac| tac.to_be_bytes()[1..].to_vec());
            octets.map(ngap_gen::TAC).collect()
        };
        let entry = |id: u16, criticality: u8, extension_value| {
            ngap_gen::MobilityRestrictionListIE_Extensions_Entry {
                id: ngap_gen::ProtocolExtensionID(id),
                criticality: ngap_gen::Criticality(criticality),
                extension_value,
            }
        };
        let mut extensions = Vec::new();
        if self.epc_forbidden {
            extensions.push(entry(
                ngap_gen::ID_CN_TYPE_RESTRICTIONS_FOR_SERVING,
                ngap_gen::Criticality::IGNORE,
                Extension::Id_CNTypeRestrictionsForServing(ngap_gen::CNTypeRestrictionsForServing(
                    ngap_gen::CNTypeRestrictionsForServing::EPC_FORBIDDEN,
                )),
            ));
            let of_equivalent: Vec<_> = equivalent()
                .map(
                    |plmn_identity| ngap_gen::CNTypeRestrictionsForEquivalentItem {
                        plmn_identity,
                        cn_type: ngap_gen::CNTypeRestrictionsForEquivalentItemCn_Type(
                            ngap_gen::CNTypeRestrictionsForEquivalentItemCn_Type::EPC_FORBIDDEN,
                        ),
                        ie_extensions: None,
                    },
                )
                .collect();
            if !of_equivalent.is_empty() {
                extensions.push(entry(
                    ngap_gen::ID_CN_TYPE_RESTRICTIONS_FOR_EQUIVALENT,
                    ngap_gen::Criticality::IGNORE,
                    Extension::Id_CNTypeRestrictionsForEquivalent(
                        ngap_gen::CNTypeRestrictionsForEquivalent(of_equivalent),
                    ),
                ));
            }
        }
        let nid = self.serving_nid.as_deref();
        if let Some(nid) = nid.and_then(|nid| u64::from_str_radix(nid, 16).ok()) {
            extensions.push(entry(
                ngap_gen::ID_NPN_MOBILITY_INFORMATION,
                ngap_gen::Criticality::REJECT,
                Extension::Id_NPN_MobilityInformation(
                    ngap_gen::NPN_MobilityInformation::SNPN_MobilityInformation(
                        ngap_gen::SNPN_MobilityInformation {
                            serving_nid: ngap_gen::NID(low_bits(nid, 44)),
                            ie_extensions: None,
                        },
                    ),
                ),
            ));
        }
        ngap_gen::MobilityRestrictionList {
            serving_plmn: plmn(),
            equivalent_plm_ns: (!self.equivalent_plmns.is_empty())
                .then(|| ngap_gen::EquivalentPLMNs(equivalent().collect())),
            rat_restrictions: (self.rats != 0 || self.rats_by_role.is_some()).then(|| {
                let in_plmn = |plmn_identity| ngap_gen::RATRestrictions_Item {
                    plmn_identity,
                    rat_restriction_information: ngap_gen::RATRestrictionInformation(low_bits(
                        self.rats.into(),
                        8,
                    )),
                    ie_extensions: self.rats_by_role.map(extended_rats),
                };
                let plmns = std::iter::once(plmn()).chain(equivalent());
                ngap_gen::RATRestrictions(plmns.map(in_plmn).collect())
            }),
            forbidden_area_information: (!self.forbidden_tacs.is_empty()).then(|| {
                ngap_gen::ForbiddenAreaInformation(vec![ngap_gen::ForbiddenAreaInformation_Item {
                    plmn_identity: plmn(),
                    forbidden_ta_cs: ngap_gen::ForbiddenTACs(tacs(&self.forbidden_tacs)),
                    ie_extensions: None,
                }])
            }),
            service_area_information: self.service_area.as_ref().map(|area| {
                let (allowed, not_allowed) = if area.allowed {
                    (Some(ngap_gen::AllowedTACs(tacs(&area.tacs))), None)
                } else {
                    (None, Some(ngap_gen::NotAllowedTACs(tacs(&area.tacs))))
                };
                ngap_gen::ServiceAreaInformation(vec![ngap_gen::ServiceAreaInformation_Item {
                    plmn_identity: plmn(),
                    allowed_ta_cs: allowed,
                    not_allowed_ta_cs: not_allowed,
                    ie_extensions: None,
                }])
            }),
            ie_extensions: (!extensions.is_empty())
                .then_some(ngap_gen::MobilityRestrictionListIE_Extensions(extensions)),
        }
    }
}

/// Extended RAT Restriction Information (TS 38.413 §9.3.1.126).
fn extended_rats((primary, secondary): (u8, u8)) -> ngap_gen::RATRestrictions_ItemIE_Extensions {
    use ngap_gen::RATRestrictions_ItemIE_Extensions_EntryExtensionValue as Extension;
    let information = ngap_gen::ExtendedRATRestrictionInformation {
        primary_rat_restriction: ngap_gen::ExtendedRATRestrictionInformationPrimaryRATRestriction(
            low_bits(primary.into(), 8),
        ),
        secondary_rat_restriction:
            ngap_gen::ExtendedRATRestrictionInformationSecondaryRATRestriction(low_bits(
                secondary.into(),
                8,
            )),
        ie_extensions: None,
    };
    let entry = ngap_gen::RATRestrictions_ItemIE_Extensions_Entry {
        id: ngap_gen::ProtocolExtensionID(ngap_gen::ID_EXTENDED_RAT_RESTRICTION_INFORMATION),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
        extension_value: Extension::Id_ExtendedRATRestrictionInformation(information),
    };
    ngap_gen::RATRestrictions_ItemIE_Extensions(vec![entry])
}
