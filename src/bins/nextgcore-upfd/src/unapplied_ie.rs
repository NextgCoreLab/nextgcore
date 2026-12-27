//! #2756: the IEs of a PDR, FAR or URR that this UP function does not apply.
//!
//! TS 29.244 §6.3.2.3 and §6.3.3.3: a request is answered "success" only "if all
//! rules [...] are stored and applied", else with a cause and the ID of the rule
//! causing the first error. An IE that decides which packets a rule matches, or
//! what happens to them, therefore refuses the rule ([`refused_rule`]): left out,
//! a PDR for one application would match all traffic of the UE. Any other IE that
//! is not read (statistics, reports) is logged once.

use crate::n4_build::{pfcp_ie, FailedRule, ParsedIe};
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

/// The IEs of one grouped IE.
struct Group {
    name: &'static str,
    /// The IEs that are read.
    read: &'static [u16],
    /// The IEs that refuse the rule: they change what is matched, forwarded or
    /// stopped. Numbers of Table 8.1.2-1.
    refused: &'static [(u16, &'static str)],
}

/// Create PDR (Table 7.5.2.2-1) and Update PDR (Table 7.5.4.2-1).
const PDR: Group = Group {
    name: "PDR",
    read: &[
        pfcp_ie::PDR_ID,
        pfcp_ie::PRECEDENCE,
        pfcp_ie::PDI,
        pfcp_ie::OUTER_HEADER_REMOVAL,
        pfcp_ie::FAR_ID,
        pfcp_ie::URR_ID,
        pfcp_ie::QER_ID,
        pfcp_ie::TRANSPORT_DELAY_REPORTING,
    ],
    refused: &[
        (106, "Activate Predefined Rules"),
        (107, "Deactivate Predefined Rules"),
        (163, "Activation Time"),
        (164, "Deactivation Time"),
        (170, "MAR ID"),
        (179, "Packet Replication and Detection Carry-On Information"),
        (188, "IP Multicast Addressing Info"),
        (265, "Multipath Applicable Indication"),
    ],
};

/// PDI (Table 7.5.2.2-2).
const PDI_IES: Group = Group {
    name: "PDI",
    read: &[
        pfcp_ie::SOURCE_INTERFACE,
        pfcp_ie::TGPP_INTERFACE_TYPE,
        pfcp_ie::F_TEID,
        pfcp_ie::NETWORK_INSTANCE,
        pfcp_ie::UE_IP_ADDRESS,
        pfcp_ie::QFI,
        pfcp_ie::SDF_FILTER,
        pfcp_ie::FRAMED_ROUTE,
        pfcp_ie::FRAMED_IPV6_ROUTE,
        // Says nothing to a UP function yet (Table 7.5.2.2-2 NOTE 7).
        pfcp_ie::FRAMED_ROUTING,
    ],
    refused: &[
        (pfcp_ie::APPLICATION_ID, "Application ID"),
        (131, "Traffic Endpoint ID"),
        (pfcp_ie::ETHERNET_PACKET_FILTER, "Ethernet Packet Filter"),
        (
            pfcp_ie::ETHERNET_PDU_SESSION_INFORMATION,
            "Ethernet PDU Session Information",
        ),
        (188, "IP Multicast Addressing Info"),
        (255, "Redundant Transmission Detection Parameters"),
        (294, "DNS Query/Response Filter"),
        (305, "MBS Session Identifier"),
        (308, "Local Ingress Tunnel"),
        (314, "Area Session ID"),
        (350, "Mapped N6 IP Address"),
        (351, "N6 Routing Information"),
    ],
};

/// Create FAR (Table 7.5.2.3-1) and Update FAR (Table 7.5.4.3-1).
const FAR: Group = Group {
    name: "FAR",
    read: &[
        pfcp_ie::FAR_ID,
        pfcp_ie::APPLY_ACTION,
        pfcp_ie::FORWARDING_PARAMETERS,
        pfcp_ie::UPDATE_FORWARDING_PARAMETERS,
        pfcp_ie::BAR_ID,
    ],
    refused: &[
        (5, "Duplicating Parameters"),
        (105, "Update Duplicating Parameters"),
        (270, "Redundant Transmission Forwarding Parameters"),
        (301, "MBS Multicast Parameters"),
        (302, "Add MBS Unicast Parameters"),
        (304, "Remove MBS Unicast Parameters"),
    ],
};

/// Forwarding Parameters (Table 7.5.2.3-2) and Update Forwarding Parameters
/// (Table 7.5.4.3-2).
const FORWARDING: Group = Group {
    name: "Forwarding Parameters",
    read: &[
        pfcp_ie::DESTINATION_INTERFACE,
        pfcp_ie::NETWORK_INSTANCE,
        pfcp_ie::OUTER_HEADER_CREATION,
        pfcp_ie::TRANSPORT_LEVEL_MARKING,
        pfcp_ie::PFCPSMREQ_FLAGS,
    ],
    refused: &[
        (pfcp_ie::REDIRECT_INFORMATION, "Redirect Information"),
        (41, "Forwarding Policy"),
        (98, "Header Enrichment"),
        (131, "Linked Traffic Endpoint ID"),
        (pfcp_ie::PROXYING, "Proxying"),
        (293, "IP Address and Port Number Replacement"),
        (351, "N6 Routing Information"),
        (361, "Header Handling Control Rule"),
        (383, "Extended Transport Level Marking"),
    ],
};

/// Create URR (Table 7.5.2.4-1) and Update URR (Table 7.5.4.4-1).
const URR: Group = Group {
    name: "URR",
    read: &[
        pfcp_ie::URR_ID,
        pfcp_ie::MEASUREMENT_METHOD,
        pfcp_ie::REPORTING_TRIGGERS,
        pfcp_ie::MEASUREMENT_PERIOD,
        pfcp_ie::VOLUME_THRESHOLD,
        pfcp_ie::VOLUME_QUOTA,
        pfcp_ie::TIME_THRESHOLD,
        pfcp_ie::TIME_QUOTA,
        pfcp_ie::INACTIVITY_DETECTION_TIME,
        pfcp_ie::MEASUREMENT_INFORMATION,
        // Both for the traffic without a quota (#3626).
        pfcp_ie::FAR_ID,
        pfcp_ie::SDF_FILTER,
    ],
    refused: &[
        (24, "Exempted Application ID for Quota Action"),
        (71, "Quota Holding Time"),
        (115, "Time Quota Mechanism"),
        (121, "Subsequent Volume Quota"),
        (122, "Subsequent Time Quota"),
        (148, "Event Quota"),
        (150, "Subsequent Event Quota"),
    ],
};

/// Most different (group, IE type) pairs [`first_time`] remembers: the IE type is
/// the peer's choice, so the set and the log are bounded.
const MAX_LOGGED: usize = 256;

/// Whether `key` is new to `seen`, which then holds it.
fn first_time(seen: &Mutex<HashSet<(&'static str, u16)>>, key: (&'static str, u16)) -> bool {
    let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
    seen.len() < MAX_LOGGED && seen.insert(key)
}

impl Group {
    /// The name of the first of `ies` that refuses the rule; the others that are
    /// not read are logged, once per process.
    /// `ethernet`: whether this UP function has Ethernet, and so applies the IEs for it.
    fn refusal(&self, ies: &[ParsedIe], ethernet: bool) -> Option<&'static str> {
        static LOGGED: LazyLock<Mutex<HashSet<(&'static str, u16)>>> =
            LazyLock::new(Default::default);
        let mut refusal = None;
        for ie in ies {
            let for_ethernet = match ie.ie_type {
                pfcp_ie::ETHERNET_PACKET_FILTER
                | pfcp_ie::ETHERNET_PDU_SESSION_INFORMATION
                | pfcp_ie::ETHERNET_INACTIVITY_TIMER => true,
                pfcp_ie::PROXYING => !ie.value.is_empty(),
                // #3554: the one that it knows.
                pfcp_ie::APPLICATION_ID => {
                    self.name == PDI_IES.name
                        && ie.value == crate::ethernet::SOLICITATIONS.as_bytes()
                }
                _ => false,
            };
            if ethernet && for_ethernet {
                continue;
            }
            // #3626: the URLs that it can redirect to, and none in an Update FAR.
            if ie.ie_type == pfcp_ie::REDIRECT_INFORMATION && self.name == FORWARDING.name {
                if !ie.value.is_empty() {
                    refusal = refusal.or(crate::redirect::url_of(&ie.value).err());
                }
                continue;
            }
            if let Some((_, name)) = self.refused.iter().find(|(t, _)| *t == ie.ie_type) {
                refusal = refusal.or(Some(*name));
            } else if !self.read.contains(&ie.ie_type)
                && first_time(&LOGGED, (self.name, ie.ie_type))
            {
                log::warn!(
                    "IE {} (TS 29.244 Table 8.1.2-1) in a {} is not used by this UP \
                     function; the rule is applied without it (logged once)",
                    ie.ie_type,
                    self.name
                );
            }
        }
        refusal
    }
}

/// The first Create or Update PDR, FAR or URR of a request's `ies` that carries an
/// IE this UP function cannot apply, as the Failed Rule ID of a "Rule
/// creation/modification Failure", with the name of that IE. A rule without a
/// usable ID is passed over: its parser refuses it.
pub(crate) fn refused_rule(ies: &[ParsedIe], ethernet: bool) -> Option<(FailedRule, &'static str)> {
    let mut first = None;
    for ie in ies {
        let (group, nested, id_type) = match ie.ie_type {
            pfcp_ie::CREATE_PDR | pfcp_ie::UPDATE_PDR => (&PDR, Some(&PDI_IES), pfcp_ie::PDR_ID),
            pfcp_ie::CREATE_FAR | pfcp_ie::UPDATE_FAR => (&FAR, Some(&FORWARDING), pfcp_ie::FAR_ID),
            pfcp_ie::CREATE_URR | pfcp_ie::UPDATE_URR => (&URR, None, pfcp_ie::URR_ID),
            _ => continue,
        };
        let rule = ParsedIe::parse_all(&ie.value);
        let mut refusal = group.refusal(&rule, ethernet);
        if let Some(nested) = nested {
            for inner in rule.iter().filter(|i| {
                matches!(
                    i.ie_type,
                    pfcp_ie::PDI
                        | pfcp_ie::FORWARDING_PARAMETERS
                        | pfcp_ie::UPDATE_FORWARDING_PARAMETERS
                )
            }) {
                refusal = refusal.or(nested.refusal(&ParsedIe::parse_all(&inner.value), ethernet));
            }
        }
        if first.is_some() {
            continue;
        }
        let Some(name) = refusal else { continue };
        let Some(id) = ParsedIe::find_ie(&rule, id_type) else {
            continue;
        };
        let id4 = id.value.get(..4).and_then(|v| v.try_into().ok());
        let failed = match id_type {
            pfcp_ie::PDR_ID => id
                .value
                .get(..2)
                .and_then(|v| v.try_into().ok())
                .map(|v| FailedRule::Pdr(u16::from_be_bytes(v))),
            pfcp_ie::FAR_ID => id4.map(|v| FailedRule::Far(u32::from_be_bytes(v))),
            _ => id4.map(|v| FailedRule::Urr(u32::from_be_bytes(v))),
        };
        first = failed.map(|rule| (rule, name));
    }
    first
}

/// For the tests: every refused IE as (Create IE, Update IE, the grouped IE inside
/// each that holds it if any, IE type, name).
#[cfg(test)]
#[allow(clippy::type_complexity)]
pub(crate) fn refused_for_test() -> Vec<(u16, u16, Option<(u16, u16)>, u16, &'static str)> {
    use pfcp_ie::*;
    let fp = (FORWARDING_PARAMETERS, UPDATE_FORWARDING_PARAMETERS);
    [
        (CREATE_PDR, UPDATE_PDR, None, &PDR),
        (
            CREATE_PDR,
            UPDATE_PDR,
            Some((pfcp_ie::PDI, pfcp_ie::PDI)),
            &PDI_IES,
        ),
        (CREATE_FAR, UPDATE_FAR, None, &FAR),
        (CREATE_FAR, UPDATE_FAR, Some(fp), &FORWARDING),
        (CREATE_URR, UPDATE_URR, None, &URR),
    ]
    .into_iter()
    .flat_map(|(c, u, inner, g)| g.refused.iter().map(move |(t, n)| (c, u, inner, *t, *n)))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ie(ie_type: u16, value: Vec<u8>) -> ParsedIe {
        ParsedIe {
            ie_type,
            length: value.len() as u16,
            value,
        }
    }

    /// An IE that is not read and does no harm does not refuse the rule, and is
    /// logged the first time only.
    #[test]
    fn a_harmless_ie_is_logged_once_2756() {
        // RAT Type (275), "for statistics purpose".
        assert!(PDR.refusal(&[ie(275, vec![0x09])], false).is_none());
        let seen = Mutex::new(HashSet::new());
        assert!(first_time(&seen, ("PDR", 275)));
        assert!(!first_time(&seen, ("PDR", 275)));
        assert!(first_time(&seen, ("PDI", 275)), "per group");
        for t in 0..MAX_LOGGED as u16 * 2 {
            first_time(&seen, ("URR", t));
        }
        assert_eq!(seen.lock().unwrap().len(), MAX_LOGGED, "bounded");
    }

    /// #3554: the one Application ID that this UP function knows, in a PDI of a PDR for
    /// Ethernet, and none in a URR.
    #[test]
    fn an_application_that_is_not_known_is_refused_3554() {
        let known = crate::ethernet::SOLICITATIONS;
        assert_eq!(known, "ipv6-neighbour-solicitation", "SMFs have it");
        let refusal = |group: &Group, id: &str, ethernet| {
            group.refusal(&[ie(24, id.as_bytes().to_vec())], ethernet)
        };
        assert_eq!(refusal(&PDI_IES, known, true), None);
        for (id, ethernet) in [(known, false), ("video", true), ("", true)] {
            assert_eq!(refusal(&PDI_IES, id, ethernet), Some("Application ID"));
        }
        assert!(refusal(&URR, known, true).is_some());
    }

    /// No IE is both read and refused.
    #[test]
    fn no_ie_is_read_and_refused_2756() {
        for g in [&PDR, &PDI_IES, &FAR, &FORWARDING, &URR] {
            for (t, name) in g.refused {
                assert!(!g.read.contains(t), "{} in {}", name, g.name);
            }
        }
    }
}
