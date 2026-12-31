//! The Configured NSSAI that a UE gets with a REGISTRATION ACCEPT, and the NSSRG information
//! that goes with it (TS 23.501 §5.15.4.1 and §5.15.12.2, TS 24.501 §5.5.1.2.4).

use crate::context::SNssai;
use crate::slice_selection::{groups_of, has_groups, normal, Subscription};

/// The most S-NSSAIs a Configured NSSAI has (TS 24.501 §9.11.3.37).
const MAX_CONFIGURED: usize = 16;

/// The most NSSRG values an S-NSSAI has (TS 24.501 Table 9.11.3.82.1 NOTE 3).
const MAX_GROUPS: usize = 16;

const NSSRG_INFORMATION_IEI: u8 = 0x70;

/// An S-NSSAI of a Configured NSSAI.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfiguredSlice {
    pub s_nssai: SNssai,
    /// The S-NSSAI of the home PLMN that it is mapped to.
    pub home: Option<SNssai>,
}

impl ConfiguredSlice {
    /// The one that the subscription names.
    fn subscribed(&self) -> &SNssai {
        self.home.as_ref().unwrap_or(&self.s_nssai)
    }

    /// As the UE gets it (TS 24.501 §9.11.2.8).
    pub(crate) fn to_nas(&self) -> nextgcore_nas::common::types::SNssai {
        let sd = |s: &SNssai| s.sd.map(|sd| [(sd >> 16) as u8, (sd >> 8) as u8, sd as u8]);
        let own = normal(&self.s_nssai);
        let home = self.home.as_ref().map(normal);
        let home_sd = home.as_ref().and_then(sd);
        nextgcore_nas::common::types::SNssai {
            sst: own.sst,
            // No length of the IE has a mapped SD and no SD: FFFFFF is "no SD".
            sd: sd(&own).or(home_sd.map(|_| [0xFF; 3])),
            mapped_hplmn_sst: home.map(|h| h.sst),
            mapped_hplmn_sd: home_sd,
        }
    }
}

/// A new Configured NSSAI for the current PLMN.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConfiguredNssai {
    slices: Vec<ConfiguredSlice>,
    /// The value of the NSSRG information IE (TS 24.501 §9.11.3.82), for a UE that supports
    /// it and a subscription that has groups.
    groups: Option<Vec<u8>>,
}

impl ConfiguredNssai {
    /// What of `slices` a UE with `subscription` is configured with. `None` for nothing.
    ///
    /// TS 23.501 §5.15.12.2: a UE that supports the groups (`knows_groups`) gets them with
    /// it. Another one gets "only the S-NSSAIs sharing all the NSSRG values of the default
    /// S-NSSAI(s)", or all of them when the UDM says so. That is also what a UE that supports
    /// them gets when they cannot be told to it.
    pub fn for_ue(
        mut slices: Vec<ConfiguredSlice>,
        subscription: &Subscription,
        knows_groups: bool,
    ) -> Option<Box<Self>> {
        let subscribed = &subscription.slices;
        slices.truncate(MAX_CONFIGURED);
        let mut groups = None;
        if has_groups(subscribed) {
            if knows_groups {
                groups = nssrg_information(&slices, subscription);
            }
            if groups.is_none() && (knows_groups || !subscription.suppress_groups) {
                let of_default = subscribed.iter().filter(|s| s.default);
                let needed: Vec<&String> = of_default.flat_map(|s| &s.groups).collect();
                slices.retain(|s| {
                    groups_of(subscribed, s.subscribed())
                        .is_some_and(|has| needed.iter().all(|g| has.contains(g)))
                });
            }
        }
        (!slices.is_empty()).then(|| Box::new(Self { slices, groups }))
    }

    /// The one made here from the subscription: every subscribed S-NSSAI.
    pub fn of_subscription(subscription: &Subscription, knows_groups: bool) -> Option<Box<Self>> {
        let all = subscription.slices.iter().map(|s| ConfiguredSlice {
            s_nssai: s.s_nssai.clone(),
            home: None,
        });
        Self::for_ue(all.collect(), subscription, knows_groups)
    }

    /// Without the slices in `rejected`. `None` when nothing is left.
    pub(crate) fn without(
        mut self: Box<Self>,
        rejected: &[SNssai],
        subscription: &Subscription,
    ) -> Option<Box<Self>> {
        let before = self.slices.len();
        self.slices
            .retain(|c| !crate::slice_selection::holds(rejected, &c.s_nssai));
        if self.slices.len() != before && self.groups.is_some() {
            self.groups = nssrg_information(&self.slices, subscription);
        }
        (!self.slices.is_empty()).then_some(self)
    }

    /// Whether it has `s`.
    pub(crate) fn has(&self, s: &SNssai) -> bool {
        self.slices.iter().any(|c| normal(&c.s_nssai) == normal(s))
    }

    /// The Configured NSSAI IE.
    pub fn to_nas(&self) -> nextgcore_nas::fiveg::ie::Nssai {
        nextgcore_nas::fiveg::ie::Nssai {
            length: 0,
            s_nssai_list: self.slices.iter().map(ConfiguredSlice::to_nas).collect(),
        }
    }

    /// The value of the NSSRG information IE.
    pub fn nssrg_information(&self) -> Option<Vec<u8>> {
        self.groups.clone()
    }

    /// The NSSRG information IE for a REGISTRATION ACCEPT. It goes behind the SOR container
    /// and the UE radio capability ID (Table 8.2.7.1.1): the UE ignores an IE that is out of
    /// sequence (TS 24.501 §7.6.2).
    pub fn nssrg_ie(&self) -> Option<Vec<u8>> {
        let value = self.groups.as_deref()?;
        let length = u16::try_from(value.len()).ok()?;
        Some([&[NSSRG_INFORMATION_IEI], &length.to_be_bytes()[..], value].concat())
    }
}

/// The NSSRG information of `slices`, which has every one of them (TS 24.501 Table
/// 9.11.3.82.1 NOTE 2). `None` when one has no groups that can be told: a value has 8 bits
/// there, and is a string in the subscription (TS 29.571 `NsSrg`), taken as a decimal number.
fn nssrg_information(slices: &[ConfiguredSlice], subscription: &Subscription) -> Option<Vec<u8>> {
    use bytes::{BufMut as _, BytesMut};
    let mut value = BytesMut::new();
    for slice in slices {
        let groups = groups_of(&subscription.slices, slice.subscribed())?;
        let numbers: Option<Vec<u8>> = groups
            .iter()
            .take(MAX_GROUPS)
            .map(|g| g.parse().ok())
            .collect();
        let numbers = numbers.filter(|n| !n.is_empty()).or_else(|| {
            log::warn!(
                "The NSSRG information of S-NSSAI {} is no list of numbers from 0 to 255: it \
                 cannot be told to the UE",
                crate::slice_selection::shown(std::slice::from_ref(&slice.s_nssai))
            );
            None
        })?;
        let mut s_nssai = BytesMut::new();
        slice.to_nas().encode(&mut s_nssai);
        value.put_u8((s_nssai.len() + numbers.len()) as u8);
        value.put_slice(&s_nssai);
        value.put_slice(&numbers);
    }
    Some(value.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn s(sst: u8) -> SNssai {
        SNssai { sst, sd: None }
    }

    fn own(sst: u8) -> ConfiguredSlice {
        ConfiguredSlice {
            s_nssai: s(sst),
            home: None,
        }
    }

    /// SST 1 is the default one, in groups 1 and 2. SST 2 is in 1, 2 and 3, SST 3 in 2.
    fn grouped() -> serde_json::Value {
        json!({
            "defaultSingleNssais": [{ "sst": 1 }],
            "singleNssais": [{ "sst": 2 }, { "sst": 3 }],
            "additionalSnssaiData": {
                "1": { "subscribedNsSrgList": ["1", "2"] },
                "2": { "subscribedNsSrgList": ["1", "2", "3"] },
                "3": { "subscribedNsSrgList": ["2"] },
            },
        })
    }

    fn given(subscription: &serde_json::Value, knows: bool) -> (Vec<u8>, Option<Vec<u8>>) {
        let subscription = Subscription::from_json(subscription);
        let got = ConfiguredNssai::of_subscription(&subscription, knows).expect("some slices");
        let slices = got.to_nas().s_nssai_list;
        (
            slices.iter().map(|s| s.sst).collect(),
            got.nssrg_information(),
        )
    }

    /// #3285, TS 23.501 §5.15.12.2: a UE that supports the groups gets every slice with its
    /// groups, another one those that share all groups of the default one, and all of them
    /// when the UDM says so.
    #[test]
    fn the_groups_decide_what_a_ue_is_configured_with() {
        let groups = vec![4, 1, 1, 1, 2, 5, 1, 2, 1, 2, 3, 3, 1, 3, 2];
        assert_eq!(given(&grouped(), true), (vec![1, 2, 3], Some(groups)));
        assert_eq!(given(&grouped(), false), (vec![1, 2], None));
        let mut suppressed = grouped();
        suppressed["suppressNssrgInd"] = true.into();
        assert_eq!(given(&suppressed, false), (vec![1, 2, 3], None));
        // Without groups there is nothing to restrict or to tell.
        let mut plain = grouped();
        plain["additionalSnssaiData"] = json!({ "1": { "requiredAuthnAuthz": true } });
        assert_eq!(given(&plain, true), (vec![1, 2, 3], None));
        assert_eq!(given(&plain, false), (vec![1, 2, 3], None));
        assert!(ConfiguredNssai::of_subscription(&Subscription::default(), true).is_none());
    }

    /// A group that is no number from 0 to 255, and a slice without a group, cannot be told:
    /// the UE is configured as one that does not support the groups, also when the UDM lets
    /// such a UE have all of them.
    #[test]
    fn groups_that_cannot_be_told_restrict_the_configuration() {
        for bad in [json!(["2", "gold"]), json!(["256", "2"]), json!([])] {
            let mut subscription = grouped();
            subscription["suppressNssrgInd"] = true.into();
            subscription["additionalSnssaiData"]["3"]["subscribedNsSrgList"] = bad.clone();
            assert_eq!(given(&subscription, true), (vec![1, 2], None), "{bad}");
        }
    }

    /// No more than 16 groups of a slice, and no more than 16 slices.
    #[test]
    fn the_limits_of_the_information_elements() {
        let many: Vec<String> = (1..=20).map(|n| n.to_string()).collect();
        let (_, groups) = given(
            &json!({
                "defaultSingleNssais": [{ "sst": 1 }],
                "additionalSnssaiData": { "1": { "subscribedNsSrgList": many } },
            }),
            true,
        );
        let mut wanted = vec![18, 1, 1];
        wanted.extend(1..=16u8);
        assert_eq!(groups, Some(wanted));
        let slices = (1..=20).map(own).collect();
        let got = ConfiguredNssai::for_ue(slices, &Subscription::default(), false);
        assert_eq!(got.expect("slices").to_nas().s_nssai_list.len(), 16);
    }

    /// A slice of the serving PLMN that is mapped to one of the home PLMN has the groups of
    /// that one, and is told with it. With a mapped SD it has an SD of its own (TS 24.501
    /// §9.11.2.8 has no other length for it).
    #[test]
    fn a_mapped_slice_has_the_groups_of_the_home_one() {
        let subscription = Subscription::from_json(&json!({
            "defaultSingleNssais": [{ "sst": 1, "sd": "00000A" }],
            "singleNssais": [{ "sst": 2 }],
            "additionalSnssaiData": {
                "1-00000a": { "subscribedNsSrgList": ["7"] },
                "2": { "subscribedNsSrgList": ["8"] },
            },
        }));
        let sd = SNssai {
            sst: 1,
            sd: Some(0xA),
        };
        let mapped = |sst, home| ConfiguredSlice {
            s_nssai: s(sst),
            home: Some(home),
        };
        let slices = vec![mapped(101, sd), mapped(102, s(2))];
        let got = ConfiguredNssai::for_ue(slices.clone(), &subscription, true).expect("slices");
        let first = [8, 101, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0xA];
        let mut wanted = vec![10];
        wanted.extend(first);
        wanted.extend([7, 4, 2, 102, 2, 8]);
        assert_eq!(got.nssrg_information(), Some(wanted));
        let mut ie = bytes::BytesMut::new();
        got.to_nas().encode(&mut ie);
        assert_eq!(ie[..], [&[12][..], &first, &[2, 102, 2]].concat());
        // A UE that does not support the groups: only the default one.
        let got = ConfiguredNssai::for_ue(slices, &subscription, false).expect("slices");
        assert_eq!(got.to_nas().s_nssai_list.len(), 1);
    }
}
