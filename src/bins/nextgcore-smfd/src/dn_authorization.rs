//! What a DN-AAA server authorizes for a PDU session (#3682, TS 23.501 §5.6.6, TS 29.561
//! §11.3). It goes before what the subscription has.
//!
//! No value is logged.

use crate::framed_routes::{FramedRoutes, Route, Unusable};
use crate::policy::{parse_bitrate, PolicyDecision};
use crate::static_address::StaticAddress;
use crate::udm::SubscribedSmData;
use nextgcore_radius::{Attribute, ErrorCause};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const USER_NAME: u8 = 1;
const FRAMED_IP_ADDRESS: u8 = 8;
const FRAMED_ROUTE: u8 = 22;
const FRAMED_IPV6_PREFIX: u8 = 97;
const FRAMED_IPV6_ROUTE: u8 = 99;

/// Sub-attributes of 3GPP.
const AUTHORIZATION_REFERENCE: u8 = 112;
const SESSION_AMBR: u8 = 114;
const SESSION_AMBR_V2: u8 = 116;
const SUPPORTED_FEATURES: u8 = 117;

/// A 3GPP-Supported-Features with `eSessionAMBR` (TS 29.561 §12.4.1): the vendor, the ID of the
/// list and the list. The first Access-Request has it.
pub(crate) fn supported_features() -> Attribute {
    let value = [10415_u32, 1, 1].map(u32::to_be_bytes).concat();
    Attribute::of_3gpp(SUPPORTED_FEATURES, &value).expect("it is short")
}

/// A Session-AMBR in bits per second, one direction or both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct Ambr {
    uplink: Option<u64>,
    downlink: Option<u64>,
}

impl Ambr {
    /// Of both attributes for it, if there are any. The newer one wins, as `eSessionAMBR` is
    /// supported.
    fn of(attributes: &[Attribute]) -> Result<Option<Self>, Unreadable> {
        let (mut old, mut new) = (None, None);
        for (kind, value) in parts(attributes)? {
            let (place, ambr) = match kind {
                SESSION_AMBR => (&mut old, Self::of_both(value)),
                SESSION_AMBR_V2 => (&mut new, Self::of_each(value)),
                _ => continue,
            };
            if place.replace(ambr.ok_or(Unreadable(kind))?).is_some() {
                return Err(Unreadable(kind));
            }
        }
        Ok(new.or(old))
    }

    fn of_both(value: &[u8]) -> Option<Self> {
        let rate = Some(bit_rate(value)?);
        Some(Self {
            uplink: rate,
            downlink: rate,
        })
    }

    /// Octet 3 says which ones there are: bit 1 the uplink, bit 2 the downlink.
    fn of_each(value: &[u8]) -> Option<Self> {
        let (which, mut rest) = value.split_first()?;
        let mut next = |bit: u8| -> Option<Option<u64>> {
            if which & bit == 0 {
                return Some(None);
            }
            let (length, after) = rest.split_first_chunk::<2>()?;
            let (rate, after) = after.split_at_checked(u16::from_be_bytes(*length).into())?;
            rest = after;
            Some(Some(bit_rate(rate)?))
        };
        let ambr = Self {
            uplink: next(1)?,
            downlink: next(2)?,
        };
        (rest.is_empty() && ambr != Self::default()).then_some(ambr)
    }
}

/// A `BitRate` of TS 29.571. 0 is none: it would leave nothing of the session.
fn bit_rate(value: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(value).ok()?;
    let (number, _) = text.split_once(' ')?;
    let is_number = number
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    parse_bitrate(text).filter(|rate| is_number && *rate > 0)
}

/// The type of an attribute, or of a sub-attribute of 3GPP, whose value cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unreadable(pub(crate) u8);

/// The sub-attributes of 3GPP.
fn parts(attributes: &[Attribute]) -> Result<Vec<(u8, &[u8])>, Unreadable> {
    let of_3gpp = attributes.iter().filter(|a| a.is_of_3gpp());
    let parts = of_3gpp.map(|a| a.parts_of_3gpp().ok_or(Unreadable(a.kind)));
    let parts: Vec<_> = parts.collect::<Result<_, _>>()?;
    Ok(parts.concat())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Authorization {
    ambr: Ambr,
    address: StaticAddress,
    routes: Option<FramedRoutes>,
    #[serde(skip)]
    unusable: Unusable,
    /// The DN authorization profile index, for the PCF.
    #[serde(skip)]
    profile: Option<String>,
}

impl Authorization {
    /// Of an Access-Accept. A value that cannot be used is an error, but for a route: as with
    /// those of the subscription, the session is worth more.
    pub(crate) fn of_accept(attributes: &[Attribute]) -> Result<Self, Unreadable> {
        let mut found = Self {
            ambr: Ambr::of(attributes)?.unwrap_or_default(),
            ..Self::default()
        };
        let references = parts(attributes)?.into_iter();
        for (kind, value) in references.filter(|(kind, _)| *kind == AUTHORIZATION_REFERENCE) {
            let text = String::from_utf8(value.to_vec()).ok();
            let text = text.filter(|text| !text.is_empty());
            found.profile = Some(text.ok_or(Unreadable(kind))?);
        }
        let mut routes = Vec::new();
        for Attribute { kind, value } in attributes {
            let unreadable = Unreadable(*kind);
            match *kind {
                FRAMED_IP_ADDRESS => {
                    let v4 = <[u8; 4]>::try_from(value.as_slice()).map_err(|_| unreadable)?;
                    match v4 {
                        // RFC 2865 §5.8: the UE, or this SMF, is to choose.
                        [255, 255, 255, 254 | 255] => {}
                        _ => found
                            .address
                            .add(Ipv4Addr::from(v4).into())
                            .ok_or(unreadable)?,
                    }
                }
                FRAMED_IPV6_PREFIX => {
                    let v6 = ipv6_prefix(value).ok_or(unreadable)?;
                    found.address.add(v6.into()).ok_or(unreadable)?;
                }
                FRAMED_ROUTE | FRAMED_IPV6_ROUTE => {
                    let ipv4 = *kind == FRAMED_ROUTE;
                    match route(value, ipv4) {
                        Some(route) => routes.push(route),
                        None if ipv4 => found.unusable.v4 += 1,
                        None => found.unusable.v6 += 1,
                    }
                }
                _ => {}
            }
        }
        if !routes.is_empty() || found.unusable != Unusable::default() {
            found.routes = Some(routes.into_iter().collect());
        }
        Ok(found)
    }

    /// With what a CoA-Request changes, whose attributes that name the session are not in
    /// `attributes`: the Session-AMBR alone.
    pub(crate) fn changed(&self, attributes: &[&Attribute]) -> Result<Self, ErrorCause> {
        let attributes: Vec<Attribute> = attributes.iter().copied().cloned().collect();
        let wrong = |_| ErrorCause::InvalidAttributeValue;
        let is_known = |(kind, _): &(u8, &[u8])| [SESSION_AMBR, SESSION_AMBR_V2].contains(kind);
        if !attributes.iter().all(Attribute::is_of_3gpp)
            || !parts(&attributes).map_err(wrong)?.iter().all(is_known)
        {
            return Err(ErrorCause::UnsupportedAttribute);
        }
        let now = Ambr::of(&attributes).map_err(wrong)?;
        let now = now.ok_or(ErrorCause::MissingAttribute)?;
        let mut changed = self.clone();
        changed.ambr.uplink = now.uplink.or(self.ambr.uplink);
        changed.ambr.downlink = now.downlink.or(self.ambr.downlink);
        Ok(changed)
    }

    pub(crate) fn has_ambr(&self) -> bool {
        self.ambr != Ambr::default()
    }

    /// `subscribed` with this before it.
    pub(crate) fn over(&self, subscribed: Option<SubscribedSmData>) -> Option<SubscribedSmData> {
        if *self == Self::default() {
            return subscribed;
        }
        let mut data = subscribed.unwrap_or_default();
        if self.has_ambr() {
            // The PCF gets both directions or none.
            let own = PolicyDecision::config_default();
            for (now, authorized, own) in [
                (
                    &mut data.sess_ambr_ul_bps,
                    self.ambr.uplink,
                    own.sess_ambr_ul_bps,
                ),
                (
                    &mut data.sess_ambr_dl_bps,
                    self.ambr.downlink,
                    own.sess_ambr_dl_bps,
                ),
            ] {
                *now = authorized.or(*now).or(Some(own));
            }
        }
        data.static_address.v4 = self.address.v4.or(data.static_address.v4);
        data.static_address.v6 = self.address.v6.or(data.static_address.v6);
        if let Some(routes) = &self.routes {
            data.framed_routes = routes.clone();
            data.unusable_routes = self.unusable;
        }
        data.auth_profile = self.profile.clone();
        Some(data)
    }
}

/// The User-Name that the server wants to be used from now on.
pub(crate) fn user_name(attributes: &[Attribute]) -> Option<&[u8]> {
    let mut names = attributes.iter().filter(|a| a.kind == USER_NAME);
    let name = names.next()?.value.as_slice();
    (!name.is_empty()).then_some(name)
}

/// The prefix of a Framed-IPv6-Prefix (RFC 3162 §2.3), which has to be a /64: a reserved octet,
/// the length, and the prefix without the octets at its end that are zero.
fn ipv6_prefix(value: &[u8]) -> Option<Ipv6Addr> {
    let prefix = value.strip_prefix(&[0, 64])?;
    let mut octets = [0; 16];
    octets.get_mut(..prefix.len())?.copy_from_slice(prefix);
    Some(octets.into())
}

/// The prefix of a Framed-Route (RFC 2865 §5.22) or Framed-IPv6-Route (RFC 3162 §2.5). The
/// gateway and the metrics after it say nothing here: the UE is the gateway.
fn route(value: &[u8], ipv4: bool) -> Option<Route> {
    let text = std::str::from_utf8(value).ok()?;
    let prefix = text.split_whitespace().next()?;
    let route = match prefix.contains('/') {
        true => Route::parse(prefix),
        // Without a length it is that of the class of the address.
        false => {
            let IpAddr::V4(v4) = prefix.parse().ok()? else {
                return None;
            };
            let length = match v4.octets()[0] {
                0..=127 => 8,
                128..=191 => 16,
                192..=223 => 24,
                _ => return None,
            };
            Route::new(v4.into(), length)
        }
    };
    route.filter(|route| route.is_ipv4() == ipv4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of_3gpp(kind: u8, value: &[u8]) -> Attribute {
        Attribute::of_3gpp(kind, value).unwrap()
    }

    fn plain(kind: u8, value: &[u8]) -> Attribute {
        let value = value.to_vec();
        Attribute { kind, value }
    }

    /// A 3GPP-Session-AMBR-v2.
    fn each(which: u8, rates: &[&str]) -> Attribute {
        let mut value = vec![which];
        for rate in rates {
            value.extend((rate.len() as u16).to_be_bytes());
            value.extend(rate.as_bytes());
        }
        of_3gpp(116, &value)
    }

    const M: u64 = 1_000_000;

    #[test]
    fn a_session_ambr_is_read_3682() {
        let read = |all: &[Attribute]| {
            let ambr = Ambr::of(all).map_err(|e| e.0)?;
            Ok(ambr.map(|a| (a.uplink, a.downlink)))
        };
        let old = of_3gpp(114, b"5 Mbps");
        for (attributes, expected) in [
            (vec![], None),
            (vec![old.clone()], Some((Some(5 * M), Some(5 * M)))),
            (vec![each(1, &["1.5 Mbps"])], Some((Some(1_500_000), None))),
            (vec![each(2, &["2 Gbps"])], Some((None, Some(2_000 * M)))),
            // The older one is for an SMF without the feature.
            (
                vec![each(3, &["1 Mbps", "2 Mbps"]), old.clone()],
                Some((Some(M), Some(2 * M))),
            ),
        ] {
            assert_eq!(read(&attributes), Ok(expected), "{attributes:?}");
        }
        let texts = [
            "", "5", "5Mbps", "0 Mbps", "-5 Mbps", "inf Mbps", "+5 Mbps", "5. Mbps", "5 mbps",
            "5  Mbps", "1e3 bps",
        ];
        for text in texts {
            assert_eq!(read(&[of_3gpp(114, text.as_bytes())]), Err(114), "{text}");
        }
        assert_eq!(read(&[old.clone(), old]), Err(114));
        for wrong in [
            each(0, &[]),
            each(3, &["1 Mbps"]),
            each(1, &["1 Mbps", "2 Mbps"]),
            each(2, &["0 bps"]),
            of_3gpp(116, &[]),
            of_3gpp(116, &[1, 0]),
            of_3gpp(116, &[1, 0, 9, b'1']),
        ] {
            assert_eq!(read(std::slice::from_ref(&wrong)), Err(116));
        }
        // Not a list of sub-attributes.
        assert_eq!(read(&[plain(26, &[0, 0, 40, 175, 114])]), Err(26));
    }

    #[test]
    fn an_access_accept_is_read_3682() {
        let v6 = [0, 64, 0x20, 1, 0xd, 0xb8, 0, 1];
        let read = Authorization::of_accept(&[
            plain(8, &[192, 0, 2, 7]),
            plain(97, &v6),
            plain(22, b"192.168.7.9/24 192.0.2.1 1 2"),
            plain(22, b"192.168.8.1"),
            plain(22, b"172.16.1.1 0.0.0.0"),
            plain(22, b"10.1.1.1"),
            plain(99, b"2001:db8:a::/48 :: 1"),
            // Of the other family, of no class, and nothing.
            plain(22, b"2001:db8:b::/48"),
            plain(22, b"224.0.0.1"),
            plain(99, b"2001:db8:b::"),
            of_3gpp(112, b"gold"),
            // Another vendor's, and one that says nothing here.
            plain(26, &[0, 0, 0, 9, 114, 3, 7]),
            plain(25, b"class"),
        ])
        .unwrap();
        assert_eq!(read.address.v4, Some(Ipv4Addr::new(192, 0, 2, 7)));
        assert_eq!(read.address.v6, Some("2001:db8:1::".parse().unwrap()));
        assert_eq!(read.profile.as_deref(), Some("gold"));
        let routes = read.routes.unwrap();
        let v4 = [
            "10.0.0.0/8",
            "172.16.0.0/16",
            "192.168.7.0/24",
            "192.168.8.0/24",
        ];
        assert_eq!(routes.of_family(true), v4);
        assert_eq!(routes.of_family(false), ["2001:db8:a::/48"]);
        assert_eq!((read.unusable.v4, read.unusable.v6), (2, 1));

        // RFC 2865 §5.8: the choice is not the server's.
        for last in [254, 255] {
            let read = Authorization::of_accept(&[plain(8, &[255, 255, 255, last])]);
            assert_eq!(read, Ok(Authorization::default()));
        }
        let twice = [plain(8, &[192, 0, 2, 7]), plain(8, &[192, 0, 2, 8])];
        assert_eq!(Authorization::of_accept(&twice), Err(Unreadable(8)));
        for (kind, wrong) in [
            (8, &[192, 0, 2][..]),
            (8, &[127, 0, 0, 1]),
            (97, &[0, 56, 0x20, 1, 0xd, 0xb8]),
            (97, &[0, 64]),
            (97, &[0; 19]),
        ] {
            let read = Authorization::of_accept(&[plain(kind, wrong)]);
            assert_eq!(read, Err(Unreadable(kind)), "{wrong:?}");
        }
        for wrong in [&[][..], &[0xFF]] {
            let read = Authorization::of_accept(&[of_3gpp(112, wrong)]);
            assert_eq!(read, Err(Unreadable(112)));
        }
        let names = [plain(1, b"nemo"), plain(1, b"other")];
        assert_eq!(user_name(&names), Some(&b"nemo"[..]));
        assert_eq!(user_name(&[plain(1, b"")]), None);
    }

    #[test]
    fn a_server_goes_before_the_subscription_3682() {
        let nothing = Authorization::default();
        assert_eq!(nothing.over(None), None);
        let authorized = |all: &[Attribute]| Authorization::of_accept(all).unwrap();
        let ambr = |a: &Authorization, subscribed: Option<SubscribedSmData>| {
            let data = a.over(subscribed).unwrap();
            (data.sess_ambr_ul_bps, data.sess_ambr_dl_bps)
        };
        let subscribed = SubscribedSmData {
            sess_ambr_ul_bps: Some(40 * M),
            sess_ambr_dl_bps: Some(80 * M),
            default_5qi: Some(7),
            static_address: StaticAddress {
                v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
                v6: Some("2001:db8:1::".parse().unwrap()),
            },
            framed_routes: [Route::parse("10.9.0.0/16").unwrap()].into_iter().collect(),
            ..Default::default()
        };
        let uplink = authorized(&[each(1, &["1 Mbps"])]);
        let both = ambr(&uplink, Some(subscribed.clone()));
        assert_eq!(both, (Some(M), Some(80 * M)));
        // Without a subscribed one that of a session without a subscription.
        assert_eq!(ambr(&uplink, None), (Some(M), Some(100 * M)));

        // The rest stays.
        let address = authorized(&[plain(8, &[192, 0, 2, 7])]);
        let data = address.over(Some(subscribed.clone())).unwrap();
        let mut expected = subscribed.clone();
        expected.static_address.v4 = Some(Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(data, expected);
        // One that cannot be read counts as one: the subscribed ones are not for this session.
        let data = authorized(&[plain(22, b"x")])
            .over(Some(subscribed))
            .unwrap();
        assert!(data.framed_routes.is_empty());
        assert_eq!(data.unusable_routes, Unusable { v4: 1, v6: 0 });
    }

    #[test]
    fn a_change_leaves_the_rest_3682() {
        let before = [each(3, &["1 Mbps", "2 Mbps"]), plain(8, &[192, 0, 2, 7])];
        let before = Authorization::of_accept(&before).unwrap();
        let after = before.changed(&[&each(2, &["9 Mbps"])]).unwrap();
        let ambr = Ambr {
            uplink: Some(M),
            downlink: Some(9 * M),
        };
        assert_eq!((after.ambr, after.address), (ambr, before.address));
        let up = before.changed(&[&each(1, &["9 Mbps"])]).unwrap().ambr;
        assert_eq!((up.uplink, up.downlink), (Some(9 * M), Some(2 * M)));
        // What is on disk is what is needed after a restart.
        let kept = serde_json::to_string(&after).unwrap();
        assert_eq!(serde_json::from_str::<Authorization>(&kept).unwrap(), after);
    }
}
