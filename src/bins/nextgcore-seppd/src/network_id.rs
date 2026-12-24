//! The PLMN IDs that an SBI message states about its sender, on the N32 hop.
//!
//! - `3gpp-Sbi-Originating-Network-Id` (TS 29.500 §5.2.3.2.15): checked and
//!   added by both SEPPs (TS 33.501 §5.9.3.2).
//! - The `consumerPlmnId` claim of the access token: compared with the sending
//!   SEPP by the receiving one (TS 33.501 §13.4.1.2.2, TS 29.573 §5.3.2.1).

use nextgcore_sbi::constants::custom_header::ORIGINATING_NETWORK_ID;

use crate::context::PlmnId;
use crate::jose::b64url_decode;
use crate::peer_policy::{plmn_from_digits, plmn_text};

/// Why a received message is not of the sending SEPP's PLMNs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForeignNetwork {
    /// The token's `consumerPlmnId` is another PLMN.
    TokenPlmn,
    /// The token has a `consumerSnpnId`; the peers here represent PLMNs only.
    TokenSnpn,
    /// The claims of the bearer token cannot be read.
    TokenUnreadable,
    /// `3gpp-Sbi-Originating-Network-Id` is another network, or malformed.
    Header,
}

impl ForeignNetwork {
    /// The 403 application error (TS 29.573 §5.3.2.1 step 6, TS 29.500
    /// §5.2.7.2).
    pub fn cause(self) -> &'static str {
        match self {
            Self::TokenPlmn | Self::TokenUnreadable => "PLMNID_MISMATCH",
            Self::TokenSnpn => "SNPNID_MISMATCH",
            Self::Header => "ORIGINATING_NETWORK_ID_MISMATCH",
        }
    }

    /// What does not match. Has nothing of the token in it.
    pub fn detail(self) -> &'static str {
        match self {
            Self::TokenPlmn => {
                "consumerPlmnId of the access token is not a PLMN ID of the sending SEPP"
            }
            Self::TokenSnpn => {
                "consumerSnpnId of the access token is not a network of the sending SEPP"
            }
            Self::TokenUnreadable => "the claims of the access token could not be read",
            Self::Header => {
                "3gpp-Sbi-Originating-Network-Id is not a PLMN ID of the SEPP that sends it"
            }
        }
    }
}

/// The two claims read here. A member given twice does not parse, so the claim
/// that is compared is the only one there is.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkClaims {
    consumer_plmn_id: Option<ClaimedPlmn>,
    consumer_snpn_id: Option<serde::de::IgnoredAny>,
}

#[derive(serde::Deserialize)]
struct ClaimedPlmn {
    mcc: String,
    mnc: String,
}

/// Compare the consumer network of an `Authorization` value with `plmns`. The
/// signature is the target NF's to verify; it has the same claims before it.
/// Another scheme than `Bearer`, or a token without these claims, passes.
fn check_token(authorization: &str, plmns: &[PlmnId]) -> Result<(), ForeignNetwork> {
    let value = authorization.trim();
    let (scheme, token) = value.split_once(char::is_whitespace).unwrap_or((value, ""));
    if !scheme.eq_ignore_ascii_case("bearer") {
        // Field lines of one name arrive joined by a comma: a bearer token after
        // the first value is not read here, so it does not pass.
        let bearer = |v: &str| v.trim().to_ascii_lowercase().starts_with("bearer");
        if value.split(',').skip(1).any(bearer) {
            return Err(ForeignNetwork::TokenUnreadable);
        }
        return Ok(());
    }
    let mut parts = token.trim().split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ForeignNetwork::TokenUnreadable);
    };
    let claims: NetworkClaims = b64url_decode(payload)
        .ok()
        .and_then(|json| serde_json::from_slice(&json).ok())
        .ok_or(ForeignNetwork::TokenUnreadable)?;
    if claims.consumer_snpn_id.is_some() {
        return Err(ForeignNetwork::TokenSnpn);
    }
    let Some(claimed) = claims.consumer_plmn_id else {
        return Ok(());
    };
    let claimed = plmn_from_digits("consumerPlmnId", &claimed.mcc, &claimed.mnc)
        .map_err(|_| ForeignNetwork::TokenUnreadable)?;
    if plmns.contains(&claimed) {
        Ok(())
    } else {
        Err(ForeignNetwork::TokenPlmn)
    }
}

/// Whether a `3gpp-Sbi-Originating-Network-Id` value names one of `plmns`:
/// `3DIGIT "-" 2*3DIGIT [ "-" 11HEXDIG ] [ ";" OWS srcinfo ]`. One with a NID
/// names an SNPN, which is none of them, and so does a list of values.
fn names_one_of(value: &str, plmns: &[PlmnId]) -> bool {
    if value.contains(',') {
        return false;
    }
    let network = value.split_once(';').map_or(value, |(id, _)| id).trim();
    network
        .split_once('-')
        .and_then(|(mcc, mnc)| plmn_from_digits("network id", mcc, mnc).ok())
        .is_some_and(|plmn| plmns.contains(&plmn))
}

fn is_originating_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(ORIGINATING_NETWORK_ID)
}

/// The receiving SEPP's check of a message from a peer that represents `plmns`:
/// every `Authorization` and every `3gpp-Sbi-Originating-Network-Id` field.
/// `Ok` has the originating header to add: when there is none and the peer has
/// one PLMN ID. With several nothing tells them apart, so nothing is added.
pub fn check_received<'a>(
    headers: impl Iterator<Item = (&'a str, &'a str)>,
    plmns: &[PlmnId],
) -> Result<Option<(String, String)>, ForeignNetwork> {
    let mut stated = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("authorization") {
            check_token(value, plmns)?;
        } else if is_originating_header(name) {
            stated = true;
            if !names_one_of(value, plmns) {
                return Err(ForeignNetwork::Header);
            }
        }
    }
    Ok(match plmns {
        [only] if !stated => Some((ORIGINATING_NETWORK_ID.to_string(), plmn_text(only))),
        _ => None,
    })
}

/// What the sending SEPP does with a message's originating network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Originating {
    /// Stated, and one of the serving PLMNs.
    Stated,
    /// Not stated: add this header.
    Add(String, String),
    /// Not stated, and this SEPP cannot tell which PLMN it is.
    Unknown,
}

/// The sending SEPP's check of a message of this PLMN. A stated network must be
/// one of `serving`. A missing one is the only serving PLMN, or else
/// `configured` (`--originating-plmn`), marked with `src` as derived from
/// configuration (TS 29.500 §5.2.3.2.15).
pub fn check_sent<'a>(
    headers: impl Iterator<Item = (&'a str, &'a str)>,
    serving: &[PlmnId],
    configured: Option<&PlmnId>,
    sepp_fqdn: Option<&str>,
) -> Result<Originating, ForeignNetwork> {
    let mut stated = false;
    for (_, value) in headers.filter(|(name, _)| is_originating_header(name)) {
        stated = true;
        if !names_one_of(value, serving) {
            return Err(ForeignNetwork::Header);
        }
    }
    let add = |value| Originating::Add(ORIGINATING_NETWORK_ID.to_string(), value);
    Ok(match (serving, configured) {
        _ if stated => Originating::Stated,
        ([only], _) => add(plmn_text(only)),
        (_, Some(plmn)) => add(match sepp_fqdn {
            Some(fqdn) => format!("{}; src: SEPP-{fqdn}", plmn_text(plmn)),
            None => plmn_text(plmn),
        }),
        (_, None) => Originating::Unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::b64url_encode;

    fn plmns(list: &[(&str, &str)]) -> Vec<PlmnId> {
        list.iter()
            .map(|(mcc, mnc)| plmn_from_digits("test", mcc, mnc).unwrap())
            .collect()
    }

    fn bearer(claims: &str) -> String {
        format!("Bearer e30.{}.c2ln", b64url_encode(claims.as_bytes()))
    }

    #[test]
    fn the_token_consumer_is_a_network_of_the_peer() {
        use ForeignNetwork::*;
        let peer = plmns(&[("001", "01"), ("001", "02")]);
        for (value, wanted) in [
            (
                bearer(r#"{"consumerPlmnId":{"mcc":"001","mnc":"02"}}"#),
                Ok(()),
            ),
            (bearer(r#"{"sub":"x"}"#), Ok(())),
            ("Basic abc".to_string(), Ok(())),
            ("Basic abc, Bearer a.b.c".to_string(), Err(TokenUnreadable)),
            (
                bearer(r#"{"consumerPlmnId":{"mcc":"002","mnc":"02"}}"#),
                Err(TokenPlmn),
            ),
            (
                bearer(r#"{"consumerPlmnId":{"mcc":"001","mnc":"002"}}"#),
                Err(TokenPlmn),
            ),
            (
                bearer(r#"{"consumerPlmnId":{"mcc":"002","mnc":"02"}}"#)
                    .replace("Bearer ", "bEARER   "),
                Err(TokenPlmn),
            ),
            (
                bearer(r#"{"consumerSnpnId":{"mcc":"001","mnc":"01","nid":"0"}}"#),
                Err(TokenSnpn),
            ),
            // Twice the claim: which one counts is not left open.
            (
                bearer(
                    r#"{"consumerPlmnId":{"mcc":"001","mnc":"01"},
                        "consumerPlmnId":{"mcc":"002","mnc":"02"}}"#,
                ),
                Err(TokenUnreadable),
            ),
            (
                bearer(r#"{"consumerPlmnId":"001-01"}"#),
                Err(TokenUnreadable),
            ),
            (
                bearer(r#"{"consumerPlmnId":{"mcc":"1","mnc":"01"}}"#),
                Err(TokenUnreadable),
            ),
            ("Bearer opaque".to_string(), Err(TokenUnreadable)),
            ("Bearer".to_string(), Err(TokenUnreadable)),
            ("Bearer a.%%.c".to_string(), Err(TokenUnreadable)),
        ] {
            assert_eq!(check_token(&value, &peer), wanted, "{value}");
        }
    }

    #[test]
    fn the_originating_header_follows_ts_29_500() {
        let peer = plmns(&[("001", "01")]);
        for value in ["001-01", " 001-01 ", "001-01; src: SEPP-sepp.a.example"] {
            assert!(names_one_of(value, &peer), "{value}");
        }
        for value in [
            "002-02",
            "001-001",
            "001-01-00007ed9d5a",
            "001-01, 002-02",
            "001-01; src: SEPP-sepp.a.example, 002-02",
            "00101",
            "",
            "; src: SEPP-sepp.a.example",
        ] {
            assert!(!names_one_of(value, &peer), "{value}");
        }
    }

    #[test]
    fn every_field_of_a_received_message_is_checked() {
        let peer = plmns(&[("001", "01")]);
        let two = [
            ("3gpp-Sbi-Originating-Network-Id", "001-01"),
            ("3GPP-SBI-ORIGINATING-NETWORK-ID", "002-02"),
        ];
        assert_eq!(
            check_received(two.into_iter(), &peer),
            Err(ForeignNetwork::Header)
        );
        assert_eq!(check_received(two.into_iter().take(1), &peer), Ok(None));
        assert_eq!(
            check_received(std::iter::empty(), &peer),
            Ok(Some((
                ORIGINATING_NETWORK_ID.to_string(),
                "001-01".to_string()
            )))
        );
        let several = plmns(&[("001", "01"), ("001", "02")]);
        assert_eq!(check_received(std::iter::empty(), &several), Ok(None));
    }

    #[test]
    fn a_sent_message_states_a_serving_plmn() {
        let one = plmns(&[("999", "70")]);
        let two = plmns(&[("999", "70"), ("999", "071")]);
        let none = std::iter::empty;
        let add = |value: &str| {
            Ok(Originating::Add(
                ORIGINATING_NETWORK_ID.to_string(),
                value.to_string(),
            ))
        };
        let stated = |value| [("3gpp-sbi-originating-network-id", value)].into_iter();
        assert_eq!(
            check_sent(stated("999-70"), &one, None, None),
            Ok(Originating::Stated)
        );
        assert_eq!(
            check_sent(stated("001-01"), &one, None, None),
            Err(ForeignNetwork::Header)
        );
        assert_eq!(check_sent(none(), &one, None, Some("s")), add("999-70"));
        assert_eq!(
            check_sent(none(), &two, Some(&two[1]), Some("sepp.home.example")),
            add("999-071; src: SEPP-sepp.home.example")
        );
        assert_eq!(
            check_sent(none(), &two, None, Some("s")),
            Ok(Originating::Unknown)
        );
        assert_eq!(
            check_sent(none(), &[], None, None),
            Ok(Originating::Unknown)
        );
    }
}
