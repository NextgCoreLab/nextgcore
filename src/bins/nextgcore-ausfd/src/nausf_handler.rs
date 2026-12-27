//! NAUSF Authentication helpers
//!
//! Port of src/ausf/nausf-handler.c.
//!
//! NOTE (ausfd-10): the live `nausf-auth` HTTP path is served directly by
//! `ausf_sbi_request_handler` in `app`, which is the single source of truth
//! for the wire behaviour (response shaping, RES*-vs-XRES* decision, key
//! disclosure). It uses the pure helpers below. The C port's FSM-routed
//! `ausf_nausf_auth_handle_*` functions were unreachable and re-took the AUSF
//! context lock their caller held (#654), so they were deleted.

/// Validate authentication info from request
pub fn validate_authentication_info(
    supi_or_suci: Option<&str>,
    serving_network_name: Option<&str>,
) -> Result<(), &'static str> {
    if supi_or_suci.is_none() || supi_or_suci.expect("value expected").is_empty() {
        return Err("No supiOrSuci");
    }

    if serving_network_name.is_none() || serving_network_name.expect("value expected").is_empty() {
        return Err("No servingNetworkName");
    }

    Ok(())
}

/// Validate the serving network name format (TS 24.501 §9.12.1 / TS 33.501
/// §6.1.1.4): `5G:mnc<3-digit MNC>.mcc<3-digit MCC>.3gppnetwork.org`, with an
/// optional `:NID` suffix for SNPN.
///
/// TS 33.501 §6.1.2: the AUSF shall check that the requesting AMF is entitled
/// to use the serving network name. The "5G:" prefix is the authentication
/// separation prefix that binds the AV to 5G (anti-bidding-down between
/// EPS and 5GS at AV level).
pub fn validate_serving_network_name(snn: &str) -> bool {
    let rest = match snn.strip_prefix("5G:mnc") {
        Some(r) => r,
        None => return false,
    };
    let (mnc, rest) = match rest.split_once(".mcc") {
        Some(p) => p,
        None => return false,
    };
    let (mcc, tail) = match rest.split_once('.') {
        Some(p) => p,
        None => return false,
    };
    let tail_ok = tail == "3gppnetwork.org" || tail.starts_with("3gppnetwork.org:");
    mnc.len() == 3
        && mcc.len() == 3
        && mnc.bytes().all(|b| b.is_ascii_digit())
        && mcc.bytes().all(|b| b.is_ascii_digit())
        && tail_ok
}

/// The name in the place of a serving network name for non-seamless WLAN offload (TS 33.501
/// Annex S.3.2 step 5): the Access Network Identity.
pub const NSWO_NETWORK: &str = "5G:NSWO";

/// Whether `snn` is a name for this authentication: [`NSWO_NETWORK`] with the NSWO indicator
/// `nswo`, and only then (TS 33.501 §14.1.2.1).
pub fn is_name_for(snn: &str, nswo: bool) -> bool {
    if nswo {
        snn == NSWO_NETWORK
    } else {
        validate_serving_network_name(snn)
    }
}

/// Validate confirmation data from request
pub fn validate_confirmation_data(res_star: Option<&str>) -> Result<(), &'static str> {
    if res_star.is_none() || res_star.expect("value expected").is_empty() {
        return Err("No ConfirmationData.resStar");
    }

    Ok(())
}

/// Compare the received RES* against the stored XRES* (ausfd-02).
///
/// TS 33.501 §6.1.3.2 step 11: "the AUSF shall compare the received RES* with
/// the stored XRES*. If the RES* and XRES* are equal, the AUSF shall consider
/// the authentication successful." (The HRES*/HXRES* comparison of step 9 is
/// the SEAF's job, not the AUSF's.)
///
/// The comparison is constant-time, so that a mismatching RES* cannot be
/// distinguished from a matching one by timing.
pub fn compare_res_star(res_star: &[u8], xres_star: &[u8]) -> bool {
    nextgcore_crypt::ct::ct_eq(res_star, xres_star)
}

/// Parse the MCC/MNC out of a serving network name (ausfd-05).
///
/// SNN format (TS 24.501 §9.12.1): `5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org[...]`.
/// Returns `(mcc, mnc)` as 3-character digit strings, or `None` if the SNN is
/// not a syntactically valid 5G SNN.
pub fn parse_snn_plmn(snn: &str) -> Option<(String, String)> {
    let rest = snn.strip_prefix("5G:mnc")?;
    let (mnc, rest) = rest.split_once(".mcc")?;
    let (mcc, tail) = rest.split_once('.')?;
    let tail_ok = tail == "3gppnetwork.org" || tail.starts_with("3gppnetwork.org:");
    if mnc.len() == 3
        && mcc.len() == 3
        && mnc.bytes().all(|b| b.is_ascii_digit())
        && mcc.bytes().all(|b| b.is_ascii_digit())
        && tail_ok
    {
        Some((mcc.to_string(), mnc.to_string()))
    } else {
        None
    }
}

/// Left-pad a 2-digit MNC to the 3-digit form used inside an SNN.
pub fn normalize_mnc3(mnc: &str) -> String {
    if mnc.len() == 2 {
        format!("0{mnc}")
    } else {
        mnc.to_string()
    }
}

/// A PLMN or, with a NID, an SNPN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    mcc: String,
    /// 3 digits, as in a serving network name
    mnc: String,
    /// In lower case
    nid: Option<String>,
}

impl Network {
    fn new(mcc: &str, mnc: &str, nid: Option<&str>) -> Option<Self> {
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        let valid = mcc.len() == 3 && matches!(mnc.len(), 2 | 3) && digits(mcc) && digits(mnc);
        valid.then(|| Self {
            mcc: mcc.to_string(),
            mnc: normalize_mnc3(mnc),
            nid: nid.map(str::to_ascii_lowercase),
        })
    }

    /// The network a serving network name names (TS 24.501 §9.12.1).
    fn of_serving_network_name(snn: &str) -> Option<Self> {
        let (mcc, mnc) = parse_snn_plmn(snn)?;
        let nid = snn.split_once("3gppnetwork.org:").map(|(_, nid)| nid);
        Self::new(&mcc, &mnc, nid)
    }

    /// `MCC-MNC` or `MCC-MNC-NID`, the NID 11 hexadecimal digits.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('-');
        let (mcc, mnc, nid) = (parts.next()?, parts.next()?, parts.next());
        let nid_ok =
            nid.is_none_or(|nid| nid.len() == 11 && nid.bytes().all(|b| b.is_ascii_hexdigit()));
        if parts.next().is_some() || !nid_ok {
            return None;
        }
        Self::new(mcc, mnc, nid)
    }

    /// The value of a `3gpp-Sbi-Originating-Network-Id` header (TS 29.500
    /// §5.2.3.2.15). A list of values names no single network.
    fn of_header(value: &str) -> Option<Self> {
        if value.contains(',') {
            return None;
        }
        Self::parse(value.split(';').next()?.trim())
    }

    /// A `PlmnId` or `PlmnIdNid` claim.
    fn of_claim(claim: &serde_json::Value) -> Option<Self> {
        let nid = match claim.get("nid") {
            Some(nid) => Some(nid.as_str()?),
            None => None,
        };
        Self::new(
            claim.get("mcc")?.as_str()?,
            claim.get("mnc")?.as_str()?,
            nid,
        )
    }

    fn same_plmn(&self, other: &Self) -> bool {
        self.mcc == other.mcc && self.mnc == other.mnc
    }
}

/// What tells the network of the AMF that asks for an authentication.
#[derive(Debug, Default)]
pub struct Requester<'a> {
    /// The `3gpp-Sbi-Originating-Network-Id` header
    pub header: Option<&'a str>,
    /// The claims of its access token, which was verified
    pub claims: Option<&'a serde_json::Value>,
}

/// Why the AMF may not use the serving network name `snn` (TS 33.501 §6.1.2).
/// `None`: it may.
///
/// Everything that tells its network must fit the name. An access token tells
/// the PLMN in `consumerPlmnId` and the SNPN in `consumerSnpnId` (TS 29.510
/// §6.3.5.2.4); the first says nothing about a NID. Without any of them the
/// name must be one of `configured`, if there are any.
pub fn refuse_serving_network(
    snn: &str,
    requester: &Requester<'_>,
    configured: &[Network],
) -> Option<&'static str> {
    let Some(named) = Network::of_serving_network_name(snn) else {
        return Some("the serving network name names no network");
    };
    let claim = |name: &str| requester.claims.and_then(|claims| claims.get(name));
    let (plmn, snpn) = (claim("consumerPlmnId"), claim("consumerSnpnId"));
    if requester
        .header
        .is_some_and(|value| Network::of_header(value).as_ref() != Some(&named))
    {
        return Some("3gpp-Sbi-Originating-Network-Id names another network");
    }
    if plmn.is_some_and(|claim| !Network::of_claim(claim).is_some_and(|p| p.same_plmn(&named))) {
        return Some("consumerPlmnId of the access token names another PLMN");
    }
    if snpn.is_some_and(|claim| Network::of_claim(claim).as_ref() != Some(&named)) {
        return Some("consumerSnpnId of the access token names another SNPN");
    }
    let told = requester.header.is_some() || plmn.is_some() || snpn.is_some();
    if !told && !configured.is_empty() && !configured.contains(&named) {
        return Some("it is not one of ausf.serving_networks");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_authentication_info() {
        // Valid case
        assert!(validate_authentication_info(
            Some("suci-0-001-01-0000-0-0-0000000001"),
            Some("5G:mnc001.mcc001.3gppnetwork.org")
        )
        .is_ok());

        // Missing supi_or_suci
        assert!(
            validate_authentication_info(None, Some("5G:mnc001.mcc001.3gppnetwork.org")).is_err()
        );

        // Empty supi_or_suci
        assert!(
            validate_authentication_info(Some(""), Some("5G:mnc001.mcc001.3gppnetwork.org"))
                .is_err()
        );

        // Missing serving_network_name
        assert!(
            validate_authentication_info(Some("suci-0-001-01-0000-0-0-0000000001"), None).is_err()
        );

        // Empty serving_network_name
        assert!(
            validate_authentication_info(Some("suci-0-001-01-0000-0-0-0000000001"), Some(""))
                .is_err()
        );
    }

    #[test]
    fn test_validate_serving_network_name() {
        assert!(validate_serving_network_name(
            "5G:mnc001.mcc001.3gppnetwork.org"
        ));
        assert!(validate_serving_network_name(
            "5G:mnc093.mcc208.3gppnetwork.org"
        ));
        // SNPN NID suffix
        assert!(validate_serving_network_name(
            "5G:mnc001.mcc001.3gppnetwork.org:000000125"
        ));

        // Missing 5G: separation prefix (anti-bidding-down)
        assert!(!validate_serving_network_name(
            "mnc001.mcc001.3gppnetwork.org"
        ));
        // EPS-style SNN must be rejected
        assert!(!validate_serving_network_name(
            "EPS:mnc001.mcc001.3gppnetwork.org"
        ));
        // 2-digit MNC (must be 0-padded to 3)
        assert!(!validate_serving_network_name(
            "5G:mnc01.mcc001.3gppnetwork.org"
        ));
        // Non-digit MCC
        assert!(!validate_serving_network_name(
            "5G:mnc001.mccABC.3gppnetwork.org"
        ));
        // Wrong domain
        assert!(!validate_serving_network_name("5G:mnc001.mcc001.evil.org"));
        assert!(!validate_serving_network_name(""));
    }

    #[test]
    fn a_name_is_for_one_kind_of_authentication_2657() {
        let network = "5G:mnc001.mcc001.3gppnetwork.org";
        for (name, nswo, fits) in [
            (network, false, true),
            (network, true, false),
            (NSWO_NETWORK, true, true),
            (NSWO_NETWORK, false, false),
            ("5G:NSWO:000000125", true, false),
            ("5g:nswo", true, false),
            ("NSWO", true, false),
        ] {
            assert_eq!(is_name_for(name, nswo), fits, "{name} {nswo}");
        }
    }

    #[test]
    fn test_validate_confirmation_data() {
        // Valid case
        assert!(validate_confirmation_data(Some("0123456789abcdef0123456789abcdef")).is_ok());

        // Missing res_star
        assert!(validate_confirmation_data(None).is_err());

        // Empty res_star
        assert!(validate_confirmation_data(Some("")).is_err());
    }

    #[test]
    fn test_compare_res_star() {
        let res_star = [0x01, 0x02, 0x03, 0x04];
        let xres_star_match = [0x01, 0x02, 0x03, 0x04];
        let xres_star_no_match = [0x01, 0x02, 0x03, 0x05];

        assert!(compare_res_star(&res_star, &xres_star_match));
        assert!(!compare_res_star(&res_star, &xres_star_no_match));
    }

    #[test]
    fn test_compare_res_star_constant_time_xres() {
        // ausfd-02: seed a 16-byte XRES*, an exactly-matching RES* succeeds.
        let xres_star: [u8; 16] = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2,
            0xe1, 0xf0,
        ];
        let res_star = xres_star;
        assert!(
            compare_res_star(&res_star, &xres_star),
            "exact match -> true"
        );

        // Flip a single byte -> failure.
        let mut wrong = xres_star;
        wrong[7] ^= 0x01;
        assert!(
            !compare_res_star(&wrong, &xres_star),
            "one-byte flip -> false"
        );

        // Length mismatch -> false (no panic).
        assert!(!compare_res_star(&xres_star[..8], &xres_star));
        // Empty vs non-empty -> false.
        assert!(!compare_res_star(&[], &xres_star));
    }

    #[test]
    fn test_parse_snn_plmn() {
        // ausfd-05: extract (mcc, mnc) from a valid SNN.
        assert_eq!(
            parse_snn_plmn("5G:mnc093.mcc208.3gppnetwork.org"),
            Some(("208".to_string(), "093".to_string()))
        );
        // SNPN NID suffix still parses.
        assert_eq!(
            parse_snn_plmn("5G:mnc001.mcc001.3gppnetwork.org:000000125"),
            Some(("001".to_string(), "001".to_string()))
        );
        // Malformed / non-5G SNNs do not parse.
        assert_eq!(parse_snn_plmn("EPS:mnc001.mcc001.3gppnetwork.org"), None);
        assert_eq!(parse_snn_plmn("5G:mnc01.mcc001.3gppnetwork.org"), None);
        assert_eq!(parse_snn_plmn(""), None);
    }

    /// #2650: each source of the AMF's network, alone and with the others.
    #[test]
    fn the_serving_network_name_fits_the_requester_2650() {
        const PLMN: &str = "5G:mnc070.mcc999.3gppnetwork.org";
        const SNPN: &str = "5G:mnc070.mcc999.3gppnetwork.org:000007ed9d5";
        let list = |names: &[&str]| -> Vec<Network> {
            names.iter().map(|n| Network::parse(n).unwrap()).collect()
        };
        let plmn =
            |mcc: &str, mnc: &str| serde_json::json!({"consumerPlmnId": {"mcc": mcc, "mnc": mnc}});
        let snpn = |nid: &str| serde_json::json!({"consumerSnpnId": {"mcc": "999", "mnc": "70", "nid": nid}});
        let none = serde_json::json!({});
        // name, header, claims, allowed
        let cases = [
            // both absent
            (PLMN, None, none.clone(), true),
            // the header: 2 or 3 digits of MNC, and what a SEPP adds
            (PLMN, Some("999-70"), none.clone(), true),
            (PLMN, Some("999-070"), none.clone(), true),
            (
                PLMN,
                Some("999-70; src: SEPP-sepp.example.org"),
                none.clone(),
                true,
            ),
            (PLMN, Some("999-71"), none.clone(), false),
            (PLMN, Some("999-700"), none.clone(), false),
            (PLMN, Some("001-70"), none.clone(), false),
            // malformed, repeated
            (PLMN, Some(""), none.clone(), false),
            (PLMN, Some("999"), none.clone(), false),
            (PLMN, Some("999-7"), none.clone(), false),
            (PLMN, Some("999-70-"), none.clone(), false),
            (PLMN, Some("99970"), none.clone(), false),
            (PLMN, Some("999-70, 001-01"), none.clone(), false),
            (
                PLMN,
                Some("999-70; src: SCP-a.b, 001-01"),
                none.clone(),
                false,
            ),
            // an SNPN is not the PLMN it takes its ID from
            (SNPN, Some("999-70-000007ed9d5"), none.clone(), true),
            (SNPN, Some("999-70-000007ED9D5"), none.clone(), true),
            (SNPN, Some("999-70-000007ed9d6"), none.clone(), false),
            (SNPN, Some("999-70"), none.clone(), false),
            (PLMN, Some("999-70-000007ed9d5"), none.clone(), false),
            // the token
            (PLMN, None, plmn("999", "70"), true),
            (PLMN, None, plmn("999", "070"), true),
            (PLMN, None, plmn("999", "71"), false),
            (PLMN, None, plmn("", ""), false),
            (
                PLMN,
                None,
                serde_json::json!({"consumerPlmnId": "99970"}),
                false,
            ),
            (SNPN, None, plmn("999", "70"), true),
            (SNPN, None, snpn("000007ed9d5"), true),
            (SNPN, None, snpn("000007ed9d6"), false),
            (PLMN, None, snpn("000007ed9d5"), false),
            // both: each must fit
            (PLMN, Some("999-70"), plmn("999", "70"), true),
            (PLMN, Some("999-70"), plmn("001", "01"), false),
            (PLMN, Some("001-01"), plmn("999", "70"), false),
            // not a claim of an access token
            (
                PLMN,
                None,
                serde_json::json!({"plmnList": [{"mcc": "001", "mnc": "01"}]}),
                true,
            ),
        ];
        for (snn, header, claims, allowed) in &cases {
            let requester = Requester {
                header: *header,
                claims: Some(claims),
            };
            let refused = refuse_serving_network(snn, &requester, &[]);
            assert_eq!(refused.is_none(), *allowed, "{snn} {header:?} {claims}");
            // The configured list counts only when nothing tells the network.
            let told = header.is_some() || claims.get("plmnList").is_none() && *claims != none;
            let refused = refuse_serving_network(snn, &requester, &list(&["001-01"]));
            assert_eq!(
                refused.is_none(),
                told && *allowed,
                "{snn} {header:?} {claims}"
            );
        }
        let nobody = Requester::default();
        for (snn, names, allowed) in [
            (PLMN, &["001-01", "999-70"][..], true),
            (SNPN, &["999-70"], false),
            (SNPN, &["999-70-000007ed9d5"], true),
            (PLMN, &["999-70-000007ed9d5"], false),
        ] {
            let refused = refuse_serving_network(snn, &nobody, &list(names));
            assert_eq!(refused.is_none(), allowed, "{snn} {names:?}");
        }
    }
}
