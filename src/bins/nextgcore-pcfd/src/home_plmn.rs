//! The home PLMN of a subscriber, which names the UE policy sections of its PCF
//! (#2855). TS 29.525 §4.2.2.2.1.0: the PLMN ID part of a UPSI is "the PLMN ID of
//! the PLMN or SNPN of the PCF which provides the UE policies (i.e, the PLMN ID
//! derived from the SUPI)". A UE refuses a URSP whose section names another PLMN
//! (TS 24.501 §D.2.1.6 a).
//!
//! An IMSI does not tell how many digits its MNC has. In order:
//!
//! 1. the operator's list `pcf.policy.home_plmns`, the longest match;
//! 2. the serving PLMN, when the SUPI begins with it: the UE is at home;
//! 3. three digits for the MCCs whose networks use them, else two.

use std::sync::RwLock;

/// `(mcc, mnc)` as decimal digits; the MNC's width is significant.
pub type Plmn = (String, String);

/// `pcf.policy.home_plmns`, written once at start-up.
static HOME_PLMNS: RwLock<Vec<Plmn>> = RwLock::new(Vec::new());

/// Put `plmns` in force.
pub fn set(plmns: Vec<Plmn>) {
    *HOME_PLMNS.write().unwrap_or_else(|e| e.into_inner()) = plmns;
}

/// The setting a config root states: `pcf.policy.home_plmns`, a list of
/// `{mcc, mnc}` with quoted digits. Absent or null is an empty list. Anything else
/// is an error, and start-up fails on it: unquoted, digits are a number.
pub fn from_config_root(root: &serde_yaml::Value) -> Result<Vec<Plmn>, String> {
    let Some(v) = root
        .get("pcf")
        .and_then(|p| p.get("policy"))
        .and_then(|p| p.get("home_plmns"))
        .filter(|v| !v.is_null())
    else {
        return Ok(Vec::new());
    };
    let list = v
        .as_sequence()
        .ok_or_else(|| format!("pcf.policy.home_plmns: {v:?} is not a list"))?;
    list.iter()
        .map(|entry| {
            let digits = |key: &str, lengths: std::ops::RangeInclusive<usize>| {
                entry
                    .get(key)
                    .and_then(|d| d.as_str())
                    .filter(|d| lengths.contains(&d.len()))
                    .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
                    .map(str::to_string)
            };
            digits("mcc", 3..=3)
                .zip(digits("mnc", 2..=3))
                .ok_or_else(|| {
                    format!(
                        "pcf.policy.home_plmns: {entry:?} is not an mcc of 3 and an mnc of 2 or \
                         3 quoted digits"
                    )
                })
        })
        .collect()
}

/// The home PLMN of `supi`; `serving` is the PLMN the UE is registered in. A SUPI
/// that names no PLMN (an NAI of an SNPN with a realm of its own, a GCI, a GLI) is
/// a subscriber of the network it is served by, so that is `serving`.
pub fn of(supi: &str, serving: Option<Plmn>) -> Option<Plmn> {
    let configured = HOME_PLMNS.read().unwrap_or_else(|e| e.into_inner()).clone();
    derive(supi, serving, &configured)
}

fn derive(supi: &str, serving: Option<Plmn>, configured: &[Plmn]) -> Option<Plmn> {
    let known = |matches: &dyn Fn(&Plmn) -> bool| {
        configured
            .iter()
            .filter(|p| matches(p))
            .max_by_key(|p| p.1.len())
            .or_else(|| serving.as_ref().filter(|p| matches(p)))
            .cloned()
    };
    if let Some(imsi) = supi.strip_prefix("imsi-") {
        if let Some((mcc, rest)) = imsi.split_at_checked(3) {
            let width = mnc_width(mcc);
            if let Some(mnc) = rest.get(..width).filter(|_| all_digits(mcc)) {
                if all_digits(mnc) {
                    return known(&|p| {
                        imsi.strip_prefix(p.0.as_str())
                            .is_some_and(|r| r.starts_with(p.1.as_str()))
                    })
                    .or_else(|| Some((mcc.to_string(), mnc.to_string())));
                }
            }
        }
    }
    if let Some((mcc, mnc3)) = supi.strip_prefix("nai-").and_then(realm_plmn) {
        // TS 23.003 §28.2: a two-digit MNC is written with a leading zero.
        return known(&|p| p.0 == mcc && format!("{:0>3}", p.1) == mnc3).or_else(|| {
            let two = mnc3.strip_prefix('0').filter(|_| mnc_width(mcc) == 2);
            Some((mcc.to_string(), two.unwrap_or(mnc3).to_string()))
        });
    }
    serving
}

/// The `mnc<3 digits>.mcc<3 digits>` labels of an NAI's realm.
fn realm_plmn(nai: &str) -> Option<(&str, &str)> {
    let (_, realm) = nai.rsplit_once('@')?;
    let label = |prefix: &str| {
        realm
            .split('.')
            .find_map(|l| l.strip_prefix(prefix))
            .filter(|d| d.len() == 3 && all_digits(d))
    };
    Some((label("mcc")?, label("mnc")?))
}

fn all_digits(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit())
}

/// How many digits the MNCs of `mcc` have when nothing else tells (ITU-T E.212
/// assignments). `pcf.policy.home_plmns` is for a network this is wrong for.
fn mnc_width(mcc: &str) -> usize {
    match mcc {
        "302" | "310" | "311" | "312" | "313" | "314" | "315" | "316" | "334" | "338" | "342"
        | "344" | "346" | "348" | "352" | "354" | "356" | "358" | "360" | "365" | "366" | "376"
        | "708" | "722" | "732" | "750" => 3,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plmn(mcc: &str, mnc: &str) -> Plmn {
        (mcc.to_string(), mnc.to_string())
    }

    #[test]
    fn the_home_plmn_comes_from_the_supi_2855() {
        let visited = || Some(plmn("262", "01"));
        // The issue: a roaming UE. The section names the home network.
        assert_eq!(
            derive("imsi-001010000028550", visited(), &[]),
            Some(plmn("001", "01"))
        );
        // At home, the serving PLMN tells the width of the MNC.
        assert_eq!(
            derive("imsi-999700000000001", Some(plmn("999", "700")), &[]),
            Some(plmn("999", "700"))
        );
        assert_eq!(
            derive("imsi-999700000000001", None, &[]),
            Some(plmn("999", "70"))
        );
        // Abroad, the configuration does, before anything else.
        assert_eq!(
            derive("imsi-999700000000001", visited(), &[plmn("999", "700")]),
            Some(plmn("999", "700"))
        );
        assert_eq!(
            derive(
                "imsi-999700000000001",
                Some(plmn("999", "700")),
                &[plmn("999", "70")]
            ),
            Some(plmn("999", "70"))
        );
        // A network known for three digits.
        assert_eq!(
            derive("imsi-310260000000001", visited(), &[]),
            Some(plmn("310", "260"))
        );
        // An NAI with the operator's realm, its MNC padded.
        assert_eq!(
            derive("nai-u1@5gc.mnc015.mcc234.3gppnetwork.org", visited(), &[]),
            Some(plmn("234", "15"))
        );
        // An SNPN subscriber with another realm, and a SUPI that is not an IMSI.
        assert_eq!(derive("nai-u1@factory.example", visited(), &[]), visited());
        assert_eq!(derive("imsi-1", visited(), &[]), visited());
        assert_eq!(derive("nai-u1@factory.example", None, &[]), None);
    }

    #[test]
    fn the_setting_is_a_list_of_quoted_digits_2855() {
        let parse = |yaml: &str| from_config_root(&serde_yaml::from_str(yaml).unwrap());
        assert_eq!(parse("pcf: {}"), Ok(vec![]));
        assert_eq!(parse("pcf: { policy: { home_plmns: ~ } }"), Ok(vec![]));
        assert_eq!(
            parse(r#"pcf: { policy: { home_plmns: [{ mcc: "001", mnc: "01" }] } }"#),
            Ok(vec![plmn("001", "01")])
        );
        for bad in [
            "001-01",
            r#"[{ mcc: "001", mnc: 70 }]"#,
            r#"[{ mcc: "01", mnc: "01" }]"#,
            r#"[{ mcc: "001" }]"#,
            r#"[{ mcc: "001", mnc: "1a" }]"#,
        ] {
            let err = parse(&format!("pcf: {{ policy: {{ home_plmns: {bad} }} }}")).expect_err(bad);
            assert!(err.contains("pcf.policy.home_plmns"), "{bad}: {err}");
        }
    }
}
