//! #2323: the location accuracy an AF gets on a T8 `LOCATION_REPORTING`
//! subscription, and the AMF filter that delivers it.
//!
//! The AF asks with `accuracy` (TS 29.122 Table 5.3.2.1.2-1, enumeration
//! `Accuracy` §5.3.2.4.7): `CGI_ECGI` is cell level, `TA_RA` TA level; TS 29.522
//! §4.4.2 makes CGI_ECGI, TA_RA, GEO_AREA and CIVIC_ADDR the 5G values. TS 29.122
//! §4.4.2.2.1 has the NEF, "based on operator policies, ... map the accuracy into
//! permissible granularity for the location reporting event".
//!
//! The operator policy here is `nef.cell_location_afs`: the verified AF
//! identities that may have cell level. It is empty by default, so no AF gets
//! more than TA changes until an operator names it.
//!
//! What the NEF can deliver is the AMF's: cell level (a cell change, under the
//! LOCATION_REPORT filter `[TAI, CELL_ID]`, TS 29.518 Table 6.2.6.2.3-1,
//! `LocationFilter` §6.2.6.3.5) or TA level (no filter: TA changes only). It uses
//! no GMLC, so a geographic or civic location is never delivered. Per request:
//!
//! - no `accuracy`, or TA_RA: TA level; the subscribe body is unchanged.
//! - CGI_ECGI, GEO_AREA or CIVIC_ADDR (#2433): the finest level the policy permits
//!   that caller. A listed AF gets cell level, which is the request itself for
//!   CGI_ECGI and is mapped to CGI_ECGI for GEO_AREA and CIVIC_ADDR. Any other
//!   caller (an unlisted AF, or one this NEF did not verify) is mapped to TA_RA.
//!   The 201 body and the stored subscription carry the accuracy applied, so the
//!   AF is told what it got.
//! - any other value, a string or not: refused 400 `OPTIONAL_IE_INCORRECT`, with
//!   `invalidParams` naming `accuracy` (TS 29.122 Table 5.2.6-1, "incorrect
//!   parameters"; TS 29.500 Table 5.2.7.2-1). ENODEB, PLMN and TWAN_ID are not
//!   applicable to 5G (TS 29.522 §4.4.2), and a value this release does not define
//!   is not one of the four that are. Nothing is subscribed.
//!
//! `accuracy` means nothing for another monitoring type and is ignored there.

use serde_json::Value;

/// The config key, under the `nef:` block, of the AFs allowed cell level.
pub(crate) const CELL_LOCATION_AFS_KEY: &str = "cell_location_afs";

/// `nef.cell_location_afs` from the config root: the AF identities (as this NEF
/// verifies them: the OAuth2 `sub` or the client certificate's NF instance) that
/// may have cell-level location reports. Absent or null: none. Anything but a
/// list of non-empty strings fails startup, so a typo cannot grant or silently
/// withhold cell level.
pub(crate) fn cell_location_afs_from_root(root: &serde_yaml::Value) -> Result<Vec<String>, String> {
    let Some(value) = root
        .get("nef")
        .and_then(|nef| nef.get(CELL_LOCATION_AFS_KEY))
    else {
        return Ok(Vec::new());
    };
    let items = match value {
        serde_yaml::Value::Null => return Ok(Vec::new()),
        serde_yaml::Value::Sequence(items) => items,
        other => {
            return Err(format!(
                "nef.{CELL_LOCATION_AFS_KEY} must be a list of AF identities, got {other:?}"
            ))
        }
    };
    let mut afs = Vec::with_capacity(items.len());
    for item in items {
        match item.as_str().map(str::trim) {
            Some(id) if !id.is_empty() => {
                if !afs.iter().any(|a| a == id) {
                    afs.push(id.to_string());
                }
            }
            _ => {
                return Err(format!(
                    "nef.{CELL_LOCATION_AFS_KEY} entries must be non-empty strings, got {item:?}"
                ))
            }
        }
    }
    Ok(afs)
}

/// The `accuracy` value for cell level.
pub(crate) const CELL_LEVEL: &str = "CGI_ECGI";
/// The `accuracy` value for TA level, what an unlisted AF's CGI_ECGI maps to.
pub(crate) const TA_LEVEL: &str = "TA_RA";

/// What the NEF grants a subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grant {
    /// Whether the AMF is asked for cell changes.
    pub cell: bool,
    /// The accuracy the NEF mapped the request to, when it differs from the
    /// requested one (the 201 body and the stored subscription carry it).
    pub mapped_to: Option<&'static str>,
}

impl Grant {
    /// The subscribe body as before #2323: TA changes, nothing mapped.
    const UNCHANGED: Self = Self {
        cell: false,
        mapped_to: None,
    };

    /// The `locationFilterList` of the AMF's LOCATION_REPORT event, or `None` to
    /// leave it out (the AMF's default, TA changes).
    pub fn location_filters(&self) -> Option<&'static [&'static str]> {
        self.cell.then_some(&["TAI", "CELL_ID"])
    }
}

/// The `accuracy` values TS 29.522 §4.4.2 makes applicable to 5G event
/// monitoring.
pub(crate) const APPLICABLE_5G: [&str; 4] = [CELL_LEVEL, TA_LEVEL, "GEO_AREA", "CIVIC_ADDR"];

/// Decide the grant for a create request `data` of `monitoring_type` from
/// `caller` (the identity this NEF verified, `None` when it verified none),
/// under the allow-list `allowed`. `Err` is the 400 `invalidParams` reason for an
/// `accuracy` that is not one of [`APPLICABLE_5G`].
pub(crate) fn grant(
    data: &Value,
    monitoring_type: &str,
    caller: Option<&str>,
    allowed: &[String],
) -> Result<Grant, String> {
    if monitoring_type != "LOCATION_REPORTING" {
        return Ok(Grant::UNCHANGED);
    }
    let accuracy = match data.get("accuracy") {
        None | Some(Value::Null) => return Ok(Grant::UNCHANGED),
        Some(Value::String(s)) => s.as_str(),
        Some(other) => {
            return Err(format!(
                "must be a TS 29.122 Accuracy string (one of {APPLICABLE_5G:?} in 5G), got {other}"
            ))
        }
    };
    if accuracy == TA_LEVEL {
        return Ok(Grant::UNCHANGED);
    }
    if !APPLICABLE_5G.contains(&accuracy) {
        return Err(format!(
            "{accuracy:?} is not applicable to 5G event monitoring (TS 29.522 §4.4.2: one of \
             {APPLICABLE_5G:?})"
        ));
    }
    if caller.is_some_and(|id| allowed.iter().any(|a| a == id)) {
        Ok(Grant {
            cell: true,
            mapped_to: (accuracy != CELL_LEVEL).then_some(CELL_LEVEL),
        })
    } else {
        Ok(Grant {
            cell: false,
            mapped_to: Some(TA_LEVEL),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(accuracy: Value) -> Value {
        serde_json::json!({
            "monitoringType": "LOCATION_REPORTING",
            "notificationDestination": "http://af.example.com/n",
            "accuracy": accuracy,
        })
    }

    fn listed() -> Vec<String> {
        vec!["af-cell".to_string()]
    }

    #[test]
    fn only_a_listed_verified_af_gets_cell_level_2323() {
        let cgi = body(serde_json::json!("CGI_ECGI"));
        let g = grant(&cgi, "LOCATION_REPORTING", Some("af-cell"), &listed()).unwrap();
        assert_eq!(
            g,
            Grant {
                cell: true,
                mapped_to: None
            }
        );
        assert_eq!(g.location_filters(), Some(&["TAI", "CELL_ID"][..]));
        for caller in [Some("af-other"), None, Some("AF-CELL"), Some("af-cell ")] {
            let g = grant(&cgi, "LOCATION_REPORTING", caller, &listed()).unwrap();
            assert_eq!(
                g,
                Grant {
                    cell: false,
                    mapped_to: Some("TA_RA")
                },
                "{caller:?}"
            );
            assert_eq!(g.location_filters(), None);
        }
        // An empty list (the default) grants cell level to no one.
        let g = grant(&cgi, "LOCATION_REPORTING", Some("af-cell"), &[]).unwrap();
        assert_eq!(g.mapped_to, Some("TA_RA"));
    }

    #[test]
    fn other_requests_are_unchanged_2323() {
        for data in [
            serde_json::json!({ "monitoringType": "LOCATION_REPORTING" }),
            body(Value::Null),
            body(serde_json::json!("TA_RA")),
        ] {
            let g = grant(&data, "LOCATION_REPORTING", Some("af-cell"), &listed()).unwrap();
            assert_eq!(g, Grant::UNCHANGED, "{data}");
        }
        // accuracy means nothing for another monitoring type.
        let g = grant(
            &body(serde_json::json!("CGI_ECGI")),
            "UE_REACHABILITY",
            Some("af-cell"),
            &listed(),
        )
        .unwrap();
        assert_eq!(g, Grant::UNCHANGED);
    }

    /// #2433: GEO_AREA and CIVIC_ADDR get the finest level the policy permits:
    /// cell level (said as CGI_ECGI) for a listed AF, TA_RA for anyone else.
    #[test]
    fn geo_and_civic_get_the_permitted_level_and_say_so_2433() {
        for asked in ["GEO_AREA", "CIVIC_ADDR"] {
            let data = body(serde_json::json!(asked));
            let g = grant(&data, "LOCATION_REPORTING", Some("af-cell"), &listed()).unwrap();
            assert_eq!(
                g,
                Grant {
                    cell: true,
                    mapped_to: Some("CGI_ECGI")
                },
                "{asked}"
            );
            for caller in [Some("af-other"), None] {
                let g = grant(&data, "LOCATION_REPORTING", caller, &listed()).unwrap();
                assert_eq!(
                    g,
                    Grant {
                        cell: false,
                        mapped_to: Some("TA_RA")
                    },
                    "{asked} {caller:?}"
                );
            }
        }
    }

    /// #2433: a value that is not one of the four 5G ones is refused, whoever
    /// asks: the 4G-only ones (TS 29.522 §4.4.2) and any undefined string.
    #[test]
    fn a_value_not_applicable_to_5g_is_refused_2433() {
        for bad in ["ENODEB", "PLMN", "TWAN_ID", "cgi_ecgi", "", "CELL"] {
            let e = grant(
                &body(serde_json::json!(bad)),
                "LOCATION_REPORTING",
                Some("af-cell"),
                &listed(),
            )
            .expect_err(bad);
            assert!(e.contains("not applicable to 5G"), "{e}");
        }
        // Not for another monitoring type, where accuracy means nothing.
        assert_eq!(
            grant(
                &body(serde_json::json!("PLMN")),
                "UE_REACHABILITY",
                None,
                &[]
            ),
            Ok(Grant::UNCHANGED)
        );
    }

    #[test]
    fn a_non_string_accuracy_is_refused_2323() {
        for bad in [
            serde_json::json!(1),
            serde_json::json!(["CGI_ECGI"]),
            serde_json::json!({ "v": "CGI_ECGI" }),
            serde_json::json!(true),
        ] {
            assert!(grant(
                &body(bad.clone()),
                "LOCATION_REPORTING",
                Some("af-cell"),
                &listed()
            )
            .is_err());
        }
    }

    #[test]
    fn the_allow_list_config_2323() {
        let root = |text: &str| serde_yaml::from_str::<serde_yaml::Value>(text).unwrap();
        assert_eq!(
            cell_location_afs_from_root(&serde_yaml::Value::Null),
            Ok(vec![])
        );
        assert_eq!(
            cell_location_afs_from_root(&root("logger: {}\n")),
            Ok(vec![])
        );
        assert_eq!(cell_location_afs_from_root(&root("nef: {}\n")), Ok(vec![]));
        assert_eq!(
            cell_location_afs_from_root(&root("nef:\n  cell_location_afs:\n")),
            Ok(vec![])
        );
        assert_eq!(
            cell_location_afs_from_root(&root(
                "nef:\n  cell_location_afs: [af-1, ' af-2 ', af-1]\n"
            )),
            Ok(vec!["af-1".to_string(), "af-2".to_string()])
        );
        for bad in [
            "nef:\n  cell_location_afs: af-1\n",
            "nef:\n  cell_location_afs: [af-1, '']\n",
            "nef:\n  cell_location_afs: [af-1, 7]\n",
            "nef:\n  cell_location_afs: [~]\n",
            "nef:\n  cell_location_afs: {af-1: true}\n",
        ] {
            assert!(cell_location_afs_from_root(&root(bad)).is_err(), "{bad}");
        }
    }
}
