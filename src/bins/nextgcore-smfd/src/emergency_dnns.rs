//! `smf.emergency_dnns` (#2670): the DNNs of emergency services, as `pcf.policy.emergency_dnns`.
//!
//! In 5GS the request type says that a session is an emergency one. A Create Session Request
//! (TS 29.274 §7.2.1) has no such type, so for EPS this list is all that tells it.

use crate::event_exposure::split_dnn;

/// The list when the setting is absent.
pub fn default() -> Vec<String> {
    vec!["sos".to_string()]
}

/// Checks `smf.emergency_dnns`. An empty list makes no DNN an emergency one.
pub fn parse(yaml: Option<Vec<String>>) -> Result<Vec<String>, String> {
    let dnns = yaml.unwrap_or_else(default);
    if dnns.iter().any(|dnn| dnn.trim().is_empty()) {
        return Err("has an empty DNN".to_string());
    }
    Ok(dnns)
}

/// Whether `dnn` is in `list`, by its Network Identifier (TS 23.003 §9.1) and in any case.
fn is_in(list: &[String], dnn: &str) -> bool {
    let of = split_dnn(dnn).0;
    list.iter().any(|e| split_dnn(e).0.eq_ignore_ascii_case(of))
}

/// Whether `dnn` is one of emergency services.
pub(crate) fn has(dnn: &str) -> bool {
    let ctx = crate::context::smf_self();
    let list = ctx.read().map(|ctx| ctx.emergency_dnns.clone());
    is_in(&list.unwrap_or_else(|_| default()), dnn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setting_and_its_comparison_2670() {
        let read = |yaml: &str| {
            let list = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
            parse(list)
        };
        assert_eq!(read("~").unwrap(), ["sos"]);
        assert_eq!(read("[sos, ims-sos]").unwrap(), ["sos", "ims-sos"]);
        assert!(read("[]").unwrap().is_empty());
        for wrong in ["sos", "['']", "[sos, ' ']", "[{a: 1}]"] {
            assert!(read(wrong).is_err(), "{wrong}");
        }

        let list = read("[sos, Help.mnc001.mcc001.gprs]").unwrap();
        for dnn in ["sos", "SOS", "sos.mnc001.mcc001.gprs", "help"] {
            assert!(is_in(&list, dnn), "{dnn}");
        }
        for dnn in ["", "internet", "sos2", "sos.example", "ims.sos"] {
            assert!(!is_in(&list, dnn), "{dnn}");
        }
        assert!(!is_in(&[], "sos"));
    }
}
