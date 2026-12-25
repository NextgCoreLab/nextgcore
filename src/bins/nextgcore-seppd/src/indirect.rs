//! Requests for an NF that the other PLMN selects (TS 29.500 §6.10.12.3): they name an
//! SCP of the target PLMN, or only the target PLMN, and no target NF.

use std::collections::HashMap;

use crate::context::{sepp_self, PlmnId, SeppNode};
use crate::n32c_build::PlmnIdJson;
use crate::peer_policy::plmn_from_digits;

/// The apiRoot of an SCP in the target PLMN (TS 29.500 §5.2.3.2.23).
pub const SCP_APIROOT: &str = "3gpp-sbi-scp-apiroot";
const DISCOVERY: &str = "3gpp-sbi-discovery-";
const TARGET_PLMN_LIST: &str = "3gpp-sbi-discovery-target-plmn-list";
const ROUTING_BINDING: &str = "3gpp-sbi-routing-binding";

fn header<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// The SCP that a request names.
pub fn named_scp(headers: &HashMap<String, String>) -> Option<&str> {
    header(headers, SCP_APIROOT)
}

/// Whether an SCP can select the target NF by these headers.
pub fn is_for_an_scp(headers: &HashMap<String, String>) -> bool {
    headers.keys().any(|name| {
        let name = name.to_ascii_lowercase();
        name == SCP_APIROOT || name == ROUTING_BINDING || name.starts_with(DISCOVERY)
    })
}

/// The PLMN IDs of `3gpp-Sbi-Discovery-target-plmn-list`: a JSON array of PlmnId (TS
/// 29.500 §5.2.3.2.7, TS 29.510 Table 6.2.3.2.3.1-1). Empty without the header.
fn target_plmns(headers: &HashMap<String, String>) -> Result<Vec<PlmnId>, String> {
    let Some(value) = header(headers, TARGET_PLMN_LIST) else {
        return Ok(Vec::new());
    };
    let bad = || "3gpp-Sbi-Discovery-target-plmn-list is no list of PLMN IDs".to_string();
    let list: Vec<PlmnIdJson> = serde_json::from_str(value).map_err(|_| bad())?;
    if list.is_empty() {
        return Err(bad());
    }
    list.iter()
        .map(|p| plmn_from_digits("target PLMN", &p.mcc, &p.mnc).map_err(|_| bad()))
        .collect()
}

/// Why there is no peer SEPP for a request without a target NF.
#[derive(Debug, PartialEq, Eq)]
pub enum NoPeer {
    /// It does not say which PLMN it is for.
    NotSaid,
    /// It says so in a way that is not valid.
    Invalid(String),
    /// No peer SEPP represents that PLMN.
    Unknown(String),
}

/// The peer SEPP of a request without a target NF: that of the PLMN in the target PLMN
/// list, else of the SCP that it names. Both must be of one peer.
pub fn peer_for(headers: &HashMap<String, String>) -> Result<SeppNode, NoPeer> {
    let plmns = target_plmns(headers).map_err(NoPeer::Invalid)?;
    let by_scp = named_scp(headers).map(crate::sbi_path::select_peer_for_target);
    let ctx = sepp_self();
    let by_plmn = match ctx.read() {
        Ok(context) => plmns
            .iter()
            .find_map(|p| context.node_find_by_plmn_id(p.mcc, p.mnc)),
        Err(_) => None,
    };
    match (by_plmn, by_scp) {
        (Some(one), Some(Ok(other))) if one.id != other.id => Err(NoPeer::Invalid(
            "3gpp-Sbi-Scp-apiRoot is not in the target PLMN".to_string(),
        )),
        (Some(node), _) => Ok(node),
        (None, _) if !plmns.is_empty() => {
            Err(NoPeer::Unknown("No peer SEPP for the target PLMN".into()))
        }
        (None, Some(node)) => node.map_err(NoPeer::Unknown),
        (None, None) => Err(NoPeer::NotSaid),
    }
}

/// Whether a request that came over N32-f is for this PLMN, as far as it says: a peer
/// SEPP must not reach a third PLMN through the SCP and the SEPP of this one.
pub fn is_for_this_plmn(headers: &HashMap<String, String>) -> bool {
    let Ok(plmns) = target_plmns(headers) else {
        return false;
    };
    let ctx = sepp_self();
    let Ok(context) = ctx.read() else {
        return false;
    };
    context.serving_plmn_ids.is_empty() || plmns.iter().all(|p| context.serves_plmn(p.mcc, p.mnc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(list: &[(&str, &str)]) -> HashMap<String, String> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn the_target_plmns_are_a_json_list() {
        let of =
            |value: &str| target_plmns(&headers(&[("3gpp-Sbi-Discovery-target-plmn-list", value)]));
        let two = r#"[{"mcc":"001","mnc":"01"},{"mcc":"310","mnc":"410"}]"#;
        assert_eq!(
            of(two).unwrap(),
            [PlmnId::new(1, 1, 2), PlmnId::new(310, 410, 3)]
        );
        assert_eq!(target_plmns(&headers(&[])).unwrap(), []);
        for bad in [
            "",
            "[]",
            "001-01",
            "{}",
            r#"[{"mcc":"1","mnc":"01"}]"#,
            r#"[{"mcc":"001"}]"#,
        ] {
            assert!(of(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_headers_for_an_scp() {
        for name in [
            "3gpp-Sbi-Scp-apiRoot",
            "3gpp-Sbi-Routing-Binding",
            "3GPP-SBI-DISCOVERY-target-nf-type",
        ] {
            assert!(is_for_an_scp(&headers(&[(name, "x")])), "{name}");
        }
        assert!(!is_for_an_scp(&headers(&[
            ("3gpp-Sbi-Target-apiRoot", "x"),
            ("Via", "y")
        ])));
    }
}
