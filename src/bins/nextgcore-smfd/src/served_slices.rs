//! The slices and DNNs that this SMF serves, as the NRF is told in the `smfInfo` of its
//! profile (`smf.served_slices`, TS 29.510 §6.1.6.2.12, #3507). An AMF selects the SMF for
//! these only (TS 23.501 §6.3.2). Without an `smfInfo` it is selected for any.

use serde_json::{json, Value};

use crate::address_pools::{Slice, SnssaiYaml};
use crate::eps_iwk::interworking_snssai;

/// One entry of `smf.served_slices`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedSliceYaml {
    s_nssai: SnssaiYaml,
    /// Every DNN if absent.
    dnn: Option<Vec<String>>,
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedSlice {
    /// Without an SD it is every SD of the SST, as in `smf.session`.
    slice: Slice,
    dnns: Vec<String>,
}

/// Check `smf.served_slices`.
pub fn parse(entries: Vec<ServedSliceYaml>) -> Result<Vec<ServedSlice>, String> {
    let mut served: Vec<ServedSlice> = Vec::new();
    for (n, entry) in (1..).zip(entries) {
        let (sst, sd) = entry
            .s_nssai
            .check()
            .map_err(|e| format!("entry {n}: {e}"))?;
        let slice = (sst, sd.map(|sd| sd.to_ascii_lowercase()));
        // `WildcardDnn` (TS 29.571).
        let dnns = entry.dnn.unwrap_or_else(|| vec!["*".to_string()]);
        if dnns.is_empty() || dnns.iter().any(|d| d.trim().is_empty()) {
            return Err(format!("entry {n}: a DNN is empty"));
        }
        if served.iter().any(|s| s.slice == slice) {
            return Err(format!("entry {n}: an entry before is for the same slice"));
        }
        served.push(ServedSlice { slice, dnns });
    }
    Ok(served)
}

/// Check `smf.nsi_list`, the network slice instances that this SMF serves (the `nsiList` of the
/// profile, TS 29.510 §6.1.6.2.2, #3724). The IDs are free text and compared exactly, so each
/// stays as it is written.
pub fn parse_nsi_list(ids: Vec<String>) -> Result<Vec<String>, String> {
    for (n, id) in ids.iter().enumerate() {
        if id.trim().is_empty() {
            return Err(format!("entry {}: the NSI ID is empty", n + 1));
        }
        if ids[..n].contains(id) {
            return Err(format!("entry {}: an entry before is the same", n + 1));
        }
    }
    Ok(ids)
}

/// The `SmfInfo` of the profile: `served`, and for an SMF that is a PGW-C too (`pgw_fqdn`) the
/// interworking slice. `None` when there is nothing to tell: the SMF is for any slice then.
pub fn smf_info(served: &[ServedSlice], pgw_fqdn: Option<String>) -> Option<Value> {
    if served.is_empty() && pgw_fqdn.is_none() {
        return None;
    }
    let item = |s_nssai: Value, dnns: &[String]| {
        let dnns: Vec<Value> = dnns.iter().map(|dnn| json!({ "dnn": dnn })).collect();
        json!({ "sNssai": s_nssai, "dnnSmfInfoList": dnns })
    };
    let mut items: Vec<Value> = served
        .iter()
        .map(|s| match &s.slice {
            (sst, Some(sd)) => item(json!({ "sst": sst, "sd": sd }), &s.dnns),
            // "sd ... shall also be present ... with any value" (TS 29.571 `ExtSnssai`);
            // "ffffff" is no SD (TS 23.003 §28.4.2).
            (sst, None) => item(
                json!({ "sst": sst, "sd": "ffffff", "wildcardSd": true }),
                &s.dnns,
            ),
        })
        .collect();
    let mut info = json!({});
    if let Some(fqdn) = pgw_fqdn {
        let own = interworking_snssai();
        let sd = own.sd.map(|sd| format!("{sd:06x}"));
        let has_it =
            |s: &ServedSlice| s.slice.0 == own.sst && (s.slice.1.is_none() || s.slice.1 == sd);
        if !served.iter().any(has_it) {
            let mut s_nssai = json!({ "sst": own.sst });
            if let Some(sd) = sd {
                s_nssai["sd"] = json!(sd);
            }
            items.push(item(s_nssai, &["*".to_string()]));
        }
        info["pgwFqdn"] = json!(fqdn);
    }
    info["sNssaiSmfInfoList"] = json!(items);
    Some(info)
}

/// What the operator is told at the start when only the interworking slice is registered.
pub fn warning(served: &[ServedSlice], pgw_fqdn: Option<String>) -> Option<&'static str> {
    (served.is_empty() && pgw_fqdn.is_some()).then_some(
        "SMF_PGW_FQDN is set and smf.served_slices is not: the NRF is told only the EPS \
         interworking slice (SMF_IWK_SNSSAI), and an AMF that selects by slice sends this SMF no \
         PDU sessions of other slices. Name the served slices in smf.served_slices",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(yaml: &str) -> Result<Vec<ServedSlice>, String> {
        serde_yaml::from_str(yaml)
            .map_err(|e: serde_yaml::Error| e.to_string())
            .and_then(parse)
    }

    const LIST: &str =
        "[{s_nssai: {sst: 1}}, {s_nssai: {sst: 2, sd: '00000A'}, dnn: [internet, ims]}]";

    #[test]
    fn the_smf_info_has_the_configured_slices_3507() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.blocking_lock();
        let _ambient = crate::context::AmbientRestore::new(&_state);
        std::env::remove_var("SMF_IWK_SNSSAI");
        let any_dnn = json!([{ "dnn": "*" }]);
        let first = json!({ "sNssai": { "sst": 1, "sd": "ffffff", "wildcardSd": true }, "dnnSmfInfoList": any_dnn });
        let second = json!({ "sNssai": { "sst": 2, "sd": "00000a" },
            "dnnSmfInfoList": [{ "dnn": "internet" }, { "dnn": "ims" }] });
        let both = parsed(LIST).unwrap();
        let expected = json!({ "sNssaiSmfInfoList": [first, second] });
        assert_eq!(smf_info(&both, None), Some(expected));
        assert_eq!(smf_info(&[], None), None);

        // A PGW-C: the interworking slice is there, once.
        let fqdn = || Some("pgw".to_string());
        let list =
            |served: &[ServedSlice]| smf_info(served, fqdn()).unwrap()["sNssaiSmfInfoList"].clone();
        assert_eq!(list(&both), json!([first, second]));
        let own = json!({ "sNssai": { "sst": 1 }, "dnnSmfInfoList": any_dnn });
        assert_eq!(list(&both[1..]), json!([second, own]));
        assert_eq!(list(&[]), json!([own]));
        assert_eq!(smf_info(&[], fqdn()).unwrap()["pgwFqdn"], "pgw");
        std::env::set_var("SMF_IWK_SNSSAI", "2:00000b");
        let own = json!({ "sNssai": { "sst": 2, "sd": "00000b" }, "dnnSmfInfoList": any_dnn });
        assert_eq!(list(&both), json!([first, second, own]));
        std::env::remove_var("SMF_IWK_SNSSAI");

        // Only the case that loses sessions is warned about.
        assert!(warning(&[], fqdn()).is_some_and(|w| w.contains("smf.served_slices")));
        assert!(warning(&both, fqdn()).is_none() && warning(&[], None).is_none());
    }

    #[test]
    fn a_wrong_entry_stops_the_start_3507() {
        for (yaml, error) in [
            ("[{s_nssai: {sst: 1}, dnn: []}]", "entry 1: a DNN is empty"),
            (
                "[{s_nssai: {sst: 1}, dnn: [' ']}]",
                "entry 1: a DNN is empty",
            ),
            ("[{s_nssai: {sst: 1, sd: '1'}}]", "entry 1: the SD must"),
            (
                "[{s_nssai: {sst: 1}}, {s_nssai: {sst: 1}}]",
                "entry 2: an entry before",
            ),
            ("[{s_nssai: {sst: 1}, dnns: [a]}]", "unknown field"),
            ("[{dnn: [a]}]", "missing field"),
        ] {
            let e = parsed(yaml).expect_err(yaml);
            assert!(e.contains(error), "{yaml}: {e}");
        }
    }

    /// The setting of the file reaches the registered profile.
    #[test]
    fn the_profile_carries_the_configured_slices_3507() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.blocking_lock();
        let _ambient = crate::context::AmbientRestore::new(&_state);
        std::env::remove_var("SMF_PGW_FQDN");
        let own = || {
            let scheme = nextgcore_sbi::types::UriScheme::Http;
            crate::build_smf_nf_profile("i", "127.0.0.1", 1, scheme)["smfInfo"].clone()
        };
        assert!(own().is_null());
        let ctx = crate::context::smf_self();
        ctx.write().unwrap().served_slices = parsed(LIST).unwrap();
        let info = own();
        ctx.write().unwrap().served_slices.clear();
        assert_eq!(info["sNssaiSmfInfoList"].as_array().map(Vec::len), Some(2));
        assert!(info.get("pgwFqdn").is_none());
    }

    /// #3724: the network slice instances go from the file to the registered profile as they
    /// are written, and a list that cannot be right stops the start.
    #[test]
    fn the_profile_carries_the_configured_instances_3724() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.blocking_lock();
        let file = std::env::temp_dir().join(format!("n3724-smf-{}.yaml", std::process::id()));
        let loaded = |list: &str| {
            std::fs::write(&file, format!("smf:\n  mtu: 1400\n{list}")).unwrap();
            let config = crate::load_config(file.to_str().unwrap());
            let _ = std::fs::remove_file(&file);
            config.map(|c| c.nsi_list).map_err(|e| e.to_string())
        };
        let registered = |ids: Vec<String>| {
            let ctx = crate::context::smf_self();
            ctx.write().unwrap().nsi_list = ids;
            let scheme = nextgcore_sbi::types::UriScheme::Http;
            let profile = crate::build_smf_nf_profile("i", "127.0.0.1", 1, scheme);
            ctx.write().unwrap().nsi_list.clear();
            profile.get("nsiList").cloned()
        };
        // One text is one ID, whatever it has in it.
        for (list, expected) in [
            ("", None),
            ("  nsi_list:\n", None),
            ("  nsi_list: []\n", None),
            ("  nsi_list: [nsi-1]\n", Some(json!(["nsi-1"]))),
            (
                "  nsi_list:\n    - Slice A, 1\n    - 007\n    - 1.10\n    - NSI-1\n    - nsi-1\n",
                Some(json!(["Slice A, 1", "007", "1.10", "NSI-1", "nsi-1"])),
            ),
        ] {
            assert_eq!(registered(loaded(list).unwrap()), expected, "{list:?}");
        }
        for (list, error) in [
            ("[a, '']", "smf.nsi_list entry 2: the NSI ID is empty"),
            ("[' ']", "smf.nsi_list entry 1: the NSI ID is empty"),
            ("[a, b, a]", "smf.nsi_list entry 3: an entry before"),
            (
                "\n    -\n    - a",
                "smf.nsi_list entry 1: the NSI ID is empty",
            ),
            ("[{id: a}]", "invalid type"),
            ("nsi-1,nsi-2", "invalid type"),
        ] {
            let e = loaded(&format!("  nsi_list: {list}\n")).expect_err(list);
            assert!(e.contains(error), "{list}: {e}");
        }
    }
}
