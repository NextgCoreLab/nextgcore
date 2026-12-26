use super::*;
use serde_json::json;

const M: u64 = 1_000_000;

fn read(yaml: &str) -> Result<Vec<GbrDefaultFlow>, String> {
    let entries = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
    checked(entries).map_err(|e| e.to_string())
}

fn rates(auth_def_qos: Value) -> DefaultRates {
    let mut rates = DefaultRates::default();
    rates.merge(&auth_def_qos);
    rates
}

fn flow(ul: (u64, u64), dl: (u64, u64)) -> Option<FlowRates> {
    Some(FlowRates {
        gfbr_ul: ul.0 * M,
        mfbr_ul: ul.1 * M,
        gfbr_dl: dl.0 * M,
        mfbr_dl: dl.1 * M,
    })
}

const XR: &str = "{dnn: xr, five_qi: 87, gfbr_ul: 1 Mbps, gfbr_dl: 2 Mbps, mfbr_ul: 3 Mbps, \
                  mfbr_dl: 4 Mbps}";

#[test]
fn the_configured_gbr_default_flows_are_checked_2741() {
    assert_eq!(read("[]"), Ok(Vec::new()));
    let flows = read(&format!("[{XR}]")).unwrap();
    assert_eq!((flows[0].dnn.as_str(), flows[0].five_qi), ("xr", 87));
    for (from, to, why) in [
        ("dnn: xr", "dnn: ' '", "empty"),
        ("five_qi: 87", "five_qi: 9", "GBR 5QI"),
        ("five_qi: 87", "five_qi: 130", "GBR 5QI"),
        (
            "five_qi: 87",
            "five_qi: 87, arp_priority_level: 0",
            "1 to 15",
        ),
        (
            "five_qi: 87",
            "five_qi: 87, arp_priority_level: 16",
            "1 to 15",
        ),
        ("five_qi: 87", "five_qi: 87, qfi: 1", "qfi"),
        ("gfbr_ul: 1 Mbps", "gfbr_ul: 0 bps", "gfbr_ul"),
        ("gfbr_ul: 1 Mbps", "gfbr_ul: fast", "gfbr_ul"),
        ("mfbr_dl: 4 Mbps", "mfbr_dl: 5 Tbps", "mfbr_dl"),
        ("gfbr_ul: 1 Mbps", "gfbr_ul: 4 Mbps", "above the maximum"),
        ("gfbr_dl: 2 Mbps", "gfbr_dl: 5 Mbps", "above the maximum"),
        (", mfbr_dl: 4 Mbps", "", "mfbr_dl"),
    ] {
        assert!(XR.contains(from), "{from}");
        let refused = read(&format!("[{}]", XR.replace(from, to))).unwrap_err();
        assert!(refused.contains(why), "{to}: {refused}");
    }
    let twice = format!("[{XR}, {}]", XR.replace("dnn: xr", "dnn: XR"));
    assert!(read(&twice).unwrap_err().contains("same DNN"));
    for level in [1, 15] {
        let with = format!("five_qi: 87, arp_priority_level: {level}");
        let flows = read(&format!("[{}]", XR.replace("five_qi: 87", &with))).unwrap();
        assert_eq!(flows[0].arp_priority_level, Some(level));
    }
}

/// TS 29.512 §4.2.6.3.3: rates for one direction are enough, and a rate that is left out of a
/// later decision stays.
#[test]
fn the_rates_of_a_default_flow_2741() {
    let ambr = (30 * M, 70 * M);
    let all = json!({
        "gbrUl": "1 Mbps", "gbrDl": "2 Mbps", "maxbrUl": "3 Mbps", "maxbrDl": "4 Mbps",
    });
    assert_eq!(rates(all.clone()).of_flow(1, ambr), flow((1, 3), (2, 4)));
    assert_eq!(rates(all.clone()).of_flow(9, ambr), None, "non-GBR");
    assert_eq!(rates(json!({})).of_flow(1, ambr), None);
    let maximum = json!({ "maxbrUl": "3 Mbps", "maxbrDl": "4 Mbps" });
    assert_eq!(rates(maximum).of_flow(1, ambr), None, "none guaranteed");
    let uplink = json!({ "gbrUl": "1 Mbps" });
    assert_eq!(
        rates(uplink.clone()).of_flow(1, ambr),
        flow((1, 1), (0, 70))
    );
    assert_eq!(rates(uplink).of_flow(1, (0, 0)), None, "0 is no limit");
    let below = json!({ "gbrDl": "5 Mbps", "maxbrDl": "4 Mbps" });
    assert_eq!(rates(below).of_flow(1, ambr), flow((0, 30), (5, 5)));

    let mut held = rates(all);
    held.merge(&json!({ "5qi": 2, "gbrDl": "3 Mbps", "maxbrUl": null }));
    assert_eq!(held.of_flow(2, ambr), flow((1, 1), (3, 4)));
}

/// A default flow that becomes a GBR one gets a QER of its own, which the PDRs of the rules on
/// it name too, but not those of a rule with a flow of its own.
#[test]
fn a_new_gbr_default_flow_gets_a_qer_2741() {
    let rule = |qer: u32, dl: u16, ul: u16, own: bool| -> crate::pcc_sdf::SdfRule {
        let flow = own.then(|| json!({ "qerId": 0x303, "qfi": 3 }));
        serde_json::from_value(json!({
            "ruleId": "r", "precedence": 1, "dlPdrIds": [dl], "dlFlows": [], "qerId": qer,
            "mbrUlBps": 0, "mbrDlBps": 0, "ulPdrIds": [ul], "flow": flow,
        }))
        .unwrap()
    };
    let mut held = context::PolicyBinding::snapshot_default();
    held.five_qi = 9;
    held.pcc_sdf = vec![
        rule(0x200, 0x200, 0x400, false),
        rule(0x201, 0x201, 0x401, true),
    ];
    let mut wanted = PolicyDecision::config_default();
    wanted.def_five_qi = 1;
    wanted.def_rates = rates(json!({ "gbrUl": "1 Mbps", "gbrDl": "2 Mbps" }));

    // The UPF's QERs are not known.
    let change = modification(Some(&held), &wanted, 5);
    assert_eq!((change.update_qers.len(), change.create_qers.len()), (1, 0));

    held.pcc_sdf_flow = Some(refs(5, None));
    let change = modification(Some(&held), &wanted, 5);
    assert_eq!(change.update_qers.len(), 1);
    let own = &change.create_qers[0];
    assert_eq!((own.qer_id, own.qfi), (2, Some(5)));
    assert_eq!(own.gbr, Some((M, 2 * M)));
    let expected: Vec<(u16, Vec<u32>)> = vec![
        (1, vec![2]),
        (2, vec![2]),
        (0x200, vec![0x200, 2]),
        (0x400, vec![0x200, 2]),
    ];
    assert_eq!(change.update_pdr_qers, expected);
}

/// The binding of an older snapshot has no rates; those of a newer one come back.
#[test]
fn the_rates_survive_a_restart_2741() {
    let mut held = context::PolicyBinding::snapshot_default();
    held.five_qi = 1;
    held.default_rates = rates(json!({ "gbrUl": "1 Mbps", "gbrDl": "2 Mbps" }));
    let mut kept = serde_json::to_value(&held).unwrap();
    let back: context::PolicyBinding = serde_json::from_value(kept.clone()).unwrap();
    assert_eq!(back.default_flow_rates(), flow((1, 1), (2, 2)));
    let removed = kept.as_object_mut().unwrap().remove("default_rates");
    assert!(removed.is_some());
    let old: context::PolicyBinding = serde_json::from_value(kept).unwrap();
    assert_eq!(old.default_flow_rates(), None);
}
