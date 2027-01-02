use super::*;
use serde_json::json;

fn audio(flow: &str, rate: &str) -> Value {
    json!({ "medCompN": 1, "medType": "AUDIO", "marBwUl": rate, "marBwDl": rate,
            "medSubComps": { "1": { "fNum": 1, "fDescs": [flow] } } })
}

/// The service information with these media components.
fn info(components: Value) -> Value {
    json!({ "medComponents": components })
}

/// The service information of one more dialogue.
fn forked(components: Value) -> Value {
    json!({ "sipForkInd": "SEVERAL_DIALOGUES", "medComponents": components })
}

/// Put `members` into `to`, a null one too.
fn set(to: &mut Value, members: Value) {
    for (member, value) in members.as_object().unwrap() {
        to[member] = value.clone();
    }
}

fn patched(before: &Value, change: Value) -> Patched {
    patch(before, &change, |_| true).unwrap()
}

/// Media component 1 after one more dialogue with `second`.
fn both(first: Value, second: Value) -> Value {
    let p = patched(&info(json!({ "1": first })), forked(json!({ "1": second })));
    assert_eq!(p.touched, Touched::These(BTreeSet::from([1])));
    p.info["medComponents"]["1"].clone()
}

#[test]
fn each_dialogue_adds_its_flows_and_the_highest_rate_counts_3866() {
    for (first, second) in [("100 Kbps", "64 Kbps"), ("64 Kbps", "100 Kbps")] {
        let mut b = audio("b", second);
        b["medSubComps"]["2"] = json!({ "fNum": 2, "fDescs": ["c"] });
        let c = both(audio("a", first), b);
        assert_eq!(c["medSubComps"]["1"]["fDescs"], json!(["a", "b"]));
        assert_eq!(c["medSubComps"]["2"]["fDescs"], json!(["c"]));
        assert_eq!(
            (&c["marBwUl"], &c["marBwDl"]),
            (&json!("100 Kbps"), &json!("100 Kbps")),
            "the highest and not the sum"
        );
    }
    let same = both(audio("a", "64 Kbps"), audio("a", "64 Kbps"));
    assert_eq!(same["medSubComps"]["1"]["fDescs"], json!(["a"]));
}

/// Gua_DR = MAX[Gua_DR, previous Gua_DR], where the maximum rate stands for a guaranteed one
/// that is not given. The same for RTCP and for the rate of one flow.
#[test]
fn guaranteed_and_rtcp_rates_are_the_highest_too_3866() {
    let with = |rate: &str, members: Value| {
        let mut c = audio("a", rate);
        set(&mut c, members);
        c
    };
    for (first, second, want) in [
        (
            json!({ "mirBwDl": "20 Kbps" }),
            json!({ "mirBwDl": "30 Kbps" }),
            "30 Kbps",
        ),
        (
            json!({ "mirBwDl": "30 Kbps" }),
            json!({ "mirBwDl": "20 Kbps" }),
            "30 Kbps",
        ),
        (json!({}), json!({ "mirBwDl": "20 Kbps" }), "100 Kbps"),
        (
            json!({ "mirBwDl": "20 Kbps" }),
            json!({ "mirBwDl": null }),
            "64 Kbps",
        ),
    ] {
        let c = both(with("100 Kbps", first), with("64 Kbps", second));
        assert_eq!(c["mirBwDl"], want);
    }
    let subs = |rate: &str| json!({ "rsBw": rate, "rrBw": rate, "medSubComps": { "1": { "fNum": 1, "fDescs": ["a"], "marBwDl": rate } } });
    for (first, second) in [("2 Kbps", "800 bps"), ("800 bps", "2 Kbps")] {
        let c = both(with("64 Kbps", subs(first)), with("64 Kbps", subs(second)));
        for rate in [&c["rsBw"], &c["rrBw"], &c["medSubComps"]["1"]["marBwDl"]] {
            assert_eq!(rate, "2 Kbps");
        }
    }
}

/// 5QI = MAX[5QI, previous 5QI].
#[test]
fn the_5qi_does_not_go_down_3866() {
    let of = |medium: Value| {
        let mut c = audio("a", "64 Kbps");
        set(&mut c, medium);
        c
    };
    let (audio, video) = (json!({ "medType": "AUDIO" }), json!({ "medType": "VIDEO" }));
    let named = json!({ "qosReference": "3" });
    for (first, second, want) in [
        (&audio, &video, 2),
        (&video, &audio, 2),
        (&named, &json!({ "qosReference": null }), 3),
    ] {
        assert_eq!(five_qi(&both(of(first.clone()), of(second.clone()))), want);
    }
}

#[test]
fn a_flow_that_was_open_stays_open_3866() {
    let with = |component: Value, flow: Value| {
        let mut c = audio("a", "64 Kbps");
        c["fStatus"] = component;
        c["medSubComps"]["1"]["fStatus"] = flow;
        c
    };
    let (up, down, on, off) = ("ENABLED-UPLINK", "ENABLED-DOWNLINK", "ENABLED", "DISABLED");
    for (first, second, want) in [
        (on, off, on),
        (off, on, on),
        (off, off, off),
        (up, off, up),
        (off, down, down),
        (up, down, on),
        (up, on, on),
        (down, down, down),
    ] {
        let own = both(
            with(json!(off), json!(first)),
            with(json!(off), json!(second)),
        );
        let inherited = both(
            with(json!(first), json!(null)),
            with(json!(second), json!(null)),
        );
        assert_eq!(
            own["medSubComps"]["1"]["fStatus"], want,
            "{first} and {second}"
        );
        assert_eq!(
            inherited["medSubComps"]["1"]["fStatus"], want,
            "{first} and {second}"
        );
        assert_eq!(inherited["fStatus"], want, "{first} and {second}");
    }
    // A flow of the new dialogue alone has the gate of this dialogue.
    let mut second = with(json!(off), json!(null));
    second["medSubComps"]["2"] = json!({ "fNum": 2, "fDescs": ["b"] });
    let c = both(audio("a", "64 Kbps"), second);
    assert_eq!(c["medSubComps"]["1"]["fStatus"], on);
    assert_eq!(c["medSubComps"]["2"]["fStatus"], off);
}

#[test]
fn a_dialogue_takes_nothing_from_the_others_3866() {
    let held = info(json!({ "1": audio("a", "64 Kbps"), "2": audio("b", "64 Kbps") }));
    for gone in [
        json!({ "1": { "medCompN": 1, "fStatus": "REMOVED" } }),
        json!({ "1": null }),
        json!(null),
    ] {
        let p = patched(&held, forked(gone));
        assert_eq!(p.touched, Touched::These(BTreeSet::new()), "no action");
        assert_eq!(p.info["medComponents"], held["medComponents"]);
    }
    for gone in [
        json!({ "1": null }),
        json!({ "1": { "fNum": 1, "fStatus": "REMOVED" } }),
        json!(null),
    ] {
        let mut first = audio("a", "64 Kbps");
        first["medSubComps"]["1"]["flowUsage"] = json!("RTCP");
        let c = both(first, json!({ "medCompN": 1, "medSubComps": gone }));
        let want = json!({ "fNum": 1, "flowUsage": "RTCP", "fDescs": ["a"], "fStatus": "ENABLED" });
        assert_eq!(c["medSubComps"]["1"], want);
    }
    // What was never authorised is not added either.
    let p = patched(
        &held,
        forked(json!({ "3": { "medCompN": 3, "fStatus": "REMOVED" } })),
    );
    assert_eq!(p.info["medComponents"], held["medComponents"]);
}

#[test]
fn the_call_leaves_only_its_own_dialogue_3866() {
    let sip = json!({ "medCompN": 0, "medSubComps": { "1": {
        "fNum": 1, "flowUsage": "AF_SIGNALLING", "fDescs": ["sip"] } } });
    let first = info(json!({ "0": sip, "1": audio("a", "100 Kbps"), "2": audio("v", "1 Mbps") }));
    let open = patched(&first, forked(json!({ "1": audio("b", "64 Kbps") }))).info;
    let call = json!({ "1": audio("b", "64 Kbps") });
    for end in [
        json!({ "sipForkInd": null, "medComponents": call }),
        json!({ "sipForkInd": "SINGLE_DIALOGUE", "medComponents": call }),
        json!({ "medComponents": call }),
    ] {
        let p = patched(&open, end.clone());
        assert_eq!(p.touched, Touched::All, "{end}");
        assert_eq!(
            p.info["medComponents"],
            json!({ "0": sip, "1": call["1"] }),
            "{end}"
        );
        assert!(!several(&p.info), "{end}");
    }
    // It has to be given whole.
    let part = json!({ "medComponents": { "1": { "medCompN": 1, "marBwDl": "64 Kbps" } } });
    assert!(patch(&open, &part, |_| true).is_err());
    // Without media it is no dialogue yet.
    let p = patched(&open, json!({ "resPrio": "PRIO_1" }));
    assert!(several(&p.info));
    assert_eq!(p.info["medComponents"], open["medComponents"]);
}

/// An offer in one of the dialogues (UPDATE) does not end the others.
#[test]
fn an_offer_within_a_dialogue_leaves_the_others_3866() {
    let first = info(json!({ "1": audio("a", "100 Kbps") }));
    let open = patched(&first, forked(json!({ "1": audio("b", "64 Kbps") }))).info;
    let offer =
        json!({ "servInfStatus": "PRELIMINARY", "medComponents": { "1": audio("c", "64 Kbps") } });
    let p = patched(&open, offer);
    assert!(several(&p.info));
    let flows = &p.info["medComponents"]["1"]["medSubComps"]["1"]["fDescs"];
    assert_eq!(flows, &json!(["a", "b", "c"]));
}

#[test]
fn with_one_dialogue_a_patch_is_as_before_3866() {
    let held = info(json!({ "1": audio("a", "100 Kbps"), "2": audio("v", "1 Mbps") }));
    for change in [
        json!({ "medComponents": { "1": { "medCompN": 1, "marBwDl": "5 Mbps" } } }),
        json!({ "sipForkInd": "SINGLE_DIALOGUE", "medComponents": { "1": null } }),
        json!({ "sipForkInd": null }),
    ] {
        let plain = af_service_info::patch(&held, &change, |_| true).unwrap();
        assert_eq!(patched(&held, change), plain);
    }
}
