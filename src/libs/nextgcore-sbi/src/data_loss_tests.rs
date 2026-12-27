use serde_json::json;

use super::*;

const SUPI: &str = "imsi-001010000000007";

fn ue() -> Affected<'static> {
    Affected {
        supi: SUPI,
        gpsis: vec!["msisdn-491700000007", "extid-seven@example.com"],
        slices: vec![json!({ "sst": 1 }), json!({ "sst": 2, "sd": "00ABCD" })],
        dnns: vec!["internet"],
        synchronized: Some(1_800_000_000),
    }
}

fn affects(body: Value, ue: &Affected) -> bool {
    DataLoss::of(body)
        .unwrap_or_else(|e| panic!("{e}"))
        .affects(ue)
}

/// All identifiers have to match, and one that is not known of the UE does.
#[test]
fn the_identifiers_apply_together_3567() {
    let here = json!({ "start": "001010000000001", "end": "001010000000009" });
    let elsewhere = json!({ "start": "001010000000010", "end": "001010000000019" });
    let nobody = Affected {
        supi: "nai-seven@example.com",
        ..Default::default()
    };
    // The notification, whether the UE matches, and whether one of which nothing is known does.
    for (body, known, unknown) in [
        (json!({}), true, true),
        (json!({ "supiRanges": [here] }), true, true),
        (json!({ "supiRanges": [elsewhere] }), false, true),
        (json!({ "supiRanges": [elsewhere, here] }), true, true),
        (
            json!({ "supiRanges": [{ "pattern": "^imsi-00101.*$" }] }),
            true,
            false,
        ),
        (
            json!({ "gpsiRanges": [{ "pattern": "^extid-.*$" }] }),
            true,
            true,
        ),
        (
            json!({ "gpsiRanges": [{ "pattern": "^msisdn-1.*$" }] }),
            false,
            true,
        ),
        (
            json!({ "plmnId": { "mcc": "001", "mnc": "01" } }),
            true,
            true,
        ),
        (
            json!({ "plmnId": { "mcc": "001", "mnc": "02" } }),
            false,
            true,
        ),
        (
            json!({ "plmnId": { "mcc": "002", "mnc": "01" } }),
            false,
            true,
        ),
        (
            json!({ "sNssaiList": [{ "sst": 1, "sd": "FFFFFF" }] }),
            true,
            true,
        ),
        (
            json!({ "sNssaiList": [{ "sst": 2, "sd": "00abcd" }] }),
            true,
            true,
        ),
        (json!({ "sNssaiList": [{ "sst": 2 }] }), false, true),
        (
            json!({ "dnnList": ["ims", "Internet.mnc001.mcc001.gprs"] }),
            true,
            true,
        ),
        (json!({ "dnnList": ["ims"] }), false, true),
        (
            json!({ "resetIds": ["7"], "udmGroupId": "g", "anyUeInd": true }),
            true,
            true,
        ),
        (
            json!({ "supiRanges": [here], "dnnList": ["ims"] }),
            false,
            true,
        ),
        (
            json!({ "supiRanges": [elsewhere], "dnnList": ["internet"] }),
            false,
            true,
        ),
    ] {
        assert_eq!(affects(body.clone(), &ue()), known, "{body}");
        assert_eq!(affects(body.clone(), &nobody), unknown, "{body}");
    }
    // #3540: an NF that selects a producer takes none of these for the UE.
    let numbers =
        json!({ "supiRanges": [elsewhere], "gpsiRanges": [{ "start": "1", "end": "2" }] });
    for (supi, gpsi, affected) in [
        (
            "nai-001019999999999@example.com",
            "extid-9@example.com",
            true,
        ),
        ("nai-seven@example.com", "msisdn-9", false),
        (SUPI, "extid-9@example.com", false),
    ] {
        let of = Affected {
            supi,
            gpsis: vec![gpsi],
            ..Default::default()
        };
        assert_eq!(affects(numbers.clone(), &of), affected, "{supi} {gpsi}");
    }
    let every_dnn = Affected {
        dnns: vec!["*"],
        ..ue()
    };
    assert!(affects(json!({ "dnnList": ["ims"] }), &every_dnn));
}

/// Only what was stored in the impacted period may be lost. The times have any offset.
#[test]
fn only_the_impacted_period_is_affected_3567() {
    // The UE was synchronized at 2027-01-15T08:00:00Z.
    let (before, at, after) = (
        "2027-01-15T09:59:59+02:00",
        "2027-01-15T03:00:00-05:00",
        "2027-01-15T08:00:01Z",
    );
    for (body, affected) in [
        (
            json!({ "lastReplicationTime": before, "recoveryTime": after }),
            true,
        ),
        (
            json!({ "lastReplicationTime": at, "recoveryTime": at }),
            true,
        ),
        (json!({ "lastReplicationTime": after }), false),
        (json!({ "recoveryTime": before }), false),
        (json!({ "lastReplicationTime": before }), true),
        (
            json!({ "recoveryTime": before, "rediscoveryInd": true }),
            true,
        ),
    ] {
        assert_eq!(affects(body.clone(), &ue()), affected, "{body}");
        let without_a_time = Affected {
            synchronized: None,
            ..ue()
        };
        assert!(affects(body, &without_a_time));
    }
}

#[test]
fn what_is_to_be_done_3567() {
    let of = |body: Value| DataLoss::of(body).ok().unwrap();
    let all = [
        Data::UecmRegistration,
        Data::SdmSubscribe,
        Data::EeSubscribe,
    ];
    let wanted = |body: Value| {
        let loss = of(body);
        all.map(|data| loss.wants(data))
    };
    assert_eq!(wanted(json!({})), [true; 3]);
    let only = json!({ "dataToResync": ["UDM_SDM_SUBSCRIBE", "LATER"] });
    assert_eq!(wanted(only), [false, true, false]);
    let none = json!({ "rediscoveryInd": true, "noResynchronizationRequired": true });
    assert_eq!(wanted(none), [false; 3]);
    // It has a meaning with the rediscovery only.
    assert_eq!(
        wanted(json!({ "noResynchronizationRequired": true })),
        [true; 3]
    );

    let moved = of(json!({ "rediscoveryInd": true }));
    assert!(moved.moves_udm() && !moved.moves_ausf());
    let moved = of(json!({ "ausfRediscoveryInd": true }));
    assert!(!moved.moves_udm() && moved.moves_ausf());

    let by = of(json!({ "resynchronizationTime": "2027-01-15T08:00:00Z" }));
    assert_eq!(by.within(1_799_999_940), Some(Duration::from_secs(60)));
    assert_eq!(by.within(1_800_000_001), Some(Duration::ZERO));
    assert_eq!(of(json!({})).within(0), None);

    let named = of(json!({ "resetIds": ["7"], "udmGroupId": "g", "anyUeInd": false }));
    assert_eq!(named.not_compared(), ["resetIds", "udmGroupId"]);
}

#[test]
fn a_member_that_is_not_valid_is_named_3567() {
    let pattern = json!({ "pattern": "^imsi-.*$" });
    let patterns = vec![pattern; MAX_RANGE_PATTERNS_PER_PROFILE + 1];
    for (name, value) in [
        ("rediscoveryInd", json!("true")),
        ("ausfRediscoveryInd", json!(1)),
        ("noResynchronizationRequired", json!(null)),
        ("anyUeInd", json!("yes")),
        ("udmGroupId", json!(["g"])),
        ("resetIds", json!("7")),
        ("dnnList", json!([1])),
        ("dataToResync", json!("UDM_SDM_SUBSCRIBE")),
        ("sNssaiList", json!([{ "sd": "000001" }])),
        ("plmnId", json!("00101")),
        ("supiRanges", json!(["imsi-001010000000007"])),
        ("gpsiRanges", json!({})),
        ("lastReplicationTime", json!("2027-01-15T08:00:00")),
        ("recoveryTime", json!(1_800_000_000)),
        ("resynchronizationTime", json!("soon")),
        ("supiRanges", json!(patterns)),
    ] {
        let mut body = json!({});
        body[name] = value;
        let error = DataLoss::of(body).err().unwrap_or_default();
        assert!(error.contains(name), "{name}: {error}");
    }
    assert!(DataLoss::of(json!([])).is_err());
}
