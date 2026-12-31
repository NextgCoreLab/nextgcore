//! #3913: each way in which the subscribed slices leave the UDM, for a consumer that knows the
//! slice groups (feature 11 of Nudm_SDM, TS 29.503 §6.1.8) and for one that does not.

use super::*;

const SUPI: &str = "imsi-001010000039131";

/// The default SST 1 in the group 1. SST 2 is in it and SST 128 is not.
fn with_groups() -> Value {
    json!({
        "defaultSingleNssais": [{"sst": 1}],
        "singleNssais": [{"sst": 2}, {"sst": 128, "sd": "00000a"}],
        "additionalSnssaiData": {
            "1": {"subscribedNsSrgList": ["1"]},
            "2": {"subscribedNsSrgList": ["1", "2"]},
            "128-00000a": {"subscribedNsSrgList": ["2"]},
        },
        "suppressNssrgInd": true,
    })
}

fn compatible() -> Value {
    json!({"defaultSingleNssais": [{"sst": 1}], "singleNssais": [{"sst": 2}]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_read_has_the_groups_only_for_who_knows_them_3913() {
    let (_udr, base, udr) = programmable_udr(json!({})).await;
    let _locks = setup(&base).await;
    let (_udm, udm) = udm_server().await;
    let without = json!({"defaultSingleNssais": [{"sst": 1}], "singleNssais": [{"sst": 2}]});
    for (nssai, for_others) in [(with_groups(), compatible()), (without.clone(), without)] {
        let am_data = |nssai: &Value| json!({"gpsis": ["msisdn-1"], "nssai": nssai});
        for (path, wrap) in [
            ("/am-data?", am_data as fn(&Value) -> Value),
            ("/nssai?", |nssai| nssai.clone()),
            (
                "?dataset-names=AM&",
                |nssai| json!({"amData": {"gpsis": ["msisdn-1"], "nssai": nssai}}),
            ),
        ] {
            udr.lock().expect("udr").am_data = match path.starts_with("?dataset") {
                true => json!({"amData": am_data(&nssai)}),
                false => am_data(&nssai),
            };
            for (features, wanted) in [
                ("supported-features=400", &nssai),
                ("supported-features=7ff", &nssai),
                ("", &for_others),
                ("supported-features=3ff", &for_others),
                ("supported-features=x", &for_others),
            ] {
                let path = format!("/nudm-sdm/v2/{SUPI}{path}{features}");
                let (status, body) = on_udm(&udm, "GET", &path, Value::Null).await;
                assert_eq!((status, body), (200, wrap(wanted)), "{path}");
            }
        }
    }
}

/// A change is told to each subscriber as it sees the slices, also after a restart of the UDM.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_change_has_the_groups_only_for_who_knows_them_3913() {
    let (_udr, base, _state) = programmable_udr(json!({})).await;
    let _locks = setup(&base).await;
    let state_file = temp_state_path("3913");
    init_state(Some(state_file.clone()))
        .await
        .expect("state file");
    let (_udm, udm) = udm_server().await;
    set_notify_base(Some(udm.clone()));
    let (_consumer, consumer, seen) = stub(204).await;
    for (name, data, members) in [
        ("am-1", "am-data", json!({"supportedFeatures": "400"})),
        ("am-2", "am-data", json!({})),
        ("am-3", "am-data", json!({"supportedFeatures": 400})),
        ("nssai-1", "nssai", json!({"supportedFeatures": "400"})),
        ("nssai-2", "nssai", json!({"supportedFeatures": "3ff"})),
    ] {
        let callback = format!("{consumer}/{name}");
        id_of(subscribe_as(&udm, SUPI, name, data, &callback, members).await);
    }
    wait_idle().await;
    let told = |old: Value, new: Value| {
        let (udm, seen) = (udm.clone(), seen.clone());
        async move {
            seen.lock().expect("seen").clear();
            let token = leg_token(SUPI).expect("a leg");
            let callback = format!("{udm}{}", data_change_path(SUPI, &token));
            let am_data = |nssai: Value| json!({"gpsis": ["msisdn-1"], "nssai": nssai});
            let notify = udr_notify(SUPI, &callback, &am_data(old), &am_data(new));
            assert_eq!(post(&callback, &notify).await, 204);
            wait_idle().await;
            let told = requests(&seen, "POST").into_iter();
            let change = |body: Value| {
                let mut change = body["notifyItems"][0]["changes"][0].clone();
                let new = change["newValue"].as_object_mut().expect("slices");
                // #3959: when it changed.
                assert!(new.remove("provisioningTime").is_some());
                change
            };
            told.map(|(path, body)| (path, change(body)))
                .collect::<BTreeMap<_, _>>()
        }
    };
    // SST 2 leaves the group of the default slice; then SST 128 gets another group, which is
    // nothing for those that do not get it.
    let mut second = with_groups();
    second["additionalSnssaiData"]["2"]["subscribedNsSrgList"] = json!(["2"]);
    let mut third = second.clone();
    third["additionalSnssaiData"]["128-00000a"]["subscribedNsSrgList"] = json!(["3"]);
    let only_default = json!({"defaultSingleNssais": [{"sst": 1}]});
    let replace = |path: &str, old: &Value, new: &Value| json!({"op": "REPLACE", "path": path, "origValue": old, "newValue": new});
    for restarted in [false, true] {
        if restarted {
            crash().await;
            assert_eq!(init_state(Some(state_file.clone())).await, Ok(5));
            wait_idle().await;
        }
        let first = told(with_groups(), second.clone()).await;
        let whole = |path| replace(path, &with_groups(), &second);
        let part = |path| replace(path, &compatible(), &only_default);
        let wanted = BTreeMap::from([
            ("/am-1".to_string(), whole("/nssai")),
            ("/am-2".to_string(), part("/nssai")),
            ("/am-3".to_string(), part("/nssai")),
            ("/nssai-1".to_string(), whole("")),
            ("/nssai-2".to_string(), part("")),
        ]);
        assert_eq!(first, wanted, "restarted: {restarted}");
        let next = told(second.clone(), third.clone()).await;
        let names: Vec<&String> = next.keys().collect();
        assert_eq!(names, ["/am-1", "/nssai-1"], "restarted: {restarted}");
    }
}
