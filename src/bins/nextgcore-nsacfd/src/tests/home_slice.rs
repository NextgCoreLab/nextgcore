//! The mapped S-NSSAI of the home PLMN of a roamer is counted apart (#4020, TS 23.502
//! §4.2.11.5.1).

use super::*;

fn plmn(mcc: &str, mnc: &str) -> PlmnId {
    PlmnId {
        mcc: mcc.to_string(),
        mnc: mnc.to_string(),
    }
}

/// An SST that no other test has: of this PLMN, and of the home PLMN 262-01.
const SST: u8 = 219;

fn slices() -> (SNssai, SNssai) {
    let own = SNssai::new(SST, None);
    let home = own.of_plmn(Some(plmn("262", "01")));
    (own, home)
}

/// The quotas of one test in the context that all tests share. They go with it.
struct Provisioned(Vec<u64>);

impl Provisioned {
    fn new(quotas: &[(&SNssai, u64)]) -> Self {
        let add = |(slice, max): &(&SNssai, u64)| {
            let quota = with_nsacf_context(|c| c.quota_add((*slice).clone(), *max, *max));
            quota.flatten().expect("a quota").id
        };
        Self(quotas.iter().map(add).collect())
    }
}

impl Drop for Provisioned {
    fn drop(&mut self) {
        for id in &self.0 {
            with_nsacf_context(|c| c.quota_remove(*id));
        }
    }
}

/// How many UEs and sessions are counted.
fn counts(slice: &SNssai) -> (u64, u64) {
    let quota = with_nsacf_context(|c| c.quota_find_by_snssai(slice)).flatten();
    let quota = quota.expect("a quota");
    (quota.current_ues(), quota.current_pdu_sessions())
}

fn own_item(flag: &str) -> serde_json::Value {
    json!({
        "updateFlag": flag, "snssai": {"sst": SST}, "nsacMode": "VPLMN_ADMISSION",
        "plmnId": {"mcc": "999", "mnc": "70"},
    })
}

fn home_item(flag: &str) -> serde_json::Value {
    json!({
        "updateFlag": flag, "snssai": {"sst": SST}, "nsacMode": "VPLMN_ADMISSION",
        "plmnId": {"mcc": "262", "mnc": "01"}, "servingPlmnId": {"mcc": "999", "mnc": "70"},
    })
}

/// The answer to one request for `supi` with `items`: its status and body.
async fn send(port: u16, what: &str, supi: &str, items: &[serde_json::Value]) -> (u16, String) {
    let mut info = json!({
        "supi": supi, "anType": "3GPP_ACCESS", "acuOperationList": items,
    });
    let body = if what == "ues" {
        json!({"nfId": "amf-1", "ueACRequestInfo": [info]})
    } else {
        info["pduSessionId"] = json!(5);
        json!({"nfId": "smf-1", "pduACRequestInfo": [info]})
    };
    let client = SbiClient::with_host_port("127.0.0.1", port);
    let path = format!("/nnsacf-nsac/v1/slices/{what}");
    let answer = client.post_json(&path, &body).await.expect("an answer");
    (answer.status, answer.http.content.unwrap_or_default())
}

#[tokio::test]
async fn both_slices_of_a_roamer_are_counted_and_given_back_4020() {
    let (server, port, _guard) = start_nsacf_server().await;
    let (own, home) = slices();
    let _quotas = Provisioned::new(&[(&own, 10), (&home, 1)]);
    let both = |flag: &str| [own_item(flag), home_item(flag)];
    for (what, one) in [("ues", (1, 0)), ("pdus", (0, 1))] {
        assert_eq!(send(port, what, "imsi-1", &both("INCREASE")).await.0, 204);
        assert_eq!((counts(&own), counts(&home)), (one, one), "{what}");

        // The home slice is full: the answer says whose S-NSSAI it is.
        let (status, body) = send(port, what, "imsi-2", &both("INCREASE")).await;
        assert_eq!(status, 200, "{what}: {body}");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        let failed = body["acuFailureList"]["imsi-2"].as_array().unwrap();
        assert_eq!(failed.len(), 1, "{body}");
        assert_eq!(failed[0]["plmnId"], json!({"mcc": "262", "mnc": "01"}));
        assert_eq!(failed[0]["snssai"], json!({"sst": SST}));

        // The consumer gives back the one that it got.
        assert_eq!(
            send(port, what, "imsi-2", &[own_item("DECREASE")]).await.0,
            204
        );
        assert_eq!((counts(&own), counts(&home)), (one, one), "{what}");
        assert_eq!(send(port, what, "imsi-1", &both("DECREASE")).await.0, 204);
        assert_eq!((counts(&own), counts(&home)), ((0, 0), (0, 0)), "{what}");
    }

    // Alone it counts for its PLMN too, as there is a maximum.
    for (flag, one) in [("INCREASE", 1), ("DECREASE", 0)] {
        assert_eq!(
            send(port, "pdus", "imsi-1", &[home_item(flag)]).await.0,
            204
        );
        assert_eq!((counts(&own), counts(&home)), ((0, 0), (0, one)), "{flag}");
    }
    server.stop().await.expect("stop");
}

#[tokio::test]
async fn a_home_slice_without_a_maximum_is_not_counted_as_an_own_one_4020() {
    let (server, port, _guard) = start_nsacf_server().await;
    let (own, _) = slices();
    let _quotas = Provisioned::new(&[(&own, 10)]);
    let both = [own_item("INCREASE"), home_item("INCREASE")];
    let (status, body) = send(port, "pdus", "imsi-1", &both).await;
    assert_eq!(status, 200, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let failed = body["acuFailureList"]["imsi-1"].as_array().unwrap();
    assert_eq!(failed.len(), 1, "{body}");
    assert_eq!(failed[0]["reason"], "SLICE_NOT_FOUND");
    assert_eq!(failed[0]["plmnId"], json!({"mcc": "262", "mnc": "01"}));
    assert_eq!(counts(&own), (0, 1), "once, for the own S-NSSAI");

    // Alone, and with no maximum for its PLMN: as before.
    assert_eq!(send(port, "pdus", "imsi-2", &both[1..]).await.0, 204);
    assert_eq!(counts(&own), (0, 2));
    // With `plmnId` only, or with the same PLMN twice, it is the own S-NSSAI.
    let mut same = own_item("INCREASE");
    same["servingPlmnId"] = same["plmnId"].clone();
    assert_eq!(send(port, "pdus", "imsi-3", &[same]).await.0, 204);
    assert_eq!(counts(&own), (0, 3));
    server.stop().await.expect("stop");
}

fn fresh() -> NsacfContext {
    let mut ctx = NsacfContext::new();
    ctx.init(64);
    ctx
}

#[test]
fn the_whole_sst_stands_in_within_one_plmn_only_4020() {
    let ctx = fresh();
    let (own, home) = slices();
    ctx.quota_add(own.clone(), 1, 1).unwrap();
    let with_sd = |slice: &SNssai| SNssai::new(SST, Some(7)).of_plmn(slice.plmn.clone());
    let found = |slice: &SNssai| ctx.quota_find_by_snssai(slice).map(|q| q.s_nssai);
    assert_eq!(found(&with_sd(&own)), Some(own.clone()));
    assert_eq!(found(&with_sd(&home)), None);
    assert_eq!(found(&home), None);
    ctx.quota_add(home.clone(), 1, 1).unwrap();
    assert_eq!(found(&with_sd(&home)), Some(home.clone()));
    assert!(ctx.has_quota_of(&plmn("262", "01")));
    assert!(!ctx.has_quota_of(&plmn("262", "02")));
    assert_eq!(home.to_key(), "262-01:219");
}

/// TS 29.536 §6.1.6.2.4: the `eacModeList` cannot say whose S-NSSAI it is.
#[test]
fn a_home_slice_has_no_eac_mode_4020() {
    let ctx = fresh();
    let (own, home) = slices();
    let access = AccessSet::single(AccessType::ThreeGpp);
    ctx.quota_add(home.clone(), 1, 1).unwrap();
    let (admitted, change) = ctx.admit_ue(&home, "amf-1", "imsi-1", access);
    assert_eq!(admitted, AdmissionResult::Admitted);
    assert!(change.is_none(), "full, but no change of an EAC mode");
    assert!(ctx.eac_mode_list().is_empty());
    ctx.quota_add(own, 10, 10).unwrap();
    let modes = ctx.eac_mode_list();
    assert_eq!(modes.keys().collect::<Vec<_>>(), ["219"]);
}

#[test]
fn the_counts_of_both_survive_a_restart_4020() {
    let name = format!("nsacf-home-slice-{}.json", uuid::Uuid::new_v4());
    let path = std::env::temp_dir().join(name);
    let with_file = || {
        let ctx = fresh();
        ctx.set_state_file(Some(path.clone()));
        ctx
    };
    let (own, home) = slices();
    let access = AccessSet::single(AccessType::ThreeGpp);
    let before = with_file();
    before.quota_add(own.clone(), 10, 10).unwrap();
    before.quota_add(home.clone(), 5, 5).unwrap();
    before.admit_pdu_session(&own, "smf", "imsi-1:5", access);
    before.admit_pdu_session(&own, "smf", "imsi-2:5", access);
    before.admit_pdu_session(&home, "smf", "imsi-1:5", access);

    let after = with_file();
    assert!(after.load_state());
    let of = |slice: &SNssai| {
        let quota = after.quota_find_by_snssai(slice).expect("restored");
        (quota.max_pdu_sessions, quota.current_pdu_sessions())
    };
    assert_eq!((of(&own), of(&home)), ((10, 2), (5, 1)));

    // A file of before this change has no `plmnId`.
    let text = std::fs::read_to_string(&path).unwrap();
    let mut state: serde_json::Value = serde_json::from_str(&text).unwrap();
    let quotas = state["quotas"].as_array_mut().unwrap();
    quotas.retain(|q| q["plmnId"].is_null());
    assert_eq!(quotas.len(), 1);
    quotas[0].as_object_mut().unwrap().remove("plmnId");
    std::fs::write(&path, state.to_string()).unwrap();
    let old = with_file();
    assert!(old.load_state());
    let quota = old.quota_find_by_snssai(&own).expect("restored");
    assert_eq!(quota.current_pdu_sessions(), 2);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn the_setting_names_the_home_plmn_4020() {
    let read = |more: &str| {
        let yaml = format!("nsacf:\n  slice_quotas:\n    - sst: {SST}\n{more}");
        let parsed: NsacfYaml = serde_yaml::from_str(&yaml).unwrap();
        parsed.nsacf.unwrap().slice_quotas.unwrap()[0].counted()
    };
    let (own, home) = slices();
    assert_eq!(read("").unwrap(), own);
    assert_eq!(read("      plmn: {mcc: 262, mnc: \"01\"}\n").unwrap(), home);
    for wrong in [
        "      plmn: {mcc: 262, mnc: 1}\n",
        "      plmn: {mcc: \"26a\", mnc: \"01\"}\n",
        "      plmn: {mcc: 262, mnc: \"01\"}\n      role: primary\n",
        "      plmn: {mcc: 262, mnc: \"01\"}\n      roaming_quotas:\n        - {mcc: 262, mnc: \"02\", max_ues: 1}\n",
    ] {
        assert!(read(wrong).is_err(), "{wrong}");
    }
}
