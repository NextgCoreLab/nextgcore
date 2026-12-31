//! The S-NSSAI of the home PLMN of a roamer (#4011, TS 29.502 Table 6.1.6.2.2-1).

use super::session_release::{contexts_of, create};
use super::subscription::udm_at;
use super::*;
use crate::home_slice::{nas_value, HomeSlice};
use serde_json::{json, Value};

type Seen = Arc<std::sync::Mutex<Vec<(String, Value)>>>;

fn home(sst: u8, sd: Option<&str>) -> HomeSlice {
    let sd = sd.map(str::to_string);
    HomeSlice { sst, sd }
}

#[test]
fn the_home_slice_of_a_create_is_read_4011() {
    let of = |slice: Value| HomeSlice::of_create(&json!({ "hplmnSnssai": slice }));
    assert_eq!(HomeSlice::of_create(&json!({})), Ok(None));
    assert_eq!(of(json!({ "sst": 1 })), Ok(Some(home(1, None))));
    let with_sd = of(json!({ "sst": 255, "sd": "0000aB" }));
    assert_eq!(with_sd, Ok(Some(home(255, Some("0000aB")))));
    for wrong in [
        json!({}),
        json!("1"),
        json!({ "sst": 256 }),
        json!({ "sst": "1" }),
        json!({ "sst": 1, "sd": "1" }),
        json!({ "sst": 1, "sd": "00000g" }),
        json!({ "sst": 1, "sd": 1 }),
    ] {
        assert!(of(wrong.clone()).is_err(), "{wrong}");
    }
}

/// The lengths of TS 24.501 §9.11.2.8, as the UE reads them.
#[test]
fn the_ue_gets_both_slices_4011() {
    let no_home = |sd| nas_value(5, sd, None);
    assert_eq!(no_home(None), [5]);
    assert_eq!(no_home(Some(0xA1)), [5, 0, 0, 0xA1]);
    let (a1, b2) = (Some(0xA1), Some("0000b2"));
    for (sd, of_home, expected) in [
        (None, home(1, None), vec![5, 1]),
        (a1, home(1, None), vec![5, 0, 0, 0xA1, 1]),
        (a1, home(1, b2), vec![5, 0, 0, 0xA1, 1, 0, 0, 0xB2]),
        (None, home(1, b2), vec![5, 255, 255, 255, 1, 0, 0, 0xB2]),
        (None, home(1, Some("ffffff")), vec![5, 1]),
    ] {
        let value = nas_value(5, sd, Some(&of_home));
        assert_eq!(value, expected);
        let mut element = bytes::Bytes::from([vec![value.len() as u8], value].concat());
        let read = nextgcore_nas::common::types::SNssai::decode(&mut element).unwrap();
        assert_eq!((read.sst, read.mapped_hplmn_sst), (5, Some(1)));
    }
}

/// A session that an earlier release has written has none.
#[test]
fn the_home_slice_is_in_the_state_4011() {
    let mut b = context::PolicyBinding::snapshot_default();
    (b.sst, b.sd) = (5, Some("0000a1".to_string()));
    assert_eq!(b.subscribed_slice(), (5, Some("0000a1")));
    b.home_slice = Some(home(1, Some("010203")));
    let mut written = serde_json::to_value(&b).unwrap();
    let read = |v: &Value| serde_json::from_value::<context::PolicyBinding>(v.clone()).unwrap();
    assert_eq!(read(&written).subscribed_slice(), (1, Some("010203")));
    written.as_object_mut().unwrap().remove("home_slice");
    assert_eq!(read(&written).subscribed_slice(), (5, Some("0000a1")));
}

/// A UDM with a subscription for SST 1 and SD 010203, whose default DNN is `home-dnn`. The other
/// slice of the test has another default DNN and no session data.
async fn home_udm() -> (nextgcore_sbi::server::SbiServer, Seen, Arc<AtomicU64>) {
    let seen = Seen::default();
    let downlink = Arc::new(AtomicU64::new(40));
    let (sink, ambr) = (seen.clone(), downlink.clone());
    let (udm, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |r: SbiRequest| {
        let what = format!("{} {}", r.header.method, r.header.uri);
        let body = r.http.content.as_deref();
        let body = body.and_then(|b| serde_json::from_str(b).ok());
        sink.lock()
            .unwrap()
            .push((what.clone(), body.unwrap_or_default()));
        let infos = |dnn| json!({ "dnnInfos": [{ "dnn": dnn, "defaultDnnIndicator": true }] });
        let select = json!({ "subscribedSnssaiInfos": {
            "1-010203": infos("home-dnn"), "5-0000a1": infos("other-dnn"),
        }});
        let downlink = format!("{} Mbps", ambr.load(Ordering::Relaxed));
        let data = json!([{
            "singleNssai": { "sst": 1, "sd": "010203" },
            "dnnConfigurations": { "home-dnn": {
                "sessionAmbr": { "uplink": "20 Mbps", "downlink": downlink },
            } },
        }]);
        let of = |body: &Value| {
            let answer = SbiResponse::with_status(200);
            answer.with_body(body.to_string(), "application/json")
        };
        let answer = match () {
            _ if what.contains("/smf-select-data") => of(&select),
            _ if what.contains("/sm-data") => of(&data),
            _ if what.starts_with("POST") => {
                SbiResponse::with_status(201).with_header("Location", "/subs/new")
            }
            _ => SbiResponse::with_status(204),
        };
        std::future::ready(answer)
    })
    .await;
    udm_at(Some(at.port()));
    udm::set_for_test(true);
    (udm, seen, downlink)
}

/// A create on slice 5-0000a1 without a DNN.
fn roamers_create(supi: &str, home: Option<Value>) -> SbiRequest {
    let mut request = create(supi, 5, 1, 1, "s", "INITIAL_REQUEST");
    let body = request.http.content.as_deref().unwrap();
    let mut body: Value = serde_json::from_str(body).unwrap();
    body["sNssai"] = json!({ "sst": 5, "sd": "0000a1" });
    body.as_object_mut().unwrap().remove("dnn");
    if let Some(home) = home {
        body["hplmnSnssai"] = home;
    }
    request.http.content = Some(body.to_string());
    request
}

/// Whether the Accept has the slice of the test and that of the home PLMN.
fn tells_the_ue_both(answer: &SbiResponse) -> bool {
    let accept = answer.http.parts.iter().find(|p| {
        let n1 = p.data.as_ref();
        n1.len() > 4 && n1[0] == 0x2E && n1[3] == 0xC2
    });
    let element = [0x22, 8, 5, 0, 0, 0xA1, 1, 1, 2, 3];
    let accept = accept.expect("the Accept").data.to_vec();
    accept.windows(element.len()).any(|part| part == element)
}

/// The subscription is looked up, registered and followed with the S-NSSAI of the home PLMN. The
/// session itself has that of the serving PLMN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udm_is_asked_for_the_home_slice_4011() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let (udm, seen, downlink) = home_udm().await;
    let supi = "imsi-262011000004011";

    // An AMF that says nothing of it: as before, by the slice of this PLMN.
    let refused = handle_sm_context_create(&roamers_create(supi, None)).await;
    assert_eq!(refused.status, 403, "the subscription has no such slice");
    side_effects_settled().await;

    let asked = |of: &str| {
        let seen = seen.lock().unwrap();
        let mut all = seen.iter().filter(|(what, _)| what.starts_with(of));
        all.next_back().map(|(_, body)| body.clone())
    };
    seen.lock().unwrap().clear();
    let wrong = roamers_create(supi, Some(json!({ "sst": 1, "sd": "1" })));
    assert_eq!(handle_sm_context_create(&wrong).await.status, 400);
    assert!(seen.lock().unwrap().is_empty(), "nobody is asked");

    let subscribed = json!({ "sst": 1, "sd": "010203" });
    let answer = handle_sm_context_create(&roamers_create(supi, Some(subscribed.clone()))).await;
    assert_eq!(answer.status, 201);
    let (of, b) = contexts_of(supi).pop().expect("the session");
    assert_eq!(
        (b.dnn.as_str(), b.sst, b.sd.as_deref()),
        ("home-dnn", 5, Some("0000a1"))
    );
    assert_eq!(b.ambr_dl_bps, 40_000_000);
    let registration = asked("PUT").expect("a registration");
    assert_eq!(registration["singleNssai"], subscribed);
    let subscription = asked("POST").expect("a subscription");
    assert_eq!(subscription["singleNssai"], subscribed);
    assert!(tells_the_ue_both(&answer));

    let slicing = charging_session::information(&b, 7, 0);
    let slicing = &slicing["pduSessionInformation"]["networkSlicingInfo"];
    let of_visited = json!({ "sst": 5, "sd": "0000a1" });
    assert_eq!(
        slicing,
        &json!({ "sNSSAI": of_visited, "hPlmnSNSSAI": subscribed })
    );

    // A change of the subscription reaches the session.
    downlink.store(30, Ordering::Relaxed);
    assert_eq!(follow_sm_data(&of, b).await.status, 204);
    let (_, b) = contexts_of(supi).pop().expect("the session");
    assert_eq!(b.ambr_dl_bps, 30_000_000);

    // The UE asks for it again as an existing one.
    let mut existing = roamers_create(supi, Some(subscribed));
    let body = existing.http.content.as_deref().unwrap();
    let body = body.replace("INITIAL_REQUEST", "EXISTING_PDU_SESSION");
    existing.http.content = Some(body);
    let answer = handle_sm_context_create(&existing).await;
    assert_eq!(answer.status, 201);
    assert!(tells_the_ue_both(&answer));
    assert_eq!(contexts_of(supi).len(), 1, "the same session");

    side_effects_settled().await;
    stop_udm_leg();
    udm.stop().await.ok();
}
