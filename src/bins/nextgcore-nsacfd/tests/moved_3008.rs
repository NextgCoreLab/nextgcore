//! #3008: a UE that had the slice in another NSAC service area, and finds the share of the new
//! one used up (TS 23.502 §4.2.11.2a).

#[allow(dead_code)]
#[path = "shares_3008/peers.rs"]
mod peers;

use std::time::Duration;

use peers::{discovery_nrf, slice, Link, Nsacf};
use serde_json::{json, Value};

const A: &str = "aaaaaaaa-3008-4000-8000-00000000000a";
const B: &str = "aaaaaaaa-3008-4000-8000-00000000000b";
const P: &str = "aaaaaaaa-3008-4000-8000-0000000000f0";
const FIRST: &str = "aaaaaaaa-3008-4000-8000-0000000000a2";
const SECOND: &str = "aaaaaaaa-3008-4000-8000-0000000000a3";
const ON_3GPP: &str = "3GPP_ACCESS";
const ON_WLAN: &str = "NON_3GPP_ACCESS";
const ADMITTED: u16 = 204;
const REFUSED: u16 = 403;

/// Three in all: one is for an area, and two for UEs that move.
fn primary() -> String {
    slice("role: primary, max_ues: 3, grant_step: 1, reserved_ues: 2")
}

fn distributed(link: &Link) -> String {
    let uri = format!("http://127.0.0.1:{}", link.port());
    slice(&format!("role: distributed, primary_uri: '{uri}'"))
}

/// A primary NSACF, and one with a full share of one UE.
async fn full_area(tag: &str) -> (Nsacf, Link, Nsacf) {
    let p = Nsacf::start(&format!("{tag}-p"), P, &primary()).await;
    let link = Link::to(&p).await;
    let a = Nsacf::start(&format!("{tag}-a"), A, &distributed(&link)).await;
    assert_eq!(a.ue("INCREASE", "a0").await.0, ADMITTED);
    assert_eq!(a.ue("INCREASE", "new").await.0, REFUSED);
    (p, link, a)
}

/// How many more UEs the primary NSACF admits itself. They leave again.
async fn room(p: &Nsacf) -> usize {
    let mut room = 0;
    while p.ue("INCREASE", &format!("probe{room}")).await.0 == ADMITTED {
        room += 1;
    }
    for n in 0..room {
        assert_eq!(p.ue("DECREASE", &format!("probe{n}")).await.0, ADMITTED);
    }
    room
}

/// Flag, AMF, access type and indication of the last request to the primary NSACF.
fn last(link: &Link) -> (Value, Value, Value, Value) {
    let (_, agent, body) = link.requests().pop().unwrap();
    assert_eq!(agent, format!("NSACF-{A}"));
    let info = &body["ueACRequestInfo"][0];
    assert_eq!(info["ueRegInd"], Value::Null, "it is of the operation");
    let operation = &info["acuOperationList"][0];
    let flag = operation["updateFlag"].clone();
    let (nf, access) = (body["nfId"].clone(), info["anType"].clone());
    (flag, nf, access, operation["ueRegInd"].clone())
}

fn sent(flag: &str, nf: &str, access: &str, indication: Value) -> (Value, Value, Value, Value) {
    (flag.into(), nf.into(), access.into(), indication)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ue_that_moves_gets_an_entry_at_the_primary_3008() {
    let (p, link, a) = full_area("moves").await;
    assert_eq!(a.moved(FIRST, "INCREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(last(&link), sent("INCREASE", FIRST, ON_3GPP, true.into()));
    assert_eq!(link.answers().pop(), Some(Value::Null), "no limit in it");
    assert_eq!(room(&p).await, 1);

    // The same again: it is counted once, also when there is room in the area by now.
    let asked = link.requests().len();
    assert_eq!(a.moved(FIRST, "INCREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(a.ue("DECREASE", "a0").await.0, ADMITTED);
    assert_eq!(a.moved(FIRST, "INCREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(link.requests().len(), asked);
    assert_eq!(
        a.ue("INCREASE", "a0").await.0,
        ADMITTED,
        "its place is free"
    );

    // Its second access type and a second AMF are of the same entry.
    assert_eq!(a.moved(FIRST, "INCREASE", "m1", ON_WLAN).await, ADMITTED);
    assert_eq!(a.moved(SECOND, "INCREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(room(&p).await, 1);

    assert_eq!(a.moved(FIRST, "INCREASE", "m2", ON_3GPP).await, ADMITTED);
    assert_eq!(a.moved(FIRST, "INCREASE", "m3", ON_3GPP).await, REFUSED);

    // It leaves with its last entry.
    for (amf, access, room_then) in [
        (FIRST, ON_3GPP, 0),
        (SECOND, ON_3GPP, 0),
        (FIRST, ON_WLAN, 1),
    ] {
        assert_eq!(a.moved(amf, "DECREASE", "m1", access).await, ADMITTED);
        assert_eq!(last(&link), sent("DECREASE", amf, access, Value::Null));
        assert_eq!(room(&p).await, room_then, "{amf} {access}");
    }
    assert_eq!(a.moved(FIRST, "INCREASE", "m3", ON_3GPP).await, ADMITTED);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_indication_is_of_one_operation_3008() {
    let (p, link, a) = full_area("one-operation").await;
    let before = link.requests().len();
    let mut info = json!({
        "supi": "m1",
        "anType": ON_3GPP,
        // Not a member of UeACRequestInfo.
        "ueRegInd": true,
        "acuOperationList": [{ "updateFlag": "INCREASE", "snssai": { "sst": 1 } }],
    });
    let send = |info: &Value| {
        let body = json!({ "nfId": FIRST, "ueACRequestInfo": [info] });
        let a = &a;
        async move { a.post("/nnsacf-nsac/v1/slices/ues", &body).await.0 }
    };
    assert_eq!(send(&info).await, REFUSED);
    for (_, _, body) in &link.requests()[before..] {
        let operation = &body["ueACRequestInfo"][0]["acuOperationList"][0];
        assert_eq!(operation["ueRegInd"], Value::Null);
    }
    info["acuOperationList"][0]["ueRegInd"] = json!(true);
    assert_eq!(send(&info).await, ADMITTED);
    assert_eq!(room(&p).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_higher_limit_goes_before_an_entry_at_the_primary_3008() {
    let config = slice("role: primary, max_ues: 4, grant_step: 1, reserved_ues: 2");
    let p = Nsacf::start("higher-p", P, &config).await;
    let link = Link::to(&p).await;
    let a = Nsacf::start("higher-a", A, &distributed(&link)).await;
    for (ue, limit) in [("m1", 1.into()), ("m2", 2.into()), ("m3", Value::Null)] {
        assert_eq!(a.moved(FIRST, "INCREASE", ue, ON_3GPP).await, ADMITTED);
        let answer = link.answers().pop().unwrap();
        assert_eq!(answer["ueAdmissionList"][0]["maxNumUes"], limit, "{ue}");
    }
    assert_eq!(room(&p).await, 1);
    // One of the area leaves without the primary NSACF.
    let asked = link.requests().len();
    assert_eq!(a.moved(FIRST, "DECREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(link.requests().len(), asked);
}

/// An UPDATE is of the entry at the primary NSACF, where the UE is.
#[tokio::test(flavor = "multi_thread")]
async fn the_access_type_changes_where_the_entry_is_3008() {
    let (p, link, a) = full_area("access").await;
    assert_eq!(a.moved(FIRST, "INCREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(a.moved(FIRST, "UPDATE", "m1", ON_WLAN).await, ADMITTED);
    assert_eq!(last(&link).0, "UPDATE");
    assert_eq!(a.moved(FIRST, "DECREASE", "m1", ON_WLAN).await, ADMITTED);
    assert_eq!(room(&p).await, 2);
    a.not_written("uesAtPrimary").await;
}

/// The UE is refused, so its entry must not stay.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_whose_answer_is_lost_is_released_3008() {
    let (p, link, a) = full_area("lost").await;
    link.hold(Duration::from_secs(60));
    assert_eq!(a.moved(FIRST, "INCREASE", "m1", ON_3GPP).await, REFUSED);
    assert_eq!(room(&p).await, 1, "it has the entry");
    link.hold(Duration::ZERO);
    a.written("uesToRelease").await;
    a.not_written("uesToRelease").await;
    assert_eq!(room(&p).await, 2);
    assert_eq!(last(&link), sent("DECREASE", FIRST, ON_3GPP, Value::Null));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_without_an_answer_is_sent_again_also_after_a_restart_3008() {
    let (p, link, a) = full_area("release").await;
    assert_eq!(a.moved(FIRST, "INCREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(a.moved(FIRST, "INCREASE", "m2", ON_3GPP).await, ADMITTED);
    a.written("m2").await;
    let a = a.restart().await;
    link.lead_to_nothing();
    assert_eq!(a.moved(FIRST, "DECREASE", "m1", ON_3GPP).await, ADMITTED);
    a.written("uesToRelease").await;
    let a = a.restart().await;
    assert_eq!(room(&p).await, 0);
    link.lead_to(&p);
    a.not_written("uesToRelease").await;
    assert_eq!(room(&p).await, 1, "m2 is still there");
    assert_eq!(a.moved(FIRST, "DECREASE", "m2", ON_3GPP).await, ADMITTED);
    assert_eq!(room(&p).await, 2);
}

/// The UE is in the area of the primary NSACF by now, with another AMF.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_release_does_not_end_a_newer_entry_3008() {
    let (p, link, a) = full_area("late").await;
    assert_eq!(a.moved(FIRST, "INCREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(p.moved(SECOND, "INCREASE", "m1", ON_3GPP).await, ADMITTED);
    for _ in 0..2 {
        assert_eq!(a.moved(FIRST, "DECREASE", "m1", ON_3GPP).await, ADMITTED);
        assert_eq!(last(&link).0, "DECREASE");
        assert_eq!(room(&p).await, 1);
    }
    // At its own NSACF the only entry goes whoever asks.
    assert_eq!(p.moved(FIRST, "DECREASE", "m1", ON_3GPP).await, ADMITTED);
    assert_eq!(room(&p).await, 2);
}

/// Two distributed NSACFs, each with the other as its primary.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_of_an_nsacf_is_not_passed_on_3008() {
    let nowhere = slice("role: distributed, primary_uri: 'http://127.0.0.1:1'");
    let b = Nsacf::start("circle-b", B, &nowhere).await;
    let to_b = Link::to(&b).await;
    let a = Nsacf::start("circle-a", A, &distributed(&to_b)).await;
    let to_a = Link::to(&a).await;
    let b = b.restart_with(&distributed(&to_a)).await;
    to_b.lead_to(&b);
    for flag in ["INCREASE", "DECREASE", "UPDATE"] {
        a.moved(FIRST, flag, "m1", ON_3GPP).await;
    }
    assert_eq!(to_b.requests().len(), 2, "{:?}", to_b.requests());
    assert!(to_a.requests().is_empty(), "{:?}", to_a.requests());
    for answer in to_b.answers() {
        assert_eq!(answer["cause"], "SLICE_NOT_FOUND");
    }

    // An UPDATE that would be an admission, as the slice does not count the old access type.
    let counts_3gpp = distributed(&to_a).replace("sst: 1,", "sst: 1, access_types: [3GPP_ACCESS],");
    let b = b.restart_with(&counts_3gpp).await;
    let body = json!({ "nfId": FIRST, "ueACRequestInfo": [{
        "supi": "m2",
        "anType": ON_3GPP,
        "acuOperationList": [{ "updateFlag": "UPDATE", "snssai": { "sst": 1 } }],
    }]});
    let path = "/nnsacf-nsac/v1/slices/ues";
    assert_eq!(b.post(path, &body).await.0, REFUSED);
    assert_eq!(to_a.requests().len(), 1, "of an AMF it is passed on");
    let agent = format!("NSACF-{A}");
    let (status, answer) = b.post_as(Some(&agent), path, &body).await;
    assert_eq!(
        (status, &answer["cause"]),
        (REFUSED, &json!("SLICE_NOT_FOUND"))
    );
    assert_eq!(to_a.requests().len(), 1);
}

const REFUSED_RELEASE: &str = "refused the release of a UE, which is given up: status 400";

/// Another try does not change a 400.
#[tokio::test(flavor = "multi_thread")]
async fn a_release_that_is_refused_ends_3008() {
    let nrf = discovery_nrf().await;
    let with_nrf = |slices: String| format!("{slices}  nrf:\n    uri: {}\n", nrf.uri());
    let p = Nsacf::start("ends-p", P, &with_nrf(primary())).await;
    let a = Nsacf::start("ends-a", A, &with_nrf(slice("role: distributed"))).await;
    nrf.has_profiles(2).await;
    let link = Link::to(&p).await;
    nrf.lead_to(P, &link);
    assert_eq!(a.ue("INCREASE", "a0").await.0, ADMITTED);
    assert_eq!(a.moved(FIRST, "INCREASE", "z", ON_3GPP).await, ADMITTED);
    link.refuse("b", 400);
    for ue in ["b-ue1", "b-ue2", "b-ue3"] {
        assert_eq!(a.moved(FIRST, "DECREASE", ue, ON_3GPP).await, ADMITTED);
        assert_eq!(a.moved(FIRST, "INCREASE", ue, ON_3GPP).await, REFUSED);
    }
    a.not_written("uesToRelease").await;
    let log = a.log();
    assert_eq!(log.matches(REFUSED_RELEASE).count(), 3, "{log}");
    // Of the INCREASEs there is one line for a minute.
    assert_eq!(log.matches("refused a request: status 400").count(), 1);
    // The others are answered: it is not asked for at the NRF again, nor said to be away.
    assert_eq!(a.moved(FIRST, "DECREASE", "z", ON_3GPP).await, ADMITTED);
    assert_eq!(room(&p).await, 2);
    let mut queries = nrf.queries();
    queries.retain(|query| query.contains("nsac-sai="));
    assert_eq!(queries.len(), 1);
    for line in ["No help from the primary", "answers again"] {
        assert!(!a.log().contains(line), "{line} in {}", a.log());
    }
    for ue in ["b-ue1", "b-ue2", "b-ue3"] {
        assert!(!a.log().contains(ue), "{ue} in {}", a.log());
    }
}

/// These can end: the token, the load or the configuration can be another one later.
#[tokio::test(flavor = "multi_thread")]
async fn a_release_that_can_succeed_later_stays_3008() {
    let (p, link, a) = full_area("stays").await;
    assert_eq!(a.moved(FIRST, "INCREASE", "z", ON_3GPP).await, ADMITTED);
    link.refuse("z", 403);
    assert_eq!(a.moved(FIRST, "DECREASE", "z", ON_3GPP).await, ADMITTED);
    a.written("uesToRelease").await;
    let asked = link.requests().len();
    let again = async {
        while link.requests().len() == asked {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let again = tokio::time::timeout(Duration::from_secs(20), again).await;
    assert!(again.is_ok(), "it is not sent again");
    assert_eq!(room(&p).await, 1);
    link.refuse("none", 403);
    a.not_written("uesToRelease").await;
    assert_eq!(room(&p).await, 2);
    assert_eq!(a.log().matches("No help from the primary").count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn releases_that_are_too_old_or_too_many_are_given_up_3008() {
    let (_p, link, a) = full_area("many").await;
    a.written("a0").await;
    link.lead_to_nothing();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = now.unwrap().as_secs();
    let a = a.restart_with_state(|state| {
        let entry = |name: String, since: u64| json!([name, FIRST, [ON_3GPP], since]);
        let mut owed: Vec<Value> = (0..10_003)
            .map(|n| entry(format!("n{n}"), now - n))
            .collect();
        owed.push(entry("old".into(), now - 24 * 3600 - 1));
        let quotas = state.as_object_mut().unwrap().values_mut();
        let quota = quotas
            .filter_map(|v| v.get_mut(0))
            .find(|q| q.get("role").is_some());
        quota.unwrap()["uesToRelease"] = json!(owed);
    });
    let a = a.await;
    for gone in ["old", "n10002", "n10001", "n10000"] {
        a.not_written(gone).await;
    }
    a.written("n9999").await;
    let log = a.log();
    let line = "4 releases of UEs that the primary NSACF for S-NSSAI[1] did not confirm are given \
                up: 1 older than 24 hours, 3 over the limit of 10000";
    assert_eq!(log.matches(line).count(), 1);
}
