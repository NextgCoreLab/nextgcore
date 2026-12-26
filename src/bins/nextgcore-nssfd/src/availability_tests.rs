//! Availability documents, subscriptions, notifications and the selections that read them,
//! driven through the request handler (#2987 to #2993).

use super::*;
use nextgcore_sbi::server::SbiServerConfig;
use serde_json::{json, Value};
use std::net::SocketAddr;
use tokio::sync::mpsc::UnboundedReceiver;

const AMF_1: &str = "aaaaaaaa-2987-4000-8000-000000000001";
const AMF_2: &str = "aaaaaaaa-2987-4000-8000-000000000002";
const WATCHER: &str = "aaaaaaaa-2987-4000-8000-0000000000ff";
const DOCS: &str = "/nnssf-nssaiavailability/v1/nssai-availability";

fn tai(tac: &str) -> Value {
    json!({ "plmnId": { "mcc": "999", "mnc": "70" }, "tac": tac })
}

fn range(tacs: Value) -> Value {
    json!({ "plmnId": { "mcc": "999", "mnc": "70" }, "tacRangeList": tacs })
}

fn slices(ssts: &[u8]) -> Value {
    ssts.iter().map(|sst| json!({ "sst": sst })).collect()
}

/// An entry of an availability document.
fn at(tac: &str, ssts: &[u8]) -> Value {
    json!({ "tai": tai(tac), "supportedSnssaiList": slices(ssts) })
}

fn doc(entries: &[Value]) -> Value {
    json!({ "supportedNssaiAvailabilityData": entries })
}

fn body(resp: &SbiResponse) -> Value {
    serde_json::from_str(resp.http.content.as_deref().unwrap_or("null")).expect("JSON")
}

/// `req` from the NF instance `from`, or from one that is not verified when it is empty.
async fn send(mut req: SbiRequest, from: &str) -> SbiResponse {
    req.oauth2_subject = Some(from.to_string()).filter(|f| !f.is_empty());
    nssf_sbi_request_handler(req).await
}

async fn put(amf: &str, doc: &Value) -> SbiResponse {
    let req = SbiRequest::put(format!("{DOCS}/{amf}"))
        .with_json_body(doc)
        .expect("encode");
    send(req, amf).await
}

async fn patch(amf: &str, ops: Value) -> SbiResponse {
    let req = SbiRequest::patch(format!("{DOCS}/{amf}"))
        .with_body(ops.to_string(), "application/json-patch+json");
    send(req, amf).await
}

/// An AMF that subscribed and records what it is told.
struct Watcher {
    server: SbiServer,
    told: UnboundedReceiver<Value>,
    id: String,
    created: Value,
}

impl Watcher {
    async fn subscribe(more: Value) -> Self {
        Self::subscribe_as(WATCHER, more).await
    }

    async fn subscribe_as(from: &str, more: Value) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], addr.port()))),
            listener,
        );
        let (tx, told) = tokio::sync::mpsc::unbounded_channel();
        server
            .start(move |req: SbiRequest| {
                let tx = tx.clone();
                async move {
                    nextgcore_sbi::test_support::assert_callback(
                        &req,
                        Some("Nnssf_NSSAIAvailability_Notification"),
                    );
                    let text = req.http.content.unwrap_or_default();
                    let _ = tx.send(serde_json::from_str(&text).unwrap_or(Value::Null));
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("receiver starts");
        let mut sub = json!({
            "nfNssaiAvailabilityUri": format!("http://127.0.0.1:{}/cb", addr.port()),
            "event": "SNSSAI_STATUS_CHANGE_REPORT",
            "supportedFeatures": "1",
        });
        for (k, v) in more.as_object().expect("an object") {
            sub[k] = v.clone();
        }
        let req = SbiRequest::post(format!("{DOCS}/subscriptions"))
            .with_json_body(&sub)
            .expect("encode");
        let resp = send(req, from).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let created = body(&resp);
        Self {
            server,
            told,
            id: created["subscriptionId"].as_str().expect("an id").into(),
            created,
        }
    }

    /// The next notification, as `tac -> [sst]` of the individual areas.
    async fn next(&mut self) -> Value {
        let v = tokio::time::timeout(Duration::from_secs(5), self.told.recv())
            .await
            .expect("a notification")
            .expect("the receiver runs");
        assert_eq!(v["subscriptionId"], json!(self.id));
        v["authorizedNssaiAvailabilityData"].clone()
    }

    async fn stop(self) {
        self.server.stop().await.expect("stop");
    }
}

/// `[(tac, ssts)]` of `authorizedNssaiAvailabilityData`, without lists and ranges.
fn areas(data: &Value) -> Vec<(String, Vec<u64>)> {
    data.as_array()
        .expect("an array")
        .iter()
        .map(|e| {
            let ssts = e["supportedSnssaiList"].as_array().expect("S-NSSAIs");
            (
                e["tai"]["tac"].as_str().expect("a TAC").to_string(),
                ssts.iter().filter_map(|s| s["sst"].as_u64()).collect(),
            )
        })
        .collect()
}

fn area(tac: &str, ssts: &[u64]) -> (String, Vec<u64>) {
    (tac.to_string(), ssts.to_vec())
}

async fn select(params: &[(&str, Value)]) -> SbiResponse {
    let mut req = SbiRequest::get("/nnssf-nsselection/v2/network-slice-information");
    for (k, v) in [("nf-type", "AMF"), ("nf-id", AMF_1)] {
        req.http.params.insert(k.to_string(), v.to_string());
    }
    for (k, v) in params {
        req.http.params.insert(k.to_string(), v.to_string());
    }
    send(req, AMF_1).await
}

/// A registration for `requested`, all of them subscribed and the first one the default.
async fn register(requested: &[u8], tac: &str, more: &[(&str, Value)]) -> SbiResponse {
    let subscribed: Value = requested
        .iter()
        .enumerate()
        .map(|(i, sst)| json!({ "subscribedSnssai": { "sst": sst }, "defaultIndication": i == 0 }))
        .collect();
    let info = json!({ "subscribedNssai": subscribed, "requestedNssai": slices(requested) });
    let mut params = vec![
        ("slice-info-request-for-registration", info),
        ("tai", tai(tac)),
    ];
    params.extend_from_slice(more);
    select(&params).await
}

/// The SSTs of a list of the answer; `key` is the member that holds each S-NSSAI.
fn ssts(list: &Value, key: &str) -> Vec<u64> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| if key.is_empty() { v } else { &v[key] }["sst"].as_u64())
        .collect()
}

fn allowed(resp: &SbiResponse) -> Vec<u64> {
    ssts(
        &body(resp)["allowedNssaiList"][0]["allowedSnssaiList"],
        "allowedSnssai",
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_area_that_an_amf_no_longer_serves_is_notified_2987() {
    let _guard = context::nssf_test_guard(512);
    assert_eq!(
        put(AMF_1, &doc(&[at("000001", &[1]), at("000002", &[1])]))
            .await
            .status,
        200
    );
    let mut one = Watcher::subscribe(json!({ "taiList": [tai("000001")] })).await;
    let mut two = Watcher::subscribe(json!({ "taiList": [tai("000002")] })).await;

    // PUT without the second area: its subscriber hears of it, with nothing left there.
    put(AMF_1, &doc(&[at("000001", &[1])])).await;
    assert_eq!(two.next().await, json!([]));

    // The same document again tells nobody. The next notification is the one for the
    // S-NSSAI that is added after it, and it is the first one for this area.
    put(AMF_1, &doc(&[at("000001", &[1])])).await;
    put(AMF_1, &doc(&[at("000001", &[1, 2])])).await;
    assert_eq!(areas(&one.next().await), [area("000001", &[1, 2])]);

    // PATCH that adds an entry, and one that removes it.
    let entry = json!([{ "op": "add", "path": "/supportedNssaiAvailabilityData/-",
                         "value": at("000002", &[3]) }]);
    assert_eq!(patch(AMF_1, entry).await.status, 200);
    assert_eq!(areas(&two.next().await), [area("000002", &[3])]);
    let gone = json!([{ "op": "remove", "path": "/supportedNssaiAvailabilityData/1" }]);
    assert_eq!(patch(AMF_1, gone).await.status, 200);
    assert_eq!(two.next().await, json!([]));

    // DELETE.
    let req = SbiRequest::delete(format!("{DOCS}/{AMF_1}"));
    assert_eq!(send(req, AMF_1).await.status, 204);
    assert_eq!(one.next().await, json!([]));
    assert!(one.told.try_recv().is_err(), "one notification per change");
    assert!(two.told.try_recv().is_err(), "one notification per change");
    one.stop().await;
    two.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_range_of_areas_counts_in_the_selection_2988() {
    let _guard = context::nssf_test_guard(512);
    let mut entry = at("000001", &[1]);
    entry["taiRangeList"] = json!([range(json!([
        { "start": "000010", "end": "00001f" },
        { "pattern": "^0002[0-9a-fA-F]{2}$" },
        { "pattern": "^00030(1|3)$" },
    ]))]);
    let resp = put(AMF_1, &doc(&[entry])).await;
    assert_eq!(resp.status, 200, "{:?}", resp.http.content);
    with_nssf_context(|c| c.nsi_add("http://nrf.example.com", 1, None));

    for (tac, served) in [
        ("000001", true),
        ("00000f", false),
        ("000010", true),
        ("000018", true),
        ("00001F", true),
        ("000020", false),
        ("0001ff", false),
        ("000200", true),
        ("0002ff", true),
        ("000300", false),
        ("000301", true),
        ("000302", false),
        ("000303", true),
    ] {
        let resp = register(&[1], tac, &[]).await;
        assert_eq!(resp.status, if served { 200 } else { 403 }, "{tac}");
        let session = json!({ "sNssai": { "sst": 1 }, "roamingIndication": "NON_ROAMING" });
        let resp = select(&[
            ("slice-info-request-for-pdu-session", session),
            ("tai", tai(tac)),
        ])
        .await;
        assert_eq!(resp.status, if served { 200 } else { 403 }, "{tac}");
    }
    // The same TACs of another PLMN are other areas.
    let info = json!({
        "subscribedNssai": [{ "subscribedSnssai": { "sst": 1 }, "defaultIndication": true }],
    });
    let other = json!({ "plmnId": { "mcc": "999", "mnc": "71" }, "tac": "000010" });
    let resp = select(&[
        ("slice-info-request-for-registration", info),
        ("tai", other),
    ])
    .await;
    assert_eq!(resp.status, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_subscription_for_a_range_is_for_that_range_2988() {
    let _guard = context::nssf_test_guard(512);
    let ranges = json!([range(json!([{ "start": "000010", "end": "00001f" }]))]);
    let mut sub = Watcher::subscribe(json!({ "taiList": [], "taiRangeList": ranges })).await;
    assert!(sub.created.get("authorizedNssaiAvailabilityData").is_none());

    // Outside, then at each edge.
    put(AMF_1, &doc(&[at("00000f", &[1]), at("000020", &[1])])).await;
    put(AMF_1, &doc(&[at("000010", &[1])])).await;
    assert_eq!(areas(&sub.next().await), [area("000010", &[1])]);
    put(AMF_1, &doc(&[at("00001f", &[1])])).await;
    assert_eq!(areas(&sub.next().await), [area("00001f", &[1])]);

    // A range that overlaps: only the common part is told.
    let mut entry = at("000001", &[2]);
    entry["taiRangeList"] = json!([range(json!([{ "start": "00001e", "end": "000030" }]))]);
    put(AMF_1, &doc(&[entry])).await;
    let told = sub.next().await;
    assert_eq!(areas(&told), [area("00001e", &[2])]);
    assert_eq!(
        told[0]["taiRangeList"],
        json!([range(json!([{ "start": "00001e", "end": "00001f" }]))])
    );

    // The subscription keeps its range when it is modified, and in the snapshot.
    let ops = json!([{ "op": "add", "path": "/amfSetId", "value": "999-70-01-001" }]);
    let req = SbiRequest::patch(format!("{DOCS}/subscriptions/{}", sub.id))
        .with_body(ops.to_string(), "application/json-patch+json");
    assert_eq!(send(req, WATCHER).await.status, 200);
    put(AMF_1, &doc(&[at("000009", &[1])])).await;
    assert_eq!(sub.next().await, json!([]), "the range is served no more");
    put(AMF_1, &doc(&[at("000009", &[2])])).await;
    put(AMF_1, &doc(&[at("000011", &[3])])).await;
    assert_eq!(areas(&sub.next().await), [area("000011", &[3])]);
    sub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_area_that_cannot_be_read_is_refused_2988() {
    let _guard = context::nssf_test_guard(512);
    let good = json!({ "start": "000010", "end": "00001f" });
    for (what, list) in [
        ("no array", json!({})),
        ("no PLMN", json!([{ "tacRangeList": [good] }])),
        ("no TACs", json!([range(json!([]))])),
        ("no end", json!([range(json!([{ "start": "000010" }]))])),
        (
            "backwards",
            json!([range(json!([{ "start": "00001f", "end": "000010" }]))]),
        ),
        (
            "no TAC",
            json!([range(json!([{ "start": "xyz", "end": "000010" }]))]),
        ),
        (
            "both forms",
            json!([range(
                json!([{ "start": "000010", "end": "00001f", "pattern": "^0000..$" }])
            )]),
        ),
        (
            "a pattern that is none",
            json!([range(json!([good, { "pattern": "0000)|(?:" }]))]),
        ),
    ] {
        let mut entry = at("000001", &[1]);
        entry["taiRangeList"] = list.clone();
        let resp = put(AMF_1, &doc(&[entry])).await;
        assert_eq!(resp.status, 400, "{what}");
        assert_eq!(body(&resp)["cause"], "OPTIONAL_IE_INCORRECT", "{what}");
        let stored = with_nssf_context(|c| c.get_nssai_availability(AMF_1)).flatten();
        assert!(stored.is_none(), "{what} is not stored");

        let sub = json!({
            "nfNssaiAvailabilityUri": "http://127.0.0.1:9/cb",
            "event": "SNSSAI_STATUS_CHANGE_REPORT",
            "taiRangeList": list,
        });
        let req = SbiRequest::post(format!("{DOCS}/subscriptions"))
            .with_json_body(&sub)
            .expect("encode");
        assert_eq!(send(req, WATCHER).await.status, 400, "{what}");
        assert_eq!(with_nssf_context(|c| c.subscription_count()), Some(0));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn every_answer_has_each_area_once_with_its_restrictions_2991() {
    let _guard = context::nssf_test_guard(512);
    let home = context::PlmnId::new("001", "01");
    with_nssf_context(|c| {
        c.set_plmn_snssai_restrictions(&home, vec![context::SNssai::new(2, None)])
    });
    let restricted = json!([{ "homePlmnId": { "mcc": "001", "mnc": "01" },
                              "sNssaiList": [{ "sst": 2 }] }]);

    // The update answer is about the AMF's own document.
    let resp = put(AMF_1, &doc(&[at("000001", &[1, 2])])).await;
    let own = body(&resp)["authorizedNssaiAvailabilityData"].clone();
    assert_eq!(areas(&own), [area("000001", &[1, 2])]);
    assert_eq!(own[0]["restrictedSnssaiList"], restricted);
    put(AMF_2, &doc(&[at("000001", &[2, 3]), at("000002", &[1])])).await;

    // The subscription answer and the notification are about all of them.
    let mut sub = Watcher::subscribe(json!({ "taiList": [tai("000001")] })).await;
    let created = &sub.created["authorizedNssaiAvailabilityData"];
    assert_eq!(areas(created), [area("000001", &[1, 2, 3])]);
    assert_eq!(created[0]["restrictedSnssaiList"], restricted);
    put(AMF_1, &doc(&[at("000001", &[4])])).await;
    let told = sub.next().await;
    assert_eq!(areas(&told), [area("000001", &[4, 2, 3])]);
    assert_eq!(told[0]["restrictedSnssaiList"], restricted);

    // An S-NSSAI that the PLMN has no more is not authorized, and an area that has none
    // left is not in the answer.
    with_nssf_context(|c| c.set_plmn_supported_snssais(Some(vec![context::SNssai::new(1, None)])));
    put(AMF_1, &doc(&[at("000001", &[1])])).await;
    assert_eq!(areas(&sub.next().await), [area("000001", &[1])]);
    let req = SbiRequest::delete(format!("{DOCS}/{AMF_1}"));
    assert_eq!(send(req, AMF_1).await.status, 204);
    assert_eq!(sub.next().await, json!([]));
    with_nssf_context(|c| {
        c.set_plmn_supported_snssais(None);
        c.clear_plmn_snssai_restrictions();
    });
    sub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_consumer_without_onssai_gets_single_areas_2991() {
    let _guard = context::nssf_test_guard(512);
    let mut entry = at("000001", &[1]);
    entry["taiList"] = json!([tai("000002")]);
    entry["taiRangeList"] = json!([range(json!([{ "start": "000010", "end": "00001f" }]))]);
    put(AMF_1, &doc(&[entry])).await;

    let asked = json!([tai("000001"), tai("000002"), tai("000011")]);
    let old =
        Watcher::subscribe(json!({ "taiList": asked.clone(), "supportedFeatures": "2" })).await;
    let data = &old.created["authorizedNssaiAvailabilityData"];
    assert_eq!(
        areas(data),
        [
            area("000001", &[1]),
            area("000002", &[1]),
            area("000011", &[1])
        ]
    );
    let text = data.to_string();
    assert!(!text.contains("taiList") && !text.contains("taiRangeList"));
    old.stop().await;

    let new = Watcher::subscribe(json!({ "taiList": asked })).await;
    let data = &new.created["authorizedNssaiAvailabilityData"];
    assert_eq!(areas(data), [area("000001", &[1])]);
    assert_eq!(data[0]["taiList"], json!([tai("000002"), tai("000011")]));
    assert!(
        data[0].get("taiRangeList").is_none(),
        "no range was asked for"
    );
    new.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn a_slice_that_is_closed_for_the_home_plmn_is_not_selected_2993() {
    let _guard = context::nssf_test_guard(512);
    let closed = context::PlmnId::new("001", "01");
    with_nssf_context(|c| {
        c.nsi_add("http://nrf.example.com", 1, None);
        c.nsi_add("http://nrf.example.com", 2, None);
        c.set_plmn_snssai_restrictions(&closed, vec![context::SNssai::new(2, None)]);
    });
    let home = |mcc: &str, mnc: &str| [("home-plmn-id", json!({ "mcc": mcc, "mnc": mnc }))];

    let resp = register(&[1, 2], "000001", &home("001", "01")).await;
    assert_eq!(resp.status, 200);
    assert_eq!(allowed(&resp), [1]);
    let answer = body(&resp);
    assert_eq!(ssts(&answer["rejectedNssaiInPlmn"], ""), [2]);
    assert_eq!(ssts(&answer["configuredNssai"], "configuredSnssai"), [1]);
    // Nothing else asked for or default: refused.
    let resp = register(&[2], "000001", &home("001", "01")).await;
    assert_eq!(resp.status, 403);
    assert_eq!(body(&resp)["cause"], "SNSSAI_NOT_SUPPORTED");
    // Another home PLMN, and a UE at home.
    for more in [&home("001", "02")[..], &[]] {
        let resp = register(&[1, 2], "000001", more).await;
        assert_eq!(allowed(&resp), [1, 2], "{more:?}");
        assert!(body(&resp).get("rejectedNssaiInPlmn").is_none());
    }

    let session = |sst: u8| {
        let info = json!({ "sNssai": { "sst": sst }, "roamingIndication": "LOCAL_BREAKOUT" });
        ("slice-info-request-for-pdu-session", info)
    };
    for (sst, mnc, status) in [(2, "01", 403), (1, "01", 200), (2, "02", 200)] {
        let [home] = home("001", mnc);
        let resp = select(&[session(sst), home, ("tai", tai("000001"))]).await;
        assert_eq!(resp.status, status, "sst {sst} of 001-{mnc}");
        if status == 403 {
            assert_eq!(body(&resp)["cause"], "SNSSAI_NOT_SUPPORTED");
        }
    }
    // The restrictions of a home PLMN that cannot be read are not known.
    for wrong in [
        json!({ "mcc": "1", "mnc": "01" }),
        json!({ "mcc": "001" }),
        json!("00101"),
    ] {
        for resp in [
            register(&[1], "000001", &[("home-plmn-id", wrong.clone())]).await,
            select(&[session(1), ("home-plmn-id", wrong.clone())]).await,
        ] {
            assert_eq!(resp.status, 400, "{wrong}");
            assert_eq!(body(&resp)["cause"], "INVALID_QUERY_PARAM");
        }
    }
    with_nssf_context(|c| c.clear_plmn_snssai_restrictions());
}

/// A registration with `(sst, groups)` subscribed, the first one the default.
async fn register_with_groups(
    subscribed: &[(u8, &[&str])],
    requested: &[u8],
    more: Value,
) -> SbiResponse {
    let subscribed: Value = subscribed
        .iter()
        .enumerate()
        .map(|(i, (sst, groups))| {
            let mut s = json!({ "subscribedSnssai": { "sst": sst }, "defaultIndication": i == 0 });
            if !groups.is_empty() {
                s["subscribedNsSrgList"] = json!(groups);
            }
            s
        })
        .collect();
    let mut info = json!({ "subscribedNssai": subscribed, "requestedNssai": slices(requested) });
    for (k, v) in more.as_object().expect("an object") {
        info[k] = v.clone();
    }
    select(&[("slice-info-request-for-registration", info)]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_allowed_slices_share_a_group_2989() {
    let _guard = context::nssf_test_guard(512);
    let subscribed: &[(u8, &[&str])] = &[
        (1, &["a", "b"]),
        (2, &["a", "b"]),
        (3, &["b", "c"]),
        (4, &["a"]),
        (5, &["c"]),
    ];
    for (requested, want) in [
        (&[1, 2][..], &[1, 2][..]),
        (&[1, 5], &[1]),
        // The UE's order decides.
        (&[5, 1], &[5]),
        // Each one shares a group with the first, but there is none for all three.
        (&[1, 3, 4], &[1, 3]),
        (&[1, 4, 3], &[1, 4]),
    ] {
        let resp = register_with_groups(subscribed, requested, json!({})).await;
        assert_eq!(resp.status, 200);
        assert_eq!(allowed(&resp), want, "{requested:?}");
        let answer = body(&resp);
        for list in ["rejectedNssaiInPlmn", "rejectedNssaiInTa"] {
            assert!(
                answer.get(list).is_none(),
                "one that does not fit is no {list}"
            );
        }
    }

    // Configured: what has all groups of the default, for a UE that does not know them.
    for (more, want) in [
        (json!({}), &[1, 2][..]),
        (json!({ "ueSupNssrgInd": false }), &[1, 2]),
        (json!({ "ueSupNssrgInd": true }), &[1, 2, 3, 4, 5]),
        (
            json!({ "ueSupNssrgInd": false, "suppressNssrgInd": true }),
            &[1, 2, 3, 4, 5],
        ),
    ] {
        let resp = register_with_groups(subscribed, &[1], more.clone()).await;
        let answer = body(&resp);
        assert_eq!(
            ssts(&answer["configuredNssai"], "configuredSnssai"),
            want,
            "{more}"
        );
    }

    // Without groups nothing changes.
    let resp = register_with_groups(&[(1, &[]), (5, &[])], &[5, 1], json!({})).await;
    assert_eq!(allowed(&resp), [5, 1]);
    let configured = body(&resp)["configuredNssai"].clone();
    assert_eq!(ssts(&configured, "configuredSnssai"), [1, 5]);
    // One S-NSSAI without a group shares none with the others.
    let resp = register_with_groups(&[(1, &["a"]), (5, &[])], &[5, 1], json!({})).await;
    assert_eq!(allowed(&resp), [1]);
}

/// The subscription has the groups of the HPLMN S-NSSAIs (TS 23.501 §5.15.12.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_groups_are_those_of_the_mapped_slices_2989() {
    let _guard = context::nssf_test_guard(512);
    let map = |serving: u8, home: u8| json!({ "servingSnssai": { "sst": serving }, "homeSnssai": { "sst": home } });
    let more = json!({ "mappingOfNssai": [map(11, 1), map(12, 2), map(13, 3)] });
    let subscribed: &[(u8, &[&str])] = &[(1, &["a"]), (2, &["b"]), (3, &["a", "b"])];
    let resp = register_with_groups(subscribed, &[11, 12, 13], more).await;
    assert_eq!(resp.status, 200);
    assert_eq!(allowed(&resp), [11, 13]);
}

#[test]
fn ranges_are_cut_and_joined() {
    use crate::availability::{changed_area, entries, Area};
    let with = |ssts: &[u8], tacs: Value| {
        let mut e = at("000001", ssts);
        e["taiRangeList"] = json!([range(tacs)]);
        entries(&doc(&[e]))
    };
    let whole = with(&[1], json!([{ "start": "000010", "end": "00001f" }]));
    let parts = with(
        &[1],
        json!([{ "start": "000010", "end": "000017" }, { "pattern": "^000018$" },
               { "start": "000019", "end": "00001f" }]),
    );
    assert!(changed_area(&whole, &parts).is_empty(), "the same areas");
    let less = with(&[1], json!([{ "start": "000012", "end": "00001f" }]));
    let mut v = json!({});
    changed_area(&whole, &less).put_into(&mut v);
    assert_eq!(
        v["taiRangeList"],
        json!([range(json!([{ "start": "000010", "end": "000011" }]))])
    );
    assert_eq!(v["taiList"], json!([]));

    // The highest TAC, and a pattern next to a range.
    let read = |tacs: Value| Area::from_json(&json!({ "taiRangeList": [range(tacs)] })).0;
    let top = read(json!([{ "start": "fffffe", "end": "ffffff" }]));
    let odd = read(json!([{ "pattern": "^fffff[13579bdf]$" }]));
    let low = read(json!([{ "pattern": "^0000..$" }]));
    assert!(top.overlaps(&odd) && odd.overlaps(&top));
    assert!(!top.overlaps(&low) && !low.overlaps(&top));
    let all = with(&[1], json!([{ "start": "000000", "end": "ffffff" }]));
    changed_area(&all, &[]).put_into(&mut v);
    assert_eq!(
        v["taiRangeList"],
        json!([range(json!([{ "start": "000000", "end": "ffffff" }]))])
    );
}

/// An AMF gets the answer to its own update and no notification for it (TS 29.531
/// §5.3.2.5.1), also when its subscription has no `amfId`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn an_amf_is_not_notified_of_its_own_update_2992() {
    let _guard = context::nssf_test_guard(512);
    let mut own = Watcher::subscribe_as(AMF_1, json!({})).await;
    let mut unverified = Watcher::subscribe_as("", json!({ "amfId": AMF_1 })).await;
    // `amfId` is what a consumer says: the verified creator is another NF, which has got no
    // answer to the update.
    let mut other = Watcher::subscribe(json!({ "amfId": AMF_1 })).await;

    put(AMF_1, &doc(&[at("000001", &[1])])).await;
    assert_eq!(areas(&other.next().await), [area("000001", &[1])]);
    put(AMF_2, &doc(&[at("000001", &[2])])).await;
    for watcher in [&mut own, &mut unverified, &mut other] {
        assert_eq!(areas(&watcher.next().await), [area("000001", &[1, 2])]);
    }
    // PATCH and DELETE are updates too.
    let more = json!([{ "op": "add", "path": "/supportedNssaiAvailabilityData/-",
                        "value": at("000002", &[1]) }]);
    assert_eq!(patch(AMF_1, more).await.status, 200);
    other.next().await;
    let req = SbiRequest::delete(format!("{DOCS}/{AMF_1}"));
    assert_eq!(send(req, AMF_1).await.status, 204);
    other.next().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for mut watcher in [own, unverified, other] {
        assert!(watcher.told.try_recv().is_err(), "one too many");
        watcher.stop().await;
    }
}

/// `nsagInfos` of the answer to a request with `info` for the area `tac`.
async fn groups_for(scenario: &str, info: &Value, tac: Option<&str>) -> Value {
    let mut params = vec![(scenario, info.clone())];
    params.extend(tac.map(|tac| ("tai", tai(tac))));
    let resp = select(&params).await;
    assert_eq!(resp.status, 200, "{:?}", resp.http.content);
    body(&resp)["nsagInfos"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn the_slice_groups_of_the_area_are_told_2990() {
    const REGISTRATION: &str = "slice-info-request-for-registration";
    const UPDATE: &str = "slice-info-request-for-ue-cu";
    let _guard = context::nssf_test_guard(512);
    let group = |id: u16, ssts: &[u8]| json!({ "nsagIds": [id], "snssaiList": slices(ssts) });
    let with = |mut v: Value, key: &str, member: Value| {
        v[key] = member;
        v
    };
    let entry = |tac: &str, infos: Value| with(at(tac, &[1, 2, 3]), "nsagInfos", infos);

    let mut ranged = entry("000010", json!([group(20, &[1])]));
    ranged["taiRangeList"] = json!([range(json!([{ "start": "000010", "end": "00001f" }]))]);
    let one = doc(&[
        entry(
            "000001",
            json!([
                group(7, &[1, 9]),
                // Of a slice that is not configured for this UE.
                group(8, &[3]),
                // For one area by itself, and for another one.
                with(group(9, &[2]), "taiList", json!([tai("000001")])),
                with(group(10, &[2]), "taiList", json!([tai("000002")])),
                // What cannot be read is not passed on.
                { "snssaiList": slices(&[1]) },
                { "nsagIds": [], "snssaiList": slices(&[1]) },
                { "nsagIds": [12] },
                group(256, &[1]),
                with(group(13, &[1]), "taiList", json!([{ "tac": "000001" }])),
            ]),
        ),
        entry("000002", json!([group(11, &[1])])),
        ranged,
    ]);
    assert_eq!(put(AMF_1, &one).await.status, 200);
    // A second AMF of the area: the same group again, and one more.
    let two = doc(&[entry("000001", json!([group(7, &[1]), group(14, &[1, 2])]))]);
    assert_eq!(put(AMF_2, &two).await.status, 200);

    let info = json!({
        "subscribedNssai": [
            { "subscribedSnssai": { "sst": 1 }, "defaultIndication": true },
            { "subscribedSnssai": { "sst": 2 }, "defaultIndication": false },
        ],
        "nsagSupported": true,
    });
    let here = json!([tai("000001")]);
    let want = json!([
        with(group(7, &[1]), "taiList", here.clone()),
        with(group(9, &[2]), "taiList", here.clone()),
        with(group(14, &[1, 2]), "taiList", here),
    ]);
    let requested = with(info.clone(), "requestedNssai", slices(&[1]));
    for (scenario, info) in [
        (REGISTRATION, &info),
        (REGISTRATION, &requested),
        (UPDATE, &info),
        (UPDATE, &requested),
    ] {
        assert_eq!(groups_for(scenario, info, Some("000001")).await, want);
        assert_eq!(
            groups_for(scenario, info, Some("000002")).await,
            json!([with(group(11, &[1]), "taiList", json!([tai("000002")]))])
        );
        // Inside a range: the area of the entry, as it was given.
        let in_range = groups_for(scenario, info, Some("000015")).await;
        assert_eq!(in_range[0]["nsagIds"], json!([20]));
        assert_eq!(in_range[0]["taiList"], json!([tai("000010")]));
        assert_eq!(
            in_range[0]["taiRangeList"],
            json!([range(json!([{ "start": "000010", "end": "00001f" }]))])
        );
        // No area, or a UE that does not know the groups.
        assert_eq!(groups_for(scenario, info, None).await, Value::Null);
        for flag in [json!(false), Value::Null, json!("true")] {
            let info = with(info.clone(), "nsagSupported", flag);
            assert_eq!(
                groups_for(scenario, &info, Some("000001")).await,
                Value::Null
            );
        }
    }

    // None known: the member is absent and not an empty list.
    put(AMF_1, &doc(&[at("000001", &[1])])).await;
    put(AMF_2, &doc(&[at("000001", &[1])])).await;
    let none = groups_for(REGISTRATION, &info, Some("000001")).await;
    assert_eq!(none, Value::Null);
}
