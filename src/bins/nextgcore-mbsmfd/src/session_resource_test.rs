//! #3120, #3121: the answer to a create, and who may read an MBS session, through the SBI
//! handler. Each test has an MB-SMF of its own.

use crate::context::{unix_to_rfc3339, MbSmfContext, TEST_CONTEXT};
use crate::mbsmf_sbi_request_handler;
use crate::n4mb::test_upf::TRANSPORT;
use crate::n4mb_restore_test::with_mb_upf;
use crate::n4mb_session_test::{body, create as create_as_nef, tmgi, NEF, SESSIONS};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use std::sync::{Arc, RwLock};

const OTHER: &str = "cccccccc-3121-4000-8000-0000000000c5";
const ROOT: &str = "http://192.0.2.31:7812";

fn mb_smf(sessions: usize) -> Arc<RwLock<MbSmfContext>> {
    let mut context = MbSmfContext::new();
    context.init(sessions);
    Arc::new(RwLock::new(context))
}

async fn ask(mut request: SbiRequest, from: &str) -> SbiResponse {
    request.oauth2_subject = Some(from.to_string());
    mbsmf_sbi_request_handler(request).await
}

async fn create(session: Value, from: &str) -> SbiResponse {
    let body = json!({ "mbsSession": session }).to_string();
    let request = SbiRequest::post(SESSIONS).with_body(body, "application/json");
    ask(request, from).await
}

fn named(service_id: &str) -> Value {
    json!({ "mbsSessionId": { "tmgi": tmgi(service_id) }, "serviceType": "MULTICAST" })
}

fn refusal(rsp: &SbiResponse) -> (u16, Value) {
    (rsp.status, body(rsp)["cause"].clone())
}

fn location(rsp: &SbiResponse) -> String {
    assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
    rsp.http.get_header("location").expect("Location").clone()
}

/// The consumer learns the TMGI that the create allocated, and until when it has it.
#[tokio::test]
async fn a_create_tells_until_when_its_tmgi_is_allocated_3120() {
    let context = mb_smf(8);
    let test = async {
        let rsp = create(
            json!({ "tmgiAllocReq": true, "serviceType": "MULTICAST" }),
            NEF,
        )
        .await;
        assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
        let answer = body(&rsp)["mbsSession"].clone();
        assert_eq!(answer["tmgi"], answer["mbsSessionId"]["tmgi"]);
        let allocated = serde_json::from_value(answer["tmgi"].clone()).unwrap();
        let allocated = crate::context_tmgi_from(Some(&allocated));
        let expiry = context.read().unwrap().tmgi_expiry_of(&allocated);
        let expiry = unix_to_rfc3339(expiry.expect("it is allocated"));
        assert_eq!(answer["expirationTime"], json!(expiry));

        // Nothing is allocated for a consumer that names the TMGI. What it says about these
        // two members, which only the MB-SMF writes, is not read.
        let mut session = named("312001");
        session["tmgi"] = json!("mine");
        session["expirationTime"] = json!(17);
        let rsp = create(session, NEF).await;
        assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
        let answer = &body(&rsp)["mbsSession"];
        assert_eq!(answer.get("tmgi"), None);
        assert_eq!(answer.get("expirationTime"), None);
    };
    TEST_CONTEXT.scope(context.clone(), test).await;
}

/// A session that exists is refused with 403, and a full table is the MB-SMF's error. A
/// duplicate is one when the table is full, too.
#[tokio::test]
async fn a_duplicate_and_a_full_table_are_told_apart_3120() {
    let test = async {
        let duplicate = (403, json!("MBS_SESSION_ALREADY_CREATED"));
        let full = (500, json!("INSUFFICIENT_RESOURCES"));
        location(&create(named("312011"), NEF).await);
        assert_eq!(refusal(&create(named("312011"), NEF).await), duplicate);
        location(&create(named("312012"), NEF).await);
        assert_eq!(refusal(&create(named("312013"), NEF).await), full);
        assert_eq!(refusal(&create(named("312011"), NEF).await), duplicate);
        let rsp = ask(SbiRequest::get(SESSIONS), NEF).await;
        assert_eq!(body(&rsp)["mbsSessions"].as_array().unwrap().len(), 2);
    };
    TEST_CONTEXT.scope(mb_smf(2), test).await;
}

/// The URI of each new resource has the apiRoot. Without an advertised address it is the
/// path, which the consumer resolves against its request.
#[tokio::test]
async fn the_uris_of_new_resources_are_absolute_3120() {
    nextgcore_sbi::test_support::use_dev_profile();
    for root in [ROOT, ""] {
        let context = mb_smf(8);
        if !root.is_empty() {
            context.read().unwrap().set_api_root(root);
        }
        let test = async {
            let events = |event| {
                json!({ "mbsSessionId": { "tmgi": tmgi("312021") }, "nfcInstanceId": NEF,
                        "eventList": [{ "eventType": event }], "notifyUri": "http://127.0.0.1:1/n" })
            };
            let mut session = named("312021");
            session["mbsSessionSubsc"] = events("BROADCAST_DELIVERY_STATUS");
            let rsp = create(session, NEF).await;
            let uri = location(&rsp);
            assert!(
                uri.starts_with(&format!("{root}{SESSIONS}/mbs-sess-")),
                "{uri}"
            );
            let subscription = &body(&rsp)["mbsSession"]["mbsSessionSubsc"];
            let uri = subscription["mbsSessionSubscUri"].as_str().unwrap();
            assert!(
                uri.starts_with(&format!("{root}{SESSIONS}/subscriptions/")),
                "{uri}"
            );

            for (family, event) in [
                ("subscriptions", "BROADCAST_DELIVERY_STATUS"),
                ("contexts/subscriptions", "SESSION_RELEASE"),
            ] {
                let body = json!({ "subscription": events(event) }).to_string();
                let request = SbiRequest::post(format!("{SESSIONS}/{family}"));
                let rsp = ask(request.with_body(body, "application/json"), NEF).await;
                let uri = location(&rsp);
                assert!(
                    uri.starts_with(&format!("{root}{SESSIONS}/{family}/")),
                    "{uri}"
                );
            }
        };
        TEST_CONTEXT.scope(context.clone(), test).await;
    }
}

/// A consumer reads its own sessions only, and nobody reads the TEID or the SEIDs.
#[tokio::test]
async fn a_session_is_read_by_its_creator_only_3121() {
    with_mb_upf(|_, _| async move {
        let mine = location(&create_as_nef("312101", "MULTICAST", json!({})).await);
        let theirs = location(&create(named("312102"), OTHER).await);
        for (who, own, other) in [(NEF, &mine, &theirs), (OTHER, &theirs, &mine)] {
            let list = ask(SbiRequest::get(SESSIONS), who).await;
            assert_eq!(list.status, 200);
            let list = body(&list)["mbsSessions"].clone();
            let [entry] = &list.as_array().unwrap()[..] else {
                panic!("one session: {list}")
            };
            let id = own.rsplit('/').next().unwrap();
            assert_eq!(entry["mbsSessionId"], json!(id));
            assert_eq!(entry["n4mbEstablished"], json!(true));

            let refused = ask(SbiRequest::get(other.as_str()), who).await;
            assert_eq!(refused.status, 403, "{:?}", refused.http.content);
            let read = ask(SbiRequest::get(own.as_str()), who).await;
            assert_eq!(read.status, 200);
            let text = read.http.content.clone().unwrap();
            assert_eq!(
                body(&read)["n4mbSession"],
                json!({ "state": "Established" })
            );
            assert!(!text.contains(&TRANSPORT.c_teid.to_string()), "{text}");
        }
        let nobody = ask(
            SbiRequest::get(SESSIONS),
            "cccccccc-3121-4000-8000-0000000000c6",
        )
        .await;
        assert_eq!(body(&nobody), json!({ "mbsSessions": [] }));
        let unknown = ask(SbiRequest::get(format!("{SESSIONS}/mbs-sess-0")), NEF).await;
        assert_eq!(unknown.status, 404);
    })
    .await;
}
