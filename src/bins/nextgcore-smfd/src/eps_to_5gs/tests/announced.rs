//! The events of a PDU session that came from EPS (#3233).

use super::told_to_the_udm::{eps_move_to_udm, settled};
use super::*;
use crate::context::{AmbientRestore, PROCESS_STATE_TEST_LOCK};
use crate::{event_delivery, event_exposure};
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

type Told = Arc<Mutex<Vec<(String, u64)>>>;

/// A consumer of the establishment and the release of the sessions of all UEs.
async fn consumer() -> (SbiServer, Told) {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let told = Told::default();
    let sink = Arc::clone(&told);
    let (server, at) = sbi_server_on_free_port(move |request: SbiRequest| {
        let body = request.http.content.as_deref().unwrap_or_default();
        let body: Value = serde_json::from_str(body).unwrap();
        for one in body["eventNotifs"].as_array().unwrap() {
            let event = one["event"].as_str().unwrap().to_string();
            let psi = one["pduSeId"].as_u64().unwrap();
            sink.lock().unwrap().push((event, psi));
        }
        async { SbiResponse::with_status(204) }
    })
    .await;
    let subscription = json!({
        "notifId": "moved",
        "notifUri": format!("http://127.0.0.1:{}/moved", at.port()),
        "eventSubs": [{ "event": "PDU_SES_EST" }, { "event": "PDU_SES_REL" }],
        "anyUeInd": true,
        // A session that is only prepared is not told at once either.
        "ImmeRep": true,
    });
    let request = SbiRequest::post("/nsmf-event-exposure/v1/subscriptions")
        .with_body(subscription.to_string(), "application/json");
    let made = crate::smf_sbi_request_handler(request).await;
    assert_eq!(made.status, 201, "{:?}", made.http.content);
    (server, told)
}

/// How the move goes on after its preparation.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Then {
    Completed,
    /// The AMF did not get the first answer.
    CompletedTwice,
    Cancelled,
    /// The AMF releases the SM context.
    Released,
    /// This SMF ends the SM context.
    EndedHere,
}

/// The establishment is told once the move is complete, and the release after it. Neither is
/// told of a move that does not get there.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_session_has_both_events_or_none_3233() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let ambient = AmbientRestore::new(&held);
    let _store = event_exposure::lock_store();
    for then in [
        Then::Completed,
        Then::CompletedTwice,
        Then::Cancelled,
        Then::Released,
        Then::EndedHere,
    ] {
        event_exposure::clear_for_test();
        let moved = eps_move_to_udm(&ambient, |_| None).await;
        let (server, told) = consumer().await;
        let of = &moved.reference;
        let heard = || async {
            settled().await;
            event_delivery::settled().await;
            told.lock().unwrap().clone()
        };
        let established = ("PDU_SES_EST".to_string(), 5);
        let released = ("PDU_SES_REL".to_string(), 5);
        let release = || crate::handle_sm_context_release(of, None);

        let expected = match then {
            Then::Completed | Then::CompletedTwice => {
                assert_eq!(heard().await, [], "{then:?}: it is only prepared");
                assert_eq!(handle_completed(of, None).await.status, 200);
                if then == Then::CompletedTwice {
                    handle_completed(of, None).await;
                } else {
                    // A handover in 5GS establishes nothing.
                    let prepared = handle_prepared(of, &ho_ack_transfer()).await;
                    assert_eq!(prepared.status, 200);
                    assert_eq!(handle_completed(of, None).await.status, 200);
                }
                assert_eq!(
                    heard().await,
                    std::slice::from_ref(&established),
                    "{then:?}"
                );
                assert_eq!(release().await.status, 204);
                vec![established, released]
            }
            Then::Cancelled => {
                assert_eq!(handle_cancelled(of).await.status, 200);
                vec![]
            }
            Then::Released => {
                assert_eq!(release().await.status, 204);
                vec![]
            }
            Then::EndedHere => {
                crate::release_sm_context_locally(of);
                vec![]
            }
        };
        assert_eq!(heard().await, expected, "{then:?}");
        event_exposure::clear_for_test();
        server.stop().await.expect("stop");
        moved.end().await;
    }
}
