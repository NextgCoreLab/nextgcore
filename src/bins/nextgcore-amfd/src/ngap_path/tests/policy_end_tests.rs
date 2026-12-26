//! The delete of a policy association is tried again at the PCF that holds it, a limited
//! number of times (#2835).

use super::*;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use std::collections::HashMap;
use std::sync::Mutex;

const TRIES: usize = crate::sbi_path::PEER_UPDATE_ATTEMPTS as usize;

/// A PCF that gives each request for one resource the next of `answers`, then the last.
struct Pcf {
    _server: SbiServer,
    port: u16,
    seen: Arc<Mutex<HashMap<String, usize>>>,
}

impl Pcf {
    async fn that_answers(answers: &'static [u16]) -> Self {
        let seen: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let sink = Arc::clone(&seen);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |req: SbiRequest| {
                let request = format!("{} {}", req.header.method, req.header.uri);
                let mut seen = sink.lock().expect("seen");
                let n = seen.entry(request).or_default();
                let status = answers[(*n).min(answers.len() - 1)];
                *n += 1;
                async move { SbiResponse::with_status(status) }
            })
            .await
            .expect("the PCF starts");
        Self {
            _server: server,
            port: addr.port(),
            seen,
        }
    }

    fn at(&self) -> Option<(String, u16)> {
        Some(("127.0.0.1".to_string(), self.port))
    }

    fn deletes(&self, kind: PolicyKind, id: &str) -> usize {
        let request = delete_of(kind, id);
        let seen = self.seen.lock().expect("seen");
        seen.get(&request).copied().unwrap_or(0)
    }

    async fn deletes_reach(&self, kind: PolicyKind, id: &str, n: usize) {
        for _ in 0..400 {
            if self.deletes(kind, id) >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{kind:?} {id}: {n} deletes wanted, {:?}", self.seen);
    }
}

fn delete_of(kind: PolicyKind, id: &str) -> String {
    let service = match kind {
        PolicyKind::Am => "npcf-am-policy-control",
        PolicyKind::Ue => "npcf-ue-policy-control",
    };
    format!("DELETE /{service}/v1/policies/{id}")
}

const KINDS: [PolicyKind; 2] = [PolicyKind::Am, PolicyKind::Ue];

/// Each way an association ends: the UE is deregistered, the PCF terminates it, a
/// registration replaces it. A PCF that is busy for two tries gets the third, and the PCF
/// that a selection gives now gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_delete_is_tried_again_at_the_pcf_that_holds_the_association_2835() {
    let holder = Pcf::that_answers(&[503, 500, 204]).await;
    let selected = Pcf::that_answers(&[204]).await;
    let _env = SmfEnvGuard::acquire(selected.port).await;
    std::env::set_var("PCF_SBI_ADDR", "127.0.0.1");
    std::env::set_var("PCF_SBI_PORT", selected.port.to_string());
    let mut ngap = test_ngap_server().await;
    let supi = "imsi-001010000283501";
    for (id, name) in [(28_350_001, "deregistered"), (28_350_002, "terminated")] {
        let mut ue = UeNasContext::new(id, 72, 1, false);
        ue.registered = true;
        ue.policy_association_id = Some(name.to_string());
        ue.ue_policy_association_id = Some(name.to_string());
        for held in [
            &mut ue.amf_ue.policy_association,
            &mut ue.amf_ue.ue_policy_association,
        ] {
            held.id = Some(name.to_string());
            held.pcf = holder.at();
            held.notify_token = Some("t-2835".to_string());
        }
        if name == "terminated" {
            ue.amf_ue.supi = Some(supi.to_string());
        }
        ngap.ue_auth_state.insert(id, ue);
    }

    ngap.terminate_policy_associations(28_350_001);
    for kind in ["am", "ue"] {
        let answer = crate::namf_server::test_namf_request_handler(
            SbiRequest::post(format!(
                "/namf-callback/v1/{supi}/{kind}-policy-notify/t-2835/terminate"
            ))
            .with_json_body(&serde_json::json!({
                "resourceUri": "http://pcf/policies/terminated",
                "cause": "UNSPECIFIED",
            }))
            .expect("json"),
        )
        .await;
        assert_eq!(answer.status, 204, "{kind}");
    }
    for kind in KINDS {
        let pcf = holder.at().expect("its address");
        ngap.end_policy_association(kind, "replaced".to_string(), pcf);
    }

    for kind in KINDS {
        for name in ["deregistered", "terminated", "replaced"] {
            holder.deletes_reach(kind, name, 3).await;
        }
    }
    // Longer than the wait before a fourth try.
    tokio::time::sleep(crate::sbi_path::PEER_UPDATE_FIRST_BACKOFF * 10).await;
    let seen = holder.seen.lock().expect("seen").clone();
    assert!(
        seen.len() == 6 && seen.values().all(|n| *n == 3),
        "{seen:?}"
    );
    let elsewhere = selected.seen.lock().expect("seen").clone();
    assert!(
        elsewhere.is_empty(),
        "nothing at the other PCF: {elsewhere:?}"
    );
    std::env::remove_var("PCF_SBI_ADDR");
    std::env::remove_var("PCF_SBI_PORT");
    ngap.ue_auth_state.remove(28_350_001);
    ngap.ue_auth_state.remove(28_350_002);
}

/// A PCF that stays out of order is asked [`TRIES`] times. One that refuses the delete, or
/// does not have the association, is not asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tries_of_a_delete_are_limited_2835() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    for (answers, tries) in [
        (&[500][..], TRIES),
        (&[429, 204], 2),
        (&[204], 1),
        (&[403], 1),
        (&[404], 1),
        // The first try ended the association and its answer was lost on the way.
        (&[504, 404], 2),
    ] {
        let pcf = Pcf::that_answers(answers).await;
        for kind in KINDS {
            let end = spawn_policy_end(kind, "limited".to_string(), pcf.at(), None);
            end.expect("a runtime").await.expect("it ends");
            assert_eq!(
                pcf.deletes(kind, "limited"),
                tries,
                "{kind:?} at a PCF that answers {answers:?}"
            );
        }
    }
}

/// An association that the PCF does not have is ended, and a refused delete is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_association_the_pcf_does_not_have_is_ended_2835() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    for (answers, ended) in [(&[404][..], true), (&[204], true), (&[403], false)] {
        let pcf = Pcf::that_answers(answers).await;
        for kind in KINDS {
            let answer = crate::policy_end::delete(kind, "gone", pcf.at()).await;
            assert_eq!(answer.is_ok(), ended, "{kind:?} {answers:?}: {answer:?}");
        }
    }
}

/// A PCF that accepts the connection and says nothing: the caller goes on at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pcf_that_does_not_answer_holds_nobody_2835() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = silent.local_addr().expect("addr").port();
    let mut ngap = test_ngap_server().await;
    let started = Instant::now();
    for kind in KINDS {
        ngap.end_policy_association(kind, "silent".to_string(), ("127.0.0.1".to_string(), port));
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    let asked = tokio::time::timeout(Duration::from_secs(10), silent.accept()).await;
    assert!(
        matches!(asked, Ok(Ok(_))),
        "the PCF is asked in the background"
    );
    for end in std::mem::take(&mut ngap.cleanups) {
        assert!(!end.is_finished(), "it still waits for the answer");
        end.abort();
    }
}
