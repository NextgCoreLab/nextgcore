//! `global.max.ue` and the UE records it counts (#3258).

use super::establishment_outcome::{unanswered_create, Answers, Upf};
use super::session_release::{amf, create, until};
use super::*;

/// The process-wide context with a limit of its own, until this is dropped.
struct MaxUe(usize);

impl MaxUe {
    fn set(ues: usize) -> Self {
        let ctx = smf_self();
        let mut ctx = ctx.write().unwrap();
        Self(ctx.set_max_ue_for_test(ues))
    }
}

impl Drop for MaxUe {
    fn drop(&mut self) {
        if let Ok(mut ctx) = smf_self().write() {
            ctx.set_max_ue_for_test(self.0);
        }
    }
}

fn ues() -> usize {
    smf_self().read().unwrap().ue_count()
}

/// More subscribers than the limit, one after the other, each session ended in another
/// way: by the UE, by the PCF, and by a UPF that does not answer the establishment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribers_who_left_do_not_count_3258() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    // Long enough that a busy machine is not taken for a silent UPF.
    let upf = Upf::start(std::time::Duration::from_millis(500)).await;
    let (srv, port, _posts) = amf((200, "N1_MSG_NOT_TRANSFERRED")).await;
    let before = ues();
    let _max = MaxUe::set(before + 2);
    let supi = |n: usize| format!("imsi-00101000032580{n}");
    let made = |n| async move {
        let request = create(&supi(n), 5, 1, port, "s", "INITIAL_REQUEST");
        handle_sm_context_create(&request).await
    };
    let reference = |resp: &SbiResponse| {
        let location = resp.http.get_header("location").expect("Location");
        location.rsplit('/').next().unwrap().to_string()
    };

    for n in 0..9 {
        match n % 3 {
            0 => {
                let resp = made(n).await;
                assert_eq!(resp.status, 201, "UE {n}");
                assert_eq!(ues(), before + 1);
                let r = reference(&resp);
                let released = release_context(&r, Release::Requested).await;
                assert!(released.status < 300, "{}", released.status);
            }
            1 => {
                let resp = made(n).await;
                assert_eq!(resp.status, 201, "UE {n}");
                let r = reference(&resp);
                mark_up_cnx_state(&r, context::UpCnxState::Deactivated);
                let body = serde_json::json!({ "resourceUri": "x", "cause": "UNSPECIFIED" });
                let ended = SbiRequest::post("/x").with_body(body.to_string(), "application/json");
                assert_eq!(handle_sm_policy_terminate(&r, &ended).status, 204);
                until("the session's end", || lookup_policy_binding(&r).is_none()).await;
            }
            _ => {
                upf.set(Answers::Later, true);
                unanswered_create(&supi(n)).await;
                upf.set(Answers::Now, true);
                upf.associated_again().await;
            }
        }
        until("the end of the UE's record", || ues() == before).await;
    }
    side_effects_settled().await;

    // With two UEs there a third is refused, and leaves nothing.
    let refused = || session_metrics::value("smf_limit_refusals_total{limit=\"ue\"}");
    let count = refused();
    let (a, b) = (made(0).await, made(1).await);
    assert_eq!((a.status, b.status), (201, 201), "{:?}", a.http.content);
    let c = made(2).await;
    assert_eq!(c.status, 500);
    let body =
        String::from_utf8_lossy(c.http.content.as_deref().unwrap_or("").as_bytes()).into_owned();
    assert!(body.contains("INSUFFICIENT_RESOURCES"), "{body}");
    assert_eq!((ues(), refused()), (before + 2, count + 1.0));
    release_context(&reference(&a), Release::Requested).await;
    assert_eq!(made(2).await.status, 201, "the place of the first");
    side_effects_settled().await;
    srv.stop().await.ok();
}

#[test]
fn the_limits_follow_from_global_max_ue_3258() {
    let path = std::env::temp_dir().join(format!("smf-3258-{}.yaml", std::process::id()));
    for (yaml, ues) in [
        ("global:\n  max:\n    ue: 10000\n    peer: 64\n", 10_000),
        ("global:\n  max:\n    ue: 0\n", 1024),
        ("global:\n  max:\n    peer: 64\n", 1024),
        ("smf: {}\n", 1024),
    ] {
        std::fs::write(&path, yaml).unwrap();
        let config = load_config(path.to_str().unwrap()).unwrap();
        assert_eq!(
            (config.max_ue, config.max_sess, config.max_bearer),
            (ues, 4 * ues, 8 * ues),
            "{yaml}"
        );
    }
    let _ = std::fs::remove_file(&path);
}
