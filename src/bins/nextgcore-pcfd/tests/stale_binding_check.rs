//! #3009: the real bsfd asks the real pcfd, over HTTP/2, which bindings are still
//! valid (TS 29.521 §4.2.8.2). The binding of a live session stays; the one of a
//! session the PCF no longer has goes.

use std::time::Duration;

use nextgcore_pcfd::bsf_bindings::{build_pcf_binding_body, UeAddresses};
use nextgcore_pcfd::context::{SNssai, SessCreateRequest};
use nextgcore_pcfd::sbi_path::{pcf_self_info, pcf_self_info_set, PcfSelfInfo};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};

const PCF_ID: &str = "3009aaaa-0000-4000-8000-0000000000cf";

async fn register(supi: &str, ipv4: &str) -> String {
    let body = build_pcf_binding_body(
        pcf_self_info(),
        supi,
        "internet",
        1,
        None,
        &UeAddresses::from_ipv4(ipv4),
    );
    let req = SbiRequest::post("/nbsf-management/v1/pcfBindings")
        .with_json_body(&body)
        .expect("body");
    let resp = nextgcore_bsfd::bsf_sbi_request_handler(req).await;
    assert_eq!(resp.status, 201, "{:?}", resp.http.content);
    let location = resp.http.get_header("location").expect("Location");
    location.rsplit('/').next().unwrap().to_string()
}

async fn ask_pcf(path: &str, body: &str) -> SbiResponse {
    let req = SbiRequest::post(path).with_body(body.to_string(), "application/json");
    nextgcore_pcfd::pcf_sbi_request_handler(req).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bsf_removes_only_bindings_without_a_session_3009() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    nextgcore_bsfd::test_support::init_context(16);
    nextgcore_pcfd::test_support::init_context();
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let pcf = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
    pcf.start(nextgcore_pcfd::pcf_sbi_request_handler)
        .await
        .expect("pcfd listens");
    assert!(pcf_self_info_set(PcfSelfInfo {
        sbi_addr: "127.0.0.1".to_string(),
        sbi_port: addr.port(),
        fqdn: None,
        nf_instance_id: PCF_ID.to_string(),
    }));

    let supi = "imsi-001010000003009";
    let live = register(supi, "10.30.9.11").await;
    let ended = register(supi, "10.30.9.12").await;
    {
        let ctx = nextgcore_pcfd::context::pcf_self();
        let ctx = ctx.read().unwrap();
        let sess = ctx
            .sess_create_for_supi(&SessCreateRequest {
                supi,
                psi: 5,
                dnn: "internet",
                s_nssai: SNssai { sst: 1, sd: None },
                origination_ms: None,
            })
            .expect("session")
            .sess;
        let uri = format!("/nbsf-management/v1/pcfBindings/{live}");
        assert!(ctx.sess_set_binding(sess.id, &sess.sm_policy_id, &uri, &live));
    }

    let bsf = nextgcore_bsfd::context::bsf_self();
    let held = |id: &str| bsf.read().unwrap().sess_find_by_binding_id(id);
    for id in [&live, &ended] {
        let mut sess = held(id).expect("registered");
        assert!(sess.clean_up.check_at.is_some(), "the PCF gave a callback");
        sess.clean_up.check_at = Some(0);
        assert!(bsf.read().unwrap().sess_update(&sess));
    }
    nextgcore_bsfd::stale::ask_about_due(nextgcore_bsfd::context::now_epoch());
    for _ in 0..500 {
        if held(&ended).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(held(&ended).is_none(), "no session holds it");
    assert!(held(&live).is_some(), "a session holds it");

    let path = format!("{}/{PCF_ID}", nextgcore_pcfd::bsf_cleanup::CALLBACK_PATH);
    let resp = ask_pcf(&path, &format!(r#"{{"bindingIds":["{live}"]}}"#)).await;
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.http.content.as_deref(),
        Some(r#"{"allRegsValid":true}"#)
    );
    for bad in ["{}", r#"{"bindingIds":[]}"#, r#"{"bindingIds":[1]}"#, "x"] {
        assert_eq!(ask_pcf(&path, bad).await.status, 400, "{bad}");
    }
    // The address now belongs to another PCF: it does not speak for these bindings.
    let other = format!(
        "{}/3009bbbb-0000-4000-8000-0000000000cf",
        nextgcore_pcfd::bsf_cleanup::CALLBACK_PATH
    );
    let resp = ask_pcf(&other, &format!(r#"{{"bindingIds":["{live}"]}}"#)).await;
    assert_eq!(resp.status, 404);
    pcf.stop().await.ok();
}
