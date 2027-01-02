//! Voice over IMS (#3866): the UE, the UDM and who asks for the domain selection information
//! are told the same of it.

use super::handler_tests::registration_accept_of_plain;
use super::positioning_reach_tests::live_ue;
use super::*;
use crate::gmm_build::ImsVoiceOn;
use crate::sbi_path::ServedAccess;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

/// With `amf.ims_voice_over_ps` off and on, for a UE of this PLMN and for a roamer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_are_told_the_same_of_ims_voice_3866() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (udm_got, got) = std::sync::mpsc::channel::<Value>();
    let (udm, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(move |r: SbiRequest| {
        let body = r.http.content.as_deref();
        let body = body.and_then(|c| serde_json::from_str(c).ok());
        udm_got.send(body.unwrap_or_default()).expect("the test");
        async { SbiResponse::with_status(201) }
    })
    .await;
    let mut server = capturing_ngap_server().await;
    let (ours, other) = (PlmnId::new("001", "01"), PlmnId::new("999", "70"));
    let cases = [
        (false, &ours, (None, false, None)),
        (false, &other, (None, false, None)),
        (true, &ours, (Some(true), true, Some("HOMOGENEOUS_SUPPORT"))),
        (
            true,
            &other,
            (Some(false), false, Some("HOMOGENEOUS_NON_SUPPORT")),
        ),
    ];
    for (n, (on, home, told)) in (0u32..).zip(cases) {
        let _on = on.then(ImsVoiceOn::new);
        let (id, supi) = (38_660_000 + u64::from(n), format!("imsi-00101003866000{n}"));
        live_ue(&mut server, id, 3_866 + n, &supi);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.nr_tai.plmn_id = ours.clone();
            s.amf_ue.home_plmn_id = home.clone();
            s.amf_ue.gmm_capability.s1_mode = false;
        });
        let mut ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;

        let accept = crate::gmm_build::build_registration_accept(&ue).expect("it encodes");
        let features = registration_accept_of_plain(&accept).network_feature_support;

        let ask = SbiRequest::get(format!("/namf-mt/v1/ue-contexts/{supi}"))
            .with_param("info-class", "TADS");
        let answer = crate::namf_server::test_namf_request_handler(ask).await;
        assert_eq!(answer.status, 200);
        let answer: Value =
            serde_json::from_str(answer.http.content.as_deref().expect("a body")).expect("JSON");

        // As the restoration after a data loss and the takeover have it, too.
        let access = ServedAccess::of(&ue);
        assert_eq!((access.rat_type, access.ims_voice), ("NR", told.0));
        let port = at.port();
        register_with_udm_uecm(
            &mut ue,
            &crate::test_support::loopback(port),
            &supi,
            "001",
            "01",
            "020040",
        )
        .await
        .expect("registered");
        let at_udm = got.recv_timeout(Duration::from_secs(5)).expect("asked");

        let of_ue = features.map(|f| f.ims_vops_3gpp);
        let case = format!("on: {on}, roams: {}", *home != ours);
        assert_eq!(of_ue, told.0, "{case}");
        assert_eq!(answer["supportVoPS"], json!(told.1), "{case}");
        assert_eq!(at_udm.get("imsVoPs"), told.2.map(Value::from).as_ref());
        server.forget_ue(id);
    }
    udm.stop().await.expect("stop");
}

/// The restoration looks at a UE while the store is locked. Who holds the context may wait for
/// the store, so this look must not wait for the context. Also not for a record without the GUAMI
/// of its registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_look_at_a_registered_ue_does_not_lock_the_context_3866() {
    let _guard = crate::test_support::CONTEXT_GUARD.lock().await;
    let mut server = capturing_ngap_server().await;
    let id = 38_660_010;
    live_ue(&mut server, id, 3_876, "imsi-001010038660010");
    server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.uecm_dereg_token = Some("token".to_string());
        s.amf_ue.uecm_guami = None;
    });
    let ue = server.ue_auth_state.get(id).expect("the UE");
    let (done, looked) = std::sync::mpsc::channel();
    let in_time = {
        let ctx = crate::context::amf_self();
        let _held = ctx.write().unwrap_or_else(|e| e.into_inner());
        std::thread::spawn(move || {
            let found = super::udm_restoration::Registered::of(id, &ue).is_some();
            let _ = done.send(found);
        });
        looked.recv_timeout(Duration::from_secs(5))
    };
    assert_eq!(in_time, Ok(true));
    server.forget_ue(id);
}
