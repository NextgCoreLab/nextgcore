//! Steering of roaming and UE parameters update for a registered UE (TS 33.501 §6.14.2.2,
//! §6.15.2.1, #3494): from a notification of the UDM to the UE, and the acknowledgement
//! back. The AUSF is the real one.

use super::connection_end_tests::rig;
use super::handler_tests::*;
use super::steering_tests::*;
use super::*;
use crate::steering::Kind::{self, Parameters, Steering};
use nextgcore_sbi::message::SbiRequest;
use serde_json::{json, Value};

/// The locks of the queues and pages that these tests use.
struct Locks {
    _pages: tokio::sync::MutexGuard<'static, ()>,
    _strategy: tokio::sync::MutexGuard<'static, ()>,
    _queues: tokio::sync::MutexGuard<'static, ()>,
}

async fn locks() -> Locks {
    // The UDM and the AUSF of the tests speak plain HTTP.
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    Locks {
        _pages: crate::context::PAGING_MAP_TEST_LOCK.lock().await,
        _strategy: crate::test_support::PAGING_STRATEGY_LOCK.lock().await,
        // Whoever pumps the queues for the UEs holds it.
        _queues: crate::test_support::UE_AMBR_MODIFICATION_LOCK.lock().await,
    }
}

/// A registered UE, connected and set up, with a subscription at the UDM.
fn subscribed(server: &mut NgapServer, id: u64) -> String {
    let supi = format!("imsi-99970{id:010}");
    secured_registered_ue(server, id, id as u32);
    server.ue_auth_state.with_mut(id, |s| {
        s.initial_context_setup_request_sent = true;
        s.initial_context_setup_response_received = true;
        s.amf_ue.supi = Some(supi.clone());
        s.amf_ue.sdm_notify_token = Some("token".to_string());
        s.amf_ue.am_data = Some(json!({}));
    });
    supi
}

fn set(server: &NgapServer, id: u64, change: impl FnOnce(&mut UeNasContext)) {
    server.ue_auth_state.with_mut(id, change).expect("held");
}

/// The `upuInfo` that a UDM makes with the MAC of the AUSF: routing indicator `routing`.
fn parameters(supi: &str, ack: bool, routing: &str) -> Value {
    nextgcore_ausfd::ausf_context_init(64);
    let ausf = nextgcore_ausfd::context::ausf_self();
    ausf.read().expect("ausf").anchor_refresh(supi, &KAUSF);
    let mut info = json!({ "upuAckInd": ack, "upuDataList": [{ "routingId": routing }] });
    let request = SbiRequest::post(format!("/nausf-upuprotection/v1/{supi}/ue-upu"))
        .with_json_body(&info)
        .expect("json");
    let answer = nextgcore_ausfd::upu_protection::handle_upu_protect(supi, &request);
    assert_eq!(answer.status, 200, "{:?}", answer.http.content);
    let mac: Value =
        serde_json::from_str(answer.http.content.as_deref().expect("body")).expect("json");
    info["upuMacIausf"] = mac["upuMacIausf"].clone();
    info["counterUpu"] = mac["counterUpu"].clone();
    info
}

/// `info` of the time `minute`.
fn at(mut info: Value, minute: u8) -> Value {
    info["provisioningTime"] = json!(format!("2026-12-26T12:{minute:02}:00Z"));
    info
}

fn change(kind: Kind, info: &Value) -> Value {
    json!({ "op": "REPLACE", "path": format!("/{}", kind.member()), "newValue": info })
}

/// A notification of the UDM with `changes` of the am-data. Its status.
async fn notify(supi: &str, changes: &[Value]) -> u16 {
    let body = json!({ "notifyItems": [{
        "resourceId": format!("/nudm-sdm/v2/{supi}/am-data"),
        "changes": changes,
    }]});
    let path = format!("/namf-callback/v1/{supi}/sdmsubscription-notify/token");
    let request = SbiRequest::post(path).with_json_body(&body).expect("json");
    crate::namf_request_handler(request).await.status
}

/// The payload container type and the container of each DL NAS TRANSPORT since the last call.
fn transports(server: &mut NgapServer) -> Vec<(u8, Vec<u8>)> {
    let nas_of = |pdu: &[u8]| match decode_sent(pdu) {
        Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
        _ => None,
    };
    take_sent_ngap(server)
        .iter()
        .filter_map(|(_, pdu)| nas_of(pdu))
        .filter(|nas| dl_nas_message_type(nas) == Some(message_type::DL_NAS_TRANSPORT))
        .map(|nas| {
            assert_eq!(
                nas[1],
                security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
                "protected"
            );
            let [kind, high, low, rest @ ..] = &nas[7 + 3..] else {
                panic!("{nas:02x?}");
            };
            assert_eq!(rest.len(), usize::from(*high) << 8 | usize::from(*low));
            (*kind, rest.to_vec())
        })
        .collect()
}

async fn pumped(server: &mut NgapServer) -> Vec<(u8, Vec<u8>)> {
    server.process_ue_information().await;
    transports(server)
}

/// The UE sends `container` in a UL NAS TRANSPORT.
async fn acknowledge(server: &mut NgapServer, id: u64, kind: Kind, container: &[u8], count: u8) {
    let head = [0x7E, 0, message_type::UL_NAS_TRANSPORT];
    let length = (container.len() as u16).to_be_bytes();
    let plain = [&head[..], &[kind.container_type()], &length, container].concat();
    let message = uplink_nas_transport(id, id as u32, &ue_protect(&plain, count));
    server
        .handle_uplink_nas_transport(ASSOC, &message)
        .await
        .expect("handled");
}

fn page_of(id: u64) -> Option<crate::context::PagingContext> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().expect("ctx");
    ctx.paging_find(id)
}

fn end_page(id: u64) {
    let ctx = crate::context::amf_self();
    ctx.read().expect("ctx").paging_remove(id);
}

/// The MAC of the AUSF holds over the octets that a registered UE gets, whether the AMF or
/// the UDM made the container (TS 33.501 §6.14.2.2 step 7, §6.15.2.1 step 7). Nothing of
/// it is kept with the subscription data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_ue_gets_what_the_ausf_protected_3494() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_494_201;
    let supi = subscribed(&mut server, id);
    let mut minute = 0;
    for kind in Kind::ALL {
        for (ack, ready) in [(false, false), (true, true), (true, false)] {
            minute += 1;
            let (info, member, coded) = match kind {
                Steering => {
                    let info = protected(&supi, &steering(ack));
                    let coded = nextgcore_sbi::ue_containers::sor_container(&info);
                    (info, "sorTransparentContainer", coded)
                }
                Parameters => {
                    let info = parameters(&supi, ack, "1234");
                    let coded = nextgcore_sbi::ue_containers::upu_container(&info);
                    (info, "upuTransparentContainer", coded)
                }
            };
            let coded = coded.expect("coded");
            let mut info = info;
            if ready {
                // The UDM gives the whole IE, from its IEI on.
                let length = (coded.len() as u16).to_be_bytes();
                let ie = [&[0x73], &length[..], &coded].concat();
                info = json!({ member: nextgcore_crypt::base64::encode(&ie) });
            }
            // A new connection, so no acknowledgement of the one before is waited for.
            set(&server, id, |s| s.amf_ue.steering = None);
            assert_eq!(notify(&supi, &[change(kind, &at(info, minute))]).await, 204);
            let sent = pumped(&mut server).await;
            let [(container_type, got)] = &sent[..] else {
                panic!("{kind:?}: {sent:02x?}");
            };
            assert_eq!(*container_type, [4, 6][kind as usize]);
            assert_eq!(got, &coded);
            let counter = u16::from_be_bytes([got[17], got[18]]);
            let (expected, ack_bit) = match kind {
                Steering => {
                    let list = Some(&got[19..]);
                    let header = &got[..1];
                    let mac = nextgcore_crypt::kdf::nextgcore_kdf_sor_mac_iausf;
                    (mac(&KAUSF, header, counter, list), 8)
                }
                Parameters => {
                    let mac = nextgcore_crypt::kdf::nextgcore_kdf_upu_mac_iausf;
                    (mac(&KAUSF, &got[19..], counter), 2)
                }
            };
            assert_eq!(got[1..17], expected, "{kind:?}, ready={ready}");
            assert_eq!(got[0] & ack_bit != 0, ack, "{kind:?}");
            let ue = server.ue_auth_state.get(id).expect("held");
            assert_eq!(ue.amf_ue.am_data, Some(json!({})));
        }
    }
    server.forget_ue(id);
}

/// Both kinds and another downlink message wait together: each goes in its own message, and
/// each acknowledgement goes to the UDM as that of its kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_kinds_go_and_are_acknowledged_apart_3494() {
    let _locks = locks().await;
    let (nf, port, got) = answering(json!({}), &[204]).await;
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    let id = 3_494_202;
    let supi = subscribed(&mut server, id);
    let changes = [
        change(Parameters, &at(parameters(&supi, true, "12"), 1)),
        change(Steering, &at(protected(&supi, &steering(true)), 2)),
        json!({ "op": "ADD", "path": "/gpsis", "newValue": ["msisdn-1"] }),
    ];
    assert_eq!(notify(&supi, &changes).await, 204);
    assert_eq!(notify(&supi, &changes).await, 204, "repeated");
    let types: Vec<u8> = pumped(&mut server).await.iter().map(|t| t.0).collect();
    assert_eq!(types, [4, 6]);
    assert_eq!(notify(&supi, &changes).await, 204, "repeated after it");
    assert_eq!(pumped(&mut server).await, []);

    let mac = hex::encode(MAC_UE);
    let time = |minute| format!("2026-12-26T12:{minute:02}:00Z");
    let of_parameters =
        json!({ "at": "upu-ack", "provisioningTime": time(1), "upuMacIue": mac.clone() });
    let of_steering = json!({ "provisioningTime": time(2), "sorMacIue": mac });
    acknowledge(&mut server, id, Parameters, &acknowledgement(), 1).await;
    assert_eq!(settled(&got, 1).await, std::slice::from_ref(&of_parameters));
    acknowledge(&mut server, id, Steering, &acknowledgement(), 2).await;
    // Nobody asked for these.
    acknowledge(&mut server, id, Steering, &acknowledgement(), 3).await;
    acknowledge(&mut server, id, Parameters, &acknowledgement(), 4).await;
    assert_eq!(settled(&got, 2).await, [of_parameters, of_steering]);
    assert_eq!(transports(&mut server), [], "and the UE is told nothing");
    server.forget_ue(id);
    nf.stop().await.expect("stop");
}

/// Newer information replaces what waits, and waits itself for the acknowledgement of the
/// one that was sent: that one goes to the UDM with its own time. On another connection
/// nothing is waited for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_acknowledgement_is_of_what_was_sent_3494() {
    let _locks = locks().await;
    let (nf, port, got) = answering(json!({}), &[204]).await;
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    let (id, next) = (3_494_203, 3_494_204);
    let supi = subscribed(&mut server, id);
    let update =
        |routing: &str, minute| change(Parameters, &at(parameters(&supi, true, routing), minute));
    let time = |minute| json!(format!("2026-12-26T12:{minute:02}:00Z"));
    // The first octet of the routing indicator.
    let last = |sent: &[(u8, Vec<u8>)]| -> Vec<u8> { sent.iter().map(|t| t.1[22]).collect() };

    assert_eq!(notify(&supi, &[update("11", 1)]).await, 204);
    assert_eq!(last(&pumped(&mut server).await), [0x11]);
    assert_eq!(notify(&supi, &[update("22", 2)]).await, 204);
    assert_eq!(notify(&supi, &[update("33", 3)]).await, 204);
    assert_eq!(pumped(&mut server).await, [], "one is not acknowledged yet");

    acknowledge(&mut server, id, Parameters, &acknowledgement(), 1).await;
    assert_eq!(settled(&got, 1).await[0]["provisioningTime"], time(1));
    assert_eq!(last(&pumped(&mut server).await), [0x33]);

    // The connection ends without the acknowledgement of it.
    assert_eq!(notify(&supi, &[update("44", 4)]).await, 204);
    assert_eq!(pumped(&mut server).await, []);
    let mut state = server.ue_auth_state.remove(id).expect("held");
    state.amf_ue.id = next;
    state.ran_ue_ngap_id = next as u32;
    server.ue_auth_state.insert(next, state);
    acknowledge(&mut server, next, Parameters, &acknowledgement(), 2).await;
    server.ue_information_due.insert(next);
    assert_eq!(last(&pumped(&mut server).await), [0x44]);
    assert_eq!(settled(&got, 1).await.len(), 1, "none for the third");
    acknowledge(&mut server, next, Parameters, &acknowledgement(), 3).await;
    assert_eq!(settled(&got, 2).await[1]["provisioningTime"], time(4));
    server.forget_ue(next);
    nf.stop().await.expect("stop");
}

/// A UE that sleeps in MICO mode is not paged for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sleeping_ue_is_not_paged_for_information_3632() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_632_205;
    let supi = subscribed(&mut server, id);
    let mut asking = crate::context::AmfUe::new(id, 1);
    asking.power_saving_asked.mico = true;
    let mico = crate::power_saving::negotiate(&asking, false, &Default::default(), 540);
    set(&server, id, |s| {
        s.cm_idle = true;
        s.amf_ue.mico = mico;
    });
    for (minute, sleeps) in [(1, false), (2, true)] {
        if sleeps {
            server.falls_asleep(id);
        }
        let new = change(Steering, &at(protected(&supi, &steering(false)), minute));
        assert_eq!(notify(&supi, &[new]).await, 204);
        server.process_ue_information().await;
        assert_eq!(page_of(id).is_some(), !sleeps);
        end_page(id);
    }
    server.forget_ue(id);
}

/// An idle UE is paged once for new information. A page that is not answered loses nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_ue_is_paged_once_3494() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_494_205;
    let supi = subscribed(&mut server, id);
    set(&server, id, |s| s.cm_idle = true);
    let update = |minute| change(Steering, &at(protected(&supi, &steering(false)), minute));

    let first = update(1);
    for paged in [true, false] {
        assert_eq!(notify(&supi, std::slice::from_ref(&first)).await, 204);
        server.ue_information_due.insert(id);
        assert_eq!(pumped(&mut server).await, []);
        assert_eq!(page_of(id).is_some(), paged);
        end_page(id);
    }
    // One of the other kind and a newer one are new.
    let other = change(Parameters, &at(parameters(&supi, false, "12"), 1));
    for new in [other, update(2)] {
        assert_eq!(notify(&supi, &[new]).await, 204);
        server.process_ue_information().await;
        assert!(page_of(id).is_some());
        end_page(id);
    }

    // It comes back by itself. Nothing goes before its context is set up.
    set(&server, id, |s| {
        s.cm_idle = false;
        s.initial_context_setup_response_received = false;
    });
    server.ue_information_due.insert(id);
    assert_eq!(pumped(&mut server).await, []);
    set(&server, id, |s| {
        s.initial_context_setup_response_received = true
    });
    let types: Vec<u8> = pumped(&mut server).await.iter().map(|t| t.0).collect();
    assert_eq!(types, [4, 6]);
    server.ue_information_due.insert(id);
    assert_eq!(pumped(&mut server).await, [], "once");
    server.forget_ue(id);
}

/// A UE that cannot be paged is not. A page that is there for a session is not replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_is_not_replaced_and_not_wasted_3494() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_494_206;
    let supi = subscribed(&mut server, id);
    let update = |minute| change(Steering, &at(protected(&supi, &steering(false)), minute));
    set(&server, id, |s| {
        s.cm_idle = true;
        s.mobile_reachable_expired = true;
    });
    assert_eq!(notify(&supi, &[update(1)]).await, 204);
    server.process_ue_information().await;
    assert!(page_of(id).is_none(), "past its mobile reachable timer");

    set(&server, id, |s| s.mobile_reachable_expired = false);
    let ue = server.ue_auth_state.get(id).expect("held");
    let n1 = Some(vec![0x2E, 1, 0, 0xCB]);
    let page = crate::namf_handler::idle_ue_paging_context(
        &ue.amf_ue,
        n1.clone(),
        None,
        crate::namf_handler::PagedN2::Setup,
        Some(1),
        None,
    );
    crate::context::amf_self()
        .read()
        .expect("ctx")
        .paging_add(page);
    assert_eq!(notify(&supi, &[update(2)]).await, 204);
    server.process_ue_information().await;
    assert_eq!(page_of(id).expect("the page").pending_n1, n1);
    end_page(id);
    server.forget_ue(id);
}

/// A UE that the same notification deregisters is not paged for the information. One whose
/// restriction is lifted is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_is_deregistered_is_not_paged_for_information_3494() {
    let _deregistrations = crate::context::DEREG_QUEUE_TEST_LOCK.lock().await;
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_494_215;
    let supi = subscribed(&mut server, id);
    set(&server, id, |s| s.cm_idle = true);
    let deregistered = || {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().expect("ctx");
        let (ours, others): (Vec<_>, Vec<_>) = ctx
            .network_dereg_drain()
            .into_iter()
            .partition(|d| d.amf_ue_ngap_id == id);
        others.into_iter().for_each(|d| ctx.network_dereg_add(d));
        ours.len()
    };
    let bar = json!({
        "op": "ADD", "path": "/odbPacketServices", "newValue": "ALL_PACKET_SERVICES",
    });
    let lifted = json!({ "op": "REMOVE", "path": "/odbPacketServices" });
    for (minute, other, ends) in [(1, bar, 1), (2, lifted, 0)] {
        let update = change(Steering, &at(protected(&supi, &steering(false)), minute));
        assert_eq!(notify(&supi, &[update, other]).await, 204);
        assert_eq!(deregistered(), ends, "{minute}");
        assert_eq!(pumped(&mut server).await, []);
        assert_eq!(page_of(id).is_some(), ends == 0, "{minute}");
    }
    end_page(id);
    server.forget_ue(id);
}

/// What does not go to the UE: information that cannot be coded, while the other change of
/// the notification is applied; one that is withdrawn; one that no value came with, which
/// refuses the notification; and any for a UE registered for emergency services only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_not_sent_to_a_registered_ue_3494() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_494_207;
    let supi = subscribed(&mut server, id);
    let good = change(Parameters, &at(parameters(&supi, true, "12"), 1));
    let gpsi = json!({ "op": "ADD", "path": "/gpsis", "newValue": ["msisdn-7"] });

    let mut bad = good.clone();
    bad["newValue"]["upuMacIausf"] = json!("00");
    assert_eq!(notify(&supi, &[bad.clone(), gpsi]).await, 204);
    assert_eq!(pumped(&mut server).await, []);
    let ue = server.ue_auth_state.get(id).expect("held");
    let am_data = ue.amf_ue.am_data.as_ref().expect("held");
    assert_eq!(am_data["gpsis"], json!(["msisdn-7"]));
    assert_eq!(notify(&supi, &[bad]).await, 400, "nothing else in it");

    let withdrawn = json!({ "op": "REMOVE", "path": "/upuInfo" });
    assert_eq!(notify(&supi, std::slice::from_ref(&good)).await, 204);
    assert_eq!(notify(&supi, &[withdrawn]).await, 204);
    assert_eq!(pumped(&mut server).await, []);
    let none = json!({ "op": "REPLACE", "path": "/upuInfo" });
    assert_eq!(notify(&supi, &[good.clone(), none]).await, 400);
    assert_eq!(pumped(&mut server).await, [], "all or nothing");

    // In a replacement of the whole am-data.
    let whole = json!({ "gpsis": ["msisdn-7"], "upuInfo": good["newValue"] });
    let whole = json!({ "op": "REPLACE", "path": "", "newValue": whole });
    assert_eq!(notify(&supi, &[whole]).await, 204);
    assert_eq!(pumped(&mut server).await.len(), 1);

    let newer = change(Steering, &at(protected(&supi, &steering(true)), 2));
    assert_eq!(notify(&supi, &[newer]).await, 204);
    let emergency = crate::gmm_build::registration_type::EMERGENCY;
    set(&server, id, |s| s.amf_ue.registration_type = emergency);
    assert_eq!(pumped(&mut server).await, []);
    let ue = server.ue_auth_state.get(id).expect("held");
    assert!(ue.amf_ue.steering.is_none());
    server.forget_ue(id);
}

/// Steering or parameters for `supi` without the MAC of the AUSF, and without anything that
/// comes with it, as a UDM passes on what is provisioned.
fn unprotected(supi: &str) -> Vec<(Kind, Value)> {
    let mut found = Vec::new();
    for (kind, info, of_ausf) in [
        (
            Steering,
            at(protected(supi, &steering(true)), 1),
            ["sorMacIausf", "countersor", "provisioningTime"],
        ),
        (
            Parameters,
            at(parameters(supi, true, "12"), 1),
            ["upuMacIausf", "counterUpu", "provisioningTime"],
        ),
    ] {
        for members in [&of_ausf[..1], &of_ausf[..]] {
            let mut info = info.clone();
            for member in members {
                let removed = info.as_object_mut().expect("object").remove(*member);
                assert!(removed.is_some(), "{member}");
            }
            found.push((kind, info));
        }
    }
    found
}

/// Information without the MAC of the AUSF that comes with a registration does not go to
/// the UE, neither in the ACCEPT nor after it, and is not kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_brings_nothing_without_the_mac_of_the_ausf_2790() {
    let mut rig = rig().await;
    for (n, (kind, info)) in (92u32..).zip(unprotected("imsi-999700000349416")) {
        let mut data = am_data(None);
        data[kind.member()] = info.clone();
        let (nf, _) = udm(&mut rig, data, &[204]).await;
        let (id, ran, accept) = register(&mut rig, n).await;
        assert_eq!(container_of(&accept), None, "{info}");
        set(&rig.server, id, |s| {
            s.initial_context_setup_response_received = true;
        });
        rig.server.sent_ngap = Some(Vec::new());
        complete(&mut rig, id, ran, None, CIPHERED).await;
        rig.server.ue_information_due.insert(id);
        assert_eq!(pumped(&mut rig.server).await, [], "{info}");
        let ue = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
        assert!(ue.steering.is_none(), "{info}");
        assert_eq!(ue.am_data, Some(am_data(None)), "{info}");
        nf.stop().await.expect("stop");
    }
}

/// The same in a notification for a registered UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_brings_nothing_without_the_mac_of_the_ausf_2790() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_494_216;
    let supi = subscribed(&mut server, id);
    for (kind, info) in unprotected(&supi) {
        assert_eq!(notify(&supi, &[change(kind, &info)]).await, 400, "{info}");
        assert_eq!(pumped(&mut server).await, [], "{info}");
        let ue = server.ue_auth_state.get(id).expect("held").amf_ue;
        assert!(ue.steering.is_none(), "{info}");
        assert_eq!(ue.am_data, Some(json!({})), "{info}");
    }
    server.forget_ue(id);
}

/// The parameters update that comes with the am-data of a registration goes after it is
/// complete, not beside the ACCEPT, and the connection is kept for its acknowledgement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_is_complete_before_the_parameters_go_3494() {
    let mut rig = rig().await;
    let info = at(parameters("imsi-999700000349408", true, "12"), 1);
    let mut data = am_data(None);
    data["upuInfo"] = info;
    let (nf, got) = udm(&mut rig, data, &[204]).await;
    let (id, ran, accept) = register(&mut rig, 91).await;
    assert_eq!(container_of(&accept), None);
    set(&rig.server, id, |s| {
        s.initial_context_setup_response_received = true;
        s.release_after_registration = true;
    });
    let shown = |rig: &super::unconfirmed_identity_tests::Rig| {
        let state = rig.server.ue_auth_state.get(id).expect("held");
        format!("{:?}", state.amf_ue.steering)
    };
    rig.server.ue_information_due.insert(id);
    rig.server.process_ue_information().await;
    assert!(shown(&rig).contains("upuInfo: (true, false)"));

    rig.server.sent_ngap = Some(Vec::new());
    complete(&mut rig, id, ran, None, CIPHERED).await;
    assert!(shown(&rig).contains("upuInfo: (false, true)"));
    let sent = take_sent_ngap(&mut rig.server);
    let nas = |pdu: &[u8]| matches!(decode_sent(pdu), Sent::DownlinkNas { .. });
    assert!(sent.iter().all(|(_, pdu)| nas(pdu)), "no release");
    assert!(!sent.is_empty());

    let plain = [
        &[0x7E, 0, message_type::UL_NAS_TRANSPORT, 6, 0, 17][..],
        &acknowledgement(),
    ];
    let ue = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
    let protect = super::integrity_failure_tests::protect_uplink;
    let nas = protect(&ue, &plain.concat(), CIPHERED, ue.ul_count + 1);
    super::connection_end_tests::uplink(&mut rig.server, id, ran, &nas).await;
    assert_eq!(settled(&got, 1).await[0]["at"], "upu-ack");
    nf.stop().await.expect("stop");
}

/// The same for an update of a connected UE that reads the am-data, as the AMF does not hold
/// it: no Initial Context Setup says there that the parameters are due.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_reads_the_data_brings_the_parameters_2790() {
    let mut rig = rig().await;
    let info = at(parameters("imsi-999700000349410", true, "12"), 1);
    let mut data = am_data(None);
    data["upuInfo"] = info;
    let (nf, _got) = udm(&mut rig, data, &[204]).await;
    let (id, ran, _) = register(&mut rig, 92).await;
    complete(&mut rig, id, ran, None, CIPHERED).await;

    let slices = [SNssai { sst: 1, sd: None }];
    let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    let request = super::slice_selection_tests::update_request(mobility, Some(&slices), None, None);
    let guti = parse_registration_request_pdu(&request).and_then(|r| r.guti);
    set(&rig.server, id, |s| {
        s.initial_context_setup_request_sent = true;
        s.initial_context_setup_response_received = true;
        s.amf_ue.steering = None;
        s.amf_ue.am_data = None;
        s.amf_ue.current_guti = guti.expect("a 5G-GUTI");
        s.amf_ue.requested_nssai.clear();
    });
    rig.server.ue_information_due.clear();
    rig.server.sent_ngap = Some(Vec::new());
    let ue = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
    let protect = super::integrity_failure_tests::protect_uplink;
    let nas = protect(&ue, &request, CIPHERED, ue.ul_count + 1);
    super::connection_end_tests::uplink(&mut rig.server, id, ran, &nas).await;
    rig.server.settle_steps().await;
    assert_eq!(waits(&rig.server, id), 1);
    // Whether it waits, and whether the UE owes the acknowledgement of it.
    let shown = |rig: &super::unconfirmed_identity_tests::Rig| {
        let state = rig.server.ue_auth_state.get(id).expect("held");
        format!("{:?}", state.amf_ue.steering)
    };
    rig.server.process_ue_information().await;
    assert!(shown(&rig).contains("upuInfo: (true, false)"), "not yet");
    complete(&mut rig, id, ran, None, CIPHERED).await;
    rig.server.sent_ngap = Some(Vec::new());
    rig.server.process_ue_information().await;
    assert!(shown(&rig).contains("upuInfo: (false, true)"));
    let sent = take_sent_ngap(&mut rig.server);
    assert_eq!(sent.len(), 1);
    assert!(matches!(decode_sent(&sent[0].1), Sent::DownlinkNas { .. }));
    nf.stop().await.expect("stop");
}

/// Without a request for an acknowledgement the next one does not wait. Two updates can have
/// the same time. One that was sent is not sent again when its notification comes late.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_is_known_by_its_mac_3494() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_494_208;
    let supi = subscribed(&mut server, id);
    let update = |routing: &str| change(Parameters, &at(parameters(&supi, false, routing), 1));
    let (first, second, third) = (update("11"), update("22"), update("33"));
    for new in [&first, &second] {
        assert_eq!(notify(&supi, std::slice::from_ref(new)).await, 204);
        assert_eq!(pumped(&mut server).await.len(), 1);
    }
    // The repeat of the second does not take the place of the third.
    assert_eq!(notify(&supi, &[third]).await, 204);
    assert_eq!(notify(&supi, &[second]).await, 204);
    let sent = pumped(&mut server).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1[22], 0x33);
    server.forget_ue(id);
}

/// A message that does not go out is not lost: it goes on the next connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_send_waits_for_the_next_connection_3494() {
    let _locks = locks().await;
    let mut server = capturing_ngap_server().await;
    let id = 3_494_209;
    let supi = subscribed(&mut server, id);
    let update = change(Parameters, &at(parameters(&supi, true, "11"), 1));
    assert_eq!(notify(&supi, &[update]).await, 204);
    server.fail_next_sends = 1;
    assert_eq!(pumped(&mut server).await, []);
    assert_eq!(pumped(&mut server).await, [], "not on this one");
    server.ue_information_due.insert(id);
    assert_eq!(pumped(&mut server).await.len(), 1);
    server.forget_ue(id);
}

/// The release of a connection with no other use waits for the acknowledgement, for a
/// limited time, and not when the UE uses the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_does_not_acknowledge_keeps_no_connection_3494() {
    let _locks = locks().await;
    let (nf, port, _got) = answering(json!({}), &[204]).await;
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    let releases = |server: &mut NgapServer| {
        let sent = take_sent_ngap(server);
        let is_it = |pdu: &[u8]| pdu[..2] == [0x00, 0x29];
        sent.iter().filter(|(_, pdu)| is_it(pdu)).count()
    };
    for (id, end, released) in [
        (3_494_210, "acknowledged", 1),
        (3_494_211, "never", 1),
        (3_494_212, "used", 0),
    ] {
        let supi = subscribed(&mut server, id);
        let ran = id as u32;
        let update = change(Parameters, &at(parameters(&supi, true, "11"), 1));
        assert_eq!(notify(&supi, &[update]).await, 204);
        set(&server, id, |s| s.release_after_registration = true);
        let release = server.release_after_registration_update(ASSOC, id, ran);
        release.await.expect("handled");
        server.process_ue_information().await;
        assert_eq!(releases(&mut server), 0, "{end}: it waits");
        match end {
            "acknowledged" => acknowledge(&mut server, id, Parameters, &acknowledgement(), 1).await,
            "used" => {
                let status = [0x7E, 0, message_type::GMM_STATUS, 0x6F];
                let message = uplink_nas_transport(id, ran, &ue_protect(&status, 1));
                let handled = server.handle_uplink_nas_transport(ASSOC, &message);
                handled.await.expect("handled");
            }
            _ => server.releases_held.get_mut(&id).expect("held").until = Instant::now(),
        }
        server.process_ue_information().await;
        assert_eq!(releases(&mut server), released, "{end}");
        assert!(server.releases_held.is_empty(), "{end}");
        server.forget_ue(id);
    }
    nf.stop().await.expect("stop");
}

/// Steering that was in the REGISTRATION ACCEPT holds a newer one back until the
/// REGISTRATION COMPLETE, which alone acknowledges it. The newer one goes once the context
/// is set up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn steering_in_the_accept_holds_back_a_newer_one_3494() {
    // The notification looks for the UE in the store of the process.
    let mut rig = super::unconfirmed_identity_tests::Rig::new().await;
    let info = protected("imsi-999700000349410", &steering(true));
    let (nf, got) = udm(&mut rig, am_data(Some(&info)), &[204]).await;
    let (id, ran, accept) = register(&mut rig, 52).await;
    assert!(container_of(&accept).is_some());
    set(&rig.server, id, |s| {
        s.amf_ue.sdm_notify_token = Some("token".to_string());
        // So that the messages can be read here.
        s.amf_ue.selected_enc_algorithm = 0;
    });
    let ue = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
    let supi = ue.supi.clone().expect("a SUPI");
    let newer = at(protected(&supi, &steering(false)), 9);
    assert_eq!(notify(&supi, &[change(Steering, &newer)]).await, 204);
    assert_eq!(pumped(&mut rig.server).await, []);

    let head = [0x7E, 0, message_type::UL_NAS_TRANSPORT, 4, 0, 17];
    let plain = [&head[..], &acknowledgement()].concat();
    let protect = super::integrity_failure_tests::protect_uplink;
    let nas = protect(&ue, &plain, CIPHERED, ue.ul_count + 1);
    super::connection_end_tests::uplink(&mut rig.server, id, ran, &nas).await;
    assert_eq!(settled(&got, 0).await, Vec::<Value>::new());

    complete(&mut rig, id, ran, Some(&acknowledgement()), CIPHERED).await;
    let sent = settled(&got, 1).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["provisioningTime"], info["provisioningTime"]);

    set(&rig.server, id, |s| {
        s.initial_context_setup_response_received = false;
    });
    assert_eq!(pumped(&mut rig.server).await, []);
    rig.server.ue_information_due.clear();
    let response = crate::ngap_asn1::tests::ics_response_pdu(id, ran);
    let handled = rig
        .server
        .handle_initial_context_setup_response(ASSOC, &response);
    handled.await.expect("handled");
    let coded = nextgcore_sbi::ue_containers::sor_container(&newer).expect("coded");
    assert_eq!(pumped(&mut rig.server).await, [(4, coded)]);
    rig.server.forget_ue(id);
    nf.stop().await.expect("stop");
}

/// The AUSF confirms an authentication of UE `id`. Its NAS keys and its procedure are put
/// back after it, as if the security mode control were done with the same ones.
async fn authenticated(server: &mut NgapServer, id: u64, supi: &str) {
    let before = server.ue_auth_state.get(id).expect("held");
    set(server, id, |s| {
        s.procedure.authentication = Some(running_authentication::RunningAuthentication {
            asked: supi.to_string(),
            subscriber: s.subscriber().map(str::to_string),
            ausf: ("127.0.0.1".to_string(), 9),
            auth_ctx_id: "a".to_string(),
        });
    });
    let confirmed = crate::sbi_path::AusfConfirmResponse {
        success: true,
        kseaf: [0x5E; 32],
        supi: Some(supi.to_string()),
        eap_message: None,
    };
    let (association_id, ran) = (before.association_id, before.ran_ue_ngap_id);
    let applied = server.apply_authentication_result(association_id, id, ran, Ok(confirmed));
    applied.await.expect("applied");
    set(server, id, |s| {
        assert_ne!(s.amf_ue.kamf, before.amf_ue.kamf, "a new K_AMF");
        s.amf_ue.knas_int = before.amf_ue.knas_int;
        s.amf_ue.knas_enc = before.amf_ue.knas_enc;
        s.amf_ue.selected_int_algorithm = before.amf_ue.selected_int_algorithm;
        s.amf_ue.selected_enc_algorithm = before.amf_ue.selected_enc_algorithm;
        s.secure_exchange = before.secure_exchange;
        s.retx = None;
    });
}

/// Both kinds wait for UE `id`, protected with the K_AUSF of now.
fn both_wait(server: &NgapServer, id: u64, supi: &str) {
    let infos = [
        (Steering, protected(supi, &steering(true))),
        (Parameters, at(parameters(supi, true, "12"), 1)),
    ];
    let waiting = infos.map(|(kind, info)| (kind, crate::steering::coded(kind, &info)));
    set(server, id, |s| {
        assert!(crate::steering::take_in(waiting.into(), &mut s.amf_ue));
    });
}

fn waits(server: &NgapServer, id: u64) -> usize {
    let ue = server.ue_auth_state.get(id).expect("held").amf_ue;
    ue.steering
        .as_ref()
        .map_or(0, |held| held.waits_for().len())
}

/// Information that waits goes on waiting through a registration whose am-data has none,
/// initial or an update, and the steering goes in its ACCEPT. A new authentication before
/// it has made another K_AUSF: the UE gets nothing of before (TS 33.501 §6.14.2.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_waits_lasts_as_long_as_its_key_3494() {
    use crate::gmm_build::registration_type::{INITIAL, MOBILITY_UPDATING};
    let mut rig = rig().await;
    let (nf, _got) = udm(&mut rig, am_data(None), &[204]).await;
    for (n, kind, again) in [
        (53, INITIAL, false),
        (54, INITIAL, true),
        (55, MOBILITY_UPDATING, false),
        (56, MOBILITY_UPDATING, true),
    ] {
        let (id, ran, accept) = register(&mut rig, n).await;
        assert_eq!(container_of(&accept), None);
        complete(&mut rig, id, ran, None, CIPHERED).await;
        let supi = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
        let supi = supi.supi.clone().expect("a SUPI");
        set(&rig.server, id, |s| s.amf_ue.registration_type = kind);
        both_wait(&rig.server, id, &supi);
        if again {
            authenticated(&mut rig.server, id, &supi).await;
        }
        let left = if again { 0 } else { 2 };
        assert_eq!(waits(&rig.server, id), left, "{kind}, {again}");
        if kind == INITIAL {
            let registered = rig.server.complete_registration(ASSOC, id, ran);
            registered.await.expect("registered");
            rig.server.settle_steps().await;
        } else {
            let accepted = rig.server.send_registration_accept(ASSOC, id, ran);
            accepted.await.expect("accepted");
        }
        let accept = accept_of(&rig, id);
        assert_eq!(container_of(&accept).is_some(), !again, "{kind}, {again}");
        assert_eq!(waits(&rig.server, id), left / 2, "the parameters go later");
    }
    nf.stop().await.expect("stop");
}

/// A UE authenticates on a new connection while its context is still held under the old one,
/// and the registration goes on with that context: nothing of the old key is left there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_earlier_record_loses_what_waits_too_3494() {
    let mut rig = rig().await;
    let (old, new) = (3_494_213, 3_494_214);
    let supi = subscribed(&mut rig.server, old);
    let mut copy = rig.server.ue_auth_state.get(old).expect("held");
    copy.amf_ue.id = new;
    copy.ran_ue_ngap_id = new as u32;
    copy.amf_ue.registration_type = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    copy.amf_ue.ue_security_capability.ia = 0xF0;
    copy.amf_ue.ue_security_capability.ea = 0xF0;
    copy.pending_idle_move = Some(old);
    rig.server.ue_auth_state.insert(new, copy);
    both_wait(&rig.server, old, &supi);
    authenticated(&mut rig.server, new, &supi).await;
    assert_eq!(waits(&rig.server, old), 0);

    // What comes from now on is of the new key and moves with the context.
    both_wait(&rig.server, old, &supi);
    let moved = rig.server.adopt_idle_context(old, new, &supi, false).await;
    assert!(moved);
    assert_eq!(waits(&rig.server, new), 2);
}

/// The warning has the id and the kind.
#[test]
fn a_dropped_update_is_named_3494() {
    let mut ue = crate::context::AmfUe::default();
    let supi = "imsi-999700000349411";
    let info = at(parameters(supi, true, "12"), 1);
    let waiting = crate::steering::coded(Parameters, &info);
    crate::steering::take_in(vec![(Parameters, waiting)], &mut ue);
    let mut held = ue.steering.take().expect("waits");
    assert_eq!(
        held.drop_waiting(7, "the reason"),
        ["UE 7: UE parameters update that waited for it is dropped: the reason"]
    );
    assert_eq!(held.drop_waiting(7, "the reason"), Vec::<String>::new());
}
