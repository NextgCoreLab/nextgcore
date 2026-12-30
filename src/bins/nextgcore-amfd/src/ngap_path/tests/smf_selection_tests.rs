//! #2813: a new PDU session goes to an SMF that serves its S-NSSAI, DNN and TAI (TS 23.501
//! §6.3.2), and to none when no SMF does (TS 24.501 §5.4.5.3.1 e)).

use super::handler_tests::{
    decode_sent, scripted_create_smf, sets_up, settle_establishments, ue_ready_for_sessions,
    SeededSmfs, Sent,
};
use super::*;
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::types::{NfType, SbiServiceType};
use serde_json::{json, Value};
use std::sync::atomic::Ordering::SeqCst;

const ASSOC: u64 = super::handler_tests::ASSOC;
const SLICE_2: SNssai = SNssai { sst: 2, sd: None };

async fn known(id: &str, port: u16, smf_info: Value) {
    known_with(id, port, 0, Some(json!({ "smfInfo": smf_info }))).await;
}

/// `priority`: the lower, the earlier it is taken.
async fn known_with(id: &str, port: u16, priority: u16, of_profile: Option<Value>) {
    let mut smf = NfInstance::new(id, NfType::Smf);
    smf.ipv4_addresses = vec!["127.0.0.1".to_string()];
    smf.priority = priority;
    smf.smf_info = of_profile;
    let mut service = NfService::new("nsmf-pdusession", SbiServiceType::NsmfPdusession);
    service.port = port;
    smf.add_service(service);
    global_context().add_nf_instance(smf).await;
}

/// Serves `dnn` in the slice `sst`, in the tracking area `tac`.
fn serving(sst: u8, dnn: &str, tac: &str) -> Value {
    json!({
        "sNssaiSmfInfoList": [{ "sNssai": { "sst": sst }, "dnnSmfInfoList": [{ "dnn": dnn }] }],
        "taiList": [{ "plmnId": { "mcc": "999", "mnc": "70" }, "tac": tac }],
    })
}

/// A UE in TAC 1 asks for PSI 5 on `slice` and `dnn`, with `request_type`.
pub(super) async fn asks(
    server: &mut NgapServer,
    ue: (u64, u32),
    slice: &SNssai,
    dnn: &str,
    request_type: Option<u8>,
) {
    asks_in(server, ue, slice, dnn, request_type, &[]).await;
}

/// The same, with the network slice `instances` that are selected for the slice.
async fn asks_in(
    server: &mut NgapServer,
    (ue, ran): (u64, u32),
    slice: &SNssai,
    dnn: &str,
    request_type: Option<u8>,
    instances: &[&str],
) {
    ue_ready_for_sessions(server, ue, ran);
    server.ue_auth_state.with_mut(ue, |s| {
        s.amf_ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }, SLICE_2];
        s.amf_ue.nr_tai.plmn_id = PlmnId::new("999", "70");
        s.amf_ue.nr_tai.tac = 1;
        let slice = crate::slice_selection::snssai_to_json(slice);
        let context = json!({ "allowedNssai": [slice], "nsInstanceList": instances });
        crate::slice_information::take_over(&mut s.amf_ue, &context);
    });
    server.ul_named_slices.insert((ue, 5), slice.clone());
    if let Some(kind) = request_type {
        server.ul_request_types.insert((ue, 5), kind);
    }
    let request = [0x2E, 0x05, 0x01, 0xC1, 0xFF, 0xFF];
    server
        .handle_5gsm_message(ASSOC, ue, ran, &request, Some(dnn))
        .await
        .expect("handled");
    settle_establishments(server).await;
}

/// The UE got its request back with #91 and a back-off timer of 32 to 62 s, or with #90 and no
/// timer: the octets after the PDU session ID (TS 24.501 §8.2.11).
pub(super) fn assert_refused(server: &mut NgapServer, cause: u8, what: &str) {
    let sent = take_sent_ngap(server);
    let [(_, answer)] = &sent[..] else {
        let sent: Vec<_> = sent.iter().map(|(_, pdu)| decode_sent(pdu)).collect();
        panic!("{what}: one answer, not {sent:?}");
    };
    let Sent::DownlinkNas { nas_pdu, .. } = decode_sent(answer) else {
        panic!("{what}: a DL NAS TRANSPORT");
    };
    let mut request = vec![0x7E, 0, 0x68, 1, 0, 6];
    request.extend_from_slice(&[0x2E, 0x05, 0x01, 0xC1, 0xFF, 0xFF]);
    let (echo, rest) = nas_pdu[7..].split_at(request.len());
    assert_eq!(echo, request, "{what}");
    match rest {
        [0x12, 5, 0x58, 90] => assert_eq!(cause, 90, "{what}"),
        [0x12, 5, 0x58, 91, 0x37, 1, timer] => {
            assert_eq!(cause, 91, "{what}");
            // Unit 2 s, value 16 to 31.
            assert!((0x70..=0x7F).contains(timer), "{what}: {timer:#04x}");
        }
        _ => panic!("{what}: {rest:02x?}"),
    }
    assert!(server.pending_establishments.is_empty(), "{what}");
}

/// Each SMF gets the sessions it serves, and no other. A session that none serves is refused
/// at once: with #91 when the DNN is what is missing, else with #90.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_goes_to_the_smf_that_serves_it_2813() {
    let (_a, a, of_a) = scripted_create_smf(Vec::new()).await;
    let (_b, b, of_b) = scripted_create_smf(Vec::new()).await;
    let (_c, c, of_c) = scripted_create_smf(Vec::new()).await;
    let _env = super::SmfEnvGuard::acquire(a).await;
    let _seeded = SeededSmfs {
        ids: &["smf-2813-a", "smf-2813-b", "smf-2813-c"],
        held_down: ("127.0.0.1", a),
    };
    known("smf-2813-a", a, serving(1, "internet", "000001")).await;
    known("smf-2813-b", b, serving(2, "ims", "000001")).await;
    known("smf-2813-c", c, serving(2, "xr", "000002")).await;
    let mut server = capturing_ngap_server().await;
    let slice_1 = SNssai { sst: 1, sd: None };
    let creates = || [of_a.load(SeqCst), of_b.load(SeqCst), of_c.load(SeqCst)];

    let served = [
        (&slice_1, "internet", [1, 0, 0]),
        (&SLICE_2, "ims", [1, 1, 0]),
        (&slice_1, "Internet", [2, 1, 0]),
    ];
    for (n, (slice, dnn, expected)) in (0u32..).zip(served) {
        let (ue, ran) = (28_130_001 + u64::from(n), 281_301 + n);
        asks(&mut server, (ue, ran), slice, dnn, None).await;
        assert_eq!(creates(), expected, "{dnn} in {slice:?}");
        assert!(sets_up(&take_sent_ngap(&mut server), 5), "{dnn}");
        server.forget_ue(ue);
    }

    let refused = [
        (SNssai { sst: 1, sd: None }, "ims", 91),
        // The one of the area does not have it, and the one that has it is in another area.
        (SLICE_2, "xr", 91),
        (SNssai { sst: 3, sd: None }, "internet", 90),
    ];
    for (n, (slice, dnn, cause)) in (10u32..).zip(refused) {
        let (ue, ran) = (28_130_001 + u64::from(n), 281_301 + n);
        asks(&mut server, (ue, ran), &slice, dnn, None).await;
        assert_eq!(creates(), [2, 1, 0], "{dnn}: no SMF is asked");
        assert_refused(&mut server, cause, dnn);
        server.forget_ue(ue);
    }

    // The SMF of the area is gone. The other one of the slice is in another area: no #91.
    global_context().remove_nf_instance("smf-2813-b").await;
    let ue = 28_130_015;
    asks(&mut server, (ue, 281_315), &SLICE_2, "xr", None).await;
    assert_refused(&mut server, 90, "no SMF for the TAI");
    server.forget_ue(ue);
}

/// The only SMF of a DNN deregisters: the UE is refused with a back-off timer. After the SMF
/// is back the same request gets its session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dnn_is_served_again_when_its_smf_is_back_2813() {
    let (_a, a, of_a) = scripted_create_smf(Vec::new()).await;
    let (_b, b, of_b) = scripted_create_smf(Vec::new()).await;
    let _env = super::SmfEnvGuard::acquire(a).await;
    let _seeded = SeededSmfs {
        ids: &["smf-2813-r", "smf-2813-s"],
        held_down: ("127.0.0.1", a),
    };
    known("smf-2813-r", a, serving(1, "ims", "000001")).await;
    known("smf-2813-s", b, serving(1, "internet", "000001")).await;
    let mut server = capturing_ngap_server().await;
    let (ue, slice) = ((28_130_031, 281_331), SNssai { sst: 1, sd: None });

    global_context().remove_nf_instance("smf-2813-r").await;
    asks(&mut server, ue, &slice, "ims", None).await;
    assert_refused(&mut server, 91, "its SMF is gone");

    known("smf-2813-r", a, serving(1, "ims", "000001")).await;
    asks(&mut server, ue, &slice, "ims", None).await;
    assert!(sets_up(&take_sent_ngap(&mut server), 5));
    assert_eq!([of_a.load(SeqCst), of_b.load(SeqCst)], [1, 0]);
    server.forget_ue(ue.0);
}

/// An emergency session goes to an SMF that serves its slice and DNN, then to one without an
/// `SmfInfo`, and only then to any other. A normal session never gets that last one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_session_goes_to_any_smf_last_2813() {
    let (_a, a, of_a) = scripted_create_smf(Vec::new()).await;
    let (_b, b, of_b) = scripted_create_smf(Vec::new()).await;
    let (_c, c, of_c) = scripted_create_smf(Vec::new()).await;
    let _env = super::SmfEnvGuard::acquire(a).await;
    let _seeded = SeededSmfs {
        ids: &["smf-2813-sos", "smf-2813-plain", "smf-2813-iot"],
        held_down: ("127.0.0.1", a),
    };
    // In the reverse order of their priority. The one without an SmfInfo is of another slice.
    let sos = json!({ "smfInfo": serving(1, "sos", "000001") });
    known_with("smf-2813-sos", a, 3, Some(sos)).await;
    let plain = json!({ "sNssais": [{ "sst": 9 }] });
    known_with("smf-2813-plain", b, 2, Some(plain)).await;
    let iot = json!({ "smfInfo": serving(9, "iot", "000009") });
    known_with("smf-2813-iot", c, 1, Some(iot)).await;
    let mut server = capturing_ngap_server().await;
    let kind = Some(REQUEST_TYPE_INITIAL_EMERGENCY_REQUEST);
    let slice = SNssai { sst: 1, sd: None };
    let steps = [
        ("smf-2813-sos", [1, 0, 0]),
        ("smf-2813-plain", [1, 1, 0]),
        ("smf-2813-iot", [1, 1, 1]),
    ];
    for (n, (id, expected)) in (0u32..).zip(steps) {
        let (ue, ran) = (28_130_021 + u64::from(n), 281_321 + n);
        asks(&mut server, (ue, ran), &slice, "sos", kind).await;
        let creates = [of_a.load(SeqCst), of_b.load(SeqCst), of_c.load(SeqCst)];
        assert_eq!(creates, expected, "{id}");
        assert!(sets_up(&take_sent_ngap(&mut server), 5), "{id}");
        server.forget_ue(ue);
        if id != "smf-2813-iot" {
            global_context().remove_nf_instance(id).await;
        }
    }

    let ue = 28_130_025;
    asks(&mut server, (ue, 281_325), &slice, "internet", None).await;
    assert_refused(&mut server, 90, "a normal session");
    assert_eq!(of_c.load(SeqCst), 1);
    server.forget_ue(ue);

    // One without an SmfInfo that serves everything, and a better priority than the one that
    // names the emergency DNN.
    let sos = json!({ "smfInfo": serving(1, "sos", "000001") });
    known_with("smf-2813-sos", a, 3, Some(sos)).await;
    known_with("smf-2813-plain", b, 2, None).await;
    let ue = 28_130_026;
    asks(&mut server, (ue, 281_326), &slice, "sos", kind).await;
    assert_eq!([of_a.load(SeqCst), of_b.load(SeqCst)], [2, 1]);
    server.forget_ue(ue);
}

/// **#3619, TS 23.502 §4.3.2.2.3.2.** Among the SMFs that serve a session, one of its network
/// slice instance goes first, then one that lists none, and then any. The priorities are the
/// other way round. Without an instance, and for an emergency session, they decide alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_goes_to_an_smf_of_its_instance_3619() {
    let (_a, a, of_a) = scripted_create_smf(Vec::new()).await;
    let (_b, b, of_b) = scripted_create_smf(Vec::new()).await;
    let (_c, c, of_c) = scripted_create_smf(Vec::new()).await;
    let _env = super::SmfEnvGuard::acquire(a).await;
    let _seeded = SeededSmfs {
        ids: &["smf-3619-other", "smf-3619-any", "smf-3619-own"],
        held_down: ("127.0.0.1", c),
    };
    let with = |nsi: Value| {
        // The emergency DNN too.
        let info = serving(1, "*", "000001");
        Some(json!({ "smfInfo": info, "nsiList": nsi }))
    };
    known_with("smf-3619-other", a, 1, with(json!(["x"]))).await;
    known_with("smf-3619-any", b, 2, with(json!([]))).await;
    let own = "Slice A, instance 1";
    known_with("smf-3619-own", c, 3, with(json!(["x", own]))).await;
    let mut server = capturing_ngap_server().await;
    let slice = SNssai { sst: 1, sd: None };
    let emergency = Some(REQUEST_TYPE_INITIAL_EMERGENCY_REQUEST);
    for (n, instances, kind, gone, expected) in [
        (0, &[][..], None, None, [1, 0, 0]),
        (1, &[own], emergency, None, [2, 0, 0]),
        (2, &[own], None, None, [2, 0, 1]),
        (3, &["y", own], None, None, [2, 0, 2]),
        // It is known, and could not be reached.
        (4, &[own], None, Some("held down"), [2, 1, 2]),
        (5, &[own], None, Some("smf-3619-own"), [2, 2, 2]),
        // To one of another instance rather than to none.
        (6, &[own], None, Some("smf-3619-any"), [3, 2, 2]),
    ] {
        match gone {
            Some("held down") => global_context().note_endpoint_failure("127.0.0.1", c, true),
            Some(id) => {
                global_context().remove_nf_instance(id).await;
            }
            None => {}
        }
        let (ue, ran) = (36_190_001 + u64::from(n), 361_901 + n);
        asks_in(&mut server, (ue, ran), &slice, "internet", kind, instances).await;
        let creates = [of_a.load(SeqCst), of_b.load(SeqCst), of_c.load(SeqCst)];
        assert_eq!(creates, expected, "case {n}");
        assert!(sets_up(&take_sent_ngap(&mut server), 5), "case {n}");
        server.forget_ue(ue);
    }
}

/// How the stand-in NRF answers a discovery with `nsi-list`.
#[derive(Clone, Copy, PartialEq)]
enum ForTheInstance {
    Has,
    HasNone,
    Refuses,
    IsSlow,
}

/// **#3619, TS 29.510 §6.2.3.2.3.1.** The NRF is asked with `nsi-list` when no SMF is known, or
/// only ones of other instances. Whatever it answers, the session gets an SMF as before. For an
/// ID with a comma it is asked without the list, and the profiles decide.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nrf_is_asked_for_an_smf_of_the_instance_3619() {
    use std::sync::{Arc, Mutex};
    use ForTheInstance::{Has, HasNone, IsSlow, Refuses};
    let (_a, a, of_a) = scripted_create_smf(Vec::new()).await;
    let (_b, b, of_b) = scripted_create_smf(Vec::new()).await;
    let _env = super::SmfEnvGuard::acquire(a).await;
    let _seeded = SeededSmfs {
        ids: &["smf-3619-other", "smf-3619-own"],
        held_down: ("127.0.0.1", a),
    };
    let profile = |id: &str, port: u16, nsi: &[&str]| {
        json!({
            "nfInstanceId": id, "nfType": "SMF", "nfStatus": "REGISTERED",
            "ipv4Addresses": ["127.0.0.1"], "nsiList": nsi,
            "smfInfo": serving(1, "internet", "000001"),
            "nfServices": [{
                "serviceInstanceId": "1", "serviceName": "nsmf-pdusession", "scheme": "http",
                "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.0.0" }],
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
            }],
        })
    };
    let other = profile("smf-3619-other", a, &["x"]);
    let own = profile("smf-3619-own", b, &["Slice A, instance 1", "own"]);
    let asked: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
    let does = Arc::new(Mutex::new(Has));
    let (nrf, addr) = {
        let (asked, does, other, own) = (asked.clone(), does.clone(), other.clone(), own.clone());
        nextgcore_sbi::test_support::sbi_server_on_free_port(
            move |req: nextgcore_sbi::message::SbiRequest| {
                let list = req.http.params.get("nsi-list").cloned();
                let does = *does.lock().unwrap();
                let is_ours =
                    req.http.params.get("target-nf-type").map(String::as_str) == Some("SMF");
                if is_ours {
                    asked.lock().unwrap().push(list.clone());
                }
                let (status, found) = match (list.is_some(), does) {
                    (true, Refuses) => (400, json!([])),
                    (true, Has) => (200, json!([own])),
                    (true, HasNone | IsSlow) => (200, json!([])),
                    (false, _) => (200, json!([other, own])),
                };
                async move {
                    if list.is_some() && does == IsSlow {
                        tokio::time::sleep(std::time::Duration::from_secs(8)).await;
                    }
                    nextgcore_sbi::message::SbiResponse::with_status(status).with_body(
                        json!({ "validityPeriod": 60, "nfInstances": found }).to_string(),
                        "application/json",
                    )
                }
            },
        )
        .await
    };
    let _back = crate::test_support::NrfUriBack(global_context().get_nrf_uri().await);
    global_context().set_nrf_uri(format!("http://{addr}")).await;
    let mut server = capturing_ngap_server().await;
    let slice = SNssai { sst: 1, sd: None };
    let comma = "Slice A, instance 1";
    let (with, without) = (Some("own".to_string()), None);
    // The instance, whether the SMF of another one is known, what the NRF does, the questions
    // it gets, and the creates at the other SMF and the own one.
    for (n, id, other_known, nrf_does, questions, expected) in [
        (0, "own", false, Has, vec![with.clone()], [0, 1]),
        (1, "own", true, Has, vec![with.clone()], [0, 1]),
        (2, "own", true, HasNone, vec![with.clone()], [1, 0]),
        (3, "own", true, Refuses, vec![with.clone()], [1, 0]),
        (4, "own", true, IsSlow, vec![with.clone()], [1, 0]),
        (
            5,
            "own",
            false,
            Refuses,
            vec![with.clone(), without.clone()],
            [0, 1],
        ),
        (6, comma, true, Has, vec![without.clone()], [0, 1]),
        (7, comma, false, Has, vec![without], [0, 1]),
        (8, "x", true, Has, vec![], [1, 0]),
        // It had none, or failed: it is not asked again at once while there is another SMF.
        (20, "own", true, HasNone, vec![with.clone()], [1, 0]),
        (21, "own", true, Has, vec![], [1, 0]),
        (
            22,
            "x2",
            true,
            Refuses,
            vec![Some("x2".to_string())],
            [1, 0],
        ),
        (23, "x3", true, Has, vec![], [1, 0]),
        // Without another one it is.
        (24, "own", false, Has, vec![with.clone()], [0, 1]),
    ] {
        if n < 21 {
            crate::smf_selection::forget_what_was_asked();
        }
        for id in ["smf-3619-other", "smf-3619-own"] {
            global_context().remove_nf_instance(id).await;
        }
        if other_known {
            let of = crate::smf_selection::of_profile(&other);
            known_with("smf-3619-other", a, 0, of).await;
        }
        *does.lock().unwrap() = nrf_does;
        asked.lock().unwrap().clear();
        let before = [of_a.load(SeqCst), of_b.load(SeqCst)];
        let (ue, ran) = (36_190_101 + u64::from(n), 361_921 + n);
        let start = std::time::Instant::now();
        asks_in(&mut server, (ue, ran), &slice, "internet", None, &[id]).await;
        // The slow one takes 8 s.
        assert!(start.elapsed().as_secs() < 7, "case {n}");
        assert_eq!(*asked.lock().unwrap(), questions, "case {n}");
        let creates = [of_a.load(SeqCst) - before[0], of_b.load(SeqCst) - before[1]];
        assert_eq!(creates, expected, "case {n}");
        assert!(sets_up(&take_sent_ngap(&mut server), 5), "case {n}");
        server.forget_ue(ue);
    }
    nrf.stop().await.expect("stop");
}
