//! Steering of roaming in a registration (TS 33.501 §6.14.2.1, #3494): from the UDM to the
//! UE, and the acknowledgement back. The AUSF is the real one.

use super::connection_end_tests::{rig, uplink};
use super::eap_authentication_tests::serve;
use super::integrity_failure_tests::{protect_uplink, seed_secured_ue};
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::steering::{self, Kind, Via};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use serde_json::{json, Value};
use std::sync::Mutex;

const ASSOC: u64 = 28_001;
pub(super) const KAUSF: [u8; 32] = [0x5C; 32];
const TIME: &str = "2026-12-26T10:00:00Z";
/// What a UE acknowledges with: "SOR data type" 1 and a SOR-MAC-I_UE.
pub(super) const MAC_UE: [u8; 16] = [0xA7; 16];

/// A UDM (and PCF) that gives `am_data`, and answers each acknowledgement with the next of
/// `answers`, the last one from then on. The acknowledgements it got.
pub(super) async fn udm(
    rig: &mut Rig,
    am_data: Value,
    answers: &'static [u16],
) -> (SbiServer, Arc<Mutex<Vec<Value>>>) {
    let (nf, port, got) = answering(am_data, answers).await;
    std::env::set_var("PCF_SBI_PORT", port.to_string());
    rig.server.udm_override = Some(("127.0.0.1".to_string(), port));
    (nf, got)
}

/// The peer of [`udm`], its port and what it got.
pub(super) async fn answering(
    am_data: Value,
    answers: &'static [u16],
) -> (SbiServer, u16, Arc<Mutex<Vec<Value>>>) {
    let got: Arc<Mutex<Vec<Value>>> = Arc::default();
    let sink = Arc::clone(&got);
    let (nf, port) = serve(move |req: SbiRequest| {
        let (am_data, sink) = (am_data.clone(), Arc::clone(&sink));
        async move {
            let uri = req.header.uri.clone();
            match (req.header.method.to_string().as_str(), uri.as_str()) {
                ("GET", u) if u.ends_with("/am-data") => SbiResponse::with_status(200)
                    .with_json_body(&am_data)
                    .expect("json"),
                ("PUT", u) if u.ends_with("-ack") => {
                    let body = req.http.content.as_deref().unwrap_or_default();
                    let mut body: Value = serde_json::from_str(body).expect("json");
                    if !u.ends_with("/am-data/sor-ack") {
                        body["at"] = json!(u.rsplit('/').next());
                    }
                    let mut sink = sink.lock().expect("sink");
                    sink.push(body);
                    let n = sink.len().min(answers.len());
                    SbiResponse::with_status(answers[n - 1])
                }
                ("PUT", _) => SbiResponse::with_status(201),
                ("POST", u) => {
                    SbiResponse::with_status(201).with_header("Location", format!("{u}/new"))
                }
                _ => SbiResponse::no_content(),
            }
        }
    })
    .await;
    (nf, port, got)
}

/// The `sorInfo` that a UDM makes of `steering` with the MAC of the AUSF.
pub(super) fn protected(supi: &str, steering: &Value) -> Value {
    nextgcore_ausfd::ausf_context_init(64);
    let ausf = nextgcore_ausfd::context::ausf_self();
    ausf.read().expect("ausf").anchor_refresh(supi, &KAUSF);
    let request = SbiRequest::post(format!("/nausf-sorprotection/v1/{supi}/ue-sor"))
        .with_json_body(steering)
        .expect("json");
    let answer = nextgcore_ausfd::sor_protection::handle_sor_protect(supi, &request);
    assert_eq!(answer.status, 200, "{:?}", answer.http.content);
    let mac: Value =
        serde_json::from_str(answer.http.content.as_deref().expect("body")).expect("json");
    let mut info = steering.clone();
    info["sorMacIausf"] = mac["sorMacIausf"].clone();
    info["countersor"] = mac["counterSor"].clone();
    info["provisioningTime"] = json!(TIME);
    info
}

pub(super) fn am_data(sor_info: Option<&Value>) -> Value {
    let mut data = json!({ "nssai": { "defaultSingleNssais": [{ "sst": 1 }] } });
    if let Some(info) = sor_info {
        data["sorInfo"] = info.clone();
    }
    data
}

pub(super) fn steering(ack: bool) -> Value {
    json!({ "ackInd": ack, "steeringContainer": [
        { "plmnId": { "mcc": "001", "mnc": "01" }, "accessTechList": ["NR"] },
        { "plmnId": { "mcc": "310", "mnc": "410" } },
    ]})
}

/// Register a UE, up to the REGISTRATION ACCEPT: its id, its RAN id and the plain ACCEPT.
pub(super) async fn register(rig: &mut Rig, n: u32) -> (u64, u32, Vec<u8>) {
    let (id, ran) = (34_940_000 + u64::from(n), 3_494_000 + n);
    seed_secured_ue(
        &mut rig.server,
        id,
        ran,
        0x3494_0000 + n,
        40 + n as u8,
        false,
        true,
    );
    rig.server
        .complete_registration(ASSOC, id, ran)
        .await
        .expect("handled");
    rig.server.settle_steps().await;
    let plain = accept_of(rig, id);
    (id, ran, plain)
}

/// The plain REGISTRATION ACCEPT that is out, and sent again as it is until it is answered.
pub(super) fn accept_of(rig: &Rig, id: u64) -> Vec<u8> {
    let state = rig.server.ue_auth_state.get(id).expect("registered");
    match state.retx.expect("T3550 runs").nas {
        RetxNas::Protected { plain, .. } => plain,
        RetxNas::Plain => panic!("a plain ACCEPT"),
    }
}

/// The contents of the SOR transparent container at the end of a plain ACCEPT.
pub(super) fn container_of(accept: &[u8]) -> Option<Vec<u8>> {
    super::handler_tests::registration_accept_of_plain(accept);
    let ends = |at: &usize| {
        accept[*at] == 0x73
            && accept.get(at + 1..at + 3)
                == Some(&((accept.len() - at - 3) as u16).to_be_bytes()[..])
    };
    (0..accept.len().saturating_sub(3))
        .find(ends)
        .map(|at| accept[at + 3..].to_vec())
}

/// REGISTRATION COMPLETE of the UE, with `sor` as its SOR transparent container.
pub(super) async fn complete(rig: &mut Rig, id: u64, ran: u32, sor: Option<&[u8]>, sht: u8) {
    let mut plain = vec![0x7E, 0x00, message_type::REGISTRATION_COMPLETE];
    if let Some(sor) = sor {
        plain.push(0x73);
        plain.extend((sor.len() as u16).to_be_bytes());
        plain.extend(sor);
    }
    let ue = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
    let nas = protect_uplink(&ue, &plain, sht, ue.ul_count + 1);
    uplink(&mut rig.server, id, ran, &nas).await;
}

pub(super) const CIPHERED: u8 = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;

pub(super) fn acknowledgement() -> Vec<u8> {
    [&[0x01][..], &MAC_UE].concat()
}

/// What the UDM got, once `n` acknowledgements are there, and a moment later.
pub(super) async fn settled(got: &Arc<Mutex<Vec<Value>>>, n: usize) -> Vec<Value> {
    for _ in 0..300 {
        if got.lock().expect("got").len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    got.lock().expect("got").clone()
}

/// The MAC of the AUSF holds over the octets that the UE gets, whatever the steering is, and
/// whether the AMF or the UDM made the container. The UE computes it the same way (TS
/// 33.501 §6.14.2.1 step 12).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ue_gets_what_the_ausf_protected_3494() {
    let mut rig = rig().await;
    let secured = json!({ "ackInd": true, "steeringContainer": "AQIDBAUG" });
    let no_change = json!({ "ackInd": true });
    let cases = [
        (steering(true), 0x0E),
        (steering(false), 0x06),
        (secured, 0x0A),
        (no_change, 0x0C),
    ];
    for (n, (steering, header)) in (0u32..).zip(cases) {
        for ready in [false, true] {
            let mut info = protected("imsi-999700000349401", &steering);
            let mut whole = None;
            if ready {
                // The UDM gives the whole IE, from its IEI on.
                let contents = nextgcore_sbi::ue_containers::sor_container(&info).expect("coded");
                let mut ie = vec![0x73];
                ie.extend((contents.len() as u16).to_be_bytes());
                ie.extend(&contents);
                info = json!({
                    "ackInd": false,
                    "provisioningTime": TIME,
                    "sorTransparentContainer": nextgcore_crypt::base64::encode(&ie),
                });
                whole = Some(contents);
            }
            let (nf, _) = udm(&mut rig, am_data(Some(&info)), &[204]).await;
            let (id, _, accept) = register(&mut rig, 2 * n + u32::from(ready)).await;
            let got = container_of(&accept).expect("a container");
            assert_eq!(got[0], header, "{steering}");
            if let Some(whole) = whole {
                assert_eq!(got, whole);
            }
            let counter = u16::from_be_bytes([got[17], got[18]]);
            let list = Some(&got[19..]).filter(|l| !l.is_empty());
            let expected =
                nextgcore_crypt::kdf::nextgcore_kdf_sor_mac_iausf(&KAUSF, &got[..1], counter, list);
            assert_eq!(got[1..17], expected, "{steering}, ready={ready}");
            // The acknowledgement is what the header asks for, not `ackInd` (TS 29.503
            // §6.1.6.2.26).
            let ue = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
            let shown = format!("{:?}", ue.steering);
            assert_eq!(shown.contains("sorInfo: (false, true)"), header & 8 != 0);
            nf.stop().await.expect("stop");
        }
    }
}

/// Without `sorInfo`, and with one that cannot be coded, the registration goes on without a
/// container. It is not kept with the subscription data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_goes_on_without_steering_3494() {
    let mut rig = rig().await;
    let good = protected("imsi-999700000349402", &steering(true));
    let without = |member: &str| {
        let mut info = good.clone();
        info.as_object_mut().expect("object").remove(member);
        Some(info)
    };
    let with = |member: &str, value: Value| {
        let mut info = good.clone();
        info[member] = value;
        Some(info)
    };
    // A container of 17 octets whose length field says `length`.
    let of_length = |length: u8| {
        let ie = [&[0x73, 0, length][..], &[0x02; 17]].concat();
        json!(nextgcore_crypt::base64::encode(&ie))
    };
    let cases = [
        None,
        without("ackInd"),
        without("sorMacIausf"),
        without("countersor"),
        without("provisioningTime"),
        with("sorCmci", json!("AAAB")),
        with(
            "steeringContainer",
            json!([{ "plmnId": { "mcc": "1", "mnc": "01" } }]),
        ),
        with("sorTransparentContainer", json!("cwAB")),
        with("sorTransparentContainer", of_length(16)),
        with("sorTransparentContainer", of_length(18)),
    ];
    for (n, info) in (10u32..).zip(cases) {
        let (nf, _) = udm(&mut rig, am_data(info.as_ref()), &[204]).await;
        let (id, _, accept) = register(&mut rig, n).await;
        assert_eq!(container_of(&accept), None, "{info:?}");
        let ue = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
        assert_eq!(ue.am_data, Some(am_data(None)));
        nf.stop().await.expect("stop");
    }
}

/// The acknowledgement goes to the UDM once, with the time of the information. A second one
/// does not, and the next ACCEPT has no container again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_acknowledgement_goes_to_the_udm_once_3494() {
    let mut rig = rig().await;
    let info = protected("imsi-999700000349403", &steering(true));
    let (_nf, got) = udm(&mut rig, am_data(Some(&info)), &[204]).await;
    let (id, ran, accept) = register(&mut rig, 20).await;
    assert!(container_of(&accept).is_some());
    assert_eq!(accept_of(&rig, id), accept, "sent again as it was");

    complete(&mut rig, id, ran, Some(&acknowledgement()), CIPHERED).await;
    complete(&mut rig, id, ran, Some(&acknowledgement()), CIPHERED).await;
    let expected = json!({ "provisioningTime": TIME, "sorMacIue": hex::encode(MAC_UE) });
    assert_eq!(settled(&got, 1).await, [expected]);

    let _ = rig.server.send_registration_accept(ASSOC, id, ran).await;
    assert_eq!(container_of(&accept_of(&rig, id)), None);
}

/// What does not go to the UDM: an acknowledgement nobody asked for, one that is none, and
/// one whose message fails the integrity check. The registration is complete all the same
/// where the message counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_other_acknowledgement_goes_to_the_udm_3494() {
    let mut rig = rig().await;
    let short = acknowledgement()[..16].to_vec();
    let mut not_one = acknowledgement();
    not_one[0] = 0;
    let cases = [
        (false, Some(acknowledgement())),
        (true, Some(short)),
        (true, Some(not_one)),
        (true, Some(Vec::new())),
        (true, None),
    ];
    for (n, (asked, sor)) in (30u32..).zip(cases) {
        let info = protected("imsi-999700000349404", &steering(asked));
        let (nf, got) = udm(&mut rig, am_data(Some(&info)), &[204]).await;
        let (id, ran, _) = register(&mut rig, n).await;
        complete(&mut rig, id, ran, sor.as_deref(), CIPHERED).await;
        let state = rig.server.ue_auth_state.get(id).expect("held");
        assert!(state.retx.is_none(), "{sor:?}: complete");
        assert_eq!(settled(&got, 0).await, Vec::<Value>::new(), "{sor:?}");
        nf.stop().await.expect("stop");
    }
    // Not integrity checked: nothing is sent, and the UE can still acknowledge.
    let mut ue = crate::context::AmfUe::default();
    let mut data = am_data(Some(&protected("imsi-999700000349404", &steering(true))));
    crate::steering::take_from(&mut data, &mut ue);
    assert!(!crate::steering::accept_ie(&mut ue, 7, false).is_empty());
    let sor = acknowledgement();
    let mut taken = |checked| {
        let via = Via::RegistrationComplete;
        steering::acknowledgement(&mut ue, 7, Kind::Steering, Some(&sor), via, checked)
    };
    assert_eq!(taken(false), None);
    assert!(taken(true).is_some());
}

/// A UDM that fails is asked again, and one that refuses is not. The registration is
/// complete before that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_acknowledgement_is_tried_again_3494() {
    let mut rig = rig().await;
    let info = protected("imsi-999700000349405", &steering(true));
    for (n, answers, tries) in [(36, &[503, 204][..], 2), (37, &[400][..], 1)] {
        let (nf, got) = udm(&mut rig, am_data(Some(&info)), answers).await;
        let (id, ran, _) = register(&mut rig, n).await;
        complete(&mut rig, id, ran, Some(&acknowledgement()), CIPHERED).await;
        assert!(rig
            .server
            .ue_auth_state
            .get(id)
            .expect("held")
            .retx
            .is_none());
        assert_eq!(settled(&got, tries).await.len(), tries, "{answers:?}");
        nf.stop().await.expect("stop");
    }
}

/// A UE that is registered for emergency services gets none, and nothing is left of it.
#[test]
fn an_emergency_registration_has_no_steering_3494() {
    let mut ue = crate::context::AmfUe::default();
    let mut data = am_data(Some(&protected("imsi-999700000349406", &steering(true))));
    crate::steering::take_from(&mut data, &mut ue);
    assert!(crate::steering::accept_ie(&mut ue, 7, true).is_empty());
    assert!(crate::steering::accept_ie(&mut ue, 7, false).is_empty());
}

/// The container is in no log line.
#[test]
fn steering_prints_no_container_3494() {
    let mut ue = crate::context::AmfUe::default();
    let info = protected("imsi-999700000349407", &steering(true));
    crate::steering::take_from(&mut am_data(Some(&info)), &mut ue);
    assert_eq!(
        format!("{:?}", ue.steering),
        "Some(Steering { sorInfo: (true, false), upuInfo: (false, false) })"
    );
}

/// An update that reads the subscription data for its slices, as the AMF does not hold them,
/// carries the steering that came with them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_reads_the_data_has_the_steering_3494() {
    let mut rig = rig().await;
    let info = protected("imsi-999700000349409", &steering(true));
    let (nf, got) = udm(&mut rig, am_data(Some(&info)), &[204]).await;
    let (id, ran, _) = register(&mut rig, 90).await;
    complete(&mut rig, id, ran, Some(&acknowledgement()), CIPHERED).await;
    assert_eq!(settled(&got, 1).await.len(), 1);

    let slices = [SNssai { sst: 1, sd: None }];
    let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    let request = super::slice_selection_tests::update_request(mobility, Some(&slices), None, None);
    let guti = parse_registration_request_pdu(&request).and_then(|r| r.guti);
    let guti = guti.expect("a 5G-GUTI");
    let mut expected = Vec::new();
    for held in [true, false] {
        let ue = rig.server.ue_auth_state.with_mut(id, |state| {
            if !held {
                state.amf_ue.am_data = None;
            }
            state.amf_ue.current_guti = guti.clone();
            state.amf_ue.requested_nssai.clear();
            state.amf_ue.clone()
        });
        let ue = ue.expect("held");
        let nas = protect_uplink(&ue, &request, CIPHERED, ue.ul_count + 1);
        uplink(&mut rig.server, id, ran, &nas).await;
        rig.server.settle_steps().await;
        if !held {
            expected = nextgcore_sbi::ue_containers::sor_container(&info).expect("coded");
        }
        let container = container_of(&accept_of(&rig, id)).unwrap_or_default();
        assert_eq!(container, expected, "am-data held: {held}");
        complete(&mut rig, id, ran, Some(&acknowledgement()), CIPHERED).await;
        let asked = 1 + usize::from(!held);
        assert_eq!(settled(&got, asked).await.len(), asked, "held: {held}");
    }
    let ue = rig.server.ue_auth_state.get(id).expect("held").amf_ue;
    let kept = ue.am_data.as_ref().expect("read");
    assert!(kept.get("sorInfo").is_none());
    nf.stop().await.expect("stop");
}
