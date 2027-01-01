//! SMS over NAS (TS 23.502 §4.13.3, TS 24.501 §5.5.1.2.4, #3865): the activation at the SMSF,
//! and the messages between a UE and its SMSF.

use super::authenticated_supi_tests::{
    as_suci, protected, registered, At, Method, Subscriber, X, Y,
};
use super::connection_end_tests::{uplink, ASSOC};
use super::eap_authentication_tests::{serve, Ausf};
use super::handler_tests::{decode_ics, decode_sent, switch_off_deregistration_request, Sent};
use super::integrity_failure_tests::{
    authentication_response, security_mode_complete_with, ue_reads,
};
use super::new_guti_tests::update;
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::gmm_build::registration_type::{MOBILITY_UPDATING, PERIODIC_UPDATING};
use crate::namf_server::namf_request_handler;
use crate::sms::{Message, Smsf};
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const SMSF: &str = "0d3b6c1e-3865-4c7a-9a51-000000000001";
const OTHER_SMSF: &str = "0d3b6c1e-3865-4c7a-9a51-000000000002";
const CP_DATA: [u8; 5] = [0x09, 0x01, 0x02, 0xCA, 0xFE];
const COMPLETE: [u8; 3] = [0x7E, 0, message_type::REGISTRATION_COMPLETE];

/// What a peer got.
#[derive(Clone)]
struct Got {
    what: String,
    body: Value,
    sms: Option<Vec<u8>>,
    sent_at: Option<String>,
}

/// What the peers do.
struct Plan {
    is_subscribed: bool,
    /// The SMSF that the UDM names.
    registered_at: Option<&'static str>,
    /// Status and delay in ms of the activations, the last one from then on.
    activations: VecDeque<(u16, u64)>,
    /// The same for the SMS of the UE.
    uplinks: VecDeque<(u16, u64)>,
}

fn next(of: &mut VecDeque<(u16, u64)>) -> (u16, u64) {
    match of.len() {
        1 => of[0],
        _ => of.pop_front().expect("an answer"),
    }
}

/// A UDM, PCF and SMSF in one.
struct Peers {
    got: Arc<Mutex<Vec<Got>>>,
    plan: Arc<Mutex<Plan>>,
    port: u16,
    _nf: SbiServer,
}

impl Peers {
    async fn new(rig: &mut Rig) -> Self {
        let got: Arc<Mutex<Vec<Got>>> = Arc::default();
        let plan = Arc::new(Mutex::new(Plan {
            is_subscribed: true,
            registered_at: None,
            activations: [(201, 0)].into(),
            uplinks: [(200, 0)].into(),
        }));
        let (sink, does) = (Arc::clone(&got), Arc::clone(&plan));
        let (nf, port) = serve(move |req: SbiRequest| {
            let (sink, does) = (Arc::clone(&sink), Arc::clone(&does));
            async move { answer(req, &sink, &does).await }
        })
        .await;
        std::env::set_var("PCF_SBI_PORT", port.to_string());
        rig.server.udm_override = Some(("127.0.0.1".to_string(), port));
        let peers = Self {
            got,
            plan,
            port,
            _nf: nf,
        };
        peers.list(SMSF).await;
        peers
    }

    /// The NRF lists SMSF `id`.
    async fn list(&self, id: &str) {
        list_smsf(id, self.port).await;
    }

    fn plan(&self, change: impl FnOnce(&mut Plan)) {
        change(&mut self.plan.lock().expect("plan"));
    }

    /// The requests to the SMSF, once there are `n`, and a while for one too many.
    async fn at_smsf(&self, n: usize) -> Vec<Got> {
        let get = || {
            let got = self.got.lock().expect("got").clone();
            let of_smsf = |g: &Got| g.what.contains("/nsmsf-sms/");
            got.into_iter().filter(of_smsf).collect::<Vec<_>>()
        };
        for _ in 0..400 {
            if get().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        get()
    }

    async fn asked(&self, n: usize) -> Vec<String> {
        let short = |g: Got| match g.what.split_once(' ') {
            Some((method, uri)) if uri.ends_with("/sendsms") => format!("{method} sendsms"),
            Some((method, _)) => method.to_string(),
            None => g.what,
        };
        self.at_smsf(n).await.into_iter().map(short).collect()
    }

    fn forget(&self) {
        self.got.lock().expect("got").clear();
    }

    async fn leave(self) {
        for id in [SMSF, OTHER_SMSF] {
            global_context().remove_nf_instance(id).await;
        }
    }
}

async fn list_smsf(id: &str, port: u16) {
    let mut service = NfService::new("nsmsf-sms", SbiServiceType::NsmsfSms);
    service.ip_addresses = vec!["127.0.0.1".to_string()];
    service.port = port;
    let mut smsf = NfInstance::new(id, NfType::Smsf);
    smsf.add_service(service);
    global_context().add_nf_instance(smsf).await;
}

async fn answer(req: SbiRequest, sink: &Mutex<Vec<Got>>, plan: &Mutex<Plan>) -> SbiResponse {
    let (method, uri) = (req.header.method.to_string(), req.header.uri.clone());
    let body = req.http.content.as_deref().unwrap_or_default();
    let stamp = nextgcore_sbi::constants::custom_header::SENDER_TIMESTAMP;
    sink.lock().expect("sink").push(Got {
        what: format!("{method} {uri}"),
        body: serde_json::from_str(body).unwrap_or_default(),
        sms: req.http.parts.first().map(|p| p.data.to_vec()),
        sent_at: req.http.get_header(stamp).map(ToString::to_string),
    });
    let json = |body: Value| {
        let answer = SbiResponse::with_status(200).with_json_body(&body);
        answer.expect("json")
    };
    let (status, wait) = {
        let mut plan = plan.lock().expect("plan");
        match (method.as_str(), uri.as_str()) {
            ("GET", u) if u.ends_with("/am-data") => {
                return json(json!({ "nssai": { "defaultSingleNssais": [{ "sst": 1 }] } }))
            }
            ("GET", u) if u.ends_with("/sms-data") => {
                return json(json!({ "smsSubscribed": plan.is_subscribed }))
            }
            ("GET", u) if u.ends_with("/ue-context-in-smsf-data") => {
                let Some(id) = plan.registered_at else {
                    return SbiResponse::with_status(404);
                };
                return json(json!({ "smsfInfo3GppAccess": { "smsfInstanceId": id } }));
            }
            ("PUT", u) if u.starts_with("/nsmsf-sms/") => next(&mut plan.activations),
            ("POST", u) if u.ends_with("/sendsms") => next(&mut plan.uplinks),
            ("PUT", _) => (201, 0),
            ("POST", u) => {
                let location = format!("{u}/new");
                return SbiResponse::with_status(201).with_header("Location", location);
            }
            _ => (204, 0),
        }
    };
    tokio::time::sleep(Duration::from_millis(wait)).await;
    match status {
        404 => SbiResponse::with_status(404)
            .with_json_body(&json!({ "cause": "CONTEXT_NOT_FOUND" }))
            .expect("json"),
        status => SbiResponse::with_status(status),
    }
}

/// The plain NAS messages sent to X.
fn told(rig: &mut Rig, x: &Subscriber) -> Vec<Vec<u8>> {
    let sent = take_sent_ngap(&mut rig.server);
    let nas = sent.iter().filter_map(|(_, pdu)| match decode_ics(pdu) {
        Some(ics) => ics.nas_pdu,
        None => match decode_sent(pdu) {
            Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
            _ => None,
        },
    });
    nas.map(|nas| {
        let plain = security_header::PLAIN_NAS_MESSAGE;
        assert_ne!(nas[1], plain, "never in the clear");
        ue_reads(&x.keys, &nas)
    })
    .collect()
}

/// The SMS allowed bit of the one REGISTRATION ACCEPT sent (TS 24.501 §9.11.3.6).
fn is_allowed(rig: &mut Rig, x: &Subscriber, what: &str) -> bool {
    let told = told(rig, x);
    let accept = message_type::REGISTRATION_ACCEPT;
    assert_eq!(told.len(), 1, "{what}: {told:02x?}");
    assert_eq!(told[0][2], accept, "{what}");
    told[0][4] & 0x08 != 0
}

/// `nas` of X, and what it starts.
async fn says(rig: &mut Rig, x: &Subscriber, nas: &[u8], count: u32) {
    let nas = protected(x, nas, count);
    uplink(&mut rig.server, x.id, x.ran, &nas).await;
    rig.server.settle_steps().await;
}

/// X sends a registration update of `kind` with the 5GS update type `asks`.
async fn updates(rig: &mut Rig, x: &Subscriber, kind: u8, asks: Option<u8>, count: u32) {
    let ue = rig.server.ue_auth_state.get(x.id).expect("X").amf_ue;
    // It can have a new 5G-GUTI by now.
    let mut nas = update(kind, ue.next_guti.tmsi);
    if let Some(octet) = asks {
        nas.extend_from_slice(&[0x53, 0x01, octet]);
    }
    says(rig, x, &nas, count).await;
}

fn smsf_of(rig: &Rig, id: u64) -> Option<String> {
    let s = rig.server.ue_auth_state.get(id)?;
    s.amf_ue.sms.smsf.as_ref().map(|smsf| smsf.instance.clone())
}

/// X, connected, with SMSF `id`.
fn with_smsf(rig: &mut Rig, n: u32, at: At, peers: &Peers) -> Subscriber {
    let x = registered(rig, n, at, &[], peers.port);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.sms_mut().smsf = Some(Box::new(Smsf::of_test(SMSF, peers.port)));
    });
    x
}

fn gone(rig: &mut Rig, x: &Subscriber) {
    rig.server.leave_sms_to_new_amf(x.id);
    rig.server.ue_auth_state.remove(x.id);
}

/// UL NAS TRANSPORT with an SMS (TS 24.501 §8.2.10).
fn ul_sms(message: &[u8]) -> Vec<u8> {
    let len = (message.len() as u16).to_be_bytes();
    let head = [0x7E, 0, message_type::UL_NAS_TRANSPORT, 0x02];
    [&head[..], &len, message].concat()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sms_is_allowed_once_the_smsf_has_confirmed_it_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    // What the peers do, whether SMS is allowed, and the requests to the SMSF.
    type Case = (&'static str, fn(&mut Plan), bool, &'static [&'static str]);
    let cases: [Case; 5] = [
        ("created", |_| (), true, &["PUT"]),
        (
            "updated",
            |p| p.activations = [(204, 0)].into(),
            true,
            &["PUT"],
        ),
        (
            "refused",
            |p| p.activations = [(403, 0)].into(),
            false,
            &["PUT"],
        ),
        // A proxy answers, and the SMSF can have a context: it is ended, once.
        (
            "no answer",
            |p| p.activations = [(504, 0)].into(),
            false,
            &["PUT", "DELETE"],
        ),
        ("not subscribed", |p| p.is_subscribed = false, false, &[]),
    ];
    for (n, (what, change, allowed, asked)) in (0..).zip(cases) {
        peers.plan(change);
        let x = registered(&mut rig, 386_500 + n, At::Connected, &[], peers.port);
        updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
        assert_eq!(is_allowed(&mut rig, &x, what), allowed, "{what}");
        let held = allowed.then(|| SMSF.to_string());
        assert_eq!(smsf_of(&rig, x.id), held, "{what}");
        assert_eq!(peers.asked(asked.len()).await, asked, "{what}");
        gone(&mut rig, &x);
        peers.forget();
    }
    peers.leave().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smsf_gets_what_the_activation_needs_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    let x = registered(&mut rig, 386_510, At::Connected, &[], peers.port);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.gpsi = Some("msisdn-491700000001".to_string());
        s.amf_ue.pei = Some("imeisv-0000000000386510".to_string());
    });
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
    let asked = peers.at_smsf(1).await;
    assert_eq!(asked.len(), 1);
    let (put, body) = (&asked[0], &asked[0].body);
    assert_eq!(put.what, format!("PUT /nsmsf-sms/v2/ue-contexts/{X}"));
    assert!(put.sent_at.is_some(), "by which the SMSF orders them");
    assert_eq!(body["supi"], X);
    assert_eq!(body["amfId"], amf_instance_id());
    assert_eq!(body["accessType"], "3GPP_ACCESS");
    assert_eq!(body["gpsi"], "msisdn-491700000001");
    assert_eq!(body["pei"], "imeisv-0000000000386510");
    assert!(body["guamis"][0]["amfId"].is_string(), "{body}");
    gone(&mut rig, &x);
    peers.leave().await;
}

/// Without an SMSF a UE that asks gets an Accept without SMS. One that does not ask gets the
/// same octets whether there is an SMSF or not, and nobody is asked about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_does_not_ask_sees_no_change_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    let mut accepts = Vec::new();
    for (n, asks) in (0..).zip([None, Some(0), Some(2)]) {
        let x = registered(&mut rig, 386_520 + n, At::Connected, &[], peers.port);
        updates(&mut rig, &x, MOBILITY_UPDATING, asks, 5).await;
        let accept = told(&mut rig, &x);
        assert_eq!(accept.len(), 1);
        assert_eq!(accept[0][4] & 0x08, 0, "{asks:?}");
        accepts.push(accept[0].len());
        gone(&mut rig, &x);
    }
    assert!(accepts.iter().all(|len| *len == accepts[0]), "{accepts:?}");
    let got = peers.got.lock().expect("got").clone();
    let about_sms = |g: &&Got| g.what.contains("sms");
    assert_eq!(got.iter().filter(about_sms).count(), 0);

    global_context().remove_nf_instance(SMSF).await;
    let x = registered(&mut rig, 386_529, At::Connected, &[], peers.port);
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
    assert!(!is_allowed(&mut rig, &x, "no SMSF"));
    assert!(peers.at_smsf(0).await.is_empty());
    gone(&mut rig, &x);
    peers.leave().await;
}

/// The UE does not wait for a slow SMSF, and what that makes later is ended, unless a newer
/// activation has begun.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_activation_is_ended_and_a_newer_one_stays_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    for (n, again) in [(0, false), (1, true)] {
        peers.plan(|p| p.activations = [(201, 4_500), (201, 0)].into());
        let x = registered(&mut rig, 386_530 + n, At::Connected, &[], peers.port);
        let began = Instant::now();
        updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
        let took = began.elapsed();
        assert!(took < Duration::from_millis(4_400), "{took:?}");
        assert!(!is_allowed(&mut rig, &x, "late"));
        if again {
            says(&mut rig, &x, &COMPLETE, 6).await;
            rig.sent();
            updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 7).await;
            assert!(is_allowed(&mut rig, &x, "the second one"));
            // The answer to the first one comes in this time.
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(peers.asked(2).await, ["PUT", "PUT"]);
            assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(SMSF));
        } else {
            assert_eq!(peers.asked(2).await, ["PUT", "DELETE"]);
            assert_eq!(smsf_of(&rig, x.id), None);
        }
        gone(&mut rig, &x);
        peers.forget();
    }
    peers.leave().await;
}

/// An update keeps the SMSF without a request to it (TS 24.501 §5.5.1.3.4), a UE that asks no
/// more loses it, and so does one that deregisters.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smsf_stays_until_the_ue_has_no_use_for_it_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    for (n, kind) in (0..).zip([MOBILITY_UPDATING, PERIODIC_UPDATING]) {
        let x = with_smsf(&mut rig, 386_540 + n, At::Connected, &peers);
        updates(&mut rig, &x, kind, Some(1), 5).await;
        assert!(is_allowed(&mut rig, &x, "kept"), "{kind}");
        assert!(peers.at_smsf(0).await.is_empty(), "{kind}");
        says(&mut rig, &x, &COMPLETE, 6).await;
        rig.sent();
        updates(&mut rig, &x, kind, None, 7).await;
        assert!(!is_allowed(&mut rig, &x, "not asked for"), "{kind}");
        assert_eq!(peers.asked(1).await, ["DELETE"], "{kind}");
        assert_eq!(smsf_of(&rig, x.id), None, "{kind}");
        gone(&mut rig, &x);
        peers.forget();
    }

    // Neither the UDM nor the NRF has a say in an update.
    peers.plan(|p| p.is_subscribed = false);
    global_context().remove_nf_instance(SMSF).await;
    let x = with_smsf(&mut rig, 386_542, At::Connected, &peers);
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
    assert!(is_allowed(&mut rig, &x, "no NRF"));
    assert!(peers.at_smsf(0).await.is_empty());
    gone(&mut rig, &x);
    peers.plan(|p| p.is_subscribed = true);
    peers.list(SMSF).await;

    // An initial registration on the same connection: the SMSF is asked again.
    let x = with_smsf(&mut rig, 386_543, At::Connected, &peers);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        let mut nas = update(gmm_build::registration_type::INITIAL, x.tmsi);
        nas.extend_from_slice(&[0x53, 0x01, 1]);
        let request = parse_registration_request_pdu(&nas).expect("a request");
        s.sms_asked = Some(request.sms_asked());
    });
    let accept = rig.server.send_registration_accept(ASSOC, x.id, x.ran);
    accept.await.expect("sent");
    rig.server.settle_steps().await;
    assert!(is_allowed(&mut rig, &x, "asked again"));
    assert_eq!(peers.asked(1).await, ["PUT"]);
    gone(&mut rig, &x);
    peers.forget();

    // An SMSF that the NRF lists no more: another one takes the UE.
    let x = with_smsf(&mut rig, 386_545, At::Connected, &peers);
    global_context().remove_nf_instance(SMSF).await;
    peers.list(OTHER_SMSF).await;
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
    assert!(is_allowed(&mut rig, &x, "another SMSF"));
    assert_eq!(peers.asked(1).await, ["PUT"]);
    assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(OTHER_SMSF));
    gone(&mut rig, &x);
    peers.forget();

    let x = with_smsf(&mut rig, 386_546, At::Connected, &peers);
    let guti = &update(MOBILITY_UPDATING, x.tmsi)[4..17];
    let leaves = [&switch_off_deregistration_request()[..4], guti].concat();
    says(&mut rig, &x, &leaves, 5).await;
    assert!(rig.server.ue_auth_state.get(x.id).is_none());
    let asked = peers.at_smsf(1).await;
    assert_eq!(asked.len(), 1);
    let context = format!("DELETE /nsmsf-sms/v2/ue-contexts/{X}");
    assert_eq!(asked[0].what, context);
    assert!(asked[0].sent_at.is_some());
    peers.forget();

    // The context at the SMSF is that of the AMF that has the UE now.
    let x = with_smsf(&mut rig, 386_547, At::Connected, &peers);
    let gone = rig.server.local_deregistration(x.id).await;
    gone.expect("deregistered");
    assert!(peers.at_smsf(0).await.is_empty());
    peers.leave().await;
}

/// Of several SMSFs the UE gets the one that another AMF named, or else the one that the UDM
/// has for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ue_stays_with_the_smsf_that_has_it_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    peers.list(OTHER_SMSF).await;
    let mut n = 386_550;
    for wanted in [SMSF, OTHER_SMSF] {
        for by_udm in [true, false] {
            n += 1;
            let x = registered(&mut rig, n, At::Connected, &[], peers.port);
            if by_udm {
                peers.plan(|p| p.registered_at = Some(wanted));
            } else {
                peers.plan(|p| p.registered_at = None);
                rig.server.ue_auth_state.with_mut(x.id, |s| {
                    s.sms_mut().named = Some(wanted.to_string());
                });
            }
            updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
            assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(wanted), "{by_udm}");
            gone(&mut rig, &x);
        }
    }
    peers.leave().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sms_of_a_ue_go_to_its_smsf_in_order_3865() {
    let mut rig = Rig::with_positioning().await;
    let peers = Peers::new(&mut rig).await;
    let x = with_smsf(&mut rig, 386_560, At::Connected, &peers);
    // The first one takes long, and the next ones wait for it.
    peers.plan(|p| p.uplinks = [(200, 400), (200, 0)].into());
    let sms = |n: u8| [&CP_DATA[..], &[n]].concat();
    for n in 0..3u8 {
        says(&mut rig, &x, &ul_sms(&sms(n)), 5 + u32::from(n)).await;
    }
    let asked = peers.at_smsf(3).await;
    let got: Vec<_> = asked.iter().filter_map(|g| g.sms.clone()).collect();
    assert_eq!(got, [sms(0), sms(1), sms(2)]);
    let first = &asked[0];
    let sendsms = format!("POST /nsmsf-sms/v2/ue-contexts/{X}/sendsms");
    assert_eq!(first.what, sendsms);
    assert!(first.body["smsPayload"]["contentId"].is_string());
    let records: std::collections::BTreeSet<_> = asked
        .iter()
        .map(|g| g.body["smsRecordId"].as_str().expect("an id"))
        .collect();
    assert_eq!(records.len(), 3, "each has its own");
    rig.server.process_positioning_downlinks().await;
    assert!(told(&mut rig, &x).is_empty(), "none comes back");
    peers.forget();

    // The SMSF has lost the context: one more activation, and the SMS again.
    peers.plan(|p| p.uplinks = [(404, 0), (200, 0)].into());
    says(&mut rig, &x, &ul_sms(&CP_DATA), 8).await;
    let all = ["POST sendsms", "PUT", "POST sendsms"];
    assert_eq!(peers.asked(3).await, all);
    assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(SMSF));
    peers.forget();

    // It does not take the UE any more: the SMS comes back, and so does the next one.
    peers.plan(|p| {
        p.uplinks = [(404, 0)].into();
        p.activations = [(403, 0)].into();
    });
    for count in [9, 10] {
        says(&mut rig, &x, &ul_sms(&CP_DATA), count).await;
        assert_eq!(peers.asked(2).await, ["POST sendsms", "PUT"], "{count}");
        rig.server.process_positioning_downlinks().await;
        let back = told(&mut rig, &x);
        assert_eq!(back.len(), 1, "{count}");
        let head = [0x7E, 0, message_type::DL_NAS_TRANSPORT, 0x02, 0, 5];
        assert_eq!(back[0][..6], head, "{count}");
        assert_eq!(back[0][6..11], CP_DATA, "{count}");
        assert_eq!(back[0][11..], [0x58, 90], "{count}");
        assert_eq!(smsf_of(&rig, x.id), None, "{count}");
    }
    gone(&mut rig, &x);
    peers.leave().await;
}

/// Two SMS that wait for each other, and the SMSF loses the context before each of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_sms_goes_to_the_smsf_that_the_ue_has_then_3865() {
    let mut rig = Rig::with_positioning().await;
    let peers = Peers::new(&mut rig).await;
    let x = with_smsf(&mut rig, 386_565, At::Connected, &peers);
    peers.plan(|p| p.uplinks = [(404, 300), (200, 0), (404, 0), (200, 0)].into());
    for count in [5, 6] {
        says(&mut rig, &x, &ul_sms(&CP_DATA), count).await;
    }
    let each = ["POST sendsms", "PUT", "POST sendsms"];
    assert_eq!(peers.asked(6).await, [each, each].concat());
    assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(SMSF));
    rig.server.process_positioning_downlinks().await;
    assert!(told(&mut rig, &x).is_empty(), "none comes back");
    gone(&mut rig, &x);
    peers.leave().await;
}

/// The UDM says that the subscription to SMS of X is `is_subscribed` now.
async fn subscription_is(rig: &mut Rig, x: &Subscriber, is_subscribed: bool) {
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.sdm_notify_token = Some("sdm-x".to_string());
    });
    notify_subscription(is_subscribed).await;
    rig.server.process_sms_updates().await;
}

async fn notify_subscription(is_subscribed: bool) {
    let uri = format!("/namf-callback/v1/{X}/sdmsubscription-notify/sdm-x");
    let change = json!({ "op": "REPLACE", "path": "/smsSubscribed", "newValue": is_subscribed });
    let notification = SbiRequest::post(uri).with_json_body(&json!({ "notifyItems": [{
        "resourceId": format!("/nudm-sdm/v2/{X}/sms-data"),
        "changes": [change],
    }]}));
    let answer = namf_request_handler(notification.expect("json")).await;
    assert_eq!(answer.status, 204, "{:?}", answer.http.content);
}

/// The SMS indication of the one CONFIGURATION UPDATE COMMAND sent (TS 24.501 §9.11.3.50A).
fn indication(rig: &mut Rig, x: &Subscriber, what: &str) -> u8 {
    let told = told(rig, x);
    assert_eq!(told.len(), 1, "{what}: {told:02x?}");
    let command = message_type::CONFIGURATION_UPDATE_COMMAND;
    assert_eq!(told[0][2], command, "{what}");
    *told[0].last().expect("octets")
}

const UPDATED: [u8; 3] = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE];

/// The subscription ends and begins again while the UE is registered: the SMSF loses the UE,
/// the UE is told both, and then it asks for SMS again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_the_subscription_reaches_the_ue_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    let x = registered(&mut rig, 386_590, At::Connected, &[], peers.port);
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
    assert!(is_allowed(&mut rig, &x, "subscribed"));
    says(&mut rig, &x, &COMPLETE, 6).await;
    rig.sent();
    peers.forget();

    subscription_is(&mut rig, &x, true).await;
    assert!(told(&mut rig, &x).is_empty(), "it has SMS");
    subscription_is(&mut rig, &x, false).await;
    assert_eq!(indication(&mut rig, &x, "withdrawn"), 0xF0);
    assert_eq!(peers.asked(1).await, ["DELETE"]);
    assert_eq!(smsf_of(&rig, x.id), None);
    says(&mut rig, &x, &UPDATED, 7).await;
    rig.sent();
    subscription_is(&mut rig, &x, false).await;
    assert!(told(&mut rig, &x).is_empty(), "it knows");

    subscription_is(&mut rig, &x, true).await;
    assert_eq!(indication(&mut rig, &x, "given"), 0xF1);
    assert_eq!(peers.asked(1).await, ["DELETE"], "the UE asks first");
    says(&mut rig, &x, &UPDATED, 8).await;
    rig.sent();
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 9).await;
    assert!(is_allowed(&mut rig, &x, "given"));
    assert_eq!(peers.asked(2).await, ["DELETE", "PUT"]);
    gone(&mut rig, &x);
    peers.forget();

    // One that does not ask for SMS sees nothing of it.
    let x = registered(&mut rig, 386_591, At::Connected, &[], peers.port);
    for is_subscribed in [true, false] {
        subscription_is(&mut rig, &x, is_subscribed).await;
        assert!(told(&mut rig, &x).is_empty(), "{is_subscribed}");
    }
    gone(&mut rig, &x);

    // One that is idle is told later, and not paged for it.
    let x = with_smsf(&mut rig, 386_592, At::Idle, &peers);
    subscription_is(&mut rig, &x, false).await;
    assert!(rig.sent().is_empty());
    assert_eq!(peers.asked(1).await, ["DELETE"]);
    let s = rig.server.ue_auth_state.get(x.id).expect("X");
    assert!(s.has_update_owed());
    gone(&mut rig, &x);
    peers.leave().await;
}

/// The UE comes from another AMF, which its SMSF still has for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smsf_gets_to_know_the_new_amf_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    let comes = |rig: &mut Rig, n, via| {
        let x = with_smsf(rig, n, At::Connected, &peers);
        rig.server
            .ue_auth_state
            .with_mut(x.id, |s| s.taken_over = true);
        rig.server.complete_takeover(x.id, via);
        x
    };
    use ue_context_takeover::TakeoverVia::{Registration, Service};

    let x = comes(&mut rig, 386_600, Service);
    let asked = peers.at_smsf(1).await;
    assert_eq!(asked.len(), 1);
    assert!(asked[0].what.starts_with("PUT "), "{}", asked[0].what);
    assert_eq!(asked[0].body["amfId"], amf_instance_id());
    assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(SMSF));
    gone(&mut rig, &x);
    peers.forget();

    // A UE that was handed over comes with the `smsfId` alone.
    let x = registered(&mut rig, 386_604, At::Connected, &[], peers.port);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.sms_mut().named = Some(SMSF.to_string());
        s.taken_over = true;
    });
    rig.server.complete_takeover(x.id, Service);
    assert_eq!(peers.asked(1).await, ["PUT"]);
    assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(SMSF));
    gone(&mut rig, &x);
    peers.forget();

    // The SMSF does not take it: the UE has no SMS, and is told.
    peers.plan(|p| p.activations = [(403, 0)].into());
    let x = comes(&mut rig, 386_601, Service);
    assert_eq!(peers.asked(1).await, ["PUT"]);
    assert_eq!(smsf_of(&rig, x.id), None);
    rig.sent();
    rig.server.process_sms_updates().await;
    assert_eq!(indication(&mut rig, &x, "refused"), 0xF0);
    gone(&mut rig, &x);
    peers.forget();
    peers.plan(|p| p.activations = [(204, 0)].into());

    // In a registration update the Accept waits for it. The next update finds it active.
    let x = comes(&mut rig, 386_602, Registration);
    rig.sent();
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
    assert!(is_allowed(&mut rig, &x, "moved"));
    assert_eq!(peers.asked(1).await, ["PUT"]);
    says(&mut rig, &x, &COMPLETE, 6).await;
    rig.sent();
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 7).await;
    assert_eq!(peers.asked(1).await, ["PUT"]);
    gone(&mut rig, &x);
    peers.forget();

    let x = comes(&mut rig, 386_603, Registration);
    rig.sent();
    updates(&mut rig, &x, MOBILITY_UPDATING, None, 5).await;
    assert_eq!(peers.asked(1).await, ["DELETE"], "asks no more");
    gone(&mut rig, &x);
    peers.leave().await;
}

/// The SMS requested bit is not cleartext: it comes with the whole request in the SECURITY
/// MODE COMPLETE (TS 24.501 §4.4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_request_in_the_security_mode_complete_counts_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    let x = registered(&mut rig, 386_610, At::Connected, &[], peers.port);
    let answers_of = vec![Method::Aka.starts(), Method::Aka.confirms(Some(X))];
    let _ausf = Ausf::of(&rig, answers_of).await;
    let mut request = as_suci(Y, gmm_build::registration_type::INITIAL);
    says(&mut rig, &x, &request, 5).await;
    says(&mut rig, &x, &authentication_response(), 6).await;
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.pei = Some("imeisv-0000000000386610".to_string());
    });
    let s = rig.server.ue_auth_state.get(x.id).expect("X");
    request.extend_from_slice(&[0x53, 0x01, 1]);
    let complete = security_mode_complete_with(&s.amf_ue, &request);
    uplink(&mut rig.server, x.id, x.ran, &complete).await;
    rig.server.settle_steps().await;
    assert_eq!(peers.asked(1).await, ["PUT"]);
    assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(SMSF));
    gone(&mut rig, &x);
    peers.leave().await;
}

/// The SMSF is away for a while: the UE hears nothing of it, and has SMS again with the next
/// message. Only a refusal takes SMS away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_smsf_that_is_away_costs_no_sms_later_3865() {
    let mut rig = Rig::with_positioning().await;
    let peers = Peers::new(&mut rig).await;
    // The SMSF lost the context, or the UE was handed over with the `smsfId` alone.
    for (n, handed_over) in [(386_620, false), (386_621, true)] {
        peers.plan(|p| {
            p.activations = [(503, 0), (503, 0), (201, 0)].into();
            p.uplinks = match handed_over {
                true => [(200, 0)].into(),
                false => [(404, 0), (200, 0)].into(),
            };
        });
        let x = if handed_over {
            let x = registered(&mut rig, n, At::Connected, &[], peers.port);
            let mut ue = AmfUe::default();
            let context = json!({ "supi": X, "smsfId": SMSF });
            crate::namf_server::apply_ue_context_json(&mut ue, &context);
            rig.server.ue_auth_state.with_mut(x.id, |s| {
                *s.sms_mut() = ue.sms.clone();
                s.taken_over = true;
            });
            let service = ue_context_takeover::TakeoverVia::Service;
            rig.server.complete_takeover(x.id, service);
            assert_eq!(peers.asked(1).await, ["PUT"]);
            rig.sent();
            x
        } else {
            with_smsf(&mut rig, n, At::Connected, &peers)
        };
        // One activation for each SMS, which comes back as long as the SMSF is away.
        let (mut count, mut asked) = (5, 1);
        for _ in usize::from(handed_over)..2 {
            says(&mut rig, &x, &ul_sms(&CP_DATA), count).await;
            asked += 1;
            assert_eq!(peers.asked(asked).await.len(), asked, "{handed_over}");
            rig.server.process_positioning_downlinks().await;
            rig.server.process_sms_updates().await;
            let back = told(&mut rig, &x);
            assert_eq!(back.len(), 1, "only the SMS: {back:02x?}");
            assert_eq!(back[0][2], message_type::DL_NAS_TRANSPORT);
            assert_eq!(back[0][11..], [0x58, 90]);
            count += 1;
        }
        says(&mut rig, &x, &ul_sms(&CP_DATA), count).await;
        let all = peers.asked(asked + 2).await;
        assert_eq!(all[asked..], ["PUT", "POST sendsms"], "{handed_over}");
        assert_eq!(all.iter().filter(|a| *a == "PUT").count(), 3);
        rig.server.process_positioning_downlinks().await;
        rig.server.process_sms_updates().await;
        assert!(told(&mut rig, &x).is_empty(), "{handed_over}");
        assert_eq!(smsf_of(&rig, x.id).as_deref(), Some(SMSF));

        // It counts as a UE that asked for SMS.
        if handed_over {
            subscription_is(&mut rig, &x, false).await;
            assert_eq!(indication(&mut rig, &x, "withdrawn"), 0xF0);
            let last = peers.asked(asked + 3).await.pop();
            assert_eq!(last.as_deref(), Some("DELETE"));
            says(&mut rig, &x, &UPDATED, count + 1).await;
            rig.sent();
            subscription_is(&mut rig, &x, true).await;
            assert_eq!(indication(&mut rig, &x, "given"), 0xF1);
        }
        gone(&mut rig, &x);
        peers.forget();
    }

    // The SMSF has lost the UE, and refuses it now.
    peers.plan(|p| {
        p.activations = [(403, 0)].into();
        p.uplinks = [(404, 0)].into();
    });
    let x = with_smsf(&mut rig, 386_622, At::Connected, &peers);
    says(&mut rig, &x, &ul_sms(&CP_DATA), 5).await;
    assert_eq!(peers.asked(2).await, ["POST sendsms", "PUT"]);
    rig.server.process_sms_updates().await;
    assert_eq!(indication(&mut rig, &x, "refused"), 0xF0);
    rig.server.process_sms_updates().await;
    assert!(told(&mut rig, &x).is_empty(), "once");
    gone(&mut rig, &x);
    peers.leave().await;
}

/// The subscription ends while the activation of a registration runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_that_ends_meanwhile_gives_no_sms_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    peers.plan(|p| p.activations = [(201, 1_000)].into());
    let x = registered(&mut rig, 386_630, At::Connected, &[], peers.port);
    rig.server.ue_auth_state.with_mut(x.id, |s| {
        s.amf_ue.sdm_notify_token = Some("sdm-x".to_string());
    });
    let ends = async {
        assert_eq!(peers.asked(1).await, ["PUT"]);
        notify_subscription(false).await;
    };
    let registers = updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5);
    tokio::join!(registers, ends);
    assert!(!is_allowed(&mut rig, &x, "withdrawn"));
    assert_eq!(peers.asked(2).await, ["PUT", "DELETE"]);
    assert_eq!(smsf_of(&rig, x.id), None);
    gone(&mut rig, &x);
    peers.leave().await;
}

/// An address at which nothing answers, as that of a pod that is gone: a listener with a full
/// backlog, for which the kernel drops each new SYN. It lasts as long as the sockets.
async fn silent_address() -> (u16, tokio::net::TcpListener, Vec<tokio::net::TcpStream>) {
    let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
    socket
        .bind("127.0.0.1:0".parse().expect("an address"))
        .expect("bound");
    let listener = socket.listen(1).expect("listens");
    let at = listener.local_addr().expect("an address");
    let mut held = Vec::new();
    while let Ok(stream) = tokio::time::timeout(
        Duration::from_millis(300),
        tokio::net::TcpStream::connect(at),
    )
    .await
    {
        held.push(stream.expect("connected"));
        assert!(held.len() < 50, "the backlog has no end");
    }
    (at.port(), listener, held)
}

/// The SMSF has a new address, and at the old one nothing answers. The first SMS gets there
/// within its time, and the next one goes there at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sms_find_the_new_address_of_the_smsf_4132() {
    let mut rig = Rig::with_positioning().await;
    let peers = Peers::new(&mut rig).await;
    let (old, _listener, _held) = silent_address().await;
    let (new, searches) = (peers.port, Arc::new(AtomicUsize::new(0)));
    let count = Arc::clone(&searches);
    global_context().set_rediscovery_hook(Arc::new(move |nf, _| {
        let count = Arc::clone(&count);
        Box::pin(async move {
            if nf == NfType::Smsf {
                count.fetch_add(1, Ordering::SeqCst);
                list_smsf(SMSF, new).await;
            }
            true
        })
    }));
    let port = |rig: &Rig, x: &Subscriber| {
        let s = rig.server.ue_auth_state.get(x.id).expect("X");
        s.amf_ue.sms.smsf.as_ref().expect("an SMSF").port()
    };
    let at_old = |rig: &mut Rig, n| {
        let x = with_smsf(rig, n, At::Connected, &peers);
        rig.server.ue_auth_state.with_mut(x.id, |s| {
            s.sms_mut().smsf = Some(Box::new(Smsf::of_test(SMSF, old)));
        });
        x
    };
    let quick = Duration::from_millis(1_000);

    // The new one has the context of the UE, or has to get it again.
    for (n, has_context) in [(386_640, true), (386_641, false)] {
        list_smsf(SMSF, old).await;
        let first: &[&str] = match has_context {
            true => &["POST sendsms"],
            false => &["POST sendsms", "PUT", "POST sendsms"],
        };
        if !has_context {
            peers.plan(|p| p.uplinks = [(404, 0), (200, 0)].into());
        }
        let x = at_old(&mut rig, n);
        says(&mut rig, &x, &ul_sms(&CP_DATA), 5).await;
        assert_eq!(peers.asked(first.len()).await, first);
        assert_eq!(port(&rig, &x), new);
        let began = Instant::now();
        says(&mut rig, &x, &ul_sms(&CP_DATA), 6).await;
        let all = peers.asked(first.len() + 1).await;
        assert!(began.elapsed() < quick, "{has_context}");
        assert_eq!(all.len(), first.len() + 1, "{all:?}");
        rig.server.process_positioning_downlinks().await;
        assert!(told(&mut rig, &x).is_empty(), "none comes back");
        gone(&mut rig, &x);
        peers.forget();
    }

    // Another UE of the old address profits from what the NRF has said.
    let x = at_old(&mut rig, 386_642);
    let (began, before) = (Instant::now(), searches.load(Ordering::SeqCst));
    says(&mut rig, &x, &ul_sms(&CP_DATA), 5).await;
    assert_eq!(peers.asked(1).await, ["POST sendsms"]);
    assert!(began.elapsed() < quick);
    assert_eq!(searches.load(Ordering::SeqCst), before);
    assert_eq!(port(&rig, &x), new);
    gone(&mut rig, &x);
    peers.forget();

    // A registration: the Accept with SMS comes in time.
    list_smsf(SMSF, old).await;
    let x = registered(&mut rig, 386_643, At::Connected, &[], peers.port);
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
    assert!(is_allowed(&mut rig, &x, "a new address"));
    assert_eq!(peers.asked(1).await, ["PUT"]);
    assert_eq!(port(&rig, &x), new);
    gone(&mut rig, &x);
    peers.forget();

    // The end of SMS gets there too.
    list_smsf(SMSF, old).await;
    let x = at_old(&mut rig, 386_644);
    updates(&mut rig, &x, MOBILITY_UPDATING, None, 5).await;
    assert_eq!(peers.asked(1).await, ["DELETE"]);
    gone(&mut rig, &x);

    global_context().set_rediscovery_hook(Arc::new(|_, _| Box::pin(async { true })));
    global_context().clear_endpoint_failure("127.0.0.1", old);
    peers.leave().await;
}

/// An SMS that the SMSF has got and not answered goes nowhere else: it could be sent twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sms_without_an_answer_is_not_sent_again_4132() {
    let mut rig = Rig::with_positioning().await;
    let peers = Peers::new(&mut rig).await;
    peers.list(OTHER_SMSF).await;
    peers.plan(|p| p.uplinks = [(200, 6_000), (200, 0)].into());
    let x = with_smsf(&mut rig, 386_650, At::Connected, &peers);
    says(&mut rig, &x, &ul_sms(&CP_DATA), 5).await;
    tokio::time::sleep(Duration::from_millis(5_500)).await;
    rig.server.process_positioning_downlinks().await;
    assert_eq!(told(&mut rig, &x).len(), 1, "it comes back");
    assert_eq!(peers.asked(1).await, ["POST sendsms"]);
    gone(&mut rig, &x);
    peers.leave().await;
}

fn transfer(class: &str, from: Option<&str>) -> SbiRequest {
    let uri = format!("/namf-comm/v1/ue-contexts/{X}/n1-n2-messages");
    let sms = bytes::Bytes::from_static(&CP_DATA);
    let mut request = SbiRequest::post(uri)
        .with_json_body(&json!({ "n1MessageContainer": {
            "n1MessageClass": class,
            "n1MessageContent": { "contentId": "sms" },
        }}))
        .expect("json")
        .with_part(SbiPart::with_content(
            "sms",
            "application/vnd.3gpp.sms",
            sms,
        ));
    request.oauth2_subject = from.map(str::to_string);
    request
}

fn cause(answer: &SbiResponse) -> String {
    let body = answer.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let cause = body["cause"].as_str().or(body["error"]["cause"].as_str());
    cause.unwrap_or_default().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sms_of_its_smsf_reaches_the_ue_3865() {
    let mut rig = Rig::with_positioning().await;
    let peers = Peers::new(&mut rig).await;
    let x = with_smsf(&mut rig, 386_570, At::Connected, &peers);

    let answer = namf_request_handler(transfer("SMS", Some(SMSF))).await;
    assert_eq!(answer.status, 200, "{:?}", answer.http.content);
    assert_eq!(cause(&answer), "N1_N2_TRANSFER_INITIATED");
    rig.server.process_positioning_downlinks().await;
    let head = [0x7E, 0, message_type::DL_NAS_TRANSPORT, 0x02, 0, 5];
    assert_eq!(told(&mut rig, &x), [[&head[..], &CP_DATA].concat()]);

    // Another SMSF, a UE without one, and a request without the SMS.
    let answer = namf_request_handler(transfer("SMS", Some(OTHER_SMSF))).await;
    assert_eq!(answer.status, 403);
    let mut no_part = transfer("SMS", Some(SMSF));
    no_part.http.parts.clear();
    assert_eq!(namf_request_handler(no_part).await.status, 400);
    // An SMSF has nothing else to send or to ask for.
    for class in ["LPP", "SM", "UPDP"] {
        let answer = namf_request_handler(transfer(class, Some(SMSF))).await;
        assert_eq!(answer.status, 403, "{class}");
    }
    let mut release = SbiRequest::post(format!("/namf-comm/v1/ue-contexts/{X}/release"));
    release.oauth2_subject = Some(SMSF.to_string());
    assert_eq!(namf_request_handler(release).await.status, 403);

    // A registration runs: the SMSF tries again later (TS 29.518 §5.2.2.3.1.2).
    updates(&mut rig, &x, MOBILITY_UPDATING, Some(1), 5).await;
    rig.sent();
    let answer = namf_request_handler(transfer("SMS", Some(SMSF))).await;
    assert_eq!(answer.status, 409);
    assert_eq!(cause(&answer), "TEMPORARY_REJECT_REGISTRATION_ONGOING");
    says(&mut rig, &x, &COMPLETE, 6).await;
    rig.server
        .ue_auth_state
        .with_mut(x.id, |s| s.sms_mut().smsf = None);
    let answer = namf_request_handler(transfer("SMS", Some(SMSF))).await;
    assert_eq!(answer.status, 403);
    rig.server.process_positioning_downlinks().await;
    let sms = |nas: &Vec<u8>| nas[2] == message_type::DL_NAS_TRANSPORT;
    assert!(!told(&mut rig, &x).iter().any(sms), "no other one is sent");
    gone(&mut rig, &x);
    peers.leave().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_ue_is_paged_for_an_sms_3865() {
    let mut rig = Rig::new().await;
    let peers = Peers::new(&mut rig).await;
    let x = with_smsf(&mut rig, 386_580, At::Idle, &peers);
    let answer = namf_request_handler(transfer("SMS", Some(SMSF))).await;
    assert_eq!(answer.status, 202, "{:?}", answer.http.content);
    assert_eq!(cause(&answer), "ATTEMPTING_TO_REACH_UE");
    let page = {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().expect("ctx");
        ctx.paging_remove(x.id).expect("a page")
    };
    assert_eq!(page.pending_n1_container_type, 0x02);
    assert_eq!(page.pending_n1.as_deref(), Some(&CP_DATA[..]));
    gone(&mut rig, &x);
    peers.leave().await;
}

/// The record in the UDSF and the UE context for another AMF name the SMSF.
#[test]
fn the_smsf_of_a_ue_is_kept_and_handed_on_3865() {
    let mut ue = AmfUe::default();
    ue.supi = Some(X.to_string());
    ue.sms.smsf = Some(Box::new(Smsf::of_test(SMSF, 7)));
    let context = crate::namf_server::build_ue_context_json(&ue, &[]);
    assert_eq!(context["smsfId"], SMSF);
    let mut at_new_amf = AmfUe::default();
    crate::namf_server::apply_ue_context_json(&mut at_new_amf, &context);
    assert_eq!(at_new_amf.sms.named.as_deref(), Some(SMSF));
    assert_eq!(at_new_amf.sms.smsf, None, "not active here yet");
    assert!(at_new_amf.sms.is_wanted);
}

/// What is logged of a message in transit is its length only.
#[test]
fn a_message_is_not_shown_3865() {
    let message = Message(CP_DATA.to_vec());
    let kind = crate::context::PositioningDlKind::SmsToUe {
        message: message.clone(),
    };
    for shown in [format!("{message:?}"), format!("{kind:?}")] {
        assert!(shown.contains("5 octets"), "{shown}");
        assert!(!shown.contains("202") && !shown.contains("254"), "{shown}");
    }
}
