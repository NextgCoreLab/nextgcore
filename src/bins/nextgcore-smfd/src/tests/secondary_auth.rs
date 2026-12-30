//! Secondary authentication (#2670) from the create to the UE's accept or reject, with a DN-AAA
//! server, an AMF and a UPF that stand in.

use super::session_modification::part;
use super::session_release::{amf, contexts_of, create, sent, until, Posts};
use super::subscription::{configured, outcome, udm_answering};
use super::*;
use crate::secondary_auth::{Later, TimesForTest};
use gsm_build::message_type as mt;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use std::time::Duration;

pub(super) const SECRET: &[u8] = b"xyzzy5461";
pub(super) const IDENTITY: &[u8] = b"nemo-2670@example.org";
const SUCCESS: [u8; 4] = [3, 7, 0, 4];
const FAILURE: [u8; 4] = [4, 7, 0, 4];
/// The server's request, and the response it wants.
const CHALLENGE: [u8; 6] = [1, 7, 0, 6, 4, 1];
pub(super) const RESPONSE: [u8; 6] = [2, 7, 0, 6, 4, 9];

/// The value of the first attribute `kind` of a RADIUS packet.
pub(super) fn attribute(packet: &[u8], kind: u8) -> Option<Vec<u8>> {
    let mut at = 20;
    while at < packet.len() {
        let size = usize::from(packet[at + 1]);
        if packet[at] == kind {
            return Some(packet[at + 2..at + size].to_vec());
        }
        at += size;
    }
    None
}

/// RFC 2865 §3, RFC 3579 §3.2.
fn signed(code: u8, request: &[u8], eap: &[u8], more: &[u8]) -> Vec<u8> {
    let attributes = [
        &[79, eap.len() as u8 + 2][..],
        eap,
        &[24, 7],
        b"state",
        more,
        &[80, 18],
        &[0; 16],
    ]
    .concat();
    let length = (attributes.len() as u16 + 20).to_be_bytes();
    let head = [&[code, request[1]][..], &length, &request[4..20]].concat();
    let mut packet = [head, attributes].concat();
    let mut mac = Hmac::<Md5>::new_from_slice(SECRET).unwrap();
    mac.update(&packet);
    let end = packet.len();
    packet[end - 16..].copy_from_slice(&mac.finalize().into_bytes());
    let authenticator = Md5::digest([&packet, SECRET].concat());
    packet[4..20].copy_from_slice(&authenticator);
    packet
}

pub(super) type Seen = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

/// A server that challenges each identity, accepts [`RESPONSE`] and rejects any other. The
/// requests that it got.
pub(super) async fn server() -> (SocketAddr, Seen) {
    server_authorizing(&[]).await
}

/// [`server`] with `attributes` in its Access-Accept.
pub(super) async fn server_authorizing(attributes: &[(u8, &[u8])]) -> (SocketAddr, Seen) {
    let one = |(kind, value): &(u8, &[u8])| [&[*kind, value.len() as u8 + 2], *value].concat();
    let more = attributes.iter().flat_map(one).collect();
    server_with(CHALLENGE.to_vec(), Duration::ZERO, more).await
}

/// One that answers an identity with `first`, a challenge or an EAP Success, after `delay`. Its
/// Access-Accept has `more`.
async fn server_with(first: Vec<u8>, delay: Duration, more: Vec<u8>) -> (SocketAddr, Seen) {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let seen = Seen::default();
    let sink = seen.clone();
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
            let request = buffer[..length].to_vec();
            let eap = attribute(&request, 79).unwrap();
            let answer = match eap[4] {
                1 if first == SUCCESS => signed(2, &request, &first, &more),
                1 => signed(11, &request, &first, &[]),
                _ if eap == RESPONSE => signed(2, &request, &SUCCESS, &more),
                _ => signed(3, &request, &FAILURE, &[]),
            };
            sink.lock().unwrap().push(request);
            let socket = socket.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                socket.send_to(&answer, from).await.unwrap();
            });
        }
    });
    (address, seen)
}

/// `smf.secondary_authentication` with one entry for the DNN "internet", until it drops.
pub(crate) struct Set(TimesForTest);

impl Set {
    pub(crate) fn new(when: &str, server: SocketAddr) -> Self {
        let (long, whole) = (Duration::from_secs(5), Duration::from_secs(20));
        Self::with(when, &[server], long, whole)
    }

    /// With a server at 127.0.0.1 that may end sessions.
    pub(crate) fn revoking() -> Self {
        Self::new("always+true", ([127, 0, 0, 1], 9).into())
    }

    fn with(when: &str, servers: &[SocketAddr], t3590: Duration, whole: Duration) -> Self {
        let file = format!("smf-2670-{}-{}", std::process::id(), servers[0].port());
        let file = std::env::temp_dir().join(file);
        std::fs::write(&file, SECRET).unwrap();
        let one = |s: &SocketAddr| {
            format!(
                "{{address: {}, port: {}, secret_file: '{}'}}",
                s.ip(),
                s.port(),
                file.display()
            )
        };
        let servers: Vec<String> = servers.iter().map(one).collect();
        // #3682: after a `+`, whether they may end a session.
        let (when, may) = when.split_once('+').unwrap_or((when, "false"));
        let yaml = format!(
            "[{{dnn: internet, when: {when}, timeout_ms: 500, attempts: 1, servers: [{}], \
             dynamic_authorization: {may}}}]",
            servers.join(", ")
        );
        let entries = crate::secondary_auth::parse(serde_yaml::from_str(&yaml).unwrap());
        std::fs::remove_file(file).unwrap();
        smf_self().write().unwrap().secondary_auth = entries.unwrap();
        Self(TimesForTest::new(t3590, whole))
    }
}

impl Drop for Set {
    fn drop(&mut self) {
        let _ = &self.0;
        if let Ok(mut ctx) = smf_self().write() {
            ctx.secondary_auth.clear();
        }
    }
}

/// A create of PSI 5, with [`IDENTITY`] in the SM PDU DN request container if `named`.
pub(super) fn asks(supi: &str, pti: u8, amf: u16, named: bool) -> SbiRequest {
    let mut request = create(supi, 5, pti, amf, "status", "INITIAL_REQUEST");
    if named {
        let ies = [&[0xFF, 0xFF, 0x91, 0x39, IDENTITY.len() as u8], IDENTITY].concat();
        let message = n1(5, pti, mt::PDU_SESSION_ESTABLISHMENT_REQUEST, &ies);
        for p in &mut request.http.parts {
            p.data = bytes::Bytes::from(message.clone());
        }
    }
    request
}

/// The reference in an answer without N1 and N2.
pub(super) fn early(answer: &SbiResponse) -> String {
    assert_eq!((answer.status, answer.http.parts.len()), (201, 0));
    created_sm_context_ref(answer).expect("a Location")
}

async fn update(reference: &str, body: serde_json::Value, n1: Option<Vec<u8>>) -> SbiResponse {
    let mut body = body;
    let mut request = SbiRequest::post("/modify");
    if let Some(n1) = n1 {
        body["n1SmMsg"] = serde_json::json!({ "contentId": "n1SmMsg" });
        request = request.with_part(SbiPart::with_content(
            "n1SmMsg",
            "application/vnd.3gpp.5gnas",
            bytes::Bytes::from(n1),
        ));
    }
    let request = request.with_body(body.to_string(), "application/json");
    handle_sm_context_update(reference, &request).await
}

fn complete(eap: &[u8]) -> Vec<u8> {
    let ie = [&(eap.len() as u16).to_be_bytes(), eap].concat();
    n1(5, 0, mt::PDU_SESSION_AUTHENTICATION_COMPLETE, &ie)
}

pub(super) async fn answers(reference: &str, eap: &[u8]) {
    let answer = update(reference, serde_json::json!({}), Some(complete(eap))).await;
    assert_eq!((answer.status, answer.http.parts.len()), (204, 0));
}

/// The 5GSM messages for the UE.
pub(super) fn to_ue(posts: &Posts) -> Vec<Vec<u8>> {
    let messages = sent(posts, "/n1-n2-messages");
    let n1 = |m: &serde_json::Value| serde_json::from_value(m["n1"].clone()).unwrap();
    messages.iter().map(n1).collect()
}

fn command(eap: &[u8]) -> Vec<u8> {
    let ie = [&(eap.len() as u16).to_be_bytes(), eap].concat();
    n1(5, 0, mt::PDU_SESSION_AUTHENTICATION_COMMAND, &ie)
}

pub(super) async fn until_sent(posts: &Posts, n: usize) -> Vec<Vec<u8>> {
    until("the messages for the UE", || to_ue(posts).len() >= n).await;
    let messages = to_ue(posts);
    assert_eq!(messages.len(), n, "{messages:02x?}");
    messages
}

/// The status notifications.
fn notified(posts: &Posts, path: &str) -> Vec<String> {
    let status = |b: &serde_json::Value| {
        b["statusInfo"]["resourceStatus"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    sent(posts, path).iter().map(status).collect()
}

fn count(result: &str) -> u64 {
    let mut out = String::new();
    crate::secondary_auth::render(&mut out);
    let name = format!("smf_secondary_authentication_total{{result=\"{result}\"}} ");
    let line = out.lines().find_map(|l| l.strip_prefix(&name));
    line.expect(result).parse().unwrap()
}

fn addresses() -> u32 {
    smf_self().read().unwrap().ipv4_pool.active_count()
}

fn waits(supi: &str) -> bool {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let ue = ctx.ue_find_by_supi(supi);
    ue.is_some_and(|ue| ctx.sess_find_by_psi(ue.id, 5).is_some()) && contexts_of(supi).is_empty()
}

macro_rules! rig {
    ($upf:ident) => {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        let _seeded = crate::context::SeededState::track();
        let $upf = pfcp_path::stand_in::associated_upf().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        std::env::remove_var("PCF_URI");
    };
}

/// The establishment waits for the server, and the UE gets the accept with the EAP Success and
/// the N2 setup in one transfer. The identity is in no log line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authenticated_ue_gets_its_session_2670() {
    rig!(upf);
    assert!(nextgcore_core::test_log::init());
    let watch = nextgcore_core::test_log::watch("nemo-2670");
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (address, seen) = server().await;
    let _set = Set::new("always", address);
    let supi = "imsi-001010000026701";
    let accepted = count("accepted");
    upf.clear_seen();

    let reference = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    let messages = until_sent(&posts, 1).await;
    assert_eq!(messages[0], command(&CHALLENGE));
    assert!(
        waits(supi) && upf.seen().is_empty(),
        "nothing is set up yet"
    );
    {
        let seen = seen.lock().unwrap();
        assert_eq!(attribute(&seen[0], 1).as_deref(), Some(IDENTITY));
        assert_eq!(attribute(&seen[0], 30).as_deref(), Some(&b"internet"[..]));
        let identity = [&[2, 0, 0, IDENTITY.len() as u8 + 5, 1], IDENTITY].concat();
        assert_eq!(attribute(&seen[0], 79), Some(identity));
    }
    // Not the response to that request, and then the right one twice.
    for eap in [&[2, 6, 0, 6, 4, 9][..], &CHALLENGE, &RESPONSE, &RESPONSE] {
        answers(&reference, eap).await;
    }
    let messages = until_sent(&posts, 2).await;
    let accept = &messages[1];
    assert_eq!(
        accept[..4],
        [0x2E, 5, 1, mt::PDU_SESSION_ESTABLISHMENT_ACCEPT]
    );
    let ie = [0x78, 0, 4, 3, 7, 0, 4];
    let at = accept
        .windows(7)
        .position(|w| w == ie)
        .expect("the EAP message");
    // After the S-NSSAI, before the ePCO and the DNN.
    assert_eq!(accept[at - 6..at], [0x22, 4, 1, 1, 2, 3]);
    let transfer = &sent(&posts, "/n1-n2-messages")[1];
    let n2 = &transfer["n2InfoContainer"]["smInfo"];
    assert_eq!(n2["n2InfoContent"]["ngapIeType"], "PDU_RES_SETUP_REQ");
    assert_eq!(
        n2["sNssai"],
        serde_json::json!({ "sst": 1, "sd": "010203" })
    );
    assert_eq!(contexts_of(supi).len(), 1);
    assert_eq!(contexts_of(supi)[0].0, reference);
    assert!(!upf.seen().is_empty());
    assert_eq!(seen.lock().unwrap().len(), 2);
    until("the count", || count("accepted") == accepted + 1).await;
    assert!(notified(&posts, "/status").is_empty());
    assert!(watch.records().is_empty(), "{:?}", watch.records());
    let _ = handle_sm_context_release(&reference, Some(&SbiRequest::post("/release"))).await;
    side_effects_settled().await;
    drop(srv);
}

/// Without the container the UE is asked for its identity (TS 33.501 §11.1.2); a server that
/// does not accept it ends the establishment, and nothing is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_ue_is_told_and_leaves_nothing_2670() {
    rig!(upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (address, seen) = server().await;
    let _set = Set::new("always", address);
    let supi = "imsi-001010000026702";
    let (rejected, before) = (count("rejected"), addresses());
    upf.clear_seen();

    let reference = early(&handle_sm_context_create(&asks(supi, 1, port, false)).await);
    let messages = until_sent(&posts, 1).await;
    assert_eq!(messages[0], command(&[1, 0, 0, 5, 1]));
    let identity = [&[2, 0, 0, IDENTITY.len() as u8 + 5, 1], IDENTITY].concat();
    answers(&reference, &identity).await;
    until_sent(&posts, 2).await;
    assert_eq!(
        attribute(&seen.lock().unwrap()[0], 1).as_deref(),
        Some(IDENTITY)
    );
    answers(&reference, &[2, 7, 0, 6, 4, 8]).await;
    until("RELEASED", || notified(&posts, "/status") == ["RELEASED"]).await;
    let reject = [&[29, 0x78, 0, 4][..], &FAILURE].concat();
    let reject = n1(5, 1, mt::PDU_SESSION_ESTABLISHMENT_REJECT, &reject);
    assert_eq!(until_sent(&posts, 3).await[2], reject);
    assert!(!waits(supi) && contexts_of(supi).is_empty() && upf.seen().is_empty());
    assert_eq!((count("rejected"), addresses()), (rejected + 1, before));
    let late = update(&reference, serde_json::json!({}), Some(complete(&RESPONSE))).await;
    assert_eq!(late.status, 404);
    drop(srv);
}

/// No server, no answer of the UE, and one that never ends: each refuses the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_answer_refuses_the_session_2670() {
    rig!(_upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (address, _seen) = server().await;
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_at = silent.local_addr().unwrap();
    let (short, long) = (Duration::from_millis(60), Duration::from_secs(20));
    let supi = "imsi-001010000026703";
    let limit = Duration::from_millis(700);
    for (result, servers, t3590, whole, commands) in [
        ("no_server", vec![silent_at], long, long, 0),
        ("no_ue_answer", vec![address], short, long, 5),
        ("too_long", vec![address], long, limit, 1),
        // They would take 1.5 s.
        ("too_long", vec![silent_at; 3], long, limit, 0),
    ] {
        posts.lock().unwrap().clear();
        let _set = Set::with("always", &servers, t3590, whole);
        let before = count(result);
        early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
        until(result, || !notified(&posts, "/status").is_empty()).await;
        let mut expected = vec![command(&CHALLENGE); commands];
        expected.push(n1(5, 1, mt::PDU_SESSION_ESTABLISHMENT_REJECT, &[29]));
        assert_eq!(to_ue(&posts), expected, "{result}");
        assert_eq!(count(result), before + 1, "{result}");
        assert!(!waits(supi), "{result}");
    }
    drop(srv);
}

/// The UE's repeated request gets the same SM context and starts nothing; another one takes its
/// place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_request_starts_no_second_exchange_2670() {
    rig!(_upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (address, seen) = server().await;
    let _set = Set::new("always", address);
    let supi = "imsi-001010000026704";
    let first = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    until_sent(&posts, 1).await;
    let again = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    assert_eq!(again, first);
    assert_eq!((seen.lock().unwrap().len(), to_ue(&posts).len()), (1, 1));

    let second = early(&handle_sm_context_create(&asks(supi, 2, port, true)).await);
    assert_ne!(second, first);
    assert!(!sm_context_exists(&first));
    until_sent(&posts, 2).await;
    answers(&second, &RESPONSE).await;
    let messages = until_sent(&posts, 3).await;
    assert_eq!(messages[2][2..4], [2, mt::PDU_SESSION_ESTABLISHMENT_ACCEPT]);
    assert_eq!(contexts_of(supi).len(), 1);
    // The AMF has the new session under the same URI.
    assert!(notified(&posts, "/status").is_empty());

    // The request beside the message counts too.
    let mut third = asks(supi, 3, port, true);
    let third_ref = early(&handle_sm_context_create(&third).await);
    let content = third.http.content.as_deref().unwrap();
    let mut body: serde_json::Value = serde_json::from_str(content).unwrap();
    body["requestType"] = serde_json::Value::Null;
    third.http.content = Some(body.to_string());
    assert_ne!(early(&handle_sm_context_create(&third).await), third_ref);
    side_effects_settled().await;
    drop(srv);
}

/// What the server says after the session is gone, or made anew, does nothing: here it accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_of_the_server_does_nothing_2670() {
    rig!(upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let delay = Duration::from_millis(250);
    let (address, seen) = server_with(SUCCESS.to_vec(), delay, Vec::new()).await;
    let _set = Set::new("always", address);
    let supi = "imsi-001010000026710";
    let before = addresses();
    let accepts = || {
        let of_ue = to_ue(&posts).into_iter();
        of_ue
            .filter(|n1| n1[3] == mt::PDU_SESSION_ESTABLISHMENT_ACCEPT)
            .count()
    };
    for what in ["the AMF releases it", "the UE releases it", "a new create"] {
        seen.lock().unwrap().clear();
        upf.clear_seen();
        let accepted = count("accepted");
        let first = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
        until("the request", || seen.lock().unwrap().len() == 1).await;
        let second = match what {
            "the AMF releases it" => {
                update(&first, serde_json::json!({ "release": true }), None).await;
                None
            }
            "the UE releases it" => {
                let message = n1(5, 9, mt::PDU_SESSION_RELEASE_REQUEST, &[]);
                update(&first, serde_json::json!({}), Some(message)).await;
                None
            }
            _ => Some(early(
                &handle_sm_context_create(&asks(supi, 2, port, true)).await,
            )),
        };
        until(what, || !sm_context_exists(&first)).await;
        tokio::time::sleep(delay * 2).await;
        until(what, || accepts() == usize::from(second.is_some())).await;
        let held: Vec<String> = contexts_of(supi).into_iter().map(|(r, _)| r).collect();
        assert_eq!(
            held,
            second.clone().into_iter().collect::<Vec<_>>(),
            "{what}"
        );
        assert_eq!(upf.seen().is_empty(), second.is_none(), "{what}");
        assert_eq!(
            count("accepted") - accepted,
            u64::from(second.is_some()),
            "{what}"
        );
        assert_eq!(addresses(), before + u32::from(second.is_some()), "{what}");
    }
    drop(srv);
}

/// The AMF's release, the UE's release request and its 5GSM STATUS end the exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_ends_the_exchange_2670() {
    rig!(upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (address, _seen) = server().await;
    let _set = Set::new("always", address);
    let supi = "imsi-001010000026705";
    upf.clear_seen();
    let release = || n1(5, 9, mt::PDU_SESSION_RELEASE_REQUEST, &[]);
    let command = n1(5, 9, mt::PDU_SESSION_RELEASE_COMMAND, &[36]);
    let nothing = || serde_json::json!({});
    // What is asked, the answer, how many messages go to the UE and to the AMF later.
    for (what, status, n1_back, more, notices) in [
        ("release", 204, None, 0, 0),
        ("modify with release", 204, None, 0, 0),
        ("the UE's release", 200, Some(command), 0, 1),
        ("a 5GSM STATUS", 204, None, 1, 1),
    ] {
        posts.lock().unwrap().clear();
        let reference = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
        until_sent(&posts, 1).await;
        let answer = match what {
            "release" => {
                handle_sm_context_release(&reference, Some(&SbiRequest::post("/release"))).await
            }
            "modify with release" => {
                update(&reference, serde_json::json!({ "release": true }), None).await
            }
            "the UE's release" => update(&reference, nothing(), Some(release())).await,
            _ => update(&reference, nothing(), Some(n1(5, 0, mt::GSM_STATUS, &[43]))).await,
        };
        assert_eq!(answer.status, status, "{what}");
        assert_eq!(part(&answer, "n1SmMsg"), n1_back, "{what}");
        until(what, || {
            !waits(supi) && notified(&posts, "/status").len() == notices
        })
        .await;
        assert_eq!(to_ue(&posts).len(), 1 + more, "{what}");
    }
    assert!(upf.seen().is_empty());
    drop(srv);
}

/// Other requests of the AMF while the session waits, and an AMF that is replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_amf_of_a_waiting_session_2670() {
    rig!(_upf);
    let (old_srv, old_port, old) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (new_srv, new_port, new) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (address, _seen) = server().await;
    let _set = Set::new("always", address);
    let supi = "imsi-001010000026706";
    let answer = handle_sm_context_create(&asks(supi, 1, old_port, false)).await;
    bind_created_sm_context(&answer, Some("amf-old".to_string()));
    let reference = early(&answer);
    assert_eq!(sm_context_owner(&reference).as_deref(), Some("amf-old"));
    until_sent(&old, 1).await;

    let idle = update(
        &reference,
        serde_json::json!({ "upCnxState": "ACTIVATING" }),
        None,
    )
    .await;
    let body: serde_json::Value =
        serde_json::from_str(idle.http.content.as_deref().unwrap()).unwrap();
    assert_eq!(
        (idle.status, &body["upCnxState"]),
        (200, &"DEACTIVATED".into())
    );
    let n2 = serde_json::json!({ "n2SmInfoType": "HANDOVER_REQUIRED" });
    assert_eq!(update(&reference, n2, None).await.status, 403);
    let cause = |answer: &SbiResponse| part(answer, "n1SmMsg").map(|n1| n1[4]);
    for (message, expected) in [
        (
            n1(
                5,
                3,
                mt::PDU_SESSION_AUTHENTICATION_COMPLETE,
                &[0, 4, 2, 0, 0, 4],
            ),
            Some(47),
        ),
        (
            n1(5, 0, mt::PDU_SESSION_AUTHENTICATION_COMPLETE, &[0, 9, 2]),
            Some(96),
        ),
        (n1(5, 0, mt::PDU_SESSION_RELEASE_REQUEST, &[]), Some(81)),
        (
            n1(5, 3, mt::PDU_SESSION_MODIFICATION_REQUEST, &[]),
            Some(98),
        ),
        (
            n1(
                5,
                0xFF,
                mt::PDU_SESSION_AUTHENTICATION_COMPLETE,
                &[0, 4, 2, 0, 0, 4],
            ),
            None,
        ),
    ] {
        let answer = update(&reference, serde_json::json!({}), Some(message)).await;
        assert_eq!(cause(&answer), expected);
    }

    let moved = serde_json::json!({
        "servingNfId": "amf-new",
        "smContextStatusUri": format!("http://127.0.0.1:{new_port}/new"),
    });
    assert_eq!(update(&reference, moved, None).await.status, 204);
    assert_eq!(sm_context_owner(&reference).as_deref(), Some("amf-new"));
    let identity = [&[2, 0, 0, IDENTITY.len() as u8 + 5, 1], IDENTITY].concat();
    answers(&reference, &identity).await;
    until_sent(&new, 1).await;
    answers(&reference, &RESPONSE).await;
    until_sent(&new, 2).await;
    assert_eq!(to_ue(&old).len(), 1);
    let (_, binding) = contexts_of(supi).remove(0);
    assert_eq!(binding.serving_amf.as_deref(), Some("amf-new"));
    assert!(binding.sm_context_status_uri.unwrap().ends_with("/new"));
    drop((old_srv, new_srv));
}

/// An accept that the AMF does not take, and a create that nobody waits for, leave nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_no_one_has_is_released_2670() {
    rig!(_upf);
    let (srv, port, posts) = amf((504, "UE_NOT_REACHABLE")).await;
    let (address, seen) = server().await;
    let _set = Set::new("always", address);
    let supi = "imsi-001010000026707";
    let before = addresses();
    let reference = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    until_sent(&posts, 1).await;
    answers(&reference, &RESPONSE).await;
    until_sent(&posts, 2).await;
    until("the release", || !sm_context_exists(&reference)).await;
    until("RELEASED", || notified(&posts, "/status") == ["RELEASED"]).await;
    side_effects_settled().await;
    assert_eq!(addresses(), before);

    let requests = seen.lock().unwrap().len();
    let (sender, gone) = tokio::sync::oneshot::channel();
    drop(gone);
    let mut later = Later::new(sender);
    let request = asks(supi, 2, port, true);
    let body = serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    let answer = establish_sm_context(&request, body, &mut later).await;
    assert_eq!(outcome(&answer).2, Some(29));
    assert!(later.finish(answer).await.is_none());
    assert!(!waits(supi));
    assert_eq!(
        seen.lock().unwrap().len(),
        requests,
        "the server is not asked"
    );
    assert_eq!(to_ue(&posts).len(), 2);
    drop(srv);
}

/// Which sessions are authenticated: by the setting and `secondaryAuth`, not an emergency one,
/// and none with an identity that cannot be used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subscription_and_the_setting_decide_2670() {
    rig!(_upf);
    let (udm_srv, _, subscription, _calls) = udm_answering().await;
    let (srv, port, _posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (address, _seen) = server().await;
    let supi = "imsi-001010000026708";
    let subscribed = |needed: serde_json::Value| {
        let config = serde_json::json!({ "secondaryAuth": needed });
        *subscription.lock().unwrap() = configured("internet", config);
    };
    let outright = |answer: &SbiResponse| (outcome(answer), part(answer, "n1SmMsg").is_some());
    let refused = ((403, "SUBSCRIPTION_DENIED".to_string(), Some(29)), true);
    let served = ((201, String::new(), None), true);

    let not_possible = count("not_possible");
    subscribed(true.into());
    let answer = handle_sm_context_create(&asks(supi, 1, port, true)).await;
    assert_eq!(outright(&answer), refused, "no server is set");
    assert_eq!(count("not_possible"), not_possible + 1);
    for needed in [false.into(), serde_json::Value::Null] {
        subscribed(needed);
        let answer = handle_sm_context_create(&asks(supi, 1, port, true)).await;
        assert_eq!(outright(&answer), served);
    }
    {
        let _set = Set::new("subscribed", address);
        let answer = handle_sm_context_create(&asks(supi, 1, port, true)).await;
        assert_eq!(outright(&answer), served, "not subscribed");
        subscribed(true.into());
        early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    }
    let _set = Set::new("always", address);
    subscribed(false.into());
    early(&handle_sm_context_create(&asks(supi, 2, port, true)).await);
    let mut unnamed = asks(supi, 3, port, true);
    for p in &mut unnamed.http.parts {
        let ies = [0xFF, 0xFF, 0x91, 0x39, 2, b'a', b'@'];
        p.data = n1(5, 3, mt::PDU_SESSION_ESTABLISHMENT_REQUEST, &ies).into();
    }
    assert_eq!(outright(&handle_sm_context_create(&unnamed).await), refused);
    let emergency = create(supi, 6, 1, port, "sos", "INITIAL_EMERGENCY_REQUEST");
    assert_eq!(
        outright(&handle_sm_context_create(&emergency).await),
        served
    );
    side_effects_settled().await;
    udm::set_for_test(false);
    drop((srv, udm_srv));
}

/// #3947: the subscriber record decides, by what the UDR makes of it. With a value that is
/// neither true nor false there is no session, not one without the authentication.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subscriber_record_asks_for_it_3947() {
    use nextgcore_dbi::mongodb::bson::{doc, Bson};
    rig!(_upf);
    let (udm_srv, _, subscription, _calls) = udm_answering().await;
    let (srv, port, _posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (address, seen) = server().await;
    let _set = Set::new("subscribed", address);
    let supi = "imsi-001010000039470";
    let denied = (403, "DNN_DENIED".to_string(), Some(27));
    for (value, expected) in [
        (None, Some((201, String::new(), None))),
        (Some(Bson::Boolean(false)), Some((201, String::new(), None))),
        (Some("true".into()), Some(denied.clone())),
        (Some(1.into()), Some(denied)),
        (Some(Bson::Boolean(true)), None),
    ] {
        let mut session = doc! { "type": 1 };
        session.extend(value.clone().map(|v| ("secondary_auth".to_string(), v)));
        let data = super::ethernet_sessions::served_by_the_udr(supi, session);
        *subscription.lock().unwrap() = (200, data.to_string());
        let answer = handle_sm_context_create(&asks(supi, 1, port, true)).await;
        match expected {
            Some(expected) => assert_eq!(outcome(&answer), expected, "{value:?}"),
            None => assert!(!early(&answer).is_empty()),
        }
    }
    until("asks the server", || !seen.lock().unwrap().is_empty()).await;
    side_effects_settled().await;
    udm::set_for_test(false);
    drop((srv, udm_srv));
}

/// There is no PDN connection where a PDU session needs the authentication.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pdn_connection_does_not_go_around_it_2670() {
    rig!(_upf);
    let (udm_srv, _, subscription, _calls) = udm_answering().await;
    let refuses = |apn| crate::secondary_auth::refuses_pdn_connection("001010000026709", apn);
    let subscribed = |needed: bool| {
        let config = serde_json::json!({ "secondaryAuth": needed });
        *subscription.lock().unwrap() = configured("internet", config);
    };
    subscribed(false);
    assert!(!refuses("internet").await);
    subscribed(true);
    assert!(refuses("internet").await, "no server is set");
    assert!(!refuses("ims").await, "not subscribed");
    let unreadable = || *subscription.lock().unwrap() = (500, String::new());
    unreadable();
    assert!(!refuses("internet").await, "as without the feature");
    assert!(!refuses("in&ternet").await);
    {
        // 5GS: a session does not go on without the subscription, with an entry and without.
        let answer = handle_sm_context_create(&asks("imsi-001010000026709", 1, 9, true)).await;
        assert_eq!(
            outcome(&answer),
            (500, "SYSTEM_FAILURE".to_string(), Some(38))
        );
        let _set = Set::new("always", "127.0.0.1:9".parse().unwrap());
        let answer = handle_sm_context_create(&asks("imsi-001010000026709", 1, 9, true)).await;
        assert_eq!(
            outcome(&answer),
            (500, "SYSTEM_FAILURE".to_string(), Some(38))
        );
    }
    let nobody = "127.0.0.1:9".parse().unwrap();
    {
        let _set = Set::new("subscribed", nobody);
        assert!(refuses("internet").await, "not known");
        assert!(!refuses("ims").await);
        subscribed(false);
        assert!(!refuses("internet").await);
        subscribed(true);
        assert!(refuses("Internet").await);
    }
    udm::set_for_test(false);
    assert!(!refuses("internet").await);
    let _set = Set::new("always", nobody);
    assert!(refuses("internet").await && !refuses("ims").await);
    drop(udm_srv);
}

/// The subscription asks for it on every DNN. A PDN connection for emergency services is let
/// through all the same, and does not wait for the UDM.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_pdn_connection_is_never_refused_2670() {
    rig!(_upf);
    let (udm_srv, _, subscription, calls) = udm_answering().await;
    let refuses = |apn| crate::secondary_auth::refuses_pdn_connection("001010000026710", apn);
    let config = serde_json::json!({ "secondaryAuth": true });
    *subscription.lock().unwrap() = configured("*", config);
    let set = |list: &[&str]| {
        let list = list.iter().map(ToString::to_string).collect();
        smf_self().write().unwrap().emergency_dnns = list;
    };
    for apn in ["sos", "SOS", "sos.mnc001.mcc001.gprs"] {
        assert!(!refuses(apn).await, "{apn}");
    }
    set(&["internet"]);
    let nobody = Set::new("always", "127.0.0.1:9".parse().unwrap());
    assert!(
        !refuses("internet").await,
        "a configured name, with an entry"
    );
    drop(nobody);
    assert_eq!(calls.lock().unwrap().len(), 0, "the UDM is not asked");

    assert!(refuses("sos").await, "not in the list now");
    set(&["sos"]);
    assert!(refuses("internet").await);
    assert!(!calls.lock().unwrap().is_empty());
    udm::set_for_test(false);
    drop(udm_srv);
}

#[test]
fn the_emergency_dnns_are_read_with_the_configuration_2670() {
    let load = |setting: &str| {
        let path = std::env::temp_dir().join(format!("smf-sos-2670-{}.yaml", std::process::id()));
        let yaml = format!("smf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n{setting}");
        std::fs::write(&path, yaml).unwrap();
        let config = load_config(path.to_str().unwrap());
        std::fs::remove_file(path).unwrap();
        config.map(|c| c.emergency_dnns)
    };
    assert_eq!(load("").unwrap(), ["sos"]);
    assert_eq!(SmfConfig::default().emergency_dnns, ["sos"]);
    assert_eq!(load("  emergency_dnns: [help]\n").unwrap(), ["help"]);
    let error = load("  emergency_dnns: ['']\n").unwrap_err().to_string();
    assert!(
        error.contains("smf.emergency_dnns has an empty DNN"),
        "{error}"
    );
}
