//! A DN-AAA server ends sessions that are up (#3682, TS 29.561 §11.2.3, RFC 5176).

use super::secondary_auth::{
    answers, asks, attribute, early, server, to_ue, until_sent, Set, IDENTITY, RESPONSE, SECRET,
};
use super::session_release::{amf, contexts_of, until, Posts};
use super::*;
use crate::dn_aaa::{Answered, Outcome, WINDOW};
use gsm_build::message_type as mt;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use std::net::{IpAddr, Ipv4Addr};

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Any time will do where the test gives the time here too.
const NOW: u64 = 1_900_000_000;

/// A request with the identifier `n`, sent at `time`.
pub(crate) fn request(code: u8, n: u8, time: Option<u64>, attributes: &[(u8, &[u8])]) -> Vec<u8> {
    signed(code, n, time, attributes, SECRET)
}

fn signed(
    code: u8,
    n: u8,
    time: Option<u64>,
    attributes: &[(u8, &[u8])],
    secret: &[u8],
) -> Vec<u8> {
    let mut packet = vec![code, n, 0, 0];
    packet.extend([0; 16]);
    packet.extend([80, 18]);
    packet.extend([0; 16]);
    if let Some(time) = time {
        packet.extend([55, 6]);
        packet.extend((time as u32).to_be_bytes());
    }
    for (kind, value) in attributes {
        packet.extend([*kind, value.len() as u8 + 2]);
        packet.extend(*value);
    }
    let length = (packet.len() as u16).to_be_bytes();
    packet[2..4].copy_from_slice(&length);
    let mut mac = Hmac::<Md5>::new_from_slice(secret).unwrap();
    mac.update(&packet);
    packet[22..38].copy_from_slice(&mac.finalize().into_bytes());
    let proof = Md5::digest([&packet, secret].concat());
    packet[4..20].copy_from_slice(&proof);
    packet
}

/// An authenticated session of an AMF, and its Acct-Session-Id.
async fn session(supi: &str, port: u16, posts: &Posts) -> (String, Vec<u8>) {
    let (address, seen) = server().await;
    let _set = Set::new("always+true", address);
    posts.lock().unwrap().clear();
    let reference = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    until_sent(posts, 1).await;
    answers(&reference, &RESPONSE).await;
    let accept = &until_sent(posts, 2).await[1];
    let kind = mt::PDU_SESSION_ESTABLISHMENT_ACCEPT;
    assert_eq!(accept[3], kind, "{accept:02x?}");
    // Until the AMF's answer is there, a server ends it as one that is on its way.
    until("it is up", || !crate::secondary_auth::waits(&reference)).await;
    posts.lock().unwrap().clear();
    let id = {
        let seen = seen.lock().unwrap();
        let ids: Vec<_> = seen.iter().map(|r| attribute(r, 44).unwrap()).collect();
        assert_eq!(ids[0], ids[1], "one for all requests of a session");
        ids[0].clone()
    };
    (reference, id)
}

macro_rules! rig {
    () => {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        let _seeded = crate::context::SeededState::track();
        let _upf = pfcp_path::stand_in::associated_upf().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        std::env::remove_var("PCF_URI");
    };
}

fn release_command() -> Vec<u8> {
    n1(5, 0, mt::PDU_SESSION_RELEASE_COMMAND, &[29])
}

/// The server ends the session with a request to the socket: it gets the ACK, and the UE the
/// release with the cause #29. The same packet again has the same answer and does nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_ends_its_session_3682() {
    rig!();
    assert!(nextgcore_core::test_log::init());
    let watch = nextgcore_core::test_log::watch("nemo-2670");
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000036821";
    let (reference, id) = session(supi, port, &posts).await;
    let _set = Set::revoking();

    // For both kinds of addresses, if the machine has them: the server is known by its IPv4 one.
    let socket = match crate::dn_aaa::bind("[::]:0".parse().unwrap()).await {
        Ok(socket) => socket,
        Err(_) => crate::dn_aaa::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap(),
    };
    let to = SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port()));
    let serving = tokio::spawn(crate::dn_aaa::serve(socket));
    let own = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ask = |packet: Vec<u8>| {
        let own = &own;
        async move {
            own.send_to(&packet, to).await.unwrap();
            let mut buffer = [0; 4096];
            let wait = std::time::Duration::from_secs(10);
            let got = tokio::time::timeout(wait, own.recv_from(&mut buffer)).await;
            let (length, from) = got.expect("an answer").unwrap();
            assert_eq!(from, to);
            buffer[..length].to_vec()
        }
    };
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let packet = request(40, 7, Some(now), &[(44, &id), (33, b"proxy")]);
    let ack = ask(packet.clone()).await;
    assert_eq!(ack[..2], [41, 7]);
    assert_eq!(attribute(&ack, 33).as_deref(), Some(&b"proxy"[..]));
    assert_eq!(until_sent(&posts, 1).await, [release_command()]);
    assert_eq!(ask(packet.clone()).await, ack);
    // While the release runs, there is nothing more to do.
    assert_eq!(ask(request(40, 8, Some(now), &[(44, &id)])).await[0], 41);
    abandon_gsm_procedure_for_test(&reference).await;
    until("the end", || contexts_of(supi).is_empty()).await;
    assert_eq!(to_ue(&posts).len(), 1);
    let nak = ask(request(40, 9, Some(now), &[(44, &id)])).await;
    assert_eq!(nak[0], 42);
    assert_eq!(attribute(&nak, 101), Some(vec![0, 0, 1, 247]));
    // The first packet, late once more: the answer of then.
    assert_eq!(ask(packet).await, ack);
    let out = render_metrics();
    assert!(out.contains("smf_dn_aaa_requests_total{result=\"ack\"} "));
    assert!(!out.contains("smf_dn_aaa_requests_total{result=\"repeated\"} 0"));
    assert!(watch.records().is_empty(), "{:?}", watch.records());
    serving.abort();
    side_effects_settled().await;
    drop(srv);
}

/// What a request can have, and what it has to have. Each refused one leaves the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_request_that_fits_ends_a_session_3682() {
    rig!();
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000036822";
    let (reference, id) = session(supi, port, &posts).await;
    let _set = Set::revoking();
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        let binding = bindings.get_mut(&reference).unwrap();
        binding.gpsi = Some("msisdn-4915100".to_string());
        binding.ue_ip = [10, 45, 0, 9];
        binding.ue_ipv6 = Some("2001:db8:1:2::1".parse().unwrap());
        // The same UE has others, by the same server.
        let binding = binding.clone();
        for n in 0..16 {
            let mut other = binding.clone();
            other.dn_aaa.as_mut().unwrap().id = crate::dn_aaa::SessionId::new();
            bindings.insert(format!("other-{n}"), other);
        }
    }
    let prefix = |last| {
        let mut value = vec![0, 64, 0x20, 1, 0xd, 0xb8, 0, 1, 0, last];
        value.extend([0; 8]);
        value
    };
    let (right, wrong) = (prefix(2), prefix(3));
    let mut longer = right.clone();
    longer[1] = 60;
    let id = (44, id.as_slice());
    let mut answered = Answered::default();
    let vendor: (u8, &[u8]) = (26, &[0, 0, 0x28, 0xAF, 19, 3, 1]);
    for (n, (code, cause, attributes)) in (0..).zip([
        (43, 402, vec![id]),
        (40, 402, vec![(1, IDENTITY)]),
        (40, 404, vec![id, id]),
        (40, 401, vec![id, vendor]),
        (40, 401, vec![id, (6, &[0, 0, 0, 8][..])]),
        (40, 503, vec![(44, &b"7F00000100000000"[..])]),
        (40, 503, vec![id, (1, b"someone")]),
        (40, 503, vec![id, (30, b"ims")]),
        (40, 503, vec![id, (31, b"4915101")]),
        (40, 503, vec![id, (8, &[10, 45, 0, 8])]),
        (40, 503, vec![id, (97, &wrong)]),
        (40, 503, vec![id, (97, &longer)]),
        (40, 403, vec![id, (32, b"another")]),
        (40, 403, vec![id, (4, &[127, 0, 0, 2])]),
    ]) {
        let packet = request(code, n, Some(NOW), &attributes);
        let (outcome, answer) = answered.take(&packet, HERE, NOW).await;
        assert_eq!(outcome, Outcome::Nak, "{n}");
        let answer = answer.unwrap();
        assert_eq!(answer[0], code + 2, "{n}");
        let sent = attribute(&answer, 101).unwrap();
        assert_eq!(sent, u32::to_be_bytes(cause), "{n}");
    }
    let is_there = || {
        let binding = lookup_policy_binding(&reference).unwrap();
        binding.release_command.is_none()
    };
    assert!(is_there());

    let lower = String::from_utf8(id.1.to_vec()).unwrap().to_lowercase();
    let all: [(u8, &[u8]); 10] = [
        (44, lower.as_bytes()),
        (1, IDENTITY),
        (4, &[127, 0, 0, 1]),
        (8, &[10, 45, 0, 9]),
        (25, b"class"),
        (30, b"Internet"),
        (31, b"4915100"),
        (32, b"nextgcore-smfd"),
        (49, &[0, 0, 0, 6]),
        (97, &right),
    ];
    let good = request(40, 99, Some(NOW), &all);
    let other = signed(40, 99, Some(NOW), &all, b"another");
    let timeless = request(40, 99, None, &all);
    let elsewhere = IpAddr::from([127, 0, 0, 2]);
    for (outcome, packet, source, now) in [
        (Outcome::UnknownSource, &good, elsewhere, NOW),
        (Outcome::NotProven, &other, HERE, NOW),
        (Outcome::Stale, &timeless, HERE, NOW),
        (Outcome::Stale, &good, HERE, NOW + WINDOW + 1),
        (Outcome::Stale, &good, HERE, NOW - WINDOW - 1),
    ] {
        assert_eq!(answered.take(packet, source, now).await, (outcome, None));
    }
    assert!(is_there());
    let path = std::env::temp_dir().join(format!("smf-3682-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let handle = smf_self();
    let set = handle.write().unwrap().set_state_file(path.clone());
    set.unwrap();
    let (outcome, _) = answered.take(&good, HERE, NOW + WINDOW).await;
    let on_disk = std::fs::read(&path);
    handle.write().unwrap().clear_state_file_for_test();
    let _ = std::fs::remove_file(&path);
    assert_eq!(outcome, Outcome::Ack);
    assert!(!is_there());
    let on_disk: serde_json::Value = serde_json::from_slice(&on_disk.unwrap()).unwrap();
    let on_disk = &on_disk["policyBindings"];
    assert!(on_disk[&reference]["release_command"].is_array());
    {
        let ctx = handle.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        for n in 0..16 {
            let other = bindings.remove(&format!("other-{n}")).unwrap();
            assert!(other.release_command.is_none(), "{n}");
        }
    }
    abandon_gsm_procedure_for_test(&reference).await;
    until("the end", || contexts_of(supi).is_empty()).await;
    side_effects_settled().await;
    drop(srv);
}

/// A server reaches the sessions that it has authenticated, and no other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_does_not_reach_the_sessions_of_another_3682() {
    rig!();
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000036823";
    let (reference, id) = session(supi, port, &posts).await;
    let _set = Set::revoking();
    let file = std::env::temp_dir().join(format!("smf-3682-{}", std::process::id()));
    let set = |entries: &[(&str, &str, bool)]| {
        let mut all = Vec::new();
        for (n, (dnn, address, may)) in entries.iter().enumerate() {
            let file = file.with_extension(n.to_string());
            let secret = if n == 0 { SECRET } else { b"another" };
            std::fs::write(&file, secret).unwrap();
            all.push(format!(
                "{{dnn: {dnn}, when: always, dynamic_authorization: {may}, \
                 servers: [{{address: {address}, secret_file: '{}'}}]}}",
                file.display()
            ));
        }
        let yaml = format!("[{}]", all.join(", "));
        let entries = crate::secondary_auth::parse(serde_yaml::from_str(&yaml).unwrap());
        smf_self().write().unwrap().secondary_auth = entries.unwrap();
        for n in 0..all.len() {
            std::fs::remove_file(file.with_extension(n.to_string())).unwrap();
        }
    };
    let attributes = [(44, id.as_slice())];
    let own = request(40, 1, Some(NOW), &attributes);
    let of_other = signed(40, 1, Some(NOW), &attributes, b"another");
    let elsewhere = IpAddr::from([127, 0, 0, 2]);
    let here = "127.0.0.1";
    let not_found = Some(vec![0, 0, 1, 247]);

    // Another data network, whose server has the same address and another secret.
    set(&[("internet", here, true), ("ims", here, true)]);
    let (_, answer) = Answered::default().take(&of_other, HERE, NOW).await;
    assert_eq!(attribute(&answer.unwrap(), 101), not_found);
    // Another server of the same data network.
    set(&[("internet", "127.0.0.2", true)]);
    let (_, answer) = Answered::default().take(&own, elsewhere, NOW).await;
    assert_eq!(attribute(&answer.unwrap(), 101), not_found);
    // The servers of the session may not do it, those of another data network may.
    set(&[("internet", here, false)]);
    let (outcome, _) = Answered::default().take(&own, HERE, NOW).await;
    assert_eq!(outcome, Outcome::UnknownSource);
    set(&[("ims", here, true), ("internet", here, false)]);
    let (_, answer) = Answered::default().take(&own, HERE, NOW).await;
    assert_eq!(attribute(&answer.unwrap(), 101), not_found);
    let binding = lookup_policy_binding(&reference).unwrap();
    assert!(binding.release_command.is_none());

    // One that was not authenticated has nobody.
    set(&[("internet", here, true), ("ims", here, true)]);
    let change = |b: &mut context::PolicyBinding| b.dn_aaa.take();
    let by = {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        change(bindings.get_mut(&reference).unwrap())
    };
    let (_, answer) = Answered::default().take(&own, HERE, NOW).await;
    assert_eq!(attribute(&answer.unwrap(), 101), not_found);
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.get_mut(&reference).unwrap().dn_aaa = by;
    }
    let (outcome, _) = Answered::default().take(&own, HERE, NOW).await;
    assert_eq!(outcome, Outcome::Ack);
    abandon_gsm_procedure_for_test(&reference).await;
    until("the end", || contexts_of(supi).is_empty()).await;
    side_effects_settled().await;
    drop(srv);
}

/// The server changes its mind before the UE has the accept, or just after: the UE gets the
/// accept, and then the release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_on_its_way_is_ended_after_the_accept_3682() {
    rig!();
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    use nextgcore_radius::ErrorCause as Cause;
    for (n, when) in (0..).zip(["dn_aaa_accepted", "dn_aaa_closed", "dn_aaa_settled"]) {
        let (address, seen) = server().await;
        let _set = Set::new("always+true", address);
        posts.lock().unwrap().clear();
        let supi = format!("imsi-00101000003682{n}");
        let done = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = done.clone();
        let _hook = context::set_interleave(when, move || {
            let id = attribute(&seen.lock().unwrap()[0], 44).unwrap();
            let trusted = crate::secondary_auth::trusted(HERE);
            for attributes in [
                vec![(44, &id[..]), (32, b"another")],
                vec![(44, &id), (1, b"someone")],
                vec![(44, b"7F00000100000000")],
                vec![(44, &id)],
            ] {
                let packet = request(40, 1, Some(NOW), &attributes);
                let request = nextgcore_radius::Request::decode(&packet, &trusted[0].secret);
                let result = crate::dn_aaa::decide(&request.unwrap(), &trusted);
                sink.lock().unwrap().push(result);
            }
            // Nothing before the accept.
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let bindings = ctx.policy_bindings.read().unwrap();
            let begun = bindings.values().any(|b| b.release_command.is_some());
            assert_eq!(begun, when == "dn_aaa_settled", "{when}");
        });
        let reference = early(&handle_sm_context_create(&asks(&supi, 1, port, true)).await);
        until_sent(&posts, 1).await;
        answers(&reference, &RESPONSE).await;
        let messages = until_sent(&posts, 3).await;
        let expected = [
            Err(Cause::NasIdentificationMismatch),
            Err(Cause::SessionContextNotFound),
            Err(Cause::SessionContextNotFound),
            Ok(()),
        ];
        assert_eq!(*done.lock().unwrap(), expected, "{when}");
        assert_eq!(messages[1][3], mt::PDU_SESSION_ESTABLISHMENT_ACCEPT);
        assert_eq!(messages[2], release_command(), "{when}");
        abandon_gsm_procedure_for_test(&reference).await;
        until("the end", || contexts_of(&supi).is_empty()).await;
        side_effects_settled().await;
    }
    drop(srv);
}

/// The listener is there only for an entry that wants it.
#[test]
fn the_configuration_opens_the_port_3682() {
    let secret = std::env::temp_dir().join(format!("smf-3682-s-{}", std::process::id()));
    std::fs::write(&secret, SECRET).unwrap();
    let path = secret.with_extension("yaml");
    let load = |may: &str, listen: &str| {
        let yaml = format!(
            "smf:\n  secondary_authentication:\n    - dnn: a\n      when: always\n{may}      \
             servers:\n        - address: 10.0.0.5\n          secret_file: {}\n{listen}",
            secret.display()
        );
        std::fs::write(&path, yaml).unwrap();
        let config = load_config(path.to_str().unwrap());
        config.map(|c| c.dn_aaa_listen).map_err(|e| e.to_string())
    };
    let on = "      dynamic_authorization: true\n";
    let listen = "  dynamic_authorization_listen: 10.0.0.2:3800\n";
    assert_eq!(load("", ""), Ok(None));
    assert_eq!(load(on, ""), Ok(Some("0.0.0.0:3799".parse().unwrap())));
    assert_eq!(load(on, listen), Ok(Some("10.0.0.2:3800".parse().unwrap())));
    let error = load("", listen).unwrap_err();
    assert!(error.contains("no entry of"), "{error}");
    assert!(load(on, "  dynamic_authorization_listen: here\n").is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(&secret).unwrap();
}
