//! The P-CSCF addresses of `smf.ims` in the accept (#3866, TS 24.501 §6.4.1.3, TS 24.008
//! §10.5.6.3).

use super::ipv6_sessions::{accepted, tunnel_to, Configured, POOLS};
use super::session_modification::part;
use super::*;
use crate::p_cscf::stand_in::{lookups, set, Dns};
use crate::p_cscf::{for_ue, parse, Asked};
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use std::time::Duration;
use tokio::time::{advance, Instant};

/// `smf.ims`, until it drops.
struct Ims;

impl Ims {
    fn new(yaml: &str) -> Self {
        let entries = parse(serde_yaml::from_str(yaml).unwrap()).unwrap();
        smf_self().write().unwrap().ims = entries;
        Ims
    }

    /// For the DNN `ims`, the values of `p_cscf`.
    fn of(p_cscf: &str) -> Self {
        Self::new(&format!("[{{dnn: ims, p_cscf: [{p_cscf}]}}]"))
    }
}

impl Drop for Ims {
    fn drop(&mut self) {
        if let Ok(mut ctx) = smf_self().write() {
            ctx.ims.clear();
        }
    }
}

/// The containers of the two requests, both empty, and a DNS server request.
const ASKS_V4: [u8; 3] = [0, 0x0C, 0];
const ASKS_V6: [u8; 3] = [0, 0x01, 0];
const ASKS_DNS: [u8; 3] = [0, 0x0D, 0];

/// A create of PSI 5 for a session of `kind` to `dnn`, with the containers `asks`.
fn request(supi: &str, dnn: &str, kind: u8, asks: &[u8], how: &str) -> SbiRequest {
    let establish = gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST;
    let mut ies = vec![0xFF, 0xFF, 0x90 | kind];
    if !asks.is_empty() {
        ies.extend([0x7B, 0, asks.len() as u8 + 1, 0x80]);
        ies.extend(asks);
    }
    let mut request = create_request(supi, 5, &n1(5, 1, establish, &ies));
    let body = request.http.content.as_deref().unwrap();
    let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
    body["requestType"] = how.into();
    body["dnn"] = dnn.into();
    request.http.content = Some(body.to_string());
    request
}

async fn accept(request: SbiRequest) -> Vec<u8> {
    let answer = handle_sm_context_create(&request).await;
    assert_eq!(answer.status, 201);
    side_effects_settled().await;
    part(&answer, "n1SmMsg").unwrap().to_vec()
}

/// `accept` with the options `containers` at their place: before the DNN, the last IE.
fn with_options(accept: &[u8], dnn: &str, containers: &[u8]) -> Vec<u8> {
    if containers.is_empty() {
        return accept.to_vec();
    }
    let (head, last) = accept.split_at(accept.len() - dnn.len() - 3);
    assert_eq!(last[..2], [0x25, dnn.len() as u8 + 1]);
    let options = [0x7B, 0, containers.len() as u8 + 1, 0x80];
    [head, &options, containers, last].concat()
}

/// Two addresses of each IP version, mixed.
const IMS: &str = "[{dnn: ims, p_cscf: [192.0.2.7, '2001:db8::7', 192.0.2.8, '2001:db8::8']}]";

/// The containers of [`IMS`], by IP version.
fn of_ims(v4: bool, v6: bool) -> Vec<u8> {
    let four = |last| vec![0, 0x0C, 4, 192, 0, 2, last];
    let six = |last| {
        let mut all = vec![0, 0x01, 16, 0x20, 0x01, 0x0D, 0xB8];
        all.extend([0; 11]);
        all.push(last);
        all
    };
    let mut all = Vec::new();
    for last in [7, 8] {
        all.extend(if v4 { four(last) } else { vec![] });
        all.extend(if v6 { six(last) } else { vec![] });
    }
    all
}

/// Only a UE that asks is told them, those of the IP versions that it asked for and has. The
/// other octets of the accept are those without `smf.ims`. The same when the UE takes the
/// session over. No line of the log has an address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_asks_is_told_the_p_cscf_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    assert!(nextgcore_core::test_log::init());
    let watches = ["192.0.2.", "2001:db8::"].map(nextgcore_core::test_log::watch);
    let stand_in = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let types = "[{dnn: ims, allowed: [IPV4V6]}, {dnn: internet, allowed: [IPV4V6]}]";
    let _config = Configured::new(POOLS, types);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let both = [ASKS_V6, ASKS_V4].concat();
    // Its contents are ignored; what follows is read.
    let with_contents = [&[0, 0x0C, 2, 1, 2][..], &ASKS_V6].concat();
    let none = of_ims(false, false);
    let cases = [
        ("ims", IPV4, &both[..], of_ims(true, false)),
        ("ims", IPV6, &both, of_ims(false, true)),
        ("ims", IPV4V6, &both, of_ims(true, true)),
        ("ims", IPV4V6, &ASKS_V4, of_ims(true, false)),
        ("ims", IPV4V6, &ASKS_V6, of_ims(false, true)),
        ("ims", IPV4V6, &with_contents, of_ims(true, true)),
        ("IMS", IPV4, &ASKS_V4, of_ims(true, false)),
        ("ims", IPV4, &ASKS_V6, none.clone()),
        ("ims", IPV6, &ASKS_V4, none.clone()),
        ("ims", IPV4V6, &ASKS_DNS, none.clone()),
        ("ims", IPV4V6, &[], none.clone()),
        ("internet", IPV4V6, &both, none),
    ];
    for (n, (dnn, kind, asks, told)) in cases.into_iter().enumerate() {
        let what = format!("{n}: {dnn} {kind} {asks:?}");
        let supi = format!("imsi-0010100000386{n:02}");
        let of = |how| request(&supi, dnn, kind, asks, how);
        let ims = Ims::new(IMS);
        let first = accept(of("INITIAL_REQUEST")).await;
        let again = accept(of("EXISTING_PDU_SESSION")).await;
        drop(ims);
        let without = accept(of("EXISTING_PDU_SESSION")).await;
        assert!(!without.contains(&0x7B), "{what}");
        let expected = with_options(&without, dnn, &told);
        assert_eq!(first, expected, "{what}");
        assert_eq!(again, expected, "{what}");
    }
    for watch in watches {
        assert_eq!(watch.records(), Vec::<String>::new());
    }
}

/// A new session without `smf.ims`, for a UE that asks: no options.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_setting_nothing_is_told_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    let supi = "imsi-001010000038690";
    let asks = request(supi, "ims", IPV4, &ASKS_V4, "INITIAL_REQUEST");
    let answer = handle_sm_context_create(&asks).await;
    side_effects_settled().await;
    assert_eq!(accepted(&answer).0, IPV4);
    let accept = part(&answer, "n1SmMsg").unwrap();
    assert!(!accept.contains(&0x7B));
    assert!(accept.ends_with(&[0x25, 4, 3, b'i', b'm', b's']));
}

/// They come after the DNS servers and before the MTU.
#[test]
fn the_containers_stand_beside_the_others_3866() {
    let (dns, p_cscf) = ("8.8.8.8".parse().unwrap(), of_ims(true, false));
    assert_eq!(
        gsm_build::build_epco(&[dns], &p_cscf, Some(1400)),
        [
            &[0x80, 0, 0x0D, 4, 8, 8, 8, 8][..],
            &[0, 0x0C, 4, 192, 0, 2, 7, 0, 0x0C, 4, 192, 0, 2, 8],
            &[0, 0x10, 2, 5, 0x78],
        ]
        .concat()
    );
}

/// `smf.ims` is read with the configuration, off without it, and one that cannot be used
/// stops the start.
#[test]
fn the_configuration_is_checked_3866() {
    let path = std::env::temp_dir().join(format!("smf-3866-{}.yaml", std::process::id()));
    let load = |section: &str| {
        std::fs::write(&path, format!("smf:\n  mtu: 1400\n{section}")).unwrap();
        let config = load_config(path.to_str().unwrap());
        std::fs::remove_file(&path).unwrap();
        config
    };
    assert!(load("").unwrap().ims.is_empty());
    let entries = load(&format!("  ims: {IMS}\n")).unwrap().ims;
    assert_eq!(entries, parse(serde_yaml::from_str(IMS).unwrap()).unwrap());
    let named = "  ims: [{dnn: ims, p_cscf: [pcscf.ims-1.example.com., pcscf, 192.0.2.7]}]\n";
    assert_eq!(load(named).unwrap().ims.len(), 1);
    for (yaml, why) in [
        ("[{dnn: ims, p_cscf: [10.60.0.7, 10.60.0]}]", "'10.60.0'"),
        (
            "[{dnn: ims, p_cscf: ['10.60.0.7:5060']}]",
            "'10.60.0.7:5060'",
        ),
        (
            "[{dnn: ims, p_cscf: ['pcscf.example.com:5060']}]",
            "'pcscf.",
        ),
        ("[{dnn: ims, p_cscf: [p_cscf.example.com]}]", "'p_cscf."),
        ("[{dnn: ims, p_cscf: ['']}]", "''"),
        ("[{dnn: ims, p_cscf: [pcscf..example]}]", "'pcscf..example'"),
        ("[{dnn: ims, p_cscf: [-pcscf.example]}]", "'-pcscf.example'"),
        ("[{dnn: ims, p_cscf: [pcscf.10]}]", "'pcscf.10'"),
        ("[{dnn: ims, p_cscf: [a.example, A.example]}]", "twice"),
        ("[{dnn: ims, p_cscf: [0.0.0.0]}]", "'0.0.0.0'"),
        ("[{dnn: ims, p_cscf: [127.0.0.1]}]", "'127.0.0.1'"),
        ("[{dnn: ims, p_cscf: [255.255.255.255]}]", "'255."),
        ("[{dnn: ims, p_cscf: ['ff02::1']}]", "'ff02::1'"),
        ("[{dnn: ims, p_cscf: [10.6.0.7, 10.6.0.7]}]", "twice"),
        ("[{dnn: ims, p_cscf: []}]", "no address"),
        ("[{dnn: ims}]", "p_cscf"),
        ("[{p_cscf: [10.60.0.7]}]", "dnn"),
        ("[{dnn: ' ', p_cscf: [10.60.0.7]}]", "DNN is empty"),
        ("[{dnn: ims, p_cscf: [10.60.0.7], port: 5060}]", "port"),
        (
            "[{dnn: ims, p_cscf: [10.6.0.7]}, {dnn: IMS, p_cscf: [10.6.0.8]}]",
            "entry 2",
        ),
    ] {
        let error = load(&format!("  ims: {yaml}\n")).err().expect(yaml);
        let error = format!("{error:#}");
        assert!(error.contains(why), "{yaml}: {error}");
    }
}

fn has(addresses: &[&str]) -> Dns {
    Dns::Has(addresses.iter().map(|a| a.parse().unwrap()).collect())
}

/// What a UE is told that asks for both IP versions and has the addresses `ue`.
async fn told(dnn: &str, v4: bool, v6: bool) -> Vec<std::net::IpAddr> {
    let ue = SessionAddress {
        v4: v4.then_some([10, 45, 0, 2].into()),
        v6: v6.then_some([0x20; 16].into()),
    };
    let asked = Asked::of(Some(&[&[0x80][..], &ASKS_V4, &ASKS_V6].concat()));
    let mut rest = &for_ue(dnn, ue, asked).await[..];
    let mut all = Vec::new();
    while let [0, id, len, more @ ..] = rest {
        let (value, next) = more.split_at(usize::from(*len));
        all.push(match id {
            0x0C => <[u8; 4]>::try_from(value).unwrap().into(),
            0x01 => <[u8; 16]>::try_from(value).unwrap().into(),
            _ => panic!("container {id}"),
        });
        rest = next;
    }
    all
}

async fn told_v4() -> Vec<String> {
    let all = told("ims", true, false).await;
    all.iter().map(|a| a.to_string()).collect()
}

const S: Duration = Duration::from_secs(1);

/// A name is looked up again when the answer is old: a P-CSCF that has moved is told without
/// a restart. In between there is no lookup.
#[tokio::test(start_paused = true)]
async fn a_name_that_moves_is_followed_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _ims = Ims::of("moves.example");
    set("moves.example", has(&["192.0.2.7"]));
    for _ in 0..3 {
        assert_eq!(told_v4().await, ["192.0.2.7"]);
    }
    assert_eq!(lookups("moves.example"), 1);
    set("moves.example", has(&["192.0.2.9"]));
    advance(4 * S).await;
    assert_eq!(told_v4().await, ["192.0.2.7"]);
    advance(S).await;
    assert_eq!(told_v4().await, ["192.0.2.9"]);
    assert_eq!(lookups("moves.example"), 2);
}

/// A lookup that hangs holds the sessions of its first second up to the end of that second,
/// all together, and no later one. They get the last answer, if there is one.
#[tokio::test(start_paused = true)]
async fn a_lookup_that_hangs_delays_no_session_for_long_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _ims = Ims::of("hangs.example");
    set("hangs.example", Dns::Hangs);
    let start = Instant::now();
    let late = async {
        tokio::time::sleep(S / 2).await;
        told_v4().await
    };
    let (a, b, c) = tokio::join!(told_v4(), told_v4(), late);
    assert_eq!([a, b, c], [const { Vec::<String>::new() }; 3]);
    assert_eq!(start.elapsed().as_millis() / 10, 100);
    assert!(told_v4().await.is_empty());
    assert_eq!(start.elapsed().as_millis() / 10, 100);
    assert_eq!(lookups("hangs.example"), 1);
    // It ends after 10 s, and the next one works.
    set("hangs.example", has(&["192.0.2.7"]));
    tokio::time::sleep(15 * S).await;
    assert_eq!(told_v4().await, ["192.0.2.7"]);
    set("hangs.example", Dns::Hangs);
    advance(6 * S).await;
    let start = Instant::now();
    assert_eq!(told_v4().await, ["192.0.2.7"]);
    assert_eq!(start.elapsed().as_millis() / 10, 100);
    assert_eq!(told_v4().await, ["192.0.2.7"]);
    assert_eq!(start.elapsed().as_millis() / 10, 100);
    assert_eq!(lookups("hangs.example"), 3);
}

/// A lookup that fails leaves the last answer. There is one line for each change, whatever
/// the number of sessions, and none has an address.
#[tokio::test(start_paused = true)]
async fn a_lookup_that_fails_keeps_the_last_answer_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _ims = Ims::of("fails.example");
    assert!(nextgcore_core::test_log::init());
    let lines = nextgcore_core::test_log::watch("P-CSCF name fails.example");
    let address = nextgcore_core::test_log::watch("192.0.2.77");
    let steps = [
        (Dns::Fails, None, "no address"),
        (Dns::Fails, None, ""),
        (has(&["192.0.2.77"]), Some("192.0.2.77"), "an address again"),
        (Dns::Fails, Some("192.0.2.77"), "the last address"),
        // An answer that no UE can use is none.
        (has(&["127.0.0.1", "::1"]), Some("192.0.2.77"), ""),
        (has(&["192.0.2.77"]), Some("192.0.2.77"), "an address again"),
        (has(&["192.0.2.77"]), Some("192.0.2.77"), ""),
        (has(&["192.0.2.78"]), Some("192.0.2.78"), "another address"),
    ];
    let mut logged = 0;
    for (n, (dns, tells, line)) in steps.into_iter().enumerate() {
        set("fails.example", dns);
        for _ in 0..3 {
            let told = told_v4().await;
            assert_eq!(told, Vec::from_iter(tells.map(String::from)), "{n}");
        }
        assert_eq!(lookups("fails.example"), n + 1);
        let new = lines.records().split_off(logged);
        logged += new.len();
        assert_eq!(new.len(), usize::from(!line.is_empty()), "{n}: {new:?}");
        assert!(new.iter().all(|l| l.contains(line)), "{n}: {new:?}");
        advance(5 * S).await;
    }
    assert_eq!(address.records(), Vec::<String>::new());
}

/// Each UE is told the addresses of its IP versions, three of a version for a name at most,
/// in the order of the configuration, and none twice.
#[tokio::test(start_paused = true)]
async fn a_name_has_addresses_of_both_versions_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _ims = Ims::of("192.0.2.1, both.example, 192.0.2.200");
    let all = [
        "192.0.2.14",
        "192.0.2.13",
        "192.0.2.12",
        "192.0.2.11",
        "192.0.2.1",
        "2001:db8::2",
        "2001:db8::1",
        "2001:db8::1",
    ];
    set("both.example", has(&all));
    let of = |texts: &[&str]| {
        Vec::from_iter(texts.iter().map(|a| a.parse::<std::net::IpAddr>().unwrap()))
    };
    let v4 = ["192.0.2.1", "192.0.2.11", "192.0.2.12", "192.0.2.200"];
    let v6 = ["2001:db8::1", "2001:db8::2"];
    assert_eq!(told("ims", true, false).await, of(&v4));
    assert_eq!(told("ims", false, true).await, of(&v6));
    let both = told("ims", true, true).await;
    assert_eq!(both, of(&[&v4[..3], &v6[..], &v4[3..]].concat()));
}

/// No lookup for a UE that is told nothing, and none without `smf.ims`.
#[tokio::test(start_paused = true)]
async fn no_lookup_without_need_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _ims = Ims::of("idle.example");
    set("idle.example", has(&["192.0.2.7"]));
    let ue = SessionAddress {
        v4: Some([10, 45, 0, 2].into()),
        v6: None,
    };
    for asks in [&[][..], &ASKS_DNS, &ASKS_V6] {
        let asked = Asked::of(Some(&[&[0x80], asks].concat()));
        assert!(for_ue("ims", ue, asked).await.is_empty());
    }
    assert!(told("internet", true, true).await.is_empty());
    assert!(told("ims", false, false).await.is_empty());
    assert_eq!(lookups("idle.example"), 0);
    drop(_ims);
    assert!(told_v4().await.is_empty());
    assert_eq!(lookups("idle.example"), 0);
}

/// The accept has the address of a name as it has one of the configuration, also when the UE
/// takes the session over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_accept_has_the_address_of_a_name_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    std::env::remove_var("PCF_URI");
    set("accept.example", has(&["192.0.2.7"]));
    let _ims = Ims::new("[{dnn: ims, p_cscf: [accept.example]}]");
    for how in ["INITIAL_REQUEST", "EXISTING_PDU_SESSION"] {
        let asks = request("imsi-001010000038691", "ims", IPV4, &ASKS_V4, how);
        let accept = accept(asks).await;
        let options = [0x7B, 0, 8, 0x80, 0, 0x0C, 4, 192, 0, 2, 7];
        assert!(accept.windows(options.len()).any(|w| w == options), "{how}");
    }
}

/// The resolver of the system is asked. `localhost` is there everywhere, and for no UE.
#[tokio::test]
async fn the_system_looks_a_name_up_3866() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    assert!(nextgcore_core::test_log::init());
    let line = nextgcore_core::test_log::watch("P-CSCF name localhost (none that a UE can reach)");
    let _ims = Ims::of("localhost");
    let line_is_there = async {
        while line.records().is_empty() {
            assert!(told_v4().await.is_empty());
            tokio::time::sleep(S / 50).await;
        }
    };
    tokio::time::timeout(15 * S, line_is_there).await.unwrap();
}
