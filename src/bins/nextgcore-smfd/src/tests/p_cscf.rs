//! The P-CSCF addresses of `smf.ims` in the accept (#3866, TS 24.501 §6.4.1.3, TS 24.008
//! §10.5.6.3).

use super::ipv6_sessions::{accepted, tunnel_to, Configured, POOLS};
use super::session_modification::part;
use super::*;
use crate::p_cscf::parse;
use policy::pdu_session_type::{IPV4, IPV4V6, IPV6};

/// `smf.ims`, until it drops.
struct Ims;

impl Ims {
    fn new(yaml: &str) -> Self {
        let entries = parse(serde_yaml::from_str(yaml).unwrap()).unwrap();
        smf_self().write().unwrap().ims = entries;
        Ims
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
    for (yaml, why) in [
        ("[{dnn: ims, p_cscf: [10.60.0.7, 10.60.0]}]", "'10.60.0'"),
        (
            "[{dnn: ims, p_cscf: ['10.60.0.7:5060']}]",
            "'10.60.0.7:5060'",
        ),
        ("[{dnn: ims, p_cscf: [pcscf.example.com]}]", "'pcscf."),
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
