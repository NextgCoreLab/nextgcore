//! Ethernet PDU sessions (#3509): from the request of the UE to frames both ways through a
//! real UPF, and what each peer of the SMF is told.

use super::ipv6_sessions::{
    accepted, all_of, create, from_gnb, id_of, in_use, short_timer, shortages, types, u32_of,
    Configured,
};
use super::iupf_e2e_tests::{bind_2152, has_net};
use super::session_modification::part;
use super::session_release::{contexts_of, until};
use super::subscription::{configured, outcome, udm_answering};
use super::*;
use crate::ethernet::Mac;
use crate::pfcp_path::stand_in::{self, create_pdrs, StandInUpf};
use crate::pfcp_path::{find_ie, PfcpClient};
use n4_build::pfcp_ie as ie;
use nextgcore_dbi::mongodb::bson::{doc, Document};
use policy::pdu_session_type::{ETHERNET, IPV4, IPV4V6, IPV6, UNSTRUCTURED};
use serde_json::{json, Value};
use std::time::Duration;

const ONLY: &str = "[{dnn: internet, allowed: [ETHERNET]}]";
const BESIDE: &str = "[{dnn: internet, allowed: [IPV4, ETHERNET]}]";
const POOL: &str = "[{subnet: 10.60.0.0/16}]";

const A: [u8; 6] = [2, 0, 0, 0, 0, 0xA];
const B: [u8; 6] = [2, 0, 0, 0, 0, 0xB];
const HOST: [u8; 6] = [2, 0, 0, 0, 1, 1];

fn settings(yaml: &str) {
    let settings = crate::ethernet::parse(serde_yaml::from_str(yaml).unwrap()).unwrap();
    smf_self().write().unwrap().ethernet = settings;
}

/// `smf.ethernet` is none again when a test ends.
struct NoSettings;

impl Drop for NoSettings {
    fn drop(&mut self) {
        settings("[]");
    }
}

async fn make(supi: &str, psi: u8, requested: Option<u8>) -> SbiResponse {
    let request = create(supi, psi, requested, "INITIAL_REQUEST");
    handle_sm_context_create(&request).await
}

async fn release(reference: &str) {
    let released = handle_sm_context_release(reference, None).await;
    assert_eq!(released.status, 204);
}

/// The PDU session type in the accept, its 5GSM cause, whether it has a PDU address, and its
/// Extended PCO.
fn accept(resp: &SbiResponse) -> (u8, Option<u8>, bool, Vec<u8>) {
    assert_eq!(resp.status, 201);
    read_accept(&part(resp, "n1SmMsg").unwrap())
}

fn read_accept(n1: &[u8]) -> (u8, Option<u8>, bool, Vec<u8>) {
    assert_eq!(n1[3], 0xC2);
    let mut at = 7 + usize::from(u16::from_be_bytes([n1[5], n1[6]]));
    at += 1 + usize::from(n1[at]);
    let (mut cause, mut address, mut epco) = (None, false, Vec::new());
    while at < n1.len() {
        let long = [0x75, 0x79, 0x7A, 0x7B].contains(&n1[at]);
        let (head, len) = match n1[at] {
            0x59 => (1, 1),
            _ if long => (3, usize::from(u16::from_be_bytes([n1[at + 1], n1[at + 2]]))),
            _ => (2, usize::from(n1[at + 1])),
        };
        let value = &n1[at + head..at + head + len];
        match n1[at] {
            0x59 => cause = Some(value[0]),
            0x29 => address = true,
            0x7B => epco = value.to_vec(),
            _ => {}
        }
        at += head + len;
    }
    (n1[4] & 7, cause, address, epco)
}

/// The UE is told the Ethernet Frame Payload MTU (TS 24.008 §10.5.6.3, container 0020H), 22
/// octets less than `smf.mtu`, and no DNS server.
#[test]
fn a_ue_is_told_the_mtu_of_its_frames_3509() {
    let accept = |kind| {
        let n1 = policy::build_establishment_accept_with(
            5,
            1,
            kind,
            1,
            9,
            9,
            1_000_000,
            1_000_000,
            [10, 45, 0, 2],
            [0; 8],
            1,
            None,
            None,
            "internet",
            None,
            &["8.8.8.8".parse().unwrap()],
            &[],
            Some(1400),
            None,
            None,
            Default::default(),
            None,
            None,
        );
        read_accept(&n1)
    };
    let of_frames = vec![0x80, 0, 0x20, 2, 5, 0x62];
    assert_eq!(accept(ETHERNET), (ETHERNET, None, false, of_frames));
    let of_packets = [&[0x80, 0, 0x0D, 4, 8, 8, 8, 8][..], &[0, 0x10, 2, 5, 0x78]].concat();
    assert_eq!(accept(IPV4), (IPV4, None, true, of_packets));
}

/// The type comes from the DNN, the subscription and the UPF. What the UE gets has no address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_gets_an_ethernet_session_where_it_may_3509() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOL, "[]");
    let (srv, _, answer, _) = udm_answering().await;

    #[derive(Debug, PartialEq)]
    enum Is {
        Made(u8),
        Refused(u16, &'static str, u8),
    }
    use Is::*;
    let not_now = || Refused(500, "INSUFFICIENT_RESOURCES", 26);
    let not_supported = || Refused(403, "PDUTYPE_NOT_SUPPORTED", 28);
    let not_subscribed = || Refused(403, "PDUTYPE_DENIED", 28);
    let ethernet = Some(ETHERNET);
    let before = shortages();
    for (n, (config, upf, subscribed, requested, expected)) in (0u16..).zip([
        (ONLY, true, "ETHERNET", ethernet, Made(ETHERNET)),
        (ONLY, true, "IPV4 ETHERNET", None, Made(ETHERNET)),
        (BESIDE, true, "IPV4 ETHERNET", ethernet, Made(ETHERNET)),
        (BESIDE, true, "IPV4 ETHERNET", None, Made(IPV4)),
        (BESIDE, true, "ETHERNET", None, Made(ETHERNET)),
        (BESIDE, false, "IPV4 ETHERNET", Some(IPV4), Made(IPV4)),
        // Off without an entry, and by the subscription.
        ("[]", true, "ETHERNET", ethernet, not_supported()),
        (BESIDE, true, "IPV4", ethernet, not_subscribed()),
        (ONLY, true, "ETHERNET", Some(IPV4), not_supported()),
        (BESIDE, true, "ETHERNET", Some(IPV4), not_subscribed()),
        (
            BESIDE,
            true,
            "ETHERNET",
            Some(UNSTRUCTURED),
            not_supported(),
        ),
        // The UPF has no TAP device: only for now, and no other type instead.
        (BESIDE, false, "IPV4 ETHERNET", ethernet, not_now()),
        (ONLY, false, "ETHERNET", None, not_now()),
    ]) {
        let what = format!("{n}: {config} {upf} {subscribed} {requested:?}");
        types(config);
        stand_in.client.forwards_ethernet_for_test(upf).await;
        let mut allowed = subscribed.split(' ');
        let data = json!({ "pduSessionTypes": {
            "defaultSessionType": allowed.next(),
            "allowedSessionTypes": allowed.collect::<Vec<_>>(),
        }});
        *answer.lock().unwrap() = configured("internet", data);
        let supi = format!("imsi-0010100000350{n:02}");
        let resp = make(&supi, 5, requested).await;
        let Made(kind) = expected else {
            let (status, error, gsm) = outcome(&resp);
            let got = Refused(status, Box::leak(error.into_boxed_str()), gsm.unwrap());
            assert_eq!(got, expected, "{what}");
            assert_eq!(short_timer(&resp), expected == not_now(), "{what}");
            assert!(contexts_of(&supi).is_empty(), "{what}");
            assert_eq!(in_use().0, 0, "{what}");
            continue;
        };
        let (reference, binding) = contexts_of(&supi).remove(0);
        assert_eq!(binding.pdu_session_type, kind, "{what}");
        assert_eq!(binding.ethernet.is_some(), kind == ETHERNET, "{what}");
        let (got, cause, address, _) = accept(&resp);
        assert_eq!((got, cause), (kind, None), "{what}");
        assert_eq!(address, kind == IPV4, "{what}");
        assert_eq!(in_use().0, u32::from(kind == IPV4), "{what}");
        release(&reference).await;
        side_effects_settled().await;
    }
    let after = shortages();
    assert_eq!([0, 1, 2, 3].map(|n| after[n] - before[n]), [0, 0, 0, 2]);
    srv.stop().await.ok();
}

/// The sm-data that the UDR makes of a subscriber record with this session to "internet".
pub(super) fn served_by_the_udr(supi: &str, session: Document) -> Value {
    let mut entry = doc! { "name": "internet" };
    entry.extend(session);
    let slice = doc! { "sst": 1, "sd": "010203", "session": [entry] };
    let record = doc! { "slice": [slice] };
    nextgcore_dbi::test_store::provision_subscriber_slices(supi, &[]);
    nextgcore_dbi::test_store::provision_subscriber_document(supi, record);
    let data = nextgcore_dbi::subscription::nextgcore_dbi_subscription_data(supi).unwrap();
    nextgcore_udrd::sm_data::build_sm_data(&data)
}

/// #3910: a subscriber record allows an Ethernet session, with its limits, by what the UDR makes
/// of it. One whose type or limits cannot be read allows no session at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscriber_record_allows_an_ethernet_session_3910() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOL, BESIDE);
    let (srv, _, answer, _) = udm_answering().await;
    let macs = || vec!["02-00-00-00-00-0A", "02:00:00:00:00:0b"];
    let tags = || vec![doc! { "vlanTagValue": "0007", "vid": "007" }];
    let limited = doc! { "type": 5, "allowed_mac_addresses": macs(), "allowed_vlan_tags": tags() };
    let denied = (403, "DNN_DENIED".to_string(), Some(27));
    let other_type = (403, "PDUTYPE_DENIED".to_string(), Some(28));
    for (n, (session, requested, expected)) in (0..).zip([
        (doc! { "type": 5 }, ETHERNET, Ok(json!([[], []]))),
        (limited.clone(), ETHERNET, Ok(json!([macs().len(), 1]))),
        (doc! { "type": 5 }, IPV4, Err(other_type.clone())),
        (doc! { "type": 1 }, ETHERNET, Err(other_type.clone())),
        // As ever without a type.
        (doc! {}, ETHERNET, Err(other_type)),
        (doc! {}, IPV4, Ok(Value::Null)),
        (doc! { "type": 9 }, ETHERNET, Err(denied.clone())),
        (doc! { "type": 9 }, IPV4, Err(denied.clone())),
        (
            doc! { "type": 5, "allowed_mac_addresses": ["any"] },
            ETHERNET,
            Err(denied),
        ),
    ]) {
        let supi = format!("imsi-0010100000391{n:02}");
        let data = served_by_the_udr(&supi, session.clone());
        *answer.lock().unwrap() = (200, data.to_string());
        let resp = make(&supi, 5, Some(requested)).await;
        let limits = match expected {
            Ok(limits) => limits,
            Err(refusal) => {
                assert_eq!(outcome(&resp), refusal, "{session}");
                continue;
            }
        };
        assert_eq!(accept(&resp).0, requested, "{session}");
        let (reference, binding) = contexts_of(&supi).remove(0);
        let made = serde_json::to_value(&binding.ethernet).unwrap();
        if limits.is_null() {
            assert!(made.is_null(), "{session}");
        } else if limits == json!([2, 1]) {
            assert_eq!(
                made["macs"],
                json!(["02-00-00-00-00-0A", "02-00-00-00-00-0B"])
            );
            assert_eq!(made["vlans"][0]["vid"], 7, "{made}");
            assert!(made["vlans"][0]["pcp"].is_null(), "{made}");
        } else {
            assert_eq!(json!([made["macs"], made["vlans"]]), limits, "{session}");
        }
        release(&reference).await;
        side_effects_settled().await;
    }
    srv.stop().await.ok();
}

/// What the UPF is asked for, with the limits of the subscription; what the UE, the NG-RAN and
/// the PCF are told; and that nobody makes a DNS context or asks for an EPS bearer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_peer_is_told_of_the_frames_3509() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOL, ONLY);
    let _none = NoSettings;
    settings("[{dnn: internet, allowed_vlan_tags: [9], mac_inactivity_time: 60}]");
    let (srv, _, answer, _) = udm_answering().await;
    let limits = json!({
        "pduSessionTypes": { "defaultSessionType": "ETHERNET" },
        "allowedMacAddresses": ["02-00-00-00-00-0A", "02-00-00-00-00-0B"],
        "vlanTagAllowed": [{ "vlanTagValue": "0007", "vid": "007" }],
    });
    *answer.lock().unwrap() = configured("internet", limits);
    let (nrf, easdf_srv, asked) = easdf::tests::spawn_nrf_and_easdf().await;
    let policy = json!({ "smPolicyId": "pol-3509" });
    let (pcf, policies) = spawn_recording_pcf_with(Ok(policy)).await;
    let (amf, port, posts) = super::session_release::amf((200, "N1_N2_TRANSFER_INITIATED")).await;

    let supi = "imsi-001010000035100";
    let mut request = create(supi, 5, Some(ETHERNET), "INITIAL_REQUEST");
    let body = request.http.content.as_deref().unwrap();
    let mut body: Value = serde_json::from_str(body).unwrap();
    body["smContextStatusUri"] = format!("http://127.0.0.1:{port}/status").into();
    request.http.content = Some(body.to_string());
    let made = handle_sm_context_create(&request).await;
    side_effects_settled().await;
    let binding = contexts_of(supi).remove(0).1;

    assert_eq!(accept(&made), (ETHERNET, None, false, vec![]));
    // PDUSessionType (id 134): ethernet is the fourth of its values.
    let n2 = super::session_release::sent(&posts, "/n1-n2-messages")
        .iter()
        .find_map(|m| m["n2"].as_array().cloned())
        .map(|n2| Vec::from_iter(n2.iter().map(|o| o.as_u64().unwrap() as u8)))
        .or_else(|| part(&made, "n2SmInfo"))
        .expect("a transfer");
    let kind = [0, 134, 0, 1, 0x30];
    assert!(n2.windows(5).any(|w| w == kind), "{n2:02x?}");

    let context = policies.lock().unwrap()[0].1.clone();
    assert_eq!(context["pduSessionType"], "ETHERNET");
    for name in ["ipv4Address", "ipv6AddressPrefix"] {
        assert!(context.get(name).is_none(), "{context}");
    }
    let dns = |(_, uri, _): &(String, String, String)| uri.contains("/dns-contexts");
    assert!(!asked.lock().unwrap().iter().any(dns));
    assert!(super::session_release::sent(&posts, "/assign-ebi").is_empty());

    let body = stand_in.establishment_bodies().remove(0);
    let tlv =
        |t: u16, v: &[u8]| [&t.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat();
    let macs = [A, B].map(|m| tlv(133, &[&[2][..], &m].concat())).concat();
    let vlan = tlv(134, &[4, 0, 7]);
    let s_tag = |dei: u8| tlv(135, &[2, dei << 3, 0]);
    let pdrs = create_pdrs(&body);
    let mut ids = Vec::from_iter(pdrs.iter().map(|p| id_of(p, ie::PDR_ID)));
    ids.sort();
    assert_eq!(ids, [1, 2, 4, 5]);
    for (id, filters, urrs) in [
        (1, vec![[macs.clone(), vlan.clone()].concat()], vec![1, 2]),
        (2, vec![vlan.clone()], vec![1]),
        (
            4,
            [0, 1].map(|d| [macs.clone(), s_tag(d)].concat()).to_vec(),
            vec![],
        ),
        (5, [0, 1].map(s_tag).to_vec(), vec![]),
    ] {
        let pdr = pdrs.iter().find(|p| id_of(p, ie::PDR_ID) == id).unwrap();
        let pdi = find_ie(pdr, ie::PDI).unwrap();
        assert_eq!(all_of(pdi, 132), filters, "PDR {id}");
        assert_eq!(find_ie(pdi, ie::UE_IP_ADDRESS), None);
        assert_eq!(find_ie(pdi, ie::SDF_FILTER), None);
        let downlink = [2, 5].contains(&id);
        assert_eq!(find_ie(pdi, 142), downlink.then_some(&[1][..]), "PDR {id}");
        let f_teid = find_ie(pdi, ie::F_TEID);
        assert_eq!(f_teid.is_some(), !downlink, "PDR {id}");
        if downlink {
            assert_eq!(find_ie(pdi, 22), Some(&b"internet"[..]), "PDR {id}");
        } else {
            // CHOOSE with a CHOOSE ID: one F-TEID for both.
            assert_eq!(f_teid, Some(&[0x0D, 1][..]), "PDR {id}");
        }
        let got = all_of(pdr, ie::URR_ID).into_iter().map(|u| u32_of(Some(u)));
        assert_eq!(Vec::from_iter(got), urrs, "PDR {id}");
    }
    let fars = all_of(&body, ie::CREATE_FAR);
    let far = |id: u32| {
        let mut found = fars.iter().filter(|f| u32_of(find_ie(f, ie::FAR_ID)) == id);
        *found.next().unwrap()
    };
    let to = find_ie(far(1), ie::FORWARDING_PARAMETERS).unwrap();
    assert_eq!(find_ie(to, 22), Some(&b"internet"[..]));
    // Nobody answers ARP requests for its devices without the setting.
    assert_eq!(find_ie(to, ie::PROXYING), None);
    assert_eq!(find_ie(far(2), ie::FORWARDING_PARAMETERS), None);
    assert_eq!(find_ie(far(4), ie::APPLY_ACTION).unwrap()[0], 1, "DROP");
    let urrs = all_of(&body, ie::CREATE_URR);
    let macs = urrs.iter().find(|u| u32_of(find_ie(u, ie::URR_ID)) == 2);
    let macs = macs.unwrap();
    // EVENT, MACAR, and 60 s.
    assert_eq!(find_ie(macs, 62), Some(&[4][..]));
    assert_eq!(find_ie(macs, 37), Some(&[0, 8, 0][..]));
    assert_eq!(u32_of(find_ie(macs, 146)), 60);
    assert_eq!(binding.ue_ip, [0; 4]);

    for server in [srv, nrf, easdf_srv, pcf, amf] {
        server.stop().await.ok();
    }
}

/// A UPF without a TAP device for the DNN says so with cause 76: #26 with the short timer.
/// Another cause is as for any session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dnn_that_the_upf_does_not_have_is_a_shortage_3509() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOL, BESIDE);
    let before = shortages()[3];
    let supi = "imsi-001010000035110";
    let refused = |cause, kind| {
        stand_in.refuse_establishments(cause);
        make(supi, 5, Some(kind))
    };
    let resp = refused(76, ETHERNET).await;
    let insufficient = "INSUFFICIENT_RESOURCES".to_string();
    assert_eq!(outcome(&resp), (500, insufficient, Some(26)));
    assert!(short_timer(&resp));
    assert_eq!(shortages()[3], before + 1);
    assert!(contexts_of(supi).is_empty());
    assert_eq!(refused(73, ETHERNET).await.status, 504);
    assert_eq!(refused(76, IPV4).await.status, 504);
    assert_eq!(shortages()[3], before + 1);
    stand_in.refuse_establishments(0);
    assert_eq!(accept(&make(supi, 5, Some(ETHERNET)).await).0, ETHERNET);
    side_effects_settled().await;
}

/// A limit of the subscription that cannot be kept refuses the Ethernet session, not one with
/// an address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_that_cannot_be_kept_refuses_the_session_3509() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOL, BESIDE);
    let (srv, _, answer, _) = udm_answering().await;
    let data = json!({
        "pduSessionTypes": {
            "defaultSessionType": "IPV4", "allowedSessionTypes": ["ETHERNET"],
        },
        "vlanTagHandlingInfo": { "7": {} },
    });
    *answer.lock().unwrap() = configured("internet", data);
    let supi = "imsi-001010000035120";
    let refused = make(supi, 5, Some(ETHERNET)).await;
    assert_eq!(outcome(&refused).2, Some(38));
    assert!(contexts_of(supi).is_empty());
    assert!(stand_in.establishment_bodies().is_empty());
    assert_eq!(accepted(&make(supi, 5, Some(IPV4)).await).0, IPV4);
    side_effects_settled().await;
    srv.stop().await.ok();
}

/// A UE takes its session over with the same type, not with the other kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ethernet_session_is_taken_over_as_one_3509() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOL, BESIDE);
    let supi = "imsi-001010000035130";
    for (psi, kind) in [(5, ETHERNET), (6, IPV4)] {
        assert_eq!(accept(&make(supi, psi, Some(kind)).await).0, kind);
    }
    side_effects_settled().await;
    for (psi, asked, want) in [
        (5, Some(ETHERNET), Ok(ETHERNET)),
        (5, None, Ok(ETHERNET)),
        (5, Some(IPV4), Err(54)),
        (6, Some(ETHERNET), Err(54)),
        (6, Some(IPV4), Ok(IPV4)),
    ] {
        let request = create(supi, psi, asked, "EXISTING_PDU_SESSION");
        let resp = handle_sm_context_create(&request).await;
        let got = match resp.status {
            201 => Ok(accept(&resp).0),
            _ => Err(outcome(&resp).2.unwrap()),
        };
        assert_eq!(got, want, "{psi} {asked:?}");
        assert_eq!(contexts_of(supi).len(), 2);
    }
}

/// `smf.ethernet` is read with the configuration, and off in what is shipped.
#[test]
fn the_configuration_of_ethernet_is_read_3509() {
    let path = std::env::temp_dir().join(format!("smf-3509-{}.yaml", std::process::id()));
    let load = |ethernet: &str| {
        let types = "  pdu_session_types:\n    - dnn: factory\n      allowed: [ETHERNET]\n";
        std::fs::write(&path, format!("smf:\n{types}{ethernet}")).unwrap();
        let config = load_config(path.to_str().unwrap());
        std::fs::remove_file(&path).unwrap();
        config
    };
    let config = load("  ethernet:\n    - dnn: factory\n      allowed_vlan_tags: [7]\n").unwrap();
    assert_eq!((config.session_types.len(), config.ethernet.len()), (1, 1));
    // It needs neither a subnet nor the tunnel for IPv6.
    assert!(config.gtpu_addr.is_none());
    assert!(load("").unwrap().ethernet.is_empty());
    let wrong = load("  ethernet:\n    - allowed_vlan_tags: [4095]\n");
    let error = wrong.err().unwrap().to_string();
    assert!(error.contains("smf.ethernet entry 1: 4095"), "{error}");
}

/// Where sessions are spread over the pool, an Ethernet one goes to a UPF that forwards frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ethernet_session_gets_a_upf_for_frames_3509() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let mut upfs = Vec::new();
    for port in [9, 10] {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        upfs.push(PfcpClient::associated_for_test(socket.clone(), at).await);
    }
    pfcp_path::set_global_pool(upfs.clone());
    let chosen = || async {
        [
            pfcp_path::select_ethernet_upf(false).await,
            pfcp_path::select_ethernet_upf(true).await,
        ]
        .map(|upf| upf.map(|u| u.peer()))
    };
    let [first, last] = [0, 1].map(|n| Some(upfs[n].peer()));
    assert_eq!(chosen().await, [None, None]);
    upfs[1].forwards_ethernet_for_test(true).await;
    assert_eq!(chosen().await, [None, last]);
    upfs[0].forwards_ethernet_for_test(true).await;
    upfs[1].set_assoc_state_for_test(false, None, None).await;
    assert_eq!(chosen().await, [first, first]);
    pfcp_path::clear_global_upf_for_test();
}

/// The state file has the type by name, which an SMF of before cannot read: it would go on
/// with the session as one with IPv4. The others are numbers as before.
#[test]
fn the_state_file_names_the_type_3509() {
    let mut b = context::PolicyBinding::snapshot_default();
    for (kind, want) in [
        (IPV4, json!(1)),
        (IPV6, json!(2)),
        (IPV4V6, json!(3)),
        (ETHERNET, json!("ETHERNET")),
    ] {
        b.pdu_session_type = kind;
        let stored = serde_json::to_value(&b).unwrap();
        assert_eq!(stored["pdu_session_type"], want);
        assert!(stored.get("ethernet").is_none());
        let back: context::PolicyBinding = serde_json::from_value(stored).unwrap();
        assert_eq!(back.pdu_session_type, kind);
    }
    for (written, reads) in [
        (json!(5), true),
        (json!("IPV4"), false),
        (json!(256), false),
    ] {
        let mut stored = serde_json::to_value(&b).unwrap();
        stored["pdu_session_type"] = written;
        let read = serde_json::from_value::<context::PolicyBinding>(stored);
        assert_eq!(read.is_ok(), reads);
    }
}

/// A PCF that keeps the updates it gets, and answers them from a list, else with 200.
struct Pcf {
    server: nextgcore_sbi::server::SbiServer,
    updates: Arc<std::sync::Mutex<Vec<Value>>>,
    answers: Arc<std::sync::Mutex<Vec<u16>>>,
    decision: Arc<std::sync::Mutex<Value>>,
}

impl Pcf {
    async fn new(created: Value) -> Self {
        let updates: Arc<std::sync::Mutex<Vec<Value>>> = Default::default();
        let answers: Arc<std::sync::Mutex<Vec<u16>>> = Default::default();
        let decision = Arc::new(std::sync::Mutex::new(json!({})));
        let (seen, next, decides) = (updates.clone(), answers.clone(), decision.clone());
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let (seen, next, created) = (seen.clone(), next.clone(), created.clone());
                let body = decides.lock().unwrap().to_string();
                let answer = SbiResponse::with_status(200).with_body(body, "application/json");
                async move {
                    let body = req.http.content.as_deref().unwrap_or("null");
                    let json = "application/json";
                    if req.header.uri.ends_with("/sm-policies") {
                        return SbiResponse::with_status(201)
                            .with_header("Location", "/npcf-smpolicycontrol/v1/sm-policies/p-3509")
                            .with_body(created.to_string(), json);
                    }
                    if !req.header.uri.ends_with("/update") {
                        return SbiResponse::with_status(204);
                    }
                    let status = next.lock().unwrap().pop().unwrap_or(200);
                    seen.lock()
                        .unwrap()
                        .push(serde_json::from_str(body).unwrap());
                    match status {
                        200 => answer,
                        _ => SbiResponse::with_status(status).with_body("{}", json),
                    }
                }
            })
            .await;
        std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", addr.port()));
        Self {
            server,
            updates,
            answers,
            decision,
        }
    }

    /// The next `n` updates.
    async fn gets(&self, n: usize) -> Vec<Value> {
        until("the updates", || self.updates.lock().unwrap().len() >= n).await;
        std::mem::take(&mut *self.updates.lock().unwrap())
    }
}

/// A Usage Report of URR `urr` in a Session Report Request, with this Ethernet Traffic
/// Information.
fn usage_report(urr: u32, information: &[Vec<u8>]) -> Vec<u8> {
    let tlv =
        |t: u16, v: &[u8]| [&t.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat();
    let ies = [
        tlv(81, &urr.to_be_bytes()),
        tlv(63, &[0, 0x40, 0]),
        tlv(143, &information.concat()),
    ];
    tlv(80, &ies.concat())
}

fn told(new: Option<&str>, gone: Option<&str>) -> Value {
    let mut update = json!({ "repPolicyCtrlReqTriggers": ["UE_MAC_CH"] });
    for (name, mac) in [("ueMac", new), ("relUeMac", gone)] {
        if let Some(mac) = mac {
            update[name] = mac.into();
        }
    }
    update
}

/// The PCF hears of each address once while it asks for them, also after it was away and after
/// a restart of the SMF, and of all of them again when it asks anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pcf_hears_of_the_mac_addresses_3509() {
    use crate::ethernet::tests::reported;
    const IN_USE: u16 = 144;
    const GONE: u16 = 145;
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    assert!(nextgcore_core::test_log::init());
    let watch = nextgcore_core::test_log::watch("02-00-00-00-00");
    let stand_in: StandInUpf = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOL, ONLY);
    let pcf = Pcf::new(json!({ "smPolicyId": "p-3509" })).await;
    let supi = "imsi-001010000035140";
    assert_eq!(make(supi, 5, Some(ETHERNET)).await.status, 201);
    side_effects_settled().await;
    let (reference, _) = contexts_of(supi).remove(0);
    let seid = smf_n4_seid_for(&reference);
    let [a, b] = [Mac(A), Mac(B)];
    let sees = |ie, macs: &[Mac]| {
        let information = [reported(ie, macs, None)];
        crate::ethernet::on_session_report(seid, &usage_report(2, &information));
    };
    let asks = |triggers: Value| {
        let body = json!({ "smPolicyDecision": { "policyCtrlReqTriggers": triggers } });
        let request = SbiRequest::post("/").with_body(body.to_string(), "application/json");
        let reference = reference.clone();
        async move {
            let answer = handle_sm_policy_notify(&reference, &request).await;
            assert_eq!(answer.status, 204);
        }
    };
    let (first, second) = (Some("02-00-00-00-00-0A"), Some("02-00-00-00-00-0B"));

    // Not asked for: kept, and told when it asks. Those of another URR are none.
    sees(IN_USE, &[a]);
    let other = usage_report(1, &[reported(IN_USE, &[b], None)]);
    crate::ethernet::on_session_report(seid, &other);
    crate::ethernet::on_session_report(seid + 1, &usage_report(2, &[reported(IN_USE, &[b], None)]));
    asks(json!(["UE_MAC_CH"])).await;
    assert_eq!(pcf.gets(1).await, [told(first, None)]);
    // A 500 is sent again, more often than one try to send it does.
    *pcf.answers.lock().unwrap() = vec![500; 5];
    sees(IN_USE, &[a, b]);
    assert_eq!(pcf.gets(6).await, vec![told(second, None); 6]);
    // A 400 is not: the next that the PCF hears is that the address is in use again.
    *pcf.answers.lock().unwrap() = vec![400];
    sees(GONE, &[b]);
    assert_eq!(pcf.gets(1).await, [told(None, second)]);
    sees(IN_USE, &[b]);
    assert_eq!(pcf.gets(1).await, [told(second, None)]);
    let both_told = || async {
        until("both are told", || {
            let binding = contexts_of(supi).remove(0).1;
            let stored = serde_json::to_value(&binding).unwrap();
            stored["ethernet"]["reports"]["told"]
                .as_array()
                .unwrap()
                .len()
                == 2
        })
        .await
    };
    both_told().await;
    // No longer asked for, and then again: all that are in use.
    let hears_of_both = |mut all: Vec<Value>| {
        all.sort_by_key(|u| u["ueMac"].to_string());
        assert_eq!(all, [told(first, None), told(second, None)]);
    };
    asks(json!([])).await;
    side_effects_settled().await;
    asks(json!(["UE_MAC_CH"])).await;
    hears_of_both(pcf.gets(2).await);
    both_told().await;
    // The same when it asks in its answer to a change of the subscription.
    asks(json!([])).await;
    side_effects_settled().await;
    let (udm, _, answer, _) = udm_answering().await;
    let ambr = json!({ "sessionAmbr": { "uplink": "7 Mbps", "downlink": "8 Mbps" } });
    *answer.lock().unwrap() = configured("internet", ambr);
    *pcf.decision.lock().unwrap() = json!({ "policyCtrlReqTriggers": ["UE_MAC_CH"] });
    let changed = SbiRequest::post("/").with_body(r#"{"notifyItems":[]}"#, "application/json");
    assert_eq!(
        handle_sdm_notification(&reference, &changed).await.status,
        204
    );
    let mut all = pcf.gets(3).await;
    assert_eq!(
        all.remove(0)["repPolicyCtrlReqTriggers"],
        json!(["SE_AMBR_CH"])
    );
    hears_of_both(all);

    // The state file has them: what the PCF did not hear before a restart, it hears after it.
    let change = |edit: &dyn Fn(&mut Value)| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        let b = bindings.get_mut(&reference).unwrap();
        let mut stored = serde_json::to_value(&*b).unwrap();
        edit(&mut stored["ethernet"]["reports"]);
        *b = serde_json::from_value(stored).unwrap();
    };
    both_told().await;
    change(&|_| ());
    crate::ethernet::restored();
    side_effects_settled().await;
    change(&|reports| reports["told"] = json!([second]));
    crate::ethernet::restored();
    assert_eq!(
        pcf.gets(1).await,
        [told(first, None)],
        "and no other before it"
    );

    release(&reference).await;
    side_effects_settled().await;
    let mut lines = watch.records();
    lines.retain(|r| !r.starts_with("DEBUG ") && !r.starts_with("TRACE "));
    assert_eq!(lines, Vec::<String>::new());
    std::env::remove_var("PCF_URI");
    pcf.server.stop().await.ok();
    udm.stop().await.ok();
}

/// A PCF that lost the association, and got a new one, hears of all addresses (#4027).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_association_hears_of_all_mac_addresses_4027() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in: StandInUpf = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    crate::sm_policy_renewal::forget_tries_for_test();
    let _config = Configured::new(POOL, ONLY);
    let policy = json!({ "smPolicyId": "p-3509", "policyCtrlReqTriggers": ["UE_MAC_CH"] });
    let pcf = Pcf::new(policy).await;
    let supi = "imsi-001010000040278";
    assert_eq!(make(supi, 5, Some(ETHERNET)).await.status, 201);
    side_effects_settled().await;
    let (reference, _) = contexts_of(supi).remove(0);
    let sees = |macs: &[Mac]| {
        let information = [crate::ethernet::tests::reported(144, macs, None)];
        let report = usage_report(2, &information);
        crate::ethernet::on_session_report(smf_n4_seid_for(&reference), &report);
    };
    let (first, second) = (Some("02-00-00-00-00-0A"), Some("02-00-00-00-00-0B"));
    sees(&[Mac(A)]);
    assert_eq!(pcf.gets(1).await, [told(first, None)]);
    side_effects_settled().await;

    *pcf.answers.lock().unwrap() = vec![404];
    sees(&[Mac(B)]);
    let heard = pcf.gets(3).await;
    let expected = [second, second, first].map(|mac| told(mac, None));
    assert_eq!(heard, expected, "not found, then at the new association");
    release(&reference).await;
    side_effects_settled().await;
    std::env::remove_var("PCF_URI");
    pcf.server.stop().await.ok();
}

/// A PCC rule with a flow of frames.
fn rule(id: &str, flow: Value) -> Value {
    json!({
        "pccRules": { id: {
            "pccRuleId": id, "precedence": 100, "refQosData": ["q"],
            "flowInfos": [{
                "ethFlowDescription": flow, "flowDirection": "BIDIRECTIONAL",
                "packetFilterUsage": true, "packFiltId": "1",
            }],
        }},
        "qosDecs": { "q": {
            "qosId": "q", "5qi": 7, "maxbrUl": "5 Mbps", "maxbrDl": "5 Mbps",
            "arp": { "priorityLevel": 3, "preemptCap": "MAY_PREEMPT",
                     "preemptVuln": "NOT_PREEMPTABLE" },
        }},
    })
}

/// A rule of the create goes to the UPF and the UE, one of a later decision to the UPF, and one
/// that cannot be enforced back to the PCF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pcc_rule_is_for_frames_3509() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _sdf = pcc_sdf::EnforcementForTest::on();
    let stand_in = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOL, ONLY);
    let mut created = rule(
        "camera",
        json!({ "ethType": "88B5", "destMacAddr": "02-00-00-00-00-0A" }),
    );
    created["smPolicyId"] = "p-3509".into();
    let pcf = Pcf::new(created).await;
    let supi = "imsi-001010000035150";
    let made = make(supi, 5, Some(ETHERNET)).await;
    side_effects_settled().await;
    let (reference, binding) = contexts_of(supi).remove(0);
    let filter = [&[0, 133, 0, 7, 2][..], &A, &[0, 136, 0, 2, 0x88, 0xB5]].concat();
    let body = stand_in.establishment_bodies().remove(0);
    let with_filter = |body: &[u8], filter: &[u8]| {
        let mut found = Vec::new();
        for pdr in create_pdrs(body) {
            let pdi = find_ie(pdr, ie::PDI).unwrap();
            if all_of(pdi, 132).contains(&filter) {
                let instance = find_ie(pdi, 22).map(<[u8]>::to_vec);
                found.push((
                    find_ie(pdi, 20).unwrap()[0],
                    instance,
                    find_ie(pdi, 142).is_some(),
                ));
            }
        }
        found.sort();
        found
    };
    let both = vec![(0, None, false), (1, Some(b"internet".to_vec()), true)];
    assert_eq!(with_filter(&body, &filter), both);
    // The UE's own frames: its address is their source.
    let n1 = part(&made, "n1SmMsg").unwrap();
    let ue = [&[0x82][..], &A, &[0x87, 0x88, 0xB5]].concat();
    assert!(n1.windows(ue.len()).any(|w| w == ue), "{n1:02x?}");
    assert_eq!(binding.pcc_sdf.len(), 1);

    let notify = |decision: Value| {
        let body = json!({ "smPolicyDecision": decision }).to_string();
        let request = SbiRequest::post("/").with_body(body, "application/json");
        let reference = reference.clone();
        async move { handle_sm_policy_notify(&reference, &request).await }
    };
    stand_in.clear_seen();
    let second = rule("door", json!({ "ethType": "88B6" }));
    assert!((200..300).contains(&notify(second).await.status));
    let bodies = || stand_in.modification_bodies();
    let filter = [0, 136, 0, 2, 0x88, 0xB6];
    until("the rule at the UPF", || {
        bodies().iter().any(|b| with_filter(b, &filter) == both)
    })
    .await;
    side_effects_settled().await;

    let ranged = json!({
        "ethType": "88B7", "destMacAddr": "02-00-00-00-00-0A",
        "destMacAddrEnd": "02-00-00-00-00-0F",
    });
    let answer = notify(rule("range", ranged)).await;
    let mut report = answer.http.content.clone().unwrap_or_default();
    if !report.contains("INCOR_FLOW_INFO") {
        report = json!(pcf.gets(1).await).to_string();
    }
    assert!(report.contains("INCOR_FLOW_INFO"), "{report}");
    let held = contexts_of(supi).remove(0).1.pcc_sdf;
    assert_eq!(held.len(), 2);

    // Another list of URRs for PDR 1, for a limit of the PCF: that of the addresses stays.
    stand_in.clear_seen();
    let limit = json!({
        "sessRules": { "s": { "sessRuleId": "s", "refUmData": "month" } },
        "umDecs": { "month": { "umId": "month", "volumeThreshold": 5000 } },
        "policyCtrlReqTriggers": ["US_RE"],
    });
    assert!((200..300).contains(&notify(limit).await.status));
    let of_pdr = |id: u16| {
        let bodies = bodies();
        let updates = bodies.iter().flat_map(|b| all_of(b, 9));
        let mut updates = updates.filter(|u| id_of(u, ie::PDR_ID) == id);
        let urrs = all_of(updates.next()?, ie::URR_ID).into_iter();
        Some(Vec::from_iter(urrs.map(|u| u32_of(Some(u)))))
    };
    until("the limit at the UPF", || of_pdr(1).is_some()).await;
    assert_eq!(of_pdr(1).unwrap(), [1, 0x101, 2]);
    assert_eq!(of_pdr(2).unwrap(), [1, 0x101]);

    // The UE asks for a filter of its own: not supported (#32).
    use base64::Engine as _;
    let ie = [0x7A, 0, 9, 0, 0, 6, 0x21, 0x30, 1, 1, 101, 0];
    let n1 = [&[0x2E, 5, 7, 0xC9][..], &ie].concat();
    let n1 = base64::engine::general_purpose::STANDARD.encode(n1);
    let body = json!({ "n1SmMsg": n1, "n2SmInfoType": "PDU_RES_MOD_REQ" });
    let request = SbiRequest::post("/x/modify").with_body(body.to_string(), "application/json");
    let answer = handle_sm_context_update(&reference, &request).await;
    let n1 = part(&answer, "n1SmMsg").unwrap();
    assert_eq!((n1[3], n1[4]), (0xCA, 32));
    std::env::remove_var("PCF_URI");
    pcf.server.stop().await.ok();
}

/// With `arp_proxy` and `nd_proxy` the UPF is asked to answer ARP requests and Neighbour
/// Solicitations (TS 29.244 §5.13.3), and what the SMF changes for PDRs 1 and 2 it changes for
/// the PDRs of these too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_upf_is_asked_to_answer_requests_3554() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    stand_in.client.forwards_ethernet_for_test(true).await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    let _config = Configured::new(POOL, ONLY);
    let _none = NoSettings;
    settings("[{dnn: internet, arp_proxy: true, nd_proxy: true}]");
    let pcf = Pcf::new(json!({ "smPolicyId": "p-3554" })).await;
    let supi = "imsi-001010000035540";
    make(supi, 5, Some(ETHERNET)).await;
    side_effects_settled().await;
    let (reference, binding) = contexts_of(supi).remove(0);

    let body = stand_in.establishment_bodies().remove(0);
    let pdrs = create_pdrs(&body);
    let mut ids = Vec::from_iter(pdrs.iter().map(|p| id_of(p, ie::PDR_ID)));
    ids.sort();
    assert_eq!(ids, [1, 2, 6, 7, 8, 9]);
    let arp = [0, 136, 0, 2, 8, 6];
    for (id, filters) in [
        (1, vec![]),
        (2, vec![]),
        (6, vec![&arp[..]]),
        (7, vec![&arp]),
        (8, vec![]),
        (9, vec![]),
    ] {
        let pdr = pdrs.iter().find(|p| id_of(p, ie::PDR_ID) == id).unwrap();
        let pdi = find_ie(pdr, ie::PDI).unwrap();
        assert_eq!(all_of(pdi, 132), filters, "PDR {id}");
        let application = (id > 7).then_some(&b"ipv6-neighbour-solicitation"[..]);
        assert_eq!(find_ie(pdi, ie::APPLICATION_ID), application, "PDR {id}");
    }
    for id in [1, 2] {
        let fars = all_of(&body, ie::CREATE_FAR);
        let far = fars.iter().find(|f| u32_of(find_ie(f, ie::FAR_ID)) == id);
        let to = find_ie(far.unwrap(), ie::FORWARDING_PARAMETERS).unwrap();
        assert_eq!(find_ie(to, ie::PROXYING), Some(&[3][..]), "FAR {id}");
    }

    stand_in.clear_seen();
    let limit = json!({
        "sessRules": { "s": { "sessRuleId": "s", "refUmData": "month" } },
        "umDecs": { "month": { "umId": "month", "volumeThreshold": 5000 } },
        "policyCtrlReqTriggers": ["US_RE"],
    });
    let body = json!({ "smPolicyDecision": limit }).to_string();
    let request = SbiRequest::post("/").with_body(body, "application/json");
    let answer = handle_sm_policy_notify(&reference, &request).await;
    assert!((200..300).contains(&answer.status));
    let of_pdr = |id: u16| {
        let bodies = stand_in.modification_bodies();
        let updates = bodies.iter().flat_map(|b| all_of(b, 9));
        let mut updates = updates.filter(|u| id_of(u, ie::PDR_ID) == id);
        let urrs = all_of(updates.next()?, ie::URR_ID).into_iter();
        Some(Vec::from_iter(urrs.map(|u| u32_of(Some(u)))))
    };
    until("the limit at the UPF", || of_pdr(1).is_some()).await;
    for id in [6, 8] {
        assert_eq!(of_pdr(id), Some(vec![1, 0x101, 2]));
        assert_eq!(of_pdr(id + 1), Some(vec![1, 0x101]));
    }

    // A QER of its own for the default flow, too.
    let mut wanted = policy::PolicyDecision::config_default();
    wanted.def_five_qi = 1;
    let rates = json!({ "gbrUl": "1 Mbps", "gbrDl": "1 Mbps" });
    wanted.def_rates.merge(&rates);
    let change = default_flow::modification(Some(&binding), &wanted, binding.qfi);
    let mut changed = change.update_pdr_qers.clone();
    changed.sort();
    assert_eq!(changed, [1, 2, 6, 7, 8, 9].map(|pdr| (pdr, vec![2])));
    std::env::remove_var("PCF_URI");
    pcf.server.stop().await.ok();
}

fn frame(to: [u8; 6], from: [u8; 6]) -> Vec<u8> {
    [&to[..], &from, &[0x88, 0xB5], b"payload"].concat()
}

/// The whole way with a real UPF: the UE asks for the session, its frames go out to the
/// network of the DNN and the answers come back, also after a change of the gNB; the PCF hears
/// of its address; another address of the UE is dropped; and with the session all of it ends.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_go_both_ways_through_a_real_upf_3509() {
    const TEST: &str = "frames_go_both_ways_through_a_real_upf_3509";
    if ![44, 45].into_iter().all(|net| has_net(net, TEST)) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    iupf::set(None);
    let _config = Configured::new(POOL, BESIDE);
    let _none = NoSettings;
    settings("[{dnn: internet, arp_proxy: true, nd_proxy: true}]");
    let (srv, _, answer, _) = udm_answering().await;
    let data = json!({
        "pduSessionTypes": { "defaultSessionType": "ETHERNET" },
        "allowedMacAddresses": ["02-00-00-00-00-0A"],
    });
    *answer.lock().unwrap() = configured("internet", data.clone());
    let policy = json!({ "smPolicyId": "p-3509", "policyCtrlReqTriggers": ["UE_MAC_CH"] });
    let pcf = Pcf::new(policy).await;

    let (tap, lan) = std::os::unix::net::UnixDatagram::pair().unwrap();
    tap.set_nonblocking(true).unwrap();
    let lan = tokio::net::UnixDatagram::from_std({
        lan.set_nonblocking(true).unwrap();
        lan
    })
    .unwrap();
    let upf = super::iupf_e2e_tests::upf_with_tap(44, "internet", tap.into()).await;
    let n4 = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = Arc::new(PfcpClient::new(n4.clone(), upf.pfcp, [127, 0, 0, 1]));
    let listener = spawn_pfcp_listener(n4, vec![client.clone()]);
    pfcp_path::set_global_pool(vec![client.clone()]);
    client.associate().await.unwrap();
    assert!(client.association().await.ethernet, "MACD");

    let supi = "imsi-001010000035160";
    let made = make(supi, 5, Some(ETHERNET)).await;
    assert_eq!(accept(&made).0, ETHERNET);
    let (reference, binding) = contexts_of(supi).remove(0);
    let (n3, _) = lookup_upf_ul_endpoint(&reference).unwrap();
    let seid = lookup_upf_seid(&reference).unwrap();
    wait_until(|| upf.dp.sessions.find_by_seid(seid).is_some()).await;

    let update = |kind: &str, n2: Vec<u8>| {
        let body = json!({ "n2SmInfoType": kind, "n2SmInfo": { "contentId": "n2SmInfo" } });
        let request = ho_update(&reference, body, Some(n2));
        let reference = reference.clone();
        async move { handle_sm_context_update(&reference, &request).await.status }
    };
    let (socket, ip) = bind_2152(45).await;
    let setup =
        n2_transfer::golden::setup_response_octets((0x901, ip.octets()), &[binding.qfi], &[]);
    assert_eq!(update("PDU_RES_SETUP_RSP", setup).await, 200);

    let wait = Duration::from_secs(10);
    // The next frame on this TEID of the gNB.
    async fn at_gnb(socket: &tokio::net::UdpSocket, teid: u32) -> Vec<u8> {
        let mut buf = [0u8; 2048];
        loop {
            let n = socket.recv(&mut buf).await.unwrap();
            if buf[1] == 0xFF && buf[4..8] == teid.to_be_bytes() {
                // After the header, its options and the PDU Session Container.
                return buf[16..n].to_vec();
            }
        }
    }
    let sends = |socket: &tokio::net::UdpSocket, inner: &[u8]| {
        let packet = from_gnb(n3, binding.qfi, inner);
        socket.try_send_to(&packet, (upf.ip, 2152).into()).unwrap();
    };
    let mut buf = [0u8; 2048];

    sends(&socket, &frame(HOST, A));
    let n = tokio::time::timeout(wait, lan.recv(&mut buf)).await;
    let n = n.expect("the frame of the UE").unwrap();
    assert_eq!(buf[..n], frame(HOST, A));
    lan.send(&frame(A, HOST)).await.unwrap();
    let got = tokio::time::timeout(wait, at_gnb(&socket, 0x901)).await;
    assert_eq!(got.expect("the answer"), frame(A, HOST));
    // The UPF reports it, and the SMF tells the PCF.
    let hears = || !pcf.updates.lock().unwrap().is_empty();
    wait_until(hears).await;
    assert_eq!(pcf.gets(1).await, [told(Some("02-00-00-00-00-0A"), None)]);

    // Not an address that it may have: the next frame that comes out is the one after it.
    sends(&socket, &frame(HOST, B));
    sends(&socket, &frame([0xFF; 6], A));
    let n = tokio::time::timeout(wait, lan.recv(&mut buf)).await;
    let n = n.expect("the broadcast").unwrap();
    assert_eq!(buf[..n], frame([0xFF; 6], A));

    // Another gNB.
    let (target, ip) = bind_2152(45).await;
    let switch = n2_transfer::golden::path_switch_request_octets(
        (0x902, ip.octets()),
        &[binding.qfi],
        false,
    );
    assert_eq!(update("PATH_SWITCH_REQ", switch).await, 200);
    lan.send(&frame(A, HOST)).await.unwrap();
    let got = tokio::time::timeout(wait, at_gnb(&target, 0x902)).await;
    assert_eq!(got.expect("at the target"), frame(A, HOST));

    // #3554: the UPF answers an ARP request for the UE, as the first rules of the SMF had it.
    let arp = |to: [u8; 6], op, from: ([u8; 6], u8), of: ([u8; 6], u8)| {
        let head = [&to[..], &from.0, &[8, 6, 0, 1, 8, 0, 6, 4, 0, op]].concat();
        let ip = |last| [192, 0, 2, last];
        [&head[..], &from.0, &ip(from.1), &of.0, &ip(of.1)].concat()
    };
    let asks = |from, for_ip| arp([0xFF; 6], 1, from, ([0; 6], for_ip));
    sends(&socket, &asks((A, 1), 9));
    let n = tokio::time::timeout(wait, lan.recv(&mut buf)).await;
    let n = n.expect("the request of the UE").unwrap();
    assert_eq!(buf[..n], asks((A, 1), 9));
    lan.send(&asks((HOST, 9), 1)).await.unwrap();
    let n = tokio::time::timeout(wait, lan.recv(&mut buf)).await;
    let n = n.expect("the answer of the UPF").unwrap();
    assert_eq!(buf[..n], arp(HOST, 2, (A, 1), (HOST, 9)));
    // The next frame that the UE gets is the one after the request.
    lan.send(&frame(A, HOST)).await.unwrap();
    let got = tokio::time::timeout(wait, at_gnb(&target, 0x902)).await;
    assert_eq!(got.expect("the frame after it"), frame(A, HOST));

    release(&reference).await;
    side_effects_settled().await;
    wait_until(|| upf.dp.sessions.find_by_seid(seid).is_none()).await;

    // The UPF has no TAP device for another DNN.
    *answer.lock().unwrap() = configured("office", data);
    types("[{allowed: [ETHERNET]}]");
    let mut request = create(supi, 6, Some(ETHERNET), "INITIAL_REQUEST");
    let body = request.http.content.as_deref().unwrap();
    let mut body: Value = serde_json::from_str(body).unwrap();
    body["dnn"] = "office".into();
    request.http.content = Some(body.to_string());
    let refused = handle_sm_context_create(&request).await;
    assert_eq!(outcome(&refused).2, Some(26));
    assert!(short_timer(&refused));

    std::env::remove_var("PCF_URI");
    listener.abort();
    pfcp_path::clear_global_upf_for_test();
    pcf.server.stop().await.ok();
    srv.stop().await.ok();
}
