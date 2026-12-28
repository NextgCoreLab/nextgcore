//! PCC rules with IPv6 addresses, at the UPF and for the UE (#3783). The last test has a real UPF and
//! packets.

use super::ipv6_sessions::{create, from_gnb, udp, Configured, Gnb, RealUpf, BOTH, POOLS};
use super::iupf_e2e_tests::{bind_2152, has_net, n6_read};
use super::pcc_rules::created_pdr;
use super::qos_flows::{own, Session};
use super::ue_qos_request::{flow_ie, VOICE};
use super::*;
use n4_build::pfcp_ie::{REMOVE_PDR, REMOVE_QER, SDF_FILTER, UE_IP_ADDRESS, UPDATE_QER};
use policy::pdu_session_type::{IPV4V6, IPV6};
use serde_json::{json, Value};
use std::net::Ipv6Addr;

const V4: [u8; 4] = [10, 45, 0, 2];
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x45, 1, 0, 0, 0, 0);
/// Both directions of a call with a server, and with another one.
const SERVER: &str = "permit out 17 from 2001:db8:99::1 5004 to assigned";
const OTHER: &str = "permit out 17 from 2001:db8:98::/48 5004 to assigned";

/// The packet filter contents of [`SERVER`] and [`OTHER`] (TS 24.501 Table 9.11.4.13.1): the
/// remote address with its prefix length, the protocol and the remote port.
fn contents(subnet: u8, host: u8, length: u8) -> Vec<u8> {
    let mut address = [0; 16];
    address[..6].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, subnet]);
    address[15] = host;
    [&[0x21][..], &address, &[length, 0x30, 17, 0x50, 0x13, 0x8C]].concat()
}

/// The QoS rule that creates the one filter `contents`, at precedence 101.
fn qos_rule(qri: u8, qfi: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len() as u8;
    [
        &[qri, 0, len + 5, 0x21, 0x31, len][..],
        contents,
        &[101, qfi],
    ]
    .concat()
}

fn has(message: &[u8], part: &[u8]) -> bool {
    message.windows(part.len()).any(|w| w == part)
}

fn call(flow: &str) -> Value {
    let rates = json!({ "gbrUl": "1 Mbps", "gbrDl": "1 Mbps" });
    let mut decision = own("A", 101, "BIDIRECTIONAL", 1, rates);
    decision["pccRules"]["A"]["flowInfos"][0]["flowDescription"] = json!(flow);
    decision
}

async fn session(psi: u8, v4: [u8; 4], v6: Option<Ipv6Addr>) -> Session {
    let s = Session::new(psi).await;
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let mut bindings = ctx.policy_bindings.write().unwrap();
    let b = bindings.get_mut(&s.rig.reference).unwrap();
    (b.ue_ip, b.ue_ipv6) = (v4, v6);
    drop(bindings);
    s
}

/// The PDR `id` that `n4` creates is for the UE's prefix and for the packets of `flow`.
fn assert_pdr(n4: &[u8], id: u16, flow: &str) {
    let (pdi, _, _) = created_pdr(n4, id).unwrap_or_else(|| panic!("no PDR {id:#x}"));
    let of = |ie: u16| &pdi.iter().find(|(t, _)| *t == ie).expect("the IE").1;
    assert!(has(of(UE_IP_ADDRESS), &V6.octets()), "{pdi:02x?}");
    assert!(has(of(SDF_FILTER), flow.as_bytes()), "{pdi:02x?}");
}

/// A rule with an IPv6 address is enforced on a session with IPv6: it has PDRs at the UPF and a
/// packet filter at the UE. Its gate, its flow and its end follow the PCF.
#[tokio::test]
async fn a_rule_with_an_ipv6_address_is_enforced_3783() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    for (psi, v4) in [(70, V4), (71, [0; 4])] {
        let s = session(psi, v4, Some(V6)).await;
        let (_, reports, n4) = s.rig.notify(call(SERVER)).await;
        assert!(reports.is_null(), "{reports}");
        assert_pdr(&n4, 0x200, SERVER);
        assert_pdr(&n4, 0x400, SERVER);
        let (n1, _) = s.next_transfer().await;
        let qfi = s.qfis()[0];
        let qri = s.rig.binding().pcc_sdf[0].ue.as_ref().unwrap().qri;
        let expected = qos_rule(qri, qfi, &contents(0x99, 1, 128));
        assert!(has(&n1, &expected), "{n1:02x?}\n{expected:02x?}");
        s.confirmed().await;

        for (status, gates) in [
            ("ENABLED-DOWNLINK", (true, false)),
            ("ENABLED", (false, false)),
        ] {
            let gate = json!({ "traffContDecs": { "t-A": { "flowStatus": status } } });
            let (_, reports, n4) = s.rig.notify(gate).await;
            assert!(reports.is_null(), "{reports}");
            assert_eq!(qers_2315(&n4, UPDATE_QER)[0].0, 0x200);
            assert!(removed_ids_2315(&n4, REMOVE_PDR).is_empty(), "{status}");
            let rule = &s.rig.binding().pcc_sdf[0];
            assert_eq!((rule.ul_closed, rule.dl_closed), gates, "{status}");
        }

        let moved = json!({ "pccRules": { "A": { "flowInfos": [
            { "flowDescription": OTHER, "flowDirection": "BIDIRECTIONAL" },
        ] } } });
        let (reports, n4, n1, _) = s.notify(moved).await;
        assert!(reports.is_null(), "{reports}");
        assert_eq!(removed_ids_2315(&n4, REMOVE_PDR), [0x200, 0x400]);
        assert_pdr(&n4, 0x201, OTHER);
        assert_pdr(&n4, 0x401, OTHER);
        assert!(has(&n1, &contents(0x98, 0, 48)), "{n1:02x?}");
        s.confirmed().await;

        let (_, n4, n1, _) = s.notify(json!({ "pccRules": { "A": null } })).await;
        assert!(removed_ids_2315(&n4, REMOVE_QER).contains(&0x200));
        assert_eq!(removed_ids_2315(&n4, REMOVE_PDR), [0x201, 0x401]);
        assert!(has(&n1, &[qri, 0, 1, 0x40]), "{n1:02x?}");
        assert!(s.rules().is_empty() && s.qfis().is_empty());
        s.confirmed().await;
        s.end().await;
    }
}

/// The UE asks for a flow with an IPv6 address, and gets its own filter back.
#[tokio::test]
async fn a_ue_asks_for_a_flow_with_an_ipv6_address_3783() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = session(72, V4, Some(V6)).await;
    s.rig.answer(200, call(SERVER));
    let asked = qos_rule(0, 0, &contents(0x99, 1, 128));
    let ie = [&[0x7A, 0, asked.len() as u8][..], &asked].concat();
    let (status, n1) = s.asks(7, &[ie, flow_ie(&VOICE)].concat()).await;
    assert_eq!(status, 200, "{n1:02x?}");
    let update = s.rig.updates(1).await;
    assert_eq!(
        update[0]["ueInitResReq"]["packFiltInfo"],
        json!([{ "packFiltCont": SERVER, "flowDirection": "BIDIRECTIONAL" }])
    );
    assert!(has(&n1, &contents(0x99, 1, 128)), "{n1:02x?}");
    s.confirmed().await;
    s.end().await;
}

/// A UE without IPv6 that asks for it gets no rule: the one of the PCF is not enforced.
#[tokio::test]
async fn a_ue_without_ipv6_gets_no_rule_with_an_ipv6_address_3783() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let s = session(73, V4, None).await;
    s.rig.answer(200, call(SERVER));
    let asked = qos_rule(0, 0, &contents(0x99, 1, 128));
    let ie = [&[0x7A, 0, asked.len() as u8][..], &asked].concat();
    let (status, n1) = s.asks(7, &[ie, flow_ie(&VOICE)].concat()).await;
    assert_eq!((status, n1[3]), (403, 0xCA), "{n1:02x?}");
    let (_, reports, _) = s.rig.notify(call(SERVER)).await;
    assert_eq!(reports[0]["failureCode"], "INCOR_FLOW_INFO", "{reports}");
    assert!(s.rules().is_empty() && s.qfis().is_empty());
    s.end().await;
}

/// With a real UPF: the PCF gives the rule when the session is created, the server's packets are on
/// the QoS flow of the rule and those of another one on the default flow. The uplink of the rule
/// stops with its gate, and that alone.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_packets_follow_a_rule_through_a_real_upf_3783() {
    const TEST: &str = "ipv6_packets_follow_a_rule_through_a_real_upf_3783";
    if ![41, 42, 43].into_iter().all(|net| has_net(net, TEST)) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    let _sdf = pcc_sdf::EnforcementForTest::on();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    iupf::set(None);
    let _config = Configured::new(POOLS, BOTH);
    let real = RealUpf::start().await;
    let upf = &real.upf;
    let (mut policy, _) = pcfd_create_answer_2315(true);
    policy::merge_patch(&mut policy, &call(SERVER));
    let pcf = stub_pcf_2315(policy).await;
    for (n, requested) in [(1, IPV4V6), (2, IPV6)] {
        let supi = format!("imsi-00101000003783{n}");
        let request = create(&supi, 5, Some(requested), "INITIAL_REQUEST");
        assert_eq!(handle_sm_context_create(&request).await.status, 201);
        let (reference, binding) = super::session_release::contexts_of(&supi).remove(0);
        let own = binding.pcc_sdf.iter().find(|r| r.rule_id == "A");
        let own = own.expect("the rule").flow.expect("its flow").qfi;
        let (n3, _) = lookup_upf_ul_endpoint(&reference).unwrap();
        let (socket, ip) = bind_2152(42).await;
        let gnb = Gnb(socket, ip, 0x900 + n);
        let end = (gnb.2, gnb.1.octets());
        let setup = n2_transfer::golden::setup_response_octets(end, &[binding.qfi, own], &[]);
        let transfer = json!({
            "n2SmInfoType": "PDU_RES_SETUP_RSP", "n2SmInfo": { "contentId": "n2SmInfo" },
        });
        let request = ho_update(&reference, transfer, Some(setup));
        let answer = handle_sm_context_update(&reference, &request).await;
        assert_eq!(answer.status, 200);

        let ue = Ipv6Addr::from_bits(binding.ue_ipv6.unwrap().to_bits() | 0x1234_5678);
        let [server, other]: [Ipv6Addr; 2] =
            ["2001:db8:99::1", "2001:db8:99::2"].map(|a| a.parse().unwrap());
        for (from, qfi) in [(server, own), (other, binding.qfi)] {
            let packet = udp(from, ue);
            let written = unsafe { libc::write(upf.n6.1, packet.as_ptr().cast(), packet.len()) };
            assert_eq!(written, packet.len() as isize);
            assert_eq!(gnb.gets_on_flow(&packet).await, qfi, "from {from}");
        }

        {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let mut bindings = ctx.policy_bindings.write().unwrap();
            let token = test_callback_token(&format!("smp-{reference}"));
            bindings.get_mut(&reference).unwrap().sm_policy_notify_token = Some(token);
        }
        for (status, passes) in [("ENABLED-DOWNLINK", false), ("ENABLED", true)] {
            let gate = json!({ "traffContDecs": { "t-A": { "flowStatus": status } } });
            let notify = SbiRequest::post(sm_policy_notify_path(&reference, "update")).with_body(
                json!({ "smPolicyDecision": gate }).to_string(),
                "application/json",
            );
            assert_eq!(
                smf_sbi_request_handler(notify).await.status,
                204,
                "{status}"
            );
            for (to, qfi, passes) in [(server, own, passes), (other, binding.qfi, true)] {
                let mut packet = udp(ue, to);
                // To the port 5004 of the rule.
                packet[40..44].rotate_left(2);
                let datagram = from_gnb(n3, qfi, &packet);
                gnb.0.send_to(&datagram, (upf.ip, 2152)).await.unwrap();
                let out = n6_read(upf.n6.1).await;
                assert_eq!(out, passes.then_some(packet), "{status} to {to}");
            }
        }
        let released = handle_sm_context_release(&reference, None).await;
        assert_eq!(released.status, 204);
        side_effects_settled().await;
    }
    std::env::remove_var("PCF_URI");
    pcf.stop().await.ok();
    real.stop().await;
}
