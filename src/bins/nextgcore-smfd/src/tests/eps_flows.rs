//! The EPS bearers of the QoS flows besides the default one (#3801). The last test has a real UPF
//! and packets.

use super::eps_transfer::{container, PGW_C};
use super::ipv6_pdn_connections::Sgw;
use super::ipv6_sessions::{create, from_gnb, udp, Configured, Gnb, RealUpf, POOLS, V6_ONLY};
use super::iupf_e2e_tests::{bind_2152, has_net, n6_read};
use super::moves_back_to_5gs::{acknowledge, connection, ends, prepare, GNB};
use super::moves_to_eps::{ends_settled, goes_to, session_of};
use super::session_modification::part;
use super::session_release::{contexts_of, sent, until, Posts};
use super::*;
use crate::eps_flows::{bearers, contexts};
use crate::eps_transfer::Asked;
use crate::pfcp_path::stand_in::{self, StandInUpf};
use crate::qos_flow::QosFlow;
use n2_transfer::golden;
use n4_build::pfcp_ie as ie;
use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2IeType, Gtp2PdnConnectionIe};
use nextgcore_ngap_gen::generated as g;
use policy::pdu_session_type::{IPV4, IPV6};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::Mutex;
use std::time::Duration;

const MAPPED: u8 = gsm_build::IEI_MAPPED_EPS_BEARER_CONTEXTS;

/// An AMF with the EPS bearer identities 5 to 15 of one UE, which assigns the lowest free one.
pub(super) struct Amf {
    server: nextgcore_sbi::server::SbiServer,
    pub(super) port: u16,
    posts: Posts,
    /// The priority level that each identity in use was assigned for.
    held: Arc<Mutex<BTreeMap<u8, u64>>>,
    /// How many it has at most.
    has: Arc<AtomicUsize>,
    /// How long it takes for an assignment, in ms.
    takes: Arc<AtomicU64>,
    /// The N1 and the N2 part of each N1N2MessageTransfer.
    transfers: Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>>,
    /// How long it takes to answer one, in ms.
    pub(super) transfer_takes: Arc<AtomicU64>,
}

fn assign(held: &mut BTreeMap<u8, u64>, has: usize, body: &Value) -> SbiResponse {
    let list = |name: &str| body[name].as_array().cloned().unwrap_or_default();
    let mut now = held.clone();
    for ebi in list("releasedEbiList") {
        now.remove(&(ebi.as_u64().unwrap() as u8));
    }
    for entry in list("modifiedEbiList") {
        let ebi = entry["epsBearerId"].as_u64().unwrap() as u8;
        let level = entry["arp"]["priorityLevel"].as_u64().unwrap();
        *now.get_mut(&ebi).expect("one that it assigned") = level;
    }
    let (mut assigned, mut failed) = (Vec::new(), Vec::new());
    for arp in list("arpList") {
        let free = (5..=15).find(|e| !now.contains_key(e));
        match free.filter(|_| now.len() < has) {
            Some(ebi) => {
                now.insert(ebi, arp["priorityLevel"].as_u64().unwrap());
                assigned.push(json!({ "epsBearerId": ebi, "arp": arp }));
            }
            None => failed.push(arp),
        }
    }
    if assigned.is_empty() && !failed.is_empty() {
        // Then it does nothing of the request.
        return SbiResponse::with_status(403);
    }
    *held = now;
    SbiResponse::with_status(200)
        .with_json_body(&json!({ "pduSessionId": 5, "assignedEbiList": assigned }))
        .unwrap()
}

impl Amf {
    async fn new() -> Self {
        let posts = Posts::default();
        let held: Arc<Mutex<BTreeMap<u8, u64>>> = Default::default();
        let (has, takes) = (Arc::new(AtomicUsize::new(11)), Arc::new(AtomicU64::new(0)));
        let transfers: Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>> = Default::default();
        let shared = (posts.clone(), held.clone(), has.clone(), takes.clone());
        let sink = transfers.clone();
        let transfer_takes = Arc::new(AtomicU64::new(0));
        let shared_time = transfer_takes.clone();
        let answer = move |req: SbiRequest| {
            let (posts, held, has, takes) = shared.clone();
            let sink = sink.clone();
            let transfer_takes = shared_time.clone();
            async move {
                let part = |kind: &str| {
                    let mut parts = req.http.parts.iter();
                    let of = |c: &Option<String>| c.as_deref().unwrap_or("").contains(kind);
                    let found = parts.find(|p| of(&p.content_type));
                    found.map(|p| p.data.to_vec()).unwrap_or_default()
                };
                let body = req.http.content.as_deref().unwrap_or("null");
                let body: Value = serde_json::from_str(body).unwrap_or_default();
                let uri = req.header.uri.clone();
                posts.lock().unwrap().push((uri.clone(), body.clone()));
                if uri.ends_with("/n1-n2-messages") {
                    sink.lock().unwrap().push((part("5gnas"), part("ngap")));
                    let slow = Duration::from_millis(transfer_takes.load(Ordering::SeqCst));
                    tokio::time::sleep(slow).await;
                    return SbiResponse::with_status(200)
                        .with_json_body(&json!({ "cause": "N1_N2_TRANSFER_INITIATED" }))
                        .unwrap();
                }
                if !uri.ends_with("/assign-ebi") {
                    return SbiResponse::with_status(204);
                }
                let answer = assign(&mut held.lock().unwrap(), has.load(Ordering::SeqCst), &body);
                tokio::time::sleep(Duration::from_millis(takes.load(Ordering::SeqCst))).await;
                answer
            }
        };
        let (server, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(answer).await;
        Self {
            server,
            port: at.port(),
            posts,
            held,
            has,
            takes,
            transfers,
            transfer_takes,
        }
    }

    /// The identities in use, with the priority levels.
    pub(super) fn held(&self) -> Vec<(u8, u64)> {
        let held = self.held.lock().unwrap();
        held.iter().map(|(ebi, level)| (*ebi, *level)).collect()
    }

    /// The assignment requests since the last call.
    pub(super) fn asked(&self) -> Vec<Value> {
        let mut asked = sent(&self.posts, "/assign-ebi");
        for released in asked
            .iter_mut()
            .filter_map(|b| b.get_mut("releasedEbiList"))
        {
            let list = released.as_array_mut().unwrap();
            list.sort_by_key(|ebi| ebi.as_u64());
        }
        self.posts.lock().unwrap().clear();
        asked
    }

    pub(super) fn no_transfer(&self) -> bool {
        self.transfers.lock().unwrap().is_empty()
    }

    /// The next N1 and N2 for the UE and the NG-RAN.
    pub(super) async fn transfer(&self) -> (Vec<u8>, Vec<u8>) {
        until("a transfer", || !self.transfers.lock().unwrap().is_empty()).await;
        self.transfers.lock().unwrap().remove(0)
    }
}

/// The SMF with its peers. The test holds `PROCESS_STATE_TEST_LOCK`.
pub(super) struct Net {
    pub(super) upf: StandInUpf,
    pub(super) sgw: Sgw,
    pub(super) amf: Amf,
    pcf: nextgcore_sbi::server::SbiServer,
    _rules: pcc_sdf::EnforcementForTest,
}

impl Net {
    /// The PCF has `decision` for each new session.
    pub(super) async fn new(decision: Value) -> Self {
        Self::with_upf(decision, stand_in::associated_upf().await).await
    }

    async fn with_upf(decision: Value, upf: StandInUpf) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        eps_iwk::set_for_test(true);
        Self {
            upf,
            sgw: Sgw::new().await,
            amf: Amf::new().await,
            pcf: stub_pcf_2315(decision).await,
            _rules: pcc_sdf::EnforcementForTest::on(),
        }
    }

    pub(super) async fn end(self) {
        std::env::remove_var("PCF_URI");
        self.pcf.stop().await.ok();
        self.amf.server.stop().await.ok();
    }

    /// A PCF notification with `decision`, and what the UPF is asked for its rules.
    pub(super) async fn notify(&self, reference: &str, decision: Value) -> Vec<Vec<u8>> {
        let token = format!("smp-{reference}");
        crate::session_modification::update_binding(reference, |b| {
            b.sm_policy_notify_token = Some(test_callback_token(&token));
        });
        self.upf.clear_seen();
        let resp = smf_sbi_request_handler(policy_notify_1387(reference, decision)).await;
        assert!(resp.status < 300, "{}", resp.status);
        // The first is the Session-AMBR's.
        self.upf.modification_bodies().split_off(1)
    }
}

pub(super) async fn release(reference: &str) {
    cancel_gsm_timer_for_test(reference);
    let released = handle_sm_context_release(reference, None).await;
    assert_eq!(released.status, 204);
    ends_settled().await;
}

/// Session `psi` of the type `requested`: the AMF's answer.
async fn created(supi: &str, psi: u8, requested: u8, amf: u16) -> SbiResponse {
    let mut request = create(supi, psi, Some(requested), "INITIAL_REQUEST");
    let body = request.http.content.as_deref().unwrap();
    let mut body: Value = serde_json::from_str(body).unwrap();
    body["smContextStatusUri"] = format!("http://127.0.0.1:{amf}/status").into();
    request.http.content = Some(body.to_string());
    handle_sm_context_create(&request).await
}

/// The same, with its SM context reference and its N1 and N2.
pub(super) async fn established(supi: &str, amf: &Amf) -> (String, Vec<u8>, Vec<u8>) {
    let resp = created(supi, 5, IPV4, amf.port).await;
    assert_eq!(resp.status, 201);
    ends_settled().await;
    let reference = contexts_of(supi).remove(0).0;
    mark_up_cnx_state(&reference, context::UpCnxState::Activated);
    let n1 = part(&resp, "n1SmMsg").unwrap().to_vec();
    (reference, n1, part(&resp, "n2SmInfo").unwrap().to_vec())
}

pub(super) fn binding(reference: &str) -> context::PolicyBinding {
    lookup_policy_binding(reference).unwrap()
}

/// The EPS bearer identity of each flow, in the order of the QFIs.
pub(super) fn ebis(reference: &str) -> Vec<Option<u8>> {
    let mut flows = binding(reference).qos_flows;
    flows.sort_by_key(|f| f.qfi);
    flows.iter().map(|f| f.ebi).collect()
}

/// PCC rule `id` for the packets from UDP port `port` of a server, on a QoS flow with this 5QI
/// and ARP priority level.
pub(super) fn rule(
    id: &str,
    precedence: u32,
    port: u16,
    (five_qi, level): (u8, u8),
    rates: Value,
) -> Value {
    let flow = format!("permit out 17 from 192.0.2.1 {port} to assigned");
    let mut qos = json!({
        "qosId": format!("q-{id}"), "5qi": five_qi,
        "arp": { "priorityLevel": level, "preemptCap": "MAY_PREEMPT",
            "preemptVuln": "NOT_PREEMPTABLE" },
    });
    policy::merge_patch(&mut qos, &rates);
    json!({
        "pccRules": { id: {
            "pccRuleId": id, "precedence": precedence,
            "flowInfos": [{ "flowDescription": flow, "flowDirection": "BIDIRECTIONAL" }],
            "refQosData": [format!("q-{id}")],
        }},
        "qosDecs": { format!("q-{id}"): qos },
    })
}

pub(super) fn voice(precedence: u32) -> Value {
    let rates = json!({
        "gbrUl": "64 Kbps", "gbrDl": "2 Mbps", "maxbrUl": "128 Kbps", "maxbrDl": "300 Mbps",
    });
    rule("voice", precedence, 5000, (1, 2), rates)
}

pub(super) fn video(precedence: u32) -> Value {
    rule("video", precedence, 5002, (7, 5), json!({}))
}

/// The same with a second packet filter, for UDP port `port`.
fn and_port(mut rule: Value, id: &str, port: u16) -> Value {
    let flow = format!("permit out 17 from 192.0.2.1 {port} to assigned");
    let more = json!({ "flowDescription": flow, "flowDirection": "BIDIRECTIONAL" });
    let flows = &mut rule["pccRules"][id]["flowInfos"];
    flows.as_array_mut().unwrap().push(more);
    rule
}

/// The PCF's answer with these rules, for a session with 5QI 9 and ARP priority level 8.
pub(super) fn with(rules: &[Value]) -> Value {
    let (mut all, _) = pcfd_session_2315(5);
    rules.iter().for_each(|r| policy::merge_patch(&mut all, r));
    all
}

/// The mapped contexts in a 5GSM message: operation and EPS parameters by identity.
pub(super) fn mapped(message: &[u8]) -> BTreeMap<u8, (u8, Vec<(u8, Vec<u8>)>)> {
    let mut out = BTreeMap::new();
    let mut rest = value(message, MAPPED).unwrap_or_default();
    while !rest.is_empty() {
        let len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        let context: Vec<u8> = rest.drain(..3 + len).collect();
        let (mut at, mut parameters) = (4, Vec::new());
        while at < context.len() {
            let end = at + 2 + usize::from(context[at + 1]);
            parameters.push((context[at], context[at + 2..end].to_vec()));
            at = end;
        }
        assert_eq!(usize::from(context[3] & 0xF), parameters.len());
        out.insert(context[0] >> 4, (context[3] >> 6, parameters));
    }
    out
}

/// The IE `iei` of an accept or a command, both of which have a 2-octet length there.
fn value(message: &[u8], iei: u8) -> Option<Vec<u8>> {
    let mut at = match message[3] {
        0xC2 => {
            let rules = usize::from(u16::from_be_bytes([message[5], message[6]]));
            8 + rules + usize::from(message[7 + rules])
        }
        _ => 4,
    };
    while at < message.len() {
        let (head, len) = match message[at] {
            0x80.. => (1, 0),
            0x59 => (1, 1),
            0x70..=0x7F => {
                let len = u16::from_be_bytes([message[at + 1], message[at + 2]]);
                (3, usize::from(len))
            }
            _ => (2, usize::from(message[at + 1])),
        };
        if message[at] == iei {
            return Some(message[at + head..at + head + len].to_vec());
        }
        at += head + len;
    }
    None
}

/// The EPS bearer identity in each QoS flow description of a message, by QFI.
pub(super) fn described(message: &[u8]) -> BTreeMap<u8, Option<u8>> {
    let (mut out, all) = (BTreeMap::new(), value(message, 0x79).unwrap_or_default());
    let mut at = 0;
    while at < all.len() {
        let (qfi, parameters) = (all[at], all[at + 2] & 0x3F);
        at += 3;
        let mut ebi = None;
        for _ in 0..parameters {
            if all[at] == 7 {
                ebi = Some(all[at + 2] >> 4);
            }
            at += 2 + usize::from(all[at + 1]);
        }
        out.insert(qfi, ebi);
    }
    out
}

/// The PDN connection that the MME gets, and with it the TFT of each bearer.
pub(super) fn moved(reference: &str, asked: &Asked) -> BTreeMap<u8, (Vec<u8>, Option<Vec<u8>>)> {
    let octets = container(&retrieve_sm_context(reference, asked, PGW_C));
    let ie = Gtp2PdnConnectionIe::from_container(&octets).unwrap();
    let pdn = Gtp2PdnConnectionIe::decode(&ie.value).unwrap();
    let all = pdn.bearer_contexts().unwrap();
    let count = all.len();
    let bearer = |b: Gtp2BearerContextIe| {
        let of = |kind: Gtp2IeType| b.get_ie(kind as u8, 0).map(|ie| ie.value.to_vec());
        let tft = of(Gtp2IeType::BearerTft);
        (b.ebi().unwrap(), (of(Gtp2IeType::BearerQos).unwrap(), tft))
    };
    let bearers: BTreeMap<_, _> = all.into_iter().map(bearer).collect();
    assert_eq!(bearers.len(), count, "each once");
    bearers
}

/// The FAR that a request gives each PDR of the kind `ie` (Create or Update PDR).
pub(super) fn far_of(body: &[u8], pdr: u16) -> BTreeMap<u16, u32> {
    let pdrs = flat_ies(body).into_iter().filter(|(kind, _)| *kind == pdr);
    pdrs.filter_map(|(_, pdr)| {
        let ies: BTreeMap<u16, Vec<u8>> = flat_ies(&pdr).into_iter().collect();
        let id = u16::from_be_bytes(ies[&ie::PDR_ID][..].try_into().unwrap());
        let far = ies.get(&ie::FAR_ID)?;
        Some((id, u32::from_be_bytes(far[..].try_into().unwrap())))
    })
    .collect()
}

/// The FARs in the IEs `kind` (Create, Update or Remove FAR) of a request.
pub(super) fn fars(body: &[u8], kind: u16) -> Vec<u32> {
    let all = flat_ies(body).into_iter().filter(|(k, _)| *k == kind);
    let id = |far: Vec<u8>| {
        let ies = flat_ies(&far);
        let (_, id) = ies.into_iter().find(|(k, _)| *k == ie::FAR_ID).unwrap();
        u32::from_be_bytes(id[..].try_into().unwrap())
    };
    let mut all: Vec<u32> = all.map(|(_, far)| id(far)).collect();
    all.sort();
    all
}

/// The downlink PDR of PCC rule `id`.
fn downlink(reference: &str, id: &str) -> u16 {
    let rules = binding(reference).pcc_sdf;
    rules.iter().find(|r| r.rule_id == id).unwrap().dl_pdr_ids[0]
}

pub(super) fn without_bearer(reason: &'static str) -> u64 {
    let mut out = String::new();
    crate::eps_flows::render_metrics(&mut out);
    let series = format!("smf_eps_flows_without_bearer_total{{reason=\"{reason}\"}} ");
    let line = out.lines().find_map(|l| l.strip_prefix(&series));
    line.map_or(0, |n| n.parse().unwrap())
}

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// Each QoS flow of a new session has an EPS bearer. The AMF is asked once for all, and the UE,
/// the NG-RAN and the MME get the same. The AMF has them all back in the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_flows_of_a_new_session_have_eps_bearers_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let video = and_port(video(20), "video", 5003);
    let net = Net::new(with(&[video, voice(21)])).await;
    let (reference, n1, n2) = established("imsi-001010000038011", &net.amf).await;
    let asked = net.amf.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    let levels: Vec<_> = (asked[0]["arpList"].as_array().unwrap().iter())
        .map(|a| a["priorityLevel"].as_u64().unwrap())
        .collect();
    assert_eq!(levels, [8, 2, 5]);
    let own = json!({ "priorityLevel": 2, "preemptCap": "MAY_PREEMPT",
        "preemptVuln": "NOT_PREEMPTABLE" });
    assert_eq!(asked[0]["arpList"][1], own);
    assert_eq!(net.amf.held(), [(5, 8), (6, 2), (7, 5)]);

    let b = binding(&reference);
    let qfi = |five_qi: u8| {
        let mut flows = b.qos_flows.iter();
        flows.find(|f| f.binding.five_qi == five_qi).unwrap().qfi
    };
    let (voice, video) = (qfi(1), qfi(7));
    // The UE: 128 and 64 kbit/s, 300 and 2 Mbit/s (TS 24.301 Table 9.9.4.3.1), then the TFT
    // with packet filters in both directions (TS 24.008 Figure 10.5.144). The second one of the
    // video has the precedence of the voice rule, which has the next one then.
    let filter = |id: u8, precedence: u8, port: u16| {
        let address = [0x10, 192, 0, 2, 1, 255, 255, 255, 255, 0x30, 17, 0x50];
        let head = [0x30 | id, precedence, 14];
        [&head[..], &address, &port.to_be_bytes()].concat()
    };
    let voice_tft = [vec![0x21], filter(0, 22, 5000)].concat();
    let video_tft = [vec![0x22], filter(0, 20, 5002), filter(1, 21, 5003)].concat();
    let rates = vec![1, 0x48, 0xFE, 0x40, 0x97, 0, 0xFA, 0, 0, 0, 11, 0, 0];
    let contexts = mapped(&n1);
    assert_eq!(contexts[&5], (1, vec![(1, vec![9])]));
    assert_eq!(contexts[&6], (1, vec![(1, rates), (3, voice_tft.clone())]));
    assert_eq!(
        contexts[&7],
        (1, vec![(1, vec![7]), (3, video_tft.clone())])
    );
    let of = BTreeMap::from([(b.qfi, Some(5)), (voice, Some(6)), (video, Some(7))]);
    assert_eq!(described(&n1), of);
    // The NG-RAN.
    let flows = n2_transfer::test_view::setup_request(&n2).flows;
    let e_rabs: BTreeMap<_, _> = flows.into_iter().map(|f| (f.0, f.2)).collect();
    assert_eq!(e_rabs, of);
    // The MME: the rates in kbit/s, uplink first (TS 29.274 §8.15).
    let bearers = moved(&reference, &Asked::default());
    assert_eq!(bearers.keys().copied().collect::<Vec<_>>(), [5, 6, 7]);
    let (qos, tft) = &bearers[&6];
    assert_eq!(qos[..2], [2 << 2 | 1, 1]);
    let kbps = |at: usize| {
        qos[at..at + 5]
            .iter()
            .fold(0, |n, b| n << 8 | u64::from(*b))
    };
    assert_eq!([2, 7, 12, 17].map(kbps), [128, 300_000, 64, 2_000]);
    assert_eq!(tft.as_ref(), Some(&voice_tft));
    assert_eq!(bearers[&7].1, Some(video_tft));
    let kept_back = Asked::of(Some(r#"{"notToTransferEbiList":[6]}"#));
    assert_eq!(
        moved(&reference, &kept_back)
            .into_keys()
            .collect::<Vec<_>>(),
        [5, 7]
    );

    release(&reference).await;
    let asked = net.amf.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["releasedEbiList"], json!([5, 6, 7]));
    assert!(net.amf.held().is_empty());
    net.end().await;
}

/// In EPS each bearer has its tunnel at the SGW-U: the downlink of the flow's rules goes there.
/// With the way back to 5GS all of it goes to the gNB, and the next move begins anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_downlink_of_a_flow_follows_its_bearer_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let supi = "imsi-001010000038012";
    let (reference, ..) = established(supi, &net.amf).await;
    let (voice, video) = (downlink(&reference, "voice"), downlink(&reference, "video"));
    let mut flows = binding(&reference).qos_flows;
    flows.sort_by_key(|f| f.ebi);
    let qfis: Vec<u8> = flows.iter().map(|f| f.qfi).collect();
    let own_fars = || binding(&reference).qos_flows.iter().any(|f| f.has_own_far);
    let tunnels = || {
        let bearers = eps_to_5gs::session_bearers(&session_of(&reference)).into_iter();
        bearers
            .map(|b| (b.ebi, b.sgw_s5u_teid))
            .collect::<BTreeMap<_, _>>()
    };
    for time in 0..2 {
        let (octets, teid) = connection(&reference);
        net.upf.clear_seen();
        let all = [(6, 0x3806, HERE), (5, 0x3805, HERE), (7, 0x3807, HERE)];
        // A UPF that does not take it: all is as before, and the SGW-C can ask again.
        net.upf.reject_modification(1);
        let (cause, _) = net.sgw.asked_to_modify_bearers(teid, &all).await;
        assert_eq!((cause, own_fars()), (72, false));
        assert_eq!(tunnels().into_keys().collect::<Vec<_>>(), [5]);
        net.upf.clear_seen();
        let (cause, outcome) = net.sgw.asked_to_modify_bearers(teid, &all).await;
        assert_eq!((cause, outcome), (16, vec![(6, 16), (5, 16), (7, 16)]));
        let bodies = net.upf.modification_bodies();
        assert_eq!(bodies.len(), 1, "one request, so all of it or nothing");
        for teid in [0x3805, 0x3806, 0x3807] {
            assert!(goes_to(&bodies[0], teid, HERE), "{teid:#x}");
        }
        assert_eq!(fars(&bodies[0], ie::UPDATE_FAR), [2]);
        assert_eq!(fars(&bodies[0], ie::CREATE_FAR), [0xA6, 0xA7]);
        let expected = BTreeMap::from([(voice, 0xA6), (video, 0xA7)]);
        assert_eq!(far_of(&bodies[0], ie::UPDATE_PDR), expected);
        let expected = BTreeMap::from([(5, 0x3805), (6, 0x3806), (7, 0x3807)]);
        assert_eq!(tunnels(), expected);

        // Another SGW-U, for one bearer alone.
        net.upf.clear_seen();
        let one = [(6, 0x3816, HERE)];
        let (cause, _) = net.sgw.asked_to_modify_bearers(teid, &one).await;
        let bodies = net.upf.modification_bodies();
        assert_eq!((cause, bodies.len()), (16, 1));
        assert_eq!(fars(&bodies[0], ie::UPDATE_FAR), [0xA6]);
        assert!(goes_to(&bodies[0], 0x3816, HERE));
        assert!(fars(&bodies[0], ie::CREATE_FAR).is_empty());
        assert!(far_of(&bodies[0], ie::UPDATE_PDR).is_empty());
        // And for the default one alone: the others stay.
        let one = [(5, 0x3805, HERE)];
        let (cause, _) = net.sgw.asked_to_modify_bearers(teid, &one).await;
        assert_eq!((cause, tunnels().len()), (16, 3));
        assert!(ebis(&reference).iter().all(Option::is_some));
        // From EPS on to another MME: each bearer once.
        let bearers = moved(&reference, &Asked::default());
        assert_eq!(bearers.into_keys().collect::<Vec<_>>(), [5, 6, 7]);

        let resp = prepare(supi, &octets, json!({})).await;
        assert_eq!(resp.status, 201, "{time}");
        let taken: Vec<_> = [binding(&reference).qfi]
            .iter()
            .chain(&qfis)
            .map(|qfi| (*qfi, false))
            .collect();
        let mut taken = acknowledge(&reference, GNB, &taken).await;
        taken.sort();
        assert_eq!(taken, [5, 6, 7]);
        net.upf.clear_seen();
        assert_eq!(ends(&reference, "COMPLETED").await, 200);
        let bodies = net.upf.modification_bodies();
        assert!(goes_to(&bodies[0], GNB.0, GNB.1.into()));
        let expected = BTreeMap::from([(voice, 2), (video, 2)]);
        assert_eq!(far_of(&bodies[0], ie::UPDATE_PDR), expected);
        assert_eq!(fars(&bodies[0], ie::REMOVE_FAR), [0xA6, 0xA7]);
        assert!(!own_fars());
        assert_eq!(tunnels().len(), 1);
        let mut kept = binding(&reference).qos_flows;
        kept.sort_by_key(|f| f.ebi);
        assert_eq!(kept, flows);
    }
    release(&reference).await;
    assert!(net.amf.held().is_empty());
    net.end().await;
}

/// Another Session-AMBR, 5QI and ARP of the default flow in EPS: the MME gets the default bearer
/// alone, and those of the other flows stay as they are, here and at the UPF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_the_default_flow_leaves_the_other_bearers_3799() {
    use crate::gtp_path::{set_sgw_port_for_test, S5S8_SERVER_FOR_TEST};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    net.sgw.takes_over.set(Some(0x3799));
    set_sgw_port_for_test(Some(net.sgw.port()));
    *S5S8_SERVER_FOR_TEST.lock().unwrap() = Some(net.sgw.pgw.clone());
    let (reference, ..) = established("imsi-001010000038099", &net.amf).await;
    let (_, teid) = connection(&reference);
    let all = [(5, 0x3805, HERE), (6, 0x3806, HERE), (7, 0x3807, HERE)];
    let (cause, _) = net.sgw.asked_to_modify_bearers(teid, &all).await;
    assert_eq!(cause, 16);
    let others = || {
        let mut bearers = eps_to_5gs::session_bearers(&session_of(&reference));
        bearers.retain(|b| b.is_of_qos_flow);
        assert_eq!(bearers.len(), 2);
        // The rule that had the QoS of the default flow gets a flow, without a bearer.
        let mut flows = binding(&reference).qos_flows;
        flows.retain(|f| f.ebi.is_some());
        assert_eq!(flows.len(), 2);
        (format!("{bearers:?}"), flows)
    };
    let before = others();
    let rule = json!({
        "sessRuleId": "s",
        "authSessAmbr": { "uplink": "30 Mbps", "downlink": "60 Mbps" },
        "authDefQos": { "5qi": 8, "arp": { "priorityLevel": 7,
            "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE" } },
    });
    let decision = json!({ "sessRules": { "s": rule } });
    net.notify(&reference, decision).await;
    let asked = net.sgw.is_asked().await;
    assert_eq!(asked.header.message_type, 97);
    let named = asked.get_ies(Gtp2IeType::BearerContext as u8).len();
    let bearer = asked.bearer_context(0).unwrap().unwrap();
    let qos = bearer.bearer_qos().unwrap().unwrap();
    assert_eq!(
        (named, bearer.ebi().unwrap(), qos.qci, qos.pl),
        (1, 5, 8, 7)
    );
    net.sgw.accepts(&asked, teid, 5, (0x3805, HERE)).await;
    let is_told = || !session_of(&reference).qos_changes.is_told_for_test();
    // #3805: the rule that had the QoS of the default flow gets a flow of its own, for which the
    // MME is asked then. It does not take it.
    let asked = net.sgw.is_asked().await;
    assert_eq!(asked.header.message_type, 95);
    net.sgw.answers(&asked, teid, 0, (0, HERE), 94).await;
    until("the answer is taken", is_told).await;
    assert!(net.sgw.has_no_request().await);
    assert_eq!(others(), before);
    for body in net.upf.modification_bodies() {
        for kind in [ie::CREATE_FAR, ie::UPDATE_FAR, ie::REMOVE_FAR] {
            assert!(fars(&body, kind).is_empty());
        }
        assert!(far_of(&body, ie::UPDATE_PDR).is_empty());
    }
    assert_eq!(net.sgw.asked_to_delete(teid).await, 16);
    ends_settled().await;
    net.end().await;
}

/// The UPF does not answer the move to EPS over N26, and may have made it (#3817). The session is in
/// 5GS: once the UPF answers again it buffers the packets of all flows, wherever they went. If
/// the NG-RAN gets them before that, it gets all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_that_the_upf_does_not_answer_is_undone_3817() {
    use context::UpCnxState::{Activated, Deactivated};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let upf = stand_in::associated_upf_timed(Duration::from_millis(200), 1).await;
    let net = Net::with_upf(with(&[voice(20), video(30)]), upf).await;
    let all = [(5, 0x3805, HERE), (6, 0x3806, HERE), (7, 0x3807, HERE)];
    let session = |n: u8| {
        let supi = format!("imsi-00101000003817{n}");
        let amf = &net.amf;
        async move { established(&supi, amf).await.0 }
    };
    let pdrs_of = |reference: &str, voice_far: u32, video_far: u32| {
        BTreeMap::from([
            (downlink(reference, "voice"), voice_far),
            (downlink(reference, "video"), video_far),
        ])
    };
    let is_unknown = |reference: &str| binding(reference).downlink_unknown;
    for (n, state) in [(1, Activated), (2, Deactivated)] {
        let reference = session(n).await;
        mark_up_cnx_state(&reference, state);
        let (_, teid) = connection(&reference);
        net.amf.transfers.lock().unwrap().clear();
        net.upf.reject_modification(1);
        let (cause, _) = net.sgw.asked_to_modify_bearers(teid, &all).await;
        assert_eq!((cause, is_unknown(&reference)), (72, false));

        net.upf.clear_seen();
        net.upf.delay_modifications(1_000);
        let (cause, _) = net.sgw.asked_to_modify_bearers(teid, &all).await;
        assert_eq!((cause, is_unknown(&reference)), (72, true));
        assert!(!session_of(&reference).in_eps());
        net.upf.delay_modifications(0);
        let resent = || net.upf.modification_bodies().len() == 2;
        until("both are there", resent).await;
        net.upf.clear_seen();

        net.upf.client.associate().await.unwrap();
        until("it is known", || !is_unknown(&reference)).await;
        ends_settled().await;
        let bodies = net.upf.modification_bodies();
        assert_eq!(bodies.len(), 1);
        assert_eq!(fars(&bodies[0], ie::UPDATE_FAR), [2]);
        assert_eq!(
            far_of(&bodies[0], ie::UPDATE_PDR),
            pdrs_of(&reference, 2, 2)
        );
        assert!(fars(&bodies[0], ie::REMOVE_FAR).is_empty());
        for teid in [0x3805, 0x3806, 0x3807] {
            assert!(!goes_to(&bodies[0], teid, HERE));
        }
        // The NG-RAN releases what it has.
        let is_told = || net.amf.no_transfer() == (state == Deactivated);
        until("the NG-RAN is told", is_told).await;
        assert_eq!(session_of(&reference).up_cnx_state, Deactivated);
        assert!(ebis(&reference).iter().all(Option::is_some));
        release(&reference).await;
    }

    // The NG-RAN gets the downlink first.
    let reference = session(3).await;
    unknown_downlink::begin(&reference);
    net.upf.clear_seen();
    let (own, seid) = (
        smf_n4_seid_for(&reference),
        lookup_upf_seid(&reference).unwrap(),
    );
    let sent = pfcp_session_modify(own, seid, GNB.0, GNB.1, false, Some(&reference)).await;
    assert!(sent.is_ok() && !is_unknown(&reference));
    let body = net.upf.modification_bodies().remove(0);
    assert!(goes_to(&body, GNB.0, GNB.1.into()));
    assert_eq!(far_of(&body, ie::UPDATE_PDR), pdrs_of(&reference, 2, 2));

    // The SGW-C asks again.
    unknown_downlink::begin(&reference);
    let (_, teid) = connection(&reference);
    let (cause, _) = net.sgw.asked_to_modify_bearers(teid, &all).await;
    assert_eq!((cause, is_unknown(&reference)), (16, false));
    assert!(session_of(&reference).in_eps());
    let body = net.upf.modification_bodies().pop().unwrap();
    let own = pdrs_of(&reference, 0xA6, 0xA7);
    assert_eq!(far_of(&body, ie::UPDATE_PDR), own);
    // In EPS it is for the SGW-C to ask again, not for the SMF.
    net.upf.delay_modifications(1_000);
    let (cause, _) = net
        .sgw
        .asked_to_modify_bearers(teid, &[(5, 0x3815, HERE)])
        .await;
    assert_eq!((cause, is_unknown(&reference)), (72, false));
    net.upf.delay_modifications(0);
    net.upf.client.associate().await.unwrap();
    release(&reference).await;
    net.end().await;
}

/// The MME does not take a bearer, or ends it later: its flow goes on over the default one, with
/// its rules. A change of the rules in EPS keeps to the tunnels, and asks the AMF for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_without_its_bearer_goes_on_over_the_default_one_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let third = rule("third", 40, 5004, (6, 6), json!({}));
    let net = Net::new(with(&[voice(20), video(30), third])).await;
    let (reference, ..) = established("imsi-001010000038013", &net.amf).await;
    assert_eq!(ebis(&reference).iter().flatten().count(), 3);
    let (_, teid) = connection(&reference);
    net.amf.asked();
    let before = without_bearer("mme");
    // Not the third one. Nobody has a bearer 9.
    let asked = [
        (5, 0x3805, HERE),
        (6, 0x3806, HERE),
        (7, 0x3807, HERE),
        (9, 9, HERE),
    ];
    let (cause, outcome) = net.sgw.asked_to_modify_bearers(teid, &asked).await;
    let expected = vec![(5, 16), (6, 16), (7, 16), (9, 64)];
    assert_eq!((cause, outcome), (17, expected));
    let ebi = |five_qi: u8| {
        let flows = binding(&reference).qos_flows.into_iter();
        let mut flows = flows.filter(|f| f.binding.five_qi == five_qi);
        flows.next().map(|f| (f.ebi, f.has_own_far))
    };
    assert_eq!(ebi(1), Some((Some(6), true)));
    assert_eq!(ebi(7), Some((Some(7), true)));
    assert_eq!(ebi(6), Some((None, false)));
    assert_eq!(without_bearer("mme"), before + 1);

    // Another packet filter for the voice, and its rule goes. The rule of the video stays.
    let port = json!([{ "flowDescription": "permit out 17 from 192.0.2.1 5010 to assigned",
        "flowDirection": "BIDIRECTIONAL" }]);
    let change = json!({ "pccRules": { "voice": { "flowInfos": port } } });
    let bodies = net.notify(&reference, change).await;
    let new = downlink(&reference, "voice");
    assert_eq!(far_of(&bodies[0], ie::CREATE_PDR)[&new], 0xA6);
    let gone = json!({ "pccRules": { "voice": null } });
    let bodies = net.notify(&reference, gone).await;
    assert_eq!(fars(&bodies[0], ie::REMOVE_FAR), [0xA6]);
    assert_eq!(ebi(1), None);
    let listed = || eps_to_5gs::session_bearers(&session_of(&reference));
    until("the bearer has gone", || {
        listed().iter().map(|b| b.ebi).collect::<Vec<_>>() == [5, 7]
    })
    .await;
    let bearers = listed();
    // A new one in EPS goes over the default bearer.
    let bodies = net.notify(&reference, voice(20)).await;
    let new = downlink(&reference, "voice");
    assert_eq!(far_of(&bodies[0], ie::CREATE_PDR)[&new], 2);
    assert!(net.amf.asked().is_empty());

    // The MME ends the bearer of the video (TS 23.401 §5.4.4.2).
    let bearer = bearers.into_iter().find(|b| b.ebi == 7).unwrap();
    net.upf.clear_seen();
    let sess = session_of(&reference);
    assert!(crate::eps_bearer::delete_dedicated_bearer_locally(&sess, &bearer).await);
    let bodies = net.upf.modification_bodies();
    let video = downlink(&reference, "video");
    let expected = BTreeMap::from([(video, 2)]);
    assert_eq!(far_of(&bodies[0], ie::UPDATE_PDR), expected);
    assert_eq!(fars(&bodies[0], ie::REMOVE_FAR), [0xA7]);
    assert_eq!(ebi(7), Some((None, false)));
    let bearers = eps_to_5gs::session_bearers(&session_of(&reference));
    assert_eq!(bearers.len(), 1);
    release(&reference).await;
    net.end().await;
}

/// The MME's Delete Bearer Command for the bearer of a flow is answered with a Delete Bearer
/// Request, as for a bearer that was set up in EPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_bearer_command_ends_the_bearer_of_a_flow_3801() {
    use crate::gtp_build::gtp2_message_type as kind;
    use nextgcore_gtp::v2::{Gtp2Header, Gtp2Ie, Gtp2Message};
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20)])).await;
    let (reference, ..) = established("imsi-001010000038014", &net.amf).await;
    let (_, teid) = connection(&reference);
    let both = [(5, 0x3805, HERE), (6, 0x3806, HERE)];
    net.sgw.asked_to_modify_bearers(teid, &both).await;
    net.upf.clear_seen();
    let request = net.sgw.ask(kind::DELETE_BEARER_COMMAND, teid, |msg| {
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(6);
        msg.add_bearer_context(0, &bearer);
    });
    let request = request.await;
    assert_eq!(request.header.message_type, kind::DELETE_BEARER_REQUEST);
    assert_eq!(
        request.get_ie(Gtp2IeType::Ebi as u8, 1).unwrap().value[0],
        6
    );
    let sequence = request.header.sequence_number;
    let mut accept = Gtp2Message::new(Gtp2Header::new(
        kind::DELETE_BEARER_RESPONSE,
        teid,
        sequence,
    ));
    accept.add_ie(Gtp2Ie::from_slice(Gtp2IeType::Cause as u8, 0, &[16, 0]));
    net.sgw.send(&accept).await;
    until("the bearer has ended", || ebis(&reference) == [None]).await;
    until("at the UPF too", || {
        !net.upf.modification_bodies().is_empty()
    })
    .await;
    let bodies = net.upf.modification_bodies();
    assert_eq!(fars(&bodies[0], ie::REMOVE_FAR), [0xA6]);
    assert_eq!(binding(&reference).pcc_sdf.len(), 1);
    release(&reference).await;
    net.end().await;
}

/// With more flows than bearers the GBR ones come first, then the priority level of the ARP
/// decides, not the order of the rules. One that is left out is counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_most_important_flows_get_the_bearers_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let plain = |id: &str, n: u8, five_qi, level| {
        rule(
            id,
            100 + u32::from(n),
            6000 + u16::from(n),
            (five_qi, level),
            json!({}),
        )
    };
    let rules = [
        plain("a", 1, 5, 4),
        plain("b", 2, 6, 3),
        plain("c", 3, 7, 9),
    ];
    let net = Net::new(with(&rules)).await;
    let of = |reference: &str| -> Vec<(u8, bool)> {
        let flows = binding(reference).qos_flows.into_iter();
        let mut all: Vec<_> = flows
            .map(|f| (f.binding.five_qi, f.ebi.is_some()))
            .collect();
        all.sort();
        all
    };
    crate::eps_flows::configure(3);
    let left_out = without_bearer("limit");
    let (reference, n1, _) = established("imsi-001010000038015", &net.amf).await;
    assert_eq!(of(&reference), [(5, true), (6, true), (7, false)]);
    assert_eq!(without_bearer("limit"), left_out + 1);
    // The UE is told nothing of a bearer for that one.
    assert_eq!(mapped(&n1).len(), 3);
    assert_eq!(described(&n1).values().filter(|e| e.is_none()).count(), 1);

    // A voice flow comes later, with a low priority: it takes the bearer of the lowest one, whose
    // identity goes back in the same request.
    let late = {
        let mut late = voice(50);
        late["qosDecs"]["q-voice"]["arp"]["priorityLevel"] = json!(15);
        late
    };
    net.amf.asked();
    net.notify(&reference, late).await;
    let expected = [(1, true), (5, false), (6, true), (7, false)];
    assert_eq!(of(&reference), expected);
    let asked = net.amf.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    let (new, gone) = (&asked[0]["arpList"], &asked[0]["releasedEbiList"]);
    assert_eq!((new.as_array().unwrap().len(), gone), (1, &json!([7])));
    assert_eq!(net.amf.held(), [(5, 8), (6, 3), (7, 15)]);
    assert_eq!(without_bearer("limit"), left_out + 2);
    // Nothing new: nobody is asked, and nothing is counted.
    net.notify(&reference, json!({ "pccRules": { "c": null } }))
        .await;
    assert!(net.amf.asked().is_empty());
    assert_eq!(without_bearer("limit"), left_out + 2);
    release(&reference).await;

    // Only the default bearer.
    crate::eps_flows::configure(1);
    let (reference, n1, _) = established("imsi-001010000038015", &net.amf).await;
    assert_eq!(net.amf.held(), [(5, 8)]);
    assert_eq!(mapped(&n1).len(), 1);
    release(&reference).await;

    // An AMF that has two for this UE: the first of them is the default flow's.
    crate::eps_flows::configure(11);
    net.amf.has.store(2, Ordering::SeqCst);
    let refused = without_bearer("amf");
    let (reference, ..) = established("imsi-001010000038015", &net.amf).await;
    assert_eq!(of(&reference), [(5, false), (6, true), (7, false)]);
    assert_eq!(without_bearer("amf"), refused + 2);
    let bearers = moved(&reference, &Asked::default());
    assert_eq!(bearers.into_keys().collect::<Vec<_>>(), [5, 6]);
    release(&reference).await;
    assert!(net.amf.held().is_empty());
    // And one that has none: the session stays in 5GS, with its flows.
    net.amf.has.store(0, Ordering::SeqCst);
    let (reference, n1, _) = established("imsi-001010000038015", &net.amf).await;
    assert_eq!(binding(&reference).mapped_eps_bearer_id, None);
    assert_eq!(ebis(&reference), [None; 3]);
    assert!(mapped(&n1).is_empty());
    net.amf.asked();
    net.amf.has.store(11, Ordering::SeqCst);
    net.notify(&reference, voice(50)).await;
    assert_eq!(ebis(&reference), [None; 4]);
    release(&reference).await;
    assert!(net.amf.asked().is_empty(), "there is nothing to give back");
    net.end().await;
}

/// A changed rule changes the bearer of its flow: a new ARP at the AMF, new bit rates at the UE,
/// and the last rule takes the bearer with it. The UE hears it until it has confirmed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bearer_follows_the_rules_in_5gs_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let video = and_port(video(30), "video", 5003);
    let net = Net::new(with(&[video])).await;
    let (reference, ..) = established("imsi-001010000038016", &net.amf).await;
    net.amf.asked();
    let unconfirmed = || {
        binding(&reference)
            .qos_unsynced
            .ue_ebis
            .into_iter()
            .collect::<Vec<_>>()
    };
    let operations = |n1: &[u8]| -> Vec<(u8, u8)> {
        let contexts = mapped(n1).into_iter();
        contexts
            .map(|(ebi, (operation, _))| (ebi, operation))
            .collect()
    };
    let answers = |n1: Vec<u8>, message_type: u8| {
        let reference = reference.clone();
        async move {
            let n1 = super::n1(5, n1[2], message_type, &[]);
            assert_eq!(handle_n1_sm_message(&reference, &n1).await.status, 204);
        }
    };
    let complete = gsm_build::message_type::PDU_SESSION_MODIFICATION_COMPLETE;

    // The second packet filter of the video has the precedence of the voice.
    net.notify(&reference, voice(31)).await;
    assert_eq!(net.amf.held(), [(5, 8), (6, 5), (7, 2)]);
    let (n1, n2) = net.amf.transfer().await;
    assert_eq!(operations(&n1), [(7, 1)]);
    let voice = |f: &QosFlow| f.binding.five_qi == 1;
    let qfi = binding(&reference)
        .qos_flows
        .iter()
        .find(|f| voice(f))
        .unwrap()
        .qfi;
    assert_eq!(described(&n1), BTreeMap::from([(qfi, Some(7))]));
    assert_eq!(e_rabs(&n2)[&qfi], Some(7));
    assert_eq!(unconfirmed(), [7]);

    let first = n1;

    // Not confirmed yet, so the next command has it again. The PCF takes the video away, and the
    // voice has its own precedence now.
    net.amf.asked();
    net.notify(&reference, json!({ "pccRules": { "video": null } }))
        .await;
    assert_eq!(net.amf.asked()[0]["releasedEbiList"], json!([6]));
    let (n1, _) = net.amf.transfer().await;
    assert_eq!(operations(&n1), [(6, 2), (7, 1)]);
    let order: Vec<u8> = {
        let contexts = value(&n1, MAPPED).unwrap();
        vec![contexts[0] >> 4, contexts[4] >> 4]
    };
    assert_eq!(order, [6, 7], "the deletion comes first");
    answers(first, complete).await;
    assert_eq!(unconfirmed(), [6, 7], "both have changed since");
    answers(n1, complete).await;
    assert!(unconfirmed().is_empty());

    let level = json!({ "qosDecs": { "q-voice": { "arp": { "priorityLevel": 1 } } } });
    net.notify(&reference, level).await;
    let asked = net.amf.asked();
    let modified = &asked[0]["modifiedEbiList"];
    assert_eq!(modified[0]["epsBearerId"], 7);
    assert_eq!(modified[0]["arp"]["priorityLevel"], 1);
    assert_eq!(net.amf.held(), [(5, 8), (7, 1)]);
    let (n1, _) = net.amf.transfer().await;
    assert!(operations(&n1).is_empty(), "the UE has no ARP");
    answers(n1, complete).await;

    let rates = json!({ "qosDecs": { "q-voice": { "gbrDl": "4 Mbps" } } });
    net.notify(&reference, rates).await;
    assert!(net.amf.asked().is_empty());
    let (n1, _) = net.amf.transfer().await;
    assert_eq!(operations(&n1), [(7, 1)]);
    answers(n1, complete).await;
    assert!(binding(&reference).qos_unsynced.ue_flows.is_empty());
    // Three commands, the first with what is true in the end. The UE has to take the second one
    // after it.
    let mut commands = Vec::new();
    for rate in ["6 Mbps", "8 Mbps", "6 Mbps"] {
        let rates = json!({ "qosDecs": { "q-voice": { "gbrDl": rate } } });
        net.notify(&reference, rates).await;
        commands.push(net.amf.transfer().await.0);
    }
    for (command, expected) in commands.into_iter().zip([&[7][..], &[7], &[]]) {
        answers(command, complete).await;
        assert_eq!(unconfirmed(), expected);
    }

    // The default flow becomes a GBR one, so nothing of the session goes to EPS, and back. The
    // PCF's rule for all packets is on a flow of its own then.
    let default =
        |qos: Value| json!({ "sessRules": { "s": { "sessRuleId": "s", "authDefQos": qos }}});
    let gbr = json!({ "5qi": 2, "gbrUl": "1 Mbps", "gbrDl": "1 Mbps", "maxbrUl": "1 Mbps",
        "maxbrDl": "1 Mbps", "arp": { "priorityLevel": 8 } });
    net.notify(&reference, default(gbr)).await;
    assert_eq!(
        (ebis(&reference), net.amf.held()),
        (vec![None, None], vec![(5, 8)])
    );
    let (n1, _) = net.amf.transfer().await;
    assert_eq!(operations(&n1), [(5, 2), (7, 2)]);
    let plain = json!({ "5qi": 9, "arp": { "priorityLevel": 8 } });
    net.notify(&reference, default(plain)).await;
    assert_eq!(ebis(&reference), [Some(6)]);
    // An AMF that assigns an identity again that the session has.
    net.amf.held.lock().unwrap().remove(&5);
    net.amf.asked();
    let third = rule("third", 40, 5004, (6, 6), json!({}));
    net.notify(&reference, third).await;
    assert_eq!(binding(&reference).eps_bearer_ids(), [5, 6]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(net.amf.asked().len(), 1, "it stays the session's");
    let mut without = binding(&reference);
    without.drop_eps_bearer_ids(&[4, 6]);
    assert_eq!(without.eps_bearer_ids(), [5]);
    without.drop_eps_bearer_ids(&[5]);
    assert!(without.eps_bearer_ids().is_empty());
    release(&reference).await;
    assert!(net.amf.held().is_empty());
    net.end().await;
}

/// The E-RAB ID of each flow in a Modify Request Transfer.
pub(super) fn e_rabs(n2: &[u8]) -> BTreeMap<u8, Option<u8>> {
    use g::PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as Ie;
    let t = nextgcore_ngap_gen::decode_contained::<g::PDUSessionResourceModifyRequestTransfer>(n2);
    let mut out = BTreeMap::new();
    for ie in t.unwrap().protocol_i_es.0 {
        if let Ie::Id_QosFlowAddOrModifyRequestList(l) = ie.value {
            let ids = |f: g::QosFlowAddOrModifyRequestItem| {
                (f.qos_flow_identifier.0, f.e_rab_id.map(|e| e.0))
            };
            out.extend(l.0.into_iter().map(ids));
        }
    }
    out
}

/// Every identity comes back to the AMF: from more sessions one after the other than a UE has
/// identities, from an establishment that fails after the assignment, and from a session that
/// ends while the AMF is asked.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_identity_is_lost_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let supi = "imsi-001010000038017";
    for n in 0..13 {
        let (reference, ..) = established(supi, &net.amf).await;
        assert_eq!(net.amf.held().len(), 3, "session {n}");
        release(&reference).await;
        assert!(net.amf.held().is_empty(), "session {n}");
    }

    N2_SETUP_FAILS_FOR_TEST.store(true, Ordering::SeqCst);
    let status = created(supi, 5, IPV4, net.amf.port).await.status;
    N2_SETUP_FAILS_FOR_TEST.store(false, Ordering::SeqCst);
    ends_settled().await;
    assert_eq!(status, 500);
    let asked = net.amf.asked();
    assert_eq!(asked.last().unwrap()["releasedEbiList"], json!([5, 6, 7]));
    assert!(net.amf.held().is_empty());

    // The answer comes when the session has ended.
    let (reference, ..) = established(supi, &net.amf).await;
    net.amf.takes.store(500, Ordering::SeqCst);
    let third = rule("third", 40, 5004, (6, 6), json!({}));
    let changes = net.notify(&reference, third);
    let ends = async {
        until("the AMF has assigned one", || net.amf.held().len() == 4).await;
        release(&reference).await;
    };
    tokio::join!(changes, ends);
    until("it has them all back", || net.amf.held().is_empty()).await;
    net.end().await;
}

/// Identities that the AMF should not have given: none of them is used, and those of 5 to 15 go
/// back. An answer without the ARPs is taken in the order of the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn odd_answers_of_the_amf_do_no_harm_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let (rules, flows) = planned(&[voice(20), video(30)]);
    let arp = |level: u8| {
        json!({ "priorityLevel": level, "preemptCap": "MAY_PREEMPT",
            "preemptVuln": "NOT_PREEMPTABLE" })
    };
    let is = |ebi: u8| json!({ "epsBearerId": ebi });
    let with_arp = |ebi: u8, arp: Value| json!({ "epsBearerId": ebi, "arp": arp });
    let default = eps_iwk::default_flow_arp(8);
    for (given, default_ebi, of_flows, back) in [
        (
            json!([is(9), is(8), is(7)]),
            Some(9),
            [Some(8), Some(7)],
            vec![],
        ),
        // In another order.
        (
            json!([
                with_arp(5, arp(5)),
                with_arp(6, default.clone()),
                with_arp(7, arp(2))
            ]),
            Some(6),
            [Some(7), Some(5)],
            vec![],
        ),
        // One of them twice, one reserved, and one too many.
        (
            json!([is(5), is(5), is(3), is(6), is(7), is(8)]),
            Some(5),
            [Some(6), Some(7)],
            vec![8],
        ),
        // Not for the default flow, so none is of use.
        (
            json!([with_arp(5, arp(5)), with_arp(7, arp(2))]),
            None,
            [None, None],
            vec![5, 7],
        ),
        (json!([]), None, [None, None], vec![]),
        (json!("nonsense"), None, [None, None], vec![]),
    ] {
        let posts = Posts::default();
        let sink = posts.clone();
        let answer = json!({ "pduSessionId": 5, "assignedEbiList": given });
        let handler = move |req: SbiRequest| {
            let body = req.http.content.as_deref().unwrap();
            let body: Value = serde_json::from_str(body).unwrap();
            sink.lock().unwrap().push((req.header.uri.clone(), body));
            let answer = SbiResponse::with_status(200).with_json_body(&answer);
            async move { answer.unwrap() }
        };
        let (server, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
        let of = crate::eps_flows::Asking {
            amf_uri: Some(format!("http://127.0.0.1:{}", at.port())),
            supi: "imsi-001010000038018".into(),
            psi: 5,
        };
        let mut flows = flows.clone();
        let asked = crate::eps_flows::at_establishment(of, (9, 8), &rules, &mut flows);
        let (ebi, mut assigned) = asked.await;
        assigned.keep();
        let got: Vec<_> = flows.iter().map(|f| f.ebi).collect();
        assert_eq!((ebi, &got[..]), (default_ebi, &of_flows[..]), "{given}");
        let released = || {
            let mut asked = sent(&posts, "/assign-ebi").into_iter();
            asked.find_map(|b| b.get("releasedEbiList").cloned())
        };
        if back.is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(released(), None, "{given}");
        } else {
            until("they go back", || released().is_some()).await;
            assert_eq!(released(), Some(json!(back)));
        }
        server.stop().await.ok();
    }
}

/// The rules and flows of a decision with `rules`, the voice first.
fn planned(rules: &[Value]) -> (Vec<pcc_sdf::SdfRule>, Vec<QosFlow>) {
    let mut decisions = policy::PccDecisions::default();
    rules.iter().for_each(|r| decisions.apply(r));
    let arp = serde_json::from_value(eps_iwk::default_flow_arp(8)).unwrap();
    let default = pcc_sdf::DefaultFlow {
        of_bearers: &[],
        address: [10, 45, 0, 2].into(),
        ethernet: None,
        qfi: 1,
        five_qi: 9,
        arp: Some(&arp),
        ambr_ul_bps: 1_000_000,
        ambr_dl_bps: 1_000_000,
        uplink: true,
    };
    let mut plan = pcc_sdf::plan(&decisions, &default, "ref");
    plan.flows.sort_by_key(|f| f.binding.five_qi);
    (plan.rules, plan.flows)
}

/// The AMF of this repository, as a peer: what it assigns is understood, and it understands what
/// it gets back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amfd_assigns_the_bearers_of_the_flows_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _amf_guard = nextgcore_amfd::test_support::CONTEXT_GUARD.lock().await;
    nextgcore_amfd::test_support::init_context();
    let _upf = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _rules = pcc_sdf::EnforcementForTest::on();
    let pcf = stub_pcf_2315(with(&[voice(20), video(30)])).await;
    let supi = "imsi-001010000038019";
    let amf = nextgcore_amfd::context::amf_self();
    let ue = {
        let amf = amf.read().unwrap();
        let mut ue = amf.amf_ue_add(0x3801).unwrap();
        ue.supi = Some(supi.to_string());
        amf.amf_ue_publish(&ue, 0x3801, 1);
        amf.amf_ue_update(&ue);
        ue.id
    };
    let held = || {
        let amf = amf.read().unwrap();
        let held = amf
            .amf_ue_with_mut(ue, |ue| ue.assigned_ebis.clone())
            .unwrap();
        held.iter()
            .map(|a| (a.ebi, a.pdu_session_id))
            .collect::<Vec<_>>()
    };
    let handler = nextgcore_amfd::namf_server::namf_request_handler;
    let (server, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
    // More than eleven in all, and two at a time.
    for _ in 0..5 {
        let resp = created(supi, 5, IPV4, at.port()).await;
        assert_eq!(resp.status, 201);
        let first = contexts_of(supi).remove(0).0;
        let mut ids = binding(&first).eps_bearer_ids();
        ids.sort();
        assert_eq!(ids, [5, 6, 7]);
        assert_eq!(created(supi, 6, IPV4, at.port()).await.status, 201);
        assert_eq!(held(), [(5, 5), (6, 5), (7, 5), (8, 6), (9, 6), (10, 6)]);
        for (reference, _) in contexts_of(supi) {
            release(&reference).await;
        }
        assert!(held().is_empty());
    }
    std::env::remove_var("PCF_URI");
    pcf.stop().await.ok();
    server.stop().await.ok();
}

/// A session of an older version, whose flows have no identities in the state file, moves with
/// one bearer, as it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_of_an_older_version_moves_with_one_bearer_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let (reference, ..) = established("imsi-001010000038020", &net.amf).await;
    // Both ways through the file.
    let stored = serde_json::to_value(binding(&reference).qos_flows).unwrap();
    let back: Vec<QosFlow> = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(back, binding(&reference).qos_flows);
    let mut older = stored;
    for flow in older.as_array_mut().unwrap() {
        let flow = flow.as_object_mut().unwrap();
        assert!(flow.remove("ebi").is_some() && flow.remove("hasOwnFar").is_some());
    }
    let older: Vec<QosFlow> = serde_json::from_value(older).unwrap();
    crate::session_modification::update_binding(&reference, |b| b.qos_flows = older);
    let bearers = moved(&reference, &Asked::default());
    assert_eq!(bearers.into_keys().collect::<Vec<_>>(), [5]);
    let (_, teid) = connection(&reference);
    net.upf.clear_seen();
    let counted = without_bearer("mme");
    net.sgw.modify(teid, (0x3805, HERE)).await;
    let bodies = net.upf.modification_bodies();
    assert_eq!(fars(&bodies[0], ie::UPDATE_FAR), [2]);
    assert!(fars(&bodies[0], ie::CREATE_FAR).is_empty());
    assert!(far_of(&bodies[0], ie::UPDATE_PDR).is_empty());
    assert_eq!(without_bearer("mme"), counted);
    release(&reference).await;
    net.end().await;
}

/// A UE takes its session to EPS without N26 (#3707). The MME gives the identities there, so those
/// of the AMF do not count any more. Its SGW-C does not hear the requests for more bearers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_taken_over_without_n26_forgets_the_identities_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20), video(30)])).await;
    net.sgw.handover.set((true, false));
    // The SUPI of the UE 0x50 of `Sgw::create`.
    let (reference, ..) = established("imsi-9019700000453205", &net.amf).await;
    assert_eq!(binding(&reference).eps_bearer_ids().len(), 3);
    net.amf.asked();
    let pco = [0x80, 0x00, 0x1A, 1, 5];
    let answer = net.sgw.create(0x50, IPV4, false, (0x3805, HERE), &pco);
    let teid = super::ipv6_pdn_connections::teid_of(&answer.await);
    net.upf.clear_seen();
    let all = [(5, 0x3805, HERE)];
    assert_eq!(net.sgw.asked_to_modify_bearers(teid, &all).await.0, 16);
    ends_settled().await;
    assert_eq!(binding(&reference).eps_bearer_ids(), [5]);
    // The MME uses one of the others for something else.
    let all = [(5, 0x3805, HERE), (6, 0x3806, HERE)];
    let (cause, outcome) = net.sgw.asked_to_modify_bearers(teid, &all).await;
    assert_eq!((cause, outcome), (17, vec![(5, 16), (6, 64)]));
    let bodies = net.upf.modification_bodies();
    assert!(bodies.iter().all(|b| fars(b, ie::CREATE_FAR).is_empty()));
    release(&reference).await;
    assert!(net.amf.asked().is_empty());
    net.end().await;
}

/// Without interworking the AMF is asked for nothing, at any time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_identity_without_interworking_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let net = Net::new(with(&[voice(20)])).await;
    eps_iwk::set_for_test(false);
    let (reference, n1, n2) = established("imsi-001010000038021", &net.amf).await;
    assert_eq!(ebis(&reference), [None]);
    assert!(mapped(&n1).is_empty() && described(&n1).values().all(Option::is_none));
    let flows = n2_transfer::test_view::setup_request(&n2).flows;
    assert!(flows.iter().all(|f| f.2.is_none()));
    net.notify(&reference, video(30)).await;
    assert_eq!(ebis(&reference), [None, None]);
    release(&reference).await;
    assert!(net.amf.asked().is_empty());
    net.end().await;
}

/// What a flow is as a bearer. Its packet filters have precedences that no other bearer of the
/// session has. One with nothing for the UE has a filter that no uplink packet matches.
#[test]
fn a_flow_is_a_bearer_with_its_own_precedences_3801() {
    let mut downlink_only = rule("down", 10, 7000, (6, 4), json!({}));
    downlink_only["pccRules"]["down"]["flowInfos"][0]["flowDirection"] = json!("DOWNLINK");
    let rates = json!({
        "gbrUl": "64 Kbps", "gbrDl": "64 Kbps", "maxbrUl": "128 Kbps", "maxbrDl": "128 Kbps",
    });
    let no_qci = rule("other", 11, 7002, (86, 4), rates);
    // Three packet filters from precedence 254 on, of which there are two.
    let last = and_port(rule("last", 254, 7004, (5, 4), json!({})), "last", 7006);
    let last = and_port(last, "last", 7008);
    let (rules, mut flows) = planned(&[voice(20), video(21), downlink_only, no_qci, last]);
    let all: Vec<_> = (bearers(&rules, &flows).iter())
        .map(|b| (b.qci, b.filters.clone()))
        .collect();
    assert_eq!(all.iter().map(|b| b.0).collect::<Vec<_>>(), [1, 5, 6, 7]);
    let mut precedences: Vec<u8> = all
        .iter()
        .flat_map(|b| &b.1)
        .map(|f| f.precedence)
        .collect();
    let count = precedences.len();
    assert_eq!(count, 6);
    precedences.sort();
    precedences.dedup();
    assert_eq!(precedences.len(), count);
    let filters = &all[2].1;
    assert_eq!(filters.len(), 1);
    assert_eq!(
        filters[0].flow_description,
        crate::eps_bearer::DISALLOW_UPLINK
    );

    for (ebi, flow) in (5..).zip(&mut flows) {
        flow.ebi = Some(ebi);
    }
    // 5QI 1, 5, 6, 7 and 86, which has none.
    assert_eq!(
        contexts(&rules, &flows).into_keys().collect::<Vec<_>>(),
        [5, 6, 7, 8]
    );
}

/// The bit rates of EPS QoS at the ends of each range (TS 24.301 Table 9.9.4.3.1), in kbit/s. One
/// between two values is the higher one.
#[test]
fn the_bit_rates_of_eps_qos_are_encoded_3801() {
    for (kbps, octets) in [
        (0, [0xFF, 0, 0]),
        (1, [1, 0, 0]),
        (63, [63, 0, 0]),
        (64, [0x40, 0, 0]),
        (65, [0x41, 0, 0]),
        (568, [0x7F, 0, 0]),
        (569, [0x80, 0, 0]),
        (576, [0x80, 0, 0]),
        (640, [0x81, 0, 0]),
        (8640, [0xFE, 0, 0]),
        (8700, [0xFE, 1, 0]),
        (16_000, [0xFE, 0x4A, 0]),
        (17_000, [0xFE, 0x4B, 0]),
        (128_000, [0xFE, 0xBA, 0]),
        (130_000, [0xFE, 0xBB, 0]),
        (256_000, [0xFE, 0xFA, 0]),
        (260_000, [0xFE, 0xFA, 1]),
        (500_000, [0xFE, 0xFA, 0x3D]),
        (510_000, [0xFE, 0xFA, 0x3E]),
        (1_500_000, [0xFE, 0xFA, 0xA1]),
        (1_600_000, [0xFE, 0xFA, 0xA2]),
        (10_000_000, [0xFE, 0xFA, 0xF6]),
        (u64::MAX, [0xFE, 0xFA, 0xF6]),
    ] {
        assert_eq!(gsm_build::eps_bit_rate(kbps), octets, "{kbps}");
    }
}

/// `smf.policy.eps_bearers_per_session`: 4 when it is not there.
#[test]
fn the_number_of_bearers_is_configured_3801() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.blocking_lock();
    let sbi = "smf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: 7777\n";
    let path = std::env::temp_dir().join(format!("n3801-smf-{}.yaml", std::process::id()));
    for (value, expected) in [
        ("", Some(4)),
        ("  policy:\n    eps_bearers_per_session: 1\n", Some(1)),
        ("  policy:\n    eps_bearers_per_session: 11\n", Some(11)),
        ("  policy:\n    eps_bearers_per_session: 0\n", None),
        ("  policy:\n    eps_bearers_per_session: 12\n", None),
    ] {
        std::fs::write(&path, format!("{sbi}{value}")).unwrap();
        let config = load_config(path.to_str().unwrap());
        let number = config.map(|c| c.eps_bearers_per_session);
        assert_eq!(number.as_ref().ok(), expected.as_ref(), "{value:?}");
        if let Err(e) = number {
            assert!(e.to_string().contains("eps_bearers_per_session"), "{e}");
        }
    }
    std::fs::remove_file(path).ok();
}

/// With a real UPF: a voice packet leaves through the tunnel of its bearer, another one through
/// that of the default bearer, and both reach the gNB again after the way back. The uplink of both
/// bearers gets to the server.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn voice_packets_have_their_own_bearer_through_a_real_upf_3801() {
    const TEST: &str = "voice_packets_have_their_own_bearer_through_a_real_upf_3801";
    if ![41, 42, 43].into_iter().all(|net| has_net(net, TEST)) {
        return;
    }
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _n4 = pfcp_path::N4_TEST_LOCK.lock().await;
    let _seeded = crate::context::SeededState::track();
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    iupf::set(None);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, V6_ONLY);
    let _rules = pcc_sdf::EnforcementForTest::on();
    let (caller, server): (Ipv6Addr, Ipv6Addr) = (
        "2001:db8:99::1".parse().unwrap(),
        "2001:db8:99::2".parse().unwrap(),
    );
    let mut voice = voice(20);
    voice["pccRules"]["voice"]["flowInfos"][0]["flowDescription"] =
        format!("permit out 17 from {caller} to assigned").into();
    let pcf = stub_pcf_2315(with(&[voice])).await;
    let real = RealUpf::start().await;
    let sgw = Sgw::new().await;
    let amf = Amf::new().await;
    let to = (real.upf.ip, 2152);
    let supi = "imsi-001010000038022";
    let resp = created(supi, 5, IPV6, amf.port).await;
    assert_eq!(resp.status, 201);
    let (reference, held) = contexts_of(supi).remove(0);
    let flow = held.qos_flows[0].clone();
    assert_eq!(flow.ebi, Some(6));
    let own = Ipv6Addr::from_bits(held.ue_ipv6.unwrap().to_bits() | 0x1234_5678_9abc_def0);
    let (call, page) = (udp(caller, own), udp(server, own));
    let n6 = real.upf.n6.1;
    let from_n6 = |packet: &[u8]| {
        let written = unsafe { libc::write(n6, packet.as_ptr().cast(), packet.len()) };
        assert_eq!(written, packet.len() as isize);
    };

    let (socket, ip) = bind_2152(42).await;
    let gnb = Gnb(socket, ip, 0x710);
    let endpoint = (gnb.2, gnb.1.octets());
    let setup = golden::setup_response_octets(endpoint, &[held.qfi, flow.qfi], &[]);
    let transfer = json!({
        "n2SmInfoType": "PDU_RES_SETUP_RSP",
        "n2SmInfo": { "contentId": "n2SmInfo" },
    });
    let request = ho_update(&reference, transfer, Some(setup));
    let resp = handle_sm_context_update(&reference, &request).await;
    assert_eq!(resp.status, 200);
    from_n6(&call);
    gnb.gets("the voice in 5GS", |p| p == call).await;

    let (octets, control) = connection(&reference);
    let (socket, ip) = bind_2152(42).await;
    let default = Gnb(socket, ip, 0x790);
    let (socket, ip) = bind_2152(42).await;
    let voice = Gnb(socket, ip, 0x791);
    let both = [(5, default.2, default.1), (6, voice.2, voice.1)];
    let (cause, _) = sgw.asked_to_modify_bearers(control, &both).await;
    assert_eq!(cause, 16);
    for _ in 0..2 {
        from_n6(&call);
        from_n6(&page);
        voice.gets("the voice in its bearer", |p| p == call).await;
        let got = default.gets("the rest in the default one", |p| p == page || p == call);
        assert_eq!(got.await, page);
    }
    // Both bearers have the same uplink tunnel. No PDU Session Container in EPS.
    let (n3, _) = lookup_upf_ul_endpoint(&reference).unwrap();
    for (from, peer) in [(&voice, caller), (&default, server)] {
        let out = udp(own, peer);
        let gpdu = nextgcore_upfd::data_plane::build_relay_gpdu(n3, None, &out).unwrap();
        from.0.send_to(&gpdu, to).await.unwrap();
        assert_eq!(n6_read(n6).await, Some(out));
    }

    let resp = prepare(supi, &octets, json!({})).await;
    assert_eq!(resp.status, 201);
    let (socket, ip) = bind_2152(42).await;
    let gnb = Gnb(socket, ip, 0x7d0);
    let taken = [(held.qfi, false), (flow.qfi, false)];
    let endpoint = (gnb.2, gnb.1.octets());
    assert_eq!(acknowledge(&reference, endpoint, &taken).await, [5, 6]);
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    for packet in [&call, &page] {
        from_n6(packet);
        gnb.gets("the packet, back in 5GS", |p| p == packet).await;
    }
    let up = udp(own, caller);
    gnb.0
        .send_to(&from_gnb(n3, flow.qfi, &up), to)
        .await
        .unwrap();
    assert_eq!(n6_read(n6).await, Some(up));

    release(&reference).await;
    until("the AMF has them back", || amf.held().is_empty()).await;
    std::env::remove_var("PCF_URI");
    pcf.stop().await.ok();
    amf.server.stop().await.ok();
    drop(sgw);
    real.stop().await;
}
