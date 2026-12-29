//! The PCF changes the PCC rules of a session that is in EPS, or on its way (#3805).

use super::bearers_without_n26::{in_eps, SUPI};
use super::eps_flows::{
    binding, established, far_of, fars, moved, release, rule, video, voice, with, without_bearer,
    Net,
};
use super::moves_back_to_5gs::{acknowledge, connection, ends, prepare, GNB};
use super::moves_to_eps::{ends_settled, session_of};
use super::network_release_in_eps::alone;
use super::session_release::until;
use super::*;
use crate::context::FlowDirection;
use crate::eps_bearer::stored_filters;
use crate::eps_iwk::pco_container as container;
use crate::eps_tft::{self, op, PacketFilter};
use crate::eps_transfer::Asked;
use crate::gtp_path::{set_sgw_port_for_test, S5S8_SERVER_FOR_TEST};
use crate::qos_in_eps::GUARD_FOR_TEST;
use n4_build::pfcp_ie as ie;
use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2Header, Gtp2Ie, Gtp2IeType};
use nextgcore_gtp::v2::{Gtp2Message, ProtocolOptions};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SGW: u32 = 0x3805;
const CREATE: u8 = 95;
const UPDATE: u8 = 97;
const DELETE: u8 = 99;

/// The packet filters of the UE by EPS bearer. It does what TS 24.301 §6.4.2.4 and §6.4.3.4 say.
#[derive(Debug, Default)]
struct Ue {
    tfts: BTreeMap<u8, Vec<PacketFilter>>,
    /// How many it has deleted for another one with the same precedence.
    deleted: usize,
}

impl Ue {
    fn gets(&mut self, ebi: u8, octets: &[u8]) {
        let tft = eps_tft::decode(octets).unwrap();
        let mut own = self.tfts.remove(&ebi).unwrap_or_default();
        match tft.operation {
            op::CREATE_NEW_TFT => {
                assert!(own.is_empty(), "a new bearer");
                own = tft.filters;
            }
            op::REPLACE_PACKET_FILTERS => {
                assert!(!tft.filters.is_empty());
                own.retain(|f| tft.filters.iter().all(|n| n.identifier != f.identifier));
                let is_free = |f: &PacketFilter| {
                    let mut new = tft.filters.iter();
                    new.all(|n| n.precedence != f.precedence)
                };
                let before = own.len() + self.tfts.values().map(Vec::len).sum::<usize>();
                own.retain(is_free);
                self.tfts.values_mut().for_each(|all| all.retain(is_free));
                let after = own.len() + self.tfts.values().map(Vec::len).sum::<usize>();
                self.deleted += before - after;
                own.extend(tft.filters);
            }
            op::DELETE_PACKET_FILTERS => {
                for gone in &tft.filters {
                    let at = own.iter().position(|f| f.identifier == gone.identifier);
                    own.remove(at.expect("a filter that it has"));
                }
            }
            other => panic!("operation {other}"),
        }
        let is_uplink = |f: &PacketFilter| f.direction != FlowDirection::DownlinkOnly;
        assert!(own.iter().any(is_uplink), "one for the uplink");
        own.sort_by_key(|f| f.identifier);
        assert!(own.windows(2).all(|w| w[0].identifier != w[1].identifier));
        self.tfts.insert(ebi, own);
    }
}

/// A session of a UE in EPS, with the bearers that the AMF had assigned.
struct Eps {
    net: Net,
    reference: String,
    teid: u32,
    ue: RefCell<Ue>,
}

fn of_bearer(asked: &Gtp2Message) -> Gtp2BearerContextIe {
    asked.bearer_context(0).unwrap().unwrap()
}

fn tft_of(asked: &Gtp2Message) -> Option<Vec<u8>> {
    let tft = of_bearer(asked)
        .get_ie(Gtp2IeType::BearerTft as u8, 0)?
        .value
        .to_vec();
    Some(tft)
}

fn qos_of(asked: &Gtp2Message) -> Option<Gtp2BearerQosIe> {
    of_bearer(asked).bearer_qos().unwrap()
}

/// GBR and MBR of a Bearer QoS in kbit/s, uplink first.
fn rates_of(asked: &Gtp2Message) -> [u64; 4] {
    let qos = qos_of(asked).unwrap();
    [qos.gbr_ul, qos.gbr_dl, qos.mbr_ul, qos.mbr_dl]
}

/// The EPS bearers that a request is for.
fn named(asked: &Gtp2Message) -> Vec<u8> {
    let all = match asked.header.message_type {
        DELETE => asked.get_ies(Gtp2IeType::Ebi as u8),
        _ => return vec![of_bearer(asked).ebi().unwrap()],
    };
    // Instance 0 would be the whole connection.
    assert!(all.iter().all(|ie| ie.instance == 1));
    all.iter().map(|ie| ie.value[0]).collect()
}

impl Eps {
    async fn new(supi: &str, rules: &[Value]) -> Self {
        let net = Net::new(with(rules)).await;
        net.sgw.takes_over.set(Some(SGW));
        set_sgw_port_for_test(Some(net.sgw.port()));
        *S5S8_SERVER_FOR_TEST.lock().unwrap() = Some(net.sgw.pgw.clone());
        let (reference, ..) = established(supi, &net.amf).await;
        let (_, teid) = connection(&reference);
        let this = Self {
            net,
            reference,
            teid,
            ue: Default::default(),
        };
        this.arrives().await;
        this.is_quiet().await;
        this.net.amf.asked();
        this
    }

    /// The MME takes over all that it was given.
    async fn arrives(&self) {
        let given = moved(&self.reference, &Asked::default());
        let mut ue = Ue::default();
        let mut all = Vec::new();
        for (ebi, (_, tft)) in given {
            all.push((ebi, 0x3800 + u32::from(ebi), HERE));
            if let Some(tft) = tft {
                ue.gets(ebi, &tft);
            }
        }
        *self.ue.borrow_mut() = ue;
        let (cause, _) = self.net.sgw.asked_to_modify_bearers(self.teid, &all).await;
        assert_eq!(cause, 16);
    }

    async fn notify(&self, change: Value) -> Vec<Vec<u8>> {
        self.net.notify(&self.reference, change).await
    }

    /// The next request of the PGW-C, which is of `kind` and for the bearer `ebi`.
    async fn asked(&self, kind: u8, ebi: u8) -> Gtp2Message {
        let asked = self.net.sgw.is_asked().await;
        assert_eq!(
            (asked.header.message_type, named(&asked)),
            (kind, vec![ebi])
        );
        assert_eq!(asked.header.teid, Some(SGW));
        assert!(asked.get_ie(Gtp2IeType::Pti as u8, 0).is_none());
        asked
    }

    /// The MME takes it, and has the identity `ebi` for a new bearer.
    async fn takes(&self, asked: &Gtp2Message, ebi: u8) {
        if asked.header.message_type == DELETE {
            self.ue.borrow_mut().tfts.remove(&ebi).unwrap();
        } else if let Some(tft) = tft_of(asked) {
            self.ue.borrow_mut().gets(ebi, &tft);
        }
        self.answers(asked, ebi, 16).await;
    }

    async fn answers(&self, asked: &Gtp2Message, ebi: u8, cause: u8) {
        let sgw_u = (0x3800 + u32::from(ebi), HERE);
        let sgw = &self.net.sgw;
        sgw.answers(asked, self.teid, ebi, sgw_u, cause).await;
    }

    /// The MME takes the next request.
    async fn gives(&self, kind: u8, ebi: u8) -> Gtp2Message {
        let named = if kind == CREATE { 0 } else { ebi };
        let asked = self.asked(kind, named).await;
        self.takes(&asked, ebi).await;
        asked
    }

    /// The MME has all, and so has the UE.
    async fn is_quiet(&self) {
        self.is_told().await;
        let binding = binding(&self.reference);
        let wanted = crate::eps_flows::bearers(&binding.pcc_sdf, &binding.qos_flows);
        let mut wanted: BTreeMap<u8, _> = (wanted.into_iter())
            .filter_map(|b| Some((b.flow.ebi?, b.filters)))
            .collect();
        let sess = session_of(&self.reference);
        let bearers = eps_to_5gs::session_bearers(&sess).into_iter();
        let mut stored: BTreeMap<u8, _> = bearers
            .filter(|b| b.is_of_qos_flow)
            .map(|b| (b.ebi, stored_filters(&b)))
            .collect();
        let by_precedence = |all: &mut BTreeMap<u8, Vec<PacketFilter>>| {
            for filters in all.values_mut() {
                filters.sort_by_key(|f| f.precedence);
            }
        };
        by_precedence(&mut stored);
        let mut at_ue = self.ue.borrow().tfts.clone();
        by_precedence(&mut at_ue);
        assert_eq!(stored, at_ue, "what the UE has");
        for all in [&mut wanted, &mut at_ue] {
            by_precedence(all);
            (all.values_mut().flatten()).for_each(|f| f.identifier = 0);
        }
        assert_eq!(at_ue, wanted, "what the rules want");
    }

    /// Nothing more is asked.
    async fn is_told(&self) {
        // First, or a request that nobody expects is only seen as a session that is never told.
        let left = tokio::time::timeout(Duration::from_millis(150), self.net.sgw.is_asked());
        if let Ok(left) = left.await {
            panic!(
                "a request of type {} for {:?}",
                left.header.message_type,
                named(&left)
            );
        }
        until("all is told", || {
            !session_of(&self.reference).qos_changes.is_told_for_test()
        })
        .await;
        assert!(self.net.sgw.has_no_request().await);
    }

    fn listed(&self) -> Vec<u8> {
        let bearers = eps_to_5gs::session_bearers(&session_of(&self.reference));
        let mut all: Vec<u8> = bearers.iter().map(|b| b.ebi).collect();
        all.sort();
        all
    }

    /// The identity of the bearer of rule `id`, if its flow has one, and whether the UPF sends its
    /// packets there.
    fn bearer_of(&self, id: &str) -> Option<(u8, bool)> {
        let binding = binding(&self.reference);
        let rule = binding.pcc_sdf.iter().find(|r| r.rule_id == id)?;
        let qfi = rule.flow?.qfi;
        let flow = binding.qos_flows.iter().find(|f| f.qfi == qfi)?;
        Some((flow.ebi?, flow.has_own_far))
    }

    fn downlink(&self, id: &str) -> u16 {
        let rules = binding(&self.reference).pcc_sdf;
        rules.iter().find(|r| r.rule_id == id).unwrap().dl_pdr_ids[0]
    }

    async fn end(self) {
        release(&self.reference).await;
        while !self.net.sgw.has_no_request().await {}
        set_sgw_port_for_test(None);
        *S5S8_SERVER_FOR_TEST.lock().unwrap() = None;
        *GUARD_FOR_TEST.lock().unwrap() = None;
        self.net.end().await;
    }
}

fn gone(id: &str) -> Value {
    json!({ "pccRules": { id: null } })
}

fn qos(id: &str, change: Value) -> Value {
    json!({ "qosDecs": { format!("q-{id}"): change } })
}

/// Rule `id` is for the packets from these UDP ports.
fn ports(id: &str, ports: &[(u16, &str)]) -> Value {
    let flow = |(port, direction): &(u16, &str)| {
        json!({ "flowDescription": format!("permit out 17 from 192.0.2.1 {port} to assigned"),
            "flowDirection": direction })
    };
    let flows: Vec<Value> = ports.iter().map(flow).collect();
    json!({ "pccRules": { id: { "flowInfos": flows } } })
}

const BOTH: &str = "BIDIRECTIONAL";

/// One change of all of them. Unlike [`policy::merge_patch`] it keeps what a rule's `null` says.
fn all_of(changes: &[Value]) -> Value {
    fn add(to: &mut Value, more: &Value) {
        match (to.as_object_mut(), more.as_object()) {
            (Some(to), Some(more)) => {
                for (key, value) in more {
                    add(to.entry(key).or_insert(json!({})), value);
                }
            }
            _ => *to = more.clone(),
        }
    }
    let mut all = json!({});
    changes.iter().for_each(|change| add(&mut all, change));
    all
}

fn operation(asked: &Gtp2Message) -> Option<u8> {
    Some(tft_of(asked)?[0] >> 5)
}

/// Two new rules: one Create Bearer Request after the other, that of the GBR flow first. A third
/// rule on the flow of the second one is in its bearer (TS 23.401 §5.4.1, §5.4.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_rule_gets_a_bearer_in_eps_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380501", &[]).await;
    let counted = (without_bearer("mme"), without_bearer("amf"));
    let uplink = lookup_upf_ul_endpoint(&eps.reference).unwrap();
    eps.notify(all_of(&[video(30), voice(20)])).await;
    let asked = eps.asked(CREATE, 0).await;
    assert_eq!(asked.get_ie(Gtp2IeType::Ebi as u8, 0).unwrap().value[0], 5);
    let own = of_bearer(&asked).fteid(1).unwrap().unwrap();
    assert_eq!((own.teid, own.ipv4_addr), (uplink.0, Some(uplink.1)));
    let of_voice = qos_of(&asked).unwrap();
    // They are disable flags.
    let arp = (of_voice.pl, of_voice.pci, of_voice.pvi);
    assert_eq!((of_voice.qci, arp), (1, (2, false, true)));
    assert_eq!(rates_of(&asked), [64, 2_000, 128, 300_000]);
    assert_eq!(operation(&asked), Some(op::CREATE_NEW_TFT));
    assert!(eps.net.sgw.has_no_request().await, "one at a time");
    eps.net.upf.clear_seen();
    eps.takes(&asked, 6).await;
    let asked = eps.asked(CREATE, 0).await;
    assert_eq!((qos_of(&asked).unwrap().qci, rates_of(&asked)), (7, [0; 4]));
    let bodies = eps.net.upf.modification_bodies();
    let to = BTreeMap::from([(eps.downlink("voice"), 0xA6)]);
    assert_eq!(far_of(&bodies[0], ie::UPDATE_PDR), to);
    assert_eq!(fars(&bodies[0], ie::CREATE_FAR), [0xA6]);
    eps.takes(&asked, 7).await;
    eps.is_quiet().await;
    let has = [eps.bearer_of("voice"), eps.bearer_of("video")];
    assert_eq!(has, [Some((6, true)), Some((7, true))]);

    let bodies = eps.notify(rule("more", 31, 5010, (7, 5), json!({}))).await;
    let created = far_of(&bodies[0], ie::CREATE_PDR);
    assert_eq!(created[&eps.downlink("more")], 0xA7);
    let asked = eps.gives(UPDATE, 7).await;
    assert_eq!(qos_of(&asked), None, "it has not changed");
    let tft = eps_tft::decode(&tft_of(&asked).unwrap()).unwrap();
    assert_eq!(
        (tft.operation, tft.filters.len()),
        (op::REPLACE_PACKET_FILTERS, 1)
    );
    eps.is_quiet().await;
    assert_eq!(eps.bearer_of("more"), Some((7, true)));
    assert!(eps.net.amf.asked().is_empty(), "the MME has the identities");
    assert_eq!((without_bearer("mme"), without_bearer("amf")), counted);
    eps.end().await;
}

/// A flow that EPS cannot have, and one over the limit of the session, are counted once, and the
/// MME is not asked. A more important flow takes the bearer of another one, whose packets go over
/// the default bearer before that is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_most_important_flow_gets_the_bearer_in_eps_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380502", &[video(30)]).await;
    crate::eps_flows::configure(2);
    let counted = || (without_bearer("limit"), without_bearer("no_equivalent"));
    let before = counted();
    let rates = json!({ "gbrUl": "1 Mbps", "gbrDl": "1 Mbps", "maxbrUl": "1 Mbps",
        "maxbrDl": "1 Mbps" });
    eps.notify(rule("no-qci", 40, 5010, (86, 1), rates)).await;
    eps.notify(rule("third", 41, 5011, (6, 9), json!({}))).await;
    eps.is_quiet().await;
    assert_eq!(counted(), (before.0 + 1, before.1 + 1));
    eps.net.upf.clear_seen();
    let bodies = eps.notify(voice(20)).await;
    assert_eq!(bodies.len(), 1);
    let asked = eps.asked(DELETE, 6).await;
    let bodies = eps.net.upf.modification_bodies();
    let to = BTreeMap::from([(eps.downlink("video"), 2)]);
    let last = bodies.last().unwrap();
    assert_eq!(far_of(last, ie::UPDATE_PDR), to);
    assert_eq!(fars(last, ie::REMOVE_FAR), [0xA6]);
    eps.takes(&asked, 6).await;
    eps.gives(CREATE, 7).await;
    eps.is_quiet().await;
    let has = [eps.bearer_of("voice"), eps.bearer_of("video")];
    assert_eq!(has, [Some((7, true)), None]);
    assert_eq!(counted(), (before.0 + 2, before.1 + 1));

    // It has gone again, so the other one can have its place.
    eps.notify(gone("voice")).await;
    eps.gives(DELETE, 7).await;
    let asked = eps.gives(CREATE, 6).await;
    assert_eq!(qos_of(&asked).unwrap().qci, 7);
    eps.is_quiet().await;
    assert_eq!(counted(), (before.0 + 2, before.1 + 1));

    // The UPF does not take the downlink back: the bearer stays until something changes.
    eps.net.upf.reject_modification(3);
    eps.notify(voice(20)).await;
    eps.is_told().await;
    assert_eq!(eps.listed(), [5, 6]);
    crate::eps_flows::configure(crate::eps_flows::DEFAULT_PER_SESSION);
    eps.end().await;
}

/// The request has the Bearer QoS only if that has changed, in kbit/s, and the TFT only if that has
/// changed. What is only the UPF's goes nowhere else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mme_gets_what_has_changed_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380503", &[voice(20), video(30)]).await;
    eps.notify(qos("voice", json!({ "gbrDl": "4 Mbps" }))).await;
    let asked = eps.gives(UPDATE, 6).await;
    assert_eq!(rates_of(&asked), [64, 4_000, 128, 300_000]);
    assert_eq!(tft_of(&asked), None);
    eps.is_quiet().await;

    eps.notify(ports("voice", &[(5020, BOTH)])).await;
    let asked = eps.gives(UPDATE, 6).await;
    assert_eq!(qos_of(&asked), None);
    assert_eq!(operation(&asked), Some(op::REPLACE_PACKET_FILTERS));
    eps.is_quiet().await;

    let both = [
        ports("voice", &[(5021, BOTH)]),
        qos("voice", json!({ "gbrDl": "5 Mbps" })),
    ];
    eps.notify(all_of(&both)).await;
    let asked = eps.gives(UPDATE, 6).await;
    assert!(qos_of(&asked).is_some() && tft_of(&asked).is_some());
    eps.is_quiet().await;

    // Less than 1 kbit/s, a closed gate, and the MBR of a rule of a non-GBR flow.
    let small = json!({ "gbrDl": "4999.9 Kbps" });
    eps.notify(qos("voice", small)).await;
    eps.is_quiet().await;
    let bodies = eps
        .notify(qos("video", json!({ "maxbrDl": "1 Mbps" })))
        .await;
    assert!(!bodies.is_empty(), "the UPF has it");
    eps.is_quiet().await;

    // Another ARP and 5QI on the same bearer.
    let arp = json!({ "5qi": 6, "arp": { "priorityLevel": 3 } });
    eps.notify(qos("video", arp)).await;
    let asked = eps.gives(UPDATE, 7).await;
    let qos_now = qos_of(&asked).unwrap();
    assert_eq!((qos_now.qci, qos_now.pl), (6, 3));
    eps.is_quiet().await;

    // An EPS bearer does not change between GBR and non-GBR (TS 23.401 §5.4.2.1).
    eps.notify(qos("voice", json!({ "5qi": 5 }))).await;
    eps.gives(DELETE, 6).await;
    let asked = eps.gives(CREATE, 8).await;
    assert_eq!((qos_of(&asked).unwrap().qci, rates_of(&asked)), (5, [0; 4]));
    eps.is_quiet().await;
    assert_eq!(eps.bearer_of("voice"), Some((8, true)));
    eps.end().await;
}

/// The operations and the identifiers of a changed TFT: a UE that follows TS 24.301 §6.4.3.4 has
/// the filters of the rules after it, and has deleted none on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ue_follows_a_changed_tft_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380504", &[voice(20), video(30)]).await;
    let precedence = |id: &str, value: u32| json!({ "pccRules": { id: { "precedence": value } } });
    let (up, down) = ("UPLINK", "DOWNLINK");
    let steps: &[(&str, Value, &[(u8, u8)])] = &[
        ("another precedence", precedence("voice", 21), &[(6, 4)]),
        (
            "one more",
            ports("video", &[(5002, BOTH), (5003, down)]),
            &[(7, 4)],
        ),
        (
            "one fewer",
            ports("video", &[(5003, down), (5004, up)]),
            &[(7, 4)],
        ),
        (
            "only the downlink",
            ports("video", &[(5003, down)]),
            &[(7, 5), (7, 4)],
        ),
        (
            "three",
            ports("video", &[(5003, down), (5005, down), (5006, up)]),
            &[(7, 4)],
        ),
        (
            "the one for the uplink",
            ports("video", &[(5006, up)]),
            &[(7, 5), (7, 4)],
        ),
        (
            "three again",
            ports("video", &[(5003, down), (5005, down), (5006, up)]),
            &[(7, 4)],
        ),
        // The old one for the uplink stays until the new one is there.
        ("others", ports("video", &[(5007, BOTH)]), &[(7, 5), (7, 4)]),
        // The place of the other one is free first.
        (
            "the place of another one",
            all_of(&[precedence("voice", 30), precedence("video", 40)]),
            &[(7, 4), (6, 4)],
        ),
        (
            "the place of another one, the other way round",
            all_of(&[precedence("voice", 50), precedence("video", 30)]),
            &[(6, 4), (7, 4)],
        ),
    ];
    for (what, change, expected) in steps {
        eps.notify(change.clone()).await;
        for (ebi, operation_code) in *expected {
            let asked = eps.asked(UPDATE, *ebi).await;
            assert_eq!(operation(&asked), Some(*operation_code), "{what}");
            eps.takes(&asked, *ebi).await;
        }
        eps.is_quiet().await;
        assert_eq!(eps.ue.borrow().deleted, 0, "{what}");
    }
    let of_voice = || eps.ue.borrow().tfts[&6][0].identifier;
    assert_eq!(of_voice(), 0, "it has kept its identifier");

    // Two that swap: there is no free place, so the UE deletes one, and gets it again.
    let swap = |voice, video| all_of(&[precedence("voice", voice), precedence("video", video)]);
    eps.notify(swap(30, 50)).await;
    eps.gives(UPDATE, 7).await;
    eps.gives(UPDATE, 6).await;
    eps.is_quiet().await;
    assert_eq!(eps.ue.borrow().deleted, 1);
    // Also when they swap back before that.
    eps.notify(swap(50, 30)).await;
    let asked = eps.asked(UPDATE, 7).await;
    eps.notify(swap(30, 50)).await;
    eps.takes(&asked, 7).await;
    eps.gives(UPDATE, 7).await;
    eps.gives(UPDATE, 6).await;
    eps.is_quiet().await;
    assert_eq!(eps.ue.borrow().deleted, 2);
    eps.end().await;
}

/// The bearer of the default flow is told first (TS 24.301 §6.4.3), then those of the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_bearer_is_told_first_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380515", &[voice(20)]).await;
    let default = json!({ "sessRules": { "s": { "sessRuleId": "s", "authDefQos": { "5qi": 8,
        "arp": { "priorityLevel": 7, "preemptCap": "NOT_PREEMPT",
            "preemptVuln": "PREEMPTABLE" } } } } });
    eps.notify(all_of(&[default, gone("voice"), video(30)]))
        .await;
    let asked = eps.asked(UPDATE, 5).await;
    let qos_now = qos_of(&asked).unwrap();
    assert_eq!((qos_now.qci, qos_now.pl, tft_of(&asked)), (8, 7, None));
    assert!(eps.net.sgw.has_no_request().await, "one at a time");
    eps.takes(&asked, 5).await;
    eps.gives(DELETE, 6).await;
    let asked = eps.gives(CREATE, 6).await;
    assert_eq!(qos_of(&asked).unwrap().qci, 7);
    // A rule with the QoS that the default flow had has a flow of its own now.
    let asked = eps.gives(CREATE, 7).await;
    assert_eq!(qos_of(&asked).unwrap().qci, 9);
    eps.is_quiet().await;
    eps.end().await;
}

/// A session that has come without N26: a rule changes, and another one goes, while the MME is
/// asked for the first of its bearers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_changes_while_the_first_bearers_are_made_3805() {
    alone!(_state);
    let net = Net::new(with(&[voice(20), video(30)])).await;
    let (reference, teid) = in_eps(&net, SUPI).await;
    let eps = Eps {
        net,
        reference,
        teid,
        ue: Default::default(),
    };
    let asked = eps.net.sgw.is_asked().await;
    assert_eq!(
        (asked.header.message_type, rates_of(&asked)[1]),
        (CREATE, 2_000)
    );
    let change = [qos("voice", json!({ "gbrDl": "4 Mbps" })), gone("video")];
    eps.notify(all_of(&change)).await;
    eps.takes(&asked, 6).await;
    let asked = eps.net.sgw.is_asked().await;
    assert_eq!(
        (asked.header.message_type, named(&asked)),
        (UPDATE, vec![6])
    );
    assert_eq!(rates_of(&asked)[1], 4_000);
    eps.takes(&asked, 6).await;
    eps.is_quiet().await;
    eps.end().await;
}

/// The SMF ends while the MME is asked. The SGW-C deletes the connection of before by the restart
/// counter (TS 23.007 §16.1A.2), so nothing is asked again; the session has the last rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_smf_that_restarts_while_a_bearer_changes_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380517", &[voice(20), video(30)]).await;
    eps.notify(all_of(&[
        gone("video"),
        qos("voice", json!({ "gbrDl": "4 Mbps" })),
    ]))
    .await;
    let asked = eps.asked(DELETE, 7).await;
    let flows = binding(&eps.reference).qos_flows;
    let ctx = smf_self();
    let state = ctx.read().unwrap().state_for_test();
    let id = session_of(&eps.reference).id;
    ctx.read().unwrap().sess_remove(id).unwrap();
    ctx.read().unwrap().restore_for_test(&state);
    eps.answers(&asked, 7, 16).await;
    assert!(eps.net.sgw.has_no_request().await);
    let restored = session_of(&eps.reference);
    assert!(restored.id != id && !restored.in_eps());
    assert_eq!(binding(&eps.reference).qos_flows, flows);
    eps.notify(qos("voice", json!({ "gbrDl": "5 Mbps" }))).await;
    assert!(eps.net.sgw.has_no_request().await);
    let given = moved(&eps.reference, &Asked::default());
    assert_eq!(given.keys().copied().collect::<Vec<_>>(), [5, 6]);
    eps.end().await;
}

/// The last rule of a flow takes the bearer with it, whatever the MME says (TS 23.401 §5.4.4.1, TS
/// 29.512 §4.2.4.15). Of two rules, the other one keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_rule_ends_its_bearer_in_eps_3805() {
    alone!(_state);
    let more = rule("more", 31, 5010, (7, 5), json!({}));
    let eps = Eps::new("imsi-001010000380505", &[voice(20), video(30), more]).await;
    let counted = without_bearer("mme");
    assert_eq!(eps.listed(), [5, 6, 7]);
    eps.notify(gone("video")).await;
    let asked = eps.gives(UPDATE, 7).await;
    assert_eq!(operation(&asked), Some(op::DELETE_PACKET_FILTERS));
    eps.is_quiet().await;

    let bodies = eps.notify(gone("more")).await;
    assert_eq!(fars(&bodies[0], ie::REMOVE_FAR), [0xA7]);
    eps.gives(DELETE, 7).await;
    eps.is_quiet().await;
    assert_eq!(eps.listed(), [5, 6]);

    // The voice goes, and another flow gets its QFI before the MME has answered. It has its own
    // bearer.
    let qfi = |id: &str| {
        let rules = binding(&eps.reference).pcc_sdf;
        let rule = rules.iter().find(|r| r.rule_id == id).unwrap();
        rule.flow.unwrap().qfi
    };
    let before = qfi("voice");
    eps.notify(gone("voice")).await;
    let asked = eps.asked(DELETE, 6).await;
    let third = rule("third", 40, 5012, (6, 9), json!({}));
    eps.notify(all_of(&[video(30), third])).await;
    assert!([qfi("video"), qfi("third")].contains(&before));
    eps.takes(&asked, 6).await;
    eps.gives(CREATE, 6).await;
    eps.gives(CREATE, 7).await;
    eps.is_quiet().await;
    eps.notify(gone("third")).await;
    eps.gives(DELETE, 7).await;
    eps.is_quiet().await;

    // Refused, and without an answer.
    eps.notify(gone("video")).await;
    let asked = eps.asked(DELETE, 6).await;
    eps.answers(&asked, 6, 94).await;
    eps.is_told().await;
    assert_eq!(eps.listed(), [5]);
    eps.ue.borrow_mut().tfts.clear();
    eps.notify(voice(20)).await;
    eps.gives(CREATE, 6).await;
    let short = Duration::from_millis(50);
    eps.net.sgw.pgw.set_bearer_t3_for_test(short).await;
    eps.notify(gone("voice")).await;
    eps.asked(DELETE, 6).await;
    until("it has gone", || eps.listed() == [5]).await;
    assert_eq!(without_bearer("mme"), counted);
    eps.end().await;
}

/// One request at a time, and then only what differs from the last state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_changes_are_one_request_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380506", &[voice(20)]).await;
    let rate = |mbps: u32| qos("voice", json!({ "gbrDl": format!("{mbps} Mbps") }));
    eps.notify(rate(3)).await;
    let asked = eps.asked(UPDATE, 6).await;
    for mbps in 4..24 {
        eps.notify(rate(mbps)).await;
    }
    assert!(eps.net.sgw.has_no_request().await);
    assert_eq!(rates_of(&asked)[1], 3_000);
    eps.takes(&asked, 6).await;
    let asked = eps.gives(UPDATE, 6).await;
    assert_eq!(rates_of(&asked)[1], 23_000);
    eps.is_quiet().await;

    // Back to what the MME has.
    eps.notify(rate(3)).await;
    let asked = eps.asked(UPDATE, 6).await;
    eps.notify(rate(4)).await;
    eps.notify(rate(3)).await;
    eps.takes(&asked, 6).await;
    eps.is_quiet().await;

    // A rule that goes before the MME has made its bearer.
    eps.notify(video(30)).await;
    let asked = eps.asked(CREATE, 0).await;
    eps.notify(gone("video")).await;
    assert_eq!(eps.listed(), [5, 6]);
    eps.answers(&asked, 7, 16).await;
    let deleted = eps.asked(DELETE, 7).await;
    eps.answers(&deleted, 7, 16).await;
    eps.is_quiet().await;
    // And one that comes and goes while the MME is asked for something else.
    eps.notify(rate(5)).await;
    let asked = eps.asked(UPDATE, 6).await;
    eps.notify(video(30)).await;
    eps.notify(gone("video")).await;
    eps.takes(&asked, 6).await;
    eps.is_quiet().await;

    // Another flow has the QFI when the answer comes.
    eps.notify(video(30)).await;
    let asked = eps.asked(CREATE, 0).await;
    eps.notify(gone("video")).await;
    eps.notify(rule("third", 40, 5010, (6, 9), json!({}))).await;
    eps.answers(&asked, 7, 16).await;
    let deleted = eps.asked(DELETE, 7).await;
    eps.answers(&deleted, 7, 16).await;
    let asked = eps.gives(CREATE, 8).await;
    assert_eq!(qos_of(&asked).unwrap().qci, 6);
    eps.is_quiet().await;
    eps.end().await;
}

/// A change during a move goes to where the session is after it. The MME has the bearers as it was
/// given them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_that_changes_during_a_move_3805() {
    alone!(_state);
    let supi = "imsi-001010000380507";
    let third = rule("third", 40, 5010, (6, 9), json!({}));
    let eps = Eps::new(supi, &[voice(20), video(30), third]).await;
    let counted = without_bearer("mme");
    let sgw = &eps.net.sgw;

    // On its way back to 5GS nothing goes to the MME.
    let qfis = || {
        let binding = binding(&eps.reference);
        let flows = binding.qos_flows.iter().map(|f| f.qfi);
        let all = std::iter::once(binding.qfi).chain(flows);
        all.map(|qfi| (qfi, false)).collect::<Vec<_>>()
    };
    let (octets, _) = connection(&eps.reference);
    eps.arrives().await;
    assert_eq!(prepare(supi, &octets, json!({})).await.status, 201);
    acknowledge(&eps.reference, GNB, &qfis()).await;
    eps.notify(qos("voice", json!({ "gbrDl": "4 Mbps" }))).await;
    assert!(sgw.has_no_request().await);
    assert_eq!(ends(&eps.reference, "COMPLETED").await, 200);
    let (n1, _) = eps.net.amf.transfer().await;
    assert!(super::eps_flows::mapped(&n1).contains_key(&6));
    assert!(sgw.has_no_request().await);
    side_effects_settled().await;
    cancel_gsm_timer_for_test(&eps.reference);

    // And to EPS again: the voice changes, the video goes, and there are two new flows. The AMF
    // gives one the identity of the video, and the other one 9, of which the MME does not know.
    crate::eps_flows::configure(5);
    let given = moved(&eps.reference, &Asked::default());
    assert_eq!(given.keys().copied().collect::<Vec<_>>(), [5, 6, 7, 8]);
    eps.notify(qos("voice", json!({ "gbrDl": "6 Mbps" }))).await;
    eps.notify(gone("video")).await;
    eps.notify(rule("fourth", 50, 5012, (5, 1), json!({})))
        .await;
    eps.notify(rule("fifth", 60, 5013, (70, 1), json!({})))
        .await;
    assert!(sgw.has_no_request().await);
    let all: Vec<_> = (5..=8)
        .map(|ebi| (ebi, 0x3800 + u32::from(ebi), HERE))
        .collect();
    let (cause, outcome) = sgw.asked_to_modify_bearers(eps.teid, &all).await;
    assert_eq!((cause, outcome.len()), (16, 4));
    let mut ue = Ue::default();
    for (ebi, (_, tft)) in given {
        tft.into_iter().for_each(|tft| ue.gets(ebi, &tft));
    }
    *eps.ue.borrow_mut() = ue;
    let mut seen = Vec::new();
    while seen.len() < 3 {
        let asked = sgw.is_asked().await;
        let kind = asked.header.message_type;
        let ebi = named(&asked)[0];
        seen.push((kind, ebi));
        eps.takes(&asked, if kind == CREATE { 9 } else { ebi })
            .await;
    }
    seen.sort();
    assert_eq!(seen, [(CREATE, 0), (UPDATE, 6), (UPDATE, 7)]);
    eps.is_quiet().await;
    assert_eq!(eps.bearer_of("fourth"), Some((7, true)));
    assert_eq!(eps.bearer_of("fifth"), Some((9, true)));
    assert_eq!(without_bearer("mme"), counted, "nothing was refused");
    crate::eps_flows::configure(crate::eps_flows::DEFAULT_PER_SESSION);
    eps.end().await;
}

/// After a change in EPS the session goes back to 5GS with the bearers of the last state, and the
/// UE and the NG-RAN get what they do not have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_state_goes_back_to_5gs_3805() {
    alone!(_state);
    let supi = "imsi-001010000380508";
    let eps = Eps::new(supi, &[voice(20), video(30)]).await;
    eps.notify(gone("voice")).await;
    eps.gives(DELETE, 6).await;
    eps.notify(rule("third", 40, 5010, (6, 9), json!({}))).await;
    eps.gives(CREATE, 9).await;
    eps.is_quiet().await;
    let (octets, _) = connection(&eps.reference);
    eps.net.sgw.modify(eps.teid, (0x3805, HERE)).await;
    let resp = prepare(supi, &octets, json!({})).await;
    assert_eq!(resp.status, 201);
    let n2 = n2_transfer::test_view::setup_request(&resp.http.parts[0].data);
    let mut e_rabs: Vec<_> = n2.flows.iter().map(|f| f.2).collect();
    e_rabs.sort();
    assert_eq!(e_rabs, [Some(5), Some(7), Some(9)]);
    let flows: Vec<_> = n2.flows.iter().map(|f| (f.0, false)).collect();
    let mut taken = acknowledge(&eps.reference, GNB, &flows).await;
    taken.sort();
    assert_eq!(taken, [5, 7, 9]);
    eps.net.upf.clear_seen();
    assert_eq!(ends(&eps.reference, "COMPLETED").await, 200);
    let bodies = eps.net.upf.modification_bodies();
    assert_eq!(fars(&bodies[0], ie::REMOVE_FAR), [0xA7, 0xA9]);
    let (n1, _) = eps.net.amf.transfer().await;
    let operations: Vec<_> = (super::eps_flows::mapped(&n1).into_iter())
        .map(|(ebi, (operation, _))| (ebi, operation))
        .collect();
    assert!(operations.contains(&(6, 2)), "deleted: {operations:?}");
    assert!(!operations.contains(&(7, 2)), "{operations:?}");
    assert!(eps.net.sgw.has_no_request().await);
    side_effects_settled().await;
    cancel_gsm_timer_for_test(&eps.reference);
    eps.end().await;
}

/// What the MME refuses for now is asked again after the guard time, five times at most, and what
/// it refuses otherwise not until something else is wanted, or by another SGW-C.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_mme_that_refuses_a_bearer_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380509", &[video(30)]).await;
    *GUARD_FOR_TEST.lock().unwrap() = Some(Duration::from_millis(20));
    let sgw = &eps.net.sgw;
    let counted = without_bearer("mme");

    // For now, at both levels, and for each kind of request.
    eps.notify(voice(20)).await;
    for (cause, of_the_bearer) in [(110, 110), (16, 110), (123, 16)] {
        let asked = eps.asked(CREATE, 0).await;
        let causes = (cause, of_the_bearer);
        sgw.answers_both(&asked, eps.teid, 0, (0, HERE), causes)
            .await;
    }
    eps.gives(CREATE, 7).await;
    eps.is_quiet().await;
    eps.notify(qos("voice", json!({ "gbrDl": "4 Mbps" }))).await;
    for _ in 1..=5 {
        let asked = eps.asked(UPDATE, 7).await;
        eps.answers(&asked, 7, 110).await;
    }
    eps.is_told().await;
    // It shows that the UE has moved.
    sgw.modify(eps.teid, (0x3805, HERE)).await;
    eps.gives(UPDATE, 7).await;
    eps.is_quiet().await;
    eps.notify(gone("voice")).await;
    let asked = eps.asked(DELETE, 7).await;
    eps.answers(&asked, 7, 110).await;
    eps.gives(DELETE, 7).await;
    eps.is_quiet().await;
    assert_eq!(without_bearer("mme"), counted);

    // For good.
    eps.notify(voice(20)).await;
    let asked = eps.asked(CREATE, 0).await;
    eps.answers(&asked, 0, 88).await;
    eps.is_told().await;
    assert_eq!(without_bearer("mme"), counted + 1);
    assert_eq!(eps.listed(), [5, 6]);
    let has = eps.bearer_of("voice");
    assert_eq!(has, None, "it goes on over the default bearer");
    sgw.modify(eps.teid, (0x3805, HERE)).await;
    eps.notify(ports("video", &[(5003, BOTH)])).await;
    let asked = eps.asked(UPDATE, 6).await;
    eps.answers(&asked, 6, 88).await;
    eps.is_told().await;
    sgw.modify(eps.teid, (0x3805, HERE)).await;
    eps.is_told().await;
    assert_eq!(without_bearer("mme"), counted + 1, "once");
    // Another change of the one is none of the other.
    eps.notify(ports("video", &[(5004, BOTH)])).await;
    let asked = eps.asked(UPDATE, 6).await;
    assert_eq!(operation(&asked), Some(op::REPLACE_PACKET_FILTERS));
    eps.takes(&asked, 6).await;
    eps.is_quiet().await;
    // Another SGW-C.
    sgw.takes_over.set(Some(SGW + 1));
    sgw.modify(eps.teid, (0x3805, HERE)).await;
    let asked = sgw.is_asked().await;
    assert_eq!(
        (asked.header.message_type, asked.header.teid),
        (CREATE, Some(SGW + 1))
    );
    eps.answers(&asked, 0, 88).await;
    eps.is_told().await;
    // The rule comes back.
    eps.notify(gone("voice")).await;
    eps.is_told().await;
    eps.notify(voice(20)).await;
    let asked = sgw.is_asked().await;
    eps.takes(&asked, 7).await;
    eps.is_quiet().await;

    // The MME does not have the bearer at all: its packets go over the default one.
    eps.notify(qos("voice", json!({ "gbrDl": "5 Mbps" }))).await;
    let asked = sgw.is_asked().await;
    eps.answers(&asked, 7, 64).await;
    eps.ue.borrow_mut().tfts.remove(&7);
    eps.is_quiet().await;
    assert_eq!((eps.bearer_of("voice"), eps.listed()), (None, vec![5, 6]));
    eps.end().await;
}

/// Without an answer the MME may have the change, so the next one is told against it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_mme_that_does_not_answer_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380510", &[voice(20)]).await;
    let sgw = &eps.net.sgw;
    let t3 = |ms: u64| sgw.pgw.set_bearer_t3_for_test(Duration::from_millis(ms));
    let rate = |mbps: u32| qos("voice", json!({ "gbrDl": format!("{mbps} Mbps") }));
    t3(50).await;
    eps.notify(rate(4)).await;
    eps.asked(UPDATE, 6).await;
    until("all is told", || {
        !session_of(&eps.reference).qos_changes.is_told_for_test()
    })
    .await;
    while !sgw.has_no_request().await {}
    t3(15_000).await;
    eps.notify(rate(2)).await;
    let asked = eps.gives(UPDATE, 6).await;
    assert_eq!(rates_of(&asked)[1], 2_000);
    eps.is_quiet().await;
    eps.end().await;
}

/// The session goes, or the MME ends the bearer, while the MME is asked: nothing of the bearer is
/// left, and it is not asked for again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bearer_that_ends_while_it_changes_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380511", &[voice(20), video(30)]).await;
    let sgw = &eps.net.sgw;
    let rate = |mbps: u32| qos("voice", json!({ "gbrDl": format!("{mbps} Mbps") }));
    eps.notify(rate(4)).await;
    let update = eps.asked(UPDATE, 6).await;

    // The UE asks for a change of the same bearer: a collision (cause 101).
    let refused = sgw.ask(68, eps.teid, |msg| {
        super::ipv6_dedicated_bearers::command(msg, Some(6), op::ADD_PACKET_FILTERS, FROM_V4);
    });
    let refused = refused.await;
    assert_eq!(refused.header.message_type, 69);
    assert_eq!(
        refused.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value[0],
        101
    );

    // The MME ends it (TS 23.401 §5.4.4.2).
    let deleted = sgw.ask(66, eps.teid, |msg| {
        let mut bearer = Gtp2BearerContextIe::new();
        bearer.set_ebi(6);
        msg.add_bearer_context(0, &bearer);
    });
    let deleted = deleted.await;
    assert_eq!(
        (deleted.header.message_type, named(&deleted)),
        (DELETE, vec![6])
    );
    let sequence = deleted.header.sequence_number;
    let mut accept = Gtp2Message::new(Gtp2Header::new(DELETE + 1, eps.teid, sequence));
    accept.add_ie(Gtp2Ie::from_slice(Gtp2IeType::Cause as u8, 0, &[16, 0]));
    sgw.send(&accept).await;
    until("the bearer has ended", || eps.listed() == [5, 7]).await;
    eps.answers(&update, 6, 16).await;
    eps.ue.borrow_mut().tfts.remove(&6);
    eps.is_quiet().await;
    assert_eq!((eps.listed(), eps.bearer_of("voice")), (vec![5, 7], None));
    // Its next change gets one.
    eps.notify(rate(5)).await;
    eps.gives(CREATE, 6).await;
    eps.is_quiet().await;

    // The connection ends.
    eps.notify(rate(6)).await;
    let update = eps.asked(UPDATE, 6).await;
    sgw.delete(eps.teid).await;
    ends_settled().await;
    assert!(lookup_policy_binding(&eps.reference).is_none());
    eps.net.upf.clear_seen();
    eps.answers(&update, 6, 16).await;
    assert!(sgw.has_no_request().await);
    assert!(eps.net.upf.modification_bodies().is_empty());
    set_sgw_port_for_test(None);
    *S5S8_SERVER_FOR_TEST.lock().unwrap() = None;
    eps.net.end().await;
}

const FROM_V4: &str = "permit out 17 from 198.51.100.7 5004 to assigned";

/// The UPF does not take the changed rules, so the MME gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_the_upf_refuses_is_not_told_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380512", &[voice(20)]).await;
    let before = binding(&eps.reference).qos_flows;
    // The first one is for the Session-AMBR.
    eps.net.upf.reject_modification(2);
    eps.notify(all_of(&[
        video(30),
        qos("voice", json!({ "gbrDl": "4 Mbps" })),
    ]))
    .await;
    eps.is_quiet().await;
    assert_eq!(binding(&eps.reference).qos_flows, before);
    eps.end().await;
}

/// The QoS rules (identifier, operation) and the flow descriptions (QFI, operation) in a request.
fn for_ue(asked: &Gtp2Message) -> (Vec<(u8, u8)>, Vec<(u8, u8)>) {
    let Some(options) = ProtocolOptions::of_bearer(&of_bearer(asked)) else {
        return Default::default();
    };
    let of = |id: u16| {
        eps_iwk::pco_container(options.contents(), id)
            .unwrap_or_default()
            .to_vec()
    };
    let (all, mut rules) = (of(container::NW_QOS_RULES), Vec::new());
    let mut at = 0;
    while at < all.len() {
        rules.push((all[at], all[at + 3] >> 5));
        at += 3 + usize::from(u16::from_be_bytes([all[at + 1], all[at + 2]]));
    }
    let (all, mut flows) = (of(container::NW_QOS_FLOW_DESCRIPTIONS), Vec::new());
    let mut at = 0;
    while at < all.len() {
        flows.push((all[at], all[at + 1] >> 5));
        let parameters = all[at + 2] & 0x3F;
        at += 3;
        for _ in 0..parameters {
            at += 2 + usize::from(all[at + 1]);
        }
    }
    (rules, flows)
}

/// The UE gets the QoS rules of the PCC rules as it has them in 5GS, and the description of the
/// flow (TS 23.502 §4.11.1.5.4.3): only what has changed, and nothing again that it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ue_gets_its_rules_for_5gs_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380513", &[voice(20)]).await;
    let of = |id: &str| {
        let rules = binding(&eps.reference).pcc_sdf;
        let rule = rules.into_iter().find(|r| r.rule_id == id).unwrap();
        (rule.ue.unwrap().qri, rule.flow.unwrap().qfi)
    };
    let more = rule("more", 61, 5010, (7, 5), json!({}));
    eps.notify(all_of(&[video(60), more])).await;
    let asked = eps.gives(CREATE, 7).await;
    let ((video, qfi), (more, _)) = (of("video"), of("more"));
    let (mut rules, flows) = for_ue(&asked);
    rules.sort();
    let mut expected = vec![(video, 1), (more, 1)];
    expected.sort();
    assert_eq!((rules, flows), (expected, vec![(qfi, 1)]));
    eps.is_quiet().await;

    // The bit rates only.
    let (voice, of_voice) = of("voice");
    eps.notify(qos("voice", json!({ "gbrDl": "4 Mbps" }))).await;
    let asked = eps.gives(UPDATE, 6).await;
    assert_eq!(for_ue(&asked), (vec![], vec![(of_voice, 1)]));
    // Another filter only.
    eps.notify(ports("voice", &[(5020, BOTH)])).await;
    let asked = eps.gives(UPDATE, 6).await;
    assert_eq!(for_ue(&asked), (vec![(voice, 1)], vec![]));
    eps.is_quiet().await;
    // One of the two rules goes. The description has the identity of the bearer now.
    eps.notify(gone("more")).await;
    let asked = eps.gives(UPDATE, 7).await;
    assert_eq!(for_ue(&asked), (vec![(more, 2)], vec![(qfi, 1)]));
    eps.is_quiet().await;

    // The UE refuses the parameters, and gets them again with the next change.
    eps.net.sgw.ue_refuses.set(Some((true, 83)));
    eps.notify(ports("voice", &[(5021, BOTH)])).await;
    eps.gives(UPDATE, 6).await;
    eps.is_quiet().await;
    eps.net.sgw.ue_refuses.set(None);
    eps.notify(qos("voice", json!({ "gbrDl": "5 Mbps" }))).await;
    let asked = eps.gives(UPDATE, 6).await;
    assert_eq!(for_ue(&asked), (vec![(voice, 1)], vec![(of_voice, 1)]));
    eps.is_quiet().await;

    // It has refused those of a new bearer.
    eps.net.sgw.ue_refuses.set(Some((true, 83)));
    eps.notify(rule("third", 70, 5050, (6, 9), json!({}))).await;
    eps.gives(CREATE, 8).await;
    eps.is_quiet().await;
    eps.net.sgw.ue_refuses.set(None);
    eps.notify(qos("third", json!({ "5qi": 8 }))).await;
    let asked = eps.gives(UPDATE, 8).await;
    let (third, of_third) = of("third");
    assert_eq!(for_ue(&asked), (vec![(third, 1)], vec![(of_third, 1)]));
    eps.is_quiet().await;
    // A UE has 16 packet filters.
    eps.notify(gone("third")).await;
    eps.gives(DELETE, 8).await;

    // Rules that a PCO has no room for: the UE at least loses the old one.
    let long = |first: u16, count| {
        (first..first + count)
            .map(|n| (n, BOTH))
            .collect::<Vec<_>>()
    };
    let rates = json!({ "gbrUl": "64 Kbps", "gbrDl": "1 Mbps", "maxbrUl": "128 Kbps",
        "maxbrDl": "1 Mbps" });
    let mut other = rule("other", 22, 5010, (1, 2), rates);
    policy::merge_patch(&mut other, &ports("other", &long(5030, 6)));
    eps.notify(all_of(&[ports("voice", &long(5040, 8)), other]))
        .await;
    let asked = eps.gives(UPDATE, 6).await;
    assert_eq!(for_ue(&asked), (vec![(voice, 2)], vec![(of_voice, 1)]));
    eps.is_quiet().await;
    eps.end().await;
}

/// A bearer that is not of a QoS flow keeps its precedences: those of the flows make way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_filters_make_way_for_those_of_other_bearers_3805() {
    alone!(_state);
    let eps = Eps::new("imsi-001010000380514", &[]).await;
    let sess = session_of(&eps.reference);
    let mut local = super::ipv6_dedicated_bearers::rule(&[FROM_V4]);
    local.name = "local".into();
    let server = eps.net.sgw.pgw.clone();
    let request = local.to_request();
    let activation = tokio::spawn(async move {
        crate::eps_bearer::activate(&server, sess.id, request)
            .await
            .is_ok()
    });
    let asked = eps.asked(CREATE, 0).await;
    let local = eps_tft::decode(&tft_of(&asked).unwrap()).unwrap().filters;
    eps.answers(&asked, 6, 16).await;
    assert!(activation.await.unwrap());
    let taken = local[0].precedence;
    eps.notify(video(taken.into())).await;
    let asked = eps.asked(CREATE, 0).await;
    let own = eps_tft::decode(&tft_of(&asked).unwrap()).unwrap().filters;
    assert_eq!(own[0].precedence, taken + 1);
    eps.answers(&asked, 7, 16).await;
    eps.is_told().await;
    assert_eq!(eps.listed(), [5, 6, 7]);
    eps.end().await;
}
