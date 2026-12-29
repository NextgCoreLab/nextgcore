//! The QoS rule and the QoS flow description that a UE in EPS gets for a dedicated bearer (#3811),
//! and its refusal of them (#3827).

use super::ipv6_dedicated_bearers::{
    command, command_at, rule, SgwPort, FROM_ANY, QFI_OF_6, SGW_U_OF_6,
};
use super::ipv6_pdn_connections::{cause, teid_of, Sgw, SGW_U};
use super::ipv6_sessions::{tunnel_to, Configured, BOTH, POOLS};
use super::moves_from_eps::{at, PCO};
use super::session_release::until;
use super::*;
use crate::context::{FlowDirection, PolicyBinding, SmfBearer, SmfContext, SmfSess};
use crate::eps_rules::{of, ForUe, RuleOfUe};
use crate::eps_tft::{op, PacketFilter};
use crate::gtp_build::gtp2_message_type as kind;
use crate::pfcp_path::stand_in;
use nextgcore_gtp::v2::{Gtp2Message, ProtocolOptions};
use policy::pdu_session_type::IPV4;
use serde_json::json;

const RULES: u16 = 0x1c;
const DESCRIPTIONS: u16 = 0x1f;
/// "Create new QoS rule" and "delete existing QoS rule", neither of them the default one.
const CREATE: u8 = 0x20;
const DELETE: u8 = 0x40;

fn filter(precedence: u8, flow: &str) -> PacketFilter {
    PacketFilter {
        direction: FlowDirection::Bidirectional,
        identifier: 0,
        precedence,
        flow_description: flow.into(),
    }
}

/// The contents of container `id` in `options`.
fn container(options: &ProtocolOptions, id: u16) -> Option<Vec<u8>> {
    eps_iwk::pco_container(options.contents(), id).map(|c| c.to_vec())
}

/// The options for the UE in the Bearer Context of `asked`, which has them nowhere else.
fn options(asked: &Gtp2Message) -> Option<ProtocolOptions> {
    assert_eq!(ProtocolOptions::of(asked), None);
    ProtocolOptions::of_bearer(&asked.bearer_context(0).unwrap().unwrap())
}

/// A session in EPS with the PDU session 7, and a dedicated bearer.
struct Bearers {
    ctx: SmfContext,
    sess: SmfSess,
    bearer: SmfBearer,
    binding: PolicyBinding,
}

impl Bearers {
    fn new() -> Self {
        let mut ctx = SmfContext::new();
        ctx.init(8, 8, 32);
        let ue = ctx.ue_add_by_imsi(&[0x99]).unwrap();
        let sess = ctx.sess_add_by_apn(ue.id, "internet", 6).unwrap();
        ctx.sess_modify(sess.id, |s| s.eps_psi = Some(7)).unwrap();
        let mut bearer = ctx.bearer_add(sess.id).unwrap();
        (bearer.qfi, bearer.qos.index) = (QFI_OF_6, 5);
        Self {
            sess: ctx.sess_find_by_id(sess.id).unwrap(),
            ctx,
            bearer,
            binding: PolicyBinding::snapshot_default(),
        }
    }

    fn of(&self, filters: Option<&[PacketFilter]>) -> ForUe {
        let binding = Some(&self.binding);
        of(&self.ctx, &self.sess, binding, &self.bearer, filters)
    }

    /// The rule with `filters`, and its precedence, the octet before the last one.
    fn precedence(&self, filters: &[PacketFilter]) -> Option<u8> {
        let options = self.of(Some(filters)).options.unwrap();
        let rule = container(&options, RULES)?;
        assert_eq!(rule[0], QFI_OF_6);
        assert_eq!(rule[3], CREATE | filters.len() as u8);
        assert_eq!(rule[rule.len() - 1], QFI_OF_6);
        Some(rule[rule.len() - 2])
    }

    /// Another bearer, for which the UE has the rule of `filters`.
    fn has_another(&mut self, filters: &[PacketFilter]) {
        let rule = self.of(Some(filters)).rule;
        assert!(rule.is_some());
        let other = self.ctx.bearer_add(self.sess.id).unwrap();
        self.ctx.bearer_modify(other.id, |b| b.rule_of_ue = rule);
        self.sess = self.ctx.sess_find_by_id(self.sess.id).unwrap();
    }
}

/// The octets of TS 24.501 Figures 9.11.4.13.2 to 9.11.4.13.4 and 9.11.4.12.2.
#[test]
fn a_bearer_is_one_rule_with_the_filters_of_its_tft_3811() {
    let mut own = Bearers::new();
    let mut filters = [
        filter(9, "permit out 17 from 198.51.100.7 5004 to assigned"),
        filter(7, FROM_ANY),
        filter(8, "permit out 6 from any to assigned"),
    ];
    filters[1].direction = FlowDirection::DownlinkOnly;
    filters[2].direction = FlowDirection::UplinkOnly;
    let got = own.of(Some(&filters));
    let options = got.options.unwrap();
    let udp_from_5004 = [0x30, 17, 0x50, 0x13, 0x8c];
    let expected = [
        &[QFI_OF_6, 0, 30, CREATE | 3, 0x31, 14, 0x10, 198, 51, 100, 7][..],
        &[255, 255, 255, 255],
        &udp_from_5004,
        &[0x12, 5],
        &udp_from_5004,
        &[0x23, 2, 0x30, 6, 7, QFI_OF_6],
    ]
    .concat();
    assert_eq!(container(&options, RULES).unwrap(), expected);
    // Without an EPS bearer identity, which the MME has not given yet: the 5QI alone.
    let description = [QFI_OF_6, 0x20, 0x41, 1, 1, 5];
    assert_eq!(container(&options, DESCRIPTIONS).unwrap(), description);
    assert!(!options.extended());
    own.bearer.ebi = 6;
    let options = own.of(None).options.unwrap();
    let description = [QFI_OF_6, 0x20, 0x42, 1, 1, 5, 7, 1, 0x60];
    assert_eq!(container(&options, DESCRIPTIONS).unwrap(), description);
    assert_eq!(container(&options, RULES), None, "the TFT is the same");
    own.sess.extended_options = true;
    assert!(own.of(None).options.unwrap().extended());

    // The rates of a GBR bearer: guaranteed and maximum, uplink first, in units of 1 kbit/s.
    let qos = &mut own.bearer.qos;
    (qos.index, qos.gbr_uplink, qos.gbr_downlink) = (1, 100_000, 200_000);
    (qos.mbr_uplink, qos.mbr_downlink) = (120_000, 220_000);
    let options = own.of(None).options.unwrap();
    let rates = (2..).zip([100, 200, 120, 220]);
    let rates: Vec<u8> = rates.flat_map(|(id, kbps)| [id, 3, 1, 0, kbps]).collect();
    let head = [QFI_OF_6, 0x20, 0x46, 1, 1, 1];
    let description = [&head[..], &rates, &[7, 1, 0x60]].concat();
    assert_eq!(container(&options, DESCRIPTIONS).unwrap(), description);

    // Not for a UE without 5GS. One that was there has an SM context.
    own.sess.eps_psi = None;
    assert!(own.of(Some(&filters)).options.is_none());
    assert!(own.of(Some(&filters)).rule.is_none());
    own.sess.sm_context_ref = Some("r".into());
    assert!(own.of(Some(&filters)).options.is_some());
}

/// No two rules of a session have the same precedence, and those from 70 to 99 and 255 are not for
/// this one (TS 24.501 §6.2.5.1.1.3).
#[test]
fn a_rule_has_a_precedence_of_its_own_3811() {
    let mut own = Bearers::new();
    let at = |precedence| [filter(precedence, FROM_ANY)];
    for (of_filter, of_rule) in [
        (0, 0),
        (69, 69),
        (70, 100),
        (99, 100),
        (254, 254),
        (255, 254),
    ] {
        assert_eq!(own.precedence(&at(of_filter)), Some(of_rule));
    }
    own.has_another(&at(7));
    assert_eq!(own.precedence(&at(7)), Some(8));
    own.binding.pcc_sdf = vec![serde_json::from_value(json!({
        "ruleId": "r", "precedence": 8, "dlPdrIds": [], "dlFlows": [], "qerId": 1,
        "mbrUlBps": 0, "mbrDlBps": 0,
    }))
    .unwrap()];
    assert_eq!(own.precedence(&at(7)), Some(8), "the UE has no rule for it");
    own.binding.pcc_sdf[0].ue = Some(crate::qos_flow::UeRule {
        qri: 1,
        filters: vec![],
        precedence: None,
    });
    assert_eq!(own.precedence(&at(7)), Some(9));

    // At the UE it is not at the precedence of its PCC rule.
    own.binding.pcc_sdf[0].ue.as_mut().unwrap().precedence = Some(9);
    assert_eq!(own.precedence(&at(7)), Some(8));
    own.binding.pcc_sdf[0].precedence = 7;
    assert_eq!(own.precedence(&at(9)), Some(10));

    // It keeps its own, whatever its filters are then.
    own.bearer.rule_of_ue = own.of(Some(&at(20))).rule;
    let rule = own.bearer.rule_of_ue;
    (own.ctx).bearer_modify(own.bearer.id, |b| b.rule_of_ue = rule);
    assert_eq!(own.precedence(&at(7)), Some(20));
}

/// The bearer is there without a rule in 5GS, when the UE cannot have it. An old one is deleted.
#[test]
fn a_rule_that_the_ue_cannot_have_is_left_out_3811() {
    let flow = |n: usize| {
        filter(
            n as u8,
            &format!("permit out 17 from any {} to assigned", 5000 + n),
        )
    };
    let several = |n: usize| (0..n).map(flow).collect::<Vec<_>>();
    let mut own = Bearers::new();
    let all = [filter(1, "permit out ip from any to assigned")];
    let has_rule = |own: &Bearers, filters: &[PacketFilter]| {
        let got = own.of(Some(filters));
        let options = got.options.unwrap();
        assert!(container(&options, DESCRIPTIONS).is_some());
        let rule = container(&options, RULES);
        assert_eq!(rule.is_some(), got.rule.is_some());
        rule.is_some()
    };
    assert!(!has_rule(&own, &all), "each packet matches it");
    assert!(!has_rule(&own, &[]));
    assert!(has_rule(&own, &several(15)));
    assert!(!has_rule(&own, &several(16)));
    own.has_another(&several(5));
    assert!(has_rule(&own, &several(10)));
    assert!(!has_rule(&own, &several(11)), "of all rules together");
    // It gets a sixth filter: the UE has the old rule or the new one.
    let other = own.sess.bearer_ids[1];
    let next = own.of(Some(&several(6))).rule;
    (own.ctx).bearer_modify(other, |b| b.next_rule_of_ue = next);
    assert!(has_rule(&own, &several(9)));
    assert!(!has_rule(&own, &several(10)), "with the new rule");
    (own.ctx).bearer_modify(other, |b| b.next_rule_of_ue = None);
    own.binding.pcc_sdf = vec![serde_json::from_value(json!({
        "ruleId": "r", "precedence": 200, "dlPdrIds": [], "dlFlows": [], "qerId": 1,
        "mbrUlBps": 0, "mbrDlBps": 0,
        "ue": { "qri": 1, "filters": [{ "flow": FROM_ANY, "uplink": true, "downlink": true }] },
    }))
    .unwrap()];
    assert!(!has_rule(&own, &several(10)), "and those of PCC rules");

    // 14 filters of 16 octets have no room in a container of 255 octets, or in a PCO with 251.
    let long = |n: usize| -> Vec<_> {
        let from = |n| format!("permit out 17 from 198.51.100.{n} 5004 to assigned");
        (0..n).map(|n| filter(n as u8, &from(n))).collect()
    };
    let mut own = Bearers::new();
    assert!(has_rule(&own, &long(14)));
    assert!(!has_rule(&own, &long(15)), "not in the PCO");
    own.sess.extended_options = true;
    assert!(has_rule(&own, &long(15)));

    own.bearer.rule_of_ue = own.of(Some(&several(1))).rule;
    assert_eq!(own.of(None).rule, own.bearer.rule_of_ue, "the same TFT");
    let got = own.of(Some(&all));
    assert!(got.rule.is_none());
    let rule = container(&got.options.unwrap(), RULES).unwrap();
    assert_eq!(rule, [QFI_OF_6, 0, 1, DELETE]);
}

fn rule_of_6(answer: &Gtp2Message) -> Option<RuleOfUe> {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let bearer = ctx.bearer_find_by_ebi(at(answer).id, 6);
    bearer.expect("bearer 6").rule_of_ue
}

/// The UE gets the rule with the bearer, and the changed one with a changed TFT. It has none after
/// its refusal of the first, and the old one after its refusal of a change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ue_gets_the_rule_of_a_bearer_or_refuses_it_3811_3827() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let _port = SgwPort::of(&sgw);
    sgw.pgw.set_local_pcc_rules(vec![rule(&[FROM_ANY])]);
    let filters_in = |asked: &Gtp2Message| {
        let rule = container(&options(asked)?, RULES)?;
        assert_eq!((rule[0], rule[3] & 0xf0), (QFI_OF_6, CREATE));
        Some(rule[3] & 0x0f)
    };
    let flow = "permit out 17 from 198.51.100.7 5004 to assigned";
    let refused = [None, Some((true, 83)), Some((false, 44))];
    for (ue, first) in (0xc5..).zip(refused) {
        let answer = sgw.create(ue, IPV4, false, SGW_U, &PCO).await;
        assert_eq!(cause(&answer), 16);
        let teid = teid_of(&answer);
        let asked = sgw.is_asked().await;
        assert_eq!(asked.header.message_type, kind::CREATE_BEARER_REQUEST);
        assert_eq!(filters_in(&asked), Some(1));
        sgw.ue_refuses.set(first);
        sgw.accepts(&asked, teid, 6, SGW_U_OF_6).await;
        until("bearer 6 is there", || at(&answer).bearer_ids.len() == 2).await;
        until("bearer 6 has its identity", || {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            ctx.bearer_find_by_ebi(at(&answer).id, 6).is_some()
        })
        .await;
        let had = rule_of_6(&answer);
        assert_eq!(had.is_some(), first.is_none(), "{first:?}");

        for (n, refuses) in [(2, Some((true, 84))), (3, None)] {
            sgw.ue_refuses.set(refuses);
            stand_in.clear_seen();
            let fill = |msg: &mut Gtp2Message| command(msg, Some(6), op::ADD_PACKET_FILTERS, flow);
            let update = sgw.ask(kind::BEARER_RESOURCE_COMMAND, teid, fill).await;
            assert_eq!(update.header.message_type, kind::UPDATE_BEARER_REQUEST);
            assert_eq!(filters_in(&update), Some(n));
            sgw.accepts(&update, teid, 6, SGW_U_OF_6).await;
            until("the UPF has the filters", || {
                !stand_in.modification_bodies().is_empty()
            })
            .await;
            match refuses {
                Some(_) => assert_eq!(rule_of_6(&answer), had),
                None => assert!(![had, None].contains(&rule_of_6(&answer))),
            }
        }
        sgw.delete(teid).await;
    }

    // A UE that has said nothing of 5GS.
    sgw.ue_refuses.set(None);
    let answer = sgw.create(0xc9, IPV4, false, SGW_U, &[]).await;
    let asked = sgw.is_asked().await;
    assert_eq!(options(&asked), None);
    sgw.accepts(&asked, teid_of(&answer), 6, SGW_U_OF_6).await;
    until("bearer 6 is there", || at(&answer).bearer_ids.len() == 2).await;
    sgw.delete(teid_of(&answer)).await;
}

/// The highest QFI that neither a bearer nor a flow in 5GS has.
#[test]
fn a_bearer_has_a_qfi_of_its_own_3811() {
    let mut own = Bearers::new();
    let free = |own: &Bearers| crate::eps_bearer::free_qfi(&own.ctx, &own.sess, Some(&own.binding));
    assert_eq!(free(&own), Some(63));
    own.binding.qfi = 63;
    assert_eq!(free(&own), Some(62));
    let flow = json!([{ "qfi": 62, "binding": { "fiveQi": 1, "qnc": false, "arp": eps_iwk::default_flow_arp(3) } }]);
    own.binding.qos_flows = serde_json::from_value(flow).unwrap();
    assert_eq!(free(&own), Some(61));
    let other = own.ctx.bearer_add(own.sess.id).unwrap();
    own.ctx.bearer_modify(other.id, |b| b.qfi = 61);
    own.sess = own.ctx.sess_find_by_id(own.sess.id).unwrap();
    assert_eq!(free(&own), Some(60));
}

/// Two bearers change at the same time: their rules do not get the same precedence, and a change
/// that fails gives its own back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_bearers_that_change_have_different_precedences_3811() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let stand_in = stand_in::associated_upf().await;
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    smf_context_init(64, 256, 512);
    eps_iwk::set_for_test(true);
    let _config = Configured::new(POOLS, BOTH);
    let _tunnel = tunnel_to(&stand_in.client, true).await;
    let sgw = Sgw::new().await;
    let _port = SgwPort::of(&sgw);
    let other = "permit out 17 from any 5005 to assigned";
    sgw.pgw
        .set_local_pcc_rules(vec![rule(&[FROM_ANY]), rule(&[other])]);
    let answer = sgw.create(0xcb, IPV4, false, SGW_U, &PCO).await;
    let teid = teid_of(&answer);
    let bearer = |ebi: u8| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        ctx.bearer_find_by_ebi(at(&answer).id, ebi)
    };
    // The UE refuses both rules, so that each change needs a new precedence.
    sgw.ue_refuses.set(Some((false, 83)));
    for ebi in [6, 7] {
        let asked = sgw.is_asked().await;
        sgw.accepts(&asked, teid, ebi, SGW_U_OF_6).await;
        until("the bearer has its identity", || bearer(ebi).is_some()).await;
    }
    assert_eq!([6, 7].map(|e| bearer(e).unwrap().qfi), [63, 62]);
    // Both rules would be at 100, past those for reflective QoS.
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        for (ebi, precedence) in [(6, 75), (7, 76)] {
            for id in ctx.bearer_find_by_ebi(at(&answer).id, ebi).unwrap().pf_ids {
                let mut filter = ctx.pf_find_by_id(id).unwrap();
                filter.precedence = precedence;
                ctx.pf_update(&filter);
            }
        }
    }
    let precedence = |asked: &Gtp2Message| {
        let rule = container(&options(asked).unwrap(), RULES).unwrap();
        rule[rule.len() - 2]
    };
    let changes = |ebi: u8, port: u16| {
        let flow = format!("permit out 17 from 198.51.100.7 {port} to assigned");
        let fill = move |msg: &mut Gtp2Message| {
            command_at(msg, Some(ebi), op::ADD_PACKET_FILTERS, &flow, 200)
        };
        sgw.ask(kind::BEARER_RESOURCE_COMMAND, teid, fill)
    };
    let first = changes(6, 5006).await;
    let second = changes(7, 5007).await;
    assert_eq!((precedence(&first), precedence(&second)), (100, 101));

    // The MME refuses the first one (cause 110), and the UE takes the second.
    sgw.ue_refuses.set(None);
    sgw.answers(&first, teid, 6, SGW_U_OF_6, 110).await;
    sgw.accepts(&second, teid, 7, SGW_U_OF_6).await;
    until("both have ended", || {
        let [first, second] = [6, 7].map(|e| bearer(e).unwrap());
        first.next_rule_of_ue.is_none()
            && second.next_rule_of_ue.is_none()
            && second.rule_of_ue.is_some()
    })
    .await;
    assert_eq!(bearer(6).unwrap().rule_of_ue, None);
    let again = changes(6, 5008).await;
    assert_eq!(precedence(&again), 100);
    sgw.accepts(&again, teid, 6, SGW_U_OF_6).await;
    until("it has its rule", || {
        bearer(6).unwrap().rule_of_ue.is_some()
    })
    .await;
    sgw.delete(teid).await;
}
