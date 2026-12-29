//! The QoS of a session changes while it is in EPS, or on its way (#3799).

use super::ipv6_pdn_connections::{cause, SGW_U};
use super::moves_back_to_5gs::{acknowledge, connection, ends, prepare};
use super::moves_to_eps::{ends_settled, establish, session_of};
use super::moves_without_n26::{pco, supi};
use super::network_release_in_eps::{alone, Net, SGW_C, TARGET};
use super::session_release::{contexts_of, until};
use super::*;
use crate::qos_in_eps::GUARD_FOR_TEST;
use crate::session_modification::{update_binding, DefaultQos};
use nextgcore_gtp::v2::{Gtp2IeType, Gtp2Message, ProtocolOptions};
use policy::pdu_session_type::IPV4;
use serde_json::{json, Value};
use std::time::Duration;
use timer::SmfTimerId::T3591;

/// Uplink and downlink of an AMBR in Mbit/s, and the QCI and the ARP of a Bearer QoS.
type Told = ((u32, u32), Option<(u8, u8)>);

/// What an Update Bearer Request tells the MME.
fn told(asked: &Gtp2Message) -> Told {
    assert_eq!(asked.header.teid, Some(SGW_C));
    told_at_any(asked)
}

fn told_at_any(asked: &Gtp2Message) -> Told {
    assert_eq!(asked.header.message_type, 97);
    assert!(asked.get_ie(Gtp2IeType::Pti as u8, 0).is_none());
    let ambr = &asked.get_ie(Gtp2IeType::Ambr as u8, 0).unwrap().value;
    let mbps = |at: usize| u32::from_be_bytes(ambr[at..at + 4].try_into().unwrap()) / 1000;
    let bearer = asked.bearer_context(0).unwrap().unwrap();
    assert_eq!(bearer.ebi().unwrap(), 5);
    let qos = bearer.bearer_qos().unwrap();
    assert!(qos
        .iter()
        .all(|q| (q.mbr_ul, q.mbr_dl, q.gbr_ul, q.gbr_dl) == (0, 0, 0, 0)));
    assert!(qos.iter().all(|q| q.pci && q.pvi));
    ((mbps(0), mbps(4)), qos.map(|q| (q.qci, q.pl)))
}

fn rates(uplink: u32, downlink: u32) -> Value {
    json!({ "authSessAmbr": {
        "uplink": format!("{uplink} Mbps"), "downlink": format!("{downlink} Mbps"),
    }})
}

fn flow(five_qi: u8, arp: u8) -> Value {
    json!({ "authDefQos": { "5qi": five_qi, "arp": {
        "priorityLevel": arp, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE",
    }}})
}

/// The PCF decides on the session rule.
async fn decides(reference: &str, rule: Value) {
    let mut rule = rule;
    rule["sessRuleId"] = "s".into();
    let decision = json!({ "sessRules": { "s": rule } });
    let body = json!({ "resourceUri": "http://pcf/x", "smPolicyDecision": decision });
    let request = SbiRequest::post("/").with_json_body(&body).unwrap();
    let status = handle_sm_policy_notify(reference, &request).await.status;
    assert_eq!(status, 204);
}

/// The Session-AMBR in the command that waits for the UE, uplink and downlink in Mbit/s.
fn commanded(reference: &str) -> Option<(u16, u16)> {
    let timers = gsm_procedure_timers().lock().unwrap();
    let entry = timers.get(reference).filter(|t| t.timer_id == T3591)?;
    let ie = &entry.command[4..12];
    assert_eq!((ie[0], ie[2], ie[5]), (0x2A, 6, 6), "{ie:02x?}");
    let rate = |at: usize| u16::from_be_bytes([ie[at], ie[at + 1]]);
    Some((rate(6), rate(3)))
}

/// The UE has the command.
async fn completes(reference: &str) {
    let psi = lookup_policy_binding(reference).unwrap().psi;
    let kind = gsm_build::message_type::PDU_SESSION_MODIFICATION_COMPLETE;
    let answer = handle_n1_sm_message(reference, &n1(psi, 0, kind, &[])).await;
    assert_eq!(answer.status, 204);
    assert_eq!(commanded(reference), None);
}

fn expires(reference: &str) {
    let mut timers = gsm_procedure_timers().lock().unwrap();
    timers.get_mut(reference).unwrap().deadline = std::time::Instant::now();
}

impl Net {
    async fn answered(&self, asked: &Gtp2Message, teid: u32, cause: u8) {
        self.sgw.answers(asked, teid, 5, SGW_U, cause).await;
    }

    /// The MME is told `want`, once, and takes it.
    async fn mme_gets(&self, teid: u32, want: Told, what: &str) {
        let asked = self.sgw.is_asked().await;
        assert_eq!(told(&asked), want, "{what}");
        self.answered(&asked, teid, 16).await;
        assert!(self.sgw.has_no_request().await, "{what}: once");
    }
}

/// The task that tells of the changes has ended.
async fn is_quiet(reference: &str) {
    until("all is told", || {
        !session_of(reference).qos_changes.is_told_for_test()
    })
    .await;
}

/// Each change goes to the MME, with the bearer QoS only if that has changed, and the UE gets
/// nothing in 5GS. Back there, it gets what has changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mme_is_told_a_changed_qos_3799() {
    alone!(_state);
    let net = Net::new().await;
    let supi = "imsi-001010000379901";
    let (reference, teid) = net.session(supi).await;
    decides(&reference, flow(9, 8)).await;
    side_effects_settled().await;
    cancel_gsm_timer_for_test(&reference);
    let (octets, _) = connection(&reference);
    net.moves_to_eps(&reference, teid).await;
    net.forget();
    is_quiet(&reference).await;

    decides(&reference, rates(30, 60)).await;
    net.mme_gets(teid, ((30, 60), None), "the Session-AMBR")
        .await;
    decides(&reference, rates(30, 60)).await;
    assert!(net.sgw.has_no_request().await, "the same again");
    decides(&reference, flow(8, 8)).await;
    net.mme_gets(teid, ((30, 60), Some((8, 8))), "the 5QI")
        .await;
    decides(&reference, flow(8, 7)).await;
    net.mme_gets(teid, ((30, 60), Some((8, 7))), "the ARP")
        .await;
    // It is no QCI, so the bearer keeps its own. No default bearer has a GBR one either.
    decides(&reference, flow(200, 7)).await;
    assert!(net.sgw.has_no_request().await, "a 5QI without a QCI");
    assert_eq!(crate::eps_transfer::default_bearer_qos(1, 7), None);
    let mut both = rates(31, 61);
    policy::merge_patch(&mut both, &flow(7, 7));
    decides(&reference, both).await;
    net.mme_gets(teid, ((31, 61), Some((7, 7))), "both").await;
    assert_eq!((net.commands(), commanded(&reference)), (0, None));

    // Another SGW-C, or the same one again, is not told of an old change.
    net.moves_to_eps_again(teid).await;
    assert!(net.sgw.has_no_request().await);

    assert_eq!(prepare(supi, &octets, json!({})).await.status, 201);
    let qfi = contexts_of(supi)[0].1.qfi;
    acknowledge(&reference, TARGET, &[(qfi, false)]).await;
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    until("the command", || net.commands() == 1).await;
    assert_eq!(commanded(&reference), Some((31, 61)));
    completes(&reference).await;
    is_quiet(&reference).await;
    assert!(net.sgw.has_no_request().await);
    net.end(&reference, supi).await;
    net.stop().await;
}

/// The options that an Update Bearer Request has for the UE, in its Bearer Context.
fn options(asked: &Gtp2Message) -> Option<ProtocolOptions> {
    assert_eq!(ProtocolOptions::of(asked), None);
    ProtocolOptions::of_bearer(&asked.bearer_context(0).unwrap().unwrap())
}

/// The UE gets the mapped 5GS parameters that change (TS 23.502 §4.11.1.5.4.3): the Session-AMBR
/// (container 001DH) and the description of the default QoS flow (001FH), which has no ARP. They
/// are in the ePCO when the SGW-C says that it is supported, else in the PCO.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ue_is_told_its_changed_5gs_parameters_3811() {
    alone!(_state);
    let net = Net::new().await;
    let supi = "imsi-001010000381101";
    let (reference, teid) = net.session(supi).await;
    decides(&reference, flow(9, 8)).await;
    side_effects_settled().await;
    cancel_gsm_timer_for_test(&reference);
    net.sgw.extended.set((false, true));
    net.moves_to_eps(&reference, teid).await;
    is_quiet(&reference).await;
    let qfi = lookup_policy_binding(&reference).unwrap().qfi;

    // Downlink, uplink: a unit of 1 kbit/s (1) and the value.
    let ambr = |dl: u16, ul: u16| {
        let [dl, ul] = [dl, ul].map(|mbps| (mbps * 1000).to_be_bytes());
        [&[0, 0x1d, 6, 1], &dl[..], &[1], &ul].concat()
    };
    // Create new, E, two parameters: the 5QI and the EPS bearer identity.
    let description = |five_qi: u8| {
        let head = [0, 0x1f, 9, qfi, 0x20, 0x42];
        [&head[..], &[1, 1, five_qi, 7, 1, 0x50]].concat()
    };
    let mut both = rates(31, 61);
    policy::merge_patch(&mut both, &flow(7, 7));
    let cases = [
        (true, rates(30, 60), ambr(60, 30)),
        (true, flow(8, 8), description(8)),
        (true, flow(8, 7), Vec::new()),
        (false, both, [ambr(61, 31), description(7)].concat()),
    ];
    for (n, (extended, rule, containers)) in cases.into_iter().enumerate() {
        net.sgw.extended.set((false, extended));
        net.sgw.modify(teid, SGW_U).await;
        decides(&reference, rule).await;
        let asked = net.sgw.is_asked().await;
        let expected = (!containers.is_empty()).then(|| [vec![0x80], containers].concat());
        let expected = expected.and_then(|octets| ProtocolOptions::new(extended, &octets));
        let got = options(&asked);
        let contents = |o: &Option<ProtocolOptions>| o.as_ref().map(|o| o.contents().to_vec());
        assert_eq!(contents(&got), contents(&expected), "case {n}");
        assert_eq!(got, expected, "case {n}");
        net.answered(&asked, teid, 16).await;
    }
    is_quiet(&reference).await;
    net.end(&reference, supi).await;
    net.stop().await;
}

/// The UE's 5GSM cause in the answer is in the log, once, and the MME has the change all the same
/// (#3827).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_refusal_of_the_ue_is_in_the_log_3827() {
    alone!(_state);
    assert!(nextgcore_core::test_log::init());
    let net = Net::new().await;
    let supi = "imsi-001010000382701";
    let (reference, teid) = net.session(supi).await;
    decides(&reference, flow(9, 8)).await;
    side_effects_settled().await;
    cancel_gsm_timer_for_test(&reference);
    net.moves_to_eps(&reference, teid).await;
    is_quiet(&reference).await;
    let id = session_of(&reference).id;
    let watch = nextgcore_core::test_log::watch(format!("session {id}: "));
    for (rate, refuses) in [(30, Some((false, 83))), (31, Some((true, 44))), (32, None)] {
        net.sgw.ue_refuses.set(refuses);
        decides(&reference, rates(rate, 60)).await;
        net.mme_gets(teid, ((rate, 60), None), "the Session-AMBR")
            .await;
        is_quiet(&reference).await;
    }
    let records = watch.records();
    let mut refusals = records.iter().filter(|r| r.contains("5GSM cause"));
    for cause in [83, 44] {
        let refusal = refusals.next().expect("a refusal");
        assert!(refusal.starts_with("WARN "), "{refusal}");
        assert!(
            refusal.ends_with(&format!("the bearer with EBI 5: 5GSM cause {cause}")),
            "{refusal}"
        );
    }
    assert_eq!(refusals.next(), None);
    let taken = records
        .iter()
        .filter(|r| r.contains("the MME has the changed QoS"));
    assert_eq!(taken.count(), 3);
    net.end(&reference, supi).await;
    net.stop().await;
}

/// A change of the subscription, which there is no PCF for, goes to the MME too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mme_is_told_a_changed_subscription_3799() {
    alone!(_state);
    let net = Net::new().await;
    let supi = "imsi-001010000379904";
    let (reference, teid) = net.session(supi).await;
    net.moves_to_eps(&reference, teid).await;
    net.forget();
    let policy = update_binding(&reference, |b| {
        (b.sm_policy_id, b.sm_policy_uri) = (None, None);
    });
    assert!(policy.is_some());
    std::env::remove_var("PCF_URI");
    let (udm, _) = spawn_recording_udm(sm_data_with("40 Mbps", "80 Mbps", 9)).await;
    crate::udm::set_for_test(true);
    let notified = handle_sdm_notification(&reference, &sdm_notify(&reference, supi)).await;
    assert_eq!(notified.status, 204);
    let asked = net.sgw.is_asked().await;
    assert_eq!(told(&asked).0, (40, 80));
    net.answered(&asked, teid, 16).await;
    is_quiet(&reference).await;
    assert_eq!((net.commands(), commanded(&reference)), (0, None));
    crate::udm::set_for_test(false);
    net.end(&reference, supi).await;
    udm.stop().await.ok();
    net.stop().await;
}

/// The UPF has the change whatever the MME says, and the session goes on. A refusal is not asked
/// again, a temporary one is, so many times, and then when the MME shows that the UE has moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_mme_that_refuses_does_not_end_the_session_3799() {
    alone!(_state);
    let net = Net::new().await;
    *GUARD_FOR_TEST.lock().unwrap() = Some(Duration::from_millis(20));
    let supi = "imsi-001010000379902";
    let (reference, teid) = net.session(supi).await;
    net.moves_to_eps(&reference, teid).await;
    net.forget();

    // Refused, with "Request rejected (reason not specified)".
    decides(&reference, rates(30, 60)).await;
    let asked = net.sgw.is_asked().await;
    assert_eq!(told(&asked).0, (30, 60));
    net.answered(&asked, teid, 94).await;
    is_quiet(&reference).await;
    net.moves_to_eps_again(teid).await;
    assert!(net.sgw.has_no_request().await, "not again");
    let binding = lookup_policy_binding(&reference).unwrap();
    assert_eq!(
        (binding.ambr_ul_bps, binding.release_command),
        (30_000_000, None)
    );

    // Not now, which also the bearer's cause can say. It is asked again after the guard time, or
    // when the MME shows that the UE has moved.
    *GUARD_FOR_TEST.lock().unwrap() = Some(Duration::from_secs(600));
    decides(&reference, rates(33, 60)).await;
    let asked = net.sgw.is_asked().await;
    let causes = (16, 110);
    let sgw = &net.sgw;
    sgw.answers_both(&asked, teid, 5, SGW_U, causes).await;
    assert!(net.sgw.has_no_request().await, "not at once");
    net.moves_to_eps_again(teid).await;
    net.mme_gets(teid, ((33, 60), None), "it has moved").await;
    is_quiet(&reference).await;
    *GUARD_FOR_TEST.lock().unwrap() = Some(Duration::from_millis(20));

    // The handover of the UE goes on, or it saves power.
    for (cause, uplink) in [(110, 31), (123, 32)] {
        decides(&reference, rates(uplink, 60)).await;
        for n in 1..=5 {
            let asked = net.sgw.is_asked().await;
            assert_eq!(told(&asked).0, (uplink, 60), "{n}");
            net.answered(&asked, teid, cause).await;
        }
        is_quiet(&reference).await;
        assert!(net.sgw.has_no_request().await, "so many times");
        net.moves_to_eps_again(teid).await;
        net.mme_gets(teid, ((uplink, 60), None), "it has moved")
            .await;
        is_quiet(&reference).await;
    }

    // No answer: the MME may have it, so it is told also when all is as before again.
    net.sgw
        .pgw
        .set_bearer_t3_for_test(Duration::from_millis(50))
        .await;
    decides(&reference, rates(40, 60)).await;
    assert_eq!(told(&net.sgw.is_asked().await).0, (40, 60));
    is_quiet(&reference).await;
    while !net.sgw.has_no_request().await {}
    net.sgw
        .pgw
        .set_bearer_t3_for_test(Duration::from_secs(15))
        .await;
    decides(&reference, rates(32, 60)).await;
    net.mme_gets(teid, ((32, 60), None), "as before").await;

    // A change while the MME has yet to answer: it gets the newest, whatever it says to the first.
    for (first, last, cause) in [(50, 51, 16), (52, 53, 94)] {
        decides(&reference, rates(first, 60)).await;
        let asked = net.sgw.is_asked().await;
        assert_eq!(told(&asked).0, (first, 60));
        decides(&reference, rates(last, 60)).await;
        assert!(net.sgw.has_no_request().await, "one at a time");
        net.answered(&asked, teid, cause).await;
        net.mme_gets(teid, ((last, 60), None), "the newest").await;
        is_quiet(&reference).await;
    }
    assert_eq!(net.commands(), 0);
    net.end(&reference, supi).await;
    net.stop().await;
}

/// A change during a move goes to where the session is after it, in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_during_a_move_waits_for_its_end_3799() {
    alone!(_state);
    let net = Net::new().await;
    for (n, end) in (1..).zip(["arrives", "cancelled", "active in 5GS", "as before"]) {
        let supi = format!("imsi-00101000037991{n}");
        let (reference, teid) = net.session(&supi).await;
        connection(&reference);
        let binding = lookup_policy_binding(&reference).unwrap();
        let mbps = |bps: u64| u32::try_from(bps / 1_000_000).unwrap();
        let before = rates(mbps(binding.ambr_ul_bps), mbps(binding.ambr_dl_bps));
        decides(&reference, rates(30, 60)).await;
        if end == "as before" {
            decides(&reference, before).await;
            assert_eq!(ends(&reference, "CANCELLED").await, 200);
            is_quiet(&reference).await;
            side_effects_settled().await;
            assert_eq!((net.commands(), commanded(&reference)), (0, None), "{end}");
            net.end(&reference, &supi).await;
            net.forget();
            continue;
        }
        decides(&reference, rates(31, 61)).await;
        decides(&reference, flow(8, 8)).await;
        assert!(net.sgw.has_no_request().await, "{end}");
        assert_eq!((net.commands(), commanded(&reference)), (0, None), "{end}");
        match end {
            "arrives" => {
                net.sgw.modify(teid, SGW_U).await;
                net.mme_gets(teid, ((31, 61), Some((8, 8))), end).await;
                assert_eq!(net.commands(), 0);
                net.end(&reference, &supi).await;
                net.forget();
                continue;
            }
            "cancelled" => assert_eq!(ends(&reference, "CANCELLED").await, 200),
            _ => mark_up_cnx_state(&reference, context::UpCnxState::Activated),
        }
        until("the command", || net.commands() == 1).await;
        assert_eq!(commanded(&reference), Some((31, 61)), "{end}");
        is_quiet(&reference).await;
        completes(&reference).await;
        assert_eq!(net.commands(), 1, "{end}: once");
        net.end(&reference, &supi).await;
        net.forget();
    }

    for (n, began_in_eps, arrives) in [
        (1, false, true),
        (2, false, false),
        (3, true, true),
        (4, true, false),
    ] {
        let what = format!("began in EPS: {began_in_eps}, arrives: {arrives}");
        let (supi, octets, teid) = if began_in_eps {
            net.begun_in_eps(0xf0 + n).await
        } else {
            let supi = format!("imsi-00101000037992{n}");
            let (reference, teid) = net.session(&supi).await;
            let (octets, _) = connection(&reference);
            net.moves_to_eps(&reference, teid).await;
            (supi, octets, teid)
        };
        let uri = format!("http://127.0.0.1:{}/status", net.amf.port);
        let resp = prepare(&supi, &octets, json!({ "smContextStatusUri": uri })).await;
        assert_eq!(resp.status, 201, "{what}");
        let (reference, binding) = contexts_of(&supi).remove(0);
        acknowledge(&reference, TARGET, &[(binding.qfi, false)]).await;
        net.forget();
        decides(&reference, rates(30, 60)).await;
        assert!(net.sgw.has_no_request().await, "{what}");
        assert_eq!((net.commands(), commanded(&reference)), (0, None), "{what}");
        let id = session_of(&reference).id;
        let end = if arrives { "COMPLETED" } else { "CANCELLED" };
        assert_eq!(ends(&reference, end).await, 200, "{what}");
        if arrives {
            until("the command", || net.commands() == 1).await;
            assert_eq!(commanded(&reference), Some((30, 60)), "{what}");
            completes(&reference).await;
            assert!(net.sgw.has_no_request().await, "{what}");
        } else {
            let teid = if began_in_eps {
                0x100 + 0xf0 + u32::from(n)
            } else {
                SGW_C
            };
            let asked = net.sgw.is_asked().await;
            assert_eq!(asked.header.message_type, 97, "{what}");
            assert_eq!(asked.header.teid, Some(teid), "{what}");
            assert_eq!(net.commands(), 0, "{what}");
        }
        if arrives || !began_in_eps {
            net.end(&reference, &supi).await;
        } else {
            net.sgw.delete(teid).await;
            let ctx = smf_self();
            until("it ends", || {
                ctx.read().unwrap().sess_find_by_id(id).is_none()
            })
            .await;
        }
        net.forget();
    }
    net.stop().await;
}

/// A command that the UE has not answered is not repeated in EPS, or while the session moves. The
/// UE gets one when it is back, and so does the NG-RAN what it is to measure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_is_not_repeated_in_eps_3799() {
    alone!(_state);
    let net = Net::new().await;
    for taken_by_ran in [false, true] {
        let supi = format!("imsi-00101000037993{}", u8::from(taken_by_ran));
        let (reference, teid) = net.session(&supi).await;
        decides(&reference, rates(30, 60)).await;
        until("the command", || net.commands() == 1).await;
        if taken_by_ran {
            crate::session_modification::accepted_by_ran(&reference);
        }
        let (octets, _) = connection(&reference);
        let attempts = || gsm_procedure_timers().lock().unwrap()[&reference].attempts;
        expires(&reference);
        run_gsm_timer_tick().await;
        assert_eq!(attempts(), 0, "on its way");
        net.moves_to_eps(&reference, teid).await;
        assert!(
            net.sgw.has_no_request().await,
            "the MME has it from the AMF"
        );
        expires(&reference);
        run_gsm_timer_tick().await;
        assert_eq!(commanded(&reference), None);
        let start = n2_transfer::QosMonitoringRequest::Both;
        let held = signal_qos_monitoring(&reference, start).await;
        assert_eq!(held, QosMonitoringSignal::Deferred);
        assert!(qos_monitoring_held_back(&reference));
        side_effects_settled().await;
        assert_eq!((net.commands(), commanded(&reference)), (1, None));

        assert_eq!(prepare(&supi, &octets, json!({})).await.status, 201);
        let qfi = contexts_of(&supi)[0].1.qfi;
        acknowledge(&reference, TARGET, &[(qfi, false)]).await;
        assert_eq!(ends(&reference, "COMPLETED").await, 200);
        until("the command", || net.commands() == 2).await;
        assert_eq!(commanded(&reference), Some((30, 60)));
        assert!(!qos_monitoring_held_back(&reference));
        completes(&reference).await;
        net.end(&reference, &supi).await;
        net.forget();
    }
    net.stop().await;
}

/// The session leaves EPS while the MME has yet to answer: the UE gets the change at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_goes_to_the_ue_without_the_answer_of_the_mme_3799() {
    alone!(_state);
    let net = Net::new().await;
    let supi = "imsi-001010000379940";
    let (reference, teid) = net.session(supi).await;
    let (octets, _) = connection(&reference);
    net.moves_to_eps(&reference, teid).await;
    net.forget();
    decides(&reference, rates(30, 60)).await;
    assert_eq!(told(&net.sgw.is_asked().await).0, (30, 60));
    assert_eq!(prepare(supi, &octets, json!({})).await.status, 201);
    let qfi = contexts_of(supi)[0].1.qfi;
    acknowledge(&reference, TARGET, &[(qfi, false)]).await;
    assert_eq!(ends(&reference, "COMPLETED").await, 200);
    until("the command", || net.commands() == 1).await;
    assert_eq!(commanded(&reference), Some((30, 60)));
    completes(&reference).await;
    net.end(&reference, supi).await;
    net.stop().await;
}

/// The binding of the session gets another AMBR, in Mbit/s, and nobody is told.
fn becomes(reference: &str, uplink: u64) -> DefaultQos {
    let before = DefaultQos::of(&lookup_policy_binding(reference).unwrap());
    let changed = update_binding(reference, |b| b.ambr_ul_bps = uplink * 1_000_000);
    assert!(changed.is_some());
    before
}

/// A change is not lost between two others: one just after the MME got the PDN connection, and one
/// just as the task that tells it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_at_a_bad_moment_is_told_3799() {
    alone!(_state);
    let net = Net::new().await;
    let supi = "imsi-001010000379950";
    let (reference, teid) = net.session(supi).await;
    assert!(!connection(&reference).0.is_empty());
    becomes(&reference, 41);
    net.sgw.modify(teid, SGW_U).await;
    let asked = net.sgw.is_asked().await;
    assert_eq!(told(&asked).0 .0, 41);
    let changing = reference.clone();
    let mut is_first = true;
    let at_the_end = context::set_interleave("qos_in_eps", move || {
        if std::mem::take(&mut is_first) {
            let before = becomes(&changing, 42);
            assert!(crate::qos_in_eps::takes(&changing, &before));
        }
    });
    net.answered(&asked, teid, 16).await;
    let asked = net.sgw.is_asked().await;
    assert_eq!(told(&asked).0 .0, 42);
    net.answered(&asked, teid, 16).await;
    is_quiet(&reference).await;
    drop(at_the_end);
    net.end(&reference, supi).await;
    net.stop().await;
}

/// The NG-RAN gets a QoS Monitoring Request that was held back, also when no QoS has changed: after
/// the return from EPS, and after a move that is cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_monitoring_request_waits_for_5gs_3799() {
    use crate::qos_mon::{hold_back_for_test, is_held_back_for_test};
    alone!(_state);
    let net = Net::new().await;
    for (n, arrives) in [(0, true), (1, false)] {
        let supi = format!("imsi-00101000037996{n}");
        let (reference, teid) = net.session(&supi).await;
        let (octets, _) = connection(&reference);
        if arrives {
            net.moves_to_eps(&reference, teid).await;
        }
        hold_back_for_test(&reference);
        let start = n2_transfer::QosMonitoringRequest::Both;
        let held = signal_qos_monitoring(&reference, start).await;
        assert_eq!(held, QosMonitoringSignal::Deferred);
        if arrives {
            is_quiet(&reference).await;
        }
        assert!(is_held_back_for_test(&reference), "{n}");
        if arrives {
            assert_eq!(prepare(&supi, &octets, json!({})).await.status, 201);
            let qfi = contexts_of(&supi)[0].1.qfi;
            acknowledge(&reference, TARGET, &[(qfi, false)]).await;
        }
        assert!(is_held_back_for_test(&reference), "{n}");
        let end = if arrives { "COMPLETED" } else { "CANCELLED" };
        assert_eq!(ends(&reference, end).await, 200);
        until("it is sent", || !is_held_back_for_test(&reference)).await;
        is_quiet(&reference).await;
        assert_eq!(commanded(&reference), None);
        crate::qos_mon::forget(&reference);
        net.end(&reference, &supi).await;
        net.forget();
    }
    net.stop().await;
}

/// Without N26 the MME has the QoS from the Create Session Response. It is told what has changed
/// since then, when the UE is in EPS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_moves_without_n26_3799() {
    alone!(_state);
    let net = Net::new().await;
    net.sgw.takes_over.set(None);
    net.sgw.handover.set((true, false));
    for (ue, during) in [(0x10, true), (0x20, false)] {
        // #3811: `during` is also whether it says that the ePCO is supported.
        net.sgw.extended.set((false, during));
        let supi = supi(ue);
        let (reference, _) = establish(&supi, IPV4, net.amf.port).await;
        let teid = session_of(&reference).smf_n4_teid;
        // An MME had it with another AMBR, and the UE has stayed in 5GS.
        becomes(&reference, 21);
        connection(&reference);
        assert_eq!(ends(&reference, "CANCELLED").await, 200);
        becomes(&reference, 20);
        side_effects_settled().await;
        cancel_gsm_timer_for_test(&reference);
        net.forget();

        let answer = net.sgw.create(ue, IPV4, false, SGW_U, &pco(5)).await;
        assert_eq!(cause(&answer), 16);
        if during {
            decides(&reference, rates(30, 60)).await;
        } else {
            becomes(&reference, 30);
        }
        assert!(net.sgw.has_no_request().await);
        assert_eq!((net.commands(), commanded(&reference)), (0, None));
        let (cause, _) = net.sgw.asked_to_modify_bearers(teid, &[]).await;
        assert_eq!(cause, 16);
        for uplink in [30, 21] {
            if uplink == 21 {
                decides(&reference, rates(21, 60)).await;
            }
            let asked = net.sgw.is_asked().await;
            assert_eq!(asked.header.teid, Some(0x100 + u32::from(ue)));
            assert_eq!(told_at_any(&asked).0 .0, uplink, "{during}");
            assert_eq!(options(&asked).map(|o| o.extended()), Some(during));
            net.answered(&asked, teid, 16).await;
            is_quiet(&reference).await;
        }
        assert_eq!(net.sgw.asked_to_delete(teid).await, 16);
        ends_settled().await;
        assert!(contexts_of(&supi).is_empty());
        net.forget();
    }

    // The MME had it so before, but was given another value.
    let supi = supi(0x30);
    let (reference, _) = establish(&supi, IPV4, net.amf.port).await;
    let teid = session_of(&reference).smf_n4_teid;
    becomes(&reference, 21);
    connection(&reference);
    assert_eq!(ends(&reference, "CANCELLED").await, 200);
    becomes(&reference, 20);
    net.sgw.create(0x30, IPV4, false, SGW_U, &pco(5)).await;
    net.sgw.asked_to_modify_bearers(teid, &[]).await;
    assert!(net.sgw.has_no_request().await, "it has it");
    let before = becomes(&reference, 21);
    assert!(crate::qos_in_eps::takes(&reference, &before));
    let asked = net.sgw.is_asked().await;
    assert_eq!(told_at_any(&asked).0 .0, 21);
    net.answered(&asked, teid, 16).await;
    is_quiet(&reference).await;
    assert_eq!(net.sgw.asked_to_delete(teid).await, 16);
    ends_settled().await;
    net.stop().await;
}

impl Net {
    /// A Modify Bearer Request for a session that is in EPS.
    async fn moves_to_eps_again(&self, teid: u32) {
        self.sgw.modify(teid, SGW_U).await;
    }

    /// The session ends, in EPS or in 5GS.
    async fn end(&self, reference: &str, supi: &str) {
        let in_eps = session_of(reference).in_eps();
        self.sgw.pgw.abandon_outstanding_for_test().await;
        assert_eq!(release_for_amf(reference, None).status, 204);
        if in_eps {
            assert_eq!(self.sgw.is_asked().await.header.message_type, 99);
        } else {
            abandon_gsm_procedure_for_test(reference).await;
        }
        until("it ends", || contexts_of(supi).is_empty()).await;
        ends_settled().await;
        self.sgw.pgw.abandon_outstanding_for_test().await;
    }
}
