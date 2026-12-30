//! The slice groups of registered UEs that change (#3716): from the areas that the notification
//! of the NSSF names to the CONFIGURATION UPDATE COMMAND, through the handlers.

use super::am_policy_tests::{locks, registered_ue, sent};
use super::handler_tests::{registration_accept_of_plain, ue_protect, uplink_nas_transport, ASSOC};
use super::slice_selection_tests::NssfEnv;
use super::*;
use crate::context::Tai5gs;
use crate::slice_information::SliceInformation;
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use std::sync::Mutex;

/// The NSSF: its answer, 503 with none, and what it was asked.
#[derive(Default)]
struct State {
    answer: Option<Value>,
    /// The answers to the next questions, which go before `answer`.
    first: std::collections::VecDeque<(u16, Value)>,
    asked: usize,
    waiting: usize,
    most_at_once: usize,
    takes: Duration,
}

struct Nssf {
    _server: SbiServer,
    port: u16,
    state: Arc<Mutex<State>>,
}

impl Nssf {
    async fn start() -> Self {
        let state: Arc<Mutex<State>> = Arc::default();
        let of_server = Arc::clone(&state);
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let state = Arc::clone(&of_server);
            async move {
                let path = &request.header.uri;
                if !path.starts_with("/nnssf-nsselection/v2/network-slice-information") {
                    return SbiResponse::no_content();
                }
                let (first, answer, takes) = {
                    let mut state = state.lock().expect("state");
                    state.asked += 1;
                    state.waiting += 1;
                    state.most_at_once = state.most_at_once.max(state.waiting);
                    let first = state.first.pop_front();
                    (first, state.answer.clone(), state.takes)
                };
                tokio::time::sleep(takes).await;
                state.lock().expect("state").waiting -= 1;
                if let Some((status, body)) = first {
                    let answer = SbiResponse::with_status(status);
                    if let Some(challenge) = body.as_str() {
                        return answer.with_header("WWW-Authenticate", challenge);
                    }
                    return answer.with_json_body(&body).expect("json");
                }
                match answer {
                    Some(body) => SbiResponse::ok().with_json_body(&body).expect("json"),
                    None => SbiResponse::with_status(503),
                }
            }
        })
        .await;
        Self {
            _server: server,
            port: addr.port(),
            state,
        }
    }

    fn gives(&self, ids: &[u8]) {
        self.state.lock().expect("state").answer = Some(Self::with(ids));
    }

    /// The next question gets this answer. A string is the challenge to the token.
    fn first(&self, status: u16, body: Value) {
        let mut state = self.state.lock().expect("state");
        state.first.push_back((status, body));
    }

    /// SST 1 and 3 are configured, and `ids` are the groups of SST 1. Without groups there is no
    /// `nsagInfos`, which has one entry at least.
    fn with(ids: &[u8]) -> Value {
        let groups = ids
            .iter()
            .map(|id| json!({ "nsagIds": [id], "snssaiList": [{ "sst": 1 }] }));
        let mut answer = json!({
            "allowedNssaiList": [{
                "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }],
                "accessType": "3GPP_ACCESS",
            }],
            "configuredNssai": [
                { "configuredSnssai": { "sst": 1 } },
                { "configuredSnssai": { "sst": 3 } },
            ],
        });
        if !ids.is_empty() {
            answer["nsagInfos"] = groups.collect();
        }
        answer
    }

    /// How often it was asked since the last time.
    fn asked(&self) -> usize {
        std::mem::take(&mut self.state.lock().expect("state").asked)
    }
}

fn tai(tac: u32) -> Tai5gs {
    Tai5gs {
        plmn_id: PlmnId::new("001", "01"),
        tac,
    }
}

fn changed_in(tacs: &[u32]) {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.slice_groups_changed_add(tacs.iter().copied().map(tai).collect());
}

fn always_ask(always: bool) {
    let ctx = crate::context::amf_self();
    let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
    ctx.always_ask_nssf = always;
}

/// The tracking area of UE `id`: every test has its own, for they share the UEs.
fn tac_of(id: u64) -> u32 {
    (id / 100 * 10) as u32
}

/// A connected UE in [`tac_of`] that supports the groups and was told `ids`.
fn ue_with(server: &mut NgapServer, id: u64, ids: &[u8]) -> u32 {
    let ran = (id % 100_000) as u32;
    registered_ue(server, id, ran);
    server.ue_auth_state.with_mut(id, |s| {
        let ue = &mut s.amf_ue;
        ue.gmm_capability.nsag = true;
        ue.nr_tai.tac = tac_of(id);
        ue.allowed_nssai = vec![SNssai { sst: 1, sd: None }];
        ue.am_data = Some(json!({ "nssai": {
            "defaultSingleNssais": [{ "sst": 1 }], "singleNssais": [{ "sst": 3 }],
        } }));
        let infos = json!([{ "nsagIds": ids, "snssaiList": [{ "sst": 1 }] }]);
        let infos = infos.as_array().expect("a list");
        let one = SNssai { sst: 1, sd: None };
        ue.slice_information = Some(SliceInformation::of(ue, infos, &[one]));
    });
    ran
}

/// Do what the NGAP task does until no UE waits for a question or an answer.
async fn run(server: &mut NgapServer) {
    server.process_slice_group_updates();
    for _ in 0..1000 {
        server.sbi_offload.settle().await;
        server.process_sbi_outcomes().await;
        if server.slice_group_updates.is_idle() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        server.process_slice_group_updates();
    }
    panic!("UEs wait for ever");
}

/// The CONFIGURATION UPDATE COMMANDs that were sent, without their header and the
/// Configuration update indication.
fn commands(server: &mut NgapServer) -> Vec<Vec<u8>> {
    let is_command = |nas: &[u8]| nas[2] == message_type::CONFIGURATION_UPDATE_COMMAND;
    let (nas, _) = sent(server);
    assert!(nas.iter().all(|nas| is_command(nas)), "{nas:02x?}");
    nas.into_iter()
        .map(|nas| {
            assert_eq!(nas[3], 0xD1, "it asks for the COMPLETE");
            nas[4..].to_vec()
        })
        .collect()
}

/// The NSAG information IE of the command with group `id`: SST 1, the lowest priority.
fn nsag(id: u8) -> Vec<u8> {
    vec![0x73, 0, 6, 5, id, 2, 1, 1, 255]
}

/// The Configured NSSAI IE with SST 1 and SST 3.
const CONFIGURED: [u8; 6] = [0x31, 4, 1, 1, 1, 3];

async fn complete(server: &mut NgapServer, id: u64, ran: u32, count: u8) {
    let plain = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE];
    let pdu = uplink_nas_transport(id, ran, &ue_protect(&plain, count));
    let handled = server.handle_uplink_nas_transport(ASSOC, &pdu).await;
    handled.expect("handled");
    // The gNB says where the UE is.
    let back = |s: &mut UeNasContext| s.amf_ue.nr_tai.tac = tac_of(id);
    server.ue_auth_state.with_mut(id, back);
}

fn state_of(server: &NgapServer, id: u64) -> (bool, bool) {
    let read = |s: &UeNasContext| (s.has_update_owed(), s.retx.is_some());
    server.ue_auth_state.with(id, read).expect("the UE")
}

/// Whether the next REGISTRATION ACCEPT of UE `id` has the groups.
fn accept_tells(server: &NgapServer, id: u64) -> bool {
    let read = |s: &UeNasContext| {
        crate::slice_information::accept_ie(&s.amf_ue, &Default::default()).is_some()
    };
    server.ue_auth_state.with(id, read).expect("the UE")
}

/// Other groups go to a connected UE at once, without a new 5G-GUTI, and the same ones do not.
/// A UE that has none any more gets the Configured NSSAI, with which it deletes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connected_ue_gets_its_new_groups() {
    let nssf = Nssf::start().await;
    let _locks = locks(nssf.port).await;
    let _env = NssfEnv::set(nssf.port);
    let mut server = capturing_ngap_server().await;
    let id = 3_716_001u64;
    let ran = ue_with(&mut server, id, &[7]);

    let steps: [(&[u8], Option<Vec<u8>>); 6] = [
        (&[7], None),
        (&[8], Some(nsag(8))),
        (&[8], None),
        (&[], Some(CONFIGURED.to_vec())),
        (&[], None),
        (&[9], Some(nsag(9))),
    ];
    let mut count = 0;
    for (n, (groups, wanted)) in steps.into_iter().enumerate() {
        nssf.gives(groups);
        changed_in(&[tac_of(id)]);
        run(&mut server).await;
        assert_eq!(nssf.asked(), 1, "step {n}");
        let got = commands(&mut server);
        assert_eq!(got, Vec::from_iter(wanted.clone()), "step {n}");
        assert_eq!(state_of(&server, id), (false, wanted.is_some()), "step {n}");
        if wanted.is_some() {
            assert_eq!(accept_tells(&server, id), !groups.is_empty(), "step {n}");
            complete(&mut server, id, ran, count).await;
            count += 1;
            assert_eq!(state_of(&server, id), (false, false), "step {n}");
            assert!(!accept_tells(&server, id), "step {n}: the UE has them");
            assert_eq!(commands(&mut server), Vec::<Vec<u8>>::new(), "step {n}");
        }
        let ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;
        assert_eq!(ue.allowed_nssai, [SNssai { sst: 1, sd: None }]);
    }
    server.forget_ue(id);
}

/// The Configured NSSAI that deletes the slice groups does not delete the NSSRG information of
/// a UE that supports it: it goes along.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nssrg_information_goes_with_the_configured_nssai() {
    let nssf = Nssf::start().await;
    let _locks = locks(nssf.port).await;
    let _env = NssfEnv::set(nssf.port);
    let mut server = capturing_ngap_server().await;
    nssf.gives(&[]);
    let nssrg = [0x70, 0, 10, 4, 1, 1, 1, 2, 4, 1, 3, 1, 2];
    for (id, knows) in [(3_716_601u64, true), (3_716_602, false)] {
        ue_with(&mut server, id, &[7]);
        server.ue_auth_state.with_mut(id, |s| {
            s.amf_ue.gmm_capability.nssrg = knows;
            let data = s.amf_ue.am_data.as_mut().expect("the subscription");
            let groups = json!({ "subscribedNsSrgList": ["1", "2"] });
            data["nssai"]["additionalSnssaiData"] = json!({ "1": groups, "3": groups });
        });
        changed_in(&[tac_of(id)]);
        run(&mut server).await;
        let wanted = [&CONFIGURED[..], if knows { &nssrg } else { &[] }].concat();
        assert_eq!(commands(&mut server), [wanted], "knows the groups: {knows}");
        server.forget_ue(id);
    }
}

/// The NSSF is asked about the UEs in the area that support the groups and have an answer of
/// it, or about each that supports them with `amf.ask_nssf: always`. Not in an emergency.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_ues_with_groups_in_the_area_are_asked_about() {
    let nssf = Nssf::start().await;
    let _locks = locks(nssf.port).await;
    let _env = NssfEnv::set(nssf.port);
    let mut server = capturing_ngap_server().await;
    nssf.gives(&[8]);
    type Change = fn(&mut UeNasContext);
    let cases: [(Change, usize, usize); 7] = [
        (|_| {}, 1, 1),
        (|s| s.amf_ue.gmm_capability.nsag = false, 0, 0),
        (|s| s.amf_ue.slice_information = None, 0, 1),
        (|s| s.amf_ue.nr_tai.tac += 1, 0, 0),
        (|s| s.amf_ue.unauthenticated_emergency = true, 0, 0),
        (|s| s.amf_ue.supi = None, 0, 0),
        (|s| s.amf_ue.am_data = None, 0, 0),
    ];
    for (n, (change, when_needed, always)) in (0u64..).zip(cases) {
        for (is_always, wanted) in [(false, when_needed), (true, always)] {
            always_ask(is_always);
            let id = 3_716_100 + 2 * n + u64::from(is_always);
            ue_with(&mut server, id, &[7]);
            server.ue_auth_state.with_mut(id, change);
            let tac = tac_of(id);
            changed_in(&[tac, tac, tac + 2]);
            run(&mut server).await;
            always_ask(false);
            assert_eq!(nssf.asked(), wanted, "case {n}, always {is_always}");
            let got = commands(&mut server);
            assert_eq!(got, vec![nsag(8); wanted], "case {n}, always {is_always}");
            server.forget_ue(id);
        }
    }
}

/// A UE that cannot be told now is not paged. It is told by the next command, or by the next
/// REGISTRATION ACCEPT, and then no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_ue_is_told_on_its_next_connection() {
    let nssf = Nssf::start().await;
    let _locks = locks(nssf.port).await;
    let _env = NssfEnv::set(nssf.port);
    let mut server = capturing_ngap_server().await;
    for (n, groups) in (0u64..).zip([&[8][..], &[]]) {
        for by_accept in [false, true] {
            let id = 3_716_200 + 2 * n + u64::from(by_accept);
            let ran = ue_with(&mut server, id, &[7]);
            nssf.gives(groups);
            server.ue_auth_state.with_mut(id, |s| s.cm_idle = true);
            changed_in(&[tac_of(id)]);
            run(&mut server).await;
            assert!(
                take_sent_ngap(&mut server).is_empty(),
                "no page, no command"
            );
            assert_eq!(state_of(&server, id), (true, false));

            server.ue_auth_state.with_mut(id, |s| s.cm_idle = false);
            if by_accept {
                server.ue_auth_state.with_mut(id, |s| {
                    let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;
                    s.amf_ue.registration_type = mobility;
                });
                let accept = server.send_registration_accept(ASSOC, id, ran).await;
                accept.expect("sent");
                let (nas, _) = sent(&mut server);
                let [sent] = &nas[..] else {
                    panic!("one REGISTRATION ACCEPT: {nas:02x?}");
                };
                let accept = registration_accept_of_plain(sent);
                let mut ie = nsag(8);
                ie[0] = 0x7C;
                let has_groups = sent.windows(ie.len()).any(|w| w == ie);
                let has_configured = accept.configured_nssai.is_some();
                assert_eq!((has_groups, has_configured), (n == 0, n == 1));
            } else {
                let command = server.reallocate_guti_via_configuration_update(ASSOC, id, ran);
                command.await.expect("sent");
                let wanted = if n == 0 { nsag(8) } else { CONFIGURED.to_vec() };
                assert_eq!(commands(&mut server), [wanted]);
            }
            assert!(!state_of(&server, id).0);
            server.forget_ue(id);
        }
    }
}

/// A command without a COMPLETE is sent again on the next connection: after T3555 expired for
/// the fifth time, and after the NG connection was lost. What changed meanwhile counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_command_is_sent_again() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    let nssf = Nssf::start().await;
    let _locks = locks(nssf.port).await;
    let _env = NssfEnv::set(nssf.port);
    let mut server = capturing_ngap_server().await;
    for (id, by_timer) in [(3_716_301u64, true), (3_716_302, false)] {
        let ran = ue_with(&mut server, id, &[7]);
        nssf.gives(&[]);
        changed_in(&[tac_of(id)]);
        run(&mut server).await;
        assert_eq!(commands(&mut server), [CONFIGURED]);
        if by_timer {
            server.ue_auth_state.with_mut(id, |s| {
                let retx = s.retx.as_mut().expect("T3555");
                retx.retries = u32::MAX / 2;
                retx.deadline = Instant::now();
            });
            server.process_nas_timers().await.expect("timers");
        } else {
            let ended = server
                .ue_auth_state
                .with_mut(id, |s| abort_on_ng_release(id, s));
            assert!(matches!(ended, Some(AbortedProcedure::None)));
        }
        assert_eq!(state_of(&server, id), (true, false), "by_timer={by_timer}");
        let send = server.reallocate_guti_via_configuration_update(ASSOC, id, ran);
        send.await.expect("sent");
        assert_eq!(commands(&mut server), [CONFIGURED]);

        // Other groups while the command waits: they go after its COMPLETE.
        nssf.gives(&[8]);
        changed_in(&[tac_of(id)]);
        run(&mut server).await;
        assert_eq!(commands(&mut server), Vec::<Vec<u8>>::new());
        assert_eq!(state_of(&server, id), (true, true));
        complete(&mut server, id, ran, 0).await;
        assert_eq!(commands(&mut server), [nsag(8)]);
        assert!(accept_tells(&server, id), "the COMPLETE was not for these");
        complete(&mut server, id, ran, 1).await;
        assert_eq!(state_of(&server, id), (false, false));
        server.forget_ue(id);
    }
}

/// A UE whose registration is under way is asked about after it, and an answer for another
/// area is not taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_under_way_comes_first() {
    let nssf = Nssf::start().await;
    let _locks = locks(nssf.port).await;
    let _env = NssfEnv::set(nssf.port);
    let mut server = capturing_ngap_server().await;
    let id = 3_716_401u64;
    ue_with(&mut server, id, &[7]);
    nssf.gives(&[8]);
    server
        .ue_auth_state
        .with_mut(id, |s| s.procedure.step = Some(1));
    changed_in(&[tac_of(id)]);
    for _ in 0..3 {
        server.process_slice_group_updates();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(nssf.asked(), 0);
    server
        .ue_auth_state
        .with_mut(id, |s| s.procedure.step = None);

    // It moves, and starts a registration, while the NSSF is asked.
    for (n, change) in (0..).zip([
        (|s| s.amf_ue.nr_tai.tac += 1) as fn(&mut UeNasContext),
        |s| s.procedure.step = Some(1),
        |_| {},
    ]) {
        server.process_slice_group_updates();
        server.sbi_offload.settle().await;
        server.ue_auth_state.with_mut(id, change);
        server.process_sbi_outcomes().await;
        assert_eq!(nssf.asked(), 1, "round {n}");
        let wanted: Vec<_> = (n == 2).then(|| nsag(8)).into_iter().collect();
        assert_eq!(commands(&mut server), wanted, "round {n}");
        server
            .ue_auth_state
            .with_mut(id, |s| s.procedure.step = None);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(server.slice_group_updates.is_idle());

    // One that is gone, and one that registers for too long.
    changed_in(&[tac_of(id) + 1]);
    server.ue_auth_state.with_mut(id, |s| s.registered = false);
    server.process_slice_group_updates();
    assert!(!server.slice_group_updates.is_idle());
    server.slice_group_updates.make_late();
    tokio::time::sleep(Duration::from_millis(25)).await;
    server.process_slice_group_updates();
    assert!(server.slice_group_updates.is_idle());
    changed_in(&[tac_of(id) + 1]);
    server
        .ue_auth_state
        .with_mut(id, |s| s.procedure.step = Some(1));
    server.process_slice_group_updates();
    server.forget_ue(id);
    tokio::time::sleep(Duration::from_millis(25)).await;
    server.process_slice_group_updates();
    assert!(server.slice_group_updates.is_idle());
    assert_eq!(nssf.asked(), 0);
}

/// The questions are spread: no more than four wait at once, and they do not start together.
/// Without an answer there is a pause, and then the NSSF is asked about the UE again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_questions_are_spread() {
    let nssf = Nssf::start().await;
    let _locks = locks(nssf.port).await;
    let _env = NssfEnv::set(nssf.port);
    let mut server = capturing_ngap_server().await;
    let ids: Vec<u64> = (3_716_501..3_716_513).collect();
    for id in &ids {
        ue_with(&mut server, *id, &[7]);
    }
    nssf.gives(&[8]);
    nssf.state.lock().expect("state").takes = Duration::from_millis(150);
    changed_in(&[tac_of(ids[0])]);
    server.process_slice_group_updates();
    let start = Instant::now();
    // Named again while they wait: each is asked about once.
    changed_in(&[tac_of(ids[0])]);
    while !server.slice_group_updates.is_idle() {
        assert!(start.elapsed() < Duration::from_secs(20));
        server.process_slice_group_updates();
        server.process_sbi_outcomes().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!((12..=13).contains(&nssf.asked()));
    assert_eq!(nssf.state.lock().expect("state").most_at_once, 4);
    assert_eq!(commands(&mut server), vec![nsag(8); 12]);
    for id in &ids[1..] {
        server.forget_ue(*id);
    }

    *nssf.state.lock().expect("state") = State::default();
    server.ue_auth_state.with_mut(ids[0], |s| s.retx = None);
    changed_in(&[tac_of(ids[0])]);
    let before = server.ue_auth_state.get(ids[0]).expect("the UE").amf_ue;
    for _ in 0..5 {
        server.process_slice_group_updates();
        server.sbi_offload.settle().await;
        server.process_sbi_outcomes().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(nssf.asked(), 1, "then there is a pause");
    let after = server.ue_auth_state.get(ids[0]).expect("the UE").amf_ue;
    assert_eq!(after.slice_information, before.slice_information);
    nssf.gives(&[9]);
    server.slice_group_updates.end_pause();
    run(&mut server).await;
    assert_eq!(commands(&mut server), [nsag(9)]);
    server.forget_ue(ids[0]);
}

/// An answer that is about one UE does not hold up the next one: a refusal, after which the UE
/// keeps what it has, and an answer without groups. One that is about the NSSF does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_ue_does_not_hold_up_the_others() {
    let nssf = Nssf::start().await;
    let _locks = locks(nssf.port).await;
    let _env = NssfEnv::set(nssf.port);
    let mut server = capturing_ngap_server().await;
    nssf.gives(&[8]);
    let refusal = json!({ "status": 403, "cause": "SNSSAI_NOT_SUPPORTED" });
    let cases = [
        (403, refusal, vec![nsag(8)]),
        (400, json!({}), vec![nsag(8)]),
        (200, Nssf::with(&[]), vec![CONFIGURED.to_vec(), nsag(8)]),
    ];
    for (n, (status, body, wanted)) in (0u64..).zip(cases) {
        let ids = [3_716_700 + 2 * n, 3_716_701 + 2 * n];
        for id in ids {
            ue_with(&mut server, id, &[7]);
        }
        nssf.first(status, body);
        changed_in(&[tac_of(ids[0])]);
        let start = Instant::now();
        run(&mut server).await;
        assert!(start.elapsed() < Duration::from_secs(5), "no pause");
        assert_eq!(nssf.asked(), 2, "{status}: each once");
        assert_eq!(commands(&mut server), wanted, "{status}");
        let kept = |id| {
            let ue = server.ue_auth_state.get(id).expect("the UE").amf_ue;
            crate::slice_information::update_ie(&ue, None, &Default::default())
        };
        let kept = ids.map(kept).into_iter().flatten();
        let kept = kept.filter(|ie| *ie == nsag(7)).count();
        assert_eq!(kept, usize::from(status != 200), "{status}");
        for id in ids {
            server.forget_ue(id);
        }
    }

    let invalid = json!(r#"Bearer realm="nssf", error="invalid_token""#);
    let scope = json!(r#"Bearer realm="nssf", error="insufficient_scope""#);
    let cases = [
        (429, json!({})),
        (408, json!({})),
        (500, json!({})),
        (401, json!({})),
        (401, invalid),
        (403, scope),
    ];
    for (n, (status, body)) in (0u64..).zip(cases) {
        let id = 3_716_800 + n;
        ue_with(&mut server, id, &[7]);
        nssf.first(status, body);
        changed_in(&[tac_of(id)]);
        server.slice_group_updates.end_pause();
        server.process_slice_group_updates();
        server.sbi_offload.settle().await;
        server.process_sbi_outcomes().await;
        assert!(!server.slice_group_updates.is_idle(), "{status}");
        assert!(server.slice_group_updates.is_paused(), "{status}");
        server.slice_group_updates.end_pause();
        run(&mut server).await;
        assert_eq!((nssf.asked(), commands(&mut server)), (2, vec![nsag(8)]));
        server.forget_ue(id);
    }
}

/// The areas of the gNBs that are set up, in the PLMN of this AMF, with the slices that both
/// support and the groups that have one of them. What several gNBs say of an area is added up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_areas_of_the_gnbs_are_published() {
    let _context = crate::test_support::CONTEXT_GUARD.lock().await;
    let slice = |sst: u8| SNssai { sst, sd: None };
    let _serves = super::slice_selection_tests::Serves::set(&[1, 2, 3].map(slice));
    let mut server = capturing_ngap_server().await;
    type Ta<'a> = (&'a str, u32, &'a [u8], &'a [(u8, &'a [u8])]);
    let gnb = |n: u64, ng_setup_success: bool, tas: &[Ta]| {
        let mut session = GnbSession::new(n, n, "10.9.8.7:38412".parse().expect("address"));
        session.gnb.state.ng_setup_success = ng_setup_success;
        let slices = |ssts: &[u8]| Vec::from_iter(ssts.iter().copied().map(slice));
        let ta = |(mnc, tac, ssts, groups): &Ta| crate::context::SupportedTa {
            tac: *tac,
            num_of_bplmn_list: 1,
            bplmn_list: vec![crate::context::BplmnEntry {
                plmn_id: PlmnId::new("001", mnc),
                num_of_s_nssai: ssts.len(),
                s_nssai: slices(ssts),
                slice_groups: groups.iter().map(|(id, s)| (*id, slices(s))).collect(),
            }],
        };
        session.gnb.supported_ta_list = tas.iter().map(ta).collect();
        (n, session)
    };
    server.sessions.write().await.clear();
    server.sessions.write().await.extend([
        gnb(
            1,
            true,
            &[
                ("01", 5, &[2, 1, 9], &[(7, &[2, 9]), (8, &[9])]),
                ("02", 6, &[1], &[]),
                ("01", 1, &[9], &[]),
            ],
        ),
        gnb(2, false, &[("01", 7, &[1], &[])]),
        gnb(
            3,
            true,
            &[
                ("01", 5, &[3, 1], &[(7, &[1]), (4, &[3])]),
                ("01", 3, &[1], &[]),
            ],
        ),
    ]);
    let published = || {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let ssts = |slices: &[SNssai]| Vec::from_iter(slices.iter().map(|s| s.sst));
        let short = |one: crate::context::ServedArea| {
            let groups = one.groups.iter().map(|(id, slices)| (*id, ssts(slices)));
            assert_eq!(one.area, tai(one.area.tac));
            (one.area.tac, ssts(&one.slices), Vec::from_iter(groups))
        };
        Vec::from_iter(ctx.served_areas().into_iter().map(short))
    };
    server.publish_served_areas().await;
    let wanted = [
        (1, vec![], vec![]),
        (3, vec![1], vec![]),
        (5, vec![1, 2, 3], vec![(4, vec![3]), (7, vec![1, 2])]),
    ];
    assert_eq!(published(), wanted);
    server.sessions.write().await.clear();
    server.publish_served_areas().await;
    assert_eq!(published().len(), 3, "not all the time");
    server.slice_group_updates.publish_now();
    server.publish_served_areas().await;
    assert_eq!(published(), []);
}

/// The NRF leaves the services out of a profile that were not asked for. The two services of an
/// NSSF are asked for together, so that a search for one does not lose the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_search_finds_both_services_of_an_nssf() {
    use crate::sbi_path::{producer, SbiServiceType};
    let _locks = locks(1).await;
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = Arc::clone(&asked);
    let (_nrf, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
        let services = request
            .http
            .get_param("service-names")
            .cloned()
            .unwrap_or_default();
        let service = |name: &str| {
            json!({ "serviceInstanceId": name, "serviceName": name, "scheme": "http",
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{ "ipv4Address": "192.0.2.9", "port": 3716 }] })
        };
        let body = json!({ "validityPeriod": 60, "nfInstances": [{
            "nfInstanceId": "3716aaaa-0000-4000-8000-000000000001",
            "nfType": "NSSF",
            "nfStatus": "REGISTERED",
            "nfServices": services.split(',').map(service).collect::<Vec<_>>(),
        }] });
        sink.lock().expect("sink").push(services);
        async move { SbiResponse::ok().with_json_body(&body).expect("json") }
    })
    .await;
    let _back = crate::test_support::NrfUriBack(global_context().get_nrf_uri().await);
    global_context().set_nrf_uri(format!("http://{addr}")).await;
    let nssf = nextgcore_sbi::types::NfType::Nssf;
    let known = global_context();
    let forget = || known.replace_nf_instances(nssf, vec![], Duration::ZERO);
    forget().await;
    let both = [
        SbiServiceType::NnssfNssaiavailability,
        SbiServiceType::NnssfNsselection,
    ];
    let at = nextgcore_sbi::delegated::Producer::At("192.0.2.9".to_string(), 3716);
    for service in [both[0], both[1], both[0]] {
        assert_eq!(producer(service).await.expect("found"), at, "{service:?}");
    }
    let asked = asked.lock().expect("asked").clone();
    assert_eq!(asked, ["nnssf-nsselection,nnssf-nssaiavailability"]);
    forget().await;
}
