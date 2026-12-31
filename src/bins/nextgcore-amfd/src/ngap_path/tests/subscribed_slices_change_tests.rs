//! The subscribed slices of a registered UE that change (#3912), from the notification of the
//! UDM to the CONFIGURATION UPDATE COMMAND, the gNB and the SMF, through the handlers.

use super::am_policy_tests::{locks, registered_ue};
use super::handler_tests::{
    decode_ics, decode_sent, hold_session, keep_sent_to, last_expiry_beside_others,
    registration_accept_of, settle_establishments, ue_protect, uplink_nas_transport, Sent, ASSOC,
};
use super::operator_barring_tests::{modify, released, smf, Updates};
use super::slice_selection_tests::{
    establishment, stand_in, update_request, Asked, NssfEnv, Serves,
};
use super::*;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::SbiRequest;
use serde_json::{json, Value};

const S1: SNssai = SNssai { sst: 1, sd: None };
const S2: SNssai = SNssai {
    sst: 2,
    sd: Some(0xA),
};
const NOTHING: [String; 0] = [];

fn both() -> Value {
    json!({ "defaultSingleNssais": [{ "sst": 1 }], "singleNssais": [{ "sst": 2, "sd": "00000A" }] })
}

fn only_first() -> Value {
    json!({ "defaultSingleNssais": [{ "sst": 1 }] })
}

/// No slice of this AMF.
fn only_third() -> Value {
    json!({ "defaultSingleNssais": [{ "sst": 3 }] })
}

/// The AMF serves [`S1`] and [`S2`], and each UE has both, with PSI 1 on the one and PSI 2 on
/// the other.
struct Rig {
    server: NgapServer,
    asked: Arc<std::sync::Mutex<Asked>>,
    seen: Updates,
    smf_port: u16,
    _servers: [SbiServer; 2],
    _held: (NssfEnv, Serves),
}

/// What went to the gNB: the plain NAS messages, whether an Allowed NSSAI went with one, and
/// whether the connection is released.
#[derive(Debug, Default, PartialEq)]
struct Got {
    nas: Vec<Vec<u8>>,
    for_gnb: bool,
    released: bool,
}

impl Rig {
    async fn start(
        port: u16,
        servers: [SbiServer; 2],
        smf_port: u16,
        seen: Updates,
        asked: Arc<std::sync::Mutex<Asked>>,
    ) -> Self {
        let held = (NssfEnv::set(port), Serves::set(&[S1, S2]));
        let mut server = capturing_ngap_server().await;
        server.udm_override = Some(("127.0.0.1".to_string(), port));
        Self {
            server,
            asked,
            seen,
            smf_port,
            _servers: servers,
            _held: held,
        }
    }

    fn ue(&mut self, id: u64) -> String {
        let supi = registered_ue(&mut self.server, id, ran_of(id));
        self.server.ue_auth_state.with_mut(id, |s| {
            let ue = &mut s.amf_ue;
            ue.requested_nssai = vec![S1, S2];
            ue.allowed_nssai = vec![S1, S2];
            let mut data = ue.am_data.clone().expect("the subscription");
            data["nssai"] = both();
            ue.am_data = Some(data);
        });
        for (psi, slice) in [(1, S1), (2, S2)] {
            let sm_ref = format!("sm-x-{psi}");
            hold_session(&mut self.server, id, psi, &sm_ref, self.smf_port);
            change_session(id, psi, |session| session.s_nssai = slice);
        }
        supi
    }

    /// Do what the NGAP task does: what UE `id` got.
    async fn run(&mut self, id: u64) -> Got {
        for _ in 0..4 {
            self.server.process_slice_changes().await;
            self.server.sbi_offload.settle().await;
            self.server.process_sbi_outcomes().await;
        }
        self.got(id)
    }

    /// What was sent to UE `id`, and not to the UEs of other tests.
    fn got(&mut self, id: u64) -> Got {
        keep_sent_to(&mut self.server, id);
        let mut got = Got::default();
        for (_, pdu) in take_sent_ngap(&mut self.server) {
            match decode_sent(&pdu) {
                Sent::DownlinkNas { nas_pdu, .. } => {
                    got.for_gnb |= pdu.windows(3).any(|w| w == [0, 0, 0]);
                    got.nas.push(nas_pdu[7..].to_vec());
                }
                Sent::Other(Some(41)) => got.released = true,
                other => panic!("{other:?}"),
            }
        }
        got
    }

    async fn complete(&mut self, id: u64, count: u8) -> Got {
        let plain = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE];
        let pdu = uplink_nas_transport(id, ran_of(id), &ue_protect(&plain, count));
        let handled = self.server.handle_uplink_nas_transport(ASSOC, &pdu).await;
        handled.expect("handled");
        self.run(id).await
    }

    /// The UE sends a REGISTRATION COMPLETE.
    async fn registers(&mut self, id: u64, count: u8) {
        let plain = [0x7E, 0, message_type::REGISTRATION_COMPLETE];
        let pdu = uplink_nas_transport(id, ran_of(id), &ue_protect(&plain, count));
        let handled = self.server.handle_uplink_nas_transport(ASSOC, &pdu).await;
        handled.expect("handled");
    }

    /// The times that the UDM was told are with the UE since the last call, when there are
    /// `n`, or more.
    async fn acknowledged(&self, id: u64, n: usize) -> Vec<Value> {
        let all = || self.asked.lock().expect("asked").acknowledged.len();
        for _ in 0..250 {
            if all() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A window for one too many.
        tokio::time::sleep(Duration::from_millis(150)).await;
        let supi = format!("imsi-00101{id:010}");
        let path = format!("/nudm-sdm/v2/{supi}/am-data/subscribed-snssais-ack");
        let told = std::mem::take(&mut self.asked.lock().expect("asked").acknowledged);
        let of = told.into_iter().map(|(at, body)| {
            assert_eq!(at, path);
            assert_eq!(body.as_object().expect("a body").len(), 1, "{body}");
            body["provisioningTime"].clone()
        });
        of.collect()
    }

    /// The time in the subscription that the AMF holds.
    fn time(&self, id: u64) -> Value {
        let nssai = |s: &UeNasContext| s.amf_ue.am_data.as_ref().expect("held")["nssai"].clone();
        let nssai = self.server.ue_auth_state.with(id, nssai).expect("the UE");
        nssai["provisioningTime"].clone()
    }

    /// A mobility registration update of the UE for both slices, with both sessions: the plain
    /// answers, without their security header.
    async fn updates(&mut self, id: u64, count: u8) -> Vec<Vec<u8>> {
        let kind = crate::gmm_build::registration_type::MOBILITY_UPDATING;
        let request = update_request(kind, Some(&[S1, S2]), Some(0b110), None);
        let guti = parse_registration_request_pdu(&request).and_then(|r| r.guti);
        self.change(id, |s| s.amf_ue.current_guti = guti.expect("a GUTI"));
        let pdu = uplink_nas_transport(id, ran_of(id), &ue_protect(&request, count));
        let handled = self.server.handle_uplink_nas_transport(ASSOC, &pdu).await;
        handled.expect("handled");
        self.server.settle_steps().await;
        self.got(id).nas
    }

    /// The UE asks for PSI 5 on [`S2`]: how many sessions the SMF was asked for.
    async fn asks_for_session(&mut self, id: u64, count: u8) -> usize {
        let request = establishment(Some(&[2, 0, 0, 0xA]), count);
        let pdu = uplink_nas_transport(id, ran_of(id), &request);
        let handled = self.server.handle_uplink_nas_transport(ASSOC, &pdu).await;
        handled.expect("handled");
        settle_establishments(&mut self.server).await;
        take_sent_ngap(&mut self.server);
        std::mem::take(&mut self.asked.lock().expect("asked").session_slices).len()
    }

    fn allowed(&self, id: u64) -> Vec<SNssai> {
        let allowed = |s: &UeNasContext| s.amf_ue.allowed_nssai.clone();
        self.server.ue_auth_state.with(id, allowed).expect("the UE")
    }

    fn is_owed(&self, id: u64) -> bool {
        let owed = |s: &UeNasContext| s.has_update_owed();
        self.server.ue_auth_state.with(id, owed).expect("the UE")
    }

    fn change(&self, id: u64, change: impl FnOnce(&mut UeNasContext)) {
        self.server.ue_auth_state.with_mut(id, change);
    }
}

fn ran_of(id: u64) -> u32 {
    (id % 100_000) as u32
}

fn change_session(id: u64, psi: u8, change: impl FnOnce(&mut crate::context::AmfSess)) {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let mut session = ctx.sess_find_by_psi(id, psi).expect("held");
    change(&mut session);
    assert!(ctx.sess_update(&session));
}

async fn notify_change(supi: &str, change: Value) -> u16 {
    let body = json!({ "notifyItems": [{
        "resourceId": format!("/nudm-sdm/v2/{supi}/am-data"),
        "changes": [change],
    }]});
    let path = format!("/namf-callback/v1/{supi}/sdmsubscription-notify/sdm-{supi}");
    let request = SbiRequest::post(path).with_json_body(&body).expect("json");
    crate::namf_request_handler(request).await.status
}

/// The UDM has the subscribed slices `nssai` now.
async fn subscribe(supi: &str, nssai: Value) {
    let change = json!({ "op": "REPLACE", "path": "/nssai", "newValue": nssai });
    assert_eq!(notify_change(supi, change).await, 204);
}

/// The command after which only [`S1`] is left: Allowed NSSAI, "Network slicing subscription
/// changed", Configured NSSAI, and [`S2`] rejected for the PLMN.
fn without_second() -> Vec<u8> {
    let start = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMMAND, 0xD1];
    let slices = [0x15, 2, 1, 1, 0x91, 0x31, 2, 1, 1];
    [&start[..], &slices, &[0x11, 5, 0x40, 2, 0, 0, 0xA]].concat()
}

macro_rules! rig {
    ($rig:ident, $nssf:expr) => {
        let (nf, port, asked) = stand_in(both(), $nssf).await;
        let (smf_server, smf_port, seen) = smf().await;
        let _locks = locks(port).await;
        let _guamis = super::serve_only_local_guami();
        let servers = [nf, smf_server];
        let mut $rig = Rig::start(port, servers, smf_port, seen, asked).await;
    };
}

/// A connected UE gets the command, and its gNB the Allowed NSSAI. The session of the slice
/// that is gone ends after the COMPLETE, and the other one stays. The same slices again, in
/// another notation, change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connected_ue_loses_a_slice_and_its_session_3912() {
    rig!(rig, None);
    let id = 3_912_001;
    let supi = rig.ue(id);
    let same = json!({ "singleNssais": [{ "sst": 2, "sd": "00000A" }], "defaultSingleNssais": [{ "sst": 1, "sd": "FFFFFF" }] });
    subscribe(&supi, same).await;
    assert_eq!(rig.run(id).await, Got::default());

    subscribe(&supi, only_first()).await;
    assert_eq!(rig.asks_for_session(id, 0).await, 0, "not subscribed");
    let got = rig.run(id).await;
    assert_eq!(got.nas, [without_second()]);
    assert!(got.for_gnb && !got.released);
    assert_eq!(rig.allowed(id), [S1]);
    assert_eq!(released(&rig.seen, 0).await, NOTHING, "not before");
    assert_eq!(rig.complete(id, 1).await, Got::default());
    assert_eq!(released(&rig.seen, 1).await, [modify(2)]);
    assert_eq!(rig.asks_for_session(id, 2).await, 0);
    assert_eq!(rig.run(id).await, Got::default());
    assert_eq!(released(&rig.seen, 0).await, NOTHING, "once");
    assert!(!rig.is_owed(id) && rig.server.slice_changes.open.is_empty());

    // It comes back: the indication deletes the rejected one, and a session on it works.
    subscribe(&supi, both()).await;
    let got = rig.run(id).await;
    let all = [4, 2, 0, 0, 0xA];
    let start = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMMAND, 0xD1];
    let wanted = [
        &start[..],
        &[0x15, 7, 1, 1],
        &all,
        &[0x91, 0x31, 7, 1, 1],
        &all,
    ]
    .concat();
    assert_eq!(got.nas, [wanted]);
    rig.complete(id, 3).await;
    assert_eq!(rig.allowed(id), [S1, S2]);
    assert_eq!(rig.asks_for_session(id, 4).await, 1);
    rig.server.forget_ue(id);
}

/// The session ends too when the UE does not answer the command, or loses its connection
/// before it does. The UE is told again on its next connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_ends_without_the_complete_3912() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    rig!(rig, None);
    for (id, by_timer) in [(3_912_101, true), (3_912_102, false)] {
        let supi = rig.ue(id);
        subscribe(&supi, only_first()).await;
        assert_eq!(rig.run(id).await.nas, [without_second()]);
        if by_timer {
            last_expiry_beside_others(&mut rig.server, id).await;
        } else {
            rig.change(id, |s| {
                abort_on_ng_release(id, s);
                s.cm_idle = true;
            });
        }
        assert_eq!(rig.run(id).await, Got::default(), "by_timer={by_timer}");
        assert_eq!(released(&rig.seen, 1).await, [modify(2)]);
        assert!(rig.is_owed(id), "by_timer={by_timer}");

        rig.change(id, |s| s.cm_idle = false);
        let ran = ran_of(id);
        let server = &mut rig.server;
        let command = server.reallocate_guti_via_configuration_update(ASSOC, id, ran);
        command.await.expect("sent");
        assert_eq!(rig.got(id).nas, [without_second()]);
        rig.complete(id, 0).await;
        assert_eq!(released(&rig.seen, 0).await, NOTHING);
        assert!(!rig.is_owed(id) && rig.server.slice_changes.open.is_empty());
        rig.server.forget_ue(id);
    }
}

/// An idle UE is not paged for it, and its session ends at once. On its next connection the
/// INITIAL CONTEXT SETUP REQUEST has the new Allowed NSSAI, and the REGISTRATION ACCEPT says
/// that the subscription changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_ue_is_told_when_it_comes_back_3912() {
    rig!(rig, None);
    let id = 3_912_201;
    let supi = rig.ue(id);
    rig.change(id, |s| s.cm_idle = true);
    subscribe(&supi, only_first()).await;
    assert_eq!(rig.run(id).await, Got::default());
    assert_eq!(released(&rig.seen, 1).await, [modify(2)]);
    assert!(rig.is_owed(id));

    rig.change(id, |s| {
        s.cm_idle = false;
        s.initial_context_setup_request_sent = false;
        s.initial_context_setup_response_received = false;
        s.amf_ue.registration_type = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    });
    let accept = rig.server.send_registration_accept(ASSOC, id, ran_of(id));
    accept.await.expect("sent");
    keep_sent_to(&mut rig.server, id);
    let sent = take_sent_ngap(&mut rig.server);
    let ics: Vec<_> = sent.iter().filter_map(|(_, pdu)| decode_ics(pdu)).collect();
    assert_eq!(ics.len(), 1);
    assert_eq!(ics[0].allowed_nssai, [(1, None)]);
    let accept = registration_accept_of(ics[0].nas_pdu.as_ref().expect("the accept"));
    assert_eq!(accept.network_slicing_indication, Some(1));
    assert_eq!(
        accept
            .configured_nssai
            .expect("configured")
            .s_nssai_list
            .len(),
        1
    );
    assert_eq!(accept.rejected_nssai, Some(vec![0x40, 2, 0, 0, 0xA]));
    assert!(!rig.is_owed(id));
    let is_open = |s: &UeNasContext| s.slice_change.is_open();
    assert_eq!(rig.server.ue_auth_state.with(id, is_open), Some(true));
    rig.server.forget_ue(id);
}

/// Without a slice the UE is told to register, with no Allowed NSSAI, and its connection is
/// released after the COMPLETE. Not with an emergency session, which stays as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_without_a_slice_registers_again_3912() {
    rig!(rig, None);
    loses_every_slice(&mut rig, [3_912_301, 3_912_302], only_third()).await;
}

/// #3974: so does one whose list of subscribed slices is empty now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_whose_list_of_slices_is_empty_registers_again_3974() {
    rig!(rig, None);
    let empty = json!({ "defaultSingleNssais": [] });
    loses_every_slice(&mut rig, [3_974_001, 3_974_002], empty).await;
}

/// The slices of two UEs change to `nssai`, of which the AMF serves none. The second UE has an
/// emergency session.
async fn loses_every_slice(rig: &mut Rig, ids: [u64; 2], nssai: Value) {
    for (id, emergency) in ids.into_iter().zip([false, true]) {
        let supi = rig.ue(id);
        if emergency {
            let dnn = rig.server.emergency.emergency_dnn().to_string();
            change_session(id, 1, |session| session.dnn = Some(dnn));
        }
        subscribe(&supi, nssai.clone()).await;
        let got = rig.run(id).await;
        assert_eq!(got.nas.len(), 1);
        let command = &got.nas[0];
        assert_eq!(
            command[3..5],
            [0xD3, 0x91],
            "no Allowed NSSAI: {command:02x?}"
        );
        assert_eq!(rig.allowed(id), []);
        let ending = if emergency { vec![2] } else { vec![1, 2] };
        let mut found = rig.server.sessions_without_slice(id);
        found.sort_unstable();
        assert_eq!(found, ending);
        assert!(!got.released);
        let got = rig.complete(id, 0).await;
        assert_eq!(got.released, !emergency);
        let ended = match emergency {
            true => vec![modify(2)],
            false => vec![modify(1), modify(2)],
        };
        assert_eq!(released(&rig.seen, ended.len()).await, ended);
        assert_eq!(rig.asks_for_session(id, 1).await, 0);
        rig.server.forget_ue(id);
    }
}

/// The last one of several changes counts, also when a selection runs for an earlier one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_change_counts_3912() {
    rig!(rig, None);
    let id = 3_912_401;
    let supi = rig.ue(id);
    subscribe(&supi, only_third()).await;
    rig.server.process_slice_changes().await;
    subscribe(&supi, only_first()).await;
    // The answer for the earlier one is not taken.
    rig.server.sbi_offload.settle().await;
    rig.server.process_sbi_outcomes().await;
    assert_eq!(rig.allowed(id), [S1, S2]);
    assert_eq!(rig.run(id).await.nas, [without_second()]);
    // Another one while the command waits for its COMPLETE, which is not for that one.
    subscribe(&supi, both()).await;
    assert_eq!(rig.run(id).await, Got::default());
    let got = rig.complete(id, 0).await;
    assert_eq!(got.nas.len(), 1);
    assert_eq!(rig.allowed(id), [S1, S2]);
    rig.complete(id, 1).await;
    assert_eq!(released(&rig.seen, 0).await, NOTHING, "the slice is back");
    assert!(rig.server.slice_changes.open.is_empty());
    rig.server.forget_ue(id);
}

/// A slice that is rejected for the PLMN is not in the Configured NSSAI of the same message,
/// whatever the NSSF says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_slice_is_not_configured_3912() {
    let answer = json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }],
            "accessType": "3GPP_ACCESS",
        }],
        "configuredNssai": [
            { "configuredSnssai": { "sst": 1 } },
            { "configuredSnssai": { "sst": 3 } },
        ],
        "rejectedNssaiInPlmn": [{ "sst": 3 }],
    });
    rig!(rig, Some(answer));
    let id = 3_912_501;
    let supi = rig.ue(id);
    rig.change(id, |s| {
        s.amf_ue.requested_nssai = vec![S1, SNssai { sst: 3, sd: None }];
        s.amf_ue.allowed_nssai = vec![S1];
    });
    let nssai = json!({ "defaultSingleNssais": [{ "sst": 1 }], "singleNssais": [{ "sst": 3 }] });
    subscribe(&supi, nssai).await;
    let got = rig.run(id).await;
    let start = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMMAND, 0xD1];
    let slices = [0x15, 2, 1, 1, 0x91, 0x31, 2, 1, 1, 0x11, 2, 0x10, 3];
    assert_eq!(got.nas, [[&start[..], &slices].concat()]);
    rig.server.forget_ue(id);
}

/// The UE `id` is of another PLMN. It has the slices SST 5 and 6 of this one, which the NSSF
/// maps to its subscribed SST 1 and SST 2/00000A.
fn roams(rig: &Rig, id: u64) -> Serves {
    let mapped = [5, 6].map(|sst| SNssai { sst, sd: None });
    rig.change(id, |s| {
        let ue = &mut s.amf_ue;
        ue.home_plmn_id = PlmnId::new("999", "70");
        ue.requested_nssai = mapped.to_vec();
        ue.allowed_nssai = mapped.to_vec();
    });
    for (psi, slice) in (1u8..).zip(mapped.clone()) {
        change_session(id, psi, |session| session.s_nssai = slice);
    }
    let [five, six] = mapped;
    Serves::set(&[five, six, S1, S2])
}

/// The answer of an NSSF that maps the slices of [`roams`]: those `allowed`, and the rest of it.
fn mapped_answer(allowed: &[(u8, Value)], more: Value) -> Value {
    let one = |(sst, home): &(u8, Value)| json!({ "allowedSnssai": { "sst": sst }, "mappedHomeSnssai": home });
    let list: Vec<Value> = allowed.iter().map(one).collect();
    let mut answer = more;
    answer["allowedNssaiList"] =
        json!([{ "allowedSnssaiList": list, "accessType": "3GPP_ACCESS" }]);
    answer
}

/// #4003: of a UE of another PLMN the slice whose subscribed one is gone is rejected and its
/// session ends. The mapped one that stays is allowed and configured with its mapping, and
/// rejected nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_roamer_loses_the_slice_that_is_gone_at_home_4003() {
    let first = json!({ "sst": 1 });
    let configured = json!([{ "configuredSnssai": { "sst": 5 }, "mappedHomeSnssai": first }]);
    let more = json!({ "configuredNssai": configured, "rejectedNssaiInPlmn": [{ "sst": 6 }] });
    rig!(rig, Some(mapped_answer(&[(5, first)], more)));
    let id = 4_003_101;
    let supi = rig.ue(id);
    let _served = roams(&rig, id);
    subscribe(&supi, only_first()).await;
    let got = rig.run(id).await;
    let start = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMMAND, 0xD1];
    let slices = [0x15, 3, 2, 5, 1, 0x91, 0x31, 3, 2, 5, 1, 0x11, 2, 0x10, 6];
    assert_eq!(got.nas, [[&start[..], &slices].concat()]);
    rig.complete(id, 0).await;
    assert_eq!(
        released(&rig.seen, 1).await,
        ["/nsmf-pdusession/v1/sm-contexts/sm-x-2/modify"]
    );
    assert_eq!(rig.allowed(id), [SNssai { sst: 5, sd: None }]);
    let selections = std::mem::take(&mut rig.asked.lock().expect("asked").selections);
    assert_eq!(selections.len(), 1);
    assert_eq!(
        selections[0]["home-plmn-id"],
        json!({ "mcc": "999", "mnc": "70" })
    );
    // #4011: the NSSF is to give a Configured NSSAI.
    let info = &selections[0]["slice-info-request-for-registration"];
    assert_eq!(info["defaultConfiguredSnssaiInd"], true);
    assert_eq!(info.get("mappingOfNssai"), None, "nothing was known");
    rig.server.forget_ue(id);
}

/// #4003: a change that leaves the slices of a UE of another PLMN rejects none, also when the
/// NSSF gives no Configured NSSAI. Both sessions stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_roamer_keeps_its_mapped_slices_4003() {
    let homes = [
        (5, json!({ "sst": 1 })),
        (6, json!({ "sst": 2, "sd": "00000A" })),
    ];
    rig!(rig, Some(mapped_answer(&homes, json!({}))));
    let id = 4_003_201;
    let supi = rig.ue(id);
    let _served = roams(&rig, id);
    let mut more = both();
    more["singleNssais"]
        .as_array_mut()
        .expect("a list")
        .push(json!({ "sst": 3 }));
    subscribe(&supi, more).await;
    let got = rig.run(id).await;
    let start = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMMAND, 0xD1];
    let allowed = [
        0x15, 12, 2, 5, 1, 8, 6, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0xA, 0x91,
    ];
    let configured = [0x31, 12, 2, 5, 1, 8, 6, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0xA];
    assert_eq!(got.nas, [[&start[..], &allowed, &configured].concat()]);
    rig.complete(id, 0).await;
    assert_eq!(released(&rig.seen, 0).await, NOTHING);

    // #4011: the next question has the mapping of the answer before.
    rig.asked.lock().expect("asked").selections.clear();
    subscribe(&supi, both()).await;
    rig.run(id).await;
    let selections = std::mem::take(&mut rig.asked.lock().expect("asked").selections);
    assert_eq!(selections.len(), 1);
    assert_eq!(
        selections[0]["slice-info-request-for-registration"]["mappingOfNssai"],
        json!([
            { "servingSnssai": { "sst": 5 }, "homeSnssai": { "sst": 1 } },
            { "servingSnssai": { "sst": 6 }, "homeSnssai": { "sst": 2, "sd": "00000a" } },
        ])
    );
    rig.server.forget_ue(id);
}

/// #4011, TS 29.531 Table 6.1.6.2.10-1: with `amf.ask_nssf: always` the NSSF is told of the
/// change for a UE at home too, and the Configured NSSAI is the one that it gives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nssf_configures_the_ue_after_a_change_4011() {
    let one = json!([{ "configuredSnssai": { "sst": 1 } }]);
    let allowed = json!([{ "allowedSnssai": { "sst": 1 } }]);
    let answer = json!({
        "allowedNssaiList": [{ "allowedSnssaiList": allowed, "accessType": "3GPP_ACCESS" }],
        "configuredNssai": one,
    });
    rig!(rig, Some(answer));
    let id = 4_011_101;
    let supi = rig.ue(id);
    let _served = Serves::set(&[S1, S2]);
    {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.always_ask_nssf = true;
    }
    rig.change(id, |s| {
        s.amf_ue.registration_type = crate::gmm_build::registration_type::INITIAL;
        s.amf_ue.requested_nssai = vec![S1];
        s.amf_ue.allowed_nssai = vec![S1];
    });
    let mut more = both();
    more["singleNssais"] = json!([{ "sst": 3 }]);
    subscribe(&supi, more).await;
    let got = rig.run(id).await;
    let selections = std::mem::take(&mut rig.asked.lock().expect("asked").selections);
    assert_eq!(selections.len(), 1);
    let info = &selections[0]["slice-info-request-for-registration"];
    assert_eq!(info["defaultConfiguredSnssaiInd"], true);
    assert_eq!(info.get("mappingOfNssai"), None);
    let start = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMMAND, 0xD1];
    let slices = [0x15, 2, 1, 1, 0x91, 0x31, 2, 1, 1];
    assert_eq!(got.nas, [[&start[..], &slices].concat()]);
    rig.server.forget_ue(id);
}

/// #4003: without an answer of the NSSF it is not known whether the slices of a roamer are
/// subscribed: they are rejected for the registration area, not for the PLMN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_nssf_no_slice_of_a_roamer_is_rejected_for_the_plmn_4003() {
    rig!(rig, None);
    let id = 4_003_301;
    let supi = rig.ue(id);
    let _served = roams(&rig, id);
    subscribe(&supi, only_first()).await;
    let got = rig.run(id).await;
    assert_eq!(got.nas.len(), 1, "{got:02x?}");
    let rejected = [0x11, 4, 0x11, 5, 0x11, 6];
    assert!(got.nas[0].ends_with(&rejected), "{got:02x?}");
    assert_eq!(rig.allowed(id), [S1]);
    rig.server.forget_ue(id);
}

/// A UE that registers is left to its registration, and one that is registered for emergency
/// services keeps its slice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_and_an_emergency_come_first_3912() {
    rig!(rig, None);
    let id = 3_912_601;
    let supi = rig.ue(id);
    rig.change(id, |s| s.procedure.step = Some(1));
    subscribe(&supi, only_first()).await;
    assert_eq!(rig.run(id).await, Got::default());
    assert_eq!(rig.allowed(id), [S1, S2]);
    rig.change(id, |s| s.procedure.step = None);
    // It registers when its slices are selected, before the command goes.
    rig.server.process_slice_changes().await;
    rig.server.sbi_offload.settle().await;
    rig.server.process_sbi_outcomes().await;
    assert_eq!(rig.allowed(id), [S1]);
    rig.change(id, |s| s.procedure.step = Some(1));
    assert_eq!(rig.run(id).await, Got::default());
    rig.change(id, |s| s.procedure.step = None);
    assert_eq!(rig.run(id).await.nas, [without_second()]);
    rig.server.forget_ue(id);

    let id = 3_912_602;
    let supi = rig.ue(id);
    let emergency = crate::gmm_build::registration_type::EMERGENCY;
    rig.change(id, |s| s.amf_ue.registration_type = emergency);
    subscribe(&supi, only_first()).await;
    assert_eq!(rig.run(id).await, Got::default());
    assert_eq!(rig.allowed(id), [S1, S2]);
    assert!(rig.server.slice_changes.open.is_empty());
    rig.server.forget_ue(id);
}

/// What the AMF cannot take as subscribed slices changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_slices_are_refused_3912() {
    rig!(rig, None);
    let id = 3_912_701;
    let supi = rig.ue(id);
    let set = |nssai: Value| json!({ "op": "REPLACE", "path": "/nssai", "newValue": nssai });
    for change in [
        json!({ "op": "REMOVE", "path": "/nssai" }),
        set(Value::Null),
        set(json!({})),
        set(json!({ "defaultSingleNssais": [], "singleNssais": [{ "sst": 1 }] })),
        set(json!({ "defaultSingleNssais": [{ "sst": 256 }] })),
        set(json!({ "defaultSingleNssais": [{ "sst": 1 }], "singleNssais": "2" })),
    ] {
        assert_eq!(notify_change(&supi, change.clone()).await, 400, "{change}");
    }
    assert_eq!(rig.run(id).await, Got::default());
    assert_eq!(rig.allowed(id), [S1, S2]);
    rig.server.forget_ue(id);
}

/// A UE that sends a registration update instead of the COMPLETE is told by the REGISTRATION
/// ACCEPT, which ends the session of the slice too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_instead_of_the_complete_3912() {
    rig!(rig, None);
    let id = 3_912_801;
    let supi = rig.ue(id);
    subscribe(&supi, only_first()).await;
    assert_eq!(rig.run(id).await.nas, [without_second()]);
    let nas = rig.updates(id, 0).await;
    assert_eq!(nas.len(), 1, "{nas:02x?}");
    let accept = super::handler_tests::registration_accept_of_plain(&nas[0]);
    assert_eq!(accept.network_slicing_indication, Some(1));
    assert_eq!(accept.allowed_nssai.expect("allowed").s_nssai_list.len(), 1);
    assert_eq!(accept.rejected_nssai, Some(vec![0x40, 2, 0, 0, 0xA]));
    assert_eq!(accept.pdu_session_status.expect("status").psi, 0b10);
    rig.run(id).await;
    let psi_2 = super::handler_tests::holds_session(&rig.server, id, 2);
    assert!(!psi_2 && super::handler_tests::holds_session(&rig.server, id, 1));
    rig.server.forget_ue(id);
}

/// A UE that no slice is left for registers again: with a slice that it has again it is
/// accepted, and else refused with 5GMM #62, also when it asks for the same ones as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_without_a_slice_that_registers_3912() {
    rig!(rig, None);
    for (id, comes_back) in [(3_912_901, true), (3_912_902, false)] {
        let supi = rig.ue(id);
        subscribe(&supi, only_third()).await;
        rig.run(id).await;
        rig.complete(id, 0).await;
        if comes_back {
            rig.change(id, |s| {
                let data = s.amf_ue.am_data.as_mut().expect("the subscription");
                data["nssai"] = both();
            });
        }
        let nas = rig.updates(id, 1).await;
        assert_eq!(nas.len(), 1, "{nas:02x?}");
        if comes_back {
            assert_eq!(nas[0][2], message_type::REGISTRATION_ACCEPT);
            assert_eq!(rig.allowed(id), [S1, S2]);
            let has_none = |s: &UeNasContext| s.amf_ue.no_slice_left;
            assert_eq!(rig.server.ue_auth_state.with(id, has_none), Some(false));
        } else {
            assert_eq!(nas[0][2..4], [message_type::REGISTRATION_REJECT, 62]);
        }
        rig.server.forget_ue(id);
    }
}

fn at(mut nssai: Value, second: u8) -> Value {
    nssai["provisioningTime"] = json!(time(second));
    nssai
}

fn time(second: u8) -> String {
    format!("2026-12-30T08:00:{second:02}Z")
}

/// The UDM is told that the UE has the slices after its COMPLETE, with the time of the change
/// that the command had, also when there is a newer one by then. Without a time it is told
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_udm_gets_the_acknowledgement_of_the_ue_3959() {
    rig!(rig, None);
    let id = 3_959_001;
    let supi = rig.ue(id);
    subscribe(&supi, at(only_first(), 1)).await;
    assert_eq!(rig.run(id).await.nas, [without_second()]);
    assert_eq!(
        rig.acknowledged(id, 0).await,
        NOTHING,
        "not after the command"
    );
    assert_eq!(rig.time(id), time(1));

    subscribe(&supi, at(both(), 2)).await;
    assert_eq!(rig.run(id).await, Got::default());
    assert_eq!(rig.complete(id, 0).await.nas.len(), 1, "the next command");
    assert_eq!(rig.acknowledged(id, 1).await, [time(1)]);
    assert_eq!(rig.time(id), time(2), "the newer one is open");
    rig.complete(id, 1).await;
    assert_eq!(rig.acknowledged(id, 1).await, [time(2)]);
    assert_eq!(rig.time(id), Value::Null);
    rig.complete(id, 2).await;
    assert_eq!(rig.acknowledged(id, 0).await, NOTHING, "once");

    // The same slices: the UDM says with the time that the UE is to be told.
    subscribe(&supi, at(both(), 3)).await;
    assert_eq!(rig.run(id).await.nas.len(), 1);
    rig.complete(id, 3).await;
    assert_eq!(rig.acknowledged(id, 1).await, [time(3)]);

    subscribe(&supi, only_first()).await;
    assert_eq!(rig.run(id).await.nas, [without_second()]);
    rig.complete(id, 4).await;
    assert_eq!(rig.acknowledged(id, 0).await, NOTHING, "no time");

    // The time goes, as another AMF has told the UE: no change.
    rig.change(id, |s| {
        s.amf_ue.am_data.as_mut().expect("held")["nssai"] = at(only_first(), 4);
    });
    subscribe(&supi, only_first()).await;
    assert_eq!(rig.run(id).await, Got::default());
    rig.server.forget_ue(id);
}

/// Only an answer of the UE is acknowledged: not when it does not answer the last command, or
/// loses its connection before, nor one that comes after that. It is told again, and then it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_ue_did_not_answer_is_not_acknowledged_3959() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    rig!(rig, None);
    for (id, by_timer) in [(3_959_501, true), (3_959_502, false)] {
        let supi = rig.ue(id);
        subscribe(&supi, at(only_first(), 1)).await;
        assert_eq!(rig.run(id).await.nas, [without_second()]);
        let again = if by_timer {
            last_expiry_beside_others(&mut rig.server, id).await;
            assert_eq!(rig.run(id).await, Got::default());
            assert_eq!(rig.acknowledged(id, 0).await, NOTHING, "no answer");
            // The late answer is to no command, so the UE gets it again.
            rig.complete(id, 0).await
        } else {
            rig.change(id, |s| {
                abort_on_ng_release(id, s);
                s.cm_idle = true;
            });
            assert_eq!(rig.run(id).await, Got::default());
            assert!(rig.is_owed(id));
            rig.change(id, |s| s.cm_idle = false);
            let ran = ran_of(id);
            let server = &mut rig.server;
            let command = server.reallocate_guti_via_configuration_update(ASSOC, id, ran);
            command.await.expect("sent");
            rig.got(id)
        };
        assert_eq!(again.nas, [without_second()], "by_timer={by_timer}");
        let told = rig.acknowledged(id, 0).await;
        assert_eq!(told, NOTHING, "by_timer={by_timer}");
        assert_eq!(rig.time(id), time(1), "by_timer={by_timer}");
        rig.complete(id, u8::from(by_timer)).await;
        assert_eq!(rig.acknowledged(id, 1).await, [time(1)]);
        rig.server.forget_ue(id);
    }
}

/// An older UDM answers 404. It is not asked again, and nothing changes for the UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udm_without_the_resource_changes_nothing_3959() {
    rig!(rig, None);
    let id = 3_959_101;
    let supi = rig.ue(id);
    rig.asked.lock().expect("asked").acknowledgement_status = Some(404);
    subscribe(&supi, at(only_first(), 1)).await;
    rig.run(id).await;
    assert_eq!(rig.complete(id, 0).await, Got::default());
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(rig.acknowledged(id, 1).await, [time(1)], "one try");
    assert_eq!(released(&rig.seen, 1).await, [modify(2)]);
    assert_eq!(rig.allowed(id), [S1]);
    assert_eq!(rig.run(id).await, Got::default());
    assert!(!rig.is_owed(id));
    rig.server.forget_ue(id);
}

/// Slices with a time are news at a registration: the REGISTRATION ACCEPT says that they
/// changed until a REGISTRATION COMPLETE has come, and then no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_tells_the_change_of_the_udm_3959() {
    rig!(rig, None);
    let id = 3_959_201;
    rig.ue(id);
    let accept = |nas: &[Vec<u8>]| {
        assert_eq!(nas.len(), 1, "{nas:02x?}");
        super::handler_tests::registration_accept_of_plain(&nas[0])
    };
    let nas = rig.updates(id, 0).await;
    assert_eq!(accept(&nas).network_slicing_indication, None);
    rig.registers(id, 1).await;
    assert_eq!(rig.acknowledged(id, 0).await, NOTHING);

    rig.change(id, |s| {
        s.amf_ue.am_data.as_mut().expect("held")["nssai"] = at(both(), 1);
    });
    for count in [2, 3] {
        // The first one has no COMPLETE.
        let nas = rig.updates(id, count).await;
        let accept = accept(&nas);
        assert_eq!(accept.network_slicing_indication, Some(1), "{count}");
        let configured = accept.configured_nssai.expect("configured");
        assert_eq!(configured.s_nssai_list.len(), 2);
    }
    assert_eq!(rig.acknowledged(id, 0).await, NOTHING);
    rig.registers(id, 4).await;
    assert_eq!(rig.acknowledged(id, 1).await, [time(1)]);
    assert_eq!(rig.time(id), Value::Null);
    let nas = rig.updates(id, 5).await;
    assert_eq!(accept(&nas).network_slicing_indication, None);
    rig.server.forget_ue(id);
}

/// The time makes news of the slices, but not when they are still to be selected, which tells the
/// UE then, and not for a UE that is registered for emergency services.
#[test]
fn when_the_accept_has_the_news_of_the_udm_3959() {
    use crate::gmm_build::registration_type::{EMERGENCY, INITIAL, MOBILITY_UPDATING};
    for (kind, is_due, is_told) in [
        (INITIAL, false, true),
        (MOBILITY_UPDATING, false, true),
        (MOBILITY_UPDATING, true, false),
        (EMERGENCY, false, false),
    ] {
        let mut state = UeNasContext::new(3_959_401, 1, ASSOC, false);
        state.amf_ue.registration_type = kind;
        state.amf_ue.am_data = Some(json!({ "nssai": at(both(), 1) }));
        state.slice_change.due = is_due;
        state.accept_has_the_slice_news();
        let is_in_it = state.amf_ue.slicing_subscription_changed;
        assert_eq!(is_in_it, is_told, "{kind} {is_due}");
        let time = is_told.then(|| time(1));
        assert_eq!(state.slice_news_arrived(), time, "{kind} {is_due}");
    }
}

/// The same for an initial registration, with the am-data that the UDM gives for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_initial_registration_tells_the_change_of_the_udm_3959() {
    use crate::gmm_build::registration_type::INITIAL;
    for (id, nssai, wanted) in [
        (3_959_301, both(), None),
        (3_959_302, at(both(), 1), Some(1)),
    ] {
        let answer = super::slice_selection_tests::messages_to_a_ue(
            false,
            INITIAL,
            id,
            &[S1, S2],
            nssai,
            None,
        );
        let (allowed, sent, _) = answer.await;
        assert_eq!(allowed, Some(vec![S1, S2]));
        let accepts: Vec<_> = sent.iter().filter_map(|pdu| decode_ics(pdu)).collect();
        assert_eq!(accepts.len(), 1);
        let accept = registration_accept_of(accepts[0].nas_pdu.as_ref().expect("the accept"));
        assert_eq!(accept.network_slicing_indication, wanted);
    }
}

/// #4025: an initial registration has the UE's answer with its REGISTRATION COMPLETE, and not
/// with the one of the gNB. Until then T3550 sends the REGISTRATION ACCEPT again, after the
/// answer of the gNB without the Initial Context Setup Request. The COMPLETE acknowledges the
/// slices, and the UE has the radio capability ID that the Accept had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_initial_registration_ends_with_the_answer_of_the_ue_4025() {
    let _sweep = crate::context::REACHABILITY_SWEEP_TEST_LOCK.lock().await;
    rig!(rig, None);
    let id = 4_025_001;
    let ran = ran_of(id);
    rig.ue(id);
    rig.change(id, |s| {
        s.registered = false;
        s.amf_ue.registration_type = crate::gmm_build::registration_type::INITIAL;
        s.amf_ue.am_data.as_mut().expect("held")["nssai"] = at(both(), 1);
        s.amf_ue.racs_supported = true;
        s.amf_ue.ue_radio_capability_id = Some(vec![0x12, 0x34, 0x56]);
        s.amf_ue.ue_radio_capability_id_known_to_ue = false;
    });
    let accept = rig.server.send_registration_accept(ASSOC, id, ran);
    accept.await.expect("sent");
    // The Accepts with an Initial Context Setup Request, and those without.
    let sent = |rig: &mut Rig| {
        keep_sent_to(&mut rig.server, id);
        let pdus = take_sent_ngap(&mut rig.server);
        let setups = pdus.iter().filter_map(|(_, pdu)| decode_ics(pdu));
        let alone = pdus.iter().filter_map(|(_, pdu)| match decode_sent(pdu) {
            Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
            _ => None,
        });
        let setups: Vec<_> = setups.filter_map(|ics| ics.nas_pdu).collect();
        (setups, alone.collect::<Vec<_>>())
    };
    let (setups, alone) = sent(&mut rig);
    assert_eq!((setups.len(), alone.len()), (1, 0));
    let accept = registration_accept_of(&setups[0]);
    assert_eq!(accept.network_slicing_indication, Some(1));

    for has_answer in [false, true] {
        if has_answer {
            let answer = crate::ngap_asn1::tests::ics_response_pdu(id, ran);
            let handled = rig.server.process_ngap_message(ASSOC, &answer).await;
            handled.expect("handled");
            sent(&mut rig);
        }
        rig.change(id, |s| {
            s.retx.as_mut().expect("T3550 runs").deadline = Instant::now();
        });
        rig.server.process_nas_timers().await.expect("the timers");
        let (setups, alone) = sent(&mut rig);
        let wanted = if has_answer { (0, 1) } else { (1, 0) };
        assert_eq!((setups.len(), alone.len()), wanted, "{has_answer}");
        let again = registration_accept_of(setups.iter().chain(&alone).next().expect("one"));
        assert_eq!(again, accept, "{has_answer}");
    }
    assert_eq!(rig.acknowledged(id, 0).await, NOTHING, "not by the gNB");
    let knows = |s: &UeNasContext| s.amf_ue.ue_radio_capability_id_known_to_ue;
    assert_eq!(rig.server.ue_auth_state.with(id, knows), Some(false));

    rig.registers(id, 0).await;
    assert_eq!(rig.acknowledged(id, 1).await, [time(1)]);
    assert_eq!(rig.time(id), Value::Null);
    let ends = |s: &UeNasContext| (s.registered, s.retx.is_none(), knows(s));
    let ended = rig.server.ue_auth_state.with(id, ends);
    assert_eq!(ended, Some((true, true, true)));
    rig.server.forget_ue(id);
}

/// The identifiers of the IEs of a plain message behind its header, a half-octet one as `x0`.
fn iei_of(command: &[u8]) -> Vec<u8> {
    let (mut found, mut rest) = (Vec::new(), &command[3..]);
    while let Some(first) = rest.first() {
        let length = match first {
            0x80.. => 1,
            0x70..=0x7F => 3 + usize::from(u16::from_be_bytes([rest[1], rest[2]])),
            _ => 2 + usize::from(rest[1]),
        };
        found.push(if *first >= 0x80 { first & 0xF0 } else { *first });
        rest = &rest[length..];
    }
    found
}

/// A command with every IE that this AMF puts into one has them in the order of TS 24.501
/// Table 8.2.19.1.1: the UE ignores an IE that is out of sequence (§7.6.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_ies_of_a_command_are_in_sequence_3912() {
    rig!(rig, None);
    let id = 3_912_951;
    let supi = rig.ue(id);
    rig.change(id, |s| {
        s.amf_ue.gmm_capability.nssrg = true;
        s.amf_ue.gmm_capability.nsag = true;
        s.guti_reallocation_owed = true;
        s.service_area_owed = true;
        s.from_amf = peer_handover::FromAmf::Arrived;
    });
    let mut nssai = only_first();
    nssai["additionalSnssaiData"] = json!({ "1": { "subscribedNsSrgList": ["1"] } });
    subscribe(&supi, nssai).await;
    rig.server.process_slice_changes().await;
    rig.server.sbi_offload.settle().await;
    rig.server.process_sbi_outcomes().await;
    rig.change(id, |s| {
        let infos = json!([{ "nsagIds": [7], "snssaiList": [{ "sst": 1 }] }]);
        let infos = infos.as_array().expect("a list");
        let information = crate::slice_information::SliceInformation::of(&s.amf_ue, infos, &[S1]);
        s.amf_ue.slice_information = Some(information);
    });
    let got = rig.run(id).await;
    assert_eq!(got.nas.len(), 1);
    let wanted = [0xD0, 0x77, 0x54, 0x15, 0x27, 0x90, 0x31, 0x11, 0x70, 0x73];
    assert_eq!(iei_of(&got.nas[0]), wanted);
    rig.server.forget_ue(id);
}
