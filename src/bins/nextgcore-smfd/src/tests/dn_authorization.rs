//! What a DN-AAA server authorizes for a session, in its Access-Accept and in a CoA-Request
//! (#3682, TS 23.501 §5.6.6, TS 29.561 §11.2.4).

use super::dn_aaa::request;
use super::framed_routes::lists;
use super::pcf_selection_tests::{changed, Pcf};
use super::secondary_auth::{
    answers, asks, attribute, early, server_authorizing, to_ue, until_sent, Seen, Set, RESPONSE,
};
use super::session_release::{amf, contexts_of, until, Posts};
use super::subscription::{configured, udm_answering};
use super::*;
use crate::dn_aaa::{Answered, Outcome};
use gsm_build::message_type as mt;
use nextgcore_pfcp::types::UpFunctionFeatures;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const NOW: u64 = 1_900_000_000;

/// The value of a Vendor-Specific attribute of 3GPP with one sub-attribute.
fn of_3gpp(kind: u8, value: &[u8]) -> Vec<u8> {
    [&[0, 0, 40, 175, kind, value.len() as u8 + 2], value].concat()
}

/// A 3GPP-Session-AMBR-v2 with both directions.
pub(super) fn ambr(uplink: &str, downlink: &str) -> Vec<u8> {
    let one = |rate: &str| [&[0, rate.len() as u8], rate.as_bytes()].concat();
    of_3gpp(116, &[&[3][..], &one(uplink), &one(downlink)].concat())
}

macro_rules! rig {
    ($upf:ident) => {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        let _seeded = crate::context::SeededState::track();
        let $upf = pfcp_path::stand_in::associated_upf_with_features(UpFunctionFeatures {
            ftup: true,
            frrt: true,
            ..Default::default()
        })
        .await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        std::env::remove_var("PCF_URI");
    };
}

/// A session whose server sends `attributes` in its Access-Accept, and the requests it got.
async fn session(
    supi: &str,
    port: u16,
    posts: &Posts,
    attributes: &[(u8, &[u8])],
) -> (String, Seen) {
    let (address, seen) = server_authorizing(attributes).await;
    let _set = Set::new("always+true", address);
    posts.lock().unwrap().clear();
    let reference = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    until_sent(posts, 1).await;
    answers(&reference, &RESPONSE).await;
    let accept = &until_sent(posts, 2).await[1];
    let kind = mt::PDU_SESSION_ESTABLISHMENT_ACCEPT;
    assert_eq!(accept[3], kind, "{accept:02x?}");
    // Until the AMF's answer is there, it counts as one on its way.
    until("it is up", || !crate::secondary_auth::waits(&reference)).await;
    side_effects_settled().await;
    posts.lock().unwrap().clear();
    (reference, seen)
}

/// The answer to a CoA-Request with the ID of the session and `attributes`: the code, and the
/// Error-Cause.
pub(super) async fn asked(reference: &str, n: u8, attributes: &[(u8, &[u8])]) -> (u8, Option<u32>) {
    let binding = lookup_policy_binding(reference).unwrap();
    let id = binding.dn_aaa.unwrap().id.to_string();
    let all = [&[(44, id.as_bytes())], attributes].concat();
    let packet = request(43, n, Some(NOW), &all);
    let (outcome, answer) = Answered::default().take(&packet, HERE, NOW).await;
    let answer = answer.unwrap();
    assert_eq!(outcome == Outcome::Ack, answer[0] == 44);
    let cause = attribute(&answer, 101).map(|c| u32::from_be_bytes(c.try_into().unwrap()));
    (answer[0], cause)
}

pub(super) fn enforced(reference: &str) -> (u64, u64) {
    let binding = lookup_policy_binding(reference).unwrap();
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let session = ctx.sess_find_by_sm_context_ref(reference).unwrap();
    let ambr = (binding.ambr_ul_bps, binding.ambr_dl_bps);
    let of_session = (session.session_ambr.uplink, session.session_ambr.downlink);
    assert_eq!(ambr, of_session);
    ambr
}

const M: u64 = 1_000_000;

fn rates(uplink: &str, downlink: &str) -> Value {
    json!({ "uplink": uplink, "downlink": downlink })
}

fn report(ambr: Value) -> Value {
    json!({ "repPolicyCtrlReqTriggers": ["SE_AMBR_CH"], "subsSessAmbr": ambr })
}

/// The session gets the address, the routes and the Session-AMBR of the server and not the
/// subscribed ones, now and when the subscription changes. The PCF is told of them, and then
/// of each other one that the server authorizes, until it takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_authorizes_the_session_3682() {
    rig!(upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let (udm, _, says, _calls) = udm_answering().await;
    let pcf = Pcf::new().await;
    std::env::set_var("PCF_URI", format!("http://127.0.0.1:{}", pcf.port));
    let subscription = |ambr: &str, five_qi: u8, address: &str, route: &str| {
        let mut config = lists(&[route], &[]);
        config["sessionAmbr"] = rates(ambr, ambr);
        config["5gQosProfile"] = json!({ "5qi": five_qi, "arp": {
            "priorityLevel": 8, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE",
        }});
        config["staticIpAddress"] = json!([{ "ipv4Addr": address }]);
        configured("internet", config)
    };
    *says.lock().unwrap() = subscription("40 Mbps", 9, "192.0.2.1", "10.9.0.0/16");
    let supi = "imsi-001010000036841";
    let (both, old) = (ambr("10 Mbps", "20 Mbps"), of_3gpp(114, b"1 Mbps"));
    let profile = of_3gpp(112, b"gold");
    let authorized: [(u8, &[u8]); 6] = [
        (26, &old),
        (26, &both),
        (26, &profile),
        (8, &[192, 0, 2, 77]),
        (22, b"192.168.7.0/24 0.0.0.0 1"),
        (1, b"other@example.org"),
    ];
    let (reference, seen) = session(supi, port, &posts, &authorized).await;
    {
        let seen = seen.lock().unwrap();
        let features = of_3gpp(117, &[0, 0, 40, 175, 0, 0, 0, 1, 0, 0, 0, 1]);
        assert_eq!(attribute(&seen[0], 26), Some(features));
        // For the first request alone.
        assert_eq!((seen.len(), attribute(&seen[1], 26)), (2, None));
    }
    let sent = pcf.seen.lock().unwrap()[0].1.clone();
    assert_eq!(sent["subsSessAmbr"], rates("10 Mbps", "20 Mbps"));
    assert_eq!(sent["authProfIndex"], "gold");
    assert_eq!(sent["ipv4Address"], "192.0.2.77");
    assert_eq!(sent["ipv4FrameRouteList"], json!(["192.168.7.0/24"]));
    assert_eq!(
        lookup_policy_binding(&reference).unwrap().ue_ip,
        [192, 0, 2, 77]
    );

    let told = || async {
        side_effects_settled().await;
        let seen = pcf.seen.lock().unwrap();
        seen.iter().map(|s| s.1.clone()).collect::<Vec<_>>()
    };
    // Of the subscription only the 5QI counts now.
    pcf.gives(&[]);
    *says.lock().unwrap() = subscription("50 Mbps", 9, "192.0.2.2", "10.8.0.0/16");
    assert_eq!(changed(&reference, supi).await.status, 204);
    assert!(told().await.is_empty());
    *says.lock().unwrap() = subscription("50 Mbps", 8, "192.0.2.2", "10.8.0.0/16");
    assert_eq!(changed(&reference, supi).await.status, 204);
    let all = told().await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["repPolicyCtrlReqTriggers"], json!(["DEF_QOS_CH"]));
    let binding = lookup_policy_binding(&reference).unwrap();
    assert!(binding.release_command.is_none());

    // The PCF refuses it, takes it, and the UPF does not; then both do.
    let _set = Set::revoking();
    let grants = |ul: &str, dl: &str| {
        let rule = json!({ "sessRuleId": "r", "authSessAmbr": rates(ul, dl) });
        (200, Vec::new(), json!({ "sessRules": { "r": rule } }))
    };
    let granted = grants("3 Mbps", "4 Mbps");
    let refused = (403, Vec::new(), json!({ "status": 403 }));
    pcf.gives(&[refused, granted.clone(), granted.clone()]);
    posts.lock().unwrap().clear();
    upf.reject_modification(1);
    let new = ambr("5 Mbps", "6 Mbps");
    let name: (u8, &[u8]) = (1, b"other@example.org");
    assert_eq!(asked(&reference, 1, &[name, (26, &new)]).await, (44, None));
    until("the new one", || enforced(&reference) == (3 * M, 4 * M)).await;
    let one = report(rates("5 Mbps", "6 Mbps"));
    assert_eq!(told().await, [one.clone(), one.clone(), one]);
    let commands = until_sent(&posts, 1).await;
    assert_eq!(commands[0][3], mt::PDU_SESSION_MODIFICATION_COMMAND);

    // The same once more is no change, and one direction leaves the other.
    pcf.gives(&[]);
    assert_eq!(asked(&reference, 2, &[(26, &new)]).await.0, 44);
    let down = of_3gpp(116, &[&[2, 0, 6][..], b"7 Mbps"].concat());
    assert_eq!(asked(&reference, 3, &[(26, &down)]).await.0, 44);
    let one = report(rates("5 Mbps", "7 Mbps"));
    until("the report", || !pcf.seen.lock().unwrap().is_empty()).await;
    assert_eq!(told().await, [one]);

    // What the PCF was told of the subscription is still known, and no news.
    pcf.gives(&[]);
    assert_eq!(changed(&reference, supi).await.status, 204);
    assert!(told().await.is_empty());

    // A direction that the server says nothing of is as it was told, not as the PCF granted it.
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        let binding = bindings.get_mut(&reference).unwrap();
        binding.dn_aaa.as_mut().unwrap().authorization = Default::default();
    }
    let up = of_3gpp(116, &[&[1, 0, 6][..], b"8 Mbps"].concat());
    assert_eq!(asked(&reference, 4, &[(26, &up)]).await.0, 44);
    until("the report", || !pcf.seen.lock().unwrap().is_empty()).await;
    assert_eq!(told().await, [report(rates("8 Mbps", "7 Mbps"))]);

    std::env::remove_var("PCF_URI");
    let _ = handle_sm_context_release(&reference, Some(&SbiRequest::post("/release"))).await;
    side_effects_settled().await;
    udm::set_for_test(false);
    super::subscription::udm_at(None);
    udm.stop().await.ok();
    drop(srv);
}

/// Without a PCF the SMF applies it itself, also after a restart that came in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_without_a_pcf_3682() {
    rig!(_upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000036842";
    let first = of_3gpp(114, b"5 Mbps");
    let (reference, _) = session(supi, port, &posts, &[(26, &first)]).await;
    assert_eq!(enforced(&reference), (5 * M, 5 * M));
    let _set = Set::revoking();
    let change = |change: &dyn Fn(&mut context::PolicyBinding)| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        change(bindings.get_mut(&reference).unwrap());
    };
    change(&|b| (b.five_qi, b.arp_priority_level) = (7, 3));
    let second = ambr("6 Mbps", "7 Mbps");
    let path = std::env::temp_dir().join(format!("smf-3682-c-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let handle = smf_self();
    let set = handle.write().unwrap().set_state_file(path.clone());
    set.unwrap();
    // One change after the other, the subscription's too.
    let before = SmContextLock::acquire(followed_locks(), &reference).await;
    assert_eq!(asked(&reference, 1, &[(26, &second)]).await, (44, None));
    let on_disk: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    handle.write().unwrap().clear_state_file_for_test();
    let _ = std::fs::remove_file(&path);
    let on_disk = &on_disk["policyBindings"][&reference]["dn_aaa"]["authorization"];
    assert_eq!(on_disk["ambr"]["uplink"], 6 * M);
    let binding = lookup_policy_binding(&reference).unwrap();
    let mut other = Box::pin(follow_sm_data(&reference, binding));
    let wait = std::time::Duration::from_millis(100);
    assert!(tokio::time::timeout(wait, &mut other).await.is_err());
    assert_eq!(enforced(&reference), (5 * M, 5 * M));
    drop((other, before));
    until("the new one", || enforced(&reference) == (6 * M, 7 * M)).await;
    let binding = lookup_policy_binding(&reference).unwrap();
    assert_eq!((binding.five_qi, binding.arp_priority_level), (7, 3));
    assert_eq!(
        until_sent(&posts, 1).await[0][3],
        mt::PDU_SESSION_MODIFICATION_COMMAND
    );

    // The restart: the authorization is on disk, and what was enforced is the old one.
    change(&|b| b.ambr_ul_bps = 5 * M);
    resume_interrupted();
    until("it goes on", || {
        lookup_policy_binding(&reference).unwrap().ambr_ul_bps == 6 * M
    })
    .await;
    let _ = handle_sm_context_release(&reference, Some(&SbiRequest::post("/release"))).await;
    side_effects_settled().await;
    drop(srv);
}

/// What a CoA-Request can have, and what it has to have. A refused one changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_change_that_is_possible_is_taken_3682() {
    rig!(_upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000036843";
    let first = of_3gpp(114, b"5 Mbps");
    let (reference, _) = session(supi, port, &posts, &[(26, &first)]).await;
    let _set = Set::revoking();
    let good = ambr("6 Mbps", "7 Mbps");
    let (profile, wrong) = (of_3gpp(112, b"gold"), of_3gpp(114, b"0 Mbps"));
    let ambr: (u8, &[u8]) = (26, &good);
    for (n, (cause, attributes)) in (0..).zip([
        (402, vec![]),
        (405, vec![ambr, (6, &[0, 0, 0, 17][..])]),
        (401, vec![ambr, (22, b"10.0.0.0/8")]),
        (401, vec![ambr, (26, &profile)]),
        (401, vec![ambr, (26, &[0, 0, 0, 9, 1, 3, 1])]),
        (407, vec![(26, &wrong)]),
        (407, vec![ambr, ambr]),
        (403, vec![ambr, (32, b"another")]),
        (503, vec![ambr, (1, b"someone")]),
    ]) {
        let answer = asked(&reference, n, &attributes).await;
        assert_eq!(answer, (45, Some(cause)), "{n}");
    }
    let authorized = || {
        let by = lookup_policy_binding(&reference).unwrap().dn_aaa.unwrap();
        let data = by.authorization.over(None).unwrap();
        (data.sess_ambr_ul_bps, data.sess_ambr_dl_bps)
    };
    assert_eq!(authorized(), (Some(5 * M), Some(5 * M)));
    // The same for a session that is not there: the answer says nothing of it.
    let nobody: (u8, &[u8]) = (44, b"7F00000100000000");
    let packet = request(43, 19, Some(NOW), &[nobody, (26, &wrong)]);
    let (_, answer) = Answered::default().take(&packet, HERE, NOW).await;
    let cause = attribute(&answer.unwrap(), 101);
    assert_eq!(cause, Some(vec![0, 0, 1, 151]));
    // Nor one for a session that ends.
    let binding = lookup_policy_binding(&reference).unwrap();
    crate::dn_aaa::end(&reference, &binding);
    let late = asked(&reference, 20, &[ambr]).await;
    assert_eq!(late, (45, Some(503)));
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.get_mut(&reference).unwrap().ambr_ul_bps = 4 * M;
    }
    assert!(follow_authorization(&reference).await);
    let binding = lookup_policy_binding(&reference).unwrap();
    assert_eq!(binding.ambr_ul_bps, 4 * M, "nothing more is done for it");
    assert_eq!(authorized(), (Some(5 * M), Some(5 * M)));
    until("the release", || !to_ue(&posts).is_empty()).await;
    abandon_gsm_procedure_for_test(&reference).await;
    until("the end", || contexts_of(supi).is_empty()).await;
    side_effects_settled().await;
    drop(srv);
}

/// Before the UE has its accept there is nothing to change yet, and with a value that cannot be
/// used there is no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_on_its_way_is_not_changed_3682() {
    rig!(_upf);
    let (srv, port, posts) = amf((200, "N1_N2_TRANSFER_INITIATED")).await;
    let supi = "imsi-001010000036844";
    let (address, seen) = server_authorizing(&[]).await;
    let set = Set::new("always+true", address);
    let done = Arc::new(std::sync::Mutex::new(None));
    let sink = done.clone();
    let hook = context::set_interleave("dn_aaa_closed", move || {
        let id = attribute(&seen.lock().unwrap()[0], 44).unwrap();
        let trusted = crate::secondary_auth::trusted(HERE);
        let new = ambr("6 Mbps", "7 Mbps");
        let packet = request(43, 1, Some(NOW), &[(44, &id), (26, &new)]);
        let request = nextgcore_radius::Request::decode(&packet, &trusted[0].secret);
        *sink.lock().unwrap() = Some(crate::dn_aaa::decide(&request.unwrap(), &trusted));
    });
    let reference = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    until_sent(&posts, 1).await;
    answers(&reference, &RESPONSE).await;
    until_sent(&posts, 2).await;
    let refused = Err(nextgcore_radius::ErrorCause::SessionContextNotFound);
    assert_eq!(*done.lock().unwrap(), Some(refused));
    drop((hook, set));
    let _ = handle_sm_context_release(&reference, Some(&SbiRequest::post("/release"))).await;
    side_effects_settled().await;

    let wrong = of_3gpp(114, b"0 Mbps");
    let (address, _) = server_authorizing(&[(26, &wrong)]).await;
    let _set = Set::new("always+true", address);
    posts.lock().unwrap().clear();
    let reference = early(&handle_sm_context_create(&asks(supi, 1, port, true)).await);
    until_sent(&posts, 1).await;
    answers(&reference, &RESPONSE).await;
    let reject = &until_sent(&posts, 2).await[1];
    assert_eq!(reject[3..5], [mt::PDU_SESSION_ESTABLISHMENT_REJECT, 29]);
    side_effects_settled().await;
    assert!(contexts_of(supi).is_empty());
    drop(srv);
}
