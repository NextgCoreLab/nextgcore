//! What becomes of a UE's record when its NG connection ends (TS 24.501 §5.4.1.3.7 a),
//! §5.4.2.7 a), §5.4.3.6 a), §5.5.1.2.8 a)), and how many records of UEs that have not
//! authenticated are held.
//!
//! Each test gives the server a UE store of its own, so it can count what is left.

use super::handler_tests::Sent;
use super::unconfirmed_identity_tests::{as_itself, dead_port, naming, Rig};
use super::*;

/// The association of the UEs here; its loss ends no other test's.
pub(super) const ASSOC: u64 = 28_001;

/// Every way an NG connection ends.
pub(super) const ENDS: [&str; 4] = ["complete", "no complete", "ng reset", "association loss"];

/// A rig whose server has an empty UE store.
pub(super) async fn rig() -> Rig {
    let mut rig = Rig::new().await;
    rig.server.ue_auth_state = Arc::new(crate::ue_store::UeStore::new());
    rig
}

pub(super) async fn uplink(server: &mut NgapServer, id: u64, ran: u32, nas: &[u8]) {
    server
        .handle_uplink_nas_transport(
            ASSOC,
            &super::handler_tests::uplink_nas_transport(id, ran, nas),
        )
        .await
        .expect("handled");
}

/// End the NG connection of UE (`id`, `ran`) on [`ASSOC`].
pub(super) async fn end(server: &mut NgapServer, how: &str, id: u64, ran: u32) {
    match how {
        "complete" => server
            .handle_ue_context_release_complete(ASSOC, &release_complete_pdu(id, Some(ran)))
            .await
            .expect("handled"),
        "no complete" => {
            let request = crate::gnb_pdus::ue_context_release_request(
                &crate::ngap_types::UeContextReleaseRequest {
                    amf_ue_ngap_id: id,
                    ran_ue_ngap_id: ran,
                    cause: crate::ngap_types::Cause::RadioNetwork(
                        crate::ngap_types::CauseRadioNetwork::RadioConnectionWithUeLost,
                    ),
                },
            );
            server
                .handle_ue_context_release(ASSOC, &request)
                .await
                .expect("handled");
            assert!(server.ue_auth_state.contains(id), "until the guard expires");
            for r in server.outstanding_releases.values_mut() {
                r.deadline = Instant::now();
            }
            server.process_release_guards().await;
        }
        "ng reset" => {
            let (_, owed) = server.release_ng_connections(vec![id]).await;
            assert!(owed.is_empty(), "no session");
        }
        _ => server.reset_ue_associations_of(ASSOC, "loss").await,
    }
}

pub(super) fn retransmitting(timer: NasProcTimer) -> Option<NasRetx> {
    Some(NasRetx {
        timer,
        deadline: Instant::now() + Duration::from_secs(60),
        retries: 0,
        ngap_pdu: vec![0x00],
        nas: RetxNas::Plain,
    })
}

/// During the identification, the authentication and the security mode procedure, the end
/// of the connection leaves nothing behind, whichever way it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unregistered_ue_leaves_no_record() {
    let mut rig = rig().await;
    let mut n = 0;
    for how in ENDS {
        for stage in [
            NasProcTimer::T3570,
            NasProcTimer::T3560,
            NasProcTimer::T3550,
        ] {
            n += 1;
            let first = if stage == NasProcTimer::T3570 {
                naming(0x0BAD_0002)
            } else {
                as_itself(n as u8)
            };
            let (id, ran) = rig.connect(ASSOC, 100 + n, first).await;
            // The last stage is after a successful authentication, SECURITY MODE COMMAND
            // sent: the record has a SUPI.
            if stage == NasProcTimer::T3550 {
                let answer = super::plain_5gmm_gate_tests::authentication_response();
                uplink(&mut rig.server, id, ran, &answer).await;
                let s = rig.server.ue_auth_state.get(id).expect("UE");
                assert!(s.amf_ue.supi.is_some() && !s.registered, "authenticated");
            }
            let s = rig.server.ue_auth_state.get(id).expect("UE");
            let running = s.retx.as_ref().map(|r| r.timer);
            let expected = match stage {
                NasProcTimer::T3570 => NasProcTimer::T3570,
                _ => NasProcTimer::T3560,
            };
            assert_eq!(running, Some(expected), "{how}: precondition");
            assert_eq!(rig.server.ue_auth_state.len(), 1);

            end(&mut rig.server, how, id, ran).await;
            assert_eq!(
                rig.server.ue_auth_state.len(),
                0,
                "{how}, stage {stage:?}: the record goes with the connection"
            );
        }
    }
}

/// TS 24.501 §5.5.1.2.8 a): the connection ends while the REGISTRATION ACCEPT is
/// unanswered. The AMF enters 5GMM-REGISTERED and both 5G-GUTIs stay valid. The mobile
/// reachable timer limits how long the record is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_accept_leaves_a_registered_ue() {
    let mut rig = rig().await;
    for (n, how) in (0u32..).zip(ENDS) {
        for old_tmsi in [0, 0x2800_1000 + n] {
            let (id, ran) = (28_000_000 + u64::from(n), 2_800_000 + n);
            let new_tmsi = 0x2800_2000 + n;
            let mut s = UeNasContext::new(id, ran, ASSOC, false);
            s.amf_ue.supi = Some(format!("imsi-99970{n:010}"));
            s.amf_ue.next_guti = super::guti_from(&super::local_guami(), new_tmsi);
            if old_tmsi != 0 {
                s.amf_ue.current_guti = super::guti_from(&super::local_guami(), old_tmsi);
                s.amf_ue.current_m_tmsi = Some(old_tmsi);
            }
            s.retx = retransmitting(NasProcTimer::T3550);
            rig.server.ue_auth_state.insert(id, s);

            end(&mut rig.server, how, id, ran).await;
            let s = rig.server.ue_auth_state.get(id).expect(how);
            assert!(s.registered && s.is_cm_idle(), "{how}");
            assert!(s.retx.is_none(), "{how}: the ACCEPT is not sent again");
            assert!(s.reachability.is_some(), "{how}: kept for a limited time");
            let current = if old_tmsi == 0 { new_tmsi } else { old_tmsi };
            assert_eq!(
                (
                    s.amf_ue.current_guti.tmsi,
                    s.amf_ue.current_m_tmsi,
                    s.amf_ue.next_guti.tmsi
                ),
                (current, Some(current), new_tmsi),
                "{how}: the 5G-GUTIs the UE may use"
            );
            rig.server.forget_ue(id);
        }
    }
}

/// An authentication that the end of the connection interrupts did not succeed, so the UE
/// is registered with the context it had, and that is what stays (TS 24.501 §4.4.4.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_ue_keeps_the_context_of_before_an_unfinished_authentication() {
    let mut rig = rig().await;
    for (n, how) in (0u32..).zip(ENDS) {
        let (id, ran) = (28_100_000 + u64::from(n), 2_810_000 + n);
        let mut kept = UeNasContext::new(id, ran, ASSOC, false);
        kept.registered = true;
        kept.amf_ue.supi = Some(format!("imsi-99970{n:010}"));
        kept.amf_ue.kamf = [0x51; 32];
        let mut running = kept.clone();
        running.amf_ue.rand = [0x52; 16];
        running.retx = retransmitting(NasProcTimer::T3560);
        running.reauth_rollback = Some(Box::new(ReauthRollback {
            context: kept,
            emergency: None,
            requested_capability_id: None,
            authenticated: false,
        }));
        rig.server.ue_auth_state.insert(id, running);

        end(&mut rig.server, how, id, ran).await;
        let s = rig.server.ue_auth_state.get(id).expect(how);
        assert!(s.registered && s.is_cm_idle(), "{how}");
        assert_eq!(s.amf_ue.kamf, [0x51; 32], "{how}");
        assert_eq!(s.amf_ue.rand, [0; 16], "{how}");
        rig.server.forget_ue(id);
    }
}

/// A context fetched from the old AMF that nobody confirmed is handed back when its
/// connection ends, so the UE is not lost to both AMFs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_transfer_is_handed_back() {
    let mut rig = rig().await;
    let supi = "imsi-999700000000099";
    let (sink, change_port, _change) = notify_sink().await;
    let (peer, peer_port, mut status) = super::old_amf_1731(supi, change_port).await;
    for (n, how) in (0u32..).zip(ENDS) {
        let id = 28_200_000 + u64::from(n);
        super::transferred_ue_1731(&mut rig.server, id, 0x2820_0000 + n, peer_port).await;
        rig.server
            .ue_auth_state
            .with_mut(id, |s| s.association_id = ASSOC);
        end(&mut rig.server, how, id, 55).await;
        assert!(!rig.server.ue_auth_state.contains(id), "{how}");
        let (_, told) = super::next_status_1731(&mut status, how).await;
        assert_eq!(told, "NOT_TRANSFERRED", "{how}");
    }
    peer.stop().await.expect("peer stop");
    sink.stop().await.expect("sink stop");
}

pub(super) const SUPI: &str = "imsi-999700000000095";

/// A UDM, PCF and SMF in one for `rig`, as `registering_udm_and_pcf_refusing`, and what it
/// is asked.
pub(super) async fn peers(
    rig: &mut Rig,
    refuse: &'static str,
) -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let (nf, port, seen) =
        super::integrity_failure_tests::registering_udm_and_pcf_refusing(refuse).await;
    // The rig holds the locks over these and removes them.
    std::env::set_var("PCF_SBI_PORT", port.to_string());
    rig.server.udm_override = Some(("127.0.0.1".to_string(), port));
    (nf, port, seen)
}

/// What the peers were asked to end, sorted, once `n` such requests arrived.
pub(super) async fn ended(seen: &Arc<std::sync::Mutex<Vec<String>>>, n: usize) -> Vec<String> {
    let get = || {
        let mut v: Vec<String> = seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|r| {
                r.starts_with("DELETE ") || r.starts_with("PATCH ") || r.ends_with("/release")
            })
            .cloned()
            .collect();
        v.sort();
        v
    };
    for _ in 0..250 {
        if get().len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A window for one too many.
    tokio::time::sleep(Duration::from_millis(150)).await;
    get()
}

pub(super) const UNSUBSCRIBE: &str =
    "DELETE /nudm-sdm/v2/imsi-999700000000095/sdm-subscriptions/sub-new";
pub(super) const PURGE: &str =
    "PATCH /nudm-uecm/v1/imsi-999700000000095/registrations/amf-3gpp-access";
pub(super) const END_AM_POLICY: &str = "DELETE /npcf-am-policy-control/v1/policies/am-new";
pub(super) const END_UE_POLICY: &str = "DELETE /npcf-ue-policy-control/v1/policies/ue-new";

/// A UE whose registration went as far as the REGISTRATION ACCEPT, which could not be sent.
pub(super) fn registered_at_peers(id: u64, ran: u32) -> UeNasContext {
    let mut s = UeNasContext::new(id, ran, ASSOC, false);
    s.amf_ue.supi = Some(SUPI.to_string());
    s.amf_ue.access_type = ACCESS_TYPE_3GPP;
    s.amf_ue.uecm_dereg_token = Some("token".to_string());
    s.sdm_subscription_id = Some("sub-new".to_string());
    s.policy_association_id = Some("am-new".to_string());
    s.ue_policy_association_id = Some("ue-new".to_string());
    s
}

fn admit(rig: &Rig) {
    crate::nsac::record(crate::nsac::Admission {
        supi: SUPI.to_string(),
        access_type: "3GPP_ACCESS".to_string(),
        snssai: crate::nsac::tests::snssai(1),
        nf_id: "amf-connection-end".to_string(),
        nsacf_host: "127.0.0.1".to_string(),
        nsacf_port: rig.nsacf_port,
        home: None,
        home_only: false,
    });
}

/// A registration that fails at one peer ends what it had set up at the peers before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_refused_midway_is_undone_at_the_peers() {
    let mut rig = rig().await;
    for (n, (refuse, expected)) in (0u32..).zip([("am", vec![UNSUBSCRIBE, PURGE])]) {
        let (nf, _, seen) = peers(&mut rig, refuse).await;
        let (id, ran) = (28_400_000 + u64::from(n), 2_840_000 + n);
        let mut s = UeNasContext::new(id, ran, ASSOC, false);
        s.amf_ue.supi = Some(SUPI.to_string());
        rig.server.ue_auth_state.insert(id, s);
        rig.server
            .complete_registration(ASSOC, id, ran)
            .await
            .expect("rejected");
        rig.server.settle_steps().await;
        assert_eq!(rig.server.ue_auth_state.len(), 0, "{refuse}");
        assert_eq!(ended(&seen, expected.len()).await, expected, "{refuse}");
        nf.stop().await.expect("stop");
    }
}

/// Whichever way the connection of a UE that did not register ends, nothing of it stays at
/// the UDM, the PCF, the NSACF or the SMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unregistered_ue_leaves_nothing_at_the_peers() {
    let mut rig = rig().await;
    for (n, how) in (0u32..).zip(ENDS) {
        let (nf, port, seen) = peers(&mut rig, "").await;
        let (id, ran) = (28_500_000 + u64::from(n), 2_850_000 + n);
        rig.server
            .ue_auth_state
            .insert(id, registered_at_peers(id, ran));
        super::handler_tests::hold_session(&mut rig.server, id, 5, "sm-95", port);
        admit(&rig);
        end(&mut rig.server, how, id, ran).await;
        assert_eq!(rig.server.ue_auth_state.len(), 0, "{how}");
        assert_eq!(
            ended(&seen, 5).await,
            [
                END_AM_POLICY,
                END_UE_POLICY,
                UNSUBSCRIBE,
                PURGE,
                "POST /nsmf-pdusession/v1/sm-contexts/sm-95/release",
            ],
            "{how}"
        );
        assert_eq!(
            crate::nsac::tests::decreases(&rig.counted, n as usize + 1).await,
            vec![1; n as usize + 1],
            "{how}"
        );
        nf.stop().await.expect("stop");
    }
}

/// An association is lost with 50 UEs of which each had a registration under way, and the
/// UDM answers a purge after 2 s. Nothing waits for that but a new registration of the same
/// subscriber, which reaches the UDM after its purge. A registration whose connection ended
/// while it waited, or on which another procedure runs, is not continued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_purge_holds_up_its_own_subscriber_only() {
    const OTHER_GNB: u64 = 28_002;
    let mut rig = rig().await;
    let (nf, _, seen) = peers(&mut rig, "late purge").await;
    let supi = |n: u64| format!("imsi-9997000001{n:05}");
    let uecm = |n: u64| format!("/nudm-uecm/v1/{}/registrations/amf-3gpp-access", supi(n));
    let position = |line: &str| {
        let seen = seen.lock().expect("seen");
        seen.iter().position(|r| r.starts_with(line))
    };
    for n in 0..50 {
        let mut s = UeNasContext::new(28_700_000 + n, n as u32, ASSOC, false);
        s.amf_ue.supi = Some(supi(n));
        s.amf_ue.uecm_dereg_token = Some(format!("token-{n}"));
        rig.server.ue_auth_state.insert(28_700_000 + n, s);
    }
    let lost = Instant::now();
    end(&mut rig.server, "association loss", 0, 0).await;
    assert_eq!(rig.server.ue_auth_state.len(), 0);
    // 0 to 2 come back at once on another gNB, 50 is new.
    for n in [0, 1, 2, 50] {
        let (id, ran) = (28_701_000 + n, 1_000 + n as u32);
        let mut s = UeNasContext::new(id, ran, OTHER_GNB, false);
        s.amf_ue.supi = Some(supi(n));
        rig.server.ue_auth_state.insert(id, s);
        let _ = rig.server.complete_registration(OTHER_GNB, id, ran).await;
        rig.server.settle_steps().await;
    }
    assert!(
        lost.elapsed() < Duration::from_millis(1_500),
        "{:?}, less than one purge takes",
        lost.elapsed()
    );
    assert!(position(&format!("PUT {}", uecm(50))).is_some(), "served");
    for n in 0..3 {
        assert_eq!(position(&format!("PUT {}", uecm(n))), None, "{n} waits");
        let waits = rig.server.ue_auth_state.get(28_701_000 + n);
        assert!(waits.expect("kept").waits_for_udm_purge, "{n}");
    }
    rig.server
        .ue_auth_state
        .with_mut(28_701_001, |s| s.cm_idle = true);
    rig.server
        .ue_auth_state
        .with_mut(28_701_002, |s| s.retx = retransmitting(NasProcTimer::T3560));

    // 50 purges, 16 at a time.
    for _ in 0..1_000 {
        rig.server.process_sbi_outcomes().await;
        if rig.server.udm_purges.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(rig.server.udm_purges.is_empty());
    for n in 0..50 {
        assert!(position(&format!("purged {}", uecm(n))).is_some(), "{n}");
    }
    let registered = position(&format!("PUT {}", uecm(0))).expect("0 registers");
    assert!(position(&format!("purged {}", uecm(0))) < Some(registered));
    for n in 1..3 {
        assert_eq!(position(&format!("PUT {}", uecm(n))), None, "{n}");
    }
    nf.stop().await.expect("stop");
}

/// 200 purges of 2 s are queued, 16 at a time. The subscriber of the last one returns: its
/// purge passes the queue, so it registers well within its T3510 of 15 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_returning_subscriber_does_not_wait_for_the_whole_queue() {
    let mut rig = rig().await;
    let (nf, _, seen) = peers(&mut rig, "late purge").await;
    let supi = |n: u64| format!("imsi-9997000002{n:05}");
    for n in 0..200 {
        let mut s = UeNasContext::new(28_710_000 + n, n as u32, ASSOC, false);
        s.amf_ue.supi = Some(supi(n));
        s.amf_ue.uecm_dereg_token = Some(format!("token-{n}"));
        rig.server.ue_auth_state.insert(28_710_000 + n, s);
        rig.server.forget_unregistered_ue(28_710_000 + n);
    }
    let returned = Instant::now();
    let id = 28_711_000;
    let mut s = UeNasContext::new(id, 1, ASSOC, false);
    s.amf_ue.supi = Some(supi(199));
    rig.server.ue_auth_state.insert(id, s);
    rig.server
        .complete_registration(ASSOC, id, 1)
        .await
        .expect("held");
    rig.server.settle_steps().await;
    let uecm = format!("/nudm-uecm/v1/{}/registrations/amf-3gpp-access", supi(199));
    let position = |line: String| {
        let seen = seen.lock().expect("seen");
        seen.iter().position(|r| *r == line)
    };
    while position(format!("PUT {uecm}")).is_none() {
        assert!(
            returned.elapsed() < Duration::from_secs(5),
            "not registered"
        );
        rig.server.process_sbi_outcomes().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(position(format!("purged {uecm}")) < position(format!("PUT {uecm}")));
    assert!(position(format!("purged {uecm}")).is_some(), "purged first");
    assert!(rig.server.udm_purges.len() > 100, "the others still queue");
    nf.stop().await.expect("stop");
}

/// A UDM that keeps the body of each PATCH and answers it with `status` and `cause`.
async fn udm_answering_purges(
    status: u16,
    cause: &'static str,
) -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
) {
    use nextgcore_sbi::message::{SbiRequest, SbiResponse};
    let seen: Arc<std::sync::Mutex<Vec<serde_json::Value>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SbiRequest| {
            let sink = Arc::clone(&sink);
            async move {
                if req.header.method == "PATCH" {
                    let body = req.http.content.as_deref().unwrap_or_default();
                    sink.lock()
                        .expect("sink")
                        .push(serde_json::from_str(body).expect("json"));
                }
                if status == 204 {
                    return SbiResponse::no_content();
                }
                SbiResponse::with_status(status)
                    .with_json_body(&serde_json::json!({ "status": status, "cause": cause }))
                    .expect("json")
            }
        })
        .await
        .expect("stand-in starts");
    (server, addr.port(), seen)
}

/// Each purge names the GUAMI the UE was registered with, also when the AMF would register
/// with another one now (TS 29.503 §6.2.6.2.7, `guami` mandatory).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_purge_names_the_registered_guami() {
    let mut rig = rig().await;
    let (nf, port, seen) = udm_answering_purges(204, "").await;
    rig.server.udm_override = Some(("127.0.0.1".to_string(), port));
    let purge = serde_json::json!({
        "guami": { "plmnId": { "mcc": "999", "mnc": "71" }, "amfId": "fe0fc1" },
        "purgeFlag": true,
    });
    for (n, how) in (0u32..).zip(["deregistration", "connection end"]) {
        let (id, ran) = (28_520_000 + u64::from(n), 2_852_000 + n);
        let mut s = UeNasContext::new(id, ran, ASSOC, false);
        s.amf_ue.supi = Some(SUPI.to_string());
        register_with_udm_uecm(
            &mut s.amf_ue,
            &crate::test_support::loopback(port),
            SUPI,
            "999",
            "71",
            "fe0fc1",
        )
        .await
        .expect("registered");
        let (plmn, amf_id) = own_guami(&s.amf_ue);
        assert_ne!(Some(uecm_guami(&plmn, &amf_id)), s.amf_ue.uecm_guami);
        rig.server.ue_auth_state.insert(id, s);
        if how == "deregistration" {
            // UE-originating, switch off, 3GPP access.
            rig.server
                .handle_deregistration_request_nas(ASSOC, id, ran, &[0x7E, 0x00, 0x45, 0x09])
                .await
                .expect("handled");
        } else {
            rig.server.forget_unregistered_ue(id);
        }
        for _ in 0..250 {
            if !seen.lock().expect("seen").is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let bodies = std::mem::take(&mut *seen.lock().expect("seen"));
        assert_eq!(bodies, vec![purge.clone()], "{how}");
    }
    nf.stop().await.expect("stop");
}

/// INVALID_GUAMI says another AMF serves the subscriber: the purge has nothing to do. Any
/// other refusal is a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_purge_after_another_amf_registered_succeeds() {
    let _rig = rig().await;
    let guami = crate::context::UecmGuami {
        mcc: "999".to_string(),
        mnc: "70".to_string(),
        amf_id: "020040".to_string(),
    };
    for (status, cause, ok) in [
        (403, "INVALID_GUAMI", true),
        (403, "MODIFICATION_NOT_ALLOWED", false),
        (404, "INVALID_GUAMI", false),
    ] {
        let (nf, port, seen) = udm_answering_purges(status, cause).await;
        let answer = crate::sbi_path::call_udm_uecm_deregistration(
            &crate::test_support::loopback(port),
            SUPI,
            &guami,
        )
        .await;
        assert_eq!(answer.is_ok(), ok, "{status} {cause}: {answer:?}");
        assert_eq!(seen.lock().expect("seen").len(), 1);
        nf.stop().await.expect("stop");
    }
}

/// The SDM unsubscriptions of UEs that did not register are limited together with the purges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsubscription_takes_a_purge_permit() {
    let mut rig = rig().await;
    let (nf, _, seen) = peers(&mut rig, "").await;
    let permits = Arc::new(tokio::sync::Semaphore::new(0));
    rig.server.udm_purge_permits = Arc::clone(&permits);
    let (id, ran) = (28_530_000, 2_853_000);
    rig.server
        .ue_auth_state
        .insert(id, registered_at_peers(id, ran));
    rig.server.forget_unregistered_ue(id);
    assert_eq!(ended(&seen, 2).await, [END_AM_POLICY, END_UE_POLICY]);
    permits.add_permits(1);
    assert_eq!(
        ended(&seen, 4).await,
        [END_AM_POLICY, END_UE_POLICY, UNSUBSCRIBE, PURGE]
    );
    nf.stop().await.expect("stop");
}

/// The UDM registration and the admissions are the subscriber's: they stay while another
/// record serves it. A record this AMF registered nowhere ends nothing: what it names
/// belongs to the AMF the UE comes from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_what_the_record_set_up_is_undone() {
    let mut rig = rig().await;
    let (_nf, _, seen) = peers(&mut rig, "").await;
    admit(&rig);
    let (serving, id, ran) = (28_600_001, 28_600_002, 2_860_002);
    let mut other = registered_at_peers(serving, 2_860_001);
    other.registered = true;
    rig.server.ue_auth_state.insert(serving, other);

    let mut handed_over = registered_at_peers(id, ran);
    handed_over.amf_ue.uecm_dereg_token = None;
    rig.server.ue_auth_state.insert(id, handed_over);
    end(&mut rig.server, "complete", id, ran).await;
    assert_eq!(ended(&seen, 0).await, Vec::<String>::new());

    rig.server
        .ue_auth_state
        .insert(id, registered_at_peers(id, ran));
    end(&mut rig.server, "complete", id, ran).await;
    assert_eq!(rig.server.ue_auth_state.snapshot_ids(), vec![serving]);
    assert_eq!(
        ended(&seen, 3).await,
        [END_AM_POLICY, END_UE_POLICY, UNSUBSCRIBE]
    );
    assert_eq!(*rig.counted.lock().expect("nsacf"), vec![], "NSACF");
    crate::nsac::clear_for_test();
}

/// Requests the AMF refuses, with the 5GMM cause of the REGISTRATION REJECT.
pub(super) fn refused() -> Vec<(&'static str, Vec<u8>, GmmCause)> {
    let head = |kind: u8| {
        vec![
            0x7E,
            security_header::PLAIN_NAS_MESSAGE,
            message_type::REGISTRATION_REQUEST,
            kind,
        ]
    };
    let mut cut_short = head(0x79);
    cut_short.push(0x00);
    let mut non_cleartext = as_itself(1);
    // Requested NSSAI: one S-NSSAI, SST 1.
    non_cleartext.extend_from_slice(&[0x2F, 0x02, 0x01, 0x01]);
    let mut unknown_periodic = naming(0x0BAD_0003);
    unknown_periodic[3] = 0x70 | crate::gmm_build::registration_type::PERIODIC_UPDATING;
    let mut identity_type = head(0x79);
    // A 5G-S-TMSI, which this message does not carry (§9.11.3.4).
    identity_type.extend_from_slice(&[0x00, 0x07, 0xF4, 0, 0, 0, 0, 0, 1]);
    vec![
        (
            "malformed",
            cut_short,
            GmmCause::InvalidMandatoryInformation,
        ),
        (
            "a non-cleartext IE",
            non_cleartext,
            GmmCause::SemanticallyIncorrectMessage,
        ),
        (
            "a periodic update of an unknown UE",
            unknown_periodic,
            GmmCause::UeIdentityCannotBeDerivedByTheNetwork,
        ),
        (
            "an identity type that is not expected",
            identity_type,
            GmmCause::InvalidMandatoryInformation,
        ),
    ]
}

/// The REGISTRATION REJECT with `cause` and then, when `released`, the UE CONTEXT RELEASE
/// COMMAND.
fn assert_rejected(sent: &[Sent], cause: GmmCause, released: bool, what: &str) {
    let Some(Sent::DownlinkNas { nas_pdu, .. }) = sent.first() else {
        panic!("{what}: a REGISTRATION REJECT first: {sent:?}");
    };
    assert_eq!(
        (nas_pdu[2], nas_pdu[3]),
        (message_type::REGISTRATION_REJECT, cause as u8),
        "{what}"
    );
    let rest: Vec<bool> = sent[1..]
        .iter()
        .map(|s| *s == Sent::Other(Some(41)))
        .collect();
    assert_eq!(rest, vec![true; usize::from(released)], "{what}: {sent:?}");
}

/// A refused registration ends the procedure: the connection is released and the record
/// goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_registration_releases_the_connection() {
    let _posture = crate::congestion::congestion_test_guard().await;
    let mut rig = rig().await;
    for (n, (what, nas, cause)) in (200u32..).zip(refused()) {
        rig.connect(ASSOC, n, nas).await;
        assert_rejected(&rig.sent(), cause, true, what);
        assert_eq!(rig.server.ue_auth_state.len(), 0, "{what}");
    }
    crate::congestion::set_forced(true);
    rig.connect(ASSOC, 210, as_itself(1)).await;
    assert_rejected(&rig.sent(), GmmCause::Congestion, true, "congestion");
    assert_eq!(rig.server.ue_auth_state.len(), 0, "congestion");
}

/// A refused request of a registered UE changes nothing for it: only the reject is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_request_of_a_registered_ue_leaves_it_registered() {
    let mut rig = rig().await;
    let (id, ran) = (28_300_001, 2_830_001);
    let mut s = UeNasContext::new(id, ran, ASSOC, false);
    s.registered = true;
    s.amf_ue.supi = Some("imsi-999700000000098".to_string());
    rig.server.ue_auth_state.insert(id, s);
    let (what, nas, cause) = refused().remove(0);
    rig.server
        .handle_registration_request_nas(ASSOC, id, ran, &nas, true)
        .await
        .expect("handled");
    rig.server.settle_steps().await;
    assert_rejected(&rig.sent(), cause, false, what);
    assert!(rig.server.ue_auth_state.get(id).expect("kept").registered);

    // While it is authenticated again, too (TS 24.501 §4.4.4.3): the authentication goes on,
    // and the context it had is still there to put back.
    rig.server.keep_context_for_reauthentication(id);
    rig.server
        .ue_auth_state
        .with_mut(id, |s| s.retx = retransmitting(NasProcTimer::T3560));
    rig.server
        .handle_registration_request_nas(ASSOC, id, ran, &nas, false)
        .await
        .expect("handled");
    rig.server.settle_steps().await;
    assert_rejected(&rig.sent(), cause, false, what);
    let s = rig.server.ue_auth_state.get(id).expect("kept");
    assert!(s.registered && s.retx.is_some() && s.reauth_rollback.is_some());
}

/// A refused request on a connection whose emergency registration is running does not end
/// that registration. With no procedure running it does, as for anyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_request_does_not_cut_an_emergency_registration_short() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = rig().await;
    rig.server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());
    std::env::set_var("AUSF_SBI_PORT", dead_port().to_string());
    let mut request = as_itself(1);
    request[3] = 0x70 | crate::gmm_build::registration_type::EMERGENCY;
    let (id, ran) = rig.connect(ASSOC, 220, request).await;
    rig.sent();
    let s = rig.server.ue_auth_state.get(id).expect("goes on");
    assert!(s.is_emergency() && s.retx.is_some(), "precondition");

    let (what, nas, cause) = refused().remove(0);
    for (running, left) in [(true, 1), (false, 0)] {
        if !running {
            rig.server.ue_auth_state.with_mut(id, |s| s.retx = None);
        }
        rig.server
            .handle_registration_request_nas(ASSOC, id, ran, &nas, false)
            .await
            .expect("handled");
        rig.server.settle_steps().await;
        assert_rejected(&rig.sent(), cause, !running, what);
        assert_eq!(rig.server.ue_auth_state.len(), left, "running={running}");
    }
}

fn dropped() -> u64 {
    crate::metrics::global().get(crate::metrics::GlobalMetric::UnauthenticatedUeDropped)
}

/// At the limit, a new UE is served and the oldest UE that has not authenticated is
/// released. Registered UEs, authenticated ones and emergency registrations are neither
/// counted nor dropped, however old they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_oldest_unauthenticated_ue_makes_room() {
    let mut rig = rig().await;
    rig.server.unauthenticated_ues.max = 2;
    let spared = [1u64, 2, 3, 4];
    for id in spared {
        let mut s = UeNasContext::new(id, id as u32, ASSOC, false);
        match id {
            1 => s.registered = true,
            2 => s.amf_ue.supi = Some("imsi-999700000000097".to_string()),
            3 => {
                s.amf_ue.registration_type = crate::gmm_build::registration_type::EMERGENCY;
            }
            _ => {
                s.emergency_service_request = Some(EmergencyServiceRequest {
                    emergency_psi: 5,
                    idle_old_id: None,
                });
            }
        }
        rig.server.ue_auth_state.insert(id, s);
    }
    let before = dropped();
    let mut ids = Vec::new();
    for n in 230..235u32 {
        let (id, _) = rig.connect(ASSOC, n, as_itself(n as u8 - 200)).await;
        ids.push(id);
        let released = rig.sent().contains(&Sent::Other(Some(41)));
        assert_eq!(released, ids.len() > 2, "UE {id}: the oldest is released");
        let newest = ids[ids.len().saturating_sub(2)..].iter().copied();
        assert_eq!(
            rig.server.ue_auth_state.snapshot_ids(),
            spared.into_iter().chain(newest).collect::<Vec<_>>(),
            "the new UE is served"
        );
    }
    assert_eq!(dropped() - before, 3);
    // The first drop is logged, the next two wait for the interval.
    assert_eq!(rig.server.unauthenticated_ues.unlogged, 2);
    rig.server.unauthenticated_ues.logged = Instant::now().checked_sub(UE_LIMIT_WARN_EVERY);
    rig.connect(ASSOC, 236, as_itself(36)).await;
    assert_eq!(rig.server.unauthenticated_ues.unlogged, 0, "logged again");
}

/// A message that adds no record of an unauthenticated UE drops nobody at the limit: the
/// SERVICE REQUEST of a registered UE and one of an unknown UE. Neither does an emergency
/// registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_new_unauthenticated_ue_drops_one() {
    let mut rig = rig().await;
    rig.server.unauthenticated_ues.max = 1;
    let (waiting, _) = rig.connect(ASSOC, 280, as_itself(80)).await;
    let service = super::handler_tests::service_request(None);

    let idle = 28_700_001;
    super::handler_tests::secured_registered_ue(&mut rig.server, idle, 2_870_001);
    rig.server.ue_auth_state.with_mut(idle, |s| {
        s.cm_idle = true;
        // The 5G-S-TMSI of `service`.
        s.amf_ue.current_guti.amf_set_id = 4;
        s.amf_ue.current_guti.amf_pointer = 1;
        s.amf_ue.current_guti.tmsi = 0x1122_3344;
    });
    let protected = super::handler_tests::ue_protect(&service, 1);
    let (back, _) = rig.connect(ASSOC, 281, protected).await;
    assert_eq!(
        rig.server.ue_auth_state.snapshot_ids(),
        vec![waiting, back],
        "the registered UE is back on its new connection"
    );
    rig.server.forget_ue(back);

    rig.connect(ASSOC, 282, service).await;
    assert_eq!(rig.server.ue_auth_state.snapshot_ids(), vec![waiting]);

    let mut emergency = as_itself(83);
    emergency[3] = 0x70 | crate::gmm_build::registration_type::EMERGENCY;
    rig.connect(ASSOC, 283, emergency).await;
    assert!(rig.server.ue_auth_state.contains(waiting));
}

/// The limit holds for a UE that registers on a connection whose SERVICE REQUEST was
/// refused, too: its record is made from an UPLINK NAS TRANSPORT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limit_holds_after_a_service_reject() {
    let mut rig = rig().await;
    rig.server.unauthenticated_ues.max = 1;
    let service = super::handler_tests::service_request(None);
    let (refused, ran) = rig.connect(ASSOC, 240, service).await;
    let (oldest, _) = rig.connect(ASSOC, 241, as_itself(41)).await;
    assert_eq!(rig.server.ue_auth_state.snapshot_ids(), vec![oldest]);
    uplink(&mut rig.server, refused, ran, &as_itself(40)).await;
    assert_eq!(rig.server.ue_auth_state.snapshot_ids(), vec![refused]);

    // An emergency registration takes nobody's place here either.
    let service = super::handler_tests::service_request(None);
    let (calling, ran) = rig.connect(ASSOC, 242, service).await;
    let mut emergency = as_itself(42);
    emergency[3] = 0x70 | crate::gmm_build::registration_type::EMERGENCY;
    uplink(&mut rig.server, calling, ran, &emergency).await;
    assert_eq!(
        rig.server.ue_auth_state.snapshot_ids(),
        vec![refused, calling]
    );
}

/// Emergency registrations have a limit of their own. The oldest without an authenticated
/// identity and without a PDU session, held or being established, makes room; its
/// connection is released if it has one. The new UE is served even when none can go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_oldest_emergency_ue_without_a_session_makes_room() {
    let _policy = crate::emergency::emergency_policy_test_guard().await;
    let mut rig = rig().await;
    rig.server
        .emergency
        .set_policy(crate::emergency::allow_unauthenticated_emergency());
    let live = std::env::var("AUSF_SBI_PORT").expect("set by the rig");
    std::env::set_var("AUSF_SBI_PORT", dead_port().to_string());
    rig.server.unauthenticated_ues.max = 1;
    rig.server.unauthenticated_emergency_ues.max = 4;
    // 1: a subscriber. 2: with a session. 3: in CM-IDLE. 4, 5: connected.
    for id in 1..=5u64 {
        let mut s = UeNasContext::new(id, id as u32, ASSOC, false);
        s.registered = true;
        s.amf_ue.registration_type = crate::gmm_build::registration_type::EMERGENCY;
        s.cm_idle = id == 3;
        if id == 1 {
            s.amf_ue.supi = Some(SUPI.to_string());
        }
        rig.server.ue_auth_state.insert(id, s);
    }
    rig.server
        .sm_context_refs
        .insert((2, 5), "emergency".to_string());
    let get = || {
        crate::metrics::global()
            .get(crate::metrics::GlobalMetric::UnauthenticatedEmergencyUeDropped)
    };
    let before = get();
    let mut request = as_itself(70);
    request[3] = 0x70 | crate::gmm_build::registration_type::EMERGENCY;
    let mut new = Vec::new();
    for (n, left, released) in [
        (270, vec![1, 2, 4, 5], false),
        (271, vec![1, 2, 5], true),
        (272, vec![1, 2], true),
    ] {
        let (id, _) = rig.connect(ASSOC, n, request.clone()).await;
        new.push(id);
        assert_eq!(
            rig.server.ue_auth_state.snapshot_ids(),
            left.into_iter().chain(new.clone()).collect::<Vec<_>>()
        );
        assert_eq!(rig.sent().contains(&Sent::Other(Some(41))), released);
    }
    assert_eq!(get() - before, 3);
    assert_eq!(rig.server.unauthenticated_emergency_ues.unlogged, 2);
    let logged = |rig: &Rig| rig.server.unauthenticated_emergency_ues.exceeded_logged;
    assert_eq!(logged(&rig), None);
    // Each has a session now: nobody goes, the new one is served, and that is logged.
    for id in &new {
        rig.server
            .sm_context_refs
            .insert((*id, 5), "emergency".to_string());
    }
    let (id, _) = rig.connect(ASSOC, 273, request).await;
    assert!(rig.server.ue_auth_state.contains(id));
    assert_eq!(rig.server.ue_auth_state.len(), 6);
    assert!(logged(&rig).is_some());
    // Another UE is not kept out by them, and drops none of them.
    std::env::set_var("AUSF_SBI_PORT", live);
    let (id, _) = rig.connect(ASSOC, 274, as_itself(74)).await;
    assert!(rig.server.ue_auth_state.contains(id));
    assert_eq!(rig.server.ue_auth_state.len(), 7);
    assert_eq!(get() - before, 3);
}

/// A provisional copy carries a subscriber's identity, but its connection has proved
/// nothing: it counts, and is dropped. The context it stands in for stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provisional_copy_counts_as_unauthenticated() {
    let mut rig = rig().await;
    rig.server.unauthenticated_ues.max = 1;
    let mut held = UeNasContext::new(1, 1, ASSOC, false);
    held.registered = true;
    held.cm_idle = true;
    held.amf_ue.supi = Some("imsi-999700000000096".to_string());
    let mut copy = held.clone();
    copy.cm_idle = false;
    copy.ran_ue_ngap_id = 2;
    copy.pending_idle_move = Some(1);
    rig.server.ue_auth_state.insert(1, held);
    rig.server.ue_auth_state.insert(2, copy);
    let (id, _) = rig.connect(ASSOC, 260, as_itself(60)).await;
    assert_eq!(rig.server.ue_auth_state.snapshot_ids(), vec![1, id]);
}

#[test]
fn the_limit_is_read_from_the_environment() {
    for (value, limit) in [
        (None, DEFAULT_MAX_UNAUTHENTICATED_UES),
        (Some("17"), 17),
        (Some(" 17 "), 17),
        (Some("0"), DEFAULT_MAX_UNAUTHENTICATED_UES),
        (Some("-1"), DEFAULT_MAX_UNAUTHENTICATED_UES),
        (Some("many"), DEFAULT_MAX_UNAUTHENTICATED_UES),
    ] {
        assert_eq!(max_unauthenticated_ues("LIMIT", value), limit, "{value:?}");
    }
}

/// The memory the default limit allows, as its documentation gives it: a record is 2.5 KiB
/// itself, and what it points to brings one that waits for an AUTHENTICATION RESPONSE to
/// about 8.5 KiB.
#[test]
fn the_default_limit_is_worth_the_memory_it_says() {
    let size = std::mem::size_of::<UeNasContext>();
    assert!(size <= 3 * 1024, "a record grew to {size} octets");
}

/// `amf_ng_reset_ue_idled` counts each UE that an NG RESET moves to CM-IDLE once, also one
/// that the message names twice. A UE that is CM-IDLE already, one that is not registered
/// and one of another gNB are not counted (TS 38.413 §8.7.4.2.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ng_reset_counts_each_ue_it_idles_once() {
    use crate::ngap_types::{ResetType, UeAssociatedLogicalNgConnectionItem};
    let mut rig = rig().await;
    let other = ASSOC + 1;
    for assoc in [ASSOC, other] {
        seed_gnb_session(&rig.server, assoc).await;
    }
    let item = |ue: u64| UeAssociatedLogicalNgConnectionItem {
        amf_ue_ngap_id: Some(ue),
        ran_ue_ngap_id: Some(ue as u32),
    };
    let all = (1..=6).map(item).collect();
    for (what, reset, idled) in [
        ("whole interface", ResetType::NgInterface, vec![1, 2, 3]),
        (
            "part of it",
            ResetType::PartOfNgInterface([2, 2, 4, 5, 6].map(item).to_vec()),
            vec![2],
        ),
        (
            "all by name",
            ResetType::PartOfNgInterface(all),
            vec![1, 2, 3],
        ),
    ] {
        rig.server.ue_auth_state.clear();
        // 4 is CM-IDLE, 5 is not registered, 6 is another gNB's.
        for ue in 1..=6 {
            let assoc = if ue == 6 { other } else { ASSOC };
            let mut state = UeNasContext::new(ue, ue as u32, assoc, false);
            state.registered = ue != 5;
            state.cm_idle = ue == 4;
            rig.server.ue_auth_state.insert(ue, state);
        }
        let before = ng_reset_idled();
        rig.server
            .handle_ng_reset(ASSOC, &ng_reset_pdu(reset))
            .await
            .expect("handled");
        assert_eq!(ng_reset_idled() - before, idled.len() as u64, "{what}");
        let store = &rig.server.ue_auth_state;
        let idle = store.ids_matching(|ue| ue.cm_idle && ue.ran_ue_ngap_id != 4);
        assert_eq!(idle, idled, "{what}");
    }
}
