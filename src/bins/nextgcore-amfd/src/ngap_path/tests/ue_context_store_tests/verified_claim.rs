//! A stored UE context is claimed when a message of the UE is verified with it (TS 23.501
//! §5.21.2.3, TS 33.501 §6.9.3), or when the UE registers here.

use super::super::super::ue_context_store::{is_from_ue_of, MongoBackend};
use super::super::super::ue_context_takeover::TakeoverUecmAnswer;
use super::super::super::ue_context_writer::UeContextWriter;
use super::super::connection_end_tests::{peers, registered_at_peers, rig, ASSOC, SUPI};
use super::super::handler_tests::{decode_sent, Sent};
use super::hang::{raises_runs, Documents, Gate, LIMITS};
use super::*;
use nextgcore_dbi::fake_mongo::FakeMongo;
use nextgcore_dbi::mongodb::bson::{doc, to_bson, Document};
use std::sync::atomic::{AtomicUsize, Ordering};

const HERE: &str = "00000000-0000-4000-8000-0000000023a1";

/// The initial NAS message of `ue`, of type `kind`, with the uplink NAS COUNT `count`.
fn message(kind: &str, ue: &AmfUe, tmsi: u32, count: u32) -> Vec<u8> {
    if kind == "service" {
        return protected_idle_service_request(ue, tmsi, count);
    }
    let periodic = crate::gmm_build::registration_type::PERIODIC_UPDATING;
    let rr = guti_registration_request(periodic, tmsi);
    protected_initial_registration(ue, &rr, &rr, count)
}

/// What `peer` sends in NAS for `nas`, once every answer is there.
async fn answered(peer: &mut NgapServer, nas: &[&[u8]]) -> Vec<Vec<u8>> {
    peer.sent_ngap = Some(Vec::new());
    for nas in nas {
        peer.handle_initial_ue_message(1, &service_request_initial_ue(nas.to_vec()))
            .await
            .expect("handled");
    }
    for _ in 0..4 {
        settle_offloaded_sbi(peer).await;
    }
    assert!(peer.pending_takeovers.is_empty());
    let sent = peer.sent_ngap.take().unwrap_or_default();
    let nas = sent
        .iter()
        .filter_map(|(_, _, pdu)| match decode_sent(pdu) {
            Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu.to_vec()),
            _ => None,
        });
    nas.collect()
}

/// Whether a request in `seen` has `name` in its path. The end of the old AMF's SDM subscription is
/// not waited for, so a request for the UE of an earlier case can come at any time.
fn names(seen: &std::sync::Mutex<Vec<(String, String)>>, name: &str) -> bool {
    let seen = seen.lock().unwrap();
    seen.iter()
        .any(|(path, _)| path.split('/').any(|p| p == name))
}

/// A message that the stored context does not verify claims nothing: the record stays as it is,
/// no peer hears of the UE, and the answer is the one to a 5G-S-TMSI that nobody has. The UE's own
/// message claims it after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_that_is_not_verified_claims_nothing() {
    let (_smf, port, seen) = fake_activating_smf().await;
    let (_udm, udm_port, udm_seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let mut n = 0u32;
    for kind in ["service", "registration"] {
        for case in ["MAC", "count", "older", "5G-IA0", "no key", "no count"] {
            let what = format!("{kind}, {case}");
            n += 1;
            let (id, tmsi) = (23_010_000 + u64::from(n), 0x2301_0000 + n);
            let supi = format!("imsi-0010100023010{n:02}");
            let sm_ref = format!("ref-2301-{n}");
            let (backend, ue, mut peer) =
                ue_of_a_failed_amf(id, tmsi, &supi, &sm_ref, port, false).await;
            peer.udm_override = Some(("127.0.0.1".to_string(), udm_port));
            let mut rec = backend.get(&supi).expect("stored");
            rec.security.ul_count = 0x0105;
            let good = message(kind, &ue.amf_ue, tmsi, 0x0106);
            let right = rec.clone();
            let mut by = ue.amf_ue.clone();
            let mut count = 0x0106;
            match case {
                "count" => count = 0x0105,
                "older" => count = 0x0007,
                "5G-IA0" => {
                    by.selected_int_algorithm = 0;
                    rec.security.selected_int_algorithm = 0;
                }
                "no key" => {
                    by.knas_int = [0; 16];
                    rec.security.knas_int = vec![0; 16];
                }
                "no count" => rec.security.ul_count_established = false,
                _ => {}
            }
            let mut bad = message(kind, &by, tmsi, count);
            if case == "MAC" {
                bad[2] ^= 0xFF;
            }
            backend.force(rec.clone());
            let nobody = message(kind, &by, tmsi + 0x1000, count);
            let expected = answered(&mut peer, &[&nobody]).await;
            assert_eq!(expected.len(), 1, "{what}: {expected:?}");
            assert_eq!(answered(&mut peer, &[&bad]).await, expected, "{what}");
            assert!(peer.ue_auth_state.find_by_supi(&supi).is_none(), "{what}");
            assert!(backend.get(&supi) == Some(rec), "{what}: the record");
            assert!(!names(&seen, &sm_ref), "{what}: the SMF");
            assert!(!names(&udm_seen, &supi), "{what}: the UDM");

            backend.force(right);
            answered(&mut peer, &[&good]).await;
            let (id, ue) = peer.ue_auth_state.find_by_supi(&supi).expect("claimed");
            assert!(!ue.cm_idle && !ue.taken_over, "{what}");
            assert!(names(&seen, &sm_ref), "{what}: the SMF");
            assert!(names(&udm_seen, &supi), "{what}: the UDM");
            crash(&mut peer, id);
        }
    }
}

/// After the claim the UE goes on with its own NAS COUNT, however far above the stored one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ue_goes_on_with_its_count_after_the_claim() {
    let (_smf, port, _seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let kinds = ["service", "registration"];
    let all = kinds.iter().flat_map(|a| kinds.map(|b| (*a, b)));
    for (n, (first, next)) in (0u32..).zip(all) {
        let what = format!("{first}, then {next}");
        let (id, tmsi) = (23_100_000 + u64::from(n), 0x2310_0000 + n);
        let supi = format!("imsi-0010100023100{n:02}");
        let (backend, ue, mut peer) =
            ue_of_a_failed_amf(id, tmsi, &supi, "ref-2310", port, false).await;
        let mut rec = backend.get(&supi).expect("stored");
        rec.security.ul_count = 0x0105;
        backend.force(rec);
        answered(&mut peer, &[&message(first, &ue.amf_ue, tmsi, 0x0107)]).await;
        let (_, claimed) = peer.ue_auth_state.find_by_supi(&supi).expect("claimed");
        assert_eq!(claimed.amf_ue.ul_count, 0x0107, "{what}");
        answered(&mut peer, &[&message(next, &ue.amf_ue, tmsi, 0x0120)]).await;
        let (id, ue) = peer.ue_auth_state.find_by_supi(&supi).expect("the UE");
        assert_eq!(ue.amf_ue.ul_count, 0x0120, "{what}");
        assert!(ue.registered && !ue.cm_idle, "{what}");
        assert_eq!(peer.ue_auth_state.find_all_by_supi(&supi).len(), 1);
        crash(&mut peer, id);
    }
}

/// Messages for one 5G-S-TMSI wait together. The lookup is for the first, and there is one more
/// for those that came meanwhile. The ones that are not verified are answered as without a
/// context, and the UE's own one gets its context, whichever it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_message_of_the_ue_is_found_among_others() {
    let (_smf, port, _seen) = fake_activating_smf().await;
    let _env = SmfEnvGuard::acquire(port).await;
    crate::context::amf_context_init(64, 1024, 4096);
    let kinds = ["service", "registration"];
    let all = kinds
        .iter()
        .flat_map(|kind| (0..3).map(move |p| (*kind, p)));
    for (n, (kind, place)) in (0u32..).zip(all) {
        let what = format!("{kind}, place {place}");
        let (id, tmsi) = (23_020_000 + u64::from(n), 0x2302_0000 + n);
        let supi = format!("imsi-0010100023020{n:02}");
        let (backend, ue, mut peer) =
            ue_of_a_failed_amf(id, tmsi, &supi, "ref-2302", port, false).await;
        let count = ue.amf_ue.ul_count + 1;
        let good = message(kind, &ue.amf_ue, tmsi, count);
        let mut bad = good.clone();
        bad[2] ^= 0xFF;
        let mut nobody = message(kind, &ue.amf_ue, tmsi + 0x1000, count);
        nobody[2] ^= 0xFF;
        let expected = answered(&mut peer, &[&nobody]).await;
        let mut all = [bad.clone(), bad.clone(), bad.clone()];
        all[place] = good;
        peer.sent_ngap = Some(Vec::new());
        for nas in &all {
            peer.handle_initial_ue_message(1, &service_request_initial_ue(nas.clone()))
                .await
                .expect("handled");
        }
        for _ in 0..6 {
            settle_offloaded_sbi(&mut peer).await;
        }
        assert!(peer.pending_takeovers.is_empty(), "{what}");
        let sent = peer.sent_ngap.take().unwrap();
        let same = sent.iter().filter(|(_, _, pdu)| {
            matches!(decode_sent(pdu), Sent::DownlinkNas { nas_pdu, .. }
                if nas_pdu[..] == expected[0][..])
        });
        // What comes after the context is here is answered with it.
        if kind == "service" || place > 0 {
            assert_eq!(same.count(), 2, "{what}");
        }
        let (id, ue) = peer.ue_auth_state.find_by_supi(&supi).expect("claimed");
        assert!(!ue.cm_idle && !ue.taken_over, "{what}: connected");
        assert_eq!(
            backend.get(&supi).expect("stored").amf_instance_id,
            peer.amf_instance()
        );
        crash(&mut peer, id);
    }
}

/// A record that changes between the read and the claim is read and verified once more, and then
/// the lookup gives up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_changes_is_verified_once_more() {
    let (supi, tmsi) = ("imsi-001010002303001", 0x2303_0001);
    crate::context::amf_context_init(64, 1024, 4096);
    let (backend, ue, peer) =
        ue_of_a_failed_amf(23_030_001, tmsi, supi, "ref-2303", 7777, false).await;
    drop(peer);
    let rec = backend.get(supi).expect("stored");
    let count = ue.amf_ue.ul_count + 9;
    let nas = message("service", &ue.amf_ue, tmsi, count);
    let s_tmsi = (rec.guti.amf_set_id, rec.guti.amf_pointer, tmsi);
    for (changes, last_count, claimed) in [
        (0, count - 1, true),
        (1, count - 1, true),
        (1, count, false),
        (2, count - 1, false),
    ] {
        let what = format!("{changes} changes, the last with COUNT {last_count}");
        let documents = Documents::with(&rec);
        let (held, asked) = (Arc::clone(&documents), AtomicUsize::new(0));
        let newer = rec.clone();
        let store = FakeMongo::start(move |command: &Document| {
            let claims = command.contains_key("updates") && !raises_runs(command);
            let asked = if claims {
                asked.fetch_add(1, Ordering::SeqCst)
            } else {
                changes
            };
            if asked < changes {
                let mut changed = newer.clone();
                changed.security.dl_count += 1 + u32::try_from(asked).unwrap();
                changed.security.ul_count = last_count;
                let changed = doc! {
                    "_id": &newer.supi, "amf_instance_id": &newer.amf_instance_id,
                    "seq": i64::from(changed.security.dl_count),
                    "record": to_bson(&changed).unwrap(),
                };
                let mut all = held.0.lock().unwrap();
                all.insert(newer.supi.clone(), changed);
            }
            held.run(command)
        });
        let (uri, nas) = (store.uri(LIMITS), nas.clone());
        let taken = tokio::task::spawn_blocking(move || {
            let backend = MongoBackend::connect(&uri).unwrap();
            let look = |rec: &StoredUeContext| is_from_ue_of(rec, &nas);
            backend.take_over(s_tmsi, HERE, &look)
        });
        let taken = taken.await.unwrap().expect("a lookup");
        assert_eq!(taken.is_some(), claimed, "{what}");
        let owner = documents.get(supi).expect("a record");
        let owner = owner.get_str("amf_instance_id").unwrap();
        assert_eq!(owner == HERE, claimed, "{what}");
        if let Some(taken) = taken {
            let changed = u32::try_from(changes).unwrap();
            assert_eq!(taken.security.dl_count, rec.security.dl_count + changed);
        }
    }
}

/// Two UEs of the store can have one 5G-S-TMSI: the record that verifies the message is claimed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_record_of_the_ue_is_claimed_among_two() {
    let tmsi = 0x2304_0001;
    crate::context::amf_context_init(64, 1024, 4096);
    let (backend, ue, peer) = ue_of_a_failed_amf(
        23_040_001,
        tmsi,
        "imsi-001010002304005",
        "ref-2304",
        7777,
        false,
    )
    .await;
    drop(peer);
    let rec = backend.get("imsi-001010002304005").expect("stored");
    let nas = message("service", &ue.amf_ue, tmsi, ue.amf_ue.ul_count + 1);
    let s_tmsi = (rec.guti.amf_set_id, rec.guti.amf_pointer, tmsi);
    let documents = Documents::with(&rec);
    for other in ["imsi-001010002304001", "imsi-001010002304009"] {
        let mut theirs = rec.clone();
        theirs.supi = other.to_string();
        theirs.security.knas_int = vec![0x5A; 16];
        let theirs = Documents::with(&theirs).get(other).expect("a document");
        documents.0.lock().unwrap().insert(other.into(), theirs);
    }
    let held = Arc::clone(&documents);
    let store = FakeMongo::start(move |command: &Document| held.run(command));
    let uri = store.uri(LIMITS);
    let taken = tokio::task::spawn_blocking(move || {
        let backend = MongoBackend::connect(&uri).unwrap();
        backend.take_over(s_tmsi, HERE, &|rec| is_from_ue_of(rec, &nas))
    });
    let taken = taken.await.unwrap().expect("a lookup").expect("claimed");
    assert_eq!(taken.supi, "imsi-001010002304005");
}

/// A UE that registers here has its record here, whichever AMF of the set wrote the one before.
/// That AMF forgets the UE. Without a registration the write stays conditional.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_claims_the_record() {
    let mut rig = rig().await;
    let (_nf, _, _) = peers(&mut rig, "").await;
    let (id, ran) = (23_050_001u64, 2_305_001u32);
    let (backend, original, _) =
        ue_of_a_failed_amf(id, 0x2305_0001, SUPI, "ref-2305", 7777, false).await;
    let theirs = backend.get(SUPI).expect("stored");
    for registers in [false, true] {
        backend.force(theirs.clone());
        rig.server
            .attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
        let mut ue = registered_at_peers(id, ran);
        let new = original.amf_ue.clone();
        (ue.amf_ue.kamf, ue.amf_ue.knas_int) = (new.kamf, new.knas_int);
        ue.amf_ue.knas_enc = new.knas_enc;
        ue.amf_ue.security_context_available = true;
        ue.amf_ue.selected_int_algorithm = new.selected_int_algorithm;
        ue.amf_ue.current_guti = new.current_guti.clone();
        ue.amf_ue.current_guti.tmsi = 0x2305_0002;
        ue.registered = !registers;
        rig.server.ue_auth_state.insert(id, ue);
        if registers {
            let done = rig.server.complete_registration(ASSOC, id, ran).await;
            done.expect("handled");
            rig.server.settle_steps().await;
            let complete = |s: &mut UeNasContext| {
                s.registered = true;
                s.retx = None;
                s.registration_accept_sent
            };
            assert_eq!(rig.server.ue_auth_state.with_mut(id, complete), Some(true));
        }
        store_now(&mut rig.server).await;
        let lost = rig.server.persist_ue_contexts(true).lost;
        assert_eq!(lost.is_empty(), registers, "{lost:?}");
        let rec = backend.get(SUPI).expect("a record");
        let here = rec.amf_instance_id == rig.server.amf_instance();
        assert_eq!(here, registers);
        rig.server.ue_auth_state.remove(id);
    }
    assert_eq!(backend.put(&theirs), Ok(Written::Lost));
}

/// A UE that came here in another way, such as a handover, is this AMF's as well once the UDM took
/// its registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_arrived_is_claimed_with_its_registration_at_the_udm() {
    crate::context::amf_context_init(64, 1024, 4096);
    let (id, supi) = (23_090_001u64, "imsi-001010002309001");
    let (backend, original, mut peer) =
        ue_of_a_failed_amf(id, 0x2309_0001, supi, "ref-2309", 7777, false).await;
    let guami = original.amf_ue.uecm_guami.clone().expect("a GUAMI");
    for accepted in [false, true] {
        peer.ue_auth_state.insert(id, original.clone());
        peer.apply_takeover_uecm(TakeoverUecmAnswer {
            supi: supi.to_string(),
            token: "token".to_string(),
            guami: guami.clone(),
            accepted,
            sdm_subscription: None,
            read_subscription_at: None,
        });
        store_now(&mut peer).await;
        let owner = backend.get(supi).expect("a record").amf_instance_id;
        assert_eq!(owner == peer.amf_instance(), accepted);
        peer.ue_context_store = None;
        peer.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    }
    crash(&mut peer, id);
}

/// A claim that the store did not take is tried again as a claim, also when the context changed
/// meanwhile. After it a write is a normal one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_that_failed_is_a_claim_again() {
    crate::context::amf_context_init(64, 1024, 4096);
    let seeded = "imsi-001010002306001";
    let (stored, _, peer) =
        ue_of_a_failed_amf(23_060_001, 0x2306_0001, seeded, "ref-2306", 7777, false).await;
    drop(peer);
    let theirs = StoredUeContext {
        supi: FLAKY_SUPI.to_string(),
        ..stored.get(seeded).expect("stored")
    };
    let mut ours = theirs.clone();
    ours.amf_instance_id = HERE.to_string();
    let backend = Arc::new(FlakyBackend::refusing(1));
    backend.inner.force(theirs.clone());
    let writer = UeContextWriter::spawn(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    let owner = || backend.owner(FLAKY_SUPI).expect("owner");
    writer.claim(ours.clone());
    assert!(writer.flush().await.is_ok());
    assert_eq!(owner().as_deref(), Some(DEAD_AMF), "refused");
    ours.security.dl_count += 1;
    writer.put(ours.clone());
    assert!(writer.flush().await.is_ok());
    assert_eq!(owner().as_deref(), Some(HERE));
    assert!(writer.take_lost().is_empty());
    backend.inner.force(theirs);
    ours.security.dl_count += 1;
    writer.put(ours);
    assert!(writer.flush().await.is_ok());
    assert_eq!(owner().as_deref(), Some(DEAD_AMF));
    assert!(writer.take_lost().contains(FLAKY_SUPI));
}

/// The UE registers here while an earlier write, which finds the record of another AMF, is on its
/// way or done: that does not end the registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_earlier_write_does_not_end_a_registration() {
    crate::context::amf_context_init(64, 1024, 4096);
    let supi = "imsi-001010002308001";
    let (stored, _, _peer) =
        ue_of_a_failed_amf(23_080_001, 0x2308_0001, supi, "ref-2308", 7777, false).await;
    let theirs = stored.get(supi).expect("stored");
    let mut ours = theirs.clone();
    ours.amf_instance_id = HERE.to_string();
    for is_done in [false, true] {
        let backend = Arc::new(Gate::default());
        backend.inner.force(theirs.clone());
        backend.open.store(is_done, Ordering::SeqCst);
        let writer = UeContextWriter::spawn(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
        writer.put(ours.clone());
        if is_done {
            assert!(writer.flush().await.is_ok());
        }
        // The thread has it, and waits at the store.
        while writer.waiting() > 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        writer.claim(ours.clone());
        backend.open.store(true, Ordering::SeqCst);
        assert!(writer.flush().await.is_ok());
        assert!(writer.take_lost().is_empty(), "{is_done}");
        let owner = backend.owner(supi).expect("owner");
        assert_eq!(owner.as_deref(), Some(HERE), "{is_done}");
    }
}

/// Only an integrity protected message shows whose it is: not a plain one, nor one with the header
/// of a security mode procedure, nor a short one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_without_protection_is_of_no_ue() {
    let (supi, tmsi) = ("imsi-001010002307001", 0x2307_0001);
    crate::context::amf_context_init(64, 1024, 4096);
    let (backend, ue, _peer) =
        ue_of_a_failed_amf(23_070_001, tmsi, supi, "ref-2307", 7777, false).await;
    let rec = backend.get(supi).expect("stored");
    let good = message("service", &ue.amf_ue, tmsi, ue.amf_ue.ul_count + 1);
    assert!(is_from_ue_of(&rec, &good));
    for header in (0..=0xFF).filter(|h| !matches!(h, 1 | 2)) {
        let mut nas = good.clone();
        nas[1] = header;
        assert!(!is_from_ue_of(&rec, &nas), "{header}");
    }
    for nas in [&[][..], &[0x7E], &good[..7], &good[7..]] {
        assert!(!is_from_ue_of(&rec, nas), "{nas:?}");
    }
    let mut other = good.clone();
    other[0] = 0x2E;
    assert!(!is_from_ue_of(&rec, &other), "5GSM");
}
