//! #4020: a registration of a UE of another PLMN, and its counts for the S-NSSAIs of the home
//! PLMN: which home PLMNs, which S-NSSAIs, and what a restart keeps.

use super::super::ue_context_store::{MemoryBackend, UeContextBackend};
use super::handler_tests::{secured_registered_ue, ASSOC};
use super::integrity_failure_tests::PcfEnv;
use super::slice_selection_tests::{establish, stand_in, Asks, NssfEnv, Serves};
use super::*;
use crate::nsac::home_tests::{at_home, here, Nsacf};
use serde_json::json;

fn s(sst: u8) -> SNssai {
    SNssai { sst, sd: None }
}

/// `amf.nsac_home_plmns` while held, under `CONTEXT_GUARD`.
struct Homes;

impl Homes {
    fn set(plmns: &[(&str, &str)]) -> Self {
        let plmns = plmns.iter().map(|(mcc, mnc)| PlmnId::new(mcc, mnc));
        Self::write(plmns.collect());
        Self
    }

    fn write(plmns: Vec<PlmnId>) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.nsac_home_plmns = plmns;
    }
}

impl Drop for Homes {
    fn drop(&mut self) {
        Self::write(Vec::new());
    }
}

/// A server where the UE `id` of PLMN 262-01 registers in 001-01 with SST 5 and 2. It is
/// subscribed to SST 1 and 2, and `nssf` is what the NSSF says.
async fn register(
    id: u64,
    port: u16,
    nsacf: &Nsacf,
    setup: impl Fn(&mut crate::context::AmfUe),
) -> NgapServer {
    let _nssf = NssfEnv::set(port);
    std::env::set_var("NSACF_SBI_PORT", nsacf.port.to_string());
    let _pcf = PcfEnv::set(port);
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    secured_registered_ue(&mut server, id, 61);
    server.ue_auth_state.with_mut(id, |state| {
        state.registered = false;
        state.amf_ue.supi = Some(supi(id));
        state.amf_ue.home_plmn_id = PlmnId::new("262", "01");
        state.amf_ue.registration_type = crate::gmm_build::registration_type::INITIAL;
        state.amf_ue.requested_nssai = vec![s(5), s(2)];
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
        setup(&mut state.amf_ue);
    });
    let _ = server.complete_registration(ASSOC, id, 61).await;
    server.settle_steps().await;
    server
}

fn supi(id: u64) -> String {
    format!("imsi-26201{id:010}")
}

/// The NSSF allows SST 5, for SST `home`, and SST 2.
fn answer(home: Option<u8>) -> serde_json::Value {
    let mut five = json!({ "allowedSnssai": { "sst": 5 } });
    if let Some(home) = home {
        five["mappedHomeSnssai"] = json!({ "sst": home });
    }
    json!({ "allowedNssaiList": [{
        "allowedSnssaiList": [five, { "allowedSnssai": { "sst": 2 } }],
        "accessType": "3GPP_ACCESS",
    }] })
}

fn subscribed() -> serde_json::Value {
    json!({ "defaultSingleNssais": [{ "sst": 1 }], "singleNssais": [{ "sst": 2 }] })
}

/// The slice at home is the one of the NSSF, else the one that the UE names and is subscribed
/// to, else the slice itself when it is subscribed. Only for the PLMNs of the setting, and
/// never for the serving one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_roamer_counts_for_its_slices_at_home_4020() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _nsac = crate::nsac::NSAC_TEST_LOCK.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[s(5), s(2)]);
    let set = [("310", "26"), ("262", "01")];
    let own = vec![here(2), here(5)];
    let with =
        |ssts: &[u64]| [own.clone(), ssts.iter().map(|sst| at_home(*sst)).collect()].concat();
    for (n, homes, of_the_nssf, named, wanted) in [
        (0, &set[..], Some(1), Some(2), with(&[1, 2])),
        (1, &set, None, Some(1), with(&[1, 2])),
        (2, &set, None, None, with(&[2])),
        (3, &set, None, Some(9), with(&[2])),
        (4, &[], Some(1), Some(1), own.clone()),
        (5, &[("310", "26")], Some(1), None, own.clone()),
        // The IMSI is of both: 262-010 is what the operator means.
        (
            6,
            &[("262", "010"), ("262", "01")],
            Some(1),
            None,
            own.clone(),
        ),
    ] {
        crate::nsac::clear_for_test();
        let (_nf, port, _) = stand_in(subscribed(), Some(answer(of_the_nssf))).await;
        let _env = super::SmfEnvGuard::acquire(port).await;
        let _homes = Homes::set(homes);
        let nsacf = Nsacf::with(&[(at_home(1), 9), (at_home(2), 9), (at_home(9), 9)]).await;
        let id = 40_200_100 + n;
        let mut server = register(id, port, &nsacf, |ue| {
            let named = named.map(|sst| crate::slice_mapping::MappedSlice {
                s_nssai: s(5),
                home: s(sst),
            });
            crate::slice_mapping::request_names(ue, named.into_iter().collect());
        })
        .await;
        assert_eq!(nsacf.counts(&supi(id)), wanted, "case {n}");
        let named: Vec<usize> = nsacf.lists().iter().map(Vec::len).collect();
        let is_plain = homes != &set[..] && n != 6;
        assert_eq!(named == [1, 1], is_plain, "case {n}: {named:?}");
        server.count_out_at_nsacf(id);
        nsacf.settled(2).await;
        assert_eq!(nsacf.counts(&supi(id)), [], "case {n}");
        server.forget_ue(id);
    }
}

/// #4041: a slice that is subscribed by its value and that the operator maps to another one at
/// home is that one: for the UE, at the NSACF and at the SMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mapping_goes_before_the_same_value_at_home_4041() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _nsac = crate::nsac::NSAC_TEST_LOCK.lock().await;
    crate::nsac::clear_for_test();
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[s(5), s(2)]);
    let _homes = Homes::set(&[("262", "01")]);
    let answer = json!({ "allowedNssaiList": [{
        "allowedSnssaiList": [
            { "allowedSnssai": { "sst": 2 }, "mappedHomeSnssai": { "sst": 1 } },
        ],
        "accessType": "3GPP_ACCESS",
    }] });
    let (_nf, port, asked) = stand_in(subscribed(), Some(answer)).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let nsacf = Nsacf::with(&[(at_home(1), 9), (at_home(2), 9)]).await;
    let id = 40_410_301;
    let mut server = register(id, port, &nsacf, |ue| ue.requested_nssai = vec![s(2)]).await;
    assert_eq!(nsacf.counts(&supi(id)), [here(2), at_home(1)]);
    let sent = take_sent_ngap(&mut server);
    let allowed_nssai = [0x15, 3, 2, 2, 1];
    let has_it = |pdu: &Vec<u8>| pdu.windows(5).any(|w| w == allowed_nssai);
    assert!(sent.iter().any(|(_, pdu)| has_it(pdu)), "{sent:02x?}");

    server.ue_auth_state.with_mut(id, |state| {
        state.initial_context_setup_response_received = true;
    });
    let asks = Asks {
        slice: Some(&[2]),
        ..Default::default()
    };
    establish(&mut server, (id, 61), 5, asks, 0).await;
    let homes = asked.lock().expect("asked").session_homes.clone();
    assert_eq!(homes, [Some(json!({ "sst": 1 }))]);
    server.forget_ue(id);
    super::handler_tests::forget_amf_sessions(id);
    crate::nsac::clear_for_test();
}

/// In its own PLMN, that is the serving one, the setting changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_serving_plmn_is_no_home_plmn_of_a_roamer_4020() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _nsac = crate::nsac::NSAC_TEST_LOCK.lock().await;
    crate::nsac::clear_for_test();
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[s(1), s(2)]);
    let _homes = Homes::set(&[("001", "01")]);
    let (_nf, port, _) = stand_in(subscribed(), None).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let nsacf = Nsacf::with(&[]).await;
    let id = 40_200_120;
    let of_home = "imsi-001010040200120";
    let mut server = register(id, port, &nsacf, |ue| {
        ue.supi = Some(of_home.to_string());
        ue.home_plmn_id = PlmnId::new("001", "01");
        ue.requested_nssai = vec![s(1), s(2)];
    })
    .await;
    nsacf.settled(2).await;
    for list in nsacf.lists() {
        assert_eq!((list.len(), list[0].get("plmnId")), (1, None));
    }
    assert_eq!(nsacf.counts(of_home), [here(1), here(2)]);
    server.forget_ue(id);
    crate::nsac::clear_for_test();
}

/// The counts are in the stored UE context, as the NSACF admitted them. The AMF gives them back
/// after a restart. One whose UE another AMF of the set serves keeps them there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_keeps_what_the_nsacf_counts_4020() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let _nsac = crate::nsac::NSAC_TEST_LOCK.lock().await;
    crate::nsac::clear_for_test();
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[s(5), s(2)]);
    let _homes = Homes::set(&[("262", "01")]);
    let (_nf, port, _) = stand_in(subscribed(), Some(answer(Some(1)))).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    // No maximum for SST 2 at home: the UE does not count for it.
    let nsacf = Nsacf::with(&[(at_home(1), 9)]).await;
    let id = 40_200_130;
    let mut server = register(id, port, &nsacf, |_| {}).await;
    let counted = [here(2), here(5), at_home(1)];
    assert_eq!(nsacf.counts(&supi(id)), counted);
    server.ue_auth_state.with_mut(id, |state| {
        state.registered = true;
        state.retx = None;
        state.registration_session_ies = None;
    });
    let backend = Arc::new(MemoryBackend::default());
    server.attach_ue_context_store(Arc::clone(&backend) as Arc<dyn UeContextBackend>);
    server.flush_ue_contexts(Duration::from_secs(2)).await;
    let rec = backend.get(&supi(id)).expect("stored");
    let homes: Vec<_> = rec.admissions.iter().map(|a| a.home.is_some()).collect();
    assert_eq!(homes, [false, true], "SST 2 and SST 5");
    let text = serde_json::to_value(&rec).expect("json");
    let read: super::super::ue_context_store::StoredUeContext =
        serde_json::from_value(text.clone()).expect("reads");
    assert_eq!(read.admissions, rec.admissions);
    // One from before.
    let mut old = text;
    old.as_object_mut().expect("a record").remove("admissions");
    let old: super::super::ue_context_store::StoredUeContext =
        serde_json::from_value(old).expect("reads");
    assert_eq!(old.admissions, []);

    // Another AMF of the set has the UE now.
    server.forget_moved_ue(&supi(id)).await;
    assert!(!server.ue_auth_state.contains(id));
    assert!(!crate::nsac::is_admitted(&supi(id), "3GPP_ACCESS", &s(5)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(nsacf.counts(&supi(id)), counted);

    let mut after = capturing_ngap_server().await;
    let new_id = after.install_restored(&read).expect("restored");
    nsacf.lists();
    after.count_out_at_nsacf(new_id);
    nsacf.settled(2).await;
    assert_eq!(nsacf.counts(&supi(id)), []);
    after.forget_ue(new_id);
    crate::nsac::clear_for_test();
}
