//! #3511: the AUSF and the UDM of a UE are ones that serve it. The producers are known to the
//! whole process, so [`in_a_process_of_its_own_3511`] runs alone in one.

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::divided::{supis, Nrf, Peer};

use super::connection_end_tests::{rig, ASSOC};
use super::slice_selection_tests::Serves;
use super::unconfirmed_identity_tests::Rig;
use super::*;
use crate::sbi_path::{call_udm_sdm_get_am_data, SbiServiceType};

const OF_A: &str = "imsi-001010000000001";
const OF_B: &str = "imsi-001010000000501";
const OF_NOBODY: &str = "imsi-001010000000901";

/// This program with the ignored test `test` only. It gets nothing that the tests of this
/// process set meanwhile: the producers of the environment are theirs, and a stand-in of the
/// new process can have the port of one that has stopped.
pub(super) fn alone(test: &str) -> std::process::Command {
    let is_of_a_test = |name: &std::ffi::OsString| {
        let name = name.to_string_lossy();
        name.starts_with("AMF_") || name.ends_with("_SBI_ADDR") || name.ends_with("_SBI_PORT")
    };
    let mut command = std::process::Command::new(std::env::current_exe().expect("this program"));
    command
        .args(["--exact", test, "--ignored", "--nocapture"])
        // Not `env_remove`: another test can set one between that and the start.
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| !is_of_a_test(name)));
    command
}

/// The producers that other tests set stay in this process.
#[tokio::test]
async fn a_process_of_its_own_has_no_producers_of_another_test() {
    let _env = super::SmfEnvGuard::acquire(1).await;
    let _nssf = super::slice_selection_tests::NssfEnv::set(1);
    let test = "ngap_path::tests::subscriber_selection_tests::no_producer_is_set";
    let run = tokio::task::spawn_blocking(|| alone(test).output().expect("it runs"));
    let run = run.await.unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
}

#[test]
#[ignore = "a_process_of_its_own_has_no_producers_of_another_test runs it"]
fn no_producer_is_set() {
    for name in ["SMF", "NSSF", "NSACF"] {
        for what in ["ADDR", "PORT"] {
            let name = format!("{name}_SBI_{what}");
            assert_eq!(std::env::var_os(&name), None, "{name}");
        }
    }
    assert!(std::env::var_os("PATH").is_some());
}

#[tokio::test]
async fn the_ausf_and_the_udm_that_serve_the_ue_are_asked_3511() {
    let run = tokio::task::spawn_blocking(|| {
        let test = "ngap_path::tests::subscriber_selection_tests::in_a_process_of_its_own_3511";
        alone(test)
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .output()
            .expect("it runs")
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the_ausf_and_the_udm_that_serve_the_ue_are_asked_3511 runs it"]
async fn in_a_process_of_its_own_3511() {
    let mut rig = rig().await;
    let nrf = Nrf::start().await;
    let test = async {
        the_ausf(&mut rig, &nrf).await;
        the_udm(&mut rig, &nrf).await;
    };
    let test = tokio::time::timeout(Duration::from_secs(60), Box::pin(test));
    test.await.expect("no hang");
}

fn json(status: u16, body: serde_json::Value) -> SbiResponse {
    let response = SbiResponse::with_status(status);
    response.with_body(body.to_string(), "application/json")
}

async fn ausf() -> Peer {
    Peer::start(|request| {
        let vector = serde_json::json!({
            "authType": "5G_AKA",
            "5gAuthData": { "rand": "00".repeat(16), "autn": "00".repeat(16),
                            "hxresStar": "00".repeat(16) },
        });
        json(201, vector).with_header("Location", format!("{}/ctx", request.header.uri))
    })
    .await
}

/// Who is asked for the authentication of a UE with this SUCI, or with this SUPI.
async fn authenticate(rig: &mut Rig, id: u64, identity: &str) {
    let mut ue = UeNasContext::new(id, id as u32, ASSOC, false);
    if identity.starts_with("suci-") {
        ue.suci = identity.to_string();
    } else {
        ue.amf_ue.supi = Some(identity.to_string());
    }
    rig.server.ue_auth_state.insert(id, ue);
    rig.server.start_authentication(id, None);
    rig.server.settle_steps().await;
    rig.server.forget_ue(id);
}

async fn the_ausf(rig: &mut Rig, nrf: &Nrf) {
    let suci = |indicator: &str| format!("suci-0-001-01-{indicator}-1-27-ab12");
    let (a, b, c) = (ausf().await, ausf().await, ausf().await);
    let of = |ausf: &Peer, id: &str, start: &str, end: &str, indicator: &str| {
        let info = serde_json::json!({
            "supiRanges": supis(start, end), "routingIndicators": [indicator],
        });
        let info = serde_json::json!({ "ausfInfo": info });
        ausf.profile(id, "AUSF", "nausf-auth", info)
    };
    let first = of(&a, "ausf-a", "001010000000000", "001010000000499", "12");
    let second = of(&b, "ausf-b", "001010000000500", "001010000000899", "34");
    let default = of(&c, "ausf-c", "001010000001000", "001010000001999", "0");
    nrf.lists(vec![first.clone(), second.clone(), default]);

    let once = ["POST /nausf-auth/v1/ue-authentications"];
    let mut ids = 35_110_001..;
    for _ in 0..4 {
        for (identity, asked, others) in [
            (suci("12"), &a, [&b, &c]),
            (suci("34"), &b, [&a, &c]),
            // The one that names the default Routing Indicator.
            (suci("0"), &c, [&a, &b]),
            (OF_A.to_string(), &a, [&b, &c]),
            (OF_B.to_string(), &b, [&a, &c]),
        ] {
            authenticate(rig, ids.next().unwrap(), &identity).await;
            assert_eq!(asked.got(), once, "{identity}");
            assert!(others.iter().all(|ausf| ausf.got().is_empty()));
        }
    }
    assert_eq!(nrf.searches(), 1, "the profiles are kept");

    // None serves these, and the AUSF of the environment is not asked.
    nrf.lists(vec![first, second]);
    // It is, once for all of them.
    for identity in [suci("56"), OF_NOBODY.to_string(), suci("78"), suci("56")] {
        authenticate(rig, ids.next().unwrap(), &identity).await;
        assert!([&a, &b, &c].iter().all(|ausf| ausf.got().is_empty()));
    }
    assert_eq!(nrf.searches(), 1);
    // No AUSF names the default one now, so it is any.
    authenticate(rig, ids.next().unwrap(), &suci("0")).await;
    assert_eq!(a.got().len() + b.got().len(), 1);
    assert_eq!(nrf.searches(), 0);
}

async fn udm() -> Peer {
    Peer::start(|request: &SbiRequest| {
        let uri = &request.header.uri;
        match request.header.method.as_str() {
            "PUT" => SbiResponse::with_status(201),
            "POST" => json(201, serde_json::json!({})).with_header("Location", format!("{uri}/s1")),
            "GET" if uri.ends_with("/am-data") => {
                let slices = serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] });
                json(200, serde_json::json!({ "nssai": slices }))
            }
            "GET" => json(200, serde_json::json!({})),
            _ => SbiResponse::with_status(204),
        }
    })
    .await
}

async fn the_udm(rig: &mut Rig, nrf: &Nrf) {
    let (a, b) = (udm().await, udm().await);
    let of = |udm: &Peer, id: &str, start: &str, end: &str| {
        let info = serde_json::json!({ "udmInfo": { "supiRanges": supis(start, end) } });
        let mut profile = udm.profile(id, "UDM", "nudm-sdm", info);
        let mut uecm = profile["nfServices"][0].clone();
        uecm["serviceName"] = "nudm-uecm".into();
        uecm["serviceInstanceId"] = "2".into();
        profile["nfServices"].as_array_mut().unwrap().push(uecm);
        profile
    };
    let first = of(&a, "udm-a", "001010000000000", "001010000000499");
    let second = of(&b, "udm-b", "001010000000500", "001010000000899");
    nrf.lists(vec![first.clone(), second.clone()]);

    let slice = SNssai { sst: 1, sd: None };
    let _serves = Serves::set(std::slice::from_ref(&slice));
    let mut ids = 35_111_001..;
    for _ in 0..3 {
        for (supi, asked, other) in [(OF_A, &a, &b), (OF_B, &b, &a)] {
            let id = ids.next().unwrap();
            let mut ue = UeNasContext::new(id, id as u32, ASSOC, false);
            ue.amf_ue.supi = Some(supi.to_string());
            ue.amf_ue.access_type = ACCESS_TYPE_3GPP;
            ue.amf_ue.requested_nssai = vec![slice.clone()];
            rig.server.ue_auth_state.insert(id, ue);
            let done = rig.server.complete_registration(ASSOC, id, id as u32);
            done.await.expect("handled");
            rig.server.settle_steps().await;
            rig.server.end_registration(id);
            while Arc::strong_count(&rig.server.udm_purge_permits) > 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let sdm = format!("/nudm-sdm/v2/{supi}");
            let uecm = format!("/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access");
            let mut expected = [
                format!("PUT {uecm}"),
                format!("GET {sdm}/am-data?supported-features=400"),
                format!("GET {sdm}/smf-select-data"),
                format!("POST {sdm}/sdm-subscriptions"),
                format!("DELETE {sdm}/sdm-subscriptions/s1"),
                format!("PATCH {uecm}"),
            ];
            expected.sort();
            let mut got = asked.got();
            got.sort();
            assert_eq!(got, expected);
            assert_eq!(other.got(), [""; 0], "{supi}");
        }
    }

    // A UE that another AMF handed over.
    for (supi, asked, other) in [(OF_A, &a, &b), (OF_B, &b, &a)] {
        let id = ids.next().unwrap();
        let mut ue = UeNasContext::new(id, id as u32, ASSOC, false);
        ue.amf_ue.supi = Some(supi.to_string());
        ue.from_amf = peer_handover::FromAmf::Arrived;
        ue.taken_over = true;
        rig.server.ue_auth_state.insert(id, ue);
        let service = ue_context_takeover::TakeoverVia::Service;
        rig.server.complete_takeover(id, service);
        drive_sbi(&mut rig.server).await;
        let sdm = format!("/nudm-sdm/v2/{supi}");
        let mut got = asked.got();
        got.sort();
        let expected = [
            format!("GET {sdm}/am-data?supported-features=400"),
            format!("GET {sdm}/smf-select-data"),
            format!("POST {sdm}/sdm-subscriptions"),
            format!("PUT /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access"),
        ];
        assert_eq!(got, expected);
        assert_eq!(other.got(), [""; 0], "{supi}");
        rig.server.forget_ue(id);
    }

    let read = |supi: &'static str| async move {
        let udm = udm_or_selected(None, SbiServiceType::NudmSdm, supi).await;
        call_udm_sdm_get_am_data(&udm, supi).await.is_ok()
    };
    nrf.searches();
    assert!(!read(OF_NOBODY).await);
    assert_eq!(nrf.searches(), 1, "it may know another one by now");

    // One that does not serve the UE cannot replace the UDM.
    b.stop().await;
    assert!(!read(OF_B).await);
    assert_eq!(a.got(), [""; 0]);
    let stand_in = udm().await;
    let third = of(&stand_in, "udm-c", "001010000000500", "001010000000999");
    nrf.lists(vec![first, second, third]);
    for supi in [OF_B, OF_NOBODY] {
        assert!(read(supi).await, "{supi}");
        assert_eq!(stand_in.got().len(), 1);
    }
    assert_eq!(a.got(), [""; 0]);
    let seen = rig.seen.lock().unwrap();
    let of_the_environment = seen.iter().any(|line| line.contains("/nudm-"));
    assert!(!of_the_environment, "{seen:?}");
}
