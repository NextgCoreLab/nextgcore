//! #4020: the PDU session of a roamer at the NSACF, for the S-NSSAIs of both PLMNs.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use nextgcore_sbi::server::SbiServer;
use serde_json::{json, Value};

use super::*;
use crate::context::{AmbientRestore, PolicyBinding, SeededState, PROCESS_STATE_TEST_LOCK};
use crate::home_slice::HomeSlice;
use crate::nsac_home::{parse, verdict};
use crate::policy::NsacAdmission;

/// The serving PLMN is 001-01, and the roamers are of 262-01.
const HOME: &str = "262-01";

/// An NSACF that counts as nsacfd: by SST, with the PLMN in front for the S-NSSAI of a home PLMN.
#[derive(Default)]
struct Nsacf {
    /// The slices with a maximum.
    max: Vec<(String, usize)>,
    counted: HashSet<(String, String)>,
    /// Flag and slices of each request.
    asked: Vec<(String, Vec<String>)>,
    /// It takes nothing while this is true.
    down: bool,
}

impl Nsacf {
    fn answer(&mut self, body: &Value) -> SbiResponse {
        let info = &body["pduACRequestInfo"][0];
        let session = format!("{}:{}", info["supi"], info["pduSessionId"]);
        let operations = info["acuOperationList"].as_array().unwrap();
        let text = |plmn: &Value| {
            let digits = |name: &str| plmn[name].as_str().map(str::to_string);
            digits("mcc")
                .zip(digits("mnc"))
                .map(|(c, n)| format!("{c}-{n}"))
        };
        let serving = |of: &Value| text(&of["servingPlmnId"]);
        let has_max = |plmn: &str| self.max.iter().any(|(slice, _)| slice.starts_with(plmn));
        let slice_of = |of: &Value| {
            let sst = of["snssai"]["sst"].to_string();
            let home = text(&of["plmnId"]).filter(|_| serving(of).is_some());
            let both = |of: &Value| {
                let same = |other: &Value| text(&other["plmnId"]) == serving(of);
                operations.iter().any(same)
            };
            match home {
                Some(home) if has_max(&home) || both(of) => format!("{home}:{sst}"),
                _ => sst,
            }
        };
        let slices: Vec<String> = operations.iter().map(slice_of).collect();
        let flag = operations[0]["updateFlag"].as_str().unwrap().to_string();
        self.asked.push((flag.clone(), slices.clone()));
        if self.down {
            return SbiResponse::with_status(500);
        }
        let mut failed = Vec::new();
        for (slice, of) in slices.iter().zip(operations) {
            let max = self.max.iter().find(|(with, _)| with == slice);
            let entry = (slice.clone(), session.clone());
            let held = self.counted.iter().filter(|(s, _)| s == slice).count();
            let reason = match max {
                None => "SLICE_NOT_FOUND",
                Some(_) if flag == "DECREASE" => {
                    self.counted.remove(&entry);
                    continue;
                }
                Some((_, max)) if held < *max || self.counted.contains(&entry) => {
                    self.counted.insert(entry);
                    continue;
                }
                Some(_) => "EXCEED_MAX_PDU_NUM",
            };
            let mut item = json!({ "snssai": of["snssai"], "reason": reason });
            if slice.contains(':') {
                item["plmnId"] = of["plmnId"].clone();
            }
            failed.push(item);
        }
        if failed.is_empty() {
            return SbiResponse::with_status(204);
        }
        if failed.len() == operations.len() {
            return SbiResponse::with_status(403);
        }
        let supi = info["supi"].as_str().unwrap();
        let body = json!({ "acuFailureList": { supi: failed } });
        SbiResponse::with_status(200).with_json_body(&body).unwrap()
    }
}

/// The SMF with that NSACF, for one test.
struct Network {
    nsacf: Arc<Mutex<Nsacf>>,
    server: SbiServer,
}

impl Network {
    async fn with_maxima(max: &[(&str, usize)]) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        smf_context_init(64, 256, 512);
        reconcile::clear_for_test();
        Self::home_plmns(&[("262", "01")]);
        let max = max.iter().map(|(slice, max)| (slice.to_string(), *max));
        let nsacf = Nsacf {
            max: max.collect(),
            ..Default::default()
        };
        let nsacf = Arc::new(Mutex::new(nsacf));
        let peer = nsacf.clone();
        let answer = move |request: SbiRequest| {
            let body = request.http.content.as_deref().unwrap_or_default();
            let answer = match serde_json::from_str::<Value>(body) {
                Ok(body) if request.header.uri.contains("nnsacf-nsac") => {
                    peer.lock().unwrap().answer(&body)
                }
                _ => SbiResponse::with_status(404),
            };
            async move { answer }
        };
        let (server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(answer).await;
        std::env::set_var("NSACF_URI", format!("http://127.0.0.1:{}", addr.port()));
        Self { nsacf, server }
    }

    fn home_plmns(plmns: &[(&str, &str)]) {
        let plmns = plmns.iter().map(|(c, n)| (c.to_string(), n.to_string()));
        smf_self().write().unwrap().nsac_home_plmns = plmns.collect();
    }

    /// The slices that sessions are counted under, sorted.
    fn counted(&self) -> Vec<String> {
        let nsacf = self.nsacf.lock().unwrap();
        let mut counted: Vec<_> = nsacf.counted.iter().map(|(s, _)| s.clone()).collect();
        counted.sort();
        counted
    }

    /// The requests since the last time: flag and slices.
    fn asked(&self) -> Vec<(String, Vec<String>)> {
        std::mem::take(&mut self.nsacf.lock().unwrap().asked)
    }

    async fn stop(self) {
        std::env::remove_var("NSACF_URI");
        Self::home_plmns(&[]);
        reconcile::clear_for_test();
        self.server.stop().await.ok();
    }
}

/// PDU session `psi` of `supi` on SST `sst`, that is SST 1 at home.
async fn create(supi: &str, psi: u8, sst: u8) -> u16 {
    let establishment = gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST;
    let mut request = create_request(supi, psi, &n1(psi, 1, establishment, &[0x91, 0x00]));
    let mut body: Value = serde_json::from_str(request.http.content.as_deref().unwrap()).unwrap();
    body["sNssai"] = json!({ "sst": sst });
    body["hplmnSnssai"] = json!({ "sst": 1 });
    request.http.content = Some(body.to_string());
    handle_sm_context_create(&request).await.status
}

async fn release(supi: &str, psi: u8) {
    let (reference, _) = binding_of(supi, psi).expect("a session");
    let _ = release_sm_context_locally(&reference);
    side_effects_settled().await;
}

fn asked(flag: &str, slices: &[&str]) -> (String, Vec<String>) {
    let slices = slices.iter().map(|slice| slice.to_string());
    (flag.to_string(), slices.collect())
}

const ROAMER: &str = "imsi-262010000040201";
const OTHER: &str = "imsi-262010000040202";

#[tokio::test]
async fn both_slices_are_counted_and_given_back_4020() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _seeded = SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let network = Network::with_maxima(&[("5", 9), ("6", 9), ("262-01:1", 1)]).await;
    let both = ["5", "262-01:1"];

    assert_eq!(create(ROAMER, 5, 5).await, 201);
    assert_eq!(network.asked(), [asked("INCREASE", &both)]);
    assert_eq!(network.counted(), ["262-01:1", "5"]);

    // The home slice is full. What the other one got goes back, and only that.
    assert_eq!(create(OTHER, 5, 5).await, 500);
    let given_back = [asked("INCREASE", &both), asked("DECREASE", &["5"])];
    assert_eq!(network.asked(), given_back);
    assert_eq!(network.counted(), ["262-01:1", "5"]);

    // A restart: the session is in the state file.
    let (reference, binding) = binding_of(ROAMER, 5).unwrap();
    let saved = serde_json::to_value(&binding).unwrap();
    let restored: PolicyBinding = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(restored.nsac_home, binding.nsac_home);
    assert!(restored.nsac_home.is_some());
    let mut old = saved;
    old.as_object_mut().unwrap().remove("nsac_home");
    let old: PolicyBinding = serde_json::from_value(old).unwrap();
    assert_eq!((old.nsac_admitted, old.nsac_home), (true, None));
    {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        bindings.insert(reference, restored);
    }

    release(ROAMER, 5).await;
    assert_eq!(network.asked(), [asked("DECREASE", &both)]);
    assert!(network.counted().is_empty());
    network.stop().await;
}

/// A shutdown, and a start with a session that cannot be read again.
#[tokio::test]
async fn a_shutdown_and_a_boot_give_back_both_4020() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _seeded = SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let network = Network::with_maxima(&[("5", 9), ("262-01:1", 9)]).await;
    assert_eq!(create(ROAMER, 5, 5).await, 201);

    let (reference, binding) = binding_of(ROAMER, 5).unwrap();
    let mut state = smf_self().read().unwrap().state_for_test();
    let bindings = state["policyBindings"].as_object_mut();
    bindings.unwrap()[&reference]["ue_ip"] = "unreadable".into();
    let restarted = context::SmfContext::new();
    restarted.restore_for_test(&state);
    let unreadable = restarted.unrestorable_sessions.read().unwrap().clone();
    let of_ours = unreadable.iter().find(|u| u.sm_context_ref == reference);
    let counted = of_ours.unwrap().nsac.clone().unwrap();
    assert!(binding.nsac_home.is_some());
    assert_eq!((counted.2, counted.4), (5, binding.nsac_home));

    network.asked();
    nsac_count_out_unreleased(std::time::Duration::from_secs(5)).await;
    let ours = [asked("DECREASE", &["5", "262-01:1"])];
    assert_eq!(network.asked(), ours);
    assert!(network.counted().is_empty());
    release(ROAMER, 5).await;
    assert_eq!(network.asked(), []);
    network.stop().await;
}

/// Alone, a DECREASE for SST 1 of the home PLMN would count for the own SST 1.
#[tokio::test]
async fn a_slice_that_was_not_admitted_is_not_given_back_4020() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _seeded = SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let network = Network::with_maxima(&[("1", 9), ("5", 1)]).await;

    // Not limited by the home PLMN: the session goes on.
    assert_eq!(create(ROAMER, 5, 5).await, 201);
    assert_eq!(network.counted(), ["5"]);
    assert_eq!(binding_of(ROAMER, 5).unwrap().1.nsac_home, None);
    // The own slice is full, and the home slice has no maximum: nothing was admitted.
    network.asked();
    assert_eq!(create(OTHER, 5, 5).await, 500);
    let both = ["5", "262-01:1"];
    assert_eq!(network.asked(), [asked("INCREASE", &both)]);
    release(ROAMER, 5).await;
    assert_eq!(network.asked(), [asked("DECREASE", &["5"])]);
    assert!(network.counted().is_empty());

    // Now it has one. Refused for the own slice, the home slice is given back alone.
    network.nsacf.lock().unwrap().max = vec![("5".to_string(), 0), (format!("{HOME}:1"), 9)];
    assert_eq!(create(OTHER, 5, 5).await, 500);
    let given_back = [asked("INCREASE", &both), asked("DECREASE", &["262-01:1"])];
    assert_eq!(network.asked(), given_back);
    assert!(network.counted().is_empty());

    // The same with SST 1 in both PLMNs, the usual case.
    network.nsacf.lock().unwrap().max = vec![("1".to_string(), 0), (format!("{HOME}:1"), 9)];
    assert_eq!(create(OTHER, 5, 1).await, 500);
    let both = ["1", "262-01:1"];
    let given_back = [asked("INCREASE", &both), asked("DECREASE", &["262-01:1"])];
    assert_eq!(network.asked(), given_back);
    assert!(network.counted().is_empty());

    // Without the setting for the PLMN the request is as before.
    Network::home_plmns(&[]);
    network.nsacf.lock().unwrap().max = vec![("5".to_string(), 9)];
    assert_eq!(create(ROAMER, 5, 5).await, 201);
    assert_eq!(network.asked(), [asked("INCREASE", &["5"])]);
    release(ROAMER, 5).await;
    network.stop().await;
}

/// SST 5 and SST 6 are both SST 1 at home, so two sessions with one PSI share that entry.
#[tokio::test]
async fn the_home_slice_of_a_newer_session_stays_counted_4020() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    let _seeded = SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    let network = Network::with_maxima(&[("5", 9), ("6", 9), ("262-01:1", 9)]).await;

    assert_eq!(create(ROAMER, 5, 5).await, 201);
    // The NSACF does not take the DECREASE, which is kept with both slices.
    network.nsacf.lock().unwrap().down = true;
    release(ROAMER, 5).await;
    network.nsacf.lock().unwrap().down = false;
    let is_ours = |c: &reconcile::Cleanup| match c {
        reconcile::Cleanup::NsacDecrease { supi, home, .. } => supi == ROAMER && home.is_some(),
        _ => false,
    };
    assert!(parked_1875(is_ours));
    assert_eq!(network.counted(), ["262-01:1", "5"]);

    assert_eq!(create(ROAMER, 5, 6).await, 201);
    network.asked();
    tokio::time::sleep(reconcile::BACKOFF_BASE + std::time::Duration::from_millis(50)).await;
    reconcile::reconcile_once().await;
    assert_eq!(network.asked(), [asked("DECREASE", &["5"])]);
    assert_eq!(network.counted(), ["262-01:1", "6"]);
    release(ROAMER, 5).await;
    assert!(network.counted().is_empty());

    // With no newer session the kept DECREASE gives both back.
    assert_eq!(create(ROAMER, 5, 5).await, 201);
    network.nsacf.lock().unwrap().down = true;
    release(ROAMER, 5).await;
    network.nsacf.lock().unwrap().down = false;
    network.asked();
    tokio::time::sleep(reconcile::BACKOFF_BASE + std::time::Duration::from_millis(50)).await;
    reconcile::reconcile_once().await;
    assert_eq!(network.asked(), [asked("DECREASE", &["5", "262-01:1"])]);
    assert!(network.counted().is_empty());
    network.stop().await;
}

fn home_count(sst: u8) -> HomeCount {
    let plmn = |mcc: &str, mnc: &str| (mcc.to_string(), mnc.to_string());
    HomeCount {
        slice: HomeSlice { sst, sd: None },
        plmn: plmn("262", "01"),
        serving: plmn("001", "01"),
        alone: false,
    }
}

fn alone(sst: u8) -> HomeCount {
    let alone = true;
    HomeCount {
        alone,
        ..home_count(sst)
    }
}

fn under(sst: u8, home: Option<HomeCount>) -> Counted {
    let sd = None;
    Counted { sst, sd, home }
}

#[test]
fn what_two_sessions_share_4020() {
    let old = under(5, Some(home_count(1)));
    let new = |sst, home: Option<u8>| under(sst, home.map(home_count));
    for (live, left) in [
        (new(5, Some(1)), None),
        (new(6, Some(2)), Some(old.clone())),
        (new(6, None), Some(old.clone())),
        (new(6, Some(1)), Some(under(5, None))),
        (new(5, Some(2)), Some(under(5, Some(alone(1))))),
        (new(5, None), Some(under(5, Some(alone(1))))),
    ] {
        assert_eq!(old.is_same(&live), left.is_none(), "{live:?}");
        let shares = left.as_ref() != Some(&old);
        assert_eq!(old.shares_with(&live), shares, "{live:?}");
        assert_eq!(old.clone().without(&live), left, "{live:?}");
    }
    // One that is counted at home only has no part in the own slice.
    let at_home = under(5, Some(alone(1)));
    assert!(!at_home.shares_with(&new(5, None)));
    assert_eq!(
        at_home.clone().without(&new(5, None)),
        Some(at_home.clone())
    );
    assert_eq!(at_home.without(&new(6, Some(1))), None);
    // Without a home slice, only the own one counts.
    assert!(!new(5, None).shares_with(&new(6, None)));
    assert_eq!(new(5, None).without(&new(5, None)), None);
}

#[test]
fn a_200_says_which_slice_is_counted_4020() {
    let full = "EXCEED_MAX_PDU_NUM";
    let unknown = "SLICE_NOT_FOUND";
    let failed = |plmn: &str, sst: u8, reason: &str| {
        let mut item = json!({ "snssai": { "sst": sst }, "reason": reason });
        if let Some((mcc, mnc)) = plmn.split_once('-') {
            item["plmnId"] = json!({ "mcc": mcc, "mnc": mnc });
        }
        item
    };
    let of = |own: u8, failures: Vec<Value>| {
        verdict(&json!(failures), (own, None), Some(&home_count(1)))
    };
    let only_own = NsacAdmission::PartlyRejected { counted: None };
    let only_home = NsacAdmission::PartlyRejected {
        counted: Some(alone(1)),
    };
    let rejected = NsacAdmission::Rejected;
    assert_eq!(of(5, vec![]), NsacAdmission::Admitted);
    assert_eq!(of(5, vec![failed(HOME, 1, full)]), only_own);
    assert_eq!(of(1, vec![failed(HOME, 1, full)]), only_own);
    let not_limited = NsacAdmission::NotLimitedAtHome;
    assert_eq!(of(1, vec![failed(HOME, 1, unknown)]), not_limited);
    assert_eq!(of(5, vec![failed("", 5, full)]), only_home);
    assert_eq!(of(1, vec![failed("001-01", 1, full)]), only_home);
    let both = vec![failed("", 5, full), failed(HOME, 1, unknown)];
    assert_eq!(of(5, both), rejected);
    // Without a PLMN the S-NSSAI says it, if it can.
    assert_eq!(of(5, vec![failed("", 1, unknown)]), not_limited);
    // Equal values: the first one is for the serving PLMN, the other one for the home PLMN.
    assert_eq!(of(1, vec![failed("", 1, full)]), only_home);
    let named = |plmn: &str| vec![failed("", 1, full), failed(plmn, 1, full)];
    for second in ["", "001-01", HOME] {
        assert_eq!(of(1, named(second)), rejected, "{second}");
    }
    // With one S-NSSAI in the request, as before.
    let one = |failures: Value| verdict(&failures, (1, None), None);
    assert_eq!(one(Value::Null), NsacAdmission::Admitted);
    assert_eq!(one(json!([failed("", 1, full)])), rejected);
}

#[tokio::test]
async fn the_setting_says_how_long_the_mnc_is_4020() {
    let held = PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = AmbientRestore::new(&held);
    smf_context_init(64, 256, 512);
    Network::home_plmns(&[("310", "260"), ("310", "26"), ("001", "01")]);
    let slice = HomeSlice { sst: 1, sd: None };
    let serving = ("001".to_string(), "01".to_string());
    let of = |supi: &str| {
        let home = HomeCount::of(supi, Some(&slice), Some(&serving))?;
        Some(format!("{}-{}", home.plmn.0, home.plmn.1))
    };
    assert_eq!(of("imsi-310260000000001").as_deref(), Some("310-260"));
    assert_eq!(of("imsi-310261000000001").as_deref(), Some("310-26"));
    assert_eq!(of("imsi-262010000000001"), None);
    assert_eq!(of("imsi-001010000000001"), None, "the serving PLMN");
    assert_eq!(
        HomeCount::of("imsi-310260000000001", None, Some(&serving)),
        None
    );
    Network::home_plmns(&[]);

    let read = |plmns: &str| parse(serde_yaml::from_str(plmns).unwrap());
    let good = read("[{ mcc: \"262\", mnc: \"01\" }]");
    assert_eq!(good, Ok(vec![("262".to_string(), "01".to_string())]));
    let wrong = read("[{ mcc: \"262\", mnc: 70 }]").unwrap_err();
    assert!(wrong.contains("smf.nsac_home_plmns[0].mnc=70"), "{wrong}");
}

/// An entry that is no PLMN stops the start.
#[test]
fn the_setting_is_read_from_the_file_4020() {
    let file = std::env::temp_dir().join(format!("n4020-smf-{}.yaml", std::process::id()));
    let loaded = |line: &str| {
        std::fs::write(&file, format!("smf:\n  mtu: 1400\n{line}")).unwrap();
        let config = load_config(file.to_str().unwrap());
        let _ = std::fs::remove_file(&file);
        let plmns = config.map(|c| c.nsac_home_plmns);
        plmns.map_err(|e| e.to_string())
    };
    assert_eq!(loaded(""), Ok(vec![]));
    let two = loaded("  nsac_home_plmns:\n    - { mcc: \"262\", mnc: \"01\" }\n    - { mcc: \"262\", mnc: \"010\" }\n");
    let plmn = |mnc: &str| ("262".to_string(), mnc.to_string());
    assert_eq!(two, Ok(vec![plmn("01"), plmn("010")]));
    let wrong = loaded("  nsac_home_plmns: [{ mcc: \"262\", mnc: \"1\" }]\n").unwrap_err();
    assert!(wrong.contains("smf.nsac_home_plmns[0].mnc"), "{wrong}");
}

#[test]
fn a_parked_decrease_of_before_has_the_own_slice_only_4020() {
    let mut binding = PolicyBinding::snapshot_default();
    binding.nsac_home = Some(home_count(1));
    let kept = reconcile::Cleanup::nsac_of(&binding);
    let has_home = |c: &reconcile::Cleanup| match c {
        reconcile::Cleanup::NsacDecrease { home, .. } => home.is_some(),
        _ => false,
    };
    assert!(has_home(&kept));
    let mut text = serde_json::to_value(&kept).unwrap();
    let read = |text: &Value| serde_json::from_value::<reconcile::Cleanup>(text.clone());
    assert_eq!(read(&text).unwrap(), kept);
    text.as_object_mut().unwrap().remove("home");
    let old = read(&text).unwrap();
    assert!(matches!(
        old,
        reconcile::Cleanup::NsacDecrease { home: None, .. }
    ));
}
