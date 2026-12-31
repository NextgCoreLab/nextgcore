//! #4020: a UE of another PLMN counts for the S-NSSAI of the serving PLMN and for that of its
//! home PLMN. The NSACF counts, with a maximum for each.

use super::tests::{admission, snssai};
use super::*;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{poll_until, sbi_server_on_free_port};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// The PLMN, empty for the serving one, and the SST.
type Slice = (String, u64);

pub(crate) const HOME: &str = "262-01";

pub(crate) fn here(sst: u64) -> Slice {
    (String::new(), sst)
}

pub(crate) fn at_home(sst: u64) -> Slice {
    (HOME.to_string(), sst)
}

#[derive(Default)]
struct State {
    max: HashMap<Slice, usize>,
    counted: BTreeSet<(Slice, String)>,
    lists: Vec<Vec<Value>>,
    slow_decreases: bool,
}

/// An NSACF that counts as nextgcore-nsacfd does. An S-NSSAI of a home PLMN that comes alone,
/// and for whose PLMN there is no maximum, is one of its own.
pub(crate) struct Nsacf {
    _server: nextgcore_sbi::server::SbiServer,
    pub(crate) port: u16,
    state: Arc<Mutex<State>>,
}

fn answer(state: &mut State, info: &Value) -> SbiResponse {
    let supi = info["supi"].as_str().expect("a SUPI").to_string();
    let list = info["acuOperationList"].as_array().expect("a list").clone();
    let name = |plmn: &Value| {
        let digits = |part: &str| plmn[part].as_str().unwrap_or_default().to_string();
        format!("{}-{}", digits("mcc"), digits("mnc"))
    };
    let mut failures = Vec::new();
    for op in &list {
        let home = name(&op["plmnId"]);
        let is_mapped = op["servingPlmnId"].is_object();
        let has_both = list.iter().any(|o| o["plmnId"] == op["servingPlmnId"]);
        let is_apart = is_mapped && (has_both || state.max.keys().any(|(p, _)| *p == home));
        let sst = op["snssai"]["sst"].as_u64().expect("an SST");
        let slice = if is_apart { (home, sst) } else { here(sst) };
        let one = (slice.clone(), supi.clone());
        if op["updateFlag"] == "DECREASE" {
            state.counted.remove(&one);
            continue;
        }
        let number = state.counted.iter().filter(|(s, _)| *s == slice).count();
        let reason = match state.max.get(&slice) {
            _ if state.counted.contains(&one) => None,
            Some(max) if number >= *max => Some("EXCEED_MAX_UE_NUM"),
            None if is_apart => Some("SLICE_NOT_FOUND"),
            _ => None,
        };
        let Some(reason) = reason else {
            state.counted.insert(one);
            continue;
        };
        let mut failed = json!({ "snssai": op["snssai"], "reason": reason });
        if is_apart {
            failed["plmnId"] = op["plmnId"].clone();
        }
        failures.push(failed);
    }
    let all = failures.len() == list.len();
    state.lists.push(list);
    match (failures.is_empty(), all) {
        (true, _) => SbiResponse::with_status(204),
        (_, true) => SbiResponse::with_status(403)
            .with_json_body(&json!({ "status": 403, "cause": "ALL_SLICE_FAILED" }))
            .expect("json"),
        _ => SbiResponse::ok()
            .with_json_body(&json!({ "acuFailureList": { supi: failures } }))
            .expect("json"),
    }
}

impl Nsacf {
    pub(crate) async fn with(max: &[(Slice, usize)]) -> Self {
        nextgcore_sbi::test_support::use_dev_profile();
        let state = Arc::new(Mutex::new(State {
            max: max.iter().cloned().collect(),
            ..Default::default()
        }));
        let of_server = state.clone();
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let state = of_server.clone();
            async move {
                let body = request.http.content.as_deref().unwrap_or_default();
                let body: Value = serde_json::from_str(body).expect("json");
                let info = &body["ueACRequestInfo"][0];
                let is_slow = state.lock().unwrap().slow_decreases;
                if is_slow && info["acuOperationList"][0]["updateFlag"] == "DECREASE" {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let answer = answer(&mut state.lock().unwrap(), info);
                answer
            }
        })
        .await;
        Self {
            _server: server,
            port: addr.port(),
            state,
        }
    }

    /// Another UE is counted for `slice`.
    fn occupy(&self, slice: Slice) {
        let other = (slice, "imsi-other".to_string());
        self.state.lock().unwrap().counted.insert(other);
    }

    /// The slices that `supi` is counted for.
    pub(crate) fn counts(&self, supi: &str) -> Vec<Slice> {
        let state = self.state.lock().unwrap();
        let of_ue = state.counted.iter().filter(|(_, ue)| ue == supi);
        of_ue.map(|(slice, _)| slice.clone()).collect()
    }

    /// The operation lists since the last time.
    pub(crate) fn lists(&self) -> Vec<Vec<Value>> {
        std::mem::take(&mut self.state.lock().unwrap().lists)
    }

    /// Wait until `n` requests are there, and see that there is not one more.
    pub(crate) async fn settled(&self, n: usize) {
        let got = || self.state.lock().unwrap().lists.len();
        let there = || async { (got() >= n).then_some(()) };
        let _ = poll_until(Duration::from_secs(5), Duration::from_millis(10), there).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(got(), n, "{:?}", self.state.lock().unwrap().lists);
    }
}

fn home(sst: u8) -> HomeSlice {
    HomeSlice {
        snssai: snssai(sst),
        plmn: PlmnId::new("262", "01"),
        serving: PlmnId::new("001", "01"),
        is_counted: false,
    }
}

/// Register `supi` on the slices, each with the one at home that it stands for.
async fn register(nsacf: &Nsacf, supi: &str, slices: &[(u8, Option<u8>)]) -> Admitted {
    let one = |(sst, at_home): &(u8, Option<u8>)| Asked {
        snssai: snssai(*sst),
        nsacf: Some(("127.0.0.1".to_string(), nsacf.port)),
        was_elsewhere: false,
        home: at_home.map(home),
    };
    let asked: Vec<Asked> = slices.iter().map(one).collect();
    admit_registration(supi, "3GPP_ACCESS", &asked, "amf-1").await
}

/// The UE leaves the slices that are not in `keep`.
fn leave_slices(supi: &str, keep: &[u8]) {
    let keep: Vec<SNssai> = keep.iter().map(|sst| snssai(*sst)).collect();
    spawn_decreases(take(supi, "3GPP_ACCESS", &keep));
}

fn both(flag: &str) -> Vec<Value> {
    let serving = json!({ "mcc": "001", "mnc": "01" });
    vec![
        json!({ "updateFlag": flag, "snssai": { "sst": 5 }, "plmnId": serving,
                "nsacMode": "VPLMN_ADMISSION" }),
        json!({ "updateFlag": flag, "snssai": { "sst": 1 },
                "plmnId": { "mcc": "262", "mnc": "01" }, "servingPlmnId": serving,
                "nsacMode": "VPLMN_ADMISSION" }),
    ]
}

/// One request has both S-NSSAIs (TS 29.536 Table 6.1.6.2.5-1), and one gives both back.
#[tokio::test]
async fn both_slices_are_counted_and_given_back_4020() {
    let _g = NSAC_TEST_LOCK.lock().await;
    clear_for_test();
    let nsacf = Nsacf::with(&[(at_home(1), 1)]).await;
    let supi = "imsi-262010000402001";
    let admitted = register(&nsacf, supi, &[(5, Some(1))]).await;
    assert_eq!((admitted.granted, admitted.rejected), (true, vec![]));
    assert_eq!(nsacf.counts(supi), [here(5), at_home(1)]);
    // Again: the NSACF counts a UE once.
    register(&nsacf, supi, &[(5, Some(1))]).await;
    nsacf.settled(2).await;
    assert_eq!(nsacf.lists(), [both("INCREASE"), both("INCREASE")]);
    leave_slices(supi, &[]);
    nsacf.settled(1).await;
    assert_eq!(nsacf.lists(), [both("DECREASE")]);
    assert_eq!(nsacf.counts(supi), []);
}

/// When one of the two is refused the UE does not get the slice, and what was counted for the
/// other is given back. Also when the two have the same value.
#[tokio::test]
async fn a_refused_slice_gives_the_other_one_back_4020() {
    let _g = NSAC_TEST_LOCK.lock().await;
    for (n, full, slice) in [
        (0, at_home(1), 5),
        (1, here(5), 5),
        (2, at_home(1), 1),
        (3, here(1), 1),
    ] {
        clear_for_test();
        let nsacf = Nsacf::with(&[(here(slice.into()), 1), (at_home(1), 1)]).await;
        nsacf.occupy(full.clone());
        let supi = format!("imsi-26201000040202{n}");
        let admitted = register(&nsacf, &supi, &[(slice, Some(1))]).await;
        assert_eq!(admitted.rejected, [snssai(slice)], "case {n}");
        nsacf.settled(2).await;
        let given_back = nsacf.lists().remove(1);
        assert_eq!(given_back.len(), 1, "case {n}");
        let is_home = given_back[0]["servingPlmnId"].is_object();
        assert_eq!(is_home, full == here(slice.into()), "case {n}");
        assert_eq!(nsacf.counts(&supi), [], "case {n}");
        assert_eq!(nsacf.counts("imsi-other"), [full], "case {n}");
    }
    // Both: there is nothing to give back.
    clear_for_test();
    let nsacf = Nsacf::with(&[(here(5), 0), (at_home(1), 0)]).await;
    let admitted = register(&nsacf, "imsi-262010000402029", &[(5, Some(1))]).await;
    assert_eq!(admitted.rejected, [snssai(5)]);
    nsacf.settled(1).await;
}

/// The NSACF has no maximum for the slice at home: it does not limit the UE. It is not named
/// in a DECREASE, which would take the count of SST 1 of the serving PLMN.
#[tokio::test]
async fn a_slice_that_was_not_admitted_is_not_given_back_4020() {
    let _g = NSAC_TEST_LOCK.lock().await;
    clear_for_test();
    let nsacf = Nsacf::with(&[]).await;
    let supi = "imsi-262010000402031";
    let admitted = register(&nsacf, supi, &[(5, Some(1)), (1, None)]).await;
    assert_eq!((admitted.granted, admitted.rejected), (true, vec![]));
    nsacf.settled(2).await;
    nsacf.lists();
    leave_slices(supi, &[1]);
    nsacf.settled(1).await;
    let own = json!({ "updateFlag": "DECREASE", "snssai": { "sst": 5 } });
    assert_eq!(nsacf.lists(), [vec![own]]);
    assert_eq!(nsacf.counts(supi), [here(1)]);

    // One that the NSACF counted, and has no maximum for any more.
    clear_for_test();
    let nsacf = Nsacf::with(&[(at_home(1), 1)]).await;
    register(&nsacf, supi, &[(5, Some(1)), (1, None)]).await;
    {
        let mut state = nsacf.state.lock().unwrap();
        state.max.clear();
        state.counted.remove(&(at_home(1), supi.to_string()));
    }
    register(&nsacf, supi, &[(5, Some(1)), (1, None)]).await;
    leave_slices(supi, &[1]);
    nsacf.settled(5).await;
    assert_eq!(nsacf.lists().pop().expect("a DECREASE").len(), 1);
    assert_eq!(nsacf.counts(supi), [here(1)]);
}

/// Two slices of the UE can be one at home, which is counted as long as it has one of them.
#[tokio::test]
async fn two_slices_can_be_one_at_home_4020() {
    let _g = NSAC_TEST_LOCK.lock().await;
    clear_for_test();
    let nsacf = Nsacf::with(&[(at_home(1), 1)]).await;
    let supi = "imsi-262010000402041";
    register(&nsacf, supi, &[(5, Some(1)), (6, Some(1))]).await;
    leave_slices(supi, &[6]);
    nsacf.settled(3).await;
    assert_eq!(nsacf.counts(supi), [here(6), at_home(1)]);
    // The other one is refused here: that does not take it either.
    nsacf.state.lock().unwrap().max.insert(here(7), 0);
    let admitted = register(&nsacf, supi, &[(6, Some(1)), (7, Some(1))]).await;
    assert_eq!(admitted.rejected, [snssai(7)]);
    nsacf.settled(5).await;
    assert_eq!(nsacf.counts(supi), [here(6), at_home(1)]);
    leave_slices(supi, &[]);
    nsacf.settled(6).await;
    assert_eq!(nsacf.counts(supi), []);

    // Not when the two are counted at two NSACFs.
    let other = Nsacf::with(&[(at_home(1), 1)]).await;
    for (sst, nsacf) in [(5, &nsacf), (6, &other)] {
        let one = Admission {
            home: Some(HomeSlice {
                is_counted: true,
                ..home(1)
            }),
            ..admission(supi, sst, nsacf.port)
        };
        record(one);
    }
    nsacf.lists();
    leave_slices(supi, &[6]);
    nsacf.settled(1).await;
    assert_eq!(nsacf.lists()[0].len(), 2);
    clear_for_test();
}

/// The slice stands for another one at home than before: the UE does not count for the old
/// one any more. The same when it stands for none, as the setting is changed.
#[tokio::test]
async fn a_changed_mapping_gives_the_old_one_back_4020() {
    let _g = NSAC_TEST_LOCK.lock().await;
    clear_for_test();
    let nsacf = Nsacf::with(&[(at_home(1), 1), (at_home(2), 1)]).await;
    let supi = "imsi-262010000402051";
    register(&nsacf, supi, &[(5, Some(1))]).await;
    register(&nsacf, supi, &[(5, Some(2))]).await;
    nsacf.settled(3).await;
    assert_eq!(nsacf.counts(supi), [here(5), at_home(2)]);
    register(&nsacf, supi, &[(5, None)]).await;
    nsacf.settled(5).await;
    assert_eq!(nsacf.counts(supi), [here(5)]);
    clear_for_test();
}

/// A DECREASE that is on its way lands before the UE is counted again, also when only the
/// slice at home is the same.
#[tokio::test]
async fn an_increase_waits_for_the_slice_at_home_4020() {
    let _g = NSAC_TEST_LOCK.lock().await;
    clear_for_test();
    let nsacf = Nsacf::with(&[(at_home(1), 1)]).await;
    let supi = "imsi-262010000402061";
    register(&nsacf, supi, &[(5, Some(1))]).await;
    nsacf.state.lock().unwrap().slow_decreases = true;
    leave_slices(supi, &[]);
    let is_out = || async { (!lock(ops()).in_flight.is_empty()).then_some(()) };
    let is_out = poll_until(Duration::from_secs(5), Duration::from_millis(5), is_out).await;
    assert!(is_out.is_some(), "the DECREASE is on its way");
    register(&nsacf, supi, &[(6, Some(1))]).await;
    nsacf.settled(3).await;
    assert_eq!(nsacf.counts(supi), [here(6), at_home(1)]);
    assert!(lock(ops()).in_flight.is_empty() && lock(ops()).admitting.is_empty());
    clear_for_test();
}

/// What is left to give back of an INCREASE without an answer, and of one that is counted.
#[tokio::test]
async fn an_unanswered_slice_at_home_does_not_go_alone_4020() {
    let _g = NSAC_TEST_LOCK.lock().await;
    clear_for_test();
    let supi = "imsi-262010000402071";
    let with = |is_counted| Admission {
        home: Some(HomeSlice {
            is_counted,
            ..home(1)
        }),
        ..admission(supi, 5, 1)
    };
    let left = |a: Admission| to_give_back(&lock(admissions()), &mut lock(ops()), a);
    // Together it cannot be taken for one of the serving PLMN.
    assert_eq!(left(with(false)), Some(with(false)));
    record(admission(supi, 5, 1));
    assert_eq!(left(with(false)), None);
    assert_eq!(left(with(true)), Some(with(true).at_home_only()));
    clear_for_test();

    // The one of this PLMN with the value of the home one is another S-NSSAI.
    let same = admission(supi, 1, 1).own_key();
    let slot = AdmittingSlot::enter(&mut lock(ops()), &same, None);
    assert_eq!(left(with(true)), Some(with(true)));
    assert_eq!(slot.settle(None), []);

    // While one of the two is being admitted, that one is owed.
    for n in [0, 1] {
        let key = with(true).keys().swap_remove(n);
        let slot = AdmittingSlot::enter(&mut lock(ops()), &key, None);
        let [own, home] = [with(true).without_home(), with(true).at_home_only()];
        let (owed, sent) = if n == 0 { (own, home) } else { (home, own) };
        assert_eq!(left(with(true)), Some(sent), "case {n}");
        assert_eq!(slot.settle(None), [owed], "case {n}");
    }
    clear_for_test();
}
