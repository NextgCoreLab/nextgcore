//! #2893: the location of a UE is stored and given out only with the consent of its user.

use nextgcore_sbi::test_support::user_consent::ConsentUdm;
use serde_json::json;

use super::*;
use crate::amf_mobility::ServingOnThisThread;

const AGREED: &str = "imsi-001010000028931";
const REFUSED: &str = "imsi-001010000028932";
const NO_DATA: &str = "imsi-001010000028933";

struct Rig {
    ctx: Ctx,
    udm: ConsentUdm,
    gate: Arc<ConsentGate>,
    _serving: ServingOnThisThread,
}

impl Rig {
    async fn new() -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let udm = ConsentUdm::start().await;
        udm.set(AGREED, json!({"ANALYTICS": "CONSENT_GIVEN"}));
        udm.set(
            REFUSED,
            json!({"ANALYTICS": "CONSENT_NOT_GIVEN", "MODEL_TRAINING": "CONSENT_GIVEN"}),
        );
        let mut ctx = NwdafContext::new("nwdaf-2893".into());
        ctx.init(64);
        let ctx = Arc::new(RwLock::new(ctx));
        let gate = require(&ctx, &udm.uri, "http://nwdaf.example:7777/");
        Self {
            ctx,
            udm,
            gate,
            _serving: ServingOnThisThread::new(),
        }
    }

    /// The AMF reports `supi` in the cells, in one notification.
    fn report(&self, supi: &str, cells: &[u32]) {
        let reports: Vec<Value> = cells
            .iter()
            .map(|cell| {
                json!({"type": "LOCATION_REPORT", "supi": supi, "location": {"nrLocation": {
                    "tai": {"plmnId": {"mcc": "001", "mnc": "01"}, "tac": "000001"},
                    "ncgi": {"plmnId": {"mcc": "001", "mnc": "01"}, "nrCellId": format!("{cell:09x}")},
                }}})
            })
            .collect();
        let request = SbiRequest::post("/x")
            .with_json_body(&json!({ "reportList": reports }))
            .unwrap();
        let token = crate::amf_mobility::callback_token();
        let answer = crate::amf_mobility::handle_location_notify(&self.ctx, token, &request);
        assert_eq!(answer.status, 204);
    }

    fn cells(&self, supi: &str) -> Vec<u64> {
        let guard = read(&self.ctx);
        let engine = guard.lock_engine();
        let history = engine.ue_cell_history(supi).unwrap_or_default();
        history.iter().map(|(cell, _)| *cell).collect()
    }

    async fn settled(&self) {
        for _ in 0..500 {
            if self.gate.waiting().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("reports still wait");
    }

    /// The status, the cause and the number of UEs of the answer about `supis`.
    async fn ask(&self, supis: &[&str]) -> (u16, String, usize) {
        let target = json!({ "supis": supis }).to_string();
        let request = SbiRequest::get(format!(
            "/nnwdaf-analyticsinfo/v1/analytics?event-id=UE_MOBILITY&tgt-ue={}",
            nextgcore_sbi::uri_encode::encode_query_value(&target)
        ));
        let answer =
            crate::sbi_handler::handle_analytics_info_query_with_ctx(&self.ctx, &request).await;
        let body = answer.http.content.as_deref().unwrap_or("null");
        let body: Value = serde_json::from_str(body).unwrap();
        (
            answer.status,
            body["cause"].as_str().unwrap_or_default().to_string(),
            body["ueMobs"].as_array().map_or(0, Vec::len),
        )
    }

    fn change(&self, token: &str, body: &Value) -> u16 {
        let request = SbiRequest::post("/x").with_json_body(body).unwrap();
        handle_change(&self.ctx, token, &request).status
    }
}

const NOT_GRANTED: &str = "USER_CONSENT_NOT_GRANTED";

#[tokio::test]
async fn only_the_location_of_users_who_agreed_is_kept() {
    let rig = Rig::new().await;
    for supi in [AGREED, REFUSED, NO_DATA] {
        // The later ones arrive while the first waits.
        rig.report(supi, &[1, 2]);
        rig.report(supi, &[3]);
    }
    rig.settled().await;
    assert_eq!(rig.cells(AGREED), [1, 2, 3], "all of them, in order");
    rig.report(AGREED, &[4]);
    rig.report(REFUSED, &[4]);
    assert_eq!(rig.cells(AGREED), [1, 2, 3, 4], "known: stored at once");
    assert!(rig.cells(REFUSED).is_empty());
    assert!(rig.cells(NO_DATA).is_empty());

    assert_eq!(rig.ask(&[AGREED]).await, (200, String::new(), 1));
    for supis in [&[REFUSED][..], &[NO_DATA], &[REFUSED, NO_DATA]] {
        assert_eq!(rig.ask(supis).await, (403, NOT_GRANTED.into(), 0));
    }
    // In a list the others are skipped.
    assert_eq!(rig.ask(&[REFUSED, AGREED]).await, (200, String::new(), 1));
}

#[tokio::test]
async fn a_revocation_deletes_the_history() {
    let rig = Rig::new().await;
    rig.report(AGREED, &[1, 2]);
    rig.settled().await;
    assert_eq!(rig.cells(AGREED).len(), 2);
    let subscription = rig.udm.subscriptions().remove(0);
    let callback = subscription["callbackReference"].as_str().unwrap();
    let token = callback
        .strip_prefix("http://nwdaf.example:7777/nnwdaf-callback/v1/sdm-notify/")
        .unwrap();
    rig.udm
        .set(AGREED, json!({"ANALYTICS": "CONSENT_NOT_GIVEN"}));
    let changed = ConsentUdm::notification(AGREED);
    assert_eq!(rig.change("other", &changed), 404);
    assert_eq!(rig.change(token, &json!({})), 400);
    assert_eq!(rig.cells(AGREED).len(), 2);
    assert_eq!(rig.change(token, &changed), 204);
    for _ in 0..500 {
        if rig.cells(AGREED).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(rig.cells(AGREED).is_empty());
    assert_eq!(read(&rig.ctx).lock_engine().tracked_cell_count(), 0);
    rig.report(AGREED, &[3]);
    rig.settled().await;
    assert!(rig.cells(AGREED).is_empty(), "nothing new either");
    assert_eq!(rig.ask(&[AGREED]).await.0, 403);
}

/// Without the UDM nothing is stored or given out. A history that is there stays until the UDM
/// answers.
#[tokio::test]
async fn without_the_udm_nothing_is_granted() {
    let rig = Rig::new().await;
    rig.udm.fail(true);
    rig.report(AGREED, &[1]);
    rig.settled().await;
    assert!(rig.cells(AGREED).is_empty());
    assert_eq!(rig.ask(&[AGREED]).await, (403, NOT_GRANTED.into(), 0));

    rig.udm.fail(false);
    rig.gate.consents.age();
    rig.report(AGREED, &[2]);
    rig.settled().await;
    rig.udm.fail(true);
    rig.gate.consents.age();
    rig.gate.refresh(&rig.ctx).await;
    assert_eq!(rig.ask(&[AGREED]).await.0, 403);
    assert_eq!(rig.cells(AGREED), [2]);

    // Taken back in the meantime.
    rig.udm.set(AGREED, Value::Null);
    rig.udm.fail(false);
    rig.gate.consents.age();
    rig.gate.refresh(&rig.ctx).await;
    assert!(rig.cells(AGREED).is_empty());
}

#[test]
fn the_setting_is_a_boolean_and_off_when_absent() {
    let of = |yaml: &str| required_from_root(&serde_yaml::from_str(yaml).unwrap());
    assert_eq!(of("nwdaf: {}"), Ok(false));
    assert_eq!(of("nwdaf: {user_consent: {required: true}}"), Ok(true));
    assert_eq!(of("nwdaf: {user_consent: {required: false}}"), Ok(false));
    assert!(of("nwdaf: {user_consent: {required: sometimes}}").is_err());
}
