//! User consent for the analytics of a UE's mobility (#2893).
//!
//! With `nwdaf.user_consent.required: true` the location of a UE is stored only when its user
//! agreed to the purpose `ANALYTICS` (TS 23.288 §6.2.2.2), as
//! [`nextgcore_sbi::user_consent`] reads it from the UDM. A report of a UE whose consent is not
//! known waits for the answer. When a consent is taken back, the history of that UE is deleted.
//!
//! The location subscription at the AMF is for any UE and stays; the reports of the other UEs
//! are dropped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::user_consent::{Consumer, UserConsents, ANALYTICS};
use serde_json::Value;

use crate::amf_mobility::LocationSample;
use crate::analytics::MAX_SAMPLES;
use crate::context::{nwdaf_self, NwdafContext};

/// The callback path segment before the token, one of
/// `nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS`.
pub const CALLBACK_SEGMENT: &str = "sdm-notify";

/// How often consents that are too old are read again.
const REFRESH: Duration = Duration::from_secs(30);

/// Questions to the UDM at the same time.
const PARALLEL: usize = 32;

/// `nwdaf.user_consent.required`: false when absent. Another value than a boolean fails
/// start-up.
pub fn required_from_root(root: &serde_yaml::Value) -> Result<bool, String> {
    let value = root
        .get("nwdaf")
        .and_then(|n| n.get("user_consent"))
        .and_then(|c| c.get("required"));
    match value {
        None | Some(serde_yaml::Value::Null) => Ok(false),
        Some(serde_yaml::Value::Bool(required)) => Ok(*required),
        Some(other) => Err(format!(
            "nwdaf.user_consent.required must be a boolean, got {other:?}"
        )),
    }
}

/// The consents, and the location reports that wait for one.
pub struct ConsentGate {
    consents: UserConsents,
    waiting: Mutex<HashMap<String, Vec<LocationSample>>>,
    asking: tokio::sync::Semaphore,
}

type Ctx = Arc<RwLock<NwdafContext>>;

/// Require the consent from now on.
pub fn require(ctx: &Ctx, nrf_uri: &str, sbi_base: &str) -> Arc<ConsentGate> {
    let nf_instance_id = read(ctx).nf_instance_id.clone();
    let base = sbi_base.trim_end_matches('/');
    let consumer = Consumer {
        nrf_uri: nrf_uri.to_string(),
        nf_type: NfType::Nwdaf,
        nf_instance_id,
        callback: format!("{base}/nnwdaf-callback/v1/{CALLBACK_SEGMENT}"),
        oauth2: crate::oauth2_client(),
    };
    let weak: Weak<RwLock<NwdafContext>> = Arc::downgrade(ctx);
    let gate = Arc::new(ConsentGate {
        consents: UserConsents::new(
            consumer,
            Box::new(move |supi, purposes| {
                if let Some(ctx) = weak.upgrade().filter(|_| purposes.contains(ANALYTICS)) {
                    read(&ctx).lock_engine().forget_ue(supi);
                    log::info!("ue-mobility: a consent was taken back, the history is deleted");
                }
            }),
        ),
        waiting: Mutex::default(),
        asking: tokio::sync::Semaphore::new(PARALLEL),
    });
    read(ctx).set_consent_gate(gate.clone());
    gate
}

/// Read consents again before they are too old, for the life of the process.
pub fn spawn_refresh(ctx: Ctx, gate: Arc<ConsentGate>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(REFRESH).await;
            gate.refresh(&ctx).await;
        }
    });
}

impl ConsentGate {
    async fn refresh(&self, ctx: &Ctx) {
        let in_use = |supi: &str| read(ctx).lock_engine().ue_cell_history(supi).is_some();
        self.consents.refresh(in_use).await;
    }

    /// Store `sample` if the user agreed. It waits when that is not known.
    pub fn take(self: &Arc<Self>, ctx: &Ctx, sample: LocationSample) {
        let supi = sample.supi.clone();
        let mut waiting = self.waiting();
        if let Some(samples) = waiting.get_mut(&supi) {
            if samples.len() >= MAX_SAMPLES {
                samples.remove(0);
            }
            samples.push(sample);
            return;
        }
        if self.consents.known(&supi, ANALYTICS).is_some() {
            return self.store(ctx, sample);
        }
        if waiting.len() >= read(ctx).lock_engine().max_tracked_ues() {
            log::warn!("ue-mobility: too many UEs wait for their consent, a report is dropped");
            return;
        }
        waiting.insert(supi.clone(), vec![sample]);
        drop(waiting);
        let (gate, ctx) = (self.clone(), ctx.clone());
        tokio::spawn(async move {
            {
                let _permit = gate.asking.acquire().await;
                gate.consents.granted(&supi, ANALYTICS).await;
            }
            let mut waiting = gate.waiting();
            for sample in waiting.remove(&supi).unwrap_or_default() {
                gate.store(&ctx, sample);
            }
        });
    }

    /// Store `sample` if the consent is there at this moment: a consent that is taken back is
    /// noted before the history is deleted, and both need the engine.
    fn store(&self, ctx: &Ctx, sample: LocationSample) {
        let guard = read(ctx);
        let mut engine = guard.lock_engine();
        if self.consents.known(&sample.supi, ANALYTICS) == Some(true) {
            sample.ingest(&mut engine);
        }
    }

    /// Those of `supis` whose users agreed.
    pub async fn granted(self: &Arc<Self>, supis: &[String]) -> Vec<String> {
        let asked: Vec<_> = supis
            .iter()
            .map(|supi| {
                let (gate, supi) = (self.clone(), supi.clone());
                tokio::spawn(async move {
                    if let Some(known) = gate.consents.known(&supi, ANALYTICS) {
                        return known.then_some(supi);
                    }
                    let _permit = gate.asking.acquire().await;
                    let granted = gate.consents.granted(&supi, ANALYTICS).await;
                    granted.then_some(supi)
                })
            })
            .collect();
        let mut granted = Vec::new();
        for one in asked {
            granted.extend(one.await.ok().flatten());
        }
        granted
    }

    fn waiting(&self) -> MutexGuard<'_, HashMap<String, Vec<LocationSample>>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn read(ctx: &Ctx) -> std::sync::RwLockReadGuard<'_, NwdafContext> {
    ctx.read().unwrap_or_else(|e| e.into_inner())
}

/// Whether `token` is in the callback URI that this process gave the UDM.
pub fn holds_callback_token(token: &str) -> bool {
    let gate = read(&nwdaf_self()).consent_gate();
    gate.is_some_and(|gate| gate.consents.holds_callback_token(token))
}

/// `POST /nnwdaf-callback/v1/sdm-notify/{token}`: Nudm_SDM_Notification. The answer does not
/// wait for the UDM.
pub fn handle_change(ctx: &Ctx, token: &str, request: &SbiRequest) -> SbiResponse {
    let gate = read(ctx).consent_gate();
    let Some(gate) = gate.filter(|g| g.consents.holds_callback_token(token)) else {
        return nextgcore_sbi::server::send_not_found(
            "no such subscription callback",
            Some("RESOURCE_URI_STRUCTURE_NOT_FOUND"),
        );
    };
    let body = request.http.content.as_deref().unwrap_or_default();
    match serde_json::from_str::<Value>(body) {
        Ok(notification) if notification["notifyItems"].is_array() => {
            tokio::spawn(async move { gate.consents.changed(&notification).await });
            SbiResponse::no_content()
        }
        _ => nextgcore_sbi::server::send_bad_request(
            "a ModificationNotification with notifyItems is required",
            Some("MANDATORY_IE_MISSING"),
        ),
    }
}

#[cfg(test)]
#[path = "user_consent_tests.rs"]
mod tests;
