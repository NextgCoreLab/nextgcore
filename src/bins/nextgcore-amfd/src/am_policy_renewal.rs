//! A new AM policy association for a UE whose association the PCF does not have any more
//! (#4027).
//!
//! A PCF that restarted without its state answers 404 to an update of an association
//! (TS 29.507 Table 5.7.3-1). It has nothing for the UE then: it would neither decide on a
//! change nor notify one, for as long as the UE is registered. So the AMF makes a new
//! association, as at the registration (TS 29.507 §4.2.2.1), and what the PCF answers takes the
//! place of the old decisions.
//!
//! It is one at a time for a UE, and none within [`PAUSE`] of the last one: a PCF that answers
//! 404 again is not asked in a loop. The old association is not deleted at the PCF, which does
//! not have it.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::message_priority::with_priority;
use serde_json::{json, Value};

use crate::am_policy::{self, AmPolicy, InUse};
use crate::context::{amf_self, PolicyAssociation, UecmGuami};
use crate::policy_end::{spawn_policy_end, PolicyKind};
use crate::sbi_path::{SbiError, SbiResult, SbiServiceType};

/// The time after a try in which the UE gets no other one.
const PAUSE: Duration = Duration::from_secs(60);

/// Whether `error` says that the PCF does not have the policy association.
pub(crate) fn is_lost(error: &SbiError) -> bool {
    matches!(error, SbiError::PeerStatus { status: 404, .. })
}

/// The place of a UE among those that get a new association now, or got one just now.
struct Place(String);

impl Place {
    fn all() -> MutexGuard<'static, HashMap<String, Option<Instant>>> {
        /// By SUPI, when the last try ended; `None` while it runs.
        static PLACES: LazyLock<Mutex<HashMap<String, Option<Instant>>>> =
            LazyLock::new(Mutex::default);
        PLACES.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(supi: &str) -> Option<Self> {
        let mut all = Self::all();
        all.retain(|_, ended| ended.is_none_or(|at| at.elapsed() < PAUSE));
        if all.contains_key(supi) {
            return None;
        }
        all.insert(supi.to_string(), None);
        Some(Self(supi.to_string()))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        Self::all().insert(std::mem::take(&mut self.0), Some(Instant::now()));
    }
}

/// Make a new AM policy association for the UE `supi`, whose association `lost` the PCF does
/// not have. `guami` is that of its registration, when the UE's record does not have it yet.
pub(crate) async fn renew(supi: &str, lost: &str, guami: Option<UecmGuami>) {
    let Some(_place) = Place::take(supi) else {
        log::info!("AM policy association {lost}: a new one is being made, or was just now");
        return;
    };
    let state = {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.ue_store().find_by_supi(supi)
    };
    let Some((_, state)) = state.filter(|(_, s)| s.holds_am_policy_association(lost)) else {
        return;
    };
    let ue = &state.amf_ue;
    let guami = guami.unwrap_or_else(|| crate::ngap_path::registered_uecm_guami(ue));
    let subscribed = ue.am_data.clone().unwrap_or_else(|| json!({}));
    let am_data = crate::sbi_path::parse_am_data(&subscribed, supi);
    let (mcc, mnc) = crate::ngap_path::plmn_mcc_mnc_strings(&ue.nr_tai.plmn_id);
    let create = || async {
        // An association whose answer is lost has a URI of its own, which is not served.
        let token = crate::sbi_path::new_callback_token();
        let uri = crate::sbi_path::am_policy_notification_uri(supi, Some(&token));
        let request = am_policy::create_request(ue, supi, &am_data, (&mcc, &mnc), &guami, &uri);
        let made = crate::sbi_path::call_pcf_am_policy_create(&pcf().await?, &request).await?;
        Ok((made, token))
    };
    let created = crate::sbi_path::retry_peer_update("AM policy create", create);
    match with_priority(state.sbi_priority(), created).await {
        Ok(((id, answer, pcf), token)) => {
            let policy = AmPolicy::of_answer(&answer, &ue.nr_tai);
            let made = PolicyAssociation {
                id: Some(id),
                notify_token: Some(token),
                pcf: Some(pcf),
                ..Default::default()
            };
            replace(supi, lost, &subscribed, made, policy);
        }
        Err(e) => log::warn!(
            "AM policy association {lost} is not at the PCF, and no new one was made: {e}"
        ),
    }
}

/// Forget the UE policy association `lost` of the UE `supi`, which the PCF does not have. The
/// next Registration Accept makes a new one (TS 23.502 §4.16.11).
pub(crate) fn forget_ue_policy(supi: &str, lost: &str) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    if let Some((id, _)) = ctx.ue_store().find_by_supi(supi) {
        ctx.ue_store()
            .with_mut(id, |state| state.forget_ue_policy_association(lost));
    }
}

/// The PCF for a new association, selected as at a registration.
async fn pcf() -> SbiResult<Producer> {
    let service = SbiServiceType::NpcfAmPolicyControl;
    if let Some(found) = crate::sbi_path::found_by_the_scp(service) {
        return Ok(found);
    }
    let (host, port) = crate::sbi_path::resolve_nf_endpoint_async(service).await?;
    Ok(Producer::At(host, port))
}

/// Put the association `made` in the place of `lost`, and report what is not as it was in the
/// create, when the subscription was `then`. If the UE does not hold `lost` any more, the new one
/// is ended: the UE deregistered, or registered again with an association of that registration.
fn replace(supi: &str, lost: &str, then: &Value, made: PolicyAssociation, policy: AmPolicy) {
    let id = made.id.clone().unwrap_or_default();
    let pcf = made.pcf.clone();
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let change = ctx.ue_store().find_by_supi(supi).and_then(|(ue_id, _)| {
        ctx.ue_store().with_mut(ue_id, |state| {
            if !state.holds_am_policy_association(lost) {
                return None;
            }
            let before = InUse::by(&state.amf_ue);
            state.replace_am_policy_association(made, policy);
            let ue = &mut state.amf_ue;
            let subscription = am_policy::subscription_change(then, ue);
            let seen = am_policy::observe(ue);
            Some((
                ue_id,
                before,
                InUse::by(ue),
                ue.clone(),
                [subscription, seen],
            ))
        })?
    });
    let Some((ue_id, before, now, ue, reports)) = change else {
        drop(ctx);
        log::info!("the UE does not need the new AM policy association {id}; it is ended");
        let _end = spawn_policy_end(PolicyKind::Am, id, pcf, None);
        return;
    };
    before.queue_changes(&ctx, ue_id, &now);
    drop(ctx);
    log::info!("UE {ue_id}: AM policy association {id} in the place of the lost {lost}");
    if before.restrictions_differ(&now) {
        crate::namf_server::fire_area_reachability(&ue);
    }
    for report in reports.into_iter().flatten() {
        am_policy::spawn_report(&ue, report);
    }
}
