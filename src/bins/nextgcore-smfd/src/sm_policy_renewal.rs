//! A new SM policy association for a session whose association the PCF does not have any more
//! (#4027).
//!
//! A PCF that restarted without its state answers 404 to an update of an association
//! (TS 29.512 Table 5.7.3-1). It has nothing for the session then: it would neither decide on
//! what the SMF reports nor notify a decision, for as long as the session is there. So the SMF
//! makes a new association, as at the establishment (TS 29.512 §4.2.2.1). What the PCF answers
//! is its whole policy (§4.2.6.1), so it takes the place of the old one. The usage that the lost
//! PCF had monitored starts anew with it, and the charging session goes on. Then the update goes
//! to the new association.
//!
//! It is one at a time for a session, and none within [`PAUSE`] of the last one: a PCF that
//! answers 404 again is not asked in a loop. The old association is not deleted at the PCF,
//! which does not have it.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nextgcore_sbi::callback_auth::CallbackToken;

use crate::context::PolicyBinding;
use crate::policy::{self, PccDecisions, PolicyDecision, RuleQosMon, SmPolicyCreateContext};
use crate::session_modification::update_binding;
use crate::sm_policy_association::SmPolicyAssociation;
use crate::udm::SubscribedSmData;
use crate::{lookup_policy_binding, pcf_selection, SmContextLock, SmContextLockMap};

/// The time after a try in which the session gets no other one.
const PAUSE: Duration = Duration::from_secs(60);

/// The last try for a session.
struct Tried {
    /// The ID of the association that the PCF did not have.
    lost: String,
    /// When it ended, or began while it runs.
    at: Instant,
}

/// The last tries, by session.
fn tried() -> MutexGuard<'static, HashMap<String, Tried>> {
    static TRIED: LazyLock<Mutex<HashMap<String, Tried>>> = LazyLock::new(Mutex::default);
    let mut all = TRIED.lock().unwrap_or_else(PoisonError::into_inner);
    all.retain(|_, t| t.at.elapsed() < PAUSE);
    all
}

fn locks() -> &'static SmContextLockMap {
    static LOCKS: LazyLock<SmContextLockMap> = LazyLock::new(Mutex::default);
    &LOCKS
}

/// The session that has the association `id`, or had it until it got a new one just now.
fn session_of(id: &str) -> Option<String> {
    let has_it = {
        let ctx = crate::context::smf_self();
        let ctx = ctx.read().ok()?;
        let bindings = ctx.policy_bindings.read().ok()?;
        let mut all = bindings.iter();
        all.find(|(_, b)| b.sm_policy_id.as_deref() == Some(id))
            .map(|(r, _)| r.clone())
    };
    has_it.or_else(|| {
        let all = tried();
        let mut all = all.iter();
        all.find(|(_, t)| t.lost == id).map(|(r, _)| r.clone())
    })
}

/// The association that the session of `lost`, which its PCF does not have, has instead: one
/// that is made now, or was just now. `None`: there is none.
pub(crate) async fn instead_of(lost: &SmPolicyAssociation) -> Option<SmPolicyAssociation> {
    let r = session_of(&lost.sm_policy_id)?;
    let lost = lost.sm_policy_id.clone();
    // Of its own, so that it is done also when the caller goes away.
    let renewal = tokio::spawn(async move {
        let _one = SmContextLock::acquire(locks(), &r).await;
        let now = lookup_policy_binding(&r)?.sm_policy()?;
        if now.sm_policy_id != lost {
            return Some(now);
        }
        if tried().contains_key(&r) {
            log::info!("ref={r}: SM policy {lost} is lost, but a new one was made just now");
            return None;
        }
        // Before the session has the new ID, so that `session_of` finds it by one of them.
        let try_now = || {
            let (lost, at) = (lost.clone(), Instant::now());
            tried().insert(r.clone(), Tried { lost, at });
        };
        try_now();
        let new = renew(&r, &lost).await;
        try_now();
        new
    });
    renewal.await.ok().flatten()
}

/// Whether the session `r` still has the association `lost`, and is not being released.
fn still_has(r: &str, lost: &str) -> Option<PolicyBinding> {
    lookup_policy_binding(r)
        .filter(|b| b.sm_policy_id.as_deref() == Some(lost) && b.release_command.is_none())
}

async fn renew(r: &str, lost: &str) -> Option<SmPolicyAssociation> {
    let held = still_has(r, lost)?;
    log::warn!("ref={r}: the PCF does not have SM policy {lost} any more: a new one is made");
    let token = CallbackToken::mint();
    let (decision, pcf) = match create(r, &held, &token).await {
        Ok(created) => created,
        Err(e) => {
            log::error!("ref={r}: no new SM policy for {lost}, the session keeps its QoS: {e}");
            return None;
        }
    };
    let new = SmPolicyAssociation::created(&decision, &pcf)?;

    let applying = SmContextLock::acquire(crate::policy_apply_locks(), r).await;
    let mut monitored = None;
    let mut now = still_has(r, lost);
    if now.is_some() {
        now = update_binding(r, |b| {
            put(b, &new, Some(token));
            monitored = Some(b.usage.starts_anew());
        });
    }
    let (Some(now), Some(monitored)) = (now, monitored) else {
        drop(applying);
        log::info!("ref={r}: the session ended meanwhile, and its new SM policy with it");
        crate::delete_unused_sm_policy(new).await;
        return None;
    };
    let mut decision = in_place_of(decision, &now.pcc_decisions);
    crate::redcap::cap_for(&now, &mut decision);
    let Ok(failures) = crate::apply_decision(r, &now, &decision).await else {
        // As before, so that the next update tries it again.
        let old = held.sm_policy()?;
        update_binding(r, |b| {
            put(b, &old, held.sm_policy_notify_token.clone());
            b.usage.goes_on(monitored);
        });
        drop(applying);
        crate::delete_unused_sm_policy(new).await;
        return None;
    };
    drop(applying);
    log::info!(
        "ref={r}: SM policy {} in place of {lost}: AMBR UL/DL={}/{} bps, 5QI={}, {} PCC rule(s)",
        new.sm_policy_id,
        decision.sess_ambr_ul_bps,
        decision.sess_ambr_dl_bps,
        decision.def_five_qi,
        decision.pcc_rules.len()
    );
    crate::spawn_pcc_rule_report(r, new.clone(), failures, Vec::new());
    lookup_policy_binding(r)?.sm_policy()
}

/// The create of the session `held` as it is now, at a PCF selected as at the establishment.
async fn create(
    r: &str,
    held: &PolicyBinding,
    token: &CallbackToken,
) -> Result<(PolicyDecision, policy::PcfIdentity), policy::PolicyError> {
    let wanted = pcf_selection::Wanted {
        supi: &held.supi,
        dnn: &held.dnn,
        sst: held.sst,
        sd: held.sd.as_deref(),
        plmn: policy::plmn_ref(&held.nsac_plmn),
        amf: Default::default(),
    };
    let pcfs = pcf_selection::pcfs_for(&wanted).await;
    let pcfs = pcfs.map_err(policy::PolicyError::NoPcf)?;
    let subscribed = subscribed(held);
    let request = SmPolicyCreateContext {
        supi: &held.supi,
        psi: held.psi,
        pdu_session_type: held.pdu_session_type,
        dnn: &held.dnn,
        sst: held.sst,
        sd: held.sd.as_deref(),
        ue: held.ue_address(),
        framed_routes: Some(&held.framed_routes.at_upf),
        notification_uri: &crate::sm_policy_notify_uri(r, token),
        subscribed: subscribed.as_ref(),
        // The create of the AMF is not what this comes from.
        origination_timestamp: None,
        gpsi: held.gpsi.as_deref(),
        pei: held.pei.as_deref(),
        access: Some(&held.access),
    };
    policy::sm_policy_create_at_one_of(&pcfs, &request).await
}

/// What the PCF was told last of the subscription, and what a DN-AAA server authorized.
fn subscribed(held: &PolicyBinding) -> Option<SubscribedSmData> {
    let told = held.told_pcf.clone().map(|told| SubscribedSmData {
        sess_ambr_ul_bps: told.sess_ambr.map(|(uplink, _)| uplink),
        sess_ambr_dl_bps: told.sess_ambr.map(|(_, downlink)| downlink),
        default_qos: told.default_qos,
        ..Default::default()
    });
    match &held.dn_aaa {
        Some(by) => by.authorization.over(told),
        None => told,
    }
}

fn put(b: &mut PolicyBinding, association: &SmPolicyAssociation, token: Option<CallbackToken>) {
    b.sm_policy_id = Some(association.sm_policy_id.clone());
    b.sm_policy_uri = association.sm_policy_uri.clone();
    b.sm_policy_pcf = association.pcf.clone();
    b.sm_policy_notify_token = token;
    if let Some(ethernet) = &mut b.ethernet {
        ethernet.is_told_of_none();
    }
}

/// `first`, the first decision for a session that has `held` until now: nothing of `held` stays
/// but what a PCF gives once for the whole session (TS 29.512 §4.2.2.3).
fn in_place_of(mut first: PolicyDecision, held: &PccDecisions) -> PolicyDecision {
    let new = &mut first.pcc_decisions;
    new.offline = held.offline.or(new.offline);
    new.online = held.online.or(new.online);
    if held.chf_address.is_some() {
        new.chf_address = held.chf_address.clone();
        new.second_chf_address = held.second_chf_address.clone();
    }
    new.counted_for_chf = held.counted_for_chf;

    // The QoS monitoring is held elsewhere, and changed by a delta.
    let monitoring = &mut first.qos_mon;
    monitoring.decs_cleared = true;
    monitoring.qos_monitoring_trigger.get_or_insert(false);
    monitoring.packet_delay_failure_report.get_or_insert(false);
    for (_, what) in &mut monitoring.rules {
        if *what == RuleQosMon::Unchanged {
            *what = RuleQosMon::RefsRemoved;
        }
    }
    let gone = held.pcc_rules.keys();
    let gone = gone.filter(|id| !new.pcc_rules.contains_key(*id));
    let gone = gone.map(|id| (id.clone(), RuleQosMon::Removed));
    monitoring.rules.extend(gone);
    first
}

/// Another try may be made at once.
#[cfg(test)]
pub(crate) fn forget_tries_for_test() {
    tried().clear();
}
