//! The geofence Session-AMBR policy (nextgsim#798, demo `d442f-geofence-policy`).
//! Cargo feature `demo-d442f-geofence-policy`, off by default, and active only
//! with the demo block.
//!
//! An AF that learns from the sensing function that a drone entered a no-fly
//! area creates an application session on the drone's PDU session
//! (Npcf_PolicyAuthorization_Create, TS 29.514 §4.2.2.2) with the configured
//! `afAppId` and no media component. While such an app session exists, this PCF
//! caps the session's Session-AMBR ([`crate::ambr_override`]); when the last one
//! is deleted (§4.2.4.2) the cap goes. The SMF is told in an
//! `Npcf_SMPolicyControl_UpdateNotify` (TS 29.512 §4.2.3.2).
//!
//! What the cap is, and that an `afAppId` selects it, is **PCF local policy**: no
//! 3GPP text ties a Session-AMBR to an area.
//!
//! # Modes
//!
//! - `restrict`: as above.
//! - `observe`: the app sessions are logged and nothing is capped (the baseline).
//!
//! # One decision at a time
//!
//! The cap follows from the app sessions that exist (`settle`), never from
//! the order of requests, so a repeated create changes nothing and the last delete
//! lifts it. One task per PDU session (`drive`) then tells the SMF, each
//! decision only after the previous one was answered. A delete that arrives while
//! the cap's notify is still unanswered is therefore sent after it, and a late
//! retry of the cap cannot overtake the restore.
//!
//! The cap is recorded with the session and the record is cleared only once the SMF
//! confirmed the uncapped decision (nextgcore#1453), so a pcfd restart finds it:
//!
//! - with this demo in `restrict`, each restored app session with the configured
//!   `afAppId`, on a restored SM policy association, caps its session again
//!   (`reinstate_after_restart`);
//! - otherwise [`crate::sbi_path::pcf_restore_demo_capped_sessions`] restores the
//!   subscribed value, as for any demo.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use serde::Deserialize;
use tokio::sync::Notify;

use crate::ambr_override::{self, Cap};
use crate::context::{pcf_self, DemoAmbrCap, PcfApp, PcfSess};
use crate::sbi_path::{PostedDecision, RestoreRetry};
use crate::sm_policy_build::parse_bitrate;

/// The demo key (nextgsim#458 convention).
pub const DEMO_KEY: &str = "d442f-geofence-policy";
/// The mode that caps.
pub const RESTRICT: &str = "restrict";
/// The mode that only logs.
pub const OBSERVE: &str = "observe";

/// What pcfd registers under the feature.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: &[RESTRICT, OBSERVE],
    requires: &[],
};

/// The lowest cap accepted, bits per second: below it the UE could not keep a
/// signalling-sized flow up, and a mistyped unit is more likely than intent.
pub const MIN_CAP_BPS: u64 = 64_000;

/// The `pcf.geofence_policy` block, as written. Unknown fields fail start-up.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct PolicyYaml {
    af_app_id: String,
    ambr_cap: CapYaml,
}

/// `ambr_cap`: a TS 29.571 `BitRate` per direction, e.g. `1 Mbps`.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct CapYaml {
    uplink: String,
    downlink: String,
}

/// The resolved settings.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// The `afAppId` (TS 29.514 `AppSessionContextReqData`) that selects the cap.
    pub af_app_id: String,
    pub cap: Cap,
    /// How an unanswered decision is retried. Not configurable; tests shorten it.
    pub retry: RestoreRetry,
}

/// The `pcf.geofence_policy` block of a config root. `Ok(None)` when absent.
pub fn settings_from_root(root: &serde_yaml::Value) -> Result<Option<Settings>, String> {
    let Some(block) = root.get("pcf").and_then(|p| p.get("geofence_policy")) else {
        return Ok(None);
    };
    let y: PolicyYaml =
        serde_yaml::from_value(block.clone()).map_err(|e| format!("pcf.geofence_policy: {e}"))?;
    if y.af_app_id.trim().is_empty() {
        return Err("pcf.geofence_policy.af_app_id must not be empty".into());
    }
    let rate = |direction: &str, text: &str| match parse_bitrate(text) {
        Some(bps) if bps >= MIN_CAP_BPS => Ok(bps),
        Some(bps) => Err(format!(
            "pcf.geofence_policy.ambr_cap.{direction}: {text:?} is {bps} bps, below the \
             minimum {MIN_CAP_BPS} bps"
        )),
        None => Err(format!(
            "pcf.geofence_policy.ambr_cap.{direction}: {text:?} is not a bit rate such as \
             \"1 Mbps\""
        )),
    };
    Ok(Some(Settings {
        cap: Cap {
            uplink_bps: rate("uplink", &y.ambr_cap.uplink)?,
            downlink_bps: rate("downlink", &y.ambr_cap.downlink)?,
        },
        af_app_id: y.af_app_id,
        retry: RestoreRetry::DEFAULT,
    }))
}

/// The policy in force: the settings, and whether it caps (`restrict`).
#[derive(Debug, Clone)]
struct Active {
    settings: Settings,
    restrict: bool,
}

/// `None`: the demo is off.
static ACTIVE: RwLock<Option<Arc<Active>>> = RwLock::new(None);

fn active() -> Option<Arc<Active>> {
    ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Put `settings` in force in `mode`, or switch the policy off.
pub fn install(policy: Option<(Settings, &str)>) {
    *ACTIVE.write().unwrap_or_else(|e| e.into_inner()) = policy.map(|(settings, mode)| {
        Arc::new(Active {
            settings,
            restrict: mode == RESTRICT,
        })
    });
}

/// Start-up: with the demo active, resolve its block and put it in force. An active
/// demo with no (or a bad) block fails start-up.
pub fn init(root: &serde_yaml::Value) -> Result<(), String> {
    let Some(mode) = nextgcore_demo::active_mode(DEMO_KEY) else {
        return Ok(());
    };
    let settings = settings_from_root(root)?.ok_or_else(|| {
        format!(
            "demo {DEMO_KEY} is active but pcf.geofence_policy is absent: no afAppId and no cap"
        )
    })?;
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "geofence: on (mode={mode}; afAppId={:?}, cap {}/{} bps)",
        settings.af_app_id,
        settings.cap.uplink_bps,
        settings.cap.downlink_bps
    );
    install(Some((settings, mode)));
    Ok(())
}

/// The `afAppId` of an `AppSessionContextReqData`. Anything but a non-empty string
/// is none: this demo must not refuse a request the PCF otherwise accepts.
pub fn af_app_id_of(req_root: &serde_json::Value) -> Option<String> {
    req_root
        .get("afAppId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn is_geofence(app: &PcfApp, a: &Active) -> bool {
    app.af_app_id.as_deref() == Some(a.settings.af_app_id.as_str())
}

/// What [`settle`] did to the cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// It is in force now, and was not.
    Capped,
    /// It was in force and stays.
    StillCapped,
    /// It was in force and is lifted.
    Lifted,
    /// There was none and there is none.
    Uncapped,
}

/// Held while a cap is derived from the app sessions, so the last derivation is
/// made from the last change.
static SETTLE: Mutex<()> = Mutex::new(());

fn holds_cap(sm_policy_id: &str) -> bool {
    ambr_override::held_by(DEMO_KEY)
        .iter()
        .any(|id| id == sm_policy_id)
}

/// Make the cap on `sess` what its app sessions say: in force while one of them
/// carries the configured `afAppId`.
fn settle(a: &Active, sess: &PcfSess) -> Settled {
    let _one = SETTLE.lock().unwrap_or_else(|e| e.into_inner());
    let pcf = pcf_self();
    let Ok(ctx) = pcf.read() else {
        return Settled::Uncapped;
    };
    let wanted = a.restrict
        && ctx
            .apps_of_sess(sess.id)
            .iter()
            .any(|app| is_geofence(app, a));
    let held = holds_cap(&sess.sm_policy_id);
    match (held, wanted) {
        (true, true) => Settled::StillCapped,
        (false, false) => Settled::Uncapped,
        (true, false) => {
            // The RECORD stays until the SMF confirms the uncapped decision.
            ambr_override::clear(&sess.sm_policy_id, DEMO_KEY);
            Settled::Lifted
        }
        (false, true) => {
            let cap = a.settings.cap;
            ctx.sess_modify(sess.id, |stored| {
                stored.demo_ambr_cap = Some(DemoAmbrCap {
                    writer: DEMO_KEY.to_string(),
                    uplink_bps: cap.uplink_bps,
                    downlink_bps: cap.downlink_bps,
                    generation: crate::context::next_demo_cap_generation(),
                })
            });
            ambr_override::set(&sess.sm_policy_id, DEMO_KEY, cap);
            // Released meanwhile: its removal forgot the cap before this set it.
            if ctx.sess_find_by_id(sess.id).is_none() {
                ambr_override::forget(&sess.sm_policy_id);
                return Settled::Uncapped;
            }
            Settled::Capped
        }
    }
}

fn session(sess_id: u64) -> Option<PcfSess> {
    pcf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.sess_find_by_id(sess_id))
}

/// ` ambr=<ul>/<dl> bps (subscribed <ul>/<dl> bps)`: the Session-AMBR now
/// authorised for `sess`, and what it is without the cap.
fn ambr_text(sess: &PcfSess) -> String {
    let Some((subscribed, effective)) = crate::sbi_path::session_ambr_with_and_without_cap(sess)
    else {
        return " ambr=unknown (no session data)".to_string();
    };
    format!(
        " ambr={}/{} bps (subscribed {}/{} bps)",
        effective.0, effective.1, subscribed.0, subscribed.1
    )
}

/// An app session was created and stored. True when it is this demo's in `restrict`,
/// and so the SMF is told by this module rather than by the caller.
pub fn on_app_created(app: &PcfApp) -> bool {
    let Some(a) = active().filter(|a| is_geofence(app, a)) else {
        return false;
    };
    let Some(sess) = session(app.sess_id) else {
        return false;
    };
    let settled = settle(&a, &sess);
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "geofence: action={} app_session={} sm_policy_id={}{}{}",
        if a.restrict { RESTRICT } else { OBSERVE },
        app.app_session_id,
        sess.sm_policy_id,
        ambr_text(&sess),
        if settled == Settled::StillCapped {
            " already in force"
        } else {
            ""
        }
    );
    if !a.restrict {
        return false;
    }
    tell_smf(&a, &sess);
    true
}

/// An app session was removed from the context.
pub fn on_app_deleted(app: &PcfApp) {
    let Some(a) = active().filter(|a| is_geofence(app, a)) else {
        return;
    };
    // Gone with its PDU session: the cap went with it.
    let Some(sess) = session(app.sess_id) else {
        return;
    };
    let settled = settle(&a, &sess);
    let action = match settled {
        _ if !a.restrict => OBSERVE,
        Settled::Lifted => "restore",
        Settled::Capped | Settled::StillCapped => "keep",
        Settled::Uncapped => "none",
    };
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "geofence: action={action} app_session={} deleted sm_policy_id={}{}",
        app.app_session_id,
        sess.sm_policy_id,
        ambr_text(&sess)
    );
    if settled == Settled::Lifted {
        tell_smf(&a, &sess);
    }
}

/// An app session was modified: a PATCH may set, replace or remove its `afAppId`
/// (TS 29.514 Table 5.6.2.5-1), and the cap follows. The body is a JSON Merge Patch
/// (§4.2.3.2, RFC 7396): absent leaves the ID, `null` removes it. A value that is no
/// ID replaces it by none, as at the create.
pub fn on_app_modified(app_id: u64, req_root: &serde_json::Value) {
    if req_root.get("afAppId").is_none() {
        return;
    }
    let Some((before, app)) = pcf_self().read().ok().and_then(|ctx| {
        let before = ctx.app_find_by_id(app_id)?;
        let mut app = before.clone();
        app.af_app_id = af_app_id_of(req_root);
        ctx.app_update(&app);
        Some((before, app))
    }) else {
        return;
    };
    let Some(a) = active().filter(|a| is_geofence(&before, a) != is_geofence(&app, a)) else {
        return;
    };
    let Some(sess) = session(app.sess_id) else {
        return;
    };
    let settled = settle(&a, &sess);
    let action = match settled {
        _ if !a.restrict => OBSERVE,
        Settled::Capped => RESTRICT,
        Settled::StillCapped => "keep",
        Settled::Lifted => "restore",
        Settled::Uncapped => "none",
    };
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "geofence: action={action} app_session={} modified sm_policy_id={}{}",
        app.app_session_id,
        sess.sm_policy_id,
        ambr_text(&sess)
    );
    if matches!(settled, Settled::Capped | Settled::Lifted) {
        tell_smf(&a, &sess);
    }
}

/// App sessions went without a request (restored ownerless records lapsed, #1992):
/// lift every cap that has none left.
pub fn on_apps_lapsed() {
    let Some(a) = active() else {
        return;
    };
    for sm_policy_id in ambr_override::held_by(DEMO_KEY) {
        let sess = pcf_self()
            .read()
            .ok()
            .and_then(|ctx| ctx.sess_find_by_sm_policy_id(&sm_policy_id));
        if let Some(sess) = sess.filter(|sess| settle(&a, sess) == Settled::Lifted) {
            nextgcore_demo::demo_log!(
                info,
                DEMO_KEY,
                "geofence: action=restore reason=app-session-lapsed sm_policy_id={}{}",
                sess.sm_policy_id,
                ambr_text(&sess)
            );
            tell_smf(&a, &sess);
        }
    }
}

/// Start-up, after the durable state was restored and before
/// [`crate::sbi_path::pcf_restore_demo_capped_sessions`]: cap again every restored
/// session that still has one of this demo's app sessions, and tell the SMF, which
/// normally holds that decision already. A 404 from it (it has no such association)
/// drops the cap. Returns how many.
pub fn reinstate_after_restart() -> usize {
    let Some(a) = active().filter(|a| a.restrict) else {
        return 0;
    };
    let sessions = match pcf_self().read() {
        Ok(ctx) => ctx.sess_all(),
        Err(_) => return 0,
    };
    let mut n = 0;
    for sess in sessions {
        if settle(&a, &sess) != Settled::Capped {
            continue;
        }
        n += 1;
        nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "geofence: action=reinstate sm_policy_id={}{}",
            sess.sm_policy_id,
            ambr_text(&sess)
        );
        tell_smf(&a, &sess);
    }
    n
}

/// One session's running [`drive`] task.
struct Driver {
    /// The decision changed since the task last read it.
    changed: bool,
    wake: Arc<Notify>,
}

/// `sess_id` -> its task, while one runs.
static DRIVERS: Mutex<Option<HashMap<u64, Driver>>> = Mutex::new(None);

fn drivers() -> MutexGuard<'static, Option<HashMap<u64, Driver>>> {
    DRIVERS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Tell the SMF the decision now in force for `sess`: through the session's task
/// when one runs, else by starting one.
fn tell_smf(a: &Active, sess: &PcfSess) {
    let mut drivers = drivers();
    let map = drivers.get_or_insert_with(HashMap::new);
    if let Some(d) = map.get_mut(&sess.id) {
        d.changed = true;
        d.wake.notify_one();
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        log::error!("geofence: no runtime to tell the SMF with");
        return;
    };
    let wake = Arc::new(Notify::new());
    map.insert(
        sess.id,
        Driver {
            changed: false,
            wake: wake.clone(),
        },
    );
    handle.spawn(drive(sess.id, a.settings.retry, wake));
}

/// Drops the session's [`Driver`] entry if its task ends any other way than by
/// [`drive`] returning (a panic, a runtime going down), so that the next change
/// starts a new task instead of waking one that is gone.
struct Unfinished(Option<u64>);

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let (Some(sess_id), Some(map)) = (self.0, drivers().as_mut()) {
            map.remove(&sess_id);
        }
    }
}

/// Send the decision in force until the SMF answered the latest one, then end.
async fn drive(sess_id: u64, retry: RestoreRetry, wake: Arc<Notify>) {
    let mut unfinished = Unfinished(Some(sess_id));
    loop {
        deliver(sess_id, retry, &wake).await;
        let mut drivers = drivers();
        let map = drivers.get_or_insert_with(HashMap::new);
        if !map.get(&sess_id).is_some_and(|d| d.changed) {
            map.remove(&sess_id);
            unfinished.0 = None;
            return;
        }
    }
}

/// The rounds of one delivery: each reads the state afresh and waits for the SMF's
/// answer. A change of the decision during a wait ends the wait and starts the
/// rounds over.
async fn deliver(sess_id: u64, retry: RestoreRetry, wake: &Notify) {
    let mut wait = retry.first;
    let mut round = 0;
    loop {
        if let Some(d) = drivers().as_mut().and_then(|map| map.get_mut(&sess_id)) {
            d.changed = false;
        }
        // The session was released, and its cap with it.
        let Some(sess) = session(sess_id) else {
            return;
        };
        let id = &sess.sm_policy_id;
        // Read before the decision is built: a cap set or lifted after this has a
        // newer record or `changed`, so what is cleared below is only ever the
        // record this decision undoes.
        let capped = holds_cap(id);
        let recorded = sess.demo_ambr_cap.clone();
        match crate::sbi_path::post_current_decision(&sess, "geofence policy").await {
            Ok(PostedDecision::Delivered { sd, arp, ambr }) => {
                if let Ok(ctx) = pcf_self().read() {
                    ctx.sess_modify(sess_id, |stored| {
                        if !capped && stored.demo_ambr_cap == recorded {
                            stored.demo_ambr_cap = None;
                        }
                        stored.authorised_session_data = Some(sd);
                        stored.af_pcc_rules = crate::npcf_handler::af_rules_with_default_arp(
                            &stored.af_pcc_rules,
                            arp,
                        )
                        .0;
                    });
                }
                nextgcore_demo::demo_log!(
                    info,
                    DEMO_KEY,
                    "geofence: confirmed by the SMF sm_policy_id={id} cap={} ambr={}/{} bps",
                    if capped { "in-force" } else { "lifted" },
                    ambr.0,
                    ambr.1
                );
                return;
            }
            Ok(PostedDecision::Gone) => {
                ambr_override::clear(id, DEMO_KEY);
                if let Ok(ctx) = pcf_self().read() {
                    ctx.sess_modify(sess_id, |stored| {
                        if stored.demo_ambr_cap == recorded {
                            stored.demo_ambr_cap = None;
                        }
                    });
                }
                nextgcore_demo::demo_log!(
                    warn,
                    DEMO_KEY,
                    "geofence: the SMF has no association sm_policy_id={id}; the cap is dropped"
                );
                return;
            }
            Err(e) => nextgcore_demo::demo_log!(
                warn,
                DEMO_KEY,
                "geofence: sm_policy_id={id} decision not confirmed: {e} (round {round})"
            ),
        }
        round += 1;
        if round >= retry.rounds.max(1) {
            nextgcore_demo::demo_log!(
                error,
                DEMO_KEY,
                "geofence: sm_policy_id={id} decision undelivered after {round} rounds; its \
                 record is kept for the next change or start-up"
            );
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => wait = (wait * 2).min(retry.max),
            () = wake.notified() => {
                wait = retry.first;
                round = 0;
            }
        }
    }
}

/// Whether a task is telling the SMF about `sess_id` (tests wait for its end).
#[cfg(test)]
pub(crate) fn is_driving(sess_id: u64) -> bool {
    drivers()
        .as_ref()
        .is_some_and(|map| map.contains_key(&sess_id))
}

#[cfg(test)]
#[path = "geofence_policy_tests.rs"]
mod tests;
