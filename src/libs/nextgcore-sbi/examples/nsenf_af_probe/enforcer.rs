//! The AF's geofence policy at work (nextgsim#798): it feeds
//! [`geofence::Geofence`] the Notifies and the truth, and keeps one
//! Npcf_PolicyAuthorization application session (TS 29.514) while the drone is
//! restricted.
//!
//! Two tasks. `decide` judges; `keep` sends, one request at a time: a LEAVING
//! while the create is unanswered is carried out after its answer, when the id to
//! delete is known. Transport errors and 5xx are tried again until the wish
//! changes; a 4xx is not. **Not covered:** a create whose answer is lost leaves an
//! app session whose id the AF never learns.

use super::geofence::{Area, Decision, Geofence, Origin, Reject};
use super::{cause_of, now_ms, Peer, Shared, TruthTail};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// The Npcf_PolicyAuthorization application sessions (TS 29.514 §5.1).
pub const APP_SESSIONS: &str = "/npcf-policyauthorization/v1/app-sessions";
/// The AF's `notifUri` under `--notify-base`; the PCF POSTs to its `/terminate`.
pub const NOTIF_PATH: &str = "/npcf";
/// How long the end of the run waits for the app session's delete.
const END_WAIT: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_millis(250);
const RETRY_FIRST: Duration = Duration::from_millis(500);
const RETRY_MAX: Duration = Duration::from_secs(5);

/// The `--geofence-*` flags.
#[derive(Debug, Clone)]
pub struct Settings {
    pub pcf: (String, u16),
    /// The address itself, or `@file`, read at each create: the UE may get its
    /// address after this AF starts.
    pub ue_ipv4: String,
    pub af_app_id: String,
    pub origin: Origin,
    pub area: Area,
    pub gate_m: f64,
    pub hold: Duration,
}

impl Settings {
    fn ue_ipv4(&self) -> Result<String, String> {
        let text = match self.ue_ipv4.strip_prefix('@') {
            Some(path) => std::fs::read_to_string(path)
                .map_err(|e| format!("the UE address file is unreadable: {e}"))?,
            None => self.ue_ipv4.clone(),
        };
        let text = text.trim();
        text.parse::<std::net::Ipv4Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| format!("{text:?} is not an IPv4 address"))
    }
}

/// What the Notify listener passes on.
#[derive(Debug)]
pub enum Input {
    Report(Value),
    Event {
        direction: &'static str,
        object: String,
    },
    /// The PCF ended the app session.
    Terminated,
    /// The run ends, and why.
    End(&'static str),
}

/// The app session the AF holds, shared with the listener.
pub type Held = Arc<Mutex<Option<String>>>;

/// Answer `{notifUri}/terminate` (TS 29.514 §4.2.5.3): 204 for the app session the
/// AF holds, whose Delete follows at once; 404 for any other.
pub fn on_terminate(
    held: &Held,
    inputs: &mpsc::UnboundedSender<Input>,
    content: Option<&str>,
) -> SbiResponse {
    let named = content
        .and_then(|c| serde_json::from_str::<Value>(c).ok())
        .and_then(|v| {
            v.get("termCause")?.as_str()?;
            let uri = v.get("resUri")?.as_str()?;
            Some(uri.rsplit('/').next()?.to_string())
        });
    let Some(named) = named else {
        return super::bad_request("a TerminationInfo needs termCause and resUri");
    };
    if held.lock().unwrap().as_deref() != Some(named.as_str()) {
        return SbiResponse::with_status(404);
    }
    let _ = inputs.send(Input::Terminated);
    SbiResponse::no_content()
}

/// The objects of an S-P report in the ENU plane. One without a readable id or
/// location is left out.
pub fn objects_of(report: &Value, origin: Origin) -> Vec<(u64, [f64; 2])> {
    let objects = report["objects"].as_array().map_or(&[][..], Vec::as_slice);
    objects
        .iter()
        .filter_map(|o| {
            let id = o["objectId"].as_str()?.parse().ok()?;
            let point = &o["location"]["point"];
            Some((
                id,
                origin.enu(point["lat"].as_f64()?, point["lon"].as_f64()?),
            ))
        })
        .collect()
}

/// Judge until [`Input::End`]. True when no app session is left behind.
pub async fn run(
    settings: Settings,
    truth: PathBuf,
    pcf: Peer,
    notify_base: String,
    shared: Arc<Shared>,
    held: Held,
    mut inputs: mpsc::UnboundedReceiver<Input>,
) -> bool {
    let (wish, wishes) = watch::channel(false);
    let keeper = tokio::spawn(keep(
        settings.clone(),
        pcf,
        format!("{notify_base}{NOTIF_PATH}"),
        shared.clone(),
        held.clone(),
        wishes,
    ));
    let mut fence = Geofence::new(
        settings.area.clone(),
        settings.gate_m,
        settings.hold.as_millis() as u64,
    );
    let mut tail = TruthTail::new(&truth);
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    println!(
        "AF: GEOFENCE on afAppId={} hold={} s gate={} m (which object is the drone comes from the \
         simulated ground truth: non-normative)",
        settings.af_app_id,
        settings.hold.as_secs_f64(),
        settings.gate_m
    );
    let ended = loop {
        let input = tokio::select! {
            i = inputs.recv() => match i {
                Some(i) => Some(i),
                None => break "stopping",
            },
            _ = tick.tick() => None,
        };
        for p in tail.read_new() {
            fence.truth(p.t_ms, [p.x, p.y]);
        }
        let now = now_ms();
        let decisions = match input {
            None => fence.tick(now),
            Some(Input::Report(body)) => fence.report(now, &objects_of(&body, settings.origin)),
            Some(Input::Event { direction, object }) => match object.parse() {
                Ok(id) if direction == "ENTERING" => fence.entering(now, id),
                Ok(id) => {
                    let out = fence.leaving(now, id);
                    if out.is_empty() && !fence.is_restricted() {
                        println!("AF: GEOFENCE LEAVING obj={id} no app session");
                    }
                    out
                }
                Err(_) => Vec::new(),
            },
            Some(Input::Terminated) => {
                fence.forget();
                lift(&shared, "terminated", None);
                Vec::new()
            }
            Some(Input::End(why)) => break why,
        };
        for d in decisions {
            log_decision(&shared, d);
        }
        wish.send_if_modified(|w| {
            std::mem::replace(w, fence.is_restricted()) != fence.is_restricted()
        });
    };
    if fence.is_restricted() {
        lift(&shared, ended, None);
    }
    let _ = wish.send(false);
    drop(wish);
    let clean =
        tokio::time::timeout(END_WAIT, keeper).await.is_ok() && held.lock().unwrap().is_none();
    if !clean {
        eprintln!(
            "WARN AF: GEOFENCE app session NOT deleted: the PCF keeps the restriction until the \
             PDU session is released"
        );
    }
    println!(
        "AF: GEOFENCE ended entering={} rejected={} clean={clean}",
        fence.entering, fence.rejected
    );
    shared.action(
        json!({"action": "geofence-ended", "entering": fence.entering,
                         "rejected": fence.rejected, "clean": clean}),
    );
    clean
}

fn lift(shared: &Shared, reason: &str, object: Option<u64>) {
    let obj = object.map(|o| format!(" obj={o}")).unwrap_or_default();
    println!("AF: GEOFENCE lift reason={reason}{obj}");
    shared.action(json!({"action": "geofence-lift", "reason": reason,
                         "object": object.map(|o| o.to_string())}));
}

fn log_decision(shared: &Shared, d: Decision) {
    match d {
        Decision::Restrict { object, distance_m } => {
            println!("AF: GEOFENCE restrict obj={object} distance={distance_m:.1} m");
            shared.action(
                json!({"action": "geofence-restrict", "object": object.to_string(),
                                 "distanceM": distance_m}),
            );
        }
        Decision::Lift { object, why } => lift(shared, why.label(), Some(object)),
        Decision::Rebind { from, to } => {
            println!("AF: GEOFENCE rebind obj={from} -> obj={to}");
            shared.action(
                json!({"action": "geofence-rebind", "from": from.to_string(),
                                 "to": to.to_string()}),
            );
        }
        Decision::Reject { object, why } => {
            let (reason, distance) = match why {
                Reject::NotTheDrone { distance_m } => ("not-the-drone", Some(distance_m)),
                Reject::NoTruth => ("no-truth", None),
                Reject::Unlisted => ("unlisted", None),
            };
            let far = distance
                .map(|m| format!(" distance={m:.1} m"))
                .unwrap_or_default();
            println!("AF: GEOFENCE reject ENTERING obj={object} reason={reason}{far}");
            shared.action(
                json!({"action": "geofence-reject", "object": object.to_string(),
                                 "reason": reason, "distanceM": distance}),
            );
        }
    }
}

/// Hold an app session while the wish is true. Ends when the wish is false for good
/// and none is held.
async fn keep(
    settings: Settings,
    pcf: Peer,
    notif_uri: String,
    shared: Arc<Shared>,
    held: Held,
    mut wishes: watch::Receiver<bool>,
) {
    let mut wait = RETRY_FIRST;
    loop {
        let wanted = *wishes.borrow_and_update();
        let app = held.lock().unwrap().clone();
        let again = match (wanted, app) {
            (true, None) => create(&settings, &pcf, &notif_uri, &shared, &held).await,
            (false, Some(id)) => delete(&pcf, &id, &shared, &held).await,
            _ => false,
        };
        if again {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                changed = wishes.changed() => if changed.is_err() {
                    // The run is ending: a delete is still tried again.
                    tokio::time::sleep(RETRY_FIRST).await;
                },
            }
            wait = (wait * 2).min(RETRY_MAX);
            continue;
        }
        wait = RETRY_FIRST;
        // Closed only after the last wish, which was seen above.
        if wishes.changed().await.is_err() {
            return;
        }
    }
}

/// Whether to try again.
async fn create(
    settings: &Settings,
    pcf: &Peer,
    notif_uri: &str,
    shared: &Shared,
    held: &Held,
) -> bool {
    let outcome = match settings.ue_ipv4() {
        Err(e) => Err(e),
        Ok(ue) => {
            let body = json!({"ascReqData": {
                "afAppId": settings.af_app_id,
                "notifUri": notif_uri,
                "suppFeat": "0",
                "ueIpv4": ue,
            }});
            pcf.send(SbiRequest::post(APP_SESSIONS).with_body(body.to_string(), "application/json"))
                .await
        }
    };
    if let Some(id) = super::created_id(&outcome) {
        *held.lock().unwrap() = Some(id.clone());
        println!("AF: GEOFENCE app-session created id={id}");
        shared.action(json!({"action": "app-session-created", "appSession": id}));
        return false;
    }
    failed("create", &outcome, shared)
}

/// Whether to try again. A 404 is a success: there is no such app session.
async fn delete(pcf: &Peer, id: &str, shared: &Shared, held: &Held) -> bool {
    let outcome = pcf
        .send(
            SbiRequest::post(format!("{APP_SESSIONS}/{id}/delete"))
                .with_body("{}".to_string(), "application/json"),
        )
        .await;
    if let Ok(r) = outcome.as_ref().map(|r| r.status) {
        if (200..300).contains(&r) || r == 404 {
            *held.lock().unwrap() = None;
            println!("AF: GEOFENCE app-session deleted id={id} status={r}");
            shared.action(json!({"action": "app-session-deleted", "appSession": id, "status": r}));
            return false;
        }
    }
    failed("delete", &outcome, shared)
}

fn failed(what: &str, outcome: &Result<SbiResponse, String>, shared: &Shared) -> bool {
    let (status, cause, again) = match outcome {
        Ok(r) => (r.status.to_string(), cause_of(r), r.status >= 500),
        Err(e) => ("-".to_string(), e.clone(), true),
    };
    eprintln!(
        "WARN AF: GEOFENCE app-session {what} failed status={status} cause={cause} retry={again}"
    );
    shared.action(
        json!({"action": format!("app-session-{what}-failed"), "status": status,
                         "cause": cause, "retry": again}),
    );
    again
}
