//! The ACR management events (`eees-acrmgntevent`, TS 29.558 §5.8) this EES observes
//! itself, and to whom they are sent (#3034, #3035).
//!
//! - `ACT_START_STOP`: an ACR Initiate asks for the S-EAS to be told to start the
//!   context transfer to the T-EAS, or to stop the one to the previous T-EAS
//!   (TS 24.558 §5.5.2.3.2 c), TS 23.558 §8.6.3.2.3).
//! - `ACR_SELECTION`: an EEC announces the ACR scenarios it selected, or has the EES
//!   select them.
//!
//! The other events need the core network (the user plane path or the location of the
//! UE), which this EES does not monitor. A subscription to them is refused, or, next to
//! an event above, reported in `failEventReports`.

use serde_json::{json, Value};

use crate::acr::AcrInitReq;
use crate::capabilities::EasInfoProvReq;
use crate::context::{ees_self, EesContext, Owned};
use crate::served::Actor;
use crate::services::{AcrMgntEventReport, AcrMgntEventsNotification, AcrMgntEventsSubscription};
use crate::types::EndPoint;

pub const ACT_START_STOP: &str = "ACT_START_STOP";
pub const ACR_SELECTION: &str = "ACR_SELECTION";

/// Whether this EES can observe `event`.
pub fn observed(event: &str) -> bool {
    [ACT_START_STOP, ACR_SELECTION].contains(&event)
}

/// The `AcrMgntEventFailureCode` (TS 29.558 Table 8.6.5.3.6-1) of an event that is not
/// observed.
fn failure_code(event: &str) -> &'static str {
    match event {
        "UP_PATH_CHG" | "ACR_MONITORING" | "ACR_FACILITATION" => {
            "3GPP_UP_PATH_CHANGE_MON_NOT_AVAILABLE"
        }
        "OUT_OF_SERVICE_AREA" => "3GPP_SERVICE_AREA_MON_NOT_AVAILABLE",
        _ => "OTHER_REASONS",
    }
}

/// Keep the observed events of `sub` and list the others in `failEventReports`. False
/// when none is left: such a subscription would never be notified.
pub fn keep_observed(sub: &mut AcrMgntEventsSubscription) -> bool {
    let (kept, failed): (Vec<_>, Vec<_>) = std::mem::take(&mut sub.event_subscs)
        .into_iter()
        .partition(|e| observed(&e.event));
    let failed: Vec<Value> = failed
        .iter()
        .map(|e| json!({"event": e.event, "failureCode": failure_code(&e.event)}))
        .collect();
    sub.fail_event_reports = (!failed.is_empty()).then_some(failed);
    sub.event_subscs = kept;
    !sub.event_subscs.is_empty()
}

impl EesContext {
    /// The registered EAS `eas_id` and/or at `at`, if they name exactly one: its
    /// `easId` and endpoint.
    fn the_eas(&self, eas_id: Option<&str>, at: Option<&EndPoint>) -> Option<(String, EndPoint)> {
        if eas_id.is_none() && at.is_none() {
            return None;
        }
        let mut found = self.live_eas().into_iter().filter(|(_, id, end_pt)| {
            eas_id.is_none_or(|wanted| wanted == id)
                && at.is_none_or(|at| end_pt.shares_address(at))
        });
        let (_, id, end_pt) = found.next()?;
        found
            .all(|(_, other, at)| other == id && at.shares_address(&end_pt))
            .then_some((id, end_pt))
    }

    /// The subscriptions to `event` of the EAS `eas_id`, made by the consumer that
    /// registered it (at `at`, if given): the ID and the callback of each.
    fn acrmgnt_subscribers(
        &self,
        event: &str,
        eas_id: &str,
        at: Option<&EndPoint>,
    ) -> Vec<(String, String)> {
        self.acrmgnt_subs()
            .into_iter()
            .filter(|(_, sub)| sub.eas_id == eas_id)
            .filter(|(_, sub)| sub.event_subscs.iter().any(|e| e.event == event))
            .filter(|(id, _)| {
                let owner = Actor::owner(self.owner_of(Owned::AcrMgntSubscription, id));
                self.own_endpoints(&owner, eas_id)
                    .iter()
                    .any(|own| at.is_none_or(|at| own.shares_address(at)))
            })
            .map(|(id, sub)| (id, sub.notification_destination))
            .collect()
    }
}

/// Send `reports` to `subscribers`. No lock on the context is held here.
fn send(subscribers: Vec<(String, String)>, reports: &[AcrMgntEventReport]) {
    for (subp_id, uri) in subscribers {
        let notif = AcrMgntEventsNotification {
            subp_id,
            event_reports: reports.to_vec(),
        };
        match serde_json::to_value(&notif) {
            Ok(body) => crate::notifier::enqueue(uri, body, "AcrMgntEventsNotification"),
            Err(e) => log::error!("AcrMgntEventsNotification not encoded: {e}"),
        }
    }
}

fn now() -> Option<String> {
    Some(crate::types::epoch_to_rfc3339(crate::types::now_epoch()))
}

/// An ACR Initiate was accepted: tell the S-EAS what it asks for. An EAS that cannot be
/// told is logged; the Initiate stands (TS 24.558 defines no answer for it).
pub fn initiated(req: &AcrInitReq) {
    let stop = (req.prev_eas_notif_ind == Some(true))
        .then_some(req.prev_t_eas_endpoint.as_ref())
        .flatten();
    let start = req.eas_notif_ind.then_some(&req.t_eas_endpoint);
    if stop.is_none() && start.is_none() {
        return;
    }
    let mut ues: Vec<&str> = Vec::new();
    for ue in req.ue_id.iter().chain(req.ue_ids.iter().flatten()) {
        if !ues.contains(&ue.as_str()) {
            ues.push(ue);
        }
    }
    let report = |ue: &str, status: &str, peer: &EndPoint| AcrMgntEventReport {
        event: ACT_START_STOP.to_string(),
        time_stamp: now(),
        eas_end_point: Some(peer.clone()),
        act_status: Some(json!(status)),
        ac_id: req.ac_id.clone(),
        ue_id: Some(json!({ "gpsi": ue })),
        ..Default::default()
    };
    let mut reports = Vec::new();
    for ue in ues {
        reports.extend(stop.map(|peer| report(ue, "ACT_STOP", peer)));
        reports.extend(start.map(|peer| AcrMgntEventReport {
            acr_params: req.acr_params.clone(),
            ..report(ue, "ACT_START", peer)
        }));
    }
    if reports.is_empty() {
        log::warn!("ACR Initiate names no UE: the S-EAS is not told");
        return;
    }
    let subscribers = match ees_self().read() {
        Ok(ees) => match ees.the_eas(req.eas_id.as_deref(), req.s_eas_endpoint.as_ref()) {
            Some((eas_id, at)) => ees.acrmgnt_subscribers(ACT_START_STOP, &eas_id, Some(&at)),
            None => Vec::new(),
        },
        Err(_) => Vec::new(),
    };
    if subscribers.is_empty() {
        log::warn!(
            "ACR Initiate: no registered S-EAS with an {ACT_START_STOP} subscription for easId={:?}, \
             so nobody is told to start or stop the context transfer",
            req.eas_id
        );
        return;
    }
    send(subscribers, &reports);
}

/// `scenarios` were selected for the AC of an EEC (TS 24.558 `EASInfoProvReq`): tell the
/// EASs it names. Only for the registered EEC `eecId` of `caller`, which gives the UE.
pub fn scenarios_selected(req: &EasInfoProvReq, scenarios: &[String], caller: &Actor) {
    let (Some(eec_id), Some(ac_id), Some(eas_ids)) =
        (&req.eec_id, &req.ac_id, req.sel_eas_ids.as_ref())
    else {
        return;
    };
    if scenarios.is_empty() {
        return;
    }
    let mut out = Vec::new();
    if let Ok(ees) = ees_self().read() {
        let mut own = ees.own_eec(caller, eec_id).into_iter();
        let Some(ue) = own.find_map(|r| r.ue_id) else {
            return;
        };
        for eas_id in eas_ids {
            let report = AcrMgntEventReport {
                event: ACR_SELECTION.to_string(),
                time_stamp: now(),
                ac_id: Some(ac_id.clone()),
                ue_id: Some(json!({ "gpsi": ue })),
                sel_acr_scen: Some(vec![
                    json!({"acrList": scenarios, "acId": ac_id, "ueId": ue}),
                ]),
                ..Default::default()
            };
            out.push((ees.acrmgnt_subscribers(ACR_SELECTION, eas_id, None), report));
        }
    }
    for (subscribers, report) in out {
        send(subscribers, &[report]);
    }
}
