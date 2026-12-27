//! Location reporting (TS 23.502 §4.10, TS 38.413 §8.12): the AMF tells the gNB of each
//! connected UE which reports it needs, and takes the reports.

use super::*;
use crate::location_reporting::{
    take_direct_requests, Area, DirectRequest, LocationNeed, LocationNeeds,
};
use crate::ngap_asn1::location_reporting::{
    build_location_reporting_control_asn1, decode_location_report_asn1,
    decode_location_reporting_failure_asn1, LocationReport, LocationRequest, Presence,
};
use crate::ngap_asn1::NasTransportDecode;
use std::collections::btree_map::{BTreeMap, Entry};
use std::collections::BTreeSet;
use std::time::SystemTime;

/// LocationReportingReferenceID ::= INTEGER (1..64, ...), and maxnoofAoI.
const REFERENCE_IDS: std::ops::RangeInclusive<u8> = 1..=64;

/// A change of the subscriptions is applied to all connected UEs at most this often.
const NEEDS_INTERVAL: Duration = Duration::from_millis(100);

/// What the gNB of a UE was asked to report on this NG connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct RequestedReports {
    serving_cell: bool,
    areas: BTreeMap<u8, Area>,
    /// The UE is at another gNB since.
    ask_again: bool,
}

/// The UE was handed over. The target may not have the requests of the source.
pub(super) fn gnb_changed(s: &mut UeNasContext) {
    if let Some(asked) = &mut s.location_reports {
        asked.ask_again = true;
    }
}

impl RequestedReports {
    /// The requests that turn what was asked for into `need`.
    fn update(&mut self, need: &LocationNeed) -> Vec<LocationRequest> {
        let ask_again = std::mem::take(&mut self.ask_again);
        if *need == LocationNeed::default() {
            let asked = std::mem::take(self) != Self::default();
            return Vec::from_iter(asked.then_some(LocationRequest::Cancel));
        }
        let mut requests = Vec::new();
        self.areas.retain(|id, area| {
            let needed = need.areas.contains(area);
            if !needed {
                requests.push(LocationRequest::StopPresence(*id));
            }
            needed
        });
        let known: BTreeSet<Area> = self.areas.values().cloned().collect();
        let mut asked = if ask_again {
            self.areas.clone()
        } else {
            BTreeMap::new()
        };
        let mut new = need.areas.difference(&known).peekable();
        for id in REFERENCE_IDS {
            if let Entry::Vacant(free) = self.areas.entry(id) {
                let Some(area) = new.next() else { break };
                free.insert(area.clone());
                asked.insert(id, area.clone());
            }
        }
        // The AMF evaluates the areas past the last reference ID from the serving cell.
        let serving_cell = need.serving_cell || new.peek().is_some();
        if serving_cell && (!self.serving_cell || ask_again) {
            requests.push(LocationRequest::ServingCell);
        } else if !serving_cell && self.serving_cell {
            requests.push(LocationRequest::StopServingCell);
        }
        self.serving_cell = serving_cell;
        if !asked.is_empty() {
            requests.push(LocationRequest::Presence(asked.into_iter().collect()));
        }
        requests
    }
}

/// The location reporting work of the NGAP task.
#[derive(Default)]
pub(super) struct LocationReporting {
    needs: LocationNeeds,
    /// The state of the subscriptions that `needs` was made from.
    version: Option<u64>,
    applied_at: Option<Instant>,
    /// UEs whose gNB may have to be asked for something else.
    waiting: BTreeSet<u64>,
    /// Requests for one report, with the NG connection the gNB was asked on.
    direct: Vec<(DirectRequest, Option<(u64, u32)>)>,
}

fn has_context_at_gnb(s: &UeNasContext) -> bool {
    s.registered && !s.is_cm_idle() && s.is_bound() && s.initial_context_setup_response_received
}

impl NgapServer {
    /// The gNB of the UE got its UE context, or the UE is at another gNB.
    pub(super) fn location_reporting_due(&mut self, amf_ue_ngap_id: u64) {
        self.location_reporting.waiting.insert(amf_ue_ngap_id);
    }

    /// Whether the UE is being handed over.
    pub(super) fn handover_runs(&self, amf_ue_ngap_id: u64) -> bool {
        self.ho_preparations.contains_key(&amf_ue_ngap_id)
            || self.ho_commands.contains_key(&amf_ue_ngap_id)
            || self.handover_pending_target.contains_key(&amf_ue_ngap_id)
            || self.handover_target_assoc.contains_key(&amf_ue_ngap_id)
            || self.departures.contains_key(&amf_ue_ngap_id)
    }

    /// Ask the gNBs for the reports that are needed now. Called when messages were handled.
    pub(crate) async fn process_location_reporting(&mut self) {
        let now = self.now();
        let applied_lately = self
            .location_reporting
            .applied_at
            .is_some_and(|at| now.saturating_duration_since(at) < NEEDS_INTERVAL);
        if !applied_lately && self.read_location_needs() {
            self.location_reporting.applied_at = Some(now);
        }
        for amf_ue_ngap_id in std::mem::take(&mut self.location_reporting.waiting) {
            let amf_ue_ngap_id = self.ue_id_now(amf_ue_ngap_id);
            if let Err(e) = self.ask_for_location_reports(amf_ue_ngap_id).await {
                log::warn!("UE {amf_ue_ngap_id}: Location Reporting Control not sent: {e}");
            }
        }
        self.ask_for_direct_reports().await;
    }

    /// Read the subscriptions when they changed, and find the UEs this concerns.
    fn read_location_needs(&mut self) -> bool {
        let at = SystemTime::now();
        {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            let version = Some(ctx.event_subscriptions_version());
            let work = &mut self.location_reporting;
            if work.version == version && !work.needs.ended(at) {
                return false;
            }
            work.needs = ctx.location_needs(at);
            work.version = version;
        }
        let needs = &self.location_reporting.needs;
        let concerned = self.ue_auth_state.ids_matching(|s| {
            let asked = || s.location_reports.as_deref().cloned().unwrap_or_default();
            has_context_at_gnb(s) && !asked().update(&needs.of(&s.amf_ue)).is_empty()
        });
        self.location_reporting.waiting.extend(concerned);
        true
    }

    async fn ask_for_location_reports(&mut self, amf_ue_ngap_id: u64) -> Result<()> {
        if self.handover_runs(amf_ue_ngap_id) {
            self.location_reporting_due(amf_ue_ngap_id);
            return Ok(());
        }
        let needs = &self.location_reporting.needs;
        let asked = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            // Without a context at the gNB, its setup makes this due again.
            has_context_at_gnb(s).then(|| {
                let mut asked = s.location_reports.take().unwrap_or_default();
                let requests = asked.update(&needs.of(&s.amf_ue));
                s.location_reports = (*asked != RequestedReports::default()).then_some(asked);
                (s.association_id, s.ran_ue_ngap_id, requests)
            })
        });
        let Some(Some((association_id, ran_ue_ngap_id, requests))) = asked else {
            return Ok(());
        };
        for request in &requests {
            self.send_location_request(association_id, amf_ue_ngap_id, ran_ue_ngap_id, request)
                .await?;
        }
        Ok(())
    }

    async fn send_location_request(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        request: &LocationRequest,
    ) -> Result<()> {
        let pdu = build_location_reporting_control_asn1(amf_ue_ngap_id, ran_ue_ngap_id, request)
            .ok_or_else(|| anyhow::anyhow!("it did not encode"))?;
        self.send_to_association(association_id, &pdu).await?;
        let what = match request {
            LocationRequest::Direct => "one report".to_string(),
            LocationRequest::ServingCell => "each change of the serving cell".to_string(),
            LocationRequest::StopServingCell => "no more changes of the serving cell".to_string(),
            LocationRequest::Presence(areas) => format!("the presence in {} area(s)", areas.len()),
            LocationRequest::StopPresence(id) => format!("no more presence in area {id}"),
            LocationRequest::Cancel => "no more reports".to_string(),
        };
        log::info!("UE {amf_ue_ngap_id}: Location Reporting Control sent for {what}");
        Ok(())
    }

    /// Ask for the single reports somebody waits for. Several waits for one UE share one.
    async fn ask_for_direct_reports(&mut self) {
        let ues = &self.ue_auth_state;
        let new = take_direct_requests(|id| ues.contains(id));
        let mut open = std::mem::take(&mut self.location_reporting.direct);
        open.extend(new.into_iter().map(|request| (request, None)));
        open.retain(|(request, _)| !request.reply.is_closed());
        for i in 0..open.len() {
            let id = self.ue_id_now(open[i].0.amf_ue_ngap_id);
            open[i].0.amf_ue_ngap_id = id;
            if self.handover_runs(id) {
                continue;
            }
            let connection = self
                .ue_auth_state
                .with_mut(id, |s| {
                    has_context_at_gnb(s).then_some((s.association_id, s.ran_ue_ngap_id))
                })
                .flatten();
            // Not yet connected, or not any more: the wait ends by itself.
            let Some(connection) = connection else {
                continue;
            };
            if open[i].1 == Some(connection) {
                continue;
            }
            let asked = open
                .iter()
                .any(|(r, on)| r.amf_ue_ngap_id == id && *on == Some(connection));
            if !asked {
                let sent = self
                    .send_location_request(connection.0, id, connection.1, &LocationRequest::Direct)
                    .await;
                if let Err(e) = sent {
                    log::warn!("UE {id}: Location Reporting Control not sent: {e}");
                    continue;
                }
            }
            open[i].1 = Some(connection);
        }
        self.location_reporting.direct = open;
    }

    /// Answer the waits for a report about the UE.
    fn direct_report_ends(&mut self, amf_ue_ngap_id: u64, answer: Option<(AmfUe, bool)>) {
        let open = std::mem::take(&mut self.location_reporting.direct);
        for (request, asked_on) in open {
            if request.amf_ue_ngap_id == amf_ue_ngap_id && asked_on.is_some() {
                let _ = request.reply.send(answer.clone());
            } else {
                self.location_reporting.direct.push((request, asked_on));
            }
        }
    }

    /// The message, or `None` when it is answered with an Error Indication.
    async fn comprehended<T>(
        &mut self,
        association_id: u64,
        name: &str,
        decoded: NasTransportDecode<T>,
    ) -> Result<Option<T>> {
        let (message, report) = match decoded {
            NasTransportDecode::Proceed {
                message,
                error_indication,
            } => (Some(message), error_indication),
            NasTransportDecode::Reject(report) => (None, Some(report)),
            NasTransportDecode::Undecodable => {
                self.report_transfer_syntax_error(association_id, name)
                    .await?;
                return Ok(None);
            }
        };
        if let Some(report) = report {
            self.send_criticality_error_indication(association_id, &report)
                .await?;
        }
        Ok(message)
    }

    /// A LOCATION REPORT (TS 38.413 §8.12.3) of the gNB that serves the UE
    /// ([`Self::check_ue_association`] refuses another one).
    pub(super) async fn handle_location_report(
        &mut self,
        association_id: u64,
        data: &[u8],
    ) -> Result<()> {
        let decoded = decode_location_report_asn1(data);
        let Some(report) = self
            .comprehended(association_id, "Location Report", decoded)
            .await?
        else {
            return Ok(());
        };
        let id = report.amf_ue_ngap_id;
        let taken = self.ue_auth_state.with_mut(id, |s| {
            s.registered.then(|| {
                let moved = take_reported_location(s, &report);
                let verdicts: Vec<(Area, Presence)> = report
                    .presence
                    .iter()
                    .filter_map(|(id, p)| {
                        let asked = s.location_reports.as_ref()?;
                        Some((asked.areas.get(id)?.clone(), *p))
                    })
                    .collect();
                (s.amf_ue.clone(), moved, verdicts)
            })
        });
        let Some(Some((ue, moved, verdicts))) = taken else {
            log::warn!("Location Report for UE {id}, which is not registered: ignored");
            return Ok(());
        };
        log::debug!(
            "Location Report for UE {id}: a new location {moved}, {} area(s)",
            verdicts.len()
        );
        if moved {
            self.report_location_change(id);
        }
        crate::namf_server::fire_reported_presence(&ue, &|area| {
            let area = Area::of(area)?;
            let (_, presence) = verdicts.iter().find(|(a, _)| *a == area)?;
            Some(*presence)
        });
        if moved {
            crate::namf_server::fire_ues_in_area_report();
        }
        let current = report.location.is_some() && report.time_stamp.is_none();
        if report.direct || current {
            self.direct_report_ends(id, report.location.is_some().then_some((ue, current)));
        }
        Ok(())
    }

    /// A LOCATION REPORTING FAILURE INDICATION (TS 38.413 §8.12.2). It does not say which
    /// request failed. The gNB is not asked again on this connection unless the need changes,
    /// and the AMF goes on with the locations it learns otherwise.
    pub(super) async fn handle_location_reporting_failure(
        &mut self,
        association_id: u64,
        data: &[u8],
    ) -> Result<()> {
        let decoded = decode_location_reporting_failure_asn1(data);
        if let Some(failure) = self
            .comprehended(
                association_id,
                "Location Reporting Failure Indication",
                decoded,
            )
            .await?
        {
            log::warn!(
                "UE {}: the gNB on association {association_id} does not report the location as \
                 asked, cause (group, value) {:?}",
                failure.amf_ue_ngap_id,
                failure.cause
            );
            self.direct_report_ends(failure.amf_ue_ngap_id, None);
        }
        Ok(())
    }
}

/// Store the location of `report`, unless the AMF has a later one. Whether the UE is
/// somewhere else now.
fn take_reported_location(s: &mut UeNasContext, report: &LocationReport) -> bool {
    let Some(location) = &report.location else {
        return false;
    };
    if report
        .time_stamp
        .is_some_and(|then| then < s.amf_ue.ue_location_timestamp)
    {
        return false;
    }
    s.seed_location_baseline();
    let before = (s.amf_ue.nr_tai.clone(), s.amf_ue.nr_cgi.clone());
    apply_user_location(&mut s.amf_ue, location);
    if let Some(then) = report.time_stamp {
        s.amf_ue.ue_location_timestamp = then.min(s.amf_ue.ue_location_timestamp);
    }
    before != (s.amf_ue.nr_tai.clone(), s.amf_ue.nr_cgi.clone())
}
