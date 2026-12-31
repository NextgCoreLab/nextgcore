//! The subscribed slices of a registered UE change (#3912, TS 23.501 §5.15.5.2.2, TS 23.502
//! §4.2.4.2, TS 24.501 §5.4.4).
//!
//! The slices are selected as in a registration, from what the UE requested last. The UE gets
//! the result in a CONFIGURATION UPDATE COMMAND with the Network slicing indication, or in the
//! next REGISTRATION ACCEPT, and its gNB gets the new Allowed NSSAI with it. The SMF releases
//! the PDU sessions of a slice that is gone when the UE has answered, does not answer, or has
//! lost its connection. An idle UE is not paged for the command, but the release of a session
//! pages it.
//!
//! The UDM gives the slices a `provisioningTime` until the UE has acknowledged them. When it
//! has, the UDM gets that time back (TS 23.502 §4.2.4.2 step 2b, #3959), and the AMF takes it
//! out of the subscription that it holds. So slices with a time are news for the UE at each
//! registration, whatever happened to an earlier message: also after a restart, at another AMF,
//! and when the acknowledgement did not reach the UDM.

use std::collections::BTreeSet;

use super::registration_steps::{reselect_slices, Reselected};
use super::*;
use crate::configured_nssai::ConfiguredNssai;
use crate::slice_selection::{holds, Subscription};

/// The most selections that run at once.
const AT_ONCE: usize = 8;

/// How long one may take.
const SELECTION_TIME: Duration = Duration::from_secs(8);

/// What the UE is told, next to its Allowed NSSAI.
#[derive(Debug, Clone, Default)]
pub(super) struct SliceNews {
    pub(super) configured: Option<Box<ConfiguredNssai>>,
    pub(super) rejected_in_plmn: Vec<SNssai>,
    pub(super) rejected_in_area: Vec<SNssai>,
    /// The `provisioningTime` of the slices, if the UDM wants an acknowledgement.
    time: Option<String>,
}

impl SliceNews {
    /// Only that they changed, with what `ue` is subscribed to.
    fn of_subscription(ue: &AmfUe) -> Self {
        let knows_groups = ue.gmm_capability.nssrg;
        Self {
            configured: ConfiguredNssai::of_subscription(&subscription_of(ue), knows_groups),
            time: time_of(ue),
            ..Self::default()
        }
    }
}

/// The change of the subscribed slices of a UE, as far as something is left to do for it.
#[derive(Debug, Clone, Default)]
pub(crate) struct SliceChange {
    /// The slices are not selected yet from the subscription as it is.
    pub(super) due: bool,
    /// It grows with each change.
    count: u32,
    /// The `count` that a selection runs for.
    selecting: Option<u32>,
    pub(super) owed: Option<Box<SliceNews>>,
    /// What the message that waits for its COMPLETE has.
    pub(super) sent: Option<Box<SliceNews>>,
    /// The UE did not answer the command on this connection. It is told on the next one.
    silent: bool,
    /// The PDU sessions of the slices that are gone are to be released.
    pub(super) ends_sessions: bool,
    /// Now, and not first when the UE has answered.
    ends_now: bool,
    /// The NAS signalling connection is released after them, for the UE to register again.
    disconnects: bool,
}

impl SliceChange {
    /// Whether something of it has to outlive the AMF. The selection is then made again.
    pub(super) fn is_open(&self) -> bool {
        self.due || self.ends_sessions || self.owed.is_some() || self.sent.is_some()
    }

    /// Of a UE whose record was stored while it was open.
    pub(super) fn restored(is_open: bool) -> Self {
        Self {
            due: is_open,
            ..Self::default()
        }
    }
}

fn subscription_of(ue: &AmfUe) -> Subscription {
    let nssai = ue.am_data.as_ref().map(|data| &data["nssai"]);
    nssai.map(Subscription::from_json).unwrap_or_default()
}

/// Whether the UE is in its own PLMN, by its SUPI: one that came by a handover has no other
/// sign of it on its record.
fn is_at_home(ue: &AmfUe) -> bool {
    let (mcc, mnc) = plmn_mcc_mnc_strings(&ue.nr_tai.plmn_id);
    let imsi = ue.supi.as_deref().and_then(|s| s.strip_prefix("imsi-"));
    imsi.is_some_and(|imsi| imsi.starts_with(&format!("{mcc}{mnc}")))
}

/// The time of the subscribed slices that the UE has not acknowledged.
fn time_of(ue: &AmfUe) -> Option<String> {
    let time = &ue.am_data.as_ref()?["nssai"][PROVISIONING_TIME];
    time.as_str().map(str::to_string)
}

const PROVISIONING_TIME: &str = "provisioningTime";

impl UeNasContext {
    /// The record has other subscribed slices now.
    pub(crate) fn subscribed_slices_changed(&mut self) {
        self.slice_change.due = true;
        self.slice_change.count = self.slice_change.count.wrapping_add(1);
    }

    /// The UE came by a handover, and its subscription is known now (#3960). The AMF that it
    /// comes from may not have told it of a change: the UDM still marks one, or the UE has a
    /// slice that is not subscribed. That its slices are fewer than the subscribed ones is no
    /// sign: the NSSF, the area or the NSACF can be the reason. True when there is a change.
    ///
    /// The slices of a UE of another PLMN are not compared: it is allowed slices of this PLMN,
    /// and subscribed to those of its own. The other AMF does not say which is which.
    pub(super) fn arrived_with_a_slice_change(&mut self) -> bool {
        let ue = &mut self.amf_ue;
        let nssai = ue.am_data.as_ref().map(|data| &data["nssai"]);
        if !nssai.is_some_and(serde_json::Value::is_object) {
            return false;
        }
        let subscribed = subscription_of(ue).slices.into_iter().map(|x| x.s_nssai);
        let subscribed: Vec<SNssai> = subscribed.collect();
        let has_gone = is_at_home(ue) && ue.allowed_nssai.iter().any(|x| !holds(&subscribed, x));
        if time_of(ue).is_none() && !has_gone {
            return false;
        }
        // The other AMF does not say what the UE requested. Without that it would get the
        // default slices only.
        if ue.requested_nssai.is_empty() {
            ue.requested_nssai.clone_from(&ue.allowed_nssai);
        }
        self.subscribed_slices_changed();
        true
    }

    /// The message that told the UE has no COMPLETE.
    pub(super) fn slice_news_is_lost(&mut self, on_this_connection: bool) {
        let change = &mut self.slice_change;
        if let Some(sent) = change.sent.take() {
            change.owed.get_or_insert(sent);
            change.silent = on_this_connection;
            change.ends_now = true;
        }
    }

    /// The UE has answered it. What the UDM is to be told, for
    /// [`NgapServer::acknowledge_slices`].
    pub(super) fn slice_news_arrived(&mut self) -> Option<String> {
        let change = &mut self.slice_change;
        let news = change.sent.take()?;
        // Not when another command follows this one.
        change.ends_now = change.owed.is_none();
        change.disconnects = change.ends_now && self.amf_ue.no_slice_left;
        if news.time.is_some() && news.time == time_of(&self.amf_ue) {
            let nssai = self.amf_ue.am_data.as_mut().map(|data| &mut data["nssai"]);
            let nssai = nssai.and_then(serde_json::Value::as_object_mut);
            nssai.and_then(|nssai| nssai.remove(PROVISIONING_TIME));
        }
        news.time
    }

    /// A registration has selected the slices: only that they changed is still to be told, with
    /// the Configured NSSAI. What the registration rejects is on the record.
    pub(super) fn registration_selected_the_slices(&mut self) {
        self.amf_ue.no_slice_left = false;
        let change = &mut self.slice_change;
        let sent = change.sent.take();
        if change.owed.take().or(sent).is_some() {
            change.owed = Some(Box::new(SliceNews::of_subscription(&self.amf_ue)));
        }
    }

    /// The UDM says that the slices changed, and nothing else tells the UE. One that is
    /// registered for emergency services is not told.
    fn news_of_the_udm(&self) -> Option<Box<SliceNews>> {
        let emergency = crate::gmm_build::registration_type::EMERGENCY;
        if self.slice_change.due || self.amf_ue.registration_type == emergency {
            return None;
        }
        time_of(&self.amf_ue)?;
        Some(Box::new(SliceNews::of_subscription(&self.amf_ue)))
    }

    /// The REGISTRATION ACCEPT that is to be made says it.
    pub(super) fn accept_has_the_slice_news(&mut self) {
        let of_udm = self.news_of_the_udm();
        let change = &mut self.slice_change;
        let sent = change.sent.take();
        let Some(news) = change.owed.take().or(sent).or(of_udm) else {
            return;
        };
        let ue = &mut self.amf_ue;
        ue.slicing_subscription_changed = true;
        if ue.configured_nssai.is_none() {
            ue.configured_nssai.clone_from(&news.configured);
        }
        for (told, more) in [
            (&mut ue.rejected_nssai_in_plmn, &news.rejected_in_plmn),
            (&mut ue.rejected_nssai, &news.rejected_in_area),
        ] {
            for slice in more {
                if !holds(told, slice) {
                    told.push(slice.clone());
                }
            }
        }
        if let Some(configured) = ue.configured_nssai.take() {
            let subscription = subscription_of(ue);
            ue.configured_nssai = configured.without(&ue.rejected_nssai_in_plmn, &subscription);
        }
        change.sent = Some(news);
    }
}

/// What to do for a UE.
enum Next {
    Nothing,
    Later,
    Select,
    Tell(u64, u32),
    EndSessions(Option<(u64, u32)>),
}

/// The slices that were selected for a UE.
pub(crate) struct SelectedSlices {
    ue: u64,
    count: u32,
    /// `None`: its subscription is not known.
    done: Option<Box<Reselected>>,
}

impl std::fmt::Debug for SelectedSlices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectedSlices")
            .field("ue", &self.ue)
            .finish_non_exhaustive()
    }
}

/// The UEs for which something is left to do.
pub(super) struct SliceChanges {
    pub(super) open: BTreeSet<u64>,
    places: Arc<tokio::sync::Semaphore>,
}

impl SliceChanges {
    pub(super) fn new() -> Self {
        Self {
            open: BTreeSet::new(),
            places: Arc::new(tokio::sync::Semaphore::new(AT_ONCE)),
        }
    }
}

impl NgapServer {
    /// Go on with the UEs whose subscribed slices changed.
    pub(super) async fn process_slice_changes(&mut self) {
        let changed = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.subscribed_slices_changed_drain()
        };
        let mut open = std::mem::take(&mut self.slice_changes.open);
        open.extend(changed);
        for id in open {
            let id = self.ue_id_now(id);
            match self.next_for_slice_change(id) {
                Next::Nothing => continue,
                Next::Later => {}
                Next::Select => self.select_changed_slices(id),
                Next::Tell(association_id, ran_ue_ngap_id) => {
                    let sent = self
                        .reallocate_guti_via_configuration_update(
                            association_id,
                            id,
                            ran_ue_ngap_id,
                        )
                        .await;
                    if let Err(e) = sent {
                        log::warn!("UE {id}: its new slices were not sent: {e}");
                    }
                }
                Next::EndSessions(release) => {
                    self.release_sessions_without_slice(id);
                    if let Some((association_id, ran_ue_ngap_id)) = release {
                        log::info!(
                            "UE {id}: no slice is left: its connection is released, and it \
                             registers again"
                        );
                        let released = self.release_connection(association_id, id, ran_ue_ngap_id);
                        if let Err(e) = released.await {
                            log::warn!("UE {id}: its connection is not released: {e}");
                        }
                    }
                }
            }
            self.slice_changes.open.insert(id);
        }
    }

    fn next_for_slice_change(&self, id: u64) -> Next {
        let Some(kind) = self.ue_auth_state.with(id, |s| s.amf_ue.registration_type) else {
            return Next::Nothing;
        };
        // The slice of such a UE is not one of its subscription.
        if self.is_emergency_registered(id, kind) {
            let nothing = |s: &mut UeNasContext| *s.slice_change = Default::default();
            self.ue_auth_state.with_mut(id, nothing);
            return Next::Nothing;
        }
        let starts_session = self.starts_session_without_slice(id);
        // It gets one command, with its 5G-GUTI, unless it registers before.
        let has_time_to_register = self.arrivals.contains_key(&id);
        let has_emergency_session = self.held_and_emergency_sessions(id).1 != 0;
        let next = self.ue_auth_state.with_mut(id, |s| {
            if !s.slice_change.is_open() && !s.slice_change.disconnects {
                return Next::Nothing;
            }
            if s.is_registering()
                || crate::namf_server::handover_to_amf::may_be_elsewhere(&s.amf_ue)
            {
                return Next::Later;
            }
            let idle = s.is_cm_idle();
            let is_set_up = !idle && s.is_bound() && s.initial_context_setup_response_received;
            let connection = (s.association_id, s.ran_ue_ngap_id);
            let change = &mut s.slice_change;
            if change.due {
                return match change.selecting == Some(change.count) {
                    true => Next::Later,
                    false => Next::Select,
                };
            }
            if (change.ends_sessions || change.disconnects) && (idle || change.ends_now) {
                // It is released when it is there.
                if starts_session {
                    return Next::Later;
                }
                let disconnects = std::mem::take(&mut change.disconnects);
                (change.ends_sessions, change.ends_now) = (false, false);
                let release = disconnects && !idle && !has_emergency_session;
                return Next::EndSessions(release.then_some(connection));
            }
            match change.owed {
                // It is told when its next connection is set up.
                _ if idle => {
                    change.silent = false;
                    Next::Nothing
                }
                Some(_)
                    if is_set_up && !change.silent && !has_time_to_register && s.retx.is_none() =>
                {
                    Next::Tell(connection.0, connection.1)
                }
                _ => Next::Later,
            }
        });
        next.unwrap_or(Next::Nothing)
    }

    fn select_changed_slices(&mut self, id: u64) {
        let Ok(place) = Arc::clone(&self.slice_changes.places).try_acquire_owned() else {
            return;
        };
        let start = |s: &mut UeNasContext| {
            let count = s.slice_change.count;
            s.slice_change.selecting = Some(count);
            (count, Box::new(s.amf_ue.clone()))
        };
        let Some((count, ue)) = self.ue_auth_state.with_mut(id, start) else {
            return;
        };
        let supi = ue.supi.clone().unwrap_or_default();
        self.sbi_offload.spawn(async move {
            let _place = place;
            let until = tokio::time::Instant::now() + SELECTION_TIME;
            let done = reselect_slices(ue, supi, None, Vec::new(), until).await;
            Some(crate::sbi_offload::SbiOutcome::ChangedSlices(Box::new(
                SelectedSlices {
                    ue: id,
                    count,
                    done,
                },
            )))
        });
    }

    /// Put the slices on the record of the UE. The next [`Self::process_slice_changes`] goes on
    /// from there.
    pub(super) fn apply_changed_slices(&mut self, selected: SelectedSlices) {
        let id = self.ue_id_now(selected.ue);
        let is_current = self.ue_auth_state.with_mut(id, |s| {
            let change = &mut s.slice_change;
            let is_current = change.selecting == Some(selected.count);
            if is_current {
                change.selecting = None;
            }
            is_current && change.due && change.count == selected.count && !s.is_registering()
        });
        let Some(done) = selected.done else {
            // Without a subscription there is nothing to select from. The next registration
            // gets it.
            let is_known = |s: &mut UeNasContext| s.slice_change.due &= is_current != Some(true);
            self.ue_auth_state.with_mut(id, is_known);
            return;
        };
        if is_current != Some(true) {
            // Selected again later, or by the registration that runs. A UE that is gone is not
            // counted at the NSACF.
            self.undo_slice_selection(&done);
            return;
        }
        let without_slice = {
            let Reselected {
                supi,
                access_type,
                slices,
                outcome,
                ..
            } = *done;
            self.ue_auth_state.with_mut(id, |s| {
                let ue = &mut s.amf_ue;
                let subscription = subscription_of(ue);
                let subscribed = subscription.slices.iter().map(|x| x.s_nssai.clone());
                let subscribed: Vec<SNssai> = subscribed.collect();
                let mut rejected_in_plmn = slices.rejected_in_plmn;
                // One that the UE had without a request is gone too.
                for gone in ue.allowed_nssai.iter().filter(|x| !holds(&subscribed, x)) {
                    if !holds(&rejected_in_plmn, gone) {
                        rejected_in_plmn.push(gone.clone());
                    }
                }
                let mut allowed = slices.allowed;
                let mut rejected_in_area = slices.rejected_in_area;
                match outcome {
                    Ok(admitted) => {
                        ue.slice_admission_granted = admitted.granted;
                        allowed.retain(|x| !admitted.rejected.contains(x));
                        rejected_in_area.extend(admitted.rejected);
                    }
                    Err(_) => {
                        crate::nsac::spawn_decreases(crate::nsac::take(&supi, access_type, &[]));
                        allowed.clear();
                    }
                }
                let knows_groups = ue.gmm_capability.nssrg;
                let configured = slices
                    .configured
                    .or_else(|| ConfiguredNssai::of_subscription(&subscription, knows_groups))
                    .and_then(|configured| configured.without(&rejected_in_plmn, &subscription));
                crate::slice_information::put(ue, slices.information);
                ue.no_slice_left = allowed.is_empty();
                ue.allowed_nssai = allowed;
                log::info!(
                    "UE {id}: its subscribed slices changed: Allowed NSSAI [{}], rejected for \
                     the PLMN [{}], for the registration area [{}]",
                    crate::slice_selection::shown(&ue.allowed_nssai),
                    crate::slice_selection::shown(&rejected_in_plmn),
                    crate::slice_selection::shown(&rejected_in_area),
                );
                let time = time_of(ue);
                let change = &mut s.slice_change;
                change.due = false;
                change.silent = false;
                change.disconnects = false;
                change.owed = Some(Box::new(SliceNews {
                    configured,
                    rejected_in_plmn,
                    rejected_in_area,
                    time,
                }));
                s.gnb_owes_slices = !s.cm_idle && s.initial_context_setup_request_sent;
            });
            self.sessions_without_slice(id)
        };
        self.ue_auth_state.with_mut(id, |s| {
            let change = &mut s.slice_change;
            change.ends_sessions = !without_slice.is_empty();
            // A command before this one can still wait for its COMPLETE, which is not for these.
            change.ends_now = false;
        });
        self.slice_changes.open.insert(id);
    }

    /// The PDU sessions of the UE whose slice is not in its Allowed NSSAI. Not one for emergency
    /// services, and not one that went to the EPS.
    pub(super) fn sessions_without_slice(&self, id: u64) -> Vec<u8> {
        let allowed = |s: &UeNasContext| s.amf_ue.allowed_nssai.clone();
        let Some(allowed) = self.ue_auth_state.with(id, allowed) else {
            return Vec::new();
        };
        let (_, emergency) = self.held_and_emergency_sessions(id);
        let in_eps = deregistration::sessions_in_eps(id);
        let sessions = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.sess_list_for_ue(id)
        };
        let is_for_emergency = |psi: u8| psi < 16 && emergency & (1 << psi) != 0;
        sessions
            .iter()
            .filter(|s| !holds(&allowed, &s.s_nssai))
            .map(|s| s.psi)
            .filter(|psi| !is_for_emergency(*psi) && !in_eps.contains(psi))
            .collect()
    }

    /// Whether an SMF is asked for a session of the UE on a slice that is gone.
    fn starts_session_without_slice(&self, id: u64) -> bool {
        let allowed = |s: &UeNasContext| s.amf_ue.allowed_nssai.clone();
        let allowed = self.ue_auth_state.with(id, allowed).unwrap_or_default();
        self.pending_establishments.iter().any(|((ue, psi), p)| {
            let request_type = self.ul_request_types.get(&(*ue, *psi)).copied();
            *ue == id && !is_emergency_request_type(request_type) && !holds(&allowed, &p.s_nssai)
        })
    }

    /// Tell the UDM that UE `id` has the slices of `time`. It goes to the UDM that has the
    /// subscription. Nothing waits for it.
    pub(super) fn acknowledge_slices(&self, id: u64, time: Option<String>) {
        let Some(time) = time else {
            return;
        };
        let of_ue = |s: &UeNasContext| {
            let supi = s.amf_ue.supi.clone()?;
            Some((supi, s.sdm_subscription_udm.clone(), s.sbi_priority()))
        };
        let Some((supi, udm, priority)) = self.ue_auth_state.with(id, of_ue).flatten() else {
            return;
        };
        let udm = udm.or_else(|| self.pinned_udm());
        let of = supi.clone();
        let udm = async move {
            udm_or_selected(udm, crate::sbi_path::SbiServiceType::NudmSdm, &of).await
        };
        crate::steering::acknowledge_slices(id, supi, &time, udm, priority);
    }

    fn release_sessions_without_slice(&mut self, id: u64) {
        let gone = self.sessions_without_slice(id);
        self.release_some_sessions_by_subscription(id, |psi| gone.contains(&psi));
    }
}
