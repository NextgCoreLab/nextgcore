//! The registered UEs in a tracking area whose Network Slice AS Groups changed (#3716, TS 23.501
//! §5.15.14): the NSSF is asked for the groups of each, and the UE is told when it has other
//! ones. An idle UE is not paged for it: it is told on its next connection.

use std::collections::VecDeque;

use super::*;
use crate::configured_nssai::ConfiguredNssai;
use crate::context::{ServedArea, Tai5gs};
use crate::slice_information as groups;

/// The most questions that wait for an answer at once. The other work of the UEs shares the
/// places for requests off this task ([`MAX_OFFLOADED_SBI`]).
const AT_ONCE: usize = 4;

/// The time from one question to the next one: the UEs of a large area do not come to the NSSF
/// all at once.
const SPACING: Duration = Duration::from_millis(20);

/// How often the served tracking areas are published.
const PUBLISH_INTERVAL: Duration = Duration::from_secs(1);

/// No question is sent for this long after one that had no answer.
const PAUSE: Duration = Duration::from_secs(30);

/// How long the NSSF is asked about a UE, or a registration under way is waited for.
const GIVE_UP_AFTER: Duration = Duration::from_secs(300);

/// What a Configuration Update Command has to tell a UE about its slice groups. The groups
/// themselves are in the record of the UE.
#[derive(Debug, Clone)]
pub(super) struct GroupsUpdate {
    /// For a UE that has none any more: with it the UE deletes the ones it has (TS 24.501
    /// §4.6.2.2 a1)).
    pub(super) configured: Option<Box<ConfiguredNssai>>,
}

struct Waiting {
    ue: u64,
    /// `None` before its first turn.
    until: Option<Instant>,
}

pub(super) struct SliceGroupUpdates {
    waiting: VecDeque<Waiting>,
    places: Arc<tokio::sync::Semaphore>,
    next_at: Option<Instant>,
    /// When the served tracking areas were published last.
    published: Option<Instant>,
}

impl SliceGroupUpdates {
    pub(super) fn new() -> Self {
        Self {
            waiting: VecDeque::new(),
            places: Arc::new(tokio::sync::Semaphore::new(AT_ONCE)),
            next_at: None,
            published: None,
        }
    }
}

#[cfg(test)]
impl SliceGroupUpdates {
    /// Whether no UE waits for a question or an answer.
    pub(super) fn is_idle(&self) -> bool {
        self.waiting.is_empty() && self.places.available_permits() == AT_ONCE
    }

    pub(super) fn is_paused(&self) -> bool {
        let end = self.next_at;
        end.is_some_and(|at| at > Instant::now() + PAUSE / 2)
    }

    pub(super) fn end_pause(&mut self) {
        self.next_at = None;
    }

    pub(super) fn publish_now(&mut self) {
        self.published = None;
    }

    /// The time of every UE that waits is over.
    pub(super) fn make_late(&mut self) {
        for one in &mut self.waiting {
            one.until = Some(Instant::now());
        }
    }
}

/// Why there is nothing to tell a UE.
enum NoGroups {
    /// The NSSF refuses the question about this UE. It would refuse it again, and the ones about
    /// other UEs perhaps not.
    ForThisUe,
    /// It does not answer, or cannot now, or refuses the token of the AMF.
    NoAnswer,
}

impl NoGroups {
    fn of(error: &crate::sbi_path::SbiError) -> Self {
        match error {
            crate::sbi_path::SbiError::PeerStatus { status, .. }
                if (400..500).contains(status) && !matches!(status, 401 | 408 | 429) =>
            {
                Self::ForThisUe
            }
            _ => Self::NoAnswer,
        }
    }
}

/// The answer of the NSSF for a UE.
pub(crate) struct GroupsAnswer {
    ue: u64,
    until: Instant,
    /// Where the UE was.
    area: Tai5gs,
    answer: Result<Box<registration_steps::InNewArea>, NoGroups>,
}

impl std::fmt::Debug for GroupsAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupsAnswer")
            .field("ue", &self.ue)
            .field("answered", &self.answer.is_ok())
            .finish()
    }
}

impl UeNasContext {
    /// Whether the record is not to be changed: a registration is under way.
    pub(super) fn is_registering(&self) -> bool {
        !self.registered || self.procedure.step.is_some()
    }

    /// The Configuration Update Command has no COMPLETE: what it said of the slice groups is to
    /// be said again.
    pub(super) fn groups_update_is_lost(&mut self) {
        let sent = self.slice_groups_sent.take();
        if self.slice_groups_owed.is_none() {
            self.slice_groups_owed = sent;
        }
    }

    /// The UE acknowledged the Configuration Update Command.
    pub(super) fn groups_update_arrived(&mut self) {
        if self.slice_groups_sent.take().is_some() && self.slice_groups_owed.is_none() {
            groups::told(&mut self.amf_ue);
        }
    }

    /// The REGISTRATION ACCEPT that is to be made says it instead.
    pub(super) fn accept_has_the_groups(&mut self) {
        let sent = self.slice_groups_sent.take();
        let update = self.slice_groups_owed.take().or(sent);
        if self.amf_ue.configured_nssai.is_none() {
            self.amf_ue.configured_nssai = update.and_then(|update| update.configured);
        }
    }
}

/// Add `more` to `slices`, in an order that does not depend on that of the gNBs.
fn merge(slices: &mut Vec<SNssai>, more: Vec<SNssai>) {
    slices.extend(more);
    slices.sort_unstable_by_key(|s| (s.sst, s.sd));
    slices.dedup();
}

impl NgapServer {
    /// Publish the tracking areas of the gNBs that are set up, in the PLMNs that this AMF
    /// serves, and the slices there, for the subscription and the report at the NSSF.
    pub(super) async fn publish_served_areas(&mut self) {
        let published = &mut self.slice_group_updates.published;
        if published.is_some_and(|at| at.elapsed() < PUBLISH_INTERVAL) {
            return;
        }
        *published = Some(Instant::now());
        let sessions = self.sessions.read().await;
        let set_up = sessions.values().filter(|s| s.gnb.state.ng_setup_success);
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut areas = std::collections::BTreeMap::new();
        for ta in set_up.flat_map(|s| &s.gnb.supported_ta_list) {
            for of_plmn in &ta.bplmn_list {
                let plmn = &of_plmn.plmn_id;
                let mut of_amf = ctx.plmn_support.iter().filter(|p| p.plmn_id == *plmn);
                let Some(first) = of_amf.next() else {
                    continue;
                };
                let both = |slices: &[SNssai]| -> Vec<SNssai> {
                    let ours = of_amf.clone().chain([first]).flat_map(|p| &p.s_nssai);
                    let ours: Vec<&SNssai> = ours.collect();
                    let is_ours = |s: &&SNssai| ours.contains(s);
                    slices.iter().filter(is_ours).cloned().collect()
                };
                let key = (plmn.mcc(), plmn.mnc(), ta.tac);
                let served = areas.entry(key).or_insert_with(|| ServedArea {
                    area: Tai5gs {
                        plmn_id: plmn.clone(),
                        tac: ta.tac,
                    },
                    ..Default::default()
                });
                merge(&mut served.slices, both(&of_plmn.s_nssai));
                for (id, slices) in &of_plmn.slice_groups {
                    let slices = both(slices);
                    if !slices.is_empty() {
                        merge(served.groups.entry(*id).or_default(), slices);
                    }
                }
            }
        }
        ctx.set_served_areas(areas.into_values().collect());
    }

    /// Ask the NSSF about the UEs in the areas whose groups changed, one after the other.
    pub(super) fn process_slice_group_updates(&mut self) {
        let (changed, always_ask) = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            (ctx.slice_groups_changed_drain(), ctx.always_ask_nssf)
        };
        if !changed.is_empty() {
            // Without `amf.ask_nssf: always` only some UEs have something from the NSSF.
            let mut ues = self.ue_auth_state.ids_matching(|s| {
                let ue = &s.amf_ue;
                groups::knows_groups(ue)
                    && (always_ask || ue.slice_information.is_some())
                    && changed.contains(&ue.nr_tai)
            });
            let queue = &mut self.slice_group_updates.waiting;
            let known: std::collections::HashSet<u64> = queue.iter().map(|w| w.ue).collect();
            ues.retain(|ue| !known.contains(ue));
            log::info!(
                "The slice groups of {} tracking areas changed: the NSSF is asked about {} UEs",
                changed.len(),
                ues.len()
            );
            queue.extend(ues.into_iter().map(|ue| Waiting { ue, until: None }));
        }
        let now = Instant::now();
        let updates = &self.slice_group_updates;
        if updates.waiting.is_empty() || updates.next_at.is_some_and(|at| now < at) {
            return;
        }
        let Ok(place) = Arc::clone(&updates.places).try_acquire_owned() else {
            return;
        };
        self.slice_group_updates.next_at = Some(now + SPACING);
        for _ in 0..self.slice_group_updates.waiting.len() {
            let Some(Waiting { ue, until }) = self.slice_group_updates.waiting.pop_front() else {
                return;
            };
            let ue = self.ue_id_now(ue);
            let until = until.unwrap_or(now + GIVE_UP_AFTER);
            let is_registering = self.ue_auth_state.with(ue, UeNasContext::is_registering);
            match is_registering {
                Some(true) if now < until => {
                    let until = Some(until);
                    let queue = &mut self.slice_group_updates.waiting;
                    queue.push_back(Waiting { ue, until });
                    continue;
                }
                Some(false) if now < until => {}
                _ => continue,
            }
            let Some((record, subscription)) = self.slices_to_ask_about(ue) else {
                continue;
            };
            self.sbi_offload.spawn(async move {
                let _place = place;
                let area = record.nr_tai.clone();
                let answer = match registration_steps::ask_in_area(&record, &subscription).await {
                    Ok(answer) => answer.ok_or(NoGroups::ForThisUe),
                    Err(e) => {
                        log::debug!("UE {ue}: the NSSF does not tell its slice groups: {e}");
                        Err(NoGroups::of(&e))
                    }
                };
                Some(crate::sbi_offload::SbiOutcome::SliceGroups(Box::new(
                    GroupsAnswer {
                        ue,
                        until,
                        area,
                        answer,
                    },
                )))
            });
            return;
        }
    }

    /// Put the answer on the record of the UE, and tell the UE when it has other groups now.
    pub(super) async fn apply_slice_groups(&mut self, done: GroupsAnswer) -> Result<()> {
        let ue = self.ue_id_now(done.ue);
        let again = Waiting {
            ue,
            until: Some(done.until),
        };
        let answer = match done.answer {
            Ok(answer) => answer,
            Err(NoGroups::ForThisUe) => return Ok(()),
            Err(NoGroups::NoAnswer) => {
                let now = Instant::now();
                let updates = &mut self.slice_group_updates;
                if updates.next_at.is_none_or(|at| at < now + PAUSE / 2) {
                    log::warn!(
                        "The NSSF does not tell the changed slice groups of the UEs: it is asked \
                         again in {}s",
                        PAUSE.as_secs()
                    );
                    updates.next_at = Some(now + PAUSE);
                }
                updates.waiting.push_back(again);
                return Ok(());
            }
        };
        let connection = self.ue_auth_state.with_mut(ue, |s| {
            if s.is_registering() || s.amf_ue.nr_tai != done.area {
                return Err(());
            }
            let registration_steps::InNewArea {
                information,
                configured,
            } = *answer;
            let has_groups = information.has_groups();
            if !groups::renew(&mut s.amf_ue, information) || !(has_groups || configured.is_some()) {
                return Ok(None);
            }
            s.slice_groups_owed = Some(Box::new(GroupsUpdate { configured }));
            let is_set_up =
                !s.is_cm_idle() && s.is_bound() && s.initial_context_setup_response_received;
            Ok(is_set_up.then_some((s.association_id, s.ran_ue_ngap_id)))
        });
        match connection {
            Some(Ok(Some((association_id, ran_ue_ngap_id)))) => {
                self.reallocate_guti_via_configuration_update(association_id, ue, ran_ue_ngap_id)
                    .await
            }
            // It is somewhere else, or a registration started.
            Some(Err(())) => {
                self.slice_group_updates.waiting.push_back(again);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
