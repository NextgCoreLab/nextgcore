//! The SMF gives a UDM the registrations and subscriptions of its PDU sessions again after a
//! data loss at the UDR (TS 23.527 §6.7.2, #3567).
//!
//! The UDM names the UEs with a `DataRestorationNotification` ([`nextgcore_sbi::data_loss`]).
//! Their sessions are worked off in a paced run ([`nextgcore_sbi::restoration_run`]), in which
//! only the sessions of a UDM that does not answer wait for it. Each one is looked at again
//! directly before its request.
//!
//! The UDM refuses a registration when another SMF registered the PDU session later. That can
//! be wrong, as the UDM may have lost what it needs to know which one is later. So the session
//! is kept here, and is registered as an active one as soon as it is active here.
//!
//! An AMF that registered a UE again says so in an update of its SM contexts. The sessions of
//! that UE that wait here have their turn before the others then (TS 23.527 §6.7.4, #3628).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use nextgcore_sbi::callback_auth::{CallbackToken, VerifiedPeer};
use nextgcore_sbi::data_loss::{mark_as_restoration, Affected, Data, DataLoss};
use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::restoration_run::{Counts, Outcome, Pace, Place, Restore, Run};
use nextgcore_sbi::search_again::BACK_OFF;
use nextgcore_sbi::subscriber::Subscriber;
use nextgcore_sbi::types::SbiServiceType;
use serde_json::{json, Value};
use tokio::time::Instant;

use crate::context::{smf_self, PolicyBinding, UpCnxState};
use crate::reconcile::{park, Cleanup};
use crate::udm::UdmRegistration;

/// Where the UDMs notify a data loss, before the token.
pub(crate) const CALLBACK_PATH: &str = "/nsmf-callback/v1/data-restoration-notify";

/// The longest a search for UDMs takes.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(2);

/// The longest a session that is being created is waited for.
const CREATE_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) fn now() -> i64 {
    i64::try_from(nextgcore_sbi::datetime::now_epoch_secs()).unwrap_or(i64::MAX)
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What is to be given again for a session.
#[derive(Clone)]
struct Owed {
    supi: String,
    psi: u8,
    /// The session: another one can have its reference afterwards.
    session: Option<CallbackToken>,
    /// Which addition to the run it is of.
    round: u64,
    registration: bool,
    /// The subscription to replace. One that the session got since is not lost.
    subscription: Option<String>,
    /// The session was active here after its registration was refused.
    active: bool,
    /// The UDM may have got the registration from this run.
    sent: bool,
}

/// The UDMs that the NRF lists, asked at most once in [`BACK_OFF`] for all the sessions.
#[derive(Default)]
struct Udms(tokio::sync::Mutex<(Arc<Vec<Value>>, Option<Instant>)>);

impl Udms {
    async fn all(&self) -> Arc<Vec<Value>> {
        let mut known = self.0.lock().await;
        if known.1.is_none_or(|at| at.elapsed() >= BACK_OFF) {
            let search = Box::pin(crate::search_udms("nudm-uecm,nudm-sdm"));
            let found = tokio::time::timeout(SEARCH_TIMEOUT, search).await;
            // Without an answer those of before are still the best guess.
            if let Ok(Some(found)) = found {
                let udms = found["nfInstances"].as_array().cloned();
                known.0 = Arc::new(udms.unwrap_or_default());
            }
            known.1 = Some(Instant::now());
        }
        Arc::clone(&known.0)
    }

    async fn forget(&self) {
        self.0.lock().await.1 = None;
    }
}

/// Where `profile` has `service`.
fn endpoint(profile: &Value, service: SbiServiceType) -> Option<Producer> {
    let one = json!({ "nfInstances": [profile] });
    let at = crate::udm_service_endpoint_from_search_result(&one, service.to_name());
    at.map(|(host, port)| Producer::At(host, port))
}

/// The sessions to restore, by SM context reference.
pub(crate) struct UdmRestoration {
    run: Arc<Run<String>>,
    owed: Mutex<HashMap<String, Owed>>,
    rounds: AtomicU64,
    udms: Udms,
}

/// A copy of the session at `sm_context_ref`.
fn session(sm_context_ref: &str) -> Option<PolicyBinding> {
    crate::lookup_policy_binding(sm_context_ref)
}

/// Whether the user plane of the session is active: it is served here.
fn has_user_plane(sm_context_ref: &str) -> bool {
    let smf = smf_self();
    let smf = smf.read().unwrap_or_else(PoisonError::into_inner);
    let sess = smf.sess_find_by_sm_context_ref(sm_context_ref);
    sess.is_some_and(|s| s.up_cnx_state == UpCnxState::Activated && !s.up_cnx_restored)
}

/// Change the session at `sm_context_ref` if it `is_it`. Whether there is one.
pub(crate) fn change_session(
    sm_context_ref: &str,
    is_it: impl Fn(&PolicyBinding) -> bool,
    change: impl FnOnce(&mut PolicyBinding),
) -> bool {
    let smf = smf_self();
    let smf = smf.read().unwrap_or_else(PoisonError::into_inner);
    let changed = {
        let mut sessions = smf.policy_bindings.write();
        let sessions = sessions.as_mut().map_err(|_| ());
        let session = sessions.ok().and_then(|all| all.get_mut(sm_context_ref));
        session.filter(|b| is_it(b)).map(change).is_some()
    };
    if changed {
        // One write for many sessions.
        smf.persist_soon();
    }
    changed
}

/// Who has a PDU session of a UE now.
#[derive(Debug, PartialEq)]
enum Now {
    /// The session at this reference.
    Session(String),
    /// One that is being created.
    Creating,
    Nobody,
}

fn who_has(supi: &str, psi: u8) -> Now {
    let smf = smf_self();
    let smf = smf.read().unwrap_or_else(PoisonError::into_inner);
    let sessions = smf.policy_bindings.read();
    let sessions = sessions.unwrap_or_else(PoisonError::into_inner);
    let mut all = sessions.iter();
    if let Some((of, _)) = all.find(|(_, b)| b.supi == supi && b.psi == psi) {
        return Now::Session(of.clone());
    }
    drop(sessions);
    let ue = smf.ue_find_by_supi(supi);
    match ue.and_then(|ue| smf.sess_find_by_psi(ue.id, psi)) {
        Some(_) => Now::Creating,
        None => Now::Nobody,
    }
}

/// Whether what the UDM has for the session may be lost.
fn is_affected(loss: &DataLoss, session: &PolicyBinding) -> bool {
    let (sst, sd) = session.subscribed_slice();
    let mut slice = json!({ "sst": sst });
    if let Some(sd) = sd {
        slice["sd"] = sd.into();
    }
    loss.affects(&Affected {
        supi: &session.supi,
        gpsis: session.gpsi.as_deref().into_iter().collect(),
        slices: vec![slice],
        dnns: vec![&session.dnn],
        synchronized: session.udm_registration.as_ref().map(|r| r.at),
    })
}

impl UdmRestoration {
    pub(crate) fn new(pace: Pace) -> Arc<Self> {
        Arc::new(Self {
            run: Run::new(pace),
            owed: Mutex::default(),
            rounds: AtomicU64::default(),
            udms: Udms::default(),
        })
    }

    pub(crate) fn counts(&self) -> Counts {
        self.run.counts()
    }

    /// The UDM may have lost what `loss` says.
    pub(crate) fn begin(self: &Arc<Self>, loss: DataLoss) {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.take_in(&loss).await });
    }

    async fn take_in(self: &Arc<Self>, loss: &DataLoss) {
        // Those that are registered already and have no record yet.
        let mut creating: HashSet<_> = crate::serving_smf_change::references()
            .into_iter()
            .collect();
        if loss.moves_udm() {
            log::info!("The UDM group of UEs changed: the UDMs are discovered again");
            self.udms.forget().await;
        }
        let not_compared = loss.not_compared();
        if !not_compared.is_empty() {
            log::info!(
                "Not known of a PDU session, so each one matches: {}",
                not_compared.join(", ")
            );
        }
        if !loss.wants(Data::UecmRegistration) && !loss.wants(Data::SdmSubscribe) {
            log::info!("A data loss at the UDR: nothing of this SMF is to be restored");
            self.affected(loss, None);
            return;
        }
        let affected = self.affected(loss, None);
        log::warn!(
            "A data loss at the UDR: {} PDU sessions of this SMF are to be restored at the UDM",
            affected.len()
        );
        self.add(affected, loss.within(now()));
        let until = Instant::now() + CREATE_TIMEOUT;
        while !creating.is_empty() && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let running = crate::serving_smf_change::references();
            let made;
            (creating, made) = creating.into_iter().partition(|of| running.contains(of));
            self.add(self.affected(loss, Some(&made)), loss.within(now()));
        }
    }

    /// What is lost of the sessions, or of those `among` them. With `rediscoveryInd` their UDM
    /// is forgotten.
    fn affected(&self, loss: &DataLoss, among: Option<&HashSet<String>>) -> Vec<(String, Owed)> {
        let registers = loss.wants(Data::UecmRegistration);
        let subscribes = loss.wants(Data::SdmSubscribe);
        let smf = smf_self();
        let smf = smf.read().unwrap_or_else(PoisonError::into_inner);
        let mut sessions = smf.policy_bindings.write();
        let Ok(sessions) = sessions.as_mut() else {
            return Vec::new();
        };
        let mut affected = Vec::new();
        let is_one = |of: &String, b: &PolicyBinding| {
            among.is_none_or(|among| among.contains(of)) && is_affected(loss, b)
        };
        sessions.change_each(is_one, |of, b| {
            if loss.moves_udm() {
                b.sdm_subscription_udm = None;
            }
            let subscription = b.sdm_subscription_id.clone().filter(|_| subscribes);
            let owed = Owed {
                registration: registers && b.udm_registration.is_some(),
                subscription,
                ..Owed::of(b)
            };
            if owed.registration || owed.subscription.is_some() {
                affected.push((of.clone(), owed));
            }
        });
        affected
    }

    fn add(self: &Arc<Self>, sessions: Vec<(String, Owed)>, within: Option<Duration>) {
        if sessions.is_empty() {
            return;
        }
        let mut owed = lock(&self.owed);
        if self.run.counts().waiting == 0 {
            // Those that were given up.
            owed.clear();
        }
        let round = self.rounds.fetch_add(1, Ordering::Relaxed);
        let references: Vec<String> = sessions.iter().map(|(of, _)| of.clone()).collect();
        for (of, new) in sessions {
            let old = owed
                .get(&of)
                .filter(|old| is_same(&old.session, &new.session));
            let more = match old {
                Some(old) => Owed {
                    registration: new.registration || old.registration,
                    subscription: new.subscription.or_else(|| old.subscription.clone()),
                    active: new.active || old.active,
                    sent: old.sent,
                    round,
                    ..old.clone()
                },
                None => Owed { round, ..new },
            };
            owed.insert(of, more);
        }
        drop(owed);
        self.run.add(references, within, Work(Arc::clone(self)));
    }

    /// The session at `sm_context_ref` is active here. The UDM has another SMF for it, if its
    /// registration was refused: it is registered here then.
    pub(crate) fn is_active(self: &Arc<Self>, sm_context_ref: &str) {
        let Some(b) = session(sm_context_ref) else {
            return;
        };
        if b.udm_registration.as_ref().is_some_and(|r| r.outdated) {
            let owed = Owed {
                registration: true,
                subscription: b.sdm_subscription_id.clone(),
                active: true,
                ..Owed::of(&b)
            };
            self.add(vec![(sm_context_ref.to_string(), owed)], None);
        }
    }

    /// The AMF registered the UE of the session at `sm_context_ref` again: the sessions of the
    /// UE that wait have their turn now. Whether one waits.
    fn amf_resynched(&self, sm_context_ref: &str) -> bool {
        if self.run.counts().waiting == 0 {
            return false;
        }
        let Some(b) = session(sm_context_ref) else {
            return false;
        };
        let all = lock(&self.owed);
        let of_the_ue = all.iter().filter(|(_, owed)| owed.supi == b.supi);
        let waiting = of_the_ue.map(|(of, _)| of.clone()).collect();
        drop(all);
        self.run.first(&waiting)
    }

    /// `done` of what is owed for a session, unless another notification came meanwhile: the
    /// run asks for the session again then.
    fn note(&self, of: &str, before: &Owed, done: impl FnOnce(&mut Owed)) {
        let mut all = lock(&self.owed);
        let Some(owed) = all.get_mut(of).filter(|owed| owed.round == before.round) else {
            return;
        };
        done(owed);
        if !owed.registration && owed.subscription.is_none() {
            all.remove(of);
        }
    }

    /// Give the UDM at a place what is owed for the session at `of`.
    async fn restore(self: &Arc<Self>, of: &str, at: &Place) -> Outcome {
        let Some(owed) = lock(&self.owed).get(of).cloned() else {
            return Outcome::Nothing;
        };
        let registered = match owed.registration {
            true => self.restore_registration(of, at, &owed).await,
            false => Outcome::Nothing,
        };
        if !matches!(registered, Outcome::Done | Outcome::Nothing) {
            return registered;
        }
        let subscribed = match &owed.subscription {
            Some(old) => self.restore_subscription(of, at, &owed, old).await,
            None => Outcome::Nothing,
        };
        match subscribed {
            Outcome::Done | Outcome::Nothing => {
                self.note(of, &owed, |owed| owed.subscription = None);
                // The UDM took the registration.
                if registered == Outcome::Done {
                    Outcome::Done
                } else {
                    subscribed
                }
            }
            other => other,
        }
    }

    async fn restore_registration(self: &Arc<Self>, of: &str, at: &Place, owed: &Owed) -> Outcome {
        // Before the session is looked at: a discovery takes its time.
        let Some(udm) = self.udm_at(at, SbiServiceType::NudmUecm, &owed.supi).await else {
            return Outcome::NoUdm;
        };
        let Some(b) = owed.session_at(of) else {
            return self.after_the_end(of, owed);
        };
        let Some(registration) = &b.udm_registration else {
            return Outcome::Nothing;
        };
        let since = (!owed.active && !has_user_plane(of)).then_some(registration.at);
        let uri = b.dereg_notify_token.as_ref();
        let uri = uri.map(|token| crate::dereg_notify_uri(of, token));
        let (mcc, mnc) = &registration.plmn;
        let mut body = crate::udm::registration_body(
            b.psi,
            &b.dnn,
            b.subscribed_slice(),
            (mcc, mnc),
            registration.eps_interworking,
            uri.as_deref(),
        );
        mark_as_restoration(&mut body, since);
        self.note(of, owed, |owed| owed.sent = true);
        let answer = crate::udm::put_registration(&udm, &b.supi, b.psi, &body).await;
        let outcome = Outcome::of_answer(&answer);
        let is_it = |b: &PolicyBinding| owed.is_of(b);
        if outcome == Outcome::Done {
            let plmn = registration.plmn.clone();
            let is_there = UdmRegistration::now(plmn, registration.eps_interworking);
            let change = |b: &mut PolicyBinding| b.udm_registration = Some(is_there);
            if !change_session(of, is_it, change) {
                let sent = Owed {
                    sent: true,
                    ..owed.clone()
                };
                return self.after_the_end(of, &sent);
            }
            self.note(of, owed, |owed| owed.registration = false);
        } else if since.is_some() && is_refused_as_older(&answer) {
            change_session(of, is_it, |b| {
                if let Some(registration) = &mut b.udm_registration {
                    registration.outdated = true;
                }
            });
            self.note(of, owed, |owed| {
                (owed.registration, owed.subscription) = (false, None);
            });
            // It can have become active meanwhile.
            if has_user_plane(of) {
                self.is_active(of);
            }
            return Outcome::Outdated;
        }
        outcome
    }

    /// The session at `of` ended. When the UDM may have got its registration again, that has
    /// to go, or the one of the next session for the same PDU session ID has to come back.
    fn after_the_end(self: &Arc<Self>, of: &str, owed: &Owed) -> Outcome {
        if owed.sent {
            match who_has(&owed.supi, owed.psi) {
                Now::Creating => return Outcome::Later,
                Now::Nobody => park(Cleanup::UecmDeregister {
                    supi: owed.supi.clone(),
                    psi: owed.psi,
                }),
                Now::Session(next) => {
                    let next = session(&next).map(|b| (next, b));
                    let registered = next.filter(|(_, b)| b.udm_registration.is_some());
                    if let Some((next, b)) = registered {
                        let owed = Owed {
                            registration: true,
                            ..Owed::of(&b)
                        };
                        self.add(vec![(next, owed)], None);
                    }
                }
            }
        }
        self.note(of, owed, |owed| {
            (owed.registration, owed.subscription) = (false, None);
        });
        Outcome::Nothing
    }

    /// The subscription to the session's data, with the token that it has, so that the UDM
    /// puts it in the place of the `old` one.
    async fn restore_subscription(&self, of: &str, at: &Place, owed: &Owed, old: &str) -> Outcome {
        let Some(udm) = self.udm_at(at, SbiServiceType::NudmSdm, &owed.supi).await else {
            return Outcome::NoUdm;
        };
        let has_the_old =
            |b: &PolicyBinding| owed.is_of(b) && b.sdm_subscription_id.as_deref() == Some(old);
        let Some(b) = session(of).filter(has_the_old) else {
            return Outcome::Nothing;
        };
        let token = b.sdm_notify_token.clone();
        let token = token.unwrap_or_else(CallbackToken::mint);
        let registration = b.udm_registration.as_ref();
        let mut body = crate::udm::subscription_body(
            &b.supi,
            &crate::sdm_notify_uri(of, &token),
            &b.dnn,
            b.subscribed_slice(),
            registration.is_some(),
        );
        let since = registration.filter(|_| !owed.active && !has_user_plane(of));
        mark_as_restoration(&mut body, since.map(|r| r.at));
        let answer = crate::udm::post_subscription(&udm, &b.supi, &body).await;
        let outcome = Outcome::of_answer(&answer);
        let made = answer.ok().filter(|_| outcome == Outcome::Done);
        let made = made.and_then(|answer| crate::udm::subscription_of(&udm, &answer));
        let Some(made) = made else {
            // One without an id cannot be ended, and another one would not help.
            return outcome;
        };
        let mut replaced = None;
        let is_of_the_session = change_session(of, has_the_old, |b| {
            replaced = b.sdm_subscription().filter(|old| old.id != made.id);
            b.has_sdm_subscription(Some(made.clone()));
            b.sdm_notify_token = Some(token);
        });
        if let Some(old) = replaced {
            // It may not be lost: with several UDMs, another one can have it. On a task of its
            // own: nothing waits for it.
            let (supi, new) = (b.supi.clone(), made.clone());
            tokio::spawn(async move {
                crate::udm::end_replaced_subscription(&supi, &old, &new).await;
            });
        }
        if !is_of_the_session {
            park(Cleanup::SdmUnsubscribe {
                supi: b.supi,
                subscription_id: made.id,
                udm: made.udm,
            });
        }
        outcome
    }

    /// The producer of `service` at one of [`Restore::places`].
    async fn udm_at(&self, at: &Place, service: SbiServiceType, supi: &str) -> Option<Producer> {
        match at {
            Place::Configured => crate::configured_udm(),
            Place::Scp => crate::discover_udm_service_endpoint(service, supi).await,
            Place::Nf(id) => {
                let udms = self.udms.all().await;
                let udm = udms.iter().find(|udm| udm["nfInstanceId"] == id.as_str());
                let found = udm.and_then(|udm| endpoint(udm, service));
                // Another UDM of the group can have this service.
                match found {
                    None => crate::discover_udm_service_endpoint(service, supi).await,
                    found => found,
                }
            }
        }
    }

    /// Whether `peer` is a UDM that the NRF lists.
    async fn knows(&self, peer: &VerifiedPeer) -> bool {
        let is_it = |id: &str| id.eq_ignore_ascii_case(&peer.nf_instance_id);
        let udms = self.udms.all().await;
        let mut ids = udms.iter().filter_map(|udm| udm["nfInstanceId"].as_str());
        peer.has_nf_type("UDM") && ids.any(is_it)
    }
}

/// The UDM has a later registration of another SMF. TS 29.503 names no cause for this; it is
/// one of TS 29.500 Table 5.2.7.2-1.
fn is_refused_as_older(answer: &nextgcore_sbi::error::SbiResult<SbiResponse>) -> bool {
    answer.as_ref().is_ok_and(|answer| {
        let content = answer.http.content.as_deref().unwrap_or_default();
        let problem: Value = serde_json::from_str(content).unwrap_or_default();
        answer.status == 403 && problem["cause"] == "MODIFICATION_NOT_ALLOWED"
    })
}

pub(crate) fn is_same(one: &Option<CallbackToken>, other: &Option<CallbackToken>) -> bool {
    match (one, other) {
        (Some(one), Some(other)) => one.matches(other.as_str()),
        (one, other) => one.is_none() && other.is_none(),
    }
}

impl Owed {
    /// Nothing yet of the session `b`.
    fn of(b: &PolicyBinding) -> Self {
        Self {
            supi: b.supi.clone(),
            psi: b.psi,
            session: b.dereg_notify_token.clone(),
            round: 0,
            registration: false,
            subscription: None,
            active: false,
            sent: false,
        }
    }

    fn is_of(&self, b: &PolicyBinding) -> bool {
        b.supi == self.supi && b.psi == self.psi && is_same(&b.dereg_notify_token, &self.session)
    }

    /// The session, if it is still there.
    fn session_at(&self, of: &str) -> Option<PolicyBinding> {
        session(of).filter(|b| self.is_of(b))
    }
}

struct Work(Arc<UdmRestoration>);

impl Restore<String> for Work {
    async fn places(&self, of: &String) -> Vec<Place> {
        let owed = lock(&self.0.owed).get(of).cloned();
        let Some(owed) = owed else {
            return Vec::new();
        };
        if nextgcore_sbi::delegated::delegates() {
            return vec![Place::Scp];
        }
        let udms = self.0.udms.all().await;
        if udms.is_empty() && crate::configured_udm().is_some() {
            return vec![Place::Configured];
        }
        let service = match owed.registration {
            true => SbiServiceType::NudmUecm,
            false => SbiServiceType::NudmSdm,
        };
        let subscriber = Subscriber::named(&owed.supi);
        let ordered = nextgcore_sbi::selection::order_profiles(
            &udms,
            service.to_name(),
            nextgcore_sbi::selection::Among::ByCapacity,
        );
        ordered
            .into_iter()
            .filter(|udm| subscriber.is_served_by(udm) && endpoint(udm, service).is_some())
            .filter_map(|udm| udm["nfInstanceId"].as_str())
            .map(|id| Place::Nf(id.to_string()))
            .collect()
    }

    async fn send(&self, of: String, at: Place) -> Outcome {
        self.0.restore(&of, &at).await
    }
}

static PACE: OnceLock<Pace> = OnceLock::new();

static RESTORATION: LazyLock<Arc<UdmRestoration>> =
    LazyLock::new(|| UdmRestoration::new(PACE.get().copied().unwrap_or_default()));

/// The `smf.udm_restoration` of the configuration, before the first use.
pub(crate) fn configure(pace: Pace) {
    let _ = PACE.set(pace);
}

/// [`UdmRestoration::is_active`]
pub(crate) fn is_active(sm_context_ref: &str) {
    RESTORATION.is_active(sm_context_ref);
}

/// The AMF-RESYNCHED feature of Nsmf_PDUSession (TS 29.502 Table 6.1.8-1).
const AMF_RESYNCHED: u32 = 39;

/// The features of `asked`, the body of a request of an AMF, that this SMF supports too, for
/// the `supportedFeatures` of the answer.
pub(crate) fn common_features(asked: &Value) -> Option<String> {
    let asked = asked["supportedFeatures"].as_str()?;
    let common = crate::policy::supports_feature(asked, AMF_RESYNCHED);
    common.then(|| format!("{:x}", 1_u64 << (AMF_RESYNCHED - 1)))
}

/// `update` is the body of an update of the SM context at `sm_context_ref`. With
/// `amfResynchedInd` the sessions of the UE that wait are restored now; without one that waits
/// it is ignored (TS 29.502 §5.2.2.3.29). Whether the update had it, whatever its value.
pub(crate) fn amf_resynched(sm_context_ref: &str, update: &Value) -> bool {
    let said = &update["amfResynchedInd"];
    if said == &Value::Bool(true) && RESTORATION.amf_resynched(sm_context_ref) {
        log::debug!("SM context {sm_context_ref}: the AMF restored the UE, so it is restored too");
    }
    !said.is_null()
}

/// The token in [`callback_uri`]. A new one for each process: the NRF gets the profile again.
static TOKEN: LazyLock<CallbackToken> = LazyLock::new(CallbackToken::mint);

/// Where the UDMs notify a data loss at the UDR.
pub(crate) fn callback_uri() -> String {
    format!(
        "{}{CALLBACK_PATH}/{}",
        crate::self_sbi_uri(),
        TOKEN.as_str()
    )
}

/// Whether a notification with `token` is taken from `peer` without an access token.
pub(crate) async fn may_notify(token: &str, peer: &VerifiedPeer) -> bool {
    TOKEN.matches(token) && RESTORATION.knows(peer).await
}

/// `Nudm_UECM` `DataRestorationNotification` (TS 29.503 §5.3.2.12). The sessions are restored
/// after the answer.
pub(crate) fn handle_notification(token: &str, request: &SbiRequest) -> SbiResponse {
    if !TOKEN.matches(token) {
        return crate::problem_response(
            404,
            "RESOURCE_URI_STRUCTURE_NOT_FOUND",
            "unknown callback",
        );
    }
    let body = request.http.content.as_deref().unwrap_or_default();
    let Ok(body) = serde_json::from_str(body) else {
        let detail = "a DataRestorationNotification body is required";
        return crate::problem_400("INVALID_MSG_FORMAT", detail);
    };
    match DataLoss::of(body) {
        Ok(loss) => RESTORATION.begin(loss),
        Err(e) => return crate::problem_400("OPTIONAL_IE_INCORRECT", &e),
    }
    SbiResponse::with_status(204)
}

pub(crate) fn render(out: &mut String) {
    render_counts(out, &RESTORATION.counts());
}

fn render_counts(out: &mut String, counts: &Counts) {
    nextgcore_metrics::nf::write_metric(
        out,
        "smf_udm_restoration_waiting_sessions",
        "gauge",
        "PDU sessions whose registration is not yet restored at the UDM after a data loss (TS 23.527 §6.7)",
        counts.waiting,
    );
    let total = "smf_udm_restoration_sessions_total";
    let help = "PDU sessions that left the restoration at the UDM, by result";
    nextgcore_metrics::nf::write_header(out, total, "counter", help);
    for (result, n) in [
        ("restored", counts.restored),
        ("registered_elsewhere", counts.outdated),
        ("given_up", counts.given_up),
    ] {
        let _ = writeln!(out, "{total}{{result=\"{result}\"}} {n}");
    }
}

#[cfg(test)]
#[path = "udm_restoration_tests.rs"]
mod tests;
