//! The AMF gives a UDM the registrations and subscriptions of its UEs again after a data loss
//! at the UDR (TS 23.527 §6.7.2, #3567).
//!
//! The UDM names the UEs with a `DataRestorationNotification` ([`nextgcore_sbi::data_loss`]).
//! They are worked off in a paced run ([`nextgcore_sbi::restoration_run`]), in which only the
//! UEs of a UDM that does not answer wait for it. Each UE is looked at again directly before
//! its request: a UE that left, or registered meanwhile, needs none.
//!
//! The UDM refuses a registration when another AMF registered the UE later. That can be wrong,
//! as the UDM may have lost what it needs to know which one is later. So the UE is kept here,
//! and is registered as an active one as soon as it is active here.
//!
//! The SMFs of a UE that was restored are told of it (TS 23.527 §6.7.4, #3628): the same UE may
//! wait there, and has its turn then.

use std::sync::{LazyLock, Mutex, MutexGuard};

use nextgcore_sbi::data_loss::{Affected, Data, DataLoss};
use nextgcore_sbi::datetime::now_epoch_secs;
use nextgcore_sbi::restoration_run::{Counts, Outcome, Pace, Place, Restore, Run};
use nextgcore_sbi::search_again::SearchAgain;
use nextgcore_sbi::types::NfType;
use tokio::sync::Semaphore;

use super::*;
use crate::context::{UdmSynchronization, UecmGuami};
use crate::namf_server::handover_to_amf;
use crate::sbi_path::{SbiError, SbiServiceType};

type UeStore = crate::ue_store::UeStore<UeNasContext>;

/// For the ends of subscriptions that no UE has.
static PLACES: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_UDM_PURGES)));

/// The time between two looks for a record.
const LOOK_AGAIN: Duration = Duration::from_millis(200);

/// The NGAP task takes the record of a UE out of the store while it moves it to another
/// connection. A UE has no record only when it has none at so many looks more.
const LOOKS_FOR_A_RECORD: usize = 5;

fn now() -> i64 {
    i64::try_from(now_epoch_secs()).unwrap_or(i64::MAX)
}

/// What is to be given again for a UE.
#[derive(Clone)]
struct Owed {
    /// The record of the UE when it was added. It can have another one by now.
    record: u64,
    /// Which addition to the run it is of.
    round: u64,
    /// The registration, with its callback token: one that the UE got since is not lost.
    registration: Option<Lost>,
    /// The subscription to replace. One that the UE got since is not lost.
    subscription: Option<String>,
    /// The UE was active here after its registration was refused.
    active: bool,
}

#[derive(Clone, PartialEq)]
enum Lost {
    /// The one with this token.
    Token(String),
    /// Another one was on its way to the UDM when the notification came: whichever it is.
    Any,
    /// The UDM got the one with this token already, and the UE was about to have another one.
    AnyBut(String),
}

impl Lost {
    /// Whether the UDM has to get the registration with `token`.
    fn is(&self, token: &str) -> bool {
        match self {
            Self::Token(lost) => lost == token,
            Self::Any => true,
            Self::AnyBut(there) => there != token,
        }
    }
}

/// The UEs to restore, by SUPI.
pub struct UdmRestoration {
    run: Arc<Run<String>>,
    owed: Mutex<HashMap<String, Owed>>,
    rounds: std::sync::atomic::AtomicU64,
    /// Those that are registered at another AMF, as far as the UDM knows.
    outdated: Mutex<HashSet<String>>,
    /// Those that were restored, and whose SMFs are to be told of it.
    restored: Mutex<HashSet<String>>,
    /// The searches for UDMs, few for all the UEs together.
    searches: SearchAgain,
    /// When the UDMs were last searched because one did not answer.
    renewed: tokio::sync::Mutex<Option<tokio::time::Instant>>,
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether the registration of a UE may be given to the UDM again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Turn {
    Now,
    /// What this depends on ends by itself.
    Wait,
    /// The UE has no registration of this AMF at the UDM.
    Never,
}

/// This is asked directly before each request. A handover inside this AMF changes nothing, nor
/// does one to another AMF that is only being prepared.
pub(super) fn turn_of(ue: &UeNasContext) -> Turn {
    // A provisional record is a copy, or that of a UE which another AMF still serves.
    if ue.is_provisional() || ue.amf_ue.uecm_dereg_token.is_none() {
        return Turn::Never;
    }
    if handover_to_amf::is_elsewhere(&ue.amf_ue) {
        return Turn::Never;
    }
    // One that got the HANDOVER COMMAND arrives at the other AMF, or stays here.
    if ue.amf_ue.uecm_registration_running || handover_to_amf::may_be_elsewhere(&ue.amf_ue) {
        return Turn::Wait;
    }
    Turn::Now
}

/// A UE that is registered at the UDM, as the store has it now.
pub(super) struct Registered {
    record: u64,
    token: String,
    /// As the record has it, and where the UE is, for [`Self::guami`].
    kept_guami: Option<UecmGuami>,
    plmn: PlmnId,
    pei: Option<String>,
    access: crate::sbi_path::ServedAccess,
    synchronized: Option<i64>,
    /// It is not the time to restore it.
    waits: bool,
    active: bool,
    subscription: Option<String>,
    subscription_token: Option<String>,
}

impl Registered {
    /// The store of the UEs is locked meanwhile, so this must not lock the context: others hold
    /// the context and then lock the store.
    pub(super) fn of(record: u64, ue: &UeNasContext) -> Option<Self> {
        let turn = turn_of(ue);
        if turn == Turn::Never {
            return None;
        }
        Some(Self {
            record,
            token: ue.amf_ue.uecm_dereg_token.clone()?,
            kept_guami: ue.amf_ue.uecm_guami.clone(),
            plmn: ue.amf_ue.nr_tai.plmn_id.clone(),
            pei: ue.amf_ue.pei.clone(),
            access: crate::sbi_path::ServedAccess::of(&ue.amf_ue),
            synchronized: ue.amf_ue.udm_synchronization.at,
            waits: turn == Turn::Wait,
            active: !ue.cm_idle && !ue.restored,
            subscription: ue.sdm_subscription_id.clone(),
            subscription_token: ue.amf_ue.sdm_notify_token.clone(),
        })
    }

    /// The GUAMI of its registration, as [`registered_uecm_guami`]. Not while the store is
    /// locked.
    fn guami(&self) -> UecmGuami {
        let kept = self.kept_guami.clone();
        kept.unwrap_or_else(|| own_uecm_guami(&self.plmn))
    }

    /// Its registration, if the UDM lost what it had until now.
    fn lost(&self) -> Lost {
        match self.waits {
            true => Lost::Any,
            false => Lost::Token(self.token.clone()),
        }
    }

    /// The one in `record`, if that is still of `supi`.
    fn at(store: &UeStore, record: u64, supi: &str) -> Option<Self> {
        let of = |ue: &UeNasContext| Self::of(record, ue).filter(|_| has_supi(supi)(ue));
        store.with(record, of).flatten()
    }

    /// The one of `supi` in any record: this looks at all of them.
    fn find(store: &UeStore, supi: &str) -> Option<Self> {
        let of = |id| Self::at(store, id, supi);
        store.ids_matching(has_supi(supi)).into_iter().find_map(of)
    }
}

fn has_supi(supi: &str) -> impl Fn(&UeNasContext) -> bool + '_ {
    |ue| ue.amf_ue.supi.as_deref() == Some(supi)
}

/// Whether all the records are looked at when the one that a UE had does not fit. That takes
/// long with many UEs, so it is not done at each look.
fn looks_at_all(look: usize) -> bool {
    look == 0 || look == LOOKS_FOR_A_RECORD
}

/// The UE, when it is its turn; `None` when it has no registration to restore. One that has to
/// wait has another turn, so that it takes no slot from the others. `record` is where it was.
async fn at_its_turn(
    store: &UeStore,
    record: u64,
    supi: &str,
) -> std::result::Result<Option<Registered>, Outcome> {
    for look in 0..=LOOKS_FOR_A_RECORD {
        if look > 0 {
            tokio::time::sleep(LOOK_AGAIN).await;
        }
        let mut found = Registered::at(store, record, supi);
        if found.is_none() && looks_at_all(look) {
            found = Registered::find(store, supi);
        }
        if let Some(ue) = found {
            return if ue.waits {
                Err(Outcome::Later)
            } else {
                Ok(Some(ue))
            };
        }
    }
    Ok(None)
}

/// Change the record that `is_it`: `record`, or the one that the UE has now. Whether there is
/// one.
async fn change_record(
    store: &UeStore,
    record: u64,
    is_it: impl Fn(&UeNasContext) -> bool,
    mut change: impl FnMut(&mut UeNasContext),
) -> bool {
    for look in 0..=LOOKS_FOR_A_RECORD {
        if look > 0 {
            tokio::time::sleep(LOOK_AGAIN).await;
        }
        let mut change_it = |id| {
            let changed = store.with_mut(id, |ue| is_it(ue).then(|| change(ue)).is_some());
            changed == Some(true)
        };
        // To write a record locks the store, so it is read first.
        if store.with(record, &is_it) == Some(true) && change_it(record) {
            return true;
        }
        if looks_at_all(look) && store.ids_matching(&is_it).into_iter().any(&mut change_it) {
            return true;
        }
    }
    false
}

fn has_registration(token: &str) -> impl Fn(&UeNasContext) -> bool + '_ {
    |ue| ue.amf_ue.uecm_dereg_token.as_deref() == Some(token)
}

/// Whether what the UDM has for `ue` may be lost.
pub(super) fn is_affected(loss: &DataLoss, ue: &AmfUe) -> bool {
    let Some(supi) = ue.supi.as_deref() else {
        return false;
    };
    let nssai = ue.am_data.as_ref().map(|data| &data["nssai"]);
    let slices = ["defaultSingleNssais", "singleNssais"]
        .into_iter()
        .filter_map(|name| nssai?[name].as_array())
        .flatten()
        .cloned()
        .collect();
    let by_slice = ue
        .smf_select_data
        .as_ref()
        .and_then(|data| data["subscribedSnssaiInfos"].as_object());
    let dnns = by_slice
        .into_iter()
        .flat_map(|infos| infos.values())
        .filter_map(|info| info["dnnInfos"].as_array())
        .flatten()
        .filter_map(|info| info["dnn"].as_str())
        .collect();
    loss.affects(&Affected {
        supi,
        gpsis: ue.gpsi.as_deref().into_iter().collect(),
        slices,
        dnns,
        synchronized: ue.udm_synchronization.at,
    })
}

pub(super) fn outcome_of(failure: &SbiError) -> Outcome {
    match failure {
        SbiError::PeerStatus {
            status,
            cause,
            retry_after,
            ..
        } => Outcome::of_failure(Some(*status), cause.as_deref(), *retry_after),
        SbiError::TokenRefused { status, .. } => Outcome::of_failure(Some(*status), None, None),
        SbiError::ResponseParseError(_) => Outcome::Failed,
        SbiError::NfInstanceNotFound => Outcome::NoUdm,
        _ => Outcome::of_failure(None, None, None),
    }
}

impl UdmRestoration {
    pub fn new(pace: Pace) -> Arc<Self> {
        Arc::new(Self {
            run: Run::new(pace),
            owed: Mutex::default(),
            rounds: Default::default(),
            outdated: Mutex::default(),
            restored: Mutex::default(),
            searches: SearchAgain::new(),
            renewed: Default::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn pace(&self) -> Pace {
        self.run.pace()
    }

    pub fn counts(&self) -> Counts {
        self.run.counts()
    }

    /// The UDM may have lost what `loss` says. `udm`: the one that is configured, if any.
    pub fn begin(
        self: &Arc<Self>,
        loss: DataLoss,
        store: Arc<UeStore>,
        udm: Option<(String, u16)>,
    ) {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.take_in(&loss, store, udm).await });
    }

    /// What [`Self::begin`] does. When it returns, the affected UEs are in the run.
    pub(super) async fn take_in(
        self: &Arc<Self>,
        loss: &DataLoss,
        store: Arc<UeStore>,
        udm: Option<(String, u16)>,
    ) {
        let sbi = nextgcore_sbi::context::global_context();
        if loss.moves_udm() {
            log::info!("The UDM group of UEs changed: the UDMs are discovered again");
            sbi.rediscover(NfType::Udm, "nudm-uecm").await;
        }
        if loss.moves_ausf() {
            log::info!("The AUSF group of UEs changed: the AUSFs are discovered again");
            sbi.rediscover(NfType::Ausf, "nausf-auth").await;
        }
        let wants_registration = loss.wants(Data::UecmRegistration);
        let wants_subscription = loss.wants(Data::SdmSubscribe);
        let find_affected = || {
            store.read_matching(|ue| {
                let registered = Registered::of(0, ue)?;
                is_affected(loss, &ue.amf_ue).then(|| {
                    let lost = registered.lost();
                    let owed = Owed {
                        record: 0,
                        round: 0,
                        registration: wants_registration.then_some(lost),
                        subscription: registered.subscription.filter(|_| wants_subscription),
                        active: false,
                    };
                    (ue.amf_ue.supi.clone().unwrap_or_default(), owed)
                })
            })
        };
        let mut affected: HashMap<String, Owed> = HashMap::new();
        for look in 0..2 {
            // A record can be out of the store for a moment.
            if look > 0 {
                tokio::time::sleep(LOOK_AGAIN * LOOKS_FOR_A_RECORD as u32).await;
            }
            for (record, (supi, owed)) in find_affected() {
                affected.entry(supi).or_insert(Owed { record, ..owed });
            }
        }
        if loss.moves_udm() {
            for owed in affected.values() {
                store.with_mut(owed.record, |ue| ue.sdm_subscription_udm = None);
            }
        }
        let not_compared = loss.not_compared();
        if !not_compared.is_empty() {
            log::info!(
                "Not known of a UE, so each one matches: {}",
                not_compared.join(", ")
            );
        }
        if !wants_registration && !wants_subscription {
            log::info!("A data loss at the UDR: nothing of this AMF is to be restored");
            return;
        }
        log::warn!(
            "A data loss at the UDR: {} UEs of this AMF are to be restored at the UDM",
            affected.len()
        );
        self.add(
            affected.into_iter().collect(),
            loss.within(now()),
            store,
            udm,
        );
    }

    fn add(
        self: &Arc<Self>,
        ues: Vec<(String, Owed)>,
        within: Option<Duration>,
        store: Arc<UeStore>,
        udm: Option<(String, u16)>,
    ) {
        let mut owed = lock(&self.owed);
        if self.run.counts().waiting == 0 {
            // Those that were given up.
            owed.clear();
        }
        let round = self
            .rounds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let supis: Vec<String> = ues.iter().map(|(supi, _)| supi.clone()).collect();
        for (supi, new) in ues {
            let more = match owed.get(&supi) {
                Some(old) => Owed {
                    record: new.record,
                    registration: new.registration.or_else(|| old.registration.clone()),
                    subscription: new.subscription.or_else(|| old.subscription.clone()),
                    active: new.active || old.active,
                    round,
                },
                None => Owed { round, ..new },
            };
            owed.insert(supi, more);
        }
        drop(owed);
        let work = Work {
            of: Arc::clone(self),
            store,
            udm,
        };
        self.run.add(supis, within, work);
    }

    /// Give the UDM what is owed for `supi`.
    async fn restore(&self, store: &UeStore, udm: &Udm, supi: &str) -> Outcome {
        let Some(owed) = lock(&self.owed).get(supi).cloned() else {
            return Outcome::Nothing;
        };
        let registered = self.restore_registration(store, udm, supi, &owed).await;
        if !matches!(registered, Outcome::Done | Outcome::Nothing) {
            return registered;
        }
        // It is not given again when the subscription needs another try.
        self.note(supi, &owed, |owed| owed.registration = None);
        let subscribed = restore_subscription(store, udm, supi, &owed).await;
        match subscribed {
            Outcome::Done | Outcome::Nothing => {
                self.note(supi, &owed, |owed| owed.subscription = None);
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

    /// `done` of what is owed for `supi`, unless another notification came meanwhile: the run
    /// asks for the UE again then.
    fn note(&self, supi: &str, before: &Owed, done: impl FnOnce(&mut Owed)) {
        let mut all = lock(&self.owed);
        let Some(owed) = all.get_mut(supi).filter(|owed| owed.round == before.round) else {
            return;
        };
        done(owed);
        if owed.registration.is_none() && owed.subscription.is_none() {
            all.remove(supi);
        }
    }

    async fn restore_registration(
        &self,
        store: &UeStore,
        udm: &Udm,
        supi: &str,
        owed: &Owed,
    ) -> Outcome {
        let Some(lost) = &owed.registration else {
            return Outcome::Nothing;
        };
        // The registration that the UDM got from here. When the UE has another one afterwards,
        // or none, the UDM may have got the two in either order, and is told again.
        let mut sent: Option<Registered> = None;
        let mut told_again = false;
        // A registration whose purge failed, and how often it was tried.
        let mut unpurged: Option<Registered> = None;
        let mut purges = 1;
        let mut record = owed.record;
        loop {
            // Before the UE is looked at: a discovery takes its time.
            let udm = match udm.producer(SbiServiceType::NudmUecm, supi).await {
                Ok(udm) => udm,
                Err(outcome) => return outcome,
            };
            let ue = match at_its_turn(store, record, supi).await {
                Ok(ue) => ue,
                Err(outcome) => return outcome,
            };
            let done = match sent.is_some() || told_again {
                true => Outcome::Done,
                false => Outcome::Nothing,
            };
            let Some(ue) = ue else {
                // The UE left while its registration was given again.
                if let Some(sent) = sent.take().or_else(|| unpurged.take()) {
                    let guami = sent.guami();
                    let ended = crate::sbi_path::call_udm_uecm_deregistration(&udm, supi, &guami);
                    if let Err(e) = ended.await {
                        log::warn!("A UE left while it was restored, and its purge failed: {e}");
                        if let Some(wait) = crate::sbi_path::peer_update_retry_wait(purges, &e) {
                            tokio::time::sleep(wait).await;
                            purges += 1;
                            // The UE is looked at again: it can be back by now.
                            unpurged = Some(sent);
                        }
                    }
                    told_again = true;
                    continue;
                }
                return done;
            };
            record = ue.record;
            let is_there = match &sent {
                Some(sent) => sent.token == ue.token,
                None => !told_again && !lost.is(&ue.token),
            };
            if is_there {
                return done;
            }
            // Without a time the UDM takes the registration as the one that serves the UE.
            let since = (!ue.active && !owed.active).then(|| ue.synchronized.unwrap_or(0));
            let instance = amf_instance_id();
            let answer = crate::sbi_path::restore_udm_uecm_registration(
                &udm,
                supi,
                &instance,
                &ue.token,
                &ue.guami(),
                ue.pei.as_deref(),
                ue.access,
                since,
            )
            .await;
            match answer {
                Ok(()) => {
                    // Should the UE have another turn, only another registration is given.
                    let there = Lost::AnyBut(ue.token.clone());
                    self.note(supi, owed, |owed| owed.registration = Some(there));
                    change_record(store, record, has_registration(&ue.token), |ue| {
                        ue.amf_ue.udm_synchronization = UdmSynchronization::now();
                    })
                    .await;
                    sent = Some(ue);
                }
                Err(SbiError::PeerStatus {
                    status: 403,
                    cause: Some(cause),
                    ..
                }) if cause == "INVALID_GUAMI" && since.is_some() => {
                    change_record(store, record, has_registration(&ue.token), |ue| {
                        ue.amf_ue.udm_synchronization.outdated = true;
                    })
                    .await;
                    self.is_outdated(supi);
                    return Outcome::Outdated;
                }
                Err(e) => {
                    log::debug!("A registration was not restored: {e}");
                    return outcome_of(&e);
                }
            }
        }
    }

    /// A UDM did not answer: the NRF may know another one of its group, or not know this one any
    /// more. The profiles that the AMF has can be valid for long.
    async fn renew_the_udms(&self) {
        let mut renewed = self.renewed.lock().await;
        if renewed.is_some_and(|at| at.elapsed() < nextgcore_sbi::search_again::BACK_OFF) {
            return;
        }
        crate::sbi_path::renew_udms().await;
        *renewed = Some(tokio::time::Instant::now());
    }

    /// The UDM has a later registration of `supi` at another AMF.
    pub(super) fn is_outdated(&self, supi: &str) {
        lock(&self.outdated).insert(supi.to_string());
    }

    /// Register the UEs that are active here although the UDM has another AMF for them. That
    /// they are active says that they are served here.
    pub(super) fn register_the_active(
        self: &Arc<Self>,
        store: &Arc<UeStore>,
        udm: Option<(String, u16)>,
    ) {
        let mut outdated = lock(&self.outdated);
        if outdated.is_empty() {
            return;
        }
        let found = store.read_matching(|ue| {
            let supi = ue
                .amf_ue
                .supi
                .as_ref()
                .filter(|supi| outdated.contains(*supi))?;
            let outdated = ue.amf_ue.udm_synchronization.outdated;
            Some((supi.clone(), Registered::of(0, ue).filter(|_| outdated)))
        });
        // One that left, or registered since, is not outdated any more.
        outdated.retain(|supi| {
            let mut records = found.iter().map(|(_, record)| record);
            records.any(|(of, ue)| of == supi && ue.as_ref().is_some_and(|ue| !ue.active))
        });
        drop(outdated);
        let active: Vec<_> = found
            .into_iter()
            .filter_map(|(record, (supi, ue))| {
                let ue = ue.filter(|ue| ue.active)?;
                let owed = Owed {
                    record,
                    round: 0,
                    registration: Some(ue.lost()),
                    subscription: ue.subscription,
                    active: true,
                };
                Some((supi, owed))
            })
            .collect();
        if !active.is_empty() {
            log::info!(
                "{} UEs are active here and registered at another AMF: they are registered here",
                active.len()
            );
            self.add(active, None, Arc::clone(store), udm);
        }
    }
}

/// What the run needs of the AMF.
struct Work {
    of: Arc<UdmRestoration>,
    store: Arc<UeStore>,
    /// The UDM that is configured, if any.
    udm: Option<(String, u16)>,
}

impl Restore<String> for Work {
    async fn places(&self, supi: &String) -> Vec<Place> {
        if self.udm.is_some() {
            return vec![Place::Configured];
        }
        let registers = |owed: &Owed| owed.registration.is_some();
        let service = match lock(&self.of.owed).get(supi).is_none_or(registers) {
            true => SbiServiceType::NudmUecm,
            false => SbiServiceType::NudmSdm,
        };
        crate::sbi_path::udms_for(service, supi, &self.of.searches).await
    }

    async fn send(&self, supi: String, at: Place) -> Outcome {
        let udm = Udm {
            at,
            configured: self.udm.clone(),
        };
        let outcome = self.of.restore(&self.store, &udm, &supi).await;
        if outcome == Outcome::Done {
            lock(&self.of.restored).insert(supi);
        }
        if matches!((&outcome, &udm.at), (Outcome::Busy(_), Place::Nf(_))) {
            self.of.renew_the_udms().await;
        }
        outcome
    }
}

/// The UDM that the run chose for a UE.
struct Udm {
    at: Place,
    configured: Option<(String, u16)>,
}

impl Udm {
    async fn producer(
        &self,
        service: SbiServiceType,
        supi: &str,
    ) -> std::result::Result<Producer, Outcome> {
        if let Some((host, port)) = &self.configured {
            return Ok(Producer::At(host.clone(), *port));
        }
        let found = crate::sbi_path::udm_at(&self.at, service, supi).await;
        found.map_err(|e| outcome_of(&e))
    }
}

/// End the subscription `old`, which a new one took the place of (#4048). Tried once, and not
/// for long: after a restart of the only UDM nobody is at its address, for any UE.
async fn end_the_replaced(udm: Producer, supi: String, old: String) {
    static PLACES: Semaphore = Semaphore::const_new(16);
    let end = async {
        let _place = PLACES.acquire().await;
        crate::sbi_path::call_udm_sdm_unsubscribe(&udm, &supi, &old).await
    };
    match tokio::time::timeout(Duration::from_secs(30), end).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => log::debug!("The replaced SDM subscription {old} was not ended: {e}"),
        Err(_) => log::debug!("The replaced SDM subscription {old} was not ended in time"),
    }
}

/// The subscription to the changes of the UE's data, with the token that it has, so that the
/// UDM puts it in the place of the old one.
async fn restore_subscription(store: &UeStore, udm: &Udm, supi: &str, owed: &Owed) -> Outcome {
    let Some(old) = &owed.subscription else {
        return Outcome::Nothing;
    };
    let udm = match udm.producer(SbiServiceType::NudmSdm, supi).await {
        Ok(udm) => udm,
        Err(outcome) => return outcome,
    };
    let ue = match at_its_turn(store, owed.record, supi).await {
        Ok(ue) => ue.filter(|ue| ue.subscription.as_ref() == Some(old)),
        Err(outcome) => return outcome,
    };
    let Some(ue) = ue else {
        return Outcome::Nothing;
    };
    let token = ue.subscription_token.clone();
    let token = token.unwrap_or_else(crate::sbi_path::new_callback_token);
    let instance = amf_instance_id();
    let since = (!ue.active && !owed.active).then(|| ue.synchronized.unwrap_or(0));
    let answer =
        crate::sbi_path::restore_udm_sdm_subscription(&udm, supi, &instance, &token, since).await;
    let (id, at) = match answer {
        Ok(made) => made,
        Err(e) => {
            log::debug!("A subscription was not restored: {e}");
            return outcome_of(&e);
        }
    };
    let place_of_the_old = Mutex::new(None);
    let has_the_old = |now: &UeNasContext| {
        now.amf_ue.supi.as_deref() == Some(supi) && now.sdm_subscription_id.as_ref() == Some(old)
    };
    let is_of_the_ue = change_record(store, ue.record, has_the_old, |now| {
        now.sdm_subscription_id = Some(id.clone());
        let before = std::mem::replace(&mut now.sdm_subscription_udm, at.clone());
        *lock(&place_of_the_old) = before;
        now.amf_ue.sdm_notify_token = Some(token.clone());
    });
    let is_of_the_ue = is_of_the_ue.await;
    let place_of_the_old = lock(&place_of_the_old).take();
    if !is_of_the_ue {
        // The UE left, or has another subscription meanwhile.
        let udm = at.map_or(udm, |(host, port)| Producer::At(host, port));
        let places = Arc::clone(&PLACES);
        let supi = supi.to_string();
        drop(spawn_sdm_unsubscribe(places, None, Some(udm), supi, id));
    } else if id != *old {
        // It may not be lost: with several UDMs, another one can have it. Not known where: at
        // the one that has the new one now.
        let udm = place_of_the_old.map_or(udm, |(host, port)| Producer::At(host, port));
        tokio::spawn(end_the_replaced(udm, supi.to_string(), old.clone()));
    }
    Outcome::Done
}

impl NgapServer {
    /// Tell the SMFs of the UEs that were restored since the last call. One that cannot be told
    /// restores the UE in its own run.
    fn tell_the_smfs_of_the_restored(&self) {
        let restored = std::mem::take(&mut *lock(&self.udm_restoration.restored));
        if restored.is_empty() {
            return;
        }
        let found = self.ue_auth_state.read_matching(|ue| {
            let supi = ue.amf_ue.supi.as_ref()?;
            (restored.contains(supi) && !ue.is_provisional()).then_some(())
        });
        let ues: HashSet<u64> = found.into_iter().map(|(record, ())| record).collect();
        // One pass over the sessions of all UEs, not one for each UE.
        for (session, smf) in &self.sm_context_smfs {
            if !smf.amf_resynched || !ues.contains(&session.0) {
                continue;
            }
            let Some(sm_ref) = self.sm_context_refs.get(session).cloned() else {
                continue;
            };
            let smf = smf.clone();
            self.sbi_offload.spawn(async move {
                let at = smf.dial().await;
                if let Err(e) = crate::sbi_path::call_smf_amf_resynched(&at, &sm_ref).await {
                    log::debug!(
                        "SM context {sm_ref}: its SMF does not know of the restored UE: {e}"
                    );
                }
                None
            });
        }
    }

    /// Once a second: [`UdmRestoration::register_the_active`], and
    /// [`Self::tell_the_smfs_of_the_restored`].
    pub(super) fn register_active_ues_at_the_udm(&mut self) {
        if self.udm_restoration_looked.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.udm_restoration_looked = std::time::Instant::now();
        let udm = self.pinned_udm();
        self.udm_restoration
            .register_the_active(&self.ue_auth_state, udm);
        self.tell_the_smfs_of_the_restored();
    }
}
