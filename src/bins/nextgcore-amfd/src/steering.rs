//! Steering of roaming and UE parameters update (TS 33.501 §6.14.2, §6.15.2, #3494).
//!
//! The UDM gives `sorInfo` and `upuInfo`, protected by the AUSF for the UE: with the am-data
//! of a registration, or in a notification of a change. The AMF passes them on and does not
//! judge what they say. What the UE acknowledges goes to the UDM, which alone can check it.
//!
//! - `sorInfo` of a registration goes in its REGISTRATION ACCEPT. Everything else goes in a
//!   DL NAS TRANSPORT of its own, once the UE is registered and its context is set up.
//! - An idle UE is paged once for new information. If it does not answer, the information
//!   waits for its next connection.
//! - Newer information of a kind replaces what still waits. While the UE owes the
//!   acknowledgement of one, a newer one waits until it is there or the connection has
//!   ended: an acknowledgement does not say what it is for.
//! - What waits is protected with the K_AUSF of the UE. A new primary authentication makes
//!   another one, and the UE would refuse what was made before, so that is dropped. Without
//!   one it goes on waiting through a registration that brings nothing new.
//! - What waits is held in the UE's record only. It is lost, with a line in the log, when
//!   the record goes (a deregistration, a move to another AMF), and with a restart.

use std::time::Duration;

use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::message_priority::with_priority;
use nextgcore_sbi::ue_containers::{sor_container, upu_container};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::context::AmfUe;
use crate::gmm_handler::payload_container_type;
use crate::sbi_path::{retry_peer_update, SbiError};

/// The IEI of the SOR transparent container (TS 24.501 Tables 8.2.7.1.1 and 8.2.8.1.1).
const SOR_CONTAINER_IEI: u8 = 0x73;
/// "SOR data type" and "UPU data type" in the header: an acknowledgement of the UE.
const ACKNOWLEDGEMENT: u8 = 0x01;

/// How many acknowledgements wait for an answer of a UDM at once.
const MAX_ACKNOWLEDGEMENTS: usize = 64;
static ACKNOWLEDGEMENTS: Semaphore = Semaphore::const_new(MAX_ACKNOWLEDGEMENTS);
/// The time limit of one try, and of all tries for one acknowledgement.
const TRY_LIMIT: Duration = Duration::from_secs(10);
const LIMIT: Duration = Duration::from_secs(300);

/// What the UDM has for the UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Steering,
    Parameters,
}

impl Kind {
    /// In the order in which they are sent.
    pub(crate) const ALL: [Self; 2] = [Self::Steering, Self::Parameters];

    /// The member of the am-data.
    pub(crate) fn member(self) -> &'static str {
        match self {
            Self::Steering => "sorInfo",
            Self::Parameters => "upuInfo",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Steering => "steering of roaming information",
            Self::Parameters => "UE parameters update",
        }
    }

    /// The payload container type of a NAS TRANSPORT (TS 24.501 §9.11.3.40).
    pub(crate) fn container_type(self) -> u8 {
        match self {
            Self::Steering => payload_container_type::SOR_TRANSPARENT_CONTAINER,
            Self::Parameters => payload_container_type::UE_PARAMETERS_UPDATE,
        }
    }

    /// "ACK" in the header (figures 9.11.3.51.5 and 9.11.3.53A.6): the UE is to acknowledge.
    fn ack_requested(self) -> u8 {
        match self {
            Self::Steering => 0x08,
            Self::Parameters => 0x02,
        }
    }

    /// The resource that takes the acknowledgement, and the member for the MAC of the UE
    /// (TS 29.503 §5.2.2.6, §6.1.6.2.25).
    fn acknowledged_at(self) -> (&'static str, &'static str) {
        match self {
            Self::Steering => ("sor-ack", "sorMacIue"),
            Self::Parameters => ("upu-ack", "upuMacIue"),
        }
    }

    /// The contents of the container of `info`.
    fn code(self, info: &Value) -> Result<Vec<u8>, String> {
        match self {
            Self::Steering => sor_container(info),
            Self::Parameters => upu_container(info),
        }
    }
}

/// What waits for the UE.
#[derive(Clone, PartialEq)]
pub(crate) struct Waiting {
    pub(crate) container: Vec<u8>,
    /// The `provisioningTime` of the information.
    time: String,
    /// The UE was paged for it.
    paged: bool,
}

/// Without the container.
impl std::fmt::Debug for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Waiting").finish_non_exhaustive()
    }
}

impl Waiting {
    /// What tells it from every other one: its time, and the MAC and the counter in the
    /// container. Two updates can have the same time.
    fn mark(&self) -> (String, Vec<u8>) {
        let mac_and_counter = self.container.iter().skip(1).take(18);
        (self.time.clone(), mac_and_counter.copied().collect())
    }
}

/// The acknowledgement that the UE owes.
#[derive(Clone)]
struct Owed {
    time: String,
    /// The AMF UE NGAP ID it was sent on. Each NG connection has its own, and a handover
    /// keeps it.
    connection: u64,
    /// It was in a REGISTRATION ACCEPT, so the REGISTRATION COMPLETE acknowledges it.
    in_accept: bool,
}

/// The information of one [`Kind`] that is on its way.
#[derive(Clone, Default)]
struct Transfer {
    waiting: Option<Waiting>,
    owed: Option<Owed>,
    /// The [`Waiting::mark`] of the one sent last.
    sent: Option<(String, Vec<u8>)>,
}

impl Transfer {
    /// `waiting` is sent on `connection`.
    fn sent(&mut self, kind: Kind, waiting: &Waiting, connection: u64, in_accept: bool) {
        let asked = waiting.container[0] & kind.ack_requested() != 0;
        self.owed = asked.then(|| Owed {
            time: waiting.time.clone(),
            connection,
            in_accept,
        });
        self.sent = Some(waiting.mark());
    }
}

/// The information of the UDM for a UE that is on its way.
#[derive(Clone, Default)]
pub struct Steering([Transfer; 2]);

/// Without the containers.
impl std::fmt::Debug for Steering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut shown = f.debug_struct("Steering");
        for kind in Kind::ALL {
            let it = &self.0[kind as usize];
            shown.field(kind.member(), &(it.waiting.is_some(), it.owed.is_some()));
        }
        shown.finish()
    }
}

impl Steering {
    /// What waits, by its names.
    pub(crate) fn waits_for(&self) -> Vec<&'static str> {
        let waits = |kind: &Kind| self.0[*kind as usize].waiting.is_some();
        Kind::ALL
            .into_iter()
            .filter(waits)
            .map(Kind::name)
            .collect()
    }

    /// Drop what waits for UE `id`, because of `why`: a line for the log for each.
    pub(crate) fn drop_waiting(&mut self, id: u64, why: &str) -> Vec<String> {
        let names = self.waits_for();
        self.0.iter_mut().for_each(|it| it.waiting = None);
        let line = |name| format!("UE {id}: {name} that waited for it is dropped: {why}");
        names.into_iter().map(line).collect()
    }

    /// Something waits for which the UE was not paged. It counts as paged from now on.
    pub(crate) fn take_unpaged(&mut self) -> bool {
        let waiting = self.0.iter_mut().filter_map(|t| t.waiting.as_mut());
        let new = waiting.map(|w| !std::mem::replace(&mut w.paged, true));
        new.fold(false, |any, new| any | new)
    }

    /// The UE owes an acknowledgement on `connection`.
    pub(crate) fn owes_on(&self, connection: u64) -> bool {
        let mut owed = self.0.iter().filter_map(|t| t.owed.as_ref());
        owed.any(|owed| owed.connection == connection)
    }

    /// What to send on `connection` now, each in a message of its own. It counts as sent.
    pub(crate) fn take_due(&mut self, connection: u64) -> Vec<(Kind, Waiting)> {
        let mut out = Vec::new();
        for kind in Kind::ALL {
            let it = &mut self.0[kind as usize];
            if it.owed.as_ref().is_some_and(|o| o.connection == connection) {
                continue;
            }
            if let Some(waiting) = it.waiting.take() {
                it.sent(kind, &waiting, connection, false);
                out.push((kind, waiting));
            }
        }
        out
    }

    /// `waiting` of [`Self::take_due`] did not go out: it waits again, for the next
    /// connection.
    pub(crate) fn not_sent(&mut self, kind: Kind, waiting: Waiting) {
        self.0[kind as usize] = Transfer {
            waiting: Some(waiting),
            ..Transfer::default()
        };
    }
}

/// Code `info` for the UE. Information that cannot be coded is not sent.
pub(crate) fn coded(kind: Kind, info: &Value) -> Option<Waiting> {
    let time = info.get("provisioningTime").and_then(Value::as_str);
    let coded = time
        .ok_or_else(|| "provisioningTime is mandatory".to_string())
        .and_then(|time| Ok((kind.code(info)?, time.to_string())));
    match coded {
        Ok((container, time)) => Some(Waiting {
            container,
            time,
            paged: false,
        }),
        Err(e) => {
            let name = kind.name();
            log::warn!("{name} not sent to a UE: it cannot be coded");
            // It may show a part of the information.
            log::debug!("{name} not coded: {e}");
            None
        }
    }
}

/// Take the information for the UE out of `am_data`, which the UDM has just given for a
/// registration of `ue`. It is for this one time, so it is not kept with the subscription
/// data. The registration goes on without what cannot be coded. What waits stays, unless
/// there is something newer of its kind.
pub(crate) fn take_from(am_data: &mut Value, ue: &mut AmfUe) {
    for kind in Kind::ALL {
        let info = am_data
            .as_object_mut()
            .and_then(|d| d.remove(kind.member()));
        if let Some(waiting) = info.and_then(|info| coded(kind, &info)) {
            ue.steering.get_or_insert_default().0[kind as usize].waiting = Some(waiting);
        }
    }
}

/// Take in what a notification of the UDM has for the UE, `None` for information that is
/// withdrawn. Whether something new waits. The one that waits or was sent last changes
/// nothing when it comes again.
pub(crate) fn take_in(changes: Vec<(Kind, Option<Waiting>)>, ue: &mut AmfUe) -> bool {
    let mut new = false;
    for (kind, info) in changes {
        let held = ue.steering.as_ref().map(|s| &s.0[kind as usize]);
        let mark = info.as_ref().map(Waiting::mark);
        let known = mark.is_some()
            && held
                .is_some_and(|t| t.sent == mark || t.waiting.as_ref().map(Waiting::mark) == mark);
        if known {
            continue;
        }
        new |= info.is_some();
        if info.is_some() || held.is_some() {
            ue.steering.get_or_insert_default().0[kind as usize].waiting = info;
        }
    }
    new
}

/// The IE for the REGISTRATION ACCEPT that is built now, if there is steering information to
/// send. It is given once: a repeated ACCEPT is the stored message. A UE that is registered
/// for emergency services only gets nothing, also later.
pub(crate) fn accept_ie(ue: &mut AmfUe, connection: u64, emergency_registered: bool) -> Vec<u8> {
    if emergency_registered {
        ue.steering = None;
    }
    let Some(it) = ue.steering.as_mut().map(|s| &mut s.0[0]) else {
        return Vec::new();
    };
    let Some(waiting) = it.waiting.take() else {
        return Vec::new();
    };
    let Ok(length) = u16::try_from(waiting.container.len()) else {
        return Vec::new();
    };
    it.sent(Kind::Steering, &waiting, connection, true);
    let mut ie = vec![SOR_CONTAINER_IEI];
    ie.extend(length.to_be_bytes());
    ie.extend(waiting.container);
    ie
}

/// Where the UE put an acknowledgement.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    RegistrationComplete,
    UlNasTransport,
}

/// The `AcknowledgeInfo` (TS 29.503 §6.1.6.2.25) for the UDM, if `container`, from its
/// header on, is the acknowledgement that the UE owes. `integrity_checked`: the message
/// passed the check. The UE sends one REGISTRATION COMPLETE, so nothing that was in the
/// ACCEPT is owed after it.
pub(crate) fn acknowledgement(
    ue: &mut AmfUe,
    connection: u64,
    kind: Kind,
    container: Option<&[u8]>,
    via: Via,
    integrity_checked: bool,
) -> Option<Value> {
    let name = kind.name();
    if !integrity_checked {
        if container.is_some() {
            log::warn!("{name}: an acknowledgement in an unprotected message is not used");
        }
        return None;
    }
    let owed = ue.steering.as_mut().and_then(|s| {
        let is_it = |o: &mut Owed| {
            o.connection == connection && o.in_accept == (via == Via::RegistrationComplete)
        };
        s.0[kind as usize].owed.take_if(is_it)
    });
    let container = container?;
    let Some(Owed { time, .. }) = owed else {
        log::warn!("{name}: a UE acknowledges what it was not asked about");
        return None;
    };
    // Figures 9.11.3.51.4 and 9.11.3.53A.5: the header and the MAC of the UE.
    let mac = container.get(1..17);
    let Some(mac) = mac.filter(|_| container[0] & ACKNOWLEDGEMENT != 0) else {
        log::warn!("{name}: the container of a UE is no acknowledgement");
        return None;
    };
    // Not as a container: a UDM has to say that it supports that (§6.1.8, feature 7).
    let (_, member) = kind.acknowledged_at();
    Some(json!({ "provisioningTime": time, member: hex::encode(mac) }))
}

/// The SOR transparent container of a REGISTRATION COMPLETE (from its header on).
pub(crate) fn of_complete(message: &[u8]) -> Option<Vec<u8>> {
    let mut ies = bytes::Bytes::copy_from_slice(message.get(3..)?);
    let complete = nextgcore_nas::fiveg::message::RegistrationComplete::decode(&mut ies).ok()?;
    complete.sor_transparent_container.filter(|c| !c.is_empty())
}

/// The kind and the payload container of a UL NAS TRANSPORT that has one of a [`Kind`].
pub(crate) fn of_transport(message: &[u8]) -> Option<(Kind, &[u8])> {
    let [container_type, high, low, rest @ ..] = message.get(3..)? else {
        return None;
    };
    let is_it = |kind: &Kind| kind.container_type() == container_type & 0x0F;
    let kind = Kind::ALL.into_iter().find(is_it)?;
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    Some((kind, rest.get(..length).unwrap_or_default()))
}

/// Give the UDM the acknowledgement `info` of UE `ue` (Nudm_SDM_Info), on a task of its own:
/// nothing waits for it. A failure is tried again, a limited number of times.
pub(crate) fn send_acknowledgement(
    kind: Kind,
    ue: u64,
    supi: String,
    info: Value,
    udm: impl std::future::Future<Output = Producer> + Send + 'static,
    priority: Option<u8>,
) {
    let (resource, _) = kind.acknowledged_at();
    let of = (kind.name(), resource);
    acknowledge(of, ue, supi, info, udm, priority);
}

/// Give the UDM the acknowledgement that UE `ue` has its new subscribed slices, which the UDM
/// gave with the provisioningTime `time` (TS 29.503 §5.2.2.6.4, #3959), as
/// [`send_acknowledgement`] does. An older UDM answers 404, which ends it.
pub(crate) fn acknowledge_slices(
    ue: u64,
    supi: String,
    time: &str,
    udm: impl std::future::Future<Output = Producer> + Send + 'static,
    priority: Option<u8>,
) {
    let of = ("new subscribed slices", "subscribed-snssais-ack");
    let info = json!({ "provisioningTime": time });
    acknowledge(of, ue, supi, info, udm, priority);
}

/// PUT `info` to the resource of the UE; the first of the pair is its name in the log.
fn acknowledge(
    (name, resource): (&'static str, &'static str),
    ue: u64,
    supi: String,
    info: Value,
    udm: impl std::future::Future<Output = Producer> + Send + 'static,
    priority: Option<u8>,
) {
    tokio::spawn(with_priority(priority, async move {
        let what = format!("the acknowledgement of UE {ue} ({name})");
        let tries = async {
            let udm = udm.await;
            retry_peer_update(&what, || async {
                let _place = ACKNOWLEDGEMENTS.acquire().await;
                let call = crate::sbi_path::call_udm_sdm_ack(&udm, &supi, resource, &info);
                let answer = tokio::time::timeout(TRY_LIMIT, call).await;
                answer.unwrap_or(Err(SbiError::Timeout))
            })
            .await
        };
        if tokio::time::timeout(LIMIT, tries).await.is_err() {
            log::warn!("{what} did not reach the UDM within {LIMIT:?}; giving up");
        }
    }));
}
