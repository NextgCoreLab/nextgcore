//! #686: UE contexts survive an AMF restart.
//!
//! # What 3GPP specifies, and what it leaves open
//!
//! TS 23.501 §5.21.2.3 (AMF auto-recovery): "AMF can either back up the UE contexts in
//! UDSF, or per GUAMI granularity in other AMFs". §4.2.5 and Annex C let any NF keep its
//! *unstructured* data, such as UE contexts, in a storage entity, as primary or secondary
//! storage. Annex C item 5 says AMF auto-recovery assumes exactly that.
//!
//! The rest is the implementation's choice:
//! - the record format: the data is "unstructured" (Annex C NOTE 1);
//! - when to write: §5.21.2.3 NOTE 1 says "frequency of backup is left to
//!   implementation", and Annex C item 2 calls storing *stable* state good practice;
//! - which store: the UDSF is optional (§6.2.12), and NOTE 2 lets it be collocated with
//!   the UDR.
//!
//! # What this module does
//!
//! - The storage entity is a MongoDB collection, `COLLECTION`, used as secondary
//!   storage. It sits in the same database (and driver) the UDR's subscriber data uses.
//! - Each registered UE in a stable state (registered, no NAS procedure in flight, with a
//!   security context) is a `StoredUeContext` keyed by SUPI.
//! - `NgapServer::persist_ue_contexts` compares every stable UE with what it last
//!   wrote, about once a second (`PERSIST_INTERVAL`). It hands only the changes to a
//!   writer thread, so no database round trip ever runs on the NGAP task.
//! - Every call to the store ends in time, also when the store takes the connection and
//!   never answers (#3164). Startup then goes on without the store, a write is retried by
//!   the next sweep, and an Initial UE Message is processed as if no record was found.
//! - A UE that is no longer held at all (deregistered, or released as unregistered)
//!   has its record deleted.
//! - At startup, `NgapServer::restore_ue_contexts` turns this AMF's records back into
//!   registered UEs before any NG association is accepted:
//!   - they are CM-IDLE, with their 5G-GUTI, NSSAI, NAS security context and PDU
//!     sessions;
//!   - a UE that was CM-CONNECTED at the crash has its N2 connection released as an NG
//!     Reset would release it (TS 23.502 §4.2.6): its sessions' user planes are
//!     DEACTIVATED at their SMFs, so downlink data pages the UE instead of going to a
//!     tunnel no gNB serves any more.
//!
//! # NAS COUNTs (TS 24.501 §4.4.3.1)
//!
//! The counts are written with the rest of the record, so after a crash they can be
//! behind the UE's by the messages exchanged since the last write.
//! - **Uplink:** the AMF estimates the received COUNT as the smallest above its stored one
//!   with the message's SN. That stays right while fewer than 256 uplink messages went
//!   unrecorded.
//!   - A SERVICE REQUEST that still fails the check is answered SERVICE REJECT #9, with
//!     the contexts kept (§4.4.4.3).
//!   - A mobility or periodic REGISTRATION REQUEST that fails gets authentication and SMC.
//! - **Downlink:** the stored value is the next COUNT to use. The UE takes the smallest
//!   COUNT above the largest it has verified that has the received SN. So on restore the
//!   AMF moves forward by `DL_COUNT_RESTORE_MARGIN` (127):
//!   - no COUNT is ever used twice with K_AMF, as long as at most 127 downlink messages
//!     went unrecorded (the store is written about once a second);
//!   - a conformant UE estimates the new COUNT correctly however many of those (0..=127)
//!     it received.
//!   - So does a UE that only accepts a forward SN step within half the SN space and
//!     treats a larger one as a replay. nextgsim does; the #686 restart proof found it
//!     with a margin of 254. The step is at most 128 here.
//!   - A larger margin breaks those UEs, and 256 breaks even a conformant UE when
//!     nothing went unrecorded.
//!
//! # Scope
//!
//! Only records written under this AMF's own `nfInstanceId` are restored. Its UECM
//! registration at the UDM still names this AMF (TS 29.503; #753 pins the id), so the
//! restored context is the one the core expects.
//!
//! A record of another AMF instance belongs to the AMF Set takeover of §5.21.2.3, which
//! has to update the UDM and the peers first. It is left in the store.
//!
//! Off unless `DB_URI_ENV` names a MongoDB. Without it nothing is written or restored.
//!
//! # Key material
//!
//! A record holds K_AMF, KNASint/enc, K_gNB and NH in clear. That is the same database
//! and trust domain as the UDR's subscriber K/OPc, so it needs the same access control
//! (authentication, network policy). No key or COUNT is logged (#861).

use super::subscribed_slices_change::SliceChange;
use super::ue_context_writer::UeContextWriter;
use super::{NgapServer, SessionSmf, UeNasContext};
use crate::context::{
    AssignedEbi, Bitrate, GmmCapability, Guti5gs, NgranCgi, PlmnId, PolicyAssociation, SNssai,
    Tai5gs, UeNetworkCapability, UeSecurityCapability,
};
use crate::n26_moved::EpsMove;
use nextgcore_dbi::mongodb::bson::{doc, from_bson, to_bson, Bson, DateTime, Document};
use nextgcore_dbi::mongodb::options::{FindOneOptions, ReplaceOptions};
use nextgcore_dbi::{Collection, DbiError, Store};
use nextgcore_sbi::log_redact::log_ue;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The environment variable naming the MongoDB the UE contexts are stored in, e.g.
/// `mongodb://mongo/nextgcore`. Unset (or empty): no storage, today's behaviour.
pub const DB_URI_ENV: &str = "AMF_UE_CONTEXT_DB_URI";

/// The MongoDB collection of stored UE contexts.
pub const COLLECTION: &str = "amf_ue_contexts";

/// The record format version. A record of another version is not restored.
pub const RECORD_VERSION: u32 = 1;

/// How often the stable UE contexts are compared with what was last written.
pub const PERSIST_INTERVAL: Duration = Duration::from_secs(1);

/// How far the downlink NAS COUNT moves on restore (see the module docs).
pub const DL_COUNT_RESTORE_MARGIN: u32 = 127;

/// How long the store's server selection may take at startup, unless the URI's
/// `serverSelectionTimeoutMS` says otherwise.
pub const SERVER_SELECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// The collection that numbers the AMF processes, see [`MongoBackend`].
const RUNS: &str = "amf_ue_context_runs";

/// How long after its time limit a write may still be done by the server. The kernel gives up
/// sending what a closed connection has left before that.
const MAX_LATE: Duration = Duration::from_secs(15 * 60);

/// How long the shutdown waits for the final flush to reach the store.
pub const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// One PDU session of a stored UE: what the AMF needs to address it at its SMF again.
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoredSession {
    pub psi: u8,
    pub sm_context_ref: String,
    /// The SMF holding the SM context (#669), as `(host, port)`.
    pub smf: Option<(String, u16)>,
    /// #2309: that SMF's NF instance ID, so a restored session follows the SMF to a
    /// new endpoint; absent when it was not known, or written before #2309.
    #[serde(default)]
    pub smf_instance: Option<String>,
    /// R1 M1 on #2311: several discovered SMFs shared the endpoint at Create, so no
    /// 404 from it is trusted; false when written before.
    #[serde(default)]
    pub smf_shared: bool,
    /// #2385: the apiRoot of the SM context's Location, where its exchanges go first
    /// (TS 29.500 §6.12.1); absent when it is the SMF's endpoint, or written before.
    #[serde(default)]
    pub smf_api_root: Option<crate::sbi_path::SmContextApiRoot>,
    /// #2385: the SM context's Binding Indication (TS 29.500 §6.12.2); absent when the
    /// SMF gave none, or written before.
    #[serde(default)]
    pub smf_binding: Option<String>,
    /// #3628: the SMF has the AMF-RESYNCHED feature; false when written before.
    #[serde(default)]
    pub smf_amf_resynched: bool,
    pub s_nssai: SNssai,
    pub dnn: Option<String>,
    /// The nonce of the session's `smContextStatusUri` token (#1518); absent for a
    /// session given the token-less URI, or written before #1518.
    #[serde(default)]
    pub status_nonce: Option<String>,
    /// The session went to the EPS with the UE (#3746); false when written before.
    #[serde(default)]
    pub moved_to_eps: bool,
}

/// The 5G NAS security context of a stored UE (TS 33.501 §6.3, TS 24.501 §4.4.2).
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoredSecurity {
    pub nas_ksi: u8,
    pub nas_tsc: u8,
    pub nas_ue_ksi: u8,
    pub nas_ue_tsc: u8,
    pub kamf: Vec<u8>,
    pub knas_int: Vec<u8>,
    pub knas_enc: Vec<u8>,
    pub kgnb: Vec<u8>,
    pub nh: Vec<u8>,
    pub nhcc: u8,
    pub selected_int_algorithm: u8,
    pub selected_enc_algorithm: u8,
    /// A record without it is of a UE that was not told (TS 24.501 §5.4.2.2).
    #[serde(default)]
    pub eps_nas_algorithms: Option<crate::context::EpsNasAlgorithms>,
    /// The largest uplink NAS COUNT verified (TS 24.501 §4.4.3.1).
    pub ul_count: u32,
    pub ul_count_established: bool,
    /// The next downlink NAS COUNT to use.
    pub dl_count: u32,
}

/// A registered UE's context as the storage entity holds it.
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoredUeContext {
    pub version: u32,
    /// The `nfInstanceId` of the AMF that wrote it.
    pub amf_instance_id: String,
    pub supi: String,
    pub suci: String,
    pub gpsi: Option<String>,
    pub pei: Option<String>,
    pub imeisv: Option<String>,
    pub msisdn: Vec<String>,
    pub home_plmn_id: PlmnId,
    pub guti: Guti5gs,
    pub tai: Tai5gs,
    pub cgi: NgranCgi,
    /// When `tai`/`cgi` were acquired (`AmfUe::ue_location_timestamp`, seconds; 0 =
    /// unknown). Defaulted, so a record an AMF without the field wrote still reads,
    /// with the age unknown (nextgsim#488).
    #[serde(default)]
    pub location_timestamp: u64,
    pub access_type: u8,
    pub registration_type: u8,
    pub requested_nssai: Vec<SNssai>,
    /// Absent in a record written before it was kept (#4011).
    #[serde(default)]
    pub slice_mapping: crate::slice_mapping::SliceMapping,
    pub allowed_nssai: Vec<SNssai>,
    pub rejected_nssai: Vec<SNssai>,
    pub ue_ambr: Bitrate,
    pub gmm_capability: GmmCapability,
    pub ue_security_capability: UeSecurityCapability,
    pub ue_network_capability: UeNetworkCapability,
    pub redcap_indication: bool,
    /// #1222: the UDM marks the subscriber for MPS or MCX. Defaulted, so a record an
    /// AMF without the field wrote still reads (it is then re-learnt from the next
    /// am-data).
    #[serde(default)]
    pub priority_subscription: bool,
    pub slice_admission_granted: bool,
    /// What it counts for at the NSACF. Absent in a record from before #4020.
    #[serde(default)]
    pub admissions: Vec<crate::nsac::Admission>,
    pub racs_supported: bool,
    pub ue_radio_capability_id: Option<Vec<u8>>,
    pub ue_radio_capability_id_known_to_ue: bool,
    /// `AmfUe::ue_radio_capability_for_paging` (#2687). Absent when the UE has none, and in a
    /// record written before it was stored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ue_radio_capability_for_paging: Vec<u8>,
    pub assigned_ebis: Vec<AssignedEbi>,
    /// The token of the UE's current UECM registration's `deregCallbackUri` (#753).
    pub uecm_dereg_token: Option<String>,
    /// The GUAMI of that registration. Absent in a record written before it was stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uecm_guami: Option<crate::context::UecmGuami>,
    /// `UdmSynchronization::at` of that registration (#3567). Absent in a record written
    /// before it was stored. `outdated` is not stored: a restored UE is registered with its
    /// first message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udm_synchronized: Option<i64>,
    /// The key the UE's `smContextStatusUri` tokens derive from (#1518). Absent in
    /// a record written before #1518.
    #[serde(default)]
    pub sm_context_status_key: Option<String>,
    /// #1518: written by an AMF that hands out tokened callback URIs. `false`
    /// (absent) marks a record from before #1518: only its callbacks may still hold
    /// token-less URIs, until the takeover or restore update re-issues them.
    #[serde(default)]
    pub callback_tokens: bool,
    pub sdm_subscription_id: Option<String>,
    /// #2370 review R2 M2: the UDM (host, port) holding `sdm_subscription_id`. Absent
    /// in a record written before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdm_subscription_udm: Option<(String, u16)>,
    /// The authentication result to remove at the AUSF when the UE is purged (#3162).
    /// Absent in a record written before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_result: Option<super::AuthenticationResult>,
    /// #1748: the token in the SDM subscription's `callbackReference`. Absent in a
    /// record written before #1748, whose subscription carries none.
    #[serde(default)]
    pub sdm_notify_token: Option<String>,
    /// #1748: the am-data members this AMF keeps (`AmfUe::am_data`). Absent in a
    /// record written before #1748.
    #[serde(default)]
    pub am_data: Option<serde_json::Value>,
    /// `AmfUe::smf_select_data`. Absent in a record written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smf_select_data: Option<Box<serde_json::Value>>,
    /// The SMSF of `AmfUe::sms`. Absent when it has none, and in a record written before it
    /// was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smsf: Option<Box<crate::sms::Smsf>>,
    /// The same of `named`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smsf_named: Option<String>,
    /// The same of `is_wanted`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wants_sms: bool,
    /// `AmfUe::mico`. Absent when it has none, and in a record written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mico: Option<crate::power_saving::Mico>,
    /// `AmfUe::extended_drx`. As [`Self::mico`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_drx: Option<crate::extended_drx::ExtendedDrx>,
    /// `AmfUe::slice_information`. Absent in a record written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_information: Option<Box<crate::slice_information::SliceInformation>>,
    /// Its subscribed slices changed, and something is left to do for it (#3912). Absent when
    /// not, and in a record written before it was kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub slices_changed: bool,
    /// `AmfUe::am_policy`. Absent in a record written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub am_policy: Option<Box<crate::am_policy::AmPolicy>>,
    /// `AmfUe::assigned_tacs`. Absent in a record written before it was kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assigned_tacs: Vec<u32>,
    pub policy_association: PolicyAssociation,
    pub ue_policy_association: PolicyAssociation,
    pub security: StoredSecurity,
    pub sessions: Vec<StoredSession>,
    /// CM-CONNECTED when written: its N2 connection is released on restore.
    pub cm_connected: bool,
}

/// Manual `Debug` (#861): no key, COUNT or token in a log line.
impl std::fmt::Debug for StoredUeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredUeContext")
            .field("version", &self.version)
            .field("supi", &self.supi)
            .field("guti_tmsi", &format_args!("{:#010x}", self.guti.tmsi))
            .field("sessions", &self.sessions.len())
            .field("cm_connected", &self.cm_connected)
            .finish_non_exhaustive()
    }
}

/// What a write found (#1185 review M1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Stored,
    /// The record names another AMF instance: that AMF took the UE over, and this one
    /// no longer serves it.
    Lost,
}

/// Where the records live.
///
/// Writes and deletes are conditional on ownership (#1185 review M1): an AMF writes or
/// deletes only a record that names it (or none). After another AMF of the set took a
/// UE over, the old one, if it is alive after all, cannot undo the claim or delete the
/// new owner's record.
pub trait UeContextBackend: Send + Sync + 'static {
    /// Write (insert or replace) the record of `rec.supi`, unless it names another
    /// instance than `rec.amf_instance_id`.
    fn put(&self, rec: &StoredUeContext) -> Result<Written, String>;
    /// Write the record of a UE that has just registered here, whatever instance the record
    /// before names: the AMF of the last registration serves the UE (TS 23.502 §4.2.2.2.2).
    fn claim(&self, rec: &StoredUeContext) -> Result<(), String>;
    /// Delete the record of `supi`, if it names `amf_instance_id`.
    fn delete(&self, supi: &str, amf_instance_id: &str) -> Result<(), String>;
    /// The instance the record of `supi` names, if there is one.
    fn owner(&self, supi: &str) -> Result<Option<String>, String>;
    /// Every record written by the AMF instance `amf_instance_id`.
    fn load(&self, amf_instance_id: &str) -> Result<Vec<StoredUeContext>, String>;
    /// #686 PR 2, the AMF Set takeover (TS 23.501 §5.21.2.3): the record holding the
    /// 5G-S-TMSI `s_tmsi` that another AMF instance wrote, claimed for `to_instance` if
    /// `verifies` says that a message of the UE is verified with it (TS 33.501 §6.9.3).
    /// The claim is a compare-and-set on the record that was read (Annex C item 3 leaves
    /// the race to the implementation), so of two AMFs taking one UE over only one gets
    /// it. A record that changed meanwhile is read and verified once more. `None`: no such
    /// record, or another AMF claimed it first.
    fn take_over(
        &self,
        s_tmsi: STmsi,
        to_instance: &str,
        verifies: &dyn Fn(&StoredUeContext) -> bool,
    ) -> Result<Option<StoredUeContext>, String>;
    /// The SUPIs of claims that got no answer in time and may still be done, taken. The
    /// next sweep deletes such a record when the UE is not here: with this AMF's name in
    /// it, the AMF that serves the UE next could not store it (#3164).
    fn take_unsure(&self) -> HashSet<String> {
        HashSet::new()
    }
}

/// Run `calls` on the store off the async threads, with the limits of
/// [`nextgcore_dbi::run_blocking`].
pub(super) async fn off_thread<T: Send + 'static>(
    calls: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    nextgcore_dbi::run_blocking(move || Ok::<_, DbiError>(calls()))
        .await
        .map_err(|e| e.to_string())
        .and_then(|done| done)
}

/// A 5G-S-TMSI as `(AMF Set ID, AMF Pointer, 5G-TMSI)` (TS 23.003 §2.11): how a UE in
/// 5GMM-IDLE names itself.
pub type STmsi = (u16, u8, u32);

fn holds(rec: &StoredUeContext, (set, pointer, tmsi): STmsi) -> bool {
    rec.guti.amf_set_id == set && rec.guti.amf_pointer == pointer && rec.guti.tmsi == tmsi
}

/// The MongoDB storage entity: one document per SUPI in [`COLLECTION`], `_id` = SUPI,
/// with the writer's instance id beside the record so a restart loads only its own.
///
/// Each call ends in time (`nextgcore_dbi::store`). A write without an answer may still be
/// done later, after newer ones (#3164). So each document has the `run` of the AMF process
/// that wrote it, a number that grows with each start and is above that of every document,
/// and the `seq` of that write. A write or
/// delete changes only what an earlier run wrote, or this one before.
///
/// Such a write could also bring back a UE that was deleted meanwhile. For `MAX_LATE` after a
/// failed write, after the UE came from another AMF of the set, and after the start (the writes
/// of the process before), deleting a UE therefore leaves a tombstone, a document without
/// `record`, with which the late write collides. Any AMF of the set replaces the tombstone when
/// it stores the UE, by its exact `run` and `seq`. Otherwise the server removes it after
/// `MAX_LATE`.
pub struct MongoBackend {
    collection: Collection,
    run: i64,
    seq: AtomicI64,
    started: Instant,
    late: std::sync::Mutex<Late>,
    /// See [`UeContextBackend::take_unsure`].
    unsure: std::sync::Mutex<HashSet<String>>,
}

/// The SUPIs for which a write may still be done late, and since when.
#[derive(Default)]
struct Late {
    since: HashMap<String, Instant>,
    /// The size at which the old ones are taken out.
    full: usize,
}

impl Late {
    fn add(&mut self, supi: &str) {
        if self.since.len() >= self.full {
            self.since.retain(|_, since| since.elapsed() < MAX_LATE);
            self.full = 1024.max(2 * self.since.len());
        }
        self.since.insert(supi.to_string(), Instant::now());
    }
}

/// The highest `run` in `collection`. The counter of the runs can be lost without it: a
/// process that started again at 1 could replace nothing.
fn highest_run(collection: &Collection) -> Result<i64, DbiError> {
    let highest = FindOneOptions::builder()
        .sort(doc! { "run": -1 })
        .projection(doc! { "run": 1 })
        .build();
    let found = collection.find_one(doc! { "run": { "$ne": null } }, highest)?;
    Ok(found.and_then(|d| d.get_i64("run").ok()).unwrap_or(0))
}

impl MongoBackend {
    /// Connect to `uri`. The database is the URI's (`mongodb://host/<db>`), else
    /// `nextgcore`, the UDR's. Blocking: run it off the async runtime.
    pub fn connect(uri: &str) -> Result<Self, String> {
        // It runs before the first NG association is accepted, so it has a limit; a URI's
        // own `serverSelectionTimeoutMS` wins.
        let store =
            Store::connect_within(uri, SERVER_SELECTION_TIMEOUT).map_err(|e| e.to_string())?;
        let collection = store.collection(COLLECTION);
        // #1185 review m3: a takeover looks a record up by its 5G-S-TMSI, a restart by
        // its writer instance.
        for keys in [
            doc! {
                "record.guti.amf_set_id": 1,
                "record.guti.amf_pointer": 1,
                "record.guti.tmsi": 1,
            },
            doc! { "amf_instance_id": 1 },
            doc! { "run": -1 },
        ] {
            if let Err(e) = collection.create_index(keys) {
                log::warn!("UE context store index not created: {e}");
            }
        }
        if let Err(e) = collection.expire("deleted_at", MAX_LATE) {
            log::warn!("UE context store index not created: {e}");
        }
        let used = highest_run(&collection).map_err(|e| e.to_string())?;
        let run = store.collection(RUNS).next_number("runs", "last", used);
        Ok(Self {
            collection,
            run: run.map_err(|e| e.to_string())?,
            seq: AtomicI64::new(0),
            started: Instant::now(),
            late: Default::default(),
            unsure: Default::default(),
        })
    }

    /// The next write is an older one than those before it, as one that is done late.
    #[cfg(test)]
    pub(super) fn next_write_is_late(&self) {
        self.seq.store(-1, Ordering::SeqCst);
    }

    /// The number of the next write, and the condition that a document was written before
    /// it.
    fn next_write(&self) -> (i64, Document) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let before = doc! { "$or": [
            // As an AMF without run numbers wrote it.
            { "run": null },
            { "run": { "$lt": self.run } },
            { "run": self.run, "seq": { "$lt": seq } },
        ] };
        (seq, before)
    }

    /// [`MAX_LATE`] after the start is over.
    #[cfg(test)]
    pub(super) fn runs_for_long(&mut self) {
        self.started = Instant::now().checked_sub(MAX_LATE).expect("uptime");
    }

    /// Note that a write for `supi`, of this AMF or another, may be done later.
    fn note_late(&self, supi: &str) {
        self.late
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add(supi);
    }

    fn may_be_late(&self, supi: &str) -> bool {
        let late = self.late.lock().unwrap_or_else(|e| e.into_inner());
        let since = late.since.get(supi).unwrap_or(&self.started);
        since.elapsed() < MAX_LATE
    }

    /// Put `document` in the place of this instance's own older one, of none, or of the
    /// tombstone of another instance, and with `claims` of the record of another instance.
    /// Else give what is there.
    fn replace(
        &self,
        supi: &str,
        instance: &str,
        mut document: Document,
        claims: bool,
    ) -> Result<Option<Document>, DbiError> {
        let (seq, before) = self.next_write();
        document
            .extend(doc! { "_id": supi, "amf_instance_id": instance, "run": self.run, "seq": seq });
        // Matched on the owner too: a document of another instance does not match, and
        // the upsert then collides with its `_id`, which is how a lost UE shows.
        let mut own = doc! { "_id": supi, "amf_instance_id": instance };
        own.extend(before);
        let upsert = ReplaceOptions::builder().upsert(true).build();
        match self.collection.replace_one(own, document.clone(), upsert) {
            Ok(_) => return Ok(None),
            Err(e) if is_duplicate_key(&e) => {}
            Err(e) => return Err(e),
        }
        let held = self.collection.find_one(doc! { "_id": supi }, None)?;
        let changed = || DbiError::ParseError("the record changed meanwhile".to_string());
        let held = held.ok_or_else(changed)?;
        if (held.contains_key("record") && !claims)
            || held.get_str("amf_instance_id") == Ok(instance)
        {
            return Ok(Some(held));
        }
        self.note_late(supi);
        let replaced = self
            .collection
            .replace_one(exactly(&held), document, None)?;
        (replaced.matched_count == 1)
            .then_some(None)
            .ok_or_else(changed)
    }

    /// The records of other instances that can hold one 5G-S-TMSI, of which one is the UE's.
    const SAME_S_TMSI: usize = 8;

    /// The document and the record of another instance than `to_instance` that `verifies`.
    fn verified(
        &self,
        (set, pointer, tmsi): STmsi,
        to_instance: &str,
        verifies: &dyn Fn(&StoredUeContext) -> bool,
    ) -> Result<Option<(Document, StoredUeContext)>, String> {
        let found = self.collection.find(doc! {
            "record.guti.amf_set_id": i32::from(set),
            "record.guti.amf_pointer": i32::from(pointer),
            "record.guti.tmsi": i64::from(tmsi),
            "amf_instance_id": { "$ne": to_instance },
        });
        for doc in found.map_err(|e| e.to_string())?.take(Self::SAME_S_TMSI) {
            let doc = doc.map_err(|e| e.to_string())?;
            match doc.get("record").cloned().map(from_bson::<StoredUeContext>) {
                Some(Ok(rec)) if verifies(&rec) => return Ok(Some((doc, rec))),
                Some(Err(e)) => log::warn!("A stored UE context is unreadable: {e}"),
                _ => {}
            }
        }
        Ok(None)
    }

    /// Make the record `rec`, read as `doc`, the one of `to_instance`. `None`: it changed since.
    fn claim_verified(
        &self,
        doc: &Document,
        mut rec: StoredUeContext,
        to_instance: &str,
    ) -> Result<Option<StoredUeContext>, String> {
        let from = doc
            .get_str("amf_instance_id")
            .unwrap_or_default()
            .to_string();
        let (seq, _) = self.next_write();
        let claimed = self.collection.update_one(
            exactly(doc),
            doc! { "$set": {
                "amf_instance_id": to_instance,
                "run": self.run,
                "seq": seq,
                "record.amf_instance_id": to_instance,
            } },
            None,
        );
        let ours = match claimed {
            Ok(result) => result.modified_count == 1,
            // Whether it was done, the record says.
            Err(e) => {
                self.note_late(&rec.supi);
                match self.owner(&rec.supi) {
                    Ok(Some(owner)) if owner == to_instance => true,
                    Ok(Some(owner)) if owner != from => false,
                    Ok(None) => false,
                    still => {
                        let mut unsure = self.unsure.lock().unwrap_or_else(|e| e.into_inner());
                        unsure.insert(rec.supi);
                        return Err(match still {
                            Err(e) => e,
                            Ok(_) => format!("the claim is not done yet: {e}"),
                        });
                    }
                }
            }
        };
        if !ours {
            return Ok(None);
        }
        self.note_late(&rec.supi);
        rec.amf_instance_id = to_instance.to_string();
        Ok(Some(rec))
    }
}

impl UeContextBackend for MongoBackend {
    fn take_over(
        &self,
        s_tmsi: STmsi,
        to_instance: &str,
        verifies: &dyn Fn(&StoredUeContext) -> bool,
    ) -> Result<Option<StoredUeContext>, String> {
        for _ in 0..2 {
            let Some((doc, rec)) = self.verified(s_tmsi, to_instance, verifies)? else {
                return Ok(None);
            };
            if let Some(rec) = self.claim_verified(&doc, rec, to_instance)? {
                return Ok(Some(rec));
            }
        }
        Ok(None)
    }

    fn claim(&self, rec: &StoredUeContext) -> Result<(), String> {
        let record = to_bson(rec).map_err(|e| e.to_string())?;
        let document = doc! { "record": record };
        let done = self.replace(&rec.supi, &rec.amf_instance_id, document, true);
        if done.is_err() {
            self.note_late(&rec.supi);
        }
        done.map(drop).map_err(|e| e.to_string())
    }
    fn put(&self, rec: &StoredUeContext) -> Result<Written, String> {
        let record = to_bson(rec).map_err(|e| e.to_string())?;
        match self.replace(
            &rec.supi,
            &rec.amf_instance_id,
            doc! { "record": record },
            false,
        ) {
            Ok(None) => Ok(Written::Stored),
            // A newer write of this AMF is there.
            Ok(Some(held)) if held.get_str("amf_instance_id") == Ok(&rec.amf_instance_id) => {
                Ok(Written::Stored)
            }
            Ok(Some(_)) => Ok(Written::Lost),
            Err(e) => {
                self.note_late(&rec.supi);
                Err(e.to_string())
            }
        }
    }

    fn delete(&self, supi: &str, amf_instance_id: &str) -> Result<(), String> {
        let done = if self.may_be_late(supi) {
            let tombstone = doc! { "deleted_at": DateTime::now() };
            match self.replace(supi, amf_instance_id, tombstone, false) {
                Ok(Some(held)) if held.get_str("amf_instance_id") != Ok(amf_instance_id) => {
                    // Another AMF has the UE. A late claim of this one no longer matches.
                    let claimed = doc! { "$inc": { "claims": 1 } };
                    let other = self.collection.update_one(exactly(&held), claimed, None);
                    other.map(drop)
                }
                done => done.map(drop),
            }
        } else {
            let mut filter = doc! { "_id": supi, "amf_instance_id": amf_instance_id };
            filter.extend(self.next_write().1);
            self.collection.delete_one(filter).map(drop)
        };
        done.map_err(|e| e.to_string())
    }

    fn owner(&self, supi: &str) -> Result<Option<String>, String> {
        Ok(self
            .collection
            .find_one(doc! { "_id": supi }, None)
            .map_err(|e| e.to_string())?
            // Not the owner of a tombstone.
            .filter(|d| d.contains_key("record"))
            .and_then(|d| d.get_str("amf_instance_id").ok().map(str::to_string)))
    }

    fn load(&self, amf_instance_id: &str) -> Result<Vec<StoredUeContext>, String> {
        let found = self
            .collection
            .find(doc! { "amf_instance_id": amf_instance_id, "record": { "$ne": null } })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for doc in found {
            let doc = doc.map_err(|e| e.to_string())?;
            match doc.get("record").cloned().map(from_bson::<StoredUeContext>) {
                Some(Ok(rec)) => out.push(rec),
                Some(Err(e)) => log::warn!("A stored UE context is unreadable: {e}"),
                None => log::warn!("A stored UE context has no record"),
            }
        }
        Ok(out)
    }

    fn take_unsure(&self) -> HashSet<String> {
        std::mem::take(&mut *self.unsure.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The condition that a document is still `held`, whoever wrote it.
fn exactly(held: &Document) -> Document {
    let same = |field: &str| {
        (
            field.to_string(),
            held.get(field).cloned().unwrap_or(Bson::Null),
        )
    };
    ["_id", "amf_instance_id", "run", "seq", "claims"]
        .map(same)
        .into_iter()
        .collect()
}

/// Whether `e` is MongoDB's duplicate key error (11000).
fn is_duplicate_key(e: &DbiError) -> bool {
    use nextgcore_dbi::mongodb::error::{ErrorKind, WriteFailure};
    matches!(e, DbiError::MongoDb(e) if matches!(
        e.kind.as_ref(),
        ErrorKind::Write(WriteFailure::WriteError(w)) if w.code == 11000
    ))
}

/// An in-process backend, for tests and for a deployment that wants none persisted
/// across processes.
#[derive(Default)]
pub struct MemoryBackend {
    records: std::sync::Mutex<HashMap<String, StoredUeContext>>,
}

impl MemoryBackend {
    /// Store `rec` whoever the stored record names: a test standing in for another AMF.
    #[cfg(test)]
    pub fn force(&self, rec: StoredUeContext) {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rec.supi.clone(), rec);
    }

    /// The record of `supi`, if stored.
    pub fn get(&self, supi: &str) -> Option<StoredUeContext> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(supi)
            .cloned()
    }
}

impl UeContextBackend for MemoryBackend {
    fn claim(&self, rec: &StoredUeContext) -> Result<(), String> {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        records.insert(rec.supi.clone(), rec.clone());
        Ok(())
    }

    fn take_over(
        &self,
        s_tmsi: STmsi,
        to_instance: &str,
        verifies: &dyn Fn(&StoredUeContext) -> bool,
    ) -> Result<Option<StoredUeContext>, String> {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        Ok(records
            .values_mut()
            .find(|r| holds(r, s_tmsi) && r.amf_instance_id != to_instance && verifies(r))
            .map(|r| {
                r.amf_instance_id = to_instance.to_string();
                r.clone()
            }))
    }

    fn put(&self, rec: &StoredUeContext) -> Result<Written, String> {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        if records
            .get(&rec.supi)
            .is_some_and(|r| r.amf_instance_id != rec.amf_instance_id)
        {
            return Ok(Written::Lost);
        }
        records.insert(rec.supi.clone(), rec.clone());
        Ok(Written::Stored)
    }

    fn delete(&self, supi: &str, amf_instance_id: &str) -> Result<(), String> {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        if records
            .get(supi)
            .is_some_and(|r| r.amf_instance_id == amf_instance_id)
        {
            records.remove(supi);
        }
        Ok(())
    }

    fn owner(&self, supi: &str) -> Result<Option<String>, String> {
        Ok(self
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(supi)
            .map(|r| r.amf_instance_id.clone()))
    }

    fn load(&self, amf_instance_id: &str) -> Result<Vec<StoredUeContext>, String> {
        Ok(self
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| r.amf_instance_id == amf_instance_id)
            .cloned()
            .collect())
    }
}

/// The storage state an [`NgapServer`] keeps.
pub(super) struct UeContextStore {
    pub(super) writer: UeContextWriter,
    /// The store itself, for the reads an AMF Set takeover makes off the NGAP task.
    pub(super) backend: Arc<dyn UeContextBackend>,
    /// What was last written per SUPI (or restored), compared on each sweep.
    persisted: HashMap<String, StoredUeContext>,
    /// The SUPIs that registered here since their record was last written.
    registered: HashSet<String>,
    last_sweep: std::time::Instant,
}

impl UeContextStore {
    pub(super) fn new(writer: UeContextWriter, backend: Arc<dyn UeContextBackend>) -> Self {
        Self {
            writer,
            backend,
            persisted: HashMap::new(),
            registered: HashSet::new(),
            last_sweep: std::time::Instant::now(),
        }
    }
}

/// What `NgapServer::persist_ue_contexts` did, for tests and the log.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PersistSummary {
    pub written: usize,
    pub deleted: usize,
    /// UEs another AMF of the set took over (#1185 review M1): the caller forgets them
    /// here, without releasing anything at the SMFs or the PCF.
    pub lost: Vec<String>,
}

/// What `NgapServer::restore_ue_contexts` did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RestoreSummary {
    /// The restored UEs, by their new AMF UE NGAP IDs.
    pub restored: Vec<u64>,
    /// Of those, the ones CM-CONNECTED when written, whose N2 connection was released.
    pub released: usize,
    pub skipped: usize,
}

/// Whether the UE of the record `rec` sent the initial NAS message `nas`: it passes the integrity
/// check under the stored 5G NAS security context, with an uplink NAS COUNT above the stored one
/// (TS 24.501 §4.4.3.2, §4.4.4.3). 5G-IA0 shows nothing, and nor does a context without a key.
/// Neither the record nor its context changes.
pub(super) fn is_from_ue_of(rec: &StoredUeContext, nas: &[u8]) -> bool {
    use crate::gmm_build::security_header;
    use crate::nas_security::nas_5gs_security_decode;
    // The decoder gives a plain message back as it is.
    let is_protected = matches!(
        nas,
        [
            0x7E,
            security_header::INTEGRITY_PROTECTED
                | security_header::INTEGRITY_PROTECTED_AND_CIPHERED,
            ..
        ]
    );
    let Some(mut state) = restored_ue(0, rec).filter(|_| is_protected) else {
        return false;
    };
    let ue = &mut state.amf_ue;
    ue.ul_count_established
        && ue.selected_int_algorithm != 0
        && ue.knas_int != [0; 16]
        && nas.len() > 7
        && nas_5gs_security_decode(ue, nas[1], nas).is_ok()
        && !ue.mac_failed
}

fn key<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    <[u8; N]>::try_from(bytes).ok()
}

impl NgapServer {
    /// Arm the UE context storage (#686): records are written from now on.
    pub(super) fn attach_ue_context_store(&mut self, backend: Arc<dyn UeContextBackend>) {
        let writer = UeContextWriter::spawn(Arc::clone(&backend));
        self.ue_context_store = Some(UeContextStore::new(writer, backend));
    }

    /// Every UE's stored PDU sessions, by AMF UE NGAP ID: one pass over the SM context
    /// refs and one lock of the session list per sweep (#1176 review m4).
    fn stored_sessions_by_ue(&self) -> HashMap<u64, Vec<StoredSession>> {
        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut by_ue: HashMap<u64, Vec<StoredSession>> = HashMap::new();
        for ((ue_id, psi), sm_ref) in &self.sm_context_refs {
            let sess = guard.sess_find_by_psi(*ue_id, *psi);
            let smf = self.sm_context_smfs.get(&(*ue_id, *psi));
            by_ue.entry(*ue_id).or_default().push(StoredSession {
                psi: *psi,
                sm_context_ref: sm_ref.clone(),
                smf: smf.map(|s| s.endpoint.clone()),
                smf_instance: smf.and_then(|s| s.instance.clone()),
                smf_shared: smf.is_some_and(|s| s.shared),
                smf_api_root: smf.and_then(|s| s.api_root.clone()),
                smf_binding: smf.and_then(|s| s.binding.clone()),
                smf_amf_resynched: smf.is_some_and(|s| s.amf_resynched),
                s_nssai: sess.as_ref().map(|s| s.s_nssai.clone()).unwrap_or_default(),
                status_nonce: sess
                    .as_ref()
                    .and_then(|s| s.sm_context_status_nonce.clone()),
                moved_to_eps: (sess.as_ref()).is_some_and(|s| s.eps_move == EpsMove::Moved),
                dnn: sess.and_then(|s| s.dnn),
            });
        }
        for sessions in by_ue.values_mut() {
            sessions.sort_by_key(|s| s.psi);
        }
        by_ue
    }

    /// The record of a UE in a stable state worth storing: registered, with a SUPI and a
    /// NAS security context, no NAS procedure waiting on the UE, and not an
    /// unauthenticated emergency registration (TS 33.501 §10.2.2, which has no key
    /// hierarchy to restore). `sessions` are its PDU sessions.
    pub(super) fn stored_ue_context(
        state: &UeNasContext,
        sessions: Vec<StoredSession>,
        amf_instance_id: &str,
    ) -> Option<StoredUeContext> {
        let ue = &state.amf_ue;
        if !state.registered
            || state.retx.is_some()
            || state.registration_session_ies.is_some()
            || !ue.security_context_available
            || ue.unauthenticated_emergency
        {
            return None;
        }
        let supi = ue.supi.clone()?;
        Some(StoredUeContext {
            version: RECORD_VERSION,
            amf_instance_id: amf_instance_id.to_string(),
            supi,
            suci: state.suci.clone(),
            gpsi: ue.gpsi.clone(),
            pei: ue.pei.clone(),
            imeisv: ue.imeisv.clone(),
            msisdn: ue.msisdn.clone(),
            home_plmn_id: ue.home_plmn_id.clone(),
            guti: ue.current_guti.clone(),
            tai: ue.nr_tai.clone(),
            cgi: ue.nr_cgi.clone(),
            location_timestamp: ue.ue_location_timestamp,
            access_type: ue.access_type,
            registration_type: ue.registration_type,
            requested_nssai: ue.requested_nssai.clone(),
            slice_mapping: ue.slice_mapping.clone(),
            allowed_nssai: ue.allowed_nssai.clone(),
            rejected_nssai: ue.rejected_nssai.clone(),
            slices_changed: state.slice_change.is_open() || ue.no_slice_left,
            ue_ambr: ue.ue_ambr.clone(),
            gmm_capability: ue.gmm_capability.clone(),
            ue_security_capability: ue.ue_security_capability.clone(),
            ue_network_capability: ue.ue_network_capability.clone(),
            redcap_indication: ue.redcap_indication,
            priority_subscription: ue.priority_subscription,
            slice_admission_granted: ue.slice_admission_granted,
            admissions: Vec::new(),
            racs_supported: ue.racs_supported,
            ue_radio_capability_id: ue.ue_radio_capability_id.clone(),
            ue_radio_capability_id_known_to_ue: ue.ue_radio_capability_id_known_to_ue,
            ue_radio_capability_for_paging: ue.ue_radio_capability_for_paging.clone(),
            assigned_ebis: ue.assigned_ebis.clone(),
            uecm_dereg_token: ue.uecm_dereg_token.clone(),
            uecm_guami: ue.uecm_guami.clone(),
            udm_synchronized: ue.udm_synchronization.at,
            sm_context_status_key: ue.sm_context_status_key.clone(),
            // #1518: a context restored from before #1518 keeps its marker through
            // every rewrite until it is moved to tokened URIs (#1625 review m-1).
            callback_tokens: !ue.pre_1518_callbacks,
            sdm_subscription_id: state.sdm_subscription_id.clone(),
            sdm_subscription_udm: state.sdm_subscription_udm.clone(),
            authentication_result: state.authentication_result.as_deref().cloned(),
            sdm_notify_token: ue.sdm_notify_token.clone(),
            am_data: ue.am_data.clone(),
            smf_select_data: ue.smf_select_data.clone(),
            smsf: ue.sms.smsf.clone(),
            smsf_named: ue.sms.named.clone(),
            wants_sms: ue.sms.is_wanted,
            mico: ue.mico,
            extended_drx: ue.extended_drx,
            slice_information: ue.slice_information.clone(),
            am_policy: ue.am_policy.clone(),
            assigned_tacs: ue.assigned_tacs.clone(),
            policy_association: ue.policy_association.clone(),
            ue_policy_association: ue.ue_policy_association.clone(),
            security: StoredSecurity {
                nas_ksi: ue.nas_ksi,
                nas_tsc: ue.nas_tsc,
                nas_ue_ksi: ue.nas_ue_ksi,
                nas_ue_tsc: ue.nas_ue_tsc,
                kamf: ue.kamf.to_vec(),
                knas_int: ue.knas_int.to_vec(),
                knas_enc: ue.knas_enc.to_vec(),
                kgnb: ue.kgnb.to_vec(),
                nh: ue.nh.to_vec(),
                nhcc: ue.nhcc,
                selected_int_algorithm: ue.selected_int_algorithm,
                selected_enc_algorithm: ue.selected_enc_algorithm,
                eps_nas_algorithms: ue.eps_nas_algorithms,
                ul_count: ue.ul_count,
                ul_count_established: ue.ul_count_established,
                dl_count: ue.dl_count,
            },
            sessions,
            cm_connected: !state.cm_idle,
        })
    }

    /// The UE `supi` registered here, so this AMF serves it, and the next write of its record
    /// replaces the one of any other AMF of the set.
    pub(super) fn claim_stored_context(&mut self, supi: &str) {
        if let Some(store) = self.ue_context_store.as_mut() {
            store.registered.insert(supi.to_string());
        }
    }

    /// Write what changed since the last sweep (#686).
    /// - Every stable UE whose record differs from the one last written is written.
    /// - Every stored SUPI no UE is held under any more is deleted.
    /// - A UE in the middle of a procedure keeps its last stable record.
    /// - What the store refused since the last sweep is retried (#1176 review m1).
    ///
    /// Runs at most every [`PERSIST_INTERVAL`] unless `force`.
    pub(super) fn persist_ue_contexts(&mut self, force: bool) -> PersistSummary {
        let mut summary = PersistSummary::default();
        let due = self
            .ue_context_store
            .as_ref()
            .is_some_and(|s| force || s.last_sweep.elapsed() >= PERSIST_INTERVAL);
        if !due {
            return summary;
        }
        let instance = self.amf_instance();
        let instance = instance.as_str();
        // See `serve_until`: a UE that is not there may only be out of the store.
        let may_delete = !self.message_given_up;
        let mut sessions = self.stored_sessions_by_ue();
        let mut admissions = crate::nsac::by_ue();
        let mut current: HashMap<String, StoredUeContext> = HashMap::new();
        let mut held: HashSet<String> = HashSet::new();
        let mut known: HashSet<String> = HashSet::new();
        for (id, state) in self.ue_auth_state.snapshot() {
            known.extend(state.amf_ue.supi.clone());
            // #2370 review R2 B1: a provisional copy is not the UE (yet).
            if state.is_provisional() {
                continue;
            }
            let ue_sessions = sessions.remove(&id).unwrap_or_default();
            if let Some(mut rec) = Self::stored_ue_context(&state, ue_sessions, instance) {
                let access = super::nsac_access_type(rec.access_type).to_string();
                let admitted = admissions.remove(&(rec.supi.clone(), access));
                rec.admissions = admitted.unwrap_or_default();
                held.insert(rec.supi.clone());
                current.insert(rec.supi.clone(), rec);
            } else if state.registered {
                // Mid-procedure: its last stable record stays.
                if let Some(supi) = &state.amf_ue.supi {
                    held.insert(supi.clone());
                }
            }
        }
        let Some(store) = self.ue_context_store.as_mut() else {
            return summary;
        };
        store.last_sweep = std::time::Instant::now();
        store.registered.retain(|supi| known.contains(supi));
        for supi in store.writer.take_lost() {
            store.persisted.remove(&supi);
            // It was lost before the UE registered here again.
            if !store.registered.contains(&supi) {
                summary.lost.push(supi);
            }
        }
        // A refused write is written again below (its record no longer matches), and a
        // refused delete of a UE still gone is sent again.
        let mut again = store.writer.take_failed();
        again.extend(store.backend.take_unsure());
        for supi in again {
            store.persisted.remove(&supi);
            if may_delete && !held.contains(&supi) {
                store.writer.delete(&supi, instance);
                summary.deleted += 1;
            }
        }
        for (supi, rec) in current {
            if summary.lost.contains(&supi) {
                continue;
            }
            let is_claim = store.registered.remove(&supi);
            if is_claim || store.persisted.get(&supi) != Some(&rec) {
                match is_claim {
                    true => store.writer.claim(rec.clone()),
                    false => store.writer.put(rec.clone()),
                }
                store.persisted.insert(supi, rec);
                summary.written += 1;
            }
        }
        let gone: Vec<String> = store
            .persisted
            .keys()
            .filter(|s| may_delete && !held.contains(*s))
            .cloned()
            .collect();
        for supi in gone {
            store.writer.delete(&supi, instance);
            store.persisted.remove(&supi);
            summary.deleted += 1;
        }
        if summary != PersistSummary::default() {
            log::debug!(
                "UE contexts: {} written, {} deleted",
                summary.written,
                summary.deleted
            );
        }
        summary
    }

    /// Wait (bounded) until everything enqueued reached the store.
    async fn await_ue_context_writes(&self, timeout: Duration) -> bool {
        let Some(store) = self.ue_context_store.as_ref() else {
            return true;
        };
        tokio::time::timeout(timeout, store.writer.flush())
            .await
            .is_ok()
    }

    /// A last sweep, then wait (bounded) until the writer has stored it: the shutdown's
    /// flush (#686).
    pub(super) async fn flush_ue_contexts(&mut self, timeout: Duration) {
        self.persist_ue_contexts(true);
        if !self.await_ue_context_writes(timeout).await {
            log::warn!("UE contexts: the flush did not complete within {timeout:?}");
        }
    }

    /// Restore stored UE contexts as registered UEs (#686), before any NG association is
    /// accepted. Each becomes a CM-IDLE registered UE under a new AMF UE NGAP ID:
    /// - its sessions are addressable at their SMFs again;
    /// - its mobile reachable timer starts;
    /// - its downlink NAS COUNT moves on by [`DL_COUNT_RESTORE_MARGIN`].
    ///
    /// A UE that was CM-CONNECTED has its N2 connection released as an NG Reset would
    /// release it, with its user planes DEACTIVATED at the SMFs (TS 23.502 §4.2.6).
    ///
    /// Skipped (left in the store): a record of another version or another AMF instance,
    /// one whose 5G-GUTI this AMF does not serve, one with malformed keys, or a SUPI
    /// already held.
    pub(super) async fn restore_ue_contexts(
        &mut self,
        records: Vec<StoredUeContext>,
    ) -> RestoreSummary {
        let instance = self.amf_instance();
        let served = self.served_guamis();
        let mut summary = RestoreSummary::default();
        let mut connected = Vec::new();
        let mut held: HashSet<String> = self
            .ue_auth_state
            .snapshot()
            .into_iter()
            .filter_map(|(_, s)| s.amf_ue.supi.clone())
            .collect();
        for rec in records {
            let serves = guti_served(&served, &rec.guti);
            let already = held.contains(&rec.supi);
            if rec.version != RECORD_VERSION
                || rec.amf_instance_id != instance
                || !serves
                || already
            {
                log::info!(
                    "Stored UE context of {} not restored (version {}, another AMF instance: \
                     {}, GUTI served: {serves}, already held: {already})",
                    log_ue(&rec.supi),
                    rec.version,
                    rec.amf_instance_id != instance
                );
                summary.skipped += 1;
                continue;
            }
            let Some(id) = self.install_restored(&rec) else {
                summary.skipped += 1;
                continue;
            };
            held.insert(rec.supi.clone());
            // #1329: the UDM and the PCF learn this process's addresses at the UE's
            // first verified message (`complete_takeover`); the SMFs now (review M1),
            // so a downlink for an idle UE pages it here. Queued before the release of
            // a connected UE's sessions below, so each SMF normally hears of this AMF
            // first. (When the restore's share of the offload is in use, the update
            // waits outside the key and may land after the DEACTIVATED: harmless, the
            // SMF sends the AMF nothing for a DEACTIVATED.)
            self.ue_auth_state.with_mut(id, |s| s.peers_stale = true);
            self.point_smfs_at_self(id);
            log::info!(
                "UE context of {} restored as UE {id}: {} PDU session(s), CM-{} when stored",
                log_ue(&rec.supi),
                rec.sessions.len(),
                if rec.cm_connected {
                    "CONNECTED"
                } else {
                    "IDLE"
                }
            );
            if rec.cm_connected {
                connected.push(id);
            } else {
                self.start_reachability_supervision(id).await;
            }
            summary.restored.push(id);
        }
        if !connected.is_empty() {
            let (released, smf_work) = self.release_ng_connections(connected).await;
            summary.released = released;
            for call in smf_work {
                self.offload_ng_reset_smf_call(call);
            }
        }
        // #1176 review m2: the restored contexts, with the downlink COUNT moved on, are
        // written at once. A second crash before the first sweep would otherwise restore
        // the old COUNT again and reuse the downlink COUNTs used meanwhile.
        self.persist_ue_contexts(true);
        summary
    }
}

/// A served GUAMI as `(PLMN, AMF Region ID, AMF Set ID, AMF Pointer)`.
pub(super) type ServedGuami = (PlmnId, u8, u16, u8);

/// Whether `guti` names one of the `served` GUAMIs (TS 23.003 §2.10.1): only then can a
/// UE holding it reach this AMF. No GUAMI configured serves every GUTI.
pub(super) fn guti_served(served: &[ServedGuami], guti: &Guti5gs) -> bool {
    served.is_empty()
        || served.iter().any(|(plmn, region, set, pointer)| {
            *plmn == guti.plmn_id
                && *region == guti.amf_region_id
                && *set == guti.amf_set_id
                && *pointer == guti.amf_pointer
        })
}

impl NgapServer {
    /// Put the UE of `rec` back into this AMF as a registered UE with its PDU sessions,
    /// under a new AMF UE NGAP ID (returned). `None` when a stored key is malformed.
    pub(super) fn install_restored(&mut self, rec: &StoredUeContext) -> Option<u64> {
        let id = self.allocate_amf_ue_ngap_id();
        let Some(state) = restored_ue(id, rec) else {
            log::warn!(
                "Stored UE context of {} has malformed keys; not restored",
                log_ue(&rec.supi)
            );
            return None;
        };
        if rec.slices_changed {
            self.slice_changes.open.insert(id);
        }
        // #1692: the restored 5G-TMSIs are in use before anything can allocate one:
        // they were allocated before the restart, or by another AMF of the set.
        crate::context::tmsi_registry_hold(
            [state.amf_ue.current_guti.tmsi, state.amf_ue.next_guti.tmsi],
            std::time::Instant::now(),
        );
        self.ue_auth_state.insert(id, state);
        for admission in &rec.admissions {
            crate::nsac::record(admission.clone());
        }
        for s in &rec.sessions {
            self.sm_context_refs
                .insert((id, s.psi), s.sm_context_ref.clone());
            if let Some(smf) = &s.smf {
                self.sm_context_smfs.insert(
                    (id, s.psi),
                    SessionSmf {
                        endpoint: smf.clone(),
                        instance: s.smf_instance.clone(),
                        shared: s.smf_shared,
                        api_root: s.smf_api_root.clone(),
                        binding: s.smf_binding.clone(),
                        amf_resynched: s.smf_amf_resynched,
                    },
                );
            }
            let ctx = crate::context::amf_self();
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            if let Some(mut sess) = guard.sess_add(id, s.psi) {
                sess.sm_context_ref = Some(s.sm_context_ref.clone());
                sess.s_nssai = s.s_nssai.clone();
                sess.dnn = s.dnn.clone();
                sess.sm_context_status_nonce = s.status_nonce.clone();
                if s.moved_to_eps {
                    sess.eps_move = EpsMove::Moved;
                }
                // #2385: and its SMF, for a UE context transfer to name.
                if let Some(smf) = self.sm_context_smfs.get(&(id, s.psi)) {
                    super::note_session_smf(&mut sess, smf, &s.sm_context_ref);
                }
                guard.sess_update(&sess);
            }
        }
        Some(id)
    }

    /// This AMF's served GUAMIs. Tests fix them with `served_guami_override`, because the
    /// configured ones are process-global and other tests set them.
    /// This AMF's nfInstanceId, the writer instance of its records. Tests run two AMFs in
    /// one process with `instance_override` (the real one is process-global).
    pub(super) fn amf_instance(&self) -> String {
        #[cfg(test)]
        if let Some(id) = &self.instance_override {
            return id.clone();
        }
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Amf).to_string()
    }

    pub(super) fn served_guamis(&self) -> Vec<ServedGuami> {
        #[cfg(test)]
        if let Some(fixed) = &self.served_guami_override {
            return fixed.clone();
        }
        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        guard
            .served_guami
            .iter()
            .map(|g| {
                (
                    g.plmn_id.clone(),
                    g.amf_id.region,
                    g.amf_id.set,
                    g.amf_id.pointer,
                )
            })
            .collect()
    }
}

/// A registered UE rebuilt from its record, under `amf_ue_ngap_id`, with no NG
/// connection. `None` when a stored key has the wrong length.
/// [`restored_ue`], for the store tests (#1518).
#[cfg(test)]
pub(crate) fn restored_ue_for_tests(
    amf_ue_ngap_id: u64,
    rec: &StoredUeContext,
) -> Option<UeNasContext> {
    restored_ue(amf_ue_ngap_id, rec)
}

fn restored_ue(amf_ue_ngap_id: u64, rec: &StoredUeContext) -> Option<UeNasContext> {
    let sec = &rec.security;
    let mut state = UeNasContext::new(amf_ue_ngap_id, 0, 0, crate::context::nas_security_canary());
    let ue = &mut state.amf_ue;
    ue.kamf = key(&sec.kamf)?;
    ue.knas_int = key(&sec.knas_int)?;
    ue.knas_enc = key(&sec.knas_enc)?;
    ue.kgnb = key(&sec.kgnb)?;
    ue.nh = key(&sec.nh)?;
    ue.nhcc = sec.nhcc;
    ue.nas_ksi = sec.nas_ksi;
    ue.nas_tsc = sec.nas_tsc;
    ue.nas_ue_ksi = sec.nas_ue_ksi;
    ue.nas_ue_tsc = sec.nas_ue_tsc;
    ue.selected_int_algorithm = sec.selected_int_algorithm;
    ue.selected_enc_algorithm = sec.selected_enc_algorithm;
    ue.eps_nas_algorithms = sec.eps_nas_algorithms;
    ue.ul_count = sec.ul_count;
    ue.ul_count_established = sec.ul_count_established;
    ue.dl_count = (sec.dl_count + DL_COUNT_RESTORE_MARGIN) & 0x00ff_ffff;
    ue.security_context_available = true;
    ue.supi = Some(rec.supi.clone());
    ue.suci = (!rec.suci.is_empty()).then(|| rec.suci.clone());
    ue.gpsi = rec.gpsi.clone();
    ue.pei = rec.pei.clone();
    ue.imeisv = rec.imeisv.clone();
    ue.msisdn = rec.msisdn.clone();
    ue.num_of_msisdn = rec.msisdn.len();
    ue.home_plmn_id = rec.home_plmn_id.clone();
    ue.current_guti = rec.guti.clone();
    ue.next_guti = rec.guti.clone();
    ue.current_m_tmsi = Some(rec.guti.tmsi);
    ue.nr_tai = rec.tai.clone();
    ue.nr_cgi = rec.cgi.clone();
    // The restored location is as old as when it was acquired, not when restored.
    // A stamp that is no plausible time (a corrupt record) restores as unknown.
    ue.ue_location_timestamp = rec.location_timestamp;
    if crate::namf_server::location_acquired_at(ue).is_none() {
        ue.ue_location_timestamp = 0;
    }
    ue.access_type = rec.access_type;
    ue.registration_type = rec.registration_type;
    ue.requested_nssai = rec.requested_nssai.clone();
    ue.slice_mapping = rec.slice_mapping.clone();
    ue.allowed_nssai = rec.allowed_nssai.clone();
    ue.rejected_nssai = rec.rejected_nssai.clone();
    ue.ue_ambr = rec.ue_ambr.clone();
    ue.gmm_capability = rec.gmm_capability.clone();
    ue.mico = rec.mico;
    ue.extended_drx = rec.extended_drx;
    ue.ue_security_capability = rec.ue_security_capability.clone();
    ue.ue_network_capability = rec.ue_network_capability.clone();
    ue.redcap_indication = rec.redcap_indication;
    ue.priority_subscription = rec.priority_subscription;
    ue.slice_admission_granted = rec.slice_admission_granted;
    ue.racs_supported = rec.racs_supported;
    ue.ue_radio_capability_id = rec.ue_radio_capability_id.clone();
    ue.ue_radio_capability_id_known_to_ue = rec.ue_radio_capability_id_known_to_ue;
    ue.ue_radio_capability_for_paging = rec.ue_radio_capability_for_paging.clone();
    ue.assigned_ebis = rec.assigned_ebis.clone();
    ue.uecm_dereg_token = rec.uecm_dereg_token.clone();
    ue.uecm_guami = rec.uecm_guami.clone();
    ue.udm_synchronization = crate::context::UdmSynchronization {
        at: rec.udm_synchronized,
        outdated: false,
    };
    ue.sdm_notify_token = rec.sdm_notify_token.clone();
    ue.am_data = rec.am_data.clone();
    ue.smf_select_data = rec.smf_select_data.clone();
    ue.sms.smsf = rec.smsf.clone();
    ue.sms.named = rec.smsf_named.clone();
    // A record of before `wants_sms` can have an SMSF.
    ue.sms.is_wanted = rec.wants_sms || ue.sms.is_allowed();
    ue.slice_information = rec.slice_information.clone();
    ue.am_policy = rec.am_policy.clone();
    ue.assigned_tacs = rec.assigned_tacs.clone();
    // #1518: a record from before #1518 restores marked, with no key: its peers
    // hold the token-less URIs, which are served for it alone. Moving it to tokened
    // URIs, adopting each token once the peer accepted it, is #1642.
    ue.sm_context_status_key = rec.sm_context_status_key.clone();
    ue.pre_1518_callbacks = !rec.callback_tokens;
    ue.policy_association = rec.policy_association.clone();
    ue.ue_policy_association = rec.ue_policy_association.clone();
    *state.slice_change = SliceChange::restored(rec.slices_changed);
    state.suci = rec.suci.clone();
    state.registered = true;
    state.restored = true;
    state.registration_accept_sent = true;
    state.cm_idle = !rec.cm_connected;
    state.sdm_subscription_id = rec.sdm_subscription_id.clone();
    state.sdm_subscription_udm = rec.sdm_subscription_udm.clone();
    state.authentication_result = rec.authentication_result.clone().map(Box::new);
    state.policy_association_id = rec.policy_association.id.clone();
    state.ue_policy_association_id = rec.ue_policy_association.id.clone();
    state.gmm_fsm.transition_to_registered();
    Some(state)
}

/// Arm the storage from [`DB_URI_ENV`] and restore this AMF's stored UEs into `server`
/// (#686). A no-op when the variable is unset. A store that cannot be reached is
/// logged and left unarmed: the AMF serves as it would without one.
pub(super) async fn open_from_env(server: &mut NgapServer) {
    let uri = std::env::var(DB_URI_ENV).unwrap_or_default();
    let pinned = [
        nextgcore_sbi::nf_instance_id::ANY_NF_INSTANCE_ID_ENV.to_string(),
        nextgcore_sbi::nf_instance_id::type_env_var(nextgcore_sbi::types::NfType::Amf),
    ]
    .iter()
    .any(|v| std::env::var(v).is_ok_and(|id| !id.trim().is_empty()));
    if !uri.trim().is_empty() && !pinned {
        log::warn!(
            "UE context storage is armed but this AMF's nfInstanceId is not pinned \
             (NEXTGCORE_AMF_INSTANCE_ID): a restart gets a new one, and only records of the \
             same instance are restored"
        );
    }
    if uri.trim().is_empty() {
        log::info!(
            "UE context storage off ({DB_URI_ENV} unset): an AMF restart loses the UE \
             contexts, and UEs re-register on their next uplink"
        );
        return;
    }
    open_uri(server, uri).await;
}

/// Connect to `uri`, restore from there, then arm the storage for writing.
pub(super) async fn open_uri(server: &mut NgapServer, uri: String) {
    let backend = match off_thread(move || MongoBackend::connect(&uri)).await {
        Ok(b) => Arc::new(b),
        Err(e) => {
            log::error!("UE context storage unavailable ({DB_URI_ENV}): {e}; running without");
            return;
        }
    };
    open_with(server, backend).await;
}

/// Restore from `backend`, then arm it for writing (#686).
pub(super) async fn open_with(server: &mut NgapServer, backend: Arc<dyn UeContextBackend>) {
    let instance = server.amf_instance();
    let loader = Arc::clone(&backend);
    let records = off_thread(move || loader.load(&instance)).await;
    server.attach_ue_context_store(backend);
    match records {
        Ok(records) => {
            let found = records.len();
            let summary = server.restore_ue_contexts(records).await;
            // The bumped downlink COUNTs reach the store before the first NG
            // association is accepted (#1176 review m2).
            if !server.await_ue_context_writes(SHUTDOWN_FLUSH_TIMEOUT).await {
                log::warn!(
                    "UE contexts: the restored contexts were not all stored within \
                     {SHUTDOWN_FLUSH_TIMEOUT:?}"
                );
            }
            log::info!(
                "UE context storage armed: {} of {found} stored UE context(s) restored \
                 ({} released from CM-CONNECTED, {} skipped)",
                summary.restored.len(),
                summary.released,
                summary.skipped
            );
        }
        Err(e) => log::error!("Stored UE contexts could not be read: {e}; none restored"),
    }
}
