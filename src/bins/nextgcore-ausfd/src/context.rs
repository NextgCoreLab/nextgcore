//! AUSF Context Management
//!
//! Port of src/ausf/context.c - AUSF context with UE list and hash tables

use nextgcore_crypt::kdf::{nextgcore_kdf_hxres_star, nextgcore_kdf_kseaf};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Authentication type (from OpenAPI)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthType {
    /// 5G AKA authentication
    #[default]
    FiveGAka,
    /// EAP-AKA' authentication
    EapAkaPrime,
    /// EAP-TLS authentication
    EapTls,
}

/// Authentication result (from OpenAPI)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthResult {
    /// Authentication success
    AuthenticationSuccess,
    /// Authentication failure
    AuthenticationFailure,
    /// Authentication ongoing
    #[default]
    AuthenticationOngoing,
}

/// AUSF UE context
#[derive(Clone)]
pub struct AusfUe {
    /// The `authCtxId` of this authentication (TS 29.509 §5.2.2.2.2): a random
    /// UUID, so it cannot be guessed and does not repeat across an AUSF restart
    /// (#1872). Every authentication has a context of its own (#2642).
    pub ctx_id: String,
    /// #1872: the verified identity of the NF (the AMF/SEAF) that started this
    /// authentication: its access-token `sub`, else its client
    /// certificate's NF Instance ID. Only that NF may confirm it, continue its
    /// EAP session or delete it. `None` when the creator proved no identity (a
    /// dev stack without tokens or mTLS), which binds nothing.
    pub owner: Option<String>,
    /// The identity the AMF sent: a SUCI, or the SUPI
    pub suci: String,
    /// SUPI (Subscription Permanent Identifier)
    pub supi: Option<String>,
    /// Serving network name
    pub serving_network_name: Option<String>,
    /// Authentication type
    pub auth_type: AuthType,
    /// Its result as the UDM is told it, once it has one
    pub report: Option<Arc<crate::udm_report::AuthReport>>,
    /// Authentication result
    pub auth_result: AuthResult,
    /// RAND value (16 bytes)
    pub rand: [u8; 16],
    /// XRES* value (16 bytes)
    pub xres_star: [u8; 16],
    /// HXRES* value (16 bytes)
    pub hxres_star: [u8; 16],
    /// KAUSF value (32 bytes)
    pub kausf: [u8; 32],
    /// KSEAF value (32 bytes)
    pub kseaf: [u8; 32],
    /// AUTN value (16 bytes)
    pub autn: [u8; 16],
    /// RES* hex string from confirmation data
    pub res_star_hex: Option<String>,
    /// EAP-AKA' session state (TS 33.501 §6.1.3.1); None for 5G-AKA
    pub eap_session: Option<crate::eap_aka_prime::EapAkaSession>,
    /// Associated stream ID
    pub stream_id: Option<u64>,
    /// SNPN NID (Network Identifier) - Rel-17
    pub snpn_nid: Option<String>,
    /// What the AMF said for the UDM, sent again with a resynchronisation
    pub for_udm: crate::nudm_build::ForUdm,
    /// The Routing Indicator of the UE, from the AMF or from the SUCI: a UDM serves some
    /// of them (#3511)
    pub routing_indicator: Option<String>,
}

/// Manual `Debug` (no-auth-material-in-logs): the authentication material in
/// this type (rand, xres_star, hxres_star, kausf, kseaf, autn, res_star_hex) prints as `<redacted>`, so a future
/// `{:?}` in a log line cannot leak it.
impl std::fmt::Debug for AusfUe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("AusfUe");
        d.field("ctx_id", &self.ctx_id);
        d.field("owner", &self.owner);
        d.field("suci", &self.suci);
        d.field("supi", &self.supi);
        d.field("serving_network_name", &self.serving_network_name);
        d.field("auth_type", &self.auth_type);
        d.field("report", &self.report);
        d.field("auth_result", &self.auth_result);
        d.field("rand", &"<redacted>");
        d.field("xres_star", &"<redacted>");
        d.field("hxres_star", &"<redacted>");
        d.field("kausf", &"<redacted>");
        d.field("kseaf", &"<redacted>");
        d.field("autn", &"<redacted>");
        d.field("res_star_hex", &"<redacted>");
        d.field("eap_session", &self.eap_session);
        d.field("stream_id", &self.stream_id);
        d.field("snpn_nid", &self.snpn_nid);
        d.field("for_udm", &self.for_udm);
        d.finish()
    }
}

/// #1872: a fresh `authCtxId`. A random (v4) UUID: 122 random bits, so it is
/// unguessable, and unique across restarts, unlike the pool index it replaces,
/// which restarted at 1 and let a stale confirmation or DELETE reach another
/// UE's context.
pub fn new_auth_ctx_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl AusfUe {
    /// Create a new AUSF UE
    pub fn new(suci: &str) -> Self {
        Self {
            ctx_id: new_auth_ctx_id(),
            owner: None,
            suci: suci.to_string(),
            supi: None,
            serving_network_name: None,
            auth_type: AuthType::default(),
            report: None,
            auth_result: AuthResult::default(),
            rand: [0u8; 16],
            xres_star: [0u8; 16],
            hxres_star: [0u8; 16],
            kausf: [0u8; 32],
            kseaf: [0u8; 32],
            autn: [0u8; 16],
            res_star_hex: None,
            eap_session: None,
            stream_id: None,
            snpn_nid: None,
            for_udm: Default::default(),
            routing_indicator: None,
        }
    }

    /// Calculate HXRES* from RAND and XRES*
    pub fn calculate_hxres_star(&mut self) {
        self.hxres_star = nextgcore_kdf_hxres_star(&self.rand, &self.xres_star);
    }

    /// Calculate KSEAF from serving network name and KAUSF
    pub fn calculate_kseaf(&mut self) {
        if let Some(ref serving_network_name) = self.serving_network_name {
            self.kseaf = nextgcore_kdf_kseaf(serving_network_name, &self.kausf);
        }
    }

    /// Zeroize all sensitive key material held in this UE context (ausfd-08).
    ///
    /// TS 33.501 §6.1.4.1a: when the authentication context is deleted the AUSF
    /// does not retain the per-auth-flow keys (KAUSF/KSEAF) or the expected
    /// response (XRES*/HXRES*) in *this* context. Invoked when the UE context
    /// is removed on `DELETE .../ue-authentications/{authCtxId}`.
    ///
    /// Reconciliation with TS 33.501 §6.14.1: an AUSF supporting the control
    /// plane solution for Steering of Roaming "shall store the latest K_AUSF
    /// after the completion of the latest primary authentication" (likewise
    /// §6.15 for UPU). That retained copy lives in the separate per-SUPI
    /// SoR/UPU anchor store ([`AusfContext`] `anchor_*` methods) together with
    /// Counter_SoR/Counter_UPU, and is deliberately NOT touched by this
    /// zeroize — the §6.1.4.1a teardown is scoped to the authentication
    /// context, not to the SoR/UPU anchor.
    pub fn zeroize(&mut self) {
        self.kausf.zeroize();
        self.kseaf.zeroize();
        self.xres_star.zeroize();
        self.hxres_star.zeroize();
        self.rand.zeroize();
        self.autn.zeroize();
        self.res_star_hex.zeroize();
        // Its own drop wipes it.
        self.eap_session = None;
    }

    // ========================================================================
    // SNPN Authentication Support (Rel-17 TS 33.501)
    // ========================================================================

    /// Accept NID (Network Identifier) in SNPN authentication request
    pub fn set_snpn_nid(&mut self, nid: &str) {
        self.snpn_nid = Some(nid.to_string());
        log::info!("[AUSF SNPN] NID set for UE context: nid={nid}");
    }

    /// Whether the serving network name this AUSF was given identifies a standalone
    /// non-public network (TS 33.501 Annex I.3.2, #115).
    ///
    /// The name is `"5G" ":" SN Id` (§6.1.1.4.1), and Annex I.3.2 redefines the SNPN
    /// SN Id as `PLMN ID:NID` — so an SNPN name has one more `":"`-separated component
    /// than a PLMN one. The AUSF does not construct this string: §6.1.1.4.3 makes that
    /// the SEAF's job, and the AUSF receives it in `servingNetworkName` and forwards it
    /// to the UDM. What it can do is RECOGNISE it, so an SNPN NID recorded on this
    /// context can be checked against the name the SEAF actually sent.
    ///
    /// # What replaced `derive_kausf_with_nid`
    ///
    /// This is the remains of a stub #115 asked to either implement or remove. It was
    /// removed, because it was wrong in a way implementing could not fix: **the AUSF
    /// does not derive K_AUSF at all.** TS 33.501 §6.1.3.2 has the UDM/ARPF compute
    /// CK/IK and derive K_AUSF, then send the 5G HE AV to the AUSF — which is exactly
    /// what this build does (`app.rs` reads `kausf` out of the Nudm response). The stub
    /// also built `5G:{serving_network_name}:NID-{nid}` where `serving_network_name`
    /// already began with `5G:`, producing `5G:5G:mnc….3gppnetwork.org:NID-x`: a
    /// duplicated service code and a `NID-` prefix Annex I.3.2 does not have. And it had
    /// no callers. The construction now lives in amfd's
    /// `snpn_serving_network_name` — the SEAF, per §6.1.1.4.3.
    pub fn serving_network_is_snpn(&self) -> bool {
        // "5G" ":" PLMN-ID ":" NID -> three components; a PLMN name has two.
        self.serving_network_name
            .as_deref()
            .map(|n| n.split(':').count() >= 3)
            .unwrap_or(false)
    }

    /// The NID the serving network name carries, if it names an SNPN
    /// (TS 33.501 Annex I.3.2).
    pub fn serving_network_nid(&self) -> Option<&str> {
        let name = self.serving_network_name.as_deref()?;
        let mut parts = name.splitn(3, ':');
        let _service_code = parts.next()?;
        let _plmn_id = parts.next()?;
        parts.next().filter(|nid| !nid.is_empty())
    }

    /// Support Default Credential Server (DCS) for SNPN onboarding
    /// DCS provisions initial credentials for new SNPN UEs (TS 23.501 5.30.14)
    pub fn request_dcs_credentials(&self) -> bool {
        if let Some(ref nid) = self.snpn_nid {
            log::info!(
                "[{}] [AUSF SNPN] Requesting DCS credentials for onboarding: nid={nid}",
                self.ctx_id
            );
            // In production, this would send Nudm_SDM_Get to DCS
            return true;
        }
        false
    }
}

/// #2642: every copy of a context is wiped when it goes, the stored one and the
/// ones a request handler worked on.
impl Drop for AusfUe {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Error returned by the SoR/UPU anchor-store counter allocators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorCounterError {
    /// No SoR/UPU anchor exists for this SUPI (no completed primary
    /// authentication since process start) — fail closed, never MAC with a
    /// zero key.
    NoAnchor,
    /// The counter is about to wrap around (0xFFFF): TS 33.501 §6.14.2.3 /
    /// §6.15.2.2 — the AUSF shall suspend the protection service for the UE
    /// until a fresh KAUSF is generated. The counter is NOT consumed.
    CounterWrap,
}

impl std::fmt::Display for AnchorCounterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoAnchor => write!(f, "no SoR/UPU anchor (no completed primary authentication)"),
            Self::CounterWrap => write!(
                f,
                "counter about to wrap (0xFFFF): protection service suspended until fresh KAUSF"
            ),
        }
    }
}

impl std::error::Error for AnchorCounterError {}

/// Per-SUPI SoR/UPU anchor (TS 33.501 §6.14.1, §6.14.2.3, §6.15.2.2).
///
/// Holds the latest KAUSF after the completion of the latest primary
/// authentication, plus the 16-bit Counter_SoR / Counter_UPU associated with
/// that key. Lifetime: in memory until a Deregister, a restart, or eviction from
/// a full store (#2642); each means no SoR/UPU protection for the UE until its
/// next primary authentication brings a fresh KAUSF and fresh counters.
///
/// Counter invariants enforced here:
/// - initialised to 0x0001 when a newly derived KAUSF is stored;
/// - the value returned for a MAC computation is the CURRENT counter, which is
///   then incremented (first MAC uses 0x0001, stored counter becomes 0x0002);
/// - 0x0000 is never handed out;
/// - at 0xFFFF the allocator refuses with [`AnchorCounterError::CounterWrap`]
///   (service suspended) and the counter is not consumed;
/// - counters reset only when a genuinely NEW KAUSF is stored (a retransmitted
///   confirmation carrying the same KAUSF must not reset them).
pub struct SorUpuAnchor {
    /// Latest KAUSF (TS 33.501 §6.14.1); zeroized on drop.
    kausf: [u8; 32],
    /// Counter_SoR (TS 33.501 §6.14.2.3).
    counter_sor: u16,
    /// Counter_UPU (TS 33.501 §6.15.2.2).
    counter_upu: u16,
    /// #2642: the store's running number of the authentication this KAUSF is
    /// from. The lowest is the oldest. A number and not a time of day, which a
    /// clock change would reorder.
    seq: u64,
    /// The authentication this KAUSF is from, until the AMF deletes it: what a
    /// DELETE arriving after the authentication context ended needs (TS 29.509
    /// §5.2.2.2.5; the AMF may send it at purge, hours later). No key.
    auth: Option<AnchorAuth>,
}

/// Which authentication a [`SorUpuAnchor`] is from, and the NF that started it.
struct AnchorAuth {
    ctx_id: Arc<str>,
    owner: Option<String>,
    /// For a DELETE after the authentication has ended (#2645)
    report: Option<Arc<crate::udm_report::AuthReport>>,
}

impl SorUpuAnchor {
    /// Store a newly derived KAUSF: counters initialised to 0x0001
    /// (TS 33.501 §6.14.2.3 / §6.15.2.2).
    pub fn new(kausf: [u8; 32]) -> Self {
        Self {
            kausf,
            counter_sor: 0x0001,
            counter_upu: 0x0001,
            seq: 0,
            auth: None,
        }
    }

    /// Refresh with the KAUSF from the latest completed primary
    /// authentication. Counters reset to 0x0001 ONLY when the KAUSF is
    /// genuinely new; a retransmitted confirmation carrying the same KAUSF
    /// leaves the counters untouched (UE-side monotonicity, §6.14.2.3).
    pub fn refresh(&mut self, kausf: [u8; 32]) {
        if self.kausf != kausf {
            self.kausf = kausf;
            self.counter_sor = 0x0001;
            self.counter_upu = 0x0001;
        }
    }

    /// The stored latest KAUSF.
    pub fn kausf(&self) -> &[u8; 32] {
        &self.kausf
    }

    /// Allocate the Counter_SoR value to use for ONE SoR-MAC-I_AUSF
    /// computation: returns the current counter and increments the stored
    /// value (first MAC uses 0x0001, stored counter becomes 0x0002 —
    /// TS 33.501 §6.14.2.3). Refuses with [`AnchorCounterError::CounterWrap`]
    /// at 0xFFFF (suspension until fresh KAUSF); the counter is not consumed.
    pub fn next_sor_counter(&mut self) -> Result<u16, AnchorCounterError> {
        Self::next_counter(&mut self.counter_sor)
    }

    /// Allocate the Counter_UPU value for ONE UPU-MAC-I_AUSF computation
    /// (TS 33.501 §6.15.2.2); same rules as [`Self::next_sor_counter`].
    pub fn next_upu_counter(&mut self) -> Result<u16, AnchorCounterError> {
        Self::next_counter(&mut self.counter_upu)
    }

    fn next_counter(counter: &mut u16) -> Result<u16, AnchorCounterError> {
        // 0x0000 shall never be used to calculate a MAC (§6.14.2.3/§6.15.2.2);
        // with init at 0x0001 and wrap refusal below it can never be reached.
        debug_assert!(*counter != 0, "SoR/UPU counter must never be 0x0000");
        if *counter == 0xFFFF {
            // About to wrap: suspend the protection service (§6.14.2.3
            // "The AUSF shall suspend the SoR protection service for the UE,
            // if the Counter_SoR ... is about to wrap around").
            return Err(AnchorCounterError::CounterWrap);
        }
        let value = *counter;
        *counter += 1;
        Ok(value)
    }

    /// Zeroize the stored KAUSF.
    fn zeroize(&mut self) {
        self.kausf.zeroize();
    }
}

impl Drop for SorUpuAnchor {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// What the AUSF keeps, and for how long (#2642). The numbers are this
/// implementation's choice; no 3GPP clause sets them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AusfLimits {
    /// Authentications held at once (`--max-ue`).
    pub max_ue: usize,
    /// Subscribers whose latest KAUSF is kept (`--max-kausf`), at least 1.
    pub max_kausf: usize,
    /// How long an authentication waits for its next step (`--auth-timeout`).
    pub auth_timeout: Duration,
    /// How long a finished one answers a repeated confirmation
    /// (`--auth-retention`).
    pub auth_retention: Duration,
}

impl AusfLimits {
    pub const DEFAULT_MAX_UE: usize = 4096;
    pub const DEFAULT_MAX_KAUSF: usize = 65536;
    pub const DEFAULT_AUTH_TIMEOUT_SECS: u64 = 60;
    pub const DEFAULT_AUTH_RETENTION_SECS: u64 = 30;
}

impl Default for AusfLimits {
    fn default() -> Self {
        Self {
            max_ue: Self::DEFAULT_MAX_UE,
            max_kausf: Self::DEFAULT_MAX_KAUSF,
            auth_timeout: Duration::from_secs(Self::DEFAULT_AUTH_TIMEOUT_SECS),
            auth_retention: Duration::from_secs(Self::DEFAULT_AUTH_RETENTION_SECS),
        }
    }
}

/// A warning about a full store, at most one a minute, with how often it
/// happened since the last one. The metrics count every time.
#[derive(Default)]
struct FullWarning {
    last: Option<Instant>,
    count: u64,
}

impl FullWarning {
    const EVERY: Duration = Duration::from_secs(60);

    /// Note one more; `Some(count)` when a warning is due.
    fn note(&mut self, now: Instant) -> Option<u64> {
        self.count += 1;
        let quiet = self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < Self::EVERY);
        if quiet {
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.count))
    }
}

/// One authentication in the [`AuthTable`].
struct StoredAuth {
    ue: AusfUe,
    /// Its last step while it runs, its result once it is finished.
    since: Instant,
    /// Whether its result was delivered.
    finished: bool,
}

/// The authentications, with their indexes. One lock covers all of it.
#[derive(Default)]
struct AuthTable {
    auths: HashMap<u64, StoredAuth>,
    /// #1872: authCtxId -> entry
    by_ctx: HashMap<String, u64>,
    /// SUPI -> entries, the newest last
    by_supi: HashMap<String, BTreeSet<u64>>,
    /// RAND of each challenge -> entry, for a resynchronisation
    by_rand: BTreeSet<([u8; 16], u64)>,
    /// The running ones, by last step: the first is the first to end.
    running: BTreeSet<(Instant, u64)>,
    /// The finished ones, by result: the first is the first to end.
    finished: BTreeSet<(Instant, u64)>,
    /// Subscriber -> its running ones, the oldest first
    running_of: HashMap<Arc<str>, BTreeSet<u64>>,
    /// How many each subscriber runs: the last has the most.
    by_running: BTreeSet<(usize, Arc<str>)>,
    next_id: u64,
    dropped: FullWarning,
}

/// The result of an authentication ([`AusfContext::ue_finish`]).
pub struct Finished {
    /// What to answer from: a success only for a correct proof
    pub ue: AusfUe,
    /// Whether this call stored the result. `false`: it had one already, and
    /// that one stands.
    pub first: bool,
}

/// An authentication that was removed ([`AusfContext::auth_delete`]).
pub struct Deleted {
    /// Its result as the UDM was told it, if it had one
    pub report: Option<Arc<crate::udm_report::AuthReport>>,
}

impl AuthTable {
    /// Who an authentication counts for: the SUPI, or the identity sent when
    /// the UDM named none.
    fn subscriber(ue: &AusfUe) -> &str {
        ue.supi.as_deref().unwrap_or(&ue.suci)
    }

    /// Change the running ones of `ue`'s subscriber, and its count with them.
    fn change_running(&mut self, ue: &AusfUe, change: impl FnOnce(&mut BTreeSet<u64>)) {
        let subscriber: Arc<str> = Self::subscriber(ue).into();
        let ids = self.running_of.entry(subscriber.clone()).or_default();
        let before = ids.len();
        change(ids);
        let after = ids.len();
        if after == 0 {
            self.running_of.remove(&subscriber);
        }
        self.by_running.remove(&(before, subscriber.clone()));
        if after > 0 {
            self.by_running.insert((after, subscriber));
        }
    }

    /// The running one that makes room in a full table: the oldest of the
    /// subscriber that runs the most, or the oldest of all if each runs one.
    fn oldest_running(&self) -> Option<u64> {
        let (count, subscriber) = self.by_running.last()?;
        if *count > 1 {
            return self.running_of.get(subscriber)?.first().copied();
        }
        self.running.first().map(|&(_, id)| id)
    }

    fn put(&mut self, id: u64, ue: AusfUe, since: Instant, finished: bool) {
        self.by_ctx.insert(ue.ctx_id.clone(), id);
        self.by_rand.insert((ue.rand, id));
        if let Some(supi) = &ue.supi {
            self.by_supi.entry(supi.clone()).or_default().insert(id);
        }
        if finished {
            self.finished.insert((since, id));
        } else {
            self.running.insert((since, id));
            self.change_running(&ue, |ids| {
                ids.insert(id);
            });
        }
        self.auths.insert(
            id,
            StoredAuth {
                ue,
                since,
                finished,
            },
        );
    }

    /// Take entry `id` out of the table and every index; other entries of the
    /// same SUPI keep theirs.
    fn take(&mut self, id: u64) -> Option<AusfUe> {
        let StoredAuth {
            ue,
            since,
            finished,
        } = self.auths.remove(&id)?;
        self.by_ctx.remove(&ue.ctx_id);
        self.by_rand.remove(&(ue.rand, id));
        if let Some(supi) = &ue.supi {
            if let Some(ids) = self.by_supi.get_mut(supi) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.by_supi.remove(supi);
                }
            }
        }
        if finished {
            self.finished.remove(&(since, id));
        } else {
            self.running.remove(&(since, id));
            self.change_running(&ue, |ids| {
                ids.remove(&id);
            });
        }
        Some(ue)
    }

    fn has_ended(auth: &StoredAuth, limits: &AusfLimits, now: Instant) -> bool {
        let keep = if auth.finished {
            limits.auth_retention
        } else {
            limits.auth_timeout
        };
        now.saturating_duration_since(auth.since) >= keep
    }

    /// The entry of `ctx_id`, unless it has ended.
    fn live(&self, ctx_id: &str, limits: &AusfLimits, now: Instant) -> Option<(u64, &StoredAuth)> {
        let id = *self.by_ctx.get(ctx_id)?;
        let auth = self.auths.get(&id)?;
        (!Self::has_ended(auth, limits, now)).then_some((id, auth))
    }

    /// Remove what has ended. Only the front of each order is looked at.
    fn remove_ended(&mut self, limits: &AusfLimits, now: Instant) -> usize {
        let mut removed = 0;
        for finished in [false, true] {
            loop {
                let order = if finished {
                    &self.finished
                } else {
                    &self.running
                };
                let Some(&(_, id)) = order.first() else { break };
                match self.auths.get(&id) {
                    Some(auth) if !Self::has_ended(auth, limits, now) => break,
                    _ => {
                        self.take(id);
                        removed += 1;
                    }
                }
            }
        }
        removed
    }
}

/// The latest KAUSF of each SUPI (TS 33.501 §6.14.1), at most `max_kausf`.
#[derive(Default)]
struct AnchorStore {
    anchors: HashMap<Arc<str>, SorUpuAnchor>,
    /// [`SorUpuAnchor::seq`] -> SUPI: the first is the oldest authentication,
    /// found without a scan.
    by_age: BTreeMap<u64, Arc<str>>,
    /// authCtxId of [`SorUpuAnchor::auth`] -> SUPI
    by_ctx: HashMap<Arc<str>, Arc<str>>,
    last_seq: u64,
    evicted: FullWarning,
}

impl AnchorStore {
    /// Store `kausf` as the latest of `supi`. For a SUPI not held yet, a full
    /// store first gives up its oldest entry, wiped.
    fn store(&mut self, supi: &str, kausf: &[u8; 32], auth: Option<AnchorAuth>, max: usize) {
        if !self.anchors.contains_key(supi) {
            while self.anchors.len() >= max.max(1) {
                if self.evict_oldest().is_none() {
                    break;
                }
                crate::metrics::kausf_evicted();
                if let Some(count) = self.evicted.note(Instant::now()) {
                    log::warn!(
                        "KAUSF store full (--max-kausf {max}): {count} KAUSF of the oldest \
                         authentications removed since the last warning. Those UEs get no \
                         SoR/UPU protection until they authenticate again; set --max-kausf to \
                         at least the number of subscribers this AUSF serves"
                    );
                }
            }
        }
        let supi: Arc<str> = supi.into();
        // From 1: an anchor not numbered yet has 0.
        self.last_seq += 1;
        let seq = self.last_seq;
        let anchor = self
            .anchors
            .entry(supi.clone())
            .or_insert_with(|| SorUpuAnchor::new(*kausf));
        anchor.refresh(*kausf);
        self.by_age.remove(&anchor.seq);
        if let Some(old) = anchor.auth.take() {
            self.by_ctx.remove(&old.ctx_id);
        }
        anchor.seq = seq;
        if let Some(auth) = &auth {
            self.by_ctx.insert(auth.ctx_id.clone(), supi.clone());
        }
        anchor.auth = auth;
        self.by_age.insert(seq, supi);
    }

    fn evict_oldest(&mut self) -> Option<SorUpuAnchor> {
        let (_, supi) = self.by_age.first_key_value()?;
        let supi = supi.clone();
        self.remove(&supi)
    }

    /// Take the entry of `supi` out, its KAUSF wiped.
    fn remove(&mut self, supi: &str) -> Option<SorUpuAnchor> {
        let mut anchor = self.anchors.remove(supi)?;
        self.by_age.remove(&anchor.seq);
        if let Some(auth) = &anchor.auth {
            self.by_ctx.remove(&auth.ctx_id);
        }
        anchor.zeroize();
        Some(anchor)
    }

    fn auth_of(&self, ctx_id: &str) -> Option<&AnchorAuth> {
        self.anchors.get(self.by_ctx.get(ctx_id)?)?.auth.as_ref()
    }

    /// Forget which authentication the KAUSF is from, and return it; the KAUSF
    /// stays.
    fn forget_auth(&mut self, ctx_id: &str) -> Option<AnchorAuth> {
        let supi = self.by_ctx.remove(ctx_id)?;
        self.anchors.get_mut(&supi)?.auth.take()
    }
}

/// What the AUSF held for a SUPI when a Deregister was checked: the
/// authentications and the KAUSF, each with the NF that started it.
#[derive(Debug, Clone, Default)]
pub struct SupiAuths {
    /// authCtxId and owner of each authentication
    auths: Vec<(String, Option<String>)>,
    /// Running number and owner of the KAUSF
    kausf: Option<(u64, Option<String>)>,
}

impl SupiAuths {
    /// Whether `nf` started any of it.
    pub fn any_started_by(&self, nf: &str) -> bool {
        self.auths
            .iter()
            .map(|(_, owner)| owner)
            .chain(self.kausf.iter().map(|(_, owner)| owner))
            .any(|owner| is_nf(owner.as_deref(), nf))
    }
}

/// NF Instance IDs are UUIDs, so they compare case-insensitively.
fn is_nf(owner: Option<&str>, nf: &str) -> bool {
    owner.is_some_and(|o| o.eq_ignore_ascii_case(nf))
}

/// AUSF Context - main context structure for AUSF
///
/// LOCK ORDER: `auths` before `anchors`. Nothing takes `auths` while it holds
/// `anchors`.
pub struct AusfContext {
    /// The authentications: running ones, and finished ones for a short time
    auths: RwLock<AuthTable>,
    /// Per-SUPI SoR/UPU anchor store (TS 33.501 §6.14.1): latest KAUSF +
    /// Counter_SoR/Counter_UPU. Separate from `auths` on purpose — it
    /// SURVIVES `DELETE .../ue-authentications/{authCtxId}` (§6.1.4.1a tears
    /// down the auth context only, while §6.14.1 requires the latest KAUSF to
    /// be retained for SoR/UPU protection), and the end of the context.
    anchors: RwLock<AnchorStore>,
    limits: AusfLimits,
    /// `ausf.disaster_roaming`: whether disaster roaming is served (#2651)
    disaster_roaming: bool,
    /// `ausf.serving_networks` (#2650)
    serving_networks: Vec<crate::nausf_handler::Network>,
    /// The `ausfInfo` of `ausf.served_subscribers` (#3511)
    ausf_info: Option<serde_json::Value>,
    /// Context initialized flag
    initialized: AtomicBool,
}

impl AusfContext {
    /// Create a new AUSF context
    pub fn new() -> Self {
        Self {
            auths: RwLock::default(),
            anchors: RwLock::default(),
            limits: AusfLimits {
                max_ue: 0,
                ..AusfLimits::default()
            },
            disaster_roaming: false,
            serving_networks: Vec::new(),
            ausf_info: None,
            initialized: AtomicBool::new(false),
        }
    }

    /// Whether the configuration allows disaster roaming (TS 33.501 §6.1.2)
    pub fn disaster_roaming(&self) -> bool {
        self.disaster_roaming
    }

    pub fn set_disaster_roaming(&mut self, allowed: bool) {
        self.disaster_roaming = allowed;
    }

    /// The serving networks an authentication may name when nothing tells the
    /// network of the AMF. Empty: any.
    pub fn serving_networks(&self) -> &[crate::nausf_handler::Network] {
        &self.serving_networks
    }

    pub fn set_serving_networks(&mut self, networks: Vec<crate::nausf_handler::Network>) {
        self.serving_networks = networks;
    }

    pub fn ausf_info(&self) -> Option<&serde_json::Value> {
        self.ausf_info.as_ref()
    }

    pub fn set_ausf_info(&mut self, info: Option<serde_json::Value>) {
        self.ausf_info = info;
    }

    /// Initialize the AUSF context
    pub fn init_with(&mut self, limits: AusfLimits) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }

        self.limits = limits;
        self.initialized.store(true, Ordering::SeqCst);

        log::info!("AUSF context initialized with {limits:?}");
    }

    /// Finalize the AUSF context
    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }

        // Remove all UEs
        self.ue_remove_all();

        // Drop all SoR/UPU anchors (KAUSF zeroized by SorUpuAnchor::drop).
        self.anchor_remove_all();

        self.initialized.store(false, Ordering::SeqCst);
        log::info!("AUSF context finalized");
    }

    /// Check if context is initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    // ========================================================================
    // Authentications (#2642)
    //
    // Each POST has an entry of its own, stored once the UDM answered. It ends
    // `auth_timeout` after its last step, or `auth_retention` after its result.
    // Nothing removes one that is still running, except its own AMF or the UDM.
    // ========================================================================

    /// Store `ue` as a running authentication. The finished ones of its SUPI
    /// go; running ones stay, since a replayed SUCI starts one too. A full
    /// table never refuses: the oldest finished one makes room, else the oldest
    /// running one (`AuthTable::oldest_running`). `false`: the lock is
    /// poisoned.
    pub fn auth_start(&self, ue: &AusfUe) -> bool {
        self.auth_start_at(ue, Instant::now())
    }

    pub(crate) fn auth_start_at(&self, ue: &AusfUe, now: Instant) -> bool {
        let Ok(mut table) = self.auths.write() else {
            return false;
        };
        table.remove_ended(&self.limits, now);
        if let Some(ids) = ue.supi.as_ref().and_then(|supi| table.by_supi.get(supi)) {
            let finished: Vec<u64> = ids
                .iter()
                .copied()
                .filter(|id| table.auths.get(id).is_some_and(|auth| auth.finished))
                .collect();
            for id in finished {
                table.take(id);
            }
        }
        while table.auths.len() >= self.limits.max_ue.max(1) {
            if let Some(&(_, oldest)) = table.finished.first() {
                table.take(oldest);
            } else if let Some(oldest) = table.oldest_running() {
                table.take(oldest);
                self.note_dropped(&mut table, now);
            } else {
                break;
            }
        }
        let id = table.next_id;
        table.next_id += 1;
        table.put(id, ue.clone(), now, false);
        true
    }

    /// The UE refused the challenge with `rand` (TS 33.501 §6.1.3.3.2): the
    /// authentication of NF `owner` it belongs to is over, if it is running.
    /// No other one is touched. Whether there was one.
    pub fn auth_end_for_resync(&self, rand: &[u8; 16], owner: Option<&str>) -> bool {
        let Ok(mut table) = self.auths.write() else {
            return false;
        };
        let same_nf = |ue: &AusfUe| match (ue.owner.as_deref(), owner) {
            (Some(of), Some(nf)) => of.eq_ignore_ascii_case(nf),
            (None, None) => true,
            _ => false,
        };
        let named: Vec<u64> = table
            .by_rand
            .range((*rand, 0)..=(*rand, u64::MAX))
            .map(|&(_, id)| id)
            .filter(|id| {
                table
                    .auths
                    .get(id)
                    .is_some_and(|auth| !auth.finished && same_nf(&auth.ue))
            })
            .collect();
        for id in &named {
            table.take(*id);
        }
        !named.is_empty()
    }

    fn note_dropped(&self, table: &mut AuthTable, now: Instant) {
        crate::metrics::authentication_dropped();
        if let Some(count) = table.dropped.note(now) {
            log::warn!(
                "All {} authentications (--max-ue) are running: {count} dropped since the last \
                 warning, the oldest first",
                self.limits.max_ue
            );
        }
    }

    /// Write back a running authentication after a step (a new EAP challenge).
    /// `false`, nothing written: it ended, was removed, or has its result.
    pub fn ue_update(&self, ue: &AusfUe) -> bool {
        self.ue_update_at(ue, Instant::now())
    }

    fn ue_update_at(&self, ue: &AusfUe, now: Instant) -> bool {
        let Ok(mut table) = self.auths.write() else {
            return false;
        };
        let id = match table.live(&ue.ctx_id, &self.limits, now) {
            Some((id, auth)) if !auth.finished => id,
            _ => return false,
        };
        table.take(id);
        table.put(id, ue.clone(), now, false);
        true
    }

    /// Store the result of an authentication and, on success, its KAUSF as the
    /// SUPI's latest (TS 33.501 §6.14.1, §6.15). `None`, nothing stored: it
    /// ended, was removed, or got another challenge meanwhile.
    ///
    /// The first result is final: an authentication stores its KAUSF once, and
    /// a repeated confirmation changes nothing. A right one gets the stored
    /// result, a wrong one a failure. Of two authentications of a SUPI, the
    /// KAUSF of the one confirmed last is kept.
    pub fn ue_finish(&self, ue: &AusfUe) -> Option<Finished> {
        self.ue_finish_at(ue, Instant::now())
    }

    fn ue_finish_at(&self, ue: &AusfUe, now: Instant) -> Option<Finished> {
        let mut table = self.auths.write().ok()?;
        let (id, auth) = table.live(&ue.ctx_id, &self.limits, now)?;
        if auth.ue.rand != ue.rand {
            return None;
        }
        if auth.finished {
            let proven = ue.auth_result == AuthResult::AuthenticationSuccess;
            return Some(Finished {
                ue: if proven { &auth.ue } else { ue }.clone(),
                first: false,
            });
        }
        table.take(id);
        let mut ue = ue.clone();
        // TS 33.501 Annex S.3.2 steps 15 and 16: NSWO has no KAUSF for SoR and UPU, and
        // nothing is linked to its result.
        let nswo = ue.for_udm.nswo();
        if !nswo {
            ue.report = crate::udm_report::AuthReport::of(&ue);
        }
        table.put(id, ue.clone(), now, true);
        if ue.auth_result == AuthResult::AuthenticationSuccess && !nswo {
            if let (Some(supi), Ok(mut anchors)) = (&ue.supi, self.anchors.write()) {
                let auth = AnchorAuth {
                    ctx_id: ue.ctx_id.as_str().into(),
                    owner: ue.owner.clone(),
                    report: ue.report.clone(),
                };
                anchors.store(supi, &ue.kausf, Some(auth), self.limits.max_kausf);
            }
        }
        Some(Finished { ue, first: true })
    }

    /// Remove the authentications that have ended; how many.
    pub fn remove_ended(&self) -> usize {
        self.auths
            .write()
            .map(|mut table| table.remove_ended(&self.limits, Instant::now()))
            .unwrap_or(0)
    }

    /// The NF that started authentication `ctx_id`, for a DELETE: also once its
    /// context has ended, as long as its KAUSF is the SUPI's latest. `None`:
    /// unknown.
    pub fn auth_owner(&self, ctx_id: &str) -> Option<Option<String>> {
        if let Some(ue) = self.ue_find_by_ctx_id(ctx_id) {
            return Some(ue.owner.clone());
        }
        let anchors = self.anchors.read().ok()?;
        anchors.auth_of(ctx_id).map(|auth| auth.owner.clone())
    }

    /// Delete authentication `ctx_id`, its keys wiped. The KAUSF stays the
    /// SUPI's latest (TS 33.501 §6.14.1). `None`: there was none.
    pub fn auth_delete(&self, ctx_id: &str) -> Option<Deleted> {
        let mut table = self.auths.write().ok()?;
        let live = table.live(ctx_id, &self.limits, Instant::now()).is_some();
        let id = table.by_ctx.get(ctx_id).copied();
        let ue = id.and_then(|id| table.take(id)).filter(|_| live);
        let recorded = self
            .anchors
            .write()
            .ok()
            .and_then(|mut anchors| anchors.forget_auth(ctx_id));
        if ue.is_none() && recorded.is_none() {
            return None;
        }
        let report = ue
            .and_then(|ue| ue.report.clone())
            .or_else(|| recorded.and_then(|auth| auth.report));
        Some(Deleted { report })
    }

    /// #3628: the report of the latest successful authentication of `supi`, unless the AMF
    /// has deleted it.
    pub(crate) fn kept_report(&self, supi: &str) -> Option<Arc<crate::udm_report::AuthReport>> {
        let anchors = self.anchors.read().ok()?;
        anchors.anchors.get(supi)?.auth.as_ref()?.report.clone()
    }

    /// #3628: each [`Self::kept_report`].
    pub(crate) fn each_kept_report(&self, mut f: impl FnMut(&crate::udm_report::AuthReport)) {
        let anchors = self.anchors.read().unwrap_or_else(|e| e.into_inner());
        let auths = anchors.anchors.values().filter_map(|a| a.auth.as_ref());
        auths.filter_map(|a| a.report.as_deref()).for_each(&mut f);
    }

    /// What is held for `supi` now.
    pub fn supi_auths(&self, supi: &str) -> SupiAuths {
        let mut held = SupiAuths::default();
        let Ok(table) = self.auths.read() else {
            return held;
        };
        for id in table.by_supi.get(supi).into_iter().flatten() {
            if let Some(auth) = table.auths.get(id) {
                held.auths
                    .push((auth.ue.ctx_id.clone(), auth.ue.owner.clone()));
            }
        }
        if let Ok(anchors) = self.anchors.read() {
            held.kausf = anchors.anchors.get(supi).map(|anchor| {
                let owner = anchor.auth.as_ref().and_then(|auth| auth.owner.clone());
                (anchor.seq, owner)
            });
        }
        held
    }

    /// Deregister `supi` (TS 29.509 §5.2.2.3): remove what was `checked`, all
    /// of it or only what NF `only` started, keys wiped. #1928: what started
    /// after the check stays. How many authentications went, and whether the
    /// KAUSF did.
    pub fn supi_remove(
        &self,
        supi: &str,
        checked: &SupiAuths,
        only: Option<&str>,
    ) -> (usize, bool) {
        let may = |owner: &Option<String>| only.is_none_or(|nf| is_nf(owner.as_deref(), nf));
        let Ok(mut table) = self.auths.write() else {
            return (0, false);
        };
        let mut removed = 0;
        for (ctx_id, owner) in &checked.auths {
            if let Some(id) = table.by_ctx.get(ctx_id).copied().filter(|_| may(owner)) {
                table.take(id);
                removed += 1;
            }
        }
        let Ok(mut anchors) = self.anchors.write() else {
            return (removed, false);
        };
        let kausf = anchors.anchors.get(supi).is_some_and(|anchor| {
            // The one checked, or of an authentication checked while it ran.
            matches!(&checked.kausf, Some((seq, owner)) if *seq == anchor.seq && may(owner))
                || anchor.auth.as_ref().is_some_and(|auth| {
                    checked
                        .auths
                        .iter()
                        .any(|(ctx_id, owner)| **ctx_id == *auth.ctx_id && may(owner))
                })
        });
        if kausf {
            anchors.remove(supi);
        }
        (removed, kausf)
    }

    /// Remove all authentications
    pub fn ue_remove_all(&self) {
        if let Ok(mut table) = self.auths.write() {
            *table = AuthTable::default();
        }
    }

    /// Find an authentication by its authCtxId; one that has ended is not found
    pub fn ue_find_by_ctx_id(&self, ctx_id: &str) -> Option<AusfUe> {
        self.ue_find_by_ctx_id_at(ctx_id, Instant::now())
    }

    fn ue_find_by_ctx_id_at(&self, ctx_id: &str, now: Instant) -> Option<AusfUe> {
        let table = self.auths.read().ok()?;
        table
            .live(ctx_id, &self.limits, now)
            .map(|(_, auth)| auth.ue.clone())
    }

    // ========================================================================
    // SoR/UPU anchor store (TS 33.501 §6.14.1, §6.14.2.3, §6.15.2.2)
    //
    // `anchor_next_sor`/`anchor_next_upu` are the ONLY way to a KAUSF and a
    // counter for a MAC computation. The key and its counter are taken together,
    // in one lock step, so a pair is handed out once (#2642).
    // ========================================================================

    /// Store/refresh the SoR/UPU anchor for `supi` with the KAUSF from the
    /// latest completed primary authentication (TS 33.501 §6.14.1 "the AUSF
    /// shall store the latest K_AUSF after the completion of the latest
    /// primary authentication"). Counters reset to 0x0001 only when the KAUSF
    /// is genuinely new (see [`SorUpuAnchor::refresh`]). [`Self::ue_finish`]
    /// does this for an authentication; this seeds one without.
    pub fn anchor_refresh(&self, supi: &str, kausf: &[u8; 32]) {
        let Ok(mut store) = self.anchors.write() else {
            log::error!("anchor_refresh: anchor store lock poisoned");
            return;
        };
        store.store(supi, kausf, None, self.limits.max_kausf);
        log::debug!("[{supi}] SoR/UPU anchor stored/refreshed (latest KAUSF)");
    }

    /// Latest KAUSF for `supi`, if a primary authentication has completed.
    pub fn anchor_lookup_kausf(&self, supi: &str) -> Option<[u8; 32]> {
        let store = self.anchors.read().ok()?;
        store.anchors.get(supi).map(|anchor| *anchor.kausf())
    }

    /// The latest KAUSF of `supi` and the Counter_SoR value for ONE
    /// SoR-MAC-I_AUSF computation with it (the current value, which is then
    /// incremented — TS 33.501 §6.14.2.3).
    ///
    /// Errors: [`AnchorCounterError::NoAnchor`] when no primary authentication
    /// has completed for `supi`; [`AnchorCounterError::CounterWrap`] when the
    /// counter is about to wrap (service suspended, counter NOT consumed).
    pub fn anchor_next_sor(&self, supi: &str) -> Result<([u8; 32], u16), AnchorCounterError> {
        self.anchor_next(supi, SorUpuAnchor::next_sor_counter)
    }

    /// The latest KAUSF of `supi` and the Counter_UPU value for ONE
    /// UPU-MAC-I_AUSF computation (TS 33.501 §6.15.2.2); same rules as
    /// [`Self::anchor_next_sor`].
    pub fn anchor_next_upu(&self, supi: &str) -> Result<([u8; 32], u16), AnchorCounterError> {
        self.anchor_next(supi, SorUpuAnchor::next_upu_counter)
    }

    fn anchor_next(
        &self,
        supi: &str,
        next: fn(&mut SorUpuAnchor) -> Result<u16, AnchorCounterError>,
    ) -> Result<([u8; 32], u16), AnchorCounterError> {
        let mut store = self
            .anchors
            .write()
            .map_err(|_| AnchorCounterError::NoAnchor)?;
        let anchor = store
            .anchors
            .get_mut(supi)
            .ok_or(AnchorCounterError::NoAnchor)?;
        let counter = next(anchor)?;
        Ok((*anchor.kausf(), counter))
    }

    /// Remove the anchor for `supi`, its KAUSF wiped (NOT called on
    /// auth-context deletion). Returns whether an anchor existed.
    pub fn anchor_remove(&self, supi: &str) -> bool {
        match self.anchors.write() {
            Ok(mut store) => store.remove(supi).is_some(),
            Err(_) => false,
        }
    }

    /// Drop all anchors (process shutdown; KAUSFs zeroized on drop).
    pub fn anchor_remove_all(&self) {
        if let Ok(mut store) = self.anchors.write() {
            *store = AnchorStore::default();
        }
    }

    /// Number of stored anchors.
    pub fn anchor_count(&self) -> usize {
        self.anchors.read().map(|s| s.anchors.len()).unwrap_or(0)
    }

    /// Overwrite the stored counters for `supi` (returns false if no anchor).
    ///
    /// Validation/ops support ONLY — used by tests (and the F-07 strict-peer
    /// suite) to force the wrap-suspension state (e.g. counter = 0xFFFF). It
    /// writes counters; it can never be used to READ a counter for a MAC —
    /// [`Self::anchor_next_sor`]/[`Self::anchor_next_upu`] remain the only
    /// read path. 0x0000 is rejected (§6.14.2.3/§6.15.2.2).
    pub fn anchor_force_counters(&self, supi: &str, counter_sor: u16, counter_upu: u16) -> bool {
        if counter_sor == 0 || counter_upu == 0 {
            log::error!("anchor_force_counters: 0x0000 is forbidden");
            return false;
        }
        match self.anchors.write() {
            Ok(mut store) => match store.anchors.get_mut(supi) {
                Some(anchor) => {
                    anchor.counter_sor = counter_sor;
                    anchor.counter_upu = counter_upu;
                    true
                }
                None => false,
            },
            Err(_) => false,
        }
    }

    /// The load reported to the NRF: running authentications against the
    /// limit, in percent. Finished ones give way, so they are no load.
    pub fn get_ue_load(&self) -> i32 {
        let running = self.auths.read().map(|t| t.running.len()).unwrap_or(0);
        (running * 100).checked_div(self.limits.max_ue).unwrap_or(0) as i32
    }

    /// Number of authentications held, running and finished
    pub fn ue_count(&self) -> usize {
        self.auths.read().map(|t| t.auths.len()).unwrap_or(0)
    }
}

/// Shorthands of the tests.
#[cfg(test)]
impl AusfContext {
    /// The newest authentication of a SUPI that has not ended
    pub fn ue_find_by_supi(&self, supi: &str) -> Option<AusfUe> {
        let table = self.auths.read().ok()?;
        let now = Instant::now();
        let ids = table.by_supi.get(supi)?;
        ids.iter()
            .rev()
            .filter_map(|id| table.auths.get(id))
            .find(|auth| !AuthTable::has_ended(auth, &self.limits, now))
            .map(|auth| auth.ue.clone())
    }

    pub fn init(&mut self, max_ue: usize) {
        self.init_with(AusfLimits {
            max_ue,
            ..AusfLimits::default()
        });
    }

    pub fn set_retention(&mut self, auth_retention: Duration) {
        self.limits.auth_retention = auth_retention;
    }

    /// Start an authentication of `suci`, the UDM's answer left out.
    pub fn ue_add(&self, suci: &str) -> Option<AusfUe> {
        let ue = AusfUe::new(suci);
        self.auth_start(&ue).then_some(ue)
    }

    pub fn ue_find_by_suci(&self, suci: &str) -> Option<AusfUe> {
        let table = self.auths.read().ok()?;
        let auth = table.auths.values().find(|auth| auth.ue.suci == suci)?;
        Some(auth.ue.clone())
    }

    pub fn anchor_next_sor_counter(&self, supi: &str) -> Result<u16, AnchorCounterError> {
        self.anchor_next_sor(supi).map(|(_, counter)| counter)
    }

    pub fn anchor_next_upu_counter(&self, supi: &str) -> Result<u16, AnchorCounterError> {
        self.anchor_next_upu(supi).map(|(_, counter)| counter)
    }
}

impl Default for AusfContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global AUSF context (thread-safe singleton)
static GLOBAL_AUSF_CONTEXT: std::sync::OnceLock<Arc<RwLock<AusfContext>>> =
    std::sync::OnceLock::new();

/// Get the global AUSF context
pub fn ausf_self() -> Arc<RwLock<AusfContext>> {
    GLOBAL_AUSF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(AusfContext::new())))
        .clone()
}

/// Initialize the global AUSF context for `max_ue` authentications, the other
/// limits at their defaults
pub fn ausf_context_init(max_ue: usize) {
    ausf_context_init_with(AusfLimits {
        max_ue,
        ..AusfLimits::default()
    });
}

/// Initialize the global AUSF context
pub fn ausf_context_init_with(limits: AusfLimits) {
    let ctx = ausf_self();
    if let Ok(mut context) = ctx.write() {
        context.init_with(limits);
    };
}

/// Finalize the global AUSF context
pub fn ausf_context_final() {
    let ctx = ausf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ausf_context_new() {
        let ctx = AusfContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.ue_count(), 0);
    }

    #[test]
    fn test_ausf_get_ue_load_monotonic_and_capped() {
        let mut ctx = AusfContext::new();
        ctx.init(4); // capacity of 4 UEs
        assert_eq!(ctx.get_ue_load(), 0, "no UEs -> 0%");
        ctx.ue_add("suci-1");
        assert_eq!(ctx.get_ue_load(), 25, "1/4 -> 25%");
        ctx.ue_add("suci-2");
        assert_eq!(ctx.get_ue_load(), 50, "2/4 -> 50%");
        ctx.ue_add("suci-3");
        ctx.ue_add("suci-4");
        assert_eq!(ctx.get_ue_load(), 100, "4/4 -> 100%");
    }

    #[test]
    fn test_ausf_get_ue_load_zero_capacity() {
        let ctx = AusfContext::new();
        assert_eq!(ctx.get_ue_load(), 0, "uninitialized capacity -> 0");
    }

    #[test]
    fn test_ausf_context_init_fini() {
        let mut ctx = AusfContext::new();
        ctx.init(100);
        assert!(ctx.is_initialized());
        assert_eq!(ctx.limits.max_ue, 100);

        ctx.fini();
        assert!(!ctx.is_initialized());
    }

    #[test]
    fn test_ue_add_remove() {
        let mut ctx = AusfContext::new();
        ctx.init(100);

        let ue = ctx.ue_add("suci-0-001-01-0000-0-0-0000000001").unwrap();
        assert_eq!(ue.suci, "suci-0-001-01-0000-0-0-0000000001");
        assert_eq!(ctx.ue_count(), 1);

        let found = ctx.ue_find_by_suci("suci-0-001-01-0000-0-0-0000000001");
        assert!(found.is_some());

        assert!(ctx.auth_delete(&ue.ctx_id).is_some());
        assert_eq!(ctx.ue_count(), 0);
    }

    #[test]
    fn test_ue_find_by_ctx_id() {
        let mut ctx = AusfContext::new();
        ctx.init(100);

        let ue = ctx.ue_add("suci-0-001-01-0000-0-0-0000000001").unwrap();
        let found = ctx.ue_find_by_ctx_id(&ue.ctx_id);
        assert!(found.is_some());
        assert_eq!(found.unwrap().suci, ue.suci);
    }

    #[test]
    fn test_get_ue_load() {
        let mut ctx = AusfContext::new();
        ctx.init(100);

        assert_eq!(ctx.get_ue_load(), 0);

        ctx.ue_add("suci-0-001-01-0000-0-0-0000000001");
        assert_eq!(ctx.get_ue_load(), 1);

        for i in 2..=50 {
            ctx.ue_add(&format!("suci-0-001-01-0000-0-0-{i:010}"));
        }
        assert_eq!(ctx.get_ue_load(), 50);
    }

    #[test]
    fn test_ausf_ue_zeroize() {
        // ausfd-08: zeroize() must clear all sensitive key material.
        let mut ue = AusfUe::new("suci-test");
        ue.kausf = [0x11u8; 32];
        ue.kseaf = [0x22u8; 32];
        ue.xres_star = [0x33u8; 16];
        ue.hxres_star = [0x44u8; 16];
        ue.rand = [0x55u8; 16];
        ue.autn = [0x66u8; 16];
        ue.res_star_hex = Some("deadbeef".to_string());
        ue.eap_session = Some(crate::eap_aka_prime::EapAkaSession::new(
            "5G:mnc001.mcc001.3gppnetwork.org",
        ));

        ue.zeroize();

        assert_eq!(ue.kausf, [0u8; 32], "kausf must be zeroized");
        assert_eq!(ue.kseaf, [0u8; 32], "kseaf must be zeroized");
        assert_eq!(ue.xres_star, [0u8; 16], "xres_star must be zeroized");
        assert_eq!(ue.hxres_star, [0u8; 16], "hxres_star must be zeroized");
        assert_eq!(ue.rand, [0u8; 16], "rand must be zeroized");
        assert_eq!(ue.autn, [0u8; 16], "autn must be zeroized");
        assert!(ue.res_star_hex.is_none(), "res_star_hex must be cleared");
        assert!(ue.eap_session.is_none(), "eap_session must be cleared");
    }

    // ========================================================================
    // F-02: SoR/UPU anchor store (TS 33.501 §6.14.1, §6.14.2.3, §6.15.2.2)
    // ========================================================================

    /// §6.14.1: the anchor (latest KAUSF) survives removal of the
    /// authentication context — auth → remove UE ctx → anchor still there.
    #[test]
    fn test_anchor_survives_ue_removal() {
        let mut ctx = AusfContext::new();
        ctx.init(16);

        let supi = "imsi-001010000000042";
        let kausf = [0x5au8; 32];

        let ue = succeed(&ctx, supi, 0x5a, Instant::now());

        // Auth-context teardown (§6.1.4.1a) — the UE context goes away...
        assert!(ctx.auth_delete(&ue.ctx_id).is_some());
        assert!(ctx.ue_find_by_supi(supi).is_none(), "UE ctx must be gone");

        // ...but the SoR/UPU anchor is retained (§6.14.1).
        assert_eq!(
            ctx.anchor_lookup_kausf(supi),
            Some(kausf),
            "anchor must survive auth-context removal"
        );
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0001));
    }

    /// §6.14.2.3/§6.15.2.2: counters start at 0x0001, hand out
    /// 0x0001, 0x0002, 0x0003…, refuse at 0xFFFF without consuming, and reset
    /// to 0x0001 on a fresh KAUSF (service resumes).
    #[test]
    fn test_anchor_counter_sequence_wrap_and_refresh() {
        let mut ctx = AusfContext::new();
        ctx.init(16);
        let supi = "imsi-001010000000043";

        // No anchor yet → NoAnchor (fail-closed).
        assert_eq!(
            ctx.anchor_next_sor_counter(supi),
            Err(AnchorCounterError::NoAnchor)
        );

        ctx.anchor_refresh(supi, &[0x01u8; 32]);

        // First MAC uses 0x0001, then 0x0002, 0x0003 (monotonic, never 0x0000).
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0001));
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0002));
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0003));

        // UPU counter is independent of the SoR counter.
        assert_eq!(ctx.anchor_next_upu_counter(supi), Ok(0x0001));
        assert_eq!(ctx.anchor_next_upu_counter(supi), Ok(0x0002));

        // Force the about-to-wrap state: 0xFFFE is still usable...
        assert!(ctx.anchor_force_counters(supi, 0xFFFE, 0xFFFE));
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0xFFFE));
        // ...0xFFFF refuses (suspension) and is NOT consumed: repeated calls
        // keep failing identically instead of wrapping through 0x0000.
        assert_eq!(
            ctx.anchor_next_sor_counter(supi),
            Err(AnchorCounterError::CounterWrap)
        );
        assert_eq!(
            ctx.anchor_next_sor_counter(supi),
            Err(AnchorCounterError::CounterWrap)
        );
        assert_eq!(ctx.anchor_next_upu_counter(supi), Ok(0xFFFE));
        assert_eq!(
            ctx.anchor_next_upu_counter(supi),
            Err(AnchorCounterError::CounterWrap)
        );

        // Fresh KAUSF → counters reset to 0x0001, service resumes.
        ctx.anchor_refresh(supi, &[0x02u8; 32]);
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0001));
        assert_eq!(ctx.anchor_next_upu_counter(supi), Ok(0x0001));

        // 0x0000 can never be forced in.
        assert!(!ctx.anchor_force_counters(supi, 0x0000, 0x0001));
    }

    /// Two successive successful primary authentications: the latest KAUSF
    /// wins and BOTH counters reset to 0x0001.
    #[test]
    fn test_anchor_latest_kausf_wins_and_resets_counters() {
        let mut ctx = AusfContext::new();
        ctx.init(16);
        let supi = "imsi-001010000000044";

        let kausf_a = [0xaau8; 32];
        let kausf_b = [0xbbu8; 32];

        ctx.anchor_refresh(supi, &kausf_a);
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0001));
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0002));
        assert_eq!(ctx.anchor_next_upu_counter(supi), Ok(0x0001));

        // Second successful primary auth with a NEW KAUSF.
        ctx.anchor_refresh(supi, &kausf_b);
        assert_eq!(ctx.anchor_lookup_kausf(supi), Some(kausf_b), "latest wins");
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0001));
        assert_eq!(ctx.anchor_next_upu_counter(supi), Ok(0x0001));
    }

    /// Retransmit guard (§6.14.2.3 risk note): re-storing the SAME KAUSF
    /// (e.g. a retransmitted confirmation) must NOT reset the counters —
    /// that would break UE-side monotonicity.
    #[test]
    fn test_anchor_same_kausf_retransmit_does_not_reset() {
        let mut ctx = AusfContext::new();
        ctx.init(16);
        let supi = "imsi-001010000000045";
        let kausf = [0xccu8; 32];

        ctx.anchor_refresh(supi, &kausf);
        assert_eq!(ctx.anchor_next_sor_counter(supi), Ok(0x0001));

        // Same KAUSF again (retransmitted confirm) — counters keep advancing.
        ctx.anchor_refresh(supi, &kausf);
        assert_eq!(
            ctx.anchor_next_sor_counter(supi),
            Ok(0x0002),
            "same-KAUSF refresh must not reset Counter_SoR"
        );
    }

    /// anchor_remove purges the anchor; lookups and counter allocation then
    /// fail closed.
    #[test]
    fn test_anchor_remove() {
        let mut ctx = AusfContext::new();
        ctx.init(16);
        let supi = "imsi-001010000000046";

        ctx.anchor_refresh(supi, &[0x77u8; 32]);
        assert_eq!(ctx.anchor_count(), 1);
        assert!(ctx.anchor_remove(supi));
        assert!(!ctx.anchor_remove(supi), "second remove finds nothing");
        assert_eq!(ctx.anchor_count(), 0);
        assert!(ctx.anchor_lookup_kausf(supi).is_none());
        assert_eq!(
            ctx.anchor_next_sor_counter(supi),
            Err(AnchorCounterError::NoAnchor)
        );
    }

    /// Concurrency smoke: parallel anchor_next_sor_counter calls hand out
    /// UNIQUE monotonic values — no two MACs can ever share a counter.
    #[test]
    fn test_anchor_counter_concurrency_unique_monotonic() {
        use std::collections::HashSet;

        let mut ctx = AusfContext::new();
        ctx.init(16);
        let ctx = Arc::new(ctx);
        let supi = "imsi-001010000000047";
        ctx.anchor_refresh(supi, &[0x11u8; 32]);

        const THREADS: usize = 8;
        const PER_THREAD: usize = 50;

        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let ctx = Arc::clone(&ctx);
                std::thread::spawn(move || {
                    (0..PER_THREAD)
                        .map(|_| ctx.anchor_next_sor_counter(supi).expect("counter"))
                        .collect::<Vec<u16>>()
                })
            })
            .collect();

        let mut all = Vec::new();
        for handle in handles {
            all.extend(handle.join().expect("thread"));
        }

        let unique: HashSet<u16> = all.iter().copied().collect();
        assert_eq!(
            unique.len(),
            THREADS * PER_THREAD,
            "no duplicate counter may ever be handed out"
        );
        let expected: HashSet<u16> = (1..=(THREADS * PER_THREAD) as u16).collect();
        assert_eq!(unique, expected, "counters must be gapless 0x0001..=N");
        assert!(!unique.contains(&0), "0x0000 must never be handed out");
    }

    // ========================================================================
    // #2642: limits and ends
    // ========================================================================

    fn limited(max_ue: usize, max_kausf: usize) -> AusfContext {
        let mut ctx = AusfContext::new();
        ctx.init_with(AusfLimits {
            max_ue,
            max_kausf,
            ..AusfLimits::default()
        });
        ctx
    }

    /// An authentication of `supi` with a vector made of `key`, not started.
    fn auth_of(supi: &str, key: u8) -> AusfUe {
        let mut ue = AusfUe::new(&format!("suci-{}", new_auth_ctx_id()));
        ue.supi = Some(supi.to_string());
        ue.owner = Some("amf-a".to_string());
        ue.rand = [key; 16];
        ue.kausf = [key; 32];
        ue
    }

    /// Run an authentication of `supi` to its success at `now`.
    fn succeed(ctx: &AusfContext, supi: &str, key: u8, now: Instant) -> AusfUe {
        let mut ue = auth_of(supi, key);
        assert!(ctx.auth_start_at(&ue, now), "started");
        ue.auth_result = AuthResult::AuthenticationSuccess;
        assert!(ctx.ue_finish_at(&ue, now).is_some(), "finished");
        ue
    }

    /// Every index names exactly the entries that exist.
    fn assert_consistent(ctx: &AusfContext) {
        let t = ctx.auths.read().unwrap();
        assert_eq!(t.by_ctx.len(), t.auths.len());
        assert_eq!(t.by_rand.len(), t.auths.len());
        assert_eq!(t.running.len() + t.finished.len(), t.auths.len());
        assert_eq!(
            t.running_of.values().map(BTreeSet::len).sum::<usize>(),
            t.running.len()
        );
        assert!(t
            .running
            .iter()
            .all(|(_, id)| { t.running_of[AuthTable::subscriber(&t.auths[id].ue)].contains(id) }));
        let counts: BTreeSet<(usize, Arc<str>)> = t
            .running_of
            .iter()
            .map(|(subscriber, ids)| (ids.len(), subscriber.clone()))
            .collect();
        assert_eq!(t.by_running, counts);
        let with_supi = t.auths.values().filter(|a| a.ue.supi.is_some()).count();
        assert_eq!(
            t.by_supi.values().map(BTreeSet::len).sum::<usize>(),
            with_supi
        );
        let k = ctx.anchors.read().unwrap();
        assert_eq!(k.by_age.len(), k.anchors.len());
        let with_auth = k.anchors.values().filter(|a| a.auth.is_some()).count();
        assert_eq!(k.by_ctx.len(), with_auth);
    }

    /// One subscriber registering again and again, a new SUCI each time, never
    /// fills the table.
    #[test]
    fn one_supi_does_not_fill_the_table_2642() {
        let ctx = limited(4, 8);
        let now = Instant::now();
        for i in 0..20 {
            succeed(&ctx, "imsi-1", i, now);
            assert_eq!(ctx.ue_count(), 1, "the finished one before it went");
        }
        assert_consistent(&ctx);
    }

    /// Replays of one subscriber's SUCI fill the table. Another subscriber
    /// still authenticates: the one with the most running gives up its oldest.
    #[test]
    fn replays_do_not_keep_other_subscribers_out_2642() {
        let ctx = limited(1024, 8);
        let now = Instant::now();
        let first = auth_of("imsi-1", 1);
        let single = auth_of("imsi-2", 2);
        assert!(ctx.auth_start_at(&single, now) && ctx.auth_start_at(&first, now));
        let mut newest = None;
        for _ in 0..1024 {
            let replay = auth_of("imsi-1", 1);
            assert!(ctx.auth_start_at(&replay, now));
            newest = Some(replay);
        }
        assert_eq!(ctx.ue_count(), 1024);
        assert_consistent(&ctx);

        let held = |ue: &AusfUe| ctx.ue_find_by_ctx_id_at(&ue.ctx_id, now).is_some();
        assert!(!held(&first), "the oldest of imsi-1 went");
        for i in 0..100 {
            succeed(&ctx, &format!("imsi-3{i:03}"), 3, now);
        }
        assert!(held(&single), "the only one of imsi-2 stays");
        assert!(held(&newest.expect("replays")), "and the newest of imsi-1");
        assert_consistent(&ctx);
    }

    /// Every subscriber in the table has one running. The next one still
    /// authenticates: the oldest makes room, and only that one.
    #[test]
    fn the_oldest_makes_room_among_single_authentications_2642() {
        let ctx = limited(1024, 8);
        let now = Instant::now();
        let all: Vec<AusfUe> = (0..1024)
            .map(|i| auth_of(&format!("imsi-{i:04}"), 1))
            .collect();
        for ue in &all {
            assert!(ctx.auth_start_at(ue, now));
        }
        succeed(&ctx, "imsi-9999", 2, now);
        let held = |ue: &AusfUe| ctx.ue_find_by_ctx_id_at(&ue.ctx_id, now).is_some();
        assert!(!held(&all[0]) && all[1..].iter().all(held));
        assert_eq!(ctx.ue_count(), 1024);
        assert_consistent(&ctx);
    }

    /// The memory of one entry that the documentation of `--max-ue` gives: an
    /// EAP-AKA' authentication with a long SUCI, and twice the size of every
    /// index entry for the room maps keep free.
    #[test]
    fn an_authentication_takes_at_most_three_kilobytes_2642() {
        use std::mem::size_of;
        let (suci, supi, snn, uuid, xres) = (160, 20, 40, 36, 16);
        let strings = suci + 2 * supi + 2 * snn + 2 * uuid + xres;
        let indexes = size_of::<(String, u64)>()
            + uuid
            + size_of::<(String, BTreeSet<u64>)>()
            + supi
            + size_of::<([u8; 16], u64)>()
            + size_of::<(Instant, u64)>()
            + size_of::<(Arc<str>, BTreeSet<u64>)>()
            + size_of::<(usize, Arc<str>)>()
            + supi
            + 2 * 12 * size_of::<u64>();
        let entry = 2 * size_of::<(u64, StoredAuth)>() + strings + 2 * indexes;
        assert!((1024..=3072).contains(&entry), "{entry} bytes");
    }

    /// No limit keeps a subscriber from authenticating, a limit of 0 neither.
    #[test]
    fn a_limit_of_zero_still_holds_one_2642() {
        let ctx = limited(0, 8);
        let now = Instant::now();
        succeed(&ctx, "imsi-1", 1, now);
        succeed(&ctx, "imsi-2", 2, now);
        assert_eq!(ctx.ue_count(), 1);
    }

    /// The first result stands. After a success a wrong confirmation is
    /// answered as a failure, and a right one still gets the success. After a
    /// failure a right one gets the failure.
    #[test]
    fn the_first_result_is_final_2642() {
        use AuthResult::{AuthenticationFailure as Failure, AuthenticationSuccess as Success};
        for stored in [Success, Failure] {
            let ctx = limited(8, 8);
            let now = Instant::now();
            let mut ue = auth_of("imsi-1", 1);
            assert!(ctx.auth_start_at(&ue, now));
            ue.auth_result = stored;
            assert!(ctx.ue_finish_at(&ue, now).expect("stored").first);
            for (repeated, answer) in [(Failure, Failure), (Success, stored)] {
                ue.auth_result = repeated;
                let again = ctx.ue_finish_at(&ue, now).expect("answered");
                assert!(!again.first);
                assert_eq!(again.ue.auth_result, answer);
                let held = ctx.ue_find_by_ctx_id_at(&ue.ctx_id, now).expect("held");
                assert_eq!(held.auth_result, stored);
            }
            assert_eq!(ctx.anchor_count(), usize::from(stored == Success));
        }
    }

    /// In a full table finished authentications make room first, then the
    /// oldest running one.
    #[test]
    fn a_full_table_gives_up_finished_authentications_first_2642() {
        let ctx = limited(3, 8);
        let t0 = Instant::now();
        let running = auth_of("imsi-1", 1);
        assert!(ctx.auth_start_at(&running, t0));
        let older = succeed(&ctx, "imsi-2", 2, t0);
        let newer = succeed(&ctx, "imsi-3", 3, t0 + Duration::from_secs(1));

        let t = t0 + Duration::from_secs(2);
        let fourth = auth_of("imsi-4", 4);
        assert!(ctx.auth_start_at(&fourth, t));
        assert!(ctx.ue_find_by_ctx_id_at(&older.ctx_id, t).is_none());
        assert!(ctx.ue_find_by_ctx_id_at(&newer.ctx_id, t).is_some());
        let fifth = auth_of("imsi-5", 5);
        assert!(ctx.auth_start_at(&fifth, t));

        // Three running, each of another subscriber: the oldest makes room.
        let sixth = auth_of("imsi-6", 6);
        assert!(ctx.auth_start_at(&sixth, t));
        assert!(ctx.ue_find_by_ctx_id_at(&running.ctx_id, t).is_none());
        for ue in [&fourth, &fifth, &sixth] {
            assert!(ctx.ue_find_by_ctx_id_at(&ue.ctx_id, t).is_some());
        }
        assert_eq!(ctx.get_ue_load(), 100);
        assert_consistent(&ctx);
    }

    /// A second authentication of a SUPI (a replayed SUCI, say) does not cancel
    /// the one that is running.
    #[test]
    fn a_running_authentication_survives_a_second_one_2642() {
        let ctx = limited(4, 8);
        let now = Instant::now();
        let mut first = auth_of("imsi-1", 1);
        assert!(ctx.auth_start_at(&first, now));
        assert!(ctx.auth_start_at(&auth_of("imsi-1", 2), now));
        first.auth_result = AuthResult::AuthenticationSuccess;
        assert!(
            ctx.ue_finish_at(&first, now).is_some(),
            "the first still completes"
        );
        assert_eq!(ctx.anchor_lookup_kausf("imsi-1"), Some([1; 32]));
        assert_consistent(&ctx);
    }

    /// Unconfirmed: gone 60 s after the last step. Finished: 30 s after the
    /// result. Each is refused from that moment, swept or not.
    #[test]
    fn authentications_end_2642() {
        let ctx = limited(4, 8);
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let mut ue = auth_of("imsi-1", 1);
        assert!(ctx.auth_start_at(&ue, t0));
        assert!(ctx.ue_find_by_ctx_id_at(&ue.ctx_id, at(59)).is_some());
        assert!(ctx.ue_update_at(&ue, at(59)), "a step");
        assert!(ctx.ue_find_by_ctx_id_at(&ue.ctx_id, at(118)).is_some());
        assert!(ctx.ue_find_by_ctx_id_at(&ue.ctx_id, at(119)).is_none());
        ue.auth_result = AuthResult::AuthenticationSuccess;
        assert!(ctx.ue_finish_at(&ue, at(119)).is_none(), "too late");
        assert!(!ctx.ue_update_at(&ue, at(119)), "too late");
        assert_eq!(ctx.anchor_count(), 0, "no KAUSF from a late confirmation");

        let done = succeed(&ctx, "imsi-2", 2, at(119));
        assert_eq!(ctx.ue_count(), 1, "the ended one was removed");
        let repeat = ctx.ue_finish_at(&done, at(140)).expect("answered");
        assert!(!repeat.first);
        assert!(ctx.ue_find_by_ctx_id_at(&done.ctx_id, at(148)).is_some());
        assert!(
            ctx.ue_find_by_ctx_id_at(&done.ctx_id, at(149)).is_none(),
            "a repeat does not prolong it"
        );
        let mut table = ctx.auths.write().unwrap();
        assert_eq!(table.remove_ended(&ctx.limits, at(148)), 0);
        assert_eq!(table.remove_ended(&ctx.limits, at(149)), 1);
        drop(table);
        assert_consistent(&ctx);
    }

    /// The store keeps the KAUSF of the latest authentications. A new one of a
    /// SUPI makes it the newest again.
    #[test]
    fn a_full_kausf_store_evicts_the_oldest_authentication_2642() {
        let ctx = limited(16, 3);
        let now = Instant::now();
        for (supi, key) in [("imsi-1", 1), ("imsi-2", 2), ("imsi-3", 3), ("imsi-1", 4)] {
            succeed(&ctx, supi, key, now);
        }
        assert_eq!(ctx.anchor_count(), 3, "nothing evicted yet");
        succeed(&ctx, "imsi-4", 5, now);
        assert_eq!(ctx.anchor_count(), 3);
        assert_eq!(ctx.anchor_lookup_kausf("imsi-2"), None, "the oldest");
        assert_eq!(ctx.anchor_lookup_kausf("imsi-1"), Some([4; 32]));
        for i in 0..50 {
            succeed(&ctx, &format!("imsi-1{i:02}"), i, now);
            assert_eq!(ctx.anchor_count(), 3);
        }
        assert_consistent(&ctx);
        let evicted = ctx.anchors.write().unwrap().evict_oldest().expect("one");
        assert_eq!(evicted.kausf(), &[0; 32], "wiped");
        assert_consistent(&ctx);
    }

    /// TS 33.501 §6.14.2.3, §6.15.2.2: a counter value is used once with a
    /// KAUSF. A repeated confirmation of the evicted authentication does not
    /// bring its KAUSF back with counters at 0x0001; the next authentication
    /// starts both counters with its new KAUSF.
    #[test]
    fn an_evicted_kausf_never_comes_back_2642() {
        let ctx = limited(8, 1);
        let now = Instant::now();
        let old = succeed(&ctx, "imsi-1", 1, now);
        assert_eq!(ctx.anchor_next_sor("imsi-1"), Ok(([1; 32], 1)));
        assert_eq!(ctx.anchor_next_sor("imsi-1"), Ok(([1; 32], 2)));
        assert_eq!(ctx.anchor_next_upu("imsi-1"), Ok(([1; 32], 1)));
        succeed(&ctx, "imsi-2", 2, now);

        assert!(ctx.ue_finish_at(&old, now).is_some(), "still answered");
        let gone = Err(AnchorCounterError::NoAnchor);
        assert_eq!(ctx.anchor_next_sor("imsi-1"), gone);
        assert_eq!(ctx.anchor_next_upu("imsi-1"), gone);

        succeed(&ctx, "imsi-1", 3, now);
        assert_eq!(ctx.anchor_next_sor("imsi-1"), Ok(([3; 32], 1)));
        assert_eq!(ctx.anchor_next_upu("imsi-1"), Ok(([3; 32], 1)));
    }

    /// The same for a KAUSF that a newer authentication replaced: two of one
    /// SUPI ran side by side, and the first one's confirmation is repeated.
    #[test]
    fn a_repeated_confirmation_does_not_replace_a_newer_kausf_2642() {
        let ctx = limited(8, 8);
        let now = Instant::now();
        let mut second = auth_of("imsi-1", 2);
        let mut first = auth_of("imsi-1", 1);
        assert!(ctx.auth_start_at(&first, now) && ctx.auth_start_at(&second, now));
        first.auth_result = AuthResult::AuthenticationSuccess;
        assert!(ctx.ue_finish_at(&first, now).is_some());
        assert_eq!(ctx.anchor_next_sor("imsi-1"), Ok(([1; 32], 1)));
        second.auth_result = AuthResult::AuthenticationSuccess;
        assert!(ctx.ue_finish_at(&second, now).is_some());

        assert!(ctx.ue_finish_at(&first, now).is_some(), "answered");
        assert_eq!(ctx.anchor_next_sor("imsi-1"), Ok(([2; 32], 1)));
        // Nor does a success turn into a running authentication again.
        assert!(!ctx.ue_update_at(&second, now));
    }

    /// Two authentications of a SUPI run side by side and both succeed: the
    /// KAUSF of the one confirmed last is kept, whichever started first, and
    /// both counters start with it.
    #[test]
    fn the_kausf_confirmed_last_is_kept_2642() {
        for started_first_is_last in [false, true] {
            let ctx = limited(8, 8);
            let now = Instant::now();
            let mut order = [auth_of("imsi-1", 1), auth_of("imsi-1", 2)];
            for ue in &order {
                assert!(ctx.auth_start_at(ue, now));
            }
            if started_first_is_last {
                order.reverse();
            }
            for ue in &mut order {
                ue.auth_result = AuthResult::AuthenticationSuccess;
                assert!(ctx.ue_finish_at(ue, now).is_some());
                assert_eq!(ctx.anchor_next_sor("imsi-1"), Ok((ue.kausf, 1)));
                assert_eq!(ctx.anchor_next_sor("imsi-1"), Ok((ue.kausf, 2)));
                assert_eq!(ctx.anchor_next_upu("imsi-1"), Ok((ue.kausf, 1)));
            }
            assert_consistent(&ctx);
        }
    }

    /// While authentications of the SUPI complete one after the other, no
    /// KAUSF is handed out twice with the same counter value.
    #[test]
    fn a_kausf_and_its_counter_are_taken_together_2642() {
        const ROUNDS: u32 = 3000;
        let ctx = limited(8, 8);
        let done = AtomicBool::new(false);
        let taken: Vec<([u8; 32], u16)> = std::thread::scope(|scope| {
            let takers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let mut taken = Vec::new();
                        while !done.load(Ordering::SeqCst) {
                            taken.extend(ctx.anchor_next_sor("imsi-1"));
                        }
                        taken
                    })
                })
                .collect();
            for i in 0..ROUNDS {
                let mut ue = auth_of("imsi-1", 1);
                ue.kausf[..4].copy_from_slice(&i.to_be_bytes());
                assert!(ctx.auth_start(&ue));
                ue.auth_result = AuthResult::AuthenticationSuccess;
                assert!(ctx.ue_finish(&ue).is_some());
            }
            done.store(true, Ordering::SeqCst);
            takers
                .into_iter()
                .flat_map(|t| t.join().expect("taker"))
                .collect()
        });
        let unique: std::collections::HashSet<_> = taken.iter().collect();
        assert_eq!(unique.len(), taken.len());
    }

    /// A resynchronisation ends the authentication whose RAND it names, if the
    /// same NF started it, and no other: not the SUPI's others, not another
    /// NF's with that RAND, not a finished one.
    #[test]
    fn a_resynchronisation_ends_only_its_own_authentication_2642() {
        let ctx = limited(8, 8);
        let now = Instant::now();
        let named = auth_of("imsi-1", 1);
        let sibling = auth_of("imsi-1", 2);
        let mut foreign = auth_of("imsi-1", 1);
        foreign.owner = Some("amf-b".to_string());
        for ue in [&named, &sibling, &foreign] {
            assert!(ctx.auth_start_at(ue, now));
        }
        let held = |ue: &AusfUe| ctx.ue_find_by_ctx_id_at(&ue.ctx_id, now).is_some();
        assert!(!ctx.auth_end_for_resync(&[1; 16], Some("amf-c")));
        assert!(!ctx.auth_end_for_resync(&[1; 16], None));
        assert!(!ctx.auth_end_for_resync(&[9; 16], Some("amf-a")));
        assert!(held(&named));
        assert!(ctx.auth_end_for_resync(&[1; 16], Some("AMF-A")));
        assert!(!held(&named) && held(&sibling) && held(&foreign));
        assert!(ctx.ue_finish_at(&named, now).is_none(), "and it stays gone");

        let finished = succeed(&ctx, "imsi-2", 3, now);
        assert!(!ctx.auth_end_for_resync(&[3; 16], Some("amf-a")));
        assert!(held(&finished));
        assert_consistent(&ctx);
    }

    /// A result for a challenge that a resynchronisation replaced meanwhile is
    /// not stored.
    #[test]
    fn a_result_for_a_replaced_challenge_is_dropped_2642() {
        let ctx = limited(8, 8);
        let now = Instant::now();
        let mut ue = auth_of("imsi-1", 1);
        assert!(ctx.auth_start_at(&ue, now));
        let mut resynced = ue.clone();
        resynced.rand = [2; 16];
        resynced.kausf = [2; 32];
        assert!(ctx.ue_update_at(&resynced, now));
        ue.auth_result = AuthResult::AuthenticationSuccess;
        assert!(ctx.ue_finish_at(&ue, now).is_none());
        assert_eq!(ctx.anchor_count(), 0);
    }

    /// A DELETE long after the context ended finds the owner in the KAUSF
    /// store, once; the KAUSF stays (§6.14.1). After an eviction, or once a
    /// newer authentication replaced it, the authCtxId is unknown.
    #[test]
    fn a_late_delete_still_finds_the_owner_2642() {
        let ctx = limited(8, 1);
        let now = Instant::now();
        let ended = now
            .checked_sub(Duration::from_secs(31))
            .expect("the host is up for 31 s");
        let ue = succeed(&ctx, "imsi-1", 1, ended);
        assert!(ctx.ue_find_by_ctx_id(&ue.ctx_id).is_none(), "ended");
        assert_eq!(ctx.auth_owner(&ue.ctx_id), Some(Some("amf-a".to_string())));
        assert!(ctx.auth_delete(&ue.ctx_id).is_some());
        assert_eq!(ctx.auth_owner(&ue.ctx_id), None);
        assert!(ctx.auth_delete(&ue.ctx_id).is_none());
        assert_eq!(ctx.anchor_lookup_kausf("imsi-1"), Some([1; 32]));

        let replaced = succeed(&ctx, "imsi-1", 2, ended);
        let evicted = succeed(&ctx, "imsi-1", 3, ended);
        assert_eq!(ctx.auth_owner(&replaced.ctx_id), None);
        succeed(&ctx, "imsi-2", 4, ended);
        assert_eq!(ctx.auth_owner(&evicted.ctx_id), None);
        assert_consistent(&ctx);
    }

    /// Deregister removes every authentication of the SUPI and its KAUSF, or
    /// for an AMF what that AMF started. #1928: one started after the check
    /// stays, and stays findable.
    #[test]
    fn a_deregister_removes_all_it_was_checked_for_2642() {
        let ctx = limited(8, 8);
        let now = Instant::now();
        succeed(&ctx, "imsi-1", 1, now);
        let mut completes = auth_of("imsi-1", 2);
        let mut foreign = auth_of("imsi-1", 3);
        foreign.owner = Some("amf-b".to_string());
        assert!(ctx.auth_start_at(&completes, now) && ctx.auth_start_at(&foreign, now));
        let checked = ctx.supi_auths("imsi-1");
        assert!(checked.any_started_by("AMF-A") && checked.any_started_by("amf-b"));
        assert!(!checked.any_started_by("amf-c"));

        // AMF B removes its own; the KAUSF is of A's.
        assert_eq!(
            ctx.supi_remove("imsi-1", &checked, Some("amf-b")),
            (1, false)
        );
        // Between the check and the removal one completes, and another starts,
        // which removes the finished context but not its KAUSF.
        completes.auth_result = AuthResult::AuthenticationSuccess;
        assert!(ctx.ue_finish_at(&completes, now).is_some());
        let later = auth_of("imsi-1", 4);
        assert!(ctx.auth_start_at(&later, now));
        assert_eq!(ctx.supi_remove("imsi-1", &checked, None), (0, true));
        assert_eq!(ctx.anchor_lookup_kausf("imsi-1"), None);
        assert_eq!(
            ctx.ue_find_by_supi("imsi-1").map(|ue| ue.ctx_id.clone()),
            Some(later.ctx_id.clone())
        );
        assert!(
            ctx.ue_finish_at(&completes, now).is_none(),
            "nor does it come back"
        );
        assert_eq!(ctx.anchor_count(), 0);
        assert_consistent(&ctx);
    }

    /// One warning a minute, carrying the number since the last one.
    #[test]
    fn the_full_warning_is_rate_limited_2642() {
        let mut w = FullWarning::default();
        let t0 = Instant::now();
        assert_eq!(w.note(t0), Some(1));
        assert_eq!(w.note(t0 + Duration::from_secs(1)), None);
        assert_eq!(w.note(t0 + Duration::from_secs(59)), None);
        assert_eq!(w.note(t0 + Duration::from_secs(60)), Some(3));
    }
}
