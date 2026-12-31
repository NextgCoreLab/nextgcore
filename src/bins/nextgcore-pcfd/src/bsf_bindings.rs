//! #2870, #3158, #2869: the PCF binding of each PDU session, kept at the BSF.
//!
//! "The NF service consumer shall invoke the Nbsf_Management_Register service
//! operation to register the PDU session binding information for a UE in the BSF"
//! (TS 29.521 §4.2.2.2). It was tried once, at the create of the SM policy, with the
//! IPv4 address only. Now [`request`] asks for the BSF to hold what the session is,
//! and one task at a time per session does what is missing:
//!
//! - without a binding, it registers one, as soon as the session has an address;
//! - with one, it sends the addresses and where this PCF is (`PATCH`, §4.2.3.2);
//! - a BSF that answers that with 404 has lost the binding, so a new one is made,
//!   and every other session is looked at too;
//! - with no BSF, no answer, a 5xx or a refused token the session waits, and
//!   [`pass`] tries again while the session lives.
//!
//! [`pass`] also looks at two bound sessions each time, so that a BSF that lost its
//! bindings is noticed while no session changes. A binding that is ended is the work
//! of [`crate::bsf_reconcile`].

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use crate::context::{pcf_self, PcfSess};
use crate::sbi_path::{
    client_for, pcf_discover_endpoint, pcf_self_info, pcf_sess_deregister_bsf_binding, PcfSelfInfo,
};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::log_redact::SendFailure;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::NfType;

const PCF_BINDINGS: &str = "/nbsf-management/v1/pcfBindings";

/// Sessions a pass goes on with after an answer that is an error: one session the BSF
/// always fails must not keep the others from their turn.
const MAX_FAILURES_IN_A_PASS: usize = 3;

/// The address information of the served UE in a PcfBinding (TS 29.521 §4.2.2.2):
/// `ipv4Addr` and/or `ipv6Prefix`, or `macAddr48`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UeAddresses {
    pub ipv4: Option<String>,
    /// Of `ipv4` only: "the consumer shall also request to remove the ipDomain
    /// attribute if the ipv4Addr attribute is requested to be removed".
    pub ip_domain: Option<String>,
    pub ipv6_prefix: Option<String>,
    pub mac: Option<String>,
    /// #3563: the networks behind the UE. In the registration alone: a PcfBindingPatch has no
    /// such attribute, and they do not change while the session lives.
    pub framed_routes: crate::framed_routes::FramedRoutes,
}

impl UeAddresses {
    pub fn of(sess: &PcfSess) -> Self {
        let ipv4 = sess.ipv4addr_string.clone();
        let ipv6_prefix = sess.ipv6prefix_string.clone();
        let ip = ipv4.is_some() || ipv6_prefix.is_some();
        Self {
            ip_domain: sess.ip_domain.clone().filter(|_| ipv4.is_some()),
            mac: sess.ue_macs.first().cloned().filter(|_| !ip),
            ipv4,
            ipv6_prefix,
            framed_routes: match ip {
                true => sess.framed_routes.clone(),
                false => Default::default(),
            },
        }
    }

    pub fn from_ipv4(ipv4: &str) -> Self {
        Self {
            ipv4: Some(ipv4.to_string()),
            ..Self::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ipv4.is_none() && self.ipv6_prefix.is_none() && self.mac.is_none()
    }

    fn members(&self) -> [(&'static str, &Option<String>); 4] {
        [
            ("ipv4Addr", &self.ipv4),
            ("ipDomain", &self.ip_domain),
            ("ipv6Prefix", &self.ipv6_prefix),
            ("macAddr48", &self.mac),
        ]
    }
}

/// The PcfBinding of a PDU session (TS 29.521 §5.6.2.2). Without `self_info` it lacks
/// the PCF's address and a conformant BSF refuses it.
pub fn build_pcf_binding_body(
    self_info: Option<&PcfSelfInfo>,
    supi: &str,
    dnn: &str,
    sst: u8,
    sd: Option<u32>,
    ue: &UeAddresses,
) -> serde_json::Value {
    let mut b = serde_json::json!({
        "supi": supi,
        "dnn": dnn,
        "snssai": match sd {
            Some(sd) => serde_json::json!({"sst": sst, "sd": format!("{sd:06x}")}),
            None => serde_json::json!({"sst": sst}),
        },
    });
    for (name, value) in ue.members() {
        if let Some(value) = value {
            b[name] = serde_json::json!(value);
        }
    }
    for (name, routes) in ue.framed_routes.members() {
        b[name] = serde_json::json!(routes);
    }
    if let Some(info) = self_info {
        put_pcf(&mut b, info);
        // #3009: the BSF asks at cleanUpCallbackUri whether the binding is still valid.
        b["suppFeat"] = serde_json::json!(crate::bsf_cleanup::BINDING_SUPP_FEAT);
    }
    b
}

/// The PcfBindingPatch (§5.6.2.3) that makes a binding say what the session has now: an
/// address it no longer has is removed with a null. The PCF's own address is in it, for
/// a PCF that kept its sessions over a restart and is somewhere else since.
fn build_pcf_binding_patch(info: &PcfSelfInfo, ue: &UeAddresses) -> serde_json::Value {
    let mut b = serde_json::json!({});
    for (name, value) in ue.members() {
        b[name] = serde_json::json!(value);
    }
    put_pcf(&mut b, info);
    b
}

/// Where this PCF is. TS 29.510 IpEndPoint takes an address only (#1324); an FQDN
/// advertised as the host goes in `pcfFqdn`, which the BSF takes in its place.
fn put_pcf(b: &mut serde_json::Value, info: &PcfSelfInfo) {
    use nextgcore_sbi::nf_addressing::{dialled_host, tcp_ip_end_point};
    let end_point = tcp_ip_end_point(&info.sbi_addr, info.sbi_port);
    let fqdn = match (&info.fqdn, &end_point) {
        (Some(fqdn), _) => Some(serde_json::json!(fqdn)),
        (None, None) => Some(serde_json::json!(dialled_host(&info.sbi_addr))),
        (None, Some(_)) => None,
    };
    if let Some(ep) = end_point {
        b["pcfIpEndPoints"] = serde_json::json!([ep]);
    }
    if let Some(fqdn) = fqdn {
        b["pcfFqdn"] = fqdn;
    }
    b["pcfId"] = serde_json::json!(info.nf_instance_id);
    b["cleanUpCallbackUri"] = serde_json::json!(crate::bsf_cleanup::callback_uri(info));
}

/// Why the BSF does not hold what it was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BsfError {
    /// 404: it does not know the binding.
    Gone,
    /// Another 4xx: the same request is refused again.
    Refused(u16),
    /// A 5xx, or a refused token.
    Failed(String),
    /// No BSF found, or no answer from it.
    Unreachable(String),
}

/// The kind of the error only: its text can have the URI, and that of a query for a
/// binding has the SUPI.
fn no_answer(error: &SbiError) -> BsfError {
    BsfError::Unreachable(SendFailure::of(error).to_string())
}

async fn send(request: SbiRequest) -> Result<SbiResponse, BsfError> {
    let ep = match pcf_discover_endpoint("BSF", "nbsf-management").await {
        Ok(Some(ep)) => ep,
        Ok(None) => return Err(BsfError::Unreachable("no BSF found".to_string())),
        Err(e) => return Err(BsfError::Unreachable(e)),
    };
    let resp = client_for(&ep, NfType::Bsf)
        .send_request(request)
        .await
        .map_err(|e| no_answer(&e))?;
    match resp.status {
        200..=299 => Ok(resp),
        401 | 403 if resp.is_bearer_refusal() => {
            Err(BsfError::Failed(format!("token refused ({})", resp.status)))
        }
        404 if !names_another_uri(&resp) => Err(BsfError::Gone),
        408 | 429 => Err(BsfError::Failed(format!("status {}", resp.status))),
        400..=499 => Err(BsfError::Refused(resp.status)),
        other => Err(BsfError::Failed(format!("status {other}"))),
    }
}

/// A 404 that says the BSF has no such resource at all (TS 29.500 Table 5.2.7.2-1),
/// which a new registration does not change.
fn names_another_uri(resp: &SbiResponse) -> bool {
    json(resp)["cause"] == "RESOURCE_URI_STRUCTURE_NOT_FOUND"
}

fn json(resp: &SbiResponse) -> serde_json::Value {
    let body = resp.http.content.as_deref().unwrap_or_default();
    serde_json::from_str(body).unwrap_or_default()
}

/// Nbsf_Management_Register (TS 29.521 §4.2.2.2): the id of the new binding.
pub async fn pcf_register_bsf_binding(binding: &serde_json::Value) -> Result<String, BsfError> {
    let request = SbiRequest::post(PCF_BINDINGS)
        .with_json_body(binding)
        .map_err(|e| BsfError::Failed(e.to_string()))?;
    let resp = send(request).await?;
    resp.http
        .get_header("location")
        .and_then(|uri| uri.rsplit('/').next())
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .ok_or(BsfError::Refused(resp.status))
}

/// Nbsf_Management_Update (TS 29.521 §4.2.3.2, #89). A merge patch (§5.2).
pub async fn pcf_update_bsf_binding(
    binding_id: &str,
    patch: &serde_json::Value,
) -> Result<(), BsfError> {
    let request = SbiRequest::patch(format!("{PCF_BINDINGS}/{binding_id}"))
        .with_body(patch.to_string(), "application/merge-patch+json");
    send(request).await.map(drop)
}

/// The binding that an unanswered registration of `binding` left at the BSF, if one did.
/// A second one beside it would make a query for the UE's address ambiguous (400
/// MULTIPLE_BINDING_INFO_FOUND). Only a BSF that puts `pcfBindingId` in its answer, as
/// ours does, can be asked; TS 29.521 has no such attribute.
async fn find_own_binding(binding: &serde_json::Value) -> Result<Option<String>, BsfError> {
    let mut query = SbiRequest::get(PCF_BINDINGS);
    for name in [
        "ipv4Addr",
        "ipDomain",
        "ipv6Prefix",
        "macAddr48",
        "supi",
        "dnn",
    ] {
        if let Some(value) = binding[name].as_str() {
            query = query.with_param(name, value);
        }
    }
    let found = match send(query).await {
        Ok(resp) => json(&resp),
        Err(BsfError::Gone | BsfError::Refused(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let ours = ["pcfId", "supi", "dnn"]
        .iter()
        .all(|name| found[*name] == binding[*name]);
    let id = found["pcfBindingId"].as_str().filter(|_| ours);
    let free = id.filter(|id| {
        let ctx = pcf_self();
        ctx.read()
            .is_ok_and(|ctx| !ctx.bsf_bindings_not_held(&[id.to_string()]).is_empty())
    });
    Ok(free.map(str::to_string))
}

/// What is being done about a session, by its smPolicyId.
#[derive(Debug, Clone, Copy)]
struct Work {
    /// Its place in the order of [`pass`].
    turn: u64,
    /// A registration may have reached the BSF without an answer.
    look_first: bool,
    state: State,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// [`pass`] takes it.
    Waiting,
    /// A task is at it.
    Running,
    /// And the session changed since that task read it.
    RunningAgain,
}

/// Bounded by the sessions of the PCF: [`forget_ended`] takes out those that ended. No
/// lock of the context is taken while this one is held, nor the other way round.
static WORK: Mutex<Option<HashMap<String, Work>>> = Mutex::new(None);
static TURN: AtomicU64 = AtomicU64::new(1);
/// Every session was put in the queue up to this turn, because the BSF lost a binding.
static ALL_QUEUED_AT: AtomicU64 = AtomicU64::new(0);
/// Held while every session is put in the queue, so that one task does it at a time.
static QUEUEING: Mutex<()> = Mutex::new(());
static LAST_LOOKED_AT: AtomicU64 = AtomicU64::new(0);
static LOST: AtomicU64 = AtomicU64::new(0);

fn work<T>(f: impl FnOnce(&mut HashMap<String, Work>) -> T) -> T {
    let mut work = WORK.lock().unwrap_or_else(|e| e.into_inner());
    f(work.get_or_insert_with(HashMap::new))
}

fn waiting(look_first: bool) -> Work {
    Work {
        turn: TURN.fetch_add(1, Ordering::Relaxed),
        look_first,
        state: State::Waiting,
    }
}

/// Take the sessions that ended out of the queue. A session that is `Running` is left to
/// its task. A smPolicyId is put in the queue only after its session was seen, and is
/// never used again, so one that is not found has ended.
fn forget_ended() {
    let queued: Vec<String> = work(|work| {
        let waiting = work.iter().filter(|(_, w)| w.state == State::Waiting);
        waiting.map(|(policy, _)| policy.clone()).collect()
    });
    if queued.is_empty() {
        return;
    }
    let ended = pcf_self()
        .read()
        .map(|ctx| ctx.sm_policies_ended(queued))
        .unwrap_or_default();
    work(|work| {
        for policy in ended {
            if work.get(&policy).is_some_and(|w| w.state == State::Waiting) {
                work.remove(&policy);
            }
        }
    });
}

/// Have the BSF hold what session `sess_id` is now. Returns at once.
pub fn request(sess_id: u64) {
    if !has_self_info(pcf_self_info(), &SKIP_LOGGED) {
        return;
    }
    let found = pcf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.sess_find_by_id(sess_id));
    let Some(sess) = found else { return };
    let policy = sess.sm_policy_id;
    let runtime = tokio::runtime::Handle::try_current();
    let start = work(|work| {
        let held = work.entry(policy.clone()).or_insert_with(|| waiting(false));
        if held.state != State::Waiting {
            held.state = State::RunningAgain;
            return false;
        }
        if runtime.is_ok() {
            held.state = State::Running;
        }
        true
    });
    if let (true, Ok(runtime)) = (start, runtime) {
        runtime.spawn(async move { run(&policy).await });
    }
}

/// An address of `sess` is with another session now (#4054). The binding says so when this
/// returns, or else [`request`] goes on with it.
pub(crate) async fn address_left(sess: PcfSess) {
    if let (Some(info), Some(id)) = (pcf_self_info(), &sess.binding.id) {
        let patch = build_pcf_binding_patch(info, &UeAddresses::of(&sess));
        if pcf_update_bsf_binding(id, &patch).await.is_ok() {
            return;
        }
    }
    request(sess.id);
}

/// Bring one session's binding up to date, again for as long as the session changes
/// meanwhile. The session is `Running` when this is called.
async fn run(policy: &str) -> Result<(), BsfError> {
    loop {
        let look_first = work(|work| {
            work.get_mut(policy).is_some_and(|held| {
                held.state = State::Running;
                held.look_first
            })
        });
        let done = bring_up_to_date(policy, look_first).await;
        let again = work(|work| {
            if let Err(BsfError::Failed(_) | BsfError::Unreachable(_)) = &done {
                work.insert(policy.to_string(), waiting(true));
                return false;
            }
            let again = work
                .get(policy)
                .is_some_and(|held| held.state == State::RunningAgain);
            if !again {
                work.remove(policy);
            }
            again
        });
        match &done {
            Err(BsfError::Failed(why) | BsfError::Unreachable(why)) => {
                log::warn!(
                    "SM policy {policy}: its binding is not up to date at the BSF ({why}); tried \
                     again every {:?}",
                    crate::bsf_reconcile::RECONCILE_PERIOD
                );
                return done;
            }
            Err(BsfError::Refused(status)) => {
                log::warn!("SM policy {policy}: the BSF refused its binding ({status})")
            }
            _ => {}
        }
        if !again {
            return done;
        }
    }
}

async fn bring_up_to_date(policy: &str, look_first: bool) -> Result<(), BsfError> {
    let Some(info) = pcf_self_info() else {
        return Ok(());
    };
    let read = pcf_self().read().ok().and_then(|ctx| {
        let sess = ctx.sess_find_by_sm_policy_id(policy)?;
        let supi = ctx.ue_sm_find_by_id(sess.pcf_ue_sm_id)?.supi;
        Some((sess, supi))
    });
    let Some((sess, supi)) = read else {
        return Ok(());
    };
    let ue = UeAddresses::of(&sess);
    let forget = |id: &str| {
        pcf_self()
            .read()
            .is_ok_and(|ctx| ctx.sess_forget_binding(sess.id, policy, id))
    };
    if let Some(id) = &sess.binding.id {
        if ue.is_empty() {
            if forget(id) {
                pcf_sess_deregister_bsf_binding(id.clone());
            }
            return Ok(());
        }
        match pcf_update_bsf_binding(id, &build_pcf_binding_patch(info, &ue)).await {
            Err(BsfError::Gone) => {
                LOST.fetch_add(1, Ordering::Relaxed);
                log::warn!("SM policy {policy}: the BSF no longer has binding {id}");
                queue_all_bound();
                // Deleted meanwhile: there is nothing to register.
                if !forget(id) {
                    return Ok(());
                }
            }
            other => return other,
        }
    }
    if ue.is_empty() {
        return Ok(());
    }
    let dnn = sess.dnn.as_deref().unwrap_or("internet");
    let slice = &sess.s_nssai;
    let binding = build_pcf_binding_body(Some(info), &supi, dnn, slice.sst, slice.sd, &ue);
    let found = match look_first {
        true => find_own_binding(&binding).await?,
        false => None,
    };
    let adopted = found.is_some();
    let id = match found {
        Some(id) => id,
        None => pcf_register_bsf_binding(&binding)
            .await
            .map_err(|e| match e {
                BsfError::Gone => BsfError::Refused(404),
                other => other,
            })?,
    };
    // #1877: stored under the lock that the delete of the session takes, so the binding
    // of a session deleted (or replaced) meanwhile is ended, not left at the BSF.
    let stored = pcf_self().read().is_ok_and(|ctx| {
        ctx.sess_set_binding(sess.id, policy, &format!("{PCF_BINDINGS}/{id}"), &id)
    });
    if stored {
        log::info!("SM policy {policy}: registered at the BSF as binding {id}");
    } else {
        log::info!("SM policy {policy} went while binding {id} was made; deregistering it");
        pcf_sess_deregister_bsf_binding(id);
        return Ok(());
    }
    if adopted {
        // It may name the address this PCF had before a restart.
        return pcf_update_bsf_binding(&id, &build_pcf_binding_patch(info, &ue)).await;
    }
    Ok(())
}

/// The BSF lost one binding, so it may have lost all: look at every bound session. Not
/// again before those of the last time had their turn: `false` then, and the sessions
/// are not even listed. This runs once for each binding that is found lost.
fn queue_all_bound() -> bool {
    let _one = QUEUEING.lock().unwrap_or_else(|e| e.into_inner());
    let before = ALL_QUEUED_AT.load(Ordering::Relaxed);
    if work(|work| work.values().any(|held| held.turn <= before)) {
        return false;
    }
    let bound = pcf_self()
        .read()
        .map(|ctx| ctx.sm_policy_ids(|s| s.binding.id.is_some()))
        .unwrap_or_default();
    work(|work| {
        for policy in bound {
            work.entry(policy).or_insert_with(|| waiting(false));
        }
        ALL_QUEUED_AT.store(TURN.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
    });
    true
}

/// After a restart: each session that was kept is told to the BSF. This PCF may be at
/// another address now, the BSF may have restarted too, and a registration may have
/// been on its way.
pub fn queue_restored() {
    if !has_self_info(pcf_self_info(), &SKIP_LOGGED) {
        return;
    }
    let kept = pcf_self()
        .read()
        .map(|ctx| ctx.sm_policy_ids(|_| true))
        .unwrap_or_default();
    work(|work| {
        for policy in kept {
            work.entry(policy).or_insert_with(|| waiting(true));
        }
    });
}

/// The waiting session whose turn is next, without those that `failed` in this pass; it
/// is `Running` from here on.
fn take_next(failed: &HashSet<String>) -> Option<String> {
    work(|work| {
        let (policy, held) = work
            .iter_mut()
            .filter(|(policy, w)| w.state == State::Waiting && !failed.contains(*policy))
            .min_by_key(|(_, w)| w.turn)?;
        held.state = State::Running;
        Some(policy.clone())
    })
}

/// Of the bound sessions, the oldest and the next one after that of the last pass. The
/// oldest is the first to have lost its binding with a restart of the BSF; the others
/// have their turn in case only some are gone.
fn sessions_to_look_at() -> Vec<String> {
    let last = LAST_LOOKED_AT.load(Ordering::Relaxed);
    let found = pcf_self().read().ok().and_then(|ctx| {
        let oldest = ctx.sess_first(|s| s.binding.id.is_some())?;
        let next = ctx.sess_first(|s| s.id > last && s.binding.id.is_some());
        Some((oldest.clone(), next.unwrap_or(oldest)))
    });
    let Some(((_, oldest), (id, next))) = found else {
        return Vec::new();
    };
    LAST_LOOKED_AT.store(id, Ordering::Relaxed);
    let mut policies = vec![oldest, next];
    policies.dedup();
    policies
}

/// One round of the reconciler: the sessions that wait, one request at a time and for at
/// most [`crate::bsf_reconcile::MAX_PASS`], then a look at two that are bound. It ends
/// when the BSF cannot be reached: they all go to the same one.
pub async fn pass() {
    forget_ended();
    let deadline = tokio::time::Instant::now() + crate::bsf_reconcile::MAX_PASS;
    let mut failed = HashSet::new();
    let mut looked = false;
    while tokio::time::Instant::now() < deadline && failed.len() < MAX_FAILURES_IN_A_PASS {
        let Some(policy) = take_next(&failed) else {
            if looked {
                return;
            }
            looked = true;
            for policy in sessions_to_look_at() {
                work(|work| {
                    work.entry(policy).or_insert_with(|| waiting(false));
                });
            }
            continue;
        };
        match run(&policy).await {
            Err(BsfError::Unreachable(_)) => return,
            Err(BsfError::Failed(_)) => {
                failed.insert(policy);
            }
            _ => {}
        }
    }
}

/// How many sessions wait for [`pass`]. Those that ended do not.
pub fn waiting_count() -> usize {
    forget_ended();
    work(|work| work.values().filter(|w| w.state == State::Waiting).count())
}

/// The families of the bindings, for `/metrics`.
pub fn render(out: &mut String) {
    use std::fmt::Write as _;
    for (name, kind, help, value) in [
        (
            "pcf_bsf_registrations_pending",
            "gauge",
            "PDU sessions whose PCF binding is not up to date at the BSF and is tried again",
            waiting_count() as u64,
        ),
        (
            "pcf_bsf_bindings_lost_total",
            "counter",
            "PCF bindings that the BSF did not know any more when they were updated",
            LOST.load(Ordering::Relaxed),
        ),
    ] {
        nextgcore_metrics::nf::write_header(out, name, kind, help);
        let _ = writeln!(out, "{name} {value}");
    }
}

static SKIP_LOGGED: AtomicBool = AtomicBool::new(false);

/// #1322: a PcfBinding is only sent with a self identity to put in it, else a conformant
/// BSF refuses it (TS 29.521 §5.6.2.2). Without one, `false`; the first time is logged.
fn has_self_info(self_info: Option<&PcfSelfInfo>, logged: &AtomicBool) -> bool {
    if self_info.is_none() && !logged.swap(true, Ordering::Relaxed) {
        log::error!(
            "not registering PCF bindings with the BSF: no advertised SBI host (a wildcard \
             bind with nothing to advertise), so a binding would carry no pcfIpEndPoints and \
             the BSF rejects it (TS 29.521 §5.6.2.2); set --sbi-advertise, \
             NEXTGCORE_SBI_ADVERTISE or pcf.sbi.server[0].advertise"
        );
    }
    self_info.is_some()
}

#[cfg(test)]
#[path = "bsf_bindings_tests.rs"]
mod tests;
