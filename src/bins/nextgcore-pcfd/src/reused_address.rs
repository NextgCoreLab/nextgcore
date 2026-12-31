//! #4054: a UE address that an SMF gives out again.
//!
//! An SMF has an address in one PDU session at a time. When it reports the address of one
//! policy association for another one, the first session does not have it any more. If that was
//! its only one, the session is gone, although the SMF did not delete the association: the
//! SMF lost its sessions, or its delete is still on the way.
//! TS 29.512 has no rule for this, so the old association is ended as a delete ends it
//! (§4.2.5), without a request to the SMF. Kept, it would have a second binding for the
//! address at the BSF, which then answers an AF with MULTIPLE_BINDING_INFO_FOUND (TS 29.521
//! §4.2.4.2).
//!
//! A session that has another address keeps that one, and its association: the SMF may have
//! released the one address only, and its report (`UE_IP_CH`, §4.2.4.2) is still on the way.
//!
//! The old association is one of the same SMF, DNN, S-NSSAI, IP domain and serving network.
//! Where the SMF, the DNN or the serving network is not known for both, nothing is ended.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use crate::context::{pcf_self, PcfSess};
use crate::sbi_path;

/// How long a delete of an association that was ended here is answered as one, and how many
/// are remembered for it.
const REMEMBERED_FOR: Duration = Duration::from_secs(300);
const MAX_REMEMBERED: usize = 1024;

/// The longest the binding of the new session waits for the end of the old one.
const BSF_WAIT: Duration = Duration::from_secs(5);

/// Held while a session gets its address and the others lose it: of two at once, the later
/// one ends the earlier one.
static TAKING: Mutex<()> = Mutex::new(());

struct Remembered {
    since: Instant,
    supi: Option<String>,
    sess: PcfSess,
}

static ENDED: Mutex<VecDeque<Remembered>> = Mutex::new(VecDeque::new());

fn remembered() -> MutexGuard<'static, VecDeque<Remembered>> {
    let mut ended = ENDED.lock().unwrap_or_else(PoisonError::into_inner);
    while ended
        .front()
        .is_some_and(|e| e.since.elapsed() > REMEMBERED_FOR)
    {
        ended.pop_front();
    }
    ended
}

/// Which addresses of `old`, IPv4 and IPv6 prefix, its SMF has given to `new`.
fn reused(old: &PcfSess, new: &PcfSess) -> (bool, bool) {
    let known = |a: &Option<String>, b: &Option<String>| a.is_some() && a == b;
    let same_dnn = match (&old.dnn, &new.dnn) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    let comparable = old.id != new.id
        && known(&old.smf_id, &new.smf_id)
        && old.owner == new.owner
        && same_dnn
        && old.s_nssai == new.s_nssai
        && old.serving_network.is_some()
        && old.serving_network == new.serving_network;
    // The IP domain is that of the IPv4 address (TS 29.512 Table 5.6.2.3-1 NOTE 11).
    let v4 = old.ipv4addr_string.is_some()
        && new.ipv4addr_string.is_some()
        && old.ipv4addr == new.ipv4addr
        && old.ip_domain == new.ip_domain;
    let v6 = old.ipv6prefix.is_some() && old.ipv6prefix == new.ipv6prefix;
    (comparable && v4, comparable && v6)
}

fn has_an_address(sess: &PcfSess) -> bool {
    sess.ipv4addr_string.is_some() || sess.ipv6prefix.is_some()
}

/// Have `take` give session `sess_id` its address, and take it from the others.
/// `network` is its serving network when the SMF reports a new one with the address.
pub async fn take<T>(
    sess_id: u64,
    network: Option<serde_json::Value>,
    take: impl FnOnce() -> T,
) -> (T, Freed) {
    let (mut ended, mut smaller) = (Vec::new(), Vec::new());
    let taken = {
        let _one = TAKING.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = take();
        let pcf = pcf_self();
        if let Ok(ctx) = pcf.read() {
            if let Some(mut new) = ctx.sess_find_by_id(sess_id) {
                new.serving_network = network.or(new.serving_network);
                let had = |old: &PcfSess| reused(old, &new) != (false, false);
                for old in ctx.sess_find_all(had) {
                    let (v4, v6) = reused(&old, &new);
                    let left = ctx.sess_modify(old.id, |old| {
                        let v4 = old.ipv4addr_string.clone().filter(|_| v4);
                        let v6 = old.ipv6prefix_string.clone().filter(|_| v6);
                        old.addresses_released(v4.as_deref(), v6.as_deref());
                        old.clone()
                    });
                    if let Some(left) = left.filter(has_an_address) {
                        log::info!(
                            "SM Policy {}: its SMF gave an address of the UE to the session \
                             of SM Policy {}",
                            left.sm_policy_id,
                            new.sm_policy_id
                        );
                        smaller.push(left);
                        continue;
                    }
                    let supi = ctx.ue_sm_find_by_id(old.pcf_ue_sm_id).map(|ue| ue.supi);
                    if let Some((old, apps)) = ctx.sess_remove_with_apps(old.id) {
                        log::warn!(
                            "SM Policy {} ended: its SMF gave the address of the UE to the \
                             session of SM Policy {}",
                            old.sm_policy_id,
                            new.sm_policy_id
                        );
                        ended.push((old, supi, apps));
                    }
                }
            }
        }
        taken
    };
    let mut freed = Freed(Vec::new());
    for old in smaller {
        let told = crate::bsf_bindings::address_left(old);
        freed.0.push(tokio::spawn(told));
    }
    for (old, supi, apps) in ended {
        if let Some(id) = &old.binding.id {
            freed
                .0
                .push(tokio::spawn(sbi_path::end_bsf_binding(id.clone())));
        }
        crate::app::terminate_af_app_sessions(&apps);
        let old = Remembered {
            since: Instant::now(),
            supi,
            sess: old,
        };
        count_the_rest(&old, None).await;
        let mut ended = remembered();
        ended.push_back(old);
        while ended.len() > MAX_REMEMBERED {
            ended.pop_front();
        }
    }
    (taken, freed)
}

/// What the session of `old` used last, and its part of a usage limit for the others.
async fn count_the_rest(old: &Remembered, body: Option<&str>) {
    let Some(supi) = old.supi.as_deref().filter(|supi| !supi.is_empty()) else {
        return;
    };
    let last = Box::pin(crate::usage_mon::last_report_of(supi, &old.sess, body)).await;
    if let Some(last) = last {
        crate::usage_mon::ended(last);
    }
}

/// The owner of the association `sm_policy_id`, when it was ended here not long ago.
pub fn owner_of_ended(sm_policy_id: &str) -> Option<Option<String>> {
    let ended = remembered();
    let old = ended.iter().find(|e| e.sess.sm_policy_id == sm_policy_id)?;
    Some(old.sess.owner.clone())
}

/// The SMF deletes the association `sm_policy_id` after it was ended here. Its last usage
/// report counts, once. `false` when it is not one of those.
pub async fn deleted_late(sm_policy_id: &str, body: Option<&str>) -> bool {
    let old = {
        let mut ended = remembered();
        let at = ended
            .iter()
            .position(|e| e.sess.sm_policy_id == sm_policy_id);
        at.and_then(|at| ended.remove(at))
    };
    let Some(old) = old else {
        return false;
    };
    count_the_rest(&old, body).await;
    true
}

/// The ends of the old bindings that are on the way to the BSF.
pub struct Freed(Vec<JoinHandle<()>>);

impl Freed {
    /// Have the BSF hold what session `sess_id` is now, after the old bindings are gone: an AF
    /// that asks in between finds none, and not two.
    pub fn then_request(self, sess_id: u64) {
        if self.0.is_empty() {
            return crate::bsf_bindings::request(sess_id);
        }
        tokio::spawn(async move {
            let ends = async {
                for end in self.0 {
                    end.await.ok();
                }
            };
            // One that takes longer goes on by itself.
            tokio::time::timeout(BSF_WAIT, ends).await.ok();
            crate::bsf_bindings::request(sess_id);
        });
    }
}

#[cfg(test)]
#[path = "reused_address_tests.rs"]
mod tests;
