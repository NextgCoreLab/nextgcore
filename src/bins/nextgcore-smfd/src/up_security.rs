//! User plane security of a PDU session (#2666, TS 23.501 §5.10.3, TS 33.501 §6.6.1):
//! whether the NG-RAN must, should or must not protect the integrity and the
//! confidentiality of its user plane.
//!
//! The policy is decided at the establishment: the subscribed one (`upSecurity`, TS 29.503
//! §6.1.6.2.9), else the one of `smf.up_security` for the DNN and S-NSSAI, else none. It is
//! kept with the session and goes in each PDU Session Resource Setup Request Transfer.
//! With none the NG-RAN is told nothing and follows its own configuration.

use crate::address_pools::{rank, Slice, SnssaiYaml};
use crate::n2_transfer::SecurityFailure;
use crate::{context, policy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Protection {
    #[serde(alias = "required")]
    Required,
    #[serde(alias = "preferred")]
    Preferred,
    #[serde(alias = "not_needed")]
    NotNeeded,
}

/// `UpSecurity` (TS 29.571 §5.4.4.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpSecurity {
    pub up_integr: Protection,
    pub up_confid: Protection,
}

/// One entry of `smf.up_security`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpSecurityYaml {
    dnn: Option<String>,
    s_nssai: Option<SnssaiYaml>,
    integrity: Protection,
    confidentiality: Protection,
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPolicy {
    dnn: Option<String>,
    slice: Option<Slice>,
    policy: UpSecurity,
}

/// Check `smf.up_security`.
pub fn parse(entries: Vec<UpSecurityYaml>) -> Result<Vec<LocalPolicy>, String> {
    let mut policies: Vec<LocalPolicy> = Vec::new();
    for (n, entry) in (1..).zip(entries) {
        let entry = LocalPolicy {
            slice: match &entry.s_nssai {
                Some(s) => Some(s.check().map_err(|e| format!("entry {n}: {e}"))?),
                None => None,
            },
            policy: UpSecurity {
                up_integr: entry.integrity,
                up_confid: entry.confidentiality,
            },
            dnn: entry.dnn,
        };
        if entry.dnn.as_deref().is_some_and(|d| d.trim().is_empty()) {
            return Err(format!("entry {n}: the DNN is empty"));
        }
        let same = |p: &LocalPolicy| (&p.dnn, &p.slice) == (&entry.dnn, &entry.slice);
        if policies.iter().any(same) {
            return Err(format!(
                "entry {n}: an entry before is for the same DNN and slice"
            ));
        }
        policies.push(entry);
    }
    Ok(policies)
}

/// The configured policy that names the DNN and slice most closely.
pub fn local(
    policies: &[LocalPolicy],
    dnn: &str,
    slice: Option<(u8, Option<&str>)>,
) -> Option<UpSecurity> {
    policies
        .iter()
        .filter_map(|p| Some((rank(&p.dnn, &p.slice, dnn, slice)?, p.policy)))
        .max_by_key(|(rank, _)| *rank)
        .map(|(_, policy)| policy)
}

/// The configured policy for a session to `dnn` on `slice`, `None` for a PDN connection,
/// which has none.
pub fn configured(dnn: &str, slice: Option<(u8, Option<&str>)>) -> Option<UpSecurity> {
    let ctx = context::smf_self();
    let ctx = ctx.read().ok()?;
    local(&ctx.up_security, dnn, slice)
}

/// A session's User Plane Security Enforcement information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Enforcement {
    pub policy: UpSecurity,
    /// The UE's maximum data rate for integrity protection, uplink and downlink, as octets 2
    /// and 3 of the IE (TS 24.501 §9.11.4.7). `None`: the UE has not told it, for a session
    /// moved from EPS.
    max_rate: Option<(u8, u8)>,
}

/// Octet values of TS 24.501 Table 9.11.4.7.2; any other is 64 kbit/s.
const RATE_NULL: u8 = 0x01;
const RATE_FULL: u8 = 0xFF;

impl Enforcement {
    /// `Err` when integrity protection is required and the UE has none on NR (rate "NULL").
    pub fn new(policy: UpSecurity, max_rate: Option<(u8, u8)>) -> Result<Self, ()> {
        let has_none = max_rate.is_some_and(|(ul, dl)| ul == RATE_NULL || dl == RATE_NULL);
        if policy.up_integr == Protection::Required && has_none {
            return Err(());
        }
        Ok(Self { policy, max_rate })
    }

    /// Whether the UE protects the integrity at its full rate, uplink and downlink. What is
    /// not known counts as 64 kbit/s, the lowest value the NG-RAN can be told. `None` when
    /// integrity protection is not needed: the rates are not sent then.
    pub fn full_rate(&self) -> Option<(bool, bool)> {
        let (ul, dl) = self.max_rate.unwrap_or_default();
        (self.policy.up_integr != Protection::NotNeeded)
            .then_some((ul == RATE_FULL, dl == RATE_FULL))
    }
}

impl UpSecurity {
    /// The policy of an emergency session. It is not refused for a protection that cannot be
    /// had, so "required" is "preferred" (a choice of this SMF). An unauthenticated UE has
    /// no keys: "not needed" (TS 33.501 §10.2.2.2).
    pub fn emergency(configured: Option<Self>, unauthenticated: bool) -> Option<Self> {
        if unauthenticated {
            return Some(Self {
                up_integr: Protection::NotNeeded,
                up_confid: Protection::NotNeeded,
            });
        }
        let relaxed = |p| match p {
            Protection::Required => Protection::Preferred,
            other => other,
        };
        configured.map(|c| Self {
            up_integr: relaxed(c.up_integr),
            up_confid: relaxed(c.up_confid),
        })
    }

    /// Whether `failure` says that the NG-RAN cannot do what this policy requires.
    fn requires(&self, failure: SecurityFailure) -> bool {
        let required = |p| p == Protection::Required;
        match failure {
            SecurityFailure::Integrity | SecurityFailure::UeRate => required(self.up_integr),
            SecurityFailure::Confidentiality => required(self.up_confid),
        }
    }
}

/// Whether the session's integrity protection is required. This SMF does not know whether
/// the UE and the MME have it with EPS, so such a session is not one that can move there
/// (TS 23.501 §5.10.3, TS 23.502 §4.11.1.1).
pub fn integrity_required(enforcement: Option<Enforcement>) -> bool {
    enforcement.is_some_and(|e| e.policy.up_integr == Protection::Required)
}

/// For a PDN connection that moves to 5GS: decided as at an establishment. A subscription
/// that cannot be read does not end the session of a UE on the move; the configured policy
/// holds then. With it the groups of the UE (#3211).
pub async fn for_moved(
    supi: &str,
    dnn: &str,
    slice: (u8, Option<&str>),
    serving_plmn: Option<(&str, &str)>,
) -> (Option<Enforcement>, Vec<String>) {
    let subscribed = crate::udm::fetch_sm_data(supi, dnn, slice.0, slice.1, serving_plmn).await;
    let subscribed = subscribed.unwrap_or_else(|why| {
        log::warn!("EPS to 5GS, DNN {dnn}: no subscribed user plane security policy ({why:?})");
        None
    });
    let (policy, groups) = subscribed
        .map(|s| (s.up_security, s.group_ids))
        .unwrap_or_default();
    let policy = policy.or_else(|| configured(dnn, Some(slice)));
    let enforcement = policy.and_then(|policy| Enforcement::new(policy, None).ok());
    (enforcement, groups)
}

/// Record the maximum rates the UE has told in a modification request (TS 24.501 §6.4.2.2,
/// for a session that came from EPS). The next setup transfer carries them. When the UE has
/// no integrity protection and the session requires it, the session is released, as an
/// establishment is refused; `false` then.
pub fn note_max_rate(sm_context_ref: &str, max_rate: (u8, u8)) -> bool {
    let Some(binding) = crate::lookup_policy_binding(sm_context_ref) else {
        return true;
    };
    let Some(held) = binding.up_security else {
        return true;
    };
    let Ok(told) = Enforcement::new(held.policy, Some(max_rate)) else {
        crate::start_network_release(
            sm_context_ref,
            &binding,
            policy::gsm_cause::INTEGRITY_PROTECTION_DATA_RATE_TOO_LOW,
            "the UE has no integrity protection, and the session requires it",
        );
        return false;
    };
    if let Ok(ctx) = context::smf_self().read() {
        if let Ok(mut bindings) = ctx.policy_bindings.write() {
            if let Some(b) = bindings.get_mut(sm_context_ref) {
                b.up_security = Some(told);
            }
        }
    }
    true
}

/// The session's enforcement information.
pub fn of(sm_context_ref: &str) -> Option<Enforcement> {
    crate::lookup_policy_binding(sm_context_ref)?.up_security
}

/// The NG-RAN has not set the user plane up, or has without a protection. What is required
/// is not done then: "the SMF releases the PDU Session" (TS 23.501 §5.10.3). Returns whether
/// `failure` is of something required.
pub fn not_fulfilled(sm_context_ref: &str, failure: SecurityFailure) -> bool {
    let Some(binding) = crate::lookup_policy_binding(sm_context_ref) else {
        return false;
    };
    match binding.up_security {
        Some(e) if e.policy.requires(failure) => {}
        Some(_) => {
            log::info!("ref={sm_context_ref}: the NG-RAN does without it: {failure:?}");
            return false;
        }
        None => return false,
    }
    // A PDN connection that has not moved yet goes on in EPS.
    let in_eps = context::smf_self().read().is_ok_and(|ctx| {
        ctx.sess_find_by_sm_context_ref(sm_context_ref)
            .is_some_and(|s| s.handover.eps_to_5gs)
    });
    if in_eps {
        log::warn!("ref={sm_context_ref}: it cannot move to 5GS, the target lacks {failure:?}");
        return true;
    }
    let gsm_cause = match failure {
        SecurityFailure::UeRate => policy::gsm_cause::INTEGRITY_PROTECTION_DATA_RATE_TOO_LOW,
        _ => policy::gsm_cause::REGULAR_DEACTIVATION,
    };
    let why = format!("the NG-RAN cannot protect its user plane as required ({failure:?})");
    crate::start_network_release(sm_context_ref, &binding, gsm_cause, &why);
    true
}

/// What a target NG-RAN is told in the Path Switch Request Acknowledge Transfer: the
/// session's policy when the one it got from the source, `at_target`, is another (TS 33.501
/// §6.6.1).
pub fn after_path_switch(
    sm_context_ref: &str,
    at_target: Option<UpSecurity>,
) -> Option<Enforcement> {
    let own = of(sm_context_ref)?;
    if at_target == Some(own.policy) {
        return None;
    }
    match at_target {
        Some(other) => log::warn!(
            "ref={sm_context_ref}: the target NG-RAN has the user plane security policy \
             {other:?}, the session's is {:?}; the target is told",
            own.policy
        ),
        None => log::info!(
            "ref={sm_context_ref}: the target NG-RAN names no user plane security policy and \
             is told the session's"
        ),
    }
    Some(own)
}
