//! Always-on PDU sessions (#2664, TS 23.501 §5.6.13): the UE sets up the user plane of such a
//! session each time it leaves CM-IDLE, without data to send.
//!
//! The UE may ask for one, and `smf.always_on` decides by DNN and S-NSSAI. The UE is told in
//! the establishment accept (TS 24.501 §6.4.1.3), and for a session from EPS in the command
//! that answers its first modification request (§6.3.2.2).

use crate::address_pools::{rank, Slice, SnssaiYaml};
use crate::{context, gsm_ies};

/// What `smf.always_on` says of a session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    /// It is not always-on.
    #[default]
    NotAllowed,
    /// It is when the UE asks for it.
    Allowed,
    /// It is, whether or not the UE asks for it.
    Required,
}

/// One entry of `smf.always_on`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlwaysOnYaml {
    dnn: Option<String>,
    s_nssai: Option<SnssaiYaml>,
    policy: Policy,
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    dnn: Option<String>,
    slice: Option<Slice>,
    policy: Policy,
}

/// Check `smf.always_on`.
pub fn parse(yaml: Vec<AlwaysOnYaml>) -> Result<Vec<Entry>, String> {
    let mut entries: Vec<Entry> = Vec::new();
    for (n, entry) in (1..).zip(yaml) {
        let slice = entry.s_nssai.as_ref().map(SnssaiYaml::check).transpose();
        let entry = Entry {
            slice: slice.map_err(|e| format!("entry {n}: {e}"))?,
            dnn: entry.dnn,
            policy: entry.policy,
        };
        if entry.dnn.as_deref().is_some_and(|d| d.trim().is_empty()) {
            return Err(format!("entry {n}: the DNN is empty"));
        }
        let same = |e: &Entry| (&e.dnn, &e.slice) == (&entry.dnn, &entry.slice);
        if entries.iter().any(same) {
            return Err(format!(
                "entry {n}: an entry before is for the same DNN and slice"
            ));
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// The policy of the entry that names the DNN and slice most closely.
pub fn policy(entries: &[Entry], dnn: &str, slice: Option<(u8, Option<&str>)>) -> Policy {
    entries
        .iter()
        .filter_map(|e| Some((rank(&e.dnn, &e.slice, dnn, slice)?, e.policy)))
        .max_by_key(|(rank, _)| *rank)
        .map(|(_, policy)| policy)
        .unwrap_or_default()
}

/// The Always-on PDU session indication (TS 24.501 §9.11.4.3), with its IEI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Indication {
    NotAllowed = 0x80,
    Required = 0x81,
}

const IEI_REQUESTED: u8 = 0xB0;

/// The Always-on PDU session requested IE (§9.11.4.4) among `ies`: `None` without it.
pub(crate) fn requested(ies: gsm_ies::Ies<'_>) -> Option<bool> {
    ies.half_octet(IEI_REQUESTED).map(|value| value & 1 == 1)
}

impl Policy {
    /// What the UE is told that `asked` ([`requested`]). It is told that the session is not
    /// always-on only if it had the IE in its request.
    pub fn indication(self, asked: Option<bool>) -> Option<Indication> {
        match (self, asked) {
            (Policy::Required, _) | (Policy::Allowed, Some(true)) => Some(Indication::Required),
            (_, Some(_)) => Some(Indication::NotAllowed),
            (_, None) => None,
        }
    }
}

/// The indication for a session to `dnn` on `slice`, by the configuration.
pub fn indication(dnn: &str, slice: (u8, Option<&str>), asked: Option<bool>) -> Option<Indication> {
    let ctx = context::smf_self();
    let policy = match ctx.read() {
        Ok(ctx) => policy(&ctx.always_on, dnn, Some(slice)),
        Err(_) => Policy::default(),
    };
    policy.indication(asked)
}

/// The indication for the command that answers the modification request `request`: only in the
/// first one of a session from EPS, which had no establishment request.
pub fn in_modification(binding: &context::PolicyBinding, request: &[u8]) -> Option<Indication> {
    if !binding.first_ue_modification_pending {
        return None;
    }
    let asked = requested(gsm_ies::modification(request));
    indication(&binding.dnn, (binding.sst, binding.sd.as_deref()), asked)
}
