//! This NF's own `nfInstanceId`, resolved once per process (issue #187).
//!
//! # Why this is shared rather than per-daemon
//!
//! An `nfInstanceId` is the name every other party knows this NF by. The NRF
//! registry is keyed by it, an access token's `sub` is it, and — the reason this
//! module exists — the CCA trust store the NRF verifies client authentication
//! against is keyed by it (TS 33.501 §13.3.8.3: the receiving node verifies the
//! NF instance ID in the CCA against the key used to sign it).
//!
//! Before this module each daemon minted its own `Uuid::new_v4()` inline, at up
//! to three separate sites per crate. Two consequences, both verified at
//! `6ba388d` and both fatal to an authenticated token endpoint:
//!
//! 1. **Nothing could pin the ID.** No NF read one from its environment, so a
//!    restart produced a new identity and no NRF-side trust store could be
//!    provisioned in advance — there was no stable key to provision it under.
//! 2. **One process had SEVERAL identities.** `amfd` built its OAuth2 client
//!    under one UUID, its self NF instance under a second and its NRF
//!    registration under a third. So the ID a CCA asserted was not the ID that
//!    was registered — and the token endpoint requires the requester to be
//!    registered — which made the authenticated path unreachable even with a
//!    pinned ID and a trusted key.
//!
//! Resolving here, once, fixes both **structurally**: every call site in a
//! process observes the same value because there is only one value. A new call
//! site cannot reintroduce the divergence, which a per-daemon refactor that
//! threaded an ID through `main` could.
//!
//! # Precedence
//!
//! 1. [`seed`] — an explicit programmatic pin, used by the daemons that already
//!    expose a `--nf-instance-id` CLI flag so that flag keeps working and keeps
//!    winning.
//! 2. [`ANY_NF_INSTANCE_ID_ENV`] (`NEXTGCORE_NF_INSTANCE_ID`) — pins whichever
//!    NF reads it. One value per container.
//! 3. `NEXTGCORE_<TYPE>_INSTANCE_ID`, e.g. `NEXTGCORE_AMF_INSTANCE_ID` — lets a
//!    single compose/Helm environment block pin every NF at once without a
//!    per-service command override.
//! 4. A generated UUIDv4, as before.
//!
//! The resolved value is a bare UUID, not the `"amf-<uuid>"` form some daemons
//! used: TS 29.571 types `NfInstanceId` as a UUID, and a prefixed string is not
//! one. A pinned value is taken as it is; a daemon that refuses to start on one
//! that is not a UUID checks it with [`checked_nf_instance_id`] (#2331).

use crate::types::NfType;
use std::sync::OnceLock;

/// Pins this NF's instance ID regardless of type. Highest-precedence
/// environment source, so one container-wide value covers any daemon.
pub const ANY_NF_INSTANCE_ID_ENV: &str = "NEXTGCORE_NF_INSTANCE_ID";

/// The resolved ID. A `OnceLock` rather than a recomputation because the value
/// must not be able to differ between two call sites in one process — that
/// divergence is the defect this module closes.
static NF_INSTANCE_ID: OnceLock<String> = OnceLock::new();

/// #2412 (m4): whether [`seed`] pinned [`NF_INSTANCE_ID`], so a refusal names the
/// flag only when a flag pinned it.
static SEEDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// #2123 (#2120 item 3): the NF type this process first resolved its ID as,
/// in [`nf_instance_id`]. Every daemon calls that with its own type, so this is
/// the type it is, known before (and without) a self NF instance. #2931: or as it
/// started with [`crate::delegated::SCP_DISCOVERY_ENV`] ([`started_as`]).
static OWN_NF_TYPE: OnceLock<NfType> = OnceLock::new();

/// #2123: this process's own NF type, as its first [`nf_instance_id`] call named
/// it; `None` before that call.
pub fn own_nf_type() -> Option<NfType> {
    OWN_NF_TYPE.get().copied()
}

/// #2931: this process starts as an `nf_type`. An NF that registers at no NRF may never ask
/// for its ID, and still has to tell the SCP who asks.
pub(crate) fn started_as(nf_type: NfType) {
    let _ = OWN_NF_TYPE.set(nf_type);
}

/// Per-NF-type environment variable name, e.g. `NEXTGCORE_AMF_INSTANCE_ID`.
///
/// Derived from the TS 29.510 NF type string so a new `NfType` needs no edit
/// here. `5G_EIR` contains a character that cannot appear in a shell
/// identifier, so non-alphanumerics become `_`.
pub fn type_env_var(nf_type: NfType) -> String {
    let t: String = nf_type
        .to_str()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("NEXTGCORE_{t}_INSTANCE_ID")
}

/// #1680: the per-type variable's name before `NfType::Mbsmf` was spelled
/// `MB_SMF` (TS 29.510 §6.1.6.3.3), still read after [`type_env_var`]'s, so a
/// deployment that sets the old name keeps its pinned ID.
pub fn legacy_type_env_var(nf_type: NfType) -> Option<&'static str> {
    match nf_type {
        NfType::Mbsmf => Some("NEXTGCORE_MBSMF_INSTANCE_ID"),
        _ => None,
    }
}

/// The ID pinned for `nf_type` by its per-type variable, and the variable's name:
/// [`type_env_var`], else [`legacy_type_env_var`]. `env` reads one variable.
fn per_type_pin(nf_type: NfType, env: impl Fn(&str) -> Option<String>) -> Option<(String, String)> {
    std::iter::once(type_env_var(nf_type))
        .chain(legacy_type_env_var(nf_type).map(str::to_string))
        .find_map(|var| env(&var).map(|id| (id, var)))
}

/// Pin this NF's instance ID before anything reads it, overriding both
/// environment sources.
///
/// For the daemons that already accept `--nf-instance-id`: call this from
/// startup so the flag keeps its meaning. Returns whether the pin took effect —
/// `false` means the ID had already been resolved, which is a startup-ordering
/// bug worth logging rather than a value to silently discard.
///
/// An empty or whitespace-only `id` is ignored (returns `false`): a cleared
/// environment variable or an unset flag must fall through to the next source,
/// not register this NF under the empty string.
pub fn seed(id: &str) -> bool {
    let pinned = seed_in(&NF_INSTANCE_ID, id);
    if pinned {
        SEEDED.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    pinned
}

/// [`seed`] into `cell` (#2161: the tests pin a cell of their own, so no other
/// test resolving the process-wide one can pre-empt them in any order).
fn seed_in(cell: &OnceLock<String>, id: &str) -> bool {
    let id = id.trim();
    if id.is_empty() {
        return false;
    }
    cell.set(as_sent(id.to_string(), "--nf-instance-id"))
        .is_ok()
}

/// #2413: a pinned `id` as this NF sends it. TS 29.571 §5.3.2 (`NfInstanceId`): the
/// hexadecimal letters "should be formatted as lower-case characters by the sender",
/// and this NF sends its ID to the NRF (`/nf-instances/<id>`) and in every
/// `3gpp-Sbi-Producer-Id`. So an `NfInstanceId` pinned in upper or mixed case is
/// lowered, with a warning naming `source`: a receiver that compares exactly would
/// not match the pinned spelling, and the deploy tools (`generate-dev-certs.sh`,
/// `smf_instance_id.py`) issue certificates for the lower-case form only. Anything
/// else is kept as it is, for [`checked_nf_instance_id`] to refuse by its pinned
/// spelling.
fn as_sent(id: String, source: &str) -> String {
    if !is_nf_instance_id(&id) || !id.bytes().any(|b| b.is_ascii_uppercase()) {
        return id;
    }
    let lower = id.to_ascii_lowercase();
    log::warn!(
        "nfInstanceId {id} pinned by {source} has upper-case hex digits; this NF uses \
         {lower}, the form a sender formats it in (TS 29.571 §5.3.2)"
    );
    lower
}

/// This NF's `nfInstanceId`, resolved on first call and stable thereafter.
///
/// See the module docs for the precedence. Call this instead of minting a UUID:
/// the `no_daemon_mints_its_own_nf_instance_id` guard in `security.rs` fails the
/// build for a `bins/` crate that does otherwise.
pub fn nf_instance_id(nf_type: NfType) -> &'static str {
    let _ = OWN_NF_TYPE.set(nf_type);
    resolve_in(&NF_INSTANCE_ID, nf_type)
}

/// [`nf_instance_id`]'s resolution, memoized in `cell` (#2161).
fn resolve_in(cell: &OnceLock<String>, nf_type: NfType) -> &str {
    resolve_in_env(cell, nf_type, non_empty_env)
}

/// [`resolve_in`], reading each variable with `env` (#2413: the tests pin by a
/// variable without touching the process environment).
fn resolve_in_env(
    cell: &OnceLock<String>,
    nf_type: NfType,
    env: impl Fn(&str) -> Option<String>,
) -> &str {
    cell.get_or_init(|| {
        if let Some(id) = env(ANY_NF_INSTANCE_ID_ENV) {
            log::info!(
                "nfInstanceId {id} pinned by {ANY_NF_INSTANCE_ID_ENV} (NF type {})",
                nf_type.to_str()
            );
            return as_sent(id, ANY_NF_INSTANCE_ID_ENV);
        }
        let per_type = type_env_var(nf_type);
        if let Some((id, var)) = per_type_pin(nf_type, &env) {
            if var == per_type {
                log::info!("nfInstanceId {id} pinned by {per_type}");
            } else {
                log::warn!(
                    "nfInstanceId {id} pinned by {var}, the name this variable had before \
                     #1680; set {per_type} instead"
                );
            }
            return as_sent(id, &var);
        }
        let id = uuid::Uuid::new_v4().to_string();
        // Worth an info!: an operator who meant to pin this and mistyped the
        // variable otherwise sees a working NF that no NRF trust store matches,
        // and the only symptom is `invalid_client` at the token endpoint.
        log::info!(
            "nfInstanceId {id} generated for NF type {} (set {ANY_NF_INSTANCE_ID_ENV} or \
             {per_type} to pin it; a CCA trust store keyed by nfInstanceId needs a pinned \
             value to be provisioned in advance)",
            nf_type.to_str()
        );
        id
    })
}

/// This NF's instance ID if it has been resolved, without resolving it: for a reader that
/// does not know the NF type.
pub fn resolved() -> Option<&'static str> {
    NF_INSTANCE_ID.get().map(String::as_str)
}

/// Whether the ID has been resolved yet. Lets a daemon log a startup-ordering
/// mistake instead of a bare `seed` failure.
pub fn is_resolved() -> bool {
    NF_INSTANCE_ID.get().is_some()
}

/// #2331: whether `id` is an `NfInstanceId` (TS 29.571 §5.3.2): a UUID version 4
/// in the string form of RFC 9562 §4, 8-4-4-4-12 hexadecimal digits, the 13th
/// digit `4` (the version, §4.2) and the 17th one of `8`, `9`, `a`, `b` (the
/// variant, §4.1). The digits may be in either case: RFC 9562 §4 reads them case
/// insensitively. The `nfinst` of a `3gpp-Sbi-Producer-Id` (TS 29.500 §5.2.3.2.8)
/// is this ID, so a value that is not one breaks that header's syntax.
pub fn is_nf_instance_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
        && b[14] == b'4'
        && matches!(b[19].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b')
}

/// #2331: this NF's [`nf_instance_id`], or why it cannot be its ID: a pinned value
/// that is not an `NfInstanceId` ([`is_nf_instance_id`]). The error names the
/// source that pinned it. A generated ID is always one.
///
/// Peers key this NF by its ID (the NRF registry, a CCA, the
/// `3gpp-Sbi-Producer-Id` an AMF trusts a lost context on), so a daemon calls
/// this at startup, before anything else reads the ID, and refuses to start on
/// an error.
pub fn checked_nf_instance_id(nf_type: NfType) -> Result<&'static str, String> {
    let id = nf_instance_id(nf_type);
    let seeded = SEEDED.load(std::sync::atomic::Ordering::SeqCst);
    match refusal(id, nf_type, seeded, non_empty_env) {
        None => Ok(id),
        Some(why) => Err(why),
    }
}

/// [`checked_nf_instance_id`]'s verdict on `id`: `None` for an `NfInstanceId`,
/// else why not, naming the source in [`nf_instance_id`]'s precedence that pinned
/// it: the `--nf-instance-id` flag when `seeded` ([`seed`] is called only for that
/// flag, and wins over every variable), else the first variable that holds `id`.
/// `env` reads one variable.
///
/// #2412 (m4): the flag was named whenever no variable held `id`, as if every
/// daemon had one; smfd has none. And a seed equal to a variable's value named the
/// variable. Neither variable holding an unseeded `id` means the environment
/// changed after it was read; the variables are then named, not a flag.
fn refusal(
    id: &str,
    nf_type: NfType,
    seeded: bool,
    env: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    if is_nf_instance_id(id) {
        return None;
    }
    let source = if seeded {
        "--nf-instance-id".to_string()
    } else {
        std::iter::once(ANY_NF_INSTANCE_ID_ENV.to_string())
            .chain(std::iter::once(type_env_var(nf_type)))
            .chain(legacy_type_env_var(nf_type).map(str::to_string))
            .find(|var| env(var).as_deref() == Some(id))
            .unwrap_or_else(|| format!("{ANY_NF_INSTANCE_ID_ENV} or {}", type_env_var(nf_type)))
    };
    Some(format!(
        "nfInstanceId {id:?}, pinned by {source}, is not a UUID version 4 (TS 29.571 \
         §5.3.2 NfInstanceId, RFC 9562 §4): the {} would register under it at the NRF \
         and name itself by it in every 3gpp-Sbi-Producer-Id (TS 29.500 §5.2.3.2.8). \
         Set {source} to a UUID version 4, for example {}, unique in the network and \
         kept across restarts",
        nf_type.to_str(),
        uuid::Uuid::new_v4()
    ))
}

fn non_empty_env(key: &str) -> Option<String> {
    let raw = std::env::var(key).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The per-type variable name is derived, so adding an `NfType` needs no
    /// edit here — and `5G_EIR` proves the non-alphanumeric mapping, since
    /// `NEXTGCORE_5G_EIR_INSTANCE_ID` would otherwise not be a shell name.
    #[test]
    fn per_type_env_var_names_are_derived_from_the_ts29510_nf_type() {
        assert_eq!(type_env_var(NfType::Amf), "NEXTGCORE_AMF_INSTANCE_ID");
        assert_eq!(type_env_var(NfType::Nrf), "NEXTGCORE_NRF_INSTANCE_ID");
        assert_eq!(type_env_var(NfType::Udm), "NEXTGCORE_UDM_INSTANCE_ID");
        assert_eq!(
            type_env_var(NfType::FiveGEir),
            "NEXTGCORE_5G_EIR_INSTANCE_ID"
        );
        assert!(type_env_var(NfType::Smf)
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_'));
    }

    /// #1680: the MB-SMF's variable follows its TS 29.510 name, MB_SMF, and the name
    /// it had before (`NEXTGCORE_MBSMF_INSTANCE_ID`) still pins it when the new one
    /// is unset. The new name wins when both are set. No other type has an alias.
    ///
    /// REVERT-VERIFIED: with `legacy_type_env_var` answering `None`, the legacy-only
    /// case is `None`.
    #[test]
    fn the_mb_smf_instance_id_variable_and_its_legacy_name_1680() {
        assert_eq!(type_env_var(NfType::Mbsmf), "NEXTGCORE_MB_SMF_INSTANCE_ID");
        let env = |set: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                set.iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(
            per_type_pin(
                NfType::Mbsmf,
                env(&[("NEXTGCORE_MBSMF_INSTANCE_ID", "old")])
            ),
            Some(("old".to_string(), "NEXTGCORE_MBSMF_INSTANCE_ID".to_string()))
        );
        assert_eq!(
            per_type_pin(
                NfType::Mbsmf,
                env(&[
                    ("NEXTGCORE_MBSMF_INSTANCE_ID", "old"),
                    ("NEXTGCORE_MB_SMF_INSTANCE_ID", "new"),
                ])
            ),
            Some((
                "new".to_string(),
                "NEXTGCORE_MB_SMF_INSTANCE_ID".to_string()
            ))
        );
        assert_eq!(legacy_type_env_var(NfType::Smf), None);
        assert_eq!(per_type_pin(NfType::Smf, env(&[])), None);
    }

    /// #2331: an `NfInstanceId` is a UUID version 4 in RFC 9562's string form, in
    /// either case. The shipped pins and a generated ID are; a name, another
    /// version or variant, the nil UUID and RFC 9562's other spellings are not.
    ///
    /// REVERT-VERIFIED: without the version check "version 1" fails, without the
    /// variant check "variant 110" fails, and checking hex digits case-sensitively
    /// fails "upper case".
    #[test]
    fn an_nf_instance_id_is_a_uuid_version_4_2331() {
        let generated = uuid::Uuid::new_v4().to_string();
        for (id, what) in [
            (
                "6b1d7e3c-0000-4000-8000-0000000005f0",
                "the base stack's SMF",
            ),
            (
                "6b1d7e3c-0456-4000-8000-0000000005f0",
                "the n2ho stack's SMF",
            ),
            ("54804518-4191-46B3-955C-AC631F953ED8", "upper case"),
            ("54804518-4191-46b3-a55c-ac631f953ed8", "variant 10, a"),
            ("54804518-4191-46b3-955c-ac631f953ed8", "variant 10, 9"),
            ("54804518-4191-46b3-b55c-ac631f953ed8", "variant 10, b"),
            (generated.as_str(), "generated"),
        ] {
            assert!(is_nf_instance_id(id), "{what}: {id}");
        }
        for (id, what) in [
            ("", "empty"),
            ("smf-1", "a name"),
            (
                "amf-6b1d7e3c-0000-4000-8000-000000000af0",
                "the old prefixed form",
            ),
            ("6b1d7e3c000040008000000000005f00", "no hyphens"),
            ("{6b1d7e3c-0000-4000-8000-0000000005f0}", "braced"),
            ("urn:uuid:6b1d7e3c-0000-4000-8000-0000000005f0", "a URN"),
            ("6b1d7e3c-0000-1000-8000-0000000005f0", "version 1"),
            ("6b1d7e3c-0000-7000-8000-0000000005f0", "version 7"),
            ("6b1d7e3c-0000-4000-c000-0000000005f0", "variant 110"),
            ("6b1d7e3c-0000-4000-7000-0000000005f0", "variant 0"),
            ("00000000-0000-0000-0000-000000000000", "nil"),
            ("6b1d7e3c-0000-4000-8000-00000000g5f0", "not hex"),
            (
                "6b1d7e3c0-000-4000-8000-0000000005f0",
                "a hyphen out of place",
            ),
            ("6b1d7e3c-0000-4000-8000-0000000005f00", "37 characters"),
            ("6b1d7e3c-0000-4000-8000-0000000005f", "35 characters"),
            ("6b1d7e3c-0000-4000-8000-00000000é5f", "not ASCII"),
        ] {
            assert!(!is_nf_instance_id(id), "{what}: {id}");
        }
    }

    /// #2331: a pinned ID that is not an `NfInstanceId` is refused, naming what
    /// pinned it in [`nf_instance_id`]'s precedence; a valid one is not, whatever
    /// pinned it.
    ///
    /// REVERT-VERIFIED: looking at the per-type variable before
    /// `NEXTGCORE_NF_INSTANCE_ID`, "both set to one value" fails; naming the first
    /// variable set rather than the one holding the ID, "seeded over set
    /// variables" fails.
    #[test]
    fn a_pin_that_is_not_a_uuid_is_refused_naming_its_source_2331() {
        let env = |set: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                set.iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        let why = refusal(
            "smf-1",
            NfType::Smf,
            false,
            env(&[("NEXTGCORE_SMF_INSTANCE_ID", "smf-1")]),
        )
        .expect("refused");
        assert!(
            why.starts_with(
                "nfInstanceId \"smf-1\", pinned by NEXTGCORE_SMF_INSTANCE_ID, is not a UUID \
                 version 4 (TS 29.571 §5.3.2 NfInstanceId"
            ),
            "{why}"
        );
        assert!(why.contains("the SMF would register"), "{why}");
        assert!(why.contains("Set NEXTGCORE_SMF_INSTANCE_ID to"), "{why}");
        let both = env(&[
            ("NEXTGCORE_NF_INSTANCE_ID", "any"),
            ("NEXTGCORE_SMF_INSTANCE_ID", "smf"),
        ]);
        assert!(
            refusal("any", NfType::Smf, false, both)
                .expect("refused")
                .contains("pinned by NEXTGCORE_NF_INSTANCE_ID,"),
            "both set"
        );
        // The resolver reads NEXTGCORE_NF_INSTANCE_ID first, so that is the one in
        // effect when both hold the value.
        let same = env(&[
            ("NEXTGCORE_NF_INSTANCE_ID", "smf-1"),
            ("NEXTGCORE_SMF_INSTANCE_ID", "smf-1"),
        ]);
        assert!(
            refusal("smf-1", NfType::Smf, false, same)
                .expect("refused")
                .contains("pinned by NEXTGCORE_NF_INSTANCE_ID,"),
            "both set to one value"
        );
        assert!(
            refusal(
                "old",
                NfType::Mbsmf,
                false,
                env(&[("NEXTGCORE_MBSMF_INSTANCE_ID", "old")])
            )
            .expect("refused")
            .contains("pinned by NEXTGCORE_MBSMF_INSTANCE_ID,"),
            "the legacy name"
        );
        assert!(
            refusal("seeded", NfType::Nrf, true, env(&[]))
                .expect("refused")
                .contains("pinned by --nf-instance-id,"),
            "seeded"
        );
        // A seed wins over both variables.
        let set = env(&[
            ("NEXTGCORE_NF_INSTANCE_ID", "any"),
            ("NEXTGCORE_NRF_INSTANCE_ID", "nrf"),
        ]);
        assert!(
            refusal("seeded", NfType::Nrf, true, set)
                .expect("refused")
                .contains("pinned by --nf-instance-id,"),
            "seeded over set variables"
        );
        // #2412 (m4): a seed equal to a variable's value is still the seed.
        assert!(
            refusal(
                "nrf",
                NfType::Nrf,
                true,
                env(&[("NEXTGCORE_NRF_INSTANCE_ID", "nrf")])
            )
            .expect("refused")
            .contains("pinned by --nf-instance-id,"),
            "seeded with the variable's value"
        );
        // #2412 (m4): unseeded, no variable holding the value (the environment
        // changed after it was read) names the variables, not a flag smfd lacks.
        let why = refusal(
            "smf-1",
            NfType::Smf,
            false,
            env(&[("NEXTGCORE_SMF_INSTANCE_ID", "smf-2")]),
        )
        .expect("refused");
        assert!(
            why.contains("pinned by NEXTGCORE_NF_INSTANCE_ID or NEXTGCORE_SMF_INSTANCE_ID,")
                && !why.contains("--nf-instance-id"),
            "{why}"
        );
        let valid = env(&[(
            "NEXTGCORE_SMF_INSTANCE_ID",
            "6b1d7e3c-0000-4000-8000-0000000005f0",
        )]);
        assert_eq!(
            refusal(
                "6b1d7e3c-0000-4000-8000-0000000005f0",
                NfType::Smf,
                false,
                valid
            ),
            None
        );
        assert_eq!(
            refusal(
                "54804518-4191-46B3-955C-AC631F953ED8",
                NfType::Amf,
                true,
                env(&[])
            ),
            None
        );
    }

    /// An empty pin must fall through rather than register this NF under "".
    /// A compose file with `NEXTGCORE_NF_INSTANCE_ID=` set but unfilled is the
    /// realistic way to hit this.
    #[test]
    fn an_empty_or_blank_seed_is_ignored() {
        assert!(!seed(""));
        assert!(!seed("   "));
    }

    /// #2413, TS 29.571 §5.3.2: the hexadecimal letters of an `NfInstanceId` "should be
    /// formatted as lower-case characters by the sender". A UUID pinned in upper or
    /// mixed case, by the flag, the any-NF variable, the per-type variable or its
    /// legacy name, is the lower-case UUID this NF registers and names itself by. A
    /// pin that is not a UUID keeps its spelling, so the refusal names it as pinned.
    #[test]
    fn an_upper_case_pin_is_used_in_lower_case_2413() {
        const UPPER: &str = "6F4C1C2E-1A2B-4C3D-9E8F-0A1B2C3D4E5F";
        const LOWER: &str = "6f4c1c2e-1a2b-4c3d-9e8f-0a1b2c3d4e5f";
        let cell = OnceLock::new();
        assert!(seed_in(&cell, &format!(" {UPPER} ")));
        assert_eq!(resolve_in(&cell, NfType::Smf), LOWER, "the flag");
        for (var, nf_type) in [
            (ANY_NF_INSTANCE_ID_ENV, NfType::Smf),
            ("NEXTGCORE_SMF_INSTANCE_ID", NfType::Smf),
            ("NEXTGCORE_MBSMF_INSTANCE_ID", NfType::Mbsmf),
        ] {
            let cell = OnceLock::new();
            let env = |k: &str| (k == var).then(|| "6f4C1C2E-1a2b-4C3D-9e8F-0A1B2C3D4E5F".into());
            assert_eq!(resolve_in_env(&cell, nf_type, env), LOWER, "{var}");
        }
        let cell = OnceLock::new();
        let env = |k: &str| (k == "NEXTGCORE_SMF_INSTANCE_ID").then(|| LOWER.to_string());
        assert_eq!(resolve_in_env(&cell, NfType::Smf, env), LOWER);
        for not_a_uuid in ["SMF-ONE", "6F4C1C2E-1A2B-1C3D-9E8F-0A1B2C3D4E5F"] {
            let cell = OnceLock::new();
            assert!(seed_in(&cell, not_a_uuid));
            assert_eq!(resolve_in(&cell, NfType::Smf), not_a_uuid);
            assert!(refusal(not_a_uuid, NfType::Smf, true, |_| None).is_some());
        }
    }

    /// The resolver is memoized, which is the property that dissolves the
    /// several-identities-per-process defect: two call sites cannot disagree.
    ///
    /// #2161: run against a cell of its own. It used to seed the process-wide
    /// cell, so any test that resolved it first (an `oauth` test building an
    /// outbound client calls [`nf_instance_id`]) made `seed` fail under some
    /// shuffle orders. The process-wide wiring is the one-line delegation in
    /// [`seed`] / [`nf_instance_id`]; `tests/nf_instance_id_from_env.rs` covers
    /// it in a process of its own.
    ///
    /// REVERT-VERIFIED: with `resolve_in` resolving into a fresh cell on every
    /// call instead of memoizing in `cell`, "the seeded pin must win over
    /// generation" fails.
    #[test]
    fn a_seeded_id_is_returned_to_every_caller_and_never_changes() {
        let cell = OnceLock::new();
        // A distinct literal, not a UUID, so a failure names this test rather
        // than looking like a plausible generated value.
        assert!(seed_in(&cell, "issue-187-memoization-probe"));
        // Both the type this was seeded "for" and a different one observe it:
        // there is one identity per process, not one per NF type.
        assert_eq!(
            resolve_in(&cell, NfType::Amf),
            "issue-187-memoization-probe",
            "the seeded pin must win over generation"
        );
        assert_eq!(
            resolve_in(&cell, NfType::Udm),
            "issue-187-memoization-probe",
            "a second call site must observe the SAME id -- this is the property that \
             makes a CCA subject equal the registered nfInstanceId"
        );
        // A later seed cannot move the identity out from under a party that has
        // already registered or verified against it.
        assert!(!seed_in(&cell, "issue-187-second-pin-must-lose"));
        assert_eq!(
            resolve_in(&cell, NfType::Amf),
            "issue-187-memoization-probe"
        );

        // Unseeded, the first resolution is generated once and then kept.
        let fresh = OnceLock::new();
        let first = resolve_in(&fresh, NfType::Smf).to_string();
        assert_eq!(resolve_in(&fresh, NfType::Amf), first);
        assert!(!seed_in(&fresh, "too-late"));
    }
}
