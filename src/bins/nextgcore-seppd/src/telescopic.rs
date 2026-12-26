//! `Nsepp_Telescopic_FQDN_Mapping` (TS 29.573 §5.4 / §6.3,
//! `TS29573_SeppTelescopicFqdnMapping.yaml`).
//!
//! The service an NF in **this** PLMN calls on its local SEPP when TLS between the
//! NF and the SEPP relies on a telescopic FQDN (TS 23.003 §28.5.2, TS 29.500
//! §6.1.4.3). It is the fallback path when `3gpp-Sbi-Target-apiRoot` forwarding is
//! not supported by a peer, and it did not exist here at all — there was no
//! `nsepp-telescopic/v1` route and no handler.
//!
//! Two procedures, one resource (`GET /mapping`), distinguished by which query
//! parameter is present:
//!
//! * **§5.4.2, `foreign-fqdn`** — an NF (typically the NRF or NSSF) needs to reach
//!   a NF in a foreign PLMN and must build a *flattened* telescopic FQDN for it.
//!   The SEPP answers with the single label to use plus its own domain, so the
//!   consumer forms `<telescopicLabel>.<seppDomain>`.
//! * **§5.4.3, `telescopic-label`** — a SEPP that received a request bearing a
//!   telescopic label it does not recognise asks a sibling SEPP whether *it* has a
//!   mapping. The clause's own wording — "determine if there is an **existing
//!   mapping**" — is why this side is a store lookup and can legitimately 404.
//!
//! # The label
//!
//! TS 23.003 §28.5.2 requires the foreign FQDN to be replaced by **one** label
//! (RFC 2818 wildcard certificates cover a single subdomain level only) and NOTE 1
//! says explicitly that *"how a SEPP constructs the label to replace the other PLMN
//! FQDN is implementation specific"*. There are two forms:
//!
//! * **The name itself** with `--` for each period, and `--p<port>` at the end for the
//!   authority of a URI with a port: `amf1--5gc--mnc001--mcc001--3gppnetwork--org`. TS
//!   33.501 §13.1.1.1 step 3 has the SEPP replace "the unique delimiter in the label
//!   with the period character". Nothing is stored, so another SEPP of the PLMN, or
//!   this one after a restart, knows the name too.
//! * **`tl` and the first 16 octets of its SHA-256 in hex** for a name that the first
//!   form cannot carry: one with `--` in it, or longer than a label. These are stored:
//!   those that an NF asked for in one bounded store, those from the messages of a peer
//!   SEPP in one for that peer, where a new one takes the place of the oldest.
//!
//! # In messages (`--telescopic-fqdn`)
//!
//! For NFs that do not use `3gpp-Sbi-Target-apiRoot`, seppd writes telescopic FQDNs
//! into what comes from another PLMN (TS 33.501 §13.1.1.1): the names in a discovery
//! answer, and the URIs in the body of a request, which are its callback URIs. A
//! telescopic FQDN as the target of a request is understood always.

use std::collections::{HashMap, VecDeque};
use std::sync::{OnceLock, RwLock};

use nextgcore_sbi::multipart;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// `TelescopicMapping` (`TS29573_SeppTelescopicFqdnMapping.yaml:76-86`). The schema
/// declares no `required` list, so every member is optional; which ones are
/// populated depends on the procedure (§5.4.2 vs §5.4.3).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelescopicMapping {
    /// The first label of the telescopic FQDN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telescopic_label: Option<String>,
    /// The local SEPP's domain, to be appended after the label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sepp_domain: Option<String>,
    /// The FQDN of the NF in the foreign PLMN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreign_fqdn: Option<String>,
}

/// Cap on stored label→FQDN mappings.
///
/// The store only exists to answer §5.4.3, and every entry is a permanent
/// derivation from a foreign FQDN some consumer asked about, so nothing ever
/// expires it. Unbounded, that is a memory leak driven by remote input. At the cap
/// new mappings are **not** stored and a warning is logged: §5.4.2 still returns a
/// usable telescopic FQDN (the label is a pure function of the input), and the only
/// loss is that a sibling SEPP's §5.4.3 lookup for that label answers 404 — which
/// is a response the procedure already defines.
pub const MAX_TELESCOPIC_MAPPINGS: usize = 8192;

/// The most names from the messages of one peer SEPP that are kept
/// ([`Writer::from_peer`]). The oldest gives way to a new one, so what a peer sends has an
/// effect on its own names only.
pub const MAX_NAMES_OF_A_PEER: usize = 1024;

/// Prefix on every label that is a hash. A DNS label must not start with a digit for
/// some resolvers and must not start with a hyphen at all, so the hex digest is
/// prefixed rather than used bare.
const LABEL_PREFIX: &str = "tl";

static MAPPINGS: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();

fn store() -> &'static RwLock<HashMap<String, String>> {
    MAPPINGS.get_or_init(|| RwLock::new(HashMap::new()))
}

/// The names from the messages of one peer, by label, and the labels in the order in which
/// they came.
#[derive(Default)]
struct PeerNames {
    names: HashMap<String, String>,
    order: VecDeque<String>,
}

/// By the peer's node ID: one entry for each peer that sent such a name.
static FROM_PEERS: OnceLock<RwLock<HashMap<u64, PeerNames>>> = OnceLock::new();

fn from_peers() -> &'static RwLock<HashMap<u64, PeerNames>> {
    FROM_PEERS.get_or_init(Default::default)
}

/// Keep `name`, from a message of `peer`, as what `label` stands for.
fn keep_name_of_peer(peer: u64, label: &str, name: &str) {
    let mut peers = from_peers().write().unwrap_or_else(|e| e.into_inner());
    let of_peer = peers.entry(peer).or_default();
    if of_peer.names.contains_key(label) {
        // In use still: the last one to go.
        of_peer.order.retain(|kept| kept != label);
    } else if of_peer.names.len() >= MAX_NAMES_OF_A_PEER {
        if let Some(oldest) = of_peer.order.pop_front() {
            of_peer.names.remove(&oldest);
        }
    }
    of_peer.names.insert(label.to_string(), name.to_string());
    of_peer.order.push_back(label.to_string());
}

/// The telescopic label for a foreign FQDN, or for the authority of a URI. Without its
/// own period and always the same for one name, in any case and with or without a
/// trailing dot.
pub fn label_for(foreign_fqdn: &str) -> String {
    let normalised = normalise_fqdn(foreign_fqdn);
    written_label(&normalised).unwrap_or_else(|| hashed_label(&normalised))
}

/// The longest DNS label.
const MAX_LABEL: usize = 63;

/// The label that has the name in it, if one can: `None` for a name that would not
/// come back from it.
fn written_label(authority: &str) -> Option<String> {
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port.parse::<u16>().ok()?)),
        None => (authority, None),
    };
    let plain = |label: &str| {
        !label.is_empty()
            && !label.contains("--")
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let last = host.rsplit('.').next()?;
    if !host.contains('.')
        || !host.split('.').all(plain)
        || !host.starts_with(|c: char| c.is_ascii_lowercase())
        || !last.bytes().all(|b| b.is_ascii_lowercase())
    {
        return None;
    }
    let mut label = host.replace('.', "--");
    if let Some(port) = port {
        label.push_str(&format!("--p{port}"));
    }
    (label.len() <= MAX_LABEL).then_some(label)
}

/// The name in a [`written_label`].
fn name_in(label: &str) -> Option<String> {
    let mut authority = label.replace("--", ".");
    let last = authority.rfind('.')?;
    if let Some(port) = authority[last + 1..].strip_prefix('p') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            authority = format!("{}:{port}", &authority[..last]);
        }
    }
    (written_label(&authority)? == label).then_some(authority)
}

fn hashed_label(normalised: &str) -> String {
    let digest = Sha256::digest(normalised.as_bytes());
    let mut label = String::with_capacity(LABEL_PREFIX.len() + 32);
    label.push_str(LABEL_PREFIX);
    for byte in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(label, "{byte:02x}");
    }
    label
}

/// Lower-case and drop a trailing root dot. See [`label_for`].
fn normalise_fqdn(fqdn: &str) -> String {
    fqdn.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// §5.4.2: derive the telescopic label for `foreign_fqdn` and remember it so a
/// §5.4.3 lookup can reverse it. `sepp_domain` is the local SEPP's own FQDN.
///
/// Returns the mapping to answer with. Storing is best-effort — see
/// [`MAX_TELESCOPIC_MAPPINGS`].
pub fn map_foreign_fqdn(foreign_fqdn: &str, sepp_domain: &str) -> TelescopicMapping {
    let normalised = normalise_fqdn(foreign_fqdn);
    let label = label_for(&normalised);
    if name_in(&label).is_some() {
        // It has the name in it.
    } else if let Ok(mut map) = store().write() {
        match map.get(&label) {
            // Already known: nothing to do, and re-inserting must not count
            // against the cap.
            Some(existing) if *existing == normalised => {}
            Some(_) => {
                // 128 bits of digest; reaching here means either a genuine
                // collision or a bug. Either way the stored mapping is the one a
                // sibling SEPP may already have handed out, so it is NOT replaced.
                log::error!("telescopic label collision on [{label}]: the first FQDN is kept");
            }
            None if map.len() >= MAX_TELESCOPIC_MAPPINGS => {
                log::warn!(
                    "telescopic mapping store full ({MAX_TELESCOPIC_MAPPINGS}); not storing \
                     [{label}], so a reverse lookup for it will 404"
                );
            }
            None => {
                map.insert(label.clone(), normalised.clone());
            }
        }
    }
    TelescopicMapping {
        telescopic_label: Some(label),
        sepp_domain: Some(sepp_domain.to_string()),
        foreign_fqdn: Some(normalised),
    }
}

/// §5.4.3: the foreign FQDN a previously-issued `label` stands for, if this SEPP
/// issued it. `None` is the procedure's own "no existing mapping" answer.
pub fn resolve_label(label: &str) -> Option<String> {
    let label = label.trim().to_ascii_lowercase();
    name_in(&label)
        .or_else(|| store().read().ok()?.get(&label).cloned())
        .or_else(|| {
            let peers = from_peers().read().unwrap_or_else(|e| e.into_inner());
            peers.values().find_map(|p| p.names.get(&label).cloned())
        })
}

/// What the target of a request is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// No telescopic FQDN of this SEPP.
    Plain,
    /// The apiRoot of the NF that the telescopic FQDN stands for.
    Original(String),
    /// A name under the domain of this SEPP with a label that nobody mapped.
    Unknown,
}

/// What `api_root` stands for at the SEPP with the FQDN `sepp`. Its port counts unless
/// the label has one, as that of a URI does.
pub fn resolve_target(api_root: &str, sepp: &str) -> Target {
    let Some((scheme, rest)) = api_root.trim().split_once("://") else {
        return Target::Plain;
    };
    let at = rest.find('/').unwrap_or(rest.len());
    let (authority, prefix) = rest.split_at(at);
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let host = normalise_fqdn(host);
    let sepp = normalise_fqdn(sepp);
    let label = host
        .strip_suffix(&sepp)
        .and_then(|label| label.strip_suffix('.'))
        .filter(|label| !sepp.is_empty() && !label.contains('.'));
    let Some(label) = label else {
        return Target::Plain;
    };
    match (resolve_label(label), port) {
        (None, _) => Target::Unknown,
        (Some(name), Some(port)) if !name.contains(':') => {
            Target::Original(format!("{scheme}://{name}:{port}{prefix}"))
        }
        (Some(name), _) => Target::Original(format!("{scheme}://{name}{prefix}")),
    }
}

/// Writes telescopic FQDNs of this SEPP for the names of other PLMNs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writer {
    /// The FQDN of this SEPP.
    pub sepp: String,
    /// The port where the NFs of this PLMN reach it.
    pub port: u16,
    /// The node ID of the peer SEPP that sent the message.
    pub from_peer: u64,
}

impl Writer {
    /// The telescopic FQDN of `authority`.
    fn name_for(&self, authority: &str) -> String {
        let name = normalise_fqdn(authority);
        let label = label_for(&name);
        if name_in(&label).is_none() {
            keep_name_of_peer(self.from_peer, &label, &name);
        }
        format!("{label}.{}", normalise_fqdn(&self.sepp))
    }

    /// `uri` at this SEPP, when it is absolute and at an FQDN that `is_foreign`.
    fn uri(&self, uri: &str, is_foreign: &impl Fn(&str) -> bool) -> Option<String> {
        let (scheme, rest) = uri.split_once("://")?;
        let port = match scheme.to_ascii_lowercase().as_str() {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (authority, port),
        };
        if !is_foreign(host) {
            return None;
        }
        // With its port, as that of the new URI is the one of this SEPP.
        let name = self.name_for(&format!("{}:{port}", normalise_fqdn(host)));
        Some(format!("{scheme}://{name}:{}{path}", self.port))
    }

    /// Replace every foreign name in `json`: in URIs, and in the FQDN attributes of an NF
    /// profile (TS 29.510 §6.1.6.2.2, §6.1.6.2.3). How many there were.
    pub fn rewrite(&self, json: &mut Value, is_foreign: &impl Fn(&str) -> bool) -> usize {
        match json {
            Value::String(text) => match self.uri(text, is_foreign) {
                Some(new) => {
                    *text = new;
                    1
                }
                None => 0,
            },
            Value::Array(items) => items.iter_mut().map(|v| self.rewrite(v, is_foreign)).sum(),
            Value::Object(members) => members
                .iter_mut()
                .map(|(key, value)| match value {
                    Value::String(name)
                        if matches!(key.as_str(), "fqdn" | "interPlmnFqdn") && is_foreign(name) =>
                    {
                        *name = self.name_for(name);
                        1
                    }
                    value => self.rewrite(value, is_foreign),
                })
                .sum(),
            _ => 0,
        }
    }

    /// [`Self::rewrite`] for a body of `content_type`: JSON of any kind, or the JSON part of
    /// a `multipart/related` one. `None` when nothing in it changes; else the body with
    /// its `Content-Type`.
    pub fn rewrite_body(
        &self,
        content_type: &str,
        body: &[u8],
        is_foreign: &impl Fn(&str) -> bool,
    ) -> Option<(String, Vec<u8>)> {
        change_json(content_type, body, |json| self.rewrite(json, is_foreign))
    }
}

/// A body of `content_type` with its JSON changed by `change`, which returns how many
/// changes it made: JSON of any kind, or the JSON part of a `multipart/related` body. `None`
/// without a change; else the body with its `Content-Type`.
pub(crate) fn change_json(
    content_type: &str,
    body: &[u8],
    change: impl FnOnce(&mut Value) -> usize,
) -> Option<(String, Vec<u8>)> {
    let changed = |text: &[u8]| {
        let mut json: Value = serde_json::from_slice(text).ok()?;
        (change(&mut json) > 0).then(|| json.to_string())
    };
    if multipart::is_multipart_related(content_type) {
        let message = multipart::decode(content_type, body).ok()?;
        let json = changed(message.json?.as_bytes())?;
        let boundary = multipart::generate_boundary();
        return Some((
            multipart::content_type_with_boundary(&boundary),
            multipart::encode(Some(&json), &message.parts, &boundary),
        ));
    }
    let media_type = content_type.split(';').next()?.trim().to_ascii_lowercase();
    if !media_type.ends_with("json") {
        return None;
    }
    Some((content_type.to_string(), changed(body)?.into_bytes()))
}

/// Number of stored mappings (diagnostics and tests).
pub fn mapping_count() -> usize {
    store().read().map(|m| m.len()).unwrap_or(0)
}

/// Drop every stored mapping. Test support; also the honest thing to call if the
/// local SEPP domain ever changes, since every issued telescopic FQDN was formed
/// against the old one.
pub fn clear_mappings() {
    if let Ok(mut map) = store().write() {
        map.clear();
    }
    let mut peers = from_peers().write().unwrap_or_else(|e| e.into_inner());
    peers.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes tests that touch the process-global mapping store, on the
    /// crate's ONE test lock (#1870). This used to be a `STORE_LOCK` of its own,
    /// while `n32_server`'s telescopic tests cleared the same store under
    /// `context::lock_global_test_state()`: two locks for one global, so a clear
    /// there could land between a store and a lookup here.
    fn lock() -> std::sync::MutexGuard<'static, ()> {
        crate::context::lock_global_test_state()
    }

    /// #1870: the store's test lock IS the crate's global test lock, so a test
    /// holding it excludes `n32_server`'s telescopic tests too.
    #[test]
    fn the_store_lock_is_the_crate_test_lock_1870() {
        let _g = lock();
        assert!(
            matches!(
                crate::context::GLOBAL_TEST_LOCK.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ),
            "holding the telescopic lock must hold context::GLOBAL_TEST_LOCK"
        );
    }

    /// The label is one legal DNS label, whatever the input FQDN looks like — the
    /// whole point of "flattening" per TS 23.003 §28.5.2.
    #[test]
    fn the_label_is_always_a_single_legal_dns_label() {
        for fqdn in [
            "nrf.5gc.mnc001.mcc001.3gppnetwork.org",
            "a",
            "nf-with-hyphens.and.many.dots.example.com",
            &"x".repeat(200),
        ] {
            let label = label_for(fqdn);
            assert!(
                !label.contains('.'),
                "a telescopic label must be a SINGLE label; got {label}"
            );
            assert!(
                label.len() <= 63,
                "a DNS label is at most 63 octets; got {} for {fqdn}",
                label.len()
            );
            assert!(
                label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "label must be a legal hostname label; got {label}"
            );
            assert!(
                label.starts_with(|c: char| c.is_ascii_alphabetic()),
                "label must start with a letter; got {label}"
            );
        }
    }

    /// Deterministic, and case/trailing-dot insensitive: the same NF must never get
    /// two labels, or a sibling SEPP's reverse lookup fails for a mapping this SEPP
    /// really did issue.
    #[test]
    fn the_label_is_deterministic_and_fqdn_case_insensitive() {
        let a = label_for("nrf.example.com");
        assert_eq!(a, label_for("nrf.example.com"));
        assert_eq!(a, label_for("NRF.Example.COM"));
        assert_eq!(a, label_for("nrf.example.com."));
        assert_eq!(a, label_for("  nrf.example.com  "));
        assert_ne!(a, label_for("nssf.example.com"));
    }

    /// §5.4.2 then §5.4.3: the label handed out is the label that reverses.
    #[test]
    fn a_mapped_fqdn_reverses_through_its_label() {
        let _g = lock();
        clear_mappings();
        let mapping = map_foreign_fqdn("NRF.Foreign.Example.Com", "sepp.local.example.com");
        let label = mapping.telescopic_label.clone().expect("label");
        assert_eq!(
            mapping.sepp_domain.as_deref(),
            Some("sepp.local.example.com")
        );
        assert_eq!(
            mapping.foreign_fqdn.as_deref(),
            Some("nrf.foreign.example.com")
        );
        assert_eq!(
            resolve_label(&label).as_deref(),
            Some("nrf.foreign.example.com")
        );
        // An unissued label has no mapping — §5.4.3's own 404 case.
        assert_eq!(resolve_label("tldeadbeefdeadbeefdeadbeefdeadbeef"), None);

        // Idempotent: mapping the same FQDN again neither changes the label nor
        // grows the store.
        let before = mapping_count();
        let again = map_foreign_fqdn("nrf.foreign.example.com", "sepp.local.example.com");
        assert_eq!(again.telescopic_label, mapping.telescopic_label);
        assert_eq!(mapping_count(), before);
        clear_mappings();
    }

    const SEPP: &str = "sepp.5gc.mnc070.mcc999.3gppnetwork.org";
    const AMF: &str = "amf1.5gc.mnc001.mcc001.3gppnetwork.org";

    #[test]
    fn a_label_has_the_name_in_it_or_is_stored() {
        let _g = lock();
        clear_mappings();
        let long = format!("{}.{AMF}", "x".repeat(40));
        let odd = [
            "a--b.example.org",
            "1.example.org",
            "nf.example.p80",
            "nf-.example.org",
            &long,
        ];
        for (name, stored) in [
            (AMF, false),
            ("nrf.example.org:8443", false),
            ("nf-1.example.org", false),
        ]
        .into_iter()
        .chain(odd.map(|name| (name, true)))
        {
            clear_mappings();
            let label = map_foreign_fqdn(name, SEPP).telescopic_label.unwrap();
            assert!(label.len() <= MAX_LABEL && !label.contains('.'), "{label}");
            assert_eq!(resolve_label(&label.to_uppercase()).as_deref(), Some(name));
            assert_eq!(mapping_count(), usize::from(stored), "{name}");
        }
        clear_mappings();
        // A label that this SEPP would not have made is nobody's.
        for label in [
            "",
            "--",
            "a--",
            "a---b--org",
            "nf--org--p99999",
            "nf--org--p080",
            "tl00",
        ] {
            assert_eq!(resolve_label(label), None, "{label:?}");
        }
    }

    #[test]
    fn a_target_under_the_domain_of_the_sepp_stands_for_another() {
        let _g = lock();
        let bare = label_for(AMF);
        let with_port = label_for(&format!("{AMF}:8443"));
        let original = |text: String| Target::Original(text);
        for (target, want) in [
            (
                format!("https://{bare}.{SEPP}"),
                original(format!("https://{AMF}")),
            ),
            (
                format!("https://{bare}.{}.:7443/p", SEPP.to_uppercase()),
                original(format!("https://{AMF}:7443/p")),
            ),
            (
                format!("https://{with_port}.{SEPP}:7777"),
                original(format!("https://{AMF}:8443")),
            ),
            (format!("https://nobody.{SEPP}"), Target::Unknown),
            (format!("https://{bare}.x.{SEPP}"), Target::Plain),
            (format!("https://{SEPP}"), Target::Plain),
            (format!("https://x{SEPP}"), Target::Plain),
            (format!("https://{AMF}"), Target::Plain),
            (bare.clone(), Target::Plain),
        ] {
            assert_eq!(resolve_target(&target, SEPP), want, "{target}");
        }
        assert_eq!(resolve_target("https://a.b", ""), Target::Plain);
    }

    /// A peer that sends any number of names has an effect on its own ones only.
    #[test]
    fn the_names_of_one_peer_take_no_room_of_another() {
        let _g = lock();
        clear_mappings();
        let writer = |from_peer| Writer {
            sepp: SEPP.to_string(),
            port: 7777,
            from_peer,
        };
        let name = |n: usize| format!("a--{n}.{AMF}");
        let known = |fqdn: &str| resolve_label(fqdn.split('.').next().unwrap());
        let of_two = writer(2).name_for("b--1.example.org");
        let asked = map_foreign_fqdn("c--1.example.org", SEPP);
        let one = writer(1);
        let first = one.name_for(&name(0));
        let second = one.name_for(&name(1));
        for n in 2..MAX_NAMES_OF_A_PEER {
            one.name_for(&name(n));
        }
        // All fit. The first one is in use again, so the second one is the oldest.
        assert_eq!(known(&second), Some(name(1)));
        assert_eq!(one.name_for(&name(0)), first);
        let new = one.name_for(&name(MAX_NAMES_OF_A_PEER));
        assert_eq!(known(&new), Some(name(MAX_NAMES_OF_A_PEER)));
        assert_eq!(known(&second), None);
        assert_eq!(known(&first), Some(name(0)));
        for n in 0..2 * MAX_NAMES_OF_A_PEER {
            one.name_for(&format!("d--{n}.example.org"));
        }
        {
            let peers = from_peers().read().unwrap();
            assert_eq!(peers[&1].names.len(), MAX_NAMES_OF_A_PEER);
            assert_eq!(peers[&1].order.len(), MAX_NAMES_OF_A_PEER);
        }
        assert_eq!(known(&of_two).as_deref(), Some("b--1.example.org"));
        let asked = asked.telescopic_label.unwrap();
        assert_eq!(resolve_label(&asked).as_deref(), Some("c--1.example.org"));
        assert_eq!(mapping_count(), 1, "messages use no room of the service");
        clear_mappings();
    }

    #[test]
    fn foreign_names_in_a_body_become_telescopic() {
        let _g = lock();
        let writer = Writer {
            sepp: SEPP.to_string(),
            port: 7777,
            from_peer: 1,
        };
        let foreign = |host: &str| {
            host.to_ascii_lowercase()
                .ends_with(".mcc001.3gppnetwork.org")
        };
        let at = |port: u16| format!("{}.{SEPP}:7777", label_for(&format!("{AMF}:{port}")));
        let body = serde_json::json!({
            "callbackReference": format!("https://{AMF}/cb?x=1"),
            "list": [{ "uri": format!("http://{AMF}:8080") }, "https://amf.home.example/cb", 7],
            "text": AMF,
            "fqdn": AMF,
            "bad": format!("https://{AMF}:x/"),
        });
        let (kind, new) = writer
            .rewrite_body(
                "application/json; charset=utf-8",
                body.to_string().as_bytes(),
                &foreign,
            )
            .unwrap();
        assert_eq!(kind, "application/json; charset=utf-8");
        assert_eq!(
            serde_json::from_slice::<Value>(&new).unwrap(),
            serde_json::json!({
                "callbackReference": format!("https://{}/cb?x=1", at(443)),
                "list": [{ "uri": format!("http://{}", at(8080)) }, "https://amf.home.example/cb", 7],
                "text": AMF,
                "fqdn": format!("{}.{SEPP}", label_for(AMF)),
                "bad": format!("https://{AMF}:x/"),
            })
        );
        // A second pass finds nothing more, and other bodies stay as they are.
        assert_eq!(
            writer.rewrite_body("application/json", &new, &foreign),
            None
        );
        for (kind, text) in [
            ("application/json", "{\"a\": 1.10}".to_string()),
            ("application/json", format!("{{\"a\": \"https://{AMF}/\"")),
            ("text/plain", body.to_string()),
            ("multipart/related", body.to_string()),
        ] {
            assert_eq!(
                writer.rewrite_body(kind, text.as_bytes(), &foreign),
                None,
                "{kind} {text}"
            );
        }

        let part = nextgcore_sbi::message::SbiPart {
            content_id: Some("n1".to_string()),
            content_type: Some("application/vnd.3gpp.5gnas".to_string()),
            data: vec![0, 255, 13, 10].into(),
        };
        let json = format!("{{\"vsmfPduSessionUri\":\"https://{AMF}/x\"}}");
        let body = multipart::encode(Some(&json), std::slice::from_ref(&part), "b");
        let (kind, new) = writer
            .rewrite_body("multipart/related; boundary=b", &body, &foreign)
            .unwrap();
        let message = multipart::decode(&kind, &new).unwrap();
        assert_eq!(
            message.json.unwrap(),
            format!("{{\"vsmfPduSessionUri\":\"https://{}/x\"}}", at(443))
        );
        assert_eq!(message.parts[0].data, part.data);
        assert_eq!(message.parts[0].content_id, part.content_id);
    }
}
