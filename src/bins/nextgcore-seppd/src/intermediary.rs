//! Roaming intermediaries (RIs) that may change N32-f messages in PRINS mode
//! (TS 33.501 §13.2.3.4, §13.2.4.5 to §13.2.4.7).
//!
//! The operator names the RI of its own side for each peer SEPP, with its keys and the
//! IEs it may change (`--peer-intermediary`). The parameter exchange tells the peer, and
//! gives this SEPP the same about the RI of the other side. An RI changes the part of a
//! message that is in the clear, never an encrypted value.

use std::collections::{BTreeSet, HashMap};

use serde::Deserialize;

use crate::context::normalized_sepp_fqdn;
use crate::n32c_handler::{
    verifying_keys_of, ApiIeMapping, ApiSignature, IeInfo, IpxProviderSecInfo, N32fDirection,
    ProtectionPolicy,
};
use crate::prins::{
    DataToIntegrityProtectBlock, EncodedHttpHeaderValue, HttpHeader, IeLocation,
    N32fPayloadElement, VerifyingKeys,
};
use crate::protection_policy::is_mandatory;

/// How many changes one message can have.
pub(crate) const MAX_OPERATIONS: usize = 256;

/// The file of `--peer-intermediary`. It has public keys only.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    /// The domain of the RI operator on the side of this SEPP: the first one that a
    /// message to the peer SEPP comes to.
    operator: Option<String>,
    /// The nodes of that operator, with the keys they sign with.
    #[serde(default)]
    nodes: Vec<IpxProviderSecInfo>,
    /// The IEs that they may change.
    #[serde(default)]
    modifiable: Vec<ApiIeMapping>,
    /// Nodes on the side of the peer SEPP. These keys are used, whatever the peer
    /// SEPP lists for the same nodes.
    #[serde(default)]
    peer_nodes: Vec<IpxProviderSecInfo>,
    /// The IEs that the operators agreed the nodes on the side of the peer SEPP may change.
    /// Only compared with the policy of the peer SEPP.
    peer_modifiable: Option<Vec<ApiIeMapping>>,
}

/// What the operator configured about the RIs between this SEPP and one peer.
#[derive(Debug, Clone, Default)]
pub struct Intermediaries {
    /// The RI operator on the side of this SEPP.
    pub operator: Option<String>,
    /// Its nodes, as the peer SEPP gets them.
    pub nodes: Vec<IpxProviderSecInfo>,
    /// The keys of `nodes`.
    pub keys: VerifyingKeys,
    /// What `nodes` may change, each IE with `isModifiable`.
    pub modifiable: Vec<ApiIeMapping>,
    /// The configured keys of nodes on the side of the peer SEPP.
    pub peer_keys: VerifyingKeys,
    /// The agreed modification policy of the peer SEPP, if it is configured.
    pub peer_modifiable: Option<Vec<ApiIeMapping>>,
}

impl Intermediaries {
    /// The settings in `text`, for peer SEPP `peer`. An error for anything that would
    /// have no effect.
    pub fn parse(peer: &str, text: &str) -> Result<Self, String> {
        let input: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let settings = Settings::deserialize(&input).map_err(|e| e.to_string())?;
        for (name, known) in [
            ("nodes", serde_json::to_value(&settings.nodes)),
            ("peerNodes", serde_json::to_value(&settings.peer_nodes)),
            ("modifiable", serde_json::to_value(&settings.modifiable)),
            (
                "peerModifiable",
                serde_json::to_value(&settings.peer_modifiable),
            ),
        ] {
            let known = known.map_err(|e| e.to_string())?;
            if let Some(unknown) = input.get(name).and_then(|list| unknown_in(list, &known)) {
                return Err(format!("{name} has an unknown member {unknown:?}"));
            }
        }
        let keys = verifying_keys_of(peer, Some(&settings.nodes))?;
        let peer_keys = verifying_keys_of(peer, Some(&settings.peer_nodes))?;
        for (list, keys) in [(&settings.nodes, &keys), (&settings.peer_nodes, &peer_keys)] {
            for node in list {
                let id = &node.ipx_provider_id;
                if !keys.contains_key(&normalized_sepp_fqdn(id)) {
                    return Err(format!("{id:?} has no key and no certificate"));
                }
            }
        }
        let operator = settings.operator.as_deref().map(normalized_sepp_fqdn);
        match &operator {
            Some(operator) if !is_domain(operator) => {
                return Err(format!("operator {operator:?} is no domain name"));
            }
            Some(_) if keys.is_empty() => return Err("the operator has no nodes".to_string()),
            None if !settings.nodes.is_empty() || !settings.modifiable.is_empty() => {
                return Err("nodes and modifiable need an operator".to_string());
            }
            None if peer_keys.is_empty() && settings.peer_modifiable.is_none() => {
                return Err("there is nothing in it".to_string());
            }
            _ => {}
        }
        let of_operator = |id: &String| operator.as_ref().is_some_and(|o| is_node_of(id, o));
        if let Some(id) = keys.keys().find(|id| !of_operator(id)) {
            return Err(format!("node {id:?} is not in the domain of the operator"));
        }
        if let Some(id) = peer_keys.keys().find(|id| of_operator(id)) {
            return Err(format!(
                "{id:?} in peerNodes is in the domain of the operator"
            ));
        }
        let mut modifiable = settings.modifiable;
        for ie in modifiable.iter_mut().flat_map(|api| &mut api.ie_list) {
            check_modifiable(ie)?;
            ie.is_modifiable = Some(true);
            ie.is_modifiable_by_ipx = None;
        }
        let mut peer_modifiable = settings.peer_modifiable;
        let of_peer = peer_modifiable.iter_mut().flatten();
        for ie in of_peer.flat_map(|api| &mut api.ie_list) {
            check_modifiable(ie)?;
            if ie.is_modifiable_by_ipx.is_none() {
                ie.is_modifiable = Some(true);
            }
        }
        Ok(Self {
            operator,
            nodes: settings.nodes,
            keys,
            modifiable,
            peer_keys,
            peer_modifiable,
        })
    }

    /// How the modification policy of the peer SEPP, whose IEs are `exchanged`
    /// ([`modifiable_ies`]), differs from the agreed one (TS 33.501 §13.2.3.6). `None` if
    /// it does not, or if none is configured.
    pub fn peer_policy_mismatch(&self, exchanged: &[ApiIeMapping]) -> Option<String> {
        let agreed = permissions(self.peer_modifiable.as_ref()?);
        let exchanged = permissions(exchanged);
        let texts: Vec<String> = [
            ("only configured", agreed.difference(&exchanged)),
            ("only in its policy", exchanged.difference(&agreed)),
        ]
        .into_iter()
        .filter_map(|(what, entries)| {
            let entries: Vec<_> = entries.collect();
            let mut texts: Vec<String> = entries
                .iter()
                .take(MAX_LOGGED)
                .map(|entry| entry.to_string())
                .collect();
            if entries.len() > MAX_LOGGED {
                texts.push(format!("and {} more", entries.len() - MAX_LOGGED));
            }
            (!texts.is_empty()).then(|| format!("{what}: {}", texts.join(", ")))
        })
        .collect();
        (!texts.is_empty()).then(|| texts.join("; "))
    }

    /// The keys for the nodes on the side of peer SEPP `peer`, which listed
    /// `exchanged`. A configured key is never replaced, and the peer SEPP cannot name
    /// a node of this side.
    pub fn keys_of_peer(&self, peer: &str, exchanged: VerifyingKeys) -> VerifyingKeys {
        let mut keys = self.peer_keys.clone();
        for (id, listed) in exchanged {
            let own = self.operator.as_ref().is_some_and(|o| is_node_of(&id, o));
            let configured = keys.get(&id).or_else(|| self.keys.get(&id));
            if own || configured.is_some() {
                if configured != Some(&listed) {
                    log::warn!(
                        "[{peer}] the keys that the peer SEPP lists for the intermediary [{}] are \
                         not used: --peer-intermediary has others",
                        crate::prins::logged_fqdn(&id)
                    );
                }
                continue;
            }
            keys.insert(id, listed);
        }
        keys
    }
}

/// How many entries of each kind [`Intermediaries::peer_policy_mismatch`] names, and how
/// many characters of a text of the peer SEPP.
const MAX_LOGGED: usize = 8;
const MAX_LOGGED_TEXT: usize = 100;

/// One IE that intermediaries may change, in requests or in answers.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Permission {
    method: String,
    /// The URI or the callback.
    operation: String,
    location: &'static str,
    name: String,
    in_answer: bool,
    /// Whether every operator may, and the operators for which it is the other way round.
    all: bool,
    others: BTreeSet<String>,
}

impl std::fmt::Display for Permission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The peer SEPP wrote it, so no control character gets into the log.
        let text = |text: &str| -> String {
            let text: String = text.chars().take(MAX_LOGGED_TEXT).collect();
            text.escape_debug().to_string()
        };
        write!(
            f,
            "{} {} {} {} {}",
            text(&self.method),
            text(&self.operation),
            if self.in_answer { "answer" } else { "request" },
            self.location,
            text(&self.name)
        )?;
        if !self.others.is_empty() {
            let kind = if self.all { "all but" } else { "only" };
            let others: Vec<&str> = self.others.iter().map(String::as_str).collect();
            write!(f, " ({kind} {})", text(&others.join(" ")))?;
        }
        Ok(())
    }
}

/// What `list` permits, without the order and the grouping of its entries.
fn permissions(list: &[ApiIeMapping]) -> BTreeSet<Permission> {
    let mut permissions = BTreeSet::new();
    for (api, ie) in list
        .iter()
        .flat_map(|api| api.ie_list.iter().map(move |ie| (api, ie)))
    {
        let all = ie.is_modifiable == Some(true);
        let others: BTreeSet<String> = ie
            .is_modifiable_by_ipx
            .iter()
            .flatten()
            .filter(|(_, may)| **may != all)
            .map(|(id, _)| normalized_sepp_fqdn(id))
            .collect();
        if !all && others.is_empty() {
            continue;
        }
        for (name, in_answer) in [(&ie.req_ie, false), (&ie.rsp_ie, true)] {
            let Some(name) = name else { continue };
            permissions.insert(Permission {
                method: api.api_method.to_ascii_uppercase(),
                operation: match &api.api_signature {
                    ApiSignature::Uri(uri) => uri.clone(),
                    ApiSignature::Callback { callback_type } => callback_type.clone(),
                },
                location: match ie.ie_loc {
                    IeLocation::Header => "header",
                    IeLocation::Body => "body",
                    IeLocation::MultipartBinary => "binary part",
                    _ => "URI",
                },
                name: match ie.ie_loc {
                    IeLocation::Header => name.to_ascii_lowercase(),
                    _ => name.clone(),
                },
                in_answer,
                all,
                others: others.clone(),
            });
        }
    }
    permissions
}

/// Whether intermediaries can change `ie` at all.
fn check_modifiable(ie: &IeInfo) -> Result<(), String> {
    let name = ie.req_ie.as_ref().or(ie.rsp_ie.as_ref());
    let name = name.ok_or("an IE without reqIe and rspIe")?;
    let location = matches!(
        ie.ie_loc,
        IeLocation::Header | IeLocation::Body | IeLocation::MultipartBinary
    );
    if !location {
        return Err(format!(
            "{name:?}: only headers and the body can be changed"
        ));
    }
    if is_mandatory(&ie.ie_type) {
        return Err(format!("{name:?} has a type that is always encrypted"));
    }
    Ok(())
}

/// The first member of `input` that is not in `known`, which was read from it. The types
/// of N32-c ignore such a member, but in a setting it is a mistake.
fn unknown_in(input: &serde_json::Value, known: &serde_json::Value) -> Option<String> {
    use serde_json::Value::{Array, Object};
    match (input, known) {
        (Object(input), Object(known)) => input
            .iter()
            .filter(|(_, value)| !value.is_null())
            .find_map(|(name, value)| match known.get(name) {
                Some(known) => unknown_in(value, known),
                None => Some(name.clone()),
            }),
        (Array(input), Array(known)) => {
            let mut both = input.iter().zip(known);
            both.find_map(|(input, known)| unknown_in(input, known))
        }
        _ => None,
    }
}

/// Whether `name` is a domain name of several labels.
fn is_domain(name: &str) -> bool {
    let label =
        |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    name.contains('.') && name.split('.').all(label)
}

/// Whether RI node `id` belongs to `operator`, whose name is the domain of its nodes
/// (TS 29.573 Table 6.2.5.2.10-1, NOTE). Both are normalized.
pub(crate) fn is_node_of(id: &str, operator: &str) -> bool {
    id.strip_suffix(operator)
        .is_some_and(|node| !operator.is_empty() && (node.is_empty() || node.ends_with('.')))
}

/// The IEs of the policy of the peer SEPP that the RIs on its side may change.
pub fn modifiable_ies(policy: Option<&ProtectionPolicy>) -> Vec<ApiIeMapping> {
    let flagged = |ie: &&IeInfo| {
        !is_mandatory(&ie.ie_type)
            && (ie.is_modifiable == Some(true)
                || ie
                    .is_modifiable_by_ipx
                    .iter()
                    .flatten()
                    .any(|(_, may)| *may))
    };
    policy
        .into_iter()
        .flat_map(|policy| &policy.api_ie_mapping_list)
        .map(|api| ApiIeMapping {
            ie_list: api.ie_list.iter().filter(flagged).cloned().collect(),
            ..api.clone()
        })
        .filter(|api| !api.ie_list.is_empty())
        .collect()
}

/// The service operation of a message. The answer has it from its request.
#[derive(Debug, Clone)]
pub struct ApiCall {
    method: String,
    path: String,
    callback: Option<String>,
}

impl ApiCall {
    /// Of a request; `None` for an answer.
    pub fn of(message: &DataToIntegrityProtectBlock) -> Option<Self> {
        let line = message.request_line.as_ref()?;
        let callback = message.headers.iter().find_map(|h| match &h.value {
            EncodedHttpHeaderValue::Plain(value)
                if h.header.eq_ignore_ascii_case("3gpp-Sbi-Callback") =>
            {
                let name = value.split(';').next().unwrap_or_default();
                Some(name.trim().trim_matches('"').to_string())
            }
            _ => None,
        });
        Some(Self {
            method: line.method.clone(),
            path: line.path.clone(),
            callback,
        })
    }

    /// Whether `api` is for this operation. The apiRoot can have a prefix.
    fn is(&self, api: &ApiIeMapping) -> bool {
        if !self.method.eq_ignore_ascii_case(&api.api_method) {
            return false;
        }
        match (&api.api_signature, &self.callback) {
            (ApiSignature::Callback { callback_type }, Some(name)) => callback_type == name,
            (ApiSignature::Uri(uri), None) => {
                let Some(uri) = uri.strip_prefix("{apiRoot}/") else {
                    return false;
                };
                let variable = |s: &str| s.starts_with('{') && s.ends_with('}');
                let mut path = self.path.rsplit('/');
                uri.rsplit('/')
                    .all(|want| path.next().is_some_and(|got| variable(want) || want == got))
            }
            _ => false,
        }
    }
}

/// Whether `list` lets the RIs of `operator` change the IE `name`. An entry for an
/// array or a map is for all that is in it.
pub(crate) fn may_change(
    list: &[ApiIeMapping],
    operator: &str,
    call: Option<&ApiCall>,
    direction: N32fDirection,
    (location, name): (IeLocation, &str),
) -> bool {
    let Some(call) = call else { return false };
    list.iter()
        .filter(|api| call.is(api))
        .flat_map(|api| &api.ie_list)
        .any(|ie| {
            let by_name = ie.is_modifiable_by_ipx.iter().flatten();
            let by_name = by_name
                .filter(|(id, _)| normalized_sepp_fqdn(id) == operator)
                .map(|(_, may)| *may)
                .next();
            let listed = match direction {
                N32fDirection::Request => &ie.req_ie,
                N32fDirection::Response => &ie.rsp_ie,
            };
            ie.ie_loc == location
                && by_name.or(ie.is_modifiable) == Some(true)
                && listed.as_ref().is_some_and(|listed| match location {
                    IeLocation::Header => listed.eq_ignore_ascii_case(name),
                    _ => name
                        .strip_prefix(listed.as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
                })
        })
}

/// Why a change is not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChangeError {
    /// The policy does not have the IE.
    NotPermitted,
    /// It cannot be applied, for this reason.
    Invalid(&'static str),
}

/// Apply one JSON Patch operation of an RI (RFC 6902) to the clear part of a message
/// (TS 29.573 §5.3.2.3). It can replace the value of a header or of an element of the
/// payload, and add or remove one. `permitted` says which IEs. An encrypted value, or a
/// reference to one, is never changed, moved or covered.
pub(crate) fn apply(
    message: &mut DataToIntegrityProtectBlock,
    operation: &serde_json::Value,
    permitted: impl Fn((IeLocation, &str)) -> bool,
) -> Result<(), ChangeError> {
    use ChangeError::{Invalid, NotPermitted};
    let text = |name: &str| operation.get(name).and_then(|v| v.as_str());
    let kind = text("op").ok_or(Invalid("an operation without op"))?;
    let path = text("path").ok_or(Invalid("an operation without path"))?;
    let path: Vec<&str> = path.split('/').skip(1).collect();
    let (list, at, member) = match path[..] {
        [list, at] => (list, at, None),
        [list, at, member] => (list, at, Some(member)),
        _ => return Err(NotPermitted),
    };
    let headers = match list {
        "headers" => true,
        "payload" => false,
        _ => return Err(NotPermitted),
    };
    let length = if headers {
        message.headers.len()
    } else {
        message.payload.len()
    };
    let at = match (at, kind) {
        ("-", "add") => length,
        _ => at.parse().map_err(|_| Invalid("a path without an index"))?,
    };
    let value = || operation.get("value").ok_or(Invalid("no value"));

    if kind == "add" {
        if member.is_some() || at > length {
            return Err(Invalid("a path that nothing can be added at"));
        }
        let malformed = |_| Invalid("an added element that is not understood");
        if headers {
            let new: HttpHeader = serde_json::from_value(value()?.clone()).map_err(malformed)?;
            if !matches!(new.value, EncodedHttpHeaderValue::Plain(_)) {
                return Err(Invalid("a reference to an encrypted value"));
            }
            if !permitted((IeLocation::Header, &new.header)) {
                return Err(NotPermitted);
            }
            let same = |h: &HttpHeader| h.header.eq_ignore_ascii_case(&new.header);
            if message.headers.iter().any(same) {
                return Err(Invalid("an added header that is there"));
            }
            message.headers.insert(at, new);
        } else {
            let new: N32fPayloadElement =
                serde_json::from_value(value()?.clone()).map_err(malformed)?;
            if !matches!(
                new.ie_value_location,
                IeLocation::Body | IeLocation::MultipartBinary
            ) {
                return Err(Invalid("an added element that is not of the body"));
            }
            if has_reference(&new.value) {
                return Err(Invalid("a reference to an encrypted value"));
            }
            if !permitted((new.ie_value_location, &new.ie_path)) {
                return Err(NotPermitted);
            }
            // One in the other would replace its value.
            let within = |a: &str, b: &str| {
                a.strip_prefix(b)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            };
            let covers = |e: &N32fPayloadElement| {
                within(&e.ie_path, &new.ie_path) || within(&new.ie_path, &e.ie_path)
            };
            if message.payload.iter().any(covers) {
                return Err(Invalid("an added element that covers another one"));
            }
            message.payload.insert(at, new);
        }
        return Ok(());
    }

    if at >= length {
        return Err(Invalid("a path that is not in the message"));
    }
    let (ie, encrypted) = if headers {
        let h = &message.headers[at];
        let encrypted = !matches!(h.value, EncodedHttpHeaderValue::Plain(_));
        ((IeLocation::Header, h.header.as_str()), encrypted)
    } else {
        let e = &message.payload[at];
        let ie = (e.ie_value_location, e.ie_path.as_str());
        (ie, has_reference(&e.value))
    };
    if encrypted || !permitted(ie) {
        return Err(NotPermitted);
    }
    match (kind, member) {
        ("remove", None) if headers => {
            message.headers.remove(at);
        }
        ("remove", None) => {
            message.payload.remove(at);
        }
        ("replace", Some("value")) if headers => {
            let value = value()?.as_str();
            let value = value.ok_or(Invalid("a header value that is not a string"))?;
            message.headers[at].value = EncodedHttpHeaderValue::Plain(value.to_string());
        }
        ("replace", Some("value")) => {
            let value = value()?;
            if has_reference(value) {
                return Err(Invalid("a reference to an encrypted value"));
            }
            message.payload[at].value = value.clone();
        }
        _ => return Err(Invalid("an operation that is not supported")),
    }
    Ok(())
}

/// Whether there is an `encBlockIndex` anywhere in `value`.
fn has_reference(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(name, value)| name == "encBlockIndex" || has_reference(value)),
        serde_json::Value::Array(list) => list.iter().any(has_reference),
        _ => false,
    }
}

/// The `--peer-intermediary` settings by the normalized FQDN of the peer SEPP.
pub type ByPeer = HashMap<String, std::sync::Arc<Intermediaries>>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection_policy::{
        local_protection_policy, policy_with, select_protection_policy,
    };
    use serde_json::{json, Value};

    fn pem(seed: u8) -> String {
        use p256::pkcs8::EncodePublicKey;
        let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        let key = *key.verifying_key();
        key.to_public_key_pem(Default::default()).unwrap()
    }

    fn node(id: &str, seed: u8) -> Value {
        json!({ "ipxProviderId": id, "rawPublicKeyList": [pem(seed)] })
    }

    fn settings() -> Value {
        json!({
            "operator": "ri-a.example",
            "nodes": [node("N1.ri-a.example", 1)],
            "modifiable": [{
                "apiSignature": "{apiRoot}/nudm-sdm/v2/{supi}/am-data",
                "apiMethod": "GET",
                "IeList": [
                    { "ieLoc": "HEADER", "ieType": "NONSENSITIVE", "rspIe": "Cache-Control" },
                    { "ieLoc": "HEADER", "ieType": "UEID", "rspIe": "location" },
                ],
            }],
            "peerNodes": [node("n1.ri-b.example", 2)],
            "peerModifiable": [{
                "apiSignature": "{apiRoot}/nudm-sdm/v2/{supi}/am-data",
                "apiMethod": "GET",
                "IeList": [{ "ieLoc": "BODY", "ieType": "OTHER", "rspIe": "/a" }],
            }],
        })
    }

    fn parse(value: &Value) -> Result<Intermediaries, String> {
        Intermediaries::parse("sepp.b.example", &value.to_string())
    }

    #[test]
    fn a_setting_without_effect_is_an_error() {
        parse(&settings()).unwrap();
        for (what, pointer, value) in [
            ("no operator", "/operator", Value::Null),
            ("no domain", "/operator", json!("ri")),
            ("no nodes", "/nodes", json!([])),
            (
                "another domain",
                "/nodes/0/ipxProviderId",
                json!("n1.xri-a.example"),
            ),
            ("no key", "/nodes/0/rawPublicKeyList", json!([])),
            ("a bad key", "/nodes/0/rawPublicKeyList/0", json!("x")),
            (
                "one side",
                "/peerNodes/0/ipxProviderId",
                json!("n2.ri-a.example"),
            ),
            (
                "the path",
                "/modifiable/0/IeList/0/ieLoc",
                json!("URI_PATH"),
            ),
            (
                "a location",
                "/modifiable/0/IeList/0/ieType",
                json!("LOCATION"),
            ),
            ("no name", "/modifiable/0/IeList/0/rspIe", Value::Null),
            (
                "the path, of the peer",
                "/peerModifiable/0/IeList/0/ieLoc",
                json!("URI_PATH"),
            ),
        ] {
            let mut changed = settings();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(parse(&changed).is_err(), "{what}");
        }
        for (what, pointer) in [
            ("a node", "/nodes/0"),
            ("a node of the peer", "/peerNodes/0"),
            ("an operation", "/modifiable/0"),
            ("an IE", "/modifiable/0/IeList/0"),
            ("an IE of the peer", "/peerModifiable/0/IeList/0"),
        ] {
            let mut changed = settings();
            changed.pointer_mut(pointer).unwrap()["reqIE"] = json!("X");
            let error = parse(&changed).unwrap_err();
            assert!(error.contains("reqIE"), "{what}: {error}");
        }
        assert!(parse(&json!({})).is_err());
        assert!(parse(&json!({ "operater": "ri-a.example" })).is_err());
    }

    /// #2947, #2945: a configured key is never replaced by one from an exchange, and
    /// the peer SEPP names no node of this side.
    #[test]
    fn a_configured_key_is_never_replaced() {
        let own = parse(&settings()).unwrap();
        let listed: Vec<IpxProviderSecInfo> = serde_json::from_value(json!([
            node("N1.RI-B.example", 9),
            node("n1.ri-a.example", 9),
            node("n7.ri-a.example", 9),
            node("n1.ri-c.example", 3),
        ]))
        .unwrap();
        let listed = verifying_keys_of("b", Some(&listed)).unwrap();
        let expected: Vec<IpxProviderSecInfo> = serde_json::from_value(json!([
            node("n1.ri-b.example", 2),
            node("n1.ri-c.example", 3),
        ]))
        .unwrap();
        let expected = verifying_keys_of("b", Some(&expected)).unwrap();
        assert_eq!(own.keys_of_peer("b", listed), expected);
    }

    /// The policy that this SEPP sends says what its intermediary may change, once for
    /// each IE, and never what the one of the peer may.
    #[test]
    fn the_policy_has_the_flags_of_the_own_side_only() {
        let own = parse(&settings()).unwrap();
        let names = |policy: &ProtectionPolicy| -> Vec<String> {
            let list = modifiable_ies(Some(policy));
            let ies = list.iter().flat_map(|api| &api.ie_list);
            ies.map(|ie| ie.rsp_ie.clone().unwrap()).collect()
        };
        let offered = policy_with(Some(&own));
        assert_eq!(names(&offered), ["Cache-Control", "location"]);
        let api = &own.modifiable[0];
        let of_api = |policy: &ProtectionPolicy| {
            let mut list = policy.api_ie_mapping_list.iter();
            let found = list
                .find(|a| a.api_signature == api.api_signature && a.api_method == api.api_method);
            found.unwrap().ie_list.clone()
        };
        let is_location = |ie: &&IeInfo| {
            let name = ie.rsp_ie.as_deref().unwrap_or_default();
            name.eq_ignore_ascii_case("location")
        };
        assert_eq!(of_api(&offered).iter().filter(is_location).count(), 1);
        assert_eq!(policy_with(None), local_protection_policy());

        // The answering SEPP has no intermediary, or one of its own.
        assert!(names(&select_protection_policy(Some(&offered), None)).is_empty());
        let selected = select_protection_policy(Some(&local_protection_policy()), Some(&own));
        assert_eq!(names(&selected), ["Cache-Control", "location"]);
        // A type that is always encrypted is not taken from the peer.
        let mut wrong = offered;
        for ie in wrong
            .api_ie_mapping_list
            .iter_mut()
            .flat_map(|a| &mut a.ie_list)
        {
            ie.is_modifiable = Some(is_mandatory(&ie.ie_type));
        }
        assert!(names(&wrong).is_empty());
    }

    /// #2958: the policies are the same if they permit the same, however they are written.
    #[test]
    fn the_agreed_policy_is_compared_by_what_it_permits_2958() {
        let api = |uri: &str, ies: Value| json!({ "apiSignature": uri, "apiMethod": "GET", "IeList": ies });
        let ie = |request: Value, answer: Value| json!({ "ieLoc": "HEADER", "ieType": "OTHER", "reqIe": request, "rspIe": answer });
        let agreed = json!([
            api(
                "/a",
                json!([
                    ie(json!("X-1"), json!("X-1")),
                    ie(json!("X-2"), Value::Null)
                ])
            ),
            api("/b", json!([ie(json!("X-3"), Value::Null)])),
        ]);
        let settings = parse(&json!({ "peerModifiable": agreed })).unwrap();
        let mismatch = |list: Value| {
            let list: Vec<ApiIeMapping> = serde_json::from_value(list).unwrap();
            settings.peer_policy_mismatch(&list)
        };
        let may = |request: Value, answer: Value| {
            let mut ie = ie(request, answer);
            ie["isModifiable"] = json!(true);
            ie["ieType"] = json!("NONSENSITIVE");
            ie
        };
        let same = json!([
            api("/b", json!([may(json!("x-3"), Value::Null)])),
            api(
                "/a",
                json!([
                    may(json!("X-2"), Value::Null),
                    may(Value::Null, json!("X-1"))
                ])
            ),
            api(
                "/a",
                json!([
                    may(json!("X-1"), Value::Null),
                    ie(json!("X-9"), Value::Null)
                ])
            ),
        ]);
        assert_eq!(mismatch(same.clone()), None);
        let mut answer_only = same.clone();
        answer_only[2]["IeList"][0] = may(Value::Null, json!("X-1"));
        assert_eq!(
            mismatch(answer_only).as_deref(),
            Some("only configured: GET /a request header x-1")
        );
        let mut one_operator = same.clone();
        one_operator[0]["IeList"][0]["isModifiableByIpx"] =
            json!({ "RI-A.example": false, "ri-b.example": true });
        assert_eq!(
            mismatch(one_operator).as_deref(),
            Some(
                "only configured: GET /b request header x-3; \
                 only in its policy: GET /b request header x-3 (all but ri-a.example)"
            )
        );
        // Nothing is an agreement as well. A text of the peer cannot start a line, and a
        // long list is cut.
        let nothing = parse(&json!({ "peerModifiable": [] })).unwrap();
        assert_eq!(nothing.peer_policy_mismatch(&[]), None);
        let many: Vec<Value> = (0..11)
            .map(|n| may(json!(format!("{n:02}\n{}", "x".repeat(200))), Value::Null))
            .collect();
        let many: Vec<ApiIeMapping> =
            serde_json::from_value(json!([api("/a", json!(many))])).unwrap();
        let text = nothing.peer_policy_mismatch(&many).unwrap();
        assert!(!text.contains('\n'), "{text}");
        assert!(text.ends_with(", and 3 more"), "{text}");
        assert!(text.len() < 8 * 150, "{text}");
        // Without the setting there is nothing to compare with.
        let mut without = super::tests::settings();
        without.as_object_mut().unwrap().remove("peerModifiable");
        assert_eq!(parse(&without).unwrap().peer_policy_mismatch(&many), None);
    }

    /// The operators can agree on some intermediaries only.
    #[test]
    fn the_agreed_policy_can_name_operators_2958() {
        let list = |by_name: Value| {
            json!([{ "apiSignature": "/a", "apiMethod": "GET", "IeList": [{
                "ieLoc": "BODY", "ieType": "OTHER", "reqIe": "/x", "isModifiableByIpx": by_name,
            }] }])
        };
        let agreed = list(json!({ "ri-b.example": true, "ri-c.example": false }));
        let settings = parse(&json!({ "peerModifiable": agreed })).unwrap();
        let mismatch = |by_name: Value| {
            let list: Vec<ApiIeMapping> = serde_json::from_value(list(by_name)).unwrap();
            settings.peer_policy_mismatch(&list)
        };
        assert_eq!(mismatch(json!({ "RI-B.example.": true })), None);
        let other = mismatch(json!({ "ri-c.example": true })).unwrap();
        assert!(other.contains("only in its policy: GET /a request body /x (only ri-c.example)"));
    }

    /// `isModifiableByIpx` is for the operator that it names.
    #[test]
    fn an_ie_can_be_for_one_operator() {
        let call = ApiCall {
            method: "POST".into(),
            path: "/x".into(),
            callback: Some("Nudm_SDM_Notification".into()),
        };
        let list = |by_name: Value, all: Value| -> Vec<ApiIeMapping> {
            serde_json::from_value(json!([{
                "apiSignature": { "callbackType": "Nudm_SDM_Notification" },
                "apiMethod": "POST",
                "IeList": [{ "ieLoc": "BODY", "ieType": "OTHER", "reqIe": "/a",
                    "isModifiable": all, "isModifiableByIpx": by_name }],
            }]))
            .unwrap()
        };
        let one = json!({ "RI-A.example": true, "ri-b.example": false });
        for (list, name, wanted) in [
            (list(one.clone(), Value::Null), "/a", [true, false, false]),
            (list(one, json!(true)), "/a", [true, false, true]),
            (list(Value::Null, json!(true)), "/a/b", [true, true, true]),
            (list(Value::Null, json!(true)), "/ab", [false; 3]),
            (list(Value::Null, json!(false)), "/a", [false; 3]),
        ] {
            let got = ["ri-a.example", "ri-b.example", "ri-c.example"].map(|operator| {
                let ie = (IeLocation::Body, name);
                may_change(&list, operator, Some(&call), N32fDirection::Request, ie)
            });
            assert_eq!(got, wanted, "{name}");
            let ie = (IeLocation::Body, name);
            let answer = N32fDirection::Response;
            assert!(!may_change(&list, "ri-a.example", Some(&call), answer, ie));
        }
    }
}
