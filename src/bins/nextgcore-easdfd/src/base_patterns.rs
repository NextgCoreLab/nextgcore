//! The baseline DNS patterns of TS 29.556 (`BaseDnsPatternCreateData`, §5.2.3.5): message
//! detection templates (MDT) and action information (AIT) that the DNS rules of many sessions
//! refer to. A rule keeps the pattern itself, so that a change applies to all of them at once.
//!
//! A child of [`super`], whose types for the content of a template it shares.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use nextgcore_sbi::owner_binding::same_nf_instance_id;
use serde::Deserialize;
use serde_json::Value;

use super::{
    ecs_option, incorrect, missing, names, response_template, server_addresses, EcsOption,
    QueryMdt, Refused, RspMdt, ServerAddress, Template, MAX_PATTERNS, MAX_REGEXES,
};
use crate::dns_ecs::ClientSubnet;

/// Where the patterns are, without the version of the API root before it.
pub const PATH: &str = "/neasdf-baselinednspattern/v1/base-dns-patterns/";

/// The most MDTs and AITs of one pattern, and the longest identity of one.
const MAX_ENTRIES: usize = 128;
const MAX_KEY_LEN: usize = 512;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateData {
    base_dns_mdt_list: Option<BTreeMap<String, Mdt>>,
    base_dns_ait_list: Option<BTreeMap<String, Ait>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Mdt {
    mdt_id: String,
    dns_query_mdt_list: Option<BTreeMap<String, QueryMdt>>,
    dns_rsp_mdt_list: Option<BTreeMap<String, RspMdt>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ait {
    ait_id: String,
    ecs_option: Option<EcsOption>,
    dns_server_address_list: Option<Vec<ServerAddress>>,
}

/// `BaselineDnsMdtId`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MdtId {
    base_dns_pattern_uri: String,
    mdt_id: String,
}

/// `BaselineDnsAitId`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AitId {
    base_dns_pattern_uri: String,
    ait_id: String,
}

/// The content of a pattern.
#[derive(Debug, Default)]
pub struct Content {
    /// The JSON that a PATCH changes.
    raw: Value,
    /// By `mdtId`, with whether they are for responses.
    mdts: HashMap<String, (bool, Vec<Template>)>,
    aits: HashMap<String, (Vec<String>, Option<ClientSubnet>)>,
}

impl Content {
    /// Read a `BaseDnsPatternCreateData`.
    pub fn read(body: Value) -> Result<Self, Refused> {
        let data = CreateData::deserialize(&body).map_err(|e| {
            let detail = format!("BaseDnsPatternCreateData cannot be read: {e}");
            if detail.contains("missing field") {
                missing(detail)
            } else {
                incorrect(detail)
            }
        })?;
        let mdt_list = data.base_dns_mdt_list.unwrap_or_default();
        let ait_list = data.base_dns_ait_list.unwrap_or_default();
        if mdt_list.len() + ait_list.len() > MAX_ENTRIES {
            return Err(incorrect(format!("more than {MAX_ENTRIES} MDTs and AITs")));
        }
        let patterns = || {
            mdt_list.values().flat_map(|mdt| {
                let query = mdt.dns_query_mdt_list.iter().flat_map(BTreeMap::values);
                let query = query.map(|m| &m.fqdn_pattern_list);
                let response = mdt.dns_rsp_mdt_list.iter().flat_map(BTreeMap::values);
                let response = response.map(|m| &m.fqdn_pattern_list);
                query.chain(response).flatten().flatten()
            })
        };
        if patterns().count() > MAX_PATTERNS
            || patterns().filter(|p| p.regex.is_some()).count() > MAX_REGEXES
        {
            return Err(incorrect(format!(
                "more than {MAX_PATTERNS} FQDN patterns, or more than {MAX_REGEXES} with a regex"
            )));
        }

        let mut mdts = HashMap::new();
        for mdt in mdt_list.into_values() {
            let templates = match (mdt.dns_query_mdt_list, mdt.dns_rsp_mdt_list) {
                (Some(list), None) if !list.is_empty() => {
                    let read = |mdt: QueryMdt| {
                        if mdt.source_ipv4_addr.is_some() || mdt.source_ipv6_prefix.is_some() {
                            return Err(incorrect("a baseline DNS query MDT has a UE address"));
                        }
                        Ok(Template {
                            names: names(mdt.fqdn_pattern_list)?,
                            ranges: Vec::new(),
                        })
                    };
                    let templates: Result<_, Refused> = list.into_values().map(read).collect();
                    (false, templates?)
                }
                (None, Some(list)) if !list.is_empty() => {
                    let templates: Result<_, _> =
                        list.into_values().map(response_template).collect();
                    (true, templates?)
                }
                _ => {
                    return Err(incorrect(
                        "a baseline DNS MDT has either a dnsQueryMdtList or a dnsRspMdtList",
                    ))
                }
            };
            if mdts.insert(mdt.mdt_id, templates).is_some() {
                return Err(incorrect("two baseline DNS MDTs have the same mdtId"));
            }
        }
        let mut aits = HashMap::new();
        for ait in ait_list.into_values() {
            let servers = ait.dns_server_address_list.map(server_addresses);
            let ecs = ait.ecs_option.map(ecs_option).transpose()?;
            let content = (servers.transpose()?.unwrap_or_default(), ecs);
            if aits.insert(ait.ait_id, content).is_some() {
                return Err(incorrect("two baseline DNS AITs have the same aitId"));
            }
        }
        Ok(Self {
            raw: body,
            mdts,
            aits,
        })
    }
}

/// A pattern, for the DNS rules that refer to it and for the store.
#[derive(Debug)]
pub struct BasePattern {
    /// The verified SMF that created it.
    owner: Option<String>,
    /// Empty when the pattern is deleted.
    content: RwLock<Arc<Content>>,
}

impl BasePattern {
    fn content(&self) -> Arc<Content> {
        self.content
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set(&self, content: Content) {
        *self.content.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(content);
    }
}

/// The identity of a pattern in the path of a URI, `{smfId}/{smfImplementationSegmentPaths}`.
/// A client may or may not encode the `=` of the `smfId`.
fn key_of(path: &str) -> String {
    path.trim_end_matches('/')
        .replace("%3D", "=")
        .replace("%3d", "=")
}

/// All patterns, by [`key_of`].
#[derive(Debug, Default)]
pub struct BasePatterns(RwLock<BTreeMap<String, Arc<BasePattern>>>);

/// What a PUT did.
#[derive(Debug, PartialEq, Eq)]
pub enum Put {
    Created,
    Replaced,
    /// Another SMF has created it since the owner was asked for.
    Taken,
    Full,
}

impl BasePatterns {
    fn find(&self, path: &str) -> Option<Arc<BasePattern>> {
        let patterns = self.0.read().unwrap_or_else(|e| e.into_inner());
        patterns.get(&key_of(path)).cloned()
    }

    /// The SMF that created the pattern; `None` when there is no such pattern.
    pub fn owner(&self, path: &str) -> Option<Option<String>> {
        self.find(path).map(|p| p.owner.clone())
    }

    /// The content that a PATCH starts from.
    pub fn raw(&self, path: &str) -> Option<Value> {
        self.find(path).map(|p| p.content().raw.clone())
    }

    /// Create the pattern for `owner`, or replace the content of the one that it has. At most `max` are stored.
    pub fn put(&self, path: &str, owner: Option<String>, content: Content, max: usize) -> Put {
        let mut patterns = self.0.write().unwrap_or_else(|e| e.into_inner());
        if let Some(pattern) = patterns.get(&key_of(path)) {
            if pattern.owner != owner {
                return Put::Taken;
            }
            pattern.set(content);
            return Put::Replaced;
        }
        if patterns.len() >= max {
            return Put::Full;
        }
        let pattern = BasePattern {
            owner,
            content: RwLock::new(Arc::new(content)),
        };
        patterns.insert(key_of(path), Arc::new(pattern));
        Put::Created
    }

    /// Replace the content if it is still `before`. `None` when there is no such pattern.
    pub fn change(&self, path: &str, before: &Value, content: Content) -> Option<bool> {
        let patterns = self.0.write().unwrap_or_else(|e| e.into_inner());
        let pattern = patterns.get(&key_of(path))?;
        let unchanged = pattern.content().raw == *before;
        if unchanged {
            pattern.set(content);
        }
        Some(unchanged)
    }

    /// Delete the pattern. The rules that refer to it do not find its templates any more.
    pub fn remove(&self, path: &str) -> bool {
        let mut patterns = self.0.write().unwrap_or_else(|e| e.into_inner());
        let removed = patterns.remove(&key_of(path));
        if let Some(pattern) = &removed {
            pattern.set(Content::default());
        }
        removed.is_some()
    }

    pub fn clear(&self) {
        self.0.write().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// Check the `smfId` (`VarNfId`) of a new pattern: one of its three members, and an NF instance
/// ID is the one of the verified SMF `owner`. Otherwise an SMF could take the URI of another.
pub fn check_smf_id(path: &str, owner: Option<&str>) -> Result<(), Refused> {
    let key = key_of(path);
    if key.len() > MAX_KEY_LEN {
        return Err(incorrect("the URI of the baseline DNS pattern is too long"));
    }
    let smf_id = key.split('/').next().unwrap_or_default();
    match smf_id.split_once('=') {
        Some(("smfInstanceId", id)) if !id.is_empty() => match owner {
            Some(owner) if !same_nf_instance_id(owner, id) => Err(Refused {
                status: 403,
                cause: Some("MODIFICATION_NOT_ALLOWED"),
                detail: "the smfInstanceId is not the one of the requesting SMF".into(),
            }),
            _ => Ok(()),
        },
        Some(("smfSetId" | "setId", id)) if !id.is_empty() => Ok(()),
        _ => Err(incorrect(
            "the smfId is none of smfSetId=…, setId=… and smfInstanceId=…",
        )),
    }
}

fn unknown(cause: &'static str, what: &str) -> Refused {
    Refused {
        status: 400,
        cause: Some(cause),
        detail: format!("a DNS rule refers to a {what} that is not known"),
    }
}

/// The pattern that a rule refers to by `uri`, absolute or only the path.
fn referred(uri: &str) -> Result<Arc<BasePattern>, Refused> {
    let path = uri.split_once(PATH).map(|(_, path)| path);
    let easdf = crate::easdf_self();
    let found = easdf
        .read()
        .ok()
        .and_then(|c| c.base_patterns().find(path?));
    found.ok_or_else(|| unknown("BASELINE_DNS_PATTERN_UNKNOWN", "baseline DNS pattern"))
}

/// The templates of an MDT that a rule refers to.
#[derive(Debug)]
pub struct MdtRef {
    pattern: Arc<BasePattern>,
    id: String,
}

impl MdtRef {
    pub fn find(id: MdtId, for_responses: bool) -> Result<Self, Refused> {
        let found = Self {
            pattern: referred(&id.base_dns_pattern_uri)?,
            id: id.mdt_id,
        };
        match found.pattern.content().mdts.get(&found.id) {
            Some((responses, _)) if *responses == for_responses => {}
            Some(_) => {
                return Err(incorrect(
                    "a rule has a baseline DNS MDT for the other kind of message",
                ))
            }
            None => return Err(unknown("BASELINE_DNS_MDT_UNKNOWN", "baseline DNS MDT")),
        }
        Ok(found)
    }

    pub fn fits(&self, for_responses: bool, name: &str, addresses: &[IpAddr]) -> bool {
        let content = self.pattern.content();
        content.mdts.get(&self.id).is_some_and(|(responses, list)| {
            *responses == for_responses && list.iter().any(|t| t.fits(name, addresses))
        })
    }
}

/// The DNS servers and the ECS option of an AIT that a rule refers to.
#[derive(Debug)]
pub struct AitRef {
    pattern: Arc<BasePattern>,
    id: String,
}

impl AitRef {
    pub fn find(id: AitId) -> Result<Self, Refused> {
        let found = Self {
            pattern: referred(&id.base_dns_pattern_uri)?,
            id: id.ait_id,
        };
        if !found.pattern.content().aits.contains_key(&found.id) {
            return Err(unknown("BASELINE_DNS_AIT_UNKNOWN", "baseline DNS AIT"));
        }
        Ok(found)
    }

    /// Without servers the query goes to the configured one.
    pub fn servers(&self) -> Vec<String> {
        let content = self.pattern.content();
        content
            .aits
            .get(&self.id)
            .map_or_else(Vec::new, |a| a.0.clone())
    }

    pub fn client_subnet(&self) -> Option<ClientSubnet> {
        self.pattern.content().aits.get(&self.id)?.1
    }
}

#[cfg(test)]
#[path = "base_patterns_tests.rs"]
mod tests;
