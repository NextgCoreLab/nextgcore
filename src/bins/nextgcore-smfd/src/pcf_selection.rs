//! Which PCF gets the SM policy association of a new session (TS 23.501 §6.3.7.1, #2725),
//! and what is done when none is found (#2726).
//!
//! The NRF is asked for the PCFs of the session's S-NSSAI, DNN and SUPI, and its answer is
//! checked again here: an NRF may leave a query parameter out (TS 29.510 Table
//! 6.2.3.2.3.1-1). What it gave stays usable while its validity lasts, for a time in which
//! the NRF does not answer.

use std::collections::{BTreeMap, HashMap};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use nextgcore_sbi::context::{global_context, search_result_validity, NfInstance};
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::selection::{order_profiles, Among};
use serde_json::Value;

use crate::policy::{
    normalized_instance_id, profile_serves_snssai, split_host_port, valid_sd, PcfEndpoint,
};

const SERVICE: &str = "npcf-smpolicycontrol";

/// The session a PCF is looked for.
#[derive(Debug, Clone, Default)]
pub struct Wanted<'a> {
    /// The UE, as in [`crate::context::PolicyBinding::supi`].
    pub supi: &'a str,
    pub dnn: &'a str,
    pub sst: u8,
    pub sd: Option<&'a str>,
    /// The serving PLMN (MCC, MNC).
    pub plmn: Option<(&'a str, &'a str)>,
    pub amf: AmfsPcf,
}

/// The PCF the AMF selected for the UE (TS 29.502 `SmContextCreateData`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AmfsPcf {
    pub id: Option<String>,
    pub set_id: Option<String>,
    /// `samePcfSelectionInd`: "the SMF shall select the same PCF instance" (TS 23.501
    /// §6.3.7.1). Says nothing without `id`.
    pub same: bool,
}

impl AmfsPcf {
    pub fn of_create(body: &Value) -> Self {
        let text = |name: &str| {
            let value = body[name].as_str().filter(|v| !v.is_empty())?;
            Some(value.to_string())
        };
        Self {
            id: text("pcfId"),
            set_id: text("pcfSetId"),
            same: body["samePcfSelectionInd"].as_bool() == Some(true),
        }
    }
}

/// Why no PCF is known for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPcf {
    /// Neither a PCF nor an NRF is configured: dynamic PCC is not used.
    NotConfigured,
    /// The NRF answers, and lists no PCF for the session.
    NoneListed,
    /// The NRF does not answer, or answers with an error.
    NrfFailed,
    /// The PCF that the AMF wants for the session is not to be found.
    AmfsPcfUnknown,
}

impl std::fmt::Display for NoPcf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotConfigured => "no PCF and no NRF is configured",
            Self::NoneListed => "the NRF lists no PCF for the session",
            Self::NrfFailed => "the NRF gives no answer, and no PCF is known from before",
            Self::AmfsPcfUnknown => "the PCF that the AMF selected is not found at the NRF",
        })
    }
}

/// `smf.policy.no_pcf_listed`: what a session gets for which the NRF lists no PCF.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoPcfListed {
    /// It is refused, as when the PCF cannot be reached. TS 29.512 §4.2.2.2: the SMF
    /// "shall send an HTTP POST request to the PCF" unless it was told not to.
    #[default]
    Reject,
    /// The local policy, for a network without dynamic PCC.
    LocalPolicy,
}

static NO_PCF_LISTED: Mutex<NoPcfListed> = Mutex::new(NoPcfListed::Reject);

pub fn set_no_pcf_listed(what: NoPcfListed) {
    *NO_PCF_LISTED.lock().unwrap_or_else(|e| e.into_inner()) = what;
}

pub fn no_pcf_listed() -> NoPcfListed {
    *NO_PCF_LISTED.lock().unwrap_or_else(|e| e.into_inner())
}

impl NoPcf {
    /// Whether the session goes on with the local policy.
    pub fn means_local_policy(self) -> bool {
        match self {
            Self::NotConfigured => true,
            Self::NoneListed => no_pcf_listed() == NoPcfListed::LocalPolicy,
            Self::NrfFailed | Self::AmfsPcfUnknown => false,
        }
    }
}

/// The PCFs for a new session, the one to take first.
pub async fn pcfs_for(wanted: &Wanted<'_>) -> Result<Vec<PcfEndpoint>, NoPcf> {
    if let Some(pcf) = configured() {
        return Ok(vec![pcf]);
    }
    let mut listed = discover(Some(wanted), None).await?;
    listed.retain(|p| serves(p, wanted));
    let ordered = order_profiles(&listed, SERVICE, Among::ByCapacity);
    let mut pcfs: Vec<PcfEndpoint> = ordered.into_iter().filter_map(endpoint_of).collect();

    if let Some(id) = &wanted.amf.id {
        let id = normalized_instance_id(id);
        let is_it = |p: &PcfEndpoint| {
            let own = p.nf_instance_id.as_deref().map(normalized_instance_id);
            own.as_ref() == Some(&id)
        };
        // Not in the answer for the session, it may still be there under its ID.
        if wanted.amf.same && !pcfs.iter().any(is_it) {
            let by_id = discover(None, Some(&id)).await.unwrap_or_default();
            pcfs.extend(by_id.iter().filter_map(endpoint_of).find(is_it));
        }
        let sets: Vec<String> = pcfs
            .iter()
            .filter(|p| is_it(p))
            .flat_map(|p| p.nf_set_ids.clone())
            .chain(wanted.amf.set_id.clone())
            .collect();
        // Another one of its set is as good (TS 23.501 §5.21.3.2), any other is not.
        let in_set = |p: &PcfEndpoint| (p.nf_set_ids.iter()).any(|s| sets.iter().any(|o| o == s));
        if wanted.amf.same {
            pcfs.retain(|p| is_it(p) || in_set(p));
            if pcfs.is_empty() {
                return Err(NoPcf::AmfsPcfUnknown);
            }
        }
        pcfs.sort_by_key(|p| (!is_it(p), !in_set(p)));
    }
    match pcfs.is_empty() {
        true => Err(NoPcf::NoneListed),
        false => Ok(pcfs),
    }
}

/// Every PCF known now, by priority and capacity (#2919): the configured one, else those
/// the NRF lists, whatever they serve. For an association that exists.
pub async fn known_pcfs() -> Vec<PcfEndpoint> {
    if let Some(pcf) = configured() {
        return vec![pcf];
    }
    let listed = discover(None, None).await.unwrap_or_default();
    let ordered = order_profiles(&listed, SERVICE, Among::ByCapacity);
    ordered.into_iter().filter_map(endpoint_of).collect()
}

/// The PCF at `host`:`port` when the NRF lists one there, with the instance ID `id` if a
/// redirect named it (#2728).
pub async fn listed_at(host: &str, port: u16, id: Option<&str>) -> Option<PcfEndpoint> {
    let listed = discover(None, None).await.ok()?;
    let there = |profile: &&Value| {
        let service = service_of(profile);
        let points = service.and_then(|s| s["ipEndPoints"].as_array());
        let mut points = points.into_iter().flatten();
        let at = |of: &Value, name: &str| {
            let name = of[name].as_str();
            name.is_some_and(|n| n.trim_matches(['[', ']']).eq_ignore_ascii_case(host))
        };
        let in_list = |name: &str| {
            let list = profile[name].as_array();
            let mut list = list.into_iter().flatten().filter_map(Value::as_str);
            list.any(|a| a.eq_ignore_ascii_case(host))
        };
        let address = points.any(|p| at(p, "ipv4Address") || at(p, "ipv6Address"))
            || service.is_some_and(|s| at(s, "fqdn"))
            || at(profile, "fqdn")
            || in_list("ipv4Addresses")
            || in_list("ipv6Addresses");
        let of_service = nextgcore_sbi::nf_addressing::service_port(service);
        let port = of_service.map_or([80, 443, 7777].contains(&port), |p| p == port);
        let named = id.is_none_or(|id| {
            instance_id(profile).map(normalized_instance_id) == Some(normalized_instance_id(id))
        });
        service.is_some() && address && port && named
    };
    let profile = listed.iter().find(there)?;
    Some(PcfEndpoint {
        host: host.to_string(),
        port,
        nf_instance_id: instance_id(profile).map(str::to_string),
        nf_set_ids: NfInstance::set_ids_from_profile(profile),
    })
}

/// The PCF of the `PCF_URI` env var.
fn configured() -> Option<PcfEndpoint> {
    let uri = std::env::var("PCF_URI").ok()?;
    let Some((host, port)) = split_host_port(&uri) else {
        log::warn!("PCF_URI '{uri}' is not a valid URI — ignoring");
        return None;
    };
    Some(PcfEndpoint {
        host,
        port,
        ..Default::default()
    })
}

/// The PCF profiles that the NRF lists for `wanted`, or with the instance ID `id`, or all.
/// Without an answer of the NRF, those of its earlier answers.
async fn discover(wanted: Option<&Wanted<'_>>, id: Option<&str>) -> Result<Vec<Value>, NoPcf> {
    let nrf = global_context().get_nrf_uri().await;
    let nrf = nrf.ok_or(NoPcf::NotConfigured)?;
    let what = What::of(wanted, id);
    match ask(&nrf, wanted, id).await {
        Ok((listed, validity)) => {
            remember_pcfs(&listed, validity).await;
            let of_the_query = |p: &Value| wanted.is_none_or(|w| serves(p, w));
            known().learn(&nrf, what, &listed, validity, of_the_query);
            Ok(listed)
        }
        Err(why) => {
            let before = known().recall(&nrf, &what);
            log::warn!(
                "NRF discovery of a PCF failed ({why}); {} known from before",
                before.len()
            );
            match before.is_empty() {
                true => Err(NoPcf::NrfFailed),
                false => Ok(before),
            }
        }
    }
}

/// The discovery itself: the profiles and how long they are valid.
async fn ask(
    nrf: &str,
    wanted: Option<&Wanted<'_>>,
    id: Option<&str>,
) -> Result<(Vec<Value>, Duration), String> {
    // #1617: the NRF client TLS for an https NRF URI or the production profile.
    let config = nextgcore_sbi::nrf_tls::nrf_client_config_for_uri(nrf);
    let config = config.ok_or("its URI is not usable")?;
    let client = crate::kept_client::kept_client(config, None);
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    request.http.set_param("target-nf-type", "PCF");
    request.http.set_param("requester-nf-type", "SMF");
    if let Some(id) = id {
        request.http.set_param("target-nf-instance-id", id);
    }
    if let Some(wanted) = wanted {
        let mut snssai = serde_json::json!({ "sst": wanted.sst });
        if let Some(sd) = wanted.sd.filter(|sd| valid_sd(sd)) {
            snssai["sd"] = sd.into();
        }
        let snssais = serde_json::json!([snssai]).to_string();
        request.http.set_param("service-names", SERVICE);
        request.http.set_param("snssais", snssais);
        request.http.set_param("dnn", wanted.dnn);
        if !crate::context::is_pei(wanted.supi) {
            request.http.set_param("supi", wanted.supi);
        }
    }
    let answer = client.send_request(request).await;
    let answer = answer.map_err(|e| nextgcore_sbi::log_redact::SendFailure::of(&e).to_string())?;
    if answer.status != 200 {
        return Err(format!("status {}", answer.status));
    }
    let body = answer.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).map_err(|e| format!("no SearchResult: {e}"))?;
    let listed = body["nfInstances"].as_array();
    let listed = listed.ok_or("a SearchResult without nfInstances")?.clone();
    Ok((listed, search_result_validity(&body)))
}

/// Record each discovered PCF profile's instance id and NF sets in the SBI NF cache
/// for `validity` (#1518), so the sm-policy-notify admission can tell whether a
/// notifying PCF belongs to a session's recorded set (`policy::pcf_may_notify_for`, TS
/// 23.501 §5.21.3.2). Only the identity is cached:
/// the entry has no services, so no endpoint selection picks it. An entry that
/// already carries services (put there by some other discovery) only has its sets
/// refreshed (#1717 review), so it is never replaced by this thinner one.
async fn remember_pcfs(listed: &[Value], validity: Duration) {
    let ctx = global_context();
    for profile in listed {
        let Some(id) = instance_id(profile) else {
            continue;
        };
        let nf_type = nextgcore_sbi::types::NfType::Pcf;
        let mut instance = NfInstance::new(normalized_instance_id(id), nf_type);
        instance.nf_set_ids = NfInstance::set_ids_from_profile(profile);
        let instance = match ctx.get_nf_instance(&instance.id).await {
            Some(mut known) if !known.services.is_empty() => {
                known.nf_set_ids = instance.nf_set_ids;
                known
            }
            _ => instance,
        };
        ctx.add_nf_instance_with_validity(instance, validity).await;
    }
}

fn instance_id(profile: &Value) -> Option<&str> {
    let id = profile.get("nfInstanceId")?.as_str()?;
    (!id.is_empty()).then_some(id)
}

/// Where the PCF of an NRF profile serves Npcf_SMPolicyControl.
fn endpoint_of(profile: &Value) -> Option<PcfEndpoint> {
    let service = service_of(profile);
    // #1324: the smpolicycontrol endpoint's address (IPv4 or IPv6), else the PCF's
    // (IPv4, IPv6, FQDN).
    let host = nextgcore_sbi::nf_addressing::service_host(profile, service)?;
    let port = service
        .and_then(|s| s["ipEndPoints"].as_array()?.first()?["port"].as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(7777);
    Some(PcfEndpoint {
        host,
        port,
        nf_instance_id: instance_id(profile).map(str::to_string),
        nf_set_ids: NfInstance::set_ids_from_profile(profile),
    })
}

fn service_of(profile: &Value) -> Option<&Value> {
    let services = profile["nfServices"].as_array()?;
    services.iter().find(|s| s["serviceName"] == SERVICE)
}

/// Whether a PCF serves the session by its profile: the slices of the profile and of the
/// service, and `pcfInfo` (TS 29.510 §6.1.6.2.20). What a profile does not state does not
/// limit it.
fn serves(profile: &Value, wanted: &Wanted<'_>) -> bool {
    let of_slice = |of: &Value| profile_serves_snssai(of, wanted.plmn, wanted.sst, wanted.sd);
    let service = service_of(profile);
    let other_services = profile["nfServices"]
        .as_array()
        .is_some_and(|s| !s.is_empty())
        && profile.get("nfServiceList").is_none();
    if !of_slice(profile) || !service.map_or(!other_services, of_slice) {
        return false;
    }
    let list = |info: &Value, name: &str| {
        let list = info[name].as_array().filter(|l| !l.is_empty());
        list.cloned()
    };
    let serves_it = |info: &Value| {
        let dnn = list(info, "dnnList").is_none_or(|dnns| {
            let mut dnns = dnns.iter().filter_map(Value::as_str);
            dnns.any(|d| d == "*" || crate::event_exposure::same_dnn(d, wanted.dnn))
        });
        let supi = list(info, "supiRanges").is_none_or(|ranges| {
            crate::context::is_pei(wanted.supi) || ranges.iter().any(|r| in_range(wanted.supi, r))
        });
        dnn && supi
    };
    let more = profile["pcfInfoList"].as_object();
    let mut infos = (profile.get("pcfInfo").into_iter())
        .chain(more.into_iter().flat_map(|l| l.values()))
        .peekable();
    infos.peek().is_none() || infos.any(serves_it)
}

/// Whether a SupiRange (TS 29.510 §6.1.6.2.9) has `supi`: the digits of an IMSI from
/// `start` to `end`, or a whole SUPI that matches `pattern`.
fn in_range(supi: &str, range: &Value) -> bool {
    if let Some(pattern) = range["pattern"].as_str() {
        // On its own first: an unbalanced ")" would end the group early.
        let build = |pattern: &str| {
            regex::bytes::RegexBuilder::new(pattern)
                .unicode(false)
                .size_limit(1 << 20)
                .build()
        };
        return build(pattern)
            .and_then(|_| build(&format!("^(?:{pattern})$")))
            .is_ok_and(|re| re.is_match(supi.as_bytes()));
    }
    let digits = |v: &str| {
        let all = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
        all.then(|| v.parse::<u64>().ok())?
    };
    let bound = |name: &str| range[name].as_str().and_then(digits);
    let imsi = supi.strip_prefix("imsi-").and_then(digits);
    matches!((bound("start"), imsi, bound("end")),
             (Some(start), Some(imsi), Some(end)) if (start..=end).contains(&imsi))
}

/// What the NRF was asked for. Its answer to a query with a slice names that slice alone
/// (TS 29.510 Table 6.2.3.2.3.1-1, `snssais`), so an answer is of use for the same query.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum What {
    All,
    Id(String),
    Session(u8, Option<String>, String),
}

impl What {
    fn of(wanted: Option<&Wanted<'_>>, id: Option<&str>) -> Self {
        match (wanted, id) {
            (Some(w), _) => {
                let lower = |s: &str| s.to_ascii_lowercase();
                Self::Session(w.sst, w.sd.map(lower), lower(w.dnn))
            }
            (None, Some(id)) => Self::Id(id.to_string()),
            (None, None) => Self::All,
        }
    }
}

/// The most queries whose answers are kept.
const MAX_QUERIES: usize = 256;

/// The PCF profiles that the NRF gave, each until its validity ends.
#[derive(Default)]
struct Known {
    nrf: String,
    by_query: HashMap<What, BTreeMap<String, (Instant, Value)>>,
}

fn known() -> std::sync::MutexGuard<'static, Known> {
    static KNOWN: LazyLock<Mutex<Known>> = LazyLock::new(Mutex::default);
    KNOWN.lock().unwrap_or_else(|e| e.into_inner())
}

impl Known {
    /// Keep an answer. Queries that differ in the SUPI alone share an entry, so a profile
    /// goes from it when `of_the_query` says that the answer would have had it.
    fn learn(
        &mut self,
        nrf: &str,
        what: What,
        listed: &[Value],
        validity: Duration,
        of_the_query: impl Fn(&Value) -> bool,
    ) {
        if self.nrf != nrf {
            self.nrf = nrf.to_string();
            self.by_query.clear();
        }
        let now = Instant::now();
        let until = now + validity;
        let entry = self.by_query.entry(what).or_default();
        entry.retain(|_, (until, profile)| *until > now && !of_the_query(profile));
        for profile in listed {
            if let Some(id) = instance_id(profile) {
                entry.insert(normalized_instance_id(id), (until, profile.clone()));
            }
        }
        self.by_query.retain(|_, entry| {
            entry.retain(|_, (until, _)| *until > now);
            !entry.is_empty()
        });
        while self.by_query.len() > MAX_QUERIES {
            let ends =
                |e: &BTreeMap<_, (Instant, Value)>| e.values().map(|(until, _)| *until).max();
            let first = self.by_query.iter().min_by_key(|(_, e)| ends(e));
            let Some(first) = first.map(|(what, _)| what.clone()) else {
                break;
            };
            self.by_query.remove(&first);
        }
    }

    fn recall(&self, nrf: &str, what: &What) -> Vec<Value> {
        let now = Instant::now();
        let entry = self.by_query.get(what).filter(|_| self.nrf == nrf);
        let valid = entry.into_iter().flat_map(|e| e.values());
        valid
            .filter(|(until, _)| *until > now)
            .map(|(_, profile)| profile.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn wanted(supi: &str) -> Wanted<'_> {
        Wanted {
            supi,
            dnn: "internet",
            sst: 1,
            sd: Some("0000A1"),
            ..Default::default()
        }
    }

    /// #2725: what a profile says it serves, and what it leaves open.
    #[test]
    fn a_profile_serves_a_session_2725() {
        let info = |info: Value| json!({ "pcfInfo": info });
        let supis = |range: Value| info(json!({ "supiRanges": [range] }));
        let service = |more: Value| {
            let mut service = json!({ "serviceName": SERVICE });
            crate::policy::merge_patch(&mut service, &more);
            json!({ "nfServices": [service] })
        };
        for (profile, expected) in [
            (json!({}), true),
            (
                json!({ "nfServices": [{ "serviceName": "npcf-ue-policy-control" }] }),
                false,
            ),
            (service(json!({})), true),
            (service(json!({ "sNssais": [{ "sst": 2 }] })), false),
            (
                service(json!({ "sNssais": [{ "sst": 1, "sd": "0000a1" }] })),
                true,
            ),
            (json!({ "sNssais": [{ "sst": 1, "sd": "0000a2" }] }), false),
            (info(json!({ "dnnList": ["ims", "Internet"] })), true),
            (info(json!({ "dnnList": ["*"] })), true),
            (info(json!({ "dnnList": ["ims"] })), false),
            (info(json!({ "dnnList": [] })), true),
            (
                supis(json!({ "start": "001010000000001", "end": "001010000000009" })),
                true,
            ),
            (
                supis(json!({ "start": "001010000000006", "end": "001010000000009" })),
                false,
            ),
            (supis(json!({ "start": "001010000000001" })), false),
            (supis(json!({ "start": "x", "end": "y" })), false),
            (supis(json!({ "pattern": "^imsi-00101[0-9]{10}$" })), true),
            (supis(json!({ "pattern": "imsi-00101" })), false),
            (supis(json!({ "pattern": "imsi-99999.*" })), false),
            (supis(json!({ "pattern": "a)|(.*" })), false),
            // One of several is enough, but it is to have both.
            (
                json!({ "pcfInfo": { "dnnList": ["ims"] },
                        "pcfInfoList": { "1": { "dnnList": ["internet"] } } }),
                true,
            ),
            (
                json!({ "pcfInfoList": {
                    "1": { "dnnList": ["internet"], "supiRanges": [{ "pattern": "x" }] },
                    "2": { "dnnList": ["ims"] },
                } }),
                false,
            ),
        ] {
            assert_eq!(
                serves(&profile, &wanted("imsi-001010000000005")),
                expected,
                "{profile}"
            );
        }
        // A PEI is in no range of SUPIs, and is not refused for that.
        let range = supis(json!({ "start": "1", "end": "2" }));
        assert!(serves(&range, &wanted("imei-354091000002730")));
    }

    /// #2726: an answer is kept for its validity, with those of other queries up to a
    /// limit, and for one NRF.
    #[test]
    fn answers_of_the_nrf_are_kept_2726() {
        let hour = Duration::from_secs(3600);
        let profile = |id: &str| json!({ "nfInstanceId": id });
        let what = |n: usize| What::Session(1, None, format!("dnn-{n}"));
        let mut known = Known::default();
        let mut learn = |nrf: &str, n: usize, listed: &[Value], validity| {
            known.learn(nrf, what(n), listed, validity, |_| true);
            [1, 2].map(|n| known.recall(nrf, &what(n)).len())
        };
        assert_eq!(learn("a", 1, &[profile("x"), profile("y")], hour), [2, 0]);
        assert_eq!(learn("a", 2, &[profile("x")], hour), [2, 1]);
        assert_eq!(learn("a", 1, &[profile("y")], hour), [1, 1]);
        assert_eq!(learn("a", 1, &[profile("y")], Duration::ZERO), [0, 1]);
        assert_eq!(learn("a", 1, &[json!({})], hour), [0, 1], "no ID");
        assert_eq!(learn("b", 1, &[profile("y")], hour), [1, 0]);
        for n in 3..3 + MAX_QUERIES {
            learn("b", n, &[profile("x")], hour * 2);
        }
        assert_eq!(learn("b", 2, &[], hour), [0, 0], "the first to end is gone");
        assert_eq!(known.by_query.len(), MAX_QUERIES);

        // Another subscriber's query leaves a PCF that is not in it.
        let mut known = Known::default();
        known.learn("a", what(1), &[profile("x")], hour, |_| true);
        known.learn("a", what(1), &[profile("y")], hour, |p| {
            p["nfInstanceId"] != "x"
        });
        assert_eq!(known.recall("a", &what(1)).len(), 2);
    }
}
