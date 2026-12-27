//! The CHF of a charging session (#2737, TS 32.255 §5.1.8, TS 23.501 §6.3.11): the one the PCF
//! names, else the configured one, else one that the NRF lists or the SCP finds.
//!
//! The NRF is asked in the background ([`watch`]) and not for a session, so that no session
//! waits for it. What it said holds while it does not answer.
//!
//! A CHF that was there and is not listed any more is down, not taken away: charging goes on
//! and waits for it. Only `smf.charging.enabled` turns charging off.

use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::delegated::{delegates, Factor, Wanted};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::selection::{order_profiles, Among};
use nextgcore_sbi::subscriber::{list, range_pattern, subscriber_infos, Subscriber};
use nextgcore_sbi::types::{NfType, SbiServiceType};
use nextgcore_sbi::uri_encode::uri_authority;
use serde_json::{json, Value};

use crate::policy::{profile_serves_snssai, valid_sd};

const SERVICE: SbiServiceType = SbiServiceType::NchfConvergedcharging;
/// TS 32.291 §6.1.3.1.
const CHARGING_DATA: &str = "/nchf-convergedcharging/v3/chargingdata";
/// How often the NRF is asked for the CHFs.
const LOOK_EVERY: Duration = Duration::from_secs(30);
/// How long no session is charged after the SCP found no CHF.
const NONE_FOR: Duration = Duration::from_secs(60);

/// The session a CHF is looked for.
#[derive(Debug, Clone, Default)]
pub struct Session {
    /// None for an emergency session without a SUPI.
    pub supi: Option<String>,
    pub gpsi: Option<String>,
    pub sst: u8,
    pub sd: Option<String>,
    /// `primaryChfAddress` of the PCF's `chargingInfo`.
    pub named_by_pcf: Option<String>,
    /// `secondaryChfAddress`.
    pub second_named: Option<String>,
}

/// Where a charging session is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chf {
    /// The apiRoot of its service.
    At(String),
    /// The SCP finds it.
    Delegated,
}

/// Why there is no CHF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoChf {
    None,
    /// The NRF has not answered yet.
    NotKnown,
    /// There was one, and it is not listed now.
    Down,
}

#[derive(Default)]
struct Known {
    /// `smf.charging.enabled` is false.
    off: bool,
    configured: Option<String>,
    /// The NRF is asked ([`watch`]).
    watched: bool,
    /// There is no NRF to ask.
    without_nrf: bool,
    /// Its last answer.
    listed: Option<Vec<Value>>,
    /// The CHFs that it listed before, and does not now.
    gone: Vec<Value>,
    /// Sessions of the state file were charged at a CHF that the NRF or the SCP had.
    seen_before: bool,
    /// The SCP found one since the start.
    scp_found: bool,
    /// The SCP found none then.
    scp_found_none: Option<Instant>,
    /// There was a warning that the CHFs are down, or a line that one is back, then.
    down: bool,
    down_since: Option<Instant>,
}

/// How many CHFs that are gone are remembered.
const GONE_KEPT: usize = 64;

impl Known {
    /// The NRF lists `listed` now.
    fn list(&mut self, listed: Vec<Value>) {
        let is_in = |all: &[Value], p: &Value| {
            let id = &p["nfInstanceId"];
            all.iter().any(|q| q["nfInstanceId"] == *id)
        };
        let before = self.listed.take().unwrap_or_default();
        self.gone.extend(before);
        self.gone.retain(|p| !is_in(&listed, p));
        let too_many = self.gone.len().saturating_sub(GONE_KEPT);
        self.gone.drain(..too_many);
        let down = listed.is_empty() && (!self.gone.is_empty() || self.seen_before);
        self.listed = Some(listed);
        self.say_down(down);
    }

    /// Whether the CHF for `session`, which the NRF does not list, was there before.
    fn was_there(&self, session: &Session) -> bool {
        let none = self.listed.as_ref().is_some_and(Vec::is_empty);
        !self.without_nrf
            && (none && self.seen_before || self.gone.iter().any(|p| serves(p, session)))
    }

    /// The SCP found a CHF, or none.
    fn scp_says(&mut self, found: bool) {
        self.scp_found |= found;
        self.scp_found_none = (!found).then(Instant::now);
        // It may find one for some subscribers and none for others: not a line for each.
        let quiet = self.down_since.is_none_or(|t| t.elapsed() >= NONE_FOR);
        if quiet {
            self.say_down(!found && self.scp_was_there());
        }
    }

    fn scp_was_there(&self) -> bool {
        self.scp_found || self.seen_before
    }

    fn say_down(&mut self, down: bool) {
        if std::mem::replace(&mut self.down, down) == down {
            return;
        }
        self.down_since = Some(Instant::now());
        match down {
            true => log::warn!(
                "Charging: no CHF is found any more. PDU sessions are still counted, and reported \
                 when there is one again (smf.charging.enabled: false turns charging off)"
            ),
            false => log::info!("Charging: there is a CHF again"),
        }
    }
}

static KNOWN: Mutex<Known> = Mutex::new(Known {
    off: false,
    configured: None,
    watched: false,
    without_nrf: false,
    listed: None,
    gone: Vec::new(),
    seen_before: false,
    scp_found: false,
    scp_found_none: None,
    down: false,
    down_since: None,
});

fn known() -> MutexGuard<'static, Known> {
    KNOWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The apiRoot `uri`, without a slash at its end.
pub fn api_root(uri: &str) -> Option<String> {
    let uri = uri.trim().trim_end_matches('/');
    let http = uri.starts_with("http://") || uri.starts_with("https://");
    (http && !uri.contains(['?', '#']) && nextgcore_sbi::nrf_tls::parse_nrf_uri(uri).is_some())
        .then(|| uri.to_string())
}

/// The address the PCF names: an FQDN or an IP address, with a port or not, or a URI (TS
/// 29.512 §5.6.2.17 has only `Uri`; a bare name is taken, too).
fn named(address: &str) -> Option<String> {
    match address.contains("://") {
        true => api_root(address),
        false => {
            let scheme = nextgcore_sbi::security::sbi_peer_client_config(address, 0).scheme;
            api_root(&format!("{}://{}", scheme.as_str(), address.trim()))
        }
    }
}

pub fn configure(enabled: bool, uri: Option<String>) {
    let mut known = known();
    known.off = !enabled;
    known.configured = uri;
}

/// Whether `smf.charging.enabled` is false.
pub fn is_off() -> bool {
    known().off
}

/// Sessions of the state file are charged at a CHF that was not configured or named by the PCF.
pub fn was_there_before() {
    known().seen_before = true;
}

/// Whether there may be a CHF for `session`. No request is made.
pub fn may_be_there(session: &Session) -> bool {
    let found = find(session, None);
    say(&found);
    found != Err(NoChf::None)
}

/// One line when it begins that sessions are charged, or that they are not.
fn say(found: &Result<Chf, NoChf>) {
    static SAID: AtomicU8 = AtomicU8::new(0);
    let state = match found {
        _ if known().off => 3,
        Ok(_) => 1,
        Err(NoChf::None) if known().listed.as_ref().is_none_or(Vec::is_empty) => 2,
        // There is one, but not for this session.
        Err(_) => return,
    };
    if SAID.swap(state, Relaxed) == state {
        return;
    }
    match state {
        1 => log::info!("Charging: there is a CHF, new PDU sessions are charged"),
        3 => log::info!(
            "Charging is off (smf.charging.enabled is false); new PDU sessions are not charged"
        ),
        _ => log::info!(
            "Charging is off: no CHF is configured (smf.charging.chf), named by the PCF, or \
             found through the NRF; new PDU sessions are not charged"
        ),
    }
}

/// The CHF for `session`, another one than `not` if there is one.
pub fn find(session: &Session, not: Option<&Chf>) -> Result<Chf, NoChf> {
    let all = all_for(session)?;
    let other = all.iter().find(|c| Some(*c) != not);
    other.or(all.first()).cloned().ok_or(NoChf::None)
}

/// Another CHF for `session` than the one that has `resource`, and than `tried`: the session can
/// go on there.
pub fn other_than(session: &Session, resource: &str, tried: &[Chf]) -> Option<Chf> {
    // Its Location may have the other scheme.
    let after_scheme = |uri: &str| uri.split_once("://").map(|(_, rest)| rest.to_string());
    let resource = after_scheme(resource)?;
    let has_it = |chf: &Chf| match chf {
        Chf::At(root) => after_scheme(root).is_some_and(|root| {
            let path = resource.strip_prefix(&root);
            path.is_some_and(|path| path.starts_with('/'))
        }),
        Chf::Delegated => false,
    };
    let mut all = all_for(session).ok()?.into_iter();
    all.find(|chf| !has_it(chf) && !tried.contains(chf))
}

/// The path of `resource` at any CHF.
fn path_of(resource: &str) -> Option<&str> {
    resource.find(CHARGING_DATA).map(|at| &resource[at..])
}

/// The CHFs for `session`, the best one first.
fn all_for(session: &Session) -> Result<Vec<Chf>, NoChf> {
    if known().off {
        return Err(NoChf::None);
    }
    let by_pcf = [&session.named_by_pcf, &session.second_named];
    let by_pcf: Vec<Chf> = (by_pcf.into_iter().flatten())
        .filter_map(|address| named(address).map(Chf::At))
        .collect();
    if !by_pcf.is_empty() {
        return Ok(by_pcf);
    }
    let known = known();
    if let Some(root) = &known.configured {
        return Ok(vec![Chf::At(root.clone())]);
    }
    if delegates() {
        let none = known.scp_found_none.is_some_and(|t| t.elapsed() < NONE_FOR);
        return match none && !known.scp_was_there() {
            true => Err(NoChf::None),
            false => Ok(vec![Chf::Delegated]),
        };
    }
    let Some(listed) = &known.listed else {
        return Err(match known.watched {
            true => NoChf::NotKnown,
            false => NoChf::None,
        });
    };
    let serving: Vec<Value> = (listed.iter())
        .filter(|p| serves(p, session))
        .cloned()
        .collect();
    if serving.is_empty() {
        return Err(match known.was_there(session) {
            true => NoChf::Down,
            false => NoChf::None,
        });
    }
    drop(known);
    let ordered = order_profiles(&serving, SERVICE.to_name(), Among::ByCapacity);
    Ok(ordered.into_iter().filter_map(endpoint_of).collect())
}

fn service_of(profile: &Value) -> Option<&Value> {
    let services = profile["nfServices"].as_array()?;
    services
        .iter()
        .find(|s| s["serviceName"] == SERVICE.to_name())
}

impl Session {
    fn subscriber(&self) -> Subscriber<'_> {
        Subscriber {
            supi: self.supi.as_deref(),
            gpsi: self.gpsi.as_deref(),
            ..Default::default()
        }
    }
}

/// Whether a CHF serves the session by its profile: `chfInfo` (TS 29.510 §6.1.6.2.32) and the
/// slices. What a profile does not state does not limit it.
fn serves(profile: &Value, session: &Session) -> bool {
    let subscriber = session.subscriber();
    let infos = subscriber_infos(profile);
    // One entry has to cover the subscriber in all.
    let covers = |info: &&Value| subscriber.is_in(info) && has_plmn_of(info, session);
    service_of(profile).is_some()
        && subscriber.is_served_by(profile)
        && (infos.is_empty() || infos.iter().any(covers))
        && profile_serves_snssai(profile, None, session.sst, session.sd.as_deref())
}

/// Whether the `plmnRangeList` of a `chfInfo` has the home network of the subscriber (TS 32.255
/// §5.1.9.2). A SUPI does not say how long its MNC is; the bounds of a range do.
fn has_plmn_of(info: &Value, session: &Session) -> bool {
    let imsi = (session.supi.as_deref()).and_then(|supi| supi.strip_prefix("imsi-"));
    let (Some(ranges), Some(imsi)) = (list(info, "plmnRangeList"), imsi) else {
        return true;
    };
    let plmn = |digits: usize| imsi.get(..digits);
    ranges.iter().any(|range| {
        if let Some(pattern) = range["pattern"].as_str() {
            let pattern = range_pattern(pattern);
            let has = |plmn: &str| {
                let pattern = pattern.as_ref();
                pattern.is_some_and(|p| p.is_match(plmn.as_bytes()))
            };
            return [5, 6].into_iter().filter_map(plmn).any(has);
        }
        let (start, end) = (range["start"].as_str(), range["end"].as_str());
        let (Some(start), Some(end)) = (start, end) else {
            return false;
        };
        matches!(start.len(), 5 | 6)
            && start.len() == end.len()
            && plmn(start.len()).is_some_and(|plmn| (start..=end).contains(&plmn))
    })
}

fn endpoint_of(profile: &Value) -> Option<Chf> {
    let service = service_of(profile);
    let host = nextgcore_sbi::nf_addressing::service_host(profile, service)?;
    let port = nextgcore_sbi::nf_addressing::service_port(service).unwrap_or(7777);
    let scheme = nextgcore_sbi::security::sbi_peer_client_config(&host, port).scheme;
    let prefix = service.and_then(|s| s["apiPrefix"].as_str());
    let prefix = prefix.unwrap_or_default().trim_matches('/');
    let authority = uri_authority(&host, port);
    api_root(&format!("{}://{authority}/{prefix}", scheme.as_str())).map(Chf::At)
}

/// Ask the NRF for the CHFs again and again, from the start of the SMF. Without an NRF, with a
/// configured CHF, and with an SCP that does the discovery, there is nothing to ask.
pub fn watch() -> Option<tokio::task::JoinHandle<()>> {
    let mut known = known();
    if known.off || known.configured.is_some() || delegates() {
        return None;
    }
    known.watched = true;
    drop(known);
    Some(tokio::spawn(async {
        loop {
            look().await;
            tokio::time::sleep(LOOK_EVERY).await;
        }
    }))
}

/// Ask the NRF once.
pub async fn look() {
    let Some(nrf) = global_context().get_nrf_uri().await else {
        let mut known = known();
        known.without_nrf = true;
        known.listed = Some(Vec::new());
        return;
    };
    match ask(&nrf).await {
        Ok(listed) => known().list(listed),
        Err(why) => log::debug!("NRF discovery of a CHF failed: {why}"),
    }
}

async fn ask(nrf: &str) -> Result<Vec<Value>, String> {
    let config = nextgcore_sbi::nrf_tls::nrf_client_config_for_uri(nrf);
    let client = crate::kept_client::kept_client(config.ok_or("its URI is not usable")?, None);
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances");
    request.http.set_param("target-nf-type", "CHF");
    request.http.set_param("requester-nf-type", "SMF");
    request.http.set_param("service-names", SERVICE.to_name());
    let answer = client.send_request(request).await;
    let answer = answer.map_err(|e| nextgcore_sbi::log_redact::SendFailure::of(&e).to_string())?;
    if answer.status != 200 {
        return Err(format!("status {}", answer.status));
    }
    let body = answer.http.content.as_deref().unwrap_or_default();
    let body: Value = serde_json::from_str(body).map_err(|e| format!("no SearchResult: {e}"))?;
    let listed = body["nfInstances"].as_array();
    Ok(listed.ok_or("a SearchResult without nfInstances")?.clone())
}

/// Why a request has no answer.
#[derive(Debug)]
pub struct Failed {
    pub why: String,
    /// The CHF may have processed it.
    pub perhaps_processed: bool,
    /// The SCP found no CHF.
    pub no_chf: bool,
}

impl Failed {
    fn of(e: &SbiError) -> Self {
        let no_chf = matches!(e, SbiError::NoProducer(_));
        Self {
            why: nextgcore_sbi::log_redact::SendFailure::of(e).to_string(),
            perhaps_processed: !no_chf
                && !e.is_undelivered()
                && !matches!(e, SbiError::OverloadShed(_)),
            no_chf,
        }
    }
}

/// Open a charging session (Create, TS 32.291 §5.2.2.2): the answer, and the absolute URI of
/// what was created.
pub async fn create(
    chf: &Chf,
    session: &Session,
    body: &Value,
) -> Result<(SbiResponse, Option<String>), Failed> {
    let (response, root) = match chf {
        Chf::At(root) => (
            post(&format!("{root}{CHARGING_DATA}"), body).await?,
            root.clone(),
        ),
        Chf::Delegated => {
            let response = delegated(session, CHARGING_DATA, body).await?;
            let root = root_of(&response);
            (response, root)
        }
    };
    let location = response.http.get_header("location").map(|l| l.trim());
    let created = location.and_then(|l| match l.starts_with('/') && !l.starts_with("//") {
        // RFC 9110 §10.2.2: relative to the URI of the request.
        true => {
            let authority = root
                .split_once("://")
                .map(|(s, rest)| format!("{s}://{}", rest.split('/').next().unwrap_or_default()))?;
            api_root(&format!("{authority}{l}"))
        }
        false => api_root(l),
    });
    Ok((response, created))
}

/// The CHF that the SCP found for the request with this answer.
fn root_of(response: &SbiResponse) -> String {
    let authority = response.header.authority.as_deref().unwrap_or_default();
    let scheme = nextgcore_sbi::security::sbi_peer_client_config(authority, 0).scheme;
    format!("{}://{authority}", scheme.as_str())
}

/// Go on at `chf` with the session that had `resource` at another one (TS 32.290 §5.5.2): its
/// answer to `operation`, and the resource there.
pub async fn go_on_at(
    chf: &Chf,
    session: &Session,
    (resource, operation): (&str, &str),
    body: &Value,
) -> Result<(SbiResponse, Option<String>), Failed> {
    let path = path_of(resource).unwrap_or(CHARGING_DATA);
    let (response, root) = match chf {
        Chf::At(root) => {
            let uri = format!("{root}{path}/{operation}");
            (post(&uri, body).await?, root.clone())
        }
        Chf::Delegated => {
            let response = delegated(session, &format!("{path}/{operation}"), body).await?;
            let root = root_of(&response);
            (response, root)
        }
    };
    Ok((response, api_root(&format!("{root}{path}"))))
}

async fn delegated(session: &Session, path: &str, body: &Value) -> Result<SbiResponse, Failed> {
    let mut snssai = json!({ "sst": session.sst });
    if let Some(sd) = session.sd.as_deref().filter(|sd| valid_sd(sd)) {
        snssai["sd"] = sd.into();
    }
    let wanted =
        Wanted::new(NfType::Chf, SERVICE).with(Factor::Snssais, json!([snssai]).to_string());
    let wanted = session.subscriber().add_to(wanted);
    let request = request(path, body)?;
    let client = wanted.client(crate::oauth2_client());
    let mut answer = client
        .send_request(request)
        .await
        .map_err(|e| Failed::of(&e));
    let mut known = known();
    match &mut answer {
        Err(e) if e.no_chf => {
            known.scp_says(false);
            e.no_chf = !known.scp_was_there();
        }
        Ok(_) => known.scp_says(true),
        Err(_) => {}
    }
    drop(known);
    answer
}

fn request(path: &str, body: &Value) -> Result<SbiRequest, Failed> {
    let request = SbiRequest::post(path).with_json_body(body);
    request.map_err(|e| Failed::of(&e.into()))
}

/// POST `body` to the absolute `uri` at a CHF.
pub async fn post(uri: &str, body: &Value) -> Result<SbiResponse, Failed> {
    let unusable = || Failed {
        why: "its URI is not usable".into(),
        perhaps_processed: false,
        no_chf: false,
    };
    let (_, host, port) = nextgcore_sbi::nrf_tls::parse_nrf_uri(uri).ok_or_else(unusable)?;
    let after_scheme = uri.split_once("://").map(|(_, rest)| rest);
    let path = after_scheme.and_then(|rest| Some(&rest[rest.find('/')?..]));
    let config = nextgcore_sbi::security::sbi_peer_client_config(&host, port);
    let client = crate::kept_client::kept_client(config, Some(NfType::Chf));
    let request = request(path.ok_or_else(unusable)?, body)?;
    client
        .send_request(request)
        .await
        .map_err(|e| Failed::of(&e))
}

/// The CHFs as a test wants them; back to none when it drops.
#[cfg(test)]
pub(crate) struct ForTest;

#[cfg(test)]
impl ForTest {
    pub(crate) fn configured(uri: &str) -> Self {
        configure(true, Some(api_root(uri).expect("a URI")));
        Self
    }

    /// `None`: the NRF has not answered.
    pub(crate) fn listed(profiles: Option<Vec<Value>>) -> Self {
        let mut known = known();
        known.watched = true;
        known.listed = profiles;
        Self
    }

    /// The NRF lists `profiles` now.
    pub(crate) fn lists(&self, profiles: Vec<Value>) {
        known().list(profiles);
    }

    pub(crate) fn is_down() -> bool {
        known().down
    }
}

#[cfg(test)]
impl Drop for ForTest {
    fn drop(&mut self) {
        *known() = Known::default();
        crate::usage_mon::forget_all_for_test();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(id: &str, host: &str, more: Value) -> Value {
        let mut profile = json!({
            "nfInstanceId": id, "nfType": "CHF", "nfStatus": "REGISTERED",
            "nfServices": [{
                "serviceName": "nchf-convergedcharging", "scheme": "http",
                "ipEndPoints": [{ "ipv4Address": host, "port": 8080 }],
            }],
        });
        crate::policy::merge_patch(&mut profile, &more);
        profile
    }

    fn session(supi: &str) -> Session {
        Session {
            supi: Some(supi.into()),
            sst: 1,
            ..Default::default()
        }
    }

    fn host(found: Result<Chf, NoChf>) -> String {
        match found {
            Ok(Chf::At(root)) => root.rsplit("//").next().unwrap().to_string(),
            other => format!("{other:?}"),
        }
    }

    /// The next CHF is another one for the session than the one that has it, and than those that
    /// were tried. The PCF names a second one itself.
    #[tokio::test]
    async fn another_chf_goes_on_2737() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let mine = session("imsi-001010000000007");
        let others = json!({ "chfInfo": { "supiRangeList": [{ "start": "9", "end": "9" }] } });
        let at = |n: u8| format!("192.0.2.{n}");
        let _chf = ForTest::listed(Some(vec![
            profile("a", &at(1), json!({ "priority": 1 })),
            profile("b", &at(2), others),
            profile("c", &at(3), json!({ "priority": 3 })),
            profile("d", &at(4), json!({ "priority": 4 })),
        ]));
        let next = |session: &Session, resource: &str, tried: &[Chf]| {
            other_than(session, resource, tried).map(|c| host(Ok(c)))
        };
        let resource = format!("http://192.0.2.1:8080{CHARGING_DATA}/7");
        let third = Chf::At("http://192.0.2.3:8080".into());
        assert_eq!(next(&mine, &resource, &[]).unwrap(), "192.0.2.3:8080");
        let tls = resource.replace("http:", "https:");
        assert_eq!(next(&mine, &tls, &[]).unwrap(), "192.0.2.3:8080");
        let tried = [third.clone()];
        assert_eq!(next(&mine, &resource, &tried).unwrap(), "192.0.2.4:8080");
        let tried = [third, Chf::At("http://192.0.2.4:8080".into())];
        assert_eq!(next(&mine, &resource, &tried), None);
        let port = format!("http://192.0.2.1:80809{CHARGING_DATA}/7");
        assert_eq!(next(&mine, &port, &tried).unwrap(), "192.0.2.1:8080");

        let named = Session {
            named_by_pcf: Some("http://192.0.2.8:82".into()),
            second_named: Some("http://192.0.2.9:82".into()),
            ..mine.clone()
        };
        let first = find(&named, None).unwrap();
        assert_eq!(host(Ok(first.clone())), "192.0.2.8:82");
        assert_eq!(host(find(&named, Some(&first))), "192.0.2.9:82");
        let resource = format!("http://192.0.2.8:82{CHARGING_DATA}/7");
        assert_eq!(next(&named, &resource, &[]).unwrap(), "192.0.2.9:82");
        configure(true, api_root("http://192.0.2.1:8080"));
        let resource = format!("http://192.0.2.1:8080{CHARGING_DATA}/7");
        assert_eq!(next(&mine, &resource, &[]), None, "one is configured");
        assert_eq!(
            path_of("http://h/x/nchf-convergedcharging/v3/chargingdata/7"),
            Some("/nchf-convergedcharging/v3/chargingdata/7")
        );
        assert_eq!(path_of("http://h/7"), None);
    }

    /// The PCF's comes first, then the configured one, then the listed ones that serve the
    /// subscriber and the slice, by priority.
    #[tokio::test]
    async fn the_chf_is_chosen_in_order_2737() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let mine = session("imsi-001010000000007");
        assert_eq!(
            find(&mine, None),
            Err(NoChf::None),
            "neither an NRF nor a CHF"
        );
        let range = |start: &str, end: &str| json!({ "priority": 1, "chfInfo": { "supiRangeList": [{ "start": start, "end": end }] } });
        let listed = vec![
            profile("a", "192.0.2.1", json!({ "priority": 5 })),
            profile(
                "b",
                "192.0.2.2",
                range("001010000000100", "001010000000199"),
            ),
            profile(
                "c",
                "192.0.2.3",
                json!({ "priority": 2, "sNssais": [{ "sst": 9 }] }),
            ),
            profile("d", "192.0.2.4", json!({ "priority": 3 })),
            profile("e", "192.0.2.5", json!({ "priority": 0, "nfServices": [] })),
        ];
        let _chf = ForTest::listed(Some(listed));
        assert_eq!(host(find(&mine, None)), "192.0.2.4:8080");
        assert_eq!(
            host(find(&session("imsi-001010000000150"), None)),
            "192.0.2.2:8080"
        );
        let down = find(&mine, None).unwrap();
        assert_eq!(
            host(find(&mine, Some(&down))),
            "192.0.2.1:8080",
            "another one"
        );
        configure(true, api_root("http://192.0.2.9:81/x/"));
        assert_eq!(host(find(&mine, None)), "192.0.2.9:81/x");
        let named = |address: &str| Session {
            named_by_pcf: Some(address.into()),
            ..mine.clone()
        };
        assert_eq!(
            host(find(&named("http://192.0.2.8:82"), None)),
            "192.0.2.8:82"
        );
        assert_eq!(host(find(&named("chf.example:83"), None)), "chf.example:83");
        assert_eq!(
            host(find(&named("http://"), None)),
            "192.0.2.9:81/x",
            "no address"
        );
    }

    /// A CHF for some home networks serves their subscribers only; the bounds say how long the
    /// MNC is. One entry of its data has to cover the subscriber in all.
    #[test]
    fn a_chf_serves_the_plmns_of_its_ranges_2737() {
        let serves = |info: Value, supi: &str| {
            let profile = profile("a", "192.0.2.1", json!({ "chfInfo": info }));
            super::serves(&profile, &session(supi))
        };
        let plmns = |ranges: Value| json!({ "plmnRangeList": ranges });
        let short = plmns(json!([{ "start": "00101", "end": "00103" }]));
        assert!(serves(short.clone(), "imsi-001010000000007"));
        assert!(serves(short.clone(), "imsi-001039999999999"));
        assert!(!serves(short.clone(), "imsi-001040000000007"));
        assert!(serves(short, "nai-user@example.org"), "not known");
        let long = plmns(json!([{ "start": "310410", "end": "310410" }]));
        assert!(serves(long.clone(), "imsi-310410000000007"));
        assert!(!serves(long, "imsi-310411000000007"));
        let pattern = plmns(json!([{ "pattern": "^0010[12]$" }, { "pattern": "310410" }]));
        assert!(serves(pattern.clone(), "imsi-001020000000007"));
        assert!(serves(pattern.clone(), "imsi-310410000000007"));
        assert!(!serves(pattern, "imsi-001030000000007"));
        assert!(!serves(
            plmns(json!([{ "start": "00101" }])),
            "imsi-001010000000007"
        ));

        let supis = json!([{ "start": "001010000000000", "end": "001019999999999" }]);
        let own = json!({ "supiRangeList": supis.clone() });
        assert!(serves(own, "imsi-001010000000007"));
        let two = json!({ "chfInfo": null, "chfInfoList": {
            "a": { "supiRangeList": supis, "plmnRangeList": [{ "start": "00102", "end": "00102" }] },
            "b": { "plmnRangeList": [{ "start": "00103", "end": "00103" }] },
            "c": { "supiRangeList": [{ "start": "001040000000000", "end": "001049999999999" }],
                "plmnRangeList": [{ "start": "00101", "end": "00101" }] },
        } });
        let two = profile("a", "192.0.2.1", two);
        assert!(!super::serves(&two, &session("imsi-001010000000007")));
        assert!(super::serves(&two, &session("imsi-001030000000007")));
    }

    /// A CHF that is not listed any more is down for the subscribers it served, until it or
    /// another one for them is listed. For the others there is none, as before.
    #[tokio::test]
    async fn a_chf_that_was_listed_is_down_2737() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let chf = ForTest::listed(None);
        let served = session("imsi-001010000000150");
        let other = session("imsi-001010000000007");
        let range = json!({ "chfInfo": { "supiRangeList": [{ "start": "001010000000100", "end": "001010000000199" }] } });
        let ranged = || profile("a", "192.0.2.1", range.clone());
        chf.lists(Vec::new());
        assert_eq!(find(&served, None), Err(NoChf::None), "there never was one");
        assert!(!ForTest::is_down());
        chf.lists(vec![ranged()]);
        chf.lists(Vec::new());
        assert!(ForTest::is_down());
        assert_eq!(find(&served, None), Err(NoChf::Down));
        assert!(may_be_there(&served), "a new session begins");
        assert_eq!(find(&other, None), Err(NoChf::None));
        let elsewhere = json!({ "chfInfo": { "supiRangeList": [{ "start": "9", "end": "9" }] } });
        chf.lists(vec![profile("b", "192.0.2.2", elsewhere)]);
        assert!(!ForTest::is_down());
        assert_eq!(find(&served, None), Err(NoChf::Down));
        chf.lists(vec![ranged()]);
        assert_eq!(host(find(&served, None)), "192.0.2.1:8080");
        // It comes back with other ranges: what it served before does not count.
        chf.lists(vec![profile(
            "a",
            "192.0.2.1",
            json!({ "sNssais": [{ "sst": 9 }] }),
        )]);
        chf.lists(Vec::new());
        chf.lists(vec![profile(
            "b",
            "192.0.2.2",
            json!({ "sNssais": [{ "sst": 9 }] }),
        )]);
        assert_eq!(find(&served, None), Err(NoChf::None));
        for n in 0..3 * GONE_KEPT {
            chf.lists(vec![profile(&format!("c{n}"), "192.0.2.3", json!({}))]);
        }
        assert_eq!(known().gone.len(), GONE_KEPT);
        configure(false, None);
        assert_eq!(find(&served, None), Err(NoChf::None), "turned off");
    }

    /// After a restart the sessions of the state file say that there was a CHF. Without an NRF
    /// there is none to come back.
    #[tokio::test]
    async fn the_restored_sessions_say_there_was_one_2737() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let chf = ForTest::listed(None);
        let mine = session("imsi-001010000000007");
        was_there_before();
        chf.lists(Vec::new());
        assert!(ForTest::is_down());
        assert_eq!(find(&mine, None), Err(NoChf::Down));
        known().without_nrf = true;
        assert_eq!(find(&mine, None), Err(NoChf::None));
    }

    /// While the NRF has not answered, there may be a CHF; once it lists none, there is none.
    #[tokio::test]
    async fn no_answer_of_the_nrf_is_not_no_chf_2737() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let mine = session("imsi-001010000000007");
        let _chf = ForTest::listed(None);
        assert_eq!(find(&mine, None), Err(NoChf::NotKnown));
        assert!(may_be_there(&mine));
        let _chf = ForTest::listed(Some(Vec::new()));
        assert_eq!(find(&mine, None), Err(NoChf::None));
        assert!(!may_be_there(&mine));
    }
}
