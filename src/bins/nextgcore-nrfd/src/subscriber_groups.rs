//! The NF group of a subscriber (#3528). A profile with a `groupId` and without identity
//! ranges leaves to the NRF which subscribers the NF serves (TS 29.510 Table 6.1.6.2.7-1
//! NOTE 1). The NRF asks a UDR for the group, Nudr_GroupIDmap_Query (TS 23.501 §6.3.1,
//! TS 23.502 §5.2.12.3). The UDR is one of the NRF's own registry, so this needs no discovery.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Duration;

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::nf_addressing::{service_host, service_port};
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::selection::{order_profiles, Among};
use nextgcore_sbi::service_list::services_of;
use nextgcore_sbi::subscriber::{group_without_ranges, subscriber_infos, GPSI_RANGES, SUPI_RANGES};
use nextgcore_sbi::types::{NfType, UriScheme};
use serde_json::Value;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::nnrf_handler::{nf_manager, DiscoveryQuery};
use crate::sbi_path::{attach_oauth2, own_client_config};

const SERVICE: &str = "nudr-group-id-map";
/// The longest identity that is asked for. A NAI has at most 253 octets (RFC 7542 §2.2).
const MAX_IDENTITY_LEN: usize = 300;
/// How many UDRs one lookup asks, the next one when one gives no answer.
const UDRS_ASKED: usize = 2;

struct Limits {
    /// How long a discovery waits. An NF gives the NRF 10 s.
    wait: Duration,
    /// How long a lookup goes on for the next discoveries, for each UDR: the first one also
    /// needs a connection and a token.
    ask: Duration,
    /// How long a group is kept.
    known: Duration,
    /// How long it is kept that the UDR has no group for the subscriber.
    unassigned: Duration,
    /// How long no UDR is asked after one gave no answer.
    pause: Duration,
    /// Subscribers kept.
    entries: usize,
}

const LIMITS: Limits = Limits {
    wait: Duration::from_secs(1),
    ask: Duration::from_secs(3),
    known: Duration::from_secs(300),
    unassigned: Duration::from_secs(30),
    pause: Duration::from_secs(10),
    entries: 10_000,
};

/// The answer of a UDR, and until when it holds.
#[derive(Clone)]
struct Answer {
    group: Option<String>,
    until: Instant,
}

/// `None` while the lookup goes on. A lookup that failed drops its sender.
type Lookup = watch::Receiver<Option<Answer>>;

fn is_going_on(lookup: &Lookup) -> bool {
    lookup.borrow().is_none() && lookup.has_changed().is_ok()
}

fn is_usable(lookup: &Lookup, now: Instant) -> bool {
    let answered = lookup.borrow().as_ref().map(|answer| answer.until > now);
    answered.unwrap_or_else(|| is_going_on(lookup))
}

#[derive(Default)]
struct State {
    /// By NF type and identity.
    lookups: HashMap<(String, String), Lookup>,
    paused_until: Option<Instant>,
}

struct Groups {
    limits: Limits,
    state: Mutex<State>,
}

static GROUPS: LazyLock<Groups> = LazyLock::new(|| Groups::new(LIMITS));

impl Groups {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The group of `identity` for `nf_type`, or `None` when it is not known in time.
    async fn group_of(
        &'static self,
        nf_type: &str,
        identity: &str,
        udrs: impl FnOnce() -> Vec<Value>,
    ) -> Option<String> {
        let mut lookup = self.lookup(nf_type, identity, udrs)?;
        let answer = lookup.wait_for(Option::is_some);
        let Ok(answer) = tokio::time::timeout(self.limits.wait, answer).await else {
            self.pause(&format!("no answer in {:?}", self.limits.wait));
            return None;
        };
        let answer = answer.ok()?.clone();
        answer?.group
    }

    /// The lookup for `identity` that was made or goes on, else a new one.
    fn lookup(
        &'static self,
        nf_type: &str,
        identity: &str,
        udrs: impl FnOnce() -> Vec<Value>,
    ) -> Option<Lookup> {
        if identity.len() > MAX_IDENTITY_LEN {
            return None;
        }
        let key = (nf_type.to_ascii_uppercase(), identity.to_string());
        let now = Instant::now();
        let mut state = self.state();
        let known = state.lookups.get(&key);
        if let Some(lookup) = known.filter(|lookup| is_usable(lookup, now)) {
            return Some(lookup.clone());
        }
        if state.paused_until.is_some_and(|until| until > now) {
            return None;
        }
        let udrs = udrs();
        if udrs.is_empty() {
            return None;
        }
        if state.lookups.len() >= self.limits.entries {
            state.lookups.retain(|_, lookup| is_usable(lookup, now));
        }
        if state.lookups.len() >= self.limits.entries {
            state.lookups.retain(|_, lookup| is_going_on(lookup));
        }
        if state.lookups.len() >= self.limits.entries {
            return None;
        }
        let (answer, lookup) = watch::channel(None);
        state.lookups.insert(key.clone(), lookup.clone());
        // A task of its own: it goes on when the discovery that began it has ended.
        tokio::spawn(async move {
            match self.ask_one_of(&udrs, &key.0, &key.1).await {
                Ok(group) => {
                    let kept = match group {
                        Some(_) => self.limits.known,
                        None => self.limits.unassigned,
                    };
                    let until = Instant::now() + kept;
                    self.state().paused_until = None;
                    answer.send_replace(Some(Answer { group, until }));
                }
                Err(why) => {
                    self.pause(&why);
                    self.state().lookups.remove(&key);
                    // Now the discoveries that wait go on.
                    drop(answer);
                }
            }
        });
        Some(lookup)
    }

    /// Ask no UDR for a while.
    fn pause(&self, why: &str) {
        let now = Instant::now();
        let mut state = self.state();
        if state.paused_until.is_some_and(|until| until > now) {
            return;
        }
        state.paused_until = Some(now + self.limits.pause);
        drop(state);
        log::warn!(
            "no UDR told the NF group of a subscriber: {why}. For {:?} a discovery also gives the \
             NFs of other groups, unless the group is known already",
            self.limits.pause
        );
    }

    async fn ask_one_of(
        &self,
        udrs: &[Value],
        nf_type: &str,
        identity: &str,
    ) -> Result<Option<String>, String> {
        let mut failed = Vec::new();
        for udr in udrs.iter().take(UDRS_ASKED) {
            let id = udr["nfInstanceId"].as_str().unwrap_or_default();
            let answer = tokio::time::timeout(self.limits.ask, ask(udr, nf_type, identity)).await;
            match answer.unwrap_or_else(|_| Err(format!("no answer in {:?}", self.limits.ask))) {
                Ok(group) => return Ok(group),
                Err(why) => failed.push(format!("UDR {id}: {why}")),
            }
        }
        Err(failed.join(", "))
    }
}

/// The registered UDRs with the service, the first to ask first.
fn udrs() -> Vec<Value> {
    let with_the_service: Vec<Value> = nf_manager()
        .list()
        .into_iter()
        .filter(|nf| {
            nf.nf_type.eq_ignore_ascii_case("UDR")
                && nf.nf_status.eq_ignore_ascii_case("REGISTERED")
        })
        .map(|nf| nf.to_json())
        .filter(|udr| service_of(udr).is_some())
        .collect();
    let ordered = order_profiles(&with_the_service, SERVICE, Among::ByCapacity);
    ordered.into_iter().cloned().collect()
}

fn service_of(udr: &Value) -> Option<&Value> {
    let mut services = services_of(udr).into_iter();
    services.find(|service| service["serviceName"] == SERVICE)
}

/// Nudr_GroupIDmap_Query (TS 29.504 §6.2.3.2.3.1). `Ok(None)`: the UDR has no group for the
/// subscriber.
async fn ask(udr: &Value, nf_type: &str, identity: &str) -> Result<Option<String>, String> {
    let service = service_of(udr);
    let host = service_host(udr, service).ok_or("its profile has no address")?;
    let scheme = match service.and_then(|s| s["scheme"].as_str()) {
        Some("https") => UriScheme::Https,
        _ => UriScheme::Http,
    };
    let port = service_port(service).unwrap_or(scheme.default_port());
    let config = own_client_config(&host, port, scheme, SbiProfile::resolve())?;
    let client = attach_oauth2(SbiClient::new(config), NfType::Udr);
    let request = SbiRequest::get("/nudr-group-id-map/v1/nf-group-ids")
        .with_param("nf-type", nf_type)
        .with_param("subscriberId", identity)
        .with_header("Accept", "application/json");
    let answer = client.send_request(request).await;
    let answer = answer.map_err(|e| e.to_string())?;
    match answer.status {
        200 => {
            let body = answer.http.content.unwrap_or_default();
            let groups: HashMap<String, String> =
                serde_json::from_str(&body).map_err(|_| "its 200 has no map of NF groups")?;
            Ok(groups.get(nf_type).filter(|g| !g.is_empty()).cloned())
        }
        404 => Ok(None),
        status => Err(format!("it answered {status}")),
    }
}

/// Put into `query` the groups of its subscriber that decide which of `found`, its answer
/// without them, serves the subscriber. Whether there is one.
pub async fn add_to(query: &mut DiscoveryQuery, found: &[Value]) -> bool {
    let decides = |ranges| {
        let mut infos = found.iter().flat_map(subscriber_infos);
        infos.any(|info| group_without_ranges(info, ranges).is_some())
    };
    let group_of = async |identity: &Option<String>, ranges| {
        let identity = identity.as_deref().filter(|_| decides(ranges))?;
        let nf_type = &query.target_nf_type;
        GROUPS.group_of(nf_type, identity, udrs).await
    };
    let (of_supi, of_gpsi) = tokio::join!(
        group_of(&query.supi, SUPI_RANGES),
        group_of(&query.gpsi, GPSI_RANGES)
    );
    (query.supi_group, query.gpsi_group) = (of_supi, of_gpsi);
    query.supi_group.is_some() || query.gpsi_group.is_some()
}

#[cfg(test)]
#[path = "subscriber_groups_tests.rs"]
mod tests;
