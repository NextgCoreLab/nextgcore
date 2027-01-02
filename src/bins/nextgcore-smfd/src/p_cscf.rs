//! The P-CSCF addresses that the UE is told in the accept of a session for IMS (#3866,
//! TS 24.501 §6.4.1.3), in the Extended protocol configuration options (TS 24.008 §10.5.6.3).
//!
//! `smf.ims` names them by DNN, as addresses or as host names. A name is looked up for the
//! session that needs it: the P-CSCF behind it may move, and the SMF goes on. The values of
//! the options are never logged.

use crate::eps_iwk::pco_container;
use crate::event_exposure::same_dnn;
use crate::{context, SessionAddress};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{timeout, timeout_at, Instant};

/// From the UE the request, from the network one address.
const IPV6: u16 = 0x0001;
const IPV4: u16 = 0x000C;

/// A name is looked up again when its last lookup ended longer ago than this. Short: when the
/// P-CSCF moves with the UPF, the UEs come back as soon as the SMF has the new UPF.
const MAX_AGE: Duration = Duration::from_secs(5);
/// How long sessions wait for a lookup, from its start.
const MAX_WAIT: Duration = Duration::from_secs(1);
/// A lookup without an answer by then has failed.
const GIVE_UP: Duration = Duration::from_secs(10);
/// Addresses of each IP version taken for one name: a UE may use no more (TS 24.008
/// §10.5.6.3).
const PER_VERSION: usize = 3;

/// One entry of `smf.ims`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImsYaml {
    dnn: String,
    p_cscf: Vec<String>,
}

/// A checked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    dnn: String,
    p_cscf: Vec<Target>,
}

/// One value of `p_cscf`.
#[derive(Debug, Clone)]
enum Target {
    Address(IpAddr),
    Name(Arc<Name>),
}

impl PartialEq for Target {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Address(a), Self::Address(b)) => a == b,
            (Self::Name(a), Self::Name(b)) => a.name.eq_ignore_ascii_case(&b.name),
            _ => false,
        }
    }
}

impl Eq for Target {}

impl Target {
    fn parse(text: &str) -> Option<Self> {
        if let Ok(address) = text.parse() {
            return reachable(&address).then_some(Self::Address(address));
        }
        let name = text.strip_suffix('.').unwrap_or(text);
        let label = |l: &str| {
            let of = |c: char| c.is_ascii_alphanumeric() || c == '-';
            (1..=63).contains(&l.len())
                && l.chars().all(of)
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        // The last label of a name is not a number: that is a mistyped address.
        let last = name.rsplit('.').next()?;
        let named = name.len() <= 253
            && name.split('.').all(label)
            && !last.chars().all(|c| c.is_ascii_digit());
        named.then(|| {
            Self::Name(Arc::new(Name {
                name: text.to_string(),
                state: Mutex::default(),
            }))
        })
    }

    async fn addresses(&self) -> Vec<IpAddr> {
        match self {
            Self::Address(address) => vec![*address],
            Self::Name(name) => name.addresses().await,
        }
    }
}

/// Whether a UE can reach it at all.
fn reachable(address: &IpAddr) -> bool {
    let of_all = matches!(address, IpAddr::V4(a) if a.is_broadcast());
    !(address.is_unspecified() || address.is_loopback() || address.is_multicast() || of_all)
}

/// A host name, and what it stood for last.
#[derive(Debug)]
struct Name {
    name: String,
    state: Mutex<Lookups>,
}

#[derive(Debug, Default)]
struct Lookups {
    /// The last good answer.
    answer: Vec<IpAddr>,
    /// When the last lookup ended, and whether it failed.
    ended: Option<(Instant, bool)>,
    /// The latest lookup: when it started, and a channel that closes at its end.
    latest: Option<(Instant, watch::Receiver<()>)>,
}

impl Name {
    fn state(&self) -> MutexGuard<'_, Lookups> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The addresses, after a new lookup when the last one is too old. All sessions share
    /// one lookup, and none waits for it longer than until [`MAX_WAIT`] after its start.
    async fn addresses(self: &Arc<Self>) -> Vec<IpAddr> {
        if let Some((started, mut end)) = self.lookup() {
            let _ = timeout_at(started + MAX_WAIT, end.changed()).await;
        }
        self.state().answer.clone()
    }

    /// The lookup that runs, or a new one if it is time for one.
    fn lookup(self: &Arc<Self>) -> Option<(Instant, watch::Receiver<()>)> {
        let mut state = self.state();
        let runs = state
            .latest
            .as_ref()
            .filter(|(_, r)| r.has_changed().is_ok());
        if runs.is_some() {
            return runs.cloned();
        }
        if state.ended.is_some_and(|(at, _)| at.elapsed() < MAX_AGE) {
            return None;
        }
        let (running, end) = watch::channel(());
        let latest = (Instant::now(), end);
        state.latest = Some(latest.clone());
        drop(state);
        let this = self.clone();
        tokio::spawn(async move {
            let found = match timeout(GIVE_UP, resolve(&this.name)).await {
                Ok(Ok(found)) => usable(found),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("no answer".to_string()),
            };
            this.ended(found);
            drop(running);
        });
        Some(latest)
    }

    /// Keep the answer of a lookup, and log what is new about it.
    fn ended(&self, found: Result<Vec<IpAddr>, String>) {
        let name = &self.name;
        let mut state = self.state();
        let failed_before = state.ended.is_some_and(|(_, failed)| failed);
        state.ended = Some((Instant::now(), found.is_err()));
        match found {
            Ok(answer) => {
                let moved = !state.answer.is_empty() && state.answer != answer;
                state.answer = answer;
                drop(state);
                if failed_before {
                    log::info!("smf.ims: the P-CSCF name {name} has an address again");
                } else if moved {
                    log::info!("smf.ims: the P-CSCF name {name} has another address");
                }
            }
            Err(why) if !failed_before => {
                let then = match state.answer.is_empty() {
                    true => "UEs are told no P-CSCF",
                    false => "UEs are told the last address",
                };
                drop(state);
                log::warn!("smf.ims: no address for the P-CSCF name {name} ({why}): {then}");
            }
            Err(_) => {}
        }
    }
}

/// The addresses of an answer that a UE can be told, sorted: resolvers change the order.
fn usable(mut found: Vec<IpAddr>) -> Result<Vec<IpAddr>, String> {
    found.retain(reachable);
    found.sort();
    found.dedup();
    let (mut v4, mut v6) = (0, 0);
    found.retain(|a| {
        let n = if a.is_ipv4() { &mut v4 } else { &mut v6 };
        *n += 1;
        *n <= PER_VERSION
    });
    match found.is_empty() {
        true => Err("none that a UE can reach".to_string()),
        false => Ok(found),
    }
}

async fn resolve(name: &str) -> std::io::Result<Vec<IpAddr>> {
    #[cfg(test)]
    if let Some(answer) = stand_in::answer(name) {
        return answer.await;
    }
    let found = tokio::net::lookup_host((name, 0)).await?;
    Ok(found.map(|a| a.ip().to_canonical()).collect())
}

/// Names for tests, in place of DNS.
#[cfg(test)]
pub(crate) mod stand_in {
    use super::*;
    use std::collections::HashMap;

    #[derive(Clone)]
    pub(crate) enum Dns {
        Has(Vec<IpAddr>),
        Fails,
        Hangs,
    }

    /// By name: the answer, and how often it was asked for.
    static NAMES: Mutex<Option<HashMap<String, (Dns, usize)>>> = Mutex::new(None);

    pub(crate) fn set(name: &str, dns: Dns) {
        let mut names = NAMES.lock().unwrap();
        let names = names.get_or_insert_with(HashMap::new);
        names.entry(name.to_string()).or_insert((Dns::Fails, 0)).0 = dns;
    }

    pub(crate) fn lookups(name: &str) -> usize {
        let names = NAMES.lock().unwrap();
        names.as_ref().and_then(|n| n.get(name)).map_or(0, |n| n.1)
    }

    pub(super) fn answer(
        name: &str,
    ) -> Option<impl std::future::Future<Output = std::io::Result<Vec<IpAddr>>>> {
        let mut names = NAMES.lock().unwrap();
        let (dns, asked) = names.as_mut()?.get_mut(name)?;
        *asked += 1;
        let dns = dns.clone();
        Some(async move {
            match dns {
                Dns::Has(addresses) => Ok(addresses),
                Dns::Fails => Err(std::io::Error::other("no such name")),
                Dns::Hangs => std::future::pending().await,
            }
        })
    }
}

/// Check `smf.ims`.
pub fn parse(yaml: Vec<ImsYaml>) -> Result<Vec<Entry>, String> {
    let mut entries: Vec<Entry> = Vec::new();
    for (n, entry) in (1..).zip(yaml) {
        if entry.dnn.trim().is_empty() {
            return Err(format!("entry {n}: the DNN is empty"));
        }
        if entries.iter().any(|e| same_dnn(&e.dnn, &entry.dnn)) {
            return Err(format!("entry {n}: an entry before is for the same DNN"));
        }
        if entry.p_cscf.is_empty() {
            return Err(format!("entry {n}: p_cscf has no address"));
        }
        let mut p_cscf = Vec::new();
        for text in entry.p_cscf {
            let target = Target::parse(&text).ok_or_else(|| {
                format!(
                    "entry {n}: p_cscf '{text}' is neither an IP address that a UE can reach \
                     nor a host name"
                )
            })?;
            if p_cscf.contains(&target) {
                return Err(format!("entry {n}: p_cscf has '{text}' twice"));
            }
            p_cscf.push(target);
        }
        let dnn = entry.dnn;
        entries.push(Entry { dnn, p_cscf });
    }
    Ok(entries)
}

/// What a UE asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Asked {
    v4: bool,
    v6: bool,
}

impl Asked {
    /// From the options in the request of the UE. Contents of a request are ignored.
    pub(crate) fn of(options: Option<&[u8]>) -> Self {
        let has = |id| options.is_some_and(|o| pco_container(o, id).is_some());
        Self {
            v4: has(IPV4),
            v6: has(IPV6),
        }
    }
}

/// The containers for a session of a UE that has `asked` and has the addresses `ue`: one for
/// each of `p_cscf`.
fn containers(p_cscf: &[IpAddr], ue: SessionAddress, asked: Asked) -> Vec<u8> {
    let mut containers = Vec::new();
    for address in p_cscf {
        match address {
            IpAddr::V4(a) if asked.v4 && ue.v4.is_some() => {
                containers.extend(IPV4.to_be_bytes());
                containers.push(4);
                containers.extend(a.octets());
            }
            IpAddr::V6(a) if asked.v6 && ue.v6.is_some() => {
                containers.extend(IPV6.to_be_bytes());
                containers.push(16);
                containers.extend(a.octets());
            }
            _ => {}
        }
    }
    containers
}

/// The containers for a session to `dnn`, by the configuration and in its order. It looks up
/// a name only for a UE that is told something, and waits [`MAX_WAIT`] at most.
pub(crate) async fn for_ue(dnn: &str, ue: SessionAddress, asked: Asked) -> Vec<u8> {
    if !(asked.v4 && ue.v4.is_some() || asked.v6 && ue.v6.is_some()) {
        return Vec::new();
    }
    let targets = match context::smf_self().read() {
        Ok(ctx) => {
            let entry = ctx.ims.iter().find(|e| same_dnn(&e.dnn, dnn));
            entry.map_or(Vec::new(), |e| e.p_cscf.clone())
        }
        Err(_) => return Vec::new(),
    };
    let mut p_cscf = Vec::new();
    for addresses in addresses_of(&targets).await {
        for address in addresses {
            if !p_cscf.contains(&address) {
                p_cscf.push(address);
            }
        }
    }
    containers(&p_cscf, ue, asked)
}

/// The addresses of each target. The names are asked for at the same time.
async fn addresses_of(targets: &[Target]) -> Vec<Vec<IpAddr>> {
    for target in targets {
        if let Target::Name(name) = target {
            name.lookup();
        }
    }
    let mut all = Vec::new();
    for target in targets {
        all.push(target.addresses().await);
    }
    all
}
