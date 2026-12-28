//! Framed routes (#3563, TS 23.501 §5.6.14): the IP networks behind a UE, from its subscription
//! (`ipv4FrameRouteList` and `ipv6FrameRouteList` of `DnnConfiguration`, TS 29.503).
//!
//! The UPF gets them in the PDI of each PDR that has the UE's address (TS 29.244 §5.16, Table
//! 7.5.2.2-2 NOTE 5), and the PCF with the SM policy association. A session that cannot have its routes is
//! set up without them: its own address works all the same.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::context::{PolicyBinding, SmfContext};
use crate::n4_build::{pfcp_ie, PdrParams, SessionModificationParams};
use crate::pfcp_path::{pfcp_cause, PfcpRequestError};
use crate::policy::pdu_session_type::{IPV4, IPV4V6, IPV6};
use crate::session_address::SessionAddress;

/// A range of addresses, its host bits cleared. As text it is `10.1.0.0/24`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct Route {
    addr: IpAddr,
    len: u8,
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl From<Route> for String {
    fn from(route: Route) -> Self {
        route.to_string()
    }
}

impl TryFrom<String> for Route {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text).ok_or("not an IP prefix")
    }
}

/// The first `len` bits of `addr`.
fn masked(addr: IpAddr, len: u8) -> IpAddr {
    let mask = |bits: u32| u128::MAX.checked_shl(bits - u32::from(len)).unwrap_or(0);
    match addr {
        IpAddr::V4(a) => Ipv4Addr::from_bits(a.to_bits() & mask(32) as u32).into(),
        IpAddr::V6(a) => Ipv6Addr::from_bits(a.to_bits() & mask(128)).into(),
    }
}

impl Route {
    /// `None` when `len` is longer than the address.
    pub fn new(addr: IpAddr, len: u8) -> Option<Self> {
        let longest = if addr.is_ipv4() { 32 } else { 128 };
        (len <= longest).then(|| Self {
            addr: masked(addr, len),
            len,
        })
    }

    pub fn parse(text: &str) -> Option<Self> {
        let (addr, len) = text.split_once('/')?;
        Self::new(addr.parse().ok()?, len.parse().ok()?)
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.addr.is_ipv4() == ip.is_ipv4() && masked(ip, self.len) == self.addr
    }

    /// Whether all of `other` is in this one.
    fn holds(&self, other: &Self) -> bool {
        self.len <= other.len && self.contains(other.addr)
    }

    /// The IE for a PDI. The text is that of RFC 2865 §5.22 and RFC 3162 §2.5: the prefix, the
    /// gateway, which unspecified is the UE, and a metric.
    pub fn ie(&self) -> (u16, String) {
        match self.addr {
            IpAddr::V4(_) => (pfcp_ie::FRAMED_ROUTE, format!("{self} 0.0.0.0 1")),
            IpAddr::V6(_) => (pfcp_ie::FRAMED_IPV6_ROUTE, format!("{self} :: 1")),
        }
    }
}

/// Whether a session of `session_type` has IPv4 and IPv6.
fn families(session_type: u8) -> (bool, bool) {
    let has = |one| [one, IPV4V6].contains(&session_type);
    (has(IPV4), has(IPV6))
}

/// How many entries of a subscription are no prefix. The session that is set up without them
/// tells of them, and not each reading of the subscription.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unusable {
    pub v4: usize,
    pub v6: usize,
}

impl Unusable {
    /// Those that a session of `session_type` would have.
    pub fn for_type(&self, session_type: u8) -> usize {
        let (v4, v6) = families(session_type);
        usize::from(v4) * self.v4 + usize::from(v6) * self.v6
    }
}

/// The framed routes of a session or of a subscription, sorted, each once.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct FramedRoutes(Vec<Route>);

/// Their number alone: the log has the subscription data, and must not have the addresses.
impl std::fmt::Debug for FramedRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} route(s)", self.0.len())
    }
}

impl FramedRoutes {
    /// Of a `DnnConfiguration`, and the entries that are no prefix. Those are left out: the
    /// session is worth more than the route.
    pub fn of(config: &Value) -> (Self, Unusable) {
        let (mut found, mut unusable) = (Vec::new(), Unusable::default());
        for (list, member, ipv4) in [
            ("ipv4FrameRouteList", "ipv4Mask", true),
            ("ipv6FrameRouteList", "ipv6Prefix", false),
        ] {
            for entry in config[list].as_array().into_iter().flatten() {
                let route = entry[member].as_str().and_then(Route::parse);
                match route.filter(|r| r.addr.is_ipv4() == ipv4) {
                    Some(route) => found.push(route),
                    None if ipv4 => unusable.v4 += 1,
                    None => unusable.v6 += 1,
                }
            }
        }
        (found.into_iter().collect(), unusable)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Route> {
        self.0.iter()
    }

    /// What a session of `session_type` has of them: "only applicable for PDU Sessions of the
    /// IP type" (TS 23.501 §5.6.14).
    pub fn for_type(&self, session_type: u8) -> Self {
        let (v4, v6) = families(session_type);
        let has = |r: &&Route| if r.addr.is_ipv4() { v4 } else { v6 };
        self.iter().filter(has).copied().collect()
    }

    /// The prefixes of one family as text.
    pub fn of_family(&self, ipv4: bool) -> Vec<String> {
        let of_it = self.iter().filter(|r| r.addr.is_ipv4() == ipv4);
        of_it.map(Route::to_string).collect()
    }

    /// Put them in `pdr` when it matches by the UE's address: the source of an uplink packet
    /// can be behind the UE like the destination of a downlink one.
    pub fn complete(&self, pdr: &mut PdrParams) {
        if pdr.ue_ip_address.is_some() {
            pdr.framed_routes = self.clone();
        }
    }
}

impl FromIterator<Route> for FramedRoutes {
    fn from_iter<I: IntoIterator<Item = Route>>(routes: I) -> Self {
        let mut all: Vec<Route> = routes.into_iter().collect();
        all.sort();
        all.dedup();
        Self(all)
    }
}

/// The framed routes of a session.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Held {
    /// Those of the subscription for its type, applied or not. `None` when none was read for
    /// it, as for a session from EPS or of an older state file.
    pub subscribed: Option<FramedRoutes>,
    /// Those its UPF has.
    pub at_upf: FramedRoutes,
}

impl Held {
    /// Whether a session of `session_type` would get other ones from the subscription `now`.
    pub fn differ_from(&self, now: &FramedRoutes, session_type: u8) -> bool {
        let held = self.subscribed.as_ref();
        held.is_some_and(|held| *held != now.for_type(session_type))
    }
}

/// Routes that a session does not have, by why.
static NOT_APPLIED: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "smf_framed_routes_not_applied_total",
        "Subscribed framed routes that a PDU session was set up without",
        &["reason"],
    );

pub(crate) fn render(out: &mut String) {
    NOT_APPLIED.render(out);
}

/// `routes` of the session `sm_context_ref` are not applied. As with a UE's address, which ones
/// is said at debug alone.
pub(crate) fn not_applied(
    sm_context_ref: &str,
    routes: &FramedRoutes,
    reason: &'static str,
    why: &str,
) {
    left_out(sm_context_ref, routes.0.len(), reason, why);
    if !routes.is_empty() {
        log::debug!("ref={sm_context_ref}: not applied: {:?}", routes.0);
    }
}

/// The session `sm_context_ref` is set up without `count` of its routes.
pub(crate) fn left_out(sm_context_ref: &str, count: usize, reason: &'static str, why: &str) {
    if count > 0 {
        (0..count).for_each(|_| NOT_APPLIED.inc(&[reason]));
        log::warn!("ref={sm_context_ref}: set up without {count} framed route(s): {why}");
    }
}

/// `wanted` without the routes that the new session `sm_context_ref` of `supi` cannot have,
/// whatever its UPF is.
pub(crate) fn possible(
    ctx: &SmfContext,
    sm_context_ref: &str,
    supi: &str,
    ue: SessionAddress,
    wanted: &FramedRoutes,
) -> FramedRoutes {
    if wanted.is_empty() {
        return FramedRoutes::default();
    }
    let v4 = ctx.ipv4_pool.subnets().map(|(net, len)| (net.into(), len));
    let v6 = ctx.ipv6_pool.subnets().map(|(net, len)| (net.into(), len));
    let pools = v4.chain(v6).filter_map(|(net, len)| Route::new(net, len));
    let pools: Vec<Route> = pools.collect();
    let own = [ue.v4.map(IpAddr::from), ue.v6.map(IpAddr::from)];
    // The UE's own address may be in one of its framed routes (§5.6.14).
    let in_a_pool = |r: &Route| {
        let of_the_ue = own.iter().flatten().any(|ip| r.contains(*ip));
        let taken = |p: &Route| r.holds(p) || p.holds(r) && !of_the_ue;
        pools.iter().any(taken)
    };
    let (in_pools, rest): (Vec<Route>, Vec<Route>) = wanted.iter().partition(|r| in_a_pool(r));
    let why = "addresses of a pool of smf.session are in them";
    not_applied(sm_context_ref, &in_pools.into_iter().collect(), "pool", why);

    let of_another = |r: &Route| holders(ctx, r).iter().any(|(_, b)| b.supi != supi);
    let (taken, rest): (Vec<Route>, Vec<Route>) = rest.iter().partition(|r| of_another(r));
    let why = "a session of another UE has them";
    not_applied(sm_context_ref, &taken.into_iter().collect(), "taken", why);
    rest.into_iter().collect()
}

/// The sessions whose UPF has `route`.
fn holders(ctx: &SmfContext, route: &Route) -> Vec<(String, PolicyBinding)> {
    let Ok(bindings) = ctx.policy_bindings.read() else {
        return Vec::new();
    };
    let has_it = |b: &PolicyBinding| b.framed_routes.at_upf.0.contains(route);
    let all = bindings.iter().filter(|(_, b)| has_it(b));
    all.map(|(r, b)| (r.clone(), b.clone())).collect()
}

/// The other sessions of `supi` that have one of `routes`.
pub(crate) fn older_sessions(
    ctx: &SmfContext,
    sm_context_ref: &str,
    supi: &str,
    routes: &FramedRoutes,
) -> Vec<(String, PolicyBinding)> {
    let mut older = std::collections::BTreeMap::new();
    for (reference, binding) in routes.iter().flat_map(|r| holders(ctx, r)) {
        if binding.supi == supi && reference != sm_context_ref {
            older.insert(reference, binding);
        }
    }
    older.into_iter().collect()
}

/// `params` with the framed routes that the session `smf_n4_seid` has at its UPF: a PDI is
/// replaced as a whole, and a new PDR needs them as the first ones did.
pub(crate) fn completed(
    smf_n4_seid: u64,
    params: &SessionModificationParams,
) -> Cow<'_, SessionModificationParams> {
    let pdrs = || params.create_pdrs.iter().chain(&params.replace_pdrs);
    if !pdrs().any(|pdr| pdr.ue_ip_address.is_some()) {
        return Cow::Borrowed(params);
    }
    let handle = crate::smf_self();
    let Ok(ctx) = handle.read() else {
        return Cow::Borrowed(params);
    };
    let with_routes: Vec<(String, FramedRoutes)> = match ctx.policy_bindings.read() {
        Ok(all) => {
            let all = all.iter().map(|(r, b)| (r, &b.framed_routes.at_upf));
            let with = all.filter(|(_, routes)| !routes.is_empty());
            with.map(|(r, routes)| (r.clone(), routes.clone()))
                .collect()
        }
        Err(_) => Vec::new(),
    };
    let mut with_routes = with_routes.into_iter();
    let Some((_, routes)) =
        with_routes.find(|(r, _)| crate::smf_n4_seid_in(&ctx, r) == smf_n4_seid)
    else {
        return Cow::Borrowed(params);
    };
    let mut params = params.clone();
    let pdrs = params
        .create_pdrs
        .iter_mut()
        .chain(&mut params.replace_pdrs);
    pdrs.for_each(|pdr| routes.complete(pdr));
    Cow::Owned(params)
}

/// Whether the UPF refused an establishment because of a framed route: cause 73, with one as
/// the Offending IE (TS 29.244 §8.2.22).
pub(crate) fn refused_by_the_upf(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref(),
        Some(PfcpRequestError::Rejected {
            cause: pfcp_cause::RULE_CREATION_MODIFICATION_FAILURE,
            offending_ie: Some(pfcp_ie::FRAMED_ROUTE | pfcp_ie::FRAMED_IPV6_ROUTE),
        })
    )
}
