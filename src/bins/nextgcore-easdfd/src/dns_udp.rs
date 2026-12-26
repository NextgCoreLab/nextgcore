//! The EASDF's DNS/UDP plane (issue #276): the socket a UE or stub resolver can
//! actually reach.
//!
//! Before this, edge FQDNs resolved only over an SBI shim
//! (`GET /neasdf-dnscontext/v1/dns-queries?fqdn=...`), which no UE, resolver or
//! forwarder speaks. The resolution engine, the per-session handling rules and the
//! baseline patterns all existed and were reachable by nothing that would ask.
//!
//! # Behind the `dns-udp` cargo feature, off by default
//!
//! #276 asks for a cargo feature and gives the reason: unlike the rest of #114's
//! sub-items this one **binds a privileged port and changes the process's network
//! posture**, so leaving it uncompiled by default is the conservative trade. That
//! overrides this project's usual preference for a runtime switch — a preference
//! whose stated reason is that a gated path rots because CI builds default
//! features. Two things answer that here: the wire codec is NOT gated (see
//! [`crate::dns_wire`]), so all the parsing logic is compiled and tested on every
//! run; and CI gained an explicit `--features dns-udp` build+test step for this
//! crate, so the gated half cannot rot silently either.
//!
//! # Port 53 needs a capability
//!
//! Binding 53 requires `CAP_NET_BIND_SERVICE` (or root). The port is configurable
//! (`--dns-udp-port` / `easdf.dns.udp_port`) precisely so a deployment without
//! that capability can run the plane on a high port behind a redirect, and so the
//! tests can bind an ephemeral one.
//!
//! # Source-address scoping
//!
//! A DNS datagram carries no DNS-context id, so the **source address** is the only
//! correlator between a query and a PDU session. That is why the DNS context
//! carries the UE's address ([`crate::context::EasdfDnsContext::ue_addresses`]) and
//! why the SMF now sends it. Data networks can use the same addresses, so a listener can be
//! assigned to one ([`DnsUdpConfig::network`], #3051). A query from an unknown source is
//! answered from the static EAS map, baseline patterns and miss behaviour — never from some
//! other session's rules.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::context::{easdf_self, parse_dns_server, ResolveOutcome, SourceMatch};
use crate::data_network::DataNetwork;
use crate::dns_ecs;
use crate::dns_limits::{receive_pause, QueryLimits, SourcePolicy};
use crate::dns_wire::{
    self, build_error, build_response, parse_head, parse_message, qtype, rcode, Question, Record,
    Response, Transport, CLASS_IN,
};
use crate::{dns_tcp, metrics};

/// TTL on an EASDF-authored answer, in seconds.
///
/// Deliberately short. An EAS address is a *steering* decision that the SMF may
/// re-take on the next DNS message report (UL-CL / PSA re-selection), so a UE
/// caching it for hours would keep using an EAS the network has moved away from.
/// 30s is the same order as the 5s NRF heartbeat this stack already runs on.
pub const ANSWER_TTL: u32 = 30;

/// How long to wait for an upstream forwarder before giving up.
const FORWARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Largest datagram accepted. A UDP DNS query above this is not a query we can
/// serve; the EDNS ceiling is the practical bound and this leaves headroom.
pub const RECV_BUF: usize = 4096;

/// What the plane needs from configuration.
#[derive(Debug, Clone)]
pub struct DnsUdpConfig {
    pub bind: SocketAddr,
    /// The data network whose UEs reach this listener (#3051).
    pub network: DataNetwork,
    /// Which sources get an answer (#3047).
    pub sources: SourcePolicy,
    /// The limits on queries in progress (#3047).
    pub limits: Arc<QueryLimits>,
    /// The limits on open TCP connections (#3055).
    pub connections: Arc<QueryLimits>,
}

/// Bind the UDP socket, and a TCP listener on the same address and port (#3055), and serve
/// both until the task is dropped.
///
/// Returns the bound address so a caller (and a test) can learn the port when 0
/// was requested.
pub async fn spawn(
    config: DnsUdpConfig,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let (socket, listener) = bind(config.bind).await?;
    let local = socket.local_addr()?;
    log::info!("EASDF DNS listener bound on {local}, UDP and TCP");
    let config = Arc::new(config);
    let handle = tokio::spawn(async move {
        tokio::join!(
            serve(Arc::new(socket), config.clone()),
            dns_tcp::serve(listener, config)
        );
    });
    Ok((local, handle))
}

async fn bind(address: SocketAddr) -> std::io::Result<(UdpSocket, TcpListener)> {
    let mut bound = bind_once(address).await;
    // The free UDP port that the system chose can be in use for TCP.
    for _ in 0..10 {
        if bound.is_ok() || address.port() != 0 {
            break;
        }
        bound = bind_once(address).await;
    }
    bound
}

async fn bind_once(address: SocketAddr) -> std::io::Result<(UdpSocket, TcpListener)> {
    let socket = UdpSocket::bind(address).await?;
    let listener = TcpListener::bind(socket.local_addr()?).await?;
    Ok((socket, listener))
}

async fn serve(socket: Arc<UdpSocket>, config: Arc<DnsUdpConfig>) {
    let mut buf = vec![0u8; RECV_BUF];
    let mut failures = 0u32;
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(v) => {
                failures = 0;
                v
            }
            Err(e) => {
                failures = failures.saturating_add(1);
                log::warn!("EASDF DNS/UDP recv failed: {e}");
                tokio::time::sleep(receive_pause(failures)).await;
                continue;
            }
        };
        // #3047: above a limit the query is dropped, not answered: an answer would cost
        // work, and the source address of a flood is often forged.
        let permit = match config.limits.admit(from.ip()) {
            Ok(permit) => permit,
            Err(reason) => {
                metrics::REFUSED_QUERIES.inc(&[reason]);
                continue;
            }
        };
        let config = config.clone();
        let datagram = buf[..len].to_vec();
        let socket = socket.clone();
        // One task per datagram: a forward waits up to FORWARD_TIMEOUT on an
        // upstream, and doing that inline would stall every other UE's query
        // behind one slow forward.
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(reply) = answer_query(&datagram, from, &config, Transport::Udp).await {
                if let Err(e) = socket.send_to(&reply, from).await {
                    log::warn!("EASDF DNS/UDP reply to {from} failed: {e}");
                }
            }
        });
    }
}

/// Turn one received query into the bytes to send back, or `None` when there
/// is nothing answerable.
///
/// Separated from the socket loop so every decision below is testable without a
/// network, and so the UDP test asserts the socket wiring rather than re-testing
/// the logic.
pub async fn answer_query(
    query: &[u8],
    from: SocketAddr,
    config: &DnsUdpConfig,
    transport: Transport,
) -> Option<Vec<u8>> {
    // A listener on `[::]` sees an IPv4 UE as `::ffff:a.b.c.d`.
    let source = from.ip().to_canonical();
    let message = match parse_message(query) {
        Ok(m) => m,
        Err(e) => {
            if !e.is_answerable() {
                // No readable ID, so any "response" would be unmatchable noise.
                log::debug!("unanswerable DNS message from {from}: {e:?}");
                return None;
            }
            // The ID is at a fixed offset and was readable; echo it with FORMERR
            // so the client fails fast instead of retrying until it times out.
            let id = u16::from_be_bytes([query[0], query[1]]);
            log::debug!("malformed DNS query from {from}: {e:?}");
            return Some(build_error(id, None, rcode::FORM_ERR, false, false, None));
        }
    };

    // A response arriving on our listening socket is not ours to answer.
    if message.flags.response {
        log::debug!("ignoring a DNS RESPONSE received on the listener from {from}");
        return None;
    }

    let edns = message.edns;
    let recursion_available = easdf_self()
        .read()
        .map(|c| c.forwards_misses())
        .unwrap_or(false);

    // Only standard QUERY, exactly one question, class IN.
    if message.flags.opcode != 0 || message.question_count != 1 {
        return Some(build_error(
            message.id,
            message.question.as_ref(),
            if message.flags.opcode == 0 {
                rcode::FORM_ERR
            } else {
                rcode::NOT_IMP
            },
            message.flags.recursion_desired,
            recursion_available,
            edns,
        ));
    }
    let question = message.question.clone()?;
    if question.qclass != CLASS_IN {
        return Some(build_error(
            message.id,
            Some(&question),
            rcode::NOT_IMP,
            message.flags.recursion_desired,
            recursion_available,
            edns,
        ));
    }

    let known = easdf_self()
        .read()
        .is_ok_and(|c| c.context_for_source(source, &config.network) != SourceMatch::Unknown);
    if !config.sources.admits(source, known) {
        metrics::REFUSED_QUERIES.inc(&["source"]);
        log::debug!("DNS query refused: its source is no UE of this network");
        return Some(build_error(
            message.id,
            Some(&question),
            rcode::REFUSED,
            message.flags.recursion_desired,
            recursion_available,
            edns,
        ));
    }

    let ctx = easdf_self();
    let ((mut outcome, report, ctx_id), mut handling) = {
        match ctx.read() {
            Ok(c) => {
                let resolved = c.resolve_for_source(source, &config.network, &question.name);
                let id = resolved.2.as_deref();
                let handling = id.and_then(|id| c.dns_handling(id, &question.name));
                (resolved, handling)
            }
            Err(_) => {
                log::error!("EASDF context lock poisoned; answering SERVFAIL");
                return Some(build_error(
                    message.id,
                    Some(&question),
                    rcode::SERV_FAIL,
                    message.flags.recursion_desired,
                    recursion_available,
                    edns,
                ));
            }
        }
    };

    // #3326: the DNS rules of TS 29.556 report a query before it is answered.
    // #3330: and may hold it until the SMF decides.
    if let Some(handling) = &mut handling {
        if handling.on_query().await {
            let decided = handling.outcome();
            outcome = decided.unwrap_or_else(|| crate::static_outcome(&question.name));
        }
    }

    let failure = |rcode| {
        build_error(
            message.id,
            Some(&question),
            rcode,
            message.flags.recursion_desired,
            recursion_available,
            edns,
        )
    };
    let mut answered = true;
    // The ECS option of the server's response, for the report.
    let mut received = None;
    let (reply, addresses) = match &outcome {
        ResolveOutcome::Resolved(addresses) => (
            answer_records(
                &message,
                &question,
                addresses,
                recursion_available,
                transport,
            ),
            addresses.clone(),
        ),
        // #3046: the server the matched rule or pattern names; the configured upstream
        // is what the resolution returns when none of them matched.
        ResolveOutcome::Forward(_) | ResolveOutcome::ForwardToAny(_) => {
            let servers = match &outcome {
                ResolveOutcome::ForwardToAny(servers) => servers.as_slice(),
                ResolveOutcome::Forward(server) => std::slice::from_ref(server),
                _ => &[],
            };
            let upstreams = servers.iter().filter_map(|s| parse_dns_server(s));
            let subnet = handling.as_ref().and_then(|h| h.client_subnet());
            let Ok(sent) = dns_ecs::for_server(query, subnet) else {
                return Some(failure(rcode::FORM_ERR));
            };
            match forward_to_any(&sent, &message, upstreams.collect(), transport, config).await {
                Some(answer) => {
                    received = dns_ecs::subnet_of(&answer.datagram);
                    let limit = match (transport, edns) {
                        (Transport::Tcp, _) => usize::from(u16::MAX),
                        (Transport::Udp, Some(edns)) => usize::from(edns.udp_payload_size),
                        (Transport::Udp, None) => dns_wire::MAX_UDP_PAYLOAD,
                    };
                    let reply = dns_ecs::for_ue(answer.datagram, query, limit);
                    (reply, answer.addresses)
                }
                None => {
                    answered = false;
                    // Never NXDOMAIN: that would tell the UE that the name does not exist.
                    (failure(rcode::SERV_FAIL), Vec::new())
                }
            }
        }
        ResolveOutcome::Miss => (failure(rcode::NX_DOMAIN), Vec::new()),
        ResolveOutcome::Discard => return None,
    };

    // #3326: and the rules for responses decide on what the UE gets.
    if let Some(mut handling) = handling.filter(|_| answered) {
        if !handling.on_response(&addresses, received).await {
            return None;
        }
    }

    // TS 23.548 §6.2.3.2.2 DNS message reporting, on the UDP plane too: the SMF
    // needs to learn the resolved EAS to drive UL-CL insertion, and it needs to
    // learn it for a query that arrived over DNS just as much as for one that
    // arrived over the shim. #3045: after the forward, so that the report has the
    // addresses the upstream answered with, and before the UE gets them.
    if report {
        if let Some(id) = &ctx_id {
            let uri = easdf_self()
                .read()
                .ok()
                .and_then(|c| c.dns_context_notify_uri(id));
            match uri {
                Some(uri) => {
                    let action = crate::report_action(&outcome);
                    crate::send_dns_message_report(&uri, id, &question.name, action, &addresses)
                        .await
                }
                None => log::warn!(
                    "DNS context {id} has a rule requesting a report but no notification URI: \
                     the report for {} cannot be delivered",
                    question.name
                ),
            }
        }
    }
    Some(reply)
}

/// Build the answer for a name the EASDF serves.
///
/// A name that resolves but has no address of the QUERIED family answers
/// `NOERROR` with zero records (NODATA), not `NXDOMAIN`: the name demonstrably
/// exists, and telling a dual-stack resolver the name does not exist because we
/// hold no AAAA for it would make it stop asking for the A as well. Same answer
/// for a type we do not serve at all (`MX`, `SVCB`, …) — the name exists, we
/// simply hold no record of that type.
fn answer_records(
    message: &dns_wire::Message,
    question: &Question,
    addresses: &[String],
    recursion_available: bool,
    transport: Transport,
) -> Vec<u8> {
    let records: Vec<Record> = if question.qtype == qtype::A || question.qtype == qtype::AAAA {
        addresses
            .iter()
            .filter_map(|raw| match raw.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => Some(Record::A(v4)),
                Ok(IpAddr::V6(v6)) => Some(Record::Aaaa(v6)),
                Err(_) => {
                    log::warn!(
                        "EAS address '{raw}' for {} is not an IP address; omitted from the answer",
                        question.name
                    );
                    None
                }
            })
            .filter(|r| r.answers(question.qtype))
            .collect()
    } else {
        Vec::new()
    };

    build_response(&Response {
        id: message.id,
        question: Some(question),
        recursion_desired: message.flags.recursion_desired,
        // The EASDF *is* the configured authority for a name its EAS map or a
        // handling rule answers.
        authoritative: true,
        recursion_available,
        rcode: rcode::NO_ERROR,
        records: &records,
        ttl: ANSWER_TTL,
        edns: message.edns,
        transport,
    })
}

/// An upstream's answer: the datagram as received, and the addresses in it.
#[derive(Debug, PartialEq, Eq)]
struct UpstreamAnswer {
    datagram: Vec<u8>,
    /// The `A` and `AAAA` records of the answer section. Empty when the datagram has
    /// none, or cannot be decoded.
    addresses: Vec<String>,
}

/// [`forward`] to one server after the other until one answers. They share the time that one
/// alone has: the resolver of the UE does not wait longer for a longer list.
async fn forward_to_any(
    query: &[u8],
    message: &dns_wire::Message,
    upstreams: Vec<SocketAddr>,
    transport: Transport,
    config: &DnsUdpConfig,
) -> Option<UpstreamAnswer> {
    let share = u32::try_from(upstreams.len()).ok()?;
    let limit = FORWARD_TIMEOUT.checked_div(share)?;
    let Some(_socket) = config.limits.admit_forward() else {
        metrics::REFUSED_QUERIES.inc(&["forward_limit"]);
        return None;
    };
    for upstream in upstreams {
        let answer = forward(query, message, upstream, transport, limit).await;
        if answer.is_some() {
            return answer;
        }
    }
    None
}

/// Relay a query to the upstream verbatim and return its reply verbatim.
///
/// Verbatim in both directions on purpose: the transaction ID, the question, the
/// EDNS OPT and any option we do not model all survive, which a parse-and-rebuild
/// would quietly drop. This is a forwarder, not a resolver — it does no caching
/// and no validation, and the answer the UE gets is the upstream's own.
///
/// #3056: the socket is connected, so the kernel passes on only datagrams from the
/// upstream's address and port, and each query has its own ephemeral port. A datagram
/// that does not answer this query ([`answer_to`]) is skipped, and the wait goes on.
///
/// #3055: a query that came over TCP goes on over TCP, so that its answer is not cut.
async fn forward(
    query: &[u8],
    message: &dns_wire::Message,
    upstream: SocketAddr,
    transport: Transport,
    limit: std::time::Duration,
) -> Option<UpstreamAnswer> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let over_tcp = async {
        let mut stream = TcpStream::connect(upstream).await?;
        stream.write_all(&dns_tcp::framed(query)?).await?;
        loop {
            let len = stream.read_u16().await?;
            let mut reply = vec![0u8; usize::from(len)];
            stream.read_exact(&mut reply).await?;
            if let Some(answer) = answer_to(message, &reply) {
                return std::io::Result::Ok(answer);
            }
        }
    };
    let over_udp = async {
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(upstream).await?;
        socket.send(query).await?;
        // The query goes on as it came, so the answer can have the size the UE asked for.
        let mut buf = vec![0u8; usize::from(u16::MAX)];
        loop {
            let len = socket.recv(&mut buf).await?;
            match answer_to(message, &buf[..len]) {
                Some(answer) => return std::io::Result::Ok(answer),
                None => log::debug!(
                    "EASDF DNS forward: a datagram from {upstream} answers another query; skipped"
                ),
            }
        }
    };
    let exchange = async {
        match transport {
            Transport::Udp => over_udp.await,
            Transport::Tcp => over_tcp.await,
        }
    };
    match tokio::time::timeout(limit, exchange).await {
        Ok(Ok(answer)) => Some(answer),
        Ok(Err(e)) => {
            log::warn!("EASDF DNS forward to {upstream} failed: {e}");
            None
        }
        Err(_) => {
            log::warn!("EASDF DNS forward to {upstream} timed out after {limit:?}");
            None
        }
    }
}

/// `datagram` as the answer to `query`, or `None` when it is not one (#3056): it must be
/// a response with the query's ID and question. An error response may leave the question
/// out. One whose records cannot be decoded is still the answer: the UE may understand
/// what this codec does not.
fn answer_to(query: &dns_wire::Message, datagram: &[u8]) -> Option<UpstreamAnswer> {
    let (head, ..) = parse_head(datagram).ok()?;
    let same_question = head.question_count == 1 && head.question == query.question;
    let bare_error = head.question_count == 0 && head.flags.rcode != rcode::NO_ERROR;
    if !head.flags.response || head.id != query.id || !(same_question || bare_error) {
        return None;
    }
    let addresses = match parse_message(datagram) {
        Ok(reply) => reply.answers.iter().map(|r| r.address()).collect(),
        Err(e) => {
            log::debug!("EASDF DNS forward: the answer cannot be decoded ({e:?}); relayed as is");
            Vec::new()
        }
    };
    Some(UpstreamAnswer {
        datagram: datagram.to_vec(),
        addresses: addresses.iter().map(IpAddr::to_string).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{
        easdf_context_final, easdf_context_init, DnsHandlingRule, DnsMissBehavior, EasMapEntry,
        EasdfDnsContext,
    };
    use crate::dns_wire::{Flags, HEADER_LEN};

    // The lock is `context::GLOBAL_TEST_LOCK`, shared with `main.rs`'s tests.
    // This module first declared its own `tokio::Mutex` and the result was a HANG,
    // not a failed assertion: a `easdf_context_final()` here wiped a sibling
    // handler test's EAS map mid-flight, its miss became a hit, and the fake
    // upstream it was blocked on never received a forward. See the doc comment on
    // `GLOBAL_TEST_LOCK`.
    use crate::context::lock_globals;

    /// Install a known EASDF configuration: one static EAS entry and the given
    /// miss behaviour.
    fn install_context(miss: DnsMissBehavior) {
        easdf_context_final();
        easdf_context_init(64);
        let ctx = easdf_self();
        let installed = ctx.write().map(|mut c| {
            c.set_dns_config(
                vec![EasMapEntry {
                    fqdn: "*.edge.example.com".to_string(),
                    addresses: vec!["10.60.0.1".to_string(), "2001:db8::60".to_string()],
                }],
                miss,
            );
        });
        assert!(
            installed.is_ok(),
            "the EASDF context lock must not be poisoned"
        );
    }

    /// A DNS context for `ue_ip` whose rule answers `fqdn` with `eas`.
    fn install_ue_context(ue_ip: &str, fqdn: &str, eas: &str) -> String {
        let ctx = easdf_self();
        let mut dns_ctx = EasdfDnsContext::new("imsi-001010000000001", 5, "{}");
        dns_ctx.handling_rules = vec![DnsHandlingRule {
            domain_patterns: vec![fqdn.to_string()],
            eas_addresses: vec![eas.to_string()],
            report: false,
            forward_to: None,
        }];
        dns_ctx.ue_addresses = vec![ue_ip.parse().expect("test address")];
        let id = dns_ctx.id.clone();
        ctx.read()
            .expect("context")
            .dns_context_insert(dns_ctx)
            .expect("insert");
        id
    }

    fn query(id: u16, name: &str, qt: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0u8; 6]);
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qt.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out
    }

    /// A loopback listener that serves everybody.
    fn loopback() -> DnsUdpConfig {
        DnsUdpConfig {
            bind: ([127, 0, 0, 1], 0).into(),
            network: DataNetwork::default(),
            sources: SourcePolicy {
                open: true,
                ..Default::default()
            },
            limits: QueryLimits::new(64, 64, 64),
            connections: QueryLimits::new(8, 4, 1),
        }
    }

    /// The answer of such a listener to one datagram.
    async fn ask(datagram: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        answer_query(datagram, from, &loopback(), Transport::Udp).await
    }

    /// #3047: queries for a silent upstream open at most `max_forwards` sockets; the rest
    /// are answered SERVFAIL at once, and a query the EASDF can answer itself still is.
    ///
    /// REVERT-VERIFIED: without the forward limit all 40 queries reach the upstream.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_flood_against_a_silent_upstream_is_bounded_3047() {
        let _g = lock_globals();
        let any: SocketAddr = ([127, 0, 0, 1], 0).into();
        let silent = UdpSocket::bind(any).await.expect("upstream");
        install_context(DnsMissBehavior::Forward(
            silent.local_addr().expect("addr").to_string(),
        ));
        let config = DnsUdpConfig {
            limits: QueryLimits::new(64, 64, 4),
            ..loopback()
        };
        let (bound, listener) = spawn(config).await.expect("listener");
        let client = UdpSocket::bind(any).await.expect("client");
        for id in 0..40 {
            client
                .send_to(&query(id, "www.example.net", qtype::A), bound)
                .await
                .expect("send");
        }
        client
            .send_to(&query(99, "app.edge.example.com", qtype::A), bound)
            .await
            .expect("send");

        let mut buf = vec![0u8; 1500];
        let (mut refused, mut answered) = (0, false);
        // All but the 4 that wait for the upstream, well within its 2 s.
        while refused < 36 || !answered {
            let received = client.recv_from(&mut buf);
            let (len, _) = tokio::time::timeout(FORWARD_TIMEOUT / 2, received)
                .await
                .expect("an answer that does not wait for the upstream")
                .expect("recv");
            let reply = parse_message(&buf[..len]).expect("parses");
            if reply.id == 99 {
                assert_eq!(reply.answers, v4([10, 60, 0, 1]));
                answered = true;
            } else {
                assert_eq!(reply.flags.rcode, rcode::SERV_FAIL);
                refused += 1;
            }
        }
        let mut asked = 0;
        // `try_recv_from` fails until the runtime has seen the socket ready, so wait a little.
        let pause = std::time::Duration::from_millis(200);
        while let Ok(received) = tokio::time::timeout(pause, silent.recv_from(&mut buf)).await {
            received.expect("recv");
            asked += 1;
        }
        assert_eq!(asked, 4, "queries that reached the upstream");
        listener.abort();
        easdf_context_final();
    }

    /// #3047: without `open` only a source with a DNS context or in a configured network
    /// is served. Another one gets REFUSED, and nothing is forwarded for it.
    ///
    /// REVERT-VERIFIED: without the check the stranger's query reaches the upstream.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn only_known_sources_are_served_3047() {
        let _g = lock_globals();
        let (upstream, asked) = fake_upstream([203, 0, 113, 9]).await;
        install_context(DnsMissBehavior::Forward(upstream.to_string()));
        install_ue_context("10.45.0.2", "app.example.com", "10.60.0.201");
        let config = DnsUdpConfig {
            sources: SourcePolicy {
                networks: vec!["192.0.2.0/24".parse().expect("network")],
                open: false,
            },
            ..loopback()
        };
        for (source, served) in [
            ("10.45.0.2", true),
            ("::ffff:10.45.0.2", true),
            ("192.0.2.77", true),
            ("198.51.100.1", false),
        ] {
            let from = SocketAddr::new(source.parse().expect("address"), 40000);
            let before = asked.load(std::sync::atomic::Ordering::SeqCst);
            let reply = answer_query(
                &query(3, "www.example.net", qtype::A),
                from,
                &config,
                Transport::Udp,
            )
            .await
            .expect("an answer");
            let reply = parse_message(&reply).expect("parses");
            let forwarded = asked.load(std::sync::atomic::Ordering::SeqCst) - before;
            if served {
                assert_eq!(reply.answers, v4([203, 0, 113, 9]), "{source}");
                assert_eq!(forwarded, 1, "{source}");
            } else {
                assert_eq!(reply.flags.rcode, rcode::REFUSED, "{source}");
                assert_eq!(forwarded, 0, "{source}");
            }
        }
        easdf_context_final();
    }

    /// A DNS server on loopback that answers every query with `address`, and counts.
    async fn fake_upstream(address: [u8; 4]) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let socket = UdpSocket::bind::<SocketAddr>(([127, 0, 0, 1], 0).into())
            .await
            .expect("upstream socket");
        let addr = socket.local_addr().expect("addr");
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let reply = upstream_reply(&buf[..len], address);
                let _ = socket.send_to(&reply, from).await;
            }
        });
        (addr, asked)
    }

    fn upstream_reply(query: &[u8], address: [u8; 4]) -> Vec<u8> {
        let request = parse_message(query).expect("a valid DNS query");
        build_response(&Response {
            id: request.id,
            question: request.question.as_ref(),
            recursion_desired: request.flags.recursion_desired,
            authoritative: false,
            recursion_available: true,
            rcode: rcode::NO_ERROR,
            records: &[Record::A(address.into())],
            ttl: 60,
            edns: request.edns,
            transport: Transport::Tcp,
        })
    }

    fn v4(address: [u8; 4]) -> Vec<Record> {
        vec![Record::A(address.into())]
    }

    /// #3046: a query under a rule that names a DNS server goes to that server, with
    /// another configured upstream and with none. A baseline pattern's server too.
    ///
    /// REVERT-VERIFIED: with the forward dialling the configured upstream, the rule's
    /// server is never asked and the first case gets the other server's address.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_rules_own_dns_server_is_asked_3046() {
        let _g = lock_globals();
        let (rule_server, rule_asked) = fake_upstream([203, 0, 113, 1]).await;
        let (global, global_asked) = fake_upstream([203, 0, 113, 2]).await;
        let from: SocketAddr = ([10, 45, 0, 2], 40000).into();

        for miss in [
            DnsMissBehavior::Forward(global.to_string()),
            DnsMissBehavior::NxDomain,
        ] {
            install_context(miss);
            let mut ctx = EasdfDnsContext::new("imsi-001010000000001", 5, "{}");
            ctx.handling_rules = vec![DnsHandlingRule {
                domain_patterns: vec!["*.rule.example.net".into()],
                forward_to: Some(rule_server.to_string()),
                ..Default::default()
            }];
            ctx.ue_addresses = vec![from.ip()];
            {
                let easdf = easdf_self();
                let c = easdf.read().expect("context");
                c.dns_context_insert(ctx).expect("insert");
                c.baseline_pattern_insert(DnsHandlingRule {
                    domain_patterns: vec!["*.pattern.example.net".into()],
                    forward_to: Some(rule_server.to_string()),
                    ..Default::default()
                })
                .expect("pattern");
            }
            for name in ["a.rule.example.net", "a.pattern.example.net"] {
                let reply = ask(&query(7, name, qtype::A), from)
                    .await
                    .expect("an answer");
                assert_eq!(
                    parse_message(&reply).expect("parses").answers,
                    v4([203, 0, 113, 1]),
                    "{name}: answered by the server the rule names"
                );
            }
        }
        use std::sync::atomic::Ordering::SeqCst;
        assert_eq!(rule_asked.load(SeqCst), 4);
        assert_eq!(global_asked.load(SeqCst), 0);
        easdf_context_final();
    }

    /// #276 criterion 2: a real UDP DNS query gets an A-record answer for an edge
    /// FQDN.
    ///
    /// Over a real socket in both directions — bind the listener, send from an
    /// ordinary client socket, read the datagram back and decode it with the
    /// production parser. A test that called `handle_datagram` directly would
    /// prove the logic and say nothing about whether anything is listening, which
    /// is the entire defect #276 exists to fix.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_real_udp_query_is_answered_with_an_a_record() {
        let _g = lock_globals();
        install_context(DnsMissBehavior::NxDomain);

        let (bound, listener) = spawn(loopback()).await.expect("bind an ephemeral DNS port");

        let client = UdpSocket::bind::<SocketAddr>(([127, 0, 0, 1], 0).into())
            .await
            .expect("client socket");
        client
            .send_to(&query(0xa1a1, "app.edge.example.com", qtype::A), bound)
            .await
            .expect("send query");

        let mut buf = vec![0u8; 1500];
        let (len, from) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.recv_from(&mut buf),
        )
        .await
        .expect("the listener must answer within 5s")
        .expect("recv");
        assert_eq!(from, bound, "the answer must come from the listener");

        let answer = parse_message(&buf[..len]).expect("the answer is a DNS message");
        assert_eq!(answer.id, 0xa1a1, "the transaction ID must be echoed");
        assert!(answer.flags.response);
        assert!(
            answer.flags.authoritative,
            "the EASDF is the authority here"
        );
        assert!(answer.flags.recursion_desired, "RD is echoed");
        assert!(
            !answer.flags.recursion_available,
            "no upstream is configured, so RA must be clear"
        );
        assert_eq!(answer.flags.rcode, rcode::NO_ERROR);
        assert_eq!(
            answer.answers,
            vec![Record::A(std::net::Ipv4Addr::new(10, 60, 0, 1))],
            "the A record from the EAS map, and NOT the AAAA also configured"
        );

        listener.abort();
        easdf_context_final();
    }

    /// The AAAA half of the same map entry, and the NODATA rule.
    ///
    /// An `AAAA` query gets the v6 address; a `MX` query for the same
    /// edge-served name gets `NOERROR` with no records, **not** `NXDOMAIN` — the
    /// name demonstrably exists, and telling a resolver otherwise would make it
    /// stop asking for the A record too.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn family_and_type_selection_answers_nodata_rather_than_nxdomain() {
        let _g = lock_globals();
        install_context(DnsMissBehavior::NxDomain);
        let from: SocketAddr = ([127, 0, 0, 1], 40000).into();

        let aaaa = ask(&query(1, "app.edge.example.com", qtype::AAAA), from)
            .await
            .expect("an answer");
        let aaaa = parse_message(&aaaa).expect("parses");
        assert_eq!(
            aaaa.answers,
            vec![Record::Aaaa("2001:db8::60".parse().expect("v6"))]
        );

        const MX: u16 = 15;
        let mx = ask(&query(2, "app.edge.example.com", MX), from)
            .await
            .expect("an answer");
        let mx = parse_message(&mx).expect("parses");
        assert_eq!(
            mx.flags.rcode,
            rcode::NO_ERROR,
            "an edge-served name with no record of the queried type is NODATA, not NXDOMAIN"
        );
        assert!(mx.answers.is_empty());
        assert_eq!(
            mx.question.as_ref().map(|q| q.qtype),
            Some(MX),
            "the question is echoed with its original QTYPE"
        );

        easdf_context_final();
    }

    /// #276 criterion 3, both halves: a miss forwards to the configured upstream
    /// on the wire, and answers NXDOMAIN when there is none.
    ///
    /// The upstream is a real UDP socket that replies with a recognisable address,
    /// so the assertion is that the UE received the UPSTREAM's answer — not that
    /// the EASDF invented one. Asserting only "an answer arrived" would pass
    /// against a local NXDOMAIN.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_miss_forwards_to_the_upstream_and_nxdomains_without_one() {
        let _g = lock_globals();
        // A fake upstream resolver: answers every query with 203.0.113.9.
        let upstream = UdpSocket::bind::<SocketAddr>(([127, 0, 0, 1], 0).into())
            .await
            .expect("upstream socket");
        let upstream_addr = upstream.local_addr().expect("addr");
        let upstream_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let (len, from) = upstream.recv_from(&mut buf).await.expect("recv");
            let request = parse_message(&buf[..len]).expect("the forward is a valid DNS query");
            let question = request.question.clone().expect("question forwarded intact");
            let reply = build_response(&Response {
                id: request.id,
                question: Some(&question),
                recursion_desired: request.flags.recursion_desired,
                authoritative: false,
                recursion_available: true,
                rcode: rcode::NO_ERROR,
                records: &[Record::A(std::net::Ipv4Addr::new(203, 0, 113, 9))],
                ttl: 60,
                edns: request.edns,
                transport: Transport::Tcp,
            });
            upstream.send_to(&reply, from).await.expect("reply");
            (request.id, question.name)
        });

        install_context(DnsMissBehavior::Forward(upstream_addr.to_string()));
        let answer = ask(
            &query(0xbbbb, "www.elsewhere.example.net", qtype::A),
            ([127, 0, 0, 1], 40001).into(),
        )
        .await
        .expect("a forwarded answer");
        // Bounded: if a regression stops the forward from happening, the fake
        // upstream never receives and this await would block forever. A hang is a
        // strictly worse test failure than a failed assertion -- it takes the whole
        // suite with it -- and that is exactly what the lock split produced here.
        let (seen_id, seen_name) =
            tokio::time::timeout(std::time::Duration::from_secs(5), upstream_task)
                .await
                .expect("the upstream must receive the forwarded query within 5s")
                .expect("upstream task");
        assert_eq!(
            seen_id, 0xbbbb,
            "the query is forwarded VERBATIM, ID and all"
        );
        assert_eq!(seen_name, "www.elsewhere.example.net");

        let answer = parse_message(&answer).expect("parses");
        assert_eq!(answer.id, 0xbbbb);
        assert_eq!(
            answer.answers,
            vec![Record::A(std::net::Ipv4Addr::new(203, 0, 113, 9))],
            "the UE must receive the UPSTREAM's answer, not one the EASDF invented"
        );
        assert!(
            !answer.flags.authoritative,
            "a forwarded answer is not ours to claim authority for"
        );

        // Same query, no upstream configured: NXDOMAIN, and RA clear because this
        // EASDF cannot recurse for anyone.
        install_context(DnsMissBehavior::NxDomain);
        let answer = ask(
            &query(0xcccc, "www.elsewhere.example.net", qtype::A),
            ([127, 0, 0, 1], 40002).into(),
        )
        .await
        .expect("an answer");
        let answer = parse_message(&answer).expect("parses");
        assert_eq!(answer.flags.rcode, rcode::NX_DOMAIN);
        assert!(answer.answers.is_empty());
        assert!(!answer.flags.recursion_available);

        easdf_context_final();
    }

    /// #3056: a datagram from another port, with another ID or with another question
    /// does not end the wait; the upstream's own answer after it does.
    ///
    /// REVERT-VERIFIED: without the ID check in `answer_to` the UE gets the datagram
    /// with the wrong ID; without the question check, the one with the wrong question.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn only_the_answer_to_the_query_is_relayed_3056() {
        let _g = lock_globals();
        let any: SocketAddr = ([127, 0, 0, 1], 0).into();
        let upstream = UdpSocket::bind(any).await.expect("upstream");
        let elsewhere = UdpSocket::bind(any).await.expect("another port");
        install_context(DnsMissBehavior::Forward(
            upstream.local_addr().expect("addr").to_string(),
        ));
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let (len, to) = upstream.recv_from(&mut buf).await.expect("recv");
            let good = upstream_reply(&buf[..len], [203, 0, 113, 9]);
            let mut other_id = upstream_reply(&buf[..len], [198, 51, 100, 1]);
            other_id[0] ^= 0xff;
            let other_question =
                upstream_reply(&query(0x3056, "x.example.net", qtype::A), [198, 51, 100, 2]);
            let other_port = upstream_reply(&buf[..len], [198, 51, 100, 3]);
            elsewhere.send_to(&other_port, to).await.expect("send");
            // The question counts also when the records cannot be decoded.
            let mut broken = other_question.clone();
            broken.truncate(broken.len() - 2);
            assert!(parse_message(&broken).is_err());
            for datagram in [other_id, other_question, broken, good] {
                upstream.send_to(&datagram, to).await.expect("send");
            }
        });
        let reply = ask(
            &query(0x3056, "www.example.net", qtype::A),
            ([127, 0, 0, 1], 40006).into(),
        )
        .await
        .expect("an answer");
        assert_eq!(
            parse_message(&reply).expect("parses").answers,
            v4([203, 0, 113, 9])
        );
        easdf_context_final();
    }

    /// An SMF callback on loopback that hands over the reports it gets.
    async fn fake_smf() -> (
        nextgcore_sbi::server::SbiServer,
        String,
        tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
    ) {
        use nextgcore_sbi::{message, security, server};
        security::set_sbi_profile_override(security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let smf = server::SbiServer::on_listener(server::SbiServerConfig::new(addr), listener);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        smf.start(move |req: message::SbiRequest| {
            let tx = tx.clone();
            async move {
                nextgcore_sbi::test_support::assert_callback(
                    &req,
                    Some("Neasdf_DNSContext_dnsContextNotification"),
                );
                let body = req.http.content.as_deref().unwrap_or("null");
                let _ = tx.send(serde_json::from_str(body).unwrap_or_default());
                message::SbiResponse::with_status(204)
            }
        })
        .await
        .expect("smf start");
        (smf, format!("http://{addr}/report/t"), rx)
    }

    /// A DNS context for `ue` whose one rule only asks for reports, as smfd sends it.
    fn install_reporting_context(ue: IpAddr, notify_uri: &str) -> String {
        let mut ctx = EasdfDnsContext::new("imsi-001010000000001", 5, "{}");
        ctx.handling_rules = vec![DnsHandlingRule {
            domain_patterns: vec!["*.example.net".into()],
            report: true,
            ..Default::default()
        }];
        ctx.ue_addresses = vec![ue];
        ctx.notify_uri = Some(notify_uri.to_string());
        let id = ctx.id.clone();
        easdf_self()
            .read()
            .expect("context")
            .dns_context_insert(ctx)
            .expect("insert");
        id
    }

    /// #3045: under a reporting rule the SMF gets the address of the upstream's answer,
    /// before the UE has the answer. An answer that cannot be decoded is relayed and
    /// reported without addresses.
    ///
    /// REVERT-VERIFIED: with the report sent before the forward its address list is
    /// empty and the first comparison fails.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_forwarded_answer_is_reported_with_its_addresses_3045() {
        let _g = lock_globals();
        let (upstream, _) = fake_upstream([203, 0, 113, 9]).await;
        install_context(DnsMissBehavior::Forward(upstream.to_string()));
        let (smf, uri, mut reports) = fake_smf().await;
        let from: SocketAddr = ([10, 45, 0, 2], 40007).into();
        let id = install_reporting_context(from.ip(), &uri);

        let reply = ask(&query(9, "app.example.net", qtype::A), from)
            .await
            .expect("an answer");
        assert_eq!(
            parse_message(&reply).expect("parses").answers,
            v4([203, 0, 113, 9])
        );
        assert_eq!(
            reports
                .try_recv()
                .expect("reported before the UE has the answer"),
            serde_json::json!({
                "dnsContextId": id,
                "fqdn": "app.example.net",
                "action": "FORWARD",
                "easIpAddresses": ["203.0.113.9"],
            })
        );
        assert!(reports.try_recv().is_err(), "one report for one query");

        // The upstream's answer ends in the middle of its record.
        let cut = UdpSocket::bind::<SocketAddr>(([127, 0, 0, 1], 0).into())
            .await
            .expect("upstream");
        easdf_self().write().expect("context").set_dns_config(
            Vec::new(),
            DnsMissBehavior::Forward(cut.local_addr().expect("addr").to_string()),
        );
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let (len, to) = cut.recv_from(&mut buf).await.expect("recv");
            let mut reply = upstream_reply(&buf[..len], [203, 0, 113, 9]);
            reply.truncate(reply.len() - 2);
            cut.send_to(&reply, to).await.expect("send");
        });
        let reply = ask(&query(10, "app.example.net", qtype::A), from)
            .await
            .expect("an answer");
        assert!(parse_message(&reply).is_err(), "relayed as received");
        assert_eq!(reply[..2], 10u16.to_be_bytes());
        let report = reports.try_recv().expect("reported");
        assert_eq!(report["easIpAddresses"], serde_json::json!([]));

        smf.stop().await.expect("stop");
        easdf_context_final();
    }

    /// #3326: with the rules of TS 29.556 the query and the response are reported in the
    /// standard body before the UE has the answer, a response from the wrong range is dropped,
    /// and a context that its SMF does not know any more is removed.
    ///
    /// REVERT-VERIFIED: without the rules for responses the response is not reported.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn standard_rules_report_and_drop_responses_3326() {
        let _g = lock_globals();
        let (upstream, _) = fake_upstream([203, 0, 113, 9]).await;
        install_context(DnsMissBehavior::Forward(upstream.to_string()));
        let (smf, uri, mut reports) = fake_smf().await;
        let from: SocketAddr = ([10, 45, 0, 2], 40007).into();
        let ends = |text: &str| {
            serde_json::json!([{ "stringMatchingRule": { "stringMatchingConditions": [
                { "matchingOperator": "ENDS_WITH", "matchingString": text }] } }])
        };
        let context = |uri: &str| {
            let body = serde_json::json!({
                "ueIpv4Addr": "10.45.0.2", "dnn": "internet", "sNssai": { "sst": 1 },
                "notifyUri": uri,
                "dnsRules": {
                    "q": { "dnsRuleId": "1", "precedence": 1,
                        "dnsQueryMdtList": { "m": { "mdtId": "m", "fqdnPatternList": ends(".net") } },
                        "actionList": { "a": { "applyAction": "REPORT" }, "b": { "applyAction": "FORWARD" } } },
                    "r": { "dnsRuleId": "two", "precedence": 2,
                        "dnsRspMdtList": { "m": { "mdtId": "m", "fqdnPatternList": ends(".example.net"),
                            "easIpv4AddrRanges": [{ "start": "203.0.113.0", "end": "203.0.113.255" }] } },
                        "actionList": { "a": { "applyAction": "REPORT" }, "b": { "applyAction": "FORWARD" } } },
                    "d": { "dnsRuleId": "3", "precedence": 3,
                        "dnsRspMdtList": { "m": { "mdtId": "m", "fqdnPatternList": ends(".net") } },
                        "actionList": { "a": { "applyAction": "DISCARD" } } },
                },
            });
            crate::dns_rules::read_context(&body).expect("read")
        };
        let insert = |ctx: EasdfDnsContext| {
            let id = ctx.id.clone();
            let easdf = easdf_self();
            let inserted = easdf.read().expect("context").dns_context_insert(ctx);
            inserted.expect("insert");
            id
        };
        insert(context(&uri));

        let reply = ask(&query(9, "App.example.net", qtype::A), from).await;
        let reply = reply.expect("an answer");
        assert_eq!(
            parse_message(&reply).expect("parses").answers,
            v4([203, 0, 113, 9])
        );
        let mut report = || {
            let mut body = reports.try_recv().expect("reported before the answer");
            let report = &mut body["eventreportList"][0];
            let time = report["timestamp"].take();
            assert!(nextgcore_sbi::datetime::rfc3339_to_epoch(time.as_str().unwrap()).is_some());
            body
        };
        assert_eq!(
            report(),
            serde_json::json!({ "eventreportList": [{ "timestamp": null, "dnsRuleId": 1,
                "dnsQueryReport": { "fqdn": "app.example.net" } }] })
        );
        assert_eq!(
            report(),
            serde_json::json!({ "eventreportList": [{ "timestamp": null, "dnsRspReport": {
                "fqdn": "app.example.net", "easIpv4Addresses": ["203.0.113.9"] } }] })
        );
        let dropped = ask(&query(10, "app.other.net", qtype::A), from).await;
        assert_eq!(dropped, None, "the rule for responses discards it");

        // An SMF that has no such context.
        use nextgcore_sbi::{message, server};
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let gone = server::SbiServer::on_listener(server::SbiServerConfig::new(addr), listener);
        gone.start(|_| async {
            message::SbiResponse::with_status(404)
                .with_json_body(&serde_json::json!({ "cause": "DNS_CONTEXT_NOT_FOUND" }))
                .expect("json")
        })
        .await
        .expect("smf start");
        let id = insert(context(&format!("http://{addr}/report/t")));
        ask(&query(11, "app.example.net", qtype::A), from).await;
        let left = easdf_self().read().expect("context").dns_context_find(&id);
        assert!(left.is_none(), "removed");

        gone.stop().await.expect("stop");
        smf.stop().await.expect("stop");
        easdf_context_final();
    }

    /// #3330: the response waits in the EASDF until the SMF, which got its addresses and its
    /// `dnsMsgId`, has it forwarded (TS 23.548 §6.2.3.2.2).
    ///
    /// REVERT-VERIFIED: when BUFFER does not hold the message, the report has no `dnsMsgId`.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_response_waits_for_the_smf_3330() {
        let _g = lock_globals();
        let (up_addr, _up) = fake_upstream([203, 0, 113, 9]).await;
        install_context(DnsMissBehavior::Forward(up_addr.to_string()));
        let (smf, uri, mut reports) = fake_smf().await;
        let body = serde_json::json!({
            "ueIpv4Addr": "10.45.0.2", "dnn": "internet", "sNssai": { "sst": 1 },
            "notifyUri": uri,
            "dnsRules": { "r": { "dnsRuleId": "2", "precedence": 2,
                "dnsRspMdtList": { "m": { "mdtId": "m" } },
                "actionList": { "a": { "applyAction": "REPORT" }, "b": { "applyAction": "BUFFER" } },
            } },
        });
        let ctx = crate::dns_rules::read_context(&body).expect("read");
        let id = ctx.id.clone();
        let inserted = easdf_self()
            .read()
            .expect("context")
            .dns_context_insert(ctx);
        inserted.expect("insert");

        let from: SocketAddr = ([10, 45, 0, 2], 40007).into();
        let query = query(14, "app.example.net", qtype::A);
        let mut asking = tokio::spawn(async move { ask(&query, from).await });
        let report = tokio::time::timeout(crate::Duration::from_secs(1), reports.recv()).await;
        let report = &report.expect("in time").expect("a report")["eventreportList"][0];
        assert_eq!(report["dnsRspReport"]["easIpv4Addresses"][0], "203.0.113.9");
        let msg = report["dnsMsgId"].as_str().expect("dnsMsgId").to_string();
        let early = tokio::time::timeout(crate::Duration::from_millis(400), &mut asking).await;
        assert!(
            early.is_err(),
            "the UE has the answer before the SMF decided"
        );

        let decide = |action: serde_json::Value| {
            let mut body = body.clone();
            body["dnsRules"]["t"] =
                serde_json::json!({ "dnsMsgId": msg, "actionList": { "a": action } });
            let ctx = crate::dns_rules::read_context(&body).expect("read");
            let easdf = easdf_self();
            let c = easdf.read().expect("context");
            c.dns_context_replace(&id, ctx)
        };
        let respond = serde_json::json!({ "applyAction": "RESPOND",
            "respParas": { "easIpv4Addresses": ["10.60.0.7"] } });
        assert!(decide(respond).is_err(), "RESPOND is for a query");
        assert_eq!(
            decide(serde_json::json!({ "applyAction": "FORWARD" })),
            Ok(true)
        );
        let reply = asking.await.expect("ask").expect("an answer");
        assert_eq!(
            parse_message(&reply).expect("parses").answers,
            v4([203, 0, 113, 9])
        );
        smf.stop().await.expect("stop");
        easdf_context_final();
    }

    /// #3329: the DNS server gets the client subnet of the rule and not the one of the UE; the
    /// UE gets its own back, and the SMF hears of the one in the response.
    ///
    /// REVERT-VERIFIED: with the query sent on as it came the server sees the address of the UE.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn the_client_subnet_of_the_rule_goes_to_the_server_3329() {
        let _g = lock_globals();
        // An OPT record whose one option is this client subnet: family, prefixes, address.
        let opt = |subnet: &[u8]| {
            let len = subnet.len() as u8;
            let mut out = vec![0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, len + 4, 0, 8, 0, len];
            out.extend(subnet);
            out
        };
        let with = |mut message: Vec<u8>, subnet: &[u8]| {
            message[11] = 1;
            message.extend(opt(subnet));
            message
        };
        let of_ue = [0, 1, 32, 0, 10, 45, 0, 2];
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        install_context(DnsMissBehavior::Forward(
            server.local_addr().expect("address").to_string(),
        ));
        let (smf, uri, mut reports) = fake_smf().await;
        let body = serde_json::json!({
            "ueIpv4Addr": "10.45.0.2", "dnn": "internet", "sNssai": { "sst": 1 },
            "notifyUri": uri,
            "dnsRules": {
                "q": { "dnsRuleId": "1", "precedence": 1,
                    "dnsQueryMdtList": { "m": { "mdtId": "m" } },
                    "actionList": { "a": { "applyAction": "FORWARD", "fwdParas": {
                        "ecsOptionInfo": { "ecsOption": {
                            "sourcePrefixLength": 24, "ipAddr": { "ipv4Addr": "10.60.7.9" } } } } } } },
                "r": { "dnsRuleId": "2", "precedence": 2,
                    "dnsRspMdtList": { "m": { "mdtId": "m" } },
                    "actionList": { "a": { "applyAction": "REPORT" } } },
            },
        });
        let ctx = crate::dns_rules::read_context(&body).expect("read");
        let inserted = easdf_self()
            .read()
            .expect("context")
            .dns_context_insert(ctx);
        inserted.expect("insert");

        let sent = query(13, "app.example.net", qtype::A);
        let serve = async {
            let mut buf = [0u8; 512];
            let (len, from) = server.recv_from(&mut buf).await.expect("a query");
            let reply = with(
                upstream_reply(&sent, [203, 0, 113, 9]),
                &[0, 1, 24, 20, 10, 60, 7],
            );
            server.send_to(&reply, from).await.expect("send");
            buf[..len].to_vec()
        };
        let from: SocketAddr = ([10, 45, 0, 2], 40007).into();
        let asked = with(sent.clone(), &of_ue);
        let (seen, reply) = tokio::join!(serve, ask(&asked, from));
        assert_eq!(seen, with(sent, &[0, 1, 24, 0, 10, 60, 7]));
        let reply = reply.expect("an answer");
        assert!(reply.ends_with(&opt(&of_ue)), "{reply:?}");
        assert_eq!(
            parse_message(&reply).expect("parses").answers,
            v4([203, 0, 113, 9])
        );
        let report = reports.try_recv().expect("reported");
        assert_eq!(
            report["eventreportList"][0]["dnsRspReport"]["ecsOption"],
            serde_json::json!({ "sourcePrefixLength": 24, "scopePrefixLength": 20,
                "ipAddr": { "ipv4Addr": "10.60.7.0" } })
        );
        smf.stop().await.expect("stop");
        easdf_context_final();
    }

    /// #3326: of several servers in a rule the next one is asked when one does not answer.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn the_next_server_is_asked_3326() {
        let _g = lock_globals();
        let (good, _) = fake_upstream([203, 0, 113, 9]).await;
        let silent = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let ask = query(12, "app.example.net", qtype::A);
        let message = parse_message(&ask).expect("parses");
        let servers = vec![silent.local_addr().expect("address"), good];
        let started = std::time::Instant::now();
        let answer = forward_to_any(&ask, &message, servers, Transport::Udp, &loopback()).await;
        assert_eq!(answer.expect("an answer").addresses, ["203.0.113.9"]);
        assert!(started.elapsed() < FORWARD_TIMEOUT);
    }

    /// A configured forward with an unreachable upstream must SERVFAIL, not hang
    /// and not silently NXDOMAIN: NXDOMAIN would tell the UE the name does not
    /// exist, which is a different and stickier lie than "I could not find out".
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn an_unreachable_upstream_servfails() {
        let _g = lock_globals();
        // UDP port 1 on loopback: privileged, so no test's `bind(:0)` can be handed it
        // and answer (#1316). A bound-then-dropped port could be, for example by
        // another test's fake upstream.
        install_context(DnsMissBehavior::Forward("127.0.0.1:1".to_string()));

        let answer = ask(
            &query(0xdddd, "www.elsewhere.example.net", qtype::A),
            ([127, 0, 0, 1], 40003).into(),
        )
        .await
        .expect("an answer");
        let answer = parse_message(&answer).expect("parses");
        assert_eq!(
            answer.flags.rcode,
            rcode::SERV_FAIL,
            "an upstream we could not reach is SERVFAIL, never NXDOMAIN"
        );

        easdf_context_final();
    }

    /// #276 criterion 4: two UEs with different DNS contexts get DIFFERENT
    /// answers for the SAME FQDN, scoped by the query's source address.
    ///
    /// This is the criterion the whole `ue_addresses` field exists for. Both
    /// queries are byte-identical apart from the transaction ID; the only thing
    /// that differs is where they came from. A third query, from an address no
    /// context claims, must fall through to the static EAS map — not to either
    /// UE's rules, which would leak one subscriber's edge steering into another's
    /// answer.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn two_ues_get_different_answers_for_the_same_fqdn() {
        let _g = lock_globals();
        install_context(DnsMissBehavior::NxDomain);
        install_ue_context("10.45.0.2", "app.edge.example.com", "10.60.0.201");
        install_ue_context("10.45.0.3", "app.edge.example.com", "10.60.0.202");

        let ask = |source: &str| {
            let source: SocketAddr = format!("{source}:40000").parse().expect("source");
            async move {
                let bytes = ask(&query(7, "app.edge.example.com", qtype::A), source)
                    .await
                    .expect("an answer");
                parse_message(&bytes).expect("parses").answers
            }
        };

        assert_eq!(
            ask("10.45.0.2").await,
            vec![Record::A(std::net::Ipv4Addr::new(10, 60, 0, 201))],
            "the first UE must get its OWN context's EAS address"
        );
        assert_eq!(
            ask("10.45.0.3").await,
            vec![Record::A(std::net::Ipv4Addr::new(10, 60, 0, 202))],
            "the second UE must get its own, not the first UE's"
        );
        assert_eq!(
            ask("10.45.0.99").await,
            vec![Record::A(std::net::Ipv4Addr::new(10, 60, 0, 1))],
            "an unknown source falls through to the static EAS map, never to \
             another session's rules"
        );

        easdf_context_final();
    }

    /// #3052: the rules of a session with an IPv6 prefix, in both bodies, answer a query from
    /// any address in it.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_ue_with_a_prefix_gets_its_own_answer_3052() {
        let _g = lock_globals();
        install_context(DnsMissBehavior::NxDomain);
        let old = serde_json::json!({
            "ueIpv6Prefix": "2001:db8:0:1::/64",
            "dnsHandlingRules": [{
                "domainNames": ["app.edge.example.com"],
                "easIpAddresses": ["10.60.0.201"],
            }],
        });
        let old = EasdfDnsContext::new("imsi-001010000000001", 5, "{}").with_parsed(&old);
        let new = crate::dns_rules::read_context(&serde_json::json!({
            "dnn": "internet",
            "sNssai": {"sst": 1},
            "ueIpv6Prefix": "2001:db8:0:2::/64",
            "dnsRules": {"r": {
                "dnsRuleId": "1",
                "precedence": 1,
                "dnsQueryMdtList": {"m": {
                    "mdtId": "m",
                    "fqdnPatternList": [{"regex": "app[.]edge[.]example[.]com"}],
                }},
                "actionList": {"a": {
                    "applyAction": "RESPOND",
                    "respParas": {"easIpv4Addresses": ["10.60.0.202"]},
                }},
            }},
        }));
        for ctx in [old, new.expect("read")] {
            let easdf = easdf_self();
            let stored = easdf.read().expect("context").dns_context_insert(ctx);
            stored.expect("insert");
        }
        for (source, eas) in [
            ("[2001:db8:0:1::1]:40000", 201),
            ("[2001:db8:0:1:a:b:c:d]:40000", 201),
            ("[2001:db8:0:2:a:b:c:d]:40000", 202),
            ("[2001:db8:0:3::1]:40000", 1),
        ] {
            let asked = query(7, "app.edge.example.com", qtype::A);
            let bytes = ask(&asked, source.parse().expect("source")).await;
            let answer = parse_message(&bytes.expect("an answer")).expect("parses");
            let eas = Record::A(std::net::Ipv4Addr::new(10, 60, 0, eas));
            assert_eq!(answer.answers, vec![eas], "{source}");
        }
        easdf_context_final();
    }

    /// #3051, over the wire: two UEs with one address in two data networks ask the listeners
    /// of their networks, and each gets its own answer.
    ///
    /// REVERT-VERIFIED: with both listeners looking up the address alone, both get the
    /// static map's address.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn each_data_networks_listener_answers_for_its_own_session_3051() {
        let _g = lock_globals();
        install_context(DnsMissBehavior::NxDomain);
        let any: SocketAddr = ([127, 0, 0, 1], 0).into();
        let client = UdpSocket::bind(any).await.expect("client");
        for (dnn, eas) in [("internet", [10, 60, 0, 201]), ("corp", [10, 60, 0, 202])] {
            let body = serde_json::json!({
                "dnn": dnn,
                "ueIpv4Address": "127.0.0.1",
                "dnsHandlingRules": [{
                    "domainNames": ["app.edge.example.com"],
                    "easIpAddresses": [IpAddr::from(eas).to_string()],
                }],
            });
            let ctx = EasdfDnsContext::new("imsi-001010000000001", 5, "{}").with_parsed(&body);
            let easdf = easdf_self();
            let stored = easdf.read().expect("context").dns_context_insert(ctx);
            stored.expect("insert");
        }
        for (dnn, eas) in [("internet", [10, 60, 0, 201]), ("corp", [10, 60, 0, 202])] {
            let config = DnsUdpConfig {
                network: DataNetwork::new(Some(dnn), None).expect("dnn"),
                ..loopback()
            };
            let (bound, listener) = spawn(config).await.expect("listener");
            client
                .send_to(&query(51, "app.edge.example.com", qtype::A), bound)
                .await
                .expect("send");
            let mut buf = vec![0u8; 1500];
            let received = tokio::time::timeout(FORWARD_TIMEOUT, client.recv_from(&mut buf));
            let (len, _) = received.await.expect("an answer").expect("recv");
            let reply = parse_message(&buf[..len]).expect("parses");
            assert_eq!(reply.answers, v4(eas), "{dnn}");
            listener.abort();
        }
        easdf_context_final();
    }

    /// Malformed input, in the three shapes that differ in what can be answered.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn malformed_datagrams_are_answered_or_dropped_deliberately() {
        let _g = lock_globals();
        install_context(DnsMissBehavior::NxDomain);
        let from: SocketAddr = ([127, 0, 0, 1], 40004).into();

        // Too short to hold an ID: nothing to answer, so nothing is sent.
        assert!(
            ask(&[0u8; 4], from).await.is_none(),
            "a datagram with no readable ID gets no reply"
        );

        // Header present, question missing: FORMERR with the ID echoed.
        let mut stub = Vec::new();
        stub.extend_from_slice(&0xeeeeu16.to_be_bytes());
        stub.extend_from_slice(&0u16.to_be_bytes());
        stub.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT lies
        stub.extend_from_slice(&[0u8; 6]);
        assert_eq!(stub.len(), HEADER_LEN);
        let reply = ask(&stub, from).await.expect("FORMERR is sendable");
        let reply = parse_message(&reply).expect("parses");
        assert_eq!(reply.id, 0xeeee);
        assert_eq!(reply.flags.rcode, rcode::FORM_ERR);

        // A RESPONSE arriving on the listener is not ours to answer; replying
        // would make two EASDFs pointed at each other into a packet loop.
        let mut response = query(0xffff, "app.edge.example.com", qtype::A);
        response[2] |= 0x80; // set QR
        assert!(
            ask(&response, from).await.is_none(),
            "a DNS response received on the listener is dropped"
        );

        // A non-QUERY opcode (here: STATUS = 2) is NOTIMP, not FORMERR.
        let mut status = query(0x1111, "app.edge.example.com", qtype::A);
        status[2] |= 2 << 3; // OPCODE occupies bits 11..14 of the flags word
        let reply = ask(&status, from).await.expect("an answer");
        let reply = parse_message(&reply).expect("parses");
        assert_eq!(reply.flags.rcode, rcode::NOT_IMP);

        easdf_context_final();
    }

    /// A class other than IN is NOTIMP: this EASDF serves internet-class names
    /// and has no opinion about CHAOS or HESIOD.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_non_internet_class_query_is_notimp() {
        let _g = lock_globals();
        install_context(DnsMissBehavior::NxDomain);

        let mut wire = query(0x2222, "app.edge.example.com", qtype::A);
        let len = wire.len();
        wire[len - 2..].copy_from_slice(&3u16.to_be_bytes()); // CLASS CH

        let reply = ask(&wire, ([127, 0, 0, 1], 40005).into())
            .await
            .expect("an answer");
        assert_eq!(
            parse_message(&reply).expect("parses").flags.rcode,
            rcode::NOT_IMP
        );

        easdf_context_final();
    }

    /// Flags are read from the right bits. Cheap, and the kind of thing that is
    /// wrong by one shift for a long time before anyone notices.
    #[test]
    fn header_flags_decode_from_their_documented_bits() {
        let mut wire = query(1, "a.example.com", qtype::A);
        // QR=1, OPCODE=0, AA=1, TC=1, RD=1, RA=1, RCODE=3
        wire[2] = 0b1000_0111;
        wire[3] = 0b1000_0011;
        let flags = parse_message(&wire).expect("parses").flags;
        assert_eq!(
            flags,
            Flags {
                response: true,
                opcode: 0,
                authoritative: true,
                truncated: true,
                recursion_desired: true,
                recursion_available: true,
                rcode: rcode::NX_DOMAIN,
            }
        );
    }
}
