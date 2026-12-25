//! The EASDF's Prometheus exposition: the families every NF shares
//! (`nextgcore_metrics::nf`), then the EASDF's own.

use nextgcore_metrics::nf::{write_metric, CounterFamily};

/// DNS message reports by result.
pub static REPORTS: CounterFamily = CounterFamily::new(
    "easdf_dns_reports_total",
    "DNS message reports to an SMF, by result: delivered (2xx), refused (another status), \
     failed (no answer), dropped (too many were being sent)",
    &["result"],
);

/// How a DNS answer waited for its report.
pub static REPORT_WAITS: CounterFamily = CounterFamily::new(
    "easdf_dns_report_waits_total",
    "DNS answers that wait for the report to the SMF, by outcome: in_time, failed, late (the \
     answer went out first), skipped (no wait after repeated failures of that SMF)",
    &["outcome"],
);

/// What became of the DNS messages that a rule holds (BUFFER).
pub static HELD_MESSAGES: CounterFamily = CounterFamily::new(
    "easdf_dns_held_messages_total",
    "DNS messages that a DNS rule holds for the SMF, by how the wait ended: instructed, late \
     (easdf.dns.buffer_wait_ms) and limit (too many of one session): both go on as without the \
     rule; context_gone (discarded)",
    &["end"],
);

/// DNS queries that got no service because of a limit or their source.
pub static REFUSED_QUERIES: CounterFamily = CounterFamily::new(
    "easdf_dns_queries_refused_total",
    "DNS queries the listener did not serve, by reason: query_limit and per_source_limit \
     (dropped), forward_limit (SERVFAIL), source (REFUSED), connection_limit (a TCP connection \
     that was closed at once)",
    &["reason"],
);

/// `Neasdf_DNSContext_Create` requests that reached the store.
pub static CONTEXT_CREATES: CounterFamily = CounterFamily::new(
    "easdf_dns_context_creates_total",
    "DNS context creates (TS 29.556), by result: created, refused_full (507)",
    &["result"],
);

/// DNS contexts removed, and why.
pub static CONTEXTS_REMOVED: CounterFamily = CounterFamily::new(
    "easdf_dns_contexts_removed_total",
    "DNS contexts removed, by reason: deleted (by the SMF), taken_over (a newer context has \
     its UE address), smf_lost (its SMF is no longer registered)",
    &["reason"],
);

/// DNS queries answered without the rules of a session.
pub static QUERIES_WITHOUT_SESSION: CounterFamily = CounterFamily::new(
    "easdf_dns_queries_without_session_total",
    "DNS queries over UDP answered without a session's rules, by reason: no_context (the \
     source has none), ambiguous (several data networks use its address)",
    &["reason"],
);

fn render_easdf_families(out: &mut String) {
    QUERIES_WITHOUT_SESSION.render(out);
    let (contexts, limit) = crate::context::easdf_self()
        .read()
        .map(|c| (c.dns_context_count(), c.max_dns_contexts()))
        .unwrap_or_default();
    write_metric(
        out,
        "easdf_dns_contexts",
        "gauge",
        "DNS contexts stored",
        contexts,
    );
    write_metric(
        out,
        "easdf_dns_contexts_limit",
        "gauge",
        "DNS contexts the EASDF can store (--max-dns-contexts)",
        limit,
    );
    CONTEXT_CREATES.render(out);
    CONTEXTS_REMOVED.render(out);
    REFUSED_QUERIES.render(out);
    REPORTS.render(out);
    REPORT_WAITS.render(out);
    HELD_MESSAGES.render(out);
}

/// The whole EASDF `/metrics` body.
pub fn render_prometheus() -> String {
    let mut out = nextgcore_metrics::nf::render_common(&nextgcore_metrics::nf::NfIdentity {
        nf: "easdf",
        version: env!("CARGO_PKG_VERSION"),
        nrf_client: true,
    });
    render_easdf_families(&mut out);
    out
}
