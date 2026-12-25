# EASDF Configuration

The EASDF (Edge Application Server Discovery Function, `nextgcore-easdfd`) performs DNS handling
for Edge Computing per TS 23.501 §6.2.31 and TS 23.548 §6.2.3.2. It registers with the NRF as
`nfType: EASDF` and serves two services — `neasdf-dnscontext` (the per-PDU-session DNS context an
SMF creates, TS 29.556) and `neasdf-baselinednspattern` (the EASDF-wide fallback patterns) — plus
edge DNS resolution over two transports:

- **over SBI**: `GET /neasdf-dnscontext/v1/dns-queries?fqdn=<name>[&dns-context-id=<id>]`, always
  available;
- **over UDP/53 and TCP/53**: a real DNS listener, behind the `dns-udp` cargo feature and **off by default**;
- **over TLS, port 853**: the same listener with `easdf.dns.tls`.

> **Honesty note:** TS 29.556 is **not vendored** in this repository, so the `Neasdf_DNSContext`
> member names are not schema-checked against an OpenAPI file — they follow TS 23.548 §6.2.3.2.2's
> description and deliberately accept several spellings for the same thing (`domainNames` /
> `dnsQueryMdt` / `fqdnList`, `ueIpv4Address` / `ueIpAddress`, …). Anything unrecognised is
> preserved verbatim on the stored context, so nothing an SMF sends is lost. The DNS wire codec, by
> contrast, is checked against RFC 1035 and RFC 6891, which are normative and public.

## Off by default, twice over

Two independent switches, for two different reasons:

1. **The NF itself.** `nextgcore-easdfd` exits immediately unless `--enabled` or
   `easdf.enabled: true` is set. Edge computing is an optional deployment feature.
2. **The DNS listener.** Compiled only with `--features dns-udp`. Unlike everything else in this
   crate it binds a privileged port and changes the process's network posture, so it is opt-in at
   *build* time, not just at runtime. Without the feature the binary has no DNS socket at all and
   the `easdf.dns.udp_*` keys below are ignored.

## Example configuration

```yaml
easdf:
  enabled: true
  sbi:
    server:
      - address: 0.0.0.0
        port: 7818
    client:
      nrf:
        - uri: http://127.0.0.1:7777

  # Static FQDN -> EAS address map. `*.` is a subdomain wildcard: it matches
  # app.edge.example.com but NOT edge.example.com itself. Matching is
  # case-insensitive and ignores a trailing dot.
  eas_map:
    - fqdn: "*.edge.example.com"
      addresses: ["10.60.0.1", "2001:db8::60"]

  dns:
    # What to do with an FQDN no rule, no map entry and no baseline pattern
    # matched: "forward" (needs `upstream`) or "nxdomain" (default).
    miss_action: forward
    upstream: "10.10.0.53"

    # DNS listener, UDP and TCP (dns-udp feature only).
    udp_address: 0.0.0.0
    udp_port: 5353
    # Who may ask, beside the UEs with a DNS context.
    allowed_sources: ["10.45.0.0/16"]
```

## YAML parameters

| Key | Default | Effect |
|---|---|---|
| `easdf.enabled` | `false` | Start the NF. Also settable with `--enabled`. |
| `easdf.sbi.server[0].address` / `.port` | `127.0.0.1` (loopback, #1308) / `7818` | SBI bind. Overrides `--sbi-addr` / `--sbi-port`. The NRF NFProfile gets `--sbi-advertise`, else `NEXTGCORE_SBI_ADVERTISE`, else this address when it is not a wildcard; with none, NRF registration is skipped and logged (#1322). |
| `easdf.sbi.client.nrf[0].uri` | `http://127.0.0.1:7777` | NRF for registration and heartbeat. Overrides `--nrf-uri`. |
| `easdf.eas_map[].fqdn` / `.addresses` | *(empty)* | Static edge FQDN → EAS address map. |
| `easdf.dns.miss_action` | `nxdomain` | `forward` or `nxdomain`. `forward` without `upstream` warns and falls back to `nxdomain`. |
| `easdf.dns.upstream` | *(none)* | Upstream DNS server for a name that no rule, map entry or pattern matched. Reported as `FORWARD` to SBI callers, and **dialled** by the UDP plane. A rule or pattern with its own `forwardTo` goes to that server instead. |
| `easdf.dns.report_wait_ms` | `300` | How long a DNS answer waits for the report to the SMF. `0`: not at all. |
| `easdf.dns.smf_lost_grace_s` | `300` | How long an SMF is unknown to the NRF before its DNS contexts are removed. |
| `easdf.dns.udp_address` | `127.0.0.1` (loopback, #1308) | Bind address of the listener, UDP and TCP. `dns-udp` only; overrides `--dns-udp-addr`. |
| `easdf.dns.udp_port` | `53` | Port of the listener, UDP and TCP. `dns-udp` only; overrides `--dns-udp-port`. |
| `easdf.dns.listeners[]` | *(none)* | One listener for each data network: `address`, `port` (default `udp_port`), `dnn`, `s_nssai` (`sst`, `sd`). Replaces `udp_address`. `dns-udp` only. |
| `easdf.dns.allowed_sources[]` | *(none)* | IP networks (`address/length`) that may ask, beside the UEs with a DNS context. `dns-udp` only. |
| `easdf.dns.tls.cert` / `.key` | *(none)* | PEM files of the certificate chain and the key for DNS over TLS. Without them there is no such listener. `dns-udp` only. |
| `easdf.dns.tls.port` | `853` | Its port, on the address of each DNS listener. |
| `easdf.dns.tls.only` | `false` | `true`: no UDP and TCP listener, so every query has to be protected. |
| `easdf.dns.max_queries` | `1024` | Queries in progress, all listeners together. `dns-udp` only. |
| `easdf.dns.max_queries_per_source` | `64` | The same for one IPv4 address or one IPv6 /64. `dns-udp` only. |
| `easdf.dns.max_forwards` | `256` | Queries that wait for an upstream at the same time, each with its own socket. `dns-udp` only. |
| `easdf.dns.max_tcp_connections` | `256` | Open TCP and TLS connections, all listeners together. `dns-udp` only. |
| `easdf.dns.max_tcp_connections_per_source` | `8` | The same for one IPv4 address or one IPv6 /64. `dns-udp` only. |

`upstream` accepts a bare IP address (port 53 assumed) or `address:port`. A **hostname is
refused**: the EASDF would have to ask a resolver to find its own resolver. In the configuration
it gives a warning, and the queries it is meant for are answered `SERVFAIL`. In a rule or a baseline
pattern the create or update is answered `400 OPTIONAL_IE_INCORRECT`.

## Command-line flags

`-c/--config` (default `/etc/nextgcore/easdf.yaml`), `-e/--log-level`, `-l/--log-file`,
`-m/--no-color`, `--sbi-addr`, `--sbi-port`, `--tls`/`--tls-cert`/`--tls-key`, `--nrf-uri`,
`--nf-instance-id`, `--enabled`, `--max-dns-contexts` (default 4096, and also the ceiling on stored
baseline patterns), and — with `dns-udp` — `--dns-udp-addr` and `--dns-udp-port`.

A configuration file that is there but cannot be read or parsed is a startup error.

## DNS over TLS (#3054)

TS 33.501 §T.3 asks for DNS over TLS (RFC 7858) between the UE and the EASDF:

```yaml
easdf:
  dns:
    udp_address: 10.10.0.53
    tls:
      cert: /etc/nextgcore/certs/easdf-dns.crt
      key: /etc/nextgcore/certs/easdf-dns.key
      only: true
```

- The UE checks the certificate: it needs the name that the UEs are configured with, from a CA that they trust. It is not the certificate of the SBI. A UE shows no certificate.
- A file that cannot be used is a startup error. A new certificate is read at the next start.
- The answers, the source rule and the limits are those of TCP. A connection counts from before its handshake, which may take 10 s.
- A query that goes on to an upstream server leaves the EASDF unprotected.
- The NRF profile then names it, see below.
- The SMF does not get the port, the name or the certificate from the EASDF yet (#3326). One that tells them to the UE needs them in its own configuration, which TS 33.501 §T.3 allows. smfd does not do so yet (#3059).

Under `production` a DNS listener without `tls` gives a warning.

## The DNS listeners in the NRF profile (#3054, #3059)

With `dns-udp` the profile has an `easdfInfoList` (TS 29.510 §6.1.6.2.77) with an entry for each
listener: its address (`easdfN6IpAddressList`), its slice and DNN, and `dnsSecurityProtocols: ["TLS"]`
with `easdf.dns.tls`. A wildcard or loopback address is left out, so bind the listener to the address
that the UEs use. A listener with a `dnn` and no `s_nssai` is left out with a warning, since the
profile cannot say that. smfd does not use the address yet (#3059).

## SBI security profile (#1677)

The SBI listener follows `NEXTGCORE_SBI_PROFILE`, as the core NFs do. The default is `production`.

- **`production`:** the listener uses TLS with the profile's certificate (`NEXTGCORE_SBI_TLS_CERT`, `_KEY`, `_CA`).
  - It requires a client certificate signed by that CA (mTLS), and an NRF-issued access token whose `aud` is `EASDF` (TS 33.501 §13.1.0, §13.4.1). The token is checked against the NRF's JWKS.
  - A missing certificate file is a startup error that names the path. The EASDF never falls back to cleartext.
  - `--tls`/`--tls-cert`/`--tls-key` are overridden by the profile's paths.
  - This is what smfd dials under the same profile, since #1669.
- **`dev`:** cleartext h2c, with no client-certificate or token check. `--tls` still serves TLS with `--tls-cert`/`--tls-key` (default `/etc/nextgcore/tls/server.{crt,key}`), still without mTLS or tokens.

The EASDF's own NRF calls (registration and heartbeat) carry an access token for the NRF under `production`.

## Port 53 needs a capability

Binding port 53 requires `CAP_NET_BIND_SERVICE` or root. A **bind failure is fatal**: the operator
compiled the feature in and named the port, so starting without the listener would be an EASDF that
reports healthy and answers nothing.

For a container without the capability, set `udp_port` to an unprivileged port and redirect:

```yaml
# docker-compose
services:
  easdf:
    cap_add: ["NET_BIND_SERVICE"]   # …or drop this and use the redirect below
```

```sh
# host- or pod-side redirect when the capability is unavailable
iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-port 5353
iptables -t nat -A PREROUTING -p tcp --dport 53 -j REDIRECT --to-port 5353
```

## How a query is resolved

The same precedence over SBI and over DNS, most specific first:

1. **The querying session's own DNS handling rules**, when the query can be attributed to a session.
2. **The static `eas_map`.**
3. **The baseline DNS patterns** (`neasdf-baselinednspattern`).
4. **The configured miss behaviour** — forward to `upstream`, or NXDOMAIN / `404 FQDN_NOT_FOUND`.

Of several baseline patterns that match, a full name comes before a wildcard, and a longer wildcard
before a shorter one. Of equal ones the oldest answers. A pattern that only asks for a report is
passed over. `PUT …/baseline-dns-patterns/{patternId}` replaces a pattern in one step: a query gets
the old or the new answer, and the pattern keeps its age. Only the NF that created it may do so.

Attribution differs by transport, and this is the part worth understanding:

- Over **SBI**, the caller passes `dns-context-id` explicitly. A query without one is answered from
  step 2 onward — never from some other session's rules.
- Over **UDP or TCP**, a DNS message carries no context id, so the query's **source address** is the only
  correlator. The SMF therefore sends the UE's address (`ueIpv4Address`) when it creates the DNS
  context, and the EASDF indexes it. A query from an address no context claims falls through to
  step 2.

### Equal addresses in several data networks

Two data networks can give one private address to two UEs (TS 23.501 §5.6.12). The EASDF keeps the
`dnn` and `sNssai` of each context. Give each data network its own entry in `easdf.dns.listeners`; a
listener finds only the sessions of its network:

```yaml
easdf:
  dns:
    listeners:
      - { address: 10.10.1.53, dnn: internet }
      - { address: 10.10.2.53, dnn: corp, s_nssai: { sst: 1, sd: "00000a" } }
```

A listener without `dnn` and `s_nssai` serves every network. If more than one context fits a query
there, no session rule is applied and the query goes on with step 2.

## When a DNS context ends

- The SMF deletes it.
- A newer context of the same SMF and data network has its UE address. Then the DELETE of the older
  one was lost, and it is removed with a warning. If that DELETE comes later it is answered `204`.
- Its SMF is not registered at the NRF for `smf_lost_grace_s`. The EASDF asks the NRF every 30 s. An
  NRF that does not answer changes nothing. Contexts without a verified owner (`dev`) are not covered.

## Who may ask over UDP, TCP and TLS

Under `production` the listener serves the UEs that have a DNS context and the networks in
`allowed_sources`. Everybody else gets `REFUSED`, and nothing is forwarded for them. Under `dev` it
serves everybody until `allowed_sources` is set.

A query above `max_queries` or `max_queries_per_source` is dropped without an answer. One above
`max_forwards` gets `SERVFAIL`. The limits count UDP and TCP together.

A TCP connection above `max_tcp_connections` or `max_tcp_connections_per_source` is closed at once.
An open one ends after 10 s without a complete query, and at a query longer than 4096 bytes.

**Not implemented:** `ueIpv6Prefix`. Matching a source address against a prefix is a different
operation from an exact lookup, and treating the network address as the UE's would answer for one
address out of 2^64. A context carrying only a prefix logs a warning and its sessions fall through
to the static map over UDP.

## What the DNS listener answers

| Query | Resolution | Answer |
|---|---|---|
| `A` / `AAAA` | edge-served, matching family | `NOERROR` + records, `AA` set, TTL 30s |
| `A` / `AAAA` | edge-served, no address of that family | `NOERROR`, no records (NODATA) — **not** NXDOMAIN |
| any other type (`MX`, `SVCB`, …) | edge-served | `NOERROR`, no records (NODATA) |
| any | miss with `upstream` configured, or a rule with its own server | that server's reply, relayed **verbatim** |
| any | miss, no upstream | `NXDOMAIN` |
| any | the server cannot be reached or used | `SERVFAIL` — never NXDOMAIN |
| any | the source may not ask | `REFUSED` |
| class other than `IN`, or a non-`QUERY` opcode | — | `NOTIMP` |
| malformed, ID readable | — | `FORMERR` |
| malformed, too short to hold an ID | — | no reply |

A reply counts only when it comes from the address and port that was asked, with the ID and the
question of the query. Other datagrams are skipped, and the wait goes on.

NODATA rather than NXDOMAIN for a wrong-family or unserved type is deliberate: the name
demonstrably exists, and telling a dual-stack resolver it does not would stop it asking for the
other family too.

EDNS(0) is read and echoed: a response carries an `OPT` record only when the query did (RFC 6891
§6.1.1), and the requestor's advertised payload size sets the truncation ceiling (clamped to
512…4096). An answer set that does not fit is a `TC`-flagged prefix, never a silently short one. The
UE then asks again over TCP, on the same address and port, and gets all of it. A query that came over
TCP is also forwarded over TCP.

An answer repeats the question as it was spelled. Names are compared without regard to case.

The TTL on an EASDF-authored answer is **30 seconds**, deliberately short: an EAS address is a
steering decision the SMF may re-take on the next DNS message report, so a long-cached answer would
keep a UE pointed at an EAS the network has moved away from.

## DNS message reporting

For a query under a handling rule with `reportInd: true` the EASDF POSTs one report to the context's
notification URI (`notificationUri` on create), on both transports. Over UDP it has the EAS addresses
also when an upstream answered; over SBI the caller does the forward, so a `FORWARD` report has none.
That is how the SMF learns the resolved EAS address and can drive UL-CL / PSA re-selection.

The DNS answer waits for the report, so that the SMF knows the address first, but only for
`report_wait_ms`. Then the answer goes out and the report goes on for up to 5 s. After three failed or
late reports in a row the answers do not wait for that SMF for 30 s. A report that fails is not
repeated.

## Metrics

`/metrics` listens on `NEXTGCORE_METRICS_BIND` (loopback by default) and `EASDF_METRICS_PORT` (9090).

| Metric | Labels |
|---|---|
| `easdf_dns_contexts`, `easdf_dns_contexts_limit` | — |
| `easdf_dns_context_creates_total` | `result`: `created`, `refused_full` (507) |
| `easdf_dns_contexts_removed_total` | `reason`: `deleted`, `taken_over`, `smf_lost` |
| `easdf_dns_queries_refused_total` | `reason`: `query_limit`, `per_source_limit`, `forward_limit`, `source`, `connection_limit` |
| `easdf_dns_queries_without_session_total` | `reason`: `no_context`, `ambiguous` |
| `easdf_dns_reports_total` | `result`: `delivered`, `refused`, `failed`, `dropped` |
| `easdf_dns_report_waits_total` | `outcome`: `in_time`, `failed`, `late`, `skipped` |

## Not in the shipped deployment

The EASDF is not a service in `docker/rust/docker-compose.yml` and no `easdf.yaml` ships under
`docker/rust/configs/5gc/`, so nothing above is exercised by the docker E2E gate. The DNS codec, the
resolution precedence, the source-address scoping and the UDP and TCP listeners are covered by the crate's
own tests (including a real socket round trip); the deployment surface is not.
