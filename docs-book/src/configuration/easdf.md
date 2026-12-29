# EASDF Configuration

The EASDF (Edge Application Server Discovery Function, `nextgcore-easdfd`) performs DNS handling
for Edge Computing per TS 23.501 §6.2.31 and TS 23.548 §6.2.3.2. It registers with the NRF as
`nfType: EASDF` and serves two services — `neasdf-dnscontext` (the per-PDU-session DNS context an
SMF creates, TS 29.556) and `neasdf-baselinednspattern` (templates and DNS servers for the rules of many sessions, and the EASDF-wide
fallback patterns) — plus
edge DNS resolution over two transports:

- **over SBI**: `GET /neasdf-dnscontext/v1/dns-queries?fqdn=<name>[&dns-context-id=<id>]`, always
  available;
- **over UDP/53 and TCP/53**: a real DNS listener, behind the `dns-udp` cargo feature and **off by default**;
- **over TLS, port 853**: the same listener with `easdf.dns.tls`.

## The DNS context API (#3326)

`POST`, `PUT`, `PATCH` and `DELETE` of a DNS context have the bodies of TS 29.556 V19.4.0
(`TS29556_Neasdf_DNSContext.yaml`).

- **Rules:** the rule with the lowest `precedence` value whose templates fit is applied. A message that no rule fits is handled as without rules, see [How a query is resolved](#how-a-query-is-resolved).
- **Templates:** `fqdnPatternList` (`regex`, or a `stringMatchingRule` with every operator), and for responses also `easIpv4AddrRanges` and `easIpv6PrefixRanges`. An answer from the EAS map or a baseline pattern counts as a response.
- **Actions:** `REPORT` (also `reportingOnceInd` and its reset), `FORWARD`, `RESPOND` and `DISCARD`. The servers of a `FORWARD` are asked one after the other and share 2 s. `REPORT` alone changes nothing for the UE.
- **Held for the SMF:** `BUFFER`, with one-time rules (`dnsMsgId`) to end it. See [below](#dns-messages-that-wait-for-the-smf-3330).
- **Refused with 501:** `SEND_ANOTHER_DNS_QUERY`, `REPORT` in a one-time rule, and `dnsServerSrcAddrList`.
- **Client subnet (ECS, RFC 7871):** `ecsOption` of a `FORWARD` goes into the query to the DNS server, and the response report has the one of the response. See [below](#the-client-subnet-of-a-forwarded-query-3329).
- **Baseline DNS patterns:** templates, DNS servers and `ecsOption` can be references to a [pattern](#baseline-dns-patterns-of-ts-29556-3331).
- **Limits:** 128 rules, 64 templates in a rule, 1024 FQDN patterns, 32 of them with a `regex`.
- **Answer to the create:** `easdfIpv4Addr` and `easdfIpv6Addr`, the address of the DNS listener for the session's data network. A listener on a wildcard address has none: set `advertise_addresses`, else the answer has no address and there is a warning. With DNS over TLS also `dnsSecurityInfo`.
- **Report:** `DnsContextNotification` to `notifyUri`. `dnsRuleId` is in it only when it is a number, as the type there is Uint32. An SMF that answers `404 DNS_CONTEXT_NOT_FOUND` has the context removed.

The body of earlier releases, with `supi`, `pduSessionId` and `dnsHandlingRules`, is still accepted
for one release and answered as before. An smfd from before #3326 sends it. The member `supi` tells the two apart.

## Baseline DNS patterns of TS 29.556 (#3331)

`PUT`, `PATCH` and `DELETE` of
`/neasdf-baselinednspattern/v1/base-dns-patterns/{smfId}/{smfImplementationSegmentPaths}`, with the
bodies of `TS29556_Neasdf_BaselineDNSPattern.yaml` V19.4.0.

- **The SMF chooses the URI.** `smfId` is `smfInstanceId=…`, `smfSetId=…` or `setId=…`. A verified SMF can use no other `smfInstanceId` than its own, and only the SMF that created a pattern can change or delete it, also when `smfId` is an SMF set.
- **A pattern answers no query by itself.** The DNS rules of a context refer to its templates (`baseDnsQueryMdtList`, `baseDnsRspMdtList`) and to its DNS servers and ECS option (`baseDnsAitId`), by the URI with or without the API root.
- **A change applies at once** to all rules that refer to the pattern. After a delete its templates match nothing, and a `FORWARD` that used its servers goes to the configured upstream.
- **Refused with 400:** a reference to a pattern, template or AIT that is not there, with the causes `BASELINE_DNS_PATTERN_UNKNOWN`, `BASELINE_DNS_MDT_UNKNOWN` and `BASELINE_DNS_AIT_UNKNOWN`.
- **Limits:** as many patterns as DNS contexts, and 128 templates and AITs in a pattern.

The resource `…/baseline-dns-patterns` with `domainNames` and `easIpAddresses` is the one of earlier
releases. It is kept for one more release. Its patterns answer every query that no rule fits.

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
| `easdf.dns.advertise_addresses[]` | *(none)* | The IP addresses at which the UEs reach a DNS listener that is bound to a wildcard address. For the answer to an SMF and the NRF profile. |
| `easdf.dns.report_wait_ms` | `300` | How long a DNS answer waits for the report to the SMF. `0`: not at all. |
| `easdf.dns.buffer_wait_ms` | `2000` | How long a DNS message that a rule holds (`BUFFER`) waits for the SMF. |
| `easdf.dns.smf_lost_grace_s` | `300` | How long an SMF is unknown to the NRF before its DNS contexts are removed. |
| `easdf.dns.udp_address` | `127.0.0.1` (loopback, #1308) | Bind address of the listener, UDP and TCP. `dns-udp` only; overrides `--dns-udp-addr`. |
| `easdf.dns.udp_port` | `53` | Port of the listener, UDP and TCP. `dns-udp` only; overrides `--dns-udp-port`. |
| `easdf.dns.listeners[]` | *(none)* | One listener for each data network: `address`, `port` (default `udp_port`), `dnn`, `s_nssai` (`sst`, `sd`). Replaces `udp_address`. `dns-udp` only. |
| `easdf.dns.allowed_sources[]` | *(none)* | IP networks (`address/length`) that may ask, beside the UEs with a DNS context. `dns-udp` only. |
| `easdf.dns.tls.cert` / `.key` | *(none)* | PEM files of the certificate chain and the key for DNS over TLS. Without them there is no such listener. `dns-udp` only. |
| `easdf.dns.tls.port` | `853` | Its port, on the address of each DNS listener. |
| `easdf.dns.tls.server_name` | *(none)* | The DNS name in the certificate, for the SMF to tell to the UE. |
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

`-c/--config` (default `/etc/nextgcore/easdf.yaml`), `-e/--log-level`, `-l/--log-file` (deprecated, no effect),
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
- The SMF gets the protocol, the port and `server_name` in the answer to a DNS context create (`dnsSecurityInfo`, TS 29.556 V19.4.0), for the UE. smfd passes them on to a UE that says in its request that it takes them (#3423). The UE needs the root certificate from elsewhere.

Under `production` a DNS listener without `tls` gives a warning.

## The DNS listeners in the NRF profile (#3054, #3059)

With `dns-udp` the profile has an `easdfInfoList` (TS 29.510 §6.1.6.2.77) with an entry for each
listener: its address (`easdfN6IpAddressList`), its slice and DNN, and `dnsSecurityProtocols: ["TLS"]`
with `easdf.dns.tls`. smfd selects by it: a session gets an EASDF only if a listener is for its slice and
DNN, or the profile has no such list (#3060). A wildcard address stands for `advertise_addresses`, and a loopback address is
left out. A listener with a `dnn` and no `s_nssai` is left out with a warning, since the
profile cannot say that: give both, or smfd finds the EASDF only for its other listeners. smfd takes the
address from the answer to the create, not from here.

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
3. **The baseline DNS patterns of earlier releases** (`…/baseline-dns-patterns`).
4. **The configured miss behaviour** — forward to `upstream`, or NXDOMAIN / `404 FQDN_NOT_FOUND`.

Of several of these patterns that match, a full name comes before a wildcard, and a longer wildcard
before a shorter one. Of equal ones the oldest answers. A pattern that only asks for a report is
passed over. `PUT …/baseline-dns-patterns/{patternId}` replaces a pattern in one step: a query gets
the old or the new answer, and the pattern keeps its age. Only the NF that created it may do so.

Attribution differs by transport, and this is the part worth understanding:

- Over **SBI**, the caller passes `dns-context-id` explicitly. A query without one is answered from
  step 2 onward — never from some other session's rules.
- Over **UDP or TCP**, a DNS message carries no context id, so the query's **source address** is the only
  correlator. The SMF therefore sends the UE's address (`ueIpv4Addr`) when it creates the DNS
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

A session with an IPv6 prefix (`ueIpv6Prefix`, a /64) is found by every address in it (#3052). A
context for an exact address in that prefix comes first. A prefix of another length than /64 or /128
is not matched: there is a warning, and its queries are answered as without a context. smfd does not
send a prefix yet.

## What the DNS listener answers

| Query | Resolution | Answer |
|---|---|---|
| `A` / `AAAA` | edge-served, matching family | `NOERROR` + records, `AA` set, TTL 30s |
| `A` / `AAAA` | edge-served, no address of that family | `NOERROR`, no records (NODATA) — **not** NXDOMAIN |
| any other type (`MX`, `SVCB`, …) | edge-served | `NOERROR`, no records (NODATA) |
| any | miss with `upstream` configured, or a rule with its own server | that server's reply, relayed; only its client subnet option may change |
| any | miss, no upstream | `NXDOMAIN` |
| any | the server cannot be reached or used | `SERVFAIL` — never NXDOMAIN |
| any | a rule with `DISCARD` | no reply |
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

## The client subnet of a forwarded query (#3329)

The EDNS Client Subnet option (RFC 7871) tells a DNS server where the client is.

- **The query:** the option of the UE is always removed. The one of the DNS rule is put in, with no more address bits than its `sourcePrefixLength`. For a UE without EDNS an OPT record is added that asks for at most 512 octets.
- **The response:** the UE gets back the option that it sent, if it fits, or none. A UE without EDNS gets no OPT record. When the option changes, records behind the OPT record are left out.
- **Over SBI** the caller forwards the query: `ecsOption` is in the answer to `dns-queries`.

A query with two OPT records, or with options that cannot be read, is answered `FORMERR` when it would be forwarded.

## DNS messages that wait for the SMF (#3330)

A rule with the action `BUFFER` holds a query or a response, and with `REPORT` the report has its `dnsMsgId`. The wait ends when the SMF

- adds a **one-time rule** with that `dnsMsgId` and `FORWARD`, `RESPOND` (for a query) or `DISCARD`, in a PATCH or PUT of the context. The rule is not stored. If no message with that id waits, the request is refused with 400 and changes nothing;
- **changes the rules** so that another action applies to the message;
- deletes the context: the message is discarded.

Two limits keep an SMF that hangs from stopping the DNS of its subscribers. After `buffer_wait_ms`, counted for a query and its response together, and above 32 waiting messages in one context, a message goes on as without the rule. The UE can then have the address before the user plane is ready. The metric `easdf_dns_held_messages_total` counts how the waits end.

A held query keeps its place in the limits on queries in progress.

## DNS message reporting

For a query under a rule with the action `REPORT` (`reportInd: true` in the body of earlier releases)
the EASDF POSTs one report to the context's notification URI, on both transports. Over UDP it has the EAS addresses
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
| `easdf_dns_contexts_removed_total` | `reason`: `deleted`, `taken_over`, `smf_lost`, `unknown_to_smf` |
| `easdf_dns_queries_refused_total` | `reason`: `query_limit`, `per_source_limit`, `forward_limit`, `source`, `connection_limit` |
| `easdf_dns_queries_without_session_total` | `reason`: `no_context`, `ambiguous` |
| `easdf_dns_reports_total` | `result`: `delivered`, `refused`, `failed`, `dropped` |
| `easdf_dns_report_waits_total` | `outcome`: `in_time`, `failed`, `late`, `skipped` |

## Not in the shipped deployment

The EASDF is not a service in `docker/rust/docker-compose.yml` and no `easdf.yaml` ships under
`docker/rust/configs/5gc/`, so nothing above is exercised by the docker E2E gate. The DNS codec, the
resolution precedence, the source-address scoping and the UDP and TCP listeners are covered by the crate's
own tests (including a real socket round trip); the deployment surface is not.
