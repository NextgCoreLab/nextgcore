# SCP Configuration

The SCP (Service Communication Proxy, `nextgcore-scpd`) is the 5GC indirect-communication proxy: an HTTP/2 forwarding engine implementing TS 29.500 §6.10 (as cited in the daemon's source comments) with both **Model C** (consumer supplies `3gpp-Sbi-Target-apiRoot`) and **Model D** (delegated discovery driven by `3gpp-Sbi-Discovery-*` headers, resolved against the NRF's `nnrf-disc` service per TS 29.500 §6.10.3 / TS 29.510 §5.3.2 per code comments). It exposes no NF-specific API routes of its own — a single catch-all handler (`ScpProxy::handle` in `src/bins/nextgcore-scpd/src/proxy.rs`) proxies every inbound SBI request, adding routing by a binding (TS 29.500 §6.12), Via/Server loop detection (§6.10.10), and delegated OAuth2 token acquisition (TS 33.501 §13, per code comments).

Configuration comes from **CLI flags, environment variables and the YAML file**, in that precedence order (CLI > env > file > built-in default). The file path defaults to `/etc/nextgcore/scp.yaml` and is overridable with `-c/--config`. The NRF URI, the SCP's NF Instance ID, and its FQDN each have an environment-variable fallback (`NRF_URI`, `NF_INSTANCE_ID`, `SCP_FQDN`) used when the corresponding flag is absent; the flag always wins over the env var, and the file is consulted after both.

> **Honesty note:** SCP behavior is validated by this project's own unit tests (including an in-process mock NRF in `proxy.rs`) and the matched-simulator Docker E2E, not by third-party conformance certification. Two things an operator should know up front: (1) the `-k/--kill` flag is refused with an error (not supported); (2) `-l/--log-file` is accepted by clap but never used by `init_logging` — logs always go to the `env_logger` default sink.
>
> This note previously stated that the daemon read the YAML file only to log its byte count and that every field in it was decorative. **That is no longer true** and is corrected below: `config.rs` carries `#[derive(Deserialize)]` structs and `main.rs` reads the `scp` section for the SBI address/port, the NRF URI, `fqdn`, `nf_instance_id`, both timeouts, the cache bounds, `max_producer_attempts`, and `sbi.tls.enabled`/`cert`/`key`.

To send the requests of the NFs through this SCP, set `NEXTGCORE_SBI_SCP` on them, see [Requests through an SCP](overview.md#requests-through-an-scp).

## Example configuration

From `nextgcore/docker/rust/configs/scp.yaml`:

```yaml
# NextGCore SCP (Service Communication Proxy) Configuration
# For Docker deployment with Rust implementation

logger:
  file:
    path: /var/log/nextgcore/scp.log
  level: info

global:
  max:
    ue: 1024
    peer: 64

scp:
  sbi:
    server:
      - address: 172.22.0.50
        port: 7777
    client:
      nrf:
        - uri: https://172.22.0.10:7777
    # TLS configuration (G36: SBI TLS)
    tls:
      enabled: false
      cert: /etc/nextgcore/certs/scp.crt
      key: /etc/nextgcore/certs/scp.key
      ca: /etc/nextgcore/certs/ca.crt
      min_version: "1.2"
  plmn_ids:
    - { mcc: "999", mnc: "70" }
```

The commented-out optional `scp`-level keys are omitted from the excerpt above; see the live-fields table below.

Note that the shipped `docker-compose.yml` service (`scp:`) does not mount this file into the container — it runs the daemon purely on CLI flags: `command: ["--sbi-addr", "172.23.0.37", "--sbi-port", "7777", "--plmn-id", "999:70"]`. The YAML's addresses (`172.22.0.x`) do not match the compose network (`172.23.0.x`) either. So the file **is** parsed when present, but in *that* deployment it is never mounted and the flags supply everything.

## YAML parameters

`nextgcore-scpd` deserializes its `scp` section in `src/bins/nextgcore-scpd/src/config.rs` (serde `Deserialize` structs) and `main.rs` resolves each value as CLI flag > env var > file > built-in default via `config::resolve`. The resolved values are plumbed into `ScpProxyConfig` (`proxy.rs`) and `SbiServerConfig` (`sbi_path.rs`).

### Which YAML fields are live, and which are inert

**Live** — read by `config.rs` / `main.rs`, and used when no CLI flag or environment variable supplies the value:

| key | effect |
|---|---|
| `scp.sbi.server[0].address` / `.port` | SBI bind address / port (after `--sbi-addr` / `--sbi-port`) |
| `scp.sbi.client.nrf[0].uri` | NRF URI for Model D (after `--nrf-uri`, then `NRF_URI`) |
| `scp.sbi.client.nrf[1..].uri` | further NRFs, for example one for a slice, that a consumer may name in `3gpp-Sbi-Nrf-Uri`, see [Which NRF is asked](#behavior-notes). Each is the apiRoot, `https` under the `production` profile; one that cannot be used stops the start |
| `scp.sbi.tls.enabled` / `.cert` / `.key` | TLS on the SBI server; `--tls` forces it on regardless |
| `scp.sbi.oauth2.cca_trust_anchors` | PEM file with the CAs that issue the NFs' certificates for signing Client Credentials Assertions, as `nrf.sbi.oauth2.cca_trust_anchors` on the NRF. With it the SCP verifies a consumer's assertion itself, see [Who the consumer is](#behavior-notes). No default, and the start-up log says what follows without it. A file that cannot be read or holds no certificate stops the start |
| `scp.fqdn` | SCP identity for `Via` / `Server` / loop detection (after `--scp-fqdn`, then `SCP_FQDN`) |
| `scp.nf_instance_id` | own `nfInstanceId` for delegated tokens (after `--nf-instance-id`, then `NF_INSTANCE_ID`) |
| `scp.connect_timeout` / `scp.request_timeout` | upstream timeouts, whole seconds |
| `scp.max_cache_entries` / `scp.cache_ttl` | proxy cache bounds |
| `scp.max_producer_attempts` | Model D alternate-producer reselection bound |
| `scp.plmn_ids[]` `{ mcc: "999", mnc: "70" }` | the PLMNs of this SCP, to check the PLMN of a requester and to know a target in another PLMN. Quote an MCC or MNC that starts with 0 |
| `scp.sepp_uri` | the apiRoot of the SEPP |
| `scp.next_hop_scps[]` | further SCPs: `uri` is the apiRoot; `domains` are the targets, by their host name or a domain above it (without it, all targets that no other entry has); `delegate_discovery: true`, only without `domains`, leaves discovery and selection to that SCP |

A file that cannot be read or parsed stops the start.

`scp.plmn_ids` is shipped as 999-70: set it to your PLMNs. All other `scp`-level keys are shipped **commented out**, so the built-in defaults apply unless an operator uncomments them.

**Inert** — present in the shipped file and not read anywhere:

- **`logger.level` is read; `logger.file.path` is not.** The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691). There is no working log-file output (`-l/--log-file` is accepted but unused).
- **`global.max.ue` / `global.max.peer`.** Not read; `scp_context_init()` takes no size.
- **`scp.sbi.tls.ca` and `scp.sbi.tls.min_version`.** There is no CA-bundle or minimum-version knob in the code; the rest of the `tls` block *is* read.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-scpd/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/scp.yaml` | Configuration file path. Parsed; see the live-fields table above. |
| `-l, --log-file` | path | unset | Log file path — **accepted but unused** by `init_logging`. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Disable color output. |
| `-k, --kill` | flag | off | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--sbi-addr` | string | `127.0.0.1` | SBI server bind address (docker deployments pass the container IP). Precedence: flag > `SCP_SBI_ADDR` > `scp.sbi.server[0].address` > default. |
| `--sbi-port` | u16 | `7777` | SBI server port. Precedence: flag > `SCP_SBI_PORT` > `scp.sbi.server[0].port` > default. |
| `--tls` | flag | off | Enable TLS on the SBI server. Startup fails unless **both** `--tls-cert` and `--tls-key` are given. |
| `--tls-cert` | path | unset | TLS certificate file. |
| `--tls-key` | path | unset | TLS private key file. |
| `--connect-timeout` | u64 (s) | `2` | Upstream connect timeout. Precedence: flag > `SCP_CONNECT_TIMEOUT` > `scp.connect_timeout` > default. |
| `--request-timeout` | u64 (s) | `10` | Upstream request timeout. Precedence: flag > `SCP_REQUEST_TIMEOUT` > `scp.request_timeout` > default. |
| `--nrf-uri` | string | unset (falls back to `NRF_URI` env) | NRF base URI for Model D delegated discovery. When neither flag nor env is set, Model D is disabled and a warning is logged at startup. |
| `--nf-instance-id` | string | unset (falls back to `NF_INSTANCE_ID` env, then `scp.nf_instance_id`, then `nextgcore-scp`) | The SCP's own NF Instance ID, sent as `nfInstanceId` in delegated OAuth2 token requests to the NRF (TS 29.510 §6.3 per code comment). |
| `--scp-fqdn` | string | unset (falls back to `SCP_FQDN` env, then `scp.5gc.local`) | The SCP's identity for `Via`/`Server` headers and `SCP-<FQDN>` loop detection (TS 29.500 §6.10.8/§6.10.10 per code comment). |
| `--plmn-id` | `<mcc>:<mnc>`, repeatable | unset (falls back to `SCP_PLMN_IDS`, separated by commas, then `scp.plmn_ids`, then the PLMN in the SCP's FQDN) | The PLMNs of this SCP. See [The next hop](#behavior-notes). |
| `--sepp-uri` | URI | unset (falls back to `SCP_SEPP_URI`, then `scp.sepp_uri`) | The apiRoot of the SEPP, which gets every request for another PLMN. |
| `--next-hop-scp` | URI | unset (falls back to `SCP_NEXT_HOP_SCP`, then `scp.next_hop_scps`) | The apiRoot of another SCP, through which every target is reached. It takes the place of all of `scp.next_hop_scps`. The option without an address is refused. |

## Behavior notes

- **The next hop** (TS 29.500 §6.10.2.3, #3068, #3069). The SCP connects to the producer, or to one of these in its place, with the apiRoot of the producer in `3gpp-Sbi-Target-apiRoot`:
  - **The SEPP**, for a target in another PLMN. A host name with a PLMN in it (`….mnc<MNC>.mcc<MCC>.3gppnetwork.org`) decides. For any other host the `plmnList` in the profile of the producer does, else `3gpp-Sbi-Discovery-target-plmn-list` of the request. This is the same for a target that the consumer names, a discovered one and a callback URI. Without `scp.sepp_uri`, and without a further SCP for that target, the answer is **504** `TARGET_NF_NOT_REACHABLE`: the SCP never connects to another PLMN directly. An SCP that does not know its own PLMN cannot tell, and says so at the start.
  - **Another SCP**, for the targets that `scp.next_hop_scps` gives it. The longest domain wins.

  Both also get `3gpp-Sbi-Routing-Binding`, which a producer does not. An SCP with `delegate_discovery` gets the discovery headers too, and the request goes there without a target. If this SCP has an NRF it still requests the access token. Otherwise it passes on the `3gpp-Sbi-Client-Credentials` in any case, so that the next SCP can. An overload answer from behind a SEPP or SCP does not open its circuit breaker.
- **Notifications to a default subscription** (TS 29.500 §6.10.3.3, #3070): for the path `/scp-default-sub-notify-uri` the SCP asks the NRF with the discovery headers, and sends the notification to the callback URI of a `defaultNotificationSubscriptions` entry with the same `notification-type`, `n1-msg-class` or `n2-info-class`, and API version. The entries of a service come before those of its NF (TS 29.510 Table 6.1.6.2.2-1 NOTE 10). An NF in another PLMN is reached at its `interPlmnCallbackUri`, if it has one. No token is requested. Without a type or class the answer is **400** `MANDATORY_IE_MISSING`, and without a subscription **400** `NF_DISCOVERY_FAILURE`.
- **Routing precedence** (`ScpProxy::route`, TS 29.500 §6.10.2 per code comment): a `3gpp-Sbi-Callback` notification wins first (see below); then a valid `3gpp-Sbi-Target-apiRoot` (Model C); otherwise a `3gpp-Sbi-Routing-Binding` that names a binding entity (see below); otherwise any `3gpp-Sbi-Discovery-*` header triggers Model D. A request with none of these — or an unparsable Target-apiRoot — is rejected **400** ProblemDetails, cause `MANDATORY_IE_MISSING`.
- **Routing by a binding** (TS 29.500 §6.12.1, #3063, #3064): the SCP asks the NRF for the producers that a `3gpp-Sbi-Routing-Binding` names. It asks first for the entity of the binding level, then for the backup NF, the NF service set, the NF instance and the NF set, as far as the binding names them. A producer is used only if its own NF profile says that it is that instance or in that set. The SCP keeps nothing from the `3gpp-Sbi-Binding` of a response, so any SCP instance can serve the request, also after a restart, and a producer cannot draw the requests for an NF set to itself with that header. It relays that header to the consumer and never sends it to a producer with the request of another consumer (#3080). This needs an NRF URI. For one request the SCP asks the NRF at most 8 times, whatever its headers name.
- **Caller-identity headers are the SCP's own** (#2080). `x-forwarded-client-cert` and `x-caller-supi` are never forwarded as the consumer sent them. `3gpp-Sbi-Consumer-Info` is not one of them: it is TS 29.500 §5.2.3.3.7 consumer information (supported services, API versions and features, accepted encodings, callback roots), not an identity claim, and is forwarded as sent (#2103). When the consumer presented a client certificate that the SCP verified, the SCP sets `x-forwarded-client-cert: Hash=<SHA-256>;Cert="<URL-encoded PEM>"` for that certificate, which is the form nrfd believes from a declared terminator (#1990). Without one, no XFCC is sent.
- **Callbacks / notifications** (TS 29.500 §6.10.7 per code comment): a request carrying `3gpp-Sbi-Callback` is routed straight to its callback URI with **no discovery query and no access-token acquisition** — the destination is fixed by the consumer that registered the callback, so discovering a producer for it would address the wrong node and minting a token would be an NRF round-trip for a credential the callback target never asked for. The header outranks `Routing-Binding` and the `Discovery-*` headers; it is *not* in competition with `Target-apiRoot`, which supplies the address while the callback header decides the mode. The `3gpp-Sbi-Callback` header itself is forwarded to the target (it identifies the message as a notification), and a callback is not treated as retargeting, so no `Location` fix-up is applied.

  > **Conveyance limitation.** In practice the callback destination must come from `3gpp-Sbi-Target-apiRoot`: the shared SBI server records only the request *path*, so an absolute callback URI does not survive the hop into the SCP's routing. A callback naming no resolvable destination logs a warning and falls through to ordinary routing rather than being rejected, so a deployment whose notifications currently reach their target via the Discovery headers is not regressed. Tracked as issue #259.
- **The assertion of the consumer** (TS 33.501 §13.3.8, §13.4.1.3, #3073): `3gpp-Sbi-Client-Credentials` goes on to the producer, also by way of another SCP, when its audience has the NF type of the producer (`3gpp-Sbi-Discovery-target-nf-type`). When the request does not say that type, every audience but `NRF` counts. An assertion for the NRF only is removed, and so is every one before a SEPP, because a producer in another PLMN cannot verify it.
- **The PLMN of the consumer** (#3286): when the discovery headers of a request name one PLMN in `3gpp-Sbi-Discovery-requester-plmn-list`, the SCP requests the access token on behalf of that PLMN (`requesterPlmn`, TS 29.510 Table 6.3.5.2.2-1). `scp.plmn_ids` must have every PLMN that its NFs serve.
- **Loop/hop guard** (§6.10.10): a received `Via` already containing this SCP's `SCP-<FQDN>` token → **400** `MSG_LOOP_DETECTED`, before any forwarding. `Via: 2.0 SCP-<fqdn>` is appended to each forwarded request. An scp-typed `3gpp-Sbi-Max-Forward-Hops` counts only when the next hop is an SCP (#3071): `0` → **502** `MAX_SCP_HOPS_REACHED`, any other number is decremented. To a producer or a SEPP it goes on as received. It is never added.
- **Model D admission/rejection**: `3gpp-Sbi-Discovery-target-nf-type` and `-requester-nf-type` are mandatory (**400** `MANDATORY_IE_MISSING` if absent); all other Discovery-* headers are forwarded as `nnrf-disc` query parameters (TS 29.500 §6.10.3.2 ↔ TS 29.510 §6.2.3.2.3 per code comment). SearchResults are cached with the SearchResult's `validityPeriod` as TTL, **defaulting to 3600 s when absent**. A cached one serves only a request with the same discovery factors, every one of them, those that name the requester included (#3061).
- **Model D producer selection** (TS 29.510 §6.2.6.2 per code comment): the endpoint is selected by matching the requested **service name** and the **API major version in the URI**, and scheme / `apiPrefix` / port come from the *matching* `NFService` — so a producer registering several services on different ports is addressed on the right one. The host is the one of the service (#3074): with `https` its FQDN, else that of the NF, else an IP address; with `http` the address in `ipEndPoints`, then the FQDN of the service, then the address or FQDN of the NF. Without a port it is 443 or 80. A service that is not `REGISTERED`, or for which there is no address, is left out. The request URI is authoritative for the service name; `3gpp-Sbi-Discovery-service-names` is used only when the URI names no service, and only when the header names exactly one. A service declaring no `versions` serves **any** version, and a profile registering no `nfServices` at all keeps its profile-level endpoint — both because those fields are optional in TS 29.510 and reading silence as "supports nothing" would reject conformant producers. Within the matching set the lowest `priority` comes first, and producers of the same priority are drawn at random in proportion to `capacity`, less their `load` (#3075, TS 29.510 Table 6.2.6.2.3-1 NOTE 2). The `priority`, `capacity` and `load` of the service prevail over those of the NF. The alternates below are in the same order.
- **Model D failure conditions are reported distinctly** (TS 29.500 §6.10.8.2, #3067), each with its own status **and** cause, so an operator can tell an NRF outage from a typo in the consumer's Discovery headers without reading SCP logs:

  | condition | status | cause |
  |---|---|---|
  | no NRF configured, or an invalid NRF URI | **503** | `NRF_NOT_AVAILABLE` |
  | NRF unreachable (connection refused) or timing out | **504** | `NRF_NOT_REACHABLE` |
  | NRF answered 5xx, 429 or anything else that is no refusal | **502** | `NF_DISCOVERY_ERROR` |
  | NRF refused the discovery with another 4xx | that status, but **400** for 401, 404 and 410 | that of the NRF, else `NF_DISCOVERY_FAILURE` |
  | empty `SearchResult`, or no instance offering the requested service | **400** | `NF_DISCOVERY_FAILURE` |
  | requested API major version served by no discovered producer | **400** | `INVALID_API` |
  | every discovered producer unreachable (candidate set exhausted) | **504** | `TARGET_NF_NOT_REACHABLE` |

  `TARGET_NF_NOT_REACHABLE` is reserved for **producer**-side unreachability and is never used for an NRF failure.

  A 401, 404 or 410 of the NRF is not passed on as it is: the consumer would take it for a problem with its own access token, or for a resource that is gone, and delete its context. The clause asks for "a 4xx" with an appropriate cause.
- **Alternate-producer reselection** (TS 29.500 §6.10.8.2 per code comment): a forward that **provably never reached** a producer is retried against the next-best one. This holds for a producer found by discovery, one of a binding, and a target in `3gpp-Sbi-Target-apiRoot` (#3062). The alternates of such a target are the producers that the `3gpp-Sbi-Routing-Binding` of the request names, else those that its discovery headers select. If these headers name the NF instance, the others of its NF set follow. A request with a target and neither kind of header has no alternate, and a callback never has one. Bounded by `scp.max_producer_attempts` (default **3** — the first producer plus two alternates; `1` disables reselection), and the bound is logged at `warn` when it leaves discovered candidates untried. Three rules govern when it fires:
  - **Only pre-send failures.** A connection refused or a TLS handshake failure proves the request bytes were never written, so replaying them cannot duplicate work even for a `POST`. A **timeout** does *not* qualify — the same error covers "never connected" and "sent, producer still working" — and neither does any post-send transport error, so a possibly-delivered request is never replayed.
  - **The circuit breaker of a producer opens** after 5 consecutive failed connections, timeouts, 503 answers, or 429 answers with `Retry-After` (#3076). A 503 with a `cause` other than `NF_CONGESTION` and `NF_SERVICE_CONGESTION` and without `Retry-After` does not count: the producer lives, and another NF failed it. Any other error is the answer to one request and does not count. After 30 s one request at a time is let through, and three good ones close it.
  - **An open circuit breaker reselects rather than shedding.** Previously the breaker protected a dead producer but still failed the request; now the request goes to a sibling while the dead producer stays protected. If *every* candidate is shed by its own breaker, the answer is **503** `TARGET_NF_NOT_REACHABLE` (load shedding, retry shortly) rather than 504.
  - **An overloaded producer that the SCP selected gets less** (TS 29.500 §6.4): one that reported overload in `3gpp-Sbi-Oci`, asked for a pause with `Retry-After`, or rejects or does not answer most requests. The share of the requests that it asked to be spared, those of low priority first, goes to the next producer. When there is none, the consumer gets **503** from the SCP, with the rest of the `Retry-After` if there was one. A report about an NF set counts for all its members in the discovery result, so none of them gets that share instead. A consumer that names its producer in `3gpp-Sbi-Target-apiRoot` sees the producer's answers and holds back requests itself, so its requests go on. `NEXTGCORE_SBI_OVERLOAD_SHED=off` switches the holding back off, as in an NF.
  - **A producer that answered is never reselected.** Any status the producer returns — including 4xx and 5xx — is relayed verbatim; a sibling has no business overriding it.

  A reselected producer reports **its own** `3gpp-Sbi-Producer-Id`, not the originally selected one's, also for a binding (#3065). When no producer can be reached the answer is **504** `TARGET_NF_NOT_REACHABLE`, for a single named target too. A request that was sent and got no answer is **504** after a timeout, else **502**, both without a cause: the producer may have carried it out.
- **Forwarding transport follows `NEXTGCORE_SBI_PROFILE`** (#1868, TS 33.501 §13.1.0). Under **production** (the default) every forwarded request goes over `https`: the producer is verified against the profile CA (`NEXTGCORE_SBI_TLS_CA`) and the SCP presents its own client certificate (`NEXTGCORE_SBI_TLS_CLIENT_CERT` / `_KEY`), so an mTLS producer accepts it. An `http` target is never dialled: a pinned one (Model C `3gpp-Sbi-Target-apiRoot`, a callback URI) is **400** `MANDATORY_IE_INCORRECT`, and one that the NRF returned is skipped so reselection moves to the next candidate. A callback addressed by a bare authority is dialled over `https`. The consumer's `Authorization` and a token that the SCP requested therefore only travel over TLS. Under **dev** each target's own scheme is used, as before, and the startup log says a bearer can then be forwarded in cleartext.
- **Access tokens** (TS 33.501 §13.4.1.3.2, TS 29.500 §6.10.11.2): when an NRF URI is known, the SCP requests the producer's access token for a request with the discovery headers for the target and requester NF types. This is the same for a discovered producer, one in `3gpp-Sbi-Target-apiRoot` and one of a binding (#3081). The token is always requested for the consumer that sent the request, never for the SCP itself.
  - A token that the consumer sent is passed on unless it has expired, or `3gpp-Sbi-Access-Scope` names a scope that it does not show (#3072). When the producer refuses it, the answer goes back to the consumer.
  - A producer `401` or `403` with a Bearer `WWW-Authenticate` challenge to a token of the SCP triggers one retry with a fresh token (§6.10.11.2.3); if the NRF gives none, the producer's answer is relayed.
  - A request with neither of the two discovery headers goes on with the `Authorization` it has, or none (Model C). With `3gpp-Sbi-Access-Scope` and no token it is **400** `MISSING_ACCESS_TOKEN_INFO`.
- **Who the consumer is** (TS 33.501 §13.3.1.2, §13.3.1.3): the SCP establishes which NF sent a request that needs an access token or a discovery, before it asks the NRF or a producer anything or reads a cached result. This holds for a request with discovery headers alone, with a routing binding, with a target and one of these for reselection, and for a default subscription:

  | connection | what shows the consumer |
  |---|---|
  | client certificate of an NF | the certificate names that instance ID, and the NF type is one of its NFTypes (TS 33.310 §6.1.3c.3). A certificate without NFTypes is accepted under dev only. A `3gpp-Sbi-Client-Credentials` assertion sent with it must name the same instance. Its audience matters only when a token is needed |
  | client certificate of another SCP or a SEPP | an assertion that this SCP verified. It gives the instance, and its signing certificate the NF types. Its audience must contain `NRF`, also when no token is needed: a consumer whose producer wants the assertion too lists both |
  | client certificate with the NF type SEPP alone, no assertion | the other PLMN has authenticated the consumer (§13.4.1.5.3.3). `3gpp-Sbi-Originating-Network-Id` must name one PLMN that is not one of this SCP. The instance and NF type go to the NRF as stated, which the log says, and the SCP requests no token |
  | no client certificate (dev only) | an assertion, verified by this SCP if `scp.sbi.oauth2.cca_trust_anchors` is set. Without it only the claims are checked, the NRF decides on each request, and the token is not cached. Without an assertion a request that needs a token is refused, and any other discovery uses the claims, with a WARN |

  The discovery headers must say the same, and what they do not say the SCP adds to the query:

  | header `3gpp-Sbi-Discovery-…` | compared with | if it is missing |
  |---|---|---|
  | `requester-nf-instance-id` | the instance | added; required for a token |
  | `requester-nf-type` | the NF types | added for a routing binding; else **400** |
  | `requester-plmn-list`, from an NF or an SCP | the PLMNs of this SCP | sent without |
  | `requester-plmn-list`, over a SEPP | the PLMN in `3gpp-Sbi-Originating-Network-Id` | added |
  | `requester-snpn-list`, over a SEPP | refused, as the SEPP names a PLMN | sent without |
  | `requester-nf-instance-fqdn`, over a SEPP | a name in `3gppnetwork.org` must have that PLMN in it; one in the domain of `scp.fqdn` is refused | sent without |

  An SCP that does not know its own PLMNs (`scp.plmn_ids`) cannot check a PLMN. Under production it refuses such a request, with the name of the setting, under dev it logs a WARN and goes on. `requester-snssais`, and for an NF of this PLMN `requester-nf-instance-fqdn` and `requester-snpn-list`, go to the NRF as sent. A request that names its target and has no `requester-*` header needs no identity. If the consumer is not known and the target is down, no other producer is asked for. With more than one SCP on the way, a consumer behind a SEPP is accepted only by the one that the SEPP connects to, unless it sends an assertion.

  To verify an assertion, the SCP checks its `x5c` chain up to `cca_trust_anchors`, the ES256 signature, that the certificate, `sub` and `iss` name the instance, that `aud` contains `NRF`, and `iat` and `exp`, which must both be there and at most 600 s apart (TS 33.501 §13.3.8). Under production the signing certificate must name an NF type. The assertion is passed on to the NRF, which decides whether to grant the token. If the consumer's own client certificate showed it, that certificate goes to the NRF in `x-forwarded-client-cert`; for the NRF to accept it, name this SCP in `nrf.sbi.oauth2.trusted_xfcc_terminators` and set `trust_forwarded_client_cert` there. An `x-forwarded-client-cert` that arrives with a request is passed on to nobody. A cached token is used only for the same instance ID, NF type, target and scope.

  | request | answer |
  |---|---|
  | requester instance ID missing, or NF type unknown | **400** `MISSING_ACCESS_TOKEN_INFO`, `invalidParams` naming the header (TS 29.500 §6.10.11.2.2) |
  | consumer not shown as above, or a header says something else, and a token is needed | **403** `ACCESS_TOKEN_DENIED`; neither the NRF nor a producer is asked |
  | the same, and no token is needed | **400** `INVALID_CLIENT`, as an NRF answers it; nobody is asked either |
  | NRF refuses the token | **403** `ACCESS_TOKEN_DENIED` |
- **Which NRF is asked** (§6.10.3.2, #3079): the first one of `scp.sbi.client.nrf` (or that of `--nrf-uri` / `NRF_URI`), unless the consumer names another one of the list in `3gpp-Sbi-Nrf-Uri`. `nnrf-disc` is for the discovery, and also for the token when there is no `nnrf-oauth2`. Producers and tokens are cached for each NRF. A request that needs an NRF and names one that is not in the list is refused with **400** `OPTIONAL_IE_INCORRECT` and a WARN; the SCP connects neither to that NRF nor to another one in its place. For two slices with an NRF each:

  ```yaml
  scp:
    sbi:
      client:
        nrf:
          - uri: https://nrf.example.org:7777
          - uri: https://nrf-slice2.example.org:7777
  ```

  `3gpp-Sbi-Discovery-hnrf-uri`, the NRF of the home PLMN, goes to the NRF as `hnrf-uri`.
- **Sending again** (§6.10.8.1, #3078): with `3gpp-Sbi-Retry-Info: no-retries` a request is sent once: to no second producer, and not again with a new token after a 401 or 403. An error then names the producer that the SCP selected in `3gpp-Sbi-Producer-Id`. A producer whose circuit is open, or that asked for less traffic, does not count: nothing was sent to it. When there is no other one, the error names it too, the overloaded one first, as the `Retry-After` is of that one (#3647). Without the header, an error after more than one producer was tried has `3gpp-Sbi-Response-Info: request-retransmitted=true; nfinst=<uuid>; nfinst=<uuid>` with those that the SCP selected. After an answer with `no-retry=true` nothing is sent again either.
- **Delegated tokens and resource scopes** (#1811): with no `3gpp-Sbi-Access-Scope`, the SCP asks for the service scope plus the resource scope the operation needs (e.g. `nudr-dr:subscription-data:authentication-subscription:read`). The token carries what the NRF grants to that consumer.
- **Response relay** (TS 29.500 §6.10.3.4 / §6.10.4 per code comments): on a **2xx**, the SCP surfaces the producer it selected in `3gpp-Sbi-Producer-Id` (`nfinst=<uuid>[; nfset=<set-id>]`) and its NF group in `3gpp-Sbi-Target-Nf-Group-Id`, and also on an error with `3gpp-Sbi-Response-Info: context-transferred=true`. Three properties worth knowing:
  - **The metadata does not depend on cache state.** `nfSetId`/`nfGroupId` are parsed onto the cached candidate, so a discovery-cache *hit* reports the same `Producer-Id` as the miss that populated it. (Previously they were read from the raw `SearchResult`, which the cache does not store, so `nfset=` vanished on every cache hit and the loss looked intermittent.)
  - **A `Producer-Id` the producer or a downstream SCP already supplied is preserved**, never overwritten. A producer naming itself is first-hand and a downstream SCP's is derived from the instance *it* selected; the SCP's own value is second-hand and is only used where there is none.
  - **The consumer learns the address of the producer** (§6.10.4, #3066) when the SCP chose it, by discovery, for a binding, or in place of a target that is down. A relative `Location` becomes an absolute URI at the producer, with its `apiPrefix`, and `3gpp-Sbi-Target-apiRoot` comes with it. An answer without a `Location` has that header on a 2xx, and on an error with `3gpp-Sbi-Response-Info: context-transferred=true`. An absolute `Location` is left alone. Nothing is added when the target that the consumer named has answered.
- **Bodies are not read** (#3077): the SCP forwards the bytes of a request and of a response as they came, for every `Content-Type` and `Content-Encoding`.
- **No NRF registration**: the SCP never registers or heartbeats itself with the NRF — its only NRF traffic is `GET /nnrf-disc/v1/nf-instances` and token requests. Note the shipped `docker-compose.yml` sets no `NRF_URI` for the `scp` service, so Model D is disabled in that deployment (discovery requests get 503). Error identity: SCP-originated errors carry `Server: SCP-<fqdn>` (§6.10.8.2 per code comment); relayed producer 4xx/5xx keep their body/status verbatim but gain this SCP's `Via` (§6.10.8.3).
- **Environment variables** (all read in `main.rs`; flags take precedence): `SCP_SBI_ADDR`, `SCP_SBI_PORT`, `SCP_CONNECT_TIMEOUT`, `SCP_REQUEST_TIMEOUT`, `NRF_URI`, `NF_INSTANCE_ID`, `SCP_FQDN`, `SCP_PLMN_IDS`, `SCP_SEPP_URI`, `SCP_NEXT_HOP_SCP` (fallbacks as in the flags table) and `OTEL_EXPORTER_OTLP_ENDPOINT` (no effect: no exporter is built in).
