# BSF Configuration

The BSF (Binding Support Function, `nextgcore-bsfd`) stores and serves PCF binding information so that policy consumers (e.g. an AF or NEF via PCF) can find the PCF that owns a given PDU session, UE, or MBS session. It serves the `Nbsf_Management` API (TS 29.521, as cited throughout the daemon's source comments): `/nbsf-management/v1/pcfBindings` (PDU-session bindings, full POST/GET/PATCH/DELETE plus query-based discovery), `/nbsf-management/v1/pcf-ue-bindings` (UE-policy bindings, TS 29.521 §4.2.2.3/§4.2.4.3 per code comments), and `/nbsf-management/v1/pcf-mbs-bindings` (MBS-session bindings, TS 29.521 §4.2.2.4/§4.2.4.4 per code comments). It also serves `/nbsf-management/v1/subscriptions` (event Subscribe/Unsubscribe/Notify, TS 29.521 §4.2.6–§4.2.8) — new in #98, which removed the `bsfd-13` 501 stub that sat on `pcfBindings/.../subscriptions`, a path the spec does not define, while the spec's own top-level resource was unrouted and answered 405. Routing and handlers live in `bsf_sbi_request_handler` in `src/bins/nextgcore-bsfd/src/lib.rs` — since the Wave-6 H1 lib-targetization, `main.rs` is a thin wrapper around `nextgcore_bsfd::run()`.

Configuration is split between a YAML file (default path `/etc/nextgcore/bsf.yaml`, overridable with `-c/--config`; the docker deployment passes `-c /etc/nextgcore/bsf.yaml`) and command-line flags. For the SBI, the CLI `--sbi-addr`/`--sbi-port` beat the YAML `bsf.sbi.server[0]` address/port, which beat `127.0.0.1`/`7777` (#1312; the YAML used to override the flags). What is registered with the NRF is set apart from the bind: `--sbi-advertise`, `NEXTGCORE_SBI_ADVERTISE`, the YAML `advertise`, then the bind address, never a wildcard; the TLS flags are CLI-only. The environment variables it reads are `OTEL_EXPORTER_OTLP_ENDPOINT` and `NEXTGCORE_SBI_ADVERTISE`.

> **Honesty note:** BSF behavior is validated by this project's own unit tests and matched-simulator Docker E2E runs, not by third-party conformance certification. Known gaps visible in the source: the listener follows `NEXTGCORE_SBI_PROFILE` (#1795: mutually-authenticated TLS and a required token under the default `production`, `--tls` under `dev`); the daemon is **memory-only** by decision — bindings and subscriptions do not survive a restart, see [Durability](#durability-bsfd-is-a-memory-only-nf); and `nnrf_handler.rs`'s `handle_nf_status_notify` has no non-test caller, so inbound NF-status notifications are observed by nothing (the legacy `bsf_sbi_send_request` / `bsf_sbi_discover_and_send` placeholders that used to be named here were deleted by #234, along with the consumer-side discovery path they belonged to).

## Example configuration

From `nextgcore/docker/rust/configs/5gc/bsf.yaml`:

```yaml
# BSF (Binding Support Function) Configuration
# Docker container configuration for 5G Core deployment

logger:
  file:
    path: /var/log/nextgcore/bsf.log
  level: info

global:
  max:
    ue: 1024
    peer: 64

bsf:
  sbi:
    server:
      - address: 172.23.0.15
        port: 7777
    client:
      nrf:
        - uri: https://172.23.0.10:7777
    # TLS configuration (G36: SBI TLS)
    # Enable: TLS_ENABLED=true SBI_SCHEME=https docker compose up -d
    tls:
      enabled: false
      cert: /etc/nextgcore/certs/bsf.crt
      key: /etc/nextgcore/certs/bsf.key
      ca: /etc/nextgcore/certs/ca.crt
      min_version: "1.2"
```

An OAuth2-enforcing variant (`bsf-oauth2.yaml`, used via `docker-compose.oauth2.yml`) is identical except it adds:

```yaml
bsf:
  sbi:
    oauth2:
      require: true
```

## YAML parameters

These are the fields actually deserialized by the daemon (`#[derive(Deserialize)]` structs `BsfYaml`/`BsfSection`/`SbiYaml`/`SbiServerYaml`/`SbiClientYaml`/`NrfClientYaml`/`SbiOauth2Yaml` in `src/bins/nextgcore-bsfd/src/lib.rs`). Only the **first** entry of each list (`server`, `client.nrf`) is read.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `bsf.sbi.server[0].address` | string | absent → `127.0.0.1` (#1308) | SBI bind address, after `--sbi-addr` (#1312). |
| `bsf.sbi.server[0].advertise` | string | absent → the bind address, unless it is a wildcard | The host registered in the NRF NFProfile and put in callback URIs (#1312). After `--sbi-advertise` and `NEXTGCORE_SBI_ADVERTISE`. A wildcard is never advertised: with a wildcard bind and nothing set here, the NF does not register with the NRF and logs why. |
| `bsf.sbi.server[0].port` | u16 | absent → `7777` | Bind and advertised SBI port, after `--sbi-port` (#1312). |
| `bsf.sbi.client.nrf[0].uri` | string | absent → CLI `--nrf-uri` (unset → no NRF registration) | NRF base URI, seeded into the global SBI context for NF registration, heartbeat, and (when OAuth2 is on) token issuance/JWKS. `uri` is a **required** field of the list entry — if an `nrf` entry omits it, deserialization of the whole file fails and is silently ignored (the parse is wrapped in `if let Ok(...)`), leaving the BSF unregistered. |
| `bsf.limits.pdu_session_bindings` | usize | `100000` | The most PDU-session bindings held, after `--max-sess` (#3011). See [Limits](#limits). |
| `bsf.limits.ue_bindings` | usize | `100000` | The most UE bindings held (#3011). |
| `bsf.limits.mbs_bindings` | usize | `100000` | The most MBS-session bindings held (#3011). |
| `bsf.stale_registration.check_interval` | u32 (seconds) | `3600` | How long a binding goes before its PCF is asked whether it is still valid (#3009, #3210; see [Lifetime of a binding](#lifetime-of-a-binding)). `0` turns the questions off; 1 to 59 fails startup. |
| `bsf.sbi.oauth2.require` | bool | `false` | SBI OAuth2 bearer-token enforcement. When `true`, incoming requests must carry an NRF-issued token whose audience includes `BSF`, verified against the NRF JWKS (TS 33.501 §13.4.1 per code comment); with no NRF URI configured the server fails closed with 503 (per code comment). Also installs a process-wide OAuth2 client so outbound SBI calls attach tokens. Unlike NSACF, there is **no** CLI override flag for this knob. The outbound token client is also installed, with the knob off, under the `production` SBI profile (#1665; see [Configuration Overview](./overview.md)). |

### Parsed-but-inert / decorative YAML fields

The daemon deserializes only the fields above; unknown YAML keys are silently ignored by serde. In particular, in the shipped example files:

- **`logger.level` is read; `logger.file.path` is inert.** The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691). Logs go to stderr; no file sink is wired (see `--log-file` below).
- **`global.max.ue` / `global.max.peer` are inert.** No `global` section exists in the deserialize structs; the limits are `bsf.limits` and the CLI flag `--max-sess`.
- **`bsf.sbi.tls.*` (`enabled`/`cert`/`key`/`ca`/`min_version`) is inert.** No `tls` field exists in `SbiYaml`. TLS on the listener comes from the SBI profile, or under `dev` from the CLI flags `--tls`/`--tls-cert`/`--tls-key` (#1795). The `TLS_ENABLED`/`SBI_SCHEME` variables mentioned in the YAML comment, and the `TLS_CERT`/`TLS_KEY` environment variables set by `docker-compose.yml`, are not read by this binary.

## Command-line flags

Runtime knobs with real defaults from the clap `Args` struct in `src/bins/nextgcore-bsfd/src/lib.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/bsf.yaml` | Configuration file path. A missing file is tolerated (logged at debug); a malformed file is silently ignored. |
| `-l, --log-file` | path | unset | Parsed but **never used** — `init_logging` wires no file sink; logging goes to stderr. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Disable color output. |
| `-k, --kill` | flag | off | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--sbi-addr` | string | `bsf.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI server bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The SBI host advertised to the NRF and in callback URIs (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `bsf.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `bsf.sbi.server[0].port`, else `7777` | SBI server port; beats the YAML (#1312). |
| `--tls` | flag | off | Under the `dev` SBI profile, serves the listener over TLS and advertises `https` (#1795). Under `production` (the default) the listener serves mutually-authenticated TLS whatever this says. |
| `--tls-cert` | path | `/etc/nextgcore/tls/server.crt` | TLS certificate for `--tls`. |
| `--tls-key` | path | `/etc/nextgcore/tls/server.key` | TLS key for `--tls`. |
| `--nrf-uri` | string | unset | NRF URI fallback when `bsf.sbi.client.nrf` is absent. With neither set, NRF registration is skipped and the BSF runs standalone. |
| `--max-sess` | usize | `bsf.limits.pdu_session_bindings`, else `100000` | The most PDU-session bindings held; beats the YAML (#3011). |

## Behavior notes

- **Create/validation semantics** (`POST /nbsf-management/v1/pcfBindings`): mandatory `dnn` + `snssai` (TS 29.521 PcfBinding, per code comment), at least one UE address (`ipv4Addr`/`ipv6Prefix`/`macAddr48` — MAC-only Ethernet bindings are valid), and at least one PCF address (`pcfFqdn`, non-empty `pcfIpEndPoints`, or `pcfDiamHost`+`pcfDiamRealm`; `bsfd-05`), each violation returning 400 `MANDATORY_IE_MISSING`. An address that does not parse is 400 `MANDATORY_IE_INCORRECT`. When the table is full, creation fails with 500 `INSUFFICIENT_RESOURCES` (#3011). Success is 201 with a `Location` header; every binding ID is random and cannot be guessed (#3010), so an ID from before a restart names no binding: DELETE and PATCH answer it 404.
- **Feature negotiation and duplicate detection**: the BSF supports `0x106` — BindingUpdate + SamePcf + StaleRegistration (#3009, #3210), not MultiUeAddr (TS 29.521 Table 5.8-1 per code comment) — and echoes the negotiated intersection per session. With SamePcf negotiated and `paraCom` present, a binding is rejected when one that has not expired has the same value for each attribute that `paraCom` has (#3016): `{supi}` alone asks for one PCF per UE. An empty `paraCom` stands for the `dnn`, `snssai` and `supi` of the binding itself. The answer is 403 `EXISTING_BINDING_INFO_FOUND` with `pcfSmFqdn`/`pcfSmIpEndPoints` extensions; MBS binding creation likewise rejects a duplicate `mbsSessionId` with 403.
- **Discovery semantics**: `GET /pcfBindings` requires a UE-address query parameter (TS 29.521 §4.2.4.2 per code comment) — SUPI/GPSI/DNN-only queries get 400 `MANDATORY_QUERY_PARAM_MISSING`, and an address that does not parse gets 400 `MANDATORY_QUERY_PARAM_INCORRECT` (#3161); no match returns **204** (not 404); multiple matches return 400 `MULTIPLE_BINDING_INFO_FOUND`. MBS discovery uses the `mbs-session-id` query parameter (TS 29.521 §4.2.4.4 per code comment), accepting legacy `mbsSessionId` leniently. PATCH bodies must be `application/merge-patch+json` (TS 29.521 §5.2 per code comment); `application/json` and an absent Content-Type are accepted leniently, anything else is 415.
- **Event subscriptions and notifications** (#98, TS 29.521 §4.2.6–§4.2.8). `POST /nbsf-management/v1/subscriptions` creates a subscription (201 + `Location`), `PUT /subscriptions/{subId}` replaces it (200; 404 when unknown) and `DELETE` removes it (204; 404 when unknown). `BsfSubscription` requires **four** members — `events`, `notifUri`, `notifCorreId` and `supi` — and a `notifUri` that is not an absolute `http(s)` URI is refused at ingress rather than failing silently at every notification.
  - On PCF-binding **register** and **deregister** (both PDU-session and UE bindings) the BSF POSTs a `BsfNotification` to each matching subscriber. The `notifCorreId` + `eventNotifs` form is emitted, so both members are always present — `BsfNotification`'s `oneOf` is satisfied by neither branch if `eventNotifs` appears without `notifCorreId`. The notification carries the binding identity (`pcfForPduSessInfos` or `pcfForUeInfo`), not just an id, so a consumer can tell **which** PCF now serves the session — the point of a PCF watching for a binding created by a different PCF. Every attribute that the binding holds is sent (#3015): `pcfFqdn`, `pcfIpEndPoints`, `pcfId`, `pcfSetId` and `bindLevel`, and for a PDU session also `ipv4Addr`, `ipDomain`, `ipv6Prefixes` and `macAddrs`.
  - The answer to a `POST` or `PUT` of a subscription also has `eventNotifs`, with the registration events of the matching bindings that exist already, if any (#3013, TS 29.521 §4.2.6.2). A binding made at that very moment can be told twice, in the answer and in a notification.
  - Matching is **per UE**, because `supi` is a required member of the subscription: a binding for another UE, an event the subscription did not request, a binding with no SUPI, and an expired subscription all match nothing. A `gpsi` in the subscription is compared when the binding has one too (#3012).
  - An event about PDU sessions (`PCF_PDU_SESSION_BINDING_*`, `SNSSAI_DNN_BINDING_*`) needs an S-NSSAI and DNN pair in `snssaiDnnPairs`; more can be in `addSnssaiDnnPairs`. Only the sessions of these pairs are told (#3012). Without the pair the answer is 400 `MANDATORY_IE_MISSING`, and 400 as well for a pair that is not valid. The DNN is compared as received, without regard to upper and lower case; an SD of `FFFFFF` is the same as none.
  - `SNSSAI_DNN_BINDING_REGISTRATION` and `_DEREGISTRATION` tell the first and the last PDU session of a pair, with the pair in `matchSnssaiDnns` (#3014). Of sessions that come or go at the same time exactly one is the first or the last. The BSF counts the bindings it holds: a binding that a PCF left behind keeps its pair in use until it is removed. A PATCH that moves a binding to another S-NSSAI, DNN or UE is told as the end of the old one and the begin of the new one.
  - An event the BSF does not know is no error when the subscription also has one that it knows, but it is left out of `events` in the answer (#3014). With no known event at all the answer is 400 `EVENT_NOT_SUPPORTED`. `suppFeat` in the answer has the features of the consumer that the BSF supports for subscriptions: AddSnssaiDnnPair and ExpTime.
  - A binding that is removed because its `expiry` has passed, or because its PCF called it invalid, is told as a deregistration.
  - The notifications of one subscription are sent one after the other, in the order in which the bindings changed.
  - Delivery is fire-and-forget per subscriber with bounded timeouts, so a subscriber that is down adds no latency to binding CRUD.
- **Spec-clean binding responses** (#98). `PcfBinding` responses no longer carry the bespoke `expiry` attribute — TS 29.521 defines `expiry` on the **subscription** resource, not on `PcfBinding`, so emitting it made every binding response fail strict schema validation. The value is still honoured: the binding goes at that time. `GET /pcfBindings/{bindingId}` is likewise no longer served: the spec defines only `DELETE` and `PATCH` there, so it answers 405 with an `Allow: DELETE, PATCH` header. Discovery via `GET /pcfBindings?...` is unaffected, and a PATCH response already returns the updated representation.
- **Expiry**: an RFC 3339 `expiry` on a PDU-session binding is honoured (invalid values are rejected 400); a PATCH with `expiry: null` removes it. A binding without one does not expire, see [Lifetime of a binding](#lifetime-of-a-binding). The event loop removes expired bindings once a second, and discovery leaves them out before that. A subscription whose suggested `expiry` has already passed is refused `400 MANDATORY_IE_INCORRECT` (#2106). TS 29.521 Table 5.6.2.4-1 lets the confirmed expiry be no later than the suggested one, so a past value cannot be moved forward.
- **Bindings are managed only by the PCF that registered them (#1937).** `pcfBindings`, `pcf-ue-bindings` and `pcf-mbs-bindings` record the verified identity of the registering PCF (`nextgcore_sbi::owner_binding`: client certificate unless it names a relay, else token `sub`; the two must agree). PATCH and DELETE by any other caller are refused 403 before anything changes. The check and the removal run under one lock, so a reused pool id is checked as the binding it now holds. Under the `production` SBI profile an anonymous register is refused, and a binding restored from before #1937 is frozen. **Limit, by design for now:** there is no NF-set awareness. Another PCF of the same PCF set (TS 23.527 §5.2.2.2) cannot take over and deregister a failed member's bindings through this API; it is refused like any other PCF. Taking over a set member's bindings needs the set's membership from the NRF, which bsfd does not consult.
- **NRF registration and load reporting**: the BSF PUTs an NFProfile (`nfType: BSF`, service `nbsf-management`, `allowedNfTypes`: the consumers of TS 29.521 §4.1.3.2 (PCF, NEF, AF, NWDAF, TSCTSF, MBSF, 5G_DDNMF), the SMF and the SCP (#3017), `heartBeatTimer: 10`) to `/nnrf-nfm/v1/nf-instances/{id}` and, on success, spawns a heartbeat worker every **5 s** that PATCHes a live `/load` gauge computed as PDU-session bindings against their limit (TS 29.510 §5.2.2.3.2 per code comment). Registration failure is non-fatal ("will operate without NRF"). Quirk: passing `--nrf-uri` on the CLI additionally triggers a second, legacy registration with a separate random NF instance ID from `bsf_sbi_open` (`sbi_path.rs`); the YAML-configured URI only drives the main registration path.
- **Environment variables**: `OTEL_EXPORTER_OTLP_ENDPOINT` has no effect: no exporter is built in. `RUST_LOG` is not honored, and MongoDB persistence has no URI source in this binary at all — the `bsf_bindings` upsert/delete/load calls are best-effort no-ops (failures logged at debug) unless some in-process embedder initializes the shared DBI layer first.

## Limits

Each kind of binding has its own limit, 100,000 by default (#3011). A create past it is answered 500
`INSUFFICIENT_RESOURCES`, and an error is logged. A limit of 0 fails startup. Watch
`bsf_pcf_bindings` against `bsf_pcf_bindings_limit`.

One entry costs memory: about 2.8 kB for a PDU session binding with all its attributes, 0.8 kB for a UE
binding and 2.1 kB for an MBS session binding (release build, 100,000 entries of each). Three full tables
of the default size take about 570 MB. A process that runs out of memory loses every binding, so keep the
limits below what its container may use. `k8s/manifests` gives the pod 128 MiB and sets each limit to
10,000. The Helm chart sets no memory limit.

Every lookup by UE address, SUPI, GPSI or MBS session ID uses an index, so its cost does not grow with
the number of bindings.

## Lifetime of a binding

A binding stays until its PCF removes it (#3009). Age alone does not end it: a PDU session can last for
days, and only the PCF knows whether it still exists. The same holds for the bindings of a UE and of an
MBS session (#3210). Two things end a binding earlier:

- **The `expiry` its PCF gave** for a PDU session, an RFC 3339 time that is not in the TS 29.521
  `PcfBinding`.
- **The PCF calling it invalid** (TS 29.521 §4.2.8.2, feature StaleRegistration). A PCF that negotiated
  the feature and gave a `cleanUpCallbackUri` is asked there, with up to 100 `bindingIds` of one kind in a request.
  The BSF removes the bindings the PCF calls invalid, and asks about the others again later. No answer,
  an error, a 204 and an answer not in the form of `BsfNotificationRsp` remove nothing; the BSF asks
  again after 2.5 to 5 minutes. Subscribers are told about such a removal as about a deregistration.
  `bsf_pcf_bindings_unanswered` counts, for each kind, the bindings whose PCF has not confirmed them for an hour after it
  was first asked.

Each binding is asked about at a random time in the second half of `check_interval`, and at most 8
requests run at once, so bindings registered together do not cause a burst.

pcfd registers PDU sessions only, and gives a `cleanUpCallbackUri` with every registration. The URI ends in the PCF's NF instance ID, and
a PCF with another ID answers 404. So the bindings a crashed PCF left behind are cleaned up only when it
comes back **with the same instance ID**: set `NEXTGCORE_PCF_INSTANCE_ID` (a UUID v4, one per PCF).
Without it pcfd takes a new ID at each start and those bindings stay until the BSF restarts, counted in
`bsf_pcf_bindings_unanswered`.

## Durability: bsfd is a memory-only NF

**Decided deliberately, not by omission.** Every resource this BSF holds — PDU-session bindings, UE
bindings, MBS bindings and event subscriptions — lives in process memory and is **lost when the daemon
restarts**. There is no state file and no database connection: the `bsf_bindings` MongoDB helpers exist in
`context.rs` but the daemon never calls `nextgcore_mongoc_init` / `nextgcore_dbi_init`, so every
upsert/delete/load is a best-effort no-op that logs at debug. A source guard
(`bsfd_is_declared_memory_only` in `context.rs`) fails the build's test suite if a future change initialises
the DBI layer without updating this section, so this statement cannot quietly stop being true.

### What a consumer must do

After a BSF restart, a consumer must:

1. **re-register its bindings.** A `GET /pcfBindings?ipv4Addr=…` for a session registered before the restart
   returns **204** (no match), which is the same answer as "never registered" — deliberately, because it is
   the truth. The PCF or SMF that owns the binding is the only party that can restore it. Our PCF does: it
   notices the loss within about 30 s and registers the bindings of its sessions again (#3158).
2. **re-subscribe.** A `POST /nbsf-management/v1/subscriptions` from before the restart is gone, and no
   notification will be delivered for it. `DELETE` on its `{subId}` answers 404.

Nothing is silently degraded: there is no path that returns a stale binding or accepts a notification
subscription it will not honour.

### Why restoring bindings would be *worse* than losing them

This is the reason the memory-only posture is a decision rather than a gap to be filled later.

A TS 29.521 binding is a **live** association between a UE's PDU session and the PCF currently serving it.
While the BSF is down, that association can change: the session can be released, or a different PCF can take
it over. A restored binding therefore asserts a fact that may no longer hold — and a consumer that reads it
is told **the wrong PCF**, which is worse than being told nothing, because "nothing" makes it re-discover
while a wrong answer makes it send policy traffic to a PCF that does not serve the session.

Restoring subscriptions **alone** would be worse still, and is specifically not done: a subscriber that
survived a restart while its bindings did not would either be notified about nothing at all, or — if the
sweep treated absent bindings as removed — be told bindings "deregistered" that were simply never restored.
That is a fabricated event, which is the failure this project treats as most serious.

### What would have to change to make it durable

Recorded so the option stays open and costed, rather than being rediscovered:

1. **bindings first, subscriptions with them** — never subscriptions alone, for the reason above.
2. a URI source for the DBI layer (there is none in this binary today: no config key, no environment
   variable) plus a `nextgcore_dbi_init` call on the startup path, and a decision about whether a database
   that is unreachable at boot is fatal or degrades to memory-only;
3. a **recovery-time** answer for the staleness above — most plausibly writing `recoveryTime` on each
   binding and refusing to serve a restored binding whose owning PCF has not reconfirmed it, which is a
   protocol addition rather than a storage change;
4. the durable-snapshot hazards this project has already paid for elsewhere: restore **before** the SBI
   listener accepts, persist removals as well as inserts, and never resurrect a deleted record.

## Metrics endpoint (#1334)

`BSF_METRICS_PORT` (default `9090`) and `NEXTGCORE_METRICS_BIND` (default `127.0.0.1`, #837) place the unauthenticated Prometheus `/metrics` endpoint. The compose file and manifests set `0.0.0.0` inside the private container/pod network and publish no host port; the Kubernetes Service port is ClusterIP. The series are listed in the [Observability](../observability.md) chapter.
