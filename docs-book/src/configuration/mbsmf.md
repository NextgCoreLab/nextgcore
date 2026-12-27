# MB-SMF Configuration

The MB-SMF (Multicast/Broadcast Session Management Function, `nextgcore-mbsmfd`) manages MBS sessions — create, update, release — plus multicast transport resources via N4mb PFCP toward the MB-UPF and TMGI-based session identification, per TS 23.247 and TS 29.532 (as cited in the daemon's source comments). Its SBI router (`mbsmf_sbi_request_handler` in `src/bins/nextgcore-mbsmfd/src/main.rs`) serves the `Nmbsmf_MBSSession` API (`/nmbsmf-mbssession/v1/mbs-sessions` create/get/update/release, the `ContextUpdate` custom operation at `/mbs-sessions/contexts/update`, and both Status and ContextStatus subscription sub-resources, TS 29.532 §5.3.2.2–.10 per code comments) and the `Nmbsmf_TMGI` API (`/nmbsmf-tmgi/v1/tmgi` allocate/deallocate, TS 29.532 §5.2 per code comments). On the user-plane control side it drives PFCP session establishment over N4mb with T1/N1 retransmission (TS 29.244 §6.4 per code comments), and the ContextUpdate AMF path decodes/encodes real N2 MBS SM containers (TS 38.413 §9.3.5.7–.10 per code comments).

Configuration is almost entirely CLI flags and environment variables. A YAML file exists (default path `/etc/nextgcore/mbsmf.yaml`, overridable with `-c/--config`), but the daemon reads only `logger.level`, `mbsmf.sbi.server[0]`, `sbi.oauth2.require` and `mbsmf.served` from it. Bind address/port, TLS, session limits, and the NRF URI all come from CLI flags; the N4mb/PFCP endpoints and TMGI PLMN come from environment variables.

> **Honesty note:** MB-SMF behavior is validated by this project's own unit tests (including an in-crate strict-peer round-trip test against the live ContextUpdate handler) and the matched-simulator Docker E2E setup, not by third-party conformance certification. Some conveniences are bespoke: the `GET /nmbsmf-mbssession/v1/mbs-sessions` list endpoint returns a NextGCore-shaped JSON summary, session URIs use a local `mbs-sess-{n}` id scheme, and the optional `/members*` debug routes are explicitly non-spec (gated off by default so the SBI surface is exactly the TS 29.532 resource set, per the code comment).

## Example configuration

From `nextgcore/docker/rust/configs/5gc/mbsmf.yaml`:

```yaml
# MB-SMF (Multicast/Broadcast Session Management Function) Configuration
logger:
  level: info

mbsmf:
  sbi:
    server:
      - address: 0.0.0.0
        advertise: 172.23.0.33
        port: 7777
  nrf:
    uri: https://172.23.0.10:7777
```

Note that in the docker deployment the values that actually matter are passed as CLI flags: the compose service runs `--sbi-addr 172.23.0.33 --sbi-port 7777 --nrf-uri https://172.23.0.10:7777` (see `docker/rust/docker-compose.yml`).

## YAML parameters

`oauth2_required()` (`src/bins/nextgcore-mbsmfd/src/main.rs`) parses the file as a generic `serde_yaml::Value` and probes one path:

| Parameter | Type | Default | Description |
|---|---|---|---|
| `<section>.sbi.oauth2.require` | bool | `false` | SBI OAuth2 bearer-token enforcement (Wave-6 H8; TS 33.501 §13.4.1, TS 29.510 §5.4.2 per code comments). Root-key agnostic: it is `true` iff **any** top-level YAML section (e.g. `mbsmf:`) sets `sbi.oauth2.require: true`. A missing, unreadable, or unparsable config file means `false`. The env var `NEXTGCORE_SBI_OAUTH2_REQUIRE` takes precedence: if it is set at all, its value decides (`1`/`true`/`TRUE`/`yes` after trim = on; anything else = off) and the YAML is not consulted. When enabled, the server verifies incoming Bearer tokens against the NRF JWKS with expected audience `MB_SMF` (the TS 29.510 §6.1.6.3.3 NFType; `MBSMF` before #1680), and an outbound OAuth2 client is installed; with an empty NRF URI enforcement fails closed (503, per the code comment). The outbound token client is also installed, with the knob off, under the `production` SBI profile (#1665; see [Configuration Overview](./overview.md)). |

### What this MB-SMF serves (`mbsmf.served`)

The MB-SMF registers this with the NRF as its `mbSmfInfo` (TS 23.247 §7.1.2, TS 29.510 §6.1.6.2.85), so that an SMF finds the MB-SMF of an MBS session. The MB-SMF itself refuses no session because of it.

| Key | Meaning |
|---|---|
| `slices` | A list of `s_nssai` (`sst`, and `sd` as six hex digits; without `sd` every SD of the SST) with `dnn`, a list of DNNs (without it, every DNN). |
| `tmgi` | `start` and `end`, two MBS Service IDs of six hex digits. The TMGIs that the MB-SMF allocates are in this range, with the PLMN of `MBSMF_PLMN_MCC`/`MBSMF_PLMN_MNC`. Give each MB-SMF of a PLMN its own range. |
| `tai` | A list of `plmn_id` (`mcc`, `mnc`) with `tac`, a list of TACs of four or six hex digits and of ranges such as `000001-0000ff`. |

```yaml
mbsmf:
  served:
    slices:
      - s_nssai: { sst: 1 }
        dnn: [tv]
    tmgi: { start: "100000", end: "1fffff" }
    tai:
      - plmn_id: { mcc: "001", mnc: "01" }
        tac: ["000001", "000010-00001f"]
```

- What is not configured is not in the profile, which means that it is not restricted. Without `tmgi` the TMGIs are allocated from all MBS Service IDs.
- An unknown key or a wrong value stops the start with an error that names it.
- When no TMGI of the range is free, an Allocate and a create without a TMGI are `500` with cause `INSUFFICIENT_RESOURCES`.
- A multicast session is in the `mbsSessionList` of the profile from its create to its release: each is one NFUpdate, repeated every 5 s while the NRF fails. A session whose TMGI is in the `tmgi` range is not listed, unless it has an SSM too.

### Parsed-but-inert / decorative YAML fields

Of the rest of the shipped example file:

- **`logger.level` is read.** The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691).
- **`mbsmf.sbi.server[0]` is read (#1312).** The SBI bind is `--sbi-addr`/`--sbi-port`, else `address`/`port` here, else `127.0.0.1` and the default port. The advertised host is `--sbi-advertise`, else `NEXTGCORE_SBI_ADVERTISE`, else `advertise` here, else the bind address when it is not a wildcard; it is used in the NRF registration. A wildcard is never advertised: with a wildcard bind and nothing set to advertise, the NF does not register and logs why. A config that does not parse fails startup (#1313).
- **`mbsmf.nrf.uri` is inert.** Unlike some other NFs (e.g. NSACF, which falls back YAML→CLI), the MB-SMF takes its NRF URI only from the `--nrf-uri` flag; the docker deployment passes it on the command line and the YAML entry merely mirrors it.

> **Clock:** this NF refuses to start when the local clock reads before 2020-01-01, because its PFCP Recovery Time Stamp would be wrong. See [A set clock is required](overview.md#a-set-clock-is-required-pfcp-nfs) for the remedy on RTC-less hosts.

## Command-line flags

Runtime knobs with real defaults from the clap `Args` struct in `main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/mbsmf.yaml` | Configuration file path (see the YAML parameters above). |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-l, --log-file` | path | unset | Accepted but currently **unused** — the parsed value is never referenced. |
| `-m, --no-color` | flag | off | Accepted but currently **unused** — the parsed value is never referenced. |
| `--sbi-addr` | string | `mbsmf.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI server bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The advertised SBI host (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `mbsmf.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `7812` | SBI server port (docker deployments pass `7777`). |
| `--tls` | flag | off | Enable TLS on the SBI server. |
| `--tls-cert` | path | `/etc/nextgcore/tls/server.crt` (when `--tls`) | TLS certificate file. |
| `--tls-key` | path | `/etc/nextgcore/tls/server.key` (when `--tls`) | TLS private key file. |
| `--max-sessions` | usize | `256` | Maximum concurrent MBS sessions in the context pool. |
| `--max-tmgis-per-consumer` | u32 | `1024` | Maximum TMGIs one consumer may hold at a time, those its MBS sessions use included; at least 1. Also the longest `tmgiList` a refresh may carry. |
| `--max-subscription-secs` | u64 | `86400` | Longest lifetime of a subscription: the `expiryTime` of one that asks for none or for more. 1 to 31536000. |
| `--nrf-uri` | string | `http://127.0.0.1:7777` | NRF base URI for registration, heartbeat, and (when OAuth2 is on) JWKS/token issuance. |

## Behavior notes

- **Session admission is pool-capped, not quota-based.** `session_add` (`context.rs`) refuses new sessions once `--max-sessions` is reached; the `POST /mbs-sessions` handler then returns **500** with cause `INSUFFICIENT_RESOURCES`. A create for a TMGI that names a session already is `403` with cause `MBS_SESSION_ALREADY_CREATED`. All session, subscription, and TMGI state is in-memory only — there is no state file, so everything is lost on restart.
- **NRF registration is best-effort.** At startup the MB-SMF `PUT`s an NF profile (`nfType: MB_SMF`, services `nmbsmf-mbssession` and `nmbsmf-tmgi`, `allowedNfTypes: AMF/SMF/NEF/SCP`, `heartBeatTimer: 10`) to `--nrf-uri`. A failure logs a warning and the daemon **operates without NRF** — no retry loop. On success a heartbeat worker runs every 5 seconds and PATCHes a real `/load` gauge: the active MBS-session count saturated at 100 (TS 29.510 §5.2.2.3.2 per code comment — "honest session-count proxy, no fabricated CPU numbers"). A heartbeat the NRF answers with 404 re-registers the profile (#434), and the NF deregisters from the NRF on shutdown (#235).
- **A ContextDelete the AMF never accepts is not forgotten (#1758, #1817).** Releasing a broadcast session deletes the MBS contexts it created at its AMF(s). A refused or undelivered ContextDelete is retried 5 times (1, 2, 4, 8, 16 s), then parked and retried every 30 s (one pass sends for at most 30 s) until the AMF answers 2xx or 404. A parked delete is dropped, unsent, once a live session holds the same context again: the AMF's ContextCreate is idempotent on the TMGI, so a new session reusing a released one's TMGI gets the same `mbsContextRef`. At most 4096 are parked, and one more evicts the oldest, logged at error. The `nextgcore_mbsmf_amf_context_deletes_pending` gauge and `..._delete_reconciled_total{result}` counter are on `/metrics` (`NEXTGCORE_METRICS_BIND`, loopback by default, : `MBSMF_METRICS_PORT`, 9090). The set is in memory and does not survive a restart.
- **The MB-UPF is named by an environment variable and has no default.** `MB_UPF_ADDR` is an IPv4 address (anything else fails start-up), `UPF_PFCP_PORT` its port (default `8805`), and `MBSMF_N4MB_ADDR` (default `127.0.0.1`) the MB-SMF's own Node ID and F-SEID address. Requests are sent again after 3 s, at most twice (TS 29.244 §6.4).
  - Without `MB_UPF_ADDR` the MB-SMF does the signalling only: creates succeed, no `ingressTunAddr`, `llSsm` or `cTeid` is answered, and a warning at start-up and at each create says so.
  - With it, a session create establishes the N4mb session (TS 29.244 §5.34.2.2) before it answers, and the `201` has the ingress tunnel that the MB-UPF assigned in `ingressTunAddr`. A session with an `ssm` and no `ingressTunAddrReq` is joined by multicast instead and has no tunnel. When the MB-UPF refuses, does not answer, or accepts without the tunnel or the low layer SSM it was asked for, the create fails with `500` or `504` and nothing is kept. NextGCore's own UPF has no MB-UPF function yet (#3252), so creates fail when `MB_UPF_ADDR` names it.
  - The N4mb session is deleted when the MBS session is released. A Session Deletion that the MB-UPF refuses or does not answer is sent again about every 10 s, at most 10 times, unless its PFCP association ends first.
  - The MB-SMF sends the MB-UPF a Heartbeat Request every 10 s (TS 23.527 §8.1A). When it is not answered, or the Recovery Time Stamp is a later one, the association is set up again and every session is restored with the addresses it had (§8.2.2). Until then a START is answered `504`. When the MB-UPF does not have these addresses any more, the session gets new ones, and subscribers are told with `INGRESS_TUNNEL_ADD_CHANGE` and `MULT_TRANS_ADD_CHANGE`; NG-RAN nodes that receive a multicast session are not told.
  - The MB-UPF sends a session to the GTP-U tunnel of each NG-RAN node that names one: in its answer to the setup, in a transport request, or in an MBS Distribution Setup Request (TS 29.244 §5.34.2.2). The data of a broadcast session is dropped until there is one. A node that the AMF reports as lost, restarted or released is taken out. A tunnel that the MB-UPF refuses is logged as an error and dropped; the other nodes get the session.
  - A session changes at the MB-UPF first (Session Modification): when that refuses, a `PATCH` is answered `500` and nothing is changed. When it does not answer, the `PATCH` gets `504` and the session is established again as it was. Media of an inactive session is dropped; one that was created `INACTIVE` becomes active with its first media (TS 23.247 §7.2.5.2). A consumer that leaves does not make a session inactive.
- **TMGI allocation** (`POST /nmbsmf-tmgi/v1/tmgi`) uses the serving PLMN from `MBSMF_PLMN_MCC`/`MBSMF_PLMN_MNC` (defaults `001`/`01`; a value that is not a 3-digit MCC or a 2-3 digit MNC fails start-up, #2115) and a fixed TTL of **3600 s** (`TMGI_DEFAULT_TTL_SECS`); expired entries are purged lazily on the next allocate/refresh. When fewer TMGIs are free than `tmgiNumber`, the request is refused with `500` and cause `INSUFFICIENT_RESOURCES`, and changes nothing: none is allocated, and those in its `tmgiList` keep their expiry. A request that only refreshes needs no free TMGI. A session create that carries no TMGI gets one from the same pool; its answer has the TMGI in `tmgi` and the end of its lifetime in `expirationTime`.
- **TMGI limits.** `tmgiNumber` is 1 to 255 (TS 29.532 §6.1.6.2.2); anything else is `400` with cause `MANDATORY_IE_INCORRECT`. A consumer, by its verified NF instance ID, holds at most `--max-tmgis-per-consumer` TMGIs over all its requests and MBS sessions. A request that would pass the limit is refused whole, `500` with cause `INSUFFICIENT_RESOURCES`, and changes nothing. TMGIs count until they are deallocated or expire; releasing an MBS session does not deallocate its TMGI. A `tmgiList` with more entries than the limit is `400`. Under the `dev` SBI profile, consumers with no verified identity cannot be told apart and share one limit.
- **QoS and service area.** Each entry of `mbsServInfo.mbsMediaComps` becomes one MBS QoS flow with its `mbsQoSReq` (5QI, ARP, `guarBitRate`, `maxBitRate`, `averWindow`); one without gets 5QI 9, as does a session without `mbsServInfo`. A GBR 5QI needs a bit rate. No QoS references are configured, so `qosRef` is refused. Service information out of range is `400` with cause `INVALID_MBS_SERVICE_INFO`, an `mbsServiceArea` that is not a list of TAIs or cells `400` with `OPTIONAL_IE_INCORRECT`. A `PATCH` follows RFC 6902 and is applied as a whole or not at all.
- **Subscriptions.** A subscription names its MBS session (`400` without, `404` `UNKNOWN_MBS_SESSION` when there is none) and gets the events of that session only. `BROADCAST_DELIVERY_STATUS` (`TERMINATED`) and `INGRESS_TUNNEL_ADD_CHANGE`, and for SMFs `QOS_INFO`, `STATUS_INFO`, `SERVICE_AREA_INFO`, `SECURITY_INFO`, `MULT_TRANS_ADD_CHANGE` and `SESSION_RELEASE`, are reported; `SECURITY_INFO` needs an SMF that proves its NF type, by its certificate or by its token and the NRF; other events are left out of the accepted `eventList`, and a request with only such events is `400`. `immediateReportInd`, `reportingMode` and `expiryTime` are honoured, also in a PATCH. A subscription ends at its `expiryTime` or with its session. A session create may carry one in `mbsSessionSubsc`.
- **Reports from the AMF.** When the AMF reports `NG_RAN_RESTART_OR_START`, the MB-SMF starts the broadcast session at these NG-RAN nodes with a ContextUpdate, repeated while the AMF fails. A Broadcast Session Transport Request Transfer is answered with a Response Transfer when the MB-UPF sends to the tunnel it names, and with a Failure Transfer (`transport-resource-unavailable`) when it does not, or when there is no MB-UPF.
- **One AMF of each set gets a broadcast session.** The MB-SMF asks the NRF for the AMFs with Namf_MBSBroadcast and sends a ContextCreate to one AMF of each AMF set that serves a TAI of the `mbsServiceArea`, all at the same time (TS 23.247 §7.3.1). When that AMF refuses or does not answer, the next one of the set gets it. An AMF serves the TAIs of the `taiList` and `taiRangeList` in its `amfInfo`, and every TAI without these; NextGCore's own AMF registers neither. An NG-RAN node can have the session through several of them. The MB-UPF sends to its tunnel until the last one has released its context, or reported that the node has released the session, is lost or has restarted.
- **Changes reach the NG-RAN.** New QoS flows or a new service area of a broadcast session go in a ContextUpdate to the AMFs that have it; the AMF sets that serve the new area and do not have it get a ContextCreate. For a multicast session the AMFs of the NG-RAN nodes with shared delivery get an Namf_MBSCommunication N2MessageTransfer, also when the session is activated or deactivated. Both are repeated while the AMF fails.
- **Resource URIs are absolute.** `Location` and `mbsSessionSubscUri` start with the advertised SBI address (`--sbi-advertise` and what follows it). When no address is advertised they are paths, relative to the request.
- **Two reads that TS 29.532 does not have.** `GET /mbs-sessions` lists the sessions that the requester created, and `GET /mbs-sessions/{id}` shows one of them; one of another consumer is `403`. They do not show the TEID and the PFCP SEIDs. Under the `dev` SBI profile a session created without a verified identity has no owner, and everyone can read it.
- **Debug routes are opt-in.** Setting `MBSMF_DEBUG_ROUTES` to any non-empty value exposes the non-spec `/mbs-sessions/{id}/members[/{supi}]` routes; off by default so the SBI surface is exactly the TS 29.532 resource set (per the code comment). Under the `production` SBI profile the variable is ignored, with a startup WARN, and the routes are never served (#1944). Where they are served (`dev`), only the session's creator may use them; anyone else gets `403`.
- **Other environment variables:** `NEXTGCORE_SBI_OAUTH2_REQUIRE` (overrides the YAML OAuth2 knob, see above), `RUST_LOG` (overrides `-e/--log-level`; the docker compose sets `RUST_LOG: info`), and `OTEL_EXPORTER_OTLP_ENDPOINT` (OpenTelemetry OTLP exporter, default `http://jaeger:4317`).
