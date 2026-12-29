# SGW-C Configuration

The SGW-C (Serving Gateway Control plane, `nextgcore-sgwcd`) is the 4G/EPC control-plane half of the Serving Gateway. It terminates three interfaces, each on a real socket: **S11** (GTPv2-C from the MME, UDP 2123), **S5/S8-C** (GTPv2-C toward the PGW-C, #52) and **Sxa** (PFCP toward the SGW-U, #387). S11 responses are gated on the Sxa results (#54), and the attach's Create Session Request is relayed to the PGW over S5/S8 with a PAA (#491). It also handles Modify Bearer, Delete Session, Release Access Bearers, indirect data-forwarding tunnels, Downlink Data Notification and the bearer Commands.

Configuration is split three ways: a YAML file (default `/etc/nextgcore/sgwc.yaml`, `-c/--config`) that supplies the Sxa addresses and the advertised control-plane address, CLI flags (log level), and `SGWC_*` environment variables for the S11 bind, the PGW peer, the S5-C and GTP-U advertised addresses and the restart counter.

> **Honesty note:** the nightly `Docker E2E (EPC)` job waits for the Sxa association from both ends and then attaches a real LTE UE whose default bearer crosses this SGW-C's sessions with a 0%-loss ping. This is the project's own matched-simulator validation, not third-party certification.

## Example configuration

From `nextgcore/docker/rust/configs/epc/sgwc.yaml`, without its comments (mounted read-only to `/etc/nextgcore/sgwc.yaml` by `docker-compose-epc.yml`):

```yaml
logger:
  level: info

global:
  max:
    ue: 1024

sgwc:
  gtpc:
    server:
      - address: 172.24.0.3

  pfcp:
    server:
      - address: 172.24.0.3
    client:
      sgwu:
        - address: 172.24.0.6
```

## YAML parameters

Parsed by `src/bins/nextgcore-sgwcd/src/config.rs`. Every field is optional; a missing or malformed file logs a warning and changes nothing.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `sgwc.pfcp.server[0].address` | string | none | Address this SGW-C presents on Sxa: its PFCP Node ID when `SGWC_PFCP_NODE_IP` is unset (#387). Loopback is the last resort, with a warning. |
| `sgwc.pfcp.client.sgwu[0].address` / `.port` | string / u16 | `127.0.0.1` / `8805` | The SGW-U this SGW-C associates with and provisions over Sxa. `SGWC_SGWU_ADDR` overrides it. |
| `global.max.ue` | integer | `1024` | UE limit of the SGW-C's context (#2376); the PDN connection (session), bearer and tunnel limits are 4, 16 and 32 times it (4096, 16384, 32768 by default). Read even without an `sgwc:` section; `0` keeps the default, with a warning. |
| `sgwc.gtpc.server[0].address` | string | none | Advertised S11/S5-C control-plane address when the S11 socket is bound to a wildcard (the default) and `SGWC_S11_ADVERTISE` is unset (#482). It is **not** used as the GTP-U address; set `SGWC_GTPU_ADVERTISE` to the SGW-U's address. |

`logger.level` is read too, see the flags below. A key that this page does not name is ignored without a message, see [Keys that no NF reads](overview.md#keys-that-no-nf-reads).

> **Clock:** this NF refuses to start when the local clock reads before 2020-01-01, because its PFCP Recovery Time Stamp would be wrong. See [A set clock is required](overview.md#a-set-clock-is-required-pfcp-nfs) for the remedy on RTC-less hosts.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-sgwcd/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | string | `/etc/nextgcore/sgwc.yaml` | Configuration file path. |
| `-l, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `--no-color` | flag | off | Disable color output, also when `RUST_LOG_STYLE` asks for it. |
| `-d, --daemon` | flag | off | Deprecated, no effect: the process stays in the foreground. A warning at the start says so. |

## A UE from 5GS

A PDN connection of a UE that comes from 5GS exists at its PDN GW already (TS 23.401 §5.3.3.1, #3703). The MME says so with the Operation Indication of its Create Session Request.

- The SGW-U gets the rules of all bearers first. Then the PDN GW gets a Modify Bearer Request with the tunnels of this SGW, at the address in the request of the MME. The MME gets its answer last.
- A connection that fails on the way is deleted at the PDN GW too. A dedicated bearer that the PDN GW refuses is removed alone.
- Update `sgwcd` before `mmed`.

## Behavior notes

- **Sxa association** (TS 29.244 §6.2.6, #1001):
  - The SGW-C sets up the association with its SGW-U at startup.
  - While there is no association, it retries the Association Setup every 10 s (T1 3 s,
    N1 2 per attempt). This covers an SGW-U that comes up later, and one that refuses the
    first Setup because its allowlist has not yet resolved the SGW-C's address.
  - Once associated, it sends the SGW-U a Heartbeat Request every 10 s.
  - No Heartbeat Response after T1 x (N1 + 1) is a PFCP path failure. The association and
    its sessions are kept, and heartbeating continues. Setting the association up again over
    a path that only blinked would make a conformant SGW-U drop every session (TS 29.244
    §6.2.6.2.2).
  - A newer Recovery Time Stamp means the SGW-U restarted. The stamp is carried in its
    Heartbeat Response and in its own Heartbeat Request. It is NTP-era seconds
    (TS 29.244 §8.2.65), compared as sent (#1033), and an older stamp from a reordered
    message is ignored. After a restart:
    - the association is set up again;
    - every established PFCP session is established again with the same CP F-SEID, F-TEIDs,
      PDRs and FARs. The SGW-C allocates them all, so the MME and the PGW keep their
      endpoints.
  - While there is no association, the SGW-C sends no PFCP session message (TS 29.244 §6.2.6.1).
    A Create Session Request is refused with No resources available before it is relayed to
    the PGW. Other S11 requests that need a PFCP session message are answered with a failure.
- **User plane path failure** (TS 23.007 §20.3.4, TS 29.244 §7.4.5, #994):
  - The SGW-U reports a GTP-U path toward a remote peer as failed or recovered in a PFCP Node
    Report Request. The SGW-C answers it:
    - Request accepted;
    - 72 if the report is not from its associated SGW-U;
    - 66 (with the Offending IE) if the Node ID or the Node Report Type is missing;
    - 67 (with the Offending IE) if the report the Node Report Type announces is missing;
    - 69 if the request cannot be decoded.
  - On a failure, every UE whose downlink S1-U endpoint is that eNodeB has its S1-U bearers
    released with Release Access Bearers semantics. The FARs go to BUFF + NOCP and the EPS
    bearers are kept, so downlink data is buffered, notified (DDN) and the UE paged.
  - The peer stays marked failed for the maximum path failure duration,
    `SGWC_UP_PATH_FAILURE_HOLD_SECS` (default 120, at most 3600). If the path is still down
    when that expires, the record is dropped. A Modify Bearer that points a bearer at a failed
    peer inside the hold is answered, and the UE's S1-U bearers are released at once.
  - A recovery report clears the record.
  - The optional S1-U path failure notification to the MME (cause "S1-U Path Failure",
    §20.3.5) is not used, because it needs MME support (S1UN).
- **Metrics:** `http://127.0.0.1:9090/metrics`. The port is set by `SGWC_METRICS_PORT`; the
  bind is loopback unless `NEXTGCORE_METRICS_BIND` is set (#837). The metrics are:
  - `sgwc_up`, `sgwc_pfcp_associations`, `sgwc_ues`;
  - `sgwc_up_path_failures_total`, `sgwc_up_path_recoveries_total`, `sgwc_up_paths_failed`;
  - `sgwc_up_path_ues_released_total`, `sgwc_up_path_holds_expired_total`;
  - `sgwc_s5_delete_session_relayed_total` (Delete Session Requests relayed to the PGW) and
    `sgwc_s5_delete_session_accepted_total` (S5/S8 Delete Session Responses with Request
    accepted);
  - `sgwc_s5_abandoned_create_evicted_total`: abandoned S5/S8 Create Session Requests forgotten
    at the cap, whose late answer is no longer deleted at the PGW;
  - `sgwc_s5_create_bearer_hold_refused_total`: Create Bearer Requests refused at once at the
    held limit (see below);
  - `sgwc_pool_limit_refused_total{pool="ue"|"session"|"bearer"|"tunnel"}`: adds refused at the
    context limits (see below).
- **Create Bearer Requests during a Create Session** (#1283, #2353, #2360): a PGW's Create
  Bearer Request for a PDN connection whose Create Session Response has not gone to the MME yet
  is held, and carried out once it has. At most 15 are held for one PDN connection (the EPS
  bearer identities there are) and 4096 in all. A request past either limit is refused at once
  with No resources available (73), or Context not found (64) if its PDN connection went
  meanwhile, and counted in `sgwc_s5_create_bearer_hold_refused_total`; the first refusal, then
  at most one per 10 s, is logged at warn. A held request is refused 64 when its PDN connection
  goes or after 10 s.
- **Environment variables** (read in `gtp_path.rs` / `pfcp_path.rs` / `main.rs`):

  | Variable | Default | Effect |
  |---|---|---|
  | `SGWC_S11_BIND` | `127.0.0.1:2123` (loopback, #1308) | S11 GTPv2-C UDP bind `address:port`. |
  | `SGWC_S11_ADVERTISE` | unset | Advertised control-plane IPv4; consulted only when the bound address is a wildcard. Falls back to `sgwc.gtpc.server[0].address`. |
  | `SGWC_GTPU_ADVERTISE` | unset (falls back to the bound or `SGWC_S11_ADVERTISE` address, not the YAML one) | SGW-U user-plane IPv4 placed in S1-U/S5-U F-TEIDs. The EPC compose sets it to the SGW-U (`172.24.0.6`). |
  | `SGWC_PGW_S5C` | unset | PGW-C S5/S8 peer (`ip` or `ip:port`, port `2123` by default). **Unset means the SGW-C refuses an S11 Create Session Request** rather than answering it from local state. The EPC compose sets `172.24.0.4`. |
  | `SGWC_S5C_ADVERTISE` | the S11 address | Dedicated S5-C address, if different from S11. |
  | `SGWC_PFCP_BIND_ADDR` | `127.0.0.1:8805` (loopback, #1308) | Sxa PFCP bind `address:port`. |
  | `SGWC_PFCP_NODE_IP` | `sgwc.pfcp.server[0].address`, then `127.0.0.1` | PFCP Node ID (IPv4). |
  | `SGWC_SGWU_ADDR` | `sgwc.pfcp.client.sgwu`, then `127.0.0.1:8805` | SGW-U override (`ip` or `ip:port`). |
  | `SGWC_ECHO_INTERVAL_SECS` | `60` | GTPv2-C Echo interval; `0` disables probing. |
  | `SGWC_RESTART_COUNTER_FILE` | `/var/lib/nextgcore/sgwc-restart-counter` | Persisted TS 23.007 §18 restart counter, advanced on every start. |
  | `SGWC_RESTART_COUNTER` | unset | Test override of the restart counter (u8). |
  | `SGWC_RESTART_DELETE_CONTEXTS` | off | `1`/`true`/`yes` deletes contexts when a peer's restart is detected. Off by default because a misfiring heuristic would drop live sessions (#53). |
  | `OTEL_EXPORTER_OTLP_ENDPOINT` | none | No effect: no exporter is built in (#2932). |

- **Context limits** (#2376): the SGW-C holds at most 1024 UEs, 4096 PDN connections
  (sessions), 16384 bearers and 32768 tunnels by default, set at startup from
  `global.max.ue` (see above). A Create
  Session Request past one of them is refused with No resources available (73), and the UE
  context it would have added is not kept. A Create Bearer Request past the bearer or tunnel
  limit is refused 73 too, and so is a Create Indirect Data Forwarding Tunnel Request past the
  tunnel limit, with none of its tunnels kept. Each refusal is counted in
  `sgwc_pool_limit_refused_total` by pool, and logged at warn the first time, then at most once
  per 10 s per pool.
- **No advertised GTP-U address means total session rejection.** If the S11 socket is bound to a wildcard and neither `SGWC_S11_ADVERTISE` nor `SGWC_GTPU_ADVERTISE` is set, every Create Session Request is rejected with `NO_RESOURCES_AVAILABLE`.
- **Rejection semantics on S11** (per TS 29.274 tables cited in `s11_parse.rs` comments): a missing mandatory IE triggers a response with cause `MANDATORY_IE_MISSING` plus the offending IE type; an unknown header TEID gets `CONTEXT_NOT_FOUND`; Bearer Resource, Modify Bearer and Delete Bearer Commands are relayed to the PGW over S5/S8 (#606).
- **GTPv2-C reliability defaults** come from `Gtp2XactConfig::default()` in `libs/nextgcore-gtp/src/v2/xact.rs`: T3-RESPONSE 3 s, N3-REQUESTS 3, responses cached for 12 s so retransmitted requests are answered identically without creating duplicate sessions. N3 exhaustion marks the peer path `Failed` (TS 29.274 §7.6 per code comment); a changed peer Recovery counter logs a stale-contexts warning and resets the path to `Idle` (TS 23.007 §18 per code comment).
- **No NRF, no session store.** As an EPC NF the SGW-C has no SBI server and performs no NRF registration or heartbeat; UE/session/bearer/tunnel state is in-memory and lost on restart. Only the restart counter is persisted (`SGWC_RESTART_COUNTER_FILE`).
- **`RUST_LOG` overrides `-l/--log-level`** when set, as in every NF.
