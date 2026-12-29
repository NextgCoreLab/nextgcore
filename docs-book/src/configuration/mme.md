# MME Configuration

The MME (Mobility Management Entity, `nextgcore-mmed`) is the 4G/EPS control-plane anchor of the dual 5G+4G core. It serves S1-MME toward eNBs (S1AP encoded and decoded by `nextgcore-s1ap-gen`, the codec generated from the TS 36.413 ASN.1; the hand-written S1AP codec was removed, #514), NAS EMM/ESM toward UEs (TS 24.301), S11 GTPv2-C toward the SGW-C, S6a Diameter toward the HSS, and optionally N26 GTPv2-C toward an AMF for EPS↔5GS interworking. The crate also carries SGsAP message handling, and SBc-AP toward a Cell Broadcast Centre when configured (see [SBc-AP](#sbc-ap-cbc-interface)).

Configuration comes from a YAML file (default `/etc/nextgcore/mme.yaml`, `-c/--config`), the freeDiameter `.conf` that file names, a few environment variables, and four CLI flags. A missing or malformed file, or one with no `mme:` section, logs a warning and leaves the built-in defaults in place (`src/bins/nextgcore-mmed/src/config.rs`).

> **Honesty note:** the nightly `Docker E2E (EPC)` job attaches a real LTE UE through nextgsim's eNB to this MME and pings through the default bearer with 0% loss (`docker/rust/epc-attach-check.sh`). Dedicated bearers, handover, idle mode/paging and IPv6 PDN are not asserted there. This is the project's own matched-simulator validation, not third-party certification.

## Example configuration

From `nextgcore/docker/rust/configs/epc/mme.yaml` (mounted by `docker-compose-epc.yml`, which runs the daemon as `-c /etc/nextgcore/mme.yaml` at `172.24.0.5` and publishes `36412/sctp` on `127.0.0.1`, or on `NEXTGCORE_RAN_PUBLISH_ADDR` for an external eNB), without its comments:

```yaml
logger:
  level: info

mme:
  freeDiameter: /etc/freeDiameter/mme.conf
  s1ap:
    server:
      - address: 172.24.0.5
  gtpc:
    server:
      - address: 172.24.0.5
    client:
      sgwc:
        - address: 172.24.0.3
      smf:
        - address: 172.24.0.4
  gummei:
    - plmn_id:
        mcc: "999"
        mnc: "70"
      mme_gid: 2
      mme_code: 1
  tai:
    - plmn_id:
        mcc: "999"
        mnc: "70"
      tac: 1
  security:
    integrity_order: [EIA2, EIA1, EIA0]
    ciphering_order: [EEA0, EEA1, EEA2]
  network_name:
    full: NextGCore
    short: Next
  mme_name: nextgcore-mme0
```


## YAML parameters

All keys live under `mme:`. Every field is optional.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `freeDiameter` | path | none | freeDiameter `.conf` read for the S6a identity, realm, listen address and the HSS peer: `ConnectPeer = "<id>" { ConnectTo = "<addr>"; }` becomes the peer mmed dials (port `3868` when the file names none). Without a `ConnectPeer` with `ConnectTo`, no S6a peer is dialled and the warning says so. |
| `s1ap.server[].address` / `.port` | string / u16 | none / `36412` | S1-MME bind address. Only the first entry is bound; extra entries are named in a warning. |
| `gtpc.server[].address` / `.port` | string / u16 | none / `2123` | S11 GTP-C bind address. Only the first is bound. |
| `gtpc.client.sgwc[].address` / `.port` | string / u16 | none / `2123` | SGW-C S11 peer. The first is used for every session (TS 23.401 SGW selection by DNS is not implemented; a second entry is named in a warning). `gtpc.client.smf` is accepted and unused (the PGW-C is the SGW-C's peer, not the MME's). |
| `n26.server[].address` / `.port` | string / u16 | none / `2123` | N26 GTP-C bind address toward an AMF (#347). Read always, bound only when `MME_N26_INTERWORKING` is on. |
| `n26.client.amf[].address` / `.port` | string / u16 | none / `2123` | AMF N26 peer for Context Request / Forward Relocation. |
| `gummei[]` | list | empty | Served GUMMEIs: `plmn_id.{mcc,mnc}` (quoted digit strings: an MCC is 3 digits, an MNC 2 or 3, TS 23.003 §2.2; a YAML number or a malformed string drops the entry with an error, #2115; if that leaves no GUMMEI, start-up fails), `mme_gid` (u16), `mme_code` (u8). With none configured every S1 Setup is answered with S1 Setup Failure (TS 36.413 §8.7.3.4). |
| `tai[]` | list | empty | Served TAIs: `plmn_id`, `tac` (u16). |
| `security.integrity_order` / `.ciphering_order` | list of strings | built-in order | `EIA0`–`EIA3` / `EEA0`–`EEA3`. A configured list replaces the built-in one. |
| `network_name.full` / `.short` | string | none | Network names sent to the UE. |
| `mme_name` | string | none | MME name. |
| `time.t3402.value` / `t3412.value` / `t3423.value` | u64 (s) | built-in | EMM timers signalled to the UE. |
| `overload.max_ue` | usize | `0` (off) | Above this many attached UEs the MME sends S1AP OVERLOAD START to every eNB, and OVERLOAD STOP when the count falls to 90% of it (TS 36.413 §8.7.6). |

`logger.level` is read too, see the flags below. A key that this page does not name is ignored without a message, see [Keys that no NF reads](overview.md#keys-that-no-nf-reads). The metrics endpoint is `MME_METRICS_ADDR` / `NEXTGCORE_METRICS_BIND`.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-mmed/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/mme.yaml` | Configuration file path. |
| `-l, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `--no-color` | flag | off | Accepted, without effect. `RUST_LOG_STYLE=never` turns the colours off. |
| `-d, --daemon` | flag | off | Accepted, without effect: the daemon stays in the foreground. |

## Cargo feature: `kernel-sctp`

S1-MME runs **only** over native Linux kernel SCTP: mmed offers no userspace (sctp-proto) S1 backend. Built without `--features kernel-sctp` the daemon starts, binds nothing on 36412, and logs that S1-MME is absent, so no eNB can connect. The Docker builder (`docker/rust/Dockerfile.builder`) compiles mmed with the feature; it needs `libsctp` at build and run time and the host `sctp` kernel module.

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `MME_N26_INTERWORKING` | off | `1`/`true` binds the N26 socket and enables EPS↔5GS interworking (idle-mode context transfer, connected-mode handover). Off: a standalone EPC, and a UE arriving from 5GS is handled as TS 24.301 requires of an MME with no N26. Update `mmed` and `amfd` together where it is on ([Idle move to EPS](amf.md#idle-move-to-eps)). |
| `MME_N26_PEER_T3_SECS` | `3` | The AMF's GTPv2-C T3-RESPONSE (TS 29.274 §7.6), floored at 1 and capped at 60 (a larger value is logged and capped). With `MME_N26_PEER_N3` it sizes how long a sent N26 response is kept to answer the AMF's retransmission of the same request: (N3 + 1) x T3, 12 s by default. Set both to the AMF's values when they are longer than the defaults, or a late retransmitted Forward Relocation Request is processed a second time. |
| `MME_N26_PEER_N3` | `3` | The AMF's GTPv2-C N3-REQUESTS (TS 29.274 §7.6), capped at 10; see `MME_N26_PEER_T3_SECS`. |
| `MME_ECHO_INTERVAL_SECS` | `60` | GTPv2-C Echo (path management) interval; `0` disables it. |
| `MME_DIAMETER_TW_SECS` | `30` | S6a Device-Watchdog interval Tw (RFC 6733 §5.5, RFC 3539 §3.4.1), floored at 6. After Tw with nothing received a DWR is sent; with no answer within another Tw the connection is closed and redialled (Tc, doubling to at most 8 x Tc). A redialled connection carries traffic once three watchdogs are answered. hssd drops no idle connection; against an HSS that does (one built on `DiameterServer` drops after 3 x its Tc), keep Tw below that. An unparsable value is logged and 30 is used. |
| `MME_RESTART_COUNTER_FILE` | `/var/lib/nextgcore/mme-restart-counter` | Where the TS 23.007 restart counter is persisted; it is advanced on every start. |
| `MME_RESTART_COUNTER` | unset | Fixed restart counter (u8), overriding the persisted one. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | none | No effect: no exporter is built in (#2932). |
| `MME_METRICS_ADDR` | unset | Full `ip:port` of the unauthenticated `/metrics` listener (handover failure counters). Wins over `NEXTGCORE_METRICS_BIND`. |
| `NEXTGCORE_METRICS_BIND` | `127.0.0.1` | Host of the `/metrics` listener on port 9090 when `MME_METRICS_ADDR` is unset (#837). `docker-compose-epc.yml` and the EKS EPC overlay set `0.0.0.0` inside the private network; no metrics port is published on the host. |

`RUST_LOG` overrides `-l/--log-level` when set (the `RUST_LOG: info` in `docker-compose-epc.yml` applies).

## SBc-AP (CBC interface)

SBc-AP (TS 29.168) carries ETWS/CMAS warnings from a Cell Broadcast Centre. The CBC establishes the SCTP association (TS 29.168 §4.1.3: port 29168, PPID 24), so the MME listens. The listener needs the `kernel-sctp` build.

**Off by default.** Without an `mme.sbcap` block no socket is opened. There is no default bind address, so you must configure the MME's own address on the CBC network:

```yaml
mme:
  sbcap:
    server:
      - address: 10.10.0.5   # required; only this address is bound
        port: 29168          # the default
    cbc:
      - address: 10.10.0.9   # the CBCs allowed to associate
    max_associations: 4      # the default
```

- Only the first `server` address is bound. A wildcard (`0.0.0.0`, `::`) is accepted but logged as a warning.
- A block without a parsable `server` or without any `cbc` binds nothing, and logs an error.
- Any association from an address not in `cbc`, or beyond `max_associations`, is answered with an SCTP ABORT at accept. It is counted in `mme_sbcap_refused_associations_total{reason="peer"|"limit"}` and logged, with the log rate-limited.
- A message longer than 64 KiB is dropped before decode and counted in `mme_sbcap_oversized_messages_total`. `mme_sbcap_received_total` counts the PDUs handled.

**Procedures:**
- **Write-Replace Warning** is sent to the eNBs that serve the List of TAIs, to all eNBs if the list is absent, or only to the eNB named by a Global eNB ID. The CBC's Warning Area List (cells, TAIs or emergency areas) is forwarded as the eNB's Warning Area List.
- **Stop Warning** works the same way. Stop-All maps to Kill-all-Warning-Messages.
- Both are answered at once:
  - "Message accepted", with the Unknown Tracking Area List, when an eNB took the request;
  - "Tracking area not valid" when every TAI is unknown;
  - otherwise the failure cause.
- An undecodable PDU, a request without its identifiers, or a message only the MME sends gets an ERROR INDICATION.
- **PWS restoration** (TS 23.007 §15A.1.2): an eNB's PWS RESTART INDICATION and PWS FAILURE INDICATION (TS 36.413 §8.12.3 / §8.12.4) are validated against the sender's Global eNB ID and relayed to every CBC association as SBc-AP PWS-Restart-Indication / PWS-Failure-Indication (TS 29.168 §4.3.3E / §4.3.3F). They carry the Global eNB ID, the cells, the TAIs and the emergency areas as the eNB sent them. The CBC's reload names the Global eNB ID, so it goes only to that eNB. The MME does not replay its own copy of the warnings. Relayed and unrelayed indications (no SBc-AP configured, no association) are counted in `mme_sbcap_indications_total{result="sent"|"unsent"}`.

**Security.** SBc-AP has no application-layer authentication. Run it on a private network, or under TS 33.210 network domain security (NDS/IP, IPsec), as for S1-MME. The `cbc` allowlist keeps unconfigured peers off; it is not authentication. The Helm chart, the k8s manifests and the compose files publish no port for it (no `ports:` or NodePort for 29168).

## A UE that sends its APN protected

A UE can leave its APN and its protocol configuration options out of the attach request and set the ESM information transfer flag instead (TS 24.301 §6.6.1.2). mmed asks for them with an ESM INFORMATION REQUEST after the security mode control. It repeats the request after 4 s and after 8 s. After 12 s without an answer it rejects the attach with the EMM cause #19 and the ESM cause #53 "ESM information not received". The times are fixed (T3489), also for a UE in CE mode. Without an APN in the answer the UE gets its first subscribed one.

## A PDN connection that the gateways refuse

The UE gets the ESM cause that TS 29.274 Table C.1 gives for the GTPv2-C cause of the SGW or PGW, in the PDN CONNECTIVITY REJECT, or in an attach with the ATTACH REJECT and the EMM cause #19 "ESM failure" (#3841). The more frequent ones:

| GTPv2-C cause | ESM cause |
|---|---|
| 64 Context not found | #30, or #54 for a session to be handed over from 5GS |
| 68 Service not supported, 83 Preferred PDN type not supported | #32 |
| 72 System failure, 91 No memory available | #34 |
| 73 No resources available, 84 All dynamic addresses are occupied, 113 APN congestion, 120 GTP-C entity congestion | #26 |
| 78 Missing or unknown APN | #27 |
| 92 User authentication failed | #29 |
| 93 APN access denied - no subscription | #33 |
| 116 Multiple PDN connections for a given APN not allowed | #55 |
| 89 Service denied, 94 Request rejected, and those that the table does not have | #30 |

When the SGW does not answer the request for a further PDN connection, the UE gets #38 "network failure".

## A UE from 5GS

`deploy/eks/profiles/interworking` is an example with both cores. Its `mme.yaml` has N26 on port 2124, because S11 has 2123 on the same address, and the AMF has `AMF_N26_MME_ADDR` with that port.

With N26 on, an idle UE that comes from 5GS keeps its PDU sessions as PDN connections (TS 23.502 §4.11.1.3.2, #3703).

- `mmed` creates each PDN connection at the SGW-C, with all its bearers and the F-TEIDs of the PDN GW that the AMF gave.
- The TRACKING AREA UPDATE ACCEPT waits for the SGW-C, at most 10 s after the request. It names the bearers that have a user plane.
- A PDN connection that the SGW-C refuses, does not answer in time, or that has no F-TEID of its PDN GW is given up. An answer that comes later is deleted at the gateways. The UE sets the connection up again.
- Update `sgwcd` before `mmed`: an older `sgwcd` takes the request for a new PDN connection.

### A handover

With N26 on, `mmed` takes a handover from 5GS (TS 23.502 §4.11.1.2.1, #3706).

- `mmed` prepares each PDN connection at the SGW-C and then the target eNB, and answers the AMF after that. The answer names the bearers that both have. It takes 10 s at most.
- When the eNB refuses, no PDN connection is left, or an answer does not come in time, the handover is refused, and the UE stays in 5GS. A prepared UE that does not come within 60 s is given up.
- Update `mmed` and `sgwcd` together: an older `sgwcd` takes the request of the preparation for a new connection.

### Without N26

A UE takes an IPv4, IPv6 or IPv4v6 PDU session to EPS by itself: it attaches, or asks for a further PDN connection, with the request type "handover" and the PDU session ID in its protocol configuration options (TS 23.502 §4.11.2.2, #3707). There is nothing to configure for it.

- `mmed` sets the Handover Indication in the Create Session Request, and again in the Modify Bearer Request once the UE has its bearer. `sgwcd` gives both to the PDN GW, `smfd`. The IP address and the prefix stay, and the downlink moves with the second one.
- When `smfd` has no such session, the UE gets the ESM cause #54 "PDN connection does not exist". In an attach that is an ATTACH REJECT with the EMM cause #19 "ESM failure". It gets no new connection instead.
- When the downlink does not move, the PDN connection ends: a further one is deactivated, and a UE that has no other is detached with "re-attach required". The session is still in 5GS.
- Update `smfd` first, then `sgwcd`, then `mmed`. As long as one of them is older, the UE gets a new PDN connection with another address.

A UE takes such a session back to 5GS by asking for it with the request type "existing PDU session" (TS 23.502 §4.11.2.3, #3777). Once the gNB has set it up, `smfd` moves the downlink and sends a Delete Bearer Request with the cause "EPS to 5GS Mobility". `mmed` then ends the PDN connection without paging or a message to the UE. With the last one the UE context goes, and the S1 connection if there is one. If the gNB refuses the session, it goes on in EPS.

## Not supported

- **SBc-AP: the Warning Indications (#1071).** Write-Replace Warning Indication and Stop Warning Indication (TS 29.168 §4.3.3C / §4.3.3D, "if supported by the MME") are not sent; the CBC's "send indication" flags are accepted and not acted on. The Extended Repetition Period is clamped to the S1AP Repetition Period range (4095 s).
