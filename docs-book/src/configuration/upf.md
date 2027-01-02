# UPF Configuration

The UPF (User Plane Function, `nextgcore-upfd`) terminates the N4/PFCP interface toward the SMF and the N3/GTP-U interface toward the gNB, and forwards user traffic through a TUN device.

> **How the UPF is configured:** with **command-line flags**, not with the YAML file, unlike most other NFs. Of the file (`-c/--config`) it reads the log level (`logger.level`, when `--log-level` and `RUST_LOG` are not given), the shared `demo:` block (#2322, below) and, in a build with the cargo feature `demo-d443f-compute-upf`, `upf.d443f`. Every other key is ignored without a message.

## The `demo:` block

upfd reads the shared `demo:` block at the root of its config file (nextgsim#458, #2322), like amfd, eesd, nefd, nwdafd, pcfd and smfd. No demo is wired into the UPF, so upfd registers none: `demo: {}`, `demo: {enabled: false}` or no block at all start as before, and any `demo.<key>` entry fails startup with the named error (`unknown demo key ...`), even under `demo.enabled: false`. A file that is not valid YAML is ignored as before (one `debug` line), unless it has a top-level `demo:` key: that block cannot be checked, so startup fails. A missing file starts as before; an unreadable one logs a `warn` line and starts.

## Example YAML (`docker/rust/configs/5gc/upf.yaml`)

This is the file mounted in the Docker E2E deployment:

```yaml
logger:
  level: info
```

The addresses and the subnets are flags in the `command:` line of the container.

## Effective parameters (CLI flags, `Args` struct in `bins/nextgcore-upfd/src/main.rs`)

Defaults below are the real clap `default_value`s from the source.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `-c, --config` | string | `/etc/nextgcore/upf.yaml` | Configuration file path. For what is read from it, see the note above. |
| `-l, --log-file` | string | *(none)* | Deprecated, no effect: the log goes to stderr. A warning at the start says so. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | bool | `false` | Disable colored log output. |
| `-k, --kill` | bool | `false` | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--pfcp-addr` | string | `127.0.0.4` | N4 PFCP server bind address. |
| `--pfcp-port` | u16 | `8805` | N4 PFCP server port. |
| `--pfcp-allowed-peers` | list | empty | SMF/PGW-C hosts allowed to set up a PFCP association: IPs, CIDR prefixes or host names (re-resolved every 10 s, and at once -- at most once a second -- when a Setup comes from an unresolved address; a failed lookup keeps the last good addresses), comma-separated; `UPF_PFCP_ALLOWED_PEERS` when the flag is not given. Only the source IP is compared. Several CP functions may be associated at once, each under its own Node ID, at most 64 (#2760): each controls only the sessions it established and answers only the reports sent to it, and when it releases its association, restarts or stops answering heartbeats, only its own sessions end. CP functions that share one IP address are not kept apart from each other in session messages, since only the address identifies the sender. A listed host may move a live association only as the same CP function (the same Node ID). The Node ID is sender-written, so a broad entry (a pod CIDR, `0.0.0.0/0`) lets any host in range that knows the SMF's Node ID take the association over: prefer the SMF's own address or headless Service name. **Fail closed:** empty refuses every Association Setup (logged as an error at startup); `0.0.0.0/0` / `::/0` admit any host (labs only). The shipped compose, Helm, k8s and EKS deployments set it. Every PFCP message other than Heartbeat and Association Setup is accepted only from an associated SMF's hosts (its Setup source, its IPv4/IPv6 Node ID, or the addresses its FQDN Node ID resolves to); refusals count in `upf_pfcp_unauthorized_messages_total`. |
| `--gtpu-addr` | string | `127.0.0.4` | N3/N9 GTP-U bind address, IPv4. It is also the address in the F-TEIDs the UPF chooses, in its Error Indications and in its NRF profile (#2742); the PFCP address is not used for them. With `0.0.0.0` the UPF refuses to start unless `--gtpu-advertise-addr` is given or `--no-dataplane` is set. |
| `--gtpu-advertise-addr` | IPv4 | `--gtpu-addr` | The IPv4 address GTP-U peers (gNBs, other UPFs) send to, when it is not the one the socket is bound to: the UPF binds `0.0.0.0`, or is behind an address translation. An unspecified, multicast or broadcast address is refused at startup. |
| `--gtpu-port` | u16 | `2152` | N3 GTP-U port. |
| `--error-indication-holdoff-secs` | u64 | `60` | Seconds after the start in which a G-PDU on an unknown TEID is dropped and counted without a GTP-U Error Indication (TS 23.527 §4.3.2, #2746). A 5G-AN releases the PDU session at once when it gets one, so the SMF needs this time to restore its PFCP sessions. `0` sends them from the start. |
| `--default-dscp` | 0 to 63 | `0` | DSCP of the outer header of the GTP-U packets of a FAR for which the SMF gives no Transport Level Marking (TS 29.244 §5.4.13, #2757). upfd does not derive a DSCP from the QFI. |
| `--dl-buffer-max-bytes` | u64, from 1 | `268435456` | The most memory for downlink packets waiting under BUFF, over all sessions (#2751). Each packet counts its length and 256 bytes. Beyond the limit the oldest packets of any session are dropped, as `buffer_limit` in `upf_dataplane_dropped_packets_by_reason_total`. |
| `--dl-buffer-max-age-secs` | u64, from 1 | `60` | The longest a downlink packet waits under BUFF (#2751). An older one is dropped, as `buffer_expired`; when a flow has none left, its next packet is reported to the SMF again. An SMF can set another time for a session with a DL Buffering Duration in a BAR (extended buffering, TS 29.244 §5.2.4.2, #3241). While it runs nothing is reported; when it is over the packets are dropped, as `buffer_expired`, and the next one is reported. When the SMF ends it before, the packets have the usual time from then on (#4030). An infinite time is possible. The limit of packets for a session and `--dl-buffer-max-bytes` stay in force. |
| `--gtpu-addr6` | IPv6 | unset | IPv6 N3 GTP-U address. When set, a second GTP-U socket is bound on it (same port), and N3 runs over IPv6 in both directions. Downlink to an IPv6 gNB uses it. A local F-TEID the SMF asks for with CH+V6 carries this address. An Error Indication for a G-PDU that arrived over IPv6 names it as the GTP-U Peer Address. Outer DSCP is marked through IPV6_TCLASS. The address is advertised, so it must be a unicast address of this host: `::` and multicast addresses are refused at startup. Unset: downlink to an IPv6 gNB is dropped and counted, and a PDR asking for CH+V6 alone is refused with Rule creation/modification failure (CH+V4+V6 gets the IPv4 address). |
| `--tun-ifname` | string | `ogstun` | TUN interface name for the user-plane subnet. |
| `--tun-ip` | IPv4 | `10.45.0.1` | TUN interface IP address (UE subnet gateway). |
| `--tun-prefix` | u8 | `16` | TUN interface prefix length, 0 to 32. The N6 NAT is for the subnet that it gives with `--tun-ip`, such as 10.45.3.0/24 for 10.45.3.1 and 24 (#2767). |
| `--ue-ipv6-subnets` | list | empty | IPv6 subnets of the UEs, comma-separated, such as `2001:db8:45::/48`: those that the SMF has in `smf.session`. The UPF routes them to its TUN device at its start; if that fails, for example in a kernel without IPv6, it logs a warning and goes on (#3539). `UPF_UE_IPV6_SUBNETS` when the flag is not given. |
| `--gtpu-path-qos-monitoring` | bool | `false` | QoS monitoring of a GTP-U path (GPQM, TS 29.244 §5.24.5, #1389). With it the UPF offers the feature, measures the delay of the N3 paths that the SMF asks for with Echo Requests, and reports it. |
| `--gtpu-path-qos-probe-interval-ms` | u64 | `1000` | How often such a path is probed, in ms; less than 100 is taken as 100. |
| `--n6-delay-measurement` | bool | `false` | N6 delay measurement (UN6DM, TS 29.244 §5.33.8, #1389). With it the UPF offers the feature, probes the endpoints that the SMF names (`smf.n6_delay_measurement`) as a STAMP sender (RFC 8762) without authentication, and reports the one-way delay. |
| `--n6-delay-probe-interval-ms` | u64 | `1000` | How often such an endpoint is probed, in ms; less than 100 is taken as 100. |
| `--qos-flow-monitoring` | bool | `false` | QoS monitoring for each QoS flow (QFQM, TS 29.244 §5.24.4, #1389). With it the UPF offers the feature, marks downlink packets of the flows that the SMF asks for, and reports the packet delay from the answers of the NG-RAN. |
| `--qos-flow-monitoring-probe-interval-ms` | u64 | `1000` | How often a packet of such a flow is marked, in ms; less than 100 is taken as 100. |
| `--qos-flow-monitoring-clock-synced` | bool | `false` | Set it only when the clocks of the NG-RAN and the UPF agree: the delays of both directions are then measured apart. Without it they are taken as equal (TS 23.501 §5.33.3.2). |
| `--max-sessions` | usize | `1024` | Maximum number of PFCP sessions: the reported load (LCI, NRF `load`) is the session count as a percentage of it, and `0` means no ceiling (the load is then the raw session count). `UPF_MAX_SESSIONS` when the flag is not given (nextgsim#476: a wrapper that execs a fixed command line, like the kind data-plane one, can still set it); a value that is not a non-negative integer refuses startup. |
| `--workers` | 1 to 64 | the CPUs the process may use, at most `4` | How many tasks forward packets (#2766). Not given: `UPF_WORKERS`, else one for each CPU that the process may use, up to 4. These are the CPUs of its affinity mask, and at most the CPU limit of its container, rounded down: 1 worker with a limit below 2 CPUs, 2 with a limit of 2. The log says the number and where it comes from (`Forwarding with 4 worker(s): the default with 8 CPU(s)`). The uplink packets of one tunnel, and the downlink packets of one session, are always forwarded by the same one, in order, so one UE does not get faster with more. More than the CPUs the process may use does not help. Up to 2 MiB of packets wait for each worker and direction, 256 bytes counted for each packet beside its length, so `N` workers take at most `N` x 4 MiB: 16 MiB with 4 workers. Beyond it a packet is dropped, as `queue_full` in `upf_dataplane_dropped_packets_by_reason_total`; packets for the other workers and GTP-U Echo and Error Indication messages do not wait behind it. |
| `--no-dataplane` | bool | `false` | Disable the TUN data plane; control-plane-only mode (no user traffic forwarding). |
| `--nrf-uri` | string | `""` (empty = disabled) | Opt-in NRF base URI (e.g. `http://127.0.0.10:7777`). When set, the UPF registers a UPF NFProfile and PATCHes a real PFCP-session `/load` gauge on each heartbeat (code comment cites TS 29.510 §5.2.2.3.2). Empty disables the SBI/NRF plane entirely; NRF failures are log-only and never affect packet forwarding. |
| `--nat-exclude` | list | empty | DN prefixes the UE subnet is **not** source-NATed toward (#1455): comma-separated IPv4 prefixes or addresses, e.g. `10.60.0.0/24`; `UPF_NAT_EXCLUDE` when the flag is not given. Traffic to them leaves with the UE's own address, so a DN server, EAS or AF can identify the UE by it (TS 23.502 §4.15.10). The exclusions go in a nat chain of their own, `UPF-NAT-EXCLUDE`, flushed and refilled at every start and jumped to from the head of `POSTROUTING`, so they also win over a MASQUERADE a container wrapper installed first (the k8s, Helm and EKS manifests do). Any exclusion that cannot be installed refuses startup. Empty: the single MASQUERADE as before (the UPF only flushes a `UPF-NAT-EXCLUDE` an earlier run left). Duplicates are merged; `0.0.0.0/0` turns NAT off everywhere and is logged as a warning. See the notes below. |
| `--session-metrics` | `off`\|`seid`\|`seid-ue-ip` | `off` | Per-session byte counters on `/metrics` (#1455): `upf_session_ul_bytes_total` / `upf_session_dl_bytes_total`, one series per live PFCP session, labelled `seid="0x.."` (the UPF SEID as upfd logs it); `seid-ue-ip` also adds `ue_ipv4`. Never a SUPI. `UPF_SESSION_METRICS` when the flag is not given; an unknown value refuses startup. **Unbounded cardinality** (one series per session; `--max-sessions` does not cap it): opt-in, for deployments with few sessions. Off: `/metrics` is unchanged. |
| `--ethernet-tap` | list | empty | Network instances with [Ethernet PDU sessions](#ethernet-pdu-sessions), each with its TAP device: `name=device`, with commas between them, e.g. `factory=tap0`. `UPF_ETHERNET_TAP` when the flag is not given. Empty: no Ethernet PDU sessions, and nothing below has an effect. |
| `--ethernet-ue-to-ue` | bool | `true` | Whether frames go from one Ethernet PDU session to another of the same network instance. `false` holds for broadcast and multicast frames too: they then go to N6 alone. |
| `--ethernet-pin-addresses` | bool | `false` | Keep a MAC address behind the session, or behind N6, where it was learned, until it is not used for `--ethernet-ageing-secs`. Otherwise it moves to where it is used (TS 23.501 §5.8.2.5.3). |
| `--ethernet-max-addresses` | u32, from 1 | `64` | The most MAC addresses that are learned behind one session, all VLANs together. |
| `--ethernet-max-moves` | u32 | `10` | How many MAC addresses may move to one session in a minute. `0`: none. |
| `--ethernet-max-floods` | u32 | `200` | How many frames for a broadcast, multicast or unknown address one session may send in a second. From N6 come ten times as many. `0`: none. |
| `--ethernet-ageing-secs` | u32, from 1 | `300` | How long a MAC address is known without use. |

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `UPF_METRICS_PORT` | `9090` | Prometheus `/metrics` port, including the TUN-path data-plane counters (#581). |
| `NEXTGCORE_METRICS_BIND` | `127.0.0.1` | Host the unauthenticated `/metrics` listener binds to (#837). The compose files and manifests set `0.0.0.0` inside the private container/pod network. |
| `UPF_NAT_EXCLUDE` | empty | `--nat-exclude` when the flag is not given. |
| `UPF_SESSION_METRICS` | `off` | `--session-metrics` when the flag is not given. |
| `UPF_WORKERS` | unset | `--workers` when the flag is not given. |
| `UPF_MAX_SESSIONS` | `1024` | `--max-sessions` when the flag is not given. |
| `UPF_GTPU_PATH_QOS_MONITORING`, `UPF_N6_DELAY_MEASUREMENT`, `UPF_QOS_FLOW_MONITORING`, `UPF_QOS_FLOW_MONITORING_CLOCK_SYNCED` | off | `true` or `1` does the same as the flag of that name. |
| `UPF_ETHERNET_TAP`, `UPF_ETHERNET_UE_TO_UE`, `UPF_ETHERNET_PIN_ADDRESSES`, `UPF_ETHERNET_MAX_ADDRESSES`, `UPF_ETHERNET_MAX_MOVES`, `UPF_ETHERNET_MAX_FLOODS`, `UPF_ETHERNET_AGEING_SECS` | unset | The `--ethernet-...` flag of the same name when it is not given. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | none | No effect: no exporter is built in (#2932). |

> **Clock:** this NF refuses to start when the local clock reads before 2020-01-01, because its PFCP Recovery Time Stamp would be wrong. See [A set clock is required](overview.md#a-set-clock-is-required-pfcp-nfs) for the remedy on RTC-less hosts.

## Behavior notes

- **PFCP retransmissions:** a retransmitted request from the associated CP function (same Sequence Number, same content, same address and port, TS 29.244 §6.4) is answered with the response the original got and is not executed again, for 12 seconds (T1 3 s for the original and each of N1 = 3 retransmissions; at most 32768 responses are kept). A new Association Setup, or a peer restart detected from the Recovery Time Stamp, forgets them (#1851).
- **PFCP heartbeats:** the UPF also initiates PFCP heartbeats toward the associated CP function every 10 seconds (code comment cites TS 29.244 §6.2.2: either node may initiate).
- **Reports:** the data plane emits Downlink Data Reports (on first buffered downlink packet) and Error Indication Reports over N4. URRs provisioned by the SMF are measured and enforced (Volume/Time Quota, #80), Usage Reports are sent, and an explicit Query URR IE is honoured (#428). The usage of a report that the SMF refuses, or never answers, goes back to its URRs and is in their next report. When the refusal is "Session context not found", the UPF also deletes the session, unless it was established less than 12 s ago (#2763). A Session Deletion Response carries each URR's final report (TERMR, TS 29.244 §6.3.4.3). The report is taken once the data plane has removed the session, so it includes what the session forwarded while the deletion was being applied (#2301). A Query URR Reference (IE 125) beside a Query URR or QAURR is echoed in every usage report that answers the query (#1835). This includes the final report of a URR the same message removes when the query covers it, which then sets IMMER beside TERMR (#1852). A Session Modification carrying both the QAURR flag and a Query URR IE, which TS 29.244 Table 7.5.4.1-1 NOTE 3 makes exclusive, is rejected with cause Mandatory IE incorrect (offending IE PFCPSMReq-Flags), and nothing in it is applied (#1816).
- **Buffered downlink packets** (TS 29.244 §5.2.3.1): a session holds the number of packets its BAR suggests, else 512, within the limits above for all sessions. The first packet of each QoS flow of a FAR with BUFF and NOCP raises a Downlink Data Report (#2750). One that the SMF does not answer, or refuses for a reason that may pass, is raised again while the packets wait: after 2 s, doubled up to 60 s (#2749). After each Session Modification a buffered packet is handled by the FAR of its own PDR as it is then: sent with that flow's QFI and marking and counted by its URRs, kept, or dropped (#2748).
- **Traffic without a quota** (TS 29.244 §5.2.2.2.1, #3626): when the quota of a URR is used up, or is zero, its traffic is dropped as `quota_exhausted`, except:
  - Traffic that an Exempted SDF Filter for Quota Action of the URR names goes on by the FAR of its PDR. That URR does not count it, the other URRs of the PDR do.
  - If the URR has a FAR ID for Quota Action, that FAR takes the place of the PDR's for all other traffic. It can drop, forward to another tunnel, buffer, or redirect (see below). What it drops or buffers is counted by no URR. A FAR with BUFF holds uplink packets too, within the limits of the buffered downlink packets.
  - The FAR is not used when the session does not have it, or when it forwards the wrong way: a FAR for uplink packets forwards to Core, one for downlink packets to Access, and either may forward to the CP-function. One that redirects is for both. The traffic is dropped then. A FAR ID that names no FAR of the session is logged at `warn`.
  - With several URRs without a quota, traffic is dropped if one of them has nothing for it. Of several FARs, the strictest is used: one that drops, else one that buffers, else one that redirects, else one that forwards.
  - The packet that uses a volume quota up is forwarded and counted, also when it is larger than what was left (#4141). The next one is neither. A packet that comes after the time of a time quota has run out is not forwarded and not counted. The Session Report about the quota is sent as without these IEs. A new quota ends all this at once.
- **Redirection to a URL** (TS 29.244 §5.4.7, #3626): a FAR that forwards and has Redirect Information with a URL answers the HTTP requests of the UE, for example with the page of the operator when a quota is used up. The FAR can be that of a PDR or a FAR for Quota Action. The UPF announces it as `TREU`.
  - The UPF itself answers TCP port 80 of any IPv4 or IPv6 address, with `302 Found` and the URL. It keeps no connection. The answer goes only to the UE that sent the packet, on the tunnel of its session and in the same QoS flow. The source address of the packet is checked first.
  - All other uplink packets of such a FAR, HTTPS among them, and all downlink packets are dropped as `far_drop`. So the SMF has to let the DNS queries and the page itself pass, as exempted traffic or by a PDR of their own. A browser shows the page only for an `http` address; phones ask for one when they look for a login page.
  - No URR counts a packet that is redirected.
  - A session gets 60 answers at once and then 20 a second. What is over that is dropped as `redirect_limit`.
  - The URL begins with `http://` or `https://`, has at most 1000 characters, and no spaces, control characters or characters beyond ASCII. A FAR with another URL, or with an address or a SIP URI in place of it, is refused.
- **A failed task ends the UPF:** when the data plane, the PFCP server, the session event, the report, the downlink buffer or the URR check task ends while no shutdown was requested, the UPF logs the reason, deregisters from the NRF, shuts down and exits with a failure code, so that its supervisor restarts it (#3142).
- **Rules that cannot be applied:** a PDR, FAR or URR with an IE that this UPF does not implement and that changes which packets match, or what happens to them (Application ID, Ethernet Packet Filter without `--ethernet-tap`, Activate Predefined Rules, Redirect Information without a URL that can be used, Duplicating Parameters, Exempted Application ID for Quota Action and others), is refused with Rule creation/modification failure, naming the rule (#2756). So is a PDR without a local F-TEID in a session without a UE IP address (#2759). Other IEs that are not read, for statistics or reports, are logged once.
- **Sessions without a UE IP address** (an I-UPF's, a data forwarding tunnel, an MB-SMF's N4mb session) are found by their F-TEIDs. An Access PDR whose FAR forwards to Access is a relay: its G-PDUs go to the tunnel of the FAR, under its QERs and URRs (#2759). Such a tunnel and an I-UPF send on the GTP-U extension headers that are for the end of the tunnel, such as the PDCP SN of a handover (#3624).
- **The tunnel to the SMF** (N4-u, TS 29.244 §5.3.1, #2668): a FAR with Destination Interface CP-function sends the packets of its PDR to the GTP-U tunnel of its Outer Header Creation, and a PDR with Source Interface CP-function takes what the SMF sends back, on its own F-TEID. It is for the Router and Neighbor Solicitations of a UE, which the SMF answers. Only what a PDR of the SMF names goes there, and of one session at most 20 packets at once and then 10 a second, uplink and downlink together; the others are dropped as `cp_limit` in `upf_dataplane_dropped_packets_by_reason_total`. A PDR with Source Interface CP-function and no local F-TEID, a FAR to the CP-function without a TEID and an address, and a rule for an interface that this UPF does not have (it has Access, Core and CP-function, and as a destination SGi-LAN/N6-LAN, which is N6 like Core) are refused with Rule creation/modification failure, naming the rule.
- **Source of uplink packets** (TS 23.501 §5.6.1): of a session with a UE address, only packets from its IPv4 address or its IPv6 prefix are forwarded. Others are dropped as `spoofed`, also IPv6 packets of a session with no IPv6 prefix. A link-local or unspecified IPv6 source is taken only toward the SMF or, on N9, the PSA, and else dropped as `ul_link_local`: that is the UE's own traffic on its link, such as multicast listener reports, and no sign of an attack.
- **Local F-TEIDs:** the UPF chooses a TEID when a PDR asks for one (CH, or a zero TEID). A TEID the SMF names itself is reserved in the same pool, so the UPF never chooses it for another session. A PDR naming a TEID another session holds is refused with Rule creation/modification failure, naming the PDR. PDRs of one session may share a TEID (#1834). The first TEID and the first UP SEID of a run are random, so a restarted UPF does not give a tunnel that a gNB may still hold to another UE (TS 23.527 §4.3.2, #2747).
- **Several SMFs on one UPF:** each SMF needs a UE subnet of its own in its `smf.session`. A UE address is held by one session of the UPF, so with the same subnet in two SMFs, such as the default `10.45.0.0/16`, the second session with an address is refused (#2669, #2760).
- **Error Indications received:** the session is found by the TEID and the GTP-U Peer Address together, over every tunnel the UPF sends to (N3, N9, a dedicated bearer's, an indirect forwarding tunnel). One that names no such tunnel, or whose IP source is not the peer it names, is ignored and counted as `unmatched_error_indication` in `upf_dataplane_dropped_packets_by_reason_total` (#2744).
- **Reports that must not be lost:** a user plane path that failed or recovered, and a tunnel that its peer no longer has (an Error Indication), are kept until they are reported to the CP functions, once for each path and tunnel and with the latest state, also when the queue of the other reports is full (#3242). A report that found no room is counted by kind in `upf_dataplane_reports_without_room_total`. A Downlink Data Report among them is raised again, and an exhausted quota is reported by the periodic check.
- **End Markers received:** where the UPF forwards a tunnel's G-PDUs over GTP-U (as an I-UPF, or on an indirect forwarding tunnel), it sends the End Marker on after them, once for each tunnel (TS 23.501 §5.8.2.9.1, #2745). Otherwise it is ignored.
- **Messages with a fault:** a PFCP request in which a length does not fit, that of the message or of an IE at any level, is refused with "Invalid length" and nothing of it is applied (#2753). A PFCP message of another version is answered with Version Not Supported Response (#2754). A rule without one of its mandatory IEs, such as a Create PDR without Precedence, PDI or Source Interface or a Create FAR without Apply Action, is refused with that IE named (#2755).
- **GTP-U extension headers:** the UPF knows the PDU Session Container. A G-PDU or an Echo Request with another one that it must understand (TS 29.281 §5.2.1: type `11xxxxxx`, and `10xxxxxx` and the PDCP PDU Number, `0xC0`, where the tunnel ends) is dropped as `extension_header`, and the sender gets a Supported Extension Headers Notification. A packet whose Length or extension headers do not fit is dropped as `malformed_gtpu` (#2764). A G-PDU with a PDCP PDU Number goes on over N9 and over an indirect forwarding tunnel, for a source gNB sends it in a handover. These notifications and the Version Not Supported Responses are limited to 20 at once and then 10 a second.
- **Dropped packets** write no log line each: the first drop of a reason is logged at `info`, later ones at `debug` at most once a second for each reason, with addresses only there (#1345, #2762).
- **EPC role:** the EPC compose runs a dedicated upfd as PGW-U (`docker/rust/configs/epc/pgwu.yaml`, which it does not parse either; the flags in `docker-compose-epc.yml` drive it).
- **`--nat-exclude` needs a return route.** The DN sees the UE's own address, so it must route the UE subnet (e.g. `10.45.0.0/16`) back via the UPF's N6 address; without that route the replies go nowhere, and a strict reverse-path filter on the DN may drop even the requests. This is the ordinary "UPF without NAT" DN.
- **`--nat-exclude` applies to new flows.** NAT is decided on a connection's first packet, so a flow that was already masqueraded (for instance across a UPF restart that added the exclusion) stays NATed while its conntrack entry lives. Flush conntrack, or wait for the flow to end.
- **`--session-metrics seid-ue-ip` puts UE addresses on `/metrics`.** The listener is unauthenticated. It binds loopback by default (`NEXTGCORE_METRICS_BIND`), but the shipped compose files and manifests set `0.0.0.0` inside the container or pod network, so anything that can reach the pod can read them. Use `seid` unless the deployment needs to join a session to the address a DN saw.
- **Validation status:** UPF behavior has been exercised in the project's matched-simulator Docker E2E suite (UE→UPF GTP-U traffic). This is internal test validation, not third-party conformance certification.

## Framed routes

A network behind a UE, such as a branch office behind a router with a SIM, is reached through the
PDU session of that UE (#3563, TS 23.501 §5.6.14, TS 29.244 §5.16). The SMF gives its routes in
the PDRs, as Framed-Route and Framed-IPv6-Route. The UPF needs no setting for it and announces
`FRRT` in its UP Function Features. Without such routes in a PDR nothing changes.

- **Downlink:** a packet goes to the session whose UE has the address, else to the one with the
  longest framed route to it. It matches only the PDRs that have the route.
- **Uplink:** the source may be the UE's own address, or one in a framed route of the session that
  is not another session's. Any other one is dropped as `spoofed`.
- **Kernel:** the UPF adds each route to its TUN device with `ip route add ... proto 153`, or
  `ip -6 route add`, and removes it with the session. This needs `NET_ADMIN`, which the UPF has
  already for its TUN device, and for IPv6 a kernel with IPv6. A route inside `--tun-ip` with
  `--tun-prefix`, or inside `--ue-ipv6-subnets`, is there already. When the kernel has the route on
  another device, that one stays: the UPF logs a warning and counts it, and the session goes on
  without packets from the data network for that route. Routes that an earlier run left on the TUN
  device are removed at the start.
- **Announcing** the routes beyond the host of the UPF, with BGP or a static route in the data
  network, is for the deployment to do.
- **NAT:** only the subnet of `--tun-ip` is source-NATed. Packets from a framed route leave with
  their own address.

A rule with a framed route that cannot be is refused with cause 73, Rule creation/modification
failure, and the answer names the PDR and the IE. These are:

- one that is no prefix, or that has addresses of a host, a link or a group: `0.0.0.0/0`, `::/0`,
  loopback, link-local, multicast;
- one that has an address of the UPF, or of an N3, N9 or N4 peer that it knows, or that overlaps a
  network on one of its interfaces;
- one that overlaps the subnets of the UEs, unless it is inside one of them and the UE's own
  address is in it;
- exactly the route of another session. One that holds the other is fine: the longer one counts;
- more than 32 routes in a session, and any in an Ethernet PDU session.

When a gNB or an SMF turns up later with an address in a framed route, the UPF takes that route out
of the kernel, with a warning, so that it can still answer. The UPF cannot know the other addresses
that its host needs, such as the NRF, a DNS server or a router two hops away: do not provision
routes that have them.

`upf_framed_routes` is the number of framed routes of all sessions, and
`upf_framed_routes_not_installed_total` counts those that did not get into the kernel or were taken
out of it.

## Ethernet PDU sessions

Off by default (#3509). With `--ethernet-tap factory=tap0` the UPF is a bridge for the network
instance `factory`: the TAP device is its N6 interface, and each Ethernet PDU session is one
more (TS 23.501 §5.6.10.2 and §5.8.2.5.3). The network instance is the DNN of the session. The
SMF has to allow Ethernet for that DNN too: see [Ethernet sessions](./smf.md#ethernet-sessions-smfethernet).

**The network.** The UPF creates the device, or opens one that is there, sets its MTU to 1400
and brings it up. It gets no address. Connect it to the data network by a bridge, in the network
namespace of the UPF:

```bash
ip link add br0 type bridge && ip link set br0 up
ip link set eth1 master br0      # the interface to the data network
ip tuntap add dev tap0 mode tap  # before the UPF starts, so that it stays in the bridge
ip link set tap0 master br0
```

- A frame may carry 1400 octets after its header and VLAN tags, as an IP packet on N6. Hosts in
  the data network need an MTU of at most 1400 too: there is no fragmentation for Ethernet, and
  larger frames are dropped as `oversize`.
- The UPF needs `/dev/net/tun`, `NET_ADMIN` and the `ip` command, as for its TUN device. The UPF
  of the compose files, of `k8s/manifests`, which the EKS, kind and OpenShift profiles use, and of
  the Helm chart has them where it has a data plane. With `--no-dataplane` (the control-plane-only
  profiles, and the phases `p1` and `p1b` on OpenShift) there are no Ethernet sessions.
- None of these files connects the pod or container to a second network. That is for the
  deployment to add, for instance with a network attachment for `eth1`.

**Forwarding.**

- The UPF learns which MAC address is behind which session, or behind N6, from the source of
  each frame, for each VLAN on its own (C-TAG and S-TAG).
- A frame for a known address goes there, also from one session to another. One for a broadcast,
  multicast or unknown address goes to N6 and to the other sessions of its VLAN. A session is in
  a VLAN when one of its downlink filters names it, or when its UE uses it. Frames without a tag
  go to all sessions.
- A broadcast from N6 also goes to the sessions of idle UEs, where it is buffered. So an ARP
  request or a Neighbor Solicitation of the data network can raise a Downlink Data Report, and
  with it paging, for every idle UE of the network instance. The UPF can answer in the place of
  the devices, see below. Beside that, keep the broadcast domain small, or filter such frames
  before the TAP device. `--ethernet-max-floods` limits them, ten times its
  value for N6.
- The rules of a session come first: only a frame that its PDRs, QERs and FARs let through is
  learned from, and only one that goes somewhere is counted in its URRs.
- Frames to the addresses 01-80-C2-00-00-00 to -0F (spanning tree, LLDP, IEEE 802.1X) are not
  forwarded, as by any bridge (IEEE 802.1Q §8.6.3).
- VLAN tags go through as they are. A rule that is to add or to remove one is refused.

**ARP requests and Neighbour Solicitations** (#3554, TS 23.501 §5.6.10.2). When the SMF asks for
it with the Proxying IE (`arp_proxy` and `nd_proxy` in
[`smf.ethernet`](./smf.md#ethernet-sessions-smfethernet), both off by default), the UPF answers an
ARP request, or an IPv6 Neighbour Solicitation, in the place of the device that has the address.
The request then goes to nobody else, and no idle UE is paged for it.

- This is for requests that a session with the IE sends, and for those that would go to one, from
  N6 or from another session. A host behind N6 answers a request from N6 itself; such a request
  still goes to the sessions too.
- The UPF learns the IPv4 address of a device from its ARP packets: from one that went to all
  devices, or from the reply to a request that did. It is known for `--ethernet-ageing-secs` after
  the last ARP packet of the device, and only as long as the MAC address is. For an address that is
  not known, the request is forwarded as any broadcast.
- An address is known in the VLAN and the network instance where it was seen.
- When two devices have the same address, requests for it are forwarded until the older entry is
  too old. A probe (sender 0.0.0.0) and an announcement (RFC 5227) are always forwarded, so that
  devices can notice a conflict. So is a request whose sender uses an address that another device
  has.
- For IPv6 (RFC 4861) the address of a device is known only from its reply, an advertisement with
  the Solicited flag, to a solicitation that went to all: no device objects when another one says
  in some other message that it has its address. Such a message can still make two devices of one.
  Duplicate Address Detection (source `::`), a solicitation to one device alone, and an
  advertisement to all nodes are always forwarded. A message without a hop limit of 255, a right
  checksum and code 0 teaches nothing and gets no answer. The answer repeats the Router flag of the
  device and has no Override flag, so an answer of the device itself counts more.
- One session has at most `--ethernet-max-addresses` IPv4 addresses, and four times as many IPv6
  addresses, because a device has several. N6 has 16384 and 65536.
- An ARP packet proves nothing about who has an address, here as in any LAN. A UE can say that it
  has the address of another device. It gets the frames for it only while the other device is not
  known, and until that one sends an ARP request: then two have the address, as above.
  The same holds for a Neighbour Solicitation.

**Which addresses a UE may use.**

- By default any, as TS 23.501 has it, and an address moves to where it is used, so that a
  device can go from one UE to another. A UE can then also take the address of another UE or of
  the gateway, for as long as its owner does not send.
- When all uplink PDRs of a session have filters with MAC addresses, these are its allowed ones.
  The UPF drops frames from others, and gives an allowed address to no other session.
- `--ethernet-pin-addresses true` keeps each address where it was first seen. A device that
  changes the UE is then out of reach until its address is too old.

**Metrics.** They are there with Ethernet only, and have no addresses:
`upf_ethernet_addresses`, `upf_ethernet_address_moves_total`,
`upf_ethernet_flooded_frames_total`, `upf_ethernet_arp_addresses` and
`upf_ethernet_nd_addresses` (the IPv4 and IPv6 addresses that are known),
`upf_ethernet_arp_answers_total` and `upf_ethernet_nd_answers_total`, for each network instance,
and these reasons of
`upf_dataplane_dropped_packets_by_reason_total`:

| Reason | The frame |
|---|---|
| `eth_malformed` | is cut off, has a group address as its source, or is for a reserved address |
| `eth_source_taken` | is from an address that another session is allowed, or that is pinned elsewhere |
| `eth_address_limit` | has one more source address than `--ethernet-max-addresses` |
| `eth_move_limit` | has one more moved address than `--ethernet-max-moves` |
| `eth_flood_limit` | is one more than `--ethernet-max-floods` |
| `eth_no_port` | is for an address behind the interface it came from, or for no other interface |

**Reports of MAC addresses** (TS 29.244 §5.13.5). With a URR that has the reporting trigger MACAR
and belongs to an uplink PDR, the SMF gets the source addresses that the UE uses, each with its
VLAN tags.

- The check runs each second: the first report has the addresses that are known by then, and each
  one after it all that changed in that second. A report has at most 64 addresses, and the next
  one the others.
- With the Ethernet Inactivity Timer, an address that the UE does not use for longer is reported
  as removed, also when the UPF has forgotten it (`--ethernet-ageing-secs`) or another session
  uses it by then. The shortest time is 2 s; 0 means no timer. Without the timer no address is
  reported as removed.
- The SMF is told of at most four times `--ethernet-max-addresses` addresses of a session at a
  time. With one more, the address that was not used for the longest time counts as removed.
- What is in a report that the SMF refuses or does not answer is reported again after 10 s, unless
  the SMF finds fault with the message itself.
- The addresses go to the SMF and into no log.

**What the SMF sees.** With a TAP device the UPF sets MACD in the Packet Inspection
functionality of its association (TS 29.244 §8.2.250). A session for a network instance without
a TAP device is refused with cause 76, Service not supported. Without `--ethernet-tap` all is as
in earlier releases: MACD is not set, a PDR for Ethernet is refused with cause 73, and MACAR has no
effect. The Proxying IE is applied in an Ethernet PDU session (#3554).

No Ethernet Packet Filter can name Neighbour Solicitations, so TS 29.244 §5.13.3 has the SMF name
them by an Application ID. This UPF knows one, in the PDI of a PDR for Ethernet, alone or with
Ethernet Packet Filters: `ipv6-neighbour-solicitation`, for the frames with Ethertype 0x86DD, IPv6
Next Header 58 and ICMPv6 type 135. An SMF of another vendor can use it with a FAR that has the INS
flag of the Proxying IE. Any other Application ID is refused with cause 73.

## Coming from Open5GS

These keys of an Open5GS `upf.yaml` have no effect here. Use the flags:

| There | Here |
|---|---|
| `upf.pfcp.server` | `--pfcp-addr`, `--pfcp-port` |
| `upf.gtpu.server` | `--gtpu-addr`, `--gtpu-port` |
| `upf.session` | `--tun-ifname`, `--tun-ip`, `--tun-prefix` (one IPv4 subnet) and `--ue-ipv6-subnets` |
| `upf.metrics.server` | `UPF_METRICS_PORT` |
| `global.max` | `--max-sessions` |
