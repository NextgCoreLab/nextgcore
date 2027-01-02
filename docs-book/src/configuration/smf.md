# SMF Configuration

The SMF (Session Management Function, `nextgcore-smfd`) handles PDU session management over N4 (PFCP to UPF), N7 (PCF), N10 (UDM), N11 (AMF), and S5/S8 GTP-C in EPC mode.

The config file path is resolved in this order: the `-c`/`--config` CLI argument, then the `SMF_CONFIG` environment variable, then `/etc/nextgcore/smf.yaml`. Without the file the SMF starts with the defaults. A file that does not parse stops the start.

## Example (`docker/rust/configs/5gc/smf.yaml`)

The shipped file without its comments:

```yaml
logger:
  level: info

global:
  max:
    ue: 1024

smf:
  sbi:
    server:
      - address: 172.23.0.4
        port: 7777
    client:
      nrf:
        - uri: https://172.23.0.10:7777
  gtpc:
    server:
      - address: 172.23.0.4
  gtpu:
    server:
      - address: 172.23.0.4
  session:
    - subnet: 10.45.0.0/16
      gateway: 10.45.0.1
    - subnet: 2001:db8:cafe::/48
      gateway: 2001:db8:cafe::1
  dns:
    - 8.8.8.8
    - 8.8.4.4
    - 2001:4860:4860::8888
    - 2001:4860:4860::8844
  mtu: 1400
```

## Parsed parameters

The typed loader (`SmfYaml`/`SmfConfig` in `src/bins/nextgcore-smfd/src/main.rs`) deserializes `smf.sbi`, `smf.gtpc`, `smf.gtpu`, `smf.dns` and `smf.mtu`, and the sections with a chapter of their own below. Of the servers and NRFs only the **first** entry is used.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `smf.sbi.server[0].address` | string | `127.0.0.1` | Bind address for the SBI HTTP/2 server. |
| `smf.sbi.server[0].port` | u16 | `7777` | SBI server port. The callback base URI and the NRF NFProfile use the advertised host: `NEXTGCORE_SBI_ADVERTISE`, else `smf.sbi.server[0].advertise`, else the address when it is not a wildcard (#1322). With a wildcard and nothing to advertise (and no `SMF_SBI_ADVERTISE_URI`), smfd refuses to start; it used to swap in `127.0.0.1`, and passed `::` through. |
| `smf.sbi.client.nrf[0].uri` | string | none | NRF base URI; seeded into the SBI context for NF registration. Without it the SMF operates NRF-less. |
| `smf.gtpc.server[0].address` / `.port` | string / u16 | unset / `2123` | S5/S8 GTPv2-C bind address for the PGW-C role (#52). Unset leaves the PGW-C role unbound; a second entry is named in a warning and ignored. The EPC compose runs a dedicated smfd as PGW-C with `docker/rust/configs/epc/pgwc.yaml`. |
| `smf.dns` | list of strings | none | DNS servers signalled to the UE in the Establishment Accept's ePCO. A UE is told the servers of the IP versions its session has: IPv4 ones in container 000DH, IPv6 ones in 0003H and in the Router Advertisement (its first three). With an EASDF DNS context the address of the EASDF comes first (#3059). A UE in EPS gets those that it asked for in its PCO or extended PCO (#3775). |
| `smf.gtpu.server[0].address` | IPv4 address | none | Where the UPFs send what is for the SMF itself, UDP port 2152. Read only when [IPv6](#pdu-session-types-smfpdu_session_types) is on. |
| `smf.mtu` | u16 | none | IPv4 link MTU signalled in the same ePCO. A session with IPv6 is told it in the Router Advertisement too, from 1280 on. An [Ethernet session](#ethernet-sessions-smfethernet) is told 22 octets less, as the MTU of the payload of its frames. A UE in EPS gets it when it asks in its PCO or extended PCO (#3775). |
| `smf.policy.pcc_sdf_enforcement` | bool | `true` | Enforce PCF PCC rules as SDF PDRs, downlink and uplink, and per-rule QERs at the UPF (#2315, #2665). A rule whose 5QI, ARP or other binding parameter is not that of the default QoS flow gets a QoS flow, which the UPF, the NG-RAN and the UE are told of; rules with the same parameters share it. A UE can ask for a QoS rule, change it and delete it; the PCF decides (#2740). On by default since #2507; `false` accepts the rules and enforces none. Only standardised 5QIs are supported: a rule with another one is not enforced (WARN, and reported to the PCF). Logged at startup (`smf.policy.pcc_sdf_enforcement=<bool>`). Failure counter: `smf_pcc_sdf_rule_failures_total{op,reason}`. A rule whose `flowStatus` closes a gate is always installed, and the UPF drops its packets in that direction (#2877). If its other direction can be bound to no QoS flow, the rule is reported `INACTIVE` (`NO_QOS_FLOW_BOUND`). With this on, smfd also reports the rules a PCF asks about with `SUCC_RES_ALLO` as `ACTIVE` once the UPF has them (#3155). |
| `smf.policy.transport_marking` | list | empty | DSCP of the GTP-U packets of a QoS flow, sent to the UPF as Transport Level Marking (TS 29.244 §5.4.13, #2757). Each entry has `five_qi`, `dscp` (0 to 63) and, optionally, `arp_priority_level_max` (1 to 15: only flows with this ARP priority level or a lower number). The first entry that fits is used, then the standard one: 46 for 5QI 1, 65, 82, 83, 85 to 88; 34 for 2, 84, 89, 90; 26 for 3, 66; 24 for 4; 18 for 6; 10 for 7; 0 for 5, 8, 9. For any other 5QI none is sent and upfd uses its `--default-dscp`. An invalid entry stops the start. |
| `smf.policy.revalidation_lead_seconds` | integer | `10` | How long before its `revalidationTime` the PCF is asked for the policy again, when it provisioned the trigger `RE_TIMEOUT` (TS 29.512 §4.2.4.3, #2727). A time that is nearer than twice this is asked for halfway. Each session asks up to the same time again earlier, at random, and at most 32 requests are open at a time, so that many sessions with one time do not ask at once. Align it with the PCF: from then on it should answer with the policy for after that time. The time is in the state file; one that passed while smfd was down is asked for at the start. |
| `smf.policy.no_pcf_listed` | `reject` or `local_policy` | `reject` | What a PDU session gets when the NRF answers and lists no PCF for its S-NSSAI, DNN and SUPI (#2726). `reject`: it is refused (504, 5GSM cause #38). `local_policy`: it gets the policy of this SMF, for a network without dynamic PCC. An NRF that does not answer is a failure with both: the PCFs from its earlier answers are used while they are valid, and without any the session is refused. With neither `PCF_URI` nor an NRF the local policy applies always. |
| `smf.policy.gbr_default_flows` | list | empty | A GBR default QoS flow for the PDU sessions of a DNN that have no PCF (TS 23.501 §5.7.2.7, #2741). Each entry has `dnn`, `five_qi` (a standardised GBR one, for example 87 to 90 for XR), `gfbr_ul`, `gfbr_dl`, `mfbr_ul`, `mfbr_dl` (such as `10 Mbps`) and, optionally, `arp_priority_level` (else the subscribed one). It comes before the subscribed 5QI, which is never a GBR one. With a PCF the PCF's default QoS applies and this is not used. Such a session gets no EPS bearer ID, so it does not move to EPS. An invalid entry, or two for one DNN, stops the start. |
| `smf.policy.eps_bearers_per_session` | integer, 1 to 11 | `4` | How many EPS bearers a PDU session gets when it moves to EPS, the one of its default QoS flow included (#3801). With the interworking with N26 the AMF assigns their identities in 5GS; without N26 the SMF asks the MME for each of them after the move. A UE has 11 for all its sessions. When a session has more QoS flows, the GBR ones come first, then those with the lowest ARP priority level value; a flow that comes later can take the bearer of a less important one, also in EPS (#3805). In EPS a flow without a bearer goes on over the default bearer, with the gates and bit rate limits of its rules, but without a guaranteed bit rate there. Each one is logged and counted in `smf_eps_flows_without_bearer_total`. The AMF can take the identity of a bearer back for a more important flow of another session (#3807): the QoS flow stays, and when it is that of the default flow, the session does not move to EPS with N26 any more. `1` gives the default bearer only. A value out of range stops the start. |
| `smf.ims` | list | empty | The P-CSCF addresses that a UE is told, by DNN, see [P-CSCF addresses](#p-cscf-addresses-smfims) (#3866). |
| `smf.emergency_dnns` | list of DNNs | `[sos]` | The APNs of emergency services, by which a PDN connection in EPS is known as an emergency one, see [Secondary authentication](#secondary-authentication-smfsecondary_authentication). |
| `smf.sbi.oauth2.require` | bool | `false` | Opt-in SBI OAuth2 enforcement (TS 33.501 §13.4.1, TS 29.510 §5.4.2, per code comments). Read by a separate generic YAML scan: true if *any* top-level section sets it, or if `NEXTGCORE_SBI_OAUTH2_REQUIRE=1/true/yes`. With no NRF URI configured the producer side fails closed (503). |
| `smf.udm_restoration` | object | see [Restoration at the UDM](#restoration-at-the-udm-smfudm_restoration) | How fast the PDU sessions are registered again at the UDM after a data loss (#3567). An unknown key, or a value that cannot work, stops the start. |

### Sections without a chapter of their own

- **`global.max.ue`**: the number of UEs with a session, default `1024`, see [Limits](#limits-3258).
- **`logger.level`**: the log level, else `info`; `RUST_LOG`, when set, overrides it (#691).
- **`smf.intermediate_upf`**: a UPF on N9 between the NG-RAN and the anchor UPF (TS 23.502 §4.3.5.4, #2208). `pfcp` is its PFCP endpoint, `address`, `address:port` or a host name. `dnns` are the DNNs whose sessions go through it; without it all do. One such UPF serves all these sessions; it is not chosen by location and not changed during a session.
- **`smf.pcc_rules[]`**: PCC rules of the PGW-C itself, each for a dedicated EPS bearer that is set up with the PDN connection (#619). An example is in `docker/rust/configs/epc/pgwc.yaml`.
  - `name`; `apn`, without it for every APN; `qci`.
  - `arp`: `priority_level`, `pre_emption_capability` (`false`) and `pre_emption_vulnerability` (`true`). Without `arp` the priority level is 8.
  - `mbr` and `gbr`, each with `uplink` and `downlink` in bit/s. They are for a GBR QCI. With a standardized non-GBR QCI they are ignored, with a warning.
  - `flows[]`: `direction` (`downlink`, `uplink` or `bidirectional`) and `description`, a flow description of TS 29.212 as seen in the downlink, such as `permit out 17 from any 5004 to assigned`.
- **`smf.n6_delay_measurement`**: the delay measurement on N6 that the SMF asks the UPFs for (TS 29.244 §5.33.8.2, #1502). The UPF has to run with `--n6-delay-measurement`. An unknown key, or values that do not fit, stop the start.
  - `endpoints[]`: `address` (IPv4 or IPv6) and `port`; without a port the UPF uses 862. At least one.
  - `reporting`: a list of `immediate`, `periodic` and `event`. The last two exclude each other.
  - `period`: seconds between two reports, needed for `periodic` and only allowed there.
  - `thresholds` (`average`, `minimum`, `maximum`, one-way delay in ms) and `minimum_wait_time` (seconds between two reports), only for `event`.
  - `network_instance`: the one through which the UPF reaches the endpoints. `protocol`: only `stamp`, which is also the default.

## Environment variables

The N4/PFCP endpoints are configured by environment variables; there is no `smf.pfcp` section:

| Variable | Default | Description |
|---|---|---|
| `SMF_CONFIG` | `/etc/nextgcore/smf.yaml` | Config file path (overridden by `-c`/`--config`). |
| `SMF_PFCP_ADDR` / `SMF_PFCP_PORT` | `127.0.0.1` (loopback, #1308) / `8805` | N4 PFCP bind address (single socket; sequence-number matching per TS 29.244 §7.2.1). An IPv4 address. When it is a specified address and nothing below overrides it, it is also the PFCP Node ID and the CP F-SEID address. |
| `SMF_PFCP_NODE_ID` | the bind address when specified, else the F-SEID address | The PFCP Node ID (TS 29.244 §5.8.1, §8.2.38): an IPv4 address or an FQDN. It must stay the same across restarts, or the UPF sees a different CP function and does not keep its sessions; on k8s use the SMF's Service FQDN. The SMF logs a warning when it has to derive the Node ID from a wildcard bind. |
| `SMF_PFCP_ADVERTISE_ADDR` | the bind address when specified, else an IPv4 Node ID, else the local address routed toward the first UPF | The IPv4 address in every CP F-SEID (TS 29.244 §8.2.37), which the UPF sends Session Report Requests to. On k8s, the pod IP. The SMF refuses to start when it can find no routable address rather than signal `0.0.0.0`. |
| `UPF_PFCP_ADDR` / `UPF_PFCP_PORT` | `127.0.0.1` / `8805` | UPF N4 peer(s), comma-separated. Each entry is an IP, `IP:port`, or a hostname (`host` or `host:port`); a hostname is re-resolved on every Association Setup attempt, so a UPF that moves to a new IP is re-associated. |
| `SMF_PFCP_RELEASE_ON_SHUTDOWN` | unset | Whether a graceful shutdown sends PFCP Association Release. Unset: released unless durable state (`--state-file` / `NEXTGCORE_SMF_STATE_FILE`) is armed. Without durable state the next SMF knows none of the sessions, so the UPF deletes them rather than keep them orphaned (#718). With durable state the association is kept, and the next SMF asks the UPF to retain the restored sessions (PFCP Session Retention Information, TS 29.244 §6.2.6.2); EPC PDN connections are not durable, so they are deleted at the PGW-U and toward the SGW first. `true` or `false` overrides either way. Without durable state an SMF that is killed (SIGKILL, OOM, node loss) cannot tell any UE: the next SMF knows none of the sessions, and the UPF deletes them when it associates. The same happens when a durable SMF is replaced by one without its state file. The AMF finds out at each session's next exchange with the SMF, which answers 404 CONTEXT_NOT_FOUND and names itself in a `3gpp-Sbi-Producer-Id` header, as it does on every Nsmf_PDUSession answer. The AMF trusts the 404 only from the session's own SMF instance (#2312), or, for a session with no recorded instance, only from the AMF's configured `SMF_SBI_ADDR` target; an SMF from before #2312 names no producer, so upgrade the SMF before the AMF. The check assumes the SMF instance ID (`NEXTGCORE_SMF_INSTANCE_ID`) is unique in the network and kept across restarts (#2331): each shipped stack and EKS namespace runs its SMF under its own, and a restarted SMF without durable state releases its predecessor's sessions only under the same, pinned ID. An unpinned SMF generates a new ID at each start, so its 404s name another instance and the sessions are kept as failed re-activations; since #2330 that holds for an SMF reached through `SMF_SBI_ADDR` without an NRF too. The AMF then releases the session locally, and the next Service Accept or Registration Accept carries a PDU session status IE without it, so the UE releases it too (#2309). Only durable state, or TS 23.527 SMF restoration, keeps the sessions. A graceful shutdown deregisters from the NRF and refuses new SM contexts (500 `NF_FAILOVER`) before it releases anything. |
| `SMF_SHUTDOWN_BUDGET_SECS` | `43` | The one deadline a graceful shutdown runs against, from the signal: NFDeregister, the releases, the S5/S8 drain and the SBI server stop all fit inside it. Clamped to 30-3600 s with a warning. Keep it 2 s under the termination grace period; the shipped manifests do, and the Helm chart derives it from `smf.terminationGracePeriodSeconds` and refuses a grace period under 32 s. See "Termination grace period" below. |
| `SMF_UP_PATH_FAILURE_HOLD_SECS` | `120` | How long sessions toward a GTP-U peer that a UPF reported failed are kept (deactivated, downlink buffered) before they are released: the operator maximum path failure duration of TS 23.007 §20.3.1. `0` releases them at once; at most 3600. See [User plane path failure](#user-plane-path-failure-994). |
| `SMF_N4_DELETION_ADDRESS_HOLD_SECS` | unset (no limit) | After how many seconds without an association with the UPF the UE address of a released session is given out again although the UPF has not confirmed the PFCP Session Deletion. `0` is no limit too. See [Unconfirmed session deletions](#unconfirmed-session-deletions-2658). |
| `SMF_SBI_ADVERTISE_URI` | `{scheme of the listener}://{advertised host}:{port}` | Externally reachable base URI of every callback URI and of the `Location` of an SM context, taken as it is. The scheme is `https` under the `production` SBI profile. One naming no host or a wildcard host refuses startup (#1322). |
| `SMF_NETWORK_PAGING_GUARD_SECS` | `60` | How long the SMF waits on a network-triggered paging (TS 23.502 §4.2.3.3, #1631) that the AMF never reports on before it takes the paging as unanswered: the session goes back to DEACTIVATED and the next Downlink Data Report pages again. While a paging is in progress, a report pages again only for a higher ARP priority. Set it above the AMF's whole paging window, T3513 × (retransmissions + 1): amfd's defaults (`AMF_T3513_SECS` 5, four retransmissions) give 25 s. A shorter guard lets the SMF page again while the AMF is still paging. |
| `SMF_PAGING_TEMP_REJECT_GUARD_SECS` | `20` | How long the SMF waits for a message from an AMF after the AMF has refused a paging for the moment, because the UE is being registered or handed over (TS 23.502 §4.2.3.3 step 3b, #1706). |
| `SMF_QOS_AFTER_HANDOVER_SECS` | `5` | How long the target of a handover has to say that it cannot keep the QoS of a GBR flow either. Without that the PCF is told that the flow is guaranteed again (TS 23.501 §5.7.2.4.1a, #3156). |
| `SMF_UE_UNREACHABLE_UPF_POLICY` | `refrain` | TS 23.502 §4.2.3.3 step 3c policy toward the UPF once the AMF reports the UE unreachable (504 `UE_NOT_REACHABLE`, or `UE_NOT_REACHABLE_FOR_SESSION` for one non-3GPP session), #1707. While the UE is recorded unreachable, a Downlink Data Report pages nothing (step 3a), and the SMF subscribes at the AMF to `REACHABILITY_REPORT` ("UE Reachable for DL Traffic"). The values are:<br>- `refrain`: no N4 change.<br>- `stop-notifications`: the downlink FAR buffers without NOCP.<br>- `discard` or `stop-notifications-and-discard`: the FAR drops. Both are one Apply Action, because NOCP needs BUFF (TS 29.244 §8.2.26).<br><br>A REACHABLE report, the UE's user-plane activation, or the hold below ends the record. Ending it re-arms the FAR to BUFF\|NOCP and deletes the subscription. Any other value is read as `refrain`.<br><br>The FAR policy applies only to the session whose paging the AMF refused. A 504 records the whole UE, so its other sessions page nothing either (step 3a), but their FARs stay BUFF\|NOCP: under `discard`, their buffered data is not discarded.<br><br>A `UE_NOT_REACHABLE_FOR_SESSION` record ends at once against an AMF that sends the immediate REACHABLE report (TS 29.518 §5.3.1). REACHABILITY_REPORT is not per access, so a UE reachable over 3GPP is reported REACHABLE, and the next Downlink Data Report repeats the cycle. amfd never sends that cause.<br><br>**A non-allowed area (#3543).** A transfer refused with 403 `UE_IN_NON_ALLOWED_AREA` makes a record too. It holds the paging of the UE's sessions but for an emergency one, and session modifications wait as well. The subscription is for "UE Reachability Status Change".<br><br>After a REACHABLE report the SMF pages the UE for each session with downlink data at the UPF, not before 5 s after the refusal.<br><br>**Extended buffering (TS 23.502 §4.2.3.3, #3241).** When the UPF supports it (feature DBDM) and the policy is not `discard`, the SMF tells the AMF so in the transfer (`extBufSupport`). An AMF that answers with an Estimated Maximum Wait time (`maxWaitingTime`), at once or after a paging that failed, has the UPF of that session buffer for this time and 10 seconds more, in the place of the policy above. When the time is over or the UE is reachable the SMF stops it, the UPF reports what it holds, and the UE is paged. The time comes only from an AMF that sends it: the AMF of this project does not yet (#3632), and then nothing changes. |
| `SMF_UE_UNREACHABLE_HOLD_SECS` | `3600` | How long an unreachable record holds with no reachability report (#1707). This bounds the record when an AMF loses the subscription; the subscription's `expiry` is the same. With an Estimated Maximum Wait time from the AMF the record ends after that time, if it is shorter (#3241). |
| `UDM_SBI_ADDR` / `UDM_SBI_PORT` | unset / `7777` | UDM address for `Nudm_SDM_Get(smf-select-data)`, used only to resolve the **subscribed default DNN** (#204). Tried **after** NRF discovery, so it is the fallback for a deployment with no NRF. Not used with `NEXTGCORE_SBI_SCP_DISCOVERY=scp`: the SCP then finds the UDM ([Discovery by the SCP](overview.md#discovery-by-the-scp)). With neither available, a `SmContextCreateData` carrying no `dnn` is refused with `500 SYSTEM_FAILURE` (`504 PEER_NOT_RESPONDING` when the UDM does not answer). |
| `NRF_URI` | unset | NRF URI, used when the YAML names none. |
| `PCF_URI` / `NSACF_URI` | unset | PCF / NSACF endpoint, tried before NRF discovery. With no NSACF configured or discoverable, slice admission control is skipped. See [NSAC service area](#nsac-service-area-3008) for a network with several NSACFs for one slice. |
| `SMF_METRICS_PORT` | `9090` | Prometheus endpoint port: the shared families, the PDU session establishment counters (#1368) and the SMF gauges; see the Observability chapter. |
| `NEXTGCORE_METRICS_BIND` | `127.0.0.1` | Host the unauthenticated `/metrics` listener binds to (#837). The compose files and manifests set `0.0.0.0` inside the private container/pod network. |
| `SMF_UDM` | off | `1`/`true` turns on the UDM interaction of TS 23.502 §4.3.2.2.1 step 4 (UECM registration, SM-data subscription, #79). Off by default because the E2E harness has no conformant UDM. With it on, the `sm-data` entry used is the one for the session's own S-NSSAI, its SD compared in either case (TS 29.571 §5.4.4.2; FFFFFF is no SD). When the UDM answers only with entries for other slices, the create is refused 403 `SNSSAI_DENIED` with 5GSM cause #70 (#1878). Before #1878 it took the first entry, so the session got another slice's AMBR and 5QI. Since #2731 a session needs a subscription: without one for the DNN or `*` the create is refused 403 `DNN_DENIED` (#27), for a subscriber the UDM does not know `SUBSCRIPTION_DENIED` (#33), without an IPv4 session type `PDUTYPE_DENIED` (#28 or #51), without the SSC mode `SSC_DENIED` (#68), and with a UDM that cannot be reached or read 500 `SYSTEM_FAILURE` (#38). A subscriber the operator bars (`odbPacketServices`, #2973) is refused 403 `SUBSCRIPTION_DENIED` with #8, and a bar set later releases the sessions with #8; `ROAMER_ACCESS_VPLMN_AP` does so only in a network that is not the subscriber's own, and `ROAMER_ACCESS_HPLMN_AP` has no effect, as this SMF has no home-routed sessions. Emergency sessions are not checked. A session that moves from EPS over N26 is registered, and subscribes to its data, when the move is complete; the move does not wait for the UDM (#3584). |
| `SMF_EPS_INTERWORKING` | off | `1`/`true` makes an establishing PDU session request an EPS Bearer Identity from the AMF and send Mapped EPS bearer contexts to the UE, so the session can later move to the EPC (#117). For the move, the AMF passes the PDN Connection IE of TS 29.274 from this SMF to the MME (#2736). It names the address of `smf.gtpc.server` as that of the PGW-C, so that must be set, to an address that the SGW reaches; without it the session is refused 403 `TARGET_MME_CAPABILITY` and stays in 5GS. When the network releases a session that is in EPS (the PCF, the AMF, the UDM, the end of a quota, a lost UPF), the SGW-C gets a Delete Bearer Request, with the cause "Reactivation requested" where a UE in 5GS would get #39 (#3760). A release that comes during a move waits for its end, for 10 s at most. When the Session-AMBR or the default QoS of a session in EPS changes, the SGW-C gets an Update Bearer Request for the default bearer, for the MME (#3799). An MME that refuses it, or does not answer, does not end the session: the UPF has the new values, and the log says that the MME keeps the old ones. After a temporary refusal (causes 110 and 123) the SMF asks again every 5 s, five times in all, and then with the next Modify Bearer Request. When the PCC rules of a session in EPS change, the dedicated bearers of its QoS flows follow (#3805): the SGW-C gets a Create, an Update or a Delete Bearer Request for each bearer that differs, one after the other, and of many changes in a short time only the last state. A new bearer or a change that is refused for good is asked for again only when the rules want something else, or when another SGW takes the session: until then the packets of a flow without a bearer go over the default bearer, and the UPF enforces the new rules. A bearer whose last rule has gone ends also when the MME refuses that. A change during a move is told after it, in the system where the session is then; back in 5GS, the UE and the NG-RAN get what has changed in the meantime. After a restart the SMF does not know which sessions are in EPS; the SGW-C learns of the restart by the Recovery IE. |
| `SMF_IWK_SNSSAI` | SST `1` | S-NSSAI (`sst` or `sst:sd`, SD six hex digits) the PGW-C+SMF assigns to a PDN connection that can move to 5GS (#475). |
| `SMF_PGW_FQDN` | unset | PGW-C+SMF FQDN registered with the UDM; blank is treated as unset. |
| `SMF_INDIRECT_FORWARDING_TIMER_MS` | `3000` | How long the UPF keeps EPS→5GS indirect data-forwarding tunnels after the handover executes. |
| `SMF_N2_INDIRECT_FORWARDING` | on | `off`, `0`, `false` or `no`: the UPF does not forward data between two gNBs at an N2 handover without a direct path between them. The SMF then says that data forwarding is not possible (TS 23.502 §4.9.1.3.2 step 7, #982). |
| `SMF_URR_VOLUME_THRESHOLD` / `SMF_URR_TIME_THRESHOLD` / `SMF_URR_MEASUREMENT_PERIOD` | `1073741824` bytes / `3600` s / `3600` s | After which volume, which time and at which interval the UPF reports the usage of a session. They do not limit it. |
| `SMF_URR_VOLUME_QUOTA` / `SMF_URR_TIME_QUOTA` | unset | Volume in bytes and time in seconds after which the UPF stops the traffic of a session. Unset: no limit. `0` or a value that is not a number is ignored with a warning. |
| `SMF_GN_ADDR` | `127.0.0.1` | GGSN address this SMF puts in Gn Create/Update PDP Context Responses (GTPv1 interworking). |
| `SMF_EASDF` / `SMF_EASDF_EDGE_FQDN` | off / unset | `1`/`true` enables the EASDF DNS-context leg (TS 23.501 §5.6.7, #114); `SMF_EASDF_EDGE_FQDN` lists the FQDN patterns (e.g. `*.edge.example.com`) to steer. Enabled with no pattern logs a warning and steers nothing. `*.example.com` takes the names below `example.com`; any other pattern takes only itself. With several EASDFs the SMF takes one that serves the slice and DNN of the session, by the priority and capacity in the NRF; after a failure, or 2 s without an answer, it asks the next one, three at most (#3060); the session keeps it, also in the state file, and its DNS context is deleted there (#3050). The DNS context and the reports have the bodies of TS 29.556 (#3326): an easdfd from before #3356 refuses it, so update the EASDF first. The address in the EASDF's answer (`easdfIpv4Addr`) is the UE's first DNS server, before `smf.dns` (#3059); if the EASDF gives none, there is a warning and the UE gets `smf.dns` alone. Under the `production` SBI profile the SMF dials the EASDF (and the NRF for its discovery) over https with its client certificate (#1648), which easdfd serves under the same profile (#1677). With OAuth2 enforcement on, the DNS-context requests carry the NRF-issued token. Each DNS context is given its own report URI, `{apiRoot}/nsmf-callback/v1/{smContextRef}/easdf-dns-report/{token}` (#1518). An OAuth2-required listener admits the EASDF's token-less report on that token, and the report is applied only to that session's own DNS context. The old `nsmf-pdusession/v1/easdf-dns-reports` route is served only for DNS contexts created before #1518. |
| `REDCAP_SESS_AMBR_DL_BPS` / `_UL_BPS` | `150000000` / `50000000` | The most that the Session-AMBR of a RedCap UE is, in bit/s, downlink and uplink: at the establishment, and at each later decision of the PCF or change of the subscription. |
| `NEXTGCORE_SBI_OAUTH2_REQUIRE` | unset | `1`/`true`/`yes` forces OAuth2 enforcement, taking precedence over the YAML knob. |
| `NEXTGCORE_SMF_INSTANCE_ID` | generated at each start | The SMF's nfInstanceId (`NEXTGCORE_NF_INSTANCE_ID` takes precedence; smfd has no flag or YAML key for it). A pinned value must be a UUID version 4 (TS 29.571 §5.3.2): smfd refuses to start on one that is not, and names the variable (#2331). Pin it, unique in the network and the same across restarts: an AMF releases a session its SMF lost only on a 404 whose `3gpp-Sbi-Producer-Id` names the session's SMF instance (#2312). |
| `NEXTGCORE_SMF_STATE_FILE` | unset | The [state file](#state-file): PFCP sessions, policy bindings, IPv4-pool allocations (#191). Read only when `--state-file` is absent — the flag wins; an empty value is treated as unset. With neither set the SMF is memory-only, which is the shipped default. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | none | No effect: no exporter is built in (#2932). |

**Who may talk to the SMF on N4 (#971).** A datagram is handled as a UPF's only when it comes from a configured or associated UPF: from its exact endpoint, or, for a request, from any port of its address or any of its other addresses (TS 29.244 §4.2.2, §5.8.1; the Node ID's address, or what its FQDN or configured hostname resolves to, learnt at each Association Setup). A response is accepted only from the exact endpoint its request went to (§4.2.3). From any other host:
- a Heartbeat Request is answered with the SMF's own Recovery Time Stamp, and nothing is taken from it (TS 23.007 §19A);
- an Association Setup Request is dropped, because UP-initiated setup (§6.2.6.3.2) is not implemented;
- any other request (Association Update or Release, Node Report, Session Set Deletion, Session Report) is refused with cause 72, "No established PFCP Association" (§8.2.1);
- a response is dropped.

A UPF may report only on its own sessions. A Session Report for a SEID this SMF does not hold, or for a session served by another UPF, gets cause 65. A session restored from durable state belongs to the default UPF.

Every refused datagram increments `smf_pfcp_unauthorized_messages_total`. This is one unlabelled counter, so it adds no series per sender. Each one is logged at DEBUG, with at most one WARN summary every 10 s, so a forged-sender flood does not fill the log. An on-path attacker that spoofs a UPF's source address is that UPF as far as PFCP can tell: protect N4 at the transport (a private network, or IPsec, TS 33.501 §9.9).

**One SMF instance at a time.** Every SMF pod signals the same PFCP Node ID, and a UPF keeps one association per Node ID (TS 29.244 §6.2.6.2.2). A second instance replaces the first one's association and deletes its sessions. The k8s and Helm Deployments therefore use `strategy: Recreate`, and the chart refuses `smf.replicas > 1`. `Recreate` covers rollouts only. `kubectl delete pod` and a node drain create the replacement while the old pod is still terminating, so the two overlap for the termination grace period. Without durable state that is harmless: the old pod is releasing, and its UEs get #39. With durable state on a volume, both pods would open the same state file. Run a durable SMF as a StatefulSet, which never starts a replacement before the old pod has terminated.

**Termination grace period.** A graceful shutdown runs against ONE deadline, taken when the signal arrives: 43 s by default. `SMF_SHUTDOWN_BUDGET_SECS` overrides it, clamped to 30-3600 s with a warning; the shipped manifests set it to the grace period less 2 s, and the Helm chart derives it from `smf.terminationGracePeriodSeconds`. NFDeregister gets at most 3 s. Every SGW is told first (Delete Bearer, which does not wait for an answer). Then each UPF association is released: the #39 releases to the UEs get whatever is left after reserving 12 s for the Association Release (T1 x (N1+1)) and 12 s for the S5/S8 retransmissions. The UEs not reached by then are counted in the log, and the UPF deletes their sessions on the release. On the durable path (association kept), the EPC PFCP deletions are bounded by the same deadline. The shipped SMF and PGW-C manifests set `terminationGracePeriodSeconds: 45`, and docker compose sets `stop_grace_period: 45s`.

**Durable state is a one-way upgrade.** This release reads the state file of an earlier one, a JSON document of version 1 or 2, and rewrites it as a log at its first start (#3232). An earlier smfd cannot read the log: it does not start with it, and leaves the file as it is. There are two ways back:

- **With the sessions:** copy the state file before the upgrade, while the SMF is stopped, and give that copy to the earlier smfd. It has the sessions of the time of the copy.
- **Without:** move the file away and start the earlier smfd without one. The sessions are lost.

A session of a version-1 file keeps its `ref | 0x1000` SEID; new ones have `1<<48 | ref`.

> **Clock:** this NF refuses to start when the local clock reads before 2020-01-01, because its PFCP Recovery Time Stamp would be wrong. See [A set clock is required](overview.md#a-set-clock-is-required-pfcp-nfs) for the remedy on RTC-less hosts.

## Command-line flags

`smfd` has no `clap` argument parser; it scans `argv` for the two flags it
understands and ignores everything else.

| Flag | Default | Description |
|---|---|---|
| `-c` / `--config` | `/etc/nextgcore/smf.yaml` | Config file path. Falls back to `SMF_CONFIG`. |
| `--state-file` | unset | The [state file](#state-file) for durable state (#191). Falls back to `NEXTGCORE_SMF_STATE_FILE`; an empty value is treated as unset. |

## Durable state (#191)

Off by default. With `--state-file` (or `NEXTGCORE_SMF_STATE_FILE`) the SMF
writes these with every change and reads them again at boot:

| Written | Why it matters on restart |
|---|---|
| PFCP sessions (`sm_context_ref` → UPF SEID) | Without it the UPF holds N4 sessions the SMF can no longer delete or modify. |
| Policy bindings (PCF association, authorized QoS, the UE's access and last location, GSM FSM state, EASDF DNS context) | Without it a restarted SMF cannot terminate or update policy for a live session. |
| Unconfirmed N4 session deletions, with the address held for each | Without it the address goes to another UE while the UPF still forwards it for the old session. |
| IPv4-pool allocations | **The one with a correctness consequence beyond lost state.** The pool is a bitmap; rebuilt empty, the next allocation returns an address a live UE still holds, and nothing logs the collision. |

The file is a log ([State file](#state-file)) that only its owner may read. One that
cannot be read is **never overwritten**. Such a file, or one written by a newer build,
**fails startup** rather than coming up with an empty pool.

**The restored PFCP session map is checked, not trusted.** The first
Association Setup after a reload asks each UPF to retain the PFCP sessions this
SMF holds on it (PFCP Session Retention Information, TS 29.244 §6.2.6.2.1). A
UPF that confirms it (PSREI, §8.2.134) keeps them, and so does the SMF. A UPF
that does not, because it restarted while the SMF was down or does not support
retention, has its restored sessions flushed and released (TS 23.527 §4.2)
instead of believed in. A UPF's Recovery Time Stamp is not part of the snapshot
(#966). TS 23.007 §19A keeps it in volatile memory and has the Association
Setup's stamp ignored, so each association's first Heartbeat stamp is its
baseline, and the stamp is forgotten when the association goes down. A UPF that
restarts after the Association Setup is caught by a changed Heartbeat stamp, or
by cause 72 "No established PFCP Association" on a session request; either
tears the association down and releases its sessions. A snapshot written before
#966 may still hold `upfRecoveryTimeStamps`: it is ignored on load and dropped
at the next write. A UPF named by hostname is identified by the configured
`host:port`, lower-cased and without a trailing dot, so it is found again after
the UPF moves (#722). A UPF hostname must name exactly one UPF.
The snapshot also records which UPF each session was established on, by the
same key, so in a UPF pool a restored session keeps signalling the UPF that
holds it, and that UPF can still report on it (#1031). A session whose UPF is no
longer configured goes to the default UPF, and a warning at boot says how many.

**Limits worth knowing:**

- The flush is process-wide, not per-peer — `clear_pfcp_sessions` empties the
  whole map, so with several UPFs configured one peer's restart discards the
  session bookkeeping for all of them. The map has no peer column to do better.
- Not enabled in the shipped Docker compose (unlike `udrd`), so the default E2E
  path is unchanged.

## User plane path failure (#994)

A UPF reports a GTP-U path to a gNB, eNB, SGW-U or another UPF failing or recovering in a PFCP Node Report Request (TS 29.244 §5.10A, §7.4.5.1). The SMF answers each one with a Node Report Response:

- cause 1 when it is from the association's own UPF;
- cause 72 from any other host;
- cause 66 or 67, with the Offending IE, when the Node ID, the Node Report Type or a report the type announces is missing.

The SMF learns which sessions use which peer from its own accepted Session Establishment and Modification Requests: the Outer Header Creation address of each FAR. The durable snapshot carries this (`farPeers`), so a restored session is still found. A change of a session's peers (a Service Request, a handover) is written to the snapshot within 200 ms rather than at once: changes in that window are coalesced into one write, and a graceful shutdown writes what is pending. An SMF killed inside the window restores the peers from before it (#1075).

- **Path failure:** the UP connection of every session with a forwarding FAR toward the peer is deactivated (TS 23.502 §4.3.7, steps 4 and 5). Those FARs are set to BUFF|NOCP, so downlink data is buffered and reported and the UE is paged. For an N3 FAR, the NG-RAN gets an N2-only PDU Session Resource Release Command (cause transport-resource-unavailable) through the AMF.
- **Still down after `SMF_UP_PATH_FAILURE_HOLD_SECS`** (TS 23.007 §20.3.1):
  - a session whose tunnel still points at the peer (no Service Request moved it) is released: its N4 session is deleted, and the UE gets a PDU Session Release Command #39 so it re-establishes the session;
  - an EPC PDN connection is deleted at the PGW-U and toward the SGW. So is a session that has moved to EPS (#3760).
- **Recovery:** the failed state is cleared, and the pending hold does nothing. Sessions stay deactivated until their next Service Request or paging.
- **A peer GTP-U restart** (Peer UP Restart Report) and a session-level **Error Indication Report** deactivate the user plane in the same way, with no hold.

A repeated failure report for a peer that is already failed starts no second hold. The failed paths are durable (`failedUpPaths` in the snapshot). A graceful shutdown stops the pending holds first, and the next process re-arms each one once its UPF is associated again, for what is left of it and at least 10 s. A path whose UPF is no longer configured is forgotten.

A recovery the UPF reported while the SMF was down is lost, because the UPF stops retransmitting after N1. Such a path still counts as failed, so its sessions are released with #39 when the hold runs out, and the UEs re-establish them. That is the safe direction.

Metrics:
- `smf_up_path_failures_total` and `smf_up_path_recoveries_total`;
- `smf_up_paths_failed` (gauge);
- `smf_up_path_sessions_deactivated_total` and `smf_up_path_sessions_released_total`.

## Network slice admission control (#959, #1072)

With an NSACF configured (`NSACF_URI`) or discoverable, every PDU session is counted in and out of its S-NSSAI's PDU-session quota with Nnsacf_NSAC_NumOfPDUsUpdate (TS 23.502 §4.2.11.4, TS 29.536). The NSACF keeps one entry per UE ID and PDU session ID on each S-NSSAI.

- **Count-in.** SM Context Create sends an INCREASE before it commits PCF and PFCP resources. A rejection fails the create with 5GSM cause #69. An NSACF that is absent or refuses with another status fails open: the session is not counted. If an INCREASE gets no answer at all (a timeout, a broken stream), the NSACF may have applied it, so the session fails open and a precautionary DECREASE follows. That DECREASE is a no-op at the NSACF when the INCREASE was never applied.
- **EPC to 5GC.** This SMF+PGW-C does no EPS counting, so a PDN connection is counted in when it moves to 5GS (TS 23.501 §5.15.11.5). One the NSACF does not admit is not transferred: the EPS→5GS SM Context Create fails with `INSUFFICIENT_RESOURCES_SLICE`, and the PDN connection stays on EPS. A cancelled move counts the session out again.
- **Count-out.** Every release sends the DECREASE, alongside the UDM cleanup. A same-PSI re-establishment on the same S-NSSAI waits for the old session's DECREASE if it is already sent, and takes the admission over if it is not (then neither a DECREASE nor a new INCREASE is sent). A re-establishment on another S-NSSAI waits for neither.
- **Shutdown and boot.** A shutdown that releases the association counts out every session still admitted, alongside the #39 fan-out and the Association Release, within the shutdown deadline. A durable shutdown counts nothing out: the sessions continue. At boot, a snapshot session that cannot be restored is counted out.

`smf_nsac_decrease_failures_total` counts the DECREASEs the NSACF refused or did not answer, the reconciler's retries included. Precautionary DECREASEs are not counted. (Before #1875 each such session stayed counted at the NSACF for good; that no longer holds.)

### NSAC service area (#3008)

A network can have several NSACFs for one slice, each for a part of the network, the NSAC service area (TS 29.536 §4.1A, see [Several NSACFs for one slice](nsacf.md#several-nsacfs-for-one-slice)). With `nsac_service_area` the SMF counts its PDU sessions at the NSACFs of that area, also those that come from EPS:

```yaml
smf:
  nsac_service_area: north
```

- **Selection.** `NSACF_URI` goes first when it is set. Without it the SMF asks the NRF for the NSACFs of the S-NSSAI with `nsac-sai`. One that names the area goes first, then one that names no area. The primary or central NSACF (`ENTIRE_PLMN`) is the last choice, and the SMF logs a warning. **An NSACF that has only other areas is never taken.** When the NRF knows no other, the session is counted nowhere, and a warning names the area and the slice. The warnings come once, not for each session.
- **Cache.** The answer is kept as long as the NRF says, for one hour at most. The last choice, and that there is no NSACF, are kept for one minute at most. The NRF is asked again before that when the NSACF does not answer, or answers with a 5xx status, but not less than 5 seconds after the last search started. A session waits up to 2 seconds for the NRF. After that, and while the NRF does not answer, the SMF goes on with the NSACF that it knows; without one the session is not counted. An answer that comes later is there for the next session.
- **Requests.** Each request has the area in `nsacServiceArea`. A session is counted out at the NSACF that counted it in.

An empty name and `ENTIRE_PLMN` stop the start.

**In a network with several areas set this at every SMF**, and [`amf.nsac_service_area`](amf.md#nsac-service-area-3008) at every AMF. An SMF without the setting takes the first NSACF that serves the slice, and it can be one of any area.

### Roamers: the S-NSSAI of the home PLMN (#4020)

A session of a roamer counts for the S-NSSAI of this PLMN and for the mapped one of the home PLMN (TS 23.502 §4.2.11.5.1). The AMF gives the second one in `hplmnSnssai`. The create does not say which PLMN is the home PLMN, and a SUPI does not say how long its MNC is, so the SMF needs the home PLMNs that have a maximum here:

```yaml
smf:
  nsac_home_plmns:
    - { mcc: "262", mnc: "01" }
```

- **Default.** The list is empty: the session counts for the S-NSSAI of this PLMN only. So does the session of a home PLMN that is not in the list, and one that comes from EPS.
- **NSACF.** Give the NSACF the maximum of the home PLMN first, see [Roamers](nsacf.md#roamers-4020).
- **One of the two is refused.** The session is refused with 5GSM cause #69, and what the other one got is given back.
- **The NSACF has no maximum for the S-NSSAI of the home PLMN** (`SLICE_NOT_FOUND`). The session is not limited by it and goes on.
- **Release.** What was admitted is given back, also after a restart.

Write the digits in quotes. A number, such as `mnc: 70`, stops the start.

## Release-cleanup reconciler (#1875)

A release (or a create's rollback) owes its peers a cleanup: the NSACF DECREASE, the SM Policy Association delete (TS 29.512 §4.2.5), the Nudm_UECM_Deregistration and the Nudm_SDM_Unsubscribe (TS 23.502 §4.3.4.2 steps 14-15), and the delete of the DNS context at the EASDF. One that fails or times out is parked and retried every 30 s until the peer accepts it; a 404 counts as accepted, because the peer does not hold the record. A 4xx the PCF or the EASDF refuses with is not retried (429 is, at the EASDF).

- **Bounded.** At most 4096 parked cleanups. Parking one more evicts the oldest, which is logged at error and counted `abandoned`. One pass sends for at most 30 s.
- **Durable.** The parked set is written into the state file and restored at boot, when the durable state is configured (`--state-file` / `NEXTGCORE_SMF_STATE_FILE`). Without it the set is memory-only, like the sessions.
- **Never against a live session.** A DECREASE or deregistration names a (SUPI, PSI). A new session for that pair supersedes it: its INCREASE or registration is the live one, so nothing is sent. A session for the pair still being created defers it to the next pass.

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `smf_release_cleanups_pending` | gauge | `kind`: `nsac_decrease`, `sm_policy_delete`, `uecm_deregister`, `sdm_unsubscribe`, `dns_context_delete` | cleanups parked now |
| `smf_release_cleanups_parked_total` | counter | `kind` | cleanups that failed and were parked |
| `smf_release_cleanups_reconciled_total` | counter | `kind`, `result`: `delivered`, `superseded`, `refused`, `abandoned` | parked cleanups the reconciler ended, and how |

## State file

`--state-file <path>` or `NEXTGCORE_SMF_STATE_FILE` keeps the PDU sessions over a restart (off by default; see [Durable state snapshots](./overview.md#durable-state-snapshots)).

- **A log.** A write appends one line with the records that changed: its checksum, and a JSON array of `{"t": kind, "k": key, "v": value}`, without `v` for a record that is gone. Read it with `cut -c18- FILE | jq -c '.[]'`. A write costs what its change is, however many sessions there are: about 4 KB for a session establishment with one PCC rule.
- **A change is one line**, also when it is of several records, and a line counts whole or not at all. A crash can cut the last line, which nobody was told of; it is dropped at the next start. Any other damage fails the start and leaves the file as it is.
- **Written whole** at the start, and when the log has more than twice the size it had then plus 8 MiB. The whole state goes into a new file beside it, `.NAME.compact.tmp`, which replaces the log: 28 MB for 10,000 sessions. So the volume needs room for about three times the state plus 8 MiB. If that write fails, the log goes on and it is tried again after 10 s.
- **One thread writes.** Changes that come during a write share the next one.
- **A request is answered once its change is on disk**, and a message to a UPF or another NF that follows from the change is sent only then. Other requests do not wait for the disk.
- **A failed write is logged and counted**, and the SMF goes on. The next write, with the next change or after 10 s, has the whole state. A restart before that loses the changes since the last good write.

A PDU session establishment waits for up to four writes. Measured on a laptop with a local disk, 100 establishments at once with 10,000 sessions: 95 % within 0.08 to 0.14 s. The ones that come while the state is written whole, once in some thousand establishments, wait for that: 0.6 s. Releases before 0.2.0 wrote the whole state for each change and took 0.35 to 0.44 s.

| Metric | Type | Counts |
|---|---|---|
| `smf_state_write_duration_seconds` | histogram | time of one write |
| `smf_state_write_failures_total` | counter | writes that failed |

## Unconfirmed session deletions (#2658)

A released session's UE address goes back to the pool only when the UPF has confirmed the PFCP Session Deletion. Until then the UPF may still forward for it.

- **Retried.** An unconfirmed deletion is sent again every 30 s while the UPF is associated, and as soon as the UPF is associated again with its sessions kept.
- **Ended** when the UPF accepts it, answers that it has no such session (cause 65), or has lost its sessions: it restarted, the association was released, or a new one was set up without session retention.
- **Durable.** Kept in the state file when the durable state is configured.
- **PDN connections (#3542).** Those of S5/S8 are not restored after a restart. The state file has the N4 session of each as an unconfirmed deletion, so the next SMF deletes them at the UPF, whatever their type, and does not give their addresses out before that. The SMF logs a warning at its start with the number of sessions that wait and their UPFs, and one each time a UPF that is associated does not answer.
- **An establishment without an answer (#3169)** is kept in the same way, because the UPF may have set the session up. A late answer names the session, and it is deleted. Without one, the SMF sends the establishment again, twice, when the UPF is associated again with its sessions kept, and deletes what comes of it. A UPF that replaces a session by its CP F-SEID, as nextgcore-upfd does, then has nothing left. With a UPF that keeps such sessions side by side nobody can tell, and the address stays held until the UPF answers or loses its sessions. The same goes for the establishment at an I-UPF (`intermediate_upf`, #3229); no address waits for that one, and the PDU session is served by its PSA alone.

### What to watch

| Metric | Type | Counts |
|---|---|---|
| `smf_n4_deletions_unconfirmed` | gauge | sessions a UPF has or may have and no SM context has |
| `smf_n4_establishments_unanswered` | gauge | those of them whose establishment got no answer |
| `smf_ipv4_pool_held_addresses` | gauge | addresses of released sessions held for them |

All are 0 in normal operation and go back to 0 by themselves when the UPF answers again. `smf_n4_establishments_unanswered` can stay above 0 with a UPF that keeps sessions with one CP F-SEID side by side; the SMF logs a warning then. When a new session finds no free address and some are held, the SMF logs an error:

```text
<n> UE address(es) of released sessions are not given out: UPF(s) {"<host:port>"} have not confirmed the session deletions. ...
```

### When a UPF does not come back

By default its addresses stay held without a time limit. There are two ways to free them, and both need a restart of the SMF, because the settings are read at its start:

1. **Remove the UPF from `UPF_PFCP_ADDR`.** Its deletions are dropped and their addresses are free again.
   *This assumes that the UPF is out of service:* switched off, or cut off from N3 and N6. If it still runs, it can still forward traffic of the old sessions, so stop it first.
2. **Set `SMF_N4_DELETION_ADDRESS_HOLD_SECS`.** An address is given out again when its UPF has had no PFCP association for this long. The time starts again whenever the UPF is associated, and at a restart of the SMF. The deletion is still sent as soon as the UPF is back.
   *This assumes that a UPF without an association for this long does not forward any more.* The SMF cannot see that: a UPF that has lost only N4 may still forward. Choose a time longer than any N4 outage in which the UPF keeps running.

As long as a UPF is associated, its unconfirmed addresses are never given out by the second way.

## Restoration signalling (#193)

The interlock above decides what the SMF *believes*. This decides what it
**tells the AMF**, which before #193 was nothing: the SMF flushed N sessions,
logged a count, and left every AMF holding an `smContextStatusUri` for a PDU
session that could no longer carry a packet. The AMF found out on its next
request, as a 404 with no context, or never.

**Signal emitted:** `SmContextStatusNotification` (TS 29.502 §6.1.6.2.8) POSTed
to the `smContextStatusUri` the AMF supplied at SM Context Create, with
`statusInfo.resourceStatus = RELEASED` and a `cause` naming why.

**Two triggers, both evidence rather than assumption:**

| Trigger | Scope | Cause carried |
|---|---|---|
| The UPF's Recovery Time Stamp changed, or the association was released | every session on that UPF (TS 23.527 §4.2) | the teardown reason, e.g. `peer restarted` |
| The UPF answered a request for one session with cause 65, *Session context not found* (TS 29.244 §7.5.3.1) | that one session only | `session context not found at the UPF` |

The second is the SMF/UPF **reconciliation** path, and it is the case the
Recovery Time Stamp interlock cannot see: no restart happened, so the stamp
matches and the restored session is kept — yet the UPF may still have no context
for it (reconfigured, deleted out of band, or a snapshot predating a UPF-side
deletion). The UPF's own cause code is the only evidence, and the SMF now drops
the session and notifies rather than logging the cause and repeating the round
trip on every later request. Only cause 65 does this: the other rejection causes
are about the *request*, and dropping a session on those would destroy a live
one over a malformed message.

**Nothing is emitted at boot.** A boot-time burst would have to guess: at boot
the SMF has restored a session map and cannot yet know whether the UPF agrees.
The first Association Setup is when the truth arrives, which is why that is where
the signal is emitted (TS 29.500 §6.5 permits either reading; this is the lazy
one in substance — self-throttling, and no burst against a consumer that may
itself be restarting).

**Limits worth knowing:**

- **Not gated on `--state-file`.** A memory-only SMF strands the AMF's view just
  as thoroughly when a live UPF restarts, so gating the signal on persistence
  would leave the shipped default carrying the defect. What the default *does*
  keep is silence at boot: with no snapshot there are no restored sessions and
  nothing is emitted.
- **A session whose AMF supplied no `smContextStatusUri` cannot be told
  anything.** The count in the log reports those separately rather than implying
  every consumer was notified.
- **No throttling.** One POST per session, sequentially. A UPF restart with a
  large session count produces a proportional burst at the AMF.
- **Only the SMF→AMF direction.** The PCF holds an SM policy association for the
  same sessions and is not notified here; that is `Npcf_SMPolicyControl_Delete`
  on the release path, which this does not drive.

## Usage monitoring

The PCF can limit how much a subscriber uses (#3157, TS 29.512 §4.2.6.5.3, feature UMC). It gives thresholds (`umDecs`) for the whole session or for the traffic of PCC rules (`refUmData`), in volume, in time or both.

- The UPF gets a URR for each limit, beside the session's own one. A rule with a limit has PDRs of its own.
- At a threshold the SMF reports the usage to the PCF (`US_RE`, `accuUsageReports`). The answer has the next threshold; without one, the monitoring of that limit ends. How the PCF stops traffic when nothing is left is described for the [PCF](pcf.md).
- The SMF also reports what was used when a limit ends, when the PCF asks for it (`lastReqUsageData`), and at the end of the session, in the delete of the SM policy. That delete waits for the last report of the UPF, at most 10 seconds.
- A report that the PCF cannot take is sent again, after 1 second first and then less often, at least once a minute. What was used in the meantime is added, unless the PCF gave no answer at all: then it may have counted the report, and the same one is sent again with its idempotency key (TS 29.500 §5.2.8), also after a restart with a state file. The state file has it too, so it is not lost when smfd restarts. A report that the PCF refuses (4xx, except 429) is dropped, with a warning.
- Usage can count twice when an answer of the PCF is lost: if the PCF does not support idempotency keys (the PCF of this core does), or if the session ends before the answer to the repeated report.
- Limits of PCC rules need `smf.policy.pcc_sdf_enforcement`; without it only the limit of the session counts.
- Not supported: `monitoringTime` and the thresholds for after it (a warning is logged), sessions that came from EPS, and the dedicated bearers of a session that moved to EPS.

## Traffic to an edge site

The SMF does not steer the traffic of a PCC rule to a DNAI (TS 23.501 §5.6.7), and does not offer
the PCF the feature TSC. A PCF that sends `routeToLocs` all the same is told so:

- the QoS and the gate of the rule are enforced, and its traffic stays on the path of the session;
- the rule is reported `ACTIVE` with `DNAI_STEERING_ERROR`, once, and again when its locations change.
  A change that brings the locations is applied but for them: `ACTIVE` does not mean here that the rule
  stays as it was.

With `smf.policy.pcc_sdf_enforcement: false` no rule is enforced, and none is reported.
`upPathChgEvent` in a rule is ignored: the path does not change, so there is nothing to notify.

## Charging

The SMF charges PDU sessions at a CHF, offline and online (Nchf_ConvergedCharging, TS 32.255, TS 32.291; #2737). The traffic of a PCC rule with `online: true` needs a quota of the CHF, see [below](#online-charging).

```yaml
smf:
  charging:
    enabled: true
    chf: https://chf.5gc.example:443   # optional
    time_limit_seconds: 1800
    volume_limit_bytes: 1000000000
    max_condition_changes: 20
    default_rating_group: 1            # optional
    failure_handling: continue
    attempts: 4
    keep_sessions: 10000
    keep_hours: 24
    without_quota: stop
    quota_holding_seconds: 0
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false` turns charging off for new PDU sessions, whatever CHF is configured, listed or named by the PCF. |
| `chf` | none | The apiRoot of the CHF. Without it the SMF asks the NRF every 30 s for the CHFs, or leaves the choice to the SCP with `NEXTGCORE_SBI_SCP_DISCOVERY=scp`. A CHF that the PCF names (`chargingInfo`) comes first in each case. |
| `time_limit_seconds` | 1800 | The longest time without a report of a session. A change that waits for the next report does not start it again. 0 is no limit, as below. |
| `volume_limit_bytes` | 1000000000 | The charged traffic of a session after which it is reported. |
| `max_condition_changes` | 20 | How many changes of location, AMF, QoS and so on wait in containers before they are reported. |
| `default_rating_group` | none | The rating group of traffic that has none from the PCF. Without it such traffic is not charged. |
| `failure_handling` | `continue` | What happens to a PDU session when no CHF answers, see below: `continue`, `terminate` or `retry_and_terminate`. |
| `attempts` | 4 | How often a request is sent without an answer before another CHF is tried and `failure_handling` applies. With 4 that is after about 7 s, and later if the CHF takes the connection and does not answer. |
| `keep_sessions` | 10000 | How many PDU sessions that have ended are kept when no CHF took their last usage in `attempts` tries. |
| `keep_hours` | 24 | How long such a session is kept. |
| `without_quota` | `stop` | What happens to online traffic for which the CHF gives no quota without saying what follows: `stop` or `pass`. With `pass` it goes on and its usage is reported. |
| `quota_holding_seconds` | 0 | A quota is given back after this time without traffic, unless the CHF says a time itself. 0 is never. |
| `filter_lists` | none | Filter rules by name, for a `filterId` of the CHF: what stays accessible after the last quota, see [below](#after-the-last-quota). |
| `redirect_addresses` | none | The IP addresses and prefixes of the pages that the CHF redirects to, if it names them by a host name. |

Triggers that the CHF gives in an answer replace the limits and the default triggers for that session. An unknown key, a `chf` that is not a URI, 0 for `attempts`, `keep_sessions` or `keep_hours`, a filter rule that cannot be read, or a redirect address that is no address or prefix stops the start.

**Which CHF of the NRF.** One that serves the subscriber: its `chfInfo` can limit it to ranges of SUPIs, GPSIs and home networks (`plmnRangeList`), and its `sNssais` to slices. Of these, the priority and the capacity decide. With delegated discovery the SCP gets the SUPI, the GPSI and the slice, but not the home network.

**When it is off.** With `enabled: false`, and when there never was a CHF, nothing is charged, and the UPF gets no URR for it. The log has one line when that begins, `Charging is off` with the reason. A CHF that is registered at the NRF is used without a setting. Sessions that are charged already when the SMF restarts with `enabled: false` stay so until they end. Sessions that exist when a CHF appears are not charged; new ones are.

**What is reported.** The UPF counts the traffic of each rating group (and service, with `SER_ID_LEVEL`) with a URR of its own. A charging session is opened when the PDU session is established, updated when a limit or an immediate trigger is met, and ended with the PDU session. Changes of PLMN, RAT, time zone and Session-AMBR are reported at once; changes of location, AMF and QoS wait for the next report.

**When the CHF is down.** Establishment does not wait for the CHF and does not fail. A request without an answer is sent again after 1 s, then 2 s and so on up to 60 s, and usage goes on being counted. After `attempts` tries:

- **Another CHF** goes on with the session if the CHF has said that it supports that (`sessionFailover: FAILOVER_SUPPORTED` in an answer). It is one that the NRF lists and that serves the subscriber, the `secondaryChfAddress` of the PCF, or one that the SCP finds. If it does not know the session, the session is opened there with the same usage. A configured `chf` has no other one. The first request of a session goes to another CHF at each try, whatever the CHFs support. If a CHF took a request and its answer was lost, two CHFs can have the same usage: the Charging ID and the numbers of the containers (`localSequenceNumber`) are the same at both, so the billing can find it.
- **`failure_handling`** says what happens to the PDU session if no other CHF answers. What the CHF says in an answer (`failureHandling`) comes before the setting.

| Value | The PDU session |
|---|---|
| `continue` | goes on, and its usage is kept |
| `retry_and_terminate` | is released if no other CHF answers either, with 5GSM cause #38 |
| `terminate` | is released, and no other CHF is asked |

With the last two a UE can establish the session again while the CHF is still down; it is released again after the attempts.

### Online charging

The traffic of all PCC rules of a session with `online: true` and the same rating group shares one quota.

1. The SMF asks for a quota when the session is established. The UPF drops the traffic until the CHF has given one, unless the PCF lets it start at once (`sdfHandl: true`).
2. At the threshold of the CHF, when the quota is used up, and after its validity time, the SMF reports the usage and asks for more. Without a threshold the traffic stops for the time of that request, so let the CHF send one (`volumeQuotaThreshold`, `timeQuotaThreshold`).
3. When the quota is used up the UPF drops the traffic until there is another one. The packet that uses it up still goes through.

| The CHF | The traffic of the rating group |
|---|---|
| marks the quota as the last (`finalUnitAction: TERMINATE`) | stops when it is used up, until the CHF asks for a request (`REAUTHORIZATION`) and gives another quota |
| marks it as the last with `REDIRECT` or `RESTRICT_ACCESS` | is redirected to a page or restricted when it is used up, see [below](#after-the-last-quota) |
| gives no units, or a result such as `QUOTA_LIMIT_REACHED` | `without_quota` |
| says `QUOTA_MANAGEMENT_NOT_APPLICABLE` | goes on without a quota, and its usage is reported |
| refuses the charging session with `CHARGING_NOT_APPLICABLE` | goes on and is not charged |
| refuses it with another 4xx, or ends it (`ABORT_CHARGING`) | `without_quota` |
| does not answer | stops when the quota is used up. After `attempts` tries `failure_handling` applies: with `continue` it goes on without a quota, and the usage is reported when a CHF is back |

#### After the last quota

The CHF can say what follows the last quota (`finalUnitIndication`, #3626). The UPF gets it together with that quota, so there is no gap, and does it until the CHF asks for a request (`REAUTHORIZATION`) and gives another quota. Then all traffic goes on at once.

| `finalUnitAction` | The traffic of the rating group |
|---|---|
| `REDIRECT` | HTTP requests (TCP port 80) are answered with the address of the page. DNS to the servers that the UE got, the page, and what the CHF names stay accessible. The rest is dropped, HTTPS too. |
| `RESTRICT_ACCESS` | Only what the CHF names stays accessible. DNS is not, unless the CHF names it. |

- **The page** (`redirectServer`) is a URL with `http` or `https`, or an IPv4 or IPv6 address, which becomes `http://address/`. All traffic with the page's address stays accessible. For a URL with a host name the SMF does not ask a DNS: set its addresses in `redirect_addresses`, or let the CHF send filters for them. With neither, a warning says so, and the UE is redirected to a page that it cannot load.
- **DNS** means port 53 and 853 of `smf.dns` and of the EASDF of the session. With no `smf.dns` a UE asks another server, gets no answer, and never sees the page.
- **What the CHF names** are rules (`restrictionFilterRule`, `restrictionFilterRuleList`) and names of `filter_lists` (`filterId`, `filterIdList`). A rule has the form `permit out 6 from 192.0.2.1 443 to assigned`, or `permit in 6 from assigned to 192.0.2.1 443`; both are for both directions. A rule that cannot be read lets nothing pass. After a `deny` the rules that follow are not used. 64 filters are used at most.
- **The traffic stops** as with `TERMINATE` when the action cannot be done: a page with a SIP URI, no filter that can be used, an action that is not known, or a UPF that refuses it or does not announce `QUASF` (for `REDIRECT` also `QUOAC` and `TREU`). Each of these is a warning once for a DNN.
- **Usage** of what stays accessible is reported to the CHF with `quotaManagementIndicator: OFFLINE_CHARGING`, since it is used without a quota. The CHF decides whether it costs something.
- **At a restart of the SMF** with a state file the UPF goes on with it. Without one the SMF does not know the session any more.

```yaml
smf:
  charging:
    redirect_addresses: [192.0.2.10, "2001:db8:1::/64"]
    filter_lists:
      top-up:
        - permit out 6 from 192.0.2.10 443 to assigned
        - permit out 17 from 192.0.2.53 53 to assigned
```

#### Without a quota or a CHF

Traffic that is stopped by `without_quota` stays so until the CHF asks for a request (`REAUTHORIZATION`) and gives a quota, or the UE establishes the session again.

Without a CHF (none configured, listed or named by the PCF) online traffic is carried and not charged, with a warning and `smf_pcc_rules_not_charged_total`.

The UPF has to be of this release or later: an older one counts packets that it drops, and they would be charged.

**The last usage** comes with the UPF's answer to the deletion of the session, whoever ends it. If no CHF takes it, it is kept and sent again, every 5 minutes at the longest. With a state file (`--state-file`) it is kept over a restart of the SMF, too; without one a restart loses it. If more than `keep_sessions` wait after `attempts` tries, the oldest one is lost, and each one is lost after `keep_hours`, with a warning. Sessions that have only just ended do not count, so a release of many sessions at once loses nothing while a CHF answers. After a restart each kept session is sent again before one of them is dropped. A kept session takes about 2.5 kB in the state file, which is written as a whole. `smf_charging_sessions_kept` says how many wait after `attempts` tries; for some seconds after a session has ended it does not count there. A UPF that is lost gives no last usage: the SMF waits 10 s, sends what it knows and logs a warning.

A PDU session whose usage is lost counts in `smf_charging_sessions_lost_total`.

**When the NRF lists no CHF any more**, or the SCP finds none, after there was one, the SMF takes it as down and not as taken away: a CHF that crashed looks the same. PDU sessions go on being counted, new ones too, and are reported when a CHF for them is there again. The log has one warning when this begins (`Charging: no CHF is found any more`) and one line when it ends. After a restart the charged sessions of the state file say that there was one.

**To take the CHF away on purpose**, set `enabled: false` and restart the SMF. Otherwise it keeps the usage of each session and waits.

**At a restart of the SMF.** With a state file the charging of the sessions that go on is continued, and a request without an answer is sent again, as one that the CHF may have seen (`retransmissionIndicator`). Without one the SMF knows neither the PDU sessions nor their charging sessions: these stay open at the CHF until it closes them itself, and usage not reported yet is lost.

**When the CHF refuses** a session (a 4xx such as `CHARGING_NOT_APPLICABLE`), the PDU session goes on without charging, with a warning. For its online traffic see [above](#online-charging). A 401, 408 or 429 is no refusal: the request is sent again. A redirect (307, 308) is followed to a CHF that the NRF lists; else the request is sent again later.

| Metric | Counts |
|---|---|
| `smf_charging_sessions_kept` | PDU sessions that have ended and whose last usage no CHF took in `attempts` tries (a gauge). It stays above 0 while the CHF is down, and a normal release of many sessions does not raise it |
| `smf_charging_requests_failed_total` | Charging Data Requests that the CHF did not answer or did not take |
| `smf_charging_groups_stopped_total` | Answers of a CHF that gave the online traffic of a rating group no quota |
| `smf_charging_sessions_lost_total` | PDU sessions of whose usage a part went to no CHF: none took it, the CHF refused the session, or the UPF did not give the last of it. Any increase is usage that is not billed |
| `smf_pcc_rules_not_charged_total` | PCC rules, for each session, that the PCF has charged and whose usage goes to no CHF. The first one for a PCF and DNN is also a warning |

Not supported: quotas in service specific units, roaming and QoS flow based charging, the charging characteristics of the UDM, tariff time changes, event based metering, and sessions moved from EPS.

## Restoration at the UDM (`smf.udm_restoration`)

When a UDR has lost data, the UDM tells the SMF which UEs may be affected (TS 23.527 §6.7.2, #3567). The SMF then gives the UDM the registrations and the SDM subscriptions of their PDU sessions again. **Update the UDM before the SMF:** an older UDM ignores that a registration is a restoration.

The keys `at_once`, `per_second`, `per_second_at_most` and `starts_within_secs` have the same meaning and defaults as [at the AMF](amf.md#restoration-at-the-udm), for PDU sessions and not for UEs. The defaults are not measured. The pauses, the UEs without a UDM, what is different with `NEXTGCORE_SBI_SCP_DISCOVERY=scp`, and when a session is given up, are described there too.

- **Alarm on `smf_udm_restoration_waiting_sessions`.** It is the number of PDU sessions that the UDM may not know. It has to go down after a data loss. `smf_udm_restoration_sessions_total{result}` counts the ones that wait no longer: `restored`, `registered_elsewhere` and `given_up`.
- **A session that is registered elsewhere** has a later registration at another SMF, says the UDM. The session is not released here, as the UDM may have lost what it needs to know that. The SMF registers it as soon as it is active here: its user plane is activated, or the UE asks for a modification.
- **A session that ends meanwhile** is deregistered again if the UDM may have got it. This is a [release cleanup](#release-cleanup-reconciler-1875).
- **Which sessions are affected:** all identifiers of the notification apply together. The SMF compares the SUPI, the GPSI and the home PLMN of the UE, and the slice and DNN of the session. It does not know the Reset-ID and the UDM group of a UE, so with `resetIds`, `udmGroupId` or `anyUeInd` each session matches; the log says so.
- **Sessions from before the update** to this release are not restored: their state file does not say what the UDM has. The same is true for a session whose registration the UDM did not take when it was established.
- **The AMF can say that it restored a UE** (TS 23.527 §6.7.4, #3628), with `amfResynchedInd` in an update of an SM context. The sessions of this UE that wait then have their turn before the others, and do not wait for the random start of the run. `per_second`, `at_once` and the pause of a UDM that does not answer hold for them too. When no session of the UE waits, the SMF ignores it.
- The sessions that wait are not stored. After a restart of the SMF they are not restored until the next notification.
- The SMF has this only with the UDM interaction on. It is notified at `/nsmf-callback/v1/data-restoration-notify/{token}`, which is in its NRF profile. Without an access token it takes the notification only from a UDM, by its client certificate and the NRF.

## P-CSCF addresses (`smf.ims`)

For a data network with an IMS, the SMF can tell the UE the addresses of the P-CSCF, the first SIP server that it talks to (#3866, TS 24.501 §6.4.1.3). Without this section the SMF tells none.

| Key | Meaning |
|-----|---------|
| `dnn` | The DNN of the sessions, as the UE asks for it. Required, and only one entry may be for a DNN. |
| `p_cscf` | One or more IPv4 and IPv6 addresses or host names, the preferred ones first. A UE may use only the first three of each IP version (TS 24.008 §10.5.6.3). |

```yaml
smf:
  ims:
    - dnn: ims
      p_cscf: [192.0.2.20, 2001:db8:20::20]
```

- The UE has to ask, in the Extended protocol configuration options of its PDU Session Establishment Request: with container 000CH for IPv4, 0001H for IPv6. It gets the addresses of the versions that it asked for and that its session has, each in a container of its own in the accept.
- A UE that does not ask, or a session to another DNN, gets none. That is no error, and the SMF does not log it.
- A UE that moves a session over from another access is answered the same way.
- A UE in EPS gets no P-CSCF address from this section.
- A host name is for a P-CSCF whose address changes. The SMF looks it up when a UE needs the address and the last lookup is more than 5 seconds old, so it needs no restart when the address changes. A UE gets the IPv4 and IPv6 addresses of the name, three of each at most.
  - A session waits for a lookup for 1 second at most. Then, or when the lookup fails, the UE gets the last addresses that the SMF found. If there are none, it gets no address of that name.
  - The SMF logs a warning when the lookups of a name begin to fail, and a line when they work again or the address is another one. It does not log the addresses.
  - UEs that have a session keep the address that they were told.
- A port, an unspecified, loopback, multicast or broadcast address, an address that is there twice, or an unknown key stops the start.
- A change of this section needs a restart of the SMF, and reaches a UE with its next session.
- The DNN needs a UE address pool, as any other, and the UPF a route to the P-CSCF.

## P-CSCF restoration (#1398)

The SMF offers `suppFeat` `"4000110"` on the SM policy create: usage monitoring control (UMC), PCSCF-Restoration-Enhancement and DN-Authorization (#3682), TS 29.512 Table 5.8-1 features 5, 9 and 27. With `smf.qos_monitoring.pcc` it also offers QosMonitoring and PacketDelayFailureReport. When the PCF's UpdateNotify carries `smPolicyDecision.pcscfRestIndication: true` (TS 29.512 §4.2.3.18), the SMF answers 204 and then releases the PDU session for reactivation. The release is the same one a UPF restart triggers:
- the SM policy association is terminated;
- the N4 session is deleted;
- the PDU SESSION RELEASE COMMAND with 5GSM cause #39 "reactivation requested" goes out with the N2 Release Command, under T3592.

The UE then re-establishes the session and selects a P-CSCF again. TS 23.380 also allows a PDU Session Modification that hands the UE a new P-CSCF list. TS 24.501 §6.3.2.2 limits that to a UE the SMF gave P-CSCF addresses at establishment ([`smf.ims`](#p-cscf-addresses-smfims)). This SMF does not use it and always releases: the new session gets the address of that time. A retried copy of the notify starts no second release.

## UE address pools (`smf.session`)

Each entry of the list is one subnet the SMF gives UE addresses, or IPv6 prefixes, from (#2669, #2668). With no IPv4 entry there is one pool, 10.45.0.0/16, for every session. There is no default IPv6 pool.

| Key | Meaning |
|-----|---------|
| `subnet` | Address and prefix length: IPv4 /8 to /29, IPv6 /16 to /63. Each session with IPv6 gets a /64 of an IPv6 subnet. IPv6 subnets are used only when [`smf.pdu_session_types`](#pdu-session-types-smfpdu_session_types) allows IPv6. |
| `gateway` | An address of the subnet that no UE gets. Default: the first one. The network and broadcast addresses are not given out either. |
| `dnn` | The pool is for sessions of this DNN only. |
| `s_nssai` | The pool is for sessions of this slice only: `sst`, and `sd` as six hex digits. Without `sd` it is for every SD of the SST. |
| `dev` | The UPF's TUN device; accepted and not used. |

```yaml
smf:
  session:
    - subnet: 10.45.0.0/16
    - subnet: 10.46.0.0/16
      dnn: ims
    - subnet: 10.47.0.0/24
      dnn: internet
      s_nssai: { sst: 1, sd: "00000a" }
```

- A session takes its address from the entries that name it most closely: DNN and slice, then the DNN, then the slice, then neither. Two entries that name the same are used in the order of the file. A pool that is exhausted is not replaced by a more general one: the create is refused with 5GSM cause #26.
- When no entry is for the session, the create is refused 403 `DNN_NOT_SUPPORTED` with 5GSM cause #27. On S5/S8, where no slice is known, the cause is "Missing or unknown APN".
- A subnet that cannot be read, a gateway outside its subnet, an unknown key and two subnets that overlap stop the start with an error that names the entry.
- The UPF needs the same subnets: its TUN address, routes and NAT (see [UPF](./upf.md)).
- After a change of the subnets, a session restored from the state file keeps its address until it ends, also when that is in no pool any more. The log has their number at the start.

### Static addresses

A subscriber can have an IPv4 address, an IPv6 prefix, or both, for a DNN and slice: `staticIpAddress` of the UDM's session management data (#2732). With the `udrd` of this project it is the `ue` object of the session in the subscriber's document: `"ue": {"ipv4": "10.99.0.7", "ipv6": "2001:db8:99:7::"}`. A session gets that address and SSC mode 1, also when the pool is exhausted.

- Use addresses outside the subnets of `smf.session`. One inside a pool can be with another UE when the subscriber comes, and nothing reserves it before that.
- The UPF needs a route and NAT for these addresses, as for the subnets.
- One session at a time has the address. A second one is refused with the 5GSM cause #26 and a back-off timer of 30 to 62 s.
- The UE gets the /64 of an IPv6 address, and chooses the rest itself.
- A changed address is used from the next session on; the log says so.
- An address that cannot be read, such as an `ipv6Prefix` that is no /64, refuses the session.

### Framed routes

A subscriber can have networks behind the UE, such as a branch office behind a router with a SIM: `ipv4FrameRouteList` and `ipv6FrameRouteList` of the UDM's session management data (#3563, TS 23.501 §5.6.14). With the `udrd` of this project they are `ipv4_framed_routes` and `ipv6_framed_routes` of the session in the [subscriber's document](./udr.md). The SMF needs no setting for them. It gives them to the [UPF](./upf.md#framed-routes), and to the PCF, which tells the BSF.

- An IPv4 session has the IPv4 routes, an IPv6 session the IPv6 routes, an IPv4v6 session both, and an Ethernet session none.
- Only a UPF that announces `FRRT` gets them. With several UPFs the session goes to one of those. The `upfd` of this project has it since the same release.
- **A session does not fail because of a route.** It is set up without the ones it cannot have, with a warning that names the session, and `smf_framed_routes_not_applied_total` counts them by `reason`:
  - `unusable`: the entry is no prefix;
  - `pool`: the route has addresses of a subnet of `smf.session`, of any DNN, unless it is inside that subnet and the UE's own address is in it;
  - `taken`: a session of another subscriber has the same route;
  - `upf`: no UPF for the session announces `FRRT`;
  - `refused`: the UPF refused one of them, and the session has none. The UPF's documentation has the reasons.
- **A new session of the same subscriber takes the routes over.** The older session with one of them is released first, with 5GSM cause #36.
- **A change of the routes in the subscription** releases the session with 5GSM cause #39, so that the UE establishes it again and gets the new ones.
- A PDN connection that starts in EPS has no framed routes, also after its move to 5GS, until the session is established again there. The same is true for a session from the state file of an older SMF.

## Served slices (`smf.served_slices`)

The slices and DNNs that the SMF registers with the NRF as its `smfInfo` (TS 29.510 §6.1.6.2.12). An AMF gives the SMF new PDU sessions of these only (TS 23.501 §6.3.2, #2813). The SMF itself refuses nothing because of this list.

| Key | Meaning |
|-----|---------|
| `s_nssai` | The slice: `sst`, and `sd` as six hex digits. Without `sd` it is every SD of the SST. |
| `dnn` | A list of DNNs. Without it, every DNN. |

```yaml
smf:
  served_slices:
    - s_nssai: { sst: 1 }
    - s_nssai: { sst: 2, sd: "00000a" }
      dnn: [internet, ims]
```

- Without the list and without `SMF_PGW_FQDN` there is no `smfInfo`, and the SMF is selected for every slice and DNN.
- With `SMF_PGW_FQDN` the interworking slice (`SMF_IWK_SNSSAI`) is always registered, for every DNN unless the list has an entry for it. **Without the list it is the only one**, and AMFs that select by slice send the SMF no sessions of other slices. The SMF logs a warning for this at the start.
- An unknown key, an empty DNN or list of DNNs, a wrong SD and two entries for the same slice stop the start with an error that names the entry.

## Network slice instances (`smf.nsi_list`)

The IDs of the network slice instances (NSI IDs) that the SMF serves, for a network with several instances of one S-NSSAI (#3724). The SMF registers them with the NRF as the `nsiList` of its profile (TS 29.510 §6.1.6.2.2). An AMF that got an NSI ID from the NSSF prefers an SMF that lists it (TS 23.501 §5.15.5.2.1). The SMF itself refuses nothing because of this list.

```yaml
smf:
  nsi_list:
    - nsi-1
    - "Slice A, 1"
```

- Without the list, or with an empty one, the profile has no `nsiList`, and the SMF counts as serving every instance.
- The IDs are compared exactly, so write each as the NSSF gives it.
- An ID can have a comma, but a discovery with `nsi-list` cannot ask for it, because the NRF splits that parameter at the commas.
- An empty ID, one that is listed twice and a value that is no list of texts stop the start with an error.

## PDU session types (`smf.pdu_session_types`)

Which types a session can have (#2668, TS 23.501 §5.8.2.2.1). Without an entry for it a DNN has IPv4 sessions only, so IPv6 and Ethernet are off until they are turned on here.

| Key | Meaning |
|-----|---------|
| `allowed` | One or more of `IPV4`, `IPV6`, `IPV4V6` and `ETHERNET`. `IPV4V6` allows `IPV4` and `IPV6` as well. For `ETHERNET` see [below](#ethernet-sessions-smfethernet). |
| `dnn`, `s_nssai` | The sessions the entry is for, as in `smf.session`. The entry that names a session most closely is used. |

```yaml
smf:
  gtpu:
    server:
      - address: 192.0.2.10     # this SMF, for the UPFs
  session:
    - subnet: 10.45.0.0/16
    - subnet: 2001:db8:45::/48
  pdu_session_types:
    - dnn: internet
      allowed: [IPV4V6]
```

To turn IPv6 on:

1. Upgrade the UPFs first. The SMF is the UE's IPv6 router and talks to it through the UPF, which an earlier `upfd` cannot do.
2. Open UDP port 2152 between the SMF and its UPFs, in both directions.
3. Route the IPv6 subnet to each UPF, turn IPv6 forwarding on there, and give each `upfd` the subnet with `--ue-ipv6-subnets 2001:db8:45::/48` (or `UPF_UE_IPV6_SUBNETS`), so that it routes it to its TUN device. The Helm chart and `k8s/manifests/upf.yaml` turn IPv6 off in the UPF's pod (`disable_ipv6`): change that line of their wrapper first.
4. Set the three sections above and restart the SMF. It does not start when an IPv6 type is allowed without an IPv6 subnet or without an IPv4 address in `smf.gtpu`.

The subscription (`pduSessionTypes` in the UDM's `sm-data`) can take types away, never add one. What the UE gets:

| The UE asks for | Allowed | Answer |
|---|---|---|
| a type that is allowed | | that type |
| IPv4v6 | IPv4 alone | IPv4, with 5GSM cause #50 |
| IPv4v6 | IPv6 alone | IPv6, with cause #51 |
| IPv4v6 | IPv4 and IPv6, but not IPv4v6 | IPv4, without a cause: the UE may ask for a second session with IPv6 |
| nothing | | IPv4, else IPv6, else Ethernet: the first that is allowed |
| IPv6 | IPv4 alone | refused, cause #50 |
| IPv4 | IPv6 alone | refused, cause #51 |
| IPv4, IPv6, IPv4v6 or nothing | neither IPv4 nor IPv6, such as when the DNN has IPv4 alone and the subscription IPv6 alone | refused, cause #28 |
| Ethernet | anything but Ethernet | refused, cause #28 |
| Unstructured | | refused, cause #28 |

**The UPF must show that it can.** No feature bit tells it, so the SMF sends a packet with a random value through each UPF and back, in a PFCP session of its own that is deleted at once. It does so after each new association, up to 5 times, 1 s apart, and every 60 s while nothing comes back. Until it has come back the UPF counts as one without IPv6. In a build with `compute-aware-upf`, which spreads sessions over several UPFs, a session with IPv6 goes to one that has shown it. The gauge `smf_upf_cp_tunnel_works{upf="..."}` is 1 or 0 for each UPF, and the log has a line at each change.

**When something is missing for a time** that the DNN and the subscription both allow, the UE is not told that the DNN is without it, because it would not ask again until it is switched off:

| Missing | IPv4v6 | IPv6 alone | IPv4 alone |
|---|---|---|---|
| a free prefix, or a UPF that has shown its tunnel | IPv4, without a cause | refused, cause #26, back-off timer of 30 to 62 s | as always |
| a free IPv4 address | IPv6, without a cause | as always | refused, cause #26, back-off timer of 10 min |
| both | refused, cause #26, back-off timer of 30 to 62 s | refused, the same | refused, cause #26, back-off timer of 10 min |

The UE may ask for the missing one in a second session. The back-off timer holds it back from the whole DNN, also from IPv4, so it is short. `smf_session_ip_shortages_total{reason="no_ipv4_address"|"no_ipv6_prefix"|"no_upf_tunnel"|"no_upf_ethernet"}` counts these cases, the last one for Ethernet, and the log has a warning with the DNN and slice. Add a subnet to `smf.session`, or upgrade the UPF.

- **Address.** The UE makes its own address in its /64 (SLAAC; there is no DHCPv6). The SMF sends a Router Advertisement when the user plane is activated and answers the UE's Router Solicitations. It sends none to an idle UE. After a handover to another gNB the answers go there.
- **Limit.** A UPF passes 20 packets of one session to and from the SMF at once, then 10 a second.
- **The SMF's port** takes packets only on TEIDs it has given out, and only from the UPF of that session.
- **A released prefix** rests for 10 minutes after the UPF has confirmed the deletion. No other UE gets it in that time, a restart with a state file included. A UPF that restarted, or whose association was lost, confirms nothing: the prefixes of its sessions are kept until its next association, and the 10 minutes start then. [When a UPF does not come back](#when-a-upf-does-not-come-back) holds for them too.
- **PCC rules** (#3783). Their flow descriptions can have IPv4 or IPv6 addresses. One of an IP version that the session does not have is left out, and a rule with no other flow description is reported to the PCF as `INACTIVE` with `INCOR_FLOW_INFO`.
- **State file.** The prefixes are in it. An earlier release of the SMF reads such a file but ignores the prefixes, those that rest or wait for a UPF included, and its next write drops them. After an upgrade that follows, a prefix can be given out again without its rest. Release the sessions with IPv6 before a downgrade.
- **From 5GS to EPS** (#3542). With `SMF_EPS_INTERWORKING` a session with IPv6 gets an EPS bearer identity, as one with IPv4 does. On N26 the MME gets the IPv6 address in the PDN Connection IE, as IP Address with instance 1 (TS 29.274 Table 7.3.6-2). The UE keeps its prefix, and the SMF stays its router. An MME that does not read instance 1 takes a session with IPv6 alone for one without an address: upgrade `mmed` before `smfd`. If an MME of another vendor cannot read it, leave IPv6 off for the DNN, or `SMF_EPS_INTERWORKING` off. `mmed` gives the session to the SGW-C, and the downlink goes to the SGW-U (#3703, [SGW-C](sgwc.md#a-ue-from-5gs)). After the move the downlink of a dedicated bearer uses the tunnel of the default bearer.
- **From 5GS to EPS without N26** (#3818, [MME](mme.md#without-n26)). The UE keeps its prefix and its IPv4 address, and is told the prefix again in EPS. The session goes with all its addresses or not at all: when the request is for fewer than it has, the UE gets the ESM cause #54 and asks for a new connection, and the session ends in 5GS when it has that one. That is so for an IPv4v6 session when the MME limits the PDN type to IPv4 because of the subscription, or does not set the Dual Address Bearer Flag. So give the APN the same types in the EPS subscription as in 5GS. A UE that asks for IPv4v6 with a session that has one of the two keeps the session, with cause 18, or 19 when the DNN has both.
- **From EPS to 5GS.** In a handover on N26 a session keeps its addresses, also one that came from 5GS before (#3698) and one with IPv6 that began in EPS (#3542). The SMF stays the router of the UE, and tells it the prefix again when it is in 5GS. When the AMF neither completes nor cancels what it prepared, the SMF ends the preparation after 120 s, and the session goes on in EPS.

### IPv6 in EPS

The same entries decide for a PDN connection on S5/S8 (#3542, TS 23.401 §5.3.1.1). An entry with an `s_nssai` does not count there. **An entry that allows IPv6 gives it to every subscriber of that APN in EPS:** the SMF does not read the PDN type of the subscription there, and `mmed` does not compare it with the request (#3688).

| The UE asks for | Answer, with the cause of TS 29.274 §8.4 |
|---|---|
| a type that is allowed | that type |
| IPv4v6, and one of the two is allowed | that one, cause 18 |
| IPv4v6, and both are allowed but not together, or the MME does not set the Dual Address Bearer Flag | IPv4, cause 19: a second connection with IPv6 is possible |
| IPv4v6, and there is no free prefix, no UPF that has shown its tunnel, or no free IPv4 address | the other one, cause 18 |
| IPv4 or IPv6 alone, and it is not allowed; Non-IP; Ethernet | refused, cause 83 |
| IPv4 or IPv6 alone, and no address of it is free | refused, cause 84 |
| IPv6 alone, and no UPF has shown its tunnel | refused, cause 73 |

- **Address.** As in 5GS the UE makes its own address in its /64. Its Router Solicitations are answered. The SMF is not told when the UE can be reached after an attach, so it also sends three Router Advertisements unasked, each 3 to 16 s after the one before, and one after a change of the downlink.
- **What the UE is told.** `sgwcd` answers `mmed` with cause 16 for 18 and 19 alike (#3687), so the UE gets "PDN type IPv4 only allowed" or "IPv6 only allowed" and does not ask for the second connection by itself.
- **Dedicated bearers** carry the packets of both IP versions, by their filters. A filter without an address is for both. When every filter of a rule in `smf.pcc_rules`, or of a request of the UE, has an address of a version that the connection does not have, there is no bearer: the SMF logs a warning, or refuses the request with cause 76.
- **Restart of the SMF.** PDN connections do not outlive it, whatever their type. With a state file the next SMF deletes them at the UPF ([Unconfirmed session deletions](#unconfirmed-session-deletions-2658)), and their addresses are free again after that, a prefix 10 minutes later. Without one the UPF deletes them with the new association, before it takes a new session, and their addresses and prefixes can be given out again at once.

## Ethernet sessions (`smf.ethernet`)

A session of the type Ethernet carries frames (#3509, TS 23.501 §5.6.10.2). It has no IP address, and the UE is told no DNS server. It is off by default. To turn it on for a DNN:

1. Upgrade the UPFs, and give each of them a TAP device for the DNN: `--ethernet-tap factory=tap0`, see [Ethernet PDU sessions](./upf.md#ethernet-pdu-sessions). The name is the DNN of the session.
2. Allow `ETHERNET` for the DNN in `smf.pdu_session_types` and restart the SMF. An SMF of an earlier release does not start with this value.
3. Allow it in the subscription too (`pduSessionTypes`), if the SMF reads the subscription.

```yaml
smf:
  pdu_session_types:
    - dnn: factory
      allowed: [ETHERNET]
  ethernet:                       # optional
    - dnn: factory
      allowed_vlan_tags: [7, 8]
```

| Key | Default | Meaning |
|-----|---------|---------|
| `allowed_vlan_tags` | none | At most 16 VLAN IDs, 1 to 4094. With it only frames whose outer tag is one of them pass, in both directions; a frame without a tag does not. |
| `vlan_tag_type` | `C_TAG` | Whether the allowed tags, also those of the subscription, are C-TAGs (Ethertype 8100) or S-TAGs (88A8). With `C_TAG` a frame with an S-TAG is dropped. |
| `mac_inactivity_time` | `300` | After so many seconds without a frame from it, a MAC address counts as no longer in use, and the PCF is told. |
| `arp_proxy` | `false` | The UPF answers ARP requests for devices that it knows, see below. |
| `nd_proxy` | `false` | The same for IPv6 Neighbour Solicitations. |
| `dnn`, `s_nssai` | | The sessions the entry is for, as in `smf.session`. |

- **Subscription.** `allowedMacAddresses` (at most 16) are the only source addresses that the UE may use. `vlanTagAllowed` (at most 16) replaces the configured VLAN tags. If one of the two cannot be read or has more entries, or if there is a `vlanTagHandlingInfo`, which this SMF does not support, an Ethernet session is refused with cause #38. Other sessions are not affected. A change of these lists holds for new sessions only.
- **UPF.** The UPF says at the association that it forwards frames. When it does not, or has no TAP device for the DNN, the UE is refused with cause #26 and a back-off timer of 30 to 62 s, and is given no other type instead. In a build with `compute-aware-upf`, which spreads sessions over several UPFs, one that forwards frames is chosen, so each of those needs a TAP device for each Ethernet DNN.
- **PCC rules.** `ethFlowDescription` with MAC addresses, Ethertype, VLAN tags and, for IPv4 and IPv6, `fDesc` is enforced at the UPF and told to the UE. A `flowDescription` for any IP packet stands for every frame. A rule is reported to the PCF with `INCOR_FLOW_INFO` when it has another `flowDescription`, a range of MAC addresses, or an address or tag that the session may not have. It is reported with `RES_LIM` when the filters of the session no longer fit into one message to the UPF (32 KiB). With many allowed addresses and tags that can happen from about 10 rules on: each rule has a filter for each tag, with every address.
- **MAC addresses at the PCF.** When the PCF asks with the trigger `UE_MAC_CH`, it is told of each address that the UE uses, and when it is no longer used, one address in an update. When the PCF cannot be reached, the SMF sends the update again. At most 1024 addresses of a session are kept. No MAC address is in the log at info level or above.
- **ARP requests and Neighbour Solicitations.** With `arp_proxy: true` the SMF asks the UPF to answer ARP requests from the addresses that it has seen (#3554, TS 23.501 §5.6.10.2), so that a request does not go to every UE and page the idle ones. `nd_proxy: true` does the same for IPv6 Neighbour Solicitations. [The UPF](./upf.md#ethernet-pdu-sessions) says which ones it answers. Both hold for new sessions. Upgrade the UPFs first: one of an earlier release refuses a session with either. For `nd_proxy` the SMF names the solicitations by the application ID `ipv6-neighbour-solicitation` (TS 29.244 §5.13.3), which a UPF of another vendor has to be configured with.
- **Not supported.** A UE that asks for a QoS rule of its own gets cause #32. An Ethernet session goes without an I-UPF, also where `smf.intermediate_upf` has one for the DNN. It gets no EPS bearer identity and does not move to EPS. Only SSC mode 1 is given, as for every session.
- **State file.** The sessions are in it. An earlier release of the SMF cannot read an Ethernet session: at its start it drops the session and tells the AMF, but the session stays at the UPF and its policy at the PCF. Release the Ethernet sessions before a downgrade.

## User plane security (`smf.up_security`)

Whether the NG-RAN must, should or must not protect the integrity and the confidentiality of a session's user plane (#2666, TS 23.501 §5.10.3). The policy of the subscription (`upSecurity` in the UDM's `sm-data`) comes first; the entries of this list are for a subscription without one. With neither, the NG-RAN is told nothing and follows its own configuration.

| Key | Meaning |
|-----|---------|
| `integrity` | `required`, `preferred` or `not_needed`. |
| `confidentiality` | The same values. |
| `dnn`, `s_nssai` | The sessions the entry is for, as in `smf.session`. The entry that names a session most closely is used. |

```yaml
smf:
  up_security:
    - integrity: preferred
      confidentiality: required
    - dnn: ims
      s_nssai: { sst: 1 }
      integrity: required
      confidentiality: required
```

- The policy is decided at the establishment and stays for the life of the session. It goes to the NG-RAN with each setup of the user plane, a handover included.
- When integrity protection is required and the UE has none on NR, the create is refused 403 `INTEGRITY_PROTECTED_MDR_NOT_ACCEPTABLE` with 5GSM cause #82.
- When the NG-RAN cannot do what is required, the session is released. When it cannot do what is preferred, that is logged at info level.
- A session whose integrity protection is required gets no EPS bearer identity and does not move to EPS. A PDN connection on S5/S8 is refused ("Service denied") when the entry for its APN requires integrity protection; entries with an `s_nssai` do not count there.
- An emergency session is not refused or released for this: "required" is "preferred" for it, and an unauthenticated UE gets "not needed".
- An unknown key or value, a missing one, and two entries for the same DNN and slice stop the start with an error that names the entry.

## Always-on PDU sessions (`smf.always_on`)

A UE sets up the user plane of an always-on session each time it becomes connected, also without data to send (#2664, TS 23.501 §5.6.13). The UE can ask for such a session, and this list decides. Without an entry for the session it is not allowed.

| Key | Meaning |
|-----|---------|
| `policy` | `not_allowed`; `allowed`: always-on when the UE asks for it; `required`: always-on for every UE. |
| `dnn`, `s_nssai` | The sessions the entry is for, as in `smf.session`. The entry that names a session most closely is used. |

```yaml
smf:
  always_on:
    - dnn: ims
      policy: allowed
    - dnn: tsn
      s_nssai: { sst: 2 }
      policy: required
```

- The UE is told in the PDU SESSION ESTABLISHMENT ACCEPT: "required" when the session is always-on, "not allowed" when it is not and the UE asked. A UE that did not ask for a session that is not always-on is told nothing.
- A session that has moved from EPS had no such request. Its UE is told in the answer to the first modification that it asks for (TS 24.501 §6.3.2.2).
- A changed list holds for the sessions established after the restart of the SMF, and for one that its UE takes over with a new request.
- An unknown key or value, a missing `policy`, and two entries for the same DNN and slice stop the start with an error that names the entry.

## Secondary authentication (`smf.secondary_authentication`)

A data network can want to authenticate the UE itself, with a DN-AAA server, before the UE gets a PDU session (#2670, TS 23.501 §5.6.6, TS 23.502 §4.3.2.3). The SMF carries EAP between the UE and the server, over RADIUS (RFC 2865, RFC 3579). It does not look into the EAP method. Without this list no session is authenticated in this way.

| Key | Meaning |
|-----|---------|
| `dnn` | The data network. |
| `s_nssai` | As in `smf.session`; optional. The entry that names a session most closely is used. |
| `when` | `always`; or `subscribed`: when the subscription of the UE has `secondaryAuth` true (TS 29.503); in the subscriber record of the UDR here that is [`secondary_auth`](./udr.md) of the session. The subscription is read only with `SMF_UDM=1`. |
| `servers` | The DN-AAA servers, each with `address` (an IP address), `port` (1812) and `secret_file`. The next one is asked when one does not answer. |
| `timeout_ms` | How long the first wait for an answer is, 100 to 10000 (2000). Each next wait is twice as long, up to 16 s. |
| `attempts` | How often one server gets a request, 1 to 5 (3). |
| `dynamic_authorization` | `true`: the servers of the entry may end or change a session, see [below](#a-dn-aaa-server-ends-or-changes-a-session-3682) (`false`). |

```yaml
smf:
  secondary_authentication:
    - dnn: enterprise
      s_nssai: { sst: 1 }
      when: always
      servers:
        - address: 10.0.0.5
          secret_file: /etc/nextg/dn-aaa/secret
```

- **The secret** is in a file, such as a mounted Secret, and not in the YAML. The file is read at the start. A line end at its end is not a part of the secret.
- **Protect the path to the server.** RADIUS encrypts nothing here and protects its packets with MD5 only. The SMF talks to the server directly and not through the UPF, so the server must be reachable from the SMF.
- **The course.** The AMF gets an answer to its create at once, with the reference of the SM context and without a message for the UE. The UE gets the EAP requests in PDU SESSION AUTHENTICATION COMMAND messages, and at the end the accept or the reject. The PCF and the UPF are asked only after the server has accepted. The AMF must take a create answer without N1 and N2 information; the AMF of this release does.
- **The identity** is the one in the SM PDU DN request container of the UE's request. If the UE sends none, it is asked for it. The server gets it as User-Name, with the DNN as Called-Station-Id and the MSISDN, if there is one, as Calling-Station-Id. Neither the identity nor an EAP message is logged.
- **A refusal** has the 5GSM cause #29. It follows when the server rejects the UE, when no server answers, when the UE does not answer (T3590, 15 s, five times), when it all takes longer than 75 s or 50 rounds, and when the identity in the request is not a network access identifier. A session is never let through because the server is down.
- **A subscription with `secondaryAuth` true and no entry here** is refused as well, for 5GS and EPS. The log has one warning for each such DNN.
- **Not authenticated**: an emergency session (in 5GS by its request type), and a request for a session that exists.
- **Emergency in EPS.** EPS knows an emergency connection by its APN alone: a Create Session Request does not say that it is one. An APN in `smf.emergency_dnns` is let through before the entries above and before any read of the subscription, so also when the UDM is down. The list is `[sos]` when it is absent, as `pcf.policy.emergency_dnns` of the PCF; keep the two the same. The APN is compared on its Network Identifier and in any case, so `sos.mnc001.mcc001.gprs` counts too (TS 23.003 §9.1). An empty list makes no APN an emergency one; anything but a list of DNNs stops the start. If the network uses another emergency APN and it is not in the list, its connections can be refused.
- **EPS.** There is no such authentication for a PDN connection. One to a DNN whose PDU sessions would need it, on any slice, is refused with the GTPv2 cause "User authentication failed". This holds for an entry with `always`, and for a subscription with `secondaryAuth` true.
- **When the subscription cannot be read** (with `SMF_UDM=1`), it is not known whether it has `secondaryAuth`:

  | | An entry names the DNN | No entry names it |
  |---|---|---|
  | PDU session (5GS) | refused, 5GSM cause #38 | refused, 5GSM cause #38 |
  | PDN connection (EPS) | refused, "User authentication failed" | **let through**, with a warning in the log for the DNN, at most one in ten minutes |

  So give each data network that needs the authentication an entry, also with `when: subscribed`. Without `SMF_UDM=1` no subscription is read, and only `always` has an effect.
- **What the server gets**: User-Name, NAS-Identifier (`nextgcore-smfd`), Called-Station-Id, Calling-Station-Id, Acct-Session-Id, EAP-Message, Message-Authenticator, the State that it sent, and in the first request 3GPP-Supported-Features.
- **Not supported**: the other 3GPP attributes of TS 29.561, authorization data for an Ethernet session (MAC addresses, VLAN tags), L2TP, a new authentication while the session is up, accounting, RADIUS over TLS, and Diameter (#3682).
- The setting holds for sessions established after the start of the SMF. A restart ends an authentication that runs; the UE asks again.
- An unknown key or value, a missing one, a secret file that cannot be read or is empty, and two entries for the same DNN and slice stop the start with an error that names the entry.

`smf_secondary_authentication_total{result}` counts how they end (see [Observability](../observability.md)).

### What the server authorizes (#3682)

The Access-Accept can have authorization data for the session (TS 23.501 §5.6.6, TS 29.561 §11.3). They go before those of the subscription, also when the subscription changes later:

| Attribute | Effect |
|---|---|
| 3GPP-Session-AMBR-v2 (26/10415/116), 3GPP-Session-AMBR (114) | The Session-AMBR: for the PCF as `subsSessAmbr`, and the PCF decides; without a PCF it is that of the session. The first one is used when both are there. A direction that it does not have comes from the subscription. |
| Framed-IP-Address (8), Framed-IPv6-Prefix (97, a /64) | The address of the UE, as a static one of the subscription. `255.255.255.254` and `255.255.255.255` are none: the SMF chooses. |
| Framed-Route (22), Framed-IPv6-Route (99) | The networks behind the UE, as framed routes of the subscription. The gateway and the metrics in it are not used. |
| 3GPP-Authorization-Reference (112) | For the PCF as `authProfIndex`. Without a PCF it has no effect, nor with the PCF of this repository, which has no such profiles. |
| User-Name (1) | The name that the server uses for the session from then on. |

An AMBR, an address or a reference that cannot be used, or an address that another session has, refuses the session with the 5GSM cause #29, or #26 for the address in use. A route that cannot be used is left out, with a warning. Other attributes have no effect. The first Access-Request has 3GPP-Supported-Features (117) with `eSessionAMBR`.

### A DN-AAA server ends or changes a session (#3682)

With `dynamic_authorization: true` the servers of an entry can end a session that they have authenticated, with a RADIUS Disconnect-Request, and change its Session-AMBR, with a CoA-Request (TS 29.561 §11.2.3, §11.2.4, RFC 5176). The SMF then listens on UDP port 3799 of all its IPv4 addresses, or on the address and port in `smf.dynamic_authorization_listen`. Without such an entry the port is closed, and `smf.dynamic_authorization_listen` alone stops the start.

```yaml
smf:
  dynamic_authorization_listen: 10.0.0.2:3799
  secondary_authentication:
    - dnn: enterprise
      when: always
      dynamic_authorization: true
      servers:
        - address: 10.0.0.5
          secret_file: /etc/nextg/dn-aaa/secret
```

- **A Disconnect-Request.** The server gets a Disconnect-ACK, and the SMF releases the PDU session with the 5GSM cause #29. One that has moved to EPS ends with a Delete Bearer Request. A UE whose accept is still on its way gets the accept first.
- **A CoA-Request** has a 3GPP-Session-AMBR-v2 or a 3GPP-Session-AMBR. The server gets the CoA-ACK when the SMF has it. The SMF then tells the PCF (`SE_AMBR_CH`), and gives the UPF, the NG-RAN and the UE what the PCF decides. If the PCF or the UPF does not take it, the SMF tries it again after 5 s, 15 s, 1 min and 4 min; then the log has an error, and the session keeps what it has. No other authorization can be changed. For a session in EPS the MME gets it instead of the NG-RAN and the UE (see `SMF_EPS_INTERWORKING`). A session whose UE has no accept yet, or that ends, is "Session Context Not Found" (503).
- **The session** is named by the Acct-Session-Id (44) of the Access-Request: the address of the SMF (the one of its CP F-SEID) and the Charging ID, in hexadecimal. It is required. A Disconnect-Request ends the whole PDU session, never a single QoS flow.
- **Who may.** The request has to come from the address of a server of the entry, with the secret of that server. A server reaches only the sessions that it has authenticated itself; any other one is "Session Context Not Found" (503) for it, also when another server of the same entry has authenticated it.
- **Required in each request**: Message-Authenticator (80) and Event-Timestamp (55). The time may be 300 s from the clock of the SMF at most, so both need the right time.
- **Dropped without an answer**: an unknown address, a wrong secret or no Message-Authenticator, and a wrong or missing time. Only `smf_dn_aaa_requests_total{result}` and the log tell them apart.
- **Checked when they are there**: User-Name (the one of the Access-Accept, if it had one), Called-Station-Id, Calling-Station-Id, Framed-IP-Address and Framed-IPv6-Prefix have to be those of the session (else 503), NAS-Identifier and NAS-IP-Address those of the SMF (else 403).
- **Class, Acct-Terminate-Cause and Proxy-State** are allowed. Any other attribute, one of 3GPP such as the 3GPP-Teardown-Indicator too, gets a NAK with "Unsupported Attribute" (401). A CoA-Request without a Session-AMBR gets 402, one with a value that cannot be used 407, and one with a Service-Type, such as "Authorize Only", 405.
- **After a restart** of an SMF with a state file, the server can end the restored sessions as before. The state file has the identity of the UE and what the server has authorized for that. Sessions of an earlier release cannot be ended in this way. If the SMF stops between the Access-Accept and the accept for the UE, a release that the server has asked for in that moment is lost, although it got the ACK.
- Open the port to the DN-AAA servers only, for example with a NetworkPolicy. The shipped manifests do not publish it.

## Logging and other settings

- **Subscribers in the log (#3323).** At info level and above the log has no SUPI, GPSI or PEI. A UE has a name such as `ue-3f9a10c2`, the same in all lines of one run of the SMF and another one after a restart. To find the lines of a subscriber, run the SMF with `RUST_LOG=nextgcore_smfd=debug`: at each session establishment one line has the name and the SUPI. A callback URI of a consumer is logged without its last segment and without a SUPI.
- **PFCP addresses** are the `SMF_PFCP_*` and `UPF_PFCP_*` environment variables, the metrics port is `SMF_METRICS_PORT`.
- **TLS** follows `NEXTGCORE_SBI_PROFILE` (see [Configuration Overview](./overview.md)).

A key that this page does not name is ignored without a message, see [Keys that no NF reads](overview.md#keys-that-no-nf-reads).

## Limits (#3258)

`global.max.ue` is the number of UEs that can have a session at the same time: 1024 when it is not set or 0. The SMF holds four times as many sessions and eight times as many bearers. A UE no longer counts when its last session has ended.

At a limit a new session is refused with `500 INSUFFICIENT_RESOURCES` and 5GSM cause #26. The SMF logs an error that names `global.max.ue`, and `smf_limit_refusals_total{limit="ue"|"session"}` counts it. Sessions restored from the state file count too, but are always kept.

## Subscribed default DNN (#204)

`dnn` is **optional** in `SmContextCreateData` (TS 29.502 §6.1.6.2.2). When the UE omits the DNN IE the AMF omits the member — it used to substitute the literal `"internet"`, so any deployment whose subscribers do not all default to a DNN of that name attached DNN-less sessions to the **wrong data network**, silently, because the session established fine against it. The SMF now selects the subscribed default itself, which is correct per TS 23.501 §6.2.2: the SMF is the NF that retrieves SM subscription data.

Resolution, in order:

1. `Nudm_SDM_Get` on **`smf-select-data`** (`SmfSelectionSubscriptionData`), because the default-DNN flag is `DnnInfo.defaultDnnIndicator` and lives there. `sm-data`'s `dnnConfigurations` has **no** default flag (TS 29.503 Table 5.5.2.4-1), so it cannot answer this question.
2. The `dnnInfos` entry flagged `defaultDnnIndicator: true` wins.
3. If exactly **one** DNN is subscribed for the S-NSSAI and none is flagged, that one is used — unambiguous.
4. Otherwise the session is **refused** with `400 MANDATORY_IE_MISSING`, listing the candidate DNNs. Choosing among several unflagged DNNs would invent an answer the subscription does not give.

Failure causes are distinct so an operator can tell a provisioning gap from an unreachable UDM: `MANDATORY_IE_MISSING` for "the subscription supplies no usable default", `500 SYSTEM_FAILURE` for "no UDM endpoint" or "the UDM answered with an error or an unusable body", and `504 PEER_NOT_RESPONDING` for "the UDM did not answer" (#1097).

**Limit worth knowing:** `udrd` sends `defaultDnnIndicator` only for a DNN whose `default_dnn_indicator` is set in the subscription. A subscriber with **two or more DNNs on one S-NSSAI, none of them marked, cannot establish a DNN-less PDU session** (it is refused, with the candidates named), unless `amf.default_dnn` names one. The AMF applies rules 2 and 3 itself when it has the subscription data (#2814, #3980), so the SMF sees such a request only when the AMF could not choose.

No `single-nssai` query parameter is sent, even though TS 29.503 §5.2.2.2.1 allows scoping: the value is JSON and must be percent-encoded, but the shared SBI server stores query values verbatim without decoding them (issue #65), so a scoped query cannot round-trip to the in-tree UDM. The S-NSSAI's entry is selected locally by key instead.

## SM context lifecycle (#78)

`POST /sm-contexts` now **registers** the session in the SMF context list and takes
the `smContextRef` from the session itself. Before #78 it minted a reference from a
counter and registered nothing, so every `Retrieve` answered
`404 CONTEXT_NOT_FOUND` for a session that had just been created successfully. The
reference is read back out of the session rather than computed alongside it because
`sess_add_by_psi` mints it from the *same* counter — computing both would consume the
counter twice and leave the handler's reference one behind the session's.

**Serving-AMF binding (#1860).** The `smContextRef` is `{index}-{32 random hex}`, so
one reference says nothing about another, and only the full string resolves. Each SM
context is bound to the verified identity of the AMF that created it: the access
token's `sub`, or its client certificate's NF Instance ID (not an SCP's). The binding
is persisted with the policy binding. Modify, release and retrieve from any other
caller are refused `403` before the handler runs. An AMF change (TS 29.502 Table
6.1.6.2.3-1: `servingNfId` with the new `smContextStatusUri`) is admitted only from the
new AMF itself, whose verified identity must be that `servingNfId`. A context created
with no verified identity (the `dev` profile), or restored from a snapshot written
before #1860, is not bound.

**Sessions with another anchor (#2738).** This SMF is not a V-SMF or an I-SMF. A create
with `hSmfUri` (home-routed roaming) or `smfUri` (a session with an I-SMF) is refused `403
NOT_SUPPORTED_WITH_ISMF`, with 5GSM cause #32 for the UE. This also holds for a move from
EPS, which has no message for the UE. Nothing is set up, and a session that the UE has
stays. The AMF of this core sends neither attribute.

A create that fails after registration **rolls the registration back**. An abandoned
registration would be an SM context the AMF never learned about and will never
release.

| Operation | Before #78 | Now |
|---|---|---|
| Retrieve, known ref | `404 CONTEXT_NOT_FOUND` (nothing was registered) | `200` with `SmContextRetrievedData` including the required `ueEpsPdnConnection` |
| Retrieve, unknown ref | `404`, body `{"status","cause"}` at `application/json` | `404` ProblemDetails at `application/problem+json` |
| Update, unknown ref | `200` | `404` + ProblemDetails (TS 29.502 §5.2.2.3.2) |
| Release, unknown ref | `204` | `404` + ProblemDetails (TS 29.502 §5.2.2.4) |
| Release body | not parsed at all — the handler took no body argument | `SmContextReleaseData` (`cause`, `n2SmInfo`, `vsmfReleaseOnly`) |
| `HANDOVER_REQUIRED` / `_REQ_ACK` / `_COMPLETE` / `_CANCEL` | `400 N2_SM_ERROR` via the catch-all | processed, `hoState` driven per TS 29.502 §5.2.2.3.4 |
| PFCP Downlink Data Report | logged only | drives `Namf_Communication_N1N2MessageTransfer` toward the serving AMF |

**The handover states deliberately do not touch the user plane until completion.**
`PREPARING` and `PREPARED` leave the DL tunnel on the source gNB, because until the
UE has actually moved the source is still serving it and re-pointing the UPF would
black-hole downlink traffic for the whole handover-execution window.
`HANDOVER_COMPLETE` switches it, through the same `pfcp_session_modify` call a path
switch uses, and **says so in the log when the request carried no decodable target
F-TEID** — a bare 200 would leave an operator unable to tell a switched tunnel from
an unswitched one. `HANDOVER_CANCEL` has nothing to undo, which is exactly why the
earlier states do nothing.

**Paging carries the N2 form, not the N1 form.** TS 23.502 §4.2.3.3 has the SMF send
N2 SM information so the AMF can re-establish the user plane; there is no NAS message
to deliver to a sleeping UE. So the DLDR path posts an `n2InfoContainer` (with the
QFI the UPF reported, so the gNB knows which flow to restore) rather than reusing the
`n1MessageContainer` sender the 5GSM timer path uses. A DLDR for a session whose user
plane is **not** `DEACTIVATED` does not page: TS 29.244 §7.5.8.2 scopes the report to
a deactivated connection, and paging a connected UE is a spurious service request.

**Limits worth knowing:**

- `ueEpsPdnConnection` is the PDN Connection IE of TS 29.274 Table 7.3.1-2, with the
  default bearer and a dedicated bearer for each QoS flow that has an EPS bearer identity
  (`smf.policy.eps_bearers_per_session`). A change of the PCC rules while the UE is in EPS
  does not change its bearers yet (#3805).
- `vsmfReleaseOnly` is parsed and **logged, not honoured**: this SMF has no
  V-SMF/H-SMF split on the `sm-contexts` path, so acting on the flag would mean
  pretending to a split that does not exist.
- A QoS flow is an EPS bearer only when its 5QI has a QCI (#3806). The standardized 5QIs
  1 to 10, 65 to 67, 69 to 76, 79, 80 and 82 to 85 have the QCI of the same number (TS 23.502
  Annex C, TS 23.203 Table 6.1.7-A and B). The 5QIs 86 to 90 and the non-standardized ones have
  none: a session with such a 5QI on its default flow does not move to EPS.
- The create handler's *success* path is unreachable in this tree's test harness (it
  needs a PFCP-responding UPF, and no test establishes an N4 session), so what tests
  cover is the registration function's invariant plus the rollback contract.

## Honesty notes

- Behavior above is grounded in `nextgcore/src/bins/nextgcore-smfd/src/main.rs` and the docker example config; 3GPP TS references are quoted from code comments, not a conformance claim.
- The SMF is validated in matched-simulator and docker E2E runs against nextgsim peers; it has not been certified against third-party equipment or an external conformance suite.
- There is no `nextgcore/configs/smf.yaml`; example configs live at `docker/rust/configs/5gc/smf.yaml` (plus `k8s/manifests/smf.yaml` and the Helm template).

## Event subscriptions

An `Nsmf_EventExposure` subscription follows `expiry`, `notifMethod` `ONE_TIME`, `maxReportNbr`,
`ImmeRep` (the PDU sessions established now) and `sampRatio`. The SMF stores at most 4096
subscriptions, 1024 of one consumer, and answers `500 INSUFFICIENT_RESOURCES` above that. The
limits are fixed.

A subscription is about one UE (`supi`, `gpsi`), a group of UEs (`groupId`) or any UE. The groups of
a UE are the `internalGroupIds` in its sm-data. They are read when a session is established, and
again when the UDM notifies a change. For a group the maximum number of reports holds for each member
and event (TS 23.502 §4.15.1), so the subscription stays until it expires or its consumer removes it.
Without `SMF_UDM=true` the SMF asks no UDM, does not know the groups, and answers a `groupId` with `400`.

With the feature PduSessionStatus (`"supportedFeatures": "4"`), `PDU_SES_EST` and `PDU_SES_REL` also have the DNN, the PDU session type, the IPv4 address and the IPv6 prefix of the session (#2734).

The events sent are `PDU_SES_EST`, `PDU_SES_REL` and `QOS_MON`. A subscription to another one, such
as `UP_PATH_CH`, is stored and answered with `201`, and no notification follows for that event:
TS 29.508 has no error for an event that an SMF does not detect.

Notifications are sent in order for each subscription, and no session waits for them. After a
failure the SMF waits 1 s, twice as long after each further one, at most 60 s. Subscriptions and
waiting notifications are in memory only: a restart loses them. A graceful shutdown waits at most
3 s for consumers that have not failed.

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `smf_event_notifications_total` | counter | `result` | Nsmf_EventExposure notifications: `delivered`, `refused` (another answer, not sent again), `failed` (one attempt: no answer, 429 or 5xx), `dropped` (given up after 5 attempts, or more than 256 waiting for one subscription) |
