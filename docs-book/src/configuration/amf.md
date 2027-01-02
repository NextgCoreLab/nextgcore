# AMF Configuration

`nextgcore-amfd` (Access and Mobility Management Function) reads a single YAML file, `/etc/nextgcore/amf.yaml` by default (override with `-c/--config`). Configuration is intentionally forgiving: every field is `Option`al in the typed config structs, and a missing/unreadable/unparsable file or missing `amf:` section logs a warning and continues with built-in defaults rather than failing startup.

> **Honesty note:** this configuration surface has been validated against matched nextgsim peers and in-process strict-peer tests; it is not third-party certified for 3GPP conformance.

## Example (`configs/amf.yaml`)

```yaml
# NextGCore AMF Configuration
# PLMN 999-70, TAC 1, S-NSSAI SST=1

amf:
  amf_name: "NextGCore AMF"

  guami:
    - plmn_id:
        mcc: "999"
        mnc: "70"
      amf_id:
        region: 1
        set: 1
        pointer: 1

  tai:
    - plmn_id:
        mcc: "999"
        mnc: "70"
      tac: 1

  plmn_support:
    - plmn_id:
        mcc: "999"
        mnc: "70"
      s_nssai:
        - sst: 1

  security:
    integrity_order: ["NIA2", "NIA1", "NIA0"]
    ciphering_order: ["NEA2", "NEA1", "NEA0"]

  # Which gNBs a CM-IDLE UE is paged on; see "Paging strategy" below.
  # paging:
  #   strategy: registration-area

  # REGULATORY switch, default true. Read "Unauthenticated emergency service"
  # below before changing it: this key decides whether an emergency call
  # connects when the AUSF is unreachable, and the correct value is a matter of
  # local law, not of taste.
  emergency:
    allow_unauthenticated: true
```

## Parameters

All keys live under the top-level `amf:` section. Types and defaults below come from the `#[derive(Deserialize)]` structs and the `load_config` logic in `src/bins/nextgcore-amfd/src/lib.rs`.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `amf_name` | string | none | Human-readable AMF name, stored in the AMF context and logged at startup. |
| `relative_capacity` | 0 to 255 | `255` | How many of the new UEs a gNB gives this AMF, relative to the other AMFs of its AMF Set (TS 23.501 §5.19.3): with 200 and 100 the first one gets two of three. With 0 it gets no new UE while another AMF has more. Registered UEs stay with their AMF. The gNBs learn it at their NG Setup. |
| `network_name.full` | string | empty (`NetworkName::default()`) | Full network name presented to UEs. |
| `network_name.short` | string | empty | Short network name presented to UEs. |
| `guami` | list | empty list | Served GUAMI list. An entry with no `plmn_id`, or one leaving its `mcc` or `mnc` out, is skipped; a malformed `mcc` or `mnc` fails the load (#2115). |
| `guami[].plmn_id.mcc` / `.mnc` | string | required per entry | PLMN identity, as quoted digit strings: an MCC is 3 digits and an MNC 2 or 3 (TS 23.003 §2.2). A YAML number (`mcc: 999`) or a string of the wrong length fails the load (#2115); see the PLMN note below. The same rule applies to `tai[]` and `plmn_support[]`. |
| `guami[].amf_id.region` | u8 | `0` | AMF Region ID. |
| `guami[].amf_id.set` | u16 | `0` | AMF Set ID. |
| `guami[].amf_id.pointer` | u8 | `0` | AMF Pointer. |
| `tai` | list | empty list | Served TAI list. |
| `tai[].plmn_id` | object | required per entry | PLMN identity (same string-or-int handling as GUAMI). |
| `tai[].tac` | u32 | `0` | Tracking Area Code for this TAI (single TAC per entry, stored as a TAI list-0). |
| `plmn_support` | list | empty list | Supported PLMN + slice list. |
| `plmn_support[].plmn_id` | object | required per entry | Supported PLMN identity. |
| `plmn_support[].s_nssai` | list | empty list | Slices for the PLMN. |
| `plmn_support[].s_nssai[].sst` | u8 | `1` | Slice/Service Type. |
| `plmn_support[].s_nssai[].sd` | u32 | none | Slice Differentiator (optional; omitted = no SD). |
| `plmn_support[].equivalent_plmns` | list of `{ mcc, mnc }` | empty list | The PLMNs that are equivalent to this one (#3522), 15 at most. A UE that it serves gets them in the Registration Accept, and its gNB in the Mobility Restriction List, so that both may take the UE there. The subscription's RAT restrictions and an EPC restriction are told to the gNB for each of them; forbidden areas and service areas are of the serving PLMN only. A UE in an SNPN gets none (TS 24.501 §5.5.1.2.4). The PLMN of the entry itself, one named twice, more than 15, and an incomplete or malformed one **fail the load**. |
| `allow_all_subscribed_nssai` | bool | `false` | `true`: the Allowed NSSAI has every Subscribed S-NSSAI that is served here, not only those that the UE asked for (TS 23.501 §5.15.5.2.1, #2794). |
| `default_dnn` | list of `{ s_nssai: { sst, sd }, dnn }` | empty list | The DNN of a PDU session for which the UE names none, on a slice for which the subscription marks no DNN as the default. Without an entry the AMF takes the only DNN that is subscribed for the slice, but never the wildcard DNN or the emergency DNN; with several the SMF decides, and refuses the session. An entry without an SST from 1 on, or without one valid DNN, stops the start. |
| `security.integrity_order` | list of strings | empty list | The NAS integrity algorithms by priority, the preferred one first. A UE gets the first one that it supports (TS 33.501 §6.7.1.1). `NIA0` to `NIA3`, for 1 to 3 also with the prefix `128-`; another name stops the start. Without the list, or with an empty one: NIA2, NIA1, NIA3. NIA0 comes last wherever it is, and a UE that supports nothing else is refused, as NIA0 is for unauthenticated emergency sessions only (§5.2.3). |
| `security.ciphering_order` | list of strings | empty list | The NAS ciphering algorithms by priority, as `security.integrity_order`. `NEA0` to `NEA3`; another name stops the start. Without the list, or with an empty one: NEA2, NEA1, NEA3, NEA0. NEA0 is no ciphering. It comes last wherever it is; for no ciphering list it alone. A UE that supports none of the list gets NEA0. The AMF logs a warning at the start when a null algorithm stands before others in either list, and when this list has NEA0 alone. |
| `security.horizontal_derivation_at_handover` | bool | `false` | In a handover to another AMF, give it a K_AMF derived from the one in use and not that one itself (TS 33.501 §6.9.2.3.3, #3578). See [below](#from-this-amf-to-another-one-2839). |
| `sbi.client.nrf` | list of `{uri}` | none | NRF client endpoints. Only the **first** entry's `uri` is used, seeded into the SBI context for NF registration. |
| `sbi.oauth2.require` | bool | `false` | Opt-in SBI OAuth2 enforcement (producer token verification + outbound Bearer-token attach; code comments cite TS 33.501 §13.4.1, TS 29.510 §5.4.2). Parsed root-key-agnostically: true if any top-level section sets it. `NEXTGCORE_SBI_OAUTH2_REQUIRE` env var takes precedence. With enforcement on but no NRF URI configured, the server fails closed (503). |
| `nas.use_nextgcore_security` | bool | `false` | NAS-security canary knob. Default off keeps the legacy byte-for-byte NAS path. The `AMF_NAS_SECURITY` env var overrides this YAML value. |
| `time.t3512.value` | u64 (seconds) | `540` | Periodic registration update timer sent to the UE in the Registration Accept (GPRS Timer 3). The mobile-reachable timer is derived from it (T3512 + 240 s) unless `AMF_MOBILE_REACHABLE_SECS` overrides it. |
| `ims_voice_over_ps` | bool | `false` | Tell the UEs that voice over IMS works here. The AMF does not check that it does. See [Voice over IMS](#voice-over-ims-3866). |
| `mico.enabled` | bool | `true` | Give MICO mode to the UEs that ask for it. See [MICO mode](#mico-mode-3632). |
| `mico.max_t3512` | u64 (seconds) | `86400` | The longest T3512 that a UE in MICO mode gets. A value that GPRS timer 3 (TS 24.008 §10.5.7.4a) cannot have, or an unknown key under `mico`, stops the start. |
| `extended_drx.enabled` | bool | `true` | Give extended DRX to the UEs that ask for it. See [Extended DRX](#extended-drx-3632). |
| `extended_drx.max_cycle_ms` | u64 (milliseconds) | `10240` | The longest cycle that a UE gets: 2560, or that doubled up to twelve times (10485760). One above 10240 needs gNBs whose Hyper-SFN follows the GPS time. Another value, or an unknown key under `extended_drx`, stops the start. |
| `extended_drx.paging_time_window_ms` | u64 (milliseconds) | `20480` | The Paging Time Window for a cycle above 10240, but not more than half of the cycle: a multiple of 1280 up to 40960. Another value stops the start. |
| `time.t3502.value` | u64 (seconds) | none | T3502 in the Registration Accept (GPRS Timer 2): how long a UE waits after five failed registrations before it tries again. Without the key the UE uses its default, 12 minutes; with `0` it does not wait. The timer can have up to 31 times 2 s, 1 min or 6 min: another value gives a warning and is not sent. |
| `emergency.allow_unauthenticated` | bool | **`true`** | Whether an EMERGENCY registration the network could not authenticate (e.g. the AUSF is unreachable) proceeds as an unauthenticated, emergency-only registration, or is refused. **This is a regulatory setting** — see [Unauthenticated emergency service](#unauthenticated-emergency-service) below. `AMF_EMERGENCY_ALLOW_UNAUTHENTICATED` overrides it. |
| `inter_amf_handover` | bool | `true` | Hand UEs over to the gNBs of other AMFs of the PLMN, and take UEs from them. The same for registrations that go on at another AMF. See [Handover between AMFs](#handover-between-amfs-2823) and [Registration with AMF re-allocation](#registration-with-amf-re-allocation-3274). |
| `ask_nssf` | `when-needed` or `always` | `when-needed` | When the AMF asks the NSSF about the slices of a UE. Another value stops the start. See [What the NSSF says about the slices](#what-the-nssf-says-about-the-slices-3393). |
| `report_slices` | boolean | `false` | Tell the NSSF which slices are served in which tracking area. Set it at all AMFs of a network or at none. See [What the AMF tells the NSSF](#what-the-amf-tells-the-nssf-3716). |
| `nsac_service_area` | string | none | The name of the NSAC service area of this AMF. See [NSAC service area](#nsac-service-area-3008). An empty name and `ENTIRE_PLMN` stop the start. |
| `nsac_home_plmns` | list of `{ mcc, mnc }` | empty list | The home PLMNs whose roamers count for the S-NSSAI of their home PLMN too. See [Roamers](#roamers-the-s-nssai-of-the-home-plmn-4020). A value that is not a quoted string of digits stops the start. |
| `slice_group_priority` | list of `{ nsag_id, priority }` | empty list | The priority of the slice groups (NSAG), both from 0 to 255 and 0 the highest priority. A value out of this range and an `nsag_id` named twice stop the start. |
| `emergency.s_nssai` | `{ sst, sd }` | the default S-NSSAI | The S-NSSAI of the AMF's Emergency Configuration Data (TS 23.501 §5.16.4.1). An unauthenticated emergency registration has no Allowed NSSAI, and its NAS Registration Accept carries none (TS 23.502 §4.12.2.3). The NGAP Initial Context Setup Request and Handover Request still need one (TS 38.413, mandatory, 1 to 8 entries), so they name this S-NSSAI (#2033). Without that, the Accept never reached the UE. When unset, the first configured `plmn_support` S-NSSAI is used, else SST 1. Under the production SBI profile, startup logs a warning naming the fallback (#2041). The key is not required: an AMF that offers no emergency service still starts. SST 0 **fails startup**. Emergency requests also go to the SMF on this S-NSSAI (#2041). |
| `paging.strategy` | `registration-area`, `recommended-first` or `nwdaf-mobility` | `registration-area` | Which gNBs a CM-IDLE UE is paged on (#1442, nextgsim#464). `registration-area` pages every gNB serving the UE's registration area on every attempt. `recommended-first` first pages the gNBs the RAN recommended at the UE's last release. `nwdaf-mobility` first pages the gNB of the cell the NWDAF predicts and the gNB of the UE's last known cell. See [Paging strategy](#paging-strategy). Any other value fails startup. Read at startup only: a change needs a restart. |
| `udm_restoration` | object | see [Restoration at the UDM](#restoration-at-the-udm) | How fast the UEs are registered again at the UDM after a data loss (#3567). An unknown key, or a value that cannot work, stops the start. |

## Command-line flags

The binary also takes flags that are not part of the YAML file:

| Flag | Default | Description |
|---|---|---|
| `-c, --config` | `/etc/nextgcore/amf.yaml` | Configuration file path. |
| `-l, --log-level` | `info` | `trace`, `debug`, `info`, `warn`, `error`. |
| `--ngap-addr` | `127.0.0.1:38412` | NGAP (N2) bind address. Loopback by default (#1308): a gNB on another host needs it or `amf.ngap.server` set (#1311); the flag wins. |
| `--sctp-backend` | `userspace` | `userspace` (sctp-proto over UDP, matched nextgsim gNB) or `kernel` (Linux kernel SCTP for an external RAN; requires the `kernel-sctp` build feature and libsctp). |
| `--no-color` | off | Disable color output, also when `RUST_LOG_STYLE` asks for it. |
| `-d, --daemon` | off | Deprecated, no effect: the process stays in the foreground. A warning at the start says so. |

Cargo features: `kernel-sctp` (enables `--sctp-backend kernel`; the Docker builder compiles amfd with it) and `ntn` (non-normative NTN timer extension, see `AMF_NTN_TIMING_ADVANCE_US`).

At `info` and above the log names no subscriber (#2656): a UE is written as `ue-<8 hex digits>`, a hash with a key made at each start. The name is made of the SUCI until the UE is authenticated and of the SUPI after that. At `debug` one line for each authentication says which SUPI a name stands for. Callback tokens and calculated MACs are logged at no level.

## Environment overrides

| Variable | Effect |
|---|---|
| `AMF_NAS_SECURITY` | Overrides `amf.nas.use_nextgcore_security` (truthy: `1`/`true`/`yes`). |
| `NEXTGCORE_SBI_OAUTH2_REQUIRE` | Overrides `sbi.oauth2.require` (truthy: `1`/`true`/`TRUE`/`yes`); useful for docker overlays without editing the YAML. |
| `AMF_EMERGENCY_ALLOW_UNAUTHENTICATED` | Overrides `amf.emergency.allow_unauthenticated` (truthy: `1`/`true`/`yes`/`on`). Any other value — including an empty one — reads as **disabled** rather than falling back to the YAML or the default, so a typo in a regulatory setting fails visibly instead of silently reverting. |
| `AMF_METRICS_PORT` | Port of the Prometheus `/metrics` endpoint (#1334), default `9090`. |
| `NEXTGCORE_METRICS_BIND` | Host the unauthenticated `/metrics` listener binds to, default `127.0.0.1` (#837). The compose file and manifests set `0.0.0.0` inside the private container/pod network and publish no host port. |
| `AMF_SBI_ADDR` / `AMF_SBI_PORT` | Namf SBI bind address, else `amf.sbi.server[0]`, else `127.0.0.1:7777` (#1311). |
| `NEXTGCORE_SBI_ADVERTISE` | The host in the NRF NFProfile and every callback URI (#1322). Else `amf.sbi.server[0].advertise`, else the bind when it is not a wildcard. Before, the callbacks used `AMF_SBI_ADDR` or `127.0.0.1` even when the YAML set the bind. A wildcard is never advertised: with a wildcard bind and nothing to advertise, amfd refuses to start. |
| `NRF_URI` | NRF URI; when set it is written into the SBI context when the SBI opens, overriding `sbi.client.nrf`. |
| `AMF_N26_ADDR` / `AMF_N26_PORT` | Opens the N26 GTPv2-C endpoint for EPS↔5GS interworking (idle-mode context transfer, connected-mode handover). Unset = no N26. Port default `2124`. A bind failure is logged and N26 stays off; the AMF still serves 5GC. |
| `AMF_N26_MME_ADDR` | The MMEs of N26, comma-separated: an address or a host name, with an optional port (`2123`). Requests go to the first one that has an address. N26 messages are taken from the configured peers. Unset, no N26 message is taken and N26 stays off, with a warning. An entry that is neither is skipped with a log. See [N26 peers](#n26-peers). |
| `AMF_EBI_REVOCATION` | On by default: when a UE has no free EPS bearer identity, amfd takes that of a less important QoS flow for a flow that may pre-empt (TS 23.502 §4.11.1.4.1, #3807), see [below](#revocation-of-eps-bearer-identities). `0`/`false` turns it off. |
| `AMF_RESTART_COUNTER` | TS 23.007 restart counter sent on N26 (u8, default `0` = not available). |
| `AMF_UE_CONTEXT_DB_URI` | The MongoDB in which the AMF keeps the contexts of its registered UEs, so that they stay registered when it restarts (TS 23.501 §5.21.2.3, #686), for example `mongodb://mongo/nextgcore`. Changes are written about once a second. A store that does not answer does not stop the start: the AMF then has no contexts to restore. Unset: nothing is stored. |
| `AUSF_SBI_ADDR` / `AUSF_SBI_PORT`, `UDM_SBI_ADDR` / `UDM_SBI_PORT`, `NSSF_SBI_ADDR` / `NSSF_SBI_PORT` | Fallback AUSF, UDM and NSSF when none is discoverable via the NRF. Port default `7777`. Not used with `NEXTGCORE_SBI_SCP_DISCOVERY=scp`: the SCP then finds them ([Discovery by the SCP](overview.md#discovery-by-the-scp)). The same for `PCF_SBI_ADDR` / `PCF_SBI_PORT` and `SMF_SBI_ADDR` / `SMF_SBI_PORT` when a UE registers or asks for a PDU session. |
| `AMF_PEER_SBI_ADDR` / `AMF_PEER_SBI_PORT` | Fallback peer AMF (UE context transfer by 5G-GUTI) when the NRF cannot discover one. Port default `7777`. |
| `AMF_UNSAFE_ACCEPT_ANY_AMF` | **Unsafe, for test networks only.** `1`/`true`/`yes`/`on`: take a registration with the keys of the UE from whoever sends it. Off by default; the AMF warns of it at the start. In the `production` profile the start fails when it is set. See [Registration with AMF re-allocation](#registration-with-amf-re-allocation-3274). |
| `LMF_SBI_ADDR` / `LMF_SBI_PORT` | Fallback LMF when none is discoverable via the NRF. |
| `NSACF_SBI_ADDR` / `NSACF_SBI_PORT` | Fallback NSACF when the NRF knows none for the slice and the NSAC service area. Port default `7777`. Without an NSACF from either, the AMF sends no admission request: UEs have their slices and are not counted. |
| `NWDAF_SBI_ADDR` / `NWDAF_SBI_PORT` | Fallback NWDAF for `paging.strategy: nwdaf-mobility` when none serving `nnwdaf-analyticsinfo` is discoverable via the NRF (logged when used). Port default `7777`. |
| `UCMF_SBI_ADDR` / `UCMF_SBI_PORT` | Fallback UCMF for RACS (UE Radio Capability ID resolution) when none is discoverable via the NRF. Port default `7777`. |
| `AMF_NAMF_LOC_LMF` | `off`/`0`/`false` makes Namf_Location answer from the stored NGAP cell identity with no LMF round trip. Default on. |
| `AMF_UE_POLICY_ASSOC` | `off`/`0`/`false` disables the Npcf_UEPolicyControl association at registration. Default on. |
| `AMF_PRIORITY_MESSAGE_PRIORITY` | The `3gpp-Sbi-Message-Priority` (0-31, 0 highest; TS 29.500 §6.8.4) put on the requests to the AUSF, UDM, PCF, SMF and other NFs in the procedures of a UE that connected with RRC cause mps-PriorityAccess, mcs-PriorityAccess or highPriorityAccess, or holds an MPS/MCX subscription (TS 23.502 §4.3.2.2.1 step 3). Default `8`. Read once; an invalid value is logged and the default used. |
| `AMF_EMERGENCY_MESSAGE_PRIORITY` | The same (0-31) for emergencies: a UE that registered for emergency services, connected with RRC cause emergency or asked for emergency services fallback, and the emergency PDU session of any UE. When a UE has both priorities, the higher one (the lower value) counts. Default `16`. Read once; an invalid value is logged and the default used. |
| `AMF_GUTI_REALLOCATION` | Truthy (`1`/`true`/`yes`/`on`): a UE gets a new 5G-GUTI also after a Service Request that answers no page. Default off. A registration, a registration update and a Service Request that answers a page always give one (TS 33.501 §6.12.3). |
| `AMF_T3513_SECS` | Paging timer T3513, default `5` s. `AMF_T3513_MILLIS`, in ms, goes before it and is for tests. |
| `AMF_MOBILE_REACHABLE_SECS` / `AMF_IMPLICIT_DEREG_SECS` | Override the mobile-reachable timer (default T3512 + 240 s) and implicit-deregistration timer (default 240 s). `0` disables a timer. A disabled mobile-reachable timer arms no supervision at a release, but the CM-IDLE `CONNECTIVITY_STATE_REPORT` still fires (#1701). |
| `AMF_NAS_CONGESTION_THRESHOLD` / `AMF_T3346_SECS` | Registered-UE count from which NAS congestion is declared (unset or `0` = off), and the T3346 back-off imposed while congested, default `60` s. A registration is not refused (TS 24.501 §5.3.9) when it is for emergency services, when the UE connected with RRC cause emergency, mt-Access, highPriorityAccess, mps-PriorityAccess or mcs-PriorityAccess, when the UE is paged, and when the integrity of the request is verified and the UE holds an MPS/MCX subscription. |
| `AMF_NAS_CONGESTION` | Truthy (`1`/`true`/`yes`/`on`): NAS congestion is declared at once, whatever the number of UEs. For a test, or to keep new UEs away for a while. |
| `AMF_T3346_SPREAD_PERCENT` | How far T3346 may be from `AMF_T3346_SECS`, in percent of it: `0` (every UE gets the same value) to `100`, default `25`. Each refused UE gets a random one of the values in that range that the timer can have (2 s steps up to 62 s, minutes up to 31, then 6-minute steps), so that they do not come back together. |
| `AMF_MAX_UNAUTHENTICATED_UES` | How many UEs that have not authenticated yet the AMF holds at once, default `4096` (about 35 MiB). When one more connects, the oldest of them is released, and `amf_unauthenticated_ue_dropped` counts it. Registered and authenticated UEs are not counted and never dropped; emergency registrations have the limit below. `0` or an invalid value is logged and the default used. |
| `AMF_MAX_UNAUTHENTICATED_EMERGENCY_UES` | The same for UEs registered for emergency services unauthenticated, counted apart, default `4096` (about 35 MiB). The oldest without a PDU session is released, and `amf_unauthenticated_emergency_ue_dropped` counts it. One with a PDU session is never dropped, and a new emergency registration is always served; the limit is then exceeded, which is logged. |
| `AMF_OVERLOAD_REDUCE_PERCENT` | Traffic reduction requested in NGAP Overload Start while congested, default `50`. Each gNB is told on its own: one whose message could not be sent is told again after 1 s, and one that sets NG up during the congestion right after the NG SETUP RESPONSE (#2680). |
| `AMF_SNPN_ALLOWED_NIDS` / `AMF_UAV_GEOFENCE` | Rel-17/18 knobs: served SNPN NIDs, and the UAV geofence (see `docker/rust/README.md`). |
| `AMF_NTN_TIMING_ADVANCE_US` | Default NTN timing advance; read only in an `ntn` feature build. |
| `AMF_HANDOVER_PREPARATION_SMF_WAIT_MS` | N2 handover (TS 23.502 §4.9.1.3.2 step 8): the longest the AMF waits for the SMFs' PREPARING answers before it sends the HANDOVER REQUEST with the sessions that answered; a session still waiting is not handed over and its SMF is told CANCELLED. Default `1000`; keep it well inside the source's TNGRELOCprep. |
| `AMF_HANDOVER_COMMAND_SMF_WAIT_MS` | The same wait for the PREPARED answers to the target's Acknowledge before the HANDOVER COMMAND goes to the source; like the PREPARING wait it runs before the source has its HANDOVER COMMAND, so the two together count against the source's TNGRELOCprep (TS 38.413 §8.4.1.2). Default `1000`. |
| `AMF_HANDOVER_SOURCE_HOLD_MS` | N2 handover (TS 23.502 §4.9.1.3.3 steps 6a, 14a): how long after the target's Handover Notify the source NG-RAN keeps its UE context, for in-flight forwarding, before the UE Context Release Command. Default `2000`; `0` releases at the Notify. A UE served on the old source connection again (ping-pong) is not released. |

## Behavior notes and caveats

- **NFStatusNotify is accepted from the NRF only (#2172).** The AMF subscribes to the NRF for the NF types it discovers, and an NF_DEREGISTERED or NF_PROFILE_CHANGED on `/namf-callback/v1/nf-status-notify/{token}` evicts the instance from its discovery cache. The token names one of the AMF's own subscriptions (404 otherwise). Under the `production` SBI profile the sender must also be the NRF, with a client certificate naming NF type NRF and no other, or an SCP relaying it, with a relay-only certificate naming SCP (`nextgcore_sbi::nf_status_notify`). Anything else is refused `403` before the body is read, so another peer cannot evict a healthy NF. Under `dev` the sender is not checked.
- **More than one PLMN (#3286).** The AMF registers the PLMNs of `guami`, `plmn_support` and `tai` as its `plmnList`. An AMF with two or more asks for the access token for the AUSF on behalf of the PLMN that the UE registers in. The NRF needs all of them in `nrf.serving`, and an SCP that discovers for the AMF in `scp.plmn_ids`. An NRF whose `nrf.serving` has none of them takes the AMF for one of another PLMN.

- **What stops the start.** Without the file, or without an `amf:` section in it, the AMF logs a warning and starts with the defaults. A file that does not parse stops the start (#1313). An unknown key is ignored without a message; check the startup log lines (`Configured GUAMI: ...`, `AMF configuration loaded: N GUAMI, N TAI, N PLMN support`) to confirm what was actually applied. These stop the start too, and a refused file applies nothing:
  - a `plmn_support` entry left with no usable S-NSSAI (none listed, or every one SST 0, which is refused as no slice — TS 23.501 §5.15.2.2). The NG Setup Response's Slice Support List must hold at least one (TS 38.413 §9.3.1.17).
  - a `plmn_support` or `guami` list that resolves to nothing (empty, or no entry with a usable PLMN ID). The NG Setup Response's PLMN Support List and Served GUAMI List must each hold at least one (TS 38.413 §9.2.6.2). Each list the file names (`guami`, `tai`, `plmn_support`, `security.integrity_order`, `security.ciphering_order`) replaces the AMF's list; a list the file leaves out keeps its default.
  - a malformed `mcc` or `mnc` in any `guami`, `tai` or `plmn_support` entry: a YAML number, or a string that is not 3 (MCC) or 2-3 (MNC) digits (#2115). The error names the entry, e.g. `amf.guami[0].plmn_id.mcc=1 reached the configuration as a number, not a string`.
- **PLMN digits are strings (#2115):** write `mcc` and `mnc` quoted (`mcc: "001"`, `mnc: "070"`). A YAML number is refused at load, even one that lost nothing (`mcc: 999`): once a value is a number its leading zeros are gone (a YAML 1.1 re-dump turns `"001"` into `1`), the AMF cannot know which PLMN was meant, and MNC 70 and 070 are different PLMNs (TS 23.003 §2.2). The AMF used to accept the number and read its digits from the left, so `mcc: 1` configured MCC 100. A 2-digit MNC is encoded with the filler digit per standard PLMN encoding. The Helm chart refuses a numeric `global.plmn` on the deploy side with the same rule and renders it quoted (#2069).
- **An MNC of 3 digits (#3738).** On NG the AMF has the digit order of TS 38.413 §9.3.3.5: 310/410 is `13 40 01`. Versions before this one had `13 00 14` there, the order of NAS. So a network with a 3-digit MNC updates the AMF, the LMF, the MB-SMF and the nextgsim gNBs together; gNBs of other vendors work from then on. A 2-digit MNC has the same octets in both orders, and nothing changes for it.
- **Empty security lists:** without `security` the AMF uses its default orders, NIA2, NIA1, NIA3 and NEA2, NEA1, NEA3, NEA0.
- **Policy associations end at the PCF that holds them (#2835).** When a UE is deregistered, or its AM or UE policy association is terminated or replaced, the AMF deletes the association at the PCF it was created at. If the PCF does not answer, or answers with a 5xx or 429, the AMF tries again up to four times (after 1, 2, 4 and 8 s, or after the `Retry-After` of a 429 or 503, at most 10 s), then logs a warning. Deletes that are still waiting are lost when the AMF stops.
- **The UDM purge is repeated (#3415).** When a UE is deregistered, or its registration ends early, the AMF ends its registration at the UDM (Nudm_UECM_Deregistration). After a failure it tries again as for the policy associations above. When the UE registers again meanwhile, the AMF makes no further try, and the new registration replaces the old one at the UDM.
- **Other ends at the UDM and the AUSF are repeated too (#3699).** The end of a subscription to the changes of the subscription data (Nudm_SDM_Unsubscribe) and the removal of an authentication result at the AUSF are tried again in the same way. No registration waits for them.
- **Multiple NRF entries** in `sbi.client.nrf` are parsed but only the first is used — additional entries are currently inert.
- `amf.ngap.server[0]` and `amf.sbi.server[0]` are the NGAP and SBI listen addresses (#1311). `--ngap-addr` and `AMF_SBI_ADDR`/`AMF_SBI_PORT` override them; with neither, loopback (#1308). There is no `amf.metrics.server` (#1312); the metrics endpoint is `NEXTGCORE_METRICS_BIND`:`AMF_METRICS_PORT`.
- **N2 needs DTLS or IPsec.** By default the AMF runs NGAP over plain SCTP. TS 33.501 §9.2 asks for confidentiality, integrity and replay protection on N2. Without it, keys such as the K_gNB can be read on the path, and any host that reaches the port can act as a gNB. The AMF logs a warning at the start when it listens without DTLS on an address other than loopback. `amf.ngap.security` (#2688) has the settings; an unknown key in it stops the start.

  | Key | Default | Meaning |
  |-----|---------|---------|
  | `mode` | `off` | `off`: plain SCTP. `required`: DTLS over SCTP (RFC 6083), and a gNB without it is refused. `allowed`: a gNB with DTLS and one without are both served. |
  | `certificate` | - | PEM file with the certificate of the AMF and its chain. It needs the DNS name that the gNBs expect. |
  | `private_key` | - | PEM file with its key: PKCS#8 (`BEGIN PRIVATE KEY`), RSA, P-256 or P-384. A key file that every user of the host can read gets a warning. |
  | `ca` | - | PEM file with the CAs of the gNBs' certificates. Use a CA for the RAN alone. |
  | `gnbs` | - | List of `{ name, gnb_id }`: a certificate with this DNS name may be this gNB. |
  | `external_protection` | `false` | `true` states that IPsec (a security gateway, or the host) or a closed network protects N2, and ends the warning. It protects nothing itself. |

  ```yaml
  amf:
    ngap:
      security:
        mode: required
        certificate: /etc/nextgcore/n2/amf.pem
        private_key: /etc/nextgcore/n2/amf-key.pem
        ca: /etc/nextgcore/n2/ran-ca.pem
        gnbs:
          - { name: gnb-1.ran.example, gnb_id: 1 }
  ```

  - **DTLS needs the `kernel` SCTP backend** and a kernel with SCTP-AUTH. With the `userspace` backend, a file that is missing or cannot be used, a key that does not fit, or a certificate that is not valid now, the AMF does not start. The files are read at the start only.
  - **`allowed` does not protect N2.** Whoever is on the path can make a gNB with DTLS look like one without. It is for the time in which gNBs are changed over. The AMF says so at the start, logs each gNB that sets NG up without DTLS, and counts these associations in `amf_n2_dtls_associations_total{result="without_dtls"}`. When that no longer rises, set `required`.
  - **Without `gnbs` every certificate of the CA may be any gNB**, so one gNB can take the place of another. The AMF warns about it at the start. With `gnbs`, an NG Setup with a gNB ID that no entry gives to a name in the certificate gets NG SETUP FAILURE (Misc, Unspecified) and is counted in `amf_n2_identity_refused_total`. A name may have several entries. A gNB ID in the list needs DTLS also in the mode `allowed`; a gNB that is not in the list is served there only without DTLS. The entry is compared with the value of the gNB ID, not with its length or PLMN. An ng-eNB cannot be listed, so with `gnbs` it cannot use DTLS.
  - The deployments: `N2_DTLS=true` of `deploy/eks/deploy-eks.sh`, `amf.ngap.security` of the Helm chart, and `docker/rust/docker-compose.n2-dtls.yml`. Each has it off by default.
  - DTLS 1.2 with ECDHE and AES-128-GCM. An NGAP message of more than 16384 bytes cannot be sent with it (TS 33.501 §9.2, NOTE 3); the AMF logs it.
  - At most 256 handshakes run at the same time, and at most 64 from one address. The second limit leaves room for the gNBs behind one address, such as a security gateway, which all come back at once when the AMF restarts. In the mode `allowed` a gNB with SCTP-AUTH but without DTLS counts until its first message, or for 10 s. An association over a limit is aborted and counted under `result="limit"`; the gNB has to connect again. A handshake has 10 s. These limits cannot be configured.
- `amf.ngap.setup_timeout_ms` (default `30000`) is how long an SCTP association may exist without a successful NG Setup (#3141), with both SCTP backends. After it the AMF sends a SHUTDOWN and counts the association in `amf_ng_setup_timeouts_total`; if the peer does not complete the SHUTDOWN within 5 s, the association is dropped. A failed NG Setup does not extend the time; the log then names the gNB's address and the cause of the last NG SETUP FAILURE. A value of 1000 or less stops the start: an NG SETUP FAILURE tells the gNB to wait 1 s before it tries again (Time to Wait). The AMF uses one association per gNB, so an additional one, which has no NG Setup of its own (TS 38.412 §7), ends as well (#2689). The log then says `additional association of gNB <id>, not supported`, and the metric counts it under `setup="additional"`.
- A gNB or ng-eNB can end the NG interface with an NG REMOVAL REQUEST (#2691, TS 38.413 §8.7.9). Its UEs become CM-IDLE, and it gets no page and no handover any more. It then has to close the association. If it does neither that nor a new NG Setup within `amf.ngap.setup_timeout_ms`, the AMF closes it.
- `amf.ngap.removal_wait_ms` (default `1000`, 100 to 10000) and `amf.ngap.backup_amf_name` (#2685): when the AMF stops in an orderly way (SIGTERM), it deregisters at the NRF and then sends each gNB an AMF STATUS INDICATION (TS 38.413 §8.7.6) with all its GUAMIs, so that the gNBs choose another AMF of the AMF set. It keeps the associations for `removal_wait_ms` and then shuts them down; a gNB that takes nothing does not make this longer. A message that is being processed at the end is finished, for at most 5 s more. Keep it well below the pod's `terminationGracePeriodSeconds`. `backup_amf_name` is the AMF Name of the AMF that takes the GUAMIs over (TS 23.501 §5.21.2.2.2), a PrintableString of 1 to 150 characters; without it the gNBs are told no backup AMF. A value outside these limits stops the start.
- `amf.ngap.sctp` sets when the `userspace` SCTP backend gives up a gNB that stopped answering (#2673), and how many associations either backend holds (#2674). Every key is optional, and an unknown key or a value that cannot work (0, over an hour, `rto_max_ms` below `rto_min_ms`, `rto_initial_ms` outside them) stops the start.

  | Key | Default | RFC 9260 §16 | Meaning |
  |-----|---------|--------------|---------|
  | `heartbeat_interval_ms` | `5000` | 30 s | A gNB with nothing to send or to acknowledge is probed with a HEARTBEAT this long, plus one RTO, after the last one. |
  | `rto_initial_ms` | `3000` | 1 s | Retransmission timeout before a round trip is measured. |
  | `rto_min_ms` | `1000` | 1 s | Lower limit of the timeout. |
  | `rto_max_ms` | `5000` | 60 s | Upper limit; the timeout doubles with each retransmission up to it. |
  | `max_retransmissions` | `5` | 10 | Unanswered retransmissions and HEARTBEATs in a row after which the association is lost. |
  | `max_associations` | `1024` | - | Associations held at once. One more is refused with an ABORT and counted in `amf_sctp_handshakes_refused_total`. With the `userspace` backend a gNB that restarted and connects from the same address and port takes the place it had. From another one it takes the place of the association with the most unanswered probes in a row, if there is one with at least 2, about 20 s after its gNB went silent. The `kernel` backend refuses after the SCTP handshake, counts associations in the DTLS handshake too, and has a place again only when the kernel has given an old association up. |

  The first, fourth and fifth differ from the RFC because its values take minutes to notice a dead gNB, and until then the AMF pages through it and keeps its UEs connected. `rto_initial_ms` is what this backend always used. An association here has one path, and its limit should not be above that path's own, which is 5 (§8.2). On a slow or lossy backhaul raise `rto_max_ms` and `max_retransmissions`. The `kernel` backend uses only `max_associations`. For the rest it follows the host, and logs a warning if one of the other keys is changed: `net.sctp.hb_interval`, `rto_initial`, `rto_min`, `rto_max`, `association_max_retrans`.

  The `userspace` backend stores at most 512 KiB of received data for one association, its own bookkeeping of 256 bytes for each DATA chunk included. The window it advertises closes before that, so a gNB that follows RFC 9260 waits and loses nothing. If the store is full and nothing in it can be read, because a message is longer than that or never ends, the association is ended with an ABORT ("Out of Resource") and counted in `amf_sctp_associations_out_of_room_total`. INITs from one address are answered up to 64 per second, after a burst of 256; `amf_sctp_inits_dropped_total` counts the others. These limits cannot be configured.

  With the `kernel` backend a gNB that keeps its association up but does not read holds nobody else (#2675). What its socket has no room for waits in the AMF. When more than 4 MiB wait, or when the gNB takes nothing for 30 s, its association is aborted, handled as lost, and counted in `amf_sctp_associations_not_reading_total`. The `userspace` backend has the same two limits. These limits cannot be configured either.

## Slice groups and the Configured NSSAI (#3285, #3274)

The subscription can put S-NSSAIs into groups (NSSRG, `subscribedNsSrgList` of the `additionalSnssaiData` in the am-data). Then the S-NSSAIs of the Allowed NSSAI have at least one group in common (TS 23.501 §5.15.12.1). The order in the UE's request decides which ones. One that does not fit is in no rejected list, since the UE can have it without the others.

The Registration Accept has a new Configured NSSAI in four cases:

- the NSSF was asked, because the UE requested a subscribed S-NSSAI that this AMF does not serve, and it answered with a `configuredNssai`;
- the UE says that it has none for this PLMN, see [What the NSSF says about the slices](#what-the-nssf-says-about-the-slices-3393);
- the UE had [slice groups for cell reselection](#what-the-nssf-says-about-the-slices-3393) and has none now;
- the requested S-NSSAIs have no group in common. The AMF then makes it from the subscription. It does not when the UE does not support the groups and the UDM sends `suppressNssrgInd`: this UE has every S-NSSAI on purpose.

A UE that supports the groups (5GMM capability, NSSRG bit) gets every S-NSSAI and the groups of each. Another UE gets the default S-NSSAIs and those with all groups of the default ones, or every one when the UDM sends `suppressNssrgInd`. On the radio interface a group is a number from 0 to 255 (TS 24.501 §9.11.3.82), so **write the groups in the subscription as decimal numbers**. With another name the AMF still applies the group, but cannot tell it to the UE: it logs a warning, and configures the UE as one without support.

## What the NSSF says about the slices (#3393)

By default (`ask_nssf: when-needed`) the AMF asks the NSSF only when a UE requests a subscribed S-NSSAI that this AMF does not serve. It also asks about each UE of another PLMN, see below. For most other UEs it never asks, so **slice groups and network slice instances (NSI IDs) need `ask_nssf: always` to reach most UEs**. With `always` it asks

- at each initial registration, except one for emergency services;
- at a mobility registration update in another tracking area than the last answer was for. When the update asks for no other slices, the slices of the UE stay as they are.

This costs one more request each time. Without an answer within 2 s the registration goes on as with `when-needed`, and the UE keeps the slice groups and the NSI IDs that it has. The AMF asks again at the next mobility registration update.

An answer has the same effect on the Allowed NSSAI in both cases. When the NSSF allows at least one of the S-NSSAIs that the AMF selected, the ones that it does not allow are left out. When it allows none of them, the selection of the AMF stands. So with `always` the NSSF has to know the slices of all AMFs.

**A UE of another PLMN (#4003).** Such a UE requests S-NSSAIs of this PLMN, and its subscription has those of its own. So the AMF asks the NSSF at each registration that selects slices, also without `ask_nssf: always` and also when a requested S-NSSAI is in the subscription by its value, as that value can be another slice at home (#4041). The answer decides: the UE is allowed the S-NSSAIs of the answer that this AMF serves and whose `mappedHomeSnssai` is subscribed. Its Configured NSSAI has the mapping. The same is done when the subscribed slices of a registered UE change. The NSSF gets what is known of the mapping as `mappingOfNssai`; the one of nextgcore maps by it. What `allow_all_subscribed_nssai` adds stays, unless the answer is against it. An update that requests the slices that the UE has asks nothing. An NSSF without a mapping (`nssf.nssai_mapping`) takes no subscribed slice away. Without an answer the registration goes on after 2 s at most, and the requested S-NSSAIs that are not in the subscription are rejected for the registration area, not for the PLMN. For a UE that came from another AMF the home PLMN is read from its SUPI.

**The home S-NSSAIs of its slices (#4011).** The AMF keeps which S-NSSAI of the home PLMN each slice of such a UE stands for. The NSSF says it, or the AMF that the UE comes from (`nssaiMappingList`). Where they do not, what the UE says in its Requested NSSAI or with a PDU session counts, if that S-NSSAI is subscribed. It is used so:

- The Allowed NSSAI in the Registration Accept and in the Configuration Update Command has the mapped values, and another AMF gets them with the UE context.
- The SMF gets `hplmnSnssai` with a new PDU session. The DNN, and the default slice of a session that names none, are those of the subscription to the home S-NSSAI.

A slice of such a UE that nobody maps, and that is in the subscription as it is, stands for itself: the UE and the SMF get the same S-NSSAI as the one of the home PLMN (#4041).

After a change of the subscribed slices the question to the NSSF has `defaultConfiguredSnssaiInd`, for every UE, and the UE gets the Configured NSSAI of the answer.

**A UE without a Configured NSSAI for this PLMN (#4033).** Such a UE can make its Requested NSSAI from its default configured NSSAI, and says so (Network slicing indication, TS 24.501 §9.11.3.36). It then gets a Configured NSSAI in the REGISTRATION ACCEPT, also when a registration update requests the slices that it has. When the NSSF is asked, the question has `defaultConfiguredSnssaiInd`, and the UE gets what the NSSF gives. Otherwise it gets its subscribed S-NSSAIs. A UE of another PLMN gets none without an answer of the NSSF, as the subscription does not say which S-NSSAIs it has in this PLMN.

**Slice groups (NSAG, TS 23.501 §5.15.14).** A UE that supports them (5GMM capability, NSAG bit) gets the `nsagInfos` of the NSSF in the Registration Accept. It uses them for cell reselection and random access.

- A UE is told its groups in an initial registration, when they change, and with each new Configured NSSAI, which would delete them otherwise. When it has none any more, it gets its Configured NSSAI again without groups.
- `slice_group_priority` gives the priorities. A group that it does not name has 255, the lowest one, so that the named ones go first.
- At most 32 groups fit, and 4 of them with tracking areas. The groups with the lowest priority are left out, with a warning.
- A `taiRangeList` cannot be told to a UE. It gets the tracking area it is in instead.
- When the NSSF changes the groups of a tracking area, registered UEs get them too, see below.

**Changed slice groups of registered UEs (#3716).** With an NSSF configured or found, the AMF subscribes there to the slices of the tracking areas of its gNBs (Nnssf_NSSAIAvailability, TS 29.531 §5.3.2.3). Nothing has to be set. When a notification has other groups for an area than the last one, the AMF asks the NSSF again about each UE there that supports the groups and has had an answer of the NSSF before, or about each that supports them with `ask_nssf: always`.

- A UE whose groups are the same is told nothing. A connected UE with other ones gets a Configuration Update Command at once. An idle UE is not paged: it is told on its next connection.
- The questions are spread: one each 20 ms, at most 4 without an answer at a time. 10,000 UEs take more than 3 minutes. When the NSSF does not answer, the AMF waits 30 s, and gives up on a UE after 5 minutes.
- The subscription lasts an hour and is made again before. An NSSF that lost its subscriptions says so to nobody, so a change can be missed until then. The answer to the new one tells it.
- An NSSF that answers 404 or 501 does not have the service. The AMF logs that once and asks again after an hour. After another failure it asks again after 30 s, then after 1, 2, 4 and 8 minutes, and then every 10 minutes.
- The notification comes to `/namf-callback/v1/nssai-availability-notify/{token}`. The token names the subscription (404 otherwise). Under the `production` SBI profile the sender must also have the client certificate of an NSSF and of no other NF type, or of an SCP that relays it.

**Network slice instances (NSI, TS 23.501 §5.15.5.2.1, #3619).** The AMF keeps the `nsiInformationList` that comes with each allowed S-NSSAI, also over a restart. It uses the NSI IDs to select the SMF of a new PDU session, see [SMF selection](#smf-selection). The UE is not told. When the UE moves to another AMF, the UE context names the IDs without their S-NSSAI (`nsInstanceList`), so the new AMF uses them only when the UE is allowed a single S-NSSAI, and otherwise has none until it asks the NSSF itself. The `nrfId` of an instance is the NRF to find its SMF at, see [SMF selection](#smf-selection). It does not go to another AMF in the UE context, which has no place for it.

## What the AMF tells the NSSF (#3716)

With `report_slices: true` the AMF reports to the NSSF (Nnssf_NSSAIAvailability, TS 29.531 §5.3.2.2), for each tracking area of its gNBs, the S-NSSAIs that both it (`plmn_support`) and a gNB there support. The slice groups (NSAG) that the gNBs name in the NG SETUP REQUEST or a RAN CONFIGURATION UPDATE go along as `nsagInfos`, so that the NSSF can give them to the UEs. An area without a common S-NSSAI is left out.

- **Set it at all AMFs of the network together, or at none.** The NSSF of this project takes an area that no AMF reports as one without slices as soon as one AMF reports. When one AMF is left out, the UEs in its areas are refused their slices with "not available in the current registration area", until it reports too.
- New areas, slices and groups are reported within about 10 s. What is gone is taken out after a minute, so a gNB that loses its connection for a moment changes nothing.
- When there is no area any more, the AMF deletes its report, for TS 29.531 has no report without areas. It also deletes it when it stops, then at once. An AMF that is killed leaves its report at the NSSF.
- An NSSF without a state file loses the reports when it restarts. The AMF sends the whole report again when the NRF tells of a change of the NSSF, and every 5 minutes. **With several AMFs give the NSSF a state file:** without one, the areas of the AMFs that have not reported again yet are without slices until they do.
- The waits after a failure are those of the subscription, see [What the NSSF says about the slices](#what-the-nssf-says-about-the-slices-3393).

## The subscribed slices of a registered UE change (#3912)

When the UDM notifies other subscribed slices (`nssai` of the am-data), the AMF selects the slices of the UE again, as in a registration and from what the UE requested last, with the NSSF and the NSACF where they are used (TS 23.501 §5.15.5.2.2, TS 23.502 §4.2.4.2). There is no setting for it.

- **The UE** gets a CONFIGURATION UPDATE COMMAND with the Allowed, the Configured and the Rejected NSSAI and the indication "Network slicing subscription changed" (TS 24.501 §5.4.4). A slice that is rejected for the PLMN is never in the Configured NSSAI of the same message. One that is rejected for the registration area stays in it, because the UE can use it in another area.
- **The gNB** gets the new Allowed NSSAI with the command, or in the next INITIAL CONTEXT SETUP REQUEST.
- **PDU sessions** on a slice that is gone are released by the SMF: when the UE has answered, when it has not answered the last repetition of the command, or when its connection is lost. A new session on such a slice is refused at once.
- **An idle UE** is not paged for the command. It is told on its next connection, or in the REGISTRATION ACCEPT. The release of a session is asked for at once, and the SMF's message for the UE can page it.
- **Without any slice left** the command asks the UE to register, and has no Allowed NSSAI. After the answer the AMF releases the connection. It does not do so while the UE has an emergency session, which is never released for this.
- **The acknowledgement (#3959).** The UDM gives changed slices a `provisioningTime` until the UE has acknowledged them. After the CONFIGURATION UPDATE COMPLETE or REGISTRATION COMPLETE the AMF gives it that time back (`subscribed-snssais-ack`, TS 23.502 §4.2.4.2 step 2b). Slices with such a time are news for the UE at each registration too, also at another AMF or after a restart. When the UDM does not take the acknowledgement, nothing changes for the UE now. It is told once more at a later registration that reads the subscription again.
- **After a handover from another AMF (#3960).** The AMF reads the subscription of a UE that arrives. Slices with a `provisioningTime`, or an allowed slice that is not subscribed any more, are then a change as from a notification. The UE is told in the CONFIGURATION UPDATE COMMAND with its new 5G-GUTI, about 5 s after its arrival, or when it registers. Fewer allowed slices than subscribed ones are no change: the NSSF, the area or the NSACF can be the reason. For a UE of another PLMN only the `provisioningTime` counts, as its allowed slices can be mapped ones.

A change that the UE was not told yet is kept with the UE context, and the slices are selected again after a restart of the AMF. The AMF refuses a notification that removes `nssai` or that has no readable default S-NSSAI (400).

Not done: the replacement of a slice by another one.

## Network Slice Admission Control (#1876)

With an NSACF configured or discoverable, a registering UE is counted in on each Allowed S-NSSAI with Nnsacf_NSAC_NumOfUEsUpdate INCREASE, and counted out again with DECREASE (TS 23.502 §4.2.11.2). Before #1876 the AMF only ever sent the INCREASE.

- **Count-in.** One INCREASE per Allowed S-NSSAI. A denied S-NSSAI (maximum number of UEs reached) is rejected and the registration goes on with the others (#1942, TS 23.502 §4.2.11.2): it leaves the Allowed NSSAI and goes in the Registration Accept's Rejected NSSAI with cause "S-NSSAI not available in the current registration area". That is the cause TS 24.501 §5.5.1.2.4 gives a UE without Extended rejected NSSAI support, and this AMF does not offer Extended rejected NSSAI. Only when every S-NSSAI is rejected is the registration rejected, with 5GMM #62 "No network slices available" and the S-NSSAIs in the reject's Rejected NSSAI (§5.5.1.2.5). An NSACF that is absent, unreachable or answers unexpectedly degrades open: the UE is admitted, but nothing was counted, so nothing is recorded. An INCREASE that got no answer at all may have been applied, so a precautionary DECREASE follows. That DECREASE is not retried.
- **Count-out.** A DECREASE on every S-NSSAI the NSACF admitted the UE to, sent to the NSACF that granted it under the same nfId. This happens on every deregistration (UE-initiated, network-initiated, local, implicit), for an S-NSSAI dropped from the Allowed NSSAI by a later registration, and for every admission of a UE whose registration is rejected because no S-NSSAI was admitted.
- **Restart.** With UE context storage (`AMF_UE_CONTEXT_DB_URI`) what the NSACF admitted is stored with the UE context. After a restart, or when another AMF of the set takes the UE over, the UE is still counted out (#4020).
- **Reconciler.** A DECREASE that fails (no answer, a 5xx, a refused token) is parked and retried every 30 s until the NSACF accepts it; a 404 counts as accepted. At most 4096 are kept, and the oldest is evicted and counted `abandoned`. A parked DECREASE for an (SUPI, access type, S-NSSAI) that has been admitted again since is `superseded` and not sent: the NSACF counts a UE once, so it would count the live registration out. The set is memory-only: a restart loses the parked DECREASEs. #1945: a DECREASE is bounded by its own 2 s connect and 5 s request timeouts, and an INCREASE waits up to 10 s for one in flight for the same UE and S-NSSAI, so ordinarily the DECREASE lands first. If the NSACF applies it later anyway, for example after the INCREASE stopped waiting, the AMF sends the INCREASE again once the DECREASE ends (`amf_nsac_ue_recounts_total`); an INCREASE of a UE the NSACF already counts is idempotent. Every DECREASE (immediate, precautionary or reconciled) is registered as in flight in the same step as its check, so a quick re-registration's INCREASE for the same UE and S-NSSAI waits for it to land first. A DECREASE that finds an INCREASE being decided is not sent: that INCREASE takes the count over and sends the DECREASE afterwards if it does not count the UE (#1940 review). Every DECREASE (immediate, precautionary or reconciled) is registered as in flight in the same step as its check, so a quick re-registration's INCREASE for the same UE and S-NSSAI waits for it to land first. A DECREASE that finds an INCREASE being decided is not sent: that INCREASE takes the count over and sends the DECREASE afterwards if it does not count the UE (#1940 review).

### NSAC service area (#3008)

A network can have several NSACFs for one slice, each for a part of the network, the NSAC service area (TS 29.536 §4.1A, see [Several NSACFs for one slice](nsacf.md#several-nsacfs-for-one-slice)). With `nsac_service_area` the AMF counts its UEs at the NSACFs of that area:

```yaml
amf:
  nsac_service_area: north
```

- **Selection.** Each S-NSSAI has its own NSACF. The AMF asks the NRF for those of the S-NSSAI with `nsac-sai`. One that names the area goes first, then one that names no area. The primary or central NSACF (`ENTIRE_PLMN`) is the last choice, and the AMF logs a warning. **An NSACF that has only other areas is never taken.** When the NRF knows no other, the one of `NSACF_SBI_ADDR` is asked. Without that the UE gets the slice and is counted nowhere, and a warning names the area and the slice. The warnings come once, not for each UE.
- **Cache.** The answer is kept as long as the NRF says, for one hour at most. The last choice, and that there is no NSACF, are kept for one minute at most. The NRF is asked again before that when it tells that the NSACF has changed. It is also asked again when the NSACF does not answer, but not sooner than 5 seconds after the search before. A registration waits 2 seconds at most for the NRF. When the NRF does not answer in that time, the AMF goes on with the NSACF that it knows, else with the one of `NSACF_SBI_ADDR`, and an answer that comes later is for the next registration.
- **Requests.** Each request has the area in `nsacServiceArea`.
- **A UE from another AMF.** The INCREASE has `ueRegInd` for each S-NSSAI that was in the Allowed NSSAI at the other AMF, and is in the one here. It is for the mobility registration update after an idle move or a handover, and for no later one. With it a primary NSACF can count the UE in the part of the limit that it keeps for such UEs. The AMF does not know the area of the other AMF, so it sends this for a UE from its own area too. It does not send it for a UE that comes from EPS.

**In a network with several areas set this at every AMF.** An AMF without the setting takes one NSACF for all slices, and it can be one of any area.

### Roamers: the S-NSSAI of the home PLMN (#4020)

A UE of another PLMN can count for two S-NSSAIs: the one of this PLMN and the mapped one of its home PLMN (TS 23.502 §4.2.11.5.1). The NSACF then also applies the maximum that was agreed with the home PLMN. Name the home PLMNs for which this is done:

```yaml
amf:
  nsac_home_plmns:
    - { mcc: "262", mnc: "01" }
```

- **Default.** The list is empty: a UE counts for the S-NSSAI of this PLMN only. So does a UE whose home PLMN is not in the list. An entry for the serving PLMN has no effect.
- **NSACF.** Give the NSACF the maximum of the home PLMN first, see [Roamers](nsacf.md#roamers-4020). The SMF has [the same setting](smf.md#roamers-the-s-nssai-of-the-home-plmn-4020) for the PDU sessions.
- **Home S-NSSAI.** The one that the NSSF gives for the slice, else the one that the UE names and is subscribed to. A slice without a mapping that is itself in the subscription stands for itself.
- **One of the two is refused.** The UE does not get the slice, and what the other one got is given back.
- **The NSACF has no maximum for the S-NSSAI of the home PLMN** (`SLICE_NOT_FOUND`). The UE is not limited by it, and it is not named in the DECREASE.
- **Two slices of a UE that are one at home** count there once, until the UE has neither of them.

Write the digits in quotes. A number, such as `mnc: 70`, stops the start.

### NSACF unreachable: degrade open (operator policy, #1999)

TS 23.502 §4.2.11.2 leaves the AMF's behaviour toward an NSACF that does not answer to operator policy. This AMF's policy is to **degrade open**: if no NSACF is discoverable, the INCREASE gets no answer (transport error or timeout), the NSACF answers an unexpected status, or it refuses the AMF's access token, the S-NSSAI is admitted. Nothing was counted, so nothing is counted out later. An INCREASE that may have been applied without an answer gets one precautionary DECREASE. There is no setting to fail closed. An operator that must never exceed a quota while its NSACF is down needs the NSACF to be highly available. Only an explicit denial from the NSACF (403, or a 200 listing the UE in `acuFailureList`) rejects an S-NSSAI. The rejection is reported once, in that registration's Accept or Reject: a later Registration Accept that ran no NSAC does not repeat it.

## Paging strategy

`amf.paging.strategy` decides which NG-RAN nodes receive the NGAP PAGING for a CM-IDLE UE. TS 23.501 §5.4.3.1 leaves this to local configuration. The AMF logs the value in effect at startup, as `Paging strategy: <value>`.

- **`registration-area`** (the default) sends the PAGING to every gNB whose Supported TA List serves the UE's registration area, on the first attempt and on every T3513 retransmission. This is the behaviour before #1442. The Information on Recommended Cells and RAN Nodes for Paging IE is decoded and not stored. TS 38.413 §8.3.3.2 makes storing it optional ("shall, if supported, store it"), so this is conformant.
- **`recommended-first`**:
  - **Storing.** The AMF stores the *Recommended RAN Nodes for Paging* (TS 38.413 §9.3.1.101) from the UE CONTEXT RELEASE COMPLETE that moves the UE to CM-IDLE. They are kept in the RAN's order: visited nodes, most recent first, each followed by its associated non-visited nodes.
  - **Matching.** A RAN node matches a gNB or ng-eNB by the whole Global RAN Node ID (PLMN, gNB ID and its bit length) it gave at NG Setup. A TAI entry matches the nodes serving that TAI. An N3IWF entry is ignored.
  - **First attempt.** The PAGING goes only to the recommended nodes that also serve the registration area, in that order. A recommended node outside the area is not paged, because the PAGING names the area's TAI. TS 23.502 §4.2.3.3: when the information is available the AMF "shall take that information into account".
  - **Retransmissions.** Every T3513 retransmission (`AMF_T3513_SECS`) widens to the whole registration area.
  - **Falling back.** If the recommendation matches no connected node in the area, the first attempt already pages the whole area. The same applies when the RAN sent no recommendation, and when the release or its IE was unusable.
  - **Clearing.** The stored list belongs to one idle period. A release whose Complete carries no IE clears it. A CM-IDLE entry with no UE CONTEXT RELEASE COMPLETE also clears it: NG Reset, loss of the gNB's association, or an Initial Context Setup Failure.
  - The *Recommended Cells for Paging* are transparent to the 5GC (§9.3.1.71) and are not kept. Assistance Data for Recommended Cells is not sent. Paging Attempt Information is sent; see [Paging Attempt Information](#paging-attempt-information).

- **`nwdaf-mobility`** (nextgsim#464). TS 23.501 §5.4.3.1: "If NWDAF is deployed, the AMF may also use analytics ... on the UE's mobility as provided by NWDAF". The AMF is the UE Mobility consumer of TS 23.288 §6.7.2.
  - **Asking.** When a page is queued for a UE with a SUPI, the AMF sends `Nnwdaf_AnalyticsInfo_Request` to an NWDAF: `GET /nnwdaf-analyticsinfo/v1/analytics?event-id=UE_MOBILITY&tgt-ue={"supis":[..]}&ana-req={"endTs":now+30s}` (TS 29.520 §4.3.2.2.2). Because the window is in the future, the NWDAF returns a prediction.
    - There is no `startTs` (#1504). When it is absent, the period starts at the present time at the NWDAF (TS 29.520 Table 5.1.6.2.7-1), so the window starts at the NWDAF's present and is a prediction, unless the NWDAF's clock runs 30 s or more ahead of the AMF's. In that case `endTs` is already past at the NWDAF, and it answers statistics, which the AMF does not page as a prediction (see the statistics case under **Falling back**). A `startTs` of the AMF's now would be wrong. It is written in whole seconds and is already past when the request arrives. With a future `endTs`, that period starts in the past and ends in the future. TS 29.520 §4.3.2.2.2 requires the NWDAF to reject such a period with `400 BOTH_STAT_PRED_NOT_ALLOWED`.
    - The NWDAF is found in the discovery cache, then by NRF discovery for `nnwdaf-analyticsinfo`, then through `NWDAF_SBI_ADDR`/`NWDAF_SBI_PORT`.
    - The request carries an OAuth2 token when `sbi.oauth2` is configured.
    - The query runs off the NGAP task.
  - **The NWDAF must serve UE Mobility.** In this repository that means nwdafd built with `--features amf-mobility` and run with `nwdaf.amf_mobility.enabled: true` (or demo `d441c-amf-mobility` mode `on`). It learns cells from this AMF's LOCATION_REPORT events, sent on Handover Notify and Path Switch. Without it, nwdafd answers 204 and every page falls back to the registration area, after up to 300 ms.
  - **Holding.** Only that UE's *first* PAGING waits for the answer, for at most **300 ms**, NRF discovery included. The pump does not wait on the NWDAF, and every other page goes out as usual. At most **64** queries are in flight. Past that, a page is released at once to the registration area. A warning is logged at most once every 10 s, with the count of pages it covers.
  - **First attempt.** The PAGING goes to the connected gNBs that own the predicted cell, then to the gNB that owns the UE's last known cell, each once and only if it serves the registration area. A gNB owns a cell when its Global gNB ID (PLMN, and gNB ID at its own bit length) equals the NCGI's PLMN and the leftmost gNB-ID-length bits of the NCI (TS 38.413 §9.3.1.7). The last known cell is paged as well because the NWDAF predicts the most likely *next* cell: a UE that has not moved since it went idle is still where the AMF last saw it.
  - **Retransmissions.** Every T3513 retransmission widens to the whole registration area.
  - **Falling back.** In each of these cases the first attempt pages the whole registration area:
    - the UE has no SUPI;
    - the 64-query cap is full;
    - no NWDAF is found;
    - the connection is refused, or there is no answer within 300 ms;
    - the answer is not 200 (204: no data);
    - the body names no NR cell;
    - the body is statistics, not a prediction: no `locInfos` entry carries a `confidence`, which TS 29.520 Table 5.1.6.2.11-1 requires of a prediction (#1508). The NWDAF answers statistics when its clock reads the requested period as already past, that is when the AMF's clock runs 30 s or more behind the NWDAF's. Keep the two within a few seconds (NTP); a skewed pair counts every page as `no_prediction`;
    - neither the predicted cell nor the last known one is owned by a connected gNB in the area;
    - the answer arrives after the first PAGING. A late answer is not used for that page.
  - **RAN sharing.** A cell whose NCGI carries a broadcast PLMN other than the Global gNB ID's PLMN matches no gNB, so it falls back as above.
  - **Observability.** `amf_paging_nwdaf_hints_total{outcome}`, with outcome `predicted`, `no_prediction`, `error`, `timeout`, `cap_full` or `late`, is exported only under this strategy. The info lines `NWDAF UE mobility: ue=ue-<8 hex digits> predicted=(<plmn>, 0x<nci>) confidence=<n>%` and `... <role> cell 0x.. is served by gNB 0x..` show the prediction and the gNBs it mapped to.
  - Assistance Data for Recommended Cells is not sent. Paging Attempt Information is sent; see [Paging Attempt Information](#paging-attempt-information).

The paging log line keeps its prefix in every mode:
- `Paging sent to N/M gNB(s) serving the registration area: ...`;
- `... recommended by the RAN in the registration area: ...` for a recommended first attempt;
- `... predicted by NWDAF UE mobility in the registration area: ...` for an NWDAF-steered first attempt that pages a predicted gNB;
- `... at the UE's last known cell in the registration area (no gNB owns the NWDAF prediction): ...` when no gNB in the area owns the prediction and only the last known cell's gNB is paged.

### Paging Attempt Information

Under `recommended-first` and `nwdaf-mobility`, every PAGING carries an *Assistance Data for Paging* IE holding only *Paging Attempt Information* (TS 38.413 §9.3.1.69, §9.3.1.72; nextgsim#464). Its fields are:
- **Paging Attempt Count**: the attempt number, 1 for the first PAGING. Each T3513 retransmission adds one (TS 38.300 §9.2.5).
- **Intended Number of Paging Attempts**: the first attempt plus the T3513 retransmissions (5 by default).
- **Next Paging Area Scope**: `changed` when this attempt pages fewer gNBs than the registration area (a recommended or predicted first attempt), since the next attempt pages the whole area. Otherwise `same`. It is left out on the last attempt, after which there is no next one.

Each attempt is a single PDU sent to every gNB paged in that attempt, so they all receive the same value (TS 23.502 §4.2.3.3). Both values stay within INTEGER (1..16). The default `registration-area` strategy sends no Assistance Data for Paging, and its PAGING is unchanged.

## Voice over IMS (#3866)

With `amf.ims_voice_over_ps: true` the AMF says that voice over an IMS session works here (TS 23.501 §5.16.3). **It does not check whether an IMS is there.** A phone that prefers voice stays in 5GS because of it, so set it only when the IMS, the P-CSCF address in the SMF and a QoS flow for voice work.

| Who is told | Without the setting | With it |
|---|---|---|
| The UE, in the Registration Accept: 5GS network feature support (TS 24.501 §9.11.3.5) | only a UE with S1 mode gets the IE, and it says that there is no voice | each UE gets the IE, and it says that there is voice. The N26 bit in it stays for UEs with S1 mode |
| The UDM, in the registration of the AMF: `imsVoPs` (TS 29.503 §6.2.6.2.2) | not sent | `HOMOGENEOUS_SUPPORT` |
| Who asks for the domain selection information: `supportVoPS` (TS 29.518 §5.4.2.3) | `false` | `true` |

- **Roamers** are told that there is no voice, and the UDM gets `HOMOGENEOUS_NON_SUPPORT` for them. TS 23.501 §5.16.3.2 asks for a roaming agreement about voice with the home PLMN, and there is no setting for one yet.
- **The setting is for the whole AMF**, so all its tracking areas and both NR and E-UTRA cells. If voice works in some of them only, leave it off. AMFs that serve the same tracking areas need the same value.
- The AMF does not ask the gNB whether it can carry voice for a UE (TS 23.502 §4.2.8a), and does not look at what the UE supports.
- It is about the 3GPP access only. The AMF says nothing about voice over non-3GPP access.
- A registered UE, and the UDM, learn a change of the setting at the next registration of the UE.

## MICO mode (#3632)

A UE that wants to save power can ask for MICO mode in its Registration Request (TS 24.501 §5.3.6).
Then it can be reached only while it is connected, and for the active time (T3324) after that, if it has
asked for one. After it the UE sleeps until it sends something or its T3512 ends.

- **Who gets it:** a UE that asks, in each registration again. Not one whose subscription has
  `micoAllowed: false`, nor one that is registered for emergency services or has an emergency session.
  Such a session also ends MICO mode when it starts later, until the next registration.
- **T3512:** the one that the UE asks for, but not shorter than `time.t3512.value` and not longer than
  `mico.max_t3512`. If `time.t3512.value` is 0, and the UE asks
  for none, it gets no MICO mode.
- **Subscribed times:** an AF can set how long it can wait for the UE, which the UDM gives as `subsRegTimer`
  (T3512) and `activeTime`. `subsRegTimer` replaces what the UE asks for, also when it is shorter than
  `time.t3512.value`. Of the two active times the longer one counts, and the subscribed one is
  rounded up to a value that T3324 can have. A UE that has a subscribed active time
  and does not ask for one gets no MICO mode, since it cannot be given one. A change of the subscription
  counts from the next registration.
- **While it sleeps** the UE is not paged. N1N2MessageTransfer and EnableUEReachability are answered with
  504 `UE_NOT_REACHABLE`. A request with `extBufSupport` also gets `maxWaitingTime`, the seconds until the
  UE has to register. Subscribers to `REACHABILITY_REPORT` hear `UNREACHABLE` when it falls asleep.
- **A UE that does not register** by T3512 is deregistered 4 minutes later (`AMF_IMPLICIT_DEREG_SECS`). Only then do subscribers hear
  `LOSS_OF_CONNECTIVITY`. `AMF_MOBILE_REACHABLE_SECS` does not count for a UE in MICO mode.

The "all PLMN" registration area and the strictly periodic registration timer are not used, and the answer
to the UE says so.

## Extended DRX (#3632)

A UE on NR can also ask for extended DRX (TS 24.501 §5.3.16): while it is idle it listens for a page only once
in each cycle. It gets the shortest of the cycle that it asks for, the subscribed one (`edrxParametersList`)
and `extended_drx.max_cycle_ms`.

- **Who gets it:** a UE that asks, in each registration again. Not one that is registered for emergency
  services, nor one on an ng-eNB. With MICO mode there have to be two cycles in the active time. With an
  emergency session the idle UE does not use it.
- **A cycle up to 10.24 s** needs nothing else. PAGING names the cycle (NR Paging eDRX Information), and
  the UE can be paged at any time. It can take one cycle until the UE hears the page, so a T3513
  (`AMF_T3513_SECS`) with which all attempts together last less than two cycles is raised for this UE.
- **A longer cycle** has a Paging Time Window, and between two windows the UE cannot be paged. The AMF and the
  gNBs find the windows from the 5G-TMSI and the Hyper-SFN (TS 38.304 §7.4), which the AMF takes from its
  clock as GPS time. So raise `max_cycle_ms` only if the clock of the AMF is right and the Hyper-SFN of all its
  gNBs follows the GPS time to within 2 seconds (TS 23.501 §5.31.7.2.2.2). Otherwise pages are lost. The AMF warns of that at its start. The window
  is the subscribed one (`extendedPtwValue` in `ptwParametersList`), or else `extended_drx.paging_time_window_ms`.
- **Between two windows** N1N2MessageTransfer and EnableUEReachability are answered with 504
  `UE_NOT_REACHABLE`. A request with `extBufSupport` also gets `maxWaitingTime`, the seconds until the next
  window. Subscribers to `REACHABILITY_REPORT` for DL traffic hear `REACHABLE` when it begins. What the AMF
  itself has for the UE waits for it.

## Handover between AMFs (#2823)

A UE can move by N2 handover from a gNB of another AMF to a gNB of this one (TS 23.502 §4.9.1.3). The other AMF sends a CreateUEContext with the keys of the UE. This AMF asks the SMFs and its gNB, and answers when both are ready, within 6 s; the timer of the other AMF has to be longer. When the UE is here, it tells the other AMF, the SMFs, the UDM and the PCF.

The other way, a UE of this AMF can move to a gNB of another AMF, see [below](#from-this-amf-to-another-one-2839).

The other AMF needs:

- **A certificate of its own**, with its NF instance ID (`urn:uuid:`) and the NF type AMF. In the `production` profile a request without one is refused, also when it has an access token.
- **A profile at the NRF.** This AMF looks up the instance ID of the certificate, and the NRF has to name an AMF of a PLMN in `guami`. When the NRF does not answer within 1 s, the request is refused.
- **A direct connection.** A request through an SCP or a SEPP is refused, because the relay could read the keys.

In the `dev` profile there is no mutual TLS. A verified access token names the other AMF there, and the keys of the UE cross the network in clear text. The AMF warns of that at the start. Use that profile for tests only, or set `inter_amf_handover: false`.

`nasDownlinkCount` in the context is taken as the next downlink NAS COUNT to use (TS 24.501 §4.4.3.1). An AMF that sends the last one it used makes this AMF use a COUNT twice, and the UE discards that message.

The UE can come with other keys than its gNB has, or need other NAS algorithms (#3578, TS 33.501 §6.9.2.3.3):

- **A derived K_AMF** (`keyAmfHDerivationInd`). The AMF makes a NAS container from which the UE derives the same K_AMF. The NAS COUNTs start at zero.
- **A K_AMF that the gNB has no key of** (`keyAmfChangeInd`). The target gNB gets the new key with NCC 0 and the New Security Context Indicator.
- **Other NAS algorithms.** The AMF selects by its own order, as for a Security Mode Command (§6.7.1.2). When the UE uses others, it is told the selected ones in the NAS container.

What is refused, with `403` and the cause `HANDOVER_FAILURE`:

- A UE that has no NAS algorithm of `security.integrity_order` or `security.ciphering_order`.
- A derived K_AMF (`keyAmfHDerivationInd`) without `keyAmfChangeInd`, and a changed one with an `ncc` other than 0.
- A target gNB that is not connected here, a TAI that is not in `tai`, and a UE without a slice that is served here.
- A UE that is connected to this AMF, or that a third AMF is handing over.

A PDU session on a slice that is not served here stays behind, and the other AMF is told to release it. A prepared UE that does not arrive within 20 s is dropped, and its gNB and the SMFs are told. An arrived UE that sends no registration update within 5 s gets a 5G-GUTI and a registration area of this AMF with a Configuration Update Command. Until then it cannot be paged: when it goes idle, an SMF with downlink data gets `504` with `UE_NOT_REACHABLE`.

### From this AMF to another one (#2839)

When a gNB asks for a handover to a gNB that is not connected to this AMF, the AMF looks for the one that serves the target cell. The NRF has to name it for the TAI of the target cell: an AMF of a PLMN in `guami`, registered, with the service `namf-comm`. An AMF that lists tracking areas in its profile goes before one that lists none, and then the `priority` decides. This AMF puts the areas of `tai` into its own profile (`amfInfo.taiList`). So `tai` has to cover all gNBs of the AMF: for a cell outside of it no other AMF finds this one.

- **Who gets the keys.** The request goes directly to the AMF, never through an SCP, and follows no redirect. In the `production` profile the certificate of the other AMF has to have the NF instance ID that the NRF names and the NF type AMF. If not, nothing is sent, and the handover fails. In the `dev` profile there is no such check, and the keys go in clear text.
- **Which keys.** The other AMF gets the K_AMF in use. With `security.horizontal_derivation_at_handover: true` it gets a derived one, so that it cannot read what this AMF and the UE have sent before. The other AMF, the gNB and the UE all have to support that: the UE gets the change in a NAS container of the handover command, and a UE that cannot use it loses the connection. When the gNB has no key of the K_AMF in use yet, the other AMF gets a new K_gNB with `keyAmfChangeInd` (#3578).
- **Time.** The NRF has 1 s, and the other AMF 7 s. The timer of the gNB for the preparation (TNGRELOCprep) has to be longer than 8 s.
- **When it does not start.** While a NAS procedure runs or the answer of an SMF is open, the gNB gets the cause `interaction-with-other-procedure`. A message to the UE during the preparation ends it with the same cause, because the other AMF goes on with the NAS COUNT that it was given.
- **When it fails.** The gNB gets the cause of the other AMF, `unknown-targetID` when the NRF names no AMF, else `ho-failure-in-target-5GC-ngran-node-or-target-system`. When the other AMF gave no answer that can be used, it is told to release the UE. The UE stays here.
- **Meanwhile.** An N1N2MessageTransfer and an EBI assignment for the UE get `409` with `TEMPORARY_REJECT_HANDOVER_ONGOING`.
- **After the HANDOVER COMMAND.** The UE gets no NAS message from this AMF. A deregistration, a configuration update, a message of an SMF or LMF, and the answer to a late message of the UE wait. They are sent when the UE stays, and dropped when it has arrived at the other AMF.
- **The end.** The other AMF says that the UE has arrived. It has to be the one that got the UE, by its certificate or its access token. This AMF drops the UE, releases the PDU sessions that did not go along, and releases the UE at the gNB after the time in `AMF_HANDOVER_SOURCE_HOLD_MS`. When nothing is heard for 25 s, or the gNB cancels the handover, the other AMF is told to release the UE.

## Revocation of EPS bearer identities

A UE has eleven EPS bearer identities. When none is free, amfd takes one from a less important flow for a QoS flow that needs one
(TS 23.502 §4.11.1.4.1 steps 3 to 6, #3807). A flow that gets none has no bearer of its own in EPS, and without one for its default
flow a session does not move there.

- The ARP of the asking flow has to say `MAY_PREEMPT`, and that of the other flow `PREEMPTABLE` and a lower priority. The lowest priority goes
  first. The session that asks loses none.
- The SMF of the other session is asked first (`revokeEbiList`). The identity is assigned again only when it has agreed, or does not have the
  session any more. After 2 s without an answer the request gets no identity; a late answer still frees it.
- Not taken from: a session for emergency services, and one that moves to EPS.
- An identity that is being taken is not asked for a second time: another request at that moment takes the next one, or gets none.

An SMF that refuses, or does not answer, keeps its identity. So does an `smfd` from before 0.2.0, which does not know the request:
amfd sees that in its answer, and it does no harm. An SMF of another vendor that says yes to a `revokeEbiList` that it ignores would
leave two sessions with the same identity. With such an SMF set `AMF_EBI_REVOCATION=0`: then a flow that finds no free identity gets
none.

## N26 peers

amfd (`AMF_N26_MME_ADDR`) and mmed (`mme.n26.client.amf`) take N26 messages from the configured peers (#3837). So each side names all the nodes that it works with.

- A name must give the addresses that the peer sends from. In Kubernetes that is a headless Service. A Service with a cluster IP does not work.
- Names are looked up at the start, every 10 s, and sooner after a request without an answer or a message of an unknown sender. A name that does not resolve yet does not stop the start, and one that does not resolve any more keeps its last addresses.
- An address that a name no longer has still counts for 60 s.
- Only the IP address counts, not the source port.
- `amf_n26_unknown_peer_total` and `mme_n26_unknown_peer_total` count the messages of other senders.

## Idle move to EPS

With N26 (`AMF_N26_ADDR`), an idle UE moves to EPS as TS 33.501 §8.5.2 says:

- The MME forwards the TRACKING AREA UPDATE REQUEST of the UE as it came. The AMF verifies it with the
  5G NAS security context that its eKSI names, as a NAS message over 3GPP access.
- The mapped EPS security context in the Context Response is of the uplink NAS COUNT of that message
  (§8.6.1).
- Without a verified request the answer is "User authentication failed", and the UE attaches in EPS. This
  is also the answer to an MME that sets the "UE validated" flag, because the mapped context needs the
  COUNT of the request, and for a UE in emergency service without authentication.
- An ATTACH REQUEST that another vendor's MME forwards is handled the same (§8.5.3). `mmed` sends none.

Update `mmed` and `amfd` together where N26 is on.

A UE with S1 mode gets its EPS NAS algorithms from the AMF where N26 is on (TS 33.501 §6.7.2, #3717), and the
MME gets the same ones. They are selected from what the UE supports in EPS, in the order of
`security.integrity_order` and `security.ciphering_order`. At its first registration this takes a second
NAS security mode control. When a UE rejects it, or does not
answer the first command of it, it is not started again for that subscriber for one hour. The log has one
warning then. A command that takes a new security
context into use still has the algorithms, since it is sent anyway; it goes without them only after the UE
failed that one too. An answer that comes later, also to a repeated command, or a restart of the AMF ends
this time.

## Registration with AMF re-allocation (#3274)

A UE can ask for a subscribed slice that this AMF does not serve. The AMF asks the NSSF, which can name other AMFs. When one of them serves all slices that the NSSF allows, the registration goes on there (TS 23.502 §4.2.2.2.3 step 7 (A)). `inter_amf_handover: false` turns this off in both directions.

- **Which AMF.** One of `candidateAmfList`, else one of the AMF Set in `targetAmfSet`. The NRF has to have its profile: registered, of a PLMN in `guami`, with the tracking area of the UE and the slices, and with a default notification subscription for `N1_MESSAGES` of the class `5GMM`. An AMF of an earlier release has no such subscription.
- **What this AMF tells the NRF.** The slices of `plmn_support` as `perPlmnSnssaiList`, the areas of `tai`, and the subscription. The subscription is there only when the AMF can tell who sends a registration: in the `production` profile with an NRF.
- **What it gets.** An N1MessageNotify with the complete REGISTRATION REQUEST, the UE context with the K_AMF, the answer of the NSSF, and the context of the old AMF when there was one. It goes directly to the AMF, over mutual TLS, never through an SCP. The sender is checked as in a [handover](#handover-between-amfs-2823), before the request is read. Otherwise it is refused with `403`.
- **The gNB** has to be connected to both AMFs. The first message of the other AMF has the Old AMF IE (TS 38.413 §8.6.2), and a new AMF UE NGAP ID.
- **When it is not taken.** The other AMF refuses, or cannot be reached, or the TLS handshake with it fails: the registration goes on here with the slices served here.
- **When there is no answer** within 4 s, or an error `5xx`: the other AMF can have sent something to the UE. This AMF drops the UE and its keys and releases its connection, and the UE has to register again. For 60 s after that this AMF passes no registration to that AMF. Registrations go to another AMF that the NSSF names, or go on here. The pause ends earlier when that AMF answers a registration that was on its way already.

A registration stays here without a question to other AMFs:

- when the UE is registered here already, or its SUPI is;
- when the UE did not give its PEI in the SECURITY MODE COMPLETE;
- for an emergency registration, a periodic update, a UE without integrity protection, in an SNPN, or with reduced capability (RedCap).

A registration that came from another AMF is not passed on again. The rerouting through the gNB (step 7 (B)) is not supported.

The `dev` profile has no mutual TLS, so no registration is taken from others. For a test of it set `AMF_UNSAFE_ACCEPT_ANY_AMF=1` at the other AMF, with `sbi.oauth2.require` off. Then anyone who reaches the SBI can give it a UE with keys of their choice.

## Restoration at the UDM

When a UDR has lost data, the UDM tells the AMF which UEs may be affected (TS 23.527 §6.7.2, #3567). The AMF then gives the UDM the registrations and the SDM subscriptions of these UEs again. **Update the UDM before the AMF:** an older UDM ignores that a registration is a restoration.

| Key of `amf.udm_restoration` | Default | Meaning |
|-----|---------|---------|
| `at_once` | `8` | Requests that wait for their answer at the same time, 1 to 1000. |
| `per_second` | `50` | UEs started each second, 0.1 to 100000. |
| `per_second_at_most` | `500` | The same when the UDM names a time by which all has to be done. The AMF is then as fast as it needs to be, up to this. If it cannot be done in time, it logs one warning. `at_once` rises in the same proportion. |
| `starts_within_secs` | `10` | The run starts at a random time within this, so that not all AMFs start together. A single UE does not wait. |

**The defaults are not measured.** 50 UEs a second take over half an hour for 100000 UEs. Raise them when the UDM and the UDR have room for it. New registrations do not wait for the run.

- **Alarm on `amf_udm_restoration_waiting_ues`.** It is the number of UEs that the UDM may not know. A call or a message for an idle one of them can fail. It has to go down after a data loss. If it stays, a UDM or its UDR does not answer, or no UDM serves these UEs. The AMF waits without an end.
- **Each UDM has its own pause.** After `429`, `502`, `503`, `504` or no answer the AMF sends nothing to this UDM for a second, then for twice as long each time, up to a minute, or for as long as `Retry-After` says. Then one UE shows whether the UDM answers again, each time another one. The UEs of the other UDMs are restored at the normal pace meanwhile. A UE goes to another UDM of its group as soon as the NRF lists one that answers.
- **UEs for which no UDM is found** wait in a list of their own and hold up nobody. One of them looks again after the same pauses, and the others follow when it finds a UDM. With several such groups it can take many of these pauses until it is the turn of a UE whose group has a UDM again.
- **With `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP says which UDM did not answer** (#3647). The AMF sends these requests with `3gpp-Sbi-Retry-Info: no-retries`, and the SCP names the UDM of an error in `3gpp-Sbi-Producer-Id` (TS 29.500 §6.10.3.4). This UDM then has a pause of its own. The AMF does not know the group of a UE, so each UE of a UDM that is down is sent once before it waits. If the UDM takes connections and does not answer, these requests occupy `at_once` until they time out, and the others are slower meanwhile.
- **An SCP that names no UDM in its errors** gets one pause for all UEs. While one UDM group is down, each of its UEs can then stop the restoration of all the others for a second or more. With many such UEs the restoration takes hours, and ends when the group is back. The SCP of nextgcore names it.
- The log has a warning when a pause starts, at most one a minute, and one line when all the UDMs answer again.
- `amf_udm_restoration_ues_total{result}` counts the UEs that wait no longer: `restored`, `registered_elsewhere` and `given_up`. A UE is given up after five answers that are about this UE, such as `USER_NOT_FOUND`. Another failure counts only when the same UDM answers for other UEs in the meantime.
- **A UE that is registered elsewhere** has a later registration at another AMF, says the UDM. The UE is not released here, as the UDM may have lost what it needs to know that. The AMF registers it as soon as it is active here.
- **Which UEs are affected:** all identifiers of the notification apply together. The AMF compares the SUPI, the GPSI, the home PLMN, and the subscribed slices and DNNs. It does not know the Reset-ID and the UDM group of a UE, and has no data for any UE, so with `resetIds`, `udmGroupId` or `anyUeInd` each UE matches; the log says so. A registration that was made before `lastReplicationTime` or after `recoveryTime` is not affected. This needs clocks that agree.
- **A UE that is being handed over to another AMF** waits from the HANDOVER COMMAND on. When it has arrived there, it is not restored here.
- **The SMFs of a UE that was restored are told of it** (TS 23.527 §6.7.4, #3628), with `amfResynchedInd` in an update of each SM context. If the UE waits at the SMF too, it has its turn there now. Only an SMF that named the feature `AMF-RESYNCHED` when it created the session is told, or when this AMF took the session over. There is no second try: the SMF also restores the UE without it, later.
- **An event subscription that the UDM makes again** with `udrRestartInd` (TS 29.518 §5.3.2.2.2) is not made twice. When the AMF has it already, it keeps it with its ID and its count of reports, and takes the new expiry. If the UDM asks for other events now, the new subscription replaces the old one.
- The UEs that wait are not stored. After a restart the AMF registers each UE with its first message.
- The AMF is notified at `/namf-callback/v1/data-restoration-notify/{token}`, which is in its NRF profile. Without an access token it takes the notification only from a UDM, by its client certificate and the NRF.

## Mobility restrictions

The AMF enforces the restrictions of the UE's Access and Mobility Subscription data (TS 23.501 §5.3.4.1.1, #2805). They come from the UDM; the AMF has no setting for them.

| Subscription data | What the AMF does |
|---|---|
| `forbiddenAreas`, `primaryRatRestrictions`, `ratRestrictions` | Refuses a registration there with 5GMM cause #15, or with #27 when both NR and E-UTRA are restricted. Refuses a handover to such a tracking area, or to a gNB (NR) or ng-eNB (E-UTRA) with a restricted RAT, and a handover to EPS when E-UTRA is restricted: the source gets a HANDOVER PREPARATION FAILURE with `ho-target-not-allowed`, and the UE stays there with its sessions (#3521). `ratRestrictions` counts only without `primaryRatRestrictions`. |
| `serviceAreaRestriction` | Registers the UE and sends it the Service area list. In a non-allowed area it refuses a SERVICE REQUEST of type "signalling" or "data" and a request to establish or modify a PDU session with #28, and sets up no user plane in a registration update. The UE can still release a PDU session, and a handover into the area goes on. The AMF also refuses the request of an SMF to set up or modify a PDU session there, and to make the UE reachable, with `UE_IN_NON_ALLOWED_AREA` (#3474). With `maxNumOfTAs` or `maxNumOfTAsForNotAllowedAreas` the AMF adds the tracking areas that the UE visits to its allowed area until that number is reached; it starts again at each initial registration. |
| `coreNetworkTypeRestrictions` | `EPC` refuses a handover to EPS in the same way (#3521). `5GC` is discarded, as TS 29.503 Table 6.1.6.2.4-1 asks of the AMF. |

A change that the UDM or the PCF notifies is used at once (#3474). A connected UE and its gNB get it with a Configuration Update Command, an idle UE at its next connection. A UE that may not be registered any more where it is, is deregistered with the same cause. The AMF refuses the UDM's notification of a value that it cannot read. A NF that subscribed to the reachability of the UE is told `REGULATORY_ONLY` when the UE is in a non-allowed area, and `REACHABLE` when it no longer is.

Exempt from the service area restriction:

- Emergency services, which are exempt from all of these restrictions.
- A SERVICE REQUEST of type "mobile terminated services", "emergency services", "emergency services fallback", "elevated signalling" or "high priority access" (TS 24.501 §5.6.1.5).
- A UE with a multimedia priority (MPS) or mission critical (MCX) subscription.

The specification leaves the high priority exemption to the operator. The AMF always grants it.

An area is matched by its `tacs`. The AMF cannot match an `areaCode`: it logs a warning that names the member of the subscription data, and leaves the area out. An allowed area that is left out allows nothing. The same warning is given for any other value that the AMF cannot read.

## AM policy of the PCF

At a registration the AMF creates an AM policy association at the PCF (TS 29.507, #2832). It sends the subscribed service area restriction, RFSP index and UE-AMBR, and uses what the PCF answers in their place for as long as the association exists. There is no setting for it. An emergency registration has no association.

| Decision of the PCF | What the AMF does |
|---|---|
| `servAreaRes` | Enforces it like the subscribed one ([Mobility restrictions](#mobility-restrictions)). A connected UE gets a changed one in a Configuration Update Command at once, an idle one at its next connection. |
| `rfsp`, `ueAmbr` | Sends the RFSP index to the gNB in the Initial Context Setup Request, and the UE-AMBR with the first PDU session of an NG connection. Sends changed ones in a UE Context Modification Request. |
| `triggers` | Reports `LOC_CH` and `PRA_CH`, and to a PCF with the feature UE-AMBR_Authorization a changed subscribed UE-AMBR (`UE_AMBR_CH`). |
| `pras` | Reports the presence in areas that are given by tracking areas or NR cells, and `UNKNOWN` for others. |

A policy update with a member that the AMF cannot apply is answered `400`, and nothing of it is applied. In the answer to a create or update such a member is left out with a warning. That is so for an area given by an `areaCode` or by a maximum number of tracking areas.

## Operator determined barring

The AMF acts on `odbPacketServices` of the UE's Access and Mobility Subscription data (#2973).

| Value | What the AMF does |
|---|---|
| `ALL_PACKET_SERVICES` | Refuses a registration, and deregisters a UE that is registered when the bar is set. The 5GMM cause is #11 for a roaming UE and #15 in the home network. |
| `ROAMER_ACCESS_VPLMN_AP` | Has the PDU sessions of a roaming UE released when the bar is set. The SMF refuses new ones. |
| `ROAMER_ACCESS_HPLMN_AP` | Nothing: this core has no home routed PDU sessions. |

A UE that has a PDU session for emergency services, or is registered for them, is not deregistered by the network, for whatever reason. Its other PDU sessions are released (TS 23.502 §4.2.2.3.3). When its emergency session has ended it is deregistered (#3524), unless its subscription allows the registration again by then, or it has made a new initial registration. A UE that is registered for emergency services alone stays.

## Steering of roaming and UE parameters update

When the UDM gives `sorInfo` with the Access and Mobility Subscription data of a registration, the AMF sends it to the UE in the REGISTRATION ACCEPT and passes the acknowledgement of the UE on to the UDM (TS 33.501 §6.14.2.1, #3494). The AMF has no setting for it and does not judge the content.

- Information that cannot be coded is left out with a warning, and the registration goes on. `sorCmci` and the SNPN lists are sent only in a whole `sorTransparentContainer`.
- A UE that is registered for emergency services only gets none.
- `upuInfo`, and `sorInfo` that comes in a notification while the UE is registered, go in a DL NAS TRANSPORT of their own, after the registration is complete and the context of the UE is set up (TS 33.501 §6.14.2.2, §6.15.2.1). The AMF answers the notification when it has taken the information in, not when the UE has it. If the information cannot be coded, the other changes of the notification still apply; without any other change the answer is 400.
- An idle UE is paged once for new information. If it does not answer, or cannot be paged, the information waits for its next connection.
- Newer information replaces what still waits. While the UE owes the acknowledgement of one, a newer one of the same kind waits until it has come or the connection has ended.
- After a registration update that needs no connection, the AMF keeps the connection for 5 seconds at most for the acknowledgement.
- What waits stays through a registration that brings nothing newer. A new primary authentication drops it with a warning, because the UE has another K_AUSF then and would find a wrong MAC (TS 33.501 §6.14.2.1).
- What waits is held in memory only. It is lost with a restart of the AMF, and, with a warning, when the UE is deregistered or moves to another AMF. The UDM can give it again with the subscription data of a registration.
- An acknowledgement that the UDM does not take is tried again, for 5 minutes at most. A restart of the AMF drops one that it still waits for.

## Event notifications

The notifications of one `Namf_EventExposure` subscription are sent one after the other (#2638). A consumer that does not answer delays only its own.

- After no answer, 429, 500, 502, 503 or 504 the AMF tries again, up to five times over about 15 seconds, or after the `Retry-After` of the consumer of at most 60 seconds. Any other answer is final.
- A consumer can get a notification twice, when its answer was lost.
- `maxReports` counts a report once, however often it is sent.
- A notification that waited more than 5 minutes for its turn is not sent any more. At most 4096 wait for one subscription; then the oldest is dropped.
- When the consumer unsubscribes, or the subscription expires, what still waits is not sent. When the last report of `maxReports` or a `ONE_TIME` report ended the subscription first, what still waits is sent. When it changes `eventNotifyUri`, what waits goes to the new URI.
- A warning and `amf_event_notifications_given_up_total` count what was not delivered. Nothing is kept over a restart.

## Event subscriptions for a group

A `Namf_EventExposure` subscription with a `groupId` is about each registered UE that has the group in the `internalGroupIds` of its Access and Mobility Subscription data (#2833, TS 29.518 §5.3.1). There is no setting for it; the UDR takes the groups from the subscriber record.

- When the UDM notifies that a UE is in a group or no longer in it, the next report goes by that.
- `ONE_TIME` and `maxReports` count for each UE. The subscription stays for the other UEs, until its `expiry` or until it is deleted.
- An idle UE of the group is not paged for a first `LOCATION_REPORT`; the last known location is reported.
- A `groupId` that is not of the form of TS 29.571 is answered 400. A group of which no UE is registered here is accepted.
- When a UE of the group moves to another AMF, the subscription goes with it and also stays here. The new AMF creates it once and tells the consumer at its `subsChangeNotifyUri`. For each event the UE brings the number of reports that are left for it, down to 0 (Table 6.2.6.2.3-1).

## Location services

- **Reaching a UE (#2827, #2828).** `Namf_MT` EnableUEReachability, and `Namf_Location` ProvideLocationInfo with `reqCurrentLoc`, page a CM-IDLE UE and answer when it is back, or when the paging has ended (25 s with the default T3513, 30 s at most). Requests for one UE at the same time share the page. EnableUEReachability answers 504 `UE_NOT_RESPONDING` when the UE does not come back, and `UE_NOT_REACHABLE` when it cannot be paged. ProvideLocationInfo then gives the last known location with `currentLoc: false`, as it does for a CM-CONNECTED UE: the AMF does not ask the gNB for a location (#2684).
- **Deferred location (#3386).** ProvidePositioningInfo with `lcsLocation: DEFERRED_LOCATION` is answered 204 at once (TS 23.273 §6.3.1).
  - It needs `ldrType`, `ldrReference`, `hgmlcCallBackURI` and the information of its event type; without one of them it is 400. Without an LMF in use, or with 16 requests of the UE waiting, it is 403.
  - An idle UE is paged once, unless `ueUnawareInd` is set. Until the UE connects the request waits, for 24 hours at most, and it ends when the UE is deregistered. These requests are in memory only.
  - The LMF is then asked with all the event information. The GMLC gets the outcome at `locationNotificationUri`: `ACTIVATION_OF_DEFERRED_LOCATION`, or `CANCELLATION_OF_DEFERRED_LOCATION` with `TERMINATION_BY_NETWORK`. For `UE_AVAILABLE` this is the report, with the location if there is one and `NORMAL_TERMINATION`. The other events are reported by the LMF.
- **Cancelling it.** CancelLocation ends a waiting request in the AMF. An active one is cancelled at the LMF and in the UE (TS 24.571 §5.2.1.4). The answer does not wait for the UE.

## Demo block

amfd reads the shared `demo:` block at the root of its config file (nextgsim#458). Its `enabled` key is the process kill switch, and each demo is configured under its own key with `enabled` and `mode`. The block is checked against the demos the binary was built with. An unknown key fails startup, as does an unknown mode or a demo whose cargo feature is not built. A default build registers no demo, so any `demo.<key>` entry there fails startup. With no demo active, amfd is unchanged.

| Key | Cargo feature | Modes | Effect |
|---|---|---|---|
| `d440a-ai-paging` (nextgsim#462) | `demo-d440a-ai-paging` | `page-all`, `last-served`, `ct`, `lsq`, `onnx` (the gNB's modes, so one block names the arm in every NF) | Every mode forces the effective strategy to `recommended-first` and supersedes `paging.strategy`; amfd logs `[demo:d440a-ai-paging] Paging strategy: ...` at startup. The prediction is the gNB's: amfd follows the RAN's recommendation, and under `page-all` the gNB sends none, so the area is paged from attempt 1. Adds `[demo:d440a-ai-paging] Paging sent to N/M ue=ue-<8 hex digits> scope=<recommended\|registration-area> targets=[gNB 0x..] attempt K` and `... page answered ue=ue-<8 hex digits> via gNB 0x.. attempt K` lines, and `amf_paging_attempts_total{scope}`. It cannot run beside `d440c-nwdaf-paging`: both at once fail startup (`PagingDemoConflict`). |
| `d440c-nwdaf-paging` (nextgsim#464) | `demo-d440c-nwdaf-paging` | `nwdaf-mobility`, `registration-area` | The mode sets the effective paging strategy and supersedes `paging.strategy`; amfd logs `[demo:d440c-nwdaf-paging] Paging strategy: ...` at startup. Adds `[demo:d440c-nwdaf-paging] Paging sent to N/M ue=ue-<8 hex digits> scope=<scope> targets=[gNB 0x..] attempt K` and `... page answered ue=ue-<8 hex digits> via gNB 0x.. attempt K` lines. On an NWDAF-steered first attempt, the PAGING carries the last known cell (as visited) and then the predicted cell as Assistance Data for Recommended Cells. When the AMF knows no last cell, the list holds only the predicted cell: a non-visited cell with no visited cell before it, which §9.3.1.71 does not describe. This is **non-normative**: TS 38.413 §9.3.1.71 makes that IE transparent to the 5GC. `ran-recommendation` is not accepted yet (`UnknownMode`). |

When a demo is active, amfd logs `WARN DEMO MODE ACTIVE: <key>=<mode>` and exports `nextg_demo_enabled{demo,mode} 1` on `/metrics`. The demo switches only by config plus restart.

## SMF selection

A new PDU session goes to an SMF that serves its S-NSSAI, DNN and TAI (TS 23.501 §6.3.2). The AMF reads this from the NF profile: `smfInfo` and `smfInfoList`, or, for an SMF without them, `sNssais` and `perPlmnSnssaiList`. An SMF whose profile has none of them serves every session. Among several, the priority of the profile decides, then that of the `SmfInfo`. When the AMF knows no such SMF it asks the NRF with `snssais`, `dnn` and `tai`.

**Network slice instance (#3619).** When the NSSF gave NSI IDs for the S-NSSAI, they go before the priority. The AMF takes an SMF whose `nsiList` has one of them, else one without an `nsiList`, which serves any instance (TS 29.510 §6.1.6.2.2), and else one that lists only other instances. An SMF without an `nsiList` that comes from the NRF of the instance counts as one that has the ID. So a session is never refused for want of an instance. To bind the sessions to their instance, give each SMF an `nsiList` ([`smf.nsi_list`](smf.md#network-slice-instances-smfnsi_list) of smfd).

- The NRF is asked with `nsi-list` when the AMF knows no SMF for the session, or only ones that list other instances. That takes 2 s at most.
- When the NSSF names another NRF for the instance (`nrfId`), the AMF asks that one first, for 2 s at most, unless it knows an SMF of the instance. It does so only for an NRF that is listed in `NEXTGCORE_NRF_OTHER_INSTANCES` ([Overview](overview.md)), over `https`, and the certificate has to name the host in the URI. Any other one is not asked, and the log says so. The path of the API is `/nnrf-disc/v1` directly after the host. The access token for that NRF comes from the AMF's own NRF. An SMF without an `nsiList` that only such an NRF gave is the last choice for the sessions of other instances.
- An NRF that had no SMF of the instance is not asked the same question again for 30 s, and one that failed gets no such question for 30 s, as long as another SMF serves the session. An SMF that registers in that time can wait so long for its first session.
- An NSI ID may have a comma, and `nsi-list` is separated by commas. For such an ID the NRF is asked without `nsi-list`, and the AMF compares the profiles itself.
- The log says for each session which of the three it was: `the SMF is one of network slice instance`, `the SMF lists no network slice instance`, or the warning `no SMF of network slice instance ... is known or can be reached`.
- When the selected SMF cannot be reached, the request goes to another SMF that serves the session, of any instance.
- An emergency session does not look at the instance. With `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP selects the SMF, and is not told of it.

When SMFs are known, none serves the session and the NRF has none that does, the AMF sends the UE its request back at once. No other SMF gets the session. The 5GMM cause says what the UE does next (TS 24.501 §5.4.5.3.1 e), §6.4.1.4):

| Cause | When | The UE |
|---|---|---|
| #91 | An SMF serves the slice in the TAI, but none serves the DNN there | does not ask for this DNN and slice again until the back-off timer that comes with it has run out: 32 to 62 seconds, at random, so that the UEs do not all come back at once |
| #90 | No SMF serves the slice, or none in the TAI | may ask again when it wants to |

A DNN that is not subscribed also gives #91, but without a timer. So does the emergency DNN `sos` in a request that is not an emergency one, also when it is subscribed. When an SMF refuses the session, the UE gets the reject of the SMF with its cause, and follows the rules of that cause (TS 24.501 §6.4.1.4). Some last until it is switched off.

When the NRF does not answer, the AMF tries again for up to 12 seconds, as for an SMF that cannot be reached.

An emergency PDU session goes to an SMF that serves the slice and DNN of `amf.emergency`. With none it goes to an SMF without an `SmfInfo`, and as the last step to any known SMF: the log then has the warning "No SMF serves the slice and DNN of the emergency PDU session". Give one SMF the emergency slice and DNN when this line appears.

`SMF_SBI_ADDR` and `SMF_SBI_PORT` are used only when no SMF is known.

With `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP selects the SMF, from the profiles that the NRF gives it for the S-NSSAI, the DNN, the tracking area and the access type (`access-type`, which an NRF of this version or later looks at). The differences:

- When the SCP finds no SMF, the UE gets 5GMM cause #90 at once and no back-off timer, never #91: the SCP does not say whether only the DNN is missing.
- An emergency session for which it finds none goes to any other SMF that serves the tracking area and the access type.
- When the SCP or the NRF cannot be reached, the request is tried again for a while, as when no SMF can be reached.
- The SMF is the one that the answer names. When it names none, the session is refused with #90, and `amf_sbi_producer_not_named` counts it. The SCP of this project always names it.

A deployment with one SMF whose profile states no slices works as before, and so does one without an NRF, with `SMF_SBI_ADDR` and `SMF_SBI_PORT`. An smfd with `SMF_PGW_FQDN` set needs its other slices in [`smf.served_slices`](./smf.md): without them it is selected for the EPS interworking slice only.

### A session that the SMF accepts later

An SMF can make the SM context first and accept or reject the PDU session later, after an exchange with the UE (TS 23.502 §4.3.2.2.1, steps 5 and 11). The AMF waits up to 90 seconds for it, then it releases the SM context.

Known deviation: while the AMF waits, it drops the request that the UE sends again. TS 24.501 §5.4.5.2.5 a) 12) has the AMF release the session and start again for each "initial request" with a PDU session ID that it holds. The UE repeats its request every 16 seconds (T3580, §6.4.1.6 a)), so no exchange longer than that would come to its end. Only the same 5GSM message with the same request type, S-NSSAI and DNN is dropped. For any other request, and for a session that is accepted, the AMF does what the clause says.

## Unauthenticated emergency service

> **Set this key deliberately.** `amf.emergency.allow_unauthenticated` decides whether an emergency call connects when the AMF cannot authenticate the caller. In some jurisdictions the answer is legally mandatory; in others the feature is forbidden. The shipped default is `true`, and it is not the right value everywhere.

### What the setting does

When a UE sends a REGISTRATION REQUEST whose 5GS registration type is **Emergency Registration** and the AMF **cannot obtain an authentication vector** — the AUSF is unreachable, or refuses the request — the AMF has two conformant options, and this key chooses between them.

**`true` (default): proceed unauthenticated.** The AMF continues the registration without authentication, per TS 33.501 §10.2.2.2 ("If the AMF cannot identify the subscriber, or cannot obtain authentication vector (when SUPI is provided), the AMF shall send NAS SMC with NULL algorithms to the UE"). Concretely:

- **NIA0 and NEA0 are forced**, not negotiated, regardless of the algorithms the UE advertised (TS 33.501 §6.7.3.6). **The session has no NAS integrity protection and no NAS ciphering.**
- K_AMF is generated **locally from the OS CSPRNG**, per TS 33.501 §10.2.2.3.1 ("the UE and the AMF independently generate the K_(AMF) in an implementation defined way"). The UE generates its own; the two never match, and nothing requires them to, because NIA0 computes no MAC and NEA0 enciphers nothing.
- **No UDM, PCF or NSACF interaction.** TS 23.502 §4.12.2.3: "if the UE was not successfully authenticated, the AMF shall not update the UDM ... the AMF shall not check for access restrictions, regional restrictions or subscription restrictions", and AM/UE policy "are not required for Emergency Registration". So no subscription is fetched and no SUPI is registered at the UECM.
- **No Allowed NSSAI** is sent in the Registration Accept (same clause).
- The Registration Accept reports the UE **Emergency registered** (TS 24.501 §9.11.3.6 octet 3 bit 6).
- **Only emergency PDU sessions.** A UE registered for emergency services, authenticated or not, may establish only emergency PDU sessions (TS 23.501 §5.16.4.9a: "the network shall reject any PDU Session Establishment request for normal service from the UE on this Access Type"). A request whose Request type is not "initial emergency request" or "existing emergency PDU session" is sent back before an SMF is selected. The answer is a DL NAS TRANSPORT carrying the 5GSM message and 5GMM cause #90 "payload was not forwarded" (TS 24.501 §5.4.5.2.5 a) 20), §5.4.5.3.1 case e); #2041). An emergency request, "initial emergency request" or "existing emergency PDU session", goes to the SMF on the emergency DNN and `emergency.s_nssai`, whatever the UE named (§5.4.5.2.5 a) v), vii), viii)).
- The UE security capabilities conveyed to the gNB are **narrowed to the null set** (TS 33.501 §6.7.3.6).

**`false`: refuse.** The registration is rejected and the UE released, exactly as an ordinary registration with an unreachable AUSF would be. Set this where local regulation forbids unauthenticated emergency service — TS 33.501 §5.1.2: "Serving networks located in regions where unauthenticated emergency services are forbidden shall not support this feature."

### Why the default is `true`

TS 33.501 §5.1.2 imposes two obligations pointing opposite ways: the 5G system "shall support unauthenticated access for emergency services ... only to those serving networks where regulatory requirements for unauthenticated emergency services exist", and networks where it is forbidden "shall not support this feature". A shipped default must pick one, and the two are not symmetric:

- An operator deploying into a **forbidding** jurisdiction knows that fact and can set the key. The spec expects this: TS 33.501 §10.2.2.2 says "It shall be possible to configure whether the network allows or rejects an emergency registration request".
- A default of `false` would make the software non-conformant out of the box in every jurisdiction where unauthenticated emergency calling is mandatory — and it fails in the direction where the failure is a caller who cannot reach a PSAP.

The worst case under `true` is an unauthenticated device obtaining an emergency-only, null-ciphered, single-DNN, no-subscription session — which is precisely the fenced session TS 33.501 §10.2.2 and TS 23.501 §5.16.4.9a specify for this case. The worst case under `false` is an emergency call that does not connect. The full argument, with the rejected alternatives, is in `specs/decide-unauthenticated-emergency-registration.md`.

### Operational notes

- Every unauthenticated emergency registration logs at **`warn`**, twice: once when the AMF decides to continue without authentication, and once when it sends the Security Mode Command with NULL algorithms. A refusal under `false` also logs at `warn`, naming the setting. Neither case is silent.
- The setting is read **once at startup**. Changing it requires an AMF restart.
- An emergency registration that **does** authenticate successfully is unaffected by this key: it keeps a real key hierarchy, a real SUPI, its UDM subscription and a non-NULL integrity algorithm. It is still reported "Emergency registered" and still restricted to the emergency DNN, because that restriction follows from the registration type rather than from the authentication outcome.

### Current limitations

- **Authentication *failure* is still refused, regardless of this setting.** Only the *inability to obtain* a vector takes the unauthenticated path. A UE that answers with 5GMM cause #20 (MAC failure), or an AUSF that answers `AUTHENTICATION_FAILURE`, is refused. TS 33.501 §10.2.2.2 would permit NULL algorithms there too; it is not yet implemented.
- **No PEI-only (UICC-less) registration.** TS 33.501 §10.2.2.1 behaviour (b) admits UEs presenting only a PEI. This AMF's registration parser accepts SUCI and 5G-GUTI identities only, so a credential-less UE is refused before the emergency path is reached. This implements §10.2.2.1 behaviour **(a)**, "IMSI required, authentication optional", and not (b).
- **No IMS leg.** The emergency PDU session is established on the emergency DNN and a P-CSCF address is configurable, but there is no IMS core in this tree, so no SIP INVITE reaches a PSAP.
- **The EPC/MME path is unchanged.** An emergency *attach* over S1 (`nextgcore-mmed`) is recognised and recorded but follows the normal authentication path; see `specs/fix-mmed-attach-tau-accept-correctness.md`.
