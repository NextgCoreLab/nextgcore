# NSSF Configuration

The NSSF (Network Slice Selection Function, `nextgcore-nssfd`) selects the network slice instances to serve a UE, determines the allowed NSSAI and its mapping to subscribed S-NSSAIs, and determines the AMF Set for a UE, per TS 29.531 (as cited in the daemon's source comments). It serves the `Nnssf_NSSelection` v2 API (`GET /nnssf-nsselection/v2/network-slice-information`, with dedicated handlers for the registration, PDU-session, and UE-Configuration-Update scenarios) and the `Nnssf_NSSAIAvailability` v1 API (`/nnssf-nssaiavailability/v1/nssai-availability/{nfId}` PUT/PATCH/DELETE, store-level OPTIONS, and `.../subscriptions` POST/PATCH/DELETE with availability-change notifications).

Configuration is split between a YAML file (default path `/etc/nextgcore/nssf.yaml`, overridable with `-c/--config`) and command-line flags, plus two environment variables (`NEXTGCORE_NSSF_STATE_FILE`, `OTEL_EXPORTER_OTLP_ENDPOINT`). For the SBI, the CLI `--sbi-addr`/`--sbi-port` beat the YAML `nssf.sbi.server[0]` address/port, which beat `127.0.0.1`/`7777` (#1312; the YAML used to override the flags). What is registered with the NRF is set apart from the bind: `--sbi-advertise`, `NEXTGCORE_SBI_ADVERTISE`, the YAML `advertise`, then the bind address, never a wildcard.

> **Honesty note:** NSSF behavior is validated by this project's own unit tests and matched-simulator docker E2E only, not by third-party conformance certification. Two stances are explicitly non-strict by design (documented in code comments as matched-sim back-compat): availability updates are **default-allow** — any non-empty NF Id is treated as authorized without an NRF lookup, and with no `supported_snssai_list` configured every reported S-NSSAI is accepted. The NSSF advertises `supportedFeatures: "1"` and does not advertise the REROUTE capability (TS 29.531 §6.1.6.3 per code comment). The `-k/--kill` flag is refused with an error (not supported).

## Example configuration

From `nextgcore/docker/rust/configs/5gc/nssf.yaml`, without its comments:

```yaml
logger:
  level: info

nssf:
  sbi:
    server:
      - address: 172.23.0.14
        port: 7777
    client:
      nrf:
        - uri: https://172.23.0.10:7777
      nsi:
        - uri: https://172.23.0.10:7777
          s_nssai:
            sst: 1
    oauth2:
      require: false
```

An OAuth2-enforcing variant (`nssf-oauth2.yaml`, used via `docker-compose.oauth2.yml`) is identical except for:

```yaml
nssf:
  sbi:
    oauth2:
      require: true
```

## YAML parameters

These are the fields actually deserialized by the daemon (`#[derive(Deserialize)]` structs `NssfYaml`/`NssfSection`/`SbiYaml`/`SbiServerYaml`/`SbiClientYaml`/`NrfClientYaml`/`SbiOauth2Yaml`/`SnssaiYaml` in `src/bins/nextgcore-nssfd/src/main.rs`).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `nssf.sbi.server[].address` | string | absent → `127.0.0.1` (#1308) | SBI bind address, after `--sbi-addr` (#1312). Only the **first** list entry is read. |
| `nssf.sbi.server[0].advertise` | string | absent → the bind address, unless it is a wildcard | The host registered in the NRF NFProfile and put in callback URIs (#1312). After `--sbi-advertise` and `NEXTGCORE_SBI_ADVERTISE`. A wildcard is never advertised: with a wildcard bind and nothing set here, the NF does not register with the NRF and logs why. |
| `nssf.sbi.server[].port` | u16 | absent → `7777` | SBI port, after `--sbi-port` (#1312). First entry only. |
| `nssf.sbi.client.nrf[].uri` | string | absent → **no NRF registration** | NRF base URI (only the first list entry is used). Absent means the daemon skips NRF registration/heartbeat/discovery entirely and runs standalone — there is **no** CLI fallback for the NRF URI in this binary. `uri` is mandatory inside an entry (non-`Option` field). |
| `nssf.sbi.oauth2.require` | bool | **`true`** (#94) | SBI OAuth2 bearer-token enforcement. When enabled, incoming requests must carry an NRF-issued token whose audience includes `NSSF`, verified against the NRF JWKS (TS 33.501 §13.4.1); with no NRF URI configured the server fails closed (503). Outbound SBI calls (including availability notifications to AMFs) attach tokens. No CLI override exists. **It now DEFAULTS TO ENABLED, and an absent `oauth2` section means enforce.** This knob also governs whether NSSAI-availability writes must be bound to an attested caller (below), because binding is only meaningful against an authenticated identity. Every dev artefact (docker `nssf.yaml`, the k8s and Helm ConfigMaps) was given an explicit `require: false` in the same change as the flip, so nothing silently broke; those deployments log a startup WARNING naming the exposure. The outbound token client is also installed, with the knob off, under the `production` SBI profile (#1665; see [Configuration Overview](./overview.md)). |
| `nssf.snssai_restrictions[]` (home_plmn, restricted) | list | absent → no restrictions | Per-home-PLMN S-NSSAI restrictions (TS 23.501 §5.15.8). They are emitted as `restrictedSnssaiList` (TS 29.531 §6.2.6.2.5), and a UE of that home PLMN does not get these S-NSSAIs: see "S-NSSAIs that are closed for a home PLMN" below. **This is a new config surface** (#94): `set_plmn_snssai_restrictions` previously had no caller outside `#[cfg(test)]`, so an operator could not configure a restriction at all — which is why the serialization bug below was latent. Each `home_plmn` must be a quoted 3-digit `mcc` and 2-3 digit `mnc` (TS 23.003 §2.2). A YAML number, a string of the wrong length, or a missing member fails start-up, naming the field (#2115): such a restriction would match no UE and so restrict nothing. These entries used to be skipped. |
| `nssf.home_nssf[]` (home_plmn, uri) | list | absent → the NRF is asked | Where the NSSFs of the home PLMNs of roaming UEs are (TS 23.502 §4.3.2.2.3.3 step 2), for home-routed sessions: see "Home-routed sessions" below. `uri` is `http(s)://host[:port]` without a path; the transport is that of the SBI profile. Several entries for one home PLMN are tried in their order. `home_plmn` is written as in `nssf.snssai_restrictions[]`. An entry that cannot be used fails start-up, naming the field (#2982). |
| `nssf.amf_set_id` | string | absent | Target AMF Set for AMF re-selection, emitted as `targetAmfSet` (TS 29.531 §5.2.2.2.2 step 2a per code comment). CLI `--target-amf-set` overrides the YAML value. When neither is set, `targetAmfSet` is **omitted** (#93): it previously derived `<mcc>-<mnc>-01-001` from the UE's serving-PLMN TAI, which is syntactically valid and an AMF set nobody deployed, so the AMF re-selected against a set that does not exist. It is also suppressed when a `candidateAmfList` is present, since TS 29.531 §6.1.6.2.2 makes those two alternative ways to steer re-selection and the candidate list is the more specific one. |
| `nssf.nssai_mapping[]` (serving, home, home_plmn) | list | absent → `pdn-connection` answers 403 | VPLMN→HPLMN S-NSSAI mapping: for the slices of a UE of another PLMN ([below](#the-slices-of-a-ue-of-another-plmn-4032)), and served as `mappingOfNssai` on `slice-info-request-for-pdn-connection` (TS 29.531 §5.2.2.2.5, feature RSIPCE). `home_plmn` (`mcc`, `mnc` as strings) is optional: the entry is then for the UEs of that PLMN only, and goes before one without it. With no entries the scenario answers the spec's own 403 `SNSSAI_NOT_SUPPORTED` (§5.2.2.2.5 step 2b) rather than a fabricated mapping. |
| `nssf.snssai_replacement_file` | path | absent → no `SNSSAI_REPLACEMENT_REPORT` | The file with the S-NSSAIs that are unavailable and those that take their place (#2994): see "Network Slice Replacement" below. A file that is missing or wrong fails the start. |
| `nssf.supported_snssai_list` | list | absent → **no restriction (allow-all)** | Optional explicit set of S-NSSAIs supported in this PLMN (TS 29.531 §6.2.3.2.3.1 per code comment). When present, an NSSAIAvailability PUT/PATCH reporting an S-NSSAI outside the set is rejected with 403 `SNSSAI_NOT_SUPPORTED`. Absent means allow-all (matched-sim back-compat), **not** an empty set. |
| `nssf.supported_snssai_list[].sst` | u8 | **required** | Slice/Service Type of the S-NSSAI. |
| `nssf.supported_snssai_list[].sd` | string | absent (no SD) | Slice Differentiator as a hex string. The reserved value `FFFFFF` (and any non-hex string) is treated as "no SD". |

### Other settings

- **Log level.** `-e/--log-level` when given, else `logger.level` of this file, else `info`; `RUST_LOG`, when set, overrides all three (#691). Logs go to stderr.
- **NF limit.** It is `--max-nf`, not a key of the file.
- **`nssf.sbi.client.nsi[]` (uri, s_nssai, optional nsi_id) is LOADED** (#93). Each entry installs one Network Slice Instance into the context, which is what `slice-info-request-for-pdu-session` and `slice-info-request-for-other-purpose` resolve against. Until #93 `SbiClientYaml` declared only `nrf`, so this block — present in every shipped config — deserialised into nothing, `nsi_add` had no production caller, and **every** PDU-session selection was answered `403`. An entry with no `s_nssai` is skipped with a warning rather than installed under a guessed SST. With no entries at all the daemon logs an ERROR at startup naming the consequence (it still serves the registration and NSSAI-availability scenarios, which do not consult the NSI table, so it does not refuse to boot).
- **TLS.** The listener follows the SBI security profile and, under `dev`, `--tls`/`--tls-cert`/`--tls-key` (#1795).

A key that this page does not name is ignored without a message, see [Keys that no NF reads](overview.md#keys-that-no-nf-reads).

## Network Slice Replacement (`nssf.snssai_replacement_file`)

With this file you tell the AMFs which S-NSSAI to use in place of one that is overloaded or taken down (TS 23.501 §5.15.19, TS 29.531 §5.3.2.5.1, #2994). The NSSF does not detect this itself: the file is the only input.

```yaml
- snssai: { sst: 1, sd: "000001" }        # unavailable
  alternative: { sst: 1, sd: "000002" }   # takes its place
- snssai: { sst: 2 }
  alternative: { sst: 1 }
  percent_of_ues: 30
```

| Member | Default | Description |
|---|---|---|
| `snssai`, `alternative` | required | The two S-NSSAIs. `sd` has six hexadecimal digits. An alternative must not be replaced itself. |
| `home_plmn` (`mcc`, `mnc`) | absent → serving PLMN | The home PLMN of both S-NSSAIs. Only a consumer that subscribed with this `plmnId` hears of the entry. |
| `new_ues_only` | `false` | The replacement applies to UEs that register from now on (`newUesInd`). |
| `percent_of_ues` | absent → all UEs | The replacement applies to this part of the registered UEs (`percValueNumUes`, 0 to 100). Not together with `new_ues_only`. |
| `ends_for_new_ues_only` | `false` | When the S-NSSAI is back, PDU sessions on the alternative stay there (`NEW_UES_TERMINATION`), and do not move back (`ALL_UES_TERMINATION`). |

- **The file is read every second.** Remove an entry when the S-NSSAI is available again. Write `[]` when nothing is replaced. A change counts when two readings in a row give the same text. A file that is wrong, empty or gone changes nothing, and the log has an error.
- **In Kubernetes** mount the ConfigMap as a directory. A `subPath` mount does not follow a change of the ConfigMap.
- **Consumers** that subscribed to `SNSSAI_REPLACEMENT_REPORT` get `altNssai` with the entries that are new, changed or ended, for the S-NSSAIs of their `nsrpSubscribeInfo`. A new subscription hears within about a second of what is in force. A notification that fails is sent again after 2 s, 4 s and so on, at most a minute apart.
- **After a restart** a consumer hears only of what changed meanwhile, if the NSSF has a state file.
- **The AMF of this project does not subscribe to this event yet** (nextgcore #3692). The NSSF's own answers to a slice selection do not change with the file.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-nssfd/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/nssf.yaml` | Configuration file path. |
| `-l, --log-file` | path | unset | Deprecated, no effect: the log goes to stderr. A warning at the start says so. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Disable color output. |
| `-k, --kill` | flag | off | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--sbi-addr` | string | `nssf.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The SBI host advertised to the NRF and in callback URIs (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `nssf.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `nssf.sbi.server[0].port`, else `7777` | SBI port; beats the YAML (#1312). |
| `--tls` | flag | off | Serves the listener over TLS from `--tls-cert`/`--tls-key` (default `/etc/nextgcore/tls/server.{crt,key}`) under the `dev` SBI profile (#1795). Under `production` (the default) the listener serves mutually-authenticated TLS and requires an access token whatever this flag says, and the NSSAI-availability caller binding follows that token requirement. |
| `--tls-cert` | path | unset | Same caveat as `--tls`. |
| `--tls-key` | path | unset | Same caveat as `--tls`. |
| `--max-nf` | usize | `512` | Maximum number of NSI entries, and of answers of home NSSFs that are kept (the oldest goes first, #2986); also the denominator of the NRF `/load` gauge. |
| `--target-amf-set` | string | unset | Target AMF Set (format `<MCC>-<MNC>-<RegionId>-<SetId>`, TS 29.531 `targetAmfSet` per code comment). Overrides YAML `nssf.amf_set_id`. |
| `--state-file` | path | unset | JSON snapshot file for NSSAI-availability subscriptions and availability data. Precedence: `--state-file`, then `NEXTGCORE_NSSF_STATE_FILE`; with neither set (or an empty value) state is purely in-memory and lost on restart. |

## Behavior notes

- **NRF registration is one-shot, heartbeat carries a real load gauge.** At startup the NSSF PUTs an NFProfile (`heartBeatTimer: 10`, services `nnssf-nsselection` v2 and `nnssf-nssaiavailability` v1, `allowedNfTypes` AMF/SCP/NSSF) to `/nnrf-nfm/v1/nf-instances/{uuid}`. On failure it logs a warning and **operates without NRF** — there is no registration retry loop. On success a heartbeat worker runs every 5 seconds and PATCHes a `/load` gauge computed as NSI count × 100 / `--max-nf`, clamped to 0–100 (TS 29.510 §5.2.2.3.2 per code comment).
- **NSSAI-availability writes are bound to the owning AMF** (#94). `PUT`/`PATCH`/`DELETE` on `nssai-availability/{nfId}` are authorized only when the caller identity **this process attested** equals `{nfId}` (TS 29.531 Table 6.2.3.2.3.1-2, TS 33.501 §13.4.1). The rule is the shared `nextgcore_sbi::owner_binding` one (#1937): the verified client-certificate NF Instance ID unless the certificate names a relay (SCP/SEPP), else the verified token `sub`, and a certificate and token that disagree are refused. Before #1937 `DELETE` checked nothing at all. Previously the check was `!nf_id.trim().is_empty()`: it verified only that the path segment was non-empty, so any reachable NF could overwrite any AMF's slice picture. When the policy cannot be **evaluated** (a poisoned context lock) the write is **denied**; it used to fall back to default-allow, so one panicking sibling request disabled the check. With `oauth2.require = false` under the `dev` SBI profile there is no identity to bind to, so unattested writes and deletes are permitted and a WARNING is logged on every one. Under `production` they are refused whatever the knob says (#1937).
- **Subscription expiry is assigned and enforced** (#94). The NSSF assigns an `expiry` bounded by `SUBSCRIPTION_VALIDITY` (24 h), honouring a consumer-requested value only when it is EARLIER — a consumer cannot extend its own subscription. An expired subscription stops matching notifications immediately and is removed by a sweep on the run-loop tick (every 60 s). Previously the consumer's value was echoed verbatim, none was assigned when absent, and nothing ever swept or filtered, so subscriptions accumulated and kept firing forever.
- **Subscription create follows the schema** (#94). Only `nfNssaiAvailabilityUri` and `event` are mandatory (TS 29.531 Table 6.2.6.2.8-1); `taiList` is optional and absent/empty means **all TAIs**, which is already how matching treats an empty list. It used to be rejected as missing, so a consumer subscribing to all TAIs got a 400. `additionalEvents` is parsed, and `acceptedEvents` is returned listing only events this NSSF can actually report — `SNSSAI_STATUS_CHANGE_REPORT` is the only one with a producer, so an unreportable additional event is simply absent from `acceptedEvents` rather than rejected, and a subscription with no reportable event at all is refused because it could never fire.
- **Ranges of tracking areas count** (#2988). `taiRangeList` of an availability document and of a subscription is read wherever `tai` and `taiList` are: the selection, the subscriptions that match and the notifications. A `TacRange` has `start` and `end`, or a `pattern` that the TAC, as 4 or 6 hexadecimal digits in either case, fully matches; the pattern is evaluated by a linear-time engine without backreferences and lookaround. A range that cannot be read is **400 `OPTIONAL_IE_INCORRECT`**, and nothing is stored. A subscription that has only a `taiRangeList` is for those areas; one that names no area is for all.
- **A notification follows a change** (#2987). A document is compared with the one before it, and the subscribers of each area that was added, changed or removed are notified. A document that says the same again notifies nobody.
- **One entry per area in every answer** (#2991). The answer to an update, the answer to a subscription and the notification are made by the same function. Each has an area once, with the `restrictedSnssaiList`, and leaves out an area without an authorized S-NSSAI; the answer to an update is about the AMF's own document, the other two are about those of all AMFs together. `taiList` and `taiRangeList` are only sent to a consumer that has the ONSSAI feature (bit 1 of its `supportedFeatures`, or it used them itself). Another one gets one entry per area, and an area in a range only if its subscription names it.
- **S-NSSAIs that are closed for a home PLMN** (#2993). The S-NSSAIs of `nssf.snssai_restrictions` for the `home-plmn-id` of the request (without one, for the PLMN of the `tai`) are not allowed and not configured in a registration and are in `rejectedNssaiInPlmn`; a PDU session on one is **403 `SNSSAI_NOT_SUPPORTED`** (refusal reason `restricted_for_home_plmn`). A `home-plmn-id` that is not a `PlmnId` is **400 `INVALID_QUERY_PARAM`**.
- **Home-routed sessions** (#2982 #2983 #2984 #2985 #2986). For `HOME_ROUTED_ROAMING` with a `home-plmn-id` and a `homeSnssai`, the NSSF of the home PLMN is asked for the home S-NSSAI, and its `nsiInformation` is passed on as it is. The address is that of `nssf.home_nssf`, else of an NSSF that the NRF gives for the `target-plmn-list`, which has to name the home PLMN in its `plmnList`; this NSSF never takes itself from the NRF. The access token for the query is requested with `requesterPlmn` (the PLMN of the `tai`; left out without one) and `targetPlmn` (the home PLMN), and is kept per home PLMN (#3317). The NRF needs a way to the NRF of the home PLMN for it: see "Access tokens for another PLMN" of the NRF. An NRF accepts the `requesterPlmn` when it is in the `plmnList` of this NSSF's profile or, as that has none, in `nrf.serving`. An answer is used for 5 minutes. A home NSSF without a slice instance makes it **403 `SNSSAI_NOT_SUPPORTED`** (refusal reason `refused_by_home_nssf`); without a known, reachable NSSF or a usable answer it is **504 `TARGET_NF_NOT_REACHABLE`** (was 500 `H_NSSF_UNAVAILABLE`), and nothing is kept. Any other `roamingIndication` is answered from the own slices.
- **Slice groups** (#2989, TS 23.501 §5.15.12). When `subscribedNssai` has a `subscribedNsSrgList`, the allowed S-NSSAIs have at least one group in common; the UE's order decides which. One that does not fit is in no rejected list, since the UE can have it alone. The Configured NSSAI of a UE that does not know groups (`ueSupNssrgInd` absent or false) has the default S-NSSAIs and those with all their groups, unless `suppressNssrgInd` is true.
- **`restrictedSnssaiList` uses the conformant key** (#94). The array is serialized under `sNssaiList`, which `RestrictedSnssai` requires; it was `sNssais`, which any strict consumer would reject. Authorized availability entries also now carry `taiList`, `taiRangeList` and `nsagInfos` through, instead of dropping them so an entry scoped by a TAI range came back scoped by nothing.
- **All five request scenarios are routed** (#93). `slice-info-request-for-pdn-connection` (TS 29.531 §5.2.2.2.5, RSIPCE) returns `mappingOfNssai` from `nssf.nssai_mapping[]`, and `slice-info-request-for-other-purpose` (§5.2.2.2.6, SIOP) returns `snssaiInfoRspData` — the NSI ID(s) for the requested S-NSSAIs — from the configured NSI table. Both answer 403 `SNSSAI_NOT_SUPPORTED` when nothing resolves, which is what each clause's step 2b prescribes. Previously both fell through to 400 `MANDATORY_QUERY_PARAM_MISSING`, telling a conformant consumer it had omitted a query parameter it had in fact supplied. Responses to these two scenarios advertise `supportedFeatures: "d"` (bit 1 plus RSIPCE and SIOP); the registration / PDU-session / UE-CU responses keep their existing `"1"`.
- **`roamingIndication` uses the normative token** (#93). `HOME_ROUTED_ROAMING` (TS 29.531 §6.1.6.3.3) is accepted inbound and is what the outbound H-NSSF query emits. The non-normative `HOME_ROUTED` this NSSF used to emit is still accepted inbound as a documented shim — a peer NSSF running an older build may echo it — but is never sent. Any other value is refused with 400 `INVALID_IE_VALUE` naming the three legal tokens.
- **`accessType` reflects the request** (#93). The registration response's `allowedNssaiList[].accessType` comes from the request's `allowedNssaiCurrentAccess.accessType`, defaulting to `3GPP_ACCESS` only when the consumer did not state one; `allowedNssaiOtherAccess` describes the *other* access and is deliberately not read as the current one. `SliceInfoForPDUSession` carries no `accessType` at all, so on that path `3GPP_ACCESS` remains the only available answer and is documented as a default rather than a derived value.
- **The Allowed NSSAI comes from the Subscribed S-NSSAIs in the request.** For the registration and UE-configuration-update scenarios the Allowed NSSAI is the Requested NSSAI restricted to the `subscribedNssai` the consumer sends and to the S-NSSAIs available in the UE's TAI (TS 23.501 §5.15.5.2.1 (B)); a requested S-NSSAI counts as subscribed under its own value or under the HPLMN value the request's `mappingOfNssai` gives for it (for a UE of another PLMN `nssf.nssai_mapping[]` goes first), and the default-marked subscribed S-NSSAIs are considered both when no `requestedNssai` was sent and when none of it is permitted or available. `subscribedNssai` is conditional-mandatory for initial and mobility registration in 5GS (TS 29.531 Table 6.1.6.2.10-1) and for UE configuration update (Table 6.1.6.2.13-1), so its absence there is **400 `MANDATORY_IE_MISSING`**, and a present-but-malformed IE is **400 `MANDATORY_IE_INCORRECT`**. An explicit `"subscribedNssai": null` is treated as absent. A `requestedNssai` that is sent but holds no valid S-NSSAI (not an array, an empty array, or only invalid entries) is **400 `OPTIONAL_IE_INCORRECT`** in both scenarios (TS 29.500 §5.2.7.2), rather than being handled as if no Requested NSSAI had been sent; `null` is absent, and invalid entries next to a valid one are dropped. A missing or malformed `subscribedNssai` is reported first (its `MANDATORY_IE_*` cause), and the mapping-retrieval request (`requestMapping: true` without `subscribedNssai`), which does not read `requestedNssai`, is answered as before whatever `requestedNssai` holds. A registration request with `requestMapping: true` — the mapping-retrieval request of §5.2.2.2.2 step 1, used in the EPS-to-5GS handover, N26 idle-mode mobility and intra-5GS handover procedures, where the table allows `subscribedNssai` to be absent — is answered with the configured VPLMN-to-HPLMN mapping in `allowedNssaiList` (step 2a) from `nssf.nssai_mapping[]`, with `accessType` taken from the request's `allowedNssaiCurrentAccess`; `sNssaiForMapping` alone does not make a request a mapping request (it is `requestMapping`'s required companion, not its discriminator), so such a request without `subscribedNssai` is still a 400. When nothing is permitted and available, the answer is **403 `SNSSAI_NOT_SUPPORTED`** (step 2b) — for registration, and for UE-CU when the request carries a `requestedNssai`. A UE-CU request **without** one keeps its 200 carrying the Configured / Rejected NSSAI, the case §5.2.2.2.4's NOTE exempts.
- **The PDU-session subscription check fails closed.** `supi` is not a TS 29.531 query parameter of this operation; this NSSF accepts it as an extension, and only the PDU-session scenario reads it (a malformed value is **400 `MANDATORY_IE_INCORRECT`** there and is ignored elsewhere; `imsi-`, `nai-`, `gci-` and `gli-` are the accepted SUPI types, while the GPSI forms `msisdn-` and `extid-` are not). When one is supplied, the requested S-NSSAI — or its `homeSnssai` where given, since the subscription lists HPLMN values — must appear in the subscriber's Subscribed S-NSSAIs: a subscriber store that cannot be read, an unknown subscriber, an identifier it is not keyed by (`gci-`/`gli-`), or a subscription without that S-NSSAI all yield **403 `SNSSAI_NOT_SUPPORTED`** (§5.2.2.2.3 step 2b), as does an S-NSSAI no AMF reports as available in the supplied TAI once any availability document exists. The check runs before the slice lookup, so it also governs the home-routed roaming path and no H-NSSF query is sent for a request it declines. Every 403 `SNSSAI_NOT_SUPPORTED` on this resource and every 400 for a missing or incorrect `subscribedNssai`, `requestedNssai`, `sNssaiForMapping` or `supi` is counted under `nssf_selection_refusals_total{reason}`; generic request errors are counted only in `nssf_selections_total`.
- **Partial availability data now refuses in uncovered TAIs, on both paths.** Once any AMF has registered an NSSAI-availability document, a TAI that **no** document covers is read as "nothing is available here" by both registration (the requested S-NSSAIs land in `rejectedNssaiInTa`, and with nothing else permitted the answer is 403) and PDU-session establishment (403 `SNSSAI_NOT_SUPPORTED`). Previously the PDU-session path skipped the check for such a TAI and served it. This is the reading of TS 23.501 §5.15.5.2.1's "not available e.g. at the current UE's Tracking Area" and it fails closed, but it is the change a deployment in which only some AMFs register availability will notice: either have every AMF register its TAIs, or expect refusals in the TAIs none of them reports. With no availability data at all, neither path filters by TAI.
- **The reserved SD `FFFFFF` is "no SD".** TS 23.003 §28.4.2 defines `FFFFFF` as "no SD value associated with the SST", so an SD of `FFFFFF` is normalized to an absent SD wherever one enters the NSSF — request JSON, `nssf.yaml` (NSIs, supported and restricted S-NSSAIs) and the subscriber store — and every comparison (subscription, TA availability, NSI lookup, PLMN restriction) treats the two spellings as one slice. Responses carry the slice without an `sd` member.
- **Availability-update admission is default-allow.** 403 `NOT_AUTHORIZED` is returned only for a missing/empty NF Id (deliberately no NRF authorization lookup, per code comment); 403 `SNSSAI_NOT_SUPPORTED` only when `supported_snssai_list` is configured *and* a reported S-NSSAI falls outside it. Success returns 200 with `authorizedNssaiAvailabilityData` — or **204 No Content when no supported S-NSSAIs remain** after the update (TS 29.531 §6.2.3.2.3.1 per code comment). Availability PATCH requires `Content-Type: application/json-patch+json` (else 415, RFC 6902 / TS 29.531 §6.2 per code comment) and is applied to a clone, committed only if the patched document re-validates.
- **Notifications are fire-and-forget.** Availability changes spawn one Tokio task per matching subscription, POSTing `NssfEventNotification` with bounded timeouts (2 s connect, 3 s request); delivery failures are logged, never retried, and the AMF whose own update caused the change is excluded (it gets the data in its direct response).
- **State persistence is per-mutation, not shutdown-only.** With a state file configured, subscriptions and availability documents are atomically rewritten on every add/update/delete and reloaded at startup; a corrupt or missing file is logged and skipped, starting empty.
- **A configuration that does not parse stops the start** (#1313), for example a non-numeric `sst`. Without a file the NSSF starts with the defaults.
- **Environment variables:** `NEXTGCORE_NSSF_STATE_FILE` (state-file path; lower precedence than `--state-file`) and `OTEL_EXPORTER_OTLP_ENDPOINT` (no effect: no exporter is built in). `RUST_LOG` is **not** honored by this binary.

## Metrics endpoint (#1334)

`NSSF_METRICS_PORT` (default `9090`) and `NEXTGCORE_METRICS_BIND` (default `127.0.0.1`, #837) place the unauthenticated Prometheus `/metrics` endpoint. The compose file and manifests set `0.0.0.0` inside the private container/pod network and publish no host port; the Kubernetes Service port is ClusterIP. The series are listed in the [Observability](../observability.md) chapter.

## The slices of a UE of another PLMN (#4032)

Such a UE has S-NSSAIs of its home PLMN in its subscription and uses those of this PLMN. A request with the `home-plmn-id` of another PLMN than that of its `tai` is mapped by `nssf.nssai_mapping[]`, for a registration and for a UE configuration update:

```yaml
nssf:
  nssai_mapping:
    - serving: { sst: 1, sd: "00000a" }
      home: { sst: 1 }
    - home_plmn: { mcc: "001", mnc: "01" }   # for the UEs of this PLMN only
      serving: { sst: 2 }
      home: { sst: 1 }
```

- What the operator says of an S-NSSAI goes before the `mappingOfNssai` of the request, which counts for the other ones. An S-NSSAI that stands for another slice here is not allowed for its own value.
- The default subscribed S-NSSAIs and the Configured NSSAI have the S-NSSAIs of this PLMN, with the home one as `mappedHomeSnssai`. When several entries name one home S-NSSAI, all of them are given.
- A subscribed S-NSSAI that no mapping names is taken to be the same in both PLMNs, unless that value stands for another slice here.
- `snssai_restrictions` and `supported_snssai_list` are about the S-NSSAIs of this PLMN.
- With two entries for the same `serving` and `home_plmn` the first one counts, and the log has a warning for the other.
