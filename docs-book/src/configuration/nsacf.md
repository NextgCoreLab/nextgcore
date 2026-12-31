# NSACF Configuration

The NSACF (Network Slice Admission Control Function, `nextgcore-nsacfd`) enforces per-slice admission quotas for UE registrations and PDU session establishment, per TS 23.502 §4.2.9 and TS 29.536 (as cited in the daemon's source comments). It serves the `Nnsacf_NSAC` (`/nnsacf-nsac/v1/slices/ues`, `/nnsacf-nsac/v1/slices/pdus`) and `Nnsacf_SliceEventExposure` APIs, plus Early Admission Control (EAC) notifications.

Configuration is split between a YAML file (default path `/etc/nextgcore/nsacf.yaml`, overridable with `-c/--config`) and command-line flags. The YAML file is the source for slice quotas, the NRF URI, and OAuth2 enforcement; most runtime knobs (bind address/port, TLS, thresholds) are CLI flags only.

> **Honesty note:** NSACF behavior is validated by this project's own unit and matched-simulator E2E tests, not by third-party conformance certification. The vendored OpenAPI sets do not include `TS29536_Nnsacf_*.yaml`; field names mirror TS 29.536 terminology as documented in code comments.

## Example configuration

From `nextgcore/docker/rust/configs/5gc/nsacf.yaml`, without its comments:

```yaml
logger:
  level: info

nsacf:
  sbi:
    server:
      - address: 172.23.0.34
        port: 7777
  nrf:
    uri: https://172.23.0.10:7777
  slice_quotas:
    - sst: 1
      max_ues: 1000
      max_pdu_sessions: 2000
    - sst: 2
      max_ues: 500
      max_pdu_sessions: 1000
    - sst: 3
      max_ues: 2000
      max_pdu_sessions: 4000
  sla:
    enabled: false
    poll_interval_secs: 30
    metrics_port: 0
    slices:
      - sst: 1
        max_ue_utilization_pct: 80.0
        max_pdu_utilization_pct: 80.0
```

An OAuth2-enforcing variant (`nsacf-oauth2.yaml`, used via `docker-compose.oauth2.yml`) is identical except it adds:

```yaml
nsacf:
  sbi:
    oauth2:
      require: true
```

## YAML parameters

These are the fields actually deserialized by the daemon (`#[derive(Deserialize)]` structs `NsacfYaml`/`NsacfSection`/`SbiYaml`/`SbiOauth2Yaml`/`NrfYaml`/`SliceQuotaYaml` in `src/bins/nextgcore-nsacfd/src/main.rs`).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `nsacf.nrf.uri` | string | falls back to CLI `--nrf-uri` (`http://127.0.0.1:7777`) | NRF base URI for NF registration, heartbeat, and (when OAuth2 is on) token issuance/JWKS. |
| `nsacf.sbi.oauth2.require` | bool | `false` | SBI OAuth2 bearer-token enforcement. When `true`, incoming requests must carry an NRF-issued token with audience `NSACF` (verified against the NRF JWKS, TS 33.501 §13.4.1 per code comment) and outbound SBI calls attach tokens. Default off so the dev/E2E path works without tokens. Overridden by CLI `--oauth2-require`. The outbound token client is also installed, with the knob off, under the `production` SBI profile (#1665; see [Configuration Overview](./overview.md)). |
| `nsacf.slice_quotas` | list | *(none — see below)* | Local NSAC provisioning (TS 29.536 §6.1.3.4 per code comment). If omitted, the NSACF starts with an **empty quota table and rejects every admission request** with `SLICE_NOT_AVAILABLE`. |
| `nsacf.slice_quotas[].sst` | u8 | **required** | Slice/Service Type of the S-NSSAI. |
| `nsacf.slice_quotas[].sd` | string | absent (no SD) | Slice Differentiator as a 6-hex-digit string (TS 23.003 §28.4.2 form, e.g. `"000000"`). |
| `nsacf.slice_quotas[].max_ues` | u64 | uncapped (`u64::MAX`) | Maximum registered UEs for the slice. Absent means the UE count is **not subject to NSAC** (uncapped), not a zero quota. |
| `nsacf.slice_quotas[].max_pdu_sessions` | u64 | uncapped (`u64::MAX`) | Maximum PDU sessions for the slice. Same absent-means-uncapped semantic. |
| `nsacf.slice_quotas[].access_types` | list of `3GPP_ACCESS`, `NON_3GPP_ACCESS` | both | The access types that admission control applies to (#3004, TS 23.501 §5.15.11.0). A request for another one is answered with success and changes no count. An unknown name or an empty list fails startup. |
| `nsacf.slice_quotas[].max_ues_3gpp`, `.max_ues_n3gpp` | u64 | absent (no limit of its own) | Maximum registered UEs on one access type, besides `max_ues`. |
| `nsacf.slice_quotas[].max_pdu_3gpp`, `.max_pdu_n3gpp` | u64 | absent (no limit of its own) | Maximum PDU sessions on one access type, besides `max_pdu_sessions`. |
| `nsacf.slice_quotas[].roaming_quotas` | list of `{mcc, mnc, max_ues, max_pdu_sessions}` | empty | The quota of each visited PLMN, which `roaming-quotas/query` answers (#3002). An `mnc` has two or three digits, and `01` is not `001`. At least one of the two limits is needed. A wrong or repeated entry fails startup. The quotas are not taken off the limits of the slice. |
| `nsacf.slice_quotas[].plmn` | `{mcc, mnc}` | absent (this PLMN) | The S-NSSAI is of this home PLMN, and the limits are for its roamers here (#4020), see [Roamers](#roamers-4020). |
| `nsacf.slice_quotas[].role` | `independent`, `distributed`, `primary` | `independent` | What this NSACF is for the slice when several share its limit (#3008), see [Several NSACFs for one slice](#several-nsacfs-for-one-slice). |
| `nsacf.slice_quotas[].grant_step` | u64 | a tenth of the limit | With `role: primary`: how many UEs, and how many PDU sessions, a distributed NSACF gets at once. |
| `nsacf.slice_quotas[].reserved_ues` | u64 | a tenth of the limit | With `role: primary`: how many UEs it never gives to distributed NSACFs. They are for the UEs that it counts itself, and for those that move between areas. |
| `nsacf.slice_quotas[].primary_uri` | string | the NRF names it | With `role: distributed`: host and port of the primary NSACF. The scheme follows the SBI profile, as for every peer. |
| `nsacf.nsac_service_areas` | list of strings | empty | The names of the NSAC service areas of this NSACF, for its NRF profile (`nsacfInfo.nsacSaiList`). `ENTIRE_PLMN` is reserved for a primary NSACF, which registers it itself when it has no area of its own. |

## Roamers (#4020)

A UE or a PDU session of a roamer counts for two S-NSSAIs: the one of this PLMN and the mapped one of the home PLMN (TS 23.502 §4.2.11.5.1). An entry with `plmn` is the maximum that was agreed with the home PLMN, with the values that the S-NSSAI has there:

```yaml
nsacf:
  slice_quotas:
    - sst: 5
      max_ues: 1000
    - sst: 1
      plmn: { mcc: "262", mnc: "01" }
      max_ues: 100
      max_pdu_sessions: 200
```

- The role of such an entry is `independent`, and it has no `roaming_quotas`. Otherwise the NSACF does not start.
- The SMF has to know the home PLMN too, see [`smf.nsac_home_plmns`](smf.md#roamers-the-s-nssai-of-the-home-plmn-4020).
- Without an entry for the home PLMN, a request with both S-NSSAIs is counted for the one of this PLMN, and the answer for the other one is `SLICE_NOT_FOUND` with its `plmnId`.
- A request without `plmnId` counts for the S-NSSAI of this PLMN.
- The entries have no EAC mode: the notification to the AMF names an S-NSSAI without its PLMN.

## Several NSACFs for one slice

By default an NSACF has the role `independent`: its limits are its own, and it asks nobody. In the hierarchical architecture (TS 23.501 §5.15.11.1.2, TS 23.502 §4.2.11.2a and §4.2.11.4a) one NSACF is the `primary` of a slice and has the limit of the whole network. The others are `distributed`, one for each service area.

- A distributed NSACF starts with nothing. It asks the primary at the first UE or PDU session, and again each time its share is used up. UEs below the share never wait.
- The primary gives `grant_step` more, or what is left without `reserved_ues`. What it gave and what it counts itself is never more than the limit.
- When nothing is left and an NSACF needs more, the primary takes unused shares back (TS 23.502 §4.2.11.6). It asks the others for their numbers and lowers their limits, those with the most unused first. Each keeps at least half of what it does not use, unless that is a single UE. UEs and sessions that are in stay in. The primary uses what comes back for UEs of its own area too.
- To take shares back the primary needs an NRF, also when the distributed NSACFs have a `primary_uri`: it finds them by their NF instance ID. An NSACF that does not answer keeps its share, with a warning, and is left alone for 30 seconds. When nothing came back, the primary looks again after 5 seconds at the earliest. The share of an NSACF that is taken out of service is not given to others.
- When the primary has nothing left, or does not answer in one second, the limit counts as reached and the UE is refused. UEs that come meanwhile wait for the same request.
- A primary NSACF can serve AMFs and SMFs of its own area too. It counts these UEs and sessions itself.
- A UE that had the slice in another area is not refused when the share of the new area is used up and the primary has nothing more to give: the primary counts it itself, in the reserved part. The AMF has to say so with `ueRegInd` in the operation for the slice. The distributed NSACF keeps a note of the UE and passes its later requests on.
- A DECREASE for a UE that the distributed NSACF does not have goes to the primary. Without an answer it is sent again every 5 seconds, also after a restart. The same is done when the primary answers 401, 403, 404, 429 or 5xx, as this can change. A release is given up with a warning when the primary refuses it with another 4xx, after 24 hours, and when more than 10000 wait for the slice, the oldest first. The primary may then still count the UE.
- Both keep the shares over a restart. A distributed NSACF that lost its state file gets the share again that the primary has for it.

An example with the areas north and south, and 1000 UEs together. The primary NSACF, which needs `--state-file`:

```yaml
nsacf:
  nrf:
    uri: https://nrf.example:7777
  slice_quotas:
    - sst: 1
      role: primary
      max_ues: 1000
      max_pdu_sessions: 2000
      grant_step: 50
```

The NSACF of the area north. The one of the area south has `[south]` and another instance ID:

```yaml
# In the environment: NEXTGCORE_NSACF_INSTANCE_ID=5d4e4f0a-6c0b-4b57-9d53-0c8f6f1b2a01
nsacf:
  nrf:
    uri: https://nrf.example:7777
  nsac_service_areas: [north]
  slice_quotas:
    - sst: 1
      role: distributed
```

Then give each AMF and each SMF the name of its area, with [`amf.nsac_service_area`](amf.md#nsac-service-area-3008) and [`smf.nsac_service_area`](smf.md#nsac-service-area-3008): they find the NSACF of the area with the NRF. **In a network with several areas set it at all of them.** An AMF or SMF without the setting does not look at the areas, and may take the primary or an NSACF of another area.

The NSACF does not start when these settings do not fit together:

- `distributed` needs a fixed NF instance ID: `NEXTGCORE_NSACF_INSTANCE_ID` or `NEXTGCORE_NF_INSTANCE_ID`. The primary keeps the shares by it.
- `primary` needs `--state-file`, and a file that can be read. Without it a restart would give everything out again.
- `max_ues` and `max_pdu_sessions` are set at the primary only, which has no limits per access type. A distributed NSACF can have these, for its area.
- One NSACF is either independent for all its slices or has one of the two other roles for all (TS 29.510 §6.1.6.2.81 NOTE 6). It can be primary for one slice and distributed for another.

On the wire, a distributed NSACF sends the request of the UE to `/slices/ues` or `/slices/pdus` of the primary, with its limit in `localMaxNumber`, which is not of TS 29.536. When the primary gave more than that, the asker did not get an earlier answer, and it gets the same share again. The answer has the new limit in `ueAdmissionList` or `pduAdmissionList`. Only an NSACF gets one: it says so in its `User-Agent`, and the primary checks it as for `local-configs/update`. An NSACF that is asked and is not the primary of the slice answers `SLICE_NOT_FOUND`, and the asker logs a warning once. Both announce the feature `HNSAC`.

A slice that is in the state file and no longer in the configuration has no role: the NSACF gives and asks no shares of it, and does not register it. What was given stays given, for the case that the slice comes back.

To take a share back, the primary subscribes at `/nnsacf-slice-ee/v1/subscriptions` for one immediate report, sends the new limit to `/slices/local-configs/update`, and asks for the numbers again: what came in meanwhile stays given. A distributed NSACF writes the new limit into its state file before it answers.

Our AMF sends `ueRegInd` when it has an area. Not there yet: the primary reports only its own counts to the consumers of `Nnsacf_SliceEventExposure`. The admission modes for roaming are not supported.

### Other settings

- **Log level.** `-e/--log-level` when given, else `logger.level` of this file, else `info`; `RUST_LOG`, when set, overrides all three (#691). Logs go to stderr.
- **`nsacf.sbi.server[0]`** (#1312). The SBI bind is `--sbi-addr`/`--sbi-port`, else `address`/`port` here, else `127.0.0.1` and the default port. The advertised host is `--sbi-advertise`, else `NEXTGCORE_SBI_ADVERTISE`, else `advertise` here, else the bind address when it is not a wildcard; it is used in the NRF registration. A wildcard is never advertised: with a wildcard bind and nothing set to advertise, the NF does not register and logs why.
- **`nsacf.sla`** is read only by a build with the cargo feature `sla-observe`, a research prototype that compares the use of a slice with limits and tells of a breach: `enabled` (`false`), `poll_interval_secs` (`30`), `metrics_port` (absent or `0`: no listener) and `slices[]` with `sst`, `sd`, `max_ue_utilization_pct` and `max_pdu_utilization_pct`. A block that cannot be read turns it off with a warning. See `docs/slice-sla-observe.md`.

Without the file the NF starts with the defaults. A file that does not parse stops the start (#1313).
A key that this page does not name is ignored without a message, see [Keys that no NF reads](overview.md#keys-that-no-nf-reads).

## Command-line flags

Runtime knobs with real defaults from the clap `Args` struct in `main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/nsacf.yaml` | Configuration file path. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-l, --log-file` | path | unset | Deprecated, no effect: the log goes to stderr. A warning at the start says so. |
| `-m, --no-color` | flag | off | Disable color output, also when `RUST_LOG_STYLE` asks for it. |
| `--sbi-addr` | string | `nsacf.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI server bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The advertised SBI host (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `nsacf.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `7813` | SBI server port (docker deployments pass `7777`). |
| `--tls` | flag | off | Enable TLS on the SBI server. |
| `--tls-cert` | path | `/etc/nextgcore/tls/server.crt` (when `--tls`) | TLS certificate file. |
| `--tls-key` | path | `/etc/nextgcore/tls/server.key` (when `--tls`) | TLS private key file. |
| `--max-quotas` | usize | `64` | Maximum number of slice quotas in the context pool. |
| `--nrf-uri` | string | `http://127.0.0.1:7777` | NRF URI fallback when `nsacf.nrf.uri` is absent. |
| `--state-file` | path | unset | File for persisting admission counters across restarts (loaded at startup, written in the background after a change, at most once a second, and at shutdown; a crash can lose the changes of that second, #3006; when it cannot be written, that is tried again every second, and logged when it begins and when it ends). With `role: primary` a share is in the file before the answer is sent (#3008). The limits of `nsacf.slice_quotas` are then put on the restored counts of exactly the same S-NSSAI (#2996). Without it the counts start at zero after a restart, which a warning at startup says. |
| `--eac-threshold` | u8 | `80` | Early Admission Control activation threshold, percent of max UEs (TS 23.502 §4.2.9.5 per code comment). |
| `--oauth2-require` | bool | unset (follow config) | Dev override for `nsacf.sbi.oauth2.require`; wins over the config value in either direction. |

## Behavior notes

- **Admission result encoding** (TS 29.536 §6.1.3.2.3.1 per code comment): HTTP **204** = all requested S-NSSAIs admitted; **200** with `acuFailureList` keyed by SUPI = partial failure; **403** ProblemDetails = total failure. Failure reasons include `SLICE_NOT_FOUND`, `EXCEED_MAX_UE_NUM[_3GPP/_N3GPP]`, `EXCEED_MAX_PDU_NUM[_3GPP/_N3GPP]`.
- **Supported features**: the NSACF advertises `supportedFeatures: "0"` — no optional TS 29.536 §6.1.8 features. With a `role` for its slices it is `"1"` for `nnsacf-nsac`: `HNSAC` (#3008). `VHNSAC`, the delegation to a home network, is **not** supported.
- **Slice event exposure** (`Nnsacf_SliceEventExposure`, TS 29.536 §5.3.2). `POST /nnsacf-slice-ee/v1/subscriptions` creates a subscription; `PATCH` (RFC 6902 JSON Patch, `application/json-patch+json`) and `PUT` on `.../subscriptions/{id}` modify and replace it, and `DELETE` removes it. **PATCH and PUT used to answer 405** (#96), so a consumer had to delete and re-create to change anything. A modification never resets the report budget, so `maxReports` cannot be refreshed by patching, and a PATCH whose result no longer validates is rejected without committing.
- **Report triggers** (#96). Every trigger field is honoured, and note which object each lives on: `eventTrigger`, `notifThreshold`, `notificationPeriod` and `immediateFlag` are on the nested `event` (`SACEvent`), while `notifyCorrelationId`, `maxReports` and `expiry` are top-level on `SACEventSubscription`.
  - `THRESHOLD` reports each time the count reaches `notifThreshold` and each time it falls below it again (TS 29.536 §5.3.2.4.1, #2998), and nothing in between. A threshold that is reached already when the subscription is made or modified is notified at once, and a new limit of the slice counts as a change. Any single met member of the `SACInfo` threshold reaches it, so a consumer that sets two is not silenced. A subscription with no threshold at all reports each change rather than never reporting.
  - `PERIODIC` reports every `notificationPeriod` seconds, also when no UE or session comes or goes (#2999). The period is mandatory with it. One below 5 seconds is raised to 5, which the answer shows.
  - An unrecognised trigger token is treated as `THRESHOLD` rather than rejected: `SACEventTrigger` is an `anyOf` over the enum plus a free-form string.
  - `maxReports` and `expiry` are enforced and are **terminal**: a spent subscription is removed with its last report, and an expired one within a second. `notifyCorrelationId` is echoed in every notification when the consumer set one, and absent when it did not.
  - `immediateFlag` puts the current numbers into `report` of the 201, and of the 200 of a PUT (#3000). They count as one report, so with `maxReports` 1 the subscription is over with the answer. `report` has room for one slice and access type; the numbers of others follow in one notification.
  - `accessTypeFilter` limits counts, percentages and thresholds to its access types, and each report names its type (#3001). Without it a slice that has a limit per access type, or is limited for one only, is reported per access type, any other slice in total. `serviceAreaFilter` is refused with 403, because the NSACF does not count per service area.
  - At most 4096 subscriptions are held. One more is refused with 500 `INSUFFICIENT_RESOURCES`.
- **Immediate EAC notification** (#96, TS 29.536 §5.2.2.2.2). The first time an AMF supplies an `eacNotificationUri`, the NSACF immediately POSTs an `EacNotification` carrying the current EAC mode of **every** NSAC-subject slice, not just the one that most recently transitioned. Previously the callback was registered and nothing was sent, so a consumer did not learn the current mode until the next transition — which for a stable slice could be never. Only on the **first** subscription: an AMF that re-sends the URI on every `NumOfUEsUpdate` is not re-notified. With no slice quotas configured nothing is sent, since an empty `eacModeList` would assert "no slices" rather than "nothing configured yet".
- **An EAC callback belongs to its AMF** (#3005). A request with `eacNotificationUri` is refused with 403 when its `nfId` is not the NF instance of the client certificate or access token, and under the `production` profile also when there is neither. At most 1024 callbacks are held. One goes when three notifications in a row failed over at least 10 minutes, and the AMF can set it again.
- **NRF profile** (#96). Both services are registered with per-service `allowedNfTypes`: `nnsacf-nsac` to `[AMF, SMF, SCP, NSACF]` (NSACF since #1892), and `nnsacf-slice-ee` to `[NEF, NWDAF, AF, DCCF, SCP]` — **AF and DCCF were missing**, and TS 29.536 §5.3.2.2.2 names both as legitimate Slice-EE consumers, so the NRF would not issue either a token scoped to the service. The NF-level list is the union. Service names come from the typed `SbiServiceType` (`NnsacfSliceEe` is new in #96, so a consumer can now select the exposure service by type) rather than from string literals, and `apiFullVersion` is one named constant `1.3.0` matching the vendored OpenAPI's `info.version` instead of a hardcoded `1.1.0` that claimed an older revision than the contract this daemon is built against.
- **Runtime reprovisioning**: quotas can also be updated at runtime via the spec custom operation `POST /nnsacf-nsac/v1/slices/local-configs/update`, and via a NextGCore admin-only extension at `/nnsacf-nsac/v1/slice-quotas` (explicitly *not* a TS 29.536 resource). Since #1864 the extension (`slice-quotas` and `utilization`) is not on the SBI: the SBI answers `404` for it whatever the token, and it is served only by the admin listener that `--admin-port <port>` starts (off by default) on `--admin-addr` (default `127.0.0.1`). A non-loopback admin address refuses to start, because the extension has no credential of its own. The admin extension applies its own defaults when omitted: `maxUes` 10000, `maxPduSessions` 50000 — different from the YAML's uncapped semantic.
- **`local-configs/update` is a primary NSACF's operation** (#1892, TS 29.536 Table 6.1.9-1). With OAuth2 on, the listener requires `nnsacf-nsac:local-configs-update` as well as `nnsacf-nsac`. A token without that scope is refused `403` insufficient_scope before any quota changes. The profile's `allowedOperationsPerNfType` lets the NRF grant the scope to an NSACF only, while every other allowed type keeps the service scope. The caller must also be a verified NSACF, by the shared `owner_binding::nf_type_refusal` rule (#2082). A typed client certificate must name NSACF, and a token, alone or relayed by an SCP or SEPP, must belong to an instance the NRF lists as an NSACF. Under the production profile, a certificate without NF types or a relay's certificate, presented alone, is refused `403`. Under dev, an unidentified plaintext caller is still served. The claim that "quotas can be updated at runtime via the spec custom operation" in the line above now means: by a primary NSACF.
- **`local-configs/update` takes an `ACUpdateData` and answers `204` with an empty body** (#95, TS 29.536 §5.2.2.5.2): a single object with `snssai` mandatory and `maxUesNumber` / `maxPdusNumber` optional. **This replaced a bespoke wire** that required a `localConfigurations` *array* envelope with `maxUes` / `maxPduSessions` and answered `200` with a body — an OSS/BSS or OAM system driving slice limits speaks `ACUpdateData` and would not have interworked with either half. An omitted `maxUesNumber` or `maxPdusNumber` **keeps** the slice's current ceiling rather than resetting it to the default; only a brand-new S-NSSAI falls back to 10000 / 50000.
- **`roaming-quotas/query` takes a `QuotaUpdateRequestData` and answers a `QuotaUpdateResponseData`** (#95, TS 29.536 §5.2.2.6.2 / §5.3.2.4.1): `snssai`, `plmnId` and `quotaType` are **all required** — a body missing any one is `400 MANDATORY_IE_MISSING`, and a `plmnId` that does not carry both `mcc` and `mnc` is not a PLMN. The response is `{snssai, maxUesNumber, maxPdusNumber}`; an unconfigured S-NSSAI is `404`, not an empty `200`. Which numbers it has, the next point says.
- **`roaming-quotas/query` answers the quota of the PLMN that asks** (#3002): `quotaType` `MAX_UE_NUM`, `MAX_PDU_NUM` or `BOTH` selects `maxUesNumber`, `maxPdusNumber` or both, as far as they are configured in `roaming_quotas`. Without one the answer is 404 `QUOTA_NOT_FOUND`, never the limit of the slice. Another `quotaType` is 400. The configured entry with the SD of the request decides, also when it has no `roaming_quotas`, else the one for the whole SST. A quota made at runtime by `local-configs/update` for an SD has none of its own, so those of the SST stay in force, also after a restart.
- **Limits at runtime**: `local-configs/update` can carry the limits per access type as `maxUes3gpp`, `maxUesN3gpp`, `maxPdu3gpp` and `maxPduN3gpp`, a NextGCore extension of `ACUpdateData`; the YAML has them too (#3004). An update keeps the limits that it does not name. It applies to exactly its S-NSSAI: for one with an SD and no quota of its own it makes one, with the limits of the SST-wide quota where it names none, and UEs that the SST-wide quota counted before stay there. A new limit sets the EAC mode and evaluates the event subscriptions at once (#3007).
- **A UE has one entry per requester NF** (#2995, TS 29.536 §5.2.2.2.2). At an AMF change the new AMF counts the UE in before the old one takes it out. It counts once, and a `DECREASE` takes out the entry of the `nfId` that sends it, or the only entry whoever sends it. Entries of a state file from before have no NF and become that of the first NF that asks.
- **A PDU session has the access types of its legs** (#2997, TS 29.536 §5.2.2.4.2), from `anType` and `additionalAnType`. It counts once, and until the last leg is released.
- **A PDU session belongs to the SMF of its last `INCREASE`** (#3441). There is one entry per SUPI and PDU session ID, as TS 29.536 §5.2.2.4.2 says. When a UE sets the session up again at another SMF, the `DECREASE` of the SMF that was replaced is answered with success and does not take out the new session. The clause has no rule for this case. A `DECREASE` of any other SMF, or without `nfId`, releases the session.
- **An `UPDATE` to an access type that is full is refused** with the `_3GPP` or `_N3GPP` reason, and the old access type stays (#3003).
- **`nfId` is optional on `POST /slices/pdus` and mandatory on `POST /slices/ues`** (#95). That asymmetry is what TS 29.536 specifies: Table 6.1.6.2.7-1 lists `pduACRequestInfo` as the only required attribute of `PduACRequestData`, so an SMF/PGW-C identifying itself by `pgwFqdn` is conformant. `pgwFqdn`, `nsacServiceArea` and `supportedFeatures` are now parsed too, and `pgwFqdn` is the fallback identity in logs.
- **A UE registered over both accesses survives a `DECREASE` on one** (#95, TS 29.536 §5.2.2.2.2). Membership records the access type **set** per SUPI, fed by `anType` plus `additionalAnType`; the registration entry — and the aggregate registered-UE count — goes only when the last access is released. Per-access buckets are counted independently, so `currentUes3gpp + currentUesN3gpp` may exceed `currentUes`. A `DECREASE` that names **no** access at all releases every access, so a consumer that does not send `anType` cannot strand a registration. The roaming IEs of an operation (`plmnId`, `plmnIdNid`, `servingPlmnId`, `nsacMode`, `numberExceedInfo`) are parsed and logged but do not yet drive per-PLMN quota selection.
- **Per-access registered counts are on the admin resource**, `GET /nnsacf-nsac/v1/slice-quotas/{quotaId}` (`currentUes3gpp` / `currentUesN3gpp`). They moved there in #95 when `roaming-quotas` became the spec's ceilings-only `QuotaUpdateResponseData`.
