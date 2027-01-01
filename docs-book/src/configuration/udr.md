# UDR Configuration

The UDR (Unified Data Repository, `nextgcore-udrd`) stores and serves subscriber data to the UDM, policy data to the PCF, and exposure/application data, per TS 29.504 and TS 29.505 (as cited in the daemon's source comments). It serves a single SBI service, `Nudr_DataRepository` (`/nudr-dr/v1/...`) — the request router in `udr_sbi_request_handler` returns 404 for any other service name. Under `nudr-dr` it implements the `subscription-data` tree (authentication-subscription, authentication-status, provisioned-data `am-data`/`smf-selection-subscription-data`/`sm-data` incl. the combined GET with `dataset-names` and the `fields` partial-retrieval parameter per TS 29.504 §6.1.4.2 code comments, `uc-data`, context-data `amf-3gpp-access` and `smf-registrations`, and `subs-to-notify`), the `policy-data/ues/{supi}` tree (`am-data`, `sm-data`, `ue-policy-set` — TS 29.519 shapes per code comments), and the `exposure-data` and `application-data` trees (`pfds` per TS 29.551 code comment, `influenceData`, plus their `subs-to-notify` subscriptions).

An identifier in the path may be percent-encoded: `5G%3Aa` and `5G:a` are the same (#3287). An encoded `/` (`%2F`) stays part of its segment. The name of the service, the version, and a resource that a token needs its own scope for may not be encoded. That, an encoding that is broken, a control character, and an encoded `.` or `..` segment are answered 400.

The answer to a GET has an `ETag` (#2981). A write with `If-Match` is made only if the resource still has that tag, else the answer is 412 and nothing changes; `If-None-Match: *` makes it only if there is none. A GET with a matching `If-None-Match` is answered 304. The tag is that of the whole document: one of a GET with `fields` does not match a write. The authentication data has no tag. The check and the write are one step within one UDR process; two processes on one database are not protected from each other.

Configuration is split between a YAML file (default path `/etc/nextgcore/udr.yaml`, overridable with `-c/--config`), command-line flags, and environment variables. The YAML file is the source for the MongoDB URI, the SBI bind address and port (after the CLI flags, #1312) and the advertised host, the NRF URI, and OAuth2 enforcement; logging, TLS, and state-file persistence are CLI-flag (or env-var) territory. Two environment variables provide fallbacks: `DB_URI` (when the YAML has no `db_uri`) and `NEXTGCORE_UDR_STATE_FILE` (when `--state-file` is not given).

> **Honesty note:** UDR behavior is validated by this project's own unit tests and matched-simulator docker E2E runs, not by third-party conformance certification. The non-subscriber resource trees (context-data, exposure-data, application-data, policy provisioning, subscriptions) are a bespoke in-memory store with an optional JSON snapshot file — not a real database backend; only the subscriber data path goes to MongoDB. Resource shapes mirror TS 29.504/29.505/29.519 terminology as documented in code comments. A legacy ported-C handler/state-machine path (`nudr_handler.rs`, `udr_sm.rs`) exists in the crate but is explicitly *not wired* to the live SBI server (udrd-09 per the `lib.rs` comment).

## Example configuration

From `nextgcore/docker/rust/configs/5gc/udr.yaml`, without its comments:

```yaml
db_uri: mongodb://172.23.0.2/nextgcore

logger:
  level: info

udr:
  sbi:
    server:
      - address: 172.23.0.20
        port: 7777
    client:
      nrf:
        - uri: https://172.23.0.10:7777
  group_id_map:
    - supi_prefix: "imsi-00101"
      nf_group_ids:
        UDM: udm-group-1
        AUSF: ausf-group-1
        UDR: udr-group-1
```

An OAuth2-enforcing variant (`udr-oauth2.yaml`, used via `docker-compose.oauth2.yml`) is identical except it adds, under `udr.sbi`:

```yaml
udr:
  sbi:
    oauth2:
      require: true
```

Its header comment notes that NF consumers do not attach tokens yet, so the variant is for validating enforcement, not for the default E2E data-plane deployment.

## YAML parameters

These are the fields actually read by the daemon. The serde structs are `UdrYaml`/`UdrSection`/`SbiYaml`/`SbiServerYaml`/`SbiClientYaml`/`NrfClientYaml`/`SbiOauth2Yaml` in `src/bins/nextgcore-udrd/src/main.rs`; `db_uri` is *not* serde-deserialized — `parse_db_uri()` scans the file for a line starting with `db_uri:` (any indentation; the shipped files keep it top-level).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `db_uri` | string | env `DB_URI`, else `mongodb://172.23.0.2/nextgcore` | MongoDB connection URI for the subscriber database (auth subscriptions, provisioned-data). Precedence: YAML `db_uri` → `DB_URI` env var → hardcoded Docker default. Credentials are masked in logs. When MongoDB does not answer at start, the UDR tries again, after 1 s and then up to every 30 s, until it answers (#2964). Until then every request is answered 503 with `Retry-After`, the UDR does not register with the NRF, and `GET /ready` is 503. A value that is not a MongoDB URI fails startup. With neither `db_uri` nor `DB_URI` set, or with an empty `DB_URI`, the UDR serves and registers without a subscriber store, after one attempt at the default address. When the URI sets no `serverSelectionTimeoutMS` / `connectTimeoutMS`, nextgcore-dbi sets each to 1000 ms instead of the driver's 30 s (#1462): the startup attempt, and every Nudr read against a store that has gone away, fails within about 1 s rather than holding the request for 30 s. A value the URI sets is kept. |
| `udr.sbi.server[]` | list | absent → CLI values used | Only the **first** entry is read; extra entries are ignored. |
| `udr.sbi.server[0].address` | string | absent → `127.0.0.1` (#1308) | SBI bind address, after `--sbi-addr` (#1312). |
| `udr.sbi.server[0].advertise` | string | absent → the bind address, unless it is a wildcard | The host registered in the NRF NFProfile and put in callback URIs (#1312). After `--sbi-advertise` and `NEXTGCORE_SBI_ADVERTISE`. A wildcard is never advertised: with a wildcard bind and nothing set here, the NF does not register with the NRF and logs why. |
| `udr.sbi.server[0].port` | u16 | absent → `7777` | SBI port, after `--sbi-port` (#1312); used for both bind and NFProfile advertisement. |
| `udr.sbi.client.nrf[]` | list | absent → NRF registration skipped | Only the **first** entry is used. With no NRF URI the daemon logs "skipping NRF registration" and runs standalone. |
| `udr.sbi.client.nrf[0].uri` | string | required within the entry | NRF base URI for NF registration, heartbeat, and (when OAuth2 is on) JWKS fetching and token acquisition. There is **no** CLI fallback flag for the NRF URI. |
| `udr.sbi.oauth2.require` | bool | `false` | SBI OAuth2 bearer-token enforcement. When `true`, incoming requests are verified against the NRF's JWKS (fails closed if no NRF URI is configured), must name the UDR in `aud` and `nudr-dr` in `scope`, and the AuthenticationSubscription resource (`.../authentication-data/authentication-subscription`, which holds K, OPc and SQN) additionally needs its TS 29.505 resource scope: `nudr-dr:subscription-data:authentication-subscription:read` for GET, `...:modify` for PATCH and the provisioning PUT, else `403` `insufficient_scope` before anything is read (#1811). The UDR registers `allowedOperationsPerNfType` on `nudr-dr` granting those two scopes to the UDM only (TS 29.510 Table 6.1.6.2.3-1 NOTE 11), so the NRF never issues them to a PCF, NEF or AUSF. The grant is per NF type, like `allowedNfTypes`. For a token whose `aud` is the type `UDR` (accepted by every UDR), the NRF grants a resource scope only when EVERY registered UDR offering `nudr-dr` allows it for the consumer, whatever its status (SUSPENDED included) and whatever PLMN or slice the requester names (#1828), so one UDR registered with a wider map does not widen every UDR. A token pinned to one UDR by `targetNfInstanceId` follows that UDR's own map. A provisioning client writing K through the PUT with OAuth2 on therefore needs a UDM-granted token. A process-wide OAuth2 client is installed so outbound SBI calls attach NRF-issued Bearer tokens (Wave-6 H8 Phase A per code comment). No CLI override exists. The outbound token client is also installed, with the knob off, under the `production` SBI profile (#1665; see [Configuration Overview](./overview.md)). |
| `udr.group_id_map[]` | `supi_prefix`, `nf_group_ids` | absent → no groups | The NF groups of the subscribers whose identity begins with `supi_prefix`, for example `imsi-00101` or `msisdn-49`: `nf_group_ids` has the group by NF type (`UDM: udm-group-1`). The longest prefix counts, an empty one is for everybody. The NRF asks for them ([The group of a subscriber](nrf.md#the-group-of-a-subscriber)). |
| `udr.served_subscribers` | object | absent → everybody | Which subscribers the profile at the NRF says this UDR serves (`udrInfo`): `supi_ranges`, `gpsi_ranges`, `group_id`, and `any_ue` for requests that name no subscriber (#3602). See [Served subscribers](overview.md#served-subscribers). A wrong value stops the start. |

## Other settings

- **Log level.** `-e/--log-level` when given, else `logger.level` of this file, else `info`; `RUST_LOG`, when set, overrides all three (#691). Logs go to stderr.
- **TLS.** The listener follows the SBI security profile and, under `dev`, `--tls`/`--tls-cert`/`--tls-key`.

A key that this page does not name is ignored without a message, see [Keys that no NF reads](overview.md#keys-that-no-nf-reads).

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-udrd/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/udr.yaml` | Configuration file path. |
| `-l, --log-file` | path | unset | Deprecated, no effect: the log goes to stderr. A warning at the start says so. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Disable color output. |
| `-k, --kill` | flag | off | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--sbi-addr` | string | `udr.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI server bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The SBI host advertised to the NRF and in callback URIs (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `udr.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `udr.sbi.server[0].port`, else `7777` | SBI server port; beats the YAML (#1312). |
| `--tls` | flag | off | Serve the SBI listener over TLS under the `dev` SBI profile (#1795; before it, the flag never reached the listener). Under `production` (the default) the listener serves mutually-authenticated TLS and requires a token whatever this says. |
| `--tls-cert` | path | unset | TLS certificate file. |
| `--tls-key` | path | unset | TLS private key file. |
| `--state-file` | path | unset (but **set in the shipped Docker compose, Kubernetes manifests and Helm chart**, see below) | State file for the non-subscriber resource trees (exposure-data, application-data, smf-registrations, subs-to-notify, policy provisioning, amf-3gpp-access). Falls back to `NEXTGCORE_UDR_STATE_FILE`; empty strings are treated as unset. When neither is set the trees are in-memory only and lost on restart, and the UDR warns about it at start (#2965). |

## Behavior notes

- **Two-tier storage.** Subscriber data (authentication subscriptions, provisioned AM/SMF-selection/SM data, and derived policy defaults) is served from MongoDB via `nextgcore-dbi`; everything else lives in `data_store.rs`'s in-memory `UdrDataStore`. With a state file configured, every mutation snapshots the full store to disk (atomic temp+rename) and the file is reloaded at startup; persistence failures are logged, never propagated (best-effort durability per the doc comment).
- **Health and readiness (#2964).** `GET /health` and `GET /live` are 200 while the process serves. `GET /ready` is 503 while the UDR waits for its MongoDB to answer for the first time, and 200 from then on: a store that goes away later does not change it. All three are on the SBI port (HTTP/2); `/ready` is on the metrics port too (HTTP/1.1), where the readiness probe of `k8s/manifests/udr.yaml` and of the Helm chart asks it. With `udr.metrics.enabled: false` the chart probes the SBI port over TCP instead, which passes while the UDR waits. The liveness probe is TCP, so a UDR that waits is not restarted.
- **NRF registration and heartbeat.** Once its MongoDB answers (#2964), the UDR PUTs an NFProfile (`nfType: UDR`, `allowedNfTypes: [UDM, PCF, AUSF, SCP]`, `heartBeatTimer: 10`, one `nudr-dr` v1 service) to `/nnrf-nfm/v1/nf-instances/{uuid}`. On success a heartbeat worker runs every 5 s and PATCHes a real `/load` gauge — the tracked-subscriber count saturated at 100 (TS 29.510 §5.2.2.3.2 per code comment). On failure it logs a warning and tries again in the background (#1482).
- **Subscriptions belong to their creator (#1861).** Every subscription (subscription-data, policy-data, exposure-data, application-data and influenceData `subs-to-notify`, and `nudr-group-id-map` subscriptions) is bound to the verified identity of the NF that created it: its access token's `sub`, or its client certificate's NF Instance ID (not an SCP's). Read, modify and delete by any other caller answer `403` and change nothing. An id of another tree answers `404`. The subscription-data collection `GET`/`DELETE ?ue-id=` act on the caller's own subscriptions only, and influenceData's collection `GET` likewise. Ids are 32 random hex digits, not a counter. A subscription created with no verified identity (`dev`), or restored from a state file written before #1861, is not bound.
- **What only the UDM writes.** The UDR takes writes of the provisioned parameters (`pp-data`, `pp-data-store`) and of the authentication subscription from the UDM only, as for the context data (#2079). The authentication subscription is also read by the UDM only. The caller is identified by its client certificate's NF type, or, behind an SCP or without a typed certificate, by the NF type the NRF lists for its token's subject. A token needs `nudr-dr:subscription-data` for the parameters. Any other caller gets `403`, and nothing is changed. Under the `dev` SBI profile a caller with no token and no typed certificate is admitted. **Update the UDM and the UDR together**: a UDM of an older version does not ask for this scope and gets `403` for the parameters, and a UDR of version 0.1.0 does not have the NRF grant it.
- **The Ranging/SL UE ID mappings are the NEF's (#2303).** `application-data/ueid-mappings[/{ueMappingId}]` (TS 29.519 §6.2.26, §6.2.27) is read and written only by the NEF. TS 23.586 §4.3.5 has the UDR store the mapping an AF provisions, and §4.3.7 has the NEF request that store and read the mapping to answer the GMLC (Nnef_UEId, TS 29.591). Any other caller gets `403` on every method, and nothing is read or changed. The caller is identified as for the UDM's context-data writes (#2079): by its client certificate's NF type, or, behind an SCP or without a typed certificate, by the NF type the NRF lists for its token's subject. A token also needs the TS 29.504 Table 6.1.7-1 resource scope: `nudr-dr:application-data:ueid-mappings:read` for GET, `...:create` for PUT, and `...:delete` for DELETE. The yaml's alternative `nudr-dr:application-data` also counts. The UDR registers these scopes for the NEF only, so the NRF issues them to no other NF. The operator's pre-provisioning (TS 23.586 §4.3.5 NOTE, TS 29.519 Table 5.2.x NOTE 2) goes through the state file, or through plain HTTP under the `dev` SBI profile, which admits a caller with no token and no typed certificate.
- **Change notifications are fire-and-forget.** `subs-to-notify` subscriptions on the subscription-data, exposure-data, influenceData, and application-data trees trigger real HTTP POSTs to the registered callback URI with a 2 s connect / 3 s request timeout; delivery failures are logged and never retried. The am-data watch below is the exception.
- **Policy data changes (#2966)** are told to the `policy-data/subs-to-notify` subscribers as an array of `PolicyDataChangeNotification` (TS 29.519 §5.4.2.11), for every policy data resource that this UDR has: the document in the member of its type, or `delResources` for a deletion, and the `notifId` of the subscription. A PCF from before #2966 answers the array with 400, so update the PCF first.
- **Usage monitoring data (#2873)**: `policy-data/ues/{ueId}/sm-data/{limitId}` and the entry of `umData` in `sm-data` are the same document (TS 29.519 §5.2.5 and §5.2.6). A PUT of `sm-data` without `umData` leaves it as it is, so provisioning a subscriber again does not give back what was used. To do that, delete the resource. A document without `limitId`, or with that of another resource, is refused with 400.
- **am-data provisioning changes are notified (#1775).** The `am-data` this UDR serves is built from the subscriber database, which an operator writes directly (the WebUI writes MongoDB, not this UDR), so no UDR write path sees a change. Every `UDR_AM_DATA_WATCH_MS` (default `5000`; `0` turns the watch off) the UDR reads the am-data of each UE that a `subscription-data/subs-to-notify` subscription watches (its `ueId`, or a `monitoredResourceUris` entry covering `/subscription-data/{supi}/provisioned-data/am-data`). It sends each such subscription a `DataChangeNotify` (TS 29.505 §5.4.2.6) with one `ChangeItem` per top-level member that changed since the am-data that subscription was last told of: `ADD`, `REPLACE` or `REMOVE`, with `newValue` and `origValue`, and arrays replaced whole. The baseline is taken when the subscription is created. What each subscription was last told of is persisted with the state file, so a change provisioned while the UDR was down is still reported. Each subscription gets at most one notification per pass, and the passes run one after another, so its changes arrive in order. The notifications of a pass are sent concurrently (at most 32 at once, and the MongoDB reads likewise), and a pass serves at most `UDR_AM_DATA_WATCH_MAX_PER_PASS` subscriptions (default `512`), round-robin from where the previous pass stopped: one pass costs at most that many MongoDB reads. A 2xx answer, or a 4xx other than 404, advances that baseline: a refusal is not resent. A 404 removes the subscription. No answer, or a 5xx, is resent after a backoff that doubles from the watch period up to 5 minutes; a subscriber that has answered nothing but that for an hour (and at least 5 times) is removed as gone. A subscription's `expiry` (TS 29.504 §5.2.2.6.2) is confirmed as suggested, and once it passes the subscription is removed and told nothing more; a suggested expiry that has passed, or is not an RFC 3339 DateTime, is refused with 400. Like every subscription-data notification (#1797), these carry no `encPermanentKey`, `encOpcKey` or `encTopcKey`: values are stripped of them at any depth, and a change of a member so named is not told. A change takes up to one period to be reported.
- **A change of the subscribed slices is marked (#3971, TS 29.505 §5.2.25B).** The UDR compares the slices of the subscriber record with those it gave last, at each read of the am-data, and at a pass of the watch above that finds other slices. After a change the `nssai` has a `provisioningTime`, in the answers and in the notification, until `PUT /nudr-dr/v2/subscription-data/{supi}/ue-update-confirmation-data/subscribed-snssais` comes with that time and `ueUpdateStatus: ACK_RECEIVED` (204). `GET` gives what was stored last, or 404. So a change is marked also when no NF is subscribed, as while the UE is not registered. Another order of the slices is no change. What was given last is in the collection `given_slices` of the subscriber database, one small document for each subscriber, so several UDRs at one database give a change the same time. It is written only when the slices changed or the UE acknowledged. It is not in the subscriber record, because a tool that replaces the record would lose it. The first read of a subscriber takes its slices for given and marks nothing: a change made before that, such as while the UDR is updated to this version, has no mark, unless a UDM was subscribed. The document goes when the web UI deletes the subscriber, or when the UDR is asked for one that is gone.
- **Operator determined barring (#2973).** With `subscriber_status: 1` in the subscriber record, `operator_determined_barring` is the number of a bar in TS 29.272 Table 7.3.30/1, not a bit mask: `0` is `ALL_PACKET_SERVICES`, `1` is `ROAMER_ACCESS_HPLMN_AP` and `2` is `ROAMER_ACCESS_VPLMN_AP` in the `odbPacketServices` of the am-data and of each sm-data entry. `3` to `8` are bars of calls and are not served. With `subscriber_status: 0` nothing is barred. Bit 10 of `access_restriction_data` (`1024`, NR in 5GS not allowed) gives `ratRestrictions: ["NR"]` in the am-data. Update the AMF and the SMF before the UDR: an AMF from before #2973 answers the notification of a bar with 400.
- **Closed Access Groups (#3202, TS 29.503 `cagData`).** The `cag_infos` object of the subscriber record, a `CagInfo` per PLMN, for example `{"001-01": {"allowedCagList": ["0000000A"], "cagOnlyIndicator": false}}`, is the `cagData` of the am-data. A CAG ID has 8 hexadecimal digits; anything else is left out. The UDM authenticates a UE at a CAG cell only when one of the CAG IDs of the cell is in the list of the serving PLMN.
- **Groups (#2833, TS 29.503 `internalGroupIds`).** The `internal_group_ids` array of the subscriber record, for example `["0000000a-001-01-0A"]`, is the `internalGroupIds` of the am-data and the sm-data (#3211). An entry is a `GroupId` of TS 29.571: 8 hexadecimal digits, MCC, MNC, and 1 to 10 octets in hexadecimal digits. Anything else is left out. Update the AMF before the UDR: an older AMF refuses the notification of a change of it with 400.
- **Steering of roaming and UE parameters update (#2790, TS 29.503 `sorInfo`, `upuInfo`).** The `sor_info` object of the subscriber record, for example `{"steeringContainer": [{"plmnId": {"mcc": "001", "mnc": "01"}, "accessTechList": ["NR"]}], "ackInd": true}`, and the `upu_info` object, for example `{"upuDataList": [{"routingId": "12"}], "upuAckInd": true}`, are the members of these names in the am-data. Without `ackInd` or `upuAckInd` the UE is asked for an acknowledgement. Other members are left out, and so is an object that cannot be coded for the UE; the UDR warns of that when the am-data is read. The data is not protected here: the UDM has the AUSF do that before it goes to the AMF. Set `sor_info` and `upu_info` only when every UDM is upgraded: an older one does not protect them in every answer.
- **Area restrictions and other members of the am-data (#3884, TS 29.503 `AccessAndMobilitySubscriptionData`).** The `am_data` object of the subscriber record, for example `{"forbiddenAreas": [{"tacs": ["000002"]}], "rfspIndex": 3}`, has members of the am-data by their names in TS 29.503: `forbiddenAreas`, `serviceAreaRestriction`, `ratRestrictions`, `primaryRatRestrictions`, `secondaryRatRestrictions`, `coreNetworkTypeRestrictions`, `rfspIndex`, `subsRegTimer`, `activeTime`, `micoAllowed`, `edrxParametersList`, `ptwParametersList`, `mpsPriority` and `mcsPriority`. Other members are not taken from here. A value that does not have the format of TS 29.503 is left out, of a list only the entries that are wrong; the UDR warns of that when the am-data is read. A RAT that `access_restriction_data` restricts is restricted in each of the RAT lists that the record has. A service area restriction or an RFSP index of the PCF replaces the subscribed one. The AMF applies a change to a registered UE.
- **Slices of a record (#3974).** Each entry of `slice` has an `sst` from 0 to 255 and, when the slice has one, an `sd` of six hex digits in quotes (TS 29.571 §5.4.4.2). An `sd` that is absent, `null` or empty means no SD. One to five hex digits are read with leading zeros. A slice with any other `sd` or `sst` is not served in 5GS, because it would be another slice; in EPS, which has no slices, its APNs stay. The UDR warns when the am-data is read. When no slice of the record can be read, the UE has none: the `defaultSingleNssais` of the am-data is an empty list, and the AMF refuses the registration with 5GMM cause #62. A record without `slice` has no `nssai` in its am-data, which is optional there (TS 29.503 Table 6.1.6.2.4-1), and the AMF then uses the slices that it serves in the PLMN. A record with `slice: []` is the same, because the WebUI, also that of release 0.1.0, writes it when a request names no slices. `db.subscribers.find({$or: [{slice: {$exists: false}}, {slice: null}, {slice: []}]}, {imsi: 1})` finds both.
- **Slice groups (#3909, NSSRG, TS 23.501 §5.15.12).** The `nssrg` array of an entry of `slice` in the subscriber record, for example `{"sst": 1, "nssrg": ["1", "2"]}`, has the groups of that slice: the `subscribedNsSrgList` in the `additionalSnssaiData` of the am-data. A UE uses slices at the same time only when they have a group in common. A group is a string; anything else in the array is left out. Give every slice of the record a group, and all slices with `default_indicator` the same ones: the AMF does not allow a slice without a group when others have one. The UDR serves other records as they are, and warns when the am-data is read. `suppress_nssrg: true` of the record (`suppressNssrgInd`): a UE that does not know the groups is configured with all of its slices. A change is told to the AMF. The AMF selects the slices of a registered UE again (see "The subscribed slices of a registered UE change" of the AMF).
- **Framed routes and local breakout (#2974, TS 29.503).** `ipv4_framed_routes` and `ipv6_framed_routes` of a session in the subscriber record, for example `["192.0.2.0/24"]` and `["2001:db8::/32"]`, are the `ipv4FrameRouteList` and `ipv6FrameRouteList` of its DNN configuration in the sm-data. At most 8 of each are read, and an entry that is no prefix is left out. The SMF gives them to the UPF and the PCF (see [SMF](./smf.md#framed-routes)); a change of them releases the session, and the UE is asked to establish it again (#3563). `lbo_roaming_allowed: true` is `lboRoamingAllowed` of the DNN in the SMF selection data; without it local breakout is not allowed.
- **Slices as keys (#3911, TS 29.571 `Snssai`).** In `subscribedSnssaiInfos` (SMF selection data) and `smPolicySnssaiData` (SM policy data) a slice is the SST in decimal digits, with an SD also `-` and six hexadecimal digits: `1`, `128-00000a`. A UDR from before #3911 wrote the SST with two hexadecimal digits, `01`, `80-00000a`. Update the AMF and the SMF before the UDR: an older one does not find the slice under the new key. A new one reads both forms. It takes the form from the whole map: a leading zero or a letter in an SST is the old one. When every SST of an old map has two digits that could be decimal, for example only `80` for SST 128, nothing shows the form, and it is read as the new one, so that such a slice is not found or gets the entry of another; that ends with the update of the UDR. The PCF goes by the `snssai` in the entry. SM policy data that a client stored keeps the keys that the client wrote; one that changes a part of it by its path has to name the key that is there.
- **Session type and Ethernet sessions (#3910, TS 29.503).** The `type` of a session in the subscriber record is the PDU session type that the DNN allows: `1` IPv4, `2` IPv6, `3` IPv4v6, `4` Unstructured, `5` Ethernet. Without `type` it is IPv4v6. The SMF makes no Unstructured sessions, and Ethernet ones only where `smf.pdu_session_types` allows them too (see [SMF](./smf.md)). A session of type `5` can have limits, for example `"allowed_mac_addresses": ["02-00-00-00-00-0A"]` and `"allowed_vlan_tags": [{"vlanTagValue": "0007", "vid": "007"}]`. They are the `allowedMacAddresses` (`MacAddr48`; colons are taken too) and the `vlanTagAllowed` (`VlanTagValue`) of the DNN configuration, each with 1 to 16 entries. TS 29.503 has no ranges of addresses. A list is not a way to forbid everything: an empty one is wrong. A DNN with another `type`, or with a list that has a wrong entry or the address of a group, is left out of the sm-data, and so is the wildcard DNN `*` of that slice, which would stand in for it: the SMF refuses its sessions with 5GSM cause #27. The UDR warns of that when the sm-data is read. An Ethernet session has no static address and no framed routes, and it is no APN on S6a. The SMF is told of a change of the type or the limits, and applies it to new sessions only; a session that is up keeps what it has.
- **Secondary authentication (#3947, TS 29.503 `secondaryAuth`).** `"secondary_auth": true` in a session of the subscriber record is the `secondaryAuth` of the DNN configuration: a DN-AAA server has to authenticate the UE for each session to that DNN. The SMF needs an entry for the DNN in `smf.secondary_authentication`, see [SMF](./smf.md#secondary-authentication-smfsecondary_authentication); without one it refuses the sessions. `false`, `null` or no `secondary_auth` means that the subscription does not ask for it. Any other value, such as the text `"true"`, is an error that never means "no": the DNN is left out of the sm-data, and so is the wildcard DNN `*` of that slice, the SMF refuses the sessions with 5GSM cause #27, and there is no APN for it on S6a. The UDR warns of that with the name of the DNN when the sm-data is read. The WebUI shows such a value and does not save the subscriber until it is corrected. A change applies to new sessions.
- **SQN (#2782).** A PATCH of the authentication subscription may start with a `test` of `/sequenceNumber/sqn`: the new value is stored only while the stored one is still what a GET showed. The UDM always sends it, so update the UDR before the UDM.
- **User consent (#3355, TS 29.505 `uc-data`).** `GET /subscription-data/{ueId}/uc-data` serves the `user_consent` object of the subscriber record: the purpose (TS 29.503 `UcPurpose`: `ANALYTICS`, `MODEL_TRAINING`, `NW_CAP_EXPOSURE`, `EDGEAPP_UE_LOCATION`, `ENERGY`) to `CONSENT_GIVEN` or `CONSENT_NOT_GIVEN`, for example `{"ANALYTICS": "CONSENT_GIVEN"}`. Any other value is served as `CONSENT_NOT_GIVEN`. A record without the object, and a purpose asked with `uc-purpose` that is not in it, is answered `404` `DATA_NOT_FOUND`: nothing is taken as consent by default. A change is notified like one of the am-data, also the first consent and the removal of the object.
- **Short messages (#3865, TS 29.503 `SmsManagementSubscriptionData`).** The `sms` object of the subscriber record says whether the subscriber has SMS: `mo` may send, `mt` may receive, and `mo_barred` and `mt_barred` bar that for now, for example `{"mo": true, "mt": true}`. A record without it has no SMS, and only `true` gives the service. A bar is anything but `false`, `null` or nothing. `provisioned-data/sms-data` has `smsSubscribed` for the AMF, true when the subscriber may send or receive, and `provisioned-data/sms-mng-data` has the four values for the SMSF. A change is notified like one of the am-data. To receive, a subscriber needs an `msisdn` too. It is set in one of these ways:
  - the Node.js WebUI: "SMS" in the form of the subscriber. The Rust `nextgcore-webui` does not show it and keeps it when it saves a subscriber;
  - Helm: `subscriber.msisdn` and `subscriber.sms`, for the seeded subscriber of a new database;
  - `docs/assets/webui/mongo-init.js` (Docker) and `k8s/manifests/mongodb-init.yaml`: an `sms` line in the record, before the first start;
  - a subscriber that is there, with `mongosh` in the MongoDB container: `db.getSiblingDB("nextgcore").subscribers.updateOne({imsi: "999700000000001"}, {$set: {sms: {mo: true, mt: true}}})`.

  Update the UDR before the UDM: an older UDR does not have these two data sets.
- **UE identifier handling** (TS 29.571 `VarUeId` forms per code comments): null-scheme SUCIs are converted to IMSI locally; syntactically valid but unprovisioned `nai-`/`gci-`/`gli-` identifiers get **404** `NOT_FOUND` (not 400); `extgroupid-` gets **501** `NOT_SUPPORTED`; anything else is **400** `INVALID_SUPI`.
- **Non-seamless WLAN offload (#2657, TS 29.505 `nswoAllowed`).** A subscriber may use it only with `nswoAllowed: true` in the authentication subscription: in the PUT of the resource, or in the `security` object of the subscriber record. A PUT without it takes the permission back.
- **PATCH on `authentication-subscription` stores exactly what is written** — the UDR applies the `/sequenceNumber/sqn` PatchItem verbatim with no SQN side effects; SQN advancement is the UDM/ARPF's job per the TS 33.102 Annex C.3 code comment (a previous unconditional +32 SEQ increment here was a bug, WSB-6).

## Durable state is on by default in Docker

`docker/rust/docker-compose.yml` sets `NEXTGCORE_UDR_STATE_FILE=/var/lib/nextgcore/udr-state.json`
and backs it with the `udr_state` named volume, so the resource trees survive both
`docker compose restart` and `up -d` recreating the container (issue #66).

The UDR is the most severe member of that issue: memory-only, a restart erases
every subscriber's `amf-3gpp-access` and `smf-registration` at once, and consumers
then receive authoritative-looking "not registered" answers for subscribers that
*are* registered.

Two things make enabling it safe rather than merely convenient:

* a **corrupt** state file is refused, not overwritten — the NF logs an error, starts
  empty, and declines to persist, so the unreadable file survives for recovery
  (see the shared-store section in [Configuration Overview](./overview.md));
* it is synced before a change is answered, and `0600` — this file is keyed by
  IMSI.

### The state file is a log (#2978)

A change appends the records that it changed, so its cost does not grow with the number
of UEs. One thread writes the file: requests that change nothing never wait for the disk,
and a change is answered when it is on the disk. Changes that come during a write share
the next one. When the log is more than twice the size of the live state plus 8 MiB, it is
written anew with the live records only; the file can take three times the size of the live
state meanwhile. If a write fails, the UDR logs an error, goes on in memory, and writes
the whole state at the next change or after 10 s.

A JSON document as earlier releases wrote it is still read, also one that an operator
wrote, and is a log from then on. An earlier release cannot read the log: it starts empty
and leaves the file alone. So keep a copy of the file before an update if you may go back.

## Durable state is on by default in Kubernetes and Helm

`k8s/manifests/udr.yaml` and the Helm chart set the same file on a
`PersistentVolumeClaim` (#2965), with one replica and `strategy: Recreate`, so that
two pods never write one file. Where MongoDB has no persistent volume either
(`EPHEMERAL_STORAGE=true` of `deploy-eks.sh`, `mongodb.persistence.enabled=false` of
the chart), it is an `emptyDir`, which survives a restart of the container but not of
the pod. The chart's `udr.durableState` values change or turn it off.

Without a state file the UDR logs a warning at start that names what a restart loses.

### After a loss the consumers are told (#2979)

When the UDR starts without a state file, or the file is missing or cannot be read, it
sends a `DataRestorationNotification` (TS 29.504 §5.2.2.9) to each UDM, PCF and NEF whose
NRF profile has a default notification subscription of the type
`DATA_RESTORATION_NOTIFICATION`, once. It looks for them at the NRF 20 times, every 30 s,
so that one that starts later, or gives no answer at first, is told too. The notification
has the ranges and the group of `udr.served_subscribers`, `anyUeInd` and the time of
the recovery. It has no `lastReplicationTime`: the store starts empty, so the consumers give
the data of all their UEs again, also after a file that cannot be read. The UDR writes a
missing file at its start, so the next start is a normal one and tells nobody.

- **Environment variables**: `DB_URI` (MongoDB URI; read only when the YAML has no `db_uri` line), `NEXTGCORE_UDR_STATE_FILE` (state-file path; read only when `--state-file` is absent — the flag wins), `UDR_AM_DATA_WATCH_MS` (the am-data watch period in ms, default `5000`, `0` = off; #1775), `UDR_AM_DATA_WATCH_MAX_PER_PASS` (the most am-data subscriptions one pass serves, default `512`; #1775), and `OTEL_EXPORTER_OTLP_ENDPOINT` (no effect: no exporter is built in).

## Metrics endpoint (#1334)

`UDR_METRICS_PORT` (default `9090`) and `NEXTGCORE_METRICS_BIND` (default `127.0.0.1`, #837) place the unauthenticated Prometheus `/metrics` endpoint. The compose file and manifests set `0.0.0.0` inside the private container/pod network and publish no host port; the Kubernetes Service port is ClusterIP. The series are listed in the [Observability](../observability.md) chapter.
