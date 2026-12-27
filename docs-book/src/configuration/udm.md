# UDM Configuration

The UDM (Unified Data Management, `nextgcore-udmd`) is the subscriber-data front-end of the core: it manages UE context registrations, serves subscription data, and generates 5G authentication vectors, backed by the UDR over `Nudr_DataRepository`. Its SBI router (`udm_sbi_request_handler` in `src/bins/nextgcore-udmd/src/app.rs`) routes all ten Nudm services (#85). It implements `Nudm_UECM` (`/nudm-uecm/v1` — AMF 3GPP/non-3GPP-access and SMF registrations, `dereg-amf`, TS 29.503 §5.3.3 per code comments), `Nudm_SDM` (`/nudm-sdm/v2` — am-data, sm-data, smf-select-data, nssai, ue-context-in-amf-data, ue-context-in-smf-data, `id-translation-result`, sdm-subscriptions with SDM notifications, and SoR/UPU acknowledgements; the other per-SUPI data sets are read-throughs that relay the UDR's answer), `Nudm_UEAU` (`/nudm-ueau/v1` — `generate-auth-data` with 5G-AKA/EAP-AKA' per TS 33.501 §6.1.2 as cited in the daemon source, plus `auth-events`; every Nudm_UEAU operation is refused `403` before the handler unless the caller is a verified AUSF, #1866. Since #2082 this is the shared `owner_binding::nf_type_refusal` rule: a typed client certificate must name AUSF, and a token, alone or relayed by an SCP, must belong to an instance the NRF lists as an AUSF. Under the production profile, a certificate without NF types or a relay's certificate, presented alone, is refused. Under dev, an unidentified plaintext caller is still served), `Nudm_EE` (`/nudm-ee/v1` — event-exposure subscriptions with create/modify/delete and notifications, TS 29.503 §5.5 per code comments), `Nudm_PP` and `Nudm_MT` (partly: see below). `nudm-niddau`, `nudm-rsds`, `nudm-ssau` and `nudm-ueid` are recognised and answered `501`. SUCI deconcealment (SIDF role) is implemented in `context.rs` per TS 33.501 §6.12 as cited in the source, and Steering-of-Roaming / UE-Parameters-Update injection into am-data goes through the AUSF's protection services (TS 33.501 §6.14.2.1 / §6.15.2.1 per code comments).

Configuration is split between a YAML file (default path `/etc/nextgcore/udm.yaml`, overridable with `-c/--config`) and command-line flags, with a small set of environment variables on top. For the SBI, the CLI `--sbi-addr`/`--sbi-port` beat the YAML `udm.sbi.server[0]` address/port, which beat `127.0.0.1`/`7777` (#1312; the YAML used to override the flags). What is registered with the NRF is set apart from the bind: `--sbi-advertise`, `NEXTGCORE_SBI_ADVERTISE`, the YAML `advertise`, then the bind address, never a wildcard. If the config file is missing the daemon logs at debug level and runs on pure CLI defaults; a YAML file that fails to deserialize fails startup (#1313).

> **Honesty note:** UDM behavior is validated by this project's own unit tests and matched-simulator docker E2E runs , not by third-party conformance certification. Routes that answer **501 NOT_IMPLEMENTED**: `sdm-subscriptions` PATCH; UECM sub-resources other than `dereg-amf` (`pei-update`, `roaming-info-update`, ...); `Nudm_PP` 5G VN group and MBS group management; `Nudm_MT` `provide-loc-info`; QueryUeInfo fields outside the supported set; and the whole of `nudm-niddau`/`nudm-rsds`/`nudm-ssau`/`nudm-ueid` (Deconceal stays 501 so the UDM is not an unauthenticated SUPI oracle). The `--tls*` flags are placeholders (see below); TLS on the listener comes from the SBI security profile.

## Example configuration

From `nextgcore/docker/rust/configs/5gc/udm.yaml`:

```yaml
# UDM (Unified Data Management) Configuration
# Docker container configuration for 5G Core deployment

logger:
  file:
    path: /var/log/nextgcore/udm.log
  level: info

global:
  max:
    ue: 1024
    peer: 64

udm:
  hnet:
    - id: 1
      scheme: 1
      key: /etc/nextgcore/hnet/curve25519-1.key
    - id: 2
      scheme: 2
      key: /etc/nextgcore/hnet/secp256r1-2.key
  sbi:
    server:
      - address: 172.23.0.12
        port: 7777
    client:
      nrf:
        - uri: https://172.23.0.10:7777
    # TLS configuration (G36: SBI TLS)
    # Enable: TLS_ENABLED=true SBI_SCHEME=https docker compose up -d
    tls:
      enabled: false
      cert: /etc/nextgcore/certs/udm.crt
      key: /etc/nextgcore/certs/udm.key
      ca: /etc/nextgcore/certs/ca.crt
      min_version: "1.2"
```

## YAML parameters

These are the fields actually deserialized by the daemon (`#[derive(Deserialize)]` structs `UdmYaml`/`UdmSection`/`SbiYaml`/`SbiServerYaml`/`SbiClientYaml`/`NrfClientYaml`/`HnetYaml`/`SorYaml`/`UpuYaml` in `src/bins/nextgcore-udmd/src/app.rs`), plus one knob (`sbi.oauth2.require`) read by a separate untyped `serde_yaml::Value` scan in `oauth2_required()`.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `udm.sbi.server[].address` | string | absent → `127.0.0.1` (#1308) | Only the **first** list entry is read. The SBI bind address, after `--sbi-addr` (#1312). |
| `udm.sbi.server[0].advertise` | string | absent → the bind address, unless it is a wildcard | The host registered in the NRF NFProfile and put in callback URIs (#1312). After `--sbi-advertise` and `NEXTGCORE_SBI_ADVERTISE`. A wildcard is never advertised: with a wildcard bind and nothing set here, the NF does not register with the NRF and logs why. |
| `udm.sbi.server[].port` | u16 | absent → `7777` | First entry only; the SBI port, after `--sbi-port` (#1312). |
| `udm.sbi.client.nrf[].uri` | string | absent → **no NRF registration** | First entry only; seeds the NRF URI in the shared SBI context. If absent, NRF registration is skipped entirely (debug log) and the UDM operates without NRF. |
| `udm.served_subscribers` | object | absent → everybody | Which subscribers the profile at the NRF says this UDM serves (`udmInfo`): `supi_ranges`, `gpsi_ranges`, `routing_indicators`, `group_id`. See [Served subscribers](overview.md#served-subscribers). A wrong value stops the start. |
| `udm.sbi.oauth2.require` | bool | `false` | SBI OAuth2 enforcement (Wave-6 H8; TS 33.501 §13.4.1, TS 29.510 §5.4.2 per code comments). Read via a raw YAML scan that is root-key agnostic (true iff *any* top-level section sets `sbi.oauth2.require: true`). The env var `NEXTGCORE_SBI_OAUTH2_REQUIRE` takes precedence over the YAML. When on, incoming requests must carry an NRF-issued Bearer token with audience `UDM` (verified against the NRF JWKS; fails closed with 503 when no NRF URI is configured, per code comment) and outbound SBI calls attach tokens. |
| `global.max.ue` | usize | absent or `0` → `1024` | UE contexts held at once, unless `--max-ue` is given (#2769). See [Limits](#limits-2769). |
| `udm.hnet[].id` | u8 | **required** per entry | Home-network key identifier for SUCI deconcealment (TS 33.501 §6.12 per code comment); matched against the SUCI's key id. |
| `udm.hnet[].scheme` | u8 | **required** per entry | Protection scheme: `1` = Profile A (ECIES X25519), `2` = Profile B (ECIES P-256), per the `deconceal_suci` doc comment in `context.rs`. A key whose scheme mismatches the SUCI's scheme is rejected. |
| `udm.hnet[].key` | string | **required** per entry | Either a 64-hex-char private key inline, or a **path to a file containing 64 hex chars** (not PEM, despite the `.key` extension in the example). A key that fails to load logs a warning and every SUCI using that key id is rejected. |
| `udm.allow_null_scheme` | bool | `true` (context default `AtomicBool::new(true)`; YAML applied only when present) | udmd-11: gate for null-scheme SUCIs. When `false`, null-scheme SUCIs are rejected at deconcealment; `imsi-` passthrough is always allowed. |
| `udm.disaster_roaming` | bool | `false` | #3202: authenticate a UE for which the AMF sets `disasterRoamingInd` (TS 33.501 §6.1.2). Without it such a request is answered `403` `AUTHENTICATION_REJECTED`. |
| `udm.sor.steering` | array of JSON objects | absent/empty → **no SoR injection**, am-data passthrough is byte-identical | Wave-6 F-04: TS 29.509 `SteeringContainer` as a `SteeringInfo[]` array (`{plmnId: {mcc, mnc}, accessTechList: [..]}`; quote `mcc`/`mnc` as strings, per the struct doc comment). The AUSF performs the TS 24.501 §9.11.3.51 wire encoding per code comment. The AMF sends it to the UE in the next registration (#3494). `sor_info` of a subscriber record replaces it (#2790). |
| `udm.sor.ack_ind` | bool | `true` (`unwrap_or(true)`) | Request UE acknowledgement (`SorInfo.ackInd`). |
| `udm.upu.data` | array of JSON objects | absent/empty → **no UPU injection**, am-data passthrough is byte-identical | Wave-6 F-05: TS 29.509 `UpuData[]` entries (`{routingId}`, `{defaultConfNssai: [..]}`, `{secPacket}`, …, per the struct doc comment). The AUSF performs the TS 24.501 §9.11.3.53A wire encoding and MAC per code comment. The AMF sends it to the UE after the next registration (#3494). `upu_info` of a subscriber record replaces it (#2790). |
| `udm.upu.ack_ind` | bool | `true` (`unwrap_or(true)`) | Request UE acknowledgement (`UpuInfo.upuAckInd`). |

### Parsed-but-inert / decorative YAML fields

Unknown YAML keys are silently ignored by serde. In the shipped `udm.yaml`:

- **`logger.level` is read; `logger.file.path` is inert.** The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691). No log file is ever opened (see the CLI table: even `-l/--log-file` is inert).
- **`global.max.peer` is inert.** `global.max.ue` is read (#2769), see [Limits](#limits-2769).
- **`udm.sbi.tls.*` (`enabled`/`cert`/`key`/`ca`/`min_version`) is entirely inert.** `SbiYaml` has no `tls` field, and even the CLI TLS flags only populate a legacy placeholder config (see behavior notes).

Everything else in the shipped example (`udm.hnet[]`, `udm.sbi.server[]`, `udm.sbi.client.nrf[]`) is genuinely read.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-udmd/src/app.rs` (the binary's `main.rs` is a thin wrapper around `nextgcore_udmd::run`):

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/udm.yaml` | Configuration file path. |
| `-l, --log-file` | path | unset | **Parsed but unused** — `init_logging()` never references it; logging goes to stderr via `env_logger`. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Disable color output. |
| `-k, --kill` | flag | off | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--sbi-addr` | string | `udm.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The SBI host advertised to the NRF and in callback URIs (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `udm.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `udm.sbi.server[0].port`, else `7777` | SBI port; beats the YAML (#1312). |
| `--tls` | flag | off | Stored only in the legacy `SbiServerConfig` placeholder (affects its reported URI scheme). The HTTP/2 listener's TLS comes from `NEXTGCORE_SBI_PROFILE`: under `production` (the default) it serves mutually-authenticated TLS; under `dev` (what every shipped deployment sets) it is plaintext. |
| `--tls-cert` | path | unset | Same placeholder-only caveat as `--tls`. |
| `--tls-key` | path | unset | Same placeholder-only caveat as `--tls`. |
| `--max-ue` | usize | `global.max.ue`, else `1024` | UE contexts held at once (#2769), and the 100 % of the load reported to the NRF. Not the number of subscribers: see [Limits](#limits-2769). 0 is taken as not set. |
| `--max-sess` | usize | `4096` | Session context pool capacity. |
| `--state-file` | path | `NEXTGCORE_UDM_STATE_FILE`, else unset | The durable state file (#1836): SDM subscriptions, the UDR am-data subscriptions and the am-data changes waiting for an AMF. Unset (or empty) is memory-only, and udmd logs `no UDM state file`. A file that cannot be read fails the start rather than be overwritten. See "Durable state" below. |

## Behavior notes

- **NRF registration and load-reporting heartbeat.** When an NRF URI is configured, the UDM PUTs an NFProfile advertising one entry per served service — `nudm-sdm` (v2), `nudm-uecm`, `nudm-ueau`, `nudm-ee`, `nudm-pp`, `nudm-mt` (#394), `allowedNfTypes` `[AMF, SMF, AUSF, PCF, SCP, UDR]` (UDR since #2123: the UDR discovers the UDM to verify a UDM caller's NF type, and the NRF hides a profile from a requester this list leaves out), a per-service `allowedNfTypes: [AUSF]` on `nudm-ueau` (TS 29.503 §5.4.2.2.2, so the NRF grants an `nudm-ueau` token to the AUSF only, #1866), and `heartBeatTimer: 10`. On success it spawns a heartbeat worker every 5 s that PATCHes a real `/load` gauge — registered UEs as a percentage of `--max-ue`, clamped 0–100 (TS 29.510 §5.2.2.3.2 per code comment). Registration failure is non-fatal: the UDM logs a warning and operates without NRF.
- **Non-seamless WLAN offload (#2657, TS 33.501 Annex S).** With `nswoInd: true` and the serving network name `5G:NSWO` the AUSF gets an EAP-AKA' vector, whatever `authenticationMethod` says, if the subscription has `nswoAllowed: true`. Otherwise the answer is 403 `AUTHENTICATION_REJECTED`. The UDM keeps the AUSF of the last 5GS authentication for SoR and UPU protection.
- **am-data changes reach the AMF (#1775, TS 23.502 §4.5.1).** While an SDM subscription of a SUPI monitors its `am-data`, the UDM holds one subscription for that SUPI at the UDR (`POST /nudr-dr/v2/subscription-data/subs-to-notify`). It monitors `/subscription-data/{supi}/provisioned-data/am-data` only, with no `ueId`, and its callback is `/nudm-callback/v1/{supi}/udr-data-change/{token}`. The token is minted per subscription, and it is what admits the UDR's notification, which carries no access token (TS 33.501 §13.4.1). The UDR's `ChangeItem`s are passed on unchanged in a `ModificationNotification` naming `/nudm-sdm/v2/{supi}/am-data` and the subscription id, to every am-data SDM subscription of the SUPI. The UDR is answered 204 as soon as its notification is validated and queued, before any consumer is tried, so a slow AMF cannot make the UDR's 3 s wait run out and the change be sent twice. Each SUPI's notifications are delivered by one worker, one at a time and in the order the UDR sent them; the consumers of one notification are tried concurrently. At most 32 notifications of a SUPI wait; one more is answered 503, and the UDR resends it at its next pass. When a consumer answers 404, that SDM subscription is removed. Any other refusal (a 400, say) or an unanswered notification is logged and not resent. A UDR subscription that could not be made (the UDR down at the AMF's registration) is retried with backoff, 1 s doubling to 60 s, eight times. The UDR subscription is deleted with the SUPI's last am-data SDM subscription. Subscriptions are held in memory, so after a UDM restart the UDR's notifications on an old token are answered 404, and the UDR then removes them.
- **After a data loss at the UDR (#2979, TS 29.504 §5.2.2.9).** The NRF profile of the UDM has a default notification subscription of the type `DATA_RESTORATION_NOTIFICATION`, when the UDM has an address to give. When a UDR says that it may have lost data, the UDM checks all its subscriptions at the UDR at once and makes those again that are gone. Then it tells the AMFs, SMFs, SMSFs, AUSFs and NEFs that have such a subscription in their own profile (TS 29.503 §5.3.2.12), three times at most. The AMF and the SMF here have one, and make the registrations of their UEs again.
- **Registrations and subscriptions that are restored (#3567, TS 23.527 §6.7.2).** After a data loss at the UDR an AMF, SMF or SMSF registers its UEs again, with `udrRestartInd: true`. With `lastSynchronizationTime` the UDM takes the registration only if no other NF registered later: an outdated NF, which was not told that the UE left, cannot take the place of the one that serves the UE. The AMF is then refused with `403` `INVALID_GUAMI`, the SMF and the SMSF with `403` `MODIFICATION_NOT_ALLOWED`; TS 29.503 names no cause for the latter two. The refusal is about the restoration only: the NF keeps the UE, and registers it without the time when the UE is active, which the UDM always takes. The UDM compares with the `registrationTime`, which it stores with each registration. If it restored the other registration itself, it compares with the time that this one was restored with. It keeps those times in memory for up to 65536 registrations and at least a day, so they are not known to another UDM instance or after a restart; the NF that serves the UE may then be refused until the UE is active. A registration of an older UDM has no time, and counts as the later one. When the UDR has no registration, the AMF that the UDM's own cache names is compared in the same way. A restored registration is not told to the subscribers of the UE's context, unless the NF is another one. A consumer that subscribes again (`Nudm_SDM_Subscribe` with `udrRestartInd`) gets a new subscription, which replaces its older one with the same callback and resources.
- **First the AMF, then event exposure (#3628, TS 23.527 §6.7.2 step 4).** When a data loss is about the registrations and the event subscriptions, the UDM tells the AMF, SMF, SMSF and AUSF at once. It tells the NEF of a UE with events here as soon as an AMF is registered for it, and of all affected UEs when no AMF has restored a registration for 45 seconds, after 10 minutes at the latest. If the loss is about one of the two only, all are told at once, and also when 16 other losses are waited for.
- **What the NEF and the AUSF restore (#3628).** An `EeSubscription` with `udrRestartInd: true` takes the place of the one that the same consumer has here for the UE with the same `subscriptionId`, and keeps its ID. When there is none with that ID, it takes the place of one with the same callback, `notifyCorrelationId` and `monitoringConfigurations`. If the UDM does not have it, it makes a new one, and tells the AMF with `udrRestartInd` that it may know the subscription. An `AuthEvent` with `udrRestartInd: true` is refused with `403` `MODIFICATION_NOT_ALLOWED` when the UDR has a later one for the serving network. If the UDR does not take it, the AUSF gets an error, unlike for a new result.
- **Subscribers in the log (#2656).** At info level and above the log has no SUPI, SUCI or GPSI. A UE has a name such as `ue-3f9a10c2`, the same in all lines of one run of the UDM and another one after a restart; the SUPI and the GPSI of one UE have different names. To find the lines of a subscriber, run the UDM with `RUST_LOG=info,nextgcore_udmd::app=debug`: for each request to a Nudm service one line, `Request for ue-…`, then has the name and the path with the identity.
- **User consent (#3355, TS 29.503 §5.2.2.2.24).** `GET /nudm-sdm/v2/{supi}/uc-data`, with or without `uc-purpose`, answers the consent that the UDR has for the SUPI, `404` `DATA_NOT_FOUND` when it has none, and `502`, `504` or `500` when the UDR gives no answer that can be used: a consumer must not take that as a consent or as a refusal. An SDM subscription to `uc-data` is notified of a consent that is given, revoked or removed, and one to `uc-data?uc-purpose=...` of that purpose only. The DCCF is a consumer of `nudm-sdm` for this, beside the NWDAF, NEF, LMF and EIF.
- **The UDR and the AUSF are found at the NRF (#2773).** All subscription data, authentication material and UECM registrations are kept in the UDR (`Nudr_DataRepository`). With `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDR ([Discovery by the SCP](overview.md#discovery-by-the-scp)). Otherwise the UDM uses a cached UDR, else asks the NRF, else takes `UDR_SBI_ADDR`/`UDR_SBI_PORT` (port default `7777`); with none of them, SDM and UEAU requests answer **504**. A UDR that could not be reached is avoided for 30 s, and the request goes once to another one the NRF lists. An NRF that fails, or has no UDR, is asked again after 10 s, and a request waits at most 2 s for it. **SoR and UPU protection** are asked of the AUSF that authenticated the UE, because only that one has its latest KAUSF (TS 33.501 §6.14.2.1, §6.15.2.1). It is looked up at the NRF by its instance ID, and no other AUSF takes its place. `AUSF_SBI_ADDR`/`AUSF_SBI_PORT` are used only when the NRF gives no answer or a 5xx. When the UDM has no record of the AUSF, as after a restart, it takes the one of the UE's last successful authentication from the UDR (#2769). When the UDR has none either, the only AUSF there is gets the request; with several, `AUSF_SBI_ADDR` is used if it is set. On any failure `sorInfo` or `upuInfo` is withheld.
- **Auth-vector admission is strict.** `generate-auth-data` rejects: missing `servingNetworkName`/`ausfInstanceId` (400 `MANDATORY_IE_MISSING`), malformed serving-network names (403 `SERVING_NETWORK_NOT_AUTHORIZED`, anti-bidding-down per TS 33.501 §6.1.2 code comment), a SUCI that gives no SUPI (#3201: `INVALID_HN_PUBLIC_KEY_IDENTIFIER` 403 without a key of its identifier and scheme, `INVALID_SCHEME_OUTPUT` 403 when the key does not decrypt it, `UNSUPPORTED_PROTECTION_SCHEME` 501 for an unknown scheme or a null scheme that is not allowed, `AUTHENTICATION_REJECTED` 403 when it is malformed), unknown subscribers (404 `USER_NOT_FOUND`), auth methods other than `5G_AKA`/`EAP_AKA_PRIME` (501), and subscriptions whose AMF separation bit is unset (403, TS 33.102 Annex H per code comment).
- **A UDR that fails is not told as an overload of the UDM (#3569, TS 29.500 §6.4.2).** `502` `INBOUND_SERVER_ERROR` when the UDR answers `5xx` or `429`, or when requests to it are held back after such answers; `504` `TARGET_NF_NOT_REACHABLE` when it is not reached or does not answer in time; `500` `SYSTEM_FAILURE` when it refuses the UDM, or its answer cannot be read. The same holds for the AMF that is asked for `Nudm_MT`. A `503` is only for the UDM itself: a consumer and an SCP send it less after one.
- **SQN replay protection gates AV issuance.** After a vector is generated the SQN is advanced (TS 33.102 Annex C.3.2) and PATCHed to the UDR. If the UDR does not confirm it, with any error status or a transport failure, the UDM answers 500, 502 or 504 and issues no vector.
- **Resynchronisation uses the subscriber's algorithm and the RAND of the request (#2652, #2781).** The AUTS is checked with f1* and f5* of MILENAGE or TUAK, over the RAND that the AUSF passes on, so another UDM instance, or this one before a restart, may have issued the challenge. A wrong MAC-S answers 403 `AUTHENTICATION_REJECTED`. The stored SQN is kept when it is already ahead of the USIM's by at most 2^28 SEQ values, so an old AUTS cannot take it back; otherwise the next vector has the SEQ after the USIM's.
- **An EE subscription PATCH follows RFC 6902 (#2133).** A PatchItem may address a member at any depth (`/reportingOptions/expiry`), not only a top-level one; `add` on an existing object member replaces it, so `/reportingOptions` replaces the whole object. A missing parent, an index out of range or any failing op refuses the whole patch (`400 INVALID_MSG_FORMAT`) and changes nothing.
- **A UECM registration the UDR does not take is not answered 2xx** (#2100, TS 29.503 §6.2.7). The UDM writes an AMF, SMF, SMSF or IP-SM-GW registration (PUT, or an AMF PATCH) to the UDR before it caches anything or sends any notification. If that write fails, nothing local changes and the consumer gets an error: a UDR `404` is `404 USER_NOT_FOUND`; another refusal (for example `403` on the UDM's scope) is `500 SYSTEM_FAILURE`; a UDR `5xx` is `502`, and no answer is `504`. A non-5xx refusal and a transport failure used to be answered 201, as if registered.
- **An AMF change tells the old AMF why (#2771, TS 29.503 §6.2.6.3.3).** The `deregReason` is `UE_INITIAL_REGISTRATION` when the new registration has `initialRegistrationInd: true`, and `UE_REGISTRATION_AREA_CHANGE` otherwise. The registration over non-3GPP access has no such indication: its reason is always `UE_INITIAL_REGISTRATION`, so that the old AMF releases its sessions of that access.
- **Only the registered AMF changes or purges its registration (#2774, TS 29.503 §5.3.2.4.2).** The PATCH must have the `guami`: `400` `MANDATORY_IE_MISSING` without it, `403` `INVALID_GUAMI` for another one. A purge needs the whole GUAMI, a modification the PLMN, AMF Region ID and AMF Set ID (§6.2.6.2.7). Registrations and purges of a UE run one after another in one UDM.
- **The HSS ends the registration of an AMF (#2779, TS 29.503 §5.3.2.9.2).** After `POST …/amf-3gpp-access/dereg-amf` the registration stays in the UDR with `purgeFlag: true`, and a GET shows it so; for everything else the UE has no AMF. The AMF is told at its `deregCallbackUri`, with the `deregReason` of the HSS. A repeated request is answered `204` and tells nobody again; without a registration the answer is `404` `CONTEXT_NOT_FOUND`. The registration for non-3GPP access has no `dereg-amf`, `pei-update` or `roaming-info-update`.
- **What an SMF registration must have (#2780, TS 29.503 Table 6.2.6.2.4-1).** `smfInstanceId`, `pduSessionId`, `singleNssai` and `plmnId`. `pduSessionId` is an integer from 0 to 255 and that of the path, else `400` `MANDATORY_IE_INCORRECT`. `dnn` is optional. The answer is the whole registration.
- **PDU sessions of a UE (#2785, TS 29.503 §5.2.2.2.8).** `GET /nudm-sdm/v2/{supi}/ue-context-in-smf-data`, or the data set `UEC_SMF`, has the PDU sessions, the PGW information and the emergency session from the SMF registrations. It is an empty object for a UE without a PDU session, and `404` `DATA_NOT_FOUND` for a subscriber that the UDR does not know. A registration without a `dnn` is not in `pduSessions`, where it is mandatory.
- **A UECM deregistration the UDR does not take is not answered 204** (#2109). The AMF deregistration (a `purgeFlag: true` PATCH of the AMF registration, or the `dereg-amf` POST; TS 29.503 §5.3.2.4.2 defines no AMF DELETE, and none is routed), and the SMF, SMSF and IP-SM-GW deregistrations, change the UDR record before anything local changes: `dereg-amf` sets its `purgeFlag`, the others DELETE it. A change the UDR does not take maps the same way as a registration write: `404 USER_NOT_FOUND`, `500 SYSTEM_FAILURE`, `502 INBOUND_SERVER_ERROR` or `504 TARGET_NF_NOT_REACHABLE`. The record stays, the AMF stays cached as serving, nobody is notified, and the consumer's retry ends it. These used to be answered 204 with the record still stored.
- **SoR/UPU acks are MAC-verified, single-use.** When an am-data response carried a protected SoR/UPU payload, the expected XMAC-I_UE is pinned; the UE's ack MAC is compared constant-time and a match yields 204 *and clears the pin* (a replayed ack is rejected). Mismatch or missing MAC → 400 (`SOR_MAC_FAILURE`/`UPU_MAC_FAILURE`/`MANDATORY_IE_MISSING`); a MAC with nothing outstanding → 400 `UNEXPECTED_MESSAGE`. A plain ack with nothing outstanding stays 204 (backward-compatible with the matched sim, which never sends acks, per code comment). `ueNotReachable: true` is recorded without a MAC check.
- **Steering and UE parameters of one subscriber (#2790).** `sor_info` and `upu_info` of the subscriber record ([UDR](udr.md)) replace `udm.sor` and `udm.upu` for that subscriber. Set them only when every UDM has this version: an older one does not have the AUSF protect them in each answer. A change goes to a registered UE at once: the AUSF protects it, and the UDM notifies the AMF that is registered for the UE, for at most 8 UEs at a time. Without an answer it is tried again for 10 minutes and at least three times. After that, or when the AMF or the AUSF refuses, it goes with the next registration, and the UDM logs one warning. Update the AMF before the UDM: an older AMF refuses the notification. A change that comes while an AMF reads the am-data goes to the AMF once more after the answer when that has the old information, so that the UE ends with the new one (#3573).
- **What goes with a registration (#2790).** Steering goes with every registration, because a UE may take its absence for a failed check (TS 33.501 §6.14.2.1 step 7, TS 23.122 Annex C). UE parameters that the UE acknowledged are left out, unless the UE uses another device or the AMF did not name the device (`pei`). For this the UDM keeps one digest for each subscriber, in its state file when it has one.
- **What an EE subscription can be for.** `UE_REACHABILITY_FOR_DATA`, `LOSS_OF_CONNECTIVITY`, `PDN_CONNECTIVITY_STATUS` and `LOCATION_REPORTING`. The location is that of one UE, reported on each change of the TA (`TA_LEVEL`) or the cell (`CELL_LEVEL`); one-time reports and the last known location are not served (`UNSUPPORTED_MONITORING_REPORT_OPTIONS`). A request with none of these events is answered 501 `UNSUPPORTED_MONITORING_EVENT_TYPE`; of a mixed one the others are in `failedMonitoringConfigs`, and in the report of a PATCH (#2792). A GPSI is translated to its SUPI at the UDR, 404 `USER_NOT_FOUND` when it has none, and its reports name the GPSI; a group is 501 (#2789). At most four times `global.max.ue` subscriptions are held, half of them by one consumer; the next is 500 `INSUFFICIENT_RESOURCES` (#2788).
- **Events that the AMF reports (#1440, #3023, TS 23.502 §4.15.3.2.3).** The location, the loss of connectivity and the reachability for data are subscribed at the AMF that serves the UE, with the callback of the consumer, and at the next AMF when the UE changes to it. If the AMF does not take the subscription, it is asked again after 10 s, then after longer waits of up to 5 minutes. Meanwhile the UDM reports the loss of connectivity and the reachability itself, from the registrations; the location it does not know. Reachability with `reportCfg: INDIRECT_REPORT` is always reported by the UDM.
- **EE subscriptions expire (#2125).** A Nudm_EE subscription's `reportingOptions.expiry` (TS 29.503) is granted at most `NEXTGCORE_UDM_EE_MAX_LIFETIME_SECS` ahead (default 86400, minimum 60), and the granted value is echoed in the CreatedEeSubscription. An expiry that has already passed is refused with 400 `MANDATORY_IE_INCORRECT`. A PATCH, which is how a consumer refreshes, moves the expiry with the same cap. It is answered 204, or, when the cap shortened what the patch asked for, 200 with a TS 29.571 `PatchResult` whose report item names `/reportingOptions/expiry` with `reason` `granted <DateTime>` (#2149). Once a subscription lapses, nothing is reported to it, and a refresh or a DELETE is answered 404 (the DELETE also removes it and releases its AMF subscription at once, #2149). A 30 s sweep removes the rest and deletes the AMF subscriptions the UDM held for them: per AMF, up to 8 AMFs at once, and an AMF that fails one delete has its others parked for the unsubscribe reconciler that sweep (#2149). The UDM's own Namf_EventExposure subscription at the AMF carries the same `options.expiry` (TS 29.518 AmfEventMode), and a refresh moves it by Namf modify, so it lapses at the AMF with the Nudm_EE subscription even if the UDM restarts (#2149). The UDM records the expiry the AMF answers, which TS 29.518 lets it shorten, and renews the leg by Namf modify within 120 s of that expiry, on a task of its own every 10 s (#2182): per AMF, up to 8 AMFs at once, and an AMF that does not answer is not tried again that pass, so a dead AMF does not hold up other AMFs' renewals. A grant under 20 s is renewed at half its remaining time on its own timer. A leg the AMF refuses (404) is dropped and subscribed afresh. A Nudm_EE subscription that asked for no expiry gets an AMF leg of 3600 s, renewed the same way, so a restart orphans it at the AMF for at most an hour (#2156). **The 200 PatchResult convention (#2156):** TS 29.503's UpdateEeSubscription 200 body is a TS 29.571 `PatchResult`, which has no member for a granted value, so nextgcore carries it as the ReportItem for `/reportingOptions/expiry` with `reason` exactly `granted <DateTime>`. This is a nextgcore convention, not a 3GPP field; nefd reads only that exact form, and both sides pin it in tests. A subscription that asks for no expiry lasts until it is deleted.
- **Environment variables** read by this binary: `NEXTGCORE_SBI_OAUTH2_REQUIRE` (`1`/`true`/`TRUE`/`yes` = on; checked *before* and overriding the YAML `sbi.oauth2.require`), `OTEL_EXPORTER_OTLP_ENDPOINT` (no effect: no exporter is built in), `NEXTGCORE_SBI_PROFILE` (see [Configuration Overview](./overview.md)), and the peer fallbacks `UDR_SBI_ADDR`/`UDR_SBI_PORT`, `AUSF_SBI_ADDR`/`AUSF_SBI_PORT` and `AMF_SBI_ADDR`/`AMF_SBI_PORT` (the AMF that receives UECM deregistration notifications and Namf calls when none is cached), and `NEXTGCORE_UDM_EE_MAX_LIFETIME_SECS` (the longest EE subscription lifetime granted, #2125) used only when NRF discovery yields no instance.

## Limits (#2769)

- **UE contexts (`global.max.ue`, `--max-ue`).** A context is a cache of what the UDR holds, plus a little that
  only this UDM knows. One without an AMF registration ends 10 minutes after its last use. When the table is
  full, a new subscriber is always served: the longest idle context without a registration makes room, else the
  longest idle registered one, counted by `udm_ue_contexts_dropped_total`. A context that waits for the UE's
  acknowledgement of a SoR or UPU container goes only when all of them do; the wait counts for 5 minutes.
- **What stays when a context goes.** The registrations, the keys and the SQN are in the UDR and are read there.
  The SDM subscriptions stay. The AUSF that authenticated the UE, the identifier of its authentication event and
  an outstanding SoR or UPU acknowledgement are kept apart, for four times as many subscribers, the latest ones.
- **SDM subscriptions (four for each UE context).** With `implicitUnsubscribe`, a subscription ends when its AMF or
  SMSF is not registered for the UE any more over either access, or with the last PDU session of its SMF
  (TS 29.503 Table 6.1.6.2.3-1, #2770). An NF that is not registered, or that asks for no `implicitUnsubscribe`,
  gets the `expires` it proposed, at most `NEXTGCORE_UDM_SDM_MAX_LIFETIME_SECS` ahead (default 86400, minimum 60),
  in the 201. `PATCH` prolongs it the same way, and changes `monitoredResourceUris` (TS 29.503 §5.2.2.7.2).
  A request with neither member lasts as long as its NF is registered, if it is. A subscription
  that ended is told nothing more, not even a change that was queued, and the UDM's own subscription at the UDR
  goes with the UE's last one. While the UDR cannot say who is registered, nothing ends; it is asked again every
  30 s, and after a restart. A UDR without a state file has lost the registrations after its own restart, so only
  the subscriptions of the NF that left end at once. The ones of another NF whose registration is not found end
  after `NEXTGCORE_UDM_SDM_MAX_LIFETIME_SECS`, unless it registers again. When the store is full, the oldest subscription of the NF with the most for one UE
  makes room, counted by `udm_sdm_subscriptions_dropped_total`.
- **The UDR decides who served the UE before.** An AMF registration that finds the UDR unable to answer gets 502 or 504
  and changes nothing, so the old AMF is always told of a change.

## Durable state (#1836, #1885)

With `--state-file` or `NEXTGCORE_UDM_STATE_FILE`, udmd writes its SDM
subscriptions, its am-data subscriptions at the UDR and the queued am-data
changes to that file before it answers, and restores them before its listener
opens. The file is one udmd instance's: give each instance its own file, and
never two processes one file.

Every shipped deployment except compose leaves it off:

| Deployment | How to turn it on | Volume |
|---|---|---|
| Docker compose | on by default | named volume `udm_state` at `/var/lib/nextgcore` |
| Helm chart | `udm.durableState.enabled=true` | `type: pvc` (default; a ReadWriteOnce claim) or `type: emptyDir`. The render fails for `udm.replicas > 1` or a ReadWriteMany claim. |
| k8s/ (kustomize) | component `k8s/components/udm-durable-state` (claim) or `k8s/components/udm-durable-state-emptydir` | at `/var/lib/nextgcore`, file `udm-state.json` |
| EKS (`deploy-eks.sh`) | `UDM_DURABLE_STATE=pvc` (gp3) or `emptydir`. `auto` (the default) keeps the live mode. | as k8s/ |

An emptyDir survives a container restart, not a pod delete or reschedule: a new
pod starts with no state. A claim survives both. The claim modes run one replica
with strategy `Recreate`, so a rollout stops the old pod before the new one
mounts the claim. A pod delete or node drain can still overlap the two on one
node for the termination grace period, and `ReadWriteOncePod` closes that where
the CSI driver supports it. Details: `deploy/eks/README.md` ("UDM durable
state") and `deploy/helm/nextgcore/README.md`.

## Metrics endpoint (#1334)

`UDM_METRICS_PORT` (default `9090`) and `NEXTGCORE_METRICS_BIND` (default `127.0.0.1`, #837) place the unauthenticated Prometheus `/metrics` endpoint. The compose file and manifests set `0.0.0.0` inside the private container/pod network and publish no host port; the Kubernetes Service port is ClusterIP. The series are listed in the [Observability](../observability.md) chapter.
