# DCCF Configuration

The DCCF (Data Collection Co-ordination Function, `nextgcore-dccfd`) is a Rel-17 optional NF, per TS 23.288 §6.7 as cited in the daemon's source comments, that brokers network data between producers (AMF, SMF, PCF, etc.) and analytics consumers (NWDAF, ADRF). It serves two SBI APIs, both routed in `dccf_request_handler` in `src/bins/nextgcore-dccfd/src/main.rs`: `Ndccf_DataManagement` (TS 29.574, `POST/PUT/DELETE /ndccf-datamanagement/v1/analytics-subscriptions[/{id}]` and `/ndccf-datamanagement/v1/data-subscriptions[/{id}]`, plus the callback for data sources, `POST /ndccf-datamanagement/v1/notify/dccf-data-notify/{token}`) and `Ndccf_ContextManagement` (TS 29.574, `POST/PUT/DELETE /ndccf-contextmanagement/v1/data-collection-profiles[/{id}]`). **Both are offered only with coordination on** (`--coordination`, `DCCF_COORDINATION` or `dccf.coordination`): without it the DCCF registers no service at the NRF and answers a new subscription or profile with 501. A `/healthz` endpoint answers `{"status":"ok"}` to any HTTP method.

Configuration comes from a YAML file (default path `/etc/nextgcore/dccf.yaml`, overridable with `-c/--config`), command-line flags, and environment variables. The YAML file is read for the SBI address, coordination, the allowed consumers, the OAuth2 knob and the log level; the NRF URI, TLS and the subscription cap are flags only.

> **Honesty note:** the DCCF is validated by this project's own tests only, not by third-party conformance certification.

## Example configuration

From `nextgcore/docker/rust/configs/5gc/dccf.yaml`:

```yaml
# DCCF (Data Collection Co-ordination Function) Configuration
logger:
  level: info

dccf:
  sbi:
    server:
      - address: 0.0.0.0
        advertise: 172.23.0.36
        port: 7777
  nrf:
    uri: https://172.23.0.10:7777
  # Subscribe at the data sources and share what they send (TS 23.288 5A.2).
  coordination: true
  max_subscriptions: 4096
```

There is no OAuth2 YAML variant for DCCF; the OAuth2 overlay (`docker-compose.oauth2.yml`) enables enforcement via the environment variable `NEXTGCORE_SBI_OAUTH2_REQUIRE=1` instead.

## YAML parameters

The file is optional. One that does not parse fails startup.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `dccf.sbi.oauth2.require` | bool | `false` | SBI OAuth2 bearer-token enforcement (Wave-6 H8; TS 33.501 §13.4.1 and TS 29.510 §5.4.2 per code comments). When enabled, incoming requests must carry an NRF-issued token whose audience includes `DCCF`, verified against the NRF JWKS; with no NRF URI configured the server fails closed (503, per code comment). A missing, unreadable, or unparseable YAML file yields `false`. The environment variable `NEXTGCORE_SBI_OAUTH2_REQUIRE` is checked *first* and, when set to any value, decides the outcome in both directions (see Behavior notes). The outbound token client is also installed, with the knob off, under the `production` SBI profile (#1665; see [Configuration Overview](./overview.md)). |
| `dccf.coordination` | bool | `false` | Collect data for the consumers (#2897). `--coordination` and `DCCF_COORDINATION` (`1`/`true`/`yes` or `0`/`false`/`no`) come first. On, the DCCF needs the NRF and an advertised address that data sources can reach, else startup fails. |
| `dccf.sbi.nrf_profile.allowed_nf_types` | list | all | Which consumers of TS 23.288 Table 8.1-1 may find and use the DCCF (#2907). Data management: NWDAF, PCF, NSSF, AMF, SMF, NEF, AF, ADRF, LMF, UDM, NRF, SCP; context management: NWDAF, ADRF, SCP. The list restricts both; a service with no consumer left is not registered. An empty list or another type fails startup. |

### Parsed-but-inert / decorative YAML fields

The other fields of the shipped example file:

- **`logger.level` is read.** The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691).
- **`dccf.sbi.server[0]` is read (#1312).** The SBI bind is `--sbi-addr`/`--sbi-port`, else `address`/`port` here, else `127.0.0.1` and the default port. The advertised host is `--sbi-advertise`, else `NEXTGCORE_SBI_ADVERTISE`, else `advertise` here, else the bind address when it is not a wildcard; it is used in the NRF registration (`ipv4Addresses`, service `ipEndPoints`). A wildcard is never advertised: with a wildcard bind and nothing set to advertise, the NF does not register and logs why. A config that does not parse fails startup (#1313).
- **`dccf.nrf.uri` is inert.** The NRF URI comes exclusively from `--nrf-uri` (default `http://127.0.0.1:7777`); the docker deployment passes `--nrf-uri https://172.23.0.10:7777` explicitly.
- **`dccf.max_subscriptions` is inert.** The subscription cap comes from `--max-subscriptions`; the YAML value `4096` merely mirrors the CLI default.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-dccfd/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/dccf.yaml` | Configuration file path . |
| `-l, --log-file` | path | unset | **Parsed but unused** — declared in `Args` yet never referenced by the binary; logging goes to stderr via `env_logger`. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | **Parsed but unused** — declared in `Args` yet never referenced by the binary. |
| `--sbi-addr` | string | `dccf.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI server bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The advertised SBI host (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `dccf.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `7816` | SBI server port ("TS 29.574 default: 7816" per code comment); docker deployments pass `7777`. |
| `--tls` | flag | off | The SBI listener serves TLS under the `dev` profile (#3689). Under `production` it always does, with the certificate of the profile. |
| `--tls-cert` | path | `/etc/nextgcore/tls/server.crt` | The certificate for `--tls`. A missing file stops the start. |
| `--tls-key` | path | `/etc/nextgcore/tls/server.key` | The private key for `--tls`. A missing file stops the start. |
| `--nrf-uri` | string | `http://127.0.0.1:7777` | NRF base URI for NF registration, heartbeats, and (when OAuth2 is on) JWKS/token endpoints. |
| `--max-subscriptions` | usize | `4096` | Maximum concurrent data-management subscriptions held in the in-memory context. |
| `--coordination` | flag | off | Subscribe at the data sources and share what they send (TS 23.288 §5A.2). |
| `--state-file` | path | unset | Keeps the subscriptions and collection profiles over a restart (#2903); see below. Without it, `NEXTGCORE_DCCF_STATE_FILE`; empty is not set. |

## Behavior notes

- **Environment variables and precedence.** `NEXTGCORE_SBI_OAUTH2_REQUIRE` is consulted before the YAML: if the variable is set at all, it alone decides — `1`/`true`/`TRUE`/`yes` (after trim) enables enforcement, any other value disables it *even if the YAML says `require: true`*. `OTEL_EXPORTER_OTLP_ENDPOINT` has no effect: no exporter is built in. `RUST_LOG` overrides `-e/--log-level` (the flag is only `env_logger`'s fallback filter).
- **Capacity.** When the subscription table is full (`--max-subscriptions`), a subscribe is answered 507. Collection profiles have a limit of 4096, and 256 for each consumer; those of an NF that the NRF no longer knows are dropped within five minutes (#2909).
- **Two collections (#3279).** An analytics subscription has `anaSub`, `anaNotifUri` and `anaNotifCorrId`; a data subscription has `dataSub`, `dataNotifUri` and `dataNotifCorrId`. Their notifications are `NdccfAnalyticsSubscriptionNotification` and `NdccfDataSubscriptionNotification`. The path `/subscriptions` and the attribute names of earlier builds (`notificURI`, `notifCorrId`) are refused.
- **Features.** Of TS 29.574 Table 5.1.8-1 the DCCF has `TerminationCause`: the end of a data subscription then has `termCause` `OTHER`. It has `SubscriptionTransfer` as the target of a transfer. The answer has the common features in `suppFeat`.
- **Data sources.** `anaSub` is collected from an NWDAF, `dataSub.amfDataSub` from an AMF and `dataSub.smfDataSub` from an SMF, each in the form of its own service (#2900). `targetNfId` names the source. Without it, the source is the NWDAF that registered the same analytics in a collection profile, else the only NF of that type at the NRF, else any member of `targetNfSetId`.
- **Sharing.** Consumers share a producer subscription only when the whole data specification is equal: events, target UE, filters, thresholds and reporting (#2898). The order of the attributes and the consumer's callback do not count.
- **Requests that end by themselves (#3280).** A request with `maxReportNbr`, `maxReports`, `monDur`, `expiry` or a one-time report is never shared: it has a producer subscription of its own.
- **Reports at once (#3320).** A request with `immRep`, `ImmeRep` or `immediateFlag` is not shared either. The reports in the answer of the source are in the answer to the POST or PUT: `anaSub.eventNotifications` of an NWDAF, `dataSub.smfDataSub.eventNotifs` of an SMF. The subscription of an AMF has no attribute for them, so they come as a notification.
- **Time window (#2905).** Data is sent from `timePeriod.startTime` until `stopTime`. Within five seconds after the end the consumer gets a notification with `terminationReq`, the subscription is removed, and its producer subscription is deleted when no other consumer uses it. A window that starts more than a minute in the past is answered 501, as there is no source of old data.
- **Not supported (#2905).** `formatInstruct`, `procInstructs`, `notifEndpoints`, `adrfId`, `ardfSetId` (the spelling of TS 29.574), `storeInd` and `storeHandl` are answered 501 with the name of the attribute. A `notifFlag` other than `ACTIVATE` is answered 403 `MUTING_INSTR_NOT_ACCEPTED`, as the DCCF stores no notifications.
- **Transfer of a data subscription (TS 29.574 §4.2.2.6, #3321).** Another DCCF can hand the data subscription of its consumer to this one with `POST /transfer-data-sub`. This DCCF does not hand over its own subscriptions.
  - Only an NF of the type DCCF can do so; others get 403. The request is checked as a subscribe request is, but its time window may have started long ago. The answer has `newSubscriptionUri` and the common features. First reports of the source go to the consumer.
  - The request does not name the consumer. So the subscription belongs to the first NF that updates or deletes it. That NF needs a verified access token and must not be a DCCF, and an update that is refused does not count. All others get 403 from then on.
  - Until then the DCCF that transferred it can delete it, and no other DCCF. The log lines do not show the ID of a subscription, as its URI is all that the consumer has to show.
  - A transferred subscription that nobody uses ends as every other one: with its `timePeriod`, or when the consumer answers a notification with 404. Without a `timePeriod`, and with a consumer that accepts the notifications, it does not end by itself.
- **Refusals.** A subscription is answered 201 once the source has accepted it (#2899). Otherwise it is not kept: 400 `SUBSCRIPTION_CANNOT_BE_SERVED` for a source that is not registered, has no event exposure or cannot be chosen, and for a subscription without an event, 501 for a kind of source the DCCF does not collect from, 502 when the source or the NRF refuses or does not answer. An update that is refused leaves the subscription as it was (#2902).
- **Producer notifications carry a token (#1518).** Each producer subscription the DCCF creates hands the producer `notificationURI` `{apiRoot}/ndccf-datamanagement/v1/notify/dccf-data-notify/{token}`, with a token minted for that subscription. A notification on any other token, or on the token-less `/ndccf-datamanagement/v1/notify` of earlier builds, is answered 404 and nothing is fanned out. One on a held token reaches only that producer subscription's consumers whose events match it. On an OAuth2-required listener the route is admitted without a bearer only on a held token plus a verified mutual-TLS certificate naming the producer NF instance the subscription was created on (a notification carries no access token, TS 33.501 §13.4.1); without such a certificate it stays on the bearer.
- **Fan-out is fire-and-forget.** An accepted notification returns 204 immediately; the body is then POSTed asynchronously (one spawned task per target). Delivery failures are only logged (`warn`) and never retried; a consumer that answers 404 has its subscription removed (TS 29.500 §6.2.3).
- **NRF registration is best-effort, no retry.** At startup the DCCF `PUT`s an NFProfile (`nfType: DCCF`, `heartBeatTimer: 10`, both services when coordination is on) to `/nnrf-nfm/v1/nf-instances/{id}`. On failure it logs a warning and keeps serving without NRF. On success it spawns a heartbeat worker every **5 s** that PATCHes a real `/load` gauge — the active subscription count saturated at 100 (TS 29.510 §5.2.2.3.2 per code comment; "honest subscription-count proxy — no fabricated CPU numbers").
- **User consent (#2906).** `dccf.user_consent.required` in the YAML file, default `false`: data about users is collected without asking for their consent, which is for networks where local policy does not require it. Another value than a boolean fails startup. With `true` (TS 23.288 §6.2.6.3.2):
  - The DCCF reads the consent of each SUPI and GPSI in a request with `Nudm_SDM_Get` from a UDM that the NRF knows, for all of `dataCollectPurposes`, and subscribes to changes. The attribute is then needed (400 without it).
  - Users of a list who did not agree are left out, and so is an event subscription whose target has no other user. If no user is left, or the UDM does not answer, the request is refused with 403 `USER_CONSENT_NOT_GRANTED`, and no source is asked.
  - `checkedConsentInd` true counts when the consumer is a verified NWDAF. The DCCF does not check then.
  - At an AMF or SMF nothing looks at the consent, so a request there is only served when its target is a SUPI or GPSI. Any other target, also beside one, is refused with 501. At an NWDAF it is accepted, as the NWDAF has to check it itself.
  - When a user takes the consent back, the subscriptions with that user end: the consumer gets `terminationReq`, with `termCause` `USER_CONSENT_REVOKED` and the purposes if it supports TerminationCause. It can subscribe again for the others.
  - Subscriptions in a state file from before the setting was on end at the start.
- **Restart (#2903).** With `--state-file` the DCCF writes its subscriptions, those at the producers with their callback tokens, and the collection profiles on each change, and restores them at the start. The file has tokens and subscriber identifiers: it is written with mode 0600, and belongs on a volume that only the DCCF reads. A failed write is tried again every five seconds. A file that cannot be read, or that another version wrote, fails startup and is left as it is.
  - The producers send to the address they were given. When the DCCF starts at another one, or without coordination, it ends the stored subscriptions as below. So give `--sbi-advertise` a name that stays, such as that of a Service.
  - Without a state file a planned shutdown (SIGTERM) sends each consumer a notification with `terminationReq` and deletes the subscriptions at the producers, in five seconds at most. After a crash they stay at the producers, as nothing knows them any more.
- **OAuth2 is inbound-only in practice.** With enforcement on, the server rejects missing or wrong-audience Bearer tokens with 401 before the handler runs (covered by in-crate tests). An outbound `OAuth2Client` is also installed, but no outbound call in this binary actually attaches a token — the accessor is marked `#[allow(dead_code)]` and the fan-out client never invokes `with_oauth2`.
