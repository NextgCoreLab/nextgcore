# TSCTSF Configuration

The TSCTSF (Time Sensitive Communication and Time Synchronization Function,
`nextgcore-tsctsf`) is the 5GC entity that exposes time-synchronisation and
time-sensitive-communication services to an AF or NEF, per TS 23.501 §5.27–§5.28
and TS 23.502 §5.2.27 (as cited in the daemon's source comments). It registers with
the NRF as `nfType: TSCTSF` and serves all three services TS 23.501
Table 7.2.26-1 mandates.

> **Honesty note — read this before deploying it.** The TSCTSF's **control plane**
> is complete; its **actuation** is off by default and reaches the PCF only (see
> [Actuation](#actuation-284--off-by-default)). With it off, an AF that gets a `201`
> here has had its request *recorded*, not *actuated*. The UPF's `tsn_bridge`
> scaffolding is never driven, so (g)PTP domains are not distributed and DS-TT/NW-TT
> ports are not managed.
>
> Separately: `TS29565_Ntsctsf_*.yaml` is **not** vendored in this repo, so the
> resource paths and JSON member names below are derived from the Stage-2 parameter
> names in TS 23.502 §5.2.27, **not** verified against the Stage-3 schema. Treat the
> spellings as this project's own until the yaml lands.

## Service surface

### `Ntsctsf_TimeSynchronization` (TS 23.502 §5.2.27.2)

| Operation | Route |
|---|---|
| ConfigCreate | `POST /ntsctsf-time-synchronization/v1/configuration` → 201 + `Location` + `configId` |
| (read) | `GET /ntsctsf-time-synchronization/v1/configuration/{configId}` → 200/404 |
| ConfigUpdate (merge) | `PATCH /…/configuration/{configId}` → 200/404 |
| ConfigUpdate (replace) | `PUT /…/configuration/{configId}` → 200/404 |
| ConfigDelete | `DELETE /…/configuration/{configId}` → 204/404 |
| CapsSubscribe | `POST /ntsctsf-time-synchronization/v1/subscriptions` → 201 + the minted Subscription Correlation ID |
| (read) | `GET /…/subscriptions/{subscriptionId}` → 200/404 |
| CapsUnsubscribe | `DELETE /…/subscriptions/{subscriptionId}` → 204/404 |
| ConfigUpdateNotify | outbound POST to the configuration's `notificationTargetAddr` on a change |
| CapsNotify | outbound POST to every capability subscriber on a capability change |

**PATCH merges, PUT replaces, and the difference is deliberate.** §5.2.27.2.3's only
required input is the PTP instance reference and every parameter is optional, which
is merge semantics — a body carrying only `gmEnable` means "change the grandmaster
flag", not "clear everything else". PUT is offered for a consumer that wants to state
the whole configuration. A merge that would leave the configuration invalid (e.g.
blanking `notificationTargetAddr`) is refused, because that configuration could never
notify again.

**A refused update changes nothing (#3123).** This holds for all three services. The
update is made on a copy, checked as a create is, and stored only when it is valid.

**SUPI add/remove lists apply in that order**, so a SUPI in both is removed: a
consumer asking for both cannot have meant "keep".

### `Ntsctsf_ASTI` (TS 23.502 §5.2.27.4)

`POST` / `GET` / `PATCH` / `PUT` / `DELETE` on
`/ntsctsf-asti/v1/configurations[/{configId}]`, with an outbound UpdateNotify when a
notification target was registered. An AF identifier **and** a target (one of `supi`,
`gpsi`, `externalGroupId`, `internalGroupId`) are both required: a configuration with
no target would activate time distribution for nobody.

### `Ntsctsf_QoSandTSCAssistance` (TS 23.502 §5.2.27.3)

`POST` / `GET` / `PATCH` / `PUT` / `DELETE` on
`/ntsctsf-qos-tsctsf/v1/tsc-qos-requests[/{transactionRefId}]`, plus
Subscribe/Unsubscribe on `/ntsctsf-qos-tsctsf/v1/subscriptions`, with an outbound
Notify on an Update of a transaction. Who is notified follows who may read the session
([Resources are bound to the NF that created them](overview.md#resources-are-bound-to-the-nf-that-created-them-1809-1865-1937)):

- A subscription **with** a `transactionRefId` covers that transaction. Subscribing to one
  the caller may not read is answered as a read of it is, `404` when it does not exist and
  `403` when another consumer created it, and nothing is stored.
- A subscription **without** a `transactionRefId` covers the sessions of the consumer that
  subscribed, not those of other consumers.
- The session's owner and the subscription's are compared again when a notification is sent.
- A session or subscription made with no verified identity has no owner. Under `dev` an
  ownerless session is notified to every matching subscriber, as anyone may read it, and an
  ownerless subscription gets ownerless sessions only. Under `production` neither can be
  created, and an ownerless session is notified to nobody.

### Administrative route (not a 3GPP service operation)

`POST /ntsctsf-time-synchronization/v1/admin/capability-change` fans a capability
change out to every `CapsSubscribe` subscriber and answers `200 {"notified": N}`.
Since #1971 it is served **only on the loopback admin listener** (`--admin-port`,
`--admin-addr`, which must be a loopback address or startup fails), never on the SBI,
where it answers 404. Any NF that passed the SBI gate could otherwise push a
CapsNotify with arbitrary content to every subscriber. With no `--admin-port` there
is no admin listener at all.

It exists because the 5GS capability change that would trigger `CapsNotify` has **no
in-tree source** — reporting one needs the capability leg tracked in #284 — and
without a trigger the notify path would be unreachable in principle. It answers a
count rather than 204 so an operator can tell "notified nobody because nobody
subscribed" from "notified nobody because the fan-out is broken". Expect it to be
removed or relabelled when #284 lands.

## Request validation

Bodies are deserialised into typed IEs, so a malformed configuration is refused at
ingress rather than stored verbatim. The TS 29.500 §5.2.7.2 causes are kept distinct,
because the distinction tells a consumer whether its JSON is malformed or merely
incomplete — two different fixes on its side:

| Cause | When | Detail |
|---|---|---|
| `MANDATORY_IE_MISSING` | a required member is absent **or present-but-empty** | names the member |
| `MANDATORY_IE_INCORRECT` | a member is out of range (e.g. `timeDomain > 255`) | names the member |
| `OPTIONAL_IE_INCORRECT` | a member of an update has the wrong type or does not fit, e.g. a `periodicity` above 32 bits (#3123) | names the member |
| `INVALID_MSG_FORMAT` | the body is not JSON, not an object, or a member has the wrong **type** | the serde error |

Present-but-empty is refused alongside absent because serde accepts `""` for a
`String`, and an empty `notificationTargetAddr` is exactly the un-notifiable state the
validation exists to prevent.

`INVALID_MSG_FORMAT` replaced a previous bespoke `INVALID_JSON` cause, which was this
NF's own invention rather than a name a conformant consumer knows.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-tsctsf/src/main.rs`:

| Flag | Default | Description |
|---|---|---|
| `-c, --config` | `/etc/nextgcore/tsctsf.yaml` | Config file path. |
| `-l, --log-file` | unset | Accepted, without effect: logs go to stderr. |
| `-e, --log-level` | `info` | Log level. |
| `-m, --no-color` | off | Accepted, without effect. `RUST_LOG_STYLE=never` turns the colours off. |
| `--sbi-addr` | `127.0.0.1` (loopback, #1308) | SBI bind address. |
| `--sbi-advertise` | unset | The host registered with the NRF (#1322). Then `NEXTGCORE_SBI_ADVERTISE`, then `--sbi-addr` when it is not a wildcard; with neither, NRF registration is skipped and logged. |
| `--sbi-port` | `7819` | SBI port. |
| `--tls`, `--tls-cert`, `--tls-key` | off / unset | TLS for the SBI server. |
| `--nrf-uri` | `http://127.0.0.1:7777` | NRF location for registration and the OAuth2 JWKS. |
| `--admin-port` | unset | Port of the admin listener serving `admin/capability-change` (#1971). Unset: no admin listener. |
| `--admin-addr` | `127.0.0.1` | Address of the admin listener; anything but loopback refuses to start (#1971). |
| `--nf-instance-id` | generated UUID | NF Instance ID. |
| `--max-configs` | `4096` | Capacity cap, applied **per collection** (configurations, capability subscriptions, ASTI configurations, QoS/TSC sessions and their subscriptions). Exhaustion answers `507`. One consumer with a verified identity can have a quarter of the subscriptions of a collection; beyond that `507` with the cause `MAX_SUBSCRIPTIONS_PER_CONSUMER_REACHED` (#3127). |

## Behavior notes

- **Resources are bound to their creator (#1865, #1937).** Time-sync configurations, ASTI configurations, QoS/TSC sessions and both kinds of subscription record the verified identity of the AF/NEF that created them (`nextgcore_sbi::owner_binding`: client certificate unless it names a relay, else token `sub`; the two must agree). GET, PATCH, PUT and DELETE by anyone else are refused 403 before anything is read or changed. Under the `production` SBI profile an anonymous create is refused.

- **All three services are advertised to the NRF.** The NFProfile lists
  `ntsctsf-time-synchronization`, `ntsctsf-asti` and `ntsctsf-qos-tsctsf`, so the
  profile and the router change together — advertising one while serving three makes
  the other two undiscoverable, and advertising services that are not served would be
  worse.
- **All state is in-memory** (`RwLock<HashMap<..>>`), matching the other small NFs.
  There is no state file, so every configuration and subscription is lost on restart.
- **Resource ids are minted by the server, never taken from the request.** A
  consumer-supplied `subscriptionId` would let one AF address another's subscription
  resource.
- **Unmodelled optional members survive a round trip.** A configuration is stored
  both as typed IEs and as the body it arrived in, and a GET or an update response
  overlays the typed members on the original — so a parameter this build does not
  model is returned rather than silently dropped.
- **Notifications are best-effort.** A failed notification is logged and never
  propagated to the consumer whose request triggered it: letting an unreachable AF
  fail the operation that changed the configuration would be a worse outcome than a
  missed notification. A notification target with no usable host is refused rather
  than guessed at, because notifying the wrong node is worse than not notifying.
- **The answer does not wait for notifications (#3127).** Each target has a queue of
  its own, sent in order, and at most 32 requests are under way for all of them. A
  target that did not answer three times in a row (2 s to connect, 3 s for the answer)
  gets nothing for 60 s: what is due to it in that time is dropped, not sent later. At
  most 1024 notifications wait for one target, and the oldest is dropped beyond it.
  The `notified` count of the administrative route is of those queued.
- **A target is logged without its path (#3128)**, because a consumer can have a secret
  token there.
- **OAuth2** producer enforcement mirrors dccfd: enable with
  `NEXTGCORE_SBI_OAUTH2_REQUIRE=1` or `tsctsf.sbi.oauth2.require: true`; tokens are
  verified against the NRF JWKS with audience `TSCTSF`.
  The outbound token client is installed under the knob or the `production` SBI
  profile (#1665).
- **Environment variables:** `NEXTGCORE_SBI_OAUTH2_REQUIRE`, `TSCTSF_ACTUATION`,
  `PCF_URI` and `OTEL_EXPORTER_OTLP_ENDPOINT` (no effect: no exporter is built in).

## Actuation (#284) — off by default

Before #284 a stored configuration did **nothing**: no PCF was contacted, no
port-management information was derived, and the UPF's `tsn_bridge` was never
touched. With `TSCTSF_ACTUATION=1` the TSCTSF now derives and authorises.

| Variable | Default | Effect |
|---|---|---|
| `TSCTSF_ACTUATION` | unset (off) | `1`/`true`/`yes`/`on` enables actuation. A **runtime** switch rather than a cargo feature, so CI compiles and exercises both states. |
| `PCF_URI` | unset | The serving PCF, e.g. `http://pcf:7777`. Unset falls back to NRF discovery (`target-nf-type=PCF&requester-nf-type=TSCTSF`), taking the `npcf-policyauthorization` service's own endpoint rather than the profile's first service. |

**What happens with the switch on.** A time-synchronization or QoS/TSC create
issues `Npcf_PolicyAuthorization_Create` (`POST
/npcf-policyauthorization/v1/app-sessions`) and records the `appSessionId` from the
response `Location`; the matching delete issues `POST
.../app-sessions/{appSessionId}/delete` (TS 29.514 §4.2.5 — a custom operation, not
an HTTP DELETE). A time-sync body carries the derived containers:
`tsnBridgeManCont` (the UMIC), `tsnPortManContDstt` and `tsnPortManContNwtts`. A
QoS/TSC body carries one media component with `tscaiInputUl`/`tscaiInputDl` and
`tscaiTimeDom`. Its flow descriptions are the `medSubComps`, with `fNum` from 1, and
`extAppId` is the `afAppId` (#3125).

**An update reaches the PCF before it is stored (#3124, TS 23.502 §4.15.6.6a).** It is
an `Npcf_PolicyAuthorization_Update` (`PATCH .../app-sessions/{appSessionId}`), or a
create when there is no app session or the PCF does not know it any more. What an
update cannot change, such as the UE address or the notification target, takes a new app
session, and the old one is deleted after that. When the PCF does not take it, the old
values stay, nobody is notified, and the consumer gets:

| The PCF | Answer to the update |
|---|---|
| answered 400 or 403 | the same status, with the PCF's cause |
| answered another error | `500` |
| is not known or did not answer | `504`, `TARGET_NF_NOT_REACHABLE` |

A *create* that the PCF does not take is still stored and answered with 201, as before,
and the failure is logged.

**A time-sync create needs a UE address that TS 23.502 does not require.**
TS 29.514's `AppSessionContextReqData` requires `oneOf [ueIpv4, ueIpv6, ueMac]`,
and a §5.2.27.2.2 time-synchronization configuration's mandatory inputs are SUPIs
and a `upNodeId` — no UE address. So the configuration accepts optional `ueMac`,
`ueIpv4` and `ueIpv6` members (`ueMac` first: a DS-TT behind an Ethernet PDU
session has one, the TS 23.501 §5.28 case), and with none of them present the
actuation is **declined with the reason logged at warn** rather than a body being
sent that violates the schema. The 201 and the stored record are unaffected either
way. A QoS/TSC session that names its UE only by GPSI or group is declined in the same
way, and so is one without a `notificationTargetAddr`: `notifUri` is a required URI at
the PCF (#3126).

**Clock-quality criteria that can never be met are declined.** The derivation
statically checks the stated criteria against what IEEE 1588-2019 can report — a
`clockClass` outside Table 4's specified set `{6,7,13,14,52,58,187,193,248,255}`, a
`clockAccuracy` outside the Table 5 enumeration `0x20..=0x31` (or `0xFE` unknown),
or a `synchronizationState` outside `{SYNCHRONIZED, NOT_SYNCHRONIZED}`. Every
failing criterion is reported, not just the first. Authorising such a configuration
would commit the TSCTSF to a service it cannot deliver.

**`CapsNotify` now has an in-tree source.** The derived capability set (time
domains, PTP profiles, grandmaster capability, and a count of configurations with
unmeetable criteria) is recomputed on every configuration change, and the
notification fires only when the set actually **differs** — a create that changes
nothing must not wake every subscriber.
`POST /ntsctsf-time-synchronization/v1/admin/capability-change` is retained as a
**test-only shim** and is documented as such in the code: it is not a capability
source and anything relying on it in a deployment is relying on a shim.

**A Delete the PCF never accepts is not forgotten (#1754, #1817).** A refused or
undelivered Delete keeps the `appSessionId` and is retried 5 times (1, 2, 4, 8,
16 s). After that it is parked and retried every 30 s (one pass sends for at most
30 s) until the PCF answers 2xx or 404. At most 4096 are parked, and one more evicts (and forgets) the oldest, logged
at error. The `nextgcore_tsctsf_pcf_app_session_deletes_pending` gauge and
`..._delete_reconciled_total{result}` counter are on `/metrics`
(`NEXTGCORE_METRICS_BIND`, loopback by default, : `TSCTSF_METRICS_PORT`, 9090). The
set is in memory and does not survive a restart.

**Limits worth knowing:**

- **The UPF's `tsn_bridge` is still `None`.** Driving it needs the N4 leg — a PFCP
  TSC container codec, an `smfd` path that carries it, and a `upfd` consumer.
  `nextgcore-pfcp` has the IE type constants (`CreateBridgeInfoForTsc` 194,
  `TscManagementInformationSmr` 199 …) with **zero users** and no container codec,
  and the `tscu` UP-function-feature bit is encoded and decoded but never acted on.
  Tracked separately; #284's own suggested approach makes this piece meaningful
  only once that codec exists.
- **The PMIC/UMIC octet strings are this build's own TLV encoding** of the managed
  objects a configuration determines, not the IEEE 802.1Q clause 12 encoding —
  there is no 802.1Q managed-object codec in this tree. The derivation (which
  objects, per port, per side) is the specified and tested part.
- **The derived capability set is not a 5GS capability report.** The gNB and UPF do
  not report their (g)PTP capability into this tree at all. This reports what the
  TSCTSF has been asked to support and can derive.
- **The notification URI given to the PCF is the AF's own.** The TSCTSF serves no
  TSC-notification receiving route, and pointing the PCF at a 404 would be worse
  than pointing it at the consumer that asked.
- **`suppFeat` is `"0"`.** This consumer negotiates no optional TS 29.514 feature;
  claiming one it does not implement would make the PCF send responses it cannot
  read.
