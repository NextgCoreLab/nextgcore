# NEF Configuration

The NEF (Network Exposure Function, `nextgcore-nefd`, TS 23.501 §6.2.5) exposes 5GC events to external Application Functions (AFs) and translates their northbound requests into internal service calls. It serves:

- **Monitoring Event** (TS 29.122 §5.3): `POST /3gpp-monitoring-event/v1/{scsAsId}/subscriptions` and `DELETE .../subscriptions/{subscriptionId}`. A create becomes a subscription at the UDM (`Nudm_EE`, TS 29.503). The UDM subscribes at the AMF that serves the UE, and at the next one when the UE changes to it; the AMF reports to the NEF (#3023, TS 23.502 §4.15.3.2.3). A `monitoringType` other than `LOCATION_REPORTING`, `UE_REACHABILITY` and `LOSS_OF_CONNECTIVITY` gets 500 `EVENT_UNSUPPORTED`. An AF that sends `supportedFeatures` without the feature of its event gets 400 `EVENT_FEATURE_MISMATCH` (§4.4.2.2.1); one that sends no `supportedFeatures` is served.
- **Device Triggering** (TS 29.122 §5.7): `GET/POST /3gpp-device-triggering/v1/{scsAsId}/transactions` and `GET/PUT/PATCH/DELETE .../transactions/{transactionId}`. Every verb requires a verified SCS/AS identity (mTLS certificate or OAuth2 token), and `{scsAsId}` must be that identity. Otherwise the answer is 403, and an anonymous caller gets 403 too. A transaction is visible and changeable only by the SCS/AS that created it; anyone else gets 404 (#2276). A create or replace that lacks one of TS 29.122 Table 5.7.2.1.2-1's mandatory members (`validityPeriod`, `priority`, `applicationPortId`, `triggerPayload`, `notificationDestination`, and one of `externalId` or `msisdn`), or carries one of the wrong type, gets 400. Its ProblemDetails `invalidParams` names each such member. `priority` must be `NO_PRIORITY` or `PRIORITY` (Table 5.7.2.2.4-1). A transaction persisted before #2276 has no verified owner, and no caller can read, change or delete it, its own `{scsAsId}` included. The NEF logs how many such transactions it loaded; the operator removes them from the state file. Deviation: no trigger is delivered. TS 29.122 §4.4.6 and TS 23.502 §4.13.2.2 deliver it over SMS (Tsp/T4, or the UDM and SMS-SC in the 5GS), and this tree has no SMS delivery leg. The transaction is stored, `deliveryResult` is `UNKNOWN`, and no delivery report is sent.
- **`Nnef_EventExposure`** (TS 29.591 §5.1), for other NFs: `POST /nnef-eventexposure/v1/subscriptions` and `GET/PUT/DELETE .../subscriptions/{subscriptionId}` with the names of the OpenAPI file (#3019), see [below](#nnef_eventexposure). The producers notify `POST /nnef-eventexposure/v1/notify/{subId}/...`, and the NEF forwards that in the shape of the API the consumer subscribed on (#2154): a TS 29.122 MonitoringNotification for T8, a TS 29.591 `NefEventExposureNotif` here.

It registers with the NRF as `nfType: NEF` advertising `nnef-eventexposure` (for `[AF, AMF, UDM, SCP]`) and, since #2271, `nnef-ueid` (for `[GMLC, LMF]`), with profile-level `allowedNfTypes` `[AF, AMF, UDM, SCP, UCMF, GMLC, LMF]`. UCMF was added in #2141: the UCMF discovers the NEF to verify a NEF provisioner's NF type, and the NRF hides a profile from a requester that list leaves out. The NRF grants a NEF service token only to a type both the profile and the service list (#2160), so the UCMF gets none, and only the GMLC and the LMF get `nnef-ueid`. PFD management, traffic influence and parameter provision are out of scope (`src/bins/nextgcore-nefd/src/main.rs` module docs).

No compose file, k8s manifest or Helm chart in this repo runs `nefd`, and no `nef.yaml` is shipped.

> **Honesty note:** NEF behavior is validated by this project's own unit tests, not by an end-to-end deployment or third-party certification. The northbound security rules (SUPI never sent to an AF, one UE per monitoring request, opt-in caller authentication) are described in [Configuration Overview → NEF northbound exposure](./overview.md#nef-northbound-exposure-issue-110).

## YAML parameters

The daemon reads these knobs from the file, through untyped `serde_yaml::Value` probes:

| Parameter | Type | Default | Description |
|---|---|---|---|
| `<section>.sbi.oauth2.require` | bool | `false` | Require an OAuth2 token with audience `NEF` on every northbound route. The scope to request is in "Access token scopes" below. Root-key agnostic: true if any top-level section sets it. `NEXTGCORE_SBI_OAUTH2_REQUIRE` overrides it. |
| `nef.af_policy` | list | not set | Which AF may monitor which subscriber, for which events. Not set: the `production` SBI profile refuses every monitoring request, `dev` admits them all, each with a warning at startup. A malformed list fails startup. See "AF policy" below. |
| `nef.af_qos` | list | not set | Which AF may ask for which QoS on the IP flows of a UE. Not set: every such request is refused, in every SBI profile. A malformed list fails startup. See "AF sessions with QoS" below. |
| `nef.cell_location_afs` | list of strings | `[]` | #2323: the AFs that may have cell-level location reports, by the identity this NEF verifies (the `sub` of a verified access token, presented or required, or the client certificate's NF instance under `--verify-client`; never the `{scsAsId}` path segment). Empty: no AF gets more than TA changes. Anything but a list of non-empty strings fails startup. See "Location accuracy" below. |
| `nef.udm_restoration` | object | see [Restoration at the UDM](#restoration-at-the-udm) | How fast the subscriptions are made again at the UDM after a data loss (#3628). An unknown key, or a value that cannot work, stops the start. |
| `nef.user_consent.required` | bool | `false` | #3600: a T8 `LOCATION_REPORTING` subscription needs the consent of the user. For networks where regulation or local policy asks for it (TS 33.501 Annex V). Needs `--nrf-uri`. Anything but a boolean fails startup. See "User consent" below. |
| `nef.af_notify.ca_cert` | path | the public CAs | PEM file with the CAs that the certificate of an AF is verified against when a T8 notification goes to its `https` `notificationDestination`. The SBI's own CA is not used for AFs. |
| `nef.af_notify.client_cert`, `nef.af_notify.client_key` | path | none | The certificate and key this NEF shows to an AF that asks for one. Both or neither. A file of `nef.af_notify` that cannot be read fails startup. |

Everything else is configured by flags.

## Command-line flags

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/nef.yaml` | Configuration file path. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-l, --log-file` | path | unset | Deprecated, no effect: the log goes to stderr. A warning at the start says so. |
| `-m, --no-color` | flag | off | Disable color output, also when `RUST_LOG_STYLE` asks for it. |
| `--sbi-addr` / `--sbi-port` | string / u16 | `127.0.0.1` (loopback, #1308) / `7817` | SBI bind address and port. |
| `--sbi-advertise` | string | unset | The host in the NRF NFProfile and the default `--notify-base` (#1322). Then `NEXTGCORE_SBI_ADVERTISE`, then `--sbi-addr` when it is not a wildcard. A wildcard is never advertised. |
| `--tls`, `--tls-cert`, `--tls-key` | flag, path, path | off | TLS on the SBI listener. |
| `--bsf-uri` | URI | unset | The BSF, which knows the PCF of a UE address. Needed for AF sessions with QoS (#3025). |
| `--verify-client` | flag | off | Require and verify a client certificate (needs `--tls`; without it startup fails). The certificate's URI SAN becomes the caller identity that subscription ownership is keyed to, by the shared `owner_binding` rule (#2132). An SCP or SEPP certificate is never the caller; the relayed access token's `sub` is. Presented with no verified token, for example with `--verify-client` but no OAuth2 enforcement, a relay certificate is refused 403 rather than treated as anonymous. A certificate and a token that name different NF instances are refused 403. Identity is checked before validation, before any southbound UDM lookup and before any subscription lookup. Under the `production` SBI profile, a certificate that names no NF type (RFC 9310) is no identity on its own. |
| `--verify-client-cacert` | path | SBI layer default | CA bundle for `--verify-client`. |
| `--nrf-uri` | string | `http://127.0.0.1:7777` | NRF base URI. |
| `--nf-instance-id` | string | generated | NF Instance ID (otherwise `NEXTGCORE_NF_INSTANCE_ID` / `NEXTGCORE_NEF_INSTANCE_ID`, then a UUID). |
| `--amf-uri` | string | unset | For a network with one AMF: `LOCATION_REPORTING` and `UE_REACHABILITY` are subscribed directly at this AMF (`Namf_EventExposure`), and a UE at another AMF is not reported. Leave it unset otherwise (#3023). |
| `--udm-uri` | string | unset | The UDM of a network that has one: base URI for `Nudm_EE`, where every monitoring type is subscribed. Unset: a UDM that serves the subscriber, from the NRF (#3548). While the NRF knows no UDM, a subscription is stored and its southbound leg is deferred. When it knows only UDMs for other subscribers, the request gets 503. |
| `--udm-sdm-uri` | string | `--udm-uri` | UDM used to resolve an AF-supplied GPSI (`msisdn`/`externalId`) to a SUPI via `id-translation-result`. With neither set, a UDM that serves the GPSI, from the NRF (#3548). A GPSI that cannot be resolved is refused with 404. |
| `--udr-uri` | string | unset | #2260: UDR where AF-provisioned Ranging/SL UE ID mappings are stored (`3gpp-ueid/v1/{afId}/pp`, TS 29.522 §4.4.32.4, into TS 29.519 `application-data/ueid-mappings`), and (#2271) where Nnef_UEId mapping retrieval reads them. Unset: the UDR with the mappings, from the NRF (#3548), see [below](#the-udr-of-the-mappings-3548). |
| `--notify-base` | string | `{scheme of the listener}://{advertised host}:{sbi-port}` | Externally routable base of the notification callback handed to AMF/UDM. One naming no host or a wildcard host is refused. With a wildcard `--sbi-addr`, nothing to advertise and no `--notify-base`, nefd refuses to start (#1322). |
| `--max-subscriptions` | usize | `4096` | Maximum stored northbound monitoring subscriptions. |
| `--max-transactions` | usize | `4096` | Maximum stored device-triggering transactions. |
| `--state-file` | path | unset | JSON snapshot of monitoring subscriptions and device-triggering transactions. Falls back to `NEXTGCORE_NEF_STATE_FILE`; an empty value is unset. An unreadable snapshot fails startup. |

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `NEXTGCORE_NEF_STATE_FILE` | unset | Snapshot file when `--state-file` is absent. |
| `NEF_METRICS_PORT` | `9090` | Port of `/metrics`, at the host in `NEXTGCORE_METRICS_BIND`. Only with the demo D445A (cargo feature `demo-d445a-fl-t8`) on. |
| `NEXTGCORE_SBI_OAUTH2_REQUIRE` | unset | Overrides the YAML OAuth2 knob. |
| `NEF_RECONCILE_INTERVAL_SECS` | `30` | How often deferred southbound legs are retried. |
| `NEF_PENDING_LEG_DEADLINE_SECS` | `300` | How long a deferred southbound leg is retried before it expires and is removed (#111). |
| `NEF_SOUTHBOUND_LIFETIME_SECS` | `3600` | Expiry asked for on every southbound subscription, and granted again by each refresh (minimum 60, and at least four `NEF_RECONCILE_INTERVAL_SECS` ticks) (#2102). |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | none | No effect: no exporter is built in (#2932). |

## Behavior notes

- **Notifications to an AF are tried again (#2638).** Those of one subscription are sent one after the other. After no answer, 429, 500, 502, 503 or 504 the NEF tries again, up to five times over about 15 seconds, or after the AF's `Retry-After` of at most 60 seconds. An AF may get a notification twice, when its answer was lost. At most 32 wait for one subscription; the oldest goes first. What waits is not sent when the subscription is deleted or expires, except after its last report. `nef_af_notifications_given_up_total` and a warning count what was not delivered. Nothing is kept over a restart.
- **Southbound is best-effort.** With no producer URI, or an unreachable producer, the northbound subscription is still created and the southbound leg is retried by the reconciler until `NEF_PENDING_LEG_DEADLINE_SECS`.
- **Cancellation-safe create and delete (#1877).** A monitoring-subscription create runs on its own task, so an AF that goes away while the producer's subscribe is out cannot leave a producer subscription recorded nowhere. A 201 the AF never read is removed together with its producer leg. A delete removes the record first, then sends the producer DELETE on its own task.
- **Producer unsubscribes are retried (#1877).** A southbound DELETE that fails (no answer, a non-2xx other than 404) is parked and retried every 30 s at the producer the subscription was made at (the URI configured at the time, for a subscription recorded before #1877), until the producer answers 2xx or 404. Within a pass, a producer that fails once is not tried again, and a tried unsubscribe goes to the back of the queue, so a blackholed producer cannot starve the others. Across passes, a failing producer backs off: 30 s after its first failure, doubled after each further one up to 10 min, and cleared by a delivery. A producer with nothing left parked is forgotten, so one that never comes back does not stay tracked (#1994). So a dead producer costs one request timeout per backoff period rather than one per pass. One parked for 24 h is given up and counted `expired`. At most 4096 are kept, and the oldest by park time, wherever rotation has put it, is evicted and counted `abandoned`. With a state file (#2086), the unsubscribes still owed are written to the same snapshot as the subscriptions. One is recorded before the removal of its subscription is persisted and before its DELETE is sent, and it leaves the snapshot once delivered. So a restart retries every unsubscribe the NEF owes, and its 24 h counts from the restart. Without a state file, nothing is kept across a restart. Metrics `nef_southbound_unsubscribes_pending`, `nef_southbound_unsubscribes_parked_total{producer}` and `nef_southbound_unsubscribes_reconciled_total{result}` are served on `/metrics` in a demo build, and are otherwise read in-process.
- **Southbound subscriptions expire unless refreshed (#2102).** Every AMF Namf_EventExposure or UDM Nudm_EE subscribe asks for an expiry `NEF_SOUTHBOUND_LIFETIME_SECS` ahead: `subscription.options.expiry`, or `reportingOptions.expiry` for the UDM. The NEF records the expiry the producer confirms. On every reconcile tick, on a task of its own, it refreshes a leg once half its lifetime or less is left. Legs are refreshed per producer, up to 8 producers at once. A producer that fails a refresh is not tried again that pass, so a dead producer costs one request timeout per tick and other producers' legs are still refreshed (#2128). The modifications are `replace /options/expiry` at the AMF, and `add /reportingOptions/expiry` at the UDM: the member, so the UDM's other `reportingOptions` members are kept (RFC 6902 `add` on `/reportingOptions` replaces the object). A leg made before #2102 has no `reportingOptions` and gets the whole object (#2133). If a refresh is answered 404, or the expiry passes before a refresh gets through, the subscription is removed. In the second case its DELETE is also sent. **The AF is told (#2133):** whenever the NEF removes a subscription on its own initiative (here, or a deferred leg past `NEF_PENDING_LEG_DEADLINE_SECS`), it sends the AF a MonitoringNotification naming the subscription with `cancelInd: true` and no reports (TS 29.122). Best effort, like every AF notification. A DELETE the AF asked for is not notified. TS 29.591 defines no such indication for a Nnef_EventExposure consumer, so one is sent nothing (#2154). **Upgrade order (#2154): upgrade udmd before nefd.** A udmd from before #2133 accepts only top-level patch paths and answers `add /reportingOptions/expiry` 400. nefd then retries that refresh once with the whole `reportingOptions` object, so legs are still refreshed during a rolling upgrade, but that form replaces the UDM's other `reportingOptions` members. So a subscription the NEF holds no record of, because its create timed out after the producer took it, is never refreshed and lapses at the producer. nextgcore's `udmd` enforces the EE expiry and grants a refresh (#2125). When it shortens a refresh it answers 200 with a PatchResult whose ReportItem for `/reportingOptions/expiry` has `reason` `granted <DateTime>` (a nextgcore convention: PatchResult has no field for it); nefd records that DateTime, reads no other reason as a grant, and otherwise records the expiry it asked for (#2149, #2156).
- **AF policy (TS 33.501 §12.4, TS 29.122 §4.4.2.2.1).** A monitoring create, on T8 or `Nnef_EventExposure`, is checked against `nef.af_policy` after the caller's identity and before the UDM or the AMF is asked anything. A request the list does not cover gets **403** with one text for every reason, so it does not say whether the subscriber exists; the log names the part that is not covered (`AF`, `scsAsId`, `event` or `subscriber`). One entry per AF:

  ```yaml
  nef:
    af_policy:
      - af: 6b1d7e3c-0000-4000-8000-00000000480a  # the verified identity: the token's sub, or the certificate's NF instance
        scs_as_ids: [fleet-af]                    # the {scsAsId} values it may use on T8
        events: [LOSS_OF_CONNECTIVITY]            # LOCATION_REPORTING, UE_REACHABILITY, LOSS_OF_CONNECTIVITY
        external_id_domains: [fleet.example.com]  # any externalId of these domains
        external_ids: [ue1@example.org]
        msisdns: ["491700000001"]                 # quoted, international format without '+'
        allow_supi: false                         # true: may name any UE by SUPI, an extension for an AF inside the network
  ```

  `af` and at least one of `events` are mandatory; what is left out is not allowed. Every UE identity in a request must be covered, not only one. `Nnef_EventExposure` has no `scsAsId`, so `scs_as_ids` does not apply there. With a list, a caller without a verified identity is refused in every profile. At startup, restored subscriptions that the list does not cover are removed, their producer subscription is unsubscribed and a T8 AF is told (`cancelInd`); if the config file is missing or empty, they are kept and a warning says so. A change takes effect at the next restart. `nef.cell_location_afs` grants cell level on top of this list, and an AF named there without an entry here is reported at startup.
- **A T8 monitoring subscription ends by itself (#3018, TS 29.122 §4.4.2.3).** A create needs `monitorExpireTime`, `maximumNumberOfReports`, or both; without either, with a time that has passed, or with a number below 1, the answer is 400. Both limits are kept in the state file.
  - The AF gets at most `maximumNumberOfReports` reports. After the last one the subscription is deleted, here and at the producer, and the AF gets a notification with `cancelInd: true`.
  - At `monitorExpireTime` the subscription is deleted, here and at the producer, and the AF, which set the time, is not told. No report is passed on after it.
  - The AMF and the UDM are asked for the same limits (`expiry`; `maxReports` or `maxNumOfReports`). For `UE_REACHABILITY` only the NEF counts, since an AMF of `--amf-uri` also counts the reports of an unreachable UE, which the AF does not get.
  - One stored by a release before this has no such end, and a `Nnef_EventExposure` subscription only when it asks for one.
- **Location accuracy (#2323, #2433).** A T8 `LOCATION_REPORTING` create may carry `accuracy` (TS 29.122 Table 5.3.2.1.2-1, values §5.3.2.4.7; TS 29.522 §4.4.2 makes `CGI_ECGI`, `TA_RA`, `GEO_AREA` and `CIVIC_ADDR` the 5G ones). TS 29.122 §4.4.2.2.1 has the NEF map it into the granularity operator policy permits, and `nef.cell_location_afs` is that policy. This NEF delivers what the AMF reports, cell level or TA level; it uses no GMLC, so it never delivers a geographic or civic location. `CGI_ECGI`, `GEO_AREA` or `CIVIC_ADDR` from a verified AF on the list gets cell level: the UDM is asked for the accuracy `CELL_LEVEL` (TS 29.503 §6.4.6.2.10), and the AMF subscription's LOCATION_REPORT event carries `locationFilterList: [TAI, CELL_ID]` (TS 29.518 Table 6.2.6.2.3-1), so the AMF also reports a cell change inside a TA, such as an intra-TA handover. The same values from any other caller get TA level. In every case the 201 body and the stored subscription carry the accuracy applied (`CGI_ECGI` or `TA_RA`), not the one asked for, so the AF is told what it got. Without `accuracy`, or with `TA_RA`, the AMF subscription is as before (no filter: TA changes only). Any other `accuracy`, including the 4G-only `ENODEB`, `PLMN` and `TWAN_ID` and a value that is not a string, is refused 400 `OPTIONAL_IE_INCORRECT` with `invalidParams` naming `/accuracy` (TS 29.122 Table 5.2.6-1), and nothing is subscribed. A grant is recorded with the subscription (`cell_location` in the state file). At startup, a restored cell-level subscription whose owner is no longer on the list is removed, its AMF subscription unsubscribed and the AF told (`cancelInd`), so withdrawing an AF takes effect at the next restart; it may subscribe again at the granularity now permitted. Nnef_EventExposure subscriptions carry no accuracy and stay at TA level.
- **Location reports (#2636).** A T8 location report carries a TS 29.122 `LocationInfo` (Table 5.3.2.3.5-1). At cell level it has `cellId`, `trackingAreaId`, `plmnId` and, when the AMF knows it, `ageOfLocationInfo`. The identities are composed as in TS 23.003: MCC, MNC, then the cell identity or TAC in hexadecimal, so cell `000000010` of PLMN 999-70 is `99970000000010`. An AF that negotiates the feature `enNB1` (number 31 of TS 29.122 §5.3.4) gets `userLocation`, the TS 29.571 `UserLocation` as the AMF sent it, instead of those attributes (NOTE 4 of the table). At TA level the report never names the cell, whatever was negotiated.
- **Feature negotiation (#2636).** A T8 create with `supportedFeatures` is answered with the features common to the AF and this NEF (TS 29.122 §5.2.7): Loss_of_connectivity_notification (1), Ue-reachability_notification (2), Location_notification (3) and enNB1 (31), and UserConsentRevocation (27) while `nef.user_consent.required` is on. A value that is not a hexadecimal string is refused 400 `OPTIONAL_IE_INCORRECT`. Members that only work with a feature this NEF does not have (`requestTestNotification`, `addnMonTypes`, `locationArea5G`, ...) are dropped and not in the answer (#3020). Device triggering does the same with its own features: PatchUpdate (3).
- **User consent (#3600, TS 29.522 §4.4.2, TS 33.501 Annex V).** With `nef.user_consent.required: true` the NEF is the consent enforcement entity for T8 `LOCATION_REPORTING`. The purpose is `EDGEAPP_UE_LOCATION` (TS 29.503 `UcPurpose`; see `user_consent` in the UDR's documentation). `Nnef_EventExposure` and the other monitoring types are served as before, as those clauses ask no consent for them.
  - The AF needs the feature UserConsentRevocation (27) in `supportedFeatures`, else it gets 403 `CONSENT_REVOCATION_NOT_SUPPORTED`. It gives a `revocationNotifUri`, for which the rules of `notificationDestination` apply, and names the UE by `msisdn` or `externalId`; without one of these the answer is 400.
  - The NEF reads the consent from a UDM that serves the user, as the NRF lists it or the SCP finds it, and not from the address of `--udm-sdm-uri` or `--udm-uri`; nefd warns at start-up when one of them is set. It subscribes to its changes. Without the consent, or without an answer, the AF gets 403 `USER_CONSENT_NOT_GRANTED` and no producer is asked.
  - When the user takes the consent back, the reports stop, also those that wait for the AF, the subscription at the producer is deleted, and the AF gets a `ConsentRevocNotif` at its `revocationNotifUri`. The T8 subscription stays without a UE until the AF deletes it or it expires. If the user agrees again, the AF makes a new one.
  - After a restart the consent is read again. A report is dropped while the UDM does not answer and the last answer is too old (one hour, or a minute without a subscription to changes).
  - A location subscription in the state file from before the setting was on is deleted at the start, and the AF gets `cancelInd: true`.
- **Reading monitoring subscriptions (#3022, TS 29.122 §5.3.3.2.3.1, §5.3.3.3.3.1).** `GET /3gpp-monitoring-event/v1/{scsAsId}/subscriptions` lists the caller's own T8 subscriptions as granted, and `GET .../subscriptions/{subscriptionId}` reads one. Another AF's subscription is answered 404, as for DELETE. PUT and PATCH are not served, and their features are not granted. The query parameters `ip-addrs`, `ip-domain` and `mac-addrs` need the feature `enNB` and are ignored.
- **Calling an AF (#3024, TS 33.501 §12.3).** The scheme of `notificationDestination` decides: `https` is always TLS, with the trust anchors and the certificate of `nef.af_notify`, in every SBI profile. Under the `production` profile an `http` destination is refused at create (400), and a stored one from before is not called. A `Nnef_EventExposure` consumer is an NF and is called with the SBI's CA and certificate.
- **AF sessions with QoS (#3025, TS 29.122 §4.4.13 and §5.14, TS 29.522 §4.4.9).** `/3gpp-as-session-with-qos/v1/{scsAsId}/subscriptions` (POST, GET) and `.../{subscriptionId}` (GET, PUT, PATCH, DELETE). An AF names a UE by its IP address, one or more IP flows and a QoS reference. The NEF looks up the PCF of that address at the BSF (`--bsf-uri`; without it the answer is 503) and creates an application session there (`Npcf_PolicyAuthorization`). What an AF may ask for is in the config, one entry per AF:

  ```yaml
  nef:
    af_qos:
      - af: 6b1d7e3c-0000-4000-8000-00000000480a  # the verified identity, as in nef.af_policy
        scs_as_ids: [video-af]                    # the {scsAsId} values it may use
        dnns: [internet]                          # the data networks of the UEs' sessions; left out: all
        qos_references:
          video-hd:                               # the qosReference that the AF sends
            pcf_reference: "2"                    # what the PCF gets for it: a 5QI; left out: the same name
            max_dl: 10 Mbps                       # optional: the bit rates that the PCF gets
            max_ul: 1 Mbps
  ```

  - A caller without a verified identity, and an AF, `scsAsId`, data network or QoS reference that the list does not cover, get 403. Another AF's session is answered 404.
  - `flowInfo` needs one or more flows, each with its own `flowId` and one or two `flowDescriptions` that begin with `permit out` or `permit in`.
  - The AF gets `SUCCESSFUL_RESOURCES_ALLOCATION` and `FAILED_RESOURCES_ALLOCATION`, or those of the two that it names in `events`. It is always told when the network ends the session (`SESSION_TERMINATION`), and the session is then gone here.
  - When the PCF refuses, the AF gets 403 with the cause, and `Retry-After` when the refusal is temporary. An address that no PDU session has gets 500 `PDU_SESSION_NOT_AVAILABLE`. When the BSF or the PCF does not answer, a request gets 503, and a session whose deletion the PCF did not confirm stays, so that the AF can ask again.
  - An update cannot change the UE address, `ipDomain`, `dnn` or `snssai`.
  - Sessions are kept in the state file. At startup, one that the list no longer covers is ended at the PCF and its AF is told.
  - Supported features: enNB (11) and ExtErrors (21). Ethernet flows, application identifiers, more than one UE, individual and alternative QoS parameters and QoS monitoring are not supported, and their members are dropped. `usageThreshold` and `sponsorInfo` are refused with 403.
- **A presented access token is always verified (#2637).** Without OAuth2 enforcement the monitoring APIs (T8 and `Nnef_EventExposure`) need no token, but one that is presented is verified: the signature against the keys of the NRF at `--nrf-uri`, the expiry, the audience `NEF` and the scope `nnef-eventexposure`. Its `sub` is then the caller's identity, for `nef.cell_location_afs` and for ownership: only that AF can delete the subscription, and anyone else gets 404. A token that fails is refused, never treated as absent: 401 for one that does not verify, 403 for another audience or scope, 503 when the keys cannot be had or no NRF is configured (TS 29.500 §6.7.3). A caller that presents none stays anonymous.
- **Access token scopes (#2640).** Where OAuth2 is required (the knob above, or the `production` SBI profile), an AF asks the NRF for a token with `targetNfType` `NEF` and the scope `nnef-eventexposure`. That one scope is needed on all of the AF-facing APIs: `/3gpp-monitoring-event/v1/{scsAsId}/subscriptions`, `/3gpp-device-triggering/v1/{scsAsId}/transactions`, `/3gpp-as-session-with-qos/v1/{scsAsId}/subscriptions` and `/3gpp-ueid/v1/{afId}/pp`. TS 29.522 §7.2 and TS 29.122 define no scopes for these APIs, so the choice is local to this NEF: it is a service the NEF's profile offers to AFs, and the NRF grants only the names of offered services. `nnef-eventexposure` and `nnef-ueid` themselves need their own name. A request without a token is refused 401, one with another scope 403 `insufficient_scope` naming the scope needed, one for another audience 403. The scope says that the caller may use the NEF; what it may do is still decided by its identity: `nef.af_policy` for monitoring, `nef.af_qos` for sessions with QoS, and the `{scsAsId}` or `{afId}` that must be the caller's own for device triggering and UE ID provisioning.
- **GPSI resolution needs the UDM.** nextgcore's own `udmd` serves `id-translation-result`, which resolves a GPSI through the UDR's `identity-data`.

## Restoration at the UDM

When a UDR has lost data, the UDM tells the NEF which UEs may be affected (TS 23.527 §6.7.2, #3628). The NEF then makes its event subscriptions of these UEs at the UDM again, with the same callback URI and with the number of reports that is left. An AF sees nothing of it. **Update the UDM before the NEF:** an older UDM ignores that a subscription is a restoration.

- A UDM of nextgcore tells the NEF of a UE when its AMF is registered again, because it subscribes most events there. It tells the NEF of all UEs when no more AMF registrations are restored, see [the UDM](udm.md#behavior-notes).
- The UDR also notifies the NEF directly. For its event subscriptions the NEF waits for the UDM; the [UE ID mappings](#restoration-of-the-mappings-3675) it stores again itself. Its subscriptions at an AMF are not in a UDR and stay as they are.
- `nef.udm_restoration` has the keys, the defaults and the pauses of [`amf.udm_restoration`](amf.md#restoration-at-the-udm).
- A subscription that waits is not refreshed, and is kept also when it expires at the UDM meanwhile. It ends when the AF deletes it or at its `monitorExpireTime`.
- When the UDM makes a new subscription, the NEF deletes the old one there.
- `nef_udm_restoration_waiting_subscriptions` is the number that waits, `nef_udm_restoration_subscriptions_total{result}` counts those that wait no longer: `restored` and `given_up`. One that is given up stays until its next refresh, which ends it if the UDM does not have it.
- The NEF is notified at `/nnef-eventexposure/v1/notify/data-restoration-notify/{token}`, which is in its NRF profile. Without an access token it takes the notification only from a UDM or UDR, by its client certificate and the NRF.

## UE ID Mapping Information Provisioning (#2260)

An AF provisions the mapping between a Ranging/Sidelink Positioning Application Layer ID and a GPSI (TS 23.586 §4.3.10) with `POST /3gpp-ueid/v1/{afId}/pp` and a TS 29.522 `UeIdMappingInfo` body. The answer is 201 with a Location of `/3gpp-ueid/v1/{afId}/pp/{ppId}`. The resource supports GET, PUT (`UeIdMappingInfo`), PATCH (`UeIdMappingInfoPatch`) and DELETE.

- The NEF stores the mapping in the UDR under the ppId (`PUT /nudr-dr/v2/application-data/ueid-mappings/{ppId}`).
- **Nnef_UEId mapping retrieval** (#2271, TS 29.591 §4.7.2.2.3, §5.6.4.3): `POST /nnef-ueid/v1/get-ueid-mapping` with a `MapUeIdInfo` holding exactly one of `gpsi` and `appLayerId`. The NEF reads the UDR's mappings (`GET /nudr-dr/v2/application-data/ueid-mappings?gpsis=` or `?app-layer-ids=`, TS 29.519 §6.2.26) and answers 200 with the other identifier, or 204 when there is none. A mapping that is not 1:1 names no UE (500 SYSTEM_FAILURE). A UDR failure gets the TS 29.500 cause for what happened: the UDR answered 5xx, 502 INBOUND_SERVER_ERROR; it cannot be reached, 504 TARGET_NF_NOT_REACHABLE; none is known, 500 SYSTEM_FAILURE. A request offering `suppFeat` gets `"0"` back (TS 29.591 Table 5.6.8-1 defines no features). The LMF uses it to authorise SL-RTT reports.
  - Consumers: the GMLC (TS 29.591 §4.7.1.3.2), and the LMF as nextgcore's stand-in for it, since this core has no GMLC. Any other caller is refused (403) on its verified NF type. The NEF profile offers `nnef-ueid` to these two types, so the NRF mints the `nnef-ueid` scope only for them. While the D445A demo serves its AF-facing `/3gpp-ueid/v1/retrieve`, which reuses that scope, the service is offered to AF consumers too. Because the scope is no longer AF-only, that route also checks that the token's subject is an AF (the NRF lists it as one) and refuses any other caller (403), a GMLC or LMF holding the scope included.
  - Not served: the `fetch` operation (`/nnef-ueid/v1/fetch`, a V-NEF fetching a roaming UE's SUPI) answers 404.
- **The AF must be authorised for the GPSI's UE** (TS 29.522 §4.4.32.4).
  - The NEF reads the UE's Ranging and Sidelink Positioning privacy profile from the UDM by the GPSI: `GET /nudm-sdm/v2/{gpsi}/lcs-privacy-data`, member `rangingSlPrivacyData` (TS 29.503; TS 23.586 §4.3.4).
  - The AF is authorised only if ranging is not disallowed for the UE, and the profile names the AF in `rangingSlAfExternals` with an action other than `RANGINGSL_NOT_ALLOWED`.
  - With no profile, or the AF not named, the answer is 403. If the UDM cannot be asked, or no UDR is known, it is 503.
  - An update is authorised again for its new GPSI.
  - The operator provisions the profile in the subscriber record as `ranging_sl_privacy`, a `RangingSlPrivacyData` document. udrd serves it at `subscription-data/{ueId}/lcs-privacy-data`.
- **Only 1:1 mappings are accepted** (TS 29.522 §4.4.32.1 NOTE). The UDR enforces this for every writer.
  - Its check and its write are one step.
  - An ID or GPSI that another mapping already has, even as an exact copy, is refused with 403, and so is the NEF's request.
- The `{afId}` must be the caller's verified identity (mTLS certificate SAN or OAuth2 `sub`). A request without a verified identity, or naming another AF, is refused with 403 on every verb. Only the AF that made a provisioning can see or change it; under its own afId, another AF gets 404.
- Provisionings persist in the NEF state file.

### The UDR of the mappings (#3548)

Only one UDR can see that every mapping is 1:1, and a mapping is also looked up by the Application Layer ID, which does not name the subscriber. So all mappings are at one UDR. Without `--udr-uri` the NEF takes from the NRF:

- a UDR whose `supportedDataSets` has `APPLICATION` or `A_ALIM`, or that names no data sets;
- of these, the one with `anyUeInd: true` in its `udrInfo`, if there is one (TS 29.510 `UdrInfo`, NOTE 3).

When UDRs of several groups are left, nothing says which one has the mappings. The requests then fail, and the log asks for `--udr-uri`. At the UDR of nextgcore set `udr.served_subscribers.any_ue: true` in one group (#3602). When mappings exist already, choose the group that has them: they are not moved.

### Restoration of the mappings (#3675)

When the UDR tells the NEF of a data loss (TS 29.504 §5.2.2.9, TS 23.527 §6.7.2), the NEF stores the mappings of its provisionings there again, as they are by then. The AF does nothing.

- The notification can name ranges of GPSIs and the time of the loss. A mapping outside of them is not sent. With `anyUeInd: true`, as the UDR of nextgcore sends it, the ranges do not count, because that UDR has all mappings.
- With `udrRediscoveryInd: true` the NEF first asks the NRF for the UDRs again.
- **A mapping that took the place of a lost one stays.** The UDR refuses the lost one with 403. The NEF tries it again when it has stored others, because an older state of one of them can be in the way. After that it gives the mapping up, with a warning in the log. The provisioning stays at the NEF, and the AF can change or delete it.
- The mappings are sent one after the other, at `per_second` of `nef.udm_restoration`, and several of them start at a random time within its `starts_within_secs`. While the UDR does not take them they wait, with a pause from 1 s up to 60 s between two tries. When the NEF restarts, those that still wait are not sent.
- `nef_udr_restoration_waiting_mappings` is the number that waits, `nef_udr_restoration_mappings_total{result}` counts `restored` and `given_up`. The NEF serves `/metrics` only in a build with the feature `demo-d445a-fl-t8` while that demo is on; the log has the same facts.

## Nnef_EventExposure

The service of TS 29.591 §5.1 for other NFs (#3019). An example of a request:

```json
{
  "eventsSubs": [
    { "event": "UE_MOBILITY", "eventFilter": { "tgtUe": { "supis": ["imsi-001010000000001", "imsi-001010000000002"] } } }
  ],
  "eventsRepInfo": { "monDur": "2027-01-01T00:00:00Z" },
  "notifUri": "https://nwdaf.example.com/notify",
  "notifId": "42"
}
```

| Event | In `NefEvent` | The notification says |
|---|---|---|
| `UE_MOBILITY` | yes | `ueMobilityInfos`: the SUPI, the time and the location. The location is the tracking area; `ncgi`, which the schema demands, has no cell in it, and `ignoreNcgi` is true. For a UE in an E-UTRA cell of the 5GC the same holds for `ecgi` and `ignoreEcgi` (#3667) |
| `LOCATION_REPORT`, `UE_REACHABILITY`, `LOSS_OF_CONNECTIVITY` | no, extensions of this NEF | the event and its time; TS 29.591 has no member for more, nor for the UE |

- **What is refused.** An event outside this table is refused with 400 `MANDATORY_IE_INCORRECT`, and `invalidParams` names the entry. The same goes for what the NEF would not apply: a target other than `supis`, `appIds` or an area in the filter, and `repPeriod`, `sampRatio`, `partitionCriteria`, `grpRepTime`, `immRep: true`, a periodic `notifMethod` or `dataAccProfId`. A request to mute gets 403 `MUTING_INSTR_NOT_ACCEPTED`. A list with one such entry is refused as a whole.
- **More than one event.** Each pair of an event and a UE has a subscription of its own at the UDM or the AMF, up to 64 in one request. All of them are made, or none. With an extension event the subscription is for one UE, because its notification does not say which one it is about.
- **End.** `maxReportNbr` counts for each UE and event, `ONE_TIME` is one report, and `monDur` ends all of it. `eventRepInfo` of an event goes before the common `eventsRepInfo`. When the NEF loses one of the producer subscriptions for good, the whole subscription ends. TS 29.591 has no message for that; a GET is then answered 404.
- **PUT** replaces the subscription, `notifUri` and `notifId` included. An event at a UE that was there before keeps its producer subscription, also with other limits, so no report is lost or sent twice; `maxReportNbr` counts anew from the PUT. A later `monDur` is asked for at the UDM or the AMF first. A PUT that is refused or fails changes nothing.
- **Reports during a change.** What a new producer subscription reports before the POST or PUT is answered is held, up to 256 notifications, and sent when it succeeds. If it fails, the consumer gets none of them.
- **Whose it is.** GET, PUT and DELETE are for the verified identity that subscribed; any other consumer gets 404. TS 29.591 §4.2.2.2.3 NOTE 1 lets another consumer send the PUT; this NEF does not. Without verified identities, as in the `dev` profile, the id is enough.
- **Policy.** `nef.af_policy` applies: `UE_MOBILITY` and `LOCATION_REPORT` need the event `LOCATION_REPORTING`, and the entry needs `allow_supi: true`.
- **Features.** `suppFeat` is answered with the common ones of UeMobility (2) and PerEventRepReq (26).
- **Before #3019** the request had the names `nefEventSubs` and `eventId`, and the UE beside the event as `supi`, `msisdn` or `externalId`. These are not read any more. Stored subscriptions go on under their id. If one has a maximum of reports, a PUT makes its producer subscription again, because the producer counts there too.
