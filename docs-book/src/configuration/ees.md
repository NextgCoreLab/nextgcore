# EES Configuration

The EES (Edge Enabler Server, `nextgcore-eesd`) is an Edge Enabler Layer entity per TS 23.558 / TS 24.558 / TS 29.558 — **not** an NRF-discoverable 5GC NF (there is no `nfType "EES"` in TS 29.510, per the daemon's module doc comment). It self-registers toward the Edge Configuration Server (ECS) over EDGE-6 instead of the NRF, and serves twelve `eees-*` service APIs with the `{apiRoot}/<apiName>/<apiVersion>` layout (router in `src/bins/nextgcore-eesd/src/main.rs`, TS section numbers as cited in its route comments): `eees-easregistration` (TS 29.558 §5.2, EAS registration CRUD with PUT full-replace and RFC 7396 PATCH), `eees-easdiscovery` (TS 24.558 §5.3, `request-discovery` plus discovery-change subscriptions), `eees-eecregistration` (TS 24.558 §5.2), `eees-appctxtreloc` (TS 24.558 §5.5, Determine/Initiate/Declare), `eees-eel-acr` (TS 29.558 §5.11), `eees-acrstatus-update` (TS 29.558 §5.12), `eees-cea` (TS 29.558 Common EAS Announcement, single `POST /declare` custom operation), `eees-appclientinformation` (TS 29.558 §8.4), `eees-acrmgntevent` (TS 29.558 §5.8), `eees-eeccontextreloc` (TS 29.558 §8.7.2, push/pull on `/eec-contexts` only), `eees-acr-param` (TS 29.558 ACR Parameter Information, `POST /send-acrparamsinfo`), and `eees-acrevents` (TS 24.558 §6.4, subscribe/notify). Anything else — including the legacy bespoke `nees-*` paths — falls through to 404.

Configuration is unusual for this project: the binary accepts a `-c/--config` flag (default path `/etc/nextgcore/ees.yaml`), but **reads only a few keys of that file** (see YAML parameters). Every other runtime knob is a CLI flag, plus two environment variables (`RUST_LOG` and `OTEL_EXPORTER_OTLP_ENDPOINT`). The shared `nextgcore-app` config layer is a declared dependency but is not called from any `nextgcore-eesd` source file.

> **Honesty note:** EES behavior is validated by this project's own unit tests and matched-simulator Docker E2E only, not by third-party conformance certification. Several pieces are explicitly stubbed or deferred in the source: there is no live ECS peer in this stack (without `--ecs-uri` the EDGE-6 registration request is built, logged, and skipped), full CAPIF onboarding (AEF credential exchange) is deferred — token verification uses an out-of-band JWKS file instead — and UE location/identifier exposure (eesd-09/10, NEF path) plus SessionWithQoS/TIE are deferred per the module doc comments. The `EESProfile`/`EESRegistration` structures sent to the ECS are documented in code as TS 29.558 §8 *subsets*.

## Example configuration

From `nextgcore/docker/rust/configs/5gc/ees.yaml`, without its comments (mounted read-only to `/etc/nextgcore/ees.yaml` by `docker-compose.yml`):

```yaml
logger:
  level: info

ees:
  sbi:
    server:
      - address: 0.0.0.0
        advertise: 172.23.0.31
        port: 7777
```

The docker deployment does its real configuration on the command line: `command: ["--sbi-addr", "172.23.0.31", "--sbi-port", "7777"]`. It passes no `--nrf-uri`, so that EES has no NRF and sends no access token to 5GC NFs (see `--nrf-uri` below, #1529).

## YAML parameters

The file is read for `logger.level`, `ees.sbi.server[0]`, `ees.peer_ees`, `ees.eas_policy`, `ees.eec_policy`, `ees.eec_tokens`, `ees.profile`, `ees.ecs` and the `demo:` block (with the keys of a demo the build includes). Everything else, such as capacity, the ECS and NRF URIs or the OAuth2 keys, is a command-line flag below.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `ees.peer_ees` | list | empty | The EESs this EES exchanges EEC contexts with; see EEC context relocation below. |
| `ees.ue_location.nef_uri` | string | unset | The NEF that gives the locations of UEs (`eees-uelocation`, #3044). Without it the API answers **501**. |
| `ees.ue_location.scs_as_id` | string | `ees` | The `{scsAsId}` of this EES at that NEF. |
| `ees.eas_policy` | list | not set | Which consumer may register which EAS, and at which addresses; see EAS policy below. Not set: the `production` SBI profile refuses every EAS registration, `dev` admits them all. |
| `ees.eec_policy` | list | not set | Which consumer may register an EEC for which UE; see EEC policy below. Not set: the `production` SBI profile refuses every EEC registration with a `ueId`, `dev` admits them all. An EEC with a token of `ees.eec_tokens` needs no entry. |
| `ees.eec_tokens.audience` | string | not set | The FQDN of this EES, which the token of an EEC must have in `aud`; see EEC access tokens below. |
| `ees.eec_tokens.issuers` | list | not set | The ECSs whose tokens an EEC can bring: `issuer`, the FQDN of the ECS, and `jwks_file`, the path of its public keys. |
| `ees.profile.eec_registration_required` | bool | `true` | `eecRegConf` of the `EESProfile` that this EES registers at its ECS: whether an EEC has to register here to use the edge services. |
| `ees.profile.provider_id` | string | not set | `provId`: the ECSP that provides this EES. |
| `ees.profile.dnais` | list | empty | `appLocs`: the DNAIs of this EES. |
| `ees.profile.service_area` | `ServiceArea` | not set | `svcArea`, with the member names of TS 29.558 (`topServAr`, `geoServAr`). The ECS does not send a UE outside this area here. |
| `ees.ecs.data_networks` | list | empty | ECS role only. The connection of each edge data network, for the `ednConInfo` that an EEC gets: `dnn`, optional `snssai` (`sst`, `sd`), and `ees_ids`, the EESs in it. One entry can be without `ees_ids` and is for all other EESs. |
| `ees.ecs.max_registrations` | integer | `1024` | ECS role only. The most EES registrations; one consumer gets at most half. More are answered 507. |

An unknown key in `ees.profile` or `ees.ecs` fails start-up.

### Other settings

- **Log level.** `-e/--log-level` when given, else `logger.level` of this file, else `info`; `RUST_LOG`, when set, overrides all three (#691). Logs go to stderr.
- **`ees.sbi.server[0]`** (#1312). The SBI bind is `--sbi-addr`/`--sbi-port`, else `address`/`port` here, else `127.0.0.1` and the default port. The advertised host is `--sbi-advertise`, else `NEXTGCORE_SBI_ADVERTISE`, else `advertise` here, else the bind address when it is not a wildcard; it is used in the `EESRegistration` endpoint sent to the ECS (the EES has no NRF registration); with a wildcard bind and nothing to advertise, the ECS registration is skipped and the reason logged. A wildcard is never advertised: with a wildcard bind and nothing set to advertise, the NF does not register and logs why.
- **The NRF and the ECS** are flags: `--nrf-uri` (#1529) and `--ecs-uri`.
- **`ees.edge_budget`, `ees.edn_policy` and `ees.eas_instantiation`** belong to the edge demos D443A, D443F and D443B and are read only by a build with their cargo features. Their keys are in `deploy/eks/overlays/demo-d443*`.

Without the file the NF starts with the defaults. A file that does not parse stops the start (#1313).
A key that this page does not name is ignored without a message, see [Keys that no NF reads](overview.md#keys-that-no-nf-reads).

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-eesd/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/ees.yaml` | Configuration file path. **Accepted but never read** by the daemon. |
| `-l, --log-file` | path | unset | Log file path. **Parsed but never consumed** — logging goes through `env_logger` regardless. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Disable color output. **Parsed but never consumed.** |
| `--sbi-addr` | string | `ees.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI server bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The advertised SBI host (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `ees.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `7814` | SBI server port (docker deployments pass `7777`). |
| `--tls` | flag | off | Enable TLS on the SBI server. |
| `--tls-cert` | path | `/etc/nextgcore/tls/server.crt` (when `--tls`) | TLS certificate file. |
| `--tls-key` | path | `/etc/nextgcore/tls/server.key` (when `--tls`) | TLS private key file. |
| `--max-eas` | usize | `512` | Capacity cap, applied **per resource family** (see behavior notes). |
| `--max-acr-records` | usize | `4096` | The most ACR records. One consumer has at most half of them (#3038). |
| `--max-eec-contexts` | usize | `1024` | The most EEC contexts. One source EES has at most half of them (#3038). |
| `--relocation-lifetime-secs` | i64 | `3600` | How long an ACR without a result is kept, and an EEC context whose EEC is not registered here (#3038). |
| `--ecs-uri` | string | unset | ECS apiRoot for EES self-registration over EDGE-6 (TS 29.558 §9.1 per code comment). When unset, the registration request is built and logged but skipped. |
| `--nrf-uri` | string | unset | NRF apiRoot (#1529). When set, the EES registers at the NRF as an **AF** NF instance (TS 23.558 §6.2: the EES acts as an AF toward the 5GC; TS 29.510 has no `EES` NF type), heartbeats and deregisters it, and presents an NRF-issued OAuth2 access token (TS 33.501 §13.4.1, client credentials grant with the shared CCA: `NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE`, public half under `NEXTGCORE_SBI_CCA_PUBLIC_JWK_DIR`) on its requests to 5GC NFs and on the EEC context relocation pull (scope `eees-eeccontextreloc`, see EEC context relocation below, #1664): today demo d443a's `Nsmf_EventExposure` Subscribe, check and DELETE (scope `nsmf-event-exposure`). A token the NRF does not issue fails the request (`reason="no-token"`) rather than sending it bare. When unset, no NRF registration and no token: an SMF enforcing OAuth2 refuses the Subscribe (`reason="refused"`). |
| `--ees-id` | string | fresh `ees-<UUIDv4>` per start | EES identifier advertised to the ECS (`eesId`), and the `ees-id` this EES presents when it pulls an EEC context from a source EES (see EEC context relocation below). |
| `--oauth2-jwks-file` | path | unset | JSON JWKS used to verify OAuth2 access tokens (CAPIF/NRF issuer). When unset, **every protected operation fails closed with 401** (authorization is mandatory, TS 29.558 §6 per code comment). |
| `--callback-max-attempts` | u32 | `3` | Max delivery attempts per notification callback, including the first (clamped to ≥ 1); exhausting the budget drops the notification. |
| `--callback-backoff-ms` | u64 | `1000` | Base backoff between callback retries; a `Retry-After` response header takes precedence (RFC 9110 §10.2.3 per code comment), up to 60 s: see the notification callbacks below. |
| `--callback-timeout-secs` | u64 | `5` | Per-attempt callback request timeout. |

## Behavior notes

- **Resources are bound to their creator (#1865, #1937).** EAS/EEC registrations and every EES subscription record the verified identity of the consumer that created them (its token `sub`, else its client certificate; `nextgcore_sbi::owner_binding`). Only that consumer may read, update or delete them. A collection `GET` lists only the caller's own records, the same callers each item's `GET` admits. With the ECS role on, an EES registration (`eecs-eesregistration`) is refreshed, read and removed only by the EES that registered it. **Gap, stated:** the ECS routes run no per-route token gate, unlike every `eees-*` route, and eesd's production listener verifies no client certificate. So under the `production` profile an ECS caller has no verified identity, and an EES registration is refused. Authenticating the ECS routes needs the EES-side ECS client to present a token, which it does not yet do.

- **Who may act for a UE** (TS 24.558 §5.5.2.3.2, TS 29.558 §5.9.2.2.2): besides the scope, the ACR operations check the caller's own registrations. `requestorId`, `eecId` and `easId` only say which of them is meant. A caller that no registration covers gets **403**, and nothing is recorded or notified; the answer is the same whether the named client or server is another consumer's or does not exist.
  - **An EEC** acts for the UE its own registration names in `ueId`. An EEC that registers without `ueId` can only determine an ACR that names no UE.
  - **An EAS** acts for a UE it serves. The ACR in progress for the UE decides, where one names the S-EAS. Otherwise an EEC registration of the UE must have an AC profile whose `eass` names the EAS, or an EEC context held here must have a session with it. A registration made by the EAS's own provider does not count. So for an EAS to act without an ACR in progress, the UE's EEC must register with `ueId` and such an AC profile.
  - **Determine and Initiate** are for the EEC or the S-EAS, **EEL-managed ACR** for an EAS that serves the UE (answered 501, see below). **Declare** is for the S-EAS named in `requestorId`; without `requestorId`, only for the S-EAS of the ACR in progress.
  - **ACR parameters** are for a peer EES of `ees.peer_ees` (TS 29.558 §5.13.1: an S-EES or CES), or for the S-EAS of a client it serves.
  - **AC information** (TS 29.558 §5.5.2.2.2) is for the consumer that registered the EAS in `easId`, else 403 `REGISTRATION_REQUIRED`, and reports only the AC profiles that name that EAS. **ACR events** are for the EEC of `eecId`, and `ueId`, if given, must be the UE of that registration; the reports are of that UE's ACRs. Both are checked on create, PUT and PATCH, and again for each report, so a removed registration ends the reports.
  - **UE identifiers** are for the EASes the caller registered; a UE without a client of them gets 404, registered here or not.
  - **An `eecId` has one holder.** While a registration of it lives, another consumer's registration of the same `eecId` gets 403. Its holder may register again at any time, and an expired registration frees it.
  - Where a request lists several UEs (`ueIds`, `appGrpUeIds`), each must pass.

- **ACR management events** (`eees-acrmgntevent`, TS 29.558 §5.8). This EES observes two events itself:
  - `ACT_START_STOP`: an Initiate with `easNotifInd` tells the S-EAS to start the context transfer to the T-EAS (`ACT_START`, with the T-EAS endpoint, the AC, the UE and `acrParams`). With `prevEasNotifInd` and `prevTEasEndpoint` it is first told to stop the transfer to the previous T-EAS (`ACT_STOP`). The S-EAS is the registered EAS that `easId` and `sEasEndpoint` name. Only subscriptions of the consumer that registered it are notified. If they name none, or more than one, nobody is notified, the EES logs it, and the Initiate is still answered 204.
  - `ACR_SELECTION`: the ACR scenarios that a registered EEC announces, or has the EES select, for an AC (`eees-easinfoprov`) are reported to the EASs in `selEasIds`.

  The other events need the user plane path or the location of the UE, which this EES does not monitor. They are listed in `failEventReports` of the answer. A subscription, PUT or PATCH that leaves no observed event gets **501**.
- **EEL-managed ACR** (`eees-eel-acr`, TS 23.558 §8.8.3.6) gets **501** after the checks of the body and the caller: this EES has no store for the application context and does not transfer it to a T-EAS. `EEL_MANAGED_ACR` is therefore not among the ACR scenarios it selects or registers.
  - **Limit.** The Declare of a partner or leading EES (TS 23.558 §8.18.2.4.3) has no role here and is refused.
- **EAS policy (TS 29.558 §5.2.2.2.2).** An EAS registration is checked against `ees.eas_policy` on create, and the resulting profile again on PUT and PATCH. A registration that the list does not cover gets **403** with one text for every reason, and nothing is stored; the log names what is not covered (`consumer`, `easId`, `endPt`, or `unreadable endPt`). One entry per consumer; several consumers may have the same `easId`:
  ```yaml
  ees:
    eas_policy:
      - nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471a1  # the verified identity
        eas_ids: [app.example.com]
        addresses: [10.60.0.11, 10.60.1.0/24, "2001:db8::/32", eas.example.com]
  ```
  - All three members are mandatory. A malformed entry, or a second one for the same consumer, fails start-up.
  - Every address in `endPt` must be in `addresses`: the host of `uri`, `fqdn`, each of `ipv4Addrs` and `ipv6Addrs`. Ports and paths are not compared. Addresses compare by value: an IPv4-mapped IPv6 address is the IPv4 one, and a name matches in any case, with or without the trailing dot. An `endPt` with an address that cannot be read, or a `uri` with userinfo, is refused.
  - A name in `addresses` allows the name, **not the addresses it resolves to**: the EES does not resolve it. An EAS that registers an IP address needs that address or a prefix in the list, and whoever controls the DNS name decides where clients go.
  - `0.0.0.0/0` and `::/0` allow every address of that family, for a list that is to control `easId` only; a warning at start-up names the entry. Another warning names each pair of entries with addresses in common, up to ten: at such an address the endpoint alone does not tell the two consumers apart.
  - With a list, also an empty one, a consumer without a verified identity is refused in every profile.
  - The list is read at start-up only. Registrations are held in memory, so after a restart with another list every EAS registers again under it.
- **EEC policy (TS 24.558 §5.2.2.2).** An EEC registration that names a UE (`ueId`) is checked against `ees.eec_policy` on create, and the resulting registration again on PUT and PATCH, also where the `ueId` stays. One that the list does not cover gets **403** with one text for every reason, and nothing is stored; the log names what is not covered (`consumer` or `ueId`), without the `ueId`. One entry per consumer:
  ```yaml
  ees:
    eec_policy:
      - nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471e1  # the verified identity
        ue_ids: [msisdn-821000000001, extid-ue1@example.com]
  ```
  - **What the list proves:** the operator assigned this UE to this consumer. It does not prove that the request comes from the UE. The list needs one identifier per UE, so it suits managed devices rather than a mass-market service.
  - `ue_ids` compare exactly, with the prefix the EEC sends. A malformed entry, or a second one for the same consumer, fails start-up. A `ueId` listed for two consumers is allowed, and a warning at start-up names the two entries (up to ten pairs).
  - A registration without `ueId` is admitted, as the attribute is optional. It gives no right to act for a UE.
  - With a list, also an empty one, a consumer without a verified identity cannot name a UE in any profile.
  - The list is read at start-up only. Registrations are held in memory, so after a restart with another list every EEC registers again under it.
  - The `ueId` of a discovery request or discovery subscription is not checked, as it gives no right: only the EEC of the UE, or an EAS that serves it, gets a choice by the location of the UE (below). EEC contexts from a peer EES rest on `ees.peer_ees`.
- **EEC access tokens (TS 33.558 §6.2 and §6.3, #3186).** An EEC brings the access token that its ECS gave it for this EES. The token names the UE, so such an EEC needs no entry in `ees.eec_policy`:
  ```yaml
  ees:
    eec_tokens:
      audience: ees1.operator.example          # the FQDN of this EES
      issuers:
        - issuer: ecs.operator.example         # the FQDN of the ECS
          jwks_file: /etc/nextgcore/ecs.jwks   # its public keys (JWK Set, ES256)
  ```
  - The token is a JWT signed with ES256: `iss` the ECS, `client_id` the EEC ID, `sub` the GPSI of the UE, `scope` the EES services, `aud` this EES, `exp`, and `nbf` where the ECS sets it. One that is forged, has ended, is not valid yet or lacks a claim gets **401**. One for another EES or without the service gets **403**.
  - It opens the services of TS 24.558 only: `eees-eecregistration`, `eees-easdiscovery`, `eees-acrevents`, `eees-appctxtreloc` and `eees-easinfoprov`. The EEC (`eecId`, `requestorId`) and the UE (`ueId`, `ueIds`) of a request must be those of the token, else **403**. The `requestorId` object of a discovery must name the EEC in `eecId`.
  - The keys of the ECSs and those of `--oauth2-jwks-file` are apart: a token that names a configured ECS is checked with the keys of that ECS only, and every other token with the other keys only. A key that is in both fails start-up.
  - What an EEC creates stays its own with its next token. A restart ends the registrations and subscriptions of this EES, and the EEC makes them again.
  - The block and the key files are read at start-up only: for another key, restart the EES. While an ECS changes its key, the file can have both.
  - The ECS role of `nextgcore-eesd` does not issue these tokens yet (#3715).
- **UE locations (`eees-uelocation`, TS 29.558 §5.3, #3044).** The EES asks the NEF of `ees.ue_location` as an AF, over the monitoring event `LOCATION_REPORTING` (TS 29.122 §5.3).
  - An EAS gets the location of a UE that it serves here, and of no other: the caller has registered the EAS, and an EEC of the UE names it, or an ACR or EEC context ties the two. Else **403**. `ueId` is a GPSI (`msisdn-…` or `extid-…`) or the `edgeUeId` that this EES gave the EAS.
  - `POST /fetch` answers with the current location, at most 5 s later. **403** and **404** are those of the NEF; when no location comes, **503**.
  - A subscription reports the first location and each new place to `notificationDestination`. It ends at `expTime`, at `eventReq.monDur`, after `eventReq.maxReportNbr` reports, or when the EAS does not serve the UE any more. PUT and PATCH change everything but the EAS and the UE. The one at the NEF is renewed every 5 minutes.
  - Not served: groups and `notifMethod` `PERIODIC` (**501**). `locQos`, test notifications, WebSockets and `UserConsentRevocation` are left out of the answer.
  - The NEF decides what this EES may see and checks the user consent, if it is needed. Under `production` it needs an entry for this EES in `nef.af_policy` (its AF `nfInstanceId`, the `scsAsId`, `LOCATION_REPORTING` and the UEs), one in `nef.cell_location_afs` for the cell, and `nef.af_notify` with the CA of this EES. With `--nrf-uri` the EES shows it a token of the NRF.
- **The location in the choice of an EAS (TS 24.558 §5.3.2.2.2, #3044).** A UE that is known to be outside the `svcArea` of an EAS does not get this EAS from a discovery (`request-discovery`), nor as the T-EAS of an ACR (`determine`).
  - The location is `locInf` of the discovery, or `expectedLocArea` of the ACR. Without them the EES asks the NEF of `ees.ue_location`, once for each request, and only if an EAS that matches has a `topServAr`. The requester must be the EEC of the UE, or an EAS that serves it.
  - The EES waits 2 s at most. Without a location it chooses as if the UE could be anywhere, and logs a warning when the NEF gave none.
  - Only the network areas of `topServAr` are compared: tracking areas, cells and PLMNs. An EAS that also has a `geoServAr` is never left out.
  - The EASs whose area has the UE come first. When none is left, a discovery is answered **204**, and `determine` as for an application without another EAS (**503**).
  - A discovery whose filter names an area itself (`svcArea`, `expectedSvcArea`) uses that and not the location.
- **The location in the discovery notifications (TS 24.558 §5.3.2.4.2, #3709).** With `ees.ue_location`, a discovery subscription with a `ueId` is not notified of an EAS whose `svcArea` the UE is outside, compared as in a discovery. An area that moves away from the UE is notified as an EAS that is gone (`statusVal: DISABLED`), and one that moves to it as a new one.
  - The EES asks the NEF only if the subscriber is the EEC of the UE and the EAS has a `topServAr` and no `geoServAr`. In every other case, and without `ees.ue_location`, the EAS is notified wherever the UE is. So it is for a filter that names an area itself.
  - When the NEF gives no location, also at a second try, the notification is not sent, and a line in the log says so. An EAS that is gone is notified all the same: the clause is about finding an EAS for the UE, and an EEC should not keep a dead one.
  - The answer to the EAS does not wait for the NEF. At most 8 requests are open there, one for each UE, and a location is used for 30 s. A notification waits 30 s at most. The notifications of one subscription stay in order, and at most 32 changes wait for one: of an EAS that has a newer state, the oldest goes.
  - A UE that moves is no reason for a notification: only a change of an EAS is.
- **UE identifiers (`eees-ueidentifier`, TS 29.558 §5.7).** The `edgeUeId` stands for the UE at one EAS: the same for each request, and another one for another EAS. It is an HMAC-SHA-256 of the GPSI and the `easId` with a secret of the deployment, so the phone number cannot be found from it without the secret. `ees.edge_ue_id_key_file` is the path of a file with at least 32 random bytes; white space at its end does not count:
  ```sh
  openssl rand -hex 32 > /etc/nextgcore/edge-ue-id.key   # readable by the EES only
  ```
  - Without it, `production` answers a request that names a `ueId` with **501**. `dev` draws a key at each start, so the identifiers change with a restart.
  - A file that cannot be read or is too short fails start-up. Another key gives every UE another identifier.
- **OAuth2 is fail-closed and per-operation** (eesd-08, `auth.rs`): every `eees-*` route runs `require_oauth2` *before* method dispatch. No JWKS configured (but for a token of `ees.eec_tokens`), or a missing/invalid/expired bearer → 401; a valid token whose space-delimited `scope` lacks the per-API scope (the scope string equals the apiName, e.g. `eees-easregistration`) → 403 with `insufficient_scope` in the `WWW-Authenticate` challenge. The rules and answers are those of every NF (TS 29.500 §6.7.3): a token presented over a client certificate must have been issued to the NF instance that the certificate names (TS 33.501 §13.4.1.1.2), else 401. The shipped docker-compose command passes no `--oauth2-jwks-file`, so in that deployment every protected EES operation answers 401; `main.rs` logs a startup warning to that effect.
- **ECS, not NRF**: with `--ecs-uri` set, the EES POSTs an `EESRegistration` to `{ecsApiRoot}/eecs-eesregistration/v1/registrations` and, on 200/201, spawns a refresh task that PUTs the resource every 60 s; without `--ecs-uri` the daemon runs standalone. The initial POST is **retried for as long as the process runs** (500 ms, doubled up to 30 s, less a random part of up to a fifth; #3040), the refresh **re-POSTs** on any non-2xx instead of looping on a resource the ECS no longer has, and the body carries live `easIds` and an `expTime` instead of `null` — see *Restoring a lost registration* below. At a clean shutdown the EES removes its registration. With `--ecs-uri` the EES serves `/metrics` (`EES_METRICS_PORT`) with `ees_ecs_registered`, 1 while the ECS holds the registration.

## Restoring a lost registration, and the ECS role (#107)

**Every ECS route needs a verified caller (#2050).** The `eecs-eesregistration`, `eecs-serviceprovisioning` and `eecs-targeteesdiscovery` routes accept either a verified client certificate (mTLS) or an access token for that API's scope (`eecs-eesregistration`, …), checked by the same per-operation gate as the `eees-*` routes. Anything else gets 401, or 403 for a token without the scope. Under the `production` profile the EES listener verifies a client certificate whenever one is presented, against the policy CA, without demanding one: EECs and EASes hold none. The EES-side ECS client presents its own certificate through the shared profile-following client. Under `dev` nothing presents a credential, so the ECS role answers 401 unless a caller sends a token.

**An EES's certificate names NFTypes `[EES]`, a nextgcore convention (#2210, #2226).** `eecs-eesregistration` admits a caller's own typed certificate only when its RFC 9310 NFTypes, relay types (SCP, SEPP) set aside, are exactly `EES`. `EES` is not a TS 29.510 `NFType`: the EES registers at an NRF as an AF, and no 3GPP certificate profile names an EES. So issue an EES that registers at this ECS a certificate with NFTypes `EES`, not `AF`. A certificate naming `EES` and another type, such as `[EES, AMF]` or `[EES, AF]`, is refused (TS 33.310 §6.1.3c.3: one NF type per instance). That certificate decides even when an access token is presented and agrees with it. An EES with no certificate of its own presents an `eecs-eesregistration` access token instead.

Three things were silently brittle before #107, and one thing was missing entirely.

**The EDGE-6 client.**

| was | now |
|---|---|
| one POST, then `warn!("will operate without ECS")` forever — a transient blip during startup dropped the EES from the registry permanently | retried until the ECS accepts it (#3040), with delays from 500 ms up to 30 s. The body is **rebuilt each attempt**, so an EAS that registered while the ECS was unreachable appears in the registration that finally lands |
| the refresh only ever PUT; a 404 — what an ECS returns for a resource lost across a restart — was logged and the loop kept PUTting forever | any **non-2xx** re-POSTs and adopts the new `registrationId`. Not only 404: a 410 or a schema-version 400 leave the EES in the identical state, and re-creating is idempotent from this side, so the narrower check would buy nothing and loop forever on those |
| `easIds: null` and `expTime: null`, so the ECS's view of this EES was wrong even on the happy path and target-EES selection could never match it | both derived from live state on every POST **and** every refresh. `expTime` is 10 minutes out and the refresh runs every 60 s, so a live EES is never expired while one that stopped refreshing is |

`easIds` is absent rather than `[]` when the EES serves no EAS: the member is optional, and an empty array asserts "serves no EAS" where absent says "not stated". Either way the ECS's discovery does not match it, which is the point — an EES advertising no EAS cannot be selected as a target.

**The ECS role.** All eight ECS-side APIs were unimplemented anywhere in the workspace, so an EEC had no EDGE-4 bootstrap and an EES could not be brought into a deployment through an ECS. `ECS_ROLE=1` now makes this process serve three of them:

| API | Path | What it does |
|---|---|---|
| `Eecs_EESRegistration` | `POST/PUT/PATCH/GET/DELETE /eecs-eesregistration/v1/registrations[/{registrationId}]` | EDGE-6 (TS 29.558 §6.2). Mints the `registrationId` server-side and returns it in `Location`. **404 for an id it does not hold**, which is what makes the client's re-POST recovery reachable. `eesId`, `endPt` and `eecRegConf` are mandatory; all members of the profile are kept. A registration ends at its `expTime`, 10 minutes when the EES proposes none (#3029). A new registration of the same `eesId` by the same consumer replaces the old one. |
| `Eecs_ServiceProvisioning` | `POST /eecs-serviceprovisioning/v1/request` | EDGE-4 (TS 24.558 §7.2.2.2). An `ECSServProvResp` with the EESs of each edge data network, or **204** when none fits (#3026). The EASs and ACR scenarios of `acProfs` choose the EESs, and the PLMN, TAI or cell of the UE in `connInfo` and `locInf` against the service area of the EES. `/subscriptions` is not offered and answers 404. |
| `Eecs_TargetEESDiscovery` | `GET /eecs-targeteesdiscovery/v1/ees-profiles` | TS 29.558 §9.2. The other EESs with the EAS `eas-id`, never the source `ees-id`; both are mandatory. `target-dnai`, `ue-location` and `ac-svc-cont-supp` narrow the answer. None: 404 (#3027). |

| Variable | Default | Effect |
|---|---|---|
| `ECS_ROLE` | unset (off) | `1`/`true`/`yes`/`on` serves the three `eecs-*` APIs from this process. A **runtime** switch rather than a cargo feature, per this project's convention that a feature-gated path is left uncompiled by CI and rots. |

**Limits worth knowing:**

- **Five of the eight ECS APIs are not implemented** — `Eecs_ECSDiscovery`, `Eecs_EASInfoManagement`, `Eecs_ACREvents`, `Eecs_ECSServiceProvisioning` and `Ecas_SelectedEES`. They answer 404, deliberately: a route returning a fabricated 2xx is worse than one that is honest about not existing. #107's own suggested approach scoped the initial surface to three.
- **The role is a role, not a separate `ecsd`.** An ECS has no `nfType` in TS 29.510 — the same fact that made EDGE-6 registration replace this daemon's old NRF self-registration — so a separate binary would gain none of the NF machinery that justifies one, and the registry an ECS matches against is the EAS pool this process already keeps. With `ECS_ROLE` unset the `eecs-*` paths answer 404 exactly as before.
- **The ECS registry is in memory**, like every other piece of EES state, so it is lost on restart — which is precisely the case the hardened client's re-POST recovery handles.
- **The `eecs-*` routes are not OAuth2-gated.** They are a different reference point (EDGE-4/EDGE-6) with different consumers, and requiring an `eees-*` scope would make an EEC's bootstrap need an EAS's token. A test pins the contrast.
- **`ECS_ROLE` is not set by any compose service**, so the default E2E path is unchanged.
- **Capacity and rejection**: the single `--max-eas` value caps each resource family independently in `context.rs` — EAS registrations, EEC registrations, discovery subscriptions, AC-information subscriptions, ACR-management-event subscriptions, and ACR-events subscriptions. ACR records and EEC contexts have their own limits, `--max-acr-records` and `--max-eec-contexts`, and one verified consumer has at most half of each (#3038). A full ACR store first removes finished records, never one in progress. On exhaustion, create handlers return **507** with cause `INSUFFICIENT_RESOURCES`. Mandatory-IE violations return 400 `MANDATORY_IE_MISSING`; a mandatory IE whose value is unusable returns 400 `MANDATORY_IE_INCORRECT` (an `easEventType` outside `EAS_AVAILABILITY_CHANGE`/`EAS_DYNAMIC_INFO_CHANGE`, an `actResult` other than `SUCCESSFUL`/`FAILED`, an `easProf` breaking its schema's constraints such as `status` with `statusVal`); an unusable optional IE returns 400 `OPTIONAL_IE_INCORRECT` (an `easChars` entry with no member or with both `stdEasType` and `easType`, an empty `e3SubscIds`); malformed JSON returns 400 `INVALID_MSG_FORMAT`; changing an immutable `easId`/`eecId` on update returns 403 `MODIFICATION_NOT_ALLOWED`.
- **EAS discovery** (#2317, #2318, #2324): a `request-discovery` that matches no EAS answers **204 No Content** (TS 24.558 §5.3.2.2.2), not 200 with an empty list. `requestorId` is the object of TS 24.558 Table 6.3.5.2.13-1 with exactly one of `eesId`, `easId` and `eecId`, else **400**; a plain string is taken too (#3727). Every `easChars` member an `EASProfile` member answers narrows the result (`easProvId`, `stdEasType` against `type`, `easType` against `flexEasType`, `easSyncInd`, `easSched` which the EAS schedule must cover whole, `svcArea` as a `LocationArea5G`, `easSvcContinuity`, `svcPermLevel`, `svcFeats`, `easBundleInfo`); `appGrpId` is read but not matched. `acChars` entries are `{acProf: ACProfile}`. An `EASProfile` keeps every member of its schema, with `svcArea` as `{topServAr, geoServAr}`.
- **Discovery notifications** (#2317): a discovery subscription is notified for its own `easEventType`, on registration, PUT, PATCH, deregistration and expiry. `EAS_AVAILABILITY_CHANGE` uses `easDiscoveryFilter`: an EAS entering it is reported as it is, one leaving it (or removed) is reported with `statusVal: DISABLED`, which is this EES's reading (the spec does not say how a removal is reported). `EAS_DYNAMIC_INFO_CHANGE` uses `easDynInfoFilter` and fires only for flagged members; with no `easDynInfoFilter` every EAS is monitored for every flag (also a reading). Expired discovery subscriptions are neither notified nor kept.
- **ACR target selection** (#2635): `determine` selects an EAS with the request's `easId` at another server than `sEasEndpoint`, compared by shared address (`uri`, `fqdn`, or an IP address), and the `TARGET_INFORMATION` notification carries the profile registered at the selected endpoint. Before, it was looked up by `easId`, which the S-EAS has too, so it could name the S-EAS.
- **ACR status update** (#2319, TS 23.558 §8.8.3.8): an `actResultInfo` names the UE and the other EAS's endpoint. With the reporting EAS, which is the ACR's other end, these identify the ACR; there is no ACR ID on the wire. The reporting EAS is the caller's own registration of the request's `easId` (#2634): every instance of an application has the same `easId`, so the caller is told by the token's subject, which owns the registration. A caller that has none of that `easId` is refused **403** and nothing changes. The EES requires a token on every route under both SBI profiles, so this holds under `dev` as well; a registration made with a token that names no subject, which only `dev` admits, may be reported for by anyone there. The EES looks the ACR up in this order:
  1. **As T-EES, by the transferred EEC context.** A context transferred here and not yet claimed by an ACR of the same identity must be tied to the report by positive evidence. Either the ACR parameters (`send-acrparamsinfo`, TS 23.558 §8.8.3.9) for its EEC and AC name the reported EAS as `sAsEndPoint` and the reporter's registered endpoint as `tAsEndPoint` (that record is then completed), or the context has a session of the reporter's application (same `easId`: "All EAS instances (e.g. of SA6Video application) will share the same EASID", TS 23.558 §7.2.4) with the reported EAS. When the push named a `tgtEas`, the reporter must be at it. A context with no such evidence does not show which relocation brought it here.
  2. **As the EES holding the ACR** (its S-EES, or both ends): a record for the UE with the reported EAS at one end and the reporter at the other (an EAS registered here, at that endpoint when it is known). An ACR in progress is preferred to a finished one. A finished one means a repeat.
  3. Otherwise **404** `RESOURCE_NOT_FOUND`, and nothing changes. The same applies to a report from an EAS outside the ACR: a registered EAS cannot fail another application's ACR or delete its context.

  Claims are per ACR identity. A context taken by an ACR is not taken again by a report on that ACR, and the contexts an EES held when it started an ACR as S-EES are not taken by a report on that ACR. So a ping-pong report (or its retransmission) never takes the UE's live context for a transferred one. Rule 1 goes first, so when this EES is the T-EES of A→B and the S-EES of the later B→C, a late A→B result still finds A→B. An S-EES record never overwrites the T-EES record kept under the same UE. Two ACs of one EEC relocating at once are two ACRs: the ACR parameters record is keyed by `eecId` and `acId`.

  The first result is applied and notified once (ACT status, and `ACR_COMPLETE` to the UE's subscribers). A repeat, or a conflicting result after it, answers 204 and changes nothing. A later ACR with the same UE and EASes is told apart by its own transferred context (or fresh ACR parameters): it is a new ACR, recorded beside the finished or stale one. Of a UE's (or ACR parameters') finished ACRs kept beside it, only the newest four are kept once their contexts are gone here. A finished ACR whose context this EES still holds is always kept, because its claim protects that context. A retransmission older than that gets 404. `ACR_CANCELLATION` removes the EEC context transferred for that ACR, only at its T-EES, and only if no other ACR in progress or completed relies on it (another AC of the same EEC).

  `e3SubscIds`/`e3NotificationUri` from the T-EAS redirect its EDGE-3 subscriptions (AC information, ACR management event, ACT status) to the new address, all or nothing. The answer is 200 with `e3SubscsStatus` `SUCCESSFUL` or `FAILED`.

  **Known ambiguities.** These come from the wire carrying no ACR ID.
  - A retransmitted A→B result that arrives at B while B→A is in progress has the same UE, the same EASes and the same reporter as a B→A result. It is applied to B→A, the ACR in progress.
  - An EES that is S-EES of an ACR without having recorded it (no Determine, Initiate or Declare here) cannot tell that ACR's report from a T-EES report. It takes it as a T-EES report when a transferred context has evidence for it.
  - A report that arrives before its EEC context push finds no evidence and gets 404. The T-EAS has to report again after the push.
  - A cancellation removes a shared context if the other AC's ACR has not been reported yet.
- **Registration lifecycle** (eesd-12): a sweep every 30 s (`LIFECYCLE_SWEEP_INTERVAL_SECS`) drops expired EAS/EEC registrations, discovery subscriptions and AC information subscriptions (#3039), and notifies the expired EASes to discovery subscribers. It also drops an ACR record 10 minutes after its result, and after `--relocation-lifetime-secs` one without a result and an EEC context whose EEC is not registered here (#3038); a record that names a context held here stays as long as the context; an EEC registration created without `expTime` is minted one 3600 s out (`DEFAULT_EEC_REG_LIFETIME_SECS` in `eec.rs`). All state is in-memory only — there is no state file, and the context is cleared on shutdown.
- **Notification callbacks** (D6, `notifier.rs`): every subscription callback is POSTed to its `notificationDestination` with bounded retry per the `--callback-*` flags. Each callback URI has its own queue, so one that is slow or asks for a long wait delays only itself (#3033). At most 1024 notifications wait in all queues and 128 in one (one more is dropped with a warning); at most 64 requests are open at a time and 4 to one host and port. A `Retry-After` above 60 s is not waited for: the notification is dropped, and so are later ones for that URI during the time it asked for, at most 5 minutes; `suppFeat` negotiation echoes the hex-AND of the consumer's mask with `EES_SUPPORTED_FEATURES = 0x1` (`types.rs`).
- **EEC registration and AC profiles** (#105, TS 24.558 §5.2.2.2): when an EEC registration carries `acProfs`, the EES matches each profile against its registered EASes — but **only for profiles that include `eass`**, because the clause conditions the matching rule on that member. For each such profile the named `easId` must be registered *and* satisfy the profile's `minimumReqSvcKPIs` (`respTime`, `avail`, `reqRate` are compared; `connBand` is not, because it is a `BitRate` string on both sides and this tree has no parser for it). Outcomes:
  - **no profile matched** → the registration is refused with **404** `RESOURCE_NOT_FOUND`, before any resource is created and before any context pull is attempted;
  - **some profiles matched** → **201**, with the failures reported in the response body as `unfulfilledAcProfs` (exactly one failure) or `unfulfillAcProfs` (two or more), per NOTE 2 of the clause. Reason is `EAS_NOT_AVAILABLE` when no EAS answers to the `easId`, `REQ_UNFULFILLED` when one does but misses the KPIs. There is **no 422** — the OpenAPI declares none for `CreateEECReg`, and both members belong to `EECRegistration`, which is the 201 body;
  - `easSelReqInd: true` additionally returns the EASes the EES selected in `discoveredEas`. Omitted or `false` means the EES does not select, and the member is left as the EEC sent it.
  `ueMobilityReq` and `ueType` are stored but drive nothing: the EdgeApp_2 behaviour behind them (subscribing to UE location via NEF/NWDAF) has no path in this binary. `easBundleInfos` is not modelled at all.
- **EEC context relocation** (#105, TS 29.558 §5.10): a registration presenting **both** `eecCntxId` and `srcEesId` makes the EES `GET {api_root of that peer}/eees-eeccontextreloc/v1/eec-contexts?ees-id={--ees-id}&eec-cntx-id={eecCntxId}` and store a retrieved context under its own `cntxId`, so a later pull from this EES serves it. Operational limits:
  - `srcEesId` must name a **configured peer EES**: an entry of `ees.peer_ees`, by its `ees_id` or by its `api_root` spelled the same. The request goes to the configured `api_root`. Any other value asks nobody: the registration succeeds without the context, with one `info` line.
  - `ees.peer_ees` is a list, empty by default, so **no context is relocated until it is set**, on both EESs. A malformed or duplicate entry fails start-up:
    ```yaml
    ees:
      peer_ees:
        - ees_id: ees-b.example.com
          api_root: https://ees-b.example.com:7777
          nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000004e5
    ```
    `nf_instance_id` is the AF instance the peer registers as at the NRF. The peer logs it at start (`EES registered at the NRF as AF nfInstanceId ...`); give it a fixed `--ees-id`, or the id changes at each start. It is also the ID that the peer's client certificate must name.
  - **Security (#1664)**:
    - With `--nrf-uri`, the pull presents an NRF-issued token of scope `eees-eeccontextreloc` for the peer's NF instance alone (`targetNfInstanceId`). It is sent over https only; over http the pull carries no token, and the source EES refuses it with 401.
    - The source EES checks the token against its `--oauth2-jwks-file`, so that file must hold the NRF's public keys. It also checks the token's audience: it must be `AF` or this EES's own AF `nfInstanceId`. A token for any other audience is refused 403 `ACCESS_TOKEN_CLAIM_MISMATCH`, even with the right scope (TS 33.501 §13.4.1.1.2). That includes `EES`: this EES has one trust source and cannot tell a CAPIF-issued token from an NRF-issued one, so CAPIF tokens on this route are out of scope until a separate CAPIF trust source exists.
    - The pull and the push are for peer EESs only: the token's subject must be the `nf_instance_id` of a `peer_ees` entry, else 403 (TS 29.558 §5.10.2.2.2 and §5.10.2.3.2, step 1), under every SBI profile. The scope alone is not enough, as the NRF issues it to any AF.
    - A pulled context is stored only when its `cntxId` is the requested one and its `eecId` the registering EEC's. A context, pulled or pushed, never replaces one held for another `eecId`; such a push is refused 403 and nothing of it is stored.
    - **Known limit:** a pull names a context by its `eec-cntx-id` only (the OpenAPI has no `eecId` parameter), so a peer can read every context whose id it knows.
    - Under the `production` SBI profile the pull is https with this EES's client certificate, whatever scheme `api_root` has. Under `dev` it uses the scheme of `api_root`.
  - The pull is bounded at **3 s** and never fails the registration. An unreachable, 404-ing, or malformed-responding source EES produces a `warn` and a registration that succeeded *without* continuity data — that log line is the only signal, so watch for it.
  - Only one of the two identifiers present is treated as **no** relocation (a context id with no source EES names a context nobody can be asked for, and vice versa).
  - **An ACR Initiate with `eecCtxtReloc` relocates the context** (#3036, TS 24.558 §5.5.2.3.2 c) 3)). With `tEesId` or the endpoint of a T-EES this EES pushes the context to it; with `sEesId` or the endpoint of an S-EES it pulls it from there. The other EES must be in `ees.peer_ees`, and the context must be of the UE of the request (or of its EEC, when it names no UE). A relocation that fails is in the answer and the ACR is not initiated: 400 for an EES that is no peer, 404 for no such context, 502 when the other EES does not take or give it. `implReg` and `selAcrScenariosList` of a T-EES are not passed on to the EEC.
  - **Every EEC registration gets its own context ID** (#3042, TS 24.558 §5.2.2.2.2 c) 3)), returned in `eecCntxId`. It is never the one the EEC sent, and PUT and PATCH do not change it. A pull with it gets a context made from the registration at that moment: the EEC, the UE, the AC profiles, the service continuity support, and in `e1Subs` the discovery and ACR events subscriptions that the same consumer made for the EEC. After a relocation it also has the sessions of the context pulled from the source EES, which stays available under its old ID. The context ends with the registration. If an ACR of the UE has no result yet, it is kept for `--relocation-lifetime-secs`, so that the T-EES can still pull it.
- **Environment variables**: `RUST_LOG` overrides `-e/--log-level` (the `env_logger` builder uses the flag only as the default filter), and `OTEL_EXPORTER_OTLP_ENDPOINT` has no effect: no exporter is built in. These are the only env vars read by this binary's sources.
