# AUSF Configuration

The AUSF (Authentication Server Function, `nextgcore-ausfd`) runs primary UE authentication — both 5G-AKA and EAP-AKA' (RFC 5448/9048) — deriving KAUSF/KSEAF and confirming results to the UDM, per TS 33.501 and TS 29.509 (as cited in the daemon's source comments). Its SBI router (`ausf_sbi_request_handler` in `src/bins/nextgcore-ausfd/src/app.rs`) serves the `Nausf_UEAuthentication` API (`POST /nausf-auth/v1/ue-authentications`, `PUT .../{authCtxId}/5g-aka-confirmation`, `POST .../{authCtxId}/eap-session`, `DELETE .../{authCtxId}`) plus the Wave-6 F-03 producer services `Nausf_SoRProtection` (`POST /nausf-sorprotection/v1/{supi}/ue-sor`) and `Nausf_UPUProtection` (`POST /nausf-upuprotection/v1/{supi}/ue-upu`), both TS 29.509 per code comments (the vendored `specs/TS29509_Nausf_SoRProtection.yaml` / `TS29509_Nausf_UPUProtection.yaml` are referenced from `sor_protection.rs` / `upu_protection.rs`).

Configuration is split between a YAML file (default path `/etc/nextgcore/ausf.yaml`, overridable with `-c/--config`) and command-line flags, with this precedence: the CLI `--sbi-addr`/`--sbi-port` beat the YAML `ausf.sbi.server[0]` address/port, which beat `127.0.0.1`/`7777` (#1312; the YAML used to override the flags). What is registered with the NRF is set apart from the bind: `--sbi-advertise`, `NEXTGCORE_SBI_ADVERTISE`, the YAML `advertise`, then the bind address, never a wildcard. The YAML carries only the SBI endpoint, the NRF URI, and the OAuth2 knob; everything else (log level, UE capacity, TLS flags) is CLI-only. A few environment variables are also read — see the behavior notes. Since the Wave-6 H1 lib split, `main.rs` is a thin wrapper around `nextgcore_ausfd::run()`; all logic including the clap `Args` struct lives in `src/bins/nextgcore-ausfd/src/app.rs`.

> **Honesty note:** AUSF behavior is validated by this project's own unit tests, in-crate strict-peer integration tests (the lib-target exists precisely so peer NF crates can drive the real `ausf_sbi_request_handler` in-process), and the matched-simulator docker E2E suite — not by third-party conformance certification. Known bespoke/non-normative points, all documented in code comments: the `--tls*` CLI flags and the YAML `tls:` block are not wired to the live HTTP/2 server (see below); the listener's TLS comes from `NEXTGCORE_SBI_PROFILE` (mutual TLS under the default `production`, plaintext under the `dev` opt-out every shipped deployment sets); and the registered NFProfile is a simplified subset of TS 29.510.

## Example configuration

From `nextgcore/docker/rust/configs/5gc/ausf.yaml`:

```yaml
# AUSF (Authentication Server Function) Configuration
# Docker container configuration for 5G Core deployment

logger:
  file:
    path: /var/log/nextgcore/ausf.log
  level: info

global:
  max:
    ue: 1024
    peer: 64

ausf:
  sbi:
    server:
      - address: 172.23.0.11
        port: 7777
    client:
      nrf:
        - uri: https://172.23.0.10:7777
    # TLS configuration (G36: SBI TLS)
    # Enable: TLS_ENABLED=true SBI_SCHEME=https docker compose up -d
    tls:
      enabled: false
      cert: /etc/nextgcore/certs/ausf.crt
      key: /etc/nextgcore/certs/ausf.key
      ca: /etc/nextgcore/certs/ca.crt
      min_version: "1.2"
  security:
    pqc:
      enabled: false
      prefer_pqc: false
```

There is no `ausf-oauth2.yaml` variant (despite a code comment mentioning one): the OAuth2 compose overlay (`docker-compose.oauth2.yml`) enables enforcement for the AUSF via the `NEXTGCORE_SBI_OAUTH2_REQUIRE=1` environment variable instead.

## YAML parameters

These are the fields actually deserialized by the daemon (`#[derive(Deserialize)]` structs `AusfYaml`/`AusfSection`/`SbiYaml`/`SbiServerYaml`/`SbiClientYaml`/`NrfClientYaml` in `src/bins/nextgcore-ausfd/src/app.rs`), plus one knob read via a raw `serde_yaml::Value` scan. If the file is missing, or fails to parse as `AusfYaml`, the daemon silently proceeds on CLI defaults (`if let Ok(...)` — a malformed file is not an error).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `ausf.sbi.server[].address` | string | absent → `127.0.0.1` (#1308) | SBI bind address, after `--sbi-addr` (#1312). Only the **first** list entry is read. |
| `ausf.sbi.server[0].advertise` | string | absent → the bind address, unless it is a wildcard | The host registered in the NRF NFProfile and put in callback URIs (#1312). After `--sbi-advertise` and `NEXTGCORE_SBI_ADVERTISE`. A wildcard is never advertised: with a wildcard bind and nothing set here, the NF does not register with the NRF and logs why. |
| `ausf.sbi.server[].port` | u16 | absent → `7777` | SBI bind/advertised port, after `--sbi-port` (#1312). First entry only. |
| `ausf.sbi.client.nrf[].uri` | string | absent → **no NRF** | NRF base URI seeded into the SBI context for NF registration, heartbeat, discovery, and (when OAuth2 is on) token/JWKS. First entry only. If absent, NRF registration and discovery are skipped entirely — the AUSF "will operate without NRF". |
| `ausf.sbi.oauth2.require` | bool | `false` | SBI OAuth2 enforcement (Wave-6 H8; TS 33.501 §13.4.1, TS 29.510 §5.4.2 per code comment). Not part of the typed structs: `oauth2_required()` re-reads the file as a raw YAML value, root-key agnostic (true iff **any** top-level section sets `sbi.oauth2.require: true`). When on, incoming requests need an NRF-issued Bearer token with audience `AUSF` and outbound Nudm calls attach tokens. The `NEXTGCORE_SBI_OAUTH2_REQUIRE` env var, **when set to any value**, wins in both directions. |
| `ausf.disaster_roaming` | bool | `false` | Whether an authentication with `disasterRoamingInd: true` is served (TS 33.501 §6.1.2, #2651). If not, it is refused with 403 `SERVING_NETWORK_NOT_AUTHORIZED` and the UDM is not asked. |
| `ausf.serving_networks` | list of strings | absent → any | The serving networks an authentication may name when neither the network header nor a verified token tells the AMF's network (#2650). Each is `MCC-MNC` or, for an SNPN, `MCC-MNC-NID` with a NID of 11 hexadecimal digits. Anything else fails the start. |
| `ausf.udm_restoration` | object | see [Restoration at the UDM](#restoration-at-the-udm) | How fast the authentication results are given to the UDM again after a data loss (#3628). An unknown key, or a value that cannot work, stops the start. |
| `ausf.served_subscribers` | object | absent → everybody | Which subscribers the profile at the NRF says this AUSF serves (`ausfInfo`): `supi_ranges`, `routing_indicators`, `group_id`. See [Served subscribers](overview.md#served-subscribers). A wrong value stops the start. |

### Parsed-but-inert / decorative YAML fields

Unknown YAML keys are silently ignored by serde. In the shipped `ausf.yaml`, the following blocks are decorative:

- **`logger.level` is read; `logger.file.path` is inert.** The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691). Nothing writes to the YAML's log-file path.
- **`global.max.ue` / `global.max.peer` are inert.** The number of authentications held at once comes from the CLI flag `--max-ue` (default `4096`). `max.peer` is read by nothing in this binary.
- **`ausf.sbi.tls.*` (enabled/cert/key/ca/min_version) is inert.** More honestly: even the CLI `--tls`/`--tls-cert`/`--tls-key` flags only populate the legacy `SbiServerConfig` consumed by the `ausf_sbi_open()` logging shim (`sbi_path.rs`, marked inert by the "ausfd-10" note). The live HTTP/2 server's TLS is set only by the SBI security profile (`NEXTGCORE_SBI_PROFILE`, see [Configuration Overview](./overview.md)).
- **`ausf.security.pqc.*` is inert.** No PQC code path exists in this binary.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-ausfd/src/app.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/ausf.yaml` | Configuration file path (docker passes exactly `-c /etc/nextgcore/ausf.yaml`). |
| `-l, --log-file` | path | unset | Accepted but **not wired** — `init_logging` never reads it; logs go to stdout/stderr. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Disable color output. |
| `-k, --kill` | flag | off | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--sbi-addr` | string | `ausf.sbi.server[0].address`, else `127.0.0.1` (#1308) | SBI bind address; beats the YAML (#1312). |
| `--sbi-advertise` | string | unset | The SBI host advertised to the NRF and in callback URIs (#1312); then `NEXTGCORE_SBI_ADVERTISE`, then `ausf.sbi.server[0].advertise`, then the bind address when it is not a wildcard. |
| `--sbi-port` | u16 | `ausf.sbi.server[0].port`, else `7777` | SBI port; beats the YAML (#1312). |
| `--tls` | flag | off | Feeds only the inert legacy `ausf_sbi_open` config; the live HTTP/2 server ignores it (see above). |
| `--tls-cert` | path | unset | Same caveat as `--tls`. |
| `--tls-key` | path | unset | Same caveat as `--tls`. |
| `--max-ue` | usize | `4096` | Authentications held at once, running and just finished (#2642). Not the number of subscribers: see [Limits](#limits-2642). |
| `--max-kausf` | usize | `65536` | Subscribers whose latest KAUSF is kept for SoR/UPU protection (#2642). Set it to at least the number of subscribers this AUSF serves. |
| `--auth-timeout` | seconds, from 1 | `60` | How long an authentication waits for its next step before it is removed (#2642). |
| `--auth-retention` | seconds | `30` | How long a finished authentication still answers a repeated confirmation (#2642). |

## Behavior notes

- **Admission/rejection on `Nausf_UEAuthentication`:** a malformed or non-5G `servingNetworkName` → 403 `SERVING_NETWORK_NOT_AUTHORIZED` (TS 33.501 §6.1.2, TS 29.509 §6.1.7.3 per code comments); a null/absent `resStar` in the 5G-AKA confirmation → 200 with `AUTHENTICATION_FAILURE` while present-but-bad hex → 400 (TS 29.509 §6.1.6.2.6/§6.1.6.2.8 per code comments); in an EAP session a null `eapPayload`, an AKA'-Client-Error and a Nak → 200 with EAP-Failure and `AUTHENTICATION_FAILURE`, while a missing `eapPayload` → 400 (#2647); `kseaf`/`supi` appear in responses only on success (and `supi` only when the original identity was a SUCI). Unmatched routes get 405; the API version path segment is not validated.
- **Authentication contexts are bound to their creator (#1872, #1907):** every authentication gets a context of its own with a random UUID `authCtxId`. A second one of the same subscriber does not cancel one that is running (#2642). An unknown or ended `authCtxId` gets 404 `CONTEXT_NOT_FOUND`. Confirmation, EAP session and DELETE are refused 403 for any NF but the one that started the authentication, identified by its verified token `sub`, else its client certificate. A token naming another NF than the caller's own certificate is refused, unless the certificate's NFTypes name the SCP and nothing else (indirect communication, #1928). A DELETE removes one authentication; a Deregister removes all of the SUPI that were held when its caller was checked, so one another AMF started meanwhile survives (#1928). An AMF's Deregister removes only what that AMF started (#2642). `ue-authentications/deregister` is for the UDM or the owning NF only (TS 29.509 §5.2.2.3), and never anonymous, dev included: it purges the SoR/UPU anchor KAUSF (#1928). The UDM is recognised by its certificate's NFTypes or, when it reaches the AUSF through an SCP, by a verified access token whose scope carries `nausf-auth:ue-authentications` (#1918). The AUSF registers that resource scope in `nausf-auth`'s `allowedOperationsPerNfType` (TS 29.510 NOTE 11) for the AMF and the UDM, since the OpenAPI defines it for the whole ue-authentications collection (#1964). `nausf-auth` admits the UDM. `POST ue-authentications` (authenticate, §5.2.2.2) is the AMF's (#1964). The caller's type comes from its client certificate's NFTypes or, when relayed by an SCP or identified only by a token, from its NRF profile (looked up by NF instance ID, cached 60 s). A caller whose type cannot be checked is refused, and under `dev` a caller with no verified identity is admitted. A resource-scoped token's `aud` names the producer instances it was granted against, and the AUSF, UDR and NSACF accept their own instance ID as `aud`.
- **NRF registration is best-effort, no retry loop:** with an NRF URI configured, the AUSF PUTs a NFProfile (`/nnrf-nfm/v1/nf-instances/{uuid}`) advertising `nausf-auth`, `nausf-sorprotection`, and `nausf-upuprotection` with `allowedNfTypes` [AMF, UDM, SCP] and `heartBeatTimer: 10`; on success a heartbeat worker runs every 5 s, PATCHing a real load gauge (running authentications vs `--max-ue`, TS 29.510 §5.2.2.3.2 per code comment). On failure it logs a warning and continues without NRF. A heartbeat the NRF answers with 404 re-registers the profile (#434), and the NF deregisters from the NRF on shutdown (#235).
- **The serving network name must be the AMF's own (TS 33.501 §6.1.2, #2650).** The AUSF compares it with everything that tells the AMF's network: the `3gpp-Sbi-Originating-Network-Id` header (PLMN, or SNPN with the NID), and `consumerPlmnId` and `consumerSnpnId` of an access token that the AUSF has verified. If one differs or cannot be read, the answer is 403 `SERVING_NETWORK_NOT_AUTHORIZED` and the UDM is not asked. With none of them, `ausf.serving_networks` decides, and without that list every name is accepted. An NRF puts one PLMN in `consumerPlmnId`; this repository's takes the first of the AMF's profile. So an AMF that serves several PLMNs and sends such a token can only authenticate UEs for that one.
- **UDM resolution order (#2649):** with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDM ([Discovery by the SCP](overview.md#discovery-by-the-scp)). Otherwise the same for the authentication vector and for the result. A discovered UDM, else one that a new discovery finds, else `UDM_SBI_ADDR`/`UDM_SBI_PORT` (port `7777` by default; the docker compose sets `172.23.0.12:7777`).
- **The result goes to the UDM in the background (TS 33.501 §6.1.4.1a, #2649).** It is sent again after 1, 2, 4, 8 and 16 seconds if the UDM does not answer or answers 408, 429 or 5xx. Then, and at once for any other error, it is given up: `ausf_udm_reports_given_up_total` counts it and the log names the `authCtxId`. A newer result of the same subscriber and serving network replaces one that waits. Waiting results are lost when the AUSF stops.
- **A DELETE also removes the result at the UDM (TS 29.509 §5.2.2.2.5, #2645),** with `authRemovalInd` in a PUT to the resource the UDM named in its `Location`. It is sent again in the same way. The AMF gets its 204 at once, whatever the UDM answers. A result that the UDM does not have yet is not sent any more. When the answer to a result was lost (timeout, connection cut, 504 of an SCP), the UDM may have stored it (#3293): the AUSF sends it again until the `Location` says where it is, and then removes it. If that fails in all tries, `ausf_udm_reports_given_up_total{report="removal"}` counts it.
- **When the UDM gives no vector (#2644),** the first request and a resynchronisation answer alike. The refusals of TS 29.509 Table 6.1.7.3-1 are passed on with their status and cause: 403 `AUTHENTICATION_REJECTED`, `SERVING_NETWORK_NOT_AUTHORIZED`, `INVALID_HN_PUBLIC_KEY_IDENTIFIER` and `INVALID_SCHEME_OUTPUT`, 404 `USER_NOT_FOUND`, 501 `UNSUPPORTED_PROTECTION_SCHEME`. No answer, or no UDM known, gives 504 `UPSTREAM_SERVER_ERROR`. Everything else gives 500 `AV_GENERATION_PROBLEM`, also a 403 or 404 without one of these causes, since that may be about the AUSF's own access token or the URI. The reason is in the ausf log, not in the answer.
- **Passed on to the UDM (#2651):** `cellCagInfo` (1 to 64 CAG IDs), `n5gcInd`, `nswoInd`, `disasterRoamingInd` and `aun3Ind` go to the UDM as the AMF gave them, also when an EAP session is resynchronised. One of the wrong type gets 400 `OPTIONAL_IE_INCORRECT`. The AUSF acts on `disasterRoamingInd` and `nswoInd`: it has no EAP-TLS for N5GC devices. The UDM of this repository refuses `n5gcInd` and `aun3Ind`.
- **Non-seamless WLAN offload (#2657, TS 33.501 Annex S).** An NSWOF authenticates a UE with `nswoInd: true` and the serving network name `5G:NSWO`. One without the other gets 403 `SERVING_NETWORK_NOT_AUTHORIZED`. Only an NF of the type NSWOF may start it, and an NSWOF may start nothing else. The method is EAP-AKA'. The answer to a success has `msk` and no `kSeaf`. The KAUSF for SoR and UPU protection stays the one of the last 5GS authentication, and the UDM is told no result. The subscription has to allow it, see [the UDR](udr.md#behavior-notes). Not supported: an NSWOF of another PLMN through a SEPP (403). This repository has no NSWOF.
- **SoR/UPU are fail-closed** (per the module-header invariants in `sor_protection.rs`/`upu_protection.rs`): no per-SUPI KAUSF anchor (no completed primary authentication) → 404 `CONTEXT_NOT_FOUND`, never a MAC over a zero key; counter about to wrap → 503 `COUNTER_WRAP` with the counter not consumed (TS 33.501 §14.1.3/§6.14.2.3 per code comments); anything not encodable byte-exactly → 400.
- **No state files — everything is in-memory.** A restart loses all auth contexts and the SoR/UPU anchors/counters. `DELETE .../{authCtxId}` zeroizes the context's KAUSF/KSEAF/XRES* (TS 33.501 §6.1.4.1a per code comment) but deliberately keeps the per-SUPI anchor store so SoR/UPU keep working afterwards (TS 33.501 §6.14.1 per code comment).
- **Environment variables** read by this binary: `NEXTGCORE_SBI_OAUTH2_REQUIRE` (checked *before* the YAML; truthy = `1`/`true`/`TRUE`/`yes` — any other set value forces OAuth2 **off** even if the YAML says `true`), `OTEL_EXPORTER_OTLP_ENDPOINT` (no effect: no exporter is built in), and `UDM_SBI_ADDR`/`UDM_SBI_PORT` (UDM fallback only — NRF discovery results take precedence). With OAuth2 enabled but no NRF URI configured, the server fails closed and 503s every request (per the code comment referencing `nextgcore-sbi` `server.rs`).

## Limits (#2642)

3GPP sets none of these numbers. They are this implementation's choice.

- **Authentications (`--max-ue`).** An authentication is stored once the UDM has answered, so an identity the UDM refuses takes no place. It is removed `--auth-timeout` seconds after its last step, or `--auth-retention` seconds after its result. The first result is final, and the UDM is told it once. After a success, repeating the right confirmation gets the same answer; a wrong one gets `AUTHENTICATION_FAILURE` without a key and changes nothing. A resynchronisation (`resynchronizationInfo`) ends the running authentication whose RAND it names, if the same NF started it.
  When the table is full, a new authentication is always served: the oldest finished one makes room. If all are running, the oldest of the subscriber with the most of them is dropped, or the oldest of all if each subscriber has one. `ausf_authentications_dropped_total` counts the running ones dropped; the UE of such a one has to start again. A subscriber that has authenticated is not affected: its KAUSF is kept apart, below.
  To size it, take the subscribers that may authenticate at the same time at the busiest moment, for example after a restart of a gNB or an AMF, and leave room for those whose UE never answers: each holds its place for `--auth-timeout`. An entry takes at most 3 KB, so the default needs up to 12 MB when full.
- **KAUSF (`--max-kausf`).** The AUSF keeps the latest KAUSF of each subscriber, with the SoR and UPU counters, for Nausf_SoRProtection and Nausf_UPUProtection (TS 33.501 §6.14.1). It has no time limit. Set the flag to at least the number of subscribers this AUSF serves. An entry takes roughly half a kilobyte, so the default needs about 32 MB when full. When it is full, the KAUSF of the oldest authentication is removed and wiped. SoR and UPU protection for that UE then get 404 `CONTEXT_NOT_FOUND` until it authenticates again; its registration is not affected. `ausf_kausf_evicted_total` counts each one, and the log warns at most once a minute.
- **A late DELETE.** The AMF may delete an authentication result hours later, when it purges the UE (TS 29.509 §5.2.2.2.5). The KAUSF entry keeps the `authCtxId` and the NF that started the authentication, without a key of its own, so the DELETE is still answered 204 and passed on to the UDM. After a newer authentication or an eviction it gets 404.

## Restoration at the UDM

When a UDR has lost data, the UDM tells the AUSF which UEs may be affected (TS 23.527 §6.7.2, #3628). The AUSF then gives the UDM the results of their authentications again. **Update the UDM before the AUSF:** an older UDM lets an old result replace a later one of another AUSF.

- What the AUSF has is the latest successful authentication of a UE, as long as its KAUSF is kept (`--max-kausf`) and the AMF has not deleted it. After a restart it has none.
- `ausf.udm_restoration` has the keys, the defaults and the pauses of [`amf.udm_restoration`](amf.md#restoration-at-the-udm).
- **Alarm on `ausf_udm_restoration_waiting_ues`** when it does not go down after a data loss. `ausf_udm_restoration_ues_total{result}` counts the UEs that wait no longer: `restored`, `authenticated_elsewhere` (the UDM has a later result) and `given_up`.
- The notification can name the data to restore. No such name is about the AUSF (TS 29.503 Table 6.2.6.3.8-1), so with `dataToResync` the AUSF does nothing.
- The AUSF is notified at `/nausf-callback/v1/data-restoration-notify/{token}`, which is in its NRF profile. Without an access token it takes the notification only from a UDM, by its client certificate and the NRF.

## Metrics endpoint (#1334)

`AUSF_METRICS_PORT` (default `9090`) and `NEXTGCORE_METRICS_BIND` (default `127.0.0.1`, #837) place the unauthenticated Prometheus `/metrics` endpoint. The compose file and manifests set `0.0.0.0` inside the private container/pod network and publish no host port; the Kubernetes Service port is ClusterIP. The series are listed in the [Observability](../observability.md) chapter.
