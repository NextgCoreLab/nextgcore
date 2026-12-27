# PIN Configuration

The PIN server (Personal IoT Network, `nextgcore-pind`) manages Personal IoT Networks: PIN creation and lifecycle, PIN Element (PINE) registration/discovery, PEGC gateway relay paths, and the liveness of its PEMCs, per TS 23.542 (as cited in the daemon's source comments, which model the PIN-6 §6.4.7, PIN-7 §6.4.8, and PIN-8 §6.4.9 reference points). Per those same code comments, the PIN server is an *application-enablement-layer* entity, **not** a 5GC SBI Network Function — there is no `PIN` NfType in TS 29.510 and no `Npin_PINManagement` service in 3GPP — so the daemon deliberately does **not** register with the NRF. It serves a NextGCore-internal REST binding under the `/pinapp/v1` prefix: `POST/GET /pinapp/v1/pins`, `GET/PATCH/DELETE /pinapp/v1/pins/{pinId}`, `POST/GET /pinapp/v1/pins/{pinId}/elements` (register/discover), `GET/DELETE /pinapp/v1/pins/{pinId}/elements/{elementId}`, `PUT .../elements/{elementId}/heartbeat`, `PUT .../elements/{elementId}/availability`, `POST /pinapp/v1/pins/{pinId}/configuration`, and `PUT /pinapp/v1/elements/{elementId}/relay`.

Configuration is CLI-flags-only. The clap `Args` struct accepts `-c/--config` with default path `/etc/nextgcore/pin.yaml`, but the daemon **never opens or parses that file** — there are no `#[derive(Deserialize)]` config structs anywhere in the crate, and `args.config` is referenced only by a unit test asserting its default value. Every runtime knob (bind address/port, TLS, pool sizes, lifecycle defaults, trust policy) is a CLI flag; two environment variables (`RUST_LOG`, `OTEL_EXPORTER_OTLP_ENDPOINT`) are also read (see Behavior notes).

> **Honesty note:** PIN behavior is validated by this project's own unit tests and matched-simulator docker E2E only, not by third-party conformance certification. The `/pinapp/v1` REST binding is a bespoke NextGCore-internal API modelling TS 23.542 procedures — 3GPP defines no Stage-3 wire protocol for a PIN SBI service, so nothing here is normative on the wire. The `x-caller-supi` header is a bespoke, unverified NextGCore extension (per the PIND-10 code comments), trusted only when explicitly enabled.

## Example configuration

From `nextgcore/docker/rust/configs/5gc/pin.yaml`:

```yaml
# PIN (Personal IoT Network) Manager Configuration
logger:
  level: info

pin:
  sbi:
    server:
      - address: 0.0.0.0
        advertise: 172.23.0.35
        port: 7777
  nrf:
    uri: https://172.23.0.10:7777
```

The docker deployment mounts this file at `/etc/nextgcore/pin.yaml` (read-only) but configures the daemon entirely via its `command:` line: `--sbi-addr 172.23.0.35 --sbi-port 7815 --nrf-uri https://172.23.0.10:7777` (`docker/rust/docker-compose.yml`).

## YAML parameters

**None.** Unlike the other NF daemons, `nextgcore-pind` deserializes no YAML at all: there is no config-file `#[derive(Deserialize)]` struct in `src/bins/nextgcore-pind/src/main.rs` or `context.rs` (`serde_json` is used only for HTTP request/response bodies), and the `--config` path is parsed by clap but never read from disk. All configuration comes from the command-line flags below.

### Parsed-but-inert / decorative YAML fields

Because the daemon never reads the file, **every field in the shipped example YAML is decorative**:

- **`logger.level` is read.** The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691).
- **`pin.sbi.server[]` (address/advertise/port) is inert.** The SBI bind address and port come from `--sbi-addr`/`--sbi-port`. Note the example file says port `7777` while the docker deployment actually launches the daemon with `--sbi-port 7815` — the YAML value is not consulted.
- **`pin.nrf.uri` is inert.** The NRF location comes from `--nrf-uri`, and is used only to locate the NRF JWKS endpoint when OAuth2 enforcement is on (the daemon does not register with the NRF at all).

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-pind/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/pin.yaml` | Configuration file path. **Accepted but never read** — the daemon performs no YAML parsing. |
| `-l, --log-file` | path | unset | Declared but not applied — the field is never read after parsing; logging goes to env_logger's default output. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Declared but not applied — the field is never read after parsing. |
| `--sbi-addr` | string | `127.0.0.1` (loopback, #1308) | Server bind address (docker passes `172.23.0.35`). |
| `--sbi-port` | u16 | `7815` | Server port. The docker deployment also uses `7815` (not `7777` like most NFs). |
| `--tls` | flag | off | Enable TLS on the server. |
| `--tls-cert` | path | `/etc/nextgcore/tls/server.crt` (when `--tls`) | TLS certificate file. |
| `--tls-key` | path | `/etc/nextgcore/tls/server.key` (when `--tls`) | TLS private key file. |
| `--max-pins` | usize | `1024` | Maximum concurrent PINs in the context pool. At the cap, PIN create fails with HTTP **507** `MAX_PINS_REACHED`. |
| `--nrf-uri` | string | `http://127.0.0.1:7777` | Used **only** to derive the NRF JWKS URI when `--require-oauth2` is set (PIND-10 per code comment). No NF registration or heartbeat is performed. |
| `--require-oauth2` | flag | off | Enforce OAuth2 bearer-token verification on every request (signature + expiry against the NRF JWKS; TS 33.501 §13.4 per code comment). No audience check is set, since PIN is not a TS 29.510 NfType. A verified token's `sub` is the caller identity whenever present (#1953), with or without this flag. |
| `--trust-caller-supi-header` | flag | off | Trust the bespoke `x-caller-supi` header as caller identity. Off by default because it is unverified and forgeable; LAB USE ONLY: any client that completes TLS could then claim any SUPI, so it is refused at startup under the `production` SBI profile (#1849), where the caller identity comes from a verified token (`--require-oauth2`). |
| `--default-pin-lifetime-secs` | u64 | `86400` | Default PIN lifetime assigned as the Expiration time at PIN create (TS 23.542 Table 8.5.2.3.3-1 per code comment). |
| `--default-heartbeat-secs` | u64 | `30` | Default per-PIN Heartbeat Timer assigned at PIN create. |
| `--require-pegc-at-create` | flag | off | When set, PIN creation fails with HTTP **409** `NO_PEGC_AVAILABLE` (TS 23.542 §8.5.2.2 per code comment) unless the owner already has a gateway-capable element (or a PEMC acting as PEGC) registered. Off by default so a fresh owner can bootstrap their first PIN. |
| `--reaper-interval-secs` | u64 | `30` | Background liveness-reaper interval. `0` disables the reaper entirely: no PEMC is marked as not available, and no PIN expires. |
| `--max-pins-per-owner` | usize | `16` | The most PINs of one owner. The next one is refused with HTTP **403** `MAX_PINS_PER_OWNER_REACHED`. |
| `--max-elements-per-pin` | usize | `256` | The most elements of one PIN. The next one is refused with HTTP **403** `MAX_ELEMENTS_REACHED`. |
| `--application-server` | string | none | An identity (the `sub` of its access token) that may register as an application server (#3373). Can be repeated. |
| `--element-removal-secs` | u64 | `0` | Remove an element that was not available for this long. `0` keeps it until it is deregistered or its PIN is deleted. |

## Behavior notes

- **No NRF registration.** Per the PIND-01 code comment, the former `register_with_nrf` helper (which advertised an invented `nfType: "PIN"`) was removed; the daemon never registers, heartbeats, or deregisters with the NRF. Service discovery for the PIN application is out of band of the 5GC SBA. `--nrf-uri` exists solely for JWKS fetch under `--require-oauth2`.
- **Caller-identity ladder (PIND-10).** Identity is resolved in priority order: (1) the verified JWT `sub` claim, honored whenever the server layer verified a token (#1953: only the server sets it, after verifying it, so `--require-oauth2` need not be on); (2) `x-caller-supi`, honored only under `--trust-caller-supi-header`. `3gpp-Sbi-Consumer-Info` is never an identity source: it is TS 29.500 §5.2.3.3.7 consumer information, not a SUPI (#2103). With neither trust source enabled, every caller is anonymous and all **management** operations are denied (per the code's own doc comment, "every management/state-changing operation"): PIN create fails with **403** `AUTHENTICATION_REQUIRED`, and PIN delete and element deregister fail with **403** because the owner-or-PEMC authorization check never matches an empty caller. An element registration without an identity is refused with **403** `AUTHENTICATION_REQUIRED` too, except under the `dev` SBI profile, where it adds a regular element. Heartbeat, relay and element GET are for the element itself, the PIN owner and the PEMCs of the PIN.
- **Admission/rejection semantics.** PIN create requires an authenticated caller (else **403** `AUTHENTICATION_REQUIRED`) whose identity matches the asserted `ueId` (else **403** `UE_ID_MISMATCH`); missing mandatory IEs (`ueId`/`securityCredentials` on create, `ueIdentifier`/`securityCredentials`/`pineAddress`/`port` on element register — TS 23.542 Tables 8.5.2.3.2-1 and 8.4.2.3.2-1 per code comments) return **400** `MANDATORY_IE_MISSING`. A successful create returns **201** carrying `pinId`, `expirationTime`, and `heartbeatTimer`. Role-authorization failures (non-owner delete/deregister, relay on a non-PEGC) return **403** `application/problem+json` with NextGCore-specific `urn:nextgcore:pin:*` type URIs.
- **Who may add an element.** The PIN owner, a PEMC of the PIN, and a UE that the PIN names in `allowedUeIds` (TS 23.542 §6.3.5); anyone else gets **403** `ELEMENT_NOT_ALLOWED`. Such an allowed UE gets a regular element, whatever type it asks for: `roleOfPemc`/`roleOfPegc` are `true` only when the role was granted (PIND-06).
- **Liveness (TS 23.542 §8.5.12.1).** Elements and gateways send their heartbeats to the PEMC, and the PEMC sends its own to the server (`PUT .../elements/{id}/heartbeat`). So the heartbeat timer applies to PEMCs only (`0`: none). One that misses it is shown with `"available": false`, and a secondary PEMC takes over; a later heartbeat brings it back. For any other element, a PEMC or the owner reports `{"available": false}` or `true` at `PUT .../elements/{id}/availability`.
- **Gateways.** One gateway can serve several PINs of its owner. When it is gone, each PIN that has it as default takes its own next one, else one of another PIN of the owner, else none. With no default, the next gateway that registers in the PIN becomes it. `gatewayId` of an element is always the default of its PIN.
- **The life of a PIN.** `PATCH /pins/{pinId}`, by the owner or a PEMC, sets `name`, `notificationUri`, `allowedUeIds` and `validityDuration` (seconds from now; null removes a member), `expirationTime` (epoch seconds, at most `--default-pin-lifetime-secs` from now; the answer has the granted one) and `active`. The first four are also taken at creation. At its expiration time a PIN that is still valid is set inactive, and any other PIN is deleted (§8.5.13.1). An inactive PIN takes no element and no relay path (**409** `PIN_NOT_ACTIVE`); `{"active": true}` activates it and, if its time is over, gives it a new lifetime.
- **Update of an element (§8.4.2.2.7).** `PATCH /pins/{pinId}/elements/{elementId}`, by the element itself, the owner or a PEMC, changes `pineAddress`, `port`, `macAddress`, `vendorName`, `deviceDescription`, `capabilities` and `notificationUri`. null removes a member; an address and a port always stay. The identifiers and the role do not change, and another member is refused with **400**. The answer is the element as GET gives it.
- **Application servers (§8.8).** An AS that `--application-server` names POSTs `asId` (its own identity), `serviceId`, `connectivityInfo` (an address, a host name or a URI) and optionally `expirationTime` (epoch seconds) to `/pinapp/v1/application-servers`. The answer is **201** with `registrationId` and the granted `expirationTime`, at most `--default-pin-lifetime-secs` from now. At that time the registration ends, unless a `PATCH` at `/application-servers/{registrationId}` renewed it. `GET` and `DELETE` there are for the same AS too. The owner or a PEMC of any PIN finds the servers of a service with `GET /application-servers?service-id=…`, **404** `AS_NOT_FOUND` when there is none. An AS has at most 64 registrations.
- **Service switch (§8.7.2.1).** An element moves an application session to another element of its PIN: its UE POSTs `pinClientId` (its own), `applicationClientId`, `applicationServerId`, `applicationSessionId`, and optionally `applicationSessionDescriptor` (text without spaces) and `targetPinClientId` to `/pins/{pinId}/service-switch`. Without a target the server takes an available element that has the `applicationClientId` in its `capabilities`, and the answer names it. The server POSTs the switch with `"requestType": "SERVICE_SWITCH_CONFIGURE"` to the `notificationUri` of the primary PEMC, and only `{"response": "ACCEPT"}` is a yes. Then it POSTs the switch with `"event": "SERVICE_SWITCH"` and `subscriptionId` to the application server, up to three times. The answer is **200**, or **409** with `NO_TARGET`, `PEMC_NOT_REACHABLE`, `AS_NOT_SUBSCRIBED`, `SWITCH_REFUSED` or `PIN_NOT_ACTIVE`.
- **Subscriptions to service switches (§8.7.2.1.4).** An AS that `--application-server` names POSTs `asId`, `pinId`, `subscribedEvent` (`SERVICE_SWITCH`), `notificationUri` and optionally `expirationTime` to `/pinapp/v1/service-switch-subscriptions`. The answer is **201** with `subscriptionId` and the granted `expirationTime`, as for a registration. `PATCH` at `/service-switch-subscriptions/{subscriptionId}` renews or changes it, `DELETE` ends it. An AS has at most 256.
- **Service continuity (§8.9.2.1.4).** When a session of an element goes through another PEGC, the UE of a PEMC POSTs `requesterPineId` (that PEMC), `pineId`, `sourcePegcId`, `targetPegcId`, `applicationClientId`, `applicationServerId`, `applicationSessionId` and optionally `applicationSessionDescriptor` to `/pins/{pinId}/service-continuity`. The identifiers of the elements are their `elementId`. The target becomes the `gatewayId` of the element, for all its sessions, and stays that while it is an available PEGC of the PIN, whoever is the default PEGC. The server POSTs `"event": "SERVICE_CONTINUITY"` with `subscriptionId`, `pineIds`, `pegcId` and the session to the application server, if that subscribed. The answer is **200**, or **403** `PEMC_REQUIRED`, **404** `PIN_NOT_FOUND` or `ELEMENT_NOT_FOUND`, or **409** with `NO_TARGET`, `NOT_ITS_GATEWAY` or `PIN_NOT_ACTIVE`. It has no service continuity policy, as this server keeps none.
- **Subscriptions to service continuity (§8.9.2.1.6).** As for service switches, at `/pinapp/v1/service-continuity-subscriptions` and with `SERVICE_CONTINUITY` as the `subscribedEvent`. An AS has at most 256 of these too.
- **Another PEMC or PEGC on request (§8.5.10).** The owner or a PEMC POSTs to `/pins/{pinId}/configuration`: `requesterPineId` (an element of the caller), `authorizationType` (`PEMC_ROLE_CHANGE` or `PEGC_ROLE_CHANGE`), `predecessorPineId` (who has the role now), and optionally `successorPineId` and `additionalPemcIds`. The successor is an available element of the PIN that has the role, or a plain one that gave `PEMC` or `PEGC` in its `capabilities`. Without `successorPineId` the server takes one that has the role already. It POSTs `{"pinId", "requestorId", "modificationType", "elements"}` to the `notificationUri` of the successor (`PEMC_ASSIGNMENT` with `pinProfile`, or `PEGC_ASSIGNMENT`), and only the answer `{"response": "ACCEPT"}` is a yes; an element without an address is not asked. The answer is **200** with `successorPineId`, `pinProfile`, `elements` and `additionalPemcIds`, or **409** with `NOT_IN_ROLE`, `NO_SUCCESSOR` or `ROLE_REFUSED`. The other members get `PEMC_CHANGED` or `PEGC_CHANGED` with `elementId`, `pineAddress` and `port`.
- **Notifications (§8.5.3.2.3).** When the server deletes or deactivates a PIN on its own, it POSTs `{"pinId", "event"}` to the `notificationUri` of the PIN and to those that its PEMCs gave when they registered, up to three times. `event` is `PIN_DELETED`, or `PIN_DEACTIVATED` with `validityEndTime`. Under the `production` profile an address must be https and must not name this host or a link-local address.
- **No persistence; environment variables.** All PIN/element state lives in in-memory maps — there is no state file, so a restart loses everything. The binary reads two environment variables: `RUST_LOG` (overrides `-e/--log-level` via env_logger) and `OTEL_EXPORTER_OTLP_ENDPOINT` (no effect: no exporter is built in).
