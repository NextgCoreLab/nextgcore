# SEPP Configuration

The SEPP (Security Edge Protection Proxy, `nextgcore-seppd`) secures inter-PLMN (roaming) signaling per TS 29.573 and TS 33.501 (as cited in the daemon's source comments). It runs two HTTP servers: a consumer-facing SBI server where home-PLMN NFs send outbound roaming requests (forwarded to the peer SEPP over N32-f), and an N32 listener serving the TS 29.573 endpoints `POST /n32c-handshake/v1/exchange-capability` (§6.1.5.2 per code comment), `POST /n32c-handshake/v1/exchange-params` (§6.1.5.3), `POST /n32c-handshake/v1/n32f-error` (§6.1.5.4), and `POST /n32f-forward/v1/n32f-process` (§6.2, PRINS mode). In TLS mode it takes the SBI requests of a peer SEPP on every other path (§5.3.3.1). The consumer-facing SBI server also serves `GET /nsepp-telescopic/v1/mapping` (`Nsepp_Telescopic_FQDN_Mapping`, TS 29.573 §5.4/§6.3) to NFs in its own PLMN. Both TLS and PRINS N32-f security schemes are implemented; PRINS applies JWE/JWS protection per TS 29.573 §6.3 with the key hierarchy derived from the N32-c TLS RFC 5705 exporter per TS 33.501 §13.2.4.4.1 (all citations from the daemon source, `n32_server.rs`/`n32c_handler.rs`/`sbi_path.rs`).

Configuration is unusual for this project: the daemon accepts a YAML file path (default `/etc/nextgcore/sepp.yaml`, overridable with `-c/--config`), but **it never deserializes the file** — `main.rs` only checks the path exists, reads it, and logs its size in bytes. Every functional setting (bind addresses, ports, TLS, peers, PLMNs, security schemes) comes from command-line flags. Two environment variables are read: `OTEL_EXPORTER_OTLP_ENDPOINT` and `RUST_LOG` (which overrides `--log-level`).

> **Honesty note:** SEPP behavior is validated by this project's own unit tests and matched-simulator Docker E2E only, not by third-party conformance certification or interop against another vendor's SEPP. The N32-c/N32-f handshake and PRINS JWE/JWS protection are exercised SEPP-to-SEPP within this codebase. Bespoke/non-normative aspects: the shipped YAML config files are entirely decorative (see below), the `-k/--kill` flag is refused with an error (not supported), `--log-file` is parsed but never used, the daemon performs **no NRF registration** (its state machine contains `nnrf-nfm` handlers but nothing initiates a registration and there is no NRF URI flag). Two modules that presented as SEPP security — `zero_trust.rs` (a policy engine citing TS 33.501 §13) and `pqc_security.rs` (a hand-rolled post-quantum layer), 1098 lines between them — were **deleted** in #100: neither was invoked from any runtime path, TS 33.501 §13.2 mandates neither, and post-quantum protection is provided at the TLS layer (hybrid X25519MLKEM768) rather than in the application.

## Example configuration

From `nextgcore/docker/rust/configs/sepp1.yaml` (the home-PLMN SEPP):

```yaml
# NextGCore SEPP1 (Security Edge Protection Proxy) Configuration
# Home PLMN SEPP for Docker deployment with Rust implementation

logger:
  file:
    path: /var/log/nextgcore/sepp1.log
  level: info

global:
  max:
    ue: 1024
    peer: 64

sepp:
  default:
    tls:
      server:
        private_key: /etc/nextgcore/tls/sepp1.key
        cert: /etc/nextgcore/tls/sepp1.crt
      client:
        cacert: /etc/nextgcore/tls/ca.crt
  sbi:
    server:
      - address: 172.22.0.51
        port: 7777
    client:
      scp:
        - uri: http://172.22.0.50:7777
      nrf:
        - uri: https://172.22.0.10:7777
  n32:
    server:
      - sender: sepp1.localdomain
        scheme: https
        address: 172.22.0.51
        port: 7778
        n32f:
          scheme: https
          address: 172.22.0.51
          port: 7779
    client:
      sepp:
        - receiver: sepp2.localdomain
          uri: https://sepp2.localdomain:7778
          resolve: 172.22.0.52
          n32f:
            uri: https://sepp2.localdomain:7779
            resolve: 172.22.0.52
```

The variant `sepp2.yaml` (visited-PLMN SEPP) is the mirror image: log path `sepp2.log`, TLS key/cert `sepp2.key`/`sepp2.crt`, SBI/N32 address `172.22.0.52`, sender `sepp2.localdomain`, and the peer entry pointing back at `sepp1.localdomain` (`172.22.0.51`).

Neither file is mounted by any compose file. The shipped `docker-compose.yml` runs the single `sepp` service with `command: ["--sbi-addr", "172.23.0.38", "--sbi-port", "7777"]` and no config volume — note the YAML files even reference a different subnet (`172.22.0.x`) than the live deployment (`172.23.0.x`).

## YAML parameters

**None.** This binary defines no `#[derive(Deserialize)]` configuration structs. In `src/bins/nextgcore-seppd/src/main.rs`, if the `--config` path exists the file is read with `std::fs::read_to_string` and the daemon logs `Configuration file loaded (N bytes)` — the content is never parsed. (The `serde::Deserialize` derives elsewhere in the crate — `n32c_build.rs`, `n32c_handler.rs`, `prins.rs`, `jose.rs`, `n32_server.rs` — are N32-c/N32-f wire-message types, not configuration.) All configuration is via CLI flags below.

### Parsed-but-inert / decorative YAML fields

Everything in the shipped example YAML is inert. The functional equivalents, where they exist, are CLI flags:

- **`logger.level` is read; `logger.file.path` is inert.** The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691). There is no working log-file output (`--log-file` is declared in the `Args` struct but never referenced again).
- **`sepp.sbi.server[]` (address/port)** — inert. The consumer SBI bind comes from `--sbi-addr`/`--sbi-port`.
- **`sepp.n32.server[]` (sender/scheme/address/port/n32f)** — inert. Use `--n32-addr`/`--n32-port` (single listener; the separate n32f port in the YAML has no equivalent — N32-c and N32-f share one listener) and `--sender` for the FQDN.
- **`sepp.n32.client.sepp[]` (receiver/uri/resolve)** — inert. Peers come from repeatable `--peer-sepp fqdn=apiroot` flags; there is no `resolve` (DNS-override) equivalent.
- **`sepp.default.tls.*`** — inert. Use `--tls`, `--tls-cert`, `--tls-key`, `--n32-mtls-cacert`, `--n32-client-cert`, `--n32-client-key`, `--n32-ca-cert`.
- **`sepp.sbi.client.nrf[].uri` / `sepp.sbi.client.scp[].uri`** — inert with **no CLI equivalent at all**: the daemon never contacts an NRF or SCP.
- **`global.max.ue` / `global.max.peer`** — inert. The real pool limits are `--max-node` and `--max-assoc`.

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-seppd/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/sepp.yaml` | Configuration file path (read but not parsed — see above). |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-l, --log-file` | path | unset | Declared but **never used** — no file logging is wired up. |
| `-m, --no-color` | flag | off | Disable color output. |
| `-k, --kill` | flag | off | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--sbi-addr` | string | `127.0.0.1` | Consumer-facing SBI server bind address (docker passes `172.23.0.38`). |
| `--sbi-port` | u16 | `7777` | Consumer-facing SBI server port. |
| `--n32-addr` | string | unset | N32 listener address. The N32 listener starts **only** if both `--n32-addr` and `--n32-port` are given. |
| `--n32-port` | u16 | unset | N32 listener port. |
| `--tls` | flag | off | Enable TLS on both the SBI server and the N32 listener/client. |
| `--tls-cert` | path | unset | TLS server certificate (PEM). |
| `--tls-key` | path | unset | TLS server private key (PEM). |
| `--sender` | string | unset | This SEPP's FQDN; when set it is sent as `3gpp-sbi-sender-sepp` on N32-f, otherwise the header is omitted. |
| `--max-node` | usize | `16` | Maximum peer SEPP nodes in the context pool. |
| `--max-assoc` | usize | `8192` | Maximum associations in the context pool. |
| `--serving-plmn` | string, repeatable | empty | Serving PLMN as `mcc:mnc` (e.g. `999:70`): a 3-digit MCC and a 2-3 digit MNC (TS 23.003 §2.2). A malformed value fails the command line (#2115); it used to be warned about and ignored. Used to decide whether a target FQDN is in a *visited* PLMN. |
| `--prins` | flag | off | Advertise the PRINS security capability in addition to TLS. |
| `--peer-sepp` | string, repeatable | empty | Peer SEPP as `fqdn=apiroot` (e.g. `sepp.visited.com=http://10.0.0.2:7778`); one N32-c handshake is initiated per entry at startup. Under the `production` SBI profile every apiroot must be `https` (else startup fails), and peers are dialled with this SEPP's client certificate (`--n32-client-cert`/`--n32-client-key`, else `NEXTGCORE_SBI_TLS_CLIENT_*`) verified against `--n32-ca-cert`, else the profile CA, and never the public web roots (#1848). |
| `--peer-plmn` | string, repeatable | empty | A PLMN ID that a peer SEPP may represent, as `fqdn=mcc:mnc` (e.g. `sepp.visited.com=001:01`), with the digits of `--serving-plmn`. The FQDN is a DNS name of the peer's certificate. Give one per PLMN ID, up to 16 per peer, also for a peer that only connects to this SEPP. Under the `production` SBI profile startup fails if a `--peer-sepp` has none; the error lists all such peers. In every profile startup fails if two peers have one PLMN ID, or a peer has a `--serving-plmn`. |
| `--peer-ca` | string, repeatable | empty | The CA bundle (PEM) of one peer SEPP, as `fqdn=path`, one entry per peer. The peer needs a `--peer-plmn` or `--peer-sepp`. Startup fails if it has none, if the file cannot be read, or if a peer has two entries. |
| `--peer-security` | string, repeatable | empty | The security mechanism with one peer SEPP, as `fqdn=tls` or `fqdn=prins`, one entry per peer (TS 33.501 §13.5). seppd announces only this mechanism to the peer, selects only this one when the peer dials, and fails the handshake otherwise; there is no fallback to the other. Without an entry both SEPPs' announcements decide, TLS before PRINS. Startup fails if the peer has no `--peer-plmn` and no `--peer-sepp`, if it has two entries, or if `prins` is given without `--prins` or without TLS on N32 (unless `--allow-insecure-no-tls`). Not read from the YAML file. |
| `--originating-plmn` | string | unset | The `--serving-plmn`, as `mcc:mnc`, written into `3gpp-Sbi-Originating-Network-Id` when a request for a peer has none and there are several serving PLMNs. Startup fails if it is not a `--serving-plmn`. With one serving PLMN it is not needed. |
| `--n32-mtls-cacert` | path | unset | CA bundle for verifying peer-SEPP *client* certificates on the N32 listener (mTLS). Falls back to `--n32-ca-cert` if unset. |
| `--n32-client-cert` | path | unset | Client certificate presented on outgoing N32 connections (mTLS). |
| `--n32-client-key` | path | unset | Client private key for outgoing N32 connections. |
| `--n32-ca-cert` | path | unset | CA bundle for verifying peer-SEPP *server* certificates. |
| `--n32-allow-insecure-no-mtls` | flag | off | LAB USE ONLY: disable mandatory mTLS on the N32-c listener. Per the code comment, N32-c is mutually-authenticated TLS per TS 33.501, so mTLS is on by default whenever `--tls` is set and a client CA is available. Refused at startup under the `production` SBI profile (#1848). |
| `--allow-insecure-no-tls` | flag | off | LAB/TEST ONLY: permit deriving the N32-f key hierarchy from a deterministic no-TLS fallback when the RFC 5705 exporter secret is unavailable. Strict by default: without it, `exchange-params` fails when no TLS exporter exists (TS 33.501 §13.2.4.4.1 per code comment). Refused at startup under the `production` SBI profile (#1848). |
| `--n32f-target-allow` | string, repeatable | empty | A target NF inside this PLMN that a reconstructed N32-f request may be forwarded to under the production profile, besides hosts under the `--serving-plmn` home domains (`5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`): `host`, `host:port`, `[v6]:port`, or `.domain` for every host under it (#1870). |

## Behavior notes

- **Forwarding admission** (consumer SBI handler in `n32_server.rs`): a request without a `3gpp-sbi-target-apiroot` header is rejected **400** `MANDATORY_IE_INCORRECT`; a target FQDN that is not in a visited PLMN or has no matching peer SEPP gets **404** `TARGET_NF_NOT_REACHABLE`; a matched peer whose N32-c handshake is not `Established` gets **503**; an N32-f relay failure returns **502 Bad Gateway**. Peer selection parses the MCC/MNC out of `*.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` FQDNs, so non-`3gppnetwork.org` targets and FQDNs naming a `--serving-plmn` are never forwarded.
- **N32-c mTLS is mandatory by default.** With `--tls` set but no client CA (`--n32-mtls-cacert` or `--n32-ca-cert`) and no `--n32-allow-insecure-no-mtls`, the N32 listener refuses to start with an explicit error. With the escape hatch it starts but warns loudly that peers will not be client-authenticated.
- **N32-c claims are bound to the peer certificate** (#2076, TS 29.573 §5.2, TS 33.310 §6.1.4a). A peer SEPP is the FQDN its verified client certificate names in a dNSName SubjectAltName. An `exchange-capability` or `exchange-params` whose `sender` (or inferred peer) is not one of those FQDNs is refused `403` before any change. An `n32f-terminate` for an N32-f context that belongs to another peer gets the same `404 CONTEXT_NOT_FOUND` as an unknown context (#2096), so the answer does not reveal which context IDs exist. Both take the same path and log the same single DEBUG line, with no WARN (#2112), so neither the timing nor the log tells them apart, and a peer cannot flood the log this way. FQDNs compare without case or a trailing dot. With no verified client certificate, these requests are refused under the `production` SBI profile and admitted under `dev`.
- **A peer SEPP represents only its configured PLMN IDs** (TS 33.501 §5.9.3.2, §13.1.2). These settings are flags (`--peer-plmn`); they are **not read from the YAML file**. The `plmnIdList` of an `exchange-capability` request or answer must contain only PLMN IDs that `--peer-plmn` gives to that peer. Otherwise the request is refused `403 NEGOTIATION_NOT_ALLOWED`, or the dialled handshake fails, and nothing is stored. A message without a `plmnIdList` binds the configured list. A malformed PLMN ID is `400 OPTIONAL_IE_INCORRECT`. A SEPP with no `--peer-plmn` is refused under `production`; an N32 listener with no `--peer-plmn` at all starts with a WARN. Under `dev` such a SEPP is accepted with a WARN and its own list is taken, except a PLMN ID that belongs to a configured peer, to this SEPP, or to a peer that connected earlier. 999-70 and 999-070 count as one PLMN here, because a target FQDN cannot tell them apart.
- **A CA per peer SEPP** (TS 33.501 §13.1.2). With `--peer-ca`, a certificate that names a peer is verified against the CA of that peer only, on the N32 listener and when seppd dials the peer. A client certificate that names peers of different CAs is refused. A certificate that names no peer with its own CA is verified against the common bundle (`--n32-mtls-cacert`, else `--n32-ca-cert`; `--n32-ca-cert` when dialling). Without a common bundle the listener serves only the peers with their own CA. A refusal is in the TLS handshake; the WARN names the peer, at most once a minute per peer, with the number left out. With several peers, give each its own CA, and keep the partners' CAs out of the common bundle: a CA in the common bundle is accepted for every peer without its own. Under `production` a start-up WARN lists the peers that share the common bundle. Like `--peer-plmn` this is a flag and is not read from the YAML file.
- **The sender of an N32-f message in TLS mode is the peer of the verified certificate** (TS 29.573 §5.3.3.2.1). The certificate must name a SEPP whose N32-c handshake is established with TLS. The last `SEPP-<FQDN>` in the `Via` header is not needed; it chooses between several SEPPs that one certificate names, and must be one of them if it is there. Anything else is refused `403 CONTEXT_NOT_FOUND` with one text, and the reason is in a WARN. With no verified client certificate the message is refused under `production`; under `dev` the `Via` header names the sender. In PRINS mode the context is the one of the `n32fContextId`, and the message must decrypt with the keys of that context.
- **TLS mode carries the HTTP request itself** (TS 29.573 §5.3.3.1, TS 29.500 §6.1.4.3.4). The request goes to the apiRoot of the peer SEPP with its method, path, query, end-to-end headers and body, and with this SEPP added to `Via`. `3gpp-Sbi-Target-apiRoot` names the target NF if both SEPPs announced support for it on N32-c; otherwise the request URI does. A received request without the header is refused `400 MANDATORY_IE_MISSING` when both support it. Older versions of seppd used a JSON object of their own: a request in that form is refused `400 INVALID_MSG_FORMAT` with a WARN that names the peer. An older seppd answers `404 RESOURCE_NOT_FOUND`, which the consumer NF gets and can read as "not found" from the target NF, for example an unknown subscriber. **Upgrade both SEPPs of a pair in one maintenance window.**
- **An answer keeps its headers** (TS 29.500 §6.10.8.3). Status, body and all end-to-end headers of the target NF's answer reach the consumer NF in both security modes, with both SEPPs in `Via`. Only the headers of a single connection stay behind (RFC 9110 §7.6.1), `Proxy-Authenticate`, `Proxy-Authentication-Info` and `Alt-Svc` among them. seppd does not relay `x-forwarded-client-cert` either, in a request or an answer, in both security modes: it is about one connection. `Location` is not changed: NFs address another PLMN with `3gpp-Sbi-Target-apiRoot`, so they put the apiRoot of the `Location` into that header for the next request (TS 29.500 §6.1.4.3.3).
- **Bodies.** In TLS mode a body crosses byte for byte, `multipart/related` with N1 and N2 parts included. In PRINS mode a `multipart/related` body crosses as its JSON part and its binary parts (TS 29.573 §6.2.5.2.8, Annex B.3): the content type of a binary part is in the clear, its data is encrypted. The target NF gets the same parts under a new boundary, with `Content-Id` and `Content-Type` as their only header fields. A binary part needs a `Content-Type` and a `Content-Id` that an attribute `contentId` of the JSON part names. The consumer NF gets `415` for a request without that, or with another multipart type, and the request is not sent. It gets `502` for such an answer of the target NF, which has then processed the request. A request whose whole N32-f message in PRINS mode is over 1 MiB gets `413` and is not sent; encryption and encoding make that message larger than the body. Both SEPPs of a pair need this version before multipart bodies go through PRINS.
- **What PRINS mode always encrypts** (TS 33.501 §5.9.3.3), whatever policy is negotiated: the values of `Authorization`, `3gpp-Sbi-Client-Credentials` and `3gpp-Sbi-Source-Nf-Client-Credentials`, every value in the body of an answer, and a body that is not JSON. In a request body the negotiated policy names the attributes. In an answer, an object with a key that is a SUPI or a GPSI (TS 29.571, for example `imsi-` or `msisdn-` with digits) is encrypted as a whole; the names of attributes and other keys stay readable, and so does the content type of a binary part. The receiving SEPP refuses a message with a credential, a body that is not JSON or a value of an answer in the clear: `403 POLICY_MISMATCH` for a request, `502` to the consumer NF for an answer, each with an `n32f-error` report that does not have the value. A body that its `Content-Type` calls JSON and that is not valid JSON has no form in PRINS mode: the consumer NF gets `415` for such a request, which is not sent, and `502` for such an answer. The `encBlockIndex` counts from 0. Both SEPPs of a pair need this version.
- **A message is of a PLMN of the SEPP that sends it** (TS 33.501 §5.9.3.2, §13.4.1.2.2, TS 29.573 §5.3.2.1). In TLS and in PRINS mode the receiving SEPP makes these checks before it contacts the target NF, and refuses with `403`:
  - The `consumerPlmnId` of a bearer token must be a PLMN ID of the peer (`PLMNID_MISMATCH`), and a `consumerSnpnId` is refused (`SNPNID_MISMATCH`). A token whose claims cannot be read is refused `PLMNID_MISMATCH`. A token without these claims passes. The target NF verifies the token itself.
  - `3gpp-Sbi-Originating-Network-Id` must name a PLMN ID of the peer (`ORIGINATING_NETWORK_ID_MISMATCH`). When it is missing, the message is accepted; the header is added if the peer has one PLMN ID, and nothing is added if it has several.
  - A peer with no known PLMN ID (only under `dev`, without `--peer-plmn`) is not checked.
- **A message leaves with a serving PLMN as its originating network** (TS 33.501 §5.9.3.2, TS 29.500 §5.2.3.2.15). A request of a home NF whose `3gpp-Sbi-Originating-Network-Id` is not a `--serving-plmn` is refused `403 ORIGINATING_NETWORK_ID_MISMATCH`. A missing header is added with the one serving PLMN, or with `--originating-plmn` and `; src: SEPP-<--sender>` when there are several. With several (or no) serving PLMNs and no `--originating-plmn`, `production` warns at startup and refuses such a request `500`; `dev` sends it without the header.
- **A dialled peer's certificate must name its FQDN.** Over `https`, the server certificate of a `--peer-sepp` is verified against the `fqdn` of the entry, not against the host of its apiroot, so the apiroot may be an IP address. A mismatch fails the handshake; the error in the log has the expected FQDN and the names in the certificate.
- **Answers over N32-f in PRINS mode** (TS 33.501 §5.9.3.3, TS 29.573 §6.2.4.2). The answer of the target NF is a `200` of the peer SEPP with a valid protected message that has the message ID of the request (TS 33.501 §13.2.4.3.1.2). For anything else the consumer NF gets `502` without a cause; the detail says that the request may have been processed. An invalid `200` is also reported to the peer SEPP (`n32f-error`). In TLS and in PRINS mode the consumer gets the same `502` when the N32-f request was sent and no answer came. seppd does not repeat the request; an NF repeats it only if its method is idempotent (TS 29.500 §5.2.8). `502 TARGET_NF_NOT_REACHABLE` means that the request was not sent.
- **Log lines have no part of a message.** seppd names a message by its method, `n32fContextId` and message ID, at every log level. The URL, header values, `Location` and body can have subscriber identifiers and callback tokens in them, so neither a log line nor an error text of seppd has them. Lines of the shared SBI library (`nextgcore_sbi`) are not covered. The line for a request that is forwarded or received has the name of the service, such as `nudm-uecm`, or `unknown` if seppd does not know it (callback URIs, for example). An ID, a method or the name of a SEPP or RI that does not have its standard form is logged as `malformed` or `unknown`. An error text may name the scheme, host and port of a target NF.
- **Status codes on N32** (TS 29.573 Table 6.1.6.3-1 and Table 6.2.4.2.2-2). On N32-c: no common security capability, or a parameter exchange without negotiated PRINS, is `403 NEGOTIATION_NOT_ALLOWED`; no common cipher suite is `409 REQUESTED_PARAM_MISMATCH`; a key or certificate that cannot be read is `400 OPTIONAL_IE_INCORRECT`; a context that this SEPP cannot make (no `--sender`, no TLS exporter secret) is `500 SYSTEM_FAILURE`. On N32-f with PRINS: an `n32fContextId` without an established PRINS context is `403 CONTEXT_NOT_FOUND`, a policy error is `403 POLICY_MISMATCH`, and any other failed verification is `403 UNSPECIFIED`, with the failure itself in the `n32f-error` report.
- **Handshake at startup, no automatic retry from `main`.** One N32-c handshake (exchange-capability, plus exchange-params when PRINS is negotiated) is attempted per `--peer-sepp` entry at startup; a failure is logged (`Peer SEPP [...] handshake failed`) and the peer stays unestablished, so forwarding toward it keeps returning 503. A capability mismatch is a negotiation failure per TS 29.573 (code comment). Reconnect timer plumbing exists (`TimerConfig` defaults: 3000 ms, 10000 ms in exception state) but registration/heartbeat toward an NRF is never initiated — this NF does not register with the NRF, unlike the other NextGCore NFs (`docker-compose.yml`'s `depends_on: nrf` is ordering only).
- **N32-f target policy** (receiving SEPP, #1870, TS 33.501 §13.1.0 / §13.2). The target NF of a reconstructed N32-f request comes from the PEER SEPP (`3gpp-Sbi-Target-apiRoot` or the request URL), so under the **production** profile it must be `https` and inside this PLMN: a host under a `--serving-plmn` home domain or a `--n32f-target-allow` entry, and a DNS name or IP literal (no userinfo or other characters). Anything else is **400** and is never dialled. The same rule is the forwarding client's target policy (#1915), so any other target the client could choose is checked before it is dialled. A 307/308 is not followed: it goes back to the consumer NF, which sends the request again through its SEPP, and the new target is checked like the first one. The SEPP-to-NF hop presents the SBI client certificate and verifies the NF against the profile CA (`NEXTGCORE_SBI_TLS_CA`, `NEXTGCORE_SBI_TLS_CLIENT_CERT` / `_KEY`). In every profile, RFC 9110 hop-by-hop fields (and the ones `Connection` names), `Proxy-Authorization`, `Host`, `Content-Length` and the routing header stay on the N32 hop. `Authorization` is forwarded: in roaming it is the consumer's token for the home producer (TS 33.501 §13.4.1.2). Under **dev** any `http`/`https` target is dialled, as before. A call to a peer SEPP with no TLS of its own (the n32f-error report, the SBI-side forward) uses the N32-c handshake's TLS: under production the SEPP's own certificate and a configured CA (`--n32-client-*` / `--n32-ca-cert`, else the profile's), whether or not a `--peer-sepp` is given.
- **PRINS key material** is derived exclusively from the N32-c TLS RFC 5705 exporter (label `EXPORTER_3GPP_N32_MASTER`, 64 octets, TS 33.501 §13.2.4.4.1 per code comments); JWE suites offered are A256GCM (preferred) and A128GCM with ES256 JWS for modifications (TS 33.501 §13.2.4.9 / §13.2.4.6 per code comments). On plaintext lab transports, key derivation only works with `--allow-insecure-no-tls`, which logs a prominent warning.
- **Received `n32f-error` reports** (TS 29.573 §6.1.5.4 per code comment) must be about an N32-f context of the SEPP that the client certificate names, by the id this SEPP gave the context. A report about another peer's context gets the same `404 CONTEXT_NOT_FOUND` as an unknown context and is not kept. A report without an `n32fContextId` needs a certificate that names a peer with an established handshake. The latest 64 reports per peer are kept in memory, for operators and tests to drain, and at most one per peer in 10 seconds is logged, with the peer's FQDN and the number of reports not logged. There is no state file: all peer and handshake state is in memory and lost on restart.
- **Telescopic FQDN mapping** (#100, TS 29.573 §5.4): `GET /nsepp-telescopic/v1/mapping` on the **consumer SBI** port (not the N32 listener — it is served to NFs in this PLMN). **Exactly one** query parameter is required; neither or both is **400** `MANDATORY_IE_INCORRECT`, and any method other than GET on that path is **405**.
  - `foreign-fqdn=<fqdn>` (§5.4.2) → **200** `{telescopicLabel, seppDomain, foreignFqdn}`. The consumer forms `<telescopicLabel>.<seppDomain>`. `seppDomain` is this SEPP's own FQDN, so **`--sender` must be set** — without it the request is **500** `SYSTEM_FAILURE`, because a label with no domain is an answer the consumer cannot use.
  - `telescopic-label=<label>` (§5.4.3) → **200** with `foreignFqdn` when this SEPP issued that label, else **404** `DATA_NOT_FOUND`, which is the procedure's own "no existing mapping" answer.
  - The label is `tl` + the first 16 octets of `SHA-256(lower-cased foreign FQDN)` in hex — one 34-character DNS label for any input, as TS 23.003 §28.5.2 requires (RFC 2818 wildcard certificates cover a single subdomain level), and NOTE 1 of that clause leaves the construction implementation-specific. Deterministic and FQDN-case-insensitive, so repeated requests are idempotent.
  - Mappings are **in-memory and capped at 8192**. At the cap new ones are not stored (logged at `warn`): §5.4.2 still returns a usable telescopic FQDN, but a sibling SEPP's §5.4.3 lookup for that label answers 404. Nothing survives a restart, so a peer holding a pre-restart telescopic FQDN must re-request the mapping.
- **N32-c handshake IE corrections** (#100): the target-apiRoot capability is negotiated as `3GppSbiTargetApiRootSupported` — capital G, JSON **boolean** (TS 29.573 §6.1.5.2). It was previously emitted as a lowercase-`g` **integer** `1`, and typed `Option<i32>` on the way in, so a conformant peer's boolean `true` was a serde type error that aborted the whole `SecNegotiateReqData` parse and rejected the handshake. If you peer this SEPP with an older build of itself, the capability now reads as `false` in both directions rather than negotiating — no handshake fails, but target-apiRoot forwarding is not negotiated until both sides are upgraded.
- **`sender` on parameter exchange is optional** (#100), per `SecParamExchReqData`/`SecParamExchRspData` (`required: [n32fContextId]` only). When omitted, the peer is resolved from `senderApiRoot`'s host, or from the single N32-c handshake in flight; with two in flight and no other identifier the request is **400**, because guessing would derive the N32-f key hierarchy against the wrong peer's exporter secret and yield a context that establishes and then cannot decrypt. A `sender` naming a third party on an established association is still refused as an FQDN mismatch.
- **Environment variables:** `OTEL_EXPORTER_OTLP_ENDPOINT` (OTLP trace exporter endpoint, default `http://jaeger:4317`) and `RUST_LOG`, which overrides `-e/--log-level` when set.
