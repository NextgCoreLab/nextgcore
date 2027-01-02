# Configuration Overview

NextGCore network functions (NFs) are configured with a YAML file for each NF, command-line flags and environment variables. The layout of the files is modelled on that of Open5GS, but not every key of Open5GS exists here, see [Keys that no NF reads](#keys-that-no-nf-reads). This page describes where the config files live, how they are loaded, and the parameters shared across NFs.

> **Honesty note.** Everything below is grounded in the current source tree. Configuration behaviour is exercised by unit tests and the project's own matched-simulator Docker E2E runs; it is **not** third-party certified. Any 6G/Rel-20 knobs are non-normative research prototypes.

## Where the config files live

| Location | Purpose |
|---|---|
| `configs/` (repo root) | Minimal sample; currently only `amf.yaml` (PLMN 999-70, TAC 1, SST 1) |
| `docker/rust/configs/5gc/` | The full working set used by the Docker E2E deployment: `amf.yaml`, `smf.yaml`, `upf.yaml`, `nrf.yaml`, `ausf.yaml`, `udm.yaml`, `udr.yaml`, `pcf.yaml`, `nssf.yaml`, `bsf.yaml`, `nsacf.yaml`, `nwdaf.yaml`, `lmf.yaml`, `ees.yaml`, `mbsmf.yaml`, `dccf.yaml`, `pin.yaml`, `ucmf.yaml`, `smsf.yaml` plus `*-oauth2.yaml` variants (NRF/UDR/BSF/NSSF/NSACF) for OAuth2-enabled runs, and `*-ims.yaml` (AMF/SMF/PCF/HSS) for [voice](ims.md) |
| `docker/rust/configs/` | `scp.yaml`, `sepp1.yaml`, `sepp2.yaml`; `epc/` holds the 4G/EPS set (`mme.yaml`, `hss.yaml`, `sgwc.yaml`, `sgwu.yaml`, `pcrf.yaml`, and `pgwc.yaml`/`pgwu.yaml` for `smfd`/`upfd` in their PGW roles) |
| `k8s/manifests/`, `deploy/helm/`, `deploy/eks/` | Kubernetes, Helm and EKS packaging of the same configs |

Each file has an optional `logger:` section and a section with the name of the NF (`amf:`, `smf:`, `nrf:`, ...). The SMF, UDM and SGW-C have a `global:` section too, and the HSS, PCF, PCRF and UDR a top-level `db_uri`.

## How an NF loads its YAML

Each NF reads its own command line and its YAML file. For example `nextgcore-amfd` (`src/bins/nextgcore-amfd/src/lib.rs`):

- `-c / --config <path>` — config file, default `/etc/nextgcore/amf.yaml`
- `--log-level <level>` — `trace|debug|info|warn|error`. Without it, the config file's `logger.level`, else `info`. The short form is `-l` in amfd, mmed, sgwcd and sgwud; most other NFs, smfd included, follow Open5GS and use `-e` for the level and `-l` for `--log-file`. Run `<binary> --help` for the rest of an NF's flags
- `--ngap-addr` (AMF only) — NGAP bind address, default `127.0.0.1:38412` (loopback, #1308)
- `--sctp-backend` (AMF only) — `userspace` (default, sctp-proto over UDP) or `kernel` (Linux kernel SCTP, needs the `kernel-sctp` build feature)

Without the file an NF starts with its defaults. A file that does not parse stops the start (#1313), also when only one value has a wrong type. The exceptions:

- The MME, SGW-C and SGW-U log a warning and use the defaults.
- The SEPP reads only `logger.level` from its file, and the UPF little more. All their other settings are flags, and a file that does not parse is ignored.

An NF reads its file only at the start. After a change, restart it. Only the files that the configuration names, such as TLS certificates, can be read again while it runs, see [Renewed certificates](#renewed-certificates).

## Common configuration blocks

### `logger`

```yaml
logger:
  level: info
```

Every NF picks its level the same way (#691): `RUST_LOG`, when set and not blank, is the filter; otherwise `--log-level` when given, else the config file's `logger.level`, else `info` (`nextgcore_core::log::nf_log_level`). An unknown value means `info`; the C configs' `fatal` and `none` mean `error` and `off`. The log goes to stderr; there is no log file. `--log-file`, which most NFs accept, and `--daemon` of amfd, mmed and sgwcd are deprecated: they have no effect, and a warning at the start says so. `--no-color` turns the colours off in every NF that has the flag, also when `RUST_LOG_STYLE` asks for them.

### `global`

```yaml
global:
  max:
    ue: 1024      # default: 1024
```

The number of UEs, read by the [SMF](smf.md#limits-3258), the [UDM](udm.md#limits-2769) and the [SGW-C](sgwc.md). The other NFs have a flag for their limit, such as `--max-ue`, or none.

### NF section (`amf:`, `smf:`, `upf:`, ...)

Common sub-blocks seen in the Docker configs:

- `sbi.server` — list of `{address, port}` (port 7777 everywhere)
- `sbi.client.nrf` — list of `{uri}` pointing at the NRF
- No `metrics.server`: no daemon reads one, so the shipped configs carry none (#1312). A metrics listener, where a daemon has one, is set by its environment (`<NF>_METRICS_PORT` and `NEXTGCORE_METRICS_BIND`; the MME and the UCMF have `MME_METRICS_ADDR` and `UCMF_METRICS_ADDR`) and binds loopback by default (#1308)
- TLS is no key of these sections, but for the [NRF](nrf.md) and the [SCP](scp.md). It comes from the [SBI profile](#sbi-security-profile-issue-63) or, under `dev`, from `--tls --tls-cert <pem> --tls-key <pem>` (the SBI NFs other than the AMF and the SMF)
- Protocol servers: AMF `ngap` (38412), SMF `gtpc`/`gtpu`, and in the EPC MME `s1ap`/`gtpc`, SGW-C `gtpc`/`pfcp` and SGW-U `pfcp`/`gtpu`. The UPF takes its addresses from flags, the SMF its PFCP address from the environment
- SMF `session` subnets (`10.45.0.0/16` gw `10.45.0.1`, `2001:db8:cafe::/48`), SMF `dns` and `mtu: 1400`
- AMF-specific: `guami`, `tai`, `plmn_support` (PLMN 999/70 in samples), `security.integrity_order`/`ciphering_order` (NIA/NEA lists), `network_name`, `time.t3512` (540 s in the Docker config), and `nas.use_nextgcore_security` (default `false` — canary for the strict TS 24.501 §4.4 NAS-security path)

### Keys that no NF reads

A key that an NF does not know is ignored **without a message**, so check the spelling when a setting seems to have no effect. Only some sections refuse an unknown key; their description says so. These keys of an Open5GS configuration have no effect:

| Key | What to use |
|---|---|
| `logger.file` | stderr, which the container runtime or systemd collects |
| `global.max.peer`, `global.parameter`, `global.sockopt`, `global.pool` | nothing |
| `<nf>.metrics` | the environment, see above |
| `<nf>.tls`, `<nf>.sbi.tls` (but `scp.sbi.tls` and `nrf.sbi.server[0].tls` are read), `default.tls` | the [SBI profile](#sbi-security-profile-issue-63) or `--tls` |
| `smf.pfcp` | `SMF_PFCP_*` and `UPF_PFCP_*`, see [SMF](smf.md#environment-variables) |
| `upf.pfcp`, `upf.gtpu`, `upf.session` | flags, see [UPF](upf.md) |
| `sepp` | flags, see [SEPP](sepp.md) |
| `dccf.nrf`, `ees.nrf`, `lmf.nrf`, `mbsmf.nrf`, `nwdaf.nrf`, `pin.nrf` | `--nrf-uri` |

## Environment overrides

| Variable | Effect | Source |
|---|---|---|
| `RUST_LOG` | Overrides `--log-level` and `logger.level` in every NF (env_logger filter syntax) | `nextgcore_core::log::nf_log_builder` |
| `DB_URI` | The MongoDB URI of udrd and pcfd when the YAML has no `db_uri` (and pcfd no `--db-uri`). Use it for a URI with a password: a Secret can set it. Each call to the store ends after 2 s; `socketTimeoutMS` in the URI sets another limit | udrd `store_uri`, pcfd `resolve_db_uri` |
| `<NF>_SBI_ADDR` / `<NF>_SBI_PORT` | SBI bind address/port (e.g. `AMF_SBI_ADDR`, `UDM_SBI_PORT`); defaults `127.0.0.1:7777` | each NF `lib.rs` |
| `NRF_URI`, `PCF_URI`, `NSACF_URI` | Peer NF discovery URIs | NF binaries |
| `SMF_PFCP_ADDR/PORT`, `UPF_PFCP_ADDR/PORT` | PFCP endpoints | SMF/UPF |
| `AMF_NAS_SECURITY=nextgcore` | Forces the strict NAS-security path, overriding `nas.use_nextgcore_security` in YAML | amfd `lib.rs` |
| `NEXTGCORE_SBI_OAUTH2_REQUIRE` | Forces OAuth2 enforcement on the SBI server regardless of YAML | amfd `lib.rs` |
| `NEXTGCORE_SBI_PROFILE` | SBI security profile for every SBI NF (#1795). **Defaults to `production`** (mutually-authenticated TLS + a required OAuth2 access token). `dev`/`development`/`insecure`/`local`/`test` opt out to cleartext h2c; **any other value, including a typo, stays `production`** so a mistake cannot silently downgrade security | `nextgcore-sbi` `security.rs` |
| `NEXTGCORE_SBI_TLS_CERT` / `_KEY` / `_CA` | Override the production profile's **server** certificate paths (defaults under `/etc/nextgcore/tls/`), so the certs can be mounted wherever the deployment puts them | `nextgcore-sbi` `security.rs` |
| `NEXTGCORE_SBI_TLS_CLIENT_CERT` / `_CLIENT_KEY` | Override the certificate this NF **presents when it dials a peer**. Under mTLS an NF is both server and client, and a deployment may mount the two roles' material separately | `nextgcore-sbi` `security.rs` |
| NRF URI `https://…` | How every NF reaches **its NRF** (#1617): NFRegister / NFUpdate / NFDeregister, heartbeats, discovery, subscriptions, the access-token and JWKS requests. An `https://` NRF URI (or the `production` profile) dials TLS with the NRF client TLS below, whatever the profile says about other peers; an `http://` NRF URI under `dev` stays h2c. The NRF binds registration to the presented certificate's `urn:uuid:` URI SAN and RFC 9310 NFTypes | `nextgcore-sbi` `nrf_tls.rs` |
| `NEXTGCORE_NRF_TLS_CA` | Trust anchor for the NRF's server certificate. Falls back to `NEXTGCORE_SBI_TLS_CA`, then `/etc/nextgcore/tls/ca.crt`; never to public roots | `nextgcore-sbi` `nrf_tls.rs` |
| `NEXTGCORE_NRF_TLS_CLIENT_CERT` / `_CLIENT_KEY` | The certificate this NF presents to the NRF. Falls back to `NEXTGCORE_SBI_TLS_CLIENT_CERT` / `_KEY`, then `/etc/nextgcore/tls/client.{crt,key}` when both exist; with none, no certificate (no verified identity). Half a pair fails every NRF connection, logged at startup | `nextgcore-sbi` `nrf_tls.rs` |
| `NEXTGCORE_NRF_TLS_SERVER_NAME` | Name the NRF's certificate is verified against when the NRF URI's host is not in it, e.g. `nrf` for `https://127.0.0.1:7777` (the dev PKI names no loopback address). It is for the NRF of the configured URI alone, its host and its port. Another NRF, one of `NEXTGCORE_NRF_OTHER_INSTANCES` say, needs a certificate with the host of its own URI (#3955) | `nextgcore-sbi` `nrf_tls.rs` |
| `NEXTGCORE_NRF_OTHER_INSTANCES` | The other NRF instances that the NRF may redirect to (TS 29.510 §5.2.2.2.2, #3360), and that the AMF may ask when the NSSF names them for a network slice instance (#3619): `https` URIs with a comma between them. A redirect of a registration, heartbeat, subscription, discovery, access-token or JWKS request to one of them is followed with the NRF client TLS above, and later requests about the same registration or subscription go there. An instance gets an access token only when that instance gave it, or when it is for every NRF (#3950). The certificate has to name the host of the URI. A redirect to any other address is not followed; with no list, none to another address is. A value that is not a list of `https` URIs stops the start of the NF | `nextgcore-sbi` `other_nrfs.rs` |
| `NEXTGCORE_NRF_SERVER_TLS`, `_CERT`, `_KEY`, `_CA`, `_CLIENT_AUTH` | **nrfd only**: TLS on the NRF's one SBI listener (#1617), between its flags and `nrf.sbi.server[0].tls`. The listener requests a client certificate (`optional`, default) or requires one (`required`); a presented certificate must chain to `_CA`. See [NRF](nrf.md) | `nextgcore-nrfd` `main.rs` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | None: no exporter is built in; an NF with the variable set warns at start-up (#2932) | `nextgcore-metrics/src/otel.rs` |

Precedence, where both exist: **environment variable > YAML > compiled-in default.**

### SBI time-outs and connection limits

Read by the SBI library, so they work in every NF. A value that is not a whole number, or 0 where
the table does not give it a meaning, is logged and the default is used.

| Variable | Default | Effect |
|---|---|---|
| `NEXTGCORE_SBI_HANDSHAKE_TIMEOUT_SECS` | `10` | Time a peer has for the TLS handshake, and after it for the HTTP/2 preface; then the connection is dropped |
| `NEXTGCORE_SBI_REQUEST_BODY_TIMEOUT_SECS` | `30` | Time a peer has to send a whole request body (at most 1 MiB); then the request is answered 408. The time the NF then takes to handle the request does not count |
| `NEXTGCORE_SBI_PING_INTERVAL_SECS` | `60` | A peer that has been silent this long is sent a PING, by the listener and by the client. Less than 60 becomes 60: TS 29.500 §5.2.6 allows no more than one every 60 s |
| `NEXTGCORE_SBI_PING_TIMEOUT_SECS` | `20` | Time the peer has to answer that PING; then the connection is dropped, and a client opens another one for its next request |
| `NEXTGCORE_SBI_IDLE_TIMEOUT_SECS` | `600` | A connection without a request for this long is closed with a GOAWAY; `0`: never |
| `NEXTGCORE_SBI_MAX_CONNECTIONS` | `4096` | Most connections one listener holds. All listeners of the process together hold no more than half of the file descriptors that were free when the first one started (Linux) |
| `NEXTGCORE_SBI_MAX_CONNECTIONS_PER_PEER` | half of the limit in force | Most connections one listener holds from one IP address, so that one peer cannot take them all. An SCP, a service mesh or a NAT brings many NFs from one address: raise it there if `nextgcore_sbi_connections_refused_total{reason="peer"}` grows. `0` means the default |
| `NEXTGCORE_SBI_TLS_RELOAD_SECS` | `60` | How often a listener looks whether its certificate, key, client CA or revocation list files changed, see [below](#renewed-certificates). `0`: never, new files need a restart |
| `NEXTGCORE_SBI_TLS_CRL` | not set | Revocation lists that the certificates of peers are checked with, see [below](#revoked-certificates): a file, or a directory of them. Not set: no check |
| `NEXTGCORE_SBI_TLS_CRL_POLICY` | `strict` | `strict`: a peer that cannot be checked is refused. `lenient`: it is accepted. Any other value is `strict`, with a WARN |
| `NEXTGCORE_SBI_OAUTH2_STANDARD_PATHS` | not set | Where an NF asks the NRF for access tokens. Not set: at `/oauth2/token` (TS 29.510 §6.3); if the NRF answers `404` there, at `/nnrf-oauth2/v1/access-token`, which nextgcore's NRF had before, and only there for the next 10 minutes. No other answer moves the request. `true`: only `/oauth2/token`. `false`: only the old URI. Any other value is not used, with a WARN. The NRF's token keys are read at `/nnrf-oauth2/v1/jwks` in every case. |
| `NEXTGCORE_SBI_TOKEN_ISSUERS` | not set | The NF instance IDs of the NRFs whose access tokens this NF accepts, with commas between them (TS 33.501 §13.4.1.1.2). A token with another `iss` is answered 403 `ACCESS_TOKEN_CLAIM_MISMATCH`. Not set: a token that is signed with a key of the NRF is accepted, whatever its `iss`. An NF that also checks tokens of application functions (NEF, EES) needs their issuers in the list too. The NRF itself accepts only its own tokens and does not read this |
| `NEXTGCORE_SBI_KEY_MAX_AGE_SECS` | `3600` | How old the NRF's token keys may get **while the NRF cannot be reached**; normally they are fetched again every 5 minutes, and a fetch that succeeds replaces them at once. The cost: a key the NRF withdraws while an NF cannot reach it is accepted by that NF until this age. `0` is the strict setting: no key is ever used past those 5 minutes, so an NRF outage of 5 minutes stops every NF that checks tokens. It does not mean "no limit" |

A connection over a limit is closed at once, before any byte of it is read: the peer sees a closed
connection, not one that hangs. It is counted, and logged at most once a minute. A `tcpSocket` probe,
which the shipped manifests use, still succeeds then, because the system completes the TCP connection
before the NF closes it.
That also means that such a probe does not show whether the NF still serves: set an alarm on
`nextgcore_sbi_connections_refused_total`.

### Requests through an SCP

`NEXTGCORE_SBI_SCP` sends the requests of an NF to other NFs through an SCP (TS 23.501 Annex E, model C).
Not set, the default, it connects to them itself. The value is the apiRoot of the SCP, or several with
commas between them, the preferred one first:

```
NEXTGCORE_SBI_SCP=https://scp1:7777,https://scp2:7777
```

- The NF still discovers and selects the producer, and requests the token for it. It names the producer
  to the SCP in `3gpp-Sbi-Target-apiRoot`. See [below](#discovery-by-the-scp) for the other way.
- The scheme must be the one of the [SBI profile](#sbi-security-profile-issue-63): `https` under
  `production`. With a value that cannot be used an NF does not start, and it never goes past the SCP:
  when none can be connected to, the request fails.
- When an SCP cannot be connected to or asks for less traffic, the next one is used. One that could not
  be connected to is left out for 30 seconds; then the requests go to the first of the list again.
- An error that the SCP made itself (its `Server` header says so) does not count against the producer. If
  the SCP says that the producer is not reachable, the NF selects another one for the requests that
  follow. The request itself goes there too if its method is idempotent. A `POST` or `PATCH` fails: the
  answer does not say that the first producer never got it.
- Requests to the NRF go there directly. So do those of the NRF, the SCP and the SEPP, and those to an
  AF or an edge application server outside the core.
- Producers see the SCP's certificate, and take the consumer from its access token.

### Discovery by the SCP

`NEXTGCORE_SBI_SCP_DISCOVERY=scp` leaves the discovery and the selection of a producer to the SCP (TS 23.501
Annex E, model D). It needs `NEXTGCORE_SBI_SCP`. Not set, the default, each NF discovers itself. With any
other value, or without an SCP, an NF does not start. The setting is per NF, and both ways are
meant to be used together: NFs with and without it in one network, and in one NF some requests for which the
SCP finds the producer and others for which the NF does. The table says which. An NF that is not in the table
checks the setting when it starts, and finds its producers, if it has any, itself.

| NF | The SCP finds | The NF finds, and names to the SCP |
|---|---|---|
| amf | the AUSF, for an authentication, the UDM, for the subscription data, the registration of the UE and the subscription to changes, the NSSF, the SMF of a new PDU session, by its slice, DNN, tracking area and access type, the PCF of a UE, and the NWDAF, for the prediction where a UE is | the AUSF that has the vector of a UE, from its answer, for the rest of the authentication. The UDM that has the subscription, from its answer, to delete it there. When the SCP does not reach it, it finds another. The SMF that has a PDU session and the PCF that has the policies of a UE, from their answers, the SMF of a PDN connection that comes from EPS, the AMF that a 5G-GUTI names, the AMF of the target cell of a handover, which gets the keys of the UE and no request through the SCP, the NSACF, which counts the UEs of all AMFs, or of those in its NSAC service area, and the LMF. The UCMF, always the same one: the IDs of radio capabilities and the notifications about them are of the dictionary of one UCMF. The MB-SMF of a multicast session: one has the session, and to find it several may be asked |
| ausf | the UDM, for the authentication vector and the result | the UDM that stored a result, from its answer, to remove the result there. When it does not answer, the SCP finds another |
| dccf, nwdaf | the UDM, for the consent of a user and the subscription to its changes | the UDM that has the subscription, from its answer, to delete it there. The producers of the data that they collect: the choice needs their profiles |
| hss | the UDM, to end the registration at the AMF of a UE that moved to EPS | none |
| lmf | the NEF, for the Application Layer IDs of a UE | the AMF that serves the UE, as its consumer names it, and has the subscriptions of the LMF |
| mbsmf | none | the AMF: a new broadcast context waits until an older one of the same TMGI is deleted there. The AMF that serves an NG-RAN node of a multicast session |
| nef | the UDM, to subscribe to the events of a UE and to resolve a GPSI | the UDM that has a subscription, from its answer, to renew and delete it there. The UDR of the UE ID mappings: all of them are at one. With `--udm-uri` or `--udr-uri` the address of the option |
| nsacf | none | the primary NSACF of a slice: it has the limit of the whole network, and its profile says for which slices. A primary NSACF looks for the NSACF that has a certain share |
| nssf | none | the NSSFs of the home PLMN: it leaves itself out, and those that do not name that PLMN |
| pcf | the UDR, for the policy data and the subscription to their changes, and the NWDAF | whether there is a UDR at all, when the SCP finds none for a subscriber. The UDR groups, for a subscription in each; with several, a UDR of each. The UDR that has a subscription, from its answer, to renew, check and delete it there. When the SCP does not reach it, it finds another, or with several groups the same one at its new address. The AMF that serves a UE. The BSF: a binding and the queries for it have to come to the same one |
| smf | the UDM, for the subscription data, the registration as serving SMF and the subscription to changes, and the CHF of a new PDU session | the UDM that has that subscription, from its answer, to delete it there. When the SCP does not reach it, it finds another. The PCF of a session, by its set and its notifications. The NSACF, which counts the sessions of all SMFs, or of those in its NSAC service area, and the EASDF that has the DNS context. The UDMs, but only to know which NFs may notify a data loss |
| smsf | the UDM, for the registration as serving SMSF, the SMS management data and the subscription to their changes | the UDM that has that subscription, from its answer, to delete it there |
| tsctsf | none | the PCF, the same one for each request: an application session is only at the PCF that made it, and the NRF does not know which PCF has a PDU session |
| udm | the UDR | the AMF that serves a UE, and the AUSF that has its KAUSF: no other instance has the context. The consumers to tell of a data loss of the UDR |

For what the SCP finds, the address in the environment (such as `UDM_SBI_ADDR` or `UDR_SBI_ADDR`) is not used.

The setting has no effect on the requests of the MB-SMF. It has no effect on the requests of the NSSF. It has no
effect on the requests of the TSCTSF. For each request that the SCP finds the producer for:

- The request names no producer. It has what the SCP needs to find one, in `3gpp-Sbi-Discovery-*`: the NF type
  and the service, what else decides on the producer, and who asks.
- The NF requests no access token. The SCP requests it for the NF, and for that the request has the scope
  (`3gpp-Sbi-Access-Scope`) and an assertion that the NF signs (`3gpp-Sbi-Client-Credentials`, TS 33.501
  §13.4.1.3.2), valid for 60 seconds. An NF does not start without the key for it,
  `NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE`, under `dev` neither; the NRF, SCP and SEPP need none. The file is a
  P-256 key in PEM that is not encrypted, or the 32 bytes of the key as hex. `NEXTGCORE_SBI_CCA_CERT_FILE` is
  the certificate for this key. It is not the one for TLS: its extended key usage is `id-kp-jwt` (RFC 9509).
  The NRF and the SCP check it with `cca_trust_anchors`.
  `generate-dev-certs.sh --cca <nf>` makes a development key and certificate. On Kubernetes `k8s/nf-tls-secrets.sh`
  does it for each Secret `nf-tls-<nf>-cca` that a manifest mounts; `deploy/eks/overlays/verify-scp-chain` is an
  example of a whole core with this setting.
- The SCP selects another producer when one cannot be reached, and sends less to an overloaded one. The NF
  does not try again. It tells an error of the SCP, such as "no producer", from an answer of the producer.

### Redirects between NFs

An NF follows a `307` or `308` answer to another host when a producer it knows from discovery serves the
same API there. A client that uses `https` never follows one to `http`, and an access token goes along
only when it is for that producer. Later requests about the same resource go to the new place at once,
until that place answers `404` or `410` or cannot be reached. Any other redirect, one from the NRF
included as a rule, is not followed, and the procedure fails; the log names the host and the reason.

### Renewed certificates

An NF uses renewed certificate files without a restart. An SBI listener, the N32 listener of the SEPP
included, reads its certificate, key and client CA files again when one of them changed, and uses them
for the connections that come after; open connections go on. To dial a peer, an NF reads its files for
each new connection anyway. Files that make no working pair (one is not written yet, or the key belongs
to another certificate) are logged as an error, and the listener goes on with what it had until they
change again. To change a CA, first give every NF a file with the old and the new CA.
`nextgcore_sbi_certificate_not_after_seconds` is the end of validity of the certificate in use: an alarm
on it finds a renewal that did not arrive. In Kubernetes mount the Secret as a directory: a file mounted
with `subPath` is never updated.

### Revoked certificates

With `NEXTGCORE_SBI_TLS_CRL` an NF checks the certificate of each peer, client or server, the NRF
included, against certificate revocation lists (TS 33.310 §6.1a, §10.5). It is a file with one or more
lists in PEM or one in DER, or a directory of such files (names that start with a dot are left out). Every
CA below the root that issues certificates of peers needs a list there. The NF does not fetch lists, and
there is no OCSP: something else renews the files, and the NF uses a changed one without a restart.

A certificate that a list names is always refused. With the default policy `strict` a peer is refused
too when it cannot be checked: its CA has no list there, or the list is past its `nextUpdate`. So renew
the lists in time, or the NF loses all its peers. A listener does not start without a list that it can
read. With `lenient` such peers are accepted, and a missing list is a WARN. A listener that has lists
keeps them when a file cannot be read any more. The check is made when a connection opens: an open one
of a revoked peer goes on until it closes.

The SEPP has its own settings for N32, [`--n32-crl` and `--n32-crl-host`](sepp.md). With the second it
fetches the lists itself.

### Durable state snapshots

Ten NFs can persist their long-lived runtime state in a file and reload it at boot. For all
but udrd and smfd it is a full-store JSON snapshot, rewritten on every mutation; those two
append each change to a log (#2978, see [UDR](./udr.md); #3232, see
[SMF](./smf.md#state-file)), as udmd does with its own state file.
They are: **nrfd** (NF registry),
**nssfd** (NSSAI-availability subscriptions and data), **nsacfd** (admission
counters), **udrd** (the non-subscriber resource trees), **nefd** (TS 29.122
monitoring subscriptions and device-triggering transactions) and **nwdafd**
(TS 29.520 analytics and ML-provision subscriptions — see
[NWDAF](./nwdaf.md)) and **pcfd** (AM/SM policy associations, PDU sessions and AF
application sessions — see [PCF](./pcf.md)). Since 0.1.0 three more do the
same: **smfd** (PFCP sessions, policy bindings and the IPv4 pool, #191),
**pcrfd** (Gx sessions) and **ucmfd** (the RACS capability store). Each is enabled by its
own `--state-file` flag or `NEXTGCORE_<NF>_STATE_FILE` variable (nsacfd and ucmfd
have the flag or their config's `state_file` only); with neither set
the NF is purely in-memory — the shipped Docker/E2E default for all but udrd, which
is on by default (see [UDR](./udr.md)).

`nefd`, `nwdafd` and `pcfd` differ from the older four in one respect worth
knowing: an unreadable snapshot **fails their startup** rather than only refusing to persist.
They adopt the `StateStore` type directly, so the caller sees the load error and
declines to serve; the other four predate that type and keep their own flag,
refusing the write but coming up empty.

`nwdafd` and `pcfd` go one step further and version their snapshot document,
refusing one written by a *newer* build. Restoring only the members an older build recognises and
then rewriting the file would discard the rest — the same data loss the table below
guards against, reached by downgrade instead of by corruption.

The snapshots share one implementation (`nextgcore-core`'s `state_store`), and the logs
another (`state_log`). Both distinguish three cases:

| state file | meaning | behaviour |
|---|---|---|
| absent | first boot, or persistence disabled | start empty, persisting enabled |
| present, valid | normal restart | state restored, persisting enabled |
| present, **invalid** | a human must look at it | start empty, **persisting REFUSED** |

The third row is the one to know about. Previously an unreadable or malformed
snapshot was logged as a warning and treated as "no state" — and the next mutation
rewrote the file from the resulting empty snapshot, making the loss permanent and
destroying the only recoverable copy. Now the NF logs an error, starts empty, and
**refuses to write**, so the file survives for inspection. Move it aside to start
fresh deliberately.

Snapshots are written atomically (temporary file, fsync, rename, parent-directory
fsync) and created `0600` — the UDR's contains IMSI-keyed subscriber
registrations.

### Resources are bound to the NF that created them (#1809, #1865, #1937)

Every NF that lets a consumer create a resource and then manage it binds the resource to the creator's **verified** identity. This covers subscriptions, policy associations, app sessions, bindings, configurations, registrations and contexts. A later read, update or delete from anyone else is refused before anything is read or changed. Knowing a resource's id proves nothing. Most NFs share one rule, `nextgcore_sbi::owner_binding`, described below. nrf and ausf follow their own rules, given after it.

* **Identity.** The NF Instance ID of the verified client certificate, unless the certificate's RFC 9310 NFTypes name a relay (SCP or SEPP). Otherwise the `sub` of the verified access token, which survives an SCP hop. When both are present they must agree, or the caller is refused (`403`) at create (nothing is stored) and at every later operation.
* **Production.** Under the `production` SBI profile, an anonymous create is refused. A resource restored ownerless from state written before its NF's binding is frozen: nobody can manage it. Such a resource lapses where it has a lifetime (NRF and UCMF subscriptions are capped at 24 h). Under `dev`, unauthenticated stacks keep working, unbound.
* **Limit: no NF-set awareness.** A binding names one NF instance. A member of the same NF set or AMF set (TS 29.500 §6.5, TS 23.501 §5.21, TS 23.527) that takes over a failed member's resources gets `403` until the resource is re-created.
* **Limit: issue relay certificates with NFTypes.** A relay is recognised only by the NFTypes extension of its certificate. An SCP certificate without one counts as the consumer. With an access token as well, the certificate and the token disagree and the request is refused. With no token, the certificate alone is taken as the identity, so the SCP itself would own everything relayed through it and any consumer behind it could manage all of it. #2065 closes this: under `production` a certificate without NFTypes and with no token is refused, because it cannot be told apart from a relay. Under `dev` it is still taken as the owner. Until #2065 lands, the no-token case is fail-open under both profiles.

**nrf** binds NF status subscriptions (#1831) by its own registrant identity rule, not `owner_binding`. The subscription of a request that an SCP or a SEPP relays belongs to the subject of its token; a mismatch is a `400 invalid_client` rather than a `403`, and an identity is required when client-certificate verification or `trust_forwarded_client_cert` is on, not by the SBI profile.

**ausf** binds authentication contexts by its own equivalent (token `sub` first; #1905, #1919, #1946). It exempts an SCP certificate only, not a SEPP one, and it does not freeze an ownerless context: one restored without an owner can be managed by anyone. #2065 brings ausf in line: the same no-token refusal under `production`, and ownerless contexts frozen.

Coverage by NF, with the PR that bound each (all through `owner_binding` except nrf and ausf):

| NF | Bound resources |
|---|---|
| nrf | NF status subscriptions, by nrf's own rule (#1831) |
| amf, udm, smf, pcf, bsf, nwdaf, tsctsf, lmf, mbsmf, nsacf, eesd, dccf | event, status and exposure subscriptions and their kin (#1936) |
| udr | subscriptions (#1903, moved onto `owner_binding` by #1936) |
| smf | SM contexts, bound to the serving AMF (#1899) |
| mbsmf | TMGIs and MBS sessions, bound to the consumer that allocated or created them (#1943) |
| nssf | availability subscriptions (#1936); `nssai-availability/{nfId}`: the document belongs to the NF it names (#1955) |
| bsf | PDU, UE and MBS PCF bindings (#1959) |
| tsctsf | time-sync configurations, ASTI configurations and QoS/TSC sessions (#1969). The admin trigger is on a loopback listener only (#1980) |
| ucmf | subscriptions and provisionings (#1910, #1938); ownerless restored subscriptions lapse within 24 h (#1975) |
| pcf | AM, UE and SM policy associations, app sessions and their events subscription (#1988) |
| ees | EAS and EEC registrations and subscriptions (#1936); collection GETs list only the caller's own records, and ECS EES registrations are bound to their EES (#2049) |
| easdf | DNS contexts and baseline DNS patterns (#1936) |
| nwdaf | MLModelMonitor subscriptions (#2047) |
| ausf | authentication contexts, by ausf's own rule (#1905, #1919, #1946) |

nsacf's `slice-quotas` are operator resources, served only on the loopback admin listener (#1912). They have no NF owner to bind to.

### SBI security profile (issue #63)

Every NF that serves SBI resolves `NEXTGCORE_SBI_PROFILE` at startup (#1795;
before it, only `amf`, `smf`, `ausf`, `udm` and `easdf`). Under `production`:

* its **listener** serves SBI over mutually-authenticated TLS and requires an
  OAuth2 access token whose audience is its own NF type, whatever its own
  `--tls` flag or config `tls` block says (the profile's certificate wins).
  Under `dev` the NF's own `--tls` still applies. The exceptions, each by
  what its callers can present:
  * `scp` and `sepp` verify the client certificate but require no token of
    their own: a proxied or roaming request carries the token for the
    producer, which checks it (TS 33.501 §13.4.1.2). The SEPP's N32 listener
    refuses to start without `--tls` (N32-c is TLS, TS 33.501 §13.2.1);
  * `ees` and `pin` serve TLS without demanding a client certificate or a
    token at the listener: their callers are UEs and application servers
    (TS 23.558, TS 23.542). The EES's per-operation gate checks tokens;
  * `nrf` serves its own TLS (`nrf.sbi.server[0].tls`) with a client
    certificate optional (#1617), and refuses to start without TLS;
* their **outbound peer calls** use `https`, presenting this NF's client
  certificate and verifying the peer against the configured CA;
* they **refuse to start** when any certificate named above is missing —
  including the client material, since an NF that cannot dial its peers is not
  usable — rather than falling back to cleartext.

The scheme of a **callback URI** decides how a notification is sent (#3265, #3666; the
`nef` has its own rule for the address of an AF). Under `production` a subscription whose callback URI is not
`https` is refused with **400**, and nothing is sent to an `http` one from a registration
or a request. So what an operator sets as the address
of an NF for others, such as `SMF_SBI_ADVERTISE_URI`, has to be `https` there. Under `dev`
an `https` callback URI is dialled with TLS, with those of the files of
`NEXTGCORE_SBI_TLS_CA`, `NEXTGCORE_SBI_TLS_CLIENT_CERT` and `NEXTGCORE_SBI_TLS_CLIENT_KEY`
that exist.

The outbound half also covers the shared peer-client cache in
`nextgcore-sbi`'s global context, so **peripheral NFs that resolve peers through
it follow the profile too**.

**Every NF presents tokens under `production`** (#1665). `bsf`, `dccf`, `lmf`,
`mbsmf`, `nsacf`, `nssf`, `nwdaf`, `pcf`, `tsctsf`, `ucmf` and `udr` install their
outbound OAuth2 client under this profile even with their `sbi.oauth2.require` knob
off. A consumer presents an NRF-issued token on each service request (TS 33.501
§13.4.1.1.2). Under `dev` the knob decides whether an NF's own listener requires a
token; under `production` it does so whatever the knob says.

Every artefact this repo ships — `docker/rust/docker-compose.yml`,
`k8s/manifests/`, and the Helm chart via `global.sbiProfile` — sets the explicit
`dev` opt-out, because none of them mount SBI certificates. Local development and
the matched-simulator E2E are therefore unchanged.

In a Helm values file, write the profile out: a bare `sbiProfile:` (null) renders
`dev`, not production, because helm drops a null key before the chart sees it and
the chart's default applies. An operator who means production must write
`sbiProfile: production` (#2136).

**Mixed deployments are not supported:** the scheme comes from the profile, not
from a peer's advertised URI, so run either a uniformly `production` or a
uniformly `dev` core. (Before this, the scheme was hardcoded `http` regardless of
what a peer advertised, so mixed was already broken.)

The NFProfile each NF registers advertises, in `nfServices[].scheme`, the scheme
its own SBI listener serves (#1791): `https` once the listener is TLS, `http`
otherwise. Under `production` that is always `https`. Under `dev` it follows the NF's
own `--tls` flag or TLS config.

### NEF northbound exposure (issue #110)

`nefd` is the only NF whose consumers are **outside** the operator — third-party
Application Functions over the TS 29.122 T8 APIs — so its northbound surface has
rules the internal SBI ones do not.

**Always on, not configurable:**

* **The SUPI is never sent to an AF** (TS 33.501 §5.9.2.3). Monitoring
  notifications echo the external identity the AF itself supplied (`msisdn` or
  `externalId`), in the same member it used. An AF that targeted a UE by the
  NextGCore-internal `supi` extension gets **no** UE identity in its
  notifications rather than the SUPI.
* **A monitoring request must resolve to exactly one UE.** A GPSI is translated
  to a SUPI via UDM (TS 29.503 `id-translation-result`), and a target that
  cannot be resolved is refused with `404 UE_NOT_FOUND`. It is never promoted to
  a network-wide `anyUE` subscription — which is what previously happened to any
  request naming its UE by `msisdn` or `externalId`.
* `externalGroupId` (group-scoped monitoring) is refused rather than ignored, for
  the same reason: an ignored group identifier used to fall through to
  network-wide scope.

**Caller authentication** with a client certificate and a token is always on under
the `production` SBI profile. Under `dev` it is off by default, and turned on with:

| knob | effect |
|---|---|
| `nef.sbi.oauth2.require: true` / `NEXTGCORE_SBI_OAUTH2_REQUIRE=1` | require an OAuth2 token with audience `NEF` on every northbound route; the AF-facing APIs take the scope `nnef-eventexposure` (#2640, see [NEF](nef.md)) |
| `--verify-client` (needs `--tls`) | require and verify a client certificate; its URI SAN becomes the caller's identity |
| `--verify-client-cacert` | CA bundle for the above |
| `--udm-sdm-uri` | UDM used for GPSI→SUPI resolution; defaults to `--udm-uri`, and without it to a UDM that serves the subscriber (#3548) |

A token that is presented to a monitoring route is verified even when none is
required, and identifies its AF from then on (#2637). A token that does not
verify is refused rather than ignored.

With authentication enabled, **subscription ownership is keyed to the
authenticated identity** rather than to the `{scsAsId}` path segment, so one
client can no longer delete another's subscriptions by naming their ID. With it
disabled the NF logs a startup warning and, for a caller that presents no token,
ownership falls back to that path segment, which is a routing check and not a security one — do not expose such a
listener to an untrusted or partner-facing network.

Two limits worth knowing. `--verify-client` without `--tls` **fails startup**
rather than running a plaintext listener that reports itself as mutually
authenticated. GPSI resolution needs the UDM's `id-translation-result`, which
this repo's `udmd` serves from the UDR's identity data (it answered `501` before
#85 was fixed); a GPSI the UDR has no mapping for is still refused with `404`.

### A listener that cannot be bound (#2056)

Under the production SBI profile, an NF that cannot bind a listener it is configured with exits at start-up with status `78` (`EX_CONFIG`), logging the NF, the listener and the address. This covers its `/metrics` endpoint, the udmd NES and nsacfd SLA-observe metrics listeners, and the pcrfd Gx/Rx and hssd S6a Diameter listeners (#2088). Every TCP, SCTP and Diameter listener in the NFs either fails start-up through its error or goes through this rule; a source test checks each call site. It does so before serving anything, so the orchestrator reports a crash loop rather than an NF that runs on silently without metrics. Under `dev` the NF logs a warning and runs on without the listener, which was the behaviour of every profile before #2056.

**The N26 exception (#2073).** amfd's N26 GTP-C listener (`AMF_N26_ADDR`, `AMF_N26_INTERWORKING`) and mmed's (`mme.n26.server`, `MME_N26_INTERWORKING`) stay non-fatal under every profile, production included. They are the one deliberate exception to the rule above. Interworking without N26 is a specified mode (TS 23.501 §5.17.2.3), so an N26 socket that does not come up degrades the NF to a conformant one rather than a broken one:
- the AMF forces its N26 posture off, so every UE is told IWK N26 = 1, "interworking without N26 supported";
- the MME rejects an inter-system TAU from 5GS with EMM cause #9, as TS 24.301 requires of an MME without N26.

Taking either daemon down instead would turn an interworking misconfiguration into a total 5G or LTE outage. The failure is logged at error level.

### Request paths every SBI server refuses (#1934, #1939)

Before routing, before the callback exemption and before any OAuth2 or resource-scope check, every nextgcore-sbi server answers `400 INVALID_MSG_FORMAT` to a request path that has:
- an empty segment (`//` anywhere, a leading `//`, a trailing `/`), or
- a dot segment (`.` or `..`, also percent-encoded as `%2e`).

This is so a router and a per-path check can never disagree on which resource a path names (#1934: `//` once skipped a resource scope).

A percent-encoded `/` (`%2F`) or `\` (`%5C`) inside a segment is accepted. A resource URI variable that is a free-form string (TS 29.519 `{appId}`, TS 29.122 `{scsAsId}`, `{afId}`) may carry one. No router or per-path check in this tree decodes a path before splitting it, so an encoded separator is one segment to all of them. A router that decodes must do so per segment, after splitting. The HTTP/3 prototype transport applies the same check.

## Served subscribers

A network can divide its subscribers over several AUSFs, UDMs or UDRs. `served_subscribers` of each says in its profile at the NRF whom it serves (TS 29.510 §6.1.6.2.6 to §6.1.6.2.8). For example:

```yaml
udm:
  served_subscribers:
    supi_ranges:
      - start: "001010000000000"
        end: "001010000499999"
      - pattern: "^imsi-00102[0-9]{10}$"
    gpsi_ranges:
      - start: "4915100000000"
        end: "4915199999999"
    routing_indicators: ["0", "0012"]
    group_id: "udm-group-1"
```

- A range has `start` and `end`, digits only and both inclusive, or a `pattern` that has to match the whole identity with its prefix (`imsi-`, `nai-`, `msisdn-`, `extid-`). At most 64 patterns of 512 characters each. Look-around and back-references are not possible.
- `start` and `end` name IMSIs or MSISDNs only. An NF whose ranges are all of this kind does not serve a NAI or an External Identifier, whatever digits it has (#3540). Give it a `pattern` for them, for example `"^nai-.+@example\\.org$"` in `supi_ranges` or `"^extid-.+@example\\.org$"` in `gpsi_ranges`.
- `routing_indicators` have 1 to 4 digits each, and every digit counts: `0012` is not `12`.
- Put the numbers in quotes. A number without them can be refused, and the start then fails.
- What is left out is not restricted. With a `group_id` and no `supi_ranges`, the subscribers of the group are served, and the same without `gpsi_ranges`: for a discovery that names a subscriber the NRF asks a UDR for its group ([NRF](nrf.md#the-group-of-a-subscriber), #3528). An NF that compares the profiles itself (below) does not know the groups and takes such an NF for every subscriber, so give the ranges as well, or let the SCP discover.
- `any_ue: true`, at a UDR only, says that it has the data for any UE (`anyUeInd`, #3602). An NF whose request is about any UE selects such a UDR (TS 29.510 Table 6.1.6.2.6-1, NOTE 3). With several UDR groups set it at one of them: the NEF keeps the UE ID mappings there.
- Give all instances with the same subscribers the same values.
- An instance without the setting serves everybody. When only some instances have it, the NRF still gives the others for every subscriber.

- Give a UDM `routing_indicators` as well as `supi_ranges`: for the first authentication the AUSF knows only the Routing Indicator of the SUCI. The default one, `0`, is served by any UDM (TS 23.501 §6.3.8), so give the subscribers of divided UDMs another one.
- Give a UDR `gpsi_ranges` as well: some requests of the UDM name only the GPSI.

Who compares the subscriber with these values:

| NF | Looks for | By |
|---|---|---|
| amf | the AUSF | the Routing Indicator of the SUCI, or the SUPI for a UE without a SUCI |
| amf, smf | the UDM | the SUPI |
| nwdaf, dccf | the UDM, for the consent of a user | the SUPI or the GPSI |
| ausf | the UDM | the Routing Indicator, from the AMF or the SUCI, and the SUPI once it is known |
| nef | the UDM, without `--udm-uri` and `--udm-sdm-uri` | the SUPI or the GPSI |
| pcf | the UDR of the policy data | the SUPI. The changes of the policy data it subscribes to in each part of the subscribers |
| udm | the UDR | the SUPI or the GPSI |
| nrf | what a discovery asks for | what the discovery names |

- An NF compares the profiles that it has from the NRF, and puts no subscriber into its own discovery. With `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the request names the subscriber to the SCP (`3gpp-Sbi-Discovery-supi`, `-gpsi`, `-routing-indicator`), and the SCP to the NRF.
- A UDR that lists its data (`supportedDataSets`, TS 29.510) is chosen only for these: the PCF needs `POLICY` or `P_UE`, the UDM `SUBSCRIPTION`. One that lists none has everything; so has every udrd, which has no setting for it. A UDR without the data is as if the NRF had not listed it, and a warning names the data set when no other is left (#3599). The PCF then uses its local default, and the request of the UDM fails: `UDR_SBI_ADDR` is not used while the NRF lists UDRs. To the SCP the request names it in `3gpp-Sbi-Discovery-data-set`.
- When no known instance serves the subscriber, the NF asks the NRF once more. The AMF, the AUSF, the NEF and the UDM do so at most once in 10 s while they know the same instances, so a new one can be found up to 10 s late. Then the request fails as without a producer. An address such as `UDM_SBI_ADDR` is not used then.
- A request that does not reach its producer goes only to another one that serves the subscriber.

For a UE with the default Routing Indicator `0` the AMF takes an AUSF that lists `0`, if there is one, else any (TS 23.501 §6.3.4). With discovery by the SCP it is any: the request does not name the `0`.

The options `--udm-uri`, `--udm-sdm-uri` and `--udr-uri` of the NEF name one UDM and one UDR for every subscriber. Leave them out when the subscribers are divided. See [NEF](nef.md) for the UDR of the UE ID mappings.

## Common parameters and code defaults

| Parameter | Default |
|---|---|
| Config file path | `/etc/nextgcore/<nf>.yaml` |
| Log level | `info` |
| SBI bind | `127.0.0.1:7777`; some NFs have another port, see their page |
| `global.max.ue` (SMF, UDM, SGW-C) | `1024` |
| Metrics port, where an NF has one | `9090`, on `127.0.0.1` |
| `amf.nas.use_nextgcore_security` | `false` |

## A set clock is required (PFCP NFs)

`nextgcore-smfd`, `nextgcore-sgwcd`, `nextgcore-upfd`, `nextgcore-sgwud` and `nextgcore-mbsmfd` **refuse to start when the local clock reads before 2020-01-01**. They exit with an error naming the clock.

Each of these NFs puts its start time in every PFCP Association Setup and Heartbeat, as the Recovery Time Stamp (TS 29.244 §8.2.65, NTP-era seconds since 1900; #995). A host without a real-time clock that boots at 1970 would advertise a 1970 start time. Peers then misjudge restarts: one is missed, or a false one releases every session. So the NFs refuse to start rather than send a wrong stamp.

On a host or node that may boot without a set clock (an RTC-less board, a VM restored from a snapshot), start these NFs only after the clock is synchronised:

- **systemd:** order the unit `After=time-sync.target` and `Wants=time-sync.target`, and enable a time-sync waiter such as `systemd-time-wait-sync.service` (or chrony's `chronyd-wait`).
- **Kubernetes:** add an init container that waits for NTP sync, for example `chronyc waitsync` or polling `timedatectl show -p NTPSynchronized`. Alternatively, rely on the pod's restart policy: the NF exits, and the kubelet restarts it with back-off until the node clock is set.
- **Docker / Compose:** `restart: unless-stopped` (or `on-failure`) retries the same way. The containers use the host clock, so synchronise the host.
