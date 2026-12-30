# NRF Configuration

The NRF (Network Repository Function, `nextgcore-nrfd`) handles NF registration, discovery, status notifications, and acts as the OAuth2 Authorization Server for the SBI (per code comments citing 3GPP TS 29.510 and TS 33.501). It reads a YAML file whose path defaults to `/etc/nextgcore/nrf.yaml` (override with `-c/--config`).

**Important:** the NRF's typed config (`NrfYaml` in `src/bins/nextgcore-nrfd/src/main.rs`) only parses the `nrf:` section. Of the other sections only `logger.level` is read. Of `nrf.sbi.server[0]`, nrfd reads `address`, `port` and `advertise` (#1311) and the `tls` block (#1617, below); the CLI flags (`--sbi-addr`, `--sbi-port`, `--tls`, `--tls-cert`, `--tls-key`, `--mtls`, `--tls-ca-cert`) win over them. An absent file means the built-in defaults; a file that cannot be read or parsed fails startup.

## Example (`docker/rust/configs/5gc/nrf.yaml`)

The shipped file without its comments:

```yaml
logger:
  level: info

nrf:
  serving:
    - plmn_id:
        mcc: "999"
        mnc: "70"
  sbi:
    server:
      - address: 0.0.0.0
        advertise: 172.23.0.10
        port: 7777
        tls:
          enabled: true
          cert: /etc/nextgcore/certs/nrf.crt
          key: /etc/nextgcore/certs/nrf.key
          ca: /etc/nextgcore/certs/ca.crt
          client_auth: optional
          min_version: "1.2"
```

## Parsed parameters (`nrf:` section)

Defaults below are the real values from `NrfPolicy::default()` and its constants in `main.rs`.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `nrf.heartBeatTimer` | u32 (seconds) | `10` | NRF-preconfigured heartbeat default, used when an NF proposes no `heartBeatTimer` or an out-of-range one (code cites TS 29.510 Table 6.1.6.2.2-1). |
| `nrf.heartBeatTimerMin` | u32 (seconds) | `1` | Lower bound of accepted heartbeat proposals; proposals below are overridden to the default. |
| `nrf.heartBeatTimerMax` | u32 (seconds) | `3600` | Upper bound of accepted heartbeat proposals. The no-heartbeat supervision timer fires at 2x the negotiated interval. |
| `nrf.serving[].plmn_id` | `mcc`, `mnc` as quoted digits | none | The PLMNs of this NRF (#2709). An NF that registers neither `plmnList` nor `snpnList` is of these, as a consumer and as a producer (TS 29.510 Table 6.1.6.2.2-1), and `allowedNfDomains` is for consumers of these. An entry with an unquoted number is left out with a WARN. Without the setting the PLMN of such an NF is not known, so a producer with `allowedPlmns` refuses it. These are also the PLMNs whose producers this NRF issues access tokens for. |
| `nrf.sepp_uri` | apiRoot | absent | The SEPP of this PLMN. Access token requests for a producer in another PLMN go there, with the NRF of that PLMN in `3gpp-Sbi-Target-apiRoot`. Needs `nrf.serving`. |
| `nrf.other_nrf[]` | `plmn_id`, `uri` (apiRoot) | absent | The NRFs of other PLMNs. Without an entry, and with `nrf.sepp_uri`, the apiRoot is `https://nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` (TS 23.003 §28.3.2.3). Without `nrf.sepp_uri` the NRF is reached directly, which needs an NRF that accepts that (see [below](#access-tokens-for-another-plmn)). Needs `nrf.serving`. Under the production SBI profile this and `nrf.sepp_uri` are `https`. A value that cannot be used stops the start. |
| `nrf.discovery.validity_period` | u32 (seconds) | `3600` | `validityPeriod` stamped into discovery SearchResults, and how long a cut result can be read by its `searchId`. |
| `nrf.discovery.default_page_size` | usize | `100` | Discovery page size when the consumer specifies none (values ≤ 0 ignored). A cut result has `numNfInstComplete`, and `searchId` for `/nnrf-disc/v1/searches/{searchId}/complete` (#2701). The NRF stores at most 16 results and 8 MiB per consumer, whose oldest results make room for its next, and 1024 results and 32 MiB in all, where the oldest go too. A single result over 8 MiB has no `searchId`. Only the consumer that a search was made for can read it. |
| `nrf.discovery.max_page_size` | usize | `1000` | Cap on consumer-requested discovery page size. |
| `nrf.nf_set_allowlist` | list | absent | Entries of `nf_set_id` plus optional `nf_types` and `nf_instance_ids` (#1719). Absent: a registrant's `nfSetIdList` is accepted as sent, with a startup WARN. Present, even empty: NFRegister is refused `403` when it claims an NF Set that no entry admits for its `nfType` and instance. NFUpdate is refused `403` when a patch adds such a set, or changes `nfType` while the profile holds one. Nothing is stored on a refusal. NF Set IDs compare case-insensitively (TS 23.003 §28.12). An entry with no `nf_types` admits any type, and an entry with no `nf_instance_ids` admits any instance. The set ID names its PLMN, so an entry per set is per PLMN. At startup, a profile restored from the state file is held to the allowlist too: each set it may not claim is removed from its stored profile (WARN, and NF_PROFILE_CHANGED to subscribers). The NF stays registered for its services, and re-adding the set is refused. `nfServices[].nfServiceSetIdList` is not allowlisted; no consumer authorises on it today. An instance ID is only as trustworthy as the registrant identity behind it: pair this with mTLS (#1611). |
| `nrf.sbi.oauth2.require` | bool | `false` | Client-side: the NRF attaches NRF-issued Bearer tokens to its own outbound calls (status notifications). |
| `nrf.sbi.oauth2.require_server` | bool | `false` | Server-side OAuth2 enforcement on the NRF's own `nnrf-nfm`/`nnrf-disc` producer endpoints. The token and key endpoints (below) always stay exempt (the NRF is the Authorization Server). A token must be signed by this NRF, list the invoked service (`nnrf-nfm` / `nnrf-disc`) in `scope` (else `403`, `insufficient_scope`), and name this NRF (`NRF` or its instance ID) in `aud` (else `403 ACCESS_TOKEN_CLAIM_MISMATCH`), per TS 29.500 §6.7.3 (issue #1634). It must also be **issued by this NRF instance** (`iss` = its NF Instance ID): pin that ID (`NEXTGCORE_NRF_INSTANCE_ID` or `NEXTGCORE_NF_INSTANCE_ID`). An unpinned ID changes on every restart, and the tokens issued before it are then refused `403 ACCESS_TOKEN_CLAIM_MISMATCH`. Replicas that share `--signing-key-file` act as one NRF instance and must be pinned to the **same** ID; replicas with different IDs refuse each other's tokens. With this on, the NRF registers itself (with its nnrf-nfm / nnrf-disc / nnrf-oauth2 services) so its token endpoint can issue those scopes. |
| `nrf.sbi.oauth2.require_client_auth` | bool | **`true`** | Token endpoint requires client authentication: a **signature-verified** Client-Credentials-Assertion (CCA) bound to the body `nfInstanceId`, or an mTLS client identity. Setting this to `false` is the documented escape hatch — it makes the endpoint mint a token for any registered `nfInstanceId` a caller names, and is announced with a startup `warn!`. Even then, what a producer grants to one instance (`allowedOperationsPerNfInstance`) needs a proven instance ID and is otherwise refused. |
| `nrf.sbi.oauth2.require_client_cert_binding` | bool | `false` | Mandates a transport-authenticated (mTLS) client identity whose certificate URI SAN matches the request `nfInstanceId` (code cites TS 33.501 §13.3.1/§13.4.1, TS 33.310). Mismatch checks always run when an identity is present, even with this off. One exception: over a certificate whose NFTypes contain `SCP`, a token request for another `nfInstanceId` is accepted if it carries that NF's CCA and this NRF verified it (`cca_verify_signature` on, signature, `exp` present); the SCP then relays the consumer's request (TS 33.501 §13.4.1.3.2). A CCA does **not** satisfy this setting, so such a request is refused with it on. |
| `nrf.sbi.oauth2.trust_forwarded_client_cert` | bool | `false` | Whether an `x-forwarded-client-cert` header is trusted as proof of mTLS identity. With this off the header confers no identity at all. Turn it on **only** when every path to the NRF passes through a TLS terminator that sets the header and strips any client-supplied copy — it is an ordinary request header, so without such a terminator any client could assert any identity by setting it. |
| `nrf.sbi.oauth2.cca_verify_signature` | bool | **`true`** | Cryptographically verify the CCA's ES256 JWS signature against `cca_trusted_keys` (code cites TS 33.501 §13.3.8.3). Fail-closed for issuers with no trusted key. With this off a CCA is still claim-checked but authenticates nothing, so it cannot satisfy `require_client_auth`. |
| `nrf.sbi.oauth2.cca_max_lifetime` | seconds | `600` | The longest lifetime (`exp` minus `iat`) of a CCA. TS 33.501 §13.3.8.2 has every CCA carry both and names no maximum, so the value is ours; the CCAs of our own NFs live 60 s. `0` or anything that is no positive number stops the start. A CCA is refused (`invalid_client`) without a numeric `iat` and `exp`, with an `iat` in the future, once expired, with an `exp` not after its `iat`, and over this lifetime; the log line of the refusal says which. The clocks may differ by 60 s, for `iat` and `exp` alike; that does not lengthen the lifetime. |
| `nrf.sbi.oauth2.cca_trusted_keys` | list | empty | Entries of `nfInstanceId` + RFC 7517 EC/P-256 `jwk`. Malformed keys are logged and dropped (the issuer then fails closed when verification is on). **With the default policy and an empty store, no CCA can verify** — provision the consumers' public keys here, or use `trust_forwarded_client_cert` behind a terminator. |
| `nrf.sbi.oauth2.cca_trusted_keys_dir` | path | none | Directory of `<nfInstanceId>.jwk` public keys, loaded at startup in addition to `cca_trusted_keys` (#187). Each consumer NF publishes its own key there when `NEXTGCORE_SBI_CCA_PUBLIC_JWK_DIR` names the directory (its private key lives in `NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE`, generated on first use). An absent or unreadable directory is not fatal; a CCA from an NF with no key is rejected. Pin each NF's identity with `NEXTGCORE_NF_INSTANCE_ID` or `NEXTGCORE_<TYPE>_INSTANCE_ID` so the key name is stable across restarts. |
| `nrf.sbi.oauth2.cca_trust_anchors` | path | none | PEM file of CA certificates a CCA's `x5c` chain is validated against (TS 33.501 §13.3.8.2/§13.3.8.3, #393). Set: an `x5c` certificate is authoritative, must bind the NF Instance ID, and the key store is not consulted. Unset: a CCA carrying `x5c` is `invalid_client`; a CCA without `x5c` uses the trust store above. Consumers emit `x5c` when `NEXTGCORE_SBI_CCA_CERT_FILE` is set. |

## SBI listener TLS (`nrf.sbi.server[0].tls`, #1617)

nrfd has **one** SBI listener. With TLS on, it serves TLS and **requests** a client certificate but, by default, does not require one: a client that presents a certificate must chain to the configured CA or its handshake fails; a client without one (a discovery consumer, a probe) still connects. NFRegister / NFUpdate / NFDeregister are bound to the presented certificate's `urn:uuid:` URI SAN and RFC 9310 NFTypes (TS 33.310 §6.1.3c.3, TS 33.501 §13.1.0). A management request from a caller with no verified certificate identity (a cleartext connection, a TLS client without a certificate, a certificate without a `urn:uuid:` URI SAN) is refused `400 INVALID_CLIENT` (TS 29.510 Table 6.1.7.3-1) before anything is read or stored, and counted in `nrf_nf_management_unverified_total` (#1617 step f). There is no setting that turns this off: an NRF with TLS off serves discovery and the token endpoint but registers no NF, and says so in a startup WARN. A caller naming another NF's `nfInstanceId`, the NRF's own included, is refused the same way, since only that NF's certificate names it. With persistence on, an NRF that no longer registers itself (neither OAuth2 client nor server enforcement on) drops its own entry restored from the state file at startup.

Each setting comes from the command line, else the environment, else the YAML, else the default:

| YAML (`nrf.sbi.server[0].tls.`) | Environment | Flag | Default | Meaning |
|---|---|---|---|---|
| `enabled` | `NEXTGCORE_NRF_SERVER_TLS` (`true`/`false`) | `--tls` (on only) | off (h2c) | TLS on the listener. A non-boolean value fails startup. |
| `cert` | `NEXTGCORE_NRF_SERVER_TLS_CERT` | `--tls-cert` | `/etc/nextgcore/tls/server.crt` | The NRF's certificate. |
| `key` | `NEXTGCORE_NRF_SERVER_TLS_KEY` | `--tls-key` | `/etc/nextgcore/tls/server.key` | Its private key. |
| `ca` | `NEXTGCORE_NRF_SERVER_TLS_CA` | `--tls-ca-cert` | `/etc/nextgcore/tls/ca.crt` | The CA a client certificate must chain to. |
| `client_auth` | `NEXTGCORE_NRF_SERVER_TLS_CLIENT_AUTH` | `--mtls` (= `required`) | `optional` | `optional` or `required`. `--mtls` wins; any other value fails startup. |
| `min_version` | none | none | `"1.2"` | Only `"1.2"` (TLS 1.2 or 1.3 are negotiated); any other value fails startup rather than being ignored. |

The three files must exist at startup, or nrfd exits naming the missing one. `--mtls` without TLS is an error. With TLS off and the SBI profile `production` (the default), nrfd refuses to start (#1795): it does not serve cleartext under that profile. Select `NEXTGCORE_SBI_PROFILE=dev` for a cleartext NRF.

**The NRF's own token client** (`nrf.sbi.oauth2.require: true`) dials the NRF's own listener. Under TLS it uses the NRF client TLS (`NEXTGCORE_NRF_TLS_*`, see the overview), and fills what those settings leave unset from the listener: the CA above as the trust anchor, the first DNS-ID of the NRF's own certificate as the server name (the self URI's address need not be in the certificate), and the NRF's own certificate as its client certificate, but only when that certificate's `urn:uuid:` names the NRF's nfInstanceId (else a WARN, and no client certificate).

## Access token URIs

| URI | What it is |
|---|---|
| `POST /oauth2/token` | Access token request (TS 29.510 §5.4.2.2). |
| `POST /oauth2/retrieve-key` | The key that validates a token (TS 29.510 §5.4.2.3). |
| `POST /nnrf-oauth2/v1/access-token` | The same endpoint as `/oauth2/token`, at the URI this NRF had before. Kept for NFs of nextgcore from before `/oauth2/token`. |
| `GET /nnrf-oauth2/v1/jwks` | The same key as a JWK Set (RFC 7517). The other NFs of nextgcore read it. |

`GET /bootstrapping` names the first two. Both token URIs authenticate the client in the same way.

A request is checked against the registered profile of its consumer (TS 33.501 §13.4.1.1.2). A PLMN or SNPN the profile does not have is refused with `invalid_request`. Of `requesterSnssaiList` only the S-NSSAIs of the profile count against an `allowedNssais` list.

`aud` is the target NF type when every registered producer of the type that offers the service allows it to the consumer. When only some do, or the token has a resource-level scope, it is the list of their instance IDs. A consumer that uses such a token at another producer gets a 403 with `invalid_token`; NFs of nextgcore then ask for a new token once.

`consumerPlmnId` is the `requesterPlmn` of the request, and `consumerSnpnId` its `requesterSnpnList` entry, as the profile of the consumer has it (#3286). A request that names neither gets the first PLMN of the profile, or its first SNPN when it has no PLMN. The AUSF compares `consumerPlmnId` with the serving network name of the UE (TS 33.501 §6.1.2).

`retrieve-key` takes the `issuer` of the token (its `iss`) and its `headerParameters`, of which `kid` must be there and `alg` is compared when it is. The answer is `rawPubKey`: the DER SubjectPublicKeyInfo of the key in base64, as RFC 7250 has a raw public key. TS 29.510 does not name the encoding, so this is our reading of it. An issuer that is not this NRF is answered 404 `UNKNOWN_ISSUER`, a key it does not have 400 `KEY_IDENTIFICATION_FAIL`.

## Access tokens for another PLMN

A token request can name the PLMN of the producer, `targetPlmn` (TS 29.510 Table 6.3.5.2.2-1).

- One of `nrf.serving`: only producers of that PLMN count, and the token has it as `producerPlmnId`. `targetSnpn` limits the producers to those of that SNPN.
- Another one: the NRF of that PLMN issues the token (TS 33.501 §13.4.1.2). This NRF authenticates its consumer, which has to be registered here, checks the NF type and the PLMN, and sends the parameters on. The client credentials assertion stays here. The answer of the other NRF goes back to the consumer. No answer is `504`, and one that is neither a token nor an error `502`, with the cause `TARGET_NF_NOT_REACHABLE`. When no way to that NRF is configured, or `nrf.serving` is not set, the request is refused with `invalid_request`, and the log line of the refusal ends with the missing setting (`not set: ...`).

As the NRF of the producer, this NRF accepts a request for a consumer of another PLMN when it comes over the certificate of the SEPP of this PLMN itself, with a `Via` header and with one PLMN, not of `nrf.serving`, in `3gpp-Sbi-Originating-Network-Id`. The SEPP checks that header against the SEPP that sent the request. Without `nrf.serving` it is refused, and the log line says so. The PLMN is the consumer's: `requesterPlmn` has to be the same, `allowedPlmns` of the producers is checked against it (without that list every PLMN is allowed, TS 29.510 Table 6.1.6.2.3-1), and it is `consumerPlmnId` in the token. The NF instance ID is not to be one of an NF registered here. Such a request through an SCP is refused, so the SEPP has to reach the NRF without one.

A nextgcore NRF accepts such a request only from its SEPP. So `nrf.other_nrf` without `nrf.sepp_uri`, where this NRF asks the other one directly, does not work between two nextgcore NRFs: it needs an NRF on the other side that accepts a direct request.

## The group of a subscriber

A profile with a `groupId` and without `supiRanges` leaves it to the NRF which SUPIs the NF serves, and without `gpsiRanges` which GPSIs (TS 29.510 Table 6.1.6.2.7-1 NOTE 1). For a discovery with a `supi` or a `gpsi` that finds such a profile, the NRF asks a UDR for the group of the subscriber (Nudr_GroupIDmap_Query, TS 23.501 §6.3.1) and leaves out the NFs of other groups (#3528).

- The UDR is one that is registered here with the service `nudr-group-id-map`. The groups are in its `udr.group_id_map`; give all UDRs the same map, as any of them can be asked. A GPSI needs an entry of its own there, with a prefix such as `msisdn-49`.
- When the group is not known, the NFs of all groups are given: without such a UDR, without an entry for the subscriber, or without an answer. A discovery waits at most 1 s for it. Then, or after an error, no UDR is asked for 10 s, and a warning says so.
- A group is kept for 5 min, that there is none for 30 s, for 10,000 subscribers at most. A change of the map can take that long to count.
- A UDR that requires access tokens needs `nrf.sbi.oauth2.require: true` here, so that the NRF gets one for itself.
- No line of the log names the subscriber.

## NF profile limits

NFRegister and NFUpdate are held to these limits. TS 29.510 has none: the values are ours, they are not configurable, and a profile of our own NFs stays far below them.

| Limit | Value | Over it |
|---|---|---|
| Size of an NF profile as JSON | 1 MiB | 413 `MAX_JSON_SIZE_EXCEEDED` |
| Levels of objects and arrays in an NF profile | 64 | 400 `INVALID_MSG_FORMAT` |
| Operations of one JSON Patch | 256 | 400 `INVALID_MSG_FORMAT` |
| What the operations of one JSON Patch add, copy or move, in total | 1 MiB | 413 `MAX_JSON_SIZE_EXCEEDED` |

A refused request leaves the stored profile as it was. A profile from a state file that is already over a limit keeps its heartbeats and can be made smaller, but not larger.

### Limits of the status notifications

Each subscription has a queue of its own while a notification waits or is being sent. The
specification sets no limits; these are ours and are not configurable.

| What | Limit | Over it |
|---|---|---|
| Notifications of one subscription | 64 | The oldest is dropped |
| Subscriptions with a queue at one time | 16384 | The new notification is dropped |
| Bytes of all notifications together | 32 MiB | The oldest are dropped, for every subscriber that waits for them |
| Bytes being sent at one time | 8 MiB | The next ones wait |
| Tries of one notification: again after no answer, a 5xx or a 429 | 3 | It is dropped |

The subscribers told of one change share one text, which counts once. A request being sent holds two
copies of it, so all notifications together take at most about 50 MiB: 32 MiB of texts, 16 MiB of
copies, and the queues. `nrf_status_notifications_dropped_total` counts what a subscriber did not get.

## Update of an NF profile

- The answers to NFRegister, NFUpdate and the GET of a profile have an `ETag` (TS 29.510 §6.1.2.2.4). An NFUpdate with that tag in `If-Match` is refused with 412 when the profile is another one by now; without the header it is applied to whatever is stored. The answer to a heartbeat has no tag, also when its load made the profile another one, so a 412 can follow; read the profile again then.
- An operation on an attribute the profile does not have is answered 409, a malformed patch 400 `INVALID_MSG_FORMAT`.

## Settings outside the file

- The log level is `--log-level`, else `logger.level` of the file, else `info`; `RUST_LOG`, when set, overrides all three (#691). `--log-file` is deprecated and has no effect; a warning at the start says so. `--max-ue` (default `1024`) is a flag only. The listen address (`--sbi-addr`, else `nrf.sbi.server[0].address`, else `127.0.0.1`, loopback since #1308), port (`--sbi-port`, else the YAML, else `7777`) and TLS (above) are read.
- The token endpoint compares NF Instance IDs as the registry keys them (#1633): a UUID case-insensitively (TS 29.510 §5.2.2.2.2), any other ID exactly. This covers the CCA `sub`/`iss`, the `x5c` certificate binding, the mTLS certificate binding and the `cca_trusted_keys`/`cca_trusted_keys_dir` lookup; the token `sub` is the lower-case UUID, with or without a proven identity. Two trust-store entries (inline, or files in `cca_trusted_keys_dir`) that spell one UUID in different case and hold different keys mean that NF has no trusted key at all: neither entry, nor a key for it from the other source, nor one in a file published later (for the NRF's life), so its CCA is refused until the stale entry is removed and the NRF restarted. The conflict is logged once as an ERROR and counted by `nrf_cca_trusted_key_conflicts_total`. A key published after start is looked up across every file whose name is that NF's ID in any case, and two different keys among them are refused the same way. The same key twice is kept.
- `--signing-key-file <path>` holds the ES256 access-token signing key: generated on first start if absent, then reused. Mount the same file into every NRF replica, or restarts and scale-out invalidate outstanding tokens (#64). The ID of the key in the tokens and in the key set is its RFC 7638 thumbprint, so an NF that kept running reads the key set again at the first token of another key (#3963). `--token-expires-in` sets the access-token lifetime in seconds (default `3600`).
- `-k/--kill` is not supported and exits with an error; stop the NRF through its supervisor. `-m/--no-color` disables colored logs.
- `--nf-instance-id` sets the NRF's NF Instance ID (OAuth2 `iss` per TS 29.510 §6.3.5.2.4, per code comments); auto-generated UUID otherwise. It is set before the state file is read, so it also holds after a restart; an empty value is no value.
- `--state-file` (or `NEXTGCORE_NRF_STATE_FILE`) enables JSON-snapshot persistence of the NF registry; without it the registry is in-memory and lost on restart. A thread of its own writes the file, and the changes that come during a write share the next one (#2711). A request that changes the registry is answered after its change is in the file, or after the write has failed, which is logged. A heartbeat that changes nothing, or only the load, is not written: after a restart the load is that of the last write until the next heartbeat. The file holds the end of each subscription, so a restart does not prolong one, and one that ended while the NRF was down is not restored. A subscription from a file without the end is granted its stored duration again.
- Env overrides `NRF_SBI_OAUTH2_REQUIRE_CLIENT_AUTH`, `NRF_SBI_OAUTH2_REQUIRE_CLIENT_CERT_BINDING` and `NRF_SBI_OAUTH2_TRUST_FORWARDED_CLIENT_CERT` (`1`/`true`) force those knobs **on** only; they never turn a YAML-enabled knob off.
- `NRF_SBI_OAUTH2_ALLOW_UNAUTHENTICATED` (`1`/`true`) is the one **loosening** override: it turns client authentication off for non-TLS dev and the matched simulator. It is applied last, so it wins over `NRF_SBI_OAUTH2_REQUIRE_CLIENT_AUTH`.
- Consumer side: an NF signs its CCA with the ES256 key at `NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE` (resolved process-wide in `nextgcore-sbi`, generated `0600` on first use if absent, and an error — never a silent replacement — if malformed). Its public half must be registered here under `cca_trusted_keys`, keyed by that NF's `nfInstanceId`.
- **Status notifications follow `NEXTGCORE_SBI_PROFILE`** (#1869, TS 33.501 §13.1.0). Under **production** NFStatusSubscribe refuses an `nfStatusNotificationUri` that is not `https` with **400** `MANDATORY_IE_INCORRECT` and `invalidParams` `[{"param": "/nfStatusNotificationUri"}]`, storing nothing. A stored `http` subscription (e.g. restored from an older build) is not dialled either, so no access token is put on a cleartext request. An `https` subscriber is dialled with the profile CA and the NRF's client certificate (`NEXTGCORE_SBI_TLS_CA`, `NEXTGCORE_SBI_TLS_CLIENT_CERT` / `_KEY`). Under **dev** any URI is accepted and dialled on its own scheme, as before. The shipped k8s and helm NRF set the profile to match their NFs (`dev`, or helm's `global.sbiProfile`).
- **The NRF is not exempt from its own policy.** With `nrf.sbi.oauth2.require = true` the NRF requests tokens from itself for its outbound status notifications, and that request is authenticated like any other: give the NRF a CCA signing key and register its own public key under `cca_trusted_keys`. It deliberately does **not** self-exempt by `nfInstanceId` — a token request arriving over the network claiming to be the NRF is indistinguishable from a spoofed one, so exempting that identity would reopen the bypass this closes.
- `OTEL_EXPORTER_OTLP_ENDPOINT` has no effect: no exporter is built in.
- `NRF_METRICS_PORT` (default `9090`) and `NEXTGCORE_METRICS_BIND` (default `127.0.0.1`, #837) place the Prometheus `/metrics` endpoint (#1334; families in the Observability chapter). The Kind manifests reach it through the `nrf-metrics` ClusterIP Service; the `nrf` SBI Service is ClusterIP too (#1365), so no node port is opened for either.

## Honesty notes

- Token-endpoint client authentication (`require_client_auth`) and CCA signature verification (`cca_verify_signature`) default **on** (issue #64 gaps 1+2, TS 33.501 §13.3.1/§13.4.1.1). They are one decision: an enforced requirement that accepts an unverified assertion is no requirement at all. The matched simulator and non-TLS dev reach the previous behaviour through the explicit, `warn!`-announced escape hatch, not through a silent default.
- The remaining knobs (`require_server`, `require_client_cert_binding`, `trust_forwarded_client_cert`) default **off**: the first would gate the NRF's own producer endpoints, and the other two describe a deployment posture (mTLS-only, or a trusted TLS terminator) that the NRF cannot verify for itself.
- **Direct mTLS now yields an identity** (issue #186): the rustls-verified peer certificate's URI SubjectAltName (TS 33.310, conventionally `urn:uuid:<nfInstanceId>`) is surfaced onto `SbiRequest` and **preferred over** `x-forwarded-client-cert`. It needs no trust declaration — this process verified the chain itself, so there is no terminator to trust. `require_client_cert_binding` is therefore satisfiable on a direct connection, which it previously was not. Caveat: only rcgen-generated certificates have been tested; a vendor certificate that encodes the NF Instance ID somewhere other than a URI SAN will not be recognised.
- **NF-instance management is bound to the caller** (issue #1611, TS 33.501 §5.9.2.2 NOTE, TS 33.310 §6.1.3c.3): NFRegister, NFUpdate and NFDeregister (`PUT`/`PATCH`/`DELETE /nnrf-nfm/v1/nf-instances/{nfInstanceID}`) are refused `400 INVALID_CLIENT` (TS 29.510 Table 6.1.7.3-1) when `{nfInstanceID}` differs from a verified identity of the caller (a UUID compared case-insensitively, TS 29.510 §5.2.2.2.2, any other ID exactly, as the registry keys them; #1633): the client-certificate NF Instance ID (the `urn:uuid:` URI SAN, preferred over other URI SANs), a trusted forwarded certificate identity, or the `sub` of a token verified under `require_server`. The profile's `nfType`, including after a PATCH, must also be one the verified certificate's RFC 9310 NFTypes extension names. Wherever the NRF can verify callers (#1917, #1926): under the `production` SBI profile, **or** whenever its listener serves TLS (it then verifies every presented client certificate, `client_auth: optional` included). There, a certificate with **no** NFTypes, or an identity that came only through a forwarded header (the connection's certificate is then the terminator's), cannot register, update or deregister as any type: refused `400 INVALID_CLIENT`. Otherwise an SMF whose certificate names no type could register as AUSF. Every shipped stack (docker compose, k8s, Helm) serves TLS, so this is on there even under `dev`. Only a dev NRF without TLS still accepts the asserted type, and nrfd warns at startup. The same rule covers the bootstrap token an unregistered NF requests for its first NFRegister or for discovery (#1952): where NF types are required, it needs a client certificate this NRF verified that names the requested `nfType`. A certificate naming none, a forwarded identity and a CCA get no token. With `trust_forwarded_client_cert` (a declared TLS terminator), the rule applies too (#1979). How a forwarded identity is believed (#1990):
  - Both the identity **and** the NF types come from the certificate the terminator forwards in XFCC `Cert=`: the URL-encoded PEM, Envoy `forward_client_cert_details` with `set_current_client_cert_details.cert: true`. `URI=` is ignored. A terminator that forwards no `Cert=` vouches for nothing.
  - When `Hash=` is present it must be that certificate's SHA-256.
  - Only a header with a single entry is read, so use Envoy `SANITIZE_SET`: under `APPEND_FORWARD` the leading entries come from the client.
  - The header is parsed per Envoy's grammar (quoted values, `\"` escapes), and anything ambiguous is refused.
  - **The terminator is recognised by its own certificate (#1990).** The header is believed only on a connection whose verified client certificate carries a URI SAN listed in `nrf.sbi.oauth2.trusted_xfcc_terminators`, for example `spiffe://cluster.local/ns/5gc/sa/envoy`. Any of the certificate's URI SANs may be the listed one (#2000). When both the entry and the SAN are UUIDs (RFC 4122 text, with or without `urn:uuid:`), they match case-insensitively. Anything else matches exactly as written (#2012). **Each entry must identify exactly one terminator.** Every holder of a listed SAN is believed when it sets the header, and service-mesh SPIFFE IDs are often shared by every workload of a service account. So list an ID that only the terminator's own certificate carries, such as a dedicated service account or its `urn:uuid:`, never one shared with NFs or other workloads. On an unauthenticated connection (client auth is `optional` by default, so anyone can send the header) and on any other mTLS peer, the header is ignored, and a peer's own certificate identifies it as usual. The terminator's own certificate is never taken for the caller.
  - **Envoy upstream mTLS to the NRF:** give the cluster that points at the NRF a `transport_socket` with `UpstreamTlsContext`, presenting the terminator's certificate (`tls_certificates`, whose URI SAN is the allowlisted one) and validating the NRF's (`validation_context`). On the listener, set `forward_client_cert_details: SANITIZE_SET` and `set_current_client_cert_details: {cert: true, uri: true}`.
  - **Chain verification is the terminator's job.** nrfd does not re-verify the forwarded certificate's chain, so the terminator must verify clients against the operator's CA before forwarding.
  - Under the `production` profile the `NRF_SBI_OAUTH2_TRUST_FORWARDED_CLIENT_CERT` environment variable is ignored. Declare the terminator in `nrf.sbi.oauth2.trust_forwarded_client_cert`. Under production nrfd also refuses to start with the flag on unless `trusted_xfcc_terminators` is non-empty **and** the listener has `client_auth: required`. Under `dev`, an empty allowlist only logs that no header will be believed. Apart from that, this needs no setting and changes nothing without such an identity (plaintext, TLS without client authentication, a certificate without a URI SAN or NFTypes): TS 33.501 §13.3.1.1 allows implicit NF-NRF authentication there. NFs register with the NRF directly: a registration relayed through an SCP is refused. The dev PKI (`docker/rust/certs/generate-dev-certs.sh`, issue #1617) issues each NF of the compose stacks a certificate with that URN and NFTypes, from `docker/rust/certs/nf-identities.txt`; the stacks pin each NF's nfInstanceId to match.
- **An AMF lists only GUAMIs of its provisioned AMF Set** (#2035, TS 23.003 §2.10.1, §28.12; TS 29.510 `AmfInfo`). An AMF's NFRegister is refused `403`, and nothing is stored, when its `amfInfo.guamiList` has an entry that fails any of these checks. An NFUpdate is refused when it adds such an entry:
  - the profile names `amfRegionId` and `amfSetId`;
  - each GUAMI's AMF ID (region 8 bits, set 10 bits, pointer 6 bits) encodes them;
  - `nrf.nf_set_allowlist` admits this AMF for the AMF Set's NF Set ID, `set<amfSetId>.region<amfRegionId>.amfset.5gc.mnc<MNC, 3 digits>.mcc<MCC>`, for example `set001.region20.amfset.5gc.mnc001.mcc001`, in the PLMN of each GUAMI.

  With no allowlist, the production SBI profile refuses any `guamiList`, so a production NRF needs an allowlist entry per AMF Set. Under `dev`, only the encoding is checked when no allowlist is configured; a configured one is enforced under either profile.

  The shipped Kubernetes stacks carry the entry for their AMF (#2052):
  - **Helm:** `nrf.nfSetAllowlist` in `values.yaml`. Unset, the chart derives one entry from its AMF: the NF Set ID of `global.plmn` with `amf.config.amfId` (region 2, set 1 by default, so `set001.region02.amfset.5gc.mnc070.mcc999`), `nf_types: [AMF]`, and the AMF's `nfInstanceId`. A list replaces the derived entry and is rendered verbatim. It must still admit the chart's AMF, or the render fails, so add other AMFs and NF sets beside it.
  - **k8s/ (and deploy/eks/, which builds on it):** a static entry in `k8s/manifests/configmap.yaml` for the AMF of `amf.yaml` (999/70, region 2, set 1) and its `NEXTGCORE_AMF_INSTANCE_ID` (`6b1d7e3c-0000-4000-8000-000000000af0`). Change it with the AMF's GUAMI or ID. Demo overlays that replace `nrf.yaml` have no allowlist and run `dev`.
  - The entry names the AMF's instance, so another AMF cannot claim its set. No other NF of these stacks sends an `nfSetIdList`, so none needs an entry. If you add one that does (an SMF or PCF set, for example), list its set too: once an allowlist is present, an unlisted `nfSetIdList` claim is refused.
  - The nrfd test `the_helm_chart_provisions_its_amf_for_its_amf_set_2052` (and its k8s twin) parses both renders through nrfd's own parser and checks, under the production profile, that the AMF's `guamiList` is admitted. `backupInfoAmfFailure` and `backupInfoAmfRemoval` are not checked, since there an AMF names the GUAMIs it backs up. Profiles restored from the state file are not re-checked.
- **Network slice instances (#3619).** A discovery with `nsi-list` finds the NFs that have one of these NSI IDs in the `nsiList` of their profile, and those without an `nsiList`: they serve any (TS 29.510 Table 6.1.6.2.2-1). The IDs are compared exactly. An empty ID is refused with `400 INVALID_QUERY_PARAM`.
- **NSAC service areas (feature Query-eNS-PH2, #3008).** A discovery of an NSACF with `nsac-sai` finds those that have this area in the `nsacSaiList` of their `nsacfInfo`, and those without an `nsacSaiList`: they serve any area. The names are compared exactly. `nsac-sai=ENTIRE_PLMN` finds the primary and the central NSACFs only: a primary NSACF by its `snssaiListForEntirePlmn`, which must have one of the `snssais` of the query if there are any, and a central one by `ENTIRE_PLMN` in its `nsacSaiList`. With `tai`, the same `nsacfInfo` must serve it. An empty value is refused with `400 INVALID_QUERY_PARAM`.
- **MBS (feature Query-MBS, #3629).** A discovery of an MB-SMF with `mbs-session-id-list` finds those that have one of the sessions: by a TMGI in their `tmgiRangeList`, or by the TMGI or the SSM of an entry in their `mbsSessionList`. With `tai` the MB-SMF has to serve it, or for a listed session with MBS service areas one of these areas. `area-session-id` picks one area of a listed session. When none has the session the answer is empty. An MB-SMF that registers neither attribute has no session, and is found only without the parameter. A discovery of an MB-UPF with `mbsmf-serving-area` finds those that serve this area, or any. A value that is not valid is refused with `400 INVALID_QUERY_PARAM`.
- **Requests through an SCP or a SEPP.** An SCP and a SEPP must add themselves to `Via` on each request they relay (TS 29.500 Table 5.2.2.2-1); scpd and seppd do. A request with the certificate of an SCP or a SEPP and a `Via` header is one that it relays, whatever the header says. Without `Via` it is a request of the SCP or the SEPP itself: its registration and heartbeat, its own tokens and subscriptions, and, for an SCP, delegated discovery.
  - NFs register, update and deregister at the NRF directly. A relayed NFRegister, NFUpdate or NFDeregister is refused `400 INVALID_CLIENT`.
  - A relayed access token request needs the consumer's client credentials assertion (TS 33.501 §13.3.8), over the certificate of an SCP.
  - A relayed subscription belongs to the subject of the verified access token (`require_server`). Under production, and with a listener that serves TLS, one without a token is refused `400 INVALID_CLIENT`.
  - A relayed discovery is answered, for the subject of the verified token if there is one. Without one, the `requester-nf-instance-id` says which profile counts for the `allowedXXX` lists; through a SEPP the parameters of the request count alone. A `searchId` is given to, and read by, a verified consumer only.
  - With `trust_forwarded_client_cert`, the certificate that the SCP forwards identifies the consumer for all of these, unless it is the one of another SCP or SEPP.
- **Subscriptions belong to a verified caller** (#1809, #1926): NFStatusSubscribe needs a verified identity (client certificate, trusted forwarded certificate or NRF-issued token) and binds the subscription to it, so only its creator can update or remove it. A caller with none is refused `400 INVALID_CLIENT`. This applies under the same condition as the NF-type rule above (the `production` profile, or a listener that serves TLS), and also when `trust_forwarded_client_cert` declares a TLS terminator (#1952). A forwarded certificate identity counts, so a dev NRF behind a terminator still binds subscriptions.
- Behavior is validated against the project's matched simulator and unit/E2E tests, not third-party certified. Statements above describe what the code does; TS references are those cited in code comments, not conformance claims.
