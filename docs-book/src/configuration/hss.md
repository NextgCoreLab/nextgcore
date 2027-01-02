# HSS Configuration

The HSS (Home Subscriber Server, `nextgcore-hssd`) is the central subscriber database of the 4G/EPS side of the dual 5G+4G core. Its one real wire interface is **S6a**: a Diameter server (application ID 16777251) that accepts MME connections and answers AIR (Authentication-Information), ULR (Update-Location) and PUR (Purge-UE) requests, and carries HSS-initiated CLR (Cancel-Location) and IDR (Insert-Subscriber-Data) on the same connections — per TS 29.272 and RFC 6733 as cited throughout `src/bins/nextgcore-hssd/src/s6a_path.rs`. Authentication vectors are generated with Milenage, including real AUTS re-synchronisation (TS 33.102 §6.3.5 per code comments) and per-vector random RAND (TS 33.401 per code comment). With `hss.cx` it also answers on **Cx** (IMS, application ID 16777216), see [Cx: the HSS of an IMS](#cx-the-hss-of-an-ims). **SWx** (non-3GPP AAA, TS 29.273 per the `swx_path.rs` header) exists as a handler library (`handle_mar`/`handle_sar` in `swx_path.rs`) and is advertised in the capabilities exchange, but no request reaches those handlers. With an NRF configured the HSS is also an SBI **consumer**: it tells the UDM when a UE registers in EPS (see [The UDM of a 5GC](#the-udm-of-a-5gc)). It has no SBI server, and speaks no S1AP or GTP.

Configuration comes from a YAML file (default `/etc/nextgcore/hss.yaml`, `-c/--config`), CLI flags and a few environment variables. Unlike the 5GC NFs, an **unreadable or invalid YAML file stops startup** (`hss_context_parse_config` in `context.rs`): a silently ignored file would revert the node's Diameter identity to a different PLMN. A file with no `hss.diameter` block (the shipped one) is fine: the identity then comes from the file that `hss.freeDiameter` names, or from the defaults. The subscriber store (MongoDB, via `nextgcore-dbi`) is opened at startup and is mandatory (#478): with no `--db-uri` and no `db_uri` in the file the daemon exits.

> **Honesty note:** HSS behavior is validated by this project's own unit tests (including TS 33.102 §6.3.5 AUTS resync cases per code comments) and by the nightly `Docker E2E (EPC)` job, where a real LTE attach through nextgsim's eNB is authenticated from this HSS (AIR answered from the subscriber store, #484) — not by third-party conformance certification. The daemon does not link or embed freeDiameter; the Diameter stack is the project's own `nextgcore-diameter` library.

## Example configuration

From `nextgcore/docker/rust/configs/epc/hss.yaml`, without its comments (mounted by `docker-compose-epc.yml`, which starts the container with `-c /etc/nextgcore/hss.yaml`):

```yaml
db_uri: mongodb://mongodb:27017/nextgcore

logger:
  level: info

hss:
  freeDiameter: /etc/freeDiameter/hss.conf
```

## YAML parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `db_uri` (top level) | string | none | MongoDB URI of the subscriber store, used when `--db-uri` is not given. Connection is retried 5 times, 2 s apart, then startup fails (about 13 s). When the URI sets no `serverSelectionTimeoutMS` / `connectTimeoutMS`, nextgcore-dbi sets each to 1000 ms instead of the driver's 30 s (#1462), so each attempt, and each runtime read against a store that has gone away, fails within about 1 s; a value the URI sets is kept. |
| `hss.diameter.identity` | string | `hss.epc.mnc001.mcc001.3gppnetwork.org` | Origin-Host. |
| `hss.diameter.realm` | string | `epc.mnc001.mcc001.3gppnetwork.org` | Origin-Realm (TS 23.003 §19.2 format). |
| `hss.diameter.addr` / `.port` | string / u16 | `127.0.0.1` (loopback, #1308) / `3868` | S6a listen address and port. |
| `hss.diameter.port_tls`, `.no_fwd` | u16, bool | none | Deprecated, no effect: there is no TLS listener, and the HSS never forwards a request. A warning at the start says so, for `SecPort` of the freeDiameter file too. |
| `hss.diameter.timer_tc` | i32 (s) | `1` (applied as `.max(1)`) | Tc timer (RFC 6733 §12). |
| `hss.diameter.connections[]` | list | empty | Peers: `identity`, `addr`, `port`, `timer_tc`. The HSS waits for its peers and opens no connection of its own, so `port` and `timer_tc` have no effect. With `hss.cx` the list says who may send Cx requests, see [below](#cx-the-hss-of-an-ims). A `ConnectPeer` of the freeDiameter file counts as an entry when this list is empty. |
| `hss.cx.realm` | string | none | The home domain of the IMS, as `ims.mnc001.mcc001.3gppnetwork.org` (TS 23.003 §13.2). Without `hss.cx` there is no Cx: the HSS neither offers nor answers it. |
| `hss.cx.s_cscf` | SIP URI | none | The S-CSCF that serves the subscribers, as `sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060`. Required with `hss.cx`. |
| `hss.sbi.client.nrf[0].uri` | URI | none | The NRF of a 5GC with the same subscribers, `http://` or `https://`. Without it the HSS uses no SBI. `HSS_NRF_URI` overrides it. A URI that cannot be read stops startup. |
| `hss.sbi.oauth2.require` | bool | `false` | Present access tokens under the `dev` SBI profile too; the `production` profile always does. `NEXTGCORE_SBI_OAUTH2_REQUIRE` overrides it. |
| `hss.freeDiameter` | path | none | A freeDiameter `.conf`. Its `Identity`, `Realm`, first `ListenOn` and `Port` apply where `hss.diameter` does not set them. A file that cannot be read, or a value that does not parse, is logged at WARN and startup goes on without it. |

The `--diameter-id`/`--diameter-realm`/`--diameter-addr`/`--diameter-port` flags override the values of both files.

### Other settings

- **Log level.** `-e/--log-level` when given, else `logger.level` of this file, else `info`; `RUST_LOG`, when set, overrides all three (#691). Logs go to stderr.
- **Limits.** The number of identities is `--max-ue` (default `1024`), not a key of the file.
- **`--diameter-config`.** No effect. The freeDiameter file is the one that `hss.freeDiameter` names.
- **Metrics.** The HSS has no metrics listener.

A key that this page does not name is ignored without a message, see [Keys that no NF reads](overview.md#keys-that-no-nf-reads).

## Command-line flags

From the clap `Args` struct in `src/bins/nextgcore-hssd/src/main.rs`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | string | `/etc/nextgcore/hss.yaml` | Configuration file path. Unreadable or invalid YAML stops startup. |
| `-l, --log-file` | string | unset | Deprecated, no effect: the log goes to stderr. A warning at the start says so. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `-m, --no-color` | flag | off | Disable color output. |
| `-k, --kill` | flag | off | Not supported: logs an error and exits non-zero without signalling anything; stop the NF through its supervisor. |
| `--diameter-config` | string | unset | Deprecated, no effect: name the file with `hss.freeDiameter`. A warning at the start says so. |
| `--diameter-id` | string | YAML, then the freeDiameter file, then `hss.epc.mnc001.mcc001.3gppnetwork.org` | Origin-Host override. |
| `--diameter-realm` | string | YAML, then the freeDiameter file, then `epc.mnc001.mcc001.3gppnetwork.org` | Origin-Realm override. |
| `--diameter-addr` | string | YAML, then the freeDiameter file, then `127.0.0.1` (loopback, #1308) | S6a listen address override. A value that is not an IP address fails startup. |
| `--diameter-port` | u16 | YAML, then the freeDiameter file, then `3868` | S6a listen port override. |
| `--max-ue` | usize | `1024` | The only fully wired tuning flag: sizes the identity pools as `max_impi = max_ue`, `max_impu = max_ue * 4` (ratio hard-coded in `main.rs`). |
| `--db-uri` | string | unset | Subscriber-store MongoDB URI; wins over the YAML `db_uri`. One of the two is required. |
| `--db-name` | string | unset | Deprecated, no effect: the database is the one that the URI names. A warning at the start says so. |

## Cx: the HSS of an IMS

With `hss.cx` the I-CSCF and the S-CSCF of an IMS use this HSS (TS 29.228, TS 29.229):

```yaml
hss:
  diameter:
    connections:
      - identity: icscf.ims.mnc001.mcc001.3gppnetwork.org
      - identity: scscf.ims.mnc001.mcc001.3gppnetwork.org
        addr: 10.0.0.6
  cx:
    realm: ims.mnc001.mcc001.3gppnetwork.org
    s_cscf: sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060
```

**Peers.** `hss.diameter.connections` is the list of the peers for Cx: `identity` is the Origin-Host of the peer, and `addr`, when it is there, the IP address that its connection has to come from. The HSS offers Cx to these peers only, and answers a Cx request of another one with DIAMETER_APPLICATION_UNSUPPORTED (3007). With `hss.cx` the HSS does not start when the list has no peer with an `identity`, or an `addr` that is no IP address. There is no TLS listener: allow port 3868 only from the CSCFs and the MME.

**Subscribers.** A subscriber uses IMS with `ims: {enabled: true}` in the record. The identities follow from the record:

| Identity | Form |
|---|---|
| private | `<IMSI>@<realm>` |
| public, for each entry of `msisdn` | `sip:+<number>@<realm>` and `tel:+<number>` |
| public, from the IMSI | `sip:<IMSI>@<realm>`, barred: good for a registration only |

`ims` is set in the form of the subscriber in the Node.js WebUI, or with `mongosh`: `db.getSiblingDB("nextgcore").subscribers.updateOne({imsi: "999700000000001"}, {$set: {ims: {enabled: true}}})`. The Rust `nextgcore-webui` does not show it, and keeps it when it saves a subscriber.

**Requests.**

| Request | Answer |
|---|---|
| User-Authorization (UAR) | DIAMETER_SUBSEQUENT_REGISTRATION with Server-Name for a user that `s_cscf` has already. For another one DIAMETER_FIRST_REGISTRATION, with `s_cscf` as the Server-Name in Server-Capabilities: the I-CSCF has to select it. For a deregistration DIAMETER_SUCCESS and the S-CSCF that has the user |
| Multimedia-Auth (MAR) | 1 to 5 vectors for `Digest-AKAv1-MD5`, after a resynchronisation when SIP-Authorization has RAND and AUTS. The S-CSCF that asks has the user from then on |
| Server-Assignment (SAR) | The registration or deregistration, for all public identities of the user together. An S-CSCF that does not have it yet gets the service profile, with each public identity and no filter criteria. To keep the S-CSCF after a deregistration is refused with DIAMETER_SUCCESS_SERVER_NAME_NOT_STORED |
| Location-Info (LIR) | The S-CSCF that has the user |
| another one | DIAMETER_COMMAND_UNSUPPORTED (3001) |

| Refusal | Code |
|---|---|
| no subscriber with IMS has the private or the public identity | 5001, Experimental-Result |
| the public identity belongs to another subscriber | 5002, Experimental-Result |
| a deregistration (UAR) or a call (LIR) for a user who is not registered | 5003, Experimental-Result. For a call from the user that no S-CSCF has: 2003, with `s_cscf` in Server-Capabilities |
| a SAR from an S-CSCF while another one has the user | 5005, Experimental-Result, with the other one. For NO_ASSIGNMENT: 5012 |
| another authentication scheme | 5006, Experimental-Result |
| a subscriber without a number (UAR) | 5003 DIAMETER_AUTHORIZATION_REJECTED |
| AUTS with a wrong MAC-S or from an S-CSCF that does not have the user, an `algorithmId` other than MILENAGE, no keys, no answer of the store | 5012 DIAMETER_UNABLE_TO_COMPLY |
| a missing or wrong AVP, or several public identities where there has to be one | 5005, 5004, 5014 or 5009, with Failed-AVP |

The visited network, the UAR-Flags and the SAR-Flags are not evaluated. The HSS sends no Charging-Information and starts no request itself: a change of the subscriber or of its numbers reaches the S-CSCF with the next registration. The restoration of an S-CSCF (TS 23.380) is not supported.

**Registrations.** They are in the collection `ims_registrations` of the subscriber database, one small document for each user with the state and the S-CSCF, so they outlast a restart of the HSS. They end when the S-CSCF says so. When `s_cscf` is changed, each user goes to the new S-CSCF with their next registration. Until then a call goes to the old one. The Server-Name that the S-CSCF sends has to be the text of `s_cscf`; with another one each registration counts as the first. The document goes when the Rust `nextgcore-webui` deletes the subscriber.

**One SQN with the UDM.** A USIM has one sequence number for 5G and IMS. So with a 5GC the `db_uri` of the HSS has to be the one of the UDR: the HSS takes the SQN from the same record as the UDM and stores the next one before it sends the vector, and no number is given twice. A vector for IMS has the IND 1, where the UDM has 0, and the separation bit of the AMF is 0 (TS 33.102 Annexes C and H). The vectors for an MME are made differently: an MME on the same HSS can cost the UE one resynchronisation.

## The UDM of a 5GC

A UE that moves from 5GS to EPS stays registered at its AMF until the UDM ends that registration (TS 23.502 §4.11.1.3.2 step 15). An HSS that has an NRF asks the UDM for that, as long as the MME did not say that the UE stays registered in both systems (the Dual-Registration-5G-Indicator of the ULR-Flags, TS 29.272 §7.3.7):

1. At start the HSS registers at the NRF as an NF of type `HSS` without services, and sends heartbeats. It deregisters when it ends.
2. After each successful Update Location of an MME it searches the NRF for a UDM with `nudm-uecm` that serves the subscriber, and sends `POST /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access/dereg-amf` with `5GS_TO_EPS_MOBILITY` (TS 29.503 §5.3.2.9). The UDM's `204`, and its `404` for a UE without a registration at an AMF, are both fine.

The answer to the MME does not wait for any of this. A request that reached no UDM is made once more after 1 s. Everything ends 5 s after the Update Location: later the UE can be back at an AMF. A failure is one warning in the log, without the subscriber.

| Setting | Meaning |
|---|---|
| `HSS_NRF_URI` | The NRF, before `hss.sbi.client.nrf` |
| `NEXTGCORE_SBI_PROFILE` | `production` (default): mutual TLS and access tokens. `dev`: plain HTTP/2 to the UDM, tokens only with `hss.sbi.oauth2.require` |
| `NEXTGCORE_HSS_INSTANCE_ID` | The NF instance ID. It has to be the one in the certificate |
| `NEXTGCORE_NRF_TLS_*`, `NEXTGCORE_SBI_TLS_*` | The CA, the client certificate and its key, see the [overview](overview.md). Without them the files `ca.crt`, `client.crt` and `client.key` in `/etc/nextgcore/tls` are used |

The certificate needs the subjectAltName `urn:uuid:<NF instance ID>` and the NF type `HSS` (TS 33.310 §6.1.3c.3). For a development 5GC, `docker/rust/certs/generate-dev-certs.sh` issues it as `hss.crt`. The UDM's `allowed_nf_types` has to have `HSS`, as it has by default.

In the EPC of `deploy/eks/profiles/epc` (EKS and OpenShift) the HSS reads an optional ConfigMap and an optional Secret; restart its Deployment after a change:

```bash
kubectl -n nextg-epc create configmap hss-sbi \
  --from-literal=HSS_NRF_URI=https://nrf.nextg-system.svc.cluster.local:7777 \
  --from-literal=NEXTGCORE_NRF_TLS_SERVER_NAME=nrf \
  --from-literal=NEXTGCORE_SBI_PROFILE=dev \
  --from-literal=NEXTGCORE_HSS_INSTANCE_ID=6b1d7e3c-0000-4000-8000-000000000550
kubectl -n nextg-epc create secret generic hss-sbi-tls \
  --from-file=ca.crt --from-file=client.crt=hss.crt --from-file=client.key=hss.key
```

`dev` is for a 5GC whose UDM has no TLS, as in the shipped manifests. The certificate has to be of the same CA as the NRF's. The shipped manifests have no NetworkPolicy; where there is one, it has to allow the HSS to reach the NRF and the UDM (TCP 7777). With `docker-compose-epc.yml` set `HSS_NRF_URI`, mount the certificate at `/etc/nextgcore/tls`, and connect the container to the 5GC's network. The Helm chart and `k8s/` have no HSS.

The profile `deploy/eks/profiles/interworking` has both cores in one namespace and all of this set, with a certificate of its own.

**Upgrade:** first the MMEs, then this setting. An MME of an older release never sends the Dual-Registration-5G-Indicator, so the HSS would end the 5GS registration of a UE that uses both systems.

## Behavior notes

- **S6a failure model** (TS 29.272 §7.4 + RFC 6733 §7.1 per code comments, `S6aFailure` in `s6a_path.rs`): missing mandatory AVPs → Result-Code 5005 (`DIAMETER_MISSING_AVP`); unknown command → 3001 with the E-bit set (protocol error, RFC 6733 §7.2 per code comment); unknown subscriber → Experimental-Result 5001 (`ERROR_USER_UNKNOWN`, vendor 10415); failed AUTS resync → Experimental 4181 (`AUTHENTICATION_DATA_UNAVAILABLE`); subscriber without any APN configuration → Experimental 5420 (`ERROR_UNKNOWN_EPS_SUBSCRIPTION`, TS 29.272 §5.2.1.1.3 per code comment) unless the ULR sets Skip-Subscriber-Data; any other internal error → 5012 (`DIAMETER_UNABLE_TO_COMPLY`). User-Name (IMSI) is enforced on every request; AIR additionally requires Visited-PLMN-Id and Requested-EUTRAN-Authentication-Info; ULR requires Visited-PLMN-Id, RAT-Type and ULR-Flags (TS 29.272 Tables 7.2.5/1, 7.2.3/1 per code comments).
- **Vector generation**: AIR yields 1–4 E-UTRAN vectors (`MAX_VECTORS_PER_AIR = 4`, request clamped), each with a fresh cryptographically random RAND, a strictly increasing 48-bit SQN (`SQN_STEP = 32`, masked per TS 33.102 per code comment), Milenage f1/f2345, and KASME derivation; the advanced SQN is persisted back to the subscriber record.
- **HSS-initiated CLR/IDR/DSR/RSR** (TS 29.272 Tables 7.2.7/1, 7.2.9/1, §7.2.11, §7.2.15) are sent over an MME peer connection tracked in an in-process peer registry. IDR applies a subdata mask (MSISDN/ARD/barring/AMBR/RAU-TAU/APN-config) before encoding Subscription-Data. PUA-Flags freeze the M-TMSI/P-TMSI depending on PUR-Flags (TS 29.272 §5.2.1.3.3 per code comment).
- **HSS-initiated requests are tracked, retransmitted and requeued (#56, RFC 6733 §5.5.4).** Each is recorded by Session-Id when sent; its answer clears it. An unanswered request is retransmitted every 30 s (`HSS_INITIATED_RETRANSMIT_SECS`, Tc scale) up to 3 transmissions (`HSS_INITIATED_MAX_ATTEMPTS`), then abandoned with an error log naming the divergence. A request for a **disconnected** peer is **queued**, not dropped, and delivered when that peer registers — it neither retransmits nor spends its retry budget while it waits. Before #56 these were fire-and-forget: a momentary link loss silently discarded the procedure, and nothing could tell an answered request from a lost one.
- **Inter-MME Cancel Location on ULR (#56, TS 29.272 §5.2.1.1.3).** `handle_ulr` now **reads** the stored MME identity before overwriting it, and sends a Cancel Location with Cancellation-Type `MME_UPDATE_PROCEDURE` to the previous MME when it differs. The read has to happen first: `nextgcore_dbi_update_mme` is a blind `$set`, so once it runs the previous identity is unrecoverable and the Cancel Location can never be sent — which is how stale UE contexts accumulated on previous MMEs after an inter-MME TAU. Comparison is ASCII-case-insensitive (a Diameter identity is a FQDN, RFC 6733 §4.3.1), because treating a case difference as a different node would send a spurious Cancel Location that detaches a UE mid-attach. The Cancel Location is **non-fatal**: the new MME's location update has already succeeded, and failing it because the *old* MME is unreachable would deny service to a UE that attached correctly.
- **Notify (NOR/NOA) is served (#56, TS 29.272 §5.2.5.1.1, §7.2.17).** A dynamically allocated PDN-GW identity in `MIP6-Agent-Info` is persisted against its APN (`pgw_id`), preferring the FQDN in `MIP-Home-Agent-Host` over the address in `MIP-Home-Agent-Address` as §7.3.45 requires. An identity with **no** `Service-Selection` and no `Context-Identifier` is refused: nothing names the APN it belongs to. A NOR carrying only IEs this HSS does not model (terminal information, UE SRVCC capability, monitoring-event status, homogeneous IMS voice support) is answered **NOA 2001**, not 3001 — before #56 it fell to the dispatch catch-all and got 3001 with the E-bit, which tells a conformant MME the whole Notify command is unsupported so it stops using the procedure, including the PDN-GW notification that *is* handled.
- **Restart restoration (#56, TS 29.272 §5.2.3, TS 23.007).** A running-marker file (`$HSS_RUNTIME_DIR/hssd-running`, default `/var/run/nextgcore/`) is written at startup and removed on a clean shutdown; finding one at startup means the previous run died. That **arms** restart restoration for 300 s (`RESTART_RESET_WINDOW_SECS`) rather than sending immediately — the HSS is the S6a *responder*, so at startup no MME is connected and an immediate send would reliably reach nobody. Every MME registering inside the window is sent a Reset-Request with no `User-Id` prefixes (all subscribers) and no `User-Name` (§7.2.15's format has none: Reset applies to a *set*). A marker that cannot be written disables crash detection for that run and says so, because declaring every start unclean would make every MME re-run Update Location for its whole subscriber base.
- **3GPP-Charging-Characteristics (#56).** Encoded as the TS 29.061 §16.4.7.2 **4-character hexadecimal UTF8String**, not the raw 2-octet OctetString this tree used to emit — two octets round-trip against themselves and against nothing else. Both encodings are **accepted** on parse, so a peer still sending the legacy form keeps working. The value is now sourced from the subscriber record (per-APN `charging_characteristics` first, then subscriber-level) instead of the hardcoded `None` it used to be; a provisioned value that is not 4 hex characters is **omitted with a warning** naming the subscriber, because a wrong charging class is a billing error. *Verification limit: TS 29.061 is not vendored in this tree, so the 4-hex-char form rests on TS 29.272 Table 7.3.1/2's deferral to it plus issue #56's citation, not on a quotable local source — which is why the parser accepts both.*
- **Subscriber-change watching is OFF by default (#56).** `HSS_SUBSCRIBER_WATCH=1` enables a 5 s poll of the subscriber collection that drives IDR on a changed subscription and CLR (`SUBSCRIPTION_WITHDRAWAL`) on a deleted one (TS 29.272 §5.2.2.1.1, §5.2.1.2.1). Issue #56's suggested approach was to wire this into "the existing DB change-poll loop"; **there was no such loop** — the event loop was a 100 ms `sleep` with comments describing what a full implementation would do — so it was built. Off by default because it is the one part whose MongoDB read no test in this tree can verify, and a misfiring watcher does not merely fail to notify: it sends unsolicited Cancel Locations that **detach live UEs**. Deliberate design points: an inter-MME move sends nothing (that Cancel Location is `handle_ulr`'s, and acting here too would cancel the same UE twice); a newly attached subscriber sends nothing (its data came in the ULA); the fingerprint covers only the fields that reach Subscription-Data, so an SQN increment — which happens on *every* authentication — does not fire an IDR; and a failed read keeps the previous view rather than reading as "every subscriber was deleted".
- **Process model**: the main thread runs a 100 ms polling loop that watches the shutdown flag and state-machine health, sweeps the outstanding HSS-initiated request table every 5 s, and (when enabled) polls for subscriber changes every 5 s; the S6a server runs on its own single-threaded tokio runtime in a dedicated `hss-s6a-diameter` thread, with MongoDB-touching dispatch pushed to the blocking pool. MongoDB change-stream integration in `sm.rs` is placeholder-level ("Note: Call …" comments); #56's watcher polls instead. There are no state files, but there is a running marker (see restart restoration above).
- **Environment variables**: `HSS_NRF_URI` and the SBI settings (see [The UDM of a 5GC](#the-udm-of-a-5gc)), `HSS_SUBSCRIBER_WATCH` (`1`/`true`/`yes`/`on` enables subscriber-change watching, #56) and `HSS_RUNTIME_DIR` (directory for the running marker, default `/var/run/nextgcore`, #56). `OTEL_EXPORTER_OTLP_ENDPOINT` has no effect: no exporter is built in. `RUST_LOG` overrides `-e/--log-level` when set.
