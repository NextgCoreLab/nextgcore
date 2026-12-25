# UCMF Configuration

The UCMF (UE radio Capability Management Function, `nextgcore-ucmfd`) is the network side of RACS, radio capability signalling optimisation (TS 23.501 §5.4.4.1a / §6.2.21). It stores every UE Radio Capability ID mapping in the PLMN and assigns PLMN-assigned IDs. It serves:

- **`Nucmf_UECapabilityManagement`** (TS 29.673, URI apiName `nucmf-uecm`): Resolve (`GET /nucmf-uecm/v1/dic-entries`, `GET .../dic-entries/{dicEntryId}`), Assign (`POST .../dic-entries`), Subscribe / Unsubscribe (`POST .../subscriptions`, `DELETE .../subscriptions/{id}`; #1862: a subscription is bound to the subscriber's verified identity, its token `sub` or client-certificate NF Instance ID, never the body's `nfId`, so an Unsubscribe from any other NF answers `403` and the subscription stays; ids are 32 random hex digits; a subscription restored ownerless from a state file written before #1862, which nobody can unsubscribe under the production profile, lapses at most 24 h after the restart (#1937)), and Notify to the subscriber's `ucmfNotificationUri`.
- **`Nucmf_Provisioning`** (TS 29.675, `nucmf-provisioning`): create (`POST /nucmf-provisioning/v1/provisionings`), read, replace, update and delete (`GET`/`PUT`/`PATCH`/`DELETE .../provisionings/{id}`) manufacturer-assigned dictionary entries, as offered to the NEF and the AF. Since #1916 a provisioning belongs to the NEF or AF that created it (its verified token `sub`, or its client certificate's NF Instance ID when that is not a relay). Only the creator reads, replaces, updates or deletes it, and anyone else gets `403` with nothing changed. A verified client certificate that names neither NEF nor AF (an AMF, for instance) is refused `403` on every provisioning route. Under the production SBI profile a create with no verified identity is refused, and a provisioning restored from a state file written before #1916 (it has no owner) is frozen: nobody may manage it.

Every dictionary entry is completed on creation (#585): the missing format is transcoded between TS 38.331 (NR) and TS 36.331 (E-UTRA) using the generated RRC codecs (`nextgcore-nr-rrc-gen`, `nextgcore-lte-rrc-gen`), and the UE Radio Capability for Paging of each format is derived. A format that cannot be derived stays absent and a request for it is answered `404 NO_DICTIONARY_ENTRY_FOUND`.

The UCMF registers with the NRF as `nfType: UCMF` with two services, `nucmf-uecapabilitymanagement` (allowed: AMF, MME, SCP) and `nucmf-provisioning` (allowed: NEF, AF; AF since #1916, TS 29.675 §4.1.3.2). Since #1939 SCP is not listed for provisioning: an SCP forwards the consumer's token, or requests one on the consumer's behalf with the consumer's NF type (TS 33.501 §13.4.1.2), so it needs no provisioning token of its own. Previously the profile claimed `allowed: NEF, AF, SCP`.

> **Honesty note:** UCMF behavior is validated by this project's own unit tests and the AMF-side RACS tests, not by third-party certification. Known gaps, stated in the source: deleting a provisioning notifies the deletion of the PLMN-assigned IDs it took with it, but TS 29.673 has no event for deleted manufacturer-assigned IDs, so those are not notified; `racsParamEps` / `racsParam5Gs` are taken as hexadecimal octet strings because the TS 29.122 OpenAPI gives them no format.

**Provisioned capabilities.** `racsParam5Gs` holds a `UE-CapabilityRAT-ContainerList` of TS 38.331 and `racsParamEps` one of TS 36.331 (TS 29.122 §5.16.2.1.4). The UCMF puts the list into the UE Radio Capability that the RAN uses, and derives the other format and the paging parts. Octets that are no such list are reported as `OTHER_REASON` for their RACS ID. A `GET` returns what the consumer sent.

**Changing a provisioning.** A `PATCH` changes only the RACS IDs that it names. A `PUT` keeps the entry of a RACS ID whose configuration stays the same. Such an entry keeps its Dictionary Entry ID and its PLMN-assigned ID. A RACS ID that fails keeps its old entry. When a `PATCH` removes the last RACS ID, the answer is `200` with an empty `racsConfigs`, and the resource stays until its creator deletes it.

## Example configuration

From `docker/rust/configs/5gc/ucmf.yaml` (mounted by `docker-compose.yml`, which runs the daemon with `--sbi-addr 172.23.0.39 --sbi-port 7777 --nrf-uri https://172.23.0.10:7777`):

```yaml
logger:
  level: info

ucmf:
  nrf:
    uri: https://172.23.0.10:7777
  version_id: "01"
  mode: B
  purge_outdated_ids: false
  # state_file: /var/lib/nextgcore/ucmf.json
```

## YAML parameters

Parsed by `UcmfYaml` / `UcmfSection` in `src/bins/nextgcore-ucmfd/src/main.rs`. An invalid file fails startup.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `ucmf.nrf.uri` | string | `--nrf-uri` | NRF base URI. **Wins over `--nrf-uri`** when present. |
| `ucmf.version_id` | string, two hex digits | `"00"` | TS 23.003 §29.2 Version ID of the PLMN-assigned IDs this UCMF assigns. Changing it makes every older PLMN-assigned ID resolve as `OUT_DATED_VERSION_ID_IN_RAC_ID`, notified to subscribers. `--version-id` overrides it. |
| `ucmf.mode` | `A` or `B` | `B` | TS 23.501 §5.4.4.1a mode of operation. B (the RAN sends the TS 38.331 format only) is the only mode allowed when RACS is used in 5GS alone. `--mode` overrides it. |
| `ucmf.purge_outdated_ids` | bool | `false` | Delete PLMN-assigned IDs under older Version IDs at startup. |
| `ucmf.state_file` | path | unset | JSON snapshot of the dictionary, subscriptions and provisionings. Unset: memory only. `--state-file` overrides it. Written behind (#786): changes are flushed every 500 ms and at shutdown, not on every request, so a crash can lose up to the last 500 ms of changes. A write that fails is logged and repeated every 5 s until it succeeds. IDs are never reissued after such a crash: the snapshot reserves 1024 IDs of each kind ahead, written synchronously, so a restart continues above every ID handed out. When that reservation cannot be written (disk full, read-only, I/O error), no ID is handed out: Assign and Subscribe answer 500 `SYSTEM_FAILURE` and Provisioning reports `OTHER_REASON` until the file can be written (#843 review). The snapshot is copied under the state lock and serialised after it is released, and the final flush runs after the SBI server has stopped. |
| `ucmf.limits.max_dic_entries` | integer | `10000` | Most dictionary entries, assigned plus provisioned (#786). Past it Assign answers `500 INSUFFICIENT_RESOURCES` and Provisioning reports the RACS ID `RESOURCE_LIMITATION` (TS 29.122 Table 5.16.2.2.3-1). An ID counter (entry, subscription, provisioning) that reaches the top of its range refuses the same way rather than reissue an ID. |
| `ucmf.limits.max_subscriptions` | integer | `10000` | Most Nucmf_UECapabilityManagement subscriptions; past it Subscribe answers `500 INSUFFICIENT_RESOURCES`. |
| `ucmf.limits.max_subscriptions_per_consumer` | integer | `16` | Most subscriptions per consumer. A subscription counts against its `nfId` and against its notification URI's `host:port`, and either reaching the limit refuses, so a consumer cannot sidestep it by varying the self-declared `nfId` (#843 review). |
| `ucmf.provisioning.trusted_afs` | list of NF Instance IDs | unset | #1939, TS 29.675 §4.1.3.2: the NEF provisions, including for an untrusted AF, and only a trusted AF provisions directly. When this is set, trust is decided by the caller's verified identity: its access token `sub`, or its client certificate's NF Instance ID when that certificate is not a relay's (#1989 review). A listed AF is admitted however it arrives. Any other caller must prove it is a NEF: by the NF types of its own certificate when it calls directly, and otherwise (relayed by an SCP or SEPP, identified by a token alone, or a certificate naming no NF types) by an NRF discovery of its NF Instance ID that names it as a NEF. An NRF that cannot be asked refuses, so this fails closed. The discovery names `requester-nf-type=UCMF`, so a NEF whose NRF profile's `allowedNfTypes` does not include the UCMF is not returned and is refused too (TS 29.510 §6.1.6.2.2 NFProfile): list UCMF there, or leave `allowedNfTypes` unset. An answer, yes or no, is reused for 60 s per verified NF Instance ID, so a NEF changed in the NRF is seen within a minute. A failed lookup is never reused (#1998). A caller with no verified identity is refused `403`. When unset, nothing is judged here, and under the production profile ucmfd logs a warning at startup if `vendor_ids` is unset too. |
| `ucmf.provisioning.vendor_ids` | map: NF Instance ID -> list of 8-hex-digit Vendor IDs | unset | #1939: the TS 23.003 §29.2 Vendor IDs each consumer may provision manufacturer-assigned IDs under, so a NEF or AF cannot claim another manufacturer's RACS IDs first-come. When this is set, a RACS ID under a Vendor ID that is not configured for the caller is refused with `OTHER_REASON` (TS 29.122 RacsFailureCode) on POST, PUT and PATCH, and it never enters the dictionary. A consumer the map does not name provisions nothing. When unset or empty, there is no restriction. A malformed Vendor ID refuses to start. |
| `ucmf.manufacturer_assigned.tacs` | list of 8-digit TACs | unset | The UE types that use manufacturer-assigned IDs (TS 23.501 §5.4.4.1a). At the start their PLMN-assigned IDs are deleted and the subscribers get `DELETION_OF_PLMN_ASSIGNED_IDS`, once for each type that is new in the list (over restarts only with a `state_file`). An Assign for such a type gets `403`. A type taken out of the list gets PLMN-assigned IDs again. Quote the values, or YAML reads them as numbers. |
| `ucmf.manufacturer_assigned.notify` | `tacs` or `ids` | `tacs` | What that notification names: the UE types, or the deleted IDs. A PLMN uses one of the two. With `tacs`, a new subscriber gets the types too, and an ID that UEs of several types have is deleted when all of these types are in the list. With `ids` it is deleted with the first of them. |
| `ucmf.sbi.oauth2.require` | bool | `false` | Require an OAuth2 token on the SBI. `--oauth2-require` overrides it. The outbound token client is also installed, with the knob off, under the `production` SBI profile (#1665; see [Configuration Overview](./overview.md)). |

The log level is `-e/--log-level` when given, else this file's `logger.level`, else `info`; `RUST_LOG`, when set, overrides all three (#691).

## Command-line flags

| Flag | Type | Default | Description |
|---|---|---|---|
| `-c, --config` | path | `/etc/nextgcore/ucmf.yaml` | Configuration file path. |
| `-e, --log-level` | string | `logger.level`, else `info` | Log level (`trace`/`debug`/`info`/`warn`/`error`; anything else is `info`). Without the flag, the config's `logger.level`, else `info`; `RUST_LOG` overrides both (#691). |
| `--sbi-addr` / `--sbi-port` | string / u16 | `127.0.0.1` (loopback, #1308) / `7777` | SBI bind address and port. |
| `--sbi-advertise` | string | unset | The host in the apiRoot (`Location` headers, resource URIs) and the NRF NFProfile (#1322). Then `NEXTGCORE_SBI_ADVERTISE`, then `--sbi-addr` when it is not a wildcard. A wildcard is never advertised: with a wildcard bind and nothing to advertise, ucmfd refuses to start. |
| `--tls`, `--tls-cert`, `--tls-key` | flag, path, path | off | TLS on the SBI listener. |
| `--nrf-uri` | string | `http://127.0.0.1:7777` | NRF base URI, used when the YAML names none. |
| `--version-id` | string | from YAML | Overrides `ucmf.version_id`. |
| `--mode` | `A`/`B` | from YAML | Overrides `ucmf.mode`. |
| `--state-file` | path | from YAML | Overrides `ucmf.state_file`. |
| `--oauth2-require` | bool | from YAML | Overrides `ucmf.sbi.oauth2.require`. |

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://jaeger:4317` | OpenTelemetry OTLP exporter. |
| `RUST_LOG` | unset | Overrides the log level. |
| `UCMF_METRICS_ADDR` | `127.0.0.1:9096` | Where `GET /metrics` (Prometheus text) listens (`ip:port`). Unset, the host is `NEXTGCORE_METRICS_BIND` if set, else `127.0.0.1`, as for every NF. It is unauthenticated, so it defaults to loopback; set a private address deliberately to scrape it from another host. Port 9096, not 9090, which mmed, sgwud and upfd default to. A value that does not parse is logged at warn and the default is used. Series: `ucmf_state_lock_poison_recoveries_total` (a request panicked while holding the state lock; a defect to report), `ucmf_dictionary_full_refusals_total` (Assign only), `ucmf_subscription_limit_refusals_total` (the two subscription limits only), `ucmf_dictionary_entries`, `ucmf_subscriptions`. |

## How the AMF reaches it

`amfd` is the `Nucmf_UECapabilityManagement` consumer (`src/bins/nextgcore-amfd/src/racs.rs`, #570): it resolves and assigns IDs, subscribes to dictionary notifications, answers NGAP UE RADIO CAPABILITY ID MAPPING, acts on UE RADIO CAPABILITY INFO INDICATION, carries the UE Radio Capability ID (NGAP IE 264) in Initial Context Setup, Handover Request and Path Switch Request Acknowledge, and gives a RACS-capable UE its ID over NAS. It discovers the UCMF through the NRF; when none is discoverable it falls back to `UCMF_SBI_ADDR` / `UCMF_SBI_PORT` (port default `7777`) set on the AMF.
