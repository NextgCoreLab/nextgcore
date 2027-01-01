# Observability & Troubleshooting

NextGCore ships a Docker-based observability stack (Prometheus, Grafana, Jaeger) alongside its 28 network-function daemons, plus an in-tree metrics/tracing library (`src/libs/nextgcore-metrics/`). This chapter documents what actually works today — which endpoints exist, which are scaffolding, how logging is really configured per NF — and gives a code-grounded troubleshooting table and the one-command E2E recipe.

> **Honesty note:** NextGCore behavior is validated by this project's own unit tests and matched-simulator docker E2E (run nightly by `.github/workflows/ci.yml`), not by third-party conformance certification. The observability stack described here is exactly what ships in this repo — it is **not** a certified telco OAM system. In particular, the library `MetricsServer` in `nextgcore-metrics` is a **structural stub**, and no OpenTelemetry exporter is built in. smfd, upfd, sgwud and the eight 5GC SBI NFs (amfd, nrfd, pcfd, ausfd, udmd, udrd, bsfd, nssfd) serve runtime metrics over HTTP through a separate helper (the 5GC SBI NFs also the families every SBI NF shares, below); every other NF serves no scrapeable metrics yet (#1334 adds them NF by NF), and no NF exports spans. Each gap is called out explicitly below.

## Metrics

### What the library provides — and what it does not

`src/libs/nextgcore-metrics/src/server.rs` defines a `MetricsServer` documented to serve two HTTP endpoints — `/` (health check, returns "OK") and `/metrics` (Prometheus text exposition) — and `src/libs/nextgcore-metrics/src/lib.rs` defines `DEFAULT_PROMETHEUS_HTTP_PORT: u16 = 9090`. However, `MetricsServer::start()` does **not** bind a socket: it logs `metrics_server() [http://<addr>]:<port>`, flips its state to `Running`, and returns (the code comment reads "In a real implementation, this would start an HTTP server using hyper"). What does serve HTTP is a different, minimal helper: `nextgcore_metrics::nes_energy::serve_metrics(addr, render)` (`src/libs/nextgcore-metrics/src/nes_energy.rs`) binds a TCP listener, logs `metrics endpoint listening on http://<addr>/metrics`, and answers with whatever text the NF's `render` closure returns. Eleven daemons call it unconditionally, and two more behind off-by-default cargo features:

| NF daemon | Metrics served on `/metrics` | Port |
|---|---|---|
| `nextgcore-smfd` | the shared SBI, NRF-client and process families, the PDU session establishment counters (below), `smf_n4_associations`, `smf_n4_peers`, `smf_sessions`, `smf_up` (and the PGW-C S5/S8 binding) | 9090, or `SMF_METRICS_PORT` |
| `nextgcore-upfd` | the shared NRF-client and process families (#1368), `upf_pfcp_associations` (the number of associated CP functions), `upf_pfcp_sessions`, `upf_pfcp_unauthorized_messages_total`, `upf_pfcp_session_reports_refused_total`, `upf_pfcp_unknown_sessions_deleted_total`, `upf_dataplane_dl_buffered_bytes` (the memory held by downlink packets waiting under BUFF, limited by `--dl-buffer-max-bytes`), `upf_dataplane_queued_bytes` and `upf_dataplane_queue_limit_bytes` (the memory held by packets waiting for a forwarding worker, and the most it can be, #2766), `upf_gtpu_socket_dropped_packets_total` and `upf_tun_dropped_packets_total` (packets the kernel dropped before upfd read them, #2766; Linux only, the first from 4.12 on; a missing series means the system does not have the counter, not zero drops), `upf_framed_routes` and `upf_framed_routes_not_installed_total` (the framed routes of the sessions, and how often one did not get into the kernel or was taken out of it, #3563), `upf_dataplane_reports_without_room_total{report}` (reports to the CP function that found no room to wait in the UPF, by kind, #3242), `upf_up`, `upf_dataplane_{ul,dl}_{packets,bytes}_total` and dropped/oversize/spoofed packet counters, and (#2287) `upf_pfcp_apply_wait_seconds`, a histogram of how long a Session Establishment, Modification or Deletion Response waited for the data plane to apply its change (it is sent only once the change is in effect, TS 29.244 §6.3.2.3/§6.3.3.3/§6.3.4.3), with `upf_pfcp_responses_awaiting_apply`, the responses waiting now; waits near the CP function's T1 (3 s) mean it is retransmitting | 9090, or `UPF_METRICS_PORT` |
| `nextgcore-sgwud` | `sgwu_pfcp_sessions`, `sgwu_pfcp_associations`, `sgwu_pfcp_unauthorized_messages_total`, `sgwu_up` | 9090, or `SGWU_METRICS_PORT` |
| `nextgcore-amfd` | the shared SBI, NRF-client and process families (below), and the AMF families (below) | 9090, or `AMF_METRICS_PORT` |
| `nextgcore-nrfd` | the shared SBI and process families (it is no NRF client), and the NRF families (below) | 9090, or `NRF_METRICS_PORT` |
| `nextgcore-pcfd` | the shared SBI, NRF-client and process families, and the PCF families (below) | 9090, or `PCF_METRICS_PORT` |
| `nextgcore-ausfd` | the shared SBI, NRF-client and process families, and the AUSF families (below) | 9090, or `AUSF_METRICS_PORT` |
| `nextgcore-udmd` | the shared SBI, NRF-client and process families, and the UDM families (below) | 9090, or `UDM_METRICS_PORT` |
| `nextgcore-udrd` | the shared SBI, NRF-client and process families, and the UDR families (below) | 9090, or `UDR_METRICS_PORT` |
| `nextgcore-bsfd` | the shared SBI, NRF-client and process families, and the BSF families (below) | 9090, or `BSF_METRICS_PORT` |
| `nextgcore-seppd` | the shared SBI and process families (it is no NRF client), and `sepp_n32_peer_established` for each peer SEPP, `sepp_n32_rate_limited_total` | 9090, or `SEPP_METRICS_PORT` |
| `nextgcore-nssfd` | the shared SBI, NRF-client and process families, and the NSSF families (below) | 9090, or `NSSF_METRICS_PORT` |
| `nextgcore-smsfd` | the shared SBI, NRF-client and process families, and `smsf_activations_total`, `smsf_messages_total`, `smsf_deliveries_total`, `smsf_messages_waiting`, `smsf_ue_contexts` ([SMSF](configuration/smsf.md#metrics-endpoint)) | 9090, or `SMSF_METRICS_PORT` |
| `nextgcore-nefd` | the shared SBI, NRF-client and process families, and the NEF families (below) | 9090, or `NEF_METRICS_PORT` |
| `nextgcore-easdfd` | the shared SBI, NRF-client and process families, and the DNS context, query and report families ([EASDF](configuration/easdf.md#metrics)) | 9090, or `EASDF_METRICS_PORT` |
| `nextgcore-udmd` (NES) | NES energy gauges, only with `--features nes`: served on the UDM endpoint above, and on their own listener only when NES `metrics_port` differs from `UDM_METRICS_PORT` | NES `metrics_port` (default 9090) |
| `nextgcore-nsacfd` | slice-SLA observe gauges, only with `--features sla-observe` | its `metrics_port` when > 0 |

Every one of these listeners is unauthenticated, so it binds `127.0.0.1` by default (#837): set `NEXTGCORE_METRICS_BIND` (an IP address, e.g. `0.0.0.0`) to widen it. The compose files, the Kind manifests, the Helm chart and the EKS overlays set it to `0.0.0.0` inside the private container or pod network, where Prometheus scrapes by container/pod address; none of them publishes a metrics port on the host. Every Service in `k8s/`, the EKS profiles and the Helm chart is ClusterIP (#1365): no NodePort, LoadBalancer, hostPort, hostNetwork or Ingress, and CI fails on any (`deploy/check_no_exposure.py`). Reach Prometheus, Grafana, Jaeger and the NRF from a workstation with `kubectl port-forward`, which listens on 127.0.0.1:

```bash
kubectl -n nextg-system port-forward svc/prometheus 9090:9090   # http://localhost:9090
kubectl -n nextg-system port-forward svc/grafana 3000:3000      # http://localhost:3000
kubectl -n nextg-system port-forward svc/jaeger 16686:16686     # http://localhost:16686
kubectl -n nextg-system port-forward svc/nrf 7777:7777          # NRF SBI over TLS (#1617; CA: Secret nf-tls-nrf)
``` The compose host-port publishes (MongoDB, NRF, PFCP, Prometheus, Grafana, Jaeger, OTLP) are bound to `127.0.0.1`; the RAN-facing NGAP/S1AP and GTP-U publishes use `${NEXTGCORE_RAN_PUBLISH_ADDR:-127.0.0.1}`, so an external gNB/eNB needs that set to the host address it reaches.

`docker-compose-epc.yml` uses these endpoints as healthchecks (`curl -fsS http://localhost:9090/metrics | grep -q '^smf_up 1$'`, likewise `upf_up`, `sgwu_up`).

The other NF daemons serve **no** Prometheus metrics over HTTP:

| NF daemon | Prometheus metrics served | Notes |
|---|---|---|
| `nextgcore-dccfd` | none | |
| `nextgcore-eesd` | none | |
| `nextgcore-hssd` | none | |
| `nextgcore-lmfd` | none | |
| `nextgcore-mbsmfd` | none | |
| `nextgcore-mmed` | none | |
| `nextgcore-nsacfd` | none by default | SLA-observe gauges with `--features sla-observe` (above). |
| `nextgcore-nwdafd` | none | |
| `nextgcore-pcrfd` | none | |
| `nextgcore-pind` | none | |
| `nextgcore-scpd` | none | |
| `nextgcore-sgwcd` | none | |
| `nextgcore-tsctsf`, `nextgcore-ucmfd` | none | |

Apart from the `serve_metrics` callers above, the NF crates use `nextgcore-metrics` only for the start-up line about OpenTelemetry (see Tracing).

### Families every SBI NF shares (`src/libs/nextgcore-metrics/src/nf.rs`, #1334)

Recorded by the shared SBI server and NRF heartbeat worker (`nextgcore-sbi`), so an NF serves them as soon as it has a `/metrics` endpoint:

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `nextgcore_sbi_request_total` | counter | `service`, `operation`, `status` | SBI requests this NF served |
| `nextgcore_sbi_error_total` | counter | `service`, `operation`, `status` | those answered 4xx/5xx |
| `nextgcore_sbi_request_duration_seconds` | histogram | `service` | time to answer |
| `nextgcore_sbi_connections` | gauge | | connections this NF's SBI listeners hold |
| `nextgcore_sbi_connections_refused_total` | counter | `reason` (`total`, `peer`, `descriptors`) | connections refused because of a [connection limit](configuration/overview.md#sbi-time-outs-and-connection-limits) |
| `nextgcore_sbi_certificate_not_after_seconds` | gauge | `listener` (its address) | [end of validity](configuration/overview.md#renewed-certificates) of the certificate an SBI listener serves, in seconds since the epoch; only with TLS |
| `nextgcore_nrf_registered` | gauge | | 1 while the NF holds an NRF registration (NFRegister answered, no 404 heartbeat since) |
| `nextgcore_nrf_registrations_total` | counter | | successful NFRegisters, re-registrations included |
| `nextgcore_nrf_heartbeats_total` | counter | `result` (`ok`, `not_found`, `rejected`, `transport_error`) | NFUpdate heartbeats |
| `nextgcore_nrf_last_heartbeat_success_timestamp_seconds` | gauge | | last accepted heartbeat |
| `process_cpu_seconds_total`, `process_resident_memory_bytes`, `process_virtual_memory_bytes`, `process_open_fds`, `process_start_time_seconds` | | | from `/proc/self` |
| `nextgcore_uptime_seconds` | gauge | | since process start |
| `nextgcore_build_info` | gauge | `nf`, `version` | constant 1 |

`service` is one of a fixed list of SBI service names (`namf-comm`, `nudm-sdm`, ...; `nnrf-oauth2` for `/oauth2/token`), else `other`: never the request's own text. `operation` is the method and the resource template: the path after the service and version, with every segment that is not a resource name replaced by `{id}` (`GET {id}/am-data`, `PUT nf-instances/{id}`). A template is named only once the NF has answered it with a 2xx, at most 64 per service; before that any other answer is `unmatched`, past the cap `other`. A made-up path is answered with an error (each NF's `/metrics` test checks this for every service it serves), so no client text becomes a label value, and a SUPI, GPSI, PEI, UUID, IP address or numeric reference never appears in one. Past 1024 label sets, new ones are counted under `service="other",operation="other"`. Recording takes shared locks and atomic increments only, so it never serialises SBI requests.

### AMF families (`src/bins/nextgcore-amfd/src/metrics.rs`, #1334)

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `amf_registered_ue_count` | gauge | | UEs in RM-REGISTERED (Registration Complete received) |
| `amf_connected_ue_count` | gauge | | UEs with an N1 signalling connection (CM-CONNECTED) |
| `nextgcore_amf_active_sessions` | gauge | | PDU sessions the AMF holds |
| `amf_udm_restoration_waiting_ues` | gauge | | UEs whose registration is not yet restored at the UDM after a data loss. Alarm on it, see [the AMF](configuration/amf.md#restoration-at-the-udm) |
| `amf_udm_restoration_ues_total` | counter | `result` | UEs that left the restoration: `restored`, `registered_elsewhere`, `given_up` |
| `amf_gnb_count` | gauge | | NG-RAN nodes whose NG Setup succeeded |
| `amf_gnb_associations` | gauge | | SCTP associations from NG-RAN nodes |
| `amf_registration_requests_total` | counter | `type` (`initial`, `mobility`, `periodic`, `emergency`, `snpn_onboarding`, `disaster_roaming_mobility`, `disaster_roaming_initial`, `reserved`) | Registration Requests received |
| `amf_registration_success_total` | counter | | Registration Accepts sent |
| `amf_registration_failure_total` | counter | | Registration Rejects sent |
| `amf_registration_reject_cause_total` | counter | `cause` (5GMM cause value) | Registration Rejects by cause |
| `amf_auth_request_total` | counter | | Authentication Requests sent |
| `amf_auth_success_total` | counter | | 5G-AKA confirmations the AUSF answered AUTHENTICATION_SUCCESS |
| `amf_auth_failure_total` | counter | `source` (`network`: Authentication Reject sent; `ue`: Authentication Failure received) | failed authentications |
| `amf_ngap_messages_total` | counter | `direction` (`rx`, `tx`), `procedure` (TS 38.413 §9.4.7 name), `outcome` (`initiating`, `successful`, `unsuccessful`) | NGAP PDUs |
| `amf_ngap_failures_total` | counter | `direction`, `procedure` | NGAP unsuccessful outcomes |
| `amf_sctp_handshakes_refused_total` | counter | | SCTP handshakes refused because `amf.ngap.sctp.max_associations` is reached (#2674) |
| `amf_n2_dtls_associations_total` | counter | `result` (`dtls`: the handshake ended well, `without_dtls`: served without, `limit`: too many handshakes at the same time, `failed`: ended before the handshake did, or no SCTP-AUTH where DTLS is required) | SCTP associations of gNBs while `amf.ngap.security.mode` is not `off` (#2688) |
| `amf_n2_identity_refused_total` | counter | | NG Setups refused because `amf.ngap.security` does not allow the gNB ID on that association (#2688) |
| `amf_sctp_inits_dropped_total` | counter | | SCTP INITs not answered because their source address sent more than 64 per second (`userspace` backend only) |
| `amf_takeover_messages_not_held_total` | counter | | Initial UE Messages processed without the UE context store, because too many were waiting for its answer (at most 8 for each 5G-S-TMSI) |
| `amf_sctp_associations_out_of_room_total` | counter | | SCTP associations ended because the received data filled its store and none of it could be read (`userspace` backend only) |
| `amf_sctp_associations_not_reading_total` | counter | | SCTP associations aborted because the gNB did not take what the AMF sent (#2675) |
| `amf_ng_setup_timeouts_total` | counter | `setup` (`none`: no NG SETUP REQUEST came, `refused`: each got NG SETUP FAILURE, `additional`: an additional association of a gNB, not supported) | SCTP associations ended because NG Setup did not succeed within `amf.ngap.setup_timeout_ms` (#3141) |
| `amf_ngap_son_transfer_no_target` | counter | | SON Configuration Transfers not passed on, because no gNB that has set NG up is the target they name (#2686) |
| `amf_ng_reset_ue_idled` | counter | | registered UEs an NG Reset moved to CM-IDLE (#754) |
| `amf_ngap_ue_associated_refused` | counter | | UE-associated NGAP messages refused for a UE the sender does not serve (#739) |
| `amf_unauthenticated_ue_dropped` | counter | | UEs released before they authenticated, because the limit on such UEs (`AMF_MAX_UNAUTHENTICATED_UES`) was reached |
| `amf_unauthenticated_emergency_ue_dropped` | counter | | UEs registered for emergency services unauthenticated and released without a PDU session, because the limit on such UEs (`AMF_MAX_UNAUTHENTICATED_EMERGENCY_UES`) was reached |
| `amf_sbi_producer_not_named` | counter | | SM contexts and policy associations lost because the answer did not name the SMF or PCF that the SCP chose (`NEXTGCORE_SBI_SCP_DISCOVERY=scp`) |
| `amf_event_notifications_given_up_total` | counter | `reason` (`no_success`: five attempts failed, `refused`: an answer that a repeat does not change, `retry_after`: the consumer asked for more than 60 s, `too_old`: it waited more than 5 minutes for its turn, `queue_full`, `stopped`) | `Namf_EventExposure` notifications that the consumer did not get (#2638) |
| `amf_nsac_ue_admissions` | gauge | | UE admissions (SUPI, access type, S-NSSAI) the NSACF granted and the AMF holds, each to be counted out on deregistration (#1876) |
| `amf_nsac_ue_decreases_pending` | gauge | | Nnsacf_NSAC_NumOfUEsUpdate DECREASEs that failed, parked for the reconciler (#1876) |
| `amf_nsac_ue_decreases_total` | counter | `result` (`accepted`, `refused`, `failed`: parked, `superseded`: not sent, the UE is admitted again or being admitted) | DECREASEs sent on deregistration, S-NSSAI removal or a denied registration's rollback |
| `amf_nsac_ue_decreases_reconciled_total` | counter | `result` (`delivered`, `superseded`, `refused`, `abandoned`) | parked DECREASEs the reconciler ended |
| `amf_nsac_ue_recounts_total` | counter | | INCREASEs re-sent because a DECREASE of the same UE and S-NSSAI may have landed after a re-registration's INCREASE (the INCREASE stopped waiting for it, #1945) |

The NAS counters follow TS 28.552 §5.2.2 "on transmission"/"on receipt": a protected downlink message is counted when NAS security protects it, an unprotected one when it is sent in a DOWNLINK NAS TRANSPORT, and a T3550/T3560 retransmission (a stored PDU sent again) is not counted. The Open5GS-named families still defined in the file (`fivegs_amffunction_*`, `ran_ue`, `amf_session`, `gnb`) are not served: nothing increments them.

### SMF PDU session establishment (`src/bins/nextgcore-smfd/src/session_metrics.rs`, #1368)

Counted at the Nsmf_PDUSession_CreateSMContext answer (TS 29.502 §5.2.2.2), modelled on TS 28.552 §5.3.1 (SM.PduSessionCreationReq / Succ / Fail.cause). An EPS→5GS handover create (§5.2.2.2.3) is a session moving in, not an establishment, and is not counted.

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `smf_session_requests_total` | counter | | establishment requests received |
| `smf_session_success_total` | counter | | answered 201 with PDU SESSION ESTABLISHMENT ACCEPT. This is the SMF's view: a failure on the RAN side after it (the gNB failing the PDU session resource setup) still counts as a success here. Those show in the AMF's NGAP counters, e.g. `amf_ngap_messages_total{procedure="PDUSessionResourceSetup"}` by `outcome` and `amf_ngap_failures_total` |
| `smf_session_failure_total` | counter | | refused (any other answer) |
| `smf_session_abandoned_total` | counter | | establishments whose caller (the AMF's request) went away before the answer, e.g. a stream reset or timeout (#1874). Not in the request/success/failure counts, which count answers. The establishment still runs to completion on its own task, or to its rollback |
| `smf_session_abandoned_released_total` | counter | | of those, the ones that had established a session: released (N4 session, SM policy, address, NSACF, UECM, SDM, EASDF) because the AMF never received its `smContextRef` |
| `smf_session_failure_cause_total` | counter | `cause`: the 5GSM cause of the PDU SESSION ESTABLISHMENT REJECT (0..255, TS 24.501 §9.11.4.2), or `none` when the answer carries no N1 reject | refusals by cause |
| `smf_secondary_authentication_total` | counter | `result`: `accepted`; `rejected` by the server; `no_server` answered; `no_ue_answer`; `too_long`; `not_possible`: no server is set for the DNN, or the identity of the UE cannot be used; `ended` by the UE, the AMF or a new request | secondary authentications by a DN-AAA server (#2670). The establishment requests are counted when they end |
| `smf_dn_aaa_requests_total` | counter | `result`: `ack`; `nak`; `repeated`: the same packet again; `unknown_source`; `not_proven`: a wrong secret, or no Message-Authenticator; `stale`: the time in it is wrong or missing; `too_many` | requests of DN-AAA servers for a session that is up (#3682). The last four get no answer |
| `smf_framed_routes_not_applied_total` | counter | `reason`: `unusable`, no prefix; `pool`, it has addresses of a subnet of `smf.session`; `taken` by a session of another subscriber; `upf`, none for the session takes framed routes; `refused` by the UPF | framed routes of a subscription that a session was set up without (#3563) |
| `smf_eps_flows_without_bearer_total` | counter | `reason`: `no_equivalent`, EPS has no bearer for its 5QI or its packet filters; `limit`, over `smf.policy.eps_bearers_per_session`; `amf`, the AMF assigned no identity; `mme`, the MME did not take the bearer in the move, or refused it in EPS; `revoked`, the AMF took the identity back for a more important flow (#3807) | QoS flows that have no EPS bearer of their own, and go over the default bearer in EPS (#3801) |
| `smf_limit_refusals_total` | counter | `limit` (`ue`, `session`) | sessions refused because the SMF holds as many as `global.max.ue` allows |
| `smf_pcc_rules_not_charged_total` | counter | | PCC rules, for each session, that the PCF has charged and whose usage goes to no CHF (#2737) |
| `smf_charging_requests_failed_total` | counter | | Charging Data Requests that the CHF did not answer or did not take (#2737) |
| `smf_charging_sessions_kept` | gauge | | Ended PDU sessions whose last usage no CHF took in `smf.charging.attempts` tries (#2737) |
| `smf_charging_groups_stopped_total` | counter | | Answers of a CHF that gave the online traffic of a rating group no quota (#2737) |
| `smf_charging_sessions_lost_total` | counter | | PDU sessions of whose usage a part went to no CHF: none took it, the CHF refused the session, or the UPF did not give the last of it (#2737) |

### SMF release-cleanup reconciler (`src/bins/nextgcore-smfd/src/reconcile.rs`, #1875)

Release-side cleanups (NSACF DECREASE, SM policy delete, UECM deregistration, SDM unsubscribe) that failed, parked and retried until delivered. See [SMF configuration](configuration/smf.md#release-cleanup-reconciler-1875).

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `smf_release_cleanups_pending` | gauge | `kind` | cleanups parked now |
| `smf_release_cleanups_parked_total` | counter | `kind` | cleanups that failed and were parked |
| `smf_event_notifications_total` | counter | `result` | Nsmf_EventExposure notifications: `delivered`, `refused` (another answer, not sent again), `failed` (one attempt: no answer, 429 or 5xx), `dropped` (given up after 5 attempts, or more than 256 waiting for one subscription) |
| `smf_state_write_duration_seconds` | histogram | | Time of one write of the state file; an establishment waits for up to four |
| `smf_state_write_failures_total` | counter | | Writes of the state file that failed: the changes are in memory only until one succeeds |
| `smf_release_cleanups_reconciled_total` | counter | `kind`, `result` (`delivered`, `superseded`, `refused`, `abandoned`) | parked cleanups the reconciler ended |

### SMF unconfirmed session deletions (`src/bins/nextgcore-smfd/src/n4_release.rs`, #2658)

See [SMF configuration](configuration/smf.md#unconfirmed-session-deletions-2658).

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `smf_n4_deletions_unconfirmed` | gauge | | Sessions a UPF has or may have and no SM context has, until their deletion is confirmed |
| `smf_n4_establishments_unanswered` | gauge | | Those of them whose PFCP Session Establishment got no answer |
| `smf_ipv4_pool_held_addresses` | gauge | | UE addresses of released sessions held for them |
| `smf_udm_restoration_waiting_sessions` | gauge | | PDU sessions whose registration is not yet restored at the UDM after a data loss. Alarm on it, see [the SMF](configuration/smf.md#restoration-at-the-udm-smfudm_restoration) |
| `smf_udm_restoration_sessions_total` | counter | `result` | PDU sessions that left the restoration: `restored`, `registered_elsewhere`, `given_up` |

### NRF families (`src/bins/nextgcore-nrfd/src/metrics.rs`, #1334)

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `nrf_registered_nf_count` | gauge | | NF profiles the NRF holds |
| `nrf_registered_nf_instances` | gauge | `nf_type` (a TS 29.510 NFType, else `other`), `nf_status` | the same, broken down |
| `nrf_subscriptions` | gauge | | NF status subscriptions held |
| `nrf_nf_registrations_total` / `nrf_nf_updates_total` / `nrf_nf_deregistrations_total` | counter | | NFRegister / NFUpdate (heartbeats) / NFDeregister answered 2xx |
| `nrf_subscriptions_created_total` | counter | | NFStatusSubscribe answered 2xx |
| `nrf_discovery_success_total` | counter | | NFDiscover answered with a SearchResult (200), empty ones included |
| `nrf_discovery_failure_total` | counter | | NFDiscover rejected (any other status) |
| `nrf_discovery_empty_total` | counter | | SearchResults that matched no instance (routine for an optional NF type that is not deployed) |
| `nrf_access_tokens_total` | counter | `result` (`granted`, `denied`) | access token requests |
| `nrf_cca_trusted_key_conflicts_total` | counter | | NFs whose CCA trusted keys conflict (differently cased IDs, different keys), so their CCA is refused (#1633) |

### PCF families (`src/bins/nextgcore-pcfd/src/metrics.rs`, #1334)

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `pcf_policy_associations` | gauge | `policy` (`am` TS 29.507, `sm` TS 29.512, `ue` TS 29.525, `app_session` TS 29.514) | associations the PCF holds |
| `pcf_event_subscriptions` | gauge | | Npcf_EventExposure subscriptions held (TS 29.523) |
| `pcf_policy_operations_total` | counter | `policy`, `operation` (`create`, `update`, `delete`), `result` (`success` = 2xx, `failure`) | association operations answered |

### AUSF, UDM, UDR, BSF and NSSF families (#1334)

Each NF's `metrics.rs`. Every `result` is `success` for a 2xx answer, else `failure`; every other label value is a fixed name in the code, never request data.

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `ausf_operations_total` | counter | `operation` (`authenticate`, `5g_aka_confirmation`, `eap_session`, `deregister`, `delete`, `sor_protection`, `upu_protection`), `result` | Nausf operations answered (TS 29.509) |
| `ausf_authentication_results_total` | counter | `method` (`5g_aka`, `eap_aka_prime`), `result` | verdicts returned, read from `authResult` (a failed authentication is still a 200) |
| `ausf_ue_authentication_contexts`, `ausf_kausf_anchors` | gauge | | contexts held, KAUSF anchors stored |
| `ausf_authentications_dropped_total` | counter | | running authentications dropped, the oldest first, because the limit `--max-ue` was reached (#2642) |
| `ausf_kausf_evicted_total` | counter | | KAUSF anchors of the oldest authentications removed because `--max-kausf` were stored (#2642) |
| `ausf_udm_reports_given_up_total` | counter | `report` (`result`, `removal`) | authentication results, and removals of one, that the UDM was not told after all tries (#2645, #2649) |
| `ausf_udm_restoration_waiting_ues` | gauge | | UEs whose authentication result is not yet restored at the UDM after a data loss, see [the AUSF](configuration/ausf.md#restoration-at-the-udm) |
| `ausf_udm_restoration_ues_total` | counter | `result` | UEs that left the restoration: `restored`, `authenticated_elsewhere`, `given_up` |
| `udm_operations_total` | counter | `service` (a TS 29.503 Nudm service), `operation` (`generate_auth_data`, `auth_event`, `auth_event_cancel`, `amf_registration`, `amf_registration_update`, `amf_deregistration`, `smf_registration`, `smf_deregistration`, `get_registrations`, `get`, `subscribe`, `unsubscribe`, `modify_subscription`, `other`), `result` | Nudm operations answered |
| `udm_ue_contexts`, `udm_amf_registered_ues`, `udm_pdu_sessions`, `udm_sdm_subscriptions` | gauge | | UE contexts, UEs with an AMF registered for 3GPP access, SMF-registered PDU sessions, SDM subscriptions |
| `udm_ue_contexts_dropped_total` | counter | | UE contexts dropped, the longest idle first, because the limit `global.max.ue` was reached (#2769) |
| `udm_sdm_subscriptions_dropped_total` | counter | | SDM subscriptions dropped because four for each of `global.max.ue` were held (#2770) |
| `udm_ee_amf_unsubscribes_pending` | gauge | | Namf_EventExposure unsubscribes (for EE subscriptions forwarded to the AMF, #1440) that failed and are parked; retried every 30 s until the AMF answers 2xx or 404, at most 4096 kept (#1877) |
| `udm_ee_amf_unsubscribes_reconciled_total` | counter | `result` (`delivered`, `abandoned`: evicted at the bound, `expired`: parked over 24 h) | parked AMF unsubscribes the reconciler ended. Within a pass, an AMF that fails once is not tried again, and a tried unsubscribe goes to the back of the queue, so a blackholed AMF cannot starve the others. Each AMF is its own lane, and up to 64 lanes send at once, so dead AMFs ahead of a healthy one do not delay it (#1987). An AMF whose DELETE failed backs off (30 s, doubled to 10 min, cleared by a delivery) and takes no lane slot meanwhile, so more than 64 dead AMFs delay a healthy one in the first pass at most; an AMF with nothing left parked is forgotten (#2029) |
| `udr_operations_total` | counter | `data` (`subscription_data`, `policy_data`, `application_data`, `exposure_data`, `data_change_subscription`, `group_id_map`, `other`), `operation` (`query`, `create`, `create_or_replace`, `update`, `delete`), `result` | Nudr operations answered (TS 29.504, TS 29.598) |
| `udr_ue_contexts` | gauge | | UE contexts held |
| `bsf_binding_operations_total` | counter | `binding` (`pdu`, `ue`, `mbs`), `operation` (`register`, `discovery`, `retrieve`, `update`, `deregister`), `result` | Nbsf_Management binding operations answered (TS 29.521); a discovery that matches nothing is a 204, a success |
| `bsf_subscription_operations_total` | counter | `operation` (`subscribe`, `modify`, `unsubscribe`), `result` | event subscription operations |
| `bsf_pcf_bindings` | gauge | `binding` | bindings held |
| `bsf_pcf_bindings_limit` | gauge | `binding` | the most bindings held; a create past it is a 500 `INSUFFICIENT_RESOURCES` |
| `bsf_pcf_bindings_unanswered` | gauge | `binding` | bindings whose PCF was asked whether they are valid and has not confirmed them for an hour (#3009, #3210): a PCF that is gone, or that came back with another NF instance ID |
| `bsf_subscriptions` | gauge | | event subscriptions held |
| `nssf_selections_total` | counter | `result` | Nnssf_NSSelection_Get answered (TS 29.531 §5.2) |
| `nssf_selection_refusals_total` | counter | `reason` | Nnssf_NSSelection_Get refusals: every 403 `SNSSAI_NOT_SUPPORTED` (each scenario's TS 29.531 step 2b) and every 400 for a missing or incorrect `subscribedNssai`, `requestedNssai`, `sNssaiForMapping` or `supi`, by reason (`subscribed_nssai_missing`, `subscribed_nssai_incorrect`, `requested_nssai_incorrect`, `snssai_for_mapping_missing`, `supi_incorrect`, `no_permitted_snssai`, `subscription_unconfirmed`, `restricted_for_home_plmn`, `unavailable_in_ta`, `no_nsi_for_snssai`, `refused_by_home_nssf`, `no_snssai_mapping`). Generic request errors are in `nssf_selections_total` only |
| `nssf_availability_operations_total` | counter | `operation` (`update`, `patch`, `delete`, `subscribe`, `unsubscribe`, `modify_subscription`), `result` | Nnssf_NSSAIAvailability operations (§5.3) |
| `nssf_nssai_availability_nfs`, `nssf_subscriptions`, `nssf_network_slice_instances` | gauge | | stored availability documents, subscriptions, configured slice instances |

### NEF families (#3889)

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `nef_producer_reports_dropped_total` | counter | `reason` (`unrecognised_type`, `mismatched_type`, `not_reachable`, `no_location`) | reports of the AMF or the UDM that are not forwarded to the AF |
| `nef_af_notifications_given_up_total` | counter | `reason` | notifications that no AF got |
| `nef_southbound_unsubscribes_pending` | gauge | | unsubscribes at the AMF or the UDM that failed and are parked (#1877) |
| `nef_southbound_unsubscribes_parked_total` | counter | `producer` | unsubscribes that were parked |
| `nef_southbound_unsubscribes_reconciled_total` | counter | `result` | parked unsubscribes that ended |
| `nef_udm_restoration_waiting_subscriptions` | gauge | | event subscriptions not yet restored at the UDM after a data loss |
| `nef_udm_restoration_subscriptions_total` | counter | `result` (`restored`, `given_up`) | event subscriptions that left that restoration |
| `nef_udr_restoration_waiting_mappings` | gauge | | UE ID mappings not yet restored at the UDR after a data loss (#3675) |
| `nef_udr_restoration_mappings_total` | counter | `result` (`restored`, `given_up`) | UE ID mappings that left that restoration |

With the demo D445A on there is `nef_ueid_requests_total` by `outcome` too.

### TSCTSF and MB-SMF delete reconcilers (#1817)

`nextgcore-tsctsf` and `nextgcore-mbsmfd` serve `/metrics` on `NEXTGCORE_METRICS_BIND` (loopback by default) and `TSCTSF_METRICS_PORT` / `MBSMF_METRICS_PORT` (9090), with the shared families above plus their delete reconciler's. A delete toward a peer (the PCF's app session, the AMF's broadcast MBS context) that fails its first attempt and its five retries (about 31 s) is parked and retried every 30 s until the peer answers 2xx or 404. At most 4096 are parked; one more evicts the oldest. One pass sends for at most 30 s, oldest first, and leaves the rest for the next pass, so against a blackholed peer (a 3 s client timeout per delete) a full set takes many passes to cycle. mbsmfd drops a parked ContextDelete, without sending it, once a live session holds that context again (the AMF hands a session reusing a TMGI the same `mbsContextRef`).

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `nextgcore_tsctsf_pcf_app_session_deletes_pending` | gauge | | Npcf_PolicyAuthorization_Deletes parked |
| `nextgcore_tsctsf_pcf_app_session_delete_reconciled_total` | counter | `result` (`deleted`, `abandoned`) | parked Deletes the PCF accepted, or evicted at the bound |
| `nextgcore_mbsmf_amf_context_deletes_pending` | gauge | | Namf_MBSBroadcast ContextDeletes parked |
| `nextgcore_mbsmf_amf_context_delete_reconciled_total` | counter | `result` (`deleted`, `abandoned`, `reused`) | parked ContextDeletes the AMF accepted, evicted at the bound, or dropped because a live session holds the context again |

The parked set is in memory: neither daemon has a durable store, so a restart forgets it together with the sessions it belongs to.

### No `metrics.server` in the YAML (#1312)

No daemon reads a `metrics.server` block, and several have no metrics listener at all (hssd, pcrfd). The shipped configs used to carry one anyway (docker `5gc` amf/pcf/smf/upf, `epc` mme/hss/pcrf/pgwc/pgwu, and the k8s and Helm ConfigMaps). A key that is documented but has no effect is misleading, so the blocks were removed rather than wired up: a daemon's metrics listener is set by its environment variable, `MME_METRICS_ADDR`, `NEXTGCORE_METRICS_BIND` (loopback by default, #1308), `SMF_METRICS_PORT`, `AMF_METRICS_PORT`, `NRF_METRICS_PORT`, `PCF_METRICS_PORT`, `AUSF_METRICS_PORT`, `UDM_METRICS_PORT`, `UDR_METRICS_PORT`, `BSF_METRICS_PORT`, `NSSF_METRICS_PORT`, `UPF_METRICS_PORT`, `EASDF_METRICS_PORT`, `SGWC_METRICS_PORT`, `SGWU_METRICS_PORT`, `TSCTSF_METRICS_PORT`, `MBSMF_METRICS_PORT` (#1817) or `UCMF_METRICS_ADDR`, and nothing else.

### MongoDB exporter (#1369)

`percona/mongodb_exporter:0.40.0` serves `mongodb_up` (1 while it can reach MongoDB) and the MongoDB server families on 9216. Prometheus scrapes it as job `mongodb`. `MongoDbDown` fires on `mongodb_up == 0` for 30s, and the exporter's own target going down is `NfInstanceDown`. Nothing publishes it:

- **compose:** service `mongodb-exporter` at `172.23.0.203`, with no host port, a read-only root filesystem and all capabilities dropped. Its URI comes from `MONGODB_EXPORTER_URI` in the environment or `.env`, never from the compose file; the default `mongodb://172.23.0.2:27017` carries no credential, because this MongoDB has none.
- **k8s (Kind, EKS):** `k8s/monitoring/mongodb-exporter.yaml`, a non-root, read-only Deployment and a ClusterIP Service. `MONGODB_URI` comes from Secret `mongodb-exporter` (key `uri`). `k8s/deploy.sh` and `deploy/eks/deploy-eks.sh` create that Secret with the in-cluster URI when it is absent, and keep an existing one, such as an operator's credentialed URI.
- **Helm:** `mongodb.exporter.*`. The URI comes from the chart's own Secret, holding the in-chart URI, or from `mongodb.exporter.uriSecret` when MongoDB is external. With `mongodb.externalUri` and no `uriSecret`, the chart refuses to render rather than copy a URI that may carry credentials into a Secret.

### The shipped scrape stack

`docker compose up -d` in `docker/rust/` starts the full observability trio unconditionally (they are in no compose profile):

- **Prometheus** (`prom/prometheus:v2.51.0`, container `nextgcore-prometheus`, `172.23.0.200`, host port `9090`) — config `docker/rust/configs/observability/prometheus.yml`: 15s scrape interval, static targets for 10 NFs (NRF, AUSF, UDM, UDR, PCF, NSSF, BSF, AMF, SMF, UPF) at their fixed `172.23.0.x:9090` addresses, and the SMSF by its name when it runs (`--profile sms`), each labeled with `nf_type` and `instance_name`, plus self-scrape. Every NF serves `/metrics` on 9090 inside the compose network (#1334), so all 10 jobs read `up == 1`; none publishes its metrics port on the host.
- **Grafana** (`grafana/grafana:10.4.0`, `172.23.0.201`, host port `3000`, login `admin`/`nextgcore`) — provisioned datasources (`grafana-datasources.yml`: Prometheus at `http://172.23.0.200:9090`, Jaeger at `http://172.23.0.202:16686`) and dashboards from `configs/observability/dashboards/` with `overview.json` as the home dashboard.
- **Alert rules** (`configs/observability/alert-rules.yml`): `NfInstanceDown` (`up == 0` for 1m), `NfSlowResponse`, `AmfHighRegistrationFailureRate`, `AmfHighUeCount`, `AmfAuthenticationFailureSpike`, `SmfHighSessionFailureRate` (`smf_session_failure_total / (success + failure) > 5%`, #1368), `SmfPfcpAssociationDown` (`smf_n4_peers > 0 and smf_n4_associations == 0`), `UpfHighDropRate` and `UpfGtpTunnelErrors` (on `upf_dataplane_*`), `NrfDiscoveryFailureRate`, `NrfLowRegisteredNfs`, `NfHighMemoryUsage`, `MongoDbDown` (`mongodb_up == 0` for 30s, #1369). Every series they and the dashboards query is exported by some NF. The CI job *Observability series* enforces this with `deploy/observability/check_metric_series.py` and runs `promtool check rules/config` on the rule file and both scrape configs (#1334). `configs/observability/alert-rules.test.yml` holds promtool unit tests for the rules (`promtool test rules`, run in CI).

## Tracing (OpenTelemetry)

**No exporter is built in** (#2932): no NF sends a span, a metric or a log over OTLP. 27 of the 28 NF daemons say so when they start (`OpenTelemetry: no exporter is built in`; the AMF has no such line). With `OTEL_EXPORTER_OTLP_ENDPOINT` set the line is a warning that the variable has no effect. The Jaeger all-in-one of the compose stack (UI on `16686`, OTLP gRPC `4317`, OTLP HTTP `4318`) and of the Kubernetes manifests is there for a later exporter and **stays empty until there is one**.

**One trace ID for one procedure.** Each SBI request carries a W3C `traceparent` header (`src/libs/nextgcore-sbi/src/trace_context.rs`):

- A request that an NF sends while it serves another one has the trace ID and the sampled flag of that one, and a span ID of its own. So a procedure has the same trace ID at every NF it goes through.
- A served request without a valid `traceparent` starts a new trace for everything it causes. So does each piece of work that an NF starts itself with a message priority (`with_priority`), such as a step of a registration at the AMF.
- A spawned task goes on with the trace only when it is handed the work with `with_priority(served_priority(), ..)`. Any other task, a timer or a retry queue has a new trace ID for each request.
- A `traceparent` that the NF code sets itself is left as it is. `tracestate` is not passed on.

The NFs do not log the header. The trace ID is seen in a packet capture of plain HTTP/2, and in the `cid=` of the SBI server's log lines when the request has no `x-request-id`.

## Logging

All NFs log to **stdout/stderr** via `env_logger`. Every NF binary uses millisecond timestamps. In the docker deployment, logs are consumed with `docker logs <container>` / `docker compose logs -f amf gnb ue`. The compose file's `x-common` anchor (`docker/rust/docker-compose.yml`) sets `RUST_LOG: info` as the baseline, but four services override it with more verbose crate-level filters: `amf` (`info,nextgcore_amfd=debug`), `upf` (`info,nextgcore_upfd=debug`), `gnb` and `ue`. `RUST_BACKTRACE: 1` is uniform across all services (merged via `<<: *common-env`).

**CLI flags vary per NF** — check `--help` for the daemon you are running. Two verified patterns:

| Pattern | Flags | Verified in |
|---|---|---|
| Open5GS-style | `-e, --log-level` (default `info`), `-l, --log-file`, `-m, --no-color`; some also have `-k, --kill` (ausfd, bsfd, hssd, nrfd, nssfd, pcfd, pcrfd, scpd, seppd, udmd, udrd, upfd) | most SBI and Diameter NFs, e.g. `nextgcore-nrfd` and `nextgcore-nsacfd` (no kill flag) |
| AMF-style | `-l, --log-level` (default `info`), `--no-color`, `-d, --daemon` — **no** log-file flag | `nextgcore-amfd`, `nextgcore-mmed`, `nextgcore-sgwcd` |
| ucmfd | `-e, --log-level` only; no log-file or no-color flag | `nextgcore-ucmfd` |

`nextgcore-smfd` and `nextgcore-sgwud` have no clap parser. smfd scans `std::env::args()` for `-c/--config`, `-e/--log-level` (and `--state-file`); sgwud scans for `-c` and `-l/--log-level`.

**The level is chosen the same way in every NF.** Every NF builds its logger with `nextgcore_core::log::nf_log_builder`, or with `nf_log_init` when it has `--no-color` (#691): `RUST_LOG`, when set, is the filter; otherwise the level is `--log-level` when given, else the config file's `logger.level`, else `info` (`nextgcore_core::log::nf_log_level`; an unknown value means `info`). `RUST_LOG_STYLE` sets the colour style; `--no-color` overrides it.

Precedence, in full: a set, non-blank `RUST_LOG` **replaces** the resolved level (`--log-level` / `logger.level` / `info`); they are not merged. So `RUST_LOG=nextgcore_amfd=debug` alone logs only amfd's own targets (at debug) and silences every other target. Include a default level, as the compose files do (`info,nextgcore_amfd=debug`), to keep the rest at `info`. A blank `RUST_LOG=` counts as unset. `src/libs/nextgcore-core/tests/nf_logging_init.rs` fails if a daemon builds its own logger, skips `nf_log_level`, or gives its `log_level` flag a clap default (which would hide `logger.level`).

**`--log-file` has no effect.** 22 NFs accept the flag and log a warning at the start that says so (#3849). `--daemon` of amfd, mmed and sgwcd is the same. The log goes to stderr; let the container runtime or the service manager write it to a file.

## Troubleshooting

Every row below is grounded in a specific file in this repo.

| Symptom | Likely cause | What to check / fix |
|---|---|---|
| Prometheus shows NF targets `DOWN` (`up == 0`), `NfInstanceDown` alerts fire for 8 of the 10 NF jobs | **Expected in the current build**: only smfd and upfd serve `/metrics` on 9090; `MetricsServer::start()` is a stub that never binds | `src/libs/nextgcore-metrics/src/server.rs`, `nes_energy.rs` `serve_metrics`; scrape targets in `docker/rust/configs/observability/prometheus.yml` |
| Grafana/Jaeger show no NF traces | No OpenTelemetry exporter is built in (#2932) | Expected; see [Tracing](#tracing-opentelemetry) |
| NF-specific alert rules never fire | Rules reference metric names (`amf_registration_failure_total`, `smf_pfcp_association_up`, …) that no code emits | `docker/rust/configs/observability/alert-rules.yml`; grep the names in `src/` — zero hits |
| NF starts with built-in defaults although you passed a config file | Lenient config loading: an unreadable or unparsable YAML logs a **warning** and continues with defaults instead of aborting | e.g. amfd `load_config` (`src/bins/nextgcore-amfd/src/lib.rs`): look for `Could not read config file '...'` / `Failed to parse YAML config '...'. Using defaults.` in startup logs |
| Editing `metrics.server` (or other unknown keys) in `amf.yaml`/`smf.yaml`/`pcf.yaml`/`upf.yaml` changes nothing | Those NFs deserialize only a small typed subset (UPF parses nothing at all — it only logs the file's byte count); serde ignores unknown keys silently. Move the SMF/UPF metrics port with `SMF_METRICS_PORT`/`UPF_METRICS_PORT` | `AmfSection` in `src/bins/nextgcore-amfd/src/lib.rs`; `SmfYaml` in `src/bins/nextgcore-smfd/src/main.rs`; `PcfSection` in `src/bins/nextgcore-pcfd/src/app.rs`; `src/bins/nextgcore-upfd/src/main.rs` (`Configuration file loaded`) |
| Every NSAC admission fails (per-UE `SLICE_NOT_FOUND` failures / 403), breaking registration or PDU establishment | `nsacf.slice_quotas` missing from `nsacf.yaml` → NSACF starts with an **empty quota table** and no S-NSSAI is provisioned | `src/bins/nextgcore-nsacfd/src/main.rs` (quota provisioning and failure-reason mapping); add `slice_quotas` entries as in `docker/rust/configs/5gc/nsacf.yaml` |
| SBI calls suddenly return **401** (or **503**) after enabling OAuth2 | Producer now requires an NRF-issued Bearer token (bad/absent token → 401; NRF JWKS unreachable → 503) but a consumer isn't attaching one | `docker/rust/docker-compose.oauth2.yml` (per-NF enablement map); `NEXTGCORE_SBI_OAUTH2_REQUIRE=1` env / `--oauth2-require` flags; enforcement semantics in `src/libs/nextgcore-sbi/src/server.rs` |
| NF log shows `NRF registration failed (will operate without NRF)` | NRF was unreachable at startup; the startup registration (`PUT /nnrf-nfm/v1/nf-instances/{id}`) is attempted **once**, with no retry loop, and no heartbeat worker is started | `src/bins/nextgcore-amfd/src/lib.rs` (`amf_nrf_register` call in the startup path) + `src/bins/nextgcore-amfd/src/sbi_path.rs`; ensure NRF is healthy first (compose `depends_on` does this), else restart the NF |
| Repeated `Heartbeat failed for <id>` / `Heartbeat got unexpected status ...` warnings | The heartbeat worker PATCHes `/nnrf-nfm/v1/nf-instances/{id}` (JSON-Patch `/load` gauge, every 5s for AMF/SMF) and logs failures. A **404** (the NRF lost the profile, e.g. it restarted) makes the worker re-PUT the profile the NF registered (#434); other failures are only logged. NFs also deregister from the NRF on shutdown (#235) | `src/libs/nextgcore-sbi/src/heartbeat.rs` `spawn_heartbeat_worker_with_load` |
| UDR cannot reach MongoDB (E2E assert `Subscriber store open` fails) | Wrong DB URI. Resolution order: `db_uri:` line in the config file → `DB_URI` env var → default `mongodb://172.23.0.2/nextgcore` (the compose MongoDB) | `src/bins/nextgcore-udrd/src/main.rs` (`DB_URI` fallback); `docker compose ps mongodb` health (mongosh ping healthcheck); hssd takes `--db-uri` |
| A real/external gNB cannot establish an N2 (NGAP) association with the AMF | AMF's default SCTP backend is `userspace` (sctp-proto over UDP, matched to the nextgsim gNB) — a standard RAN needs native kernel SCTP | `--sctp-backend kernel` (needs the `kernel-sctp` build feature + libsctp), see `Args` in `src/bins/nextgcore-amfd/src/lib.rs` and `docker/rust/docker-compose.kernel-sctp.yml`; verify with `docker exec nextgcore-amf cat /proc/net/sctp/assocs` |
| Setting `RUST_LOG=debug` has no visible effect on an NF | `RUST_LOG` is not reaching the process (check `docker inspect` / the compose `environment:`), or the filter names the wrong target (crate names use underscores: `nextgcore_amfd=debug`) | `nextgcore_core::log::nf_log_builder` in `src/libs/nextgcore-core/src/log.rs` |
| Docker build fails or (worse) Docker Desktop wipes its image store mid-build | Building under disk pressure — a full rebuild needs ~20 GB; this destroyed the image store once (hazard #269) | `docker/rust/preflight.sh` refuses to build below the free-space minimum (default 25 GB, checked on host **and** inside the Docker VM) and trims BuildKit cache to 20 GB; don't use `--no-preflight` casually |
| Manual log-grep "fails" even though the line is present | `docker logs \| grep -q` under `pipefail` dies via SIGPIPE on first match, turning a match into a false negative | header note in `docker/rust/e2e-test.sh`: always capture `docker logs` to a file, then grep the file (as `assert_log_contains` does) |

## Running the E2E suite

The single local entrypoint is `docker/rust/e2e.sh`:

```bash
cd nextgcore/docker/rust
./e2e.sh                         # preflight + full build + baseline E2E
./e2e.sh --quick                 # reuse existing binaries (build.sh --skip-rust)
./e2e.sh --overlay oauth2        # baseline suite with OAuth2 enforcement overlay
./e2e.sh --overlay kernel-sctp   # baseline suite over native kernel SCTP N2
./e2e.sh --overlay features      # baseline E2E + Rel-17/18 feature harness
./e2e.sh --keep                  # leave the stack running afterwards
```

Exit codes: `0` all passed, `1` test assertion failure, `2` infrastructure failure (preflight refusal, build, startup). Overlay names map to `docker-compose.<name>.yml`; `w6` is accepted as an alias for `features`.

**Prerequisites.** A Docker daemon with compose, and disk headroom: `preflight.sh` runs first and exits `2` if free space is below the minimum (default 25 GB) on the host filesystem holding Docker data **or** inside the Docker VM; it also trims the BuildKit cache with `docker builder prune --keep-storage=20GB`. Everything else (Rust compilation, images) is built by `build.sh` inside the builder image.

**What it runs.** `e2e.sh` chains preflight → `build.sh` → `e2e-test.sh --no-build --no-preflight --keep` (it owns teardown itself so artifacts can be captured first). `e2e-test.sh` then:

1. `docker compose up -d` the full stack (MongoDB + 5GC NFs + nextgsim gNB + UE) and waits up to **120 s** for 13 services (`mongodb nrf udr udm ausf pcf nssf bsf smf amf upf gnb ue`) to report healthy (NF healthcheck is `kill -0 1`; MongoDB uses a mongosh ping), printing the unhealthy ones on timeout.
2. Runs log-anchored assertions: per-NF process + `NextGCore <NF> ready` startup lines, `Subscriber store open` (UDR), AMF NGAP setup (`NGAP server listening`, `NG Setup successful`), and the full source-anchored registration flow (`Initial UE Message`, `Registration Request: type=`, `Calling AUSF authenticate`, `AUSF 5G-AKA confirmation: success=true`, `keys derived; selected NIA`, …) through `UE PDU session 1 ACTIVE with IPv4 address`.
3. Verifies the data plane by pinging **through the UE's GTP-U tunnel** from the `nextgsim-ue` container: `10.45.0.1` (UPF gateway), `172.23.0.1` (Docker gateway), `172.23.0.7` (UPF host), then prints a Total/Passed/Failed summary.

`e2e.sh` stops there. The nightly CI (`docker-e2e` in `.github/workflows/ci.yml`) also runs `docker/rust/ue-flow-check.sh` — downlink paging of a CM-IDLE UE, uplink from CM-IDLE, a page after a Service Request, UE-initiated de-registration and re-registration, UDM `REREGISTRATION_REQUIRED` re-registration, each ending in a ping — and the EPC LTE attach (`docker/rust/epc-attach-check.sh`). Run `./ue-flow-check.sh all` against a stack kept up with `--keep` to reproduce the former locally.

**When it fails, look here:**

- The `FAIL:` line names the container and the exact log pattern that was not found.
- On any failure, `e2e.sh` saves `docker logs` of **every** `nextgcore-*`/`nextgsim-*` container — before teardown — under `docker/rust/artifacts/e2e-YYYYMMDD-HHMMSS/` (one `<container>.log` per container, plus `docker-ps.txt` and `docker-system-df.txt`). Override the location with `--artifacts DIR`.
- To debug interactively, rerun with `--keep` and inspect the live stack (`docker compose logs -f amf gnb ue`, `docker exec nextgsim-ue ping 10.45.0.1`).
- Some historical assertions were removed as stale (e.g. Identity Request/Response — the UE sends its SUCI in the initial Registration Request, so the identity procedure never runs); the comments in `e2e-test.sh` explain each pattern's source anchor, which is the right place to start when an assertion and the logs disagree.
