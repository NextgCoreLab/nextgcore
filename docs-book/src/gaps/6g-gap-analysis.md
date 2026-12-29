# NextGCore — 6G Readiness and Missing-Component Register

**Standards baseline:** 3GPP Rel-18/19; ITU-R IMT-2030 (IMT for 2030 and beyond).

**Status.** This page was checked against the code for 0.2.0. NextGCore has **28 network functions** (23 of the 5G Core and 5 of the EPC), a WebUI, a sensing function for the demos, and **25 shared libraries**. They are tested with unit tests and end to end with the NextGSim simulator, not by a third party. The 6G items in the register below are **non-normative research prototypes**: there is no frozen 3GPP Rel-20 or 6G Stage 3 to conform to.

---

## 1. Implemented network functions and libraries

The following inventory reflects what the codebase implements today. Behaviour is exercised by unit tests and the matched-simulator E2E; it is not third-party conformance-certified.

**5G Core — control plane:** AMF, SMF, PCF, AUSF, UDM, UDR, NSSF, NRF, BSF, SCP, SEPP.

**5G Core — user plane:** UPF (TUN device, GTP-U, PFCP session management).

**5G Core — analytics, edge, exposure and slicing:** NWDAF, DCCF, NSACF, NEF, EASDF, EES, LMF, MB-SMF, TSCTSF, UCMF, PIN.

**4G/EPC interworking:** MME, HSS, SGW-C, SGW-U, PCRF.

**Beside them:** the WebUI, and the sensing function `nextgcore-senfd` for the demos.

**Shared libraries (25):**

- Service-based interface and framework: `nextgcore-sbi`, `nextgcore-app`, `nextgcore-core`, `nextgcore-metrics`, `nextgcore-dbi`, `nextgcore-crypt`, `nextgcore-demo`.
- Protocols: `nextgcore-nas`, `nextgcore-pfcp`, `nextgcore-gtp`, `nextgcore-diameter`, `nextgcore-radius`, `nextgcore-s1ap`, `nextgcore-sctp`, `nextgcore-proto`.
- Codecs generated from the 3GPP ASN.1: `nextgcore-ngap-gen`, `nextgcore-s1ap-gen`, `nextgcore-nrppa-gen`, `nextgcore-lpp-gen`, `nextgcore-slpp-gen`, `nextgcore-nr-rrc-gen`, `nextgcore-lte-rrc-gen`, `nextgcore-sbcap-gen`.
- User plane: `nextgcore-tun`, `nextgcore-ipfw`.

Security that is there: TLS and OAuth2 on the SBI (both required by the `production` profile), registration and discovery at the NRF, TLS or PRINS between networks, and NAS security.

---

## 2. Register of the 6G and Rel-18+ items

- **Partial:** a part of it is in the default build and works.
- **Prototype:** it is there behind a cargo feature that is off by default, for research.
- **Research:** it depends on 3GPP work that is not frozen.

The issue under the name of an item is closed: it asked for a first version. What is missing has an open issue only where the last column names one.

| Item | Status | What there is | What is missing |
|---|---|---|---|
| **AI-native analytics (NWDAF)**<br>NGC-6G-01, [#26](https://github.com/NextgCoreLab/nextgcore/issues/26)<br>TS 23.288 | Partial | `NF_LOAD` from data of the NRF, with a linear regression for a time in the future; the model can be downloaded as an ONNX file. By cargo feature: a prediction from an ONNX model of one linear regressor (`onnx-model`), `UE_MOBILITY` (`amf-mobility`), and federated learning between NWDAFs for a demo (`hfl`). | The other analytics, and a general model runtime. |
| **Enhanced network slicing**<br>NGC-6G-02, [#27](https://github.com/NextgCoreLab/nextgcore/issues/27)<br>TS 28.530 / 28.541 | Partial | Admission control in the NSACF. With the feature `sla-observe` it compares each slice with a configured SLA and reports a breach in the log and in metrics. | It only observes: nothing acts on a breach. Open: [#3705](https://github.com/NextgCoreLab/nextgcore/issues/3705) (roaming UEs). |
| **Service-Based Architecture 2.0**<br>NGC-6G-03, [#15](https://github.com/NextgCoreLab/nextgcore/issues/15)<br>ITU-R IMT-2030 | Prototype | A benchmark, and HTTP/3 over QUIC in `nextgcore-sbi` (feature `http3`), on loopback. | No NF uses it. TS 29.500 asks for HTTP/2. |
| **Edge computing (EASDF, EES)**<br>NGC-6G-04, [#21](https://github.com/NextgCoreLab/nextgcore/issues/21)<br>TS 23.548 / 23.558 | Partial | The EASDF with DNS contexts, baseline DNS patterns and a DNS listener (feature `dns-udp`); the EES with discovery and context relocation; an intermediate UPF that is configured. | Local breakout with an uplink classifier, and steering to an edge site at the wish of an AF. Open: [#2739](https://github.com/NextgCoreLab/nextgcore/issues/2739). |
| **Zero-trust security / PQC**<br>NGC-6G-05, [#17](https://github.com/NextgCoreLab/nextgcore/issues/17)<br>TR 33.871 | Partial | mTLS and OAuth2, both required by the `production` SBI profile. The hybrid key exchange X25519MLKEM768 is in the TLS library code (feature `pqc-tls`). | No NF has a setting that turns the post-quantum key exchange on. |
| **Digital twin**<br>NGC-6G-06, [#25](https://github.com/NextgCoreLab/nextgcore/issues/25)<br>ITU-R IMT-2030 | Prototype | One snapshot of the network from the state files of the NRF and the NSACF, made offline (feature `6g-extensions` of `nextgcore-app`). | Live data, and a model that uses the snapshot. |
| **Intent-driven management**<br>NGC-6G-07, [#24](https://github.com/NextgCoreLab/nextgcore/issues/24)<br>ITU-R IMT-2030 / TS 28.312 | Prototype | A loop in the PCF for one intent, the latency of a slice, with analytics of the NWDAF (feature `intent-loop`). | Other intents, and conflicts between them. |
| **Compute-aware networking**<br>NGC-6G-08, [#20](https://github.com/NextgCoreLab/nextgcore/issues/20)<br>Rel-19 study | Prototype | The SMF takes the UPF with the lowest load, which the UPFs report in the PFCP heartbeat (feature `compute-aware-upf` of both). | The load is the number of sessions; the load of the edge servers counts only in a demo. |
| **Network energy saving**<br>NGC-6G-09, [#22](https://github.com/NextgCoreLab/nextgcore/issues/22)<br>TS 28.310 | Prototype | The UDM as the reference NF: it goes to sleep when idle, tells the NRF, and has energy metrics from a model (feature `nes`). | The other NFs. The power numbers are not measured. |
| **Non-terrestrial networks**<br>NGC-6G-10, [#18](https://github.com/NextgCoreLab/nextgcore/issues/18)<br>Rel-17/18 NTN | Prototype | The AMF makes its NAS timers longer by the delay of the satellite link (feature `ntn`). The orbit types in `nextgcore-proto` are not used by an NF. | Moving cells, coverage with gaps, store and forward. |
| **Deterministic networking (TSN)**<br>NGC-6G-11, [#23](https://github.com/NextgCoreLab/nextgcore/issues/23)<br>TS 23.501 §5.27, §5.28 | Partial | The TSCTSF with its three services. With `TSCTSF_ACTUATION=1` it brings them to the PCF (off by default). The SMF passes the port and bridge management containers on to a UPF that announces TSC support. | Our UPF does not announce it, so it gets no containers: its TSN bridge code is not used, no PTP time is distributed, and no DS-TT or NW-TT port is managed. |
| **Integrated sensing (ISAC)**<br>NGC-6G-12, [#16](https://github.com/NextgCoreLab/nextgcore/issues/16)<br>TS 23.137 (Rel-20, not frozen) | Research | A sensing function (`nextgcore-senfd`) for the demos, with requests of an AF and data from the gNBs. An older collection endpoint in the NWDAF (feature `sensing`). | The interface to the gNBs is one of this project. Open: [#2438](https://github.com/NextgCoreLab/nextgcore/issues/2438). |
| **Network exposure (NEF)**<br>NGC-6G-13, [#19](https://github.com/NextgCoreLab/nextgcore/issues/19)<br>TS 23.502 / 29.522 | Partial | `nextgcore-nefd` with `Nnef_EventExposure`, and for AFs the APIs for monitoring events, device triggering, sessions with QoS and UE identities. | The other APIs of TS 29.522. Which ones there are: [NEF](../configuration/nef.md). |

Progress against this register is tracked on the [issue tracker](https://github.com/NextgCoreLab/nextgcore/issues); the code and the tracker are the source of truth.

---

## 3. Foundations for 6G evolution

The current architecture provides a solid base for the work above:

- **Pure Rust** across all NFs and libraries — memory and concurrency safety with predictable performance.
- **Tokio async runtime** throughout, enabling high-throughput, low-latency I/O.
- **Consistent finite-state-machine architecture** across NFs, so features extend systematically.
- **Modular library design** — 25 shared libraries with clear separation of concerns evolve independently.
- **Working user plane** — the UPF provides TUN, GTP-U, and PFCP session management.
- **Modern service-based stack** — HTTP/2 SBI client/server with NRF registration/discovery, OAuth2, and TLS.
- **Comprehensive NAS library** — 5GS and EPS message support with security contexts.
- **Metrics framework** — a Prometheus-compatible metrics library in the NFs, and one trace ID through all SBI requests of a procedure. No OpenTelemetry exporter is built in ([#2932](https://github.com/NextgCoreLab/nextgcore/issues/2932)).
