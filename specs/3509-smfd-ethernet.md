# smfd: the Ethernet PDU session type (#3509)

## Problem

smfd refused every request for the type Ethernet. The UPF forwards frames (#3550) and reports the
MAC addresses of a session (#3559), but no session asked for it.

## Behaviour

- **Type** (TS 23.501 §5.8.2.2.1, TS 24.501 §6.4.1.3, §6.4.1.4). `ETHERNET` in
  `smf.pdu_session_types` turns it on for a DNN; the subscription can take it away. Without either:
  #28, as before. A UE that names no type gets it only where no IP type is allowed. Unstructured
  stays #28.
- **No address** (TS 23.501 §5.6.10.2): none is taken from the pools, and none is in the accept, the
  SM policy, the PDRs or an EASDF context. The Extended PCO has the Ethernet Frame Payload MTU (TS
  24.008 §10.5.6.3, 0020H), `smf.mtu` without the 22 octets of a header with two tags.
- **UPF** (TS 29.244 §5.13, §8.2.250). It is one with MACD in its Packet Inspection functionality.
  Without one, or when the UPF refuses the session with cause 76: #26 with the short back-off
  timer, for that can change, and the reason `no_upf_ethernet` in the metric.
- **Rules.** The Network Instance is the DNN, in the downlink PDRs and in the FAR to N6. Downlink
  PDRs have the Ethernet PDU Session Information. Allowed MAC addresses are in the Ethernet Packet
  Filters of all uplink PDRs, as DEST (§5.13.3A, §5.13.8), and allowed VLAN tags in those of all PDRs,
  one filter for each tag (§5.13.7). As a C-TAG filter also takes a frame with an S-TAG before the
  C-TAG, two PDRs with the highest precedence drop frames with an S-TAG when the allowed tags are
  C-TAGs.
- **PCC rules** (TS 29.512 §5.6.2.14, TS 29.514 `EthFlowDescription`) go to the UPF, and to the UE as
  packet filters (TS 24.501 Table 9.11.4.13.1). One that would go past the limits of the session is
  refused with `INCOR_FLOW_INFO`.
- **MAC addresses** (TS 29.244 §5.13.5, TS 29.512 §4.2.4.2). Each session with a PCF has a URR for
  them from the start. The SMF keeps what is in use, and tells the PCF while its triggers have
  `UE_MAC_CH`, with `ueMac` and `relUeMac`, again until the PCF answers.
- **NG-RAN** (TS 38.413 §9.3.4.1): the PDU Session Type in the setup transfer is that of the session.
  It was IPv4 for IPv6 and IPv4v6 sessions too.
- **Take-over**: a request for an existing session with the other kind of type, IP or Ethernet, is
  refused with #54, and the session stays.

## Decisions

- An unreadable or too long list of the subscription, or a `vlanTagHandlingInfo`, refuses the session
  (#38). Without that it would run without a limit that the subscription sets.
- The state file has the type as the name `ETHERNET` and not as the number 5. An smfd of before reads
  5 and goes on with the session as an IPv4 one with the address 0.0.0.0. It cannot read the name, drops
  the session and tells the AMF.
- An Ethernet session has no I-UPF: it knows IP packets only.
- upfd: a PDR that relays to the access side, as for the data forwarding of a handover, no longer
  counts among the uplink PDRs that must all have the allowed MAC addresses. The list was off for the
  time of such a handover.

## Tests

- `ethernet.rs`: parsing, filters for the UPF and the UE octet by octet, limits, reports.
- `ethernet_sessions.rs`: which UE gets the type; what the UPF, UE, NG-RAN and PCF are told; cause 76;
  subscription limits; take-over; choice of the UPF; state file; the PCF's trigger on and off, a PCF that is
  away or refuses, a restart; PCC rules. On Linux with the real upfd: N1 request to frames both ways, another
  gNB, the report to the PCF, a source address that is not allowed, a DNN without a TAP device.
- `ethernet_3509.rs` (upfd): the allowed addresses with a relay PDR.
- E2E: verify-smf, case `ethernet`. Not yet run on a cluster.
