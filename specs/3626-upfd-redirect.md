# The UPF redirects HTTP requests to a URL (#3626, second part)

When the CHF ends a quota with REDIRECT, the subscriber is to see a page of the operator. The UPF
could only drop, buffer or forward the traffic (first part). This part gives it the redirection of
TS 29.244 §5.4.7; a third part makes the SMF use it.

## What the UPF applies

Redirect Information (§8.2.20) with a URL, in the Forwarding Parameters of a Create FAR and the
Update Forwarding Parameters of an Update FAR (feature TREU). It works for the FAR of a PDR and for
a FAR for Quota Action.

An uplink packet for TCP port 80 is answered by the UPF as if by the server that it was for:

| Packet of the UE | Answer |
|---|---|
| SYN | SYN, ACK |
| the beginning of an HTTP request | 302 with the URL, and FIN |
| FIN | FIN, ACK |
| ACK without data, RST | none |
| anything else, also the rest of a long request | none, counted as `far_drop` |

## Decisions

- **No state.** Each answer follows from the packet: our numbers are those that the UE acknowledges,
  and the first one is a keyed hash of the addresses and ports. Many connections cost no memory, a
  packet that is sent again gets the same answer, and a request on a connection that was open when
  the quota ended is redirected too.
- **The rest of a long request** is not acknowledged. What was before it may be lost, and an
  acknowledgement would say that it is not. The UE has the answer by then and ends with FIN.
- **Destination Interface** is Access for a URL (§5.4.7), which for an uplink PDR else says that it is
  a relay without a check of the source (#583). A PDR whose FAR redirects is none: the source is
  checked, no End Marker goes on, and the MAC addresses of an Ethernet session stay its own.
- **Downlink packets** of such a FAR are dropped. A URR is often that of both directions, and by its
  Destination Interface the FAR would let them pass without a quota.
- **Nobody can be flooded by it.** An answer goes only to the session that sent the packet, after the
  check of the source, and there are 60 at once and then 20 a second for each session.
- **The URL** is checked when it comes: http or https with a host, printable ASCII without spaces, at
  most 1000 octets. So it cannot add a line to the header, and an answer fits in 1280 octets. The
  rule is refused otherwise, as Failed Rule ID.
- **Usage.** A redirected packet is not forwarded, so no URR counts it.
- **HTTPS** cannot be redirected without a certificate of the server, and is dropped.
- **Other destinations** (addresses, SIP URI, port) stay refused. The third part makes a URL of an
  address in the SMF.
- **Lock order.** `missing_quota_fars` takes the URRs before the FARs now, as `apply_quota_action`
  does.
