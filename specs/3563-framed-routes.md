# Framed routes (#3563)

A network behind a UE is reached through its PDU session. The UDR has the routes in the
subscription data since #2974; the SMF read them nowhere, and the UPF refused the IEs.

Followed: TS 23.501 V20.2.0 §5.6.14, TS 29.244 V20.0.0 §5.16, §7.5.2.2, §8.2.25, §8.2.109 and
§8.2.111, RFC 2865 §5.22, RFC 3162 §2.5, TS 29.503 (`FrameRouteInfo`), TS 29.512 V20.0.0
(`ipv4FrameRouteList`, `ipv6FrameRouteList`).

## Order

1. **UPF** (`Refs #3563`). It takes the routes in a PDI, finds the session of a downlink packet by
   them, accepts them as the source of uplink packets, routes them to its TUN device, and
   announces `FRRT`.
2. **SMF and PCF** (`Fixes #3563`). The SMF gives the routes of the subscription to a UPF with
   `FRRT` and to the PCF, which gives them to the BSF. A change of the subscription releases the
   session, and the UE is asked to establish it again (TS 23.501 §5.6.14).

Both can be merged in either order, and mixed releases work: the IEs go only to a UPF with `FRRT`.

## The UPF

| Clause | What the UPF does |
|---|---|
| TS 29.244 §5.16 | It matches the destination of downlink packets, and the source of uplink packets, with the framed routes of the PDR. |
| Table 7.5.2.2-2 NOTE 5 | A PDR with the UE's address and framed routes matches either. One with framed routes alone does not match the UE's address. |
| Table 7.5.2.2-2 NOTE 7 | The routes are announced whatever Framed-Routing says, so that IE is read as nothing. "Announced" is the route in the kernel of the UPF's host; a routing protocol is the deployment's. |
| §8.2.109 | The text of RFC 2865: the prefix alone is used, not the gateway and the metrics. Without a length it has that of its class. |
| §8.2.111 | The text of RFC 3162, which has no rule for a prefix without a length: it is refused. |
| TS 23.501 §5.6.14 | "may belong to one of the Framed Routes": the UE's own address can be in a framed route. |

### Decisions

- **An address has one session.** The UE's own address counts first, then the longest route. The
  source of an uplink packet is checked by the same lookup, so a session with a wide route cannot
  send as another UE, or as a host behind another one.
- **The same route in two sessions is refused**, not taken over: the packets of the first session
  would go to the second one. The answer names the IE, so that the SMF can set the session up
  without the routes.
- **Framed routes come from the subscription data, but the UPF does not trust them with its own
  connections.** On the host network a route to the TUN device also takes what the UPF itself
  sends. So a route with an address of the host, of its links or of a known peer is refused; and
  when such a peer turns up later, the route leaves the kernel. A downlink packet for a gNB behind
  the TUN device would otherwise go round between the kernel and the UPF.
- **`ip route add`, never `replace`.** A route of another device is not the UPF's to take. The
  session stays without it: its own address works, and a warning and a metric tell of the route.
- The routes have a protocol number of their own (153), by which leftovers are found.
- The arguments of `ip` are made of the parsed prefix, not of the text that came.
- `ip` runs in a thread of its own, one command after the other. No answer to the SMF waits for
  it, so the first packets of the data network may still find no route.
- 32 routes for a session: the UDR gives at most 16.

## The SMF

| Clause | What the SMF does |
|---|---|
| TS 23.501 §5.6.14 | "only applicable for PDU Sessions of the IP type": the routes go by the session type. |
| TS 29.244 §5.16, Table 7.5.2.2-2 NOTE 5 | Each PDR with the UE's address has the routes, uplink too, and so has each one that a later modification creates or replaces. |
| Table 7.5.2.2-2 NOTE 7 | Framed-Routing is not sent. |
| TS 23.501 §5.6.14 | "If the UDM or DN-AAA updates the Framed Route information during the lifetime of the PDU Session, the SMF releases the PDU Session and may include in the release request an indication for the UE to re-establish the PDU Session.": 5GSM cause #39. |
| TS 29.512 | `ipv4FrameRouteList` and `ipv6FrameRouteList` in the create of the SM policy association. |

### Decisions

- **A route never costs the session.** The UE's own address works without it. What is left out is
  logged without the route, and counted.
- **A new session takes the routes of an older one of the same subscriber.** The address of a UE is
  new for each session, the route is not. The older one ends at the UPF before the new one is asked
  for, and with cause #36: with #39 the UE would take the routes back.
- **A refusal of the UPF that names a framed route** (cause 73, Offending IE 153 or 155) leads to an
  establishment without any. This is the case of a deletion that the UPF never got.
- **The subscription is compared with what it said before**, not with what the UPF has. So a session
  that was set up without a route is not released at each notification.
- **The pools of all DNNs are checked by the SMF**, which knows them. The UPF knows its subnets.
- The PCF is told of the routes before the UPF answers, and the policy association has no update
  for them. When the UPF refuses them, the PCF and the BSF have routes that do not work until the
  session ends.

## The PCF

- The registration at the BSF has the routes. `PcfBindingPatch` (TS 29.521) has no attribute for
  them, and they do not change during a session.
- TS 29.513 §6.2 NOTE 2: an AF can name a host behind the UE. The own address of a UE comes first,
  then the longest route, as at the UPF.

## Not included

- A PDN connection that starts in EPS has no framed routes, also after its move to 5GS.
- Routes from a DN-AAA: the SMF uses none.
- BGP or OSPF.
