# upfd: the user plane tunnel to the SMF (#2668, first part)

An IPv6 PDU session needs the SMF to get the UE's Router Solicitation and to send it a Router
Advertisement (TS 23.501 §5.8.2.2.3). Both go through the UPF, on a GTP-U tunnel between UPF
and SMF (N4-u, TS 29.244 §5.3.1). upfd did not look at the interfaces of the rules for it: it
took them with cause 1, wrote the solicitation to N6, and never matched what the SMF sent.
This part is upfd alone; smfd uses it in the second part, which closes the issue.

## What upfd does

- A FAR with Destination Interface CP-function (3) sends the packets of its PDR on the tunnel
  of its Outer Header Creation, uplink and downlink (§5.3.3). Without a TEID and an address it
  is refused.
- A PDR with Source Interface CP-function takes the packets on its own local F-TEID, without
  which it is refused. They are for the UE: no source check, and never N6.
- Which packets go to the SMF is the SMF's choice, by its PDRs. upfd knows no message types.
- Neither tunnel becomes the N3 tunnel of the session, at establishment or modification.
- 20 packets of one session go to the SMF at once, then 10 a second, in both directions
  together. The others are dropped and counted as `cp_limit`. A host sends 3 Router
  Solicitations, 4 s apart, and one Neighbor Solicitation a second per address (RFC 4861 §10).
- A rule for an interface upfd does not have is refused with cause 73, Rule creation/
  modification Failure, and its Failed Rule ID, before anything is changed. As a source it has
  Access, Core and CP-function. As a destination it has SGi-LAN/N6-LAN too: smfd names that
  for the uplink to the data network, and it is N6 as Core is. The spare bits are not read.

## The source of an uplink packet

One check for IPv4 and IPv6, for every session with a UE address (TS 23.501 §5.6.1):

| source | result |
|---|---|
| the UE's IPv4 address, or an address in its IPv6 prefix | goes on |
| any other, also IPv6 with no IPv6 prefix in the session | `spoofed` |
| link-local or unspecified, toward the SMF or on N9 to the PSA | goes on |
| link-local or unspecified, elsewhere | `ul_link_local` |

Before, an IPv4 session's IPv6 packets were not checked at all, and link-local ones went to N6.
`ul_link_local` has a counter of its own, for every host sends such packets by itself.

## Mixed releases

- New upfd, old smfd: smfd sends none of the new rules. Nothing changes but the source check.
- Old upfd, new rules: it accepts them and does the wrong thing, as above, and no UP function
  feature tells. The second part must find out by a packet: a PDR from the CP-function whose
  FAR sends it back there (`the_smf_can_try_the_tunnel_2668`).

## Left out

- While the UE is idle, what the SMF sends is not buffered but dropped as `no_dl_endpoint`.
- An Error Indication from the SMF's address is reported like one of a gNB.

## Tests

`src/bins/nextgcore-upfd/tests/cp_tunnel_2668.rs` runs PFCP, G-PDUs and N6 through the UPF as
the binary starts it (Linux only). `smf-tunnel` in verify-upf does the same on a cluster.
