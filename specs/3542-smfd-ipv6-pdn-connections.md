# smfd: PDN connections with IPv6 that start in EPS (#3542, part 1)

## Problem

The PGW-C of smfd gave every PDN connection an IPv4 address, whatever the UE asked for and the APN
allows. A request for IPv6 alone got IPv4 with cause 18, which TS 29.274 §8.4 has for IPv4v6 only.
mmed and sgwcd did not send the Dual Address Bearer Flag, without which a PGW gives one IP version.

## Behaviour

- **Type** (TS 23.401 §5.3.1.1, TS 29.274 §8.4), from the request and `smf.pdu_session_types` for the
  APN. Entries with an `s_nssai` do not count, as for `up_security`. IPv4v6 cut to one version: 18
  when that lasts or something is missing now, 19 when a second connection would get the other
  version. IPv4 or IPv6 alone that is not allowed, Non-IP and Ethernet: refused with 83. The last
  two were answered with IPv4.
- **Dual Address Bearer Flag** (TS 23.401 §5.3.2.1, TS 29.274 Table 7.2.1-1): mmed sets it when the UE
  asks for IPv4v6, sgwcd passes it on.
- **Not changed**: sgwcd answers mmed with cause 16 for 18 and 19 alike, so the UE is told that only
  the one type is allowed (#3687); mmed does not compare the type with the subscribed one (TS 23.401 §5.3.1.1, #3688).
- **PAA**: the /64 and the interface identifier that 5GS gives a UE.
- **Router.** The N4 session has the rules to and from this SMF that a session in 5GS has (#2668), so
  solicitations are answered through the SGW. The SGW sends the PGW no Modify Bearer Request after an
  initial attach (TS 23.401 §5.3.2.1 step 23a), so nothing says when the UE can be reached: three
  advertisements go out unasked, 3 to 16 s apart (RFC 4861 §6.2.4, §10), and one after a Modify Bearer
  Request that changes the downlink.
- **End.** `SmfSess::router` has the tunnel; `sess_remove` closes it and frees the prefix, whatever
  ends the connection. A prefix waits for the UPF as in 5GS, also when the UPF is lost.
- **Restart.** A PDN connection does not outlive smfd. The state file has its N4 session among the
  pending deletions, so the next smfd deletes it at the UPF and holds its addresses until then. Before,
  a UPF that keeps its sessions over the restart kept it too, and refused the next session with its
  IPv4 address. The start logs how many addresses wait and for which UPFs.
- **No move to 5GS** yet for a connection with a prefix: the UE is given no 5GS parameters, and its PCO
  is not echoed. Dedicated bearers are for IPv4 only. Both follow with #3542.
- A refused Create Session Request is answered with its sequence number in every case. Some refusals
  had 0, which the SGW-C cannot match to its request.
- The PDN address is no longer in the log at info level.

## Tests

- `pdn_type.rs`: type and cause for each request, what the APN has, and what is missing.
- `ipv6_pdn_connections.rs`, over the S5/S8 socket: types and addresses, the router rules, the end;
  shortages; a UPF that refuses; a lost UPF; the state file and the next SMF; the PCO; the
  advertisement after a Modify Bearer Request; the log. On Linux with the real upfd: a solicitation
  answered through one SGW-U and then another, and packets both ways;
  a restart, after which the old N4 session is deleted and a new connection gets its address.
- `n4_release.rs`: a UPF that does not answer the deletion is in the log, and the address waits.
- `cp_tunnel.rs`: number and distance of the advertisements, and that they stop.
- mmed, sgwcd: the flag, from the request to the PGW.
- E2E: a row in the list of cases to run. Not yet run on a cluster.
