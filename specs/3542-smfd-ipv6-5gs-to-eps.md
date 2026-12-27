# smfd, mmed: PDU sessions with IPv6 move to EPS (#3542, part 2)

## Problem

A PDU session with a prefix got no EPS bearer identity, so the AMF did not hand it over to EPS and
the UE lost it there. The PDN Connection IE for the MME had the IPv4 address only, and mmed read no
other.

## Behaviour

- **Identity.** An IP session gets an EPS bearer identity whatever its addresses. Ethernet sessions,
  those with required integrity protection and those with a GBR default flow still get none.
- **PDN Connection IE** (TS 29.274 Table 7.3.6-2): IP Address with instance 1 is the /64 with the
  interface identifier that the UE was given in 5GS.
- **mmed** sets the PDN type from the addresses that are there, for the UE's PDN address and for the
  Create Session Request to the SGW. It was IPv4 always.
- **User plane.** The UE keeps its prefix and the UPF its rules. The Modify Bearer Request of the SGW
  changes the downlink FAR, which the router's packets use too. After it the SMF sends a Router
  Advertisement. The uplink tunnel is the one of 5GS, which the MME gets in the IE.
- **A move that does not happen.** The answer to the AMF changes nothing in the SMF or the UPF, so a
  session whose move is refused or given up goes on in 5GS.
- **End in EPS.** As for IPv4 (`3700-smfd-session-in-eps.md`), and with it the router's tunnel.

## Not in this part

- The way back: `eps_to_5gs.rs` looks for sessions that started in EPS only, so a session that came
  from 5GS does not go back, whatever its type.
- Dedicated bearers with IPv6.
- mmed and sgwcd after the move (#3703): the SGW is not given the session and the PGW hears nothing. So
  with these two the user plane does not move yet, whatever the type.

## Mixed releases

An MME that does not read instance 1 takes a session with IPv6 alone for one without an address, and
one with IPv4v6 for IPv4. So mmed is upgraded before smfd. With an MME of another vendor that does not
read it, IPv6 stays off for the DNN, or the interworking does.

## Tests

- `moves_to_eps.rs`: identity and addresses for each type; a refused and an unfinished move. On Linux with the real upfd: the prefix at the gNB after an unfinished move, then at the SGW-U,
  asked and unasked, for a connected and an idle UE, and packets both ways.
- mmed: type and address by what the IE has. `nextgcore-gtp`: the two instances.
- E2E: a row in the list of cases to run. Not yet run on a cluster.
