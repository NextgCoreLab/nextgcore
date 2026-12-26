# upfd: Ethernet PDU sessions, forwarding (#3509, first part)

The SMF refuses Ethernet PDU sessions, and upfd refused each PDR with an Ethernet Packet Filter.
This part is upfd alone and off by default. The reports of MAC addresses to the SMF are the next
part, then smfd uses both, which closes the issue.

## What upfd does

- One TAP device for each network instance that `--ethernet-tap` names. It is N6; a bridge
  connects it to the data network.
- A switch for each of them (`ethernet.rs`), with N6 and the sessions as its interfaces. It learns
  for each VLAN on its own (TS 23.501 §5.8.2.5.3 NOTE 3, IVL).
- A known address: to its interface, also between UEs. Broadcast, multicast, unknown: to N6 and
  the other sessions of the VLAN. Never back to where it came from.
- The Ethernet Packet Filters of TS 29.244 §5.13.3A: MAC addresses with ranges, Ethertype, C-TAG,
  S-TAG, SDF filters. They are written for the downlink and swapped for the uplink. A filter with
  an ID is defined once and named by other PDRs (§5.13.4).
- In the uplink the PDR, QER gate and FAR come before the switch, the URR after it.
- Refused, before anything is changed: a network instance without a TAP device (cause 76); in an
  Ethernet session a UE IP address, an SDF filter outside of an Ethernet Packet Filter, VLAN tags
  to add or to remove, another network instance (cause 73 with the rule); an Ethernet filter in a
  session of another type (cause 73).
- MACD (TS 29.244 §8.2.250) only with a TAP device. IPBD is set with it: when the IE is there,
  the SMF takes what it does not have as not supported.

## Decisions

| question | answer |
|---|---|
| an address that is used elsewhere | it moves, as in TS 23.501 §5.8.2.5.3; `--ethernet-pin-addresses` keeps it until it ages out, also one behind N6 |
| allowed MAC addresses (TS 29.244 §5.13.8) | when each uplink filter of a session has a source address; no other session can take one, unless it is allowed it too |
| who is in a VLAN | a session whose downlink filter names its VID, or that has learned an address in it; untagged frames are for all |
| UE to UE | on ("should", §5.8.2.5.3); off is for flooded frames too |
| limits for each session | 64 addresses, 10 moves a minute, 200 flooded frames a second |
| limits for N6 | 16384 addresses, after which frames are forwarded and not learned from; 2000 flooded frames a second |
| 01-80-C2-00-00-0X | dropped, as by any bridge (IEEE 802.1Q §8.6.3) |
| logs and metrics | no MAC addresses |

At the limit of a session only its own addresses are looked through for old ones, so that a UE
with random source addresses does not cost a look at the whole table.

## Not in this part

The reports (URR trigger MACAR, Ethernet Inactivity Timer), the SMF, and the UE of nextgsim. Not
planned: ARP and Neighbor Discovery proxying, and a change of the anchor (ETHAR).

## Mixed releases

An earlier upfd refuses the PDRs and does not set MACD. An earlier smfd refuses the session before
it asks the UPF. So nothing changes until both have it and it is configured.
