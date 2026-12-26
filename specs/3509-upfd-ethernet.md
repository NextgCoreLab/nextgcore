# upfd: Ethernet PDU sessions (#3509)

The SMF refuses Ethernet PDU sessions, and upfd refused each PDR with an Ethernet Packet Filter.
The first part is the forwarding and the second the reports of MAC addresses, both in upfd alone and
off by default. Then smfd uses both, which closes the issue.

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

## Reports of MAC addresses (TS 29.244 §5.13.5)

A URR with MACAR on an uplink PDR. Nothing is queued: the URR check of each second compares the
addresses that the switch has behind the session with those that the SMF was told
(`mac_reports.rs`), and the difference is the report. So one second is what the UPF "can defer" to
have several addresses in one report, a full queue loses nothing, and a report that was refused or
not answered only changes back what the SMF was told.

| question | answer |
|---|---|
| when is an address removed | when it was not used for longer than the Ethernet Inactivity Timer, as in the text; so not at once when it moves to another session, and never without the timer |
| the timer is longer than the ageing of the switch | the last use is kept here too, so the timer holds |
| a timer of 0 or 1 s | none; 2 s, as the check runs each second |
| how many addresses are remembered | four times the limit for a session, then the one that is not used for the longest time goes: reported as removed with the timer, else without a report |
| size | at most 64 addresses in a report, one list for each VLAN |
| lost or refused | again after 10 s; not for the causes 66 to 69 and 76, which would come again |
| a URR that does not measure volume | no Volume Measurement in its reports |
| a query, or the final report of a removed URR | usage alone; what is new comes with the next check, and after the removal not at all |
| VLAN tags | the VID; PCP and DEI are those of a frame, not of an address |

## Not in these parts

The SMF, and the UE of nextgsim. Not planned: ARP and Neighbor Discovery proxying (#3554), and a
change of the anchor (ETHAR).

## Mixed releases

An earlier upfd refuses the PDRs and does not set MACD. An earlier smfd refuses the session before
it asks the UPF. So nothing changes until both have it and it is configured.
