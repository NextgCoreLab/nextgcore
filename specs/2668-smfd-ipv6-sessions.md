# smfd: IPv6 and IPv4v6 PDU sessions (#2668, second part, and #3052)

smfd refused IPv6 with cause #50 and gave IPv4 to a UE that asked for IPv4v6. Now a DNN can
have both. The first part (`2668-upfd-cp-function-tunnel.md`) gave upfd the tunnel to the SMF
that this needs. Ethernet is #3509.

## Off by default

`smf.pdu_session_types` names the types of a DNN and slice. Without an entry: IPv4 only, as
before, with no socket on port 2152 and no probe. The subscription narrows it (TS 23.501
§5.8.2.2.1). The shipped files stay as they are.

## The type

Two different things keep a UE from an IP version:

- **Its DNN or subscription does not have it.** That lasts. An IPv4v6 request gets the other one
  with cause #50 or #51 in the accept (TS 24.501 §6.4.1.3); a request for it alone is refused
  with that cause. The UE does not ask again until it is switched off (§6.4.1.4.3).
- **It is not there now:** no free prefix, no UPF with a tunnel, no free IPv4 address. An IPv4v6
  request gets the other one without a cause, so the UE may ask for the missing one later, in a
  session of its own. A request for it alone is refused with #26 and a back-off timer of 30 to
  62 s, at random. The timer holds the UE back from the whole DNN, so it is short.

The subscription is looked at first: what it does not allow is a limit, whether the UPF has the
tunnel or not.

Each shortage is counted (`smf_session_ip_shortages_total{reason}`) and logged. An IPv4 request
without a free address keeps the 10 minutes it had.

A UE that takes its session over gets no cause either if both versions are allowed.

## The prefix

- A /64 for each session from the IPv6 subnets of `smf.session`, by the same rules as IPv4.
- It rests for 10 minutes after the UPF has confirmed the deletion, so that what is still on
  its way to the old UE does not reach a new one.
- Prefixes in use and at rest are in the state file.
- A UPF that is lost confirms nothing, and may forward for the old sessions until it deletes
  them with its next association. So the prefixes of its sessions, and of deletions it had not
  confirmed, are held until then (`Pending::away`), and rest from then on. IPv4 addresses are
  freed at once, as before.

## The router

The SMF is the UE's router (TS 23.501 §5.8.2.2.3). Each session with IPv6 has at the UPF

- a PDR for what the UE sends to its router, with a FAR to the SMF's TEID (N4-u);
- a PDR for what the SMF sends, with the downlink FAR of the session. So a path switch, a
  handover, a release of the AN and a service request change both at once.

The SMF advertises the prefix when the user plane is activated, and answers Router and
Neighbor Solicitations. An idle UE is sent nothing. There is no DHCPv6.

The socket drops what has a TEID it did not give out, does not come from the UPF of that TEID,
or is malformed. The UPF limits each session to 20 packets at once and 10 a second.

## The probe

An older upfd accepts the new rules and does the wrong thing, and no feature bit tells. So the
SMF tries it: a PFCP session of its own with one PDR from the CP-function and a FAR back to it,
and a G-PDU with a random value that must come back on the TEID it was sent for, from that UPF.

- After each new association, so also after a restart of the UPF, and not in an establishment.
- 5 tries, 1 s apart; while the answer is no, again every 60 s. Not known yet counts as no.
- The session is deleted in every case and is in no count, report or state file.
- `smf_upf_cp_tunnel_works{upf}` and one log line per change.

A session with IPv6 gets the UPF that every session gets, if that one has the tunnel. Where the
UPF is chosen from a pool (`compute-aware-upf`), it is chosen from those that have it.

## The other NFs (#3052)

| Peer | Member |
|---|---|
| PCF, SM policy create | `ipv6AddressPrefix`, with /64 (TS 29.512) |
| UPF, PDI | UE IP Address with V6, the prefix with a zero interface ID (TS 29.244 §8.2.62) |
| EASDF | `ueIpv6Prefix`; its `easdfIpv6Addr` is the UE's first IPv6 DNS server (TS 29.556) |

bsfd, pcfd and easdfd took the prefix already; the EASDF looks a query up by its /64.
The event exposure of smfd has no UE address, for IPv4 either.

## Mixed releases

- Old upfd: IPv6 is refused with #26 and a short timer, IPv4v6 becomes IPv4 without a cause.
- Old smfd, new upfd: as before.
- An old smfd ignores the prefixes in the state file, resting ones and those that wait for a UPF
  too, and drops them at its next write. After a new upgrade their rest is forgotten. Release
  the sessions with IPv6 before a downgrade.

## Left out

- A session with IPv6 gets no EPS bearer identity and stays in 5GS.
- upfd sets up the route of the IPv4 subnet only; that of the IPv6 one is the operator's.

## Tests

`tests/cp_tunnel.rs`, `tests/ipv6_sessions.rs`, `tests/ipv6_pools.rs`, `tests/ndp.rs` and
`tests/session_types.rs` in `src/bins/nextgcore-smfd/src`. On Linux one of them runs a real
upfd with packets both ways and a path switch. `ipv6` in verify-smf does it on a cluster.
