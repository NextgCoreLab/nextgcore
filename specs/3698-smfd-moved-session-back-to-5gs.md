# smfd: a session that moved to EPS goes back, and ends with its SGW-C (#3698, #3701)

## Problem

smfd counted only a session that began with a Create Session Request as one in EPS. For a PDU session
that had moved there from 5GS,

- a handover back to 5GS was refused with 404, so the UE lost the session and its address;
- a restart of the SGW-C, and a Create Session Request with the same EPS bearer identity, left the session
  behind: at the UPF, the PCF and the UDM.

A preparation that the MME repeated made a second SM context and a second uplink tunnel.

## Behaviour

- **In EPS.** The first Modify Bearer Request that the UPF accepts marks the session. The mark goes when
  the session is in 5GS again: at COMPLETED, or when its user plane is activated.
- **Way back** (TS 23.502 §4.11.1.2.2). The create of the AMF is answered with the SM context that the
  session has (TS 29.502 §5.2.2.2.3 NOTE 2), and with its PDU session ID, addresses and bearers. The N2
  information names the uplink tunnel that the session has in both systems, so nothing changes at
  the UPF before the execution, except for bearers activated in EPS: they get a QoS flow with the QFI
  of the EPS bearer identity. No new admission at the NSACF, no new registration at the UDM.
- **QoS flows without an EPS bearer** did not go to EPS. They are not offered to the target. At
  COMPLETED their PCC rules end and the PCF is told.
- **IPv6.** The UE is told its prefix again at COMPLETED, as after a move to EPS.
- **CANCELLED.** The session stays in EPS. The SM context belongs to the AMF from before again.
- **A repeated preparation** has the SM context and the tunnel of the first one, for every session.
- **A refusal of the target** keeps what is installed on record, so that CANCELLED removes it and a new
  preparation uses it. The record was lost before.
- **SGW-C restart, colliding Create Session Request.** The session is released with its SM context, as
  by the network: N4 session, address, policy association, UDM, and the AMF is told. A new connection
  does not wait for that.
- A UE can have two records, one by IMSI from EPS and one by SUPI from 5GS. Both are searched.

## Not here

- A PDN connection with IPv6 that began in EPS, and a preparation that nobody ends (next part of #3542).
- After a restart smfd does not know the SGW-C of such a session, and a loss of the UPF is told to the AMF
  only.
- amfd sends no `smContextStatusUri` at a move from EPS (#3747): the URI from before stays.

## Tests

`tests/moves_back_to_5gs.rs`: IPv4, IPv4v6 and IPv6, twice there and back; a cancelled and a refused
move, with a bearer activated in EPS; a flow without an EPS bearer; a PDN connection that began in EPS;
the end with the SGW-C. `packets_follow_a_session_to_eps_through_a_real_upf_3542` has the way back too.
