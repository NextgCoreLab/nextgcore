# smfd: a session from 5GS in EPS (#3700)

## Problem

The SMF keeps the UPF's SEID of a 5GS session apart from the session, and the S5/S8 procedures read it
from the session, where it was 0. For a session that moved to EPS the UPF refused the new downlink, and
the SGW-C was told "Request accepted" all the same. At the end of the PDN connection the UPF kept its
session, and the SMF its SM context, for good.

## Behaviour

- **SEID.** The first Modify Bearer Request takes the UPF's SEID over into the session.
- **A downlink that does not move.** The UPF refuses it, or does not answer: the Modify Bearer Response has
  cause 72 (System failure), since the handling of the default bearer failed (TS 29.274 §7.2.8). Nothing
  is stored, and the SGW-C can ask again. This holds for PDN connections that began in EPS too.
- **End in EPS.** A Delete Session Request releases the SM context like any other: the N4 session, the
  address, the policy association and the registration at the UDM. The AMF is told RELEASED. The SGW-C has
  its answer before that is done.
- **A new session with the same ID** can be there before the old one has ended everywhere, since the UE
  can be back in 5GS. Then the SMF sends no RELEASED if both have the same `smContextStatusUri`, does
  not deregister at the UDM, and keeps the EPS bearer identity if the AMF gave it to the new session. A
  session that is still being created is waited for, for at most 15 s. This holds for every release
  that the network starts.
- **An AMF that has dropped the UE.** RELEASED and the return of the identity are sent once,
  whatever the answer. Each has at most 2 s to connect and 3 s for the answer.

## Not here

- A restart of the SGW-C, a Create Session Request that collides with such a session (#3701), and the way
  back to 5GS (#3698): `3698-smfd-moved-session-back-to-5gs.md`.
- mmed and sgwcd (#3703).

## Tests

`tests/moves_to_eps.rs`: the SEID; a refused downlink; the end in EPS, also with a new session of the same
ID, and with an AMF that answers 404 or nothing.
