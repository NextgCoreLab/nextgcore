# #3703: a UE that moves from 5GS to EPS in idle mode has a user plane

TS 23.502 §4.11.1.3.2 steps 7 to 14 are TS 23.401 §5.3.3.1 steps 6 to 12, a TAU with a change of the
Serving GW. The MME took the context over from the AMF and accepted the TAU, but no Serving GW knew
the sessions, and the PGW-C (smfd) never heard of a new downlink.

## mmed as a library

`src/lib.rs` has the modules, `src/main.rs` is the program around them, as in sgwcd and amfd. Tests
of smfd can then drive the real handlers. No behaviour changes.

## sgwcd: a PDN connection that exists

- A Create Session Request with the Operation Indication (TS 29.274 Table 7.2.1-1) and the F-TEIDs of
  the PDN GW is one for a connection that exists. The order: the rules of all bearers at the SGW-U, the
  Modify Bearer Request at the PDN GW, the response to the MME.
- The PDN GW is reached at the address of its F-TEID. The configured one is used if it is the same, so
  that its port counts.
- A connection that fails on the way is deleted at the PDN GW. A dedicated bearer that the PDN GW
  refuses is removed alone, at the SGW-U too.

## mmed: the TAU waits for the Serving GW

- Each PDN connection goes to the Serving GW with all its bearers. One without an F-TEID of its PDN GW
  counts as failed; no address is guessed.
- The TAU ACCEPT waits for the answers, at most 10 s after the TAU REQUEST (T3430 is 15 s). A repeated
  TAU REQUEST starts nothing new.
- What has no answer then, or is accepted without the default bearer, is given up. The same when the UE
  detaches. When the S1 connection is lost, all connections of the move are deleted: the UE did not hear
  that it is in EPS.
- An answer that comes when nobody waits is a connection that nobody has, and is deleted at both
  gateways. A new PDN connection of the UE waits for that.
- An attach, another PDN connection and an S1 handover are as before.

## Rates

The contexts of mmed have bit/s, GTPv2-C has kbit/s (TS 29.274 §8.15). The Bearer QoS IE had the number
of bit/s. This was so for every bearer, not only after a move, and is a commit of its own.

## smfd as the PGW-C

- Each bearer of a Modify Bearer Request has its own answer (Table 7.2.8-2).
- The downlink of a dedicated bearer still uses the tunnel of the default bearer. FARs of their own come
  with part 4 of #3542.

## A handover from 5GS

mmed answered "accepted" without a HANDOVER REQUEST to the eNB. It now refuses the Forward Relocation
Request with "Relocation failure" until #3706, so that the UE stays in 5GS.

## Tests

- `moved_ue_tests` (mmed), `moved_session` tests (sgwcd), `moves_to_eps` and `moves_through_the_epc`
  (smfd). The last one runs the handlers of mmed, sgwcd and smfd in one process: after the move the
  downlink TEID at the UPF is the one of the SGW-U.

Update `sgwcd` before `mmed`.
