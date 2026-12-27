# The idle move from 5GS to EPS follows TS 33.501 §8.5.2 and §8.6.1

An idle UE that moves to EPS over N26 sends a TRACKING AREA UPDATE REQUEST, protected with its 5G NAS
security context. This is what each side does with it now.

## MME

- The Context Request has the TAU REQUEST as the UE sent it: with the security header, the NAS-MAC and
  the sequence number (§8.5.2 step 3).
- The NAS keys are derived from K_ASME' with the algorithms of the MM Context before anything is sent
  to the UE, so the TAU ACCEPT is protected with the mapped context (§8.5.2 steps 6 and 11).
- "UE validated" (MSV) stays clear: this MME has no 5G context to validate the message with.

## AMF

- `eps_request::verify` checks the message as a 5G NAS message over 3GPP access (§8.5.2 step 4):
  security header type 1, the message type that the Complete Request Message type says, the eKSI value
  against the ngKSI of the context, the uplink NAS COUNT estimated from the sequence number and greater
  than the stored one, and the MAC with NAS connection identifier 1.
- The COUNT is stored in the pool under its lock, so one COUNT passes once. K_ASME' and the uplink COUNT
  of the MM Context are of that COUNT (§8.6.1).
- Anything else is answered "User authentication failed" (TS 29.274 §7.3.6), and changes nothing. The
  MME then rejects the TAU with EMM cause #9, and the UE attaches.
- MSV does not replace the check. K_ASME' needs the COUNT of a verified message, and an MME cannot
  validate a message that is protected with a 5G context.
- 5G-IA0 (unauthenticated emergency service): there is nothing to verify, so the context stays; the UE
  attaches for its emergency service.
- An ATTACH REQUEST (§8.5.3) passes the same check. `mmed` sends no Context Request for one: it
  identifies and authenticates the UE.
- The eKSI of the MM Context, idle and connected mode, is the ngKSI that the AMF gave the context.
- A UE of a PLMN with a two-digit MNC is found by its mapped GUTI: the digit that is not there was
  0xF on one side of the comparison and 0 on the other.

## Not here

- The AMF does not send the Selected EPS NAS security algorithms in the SECURITY MODE COMMAND
  (TS 24.501 §8.2.25, TS 33.501 §6.7.2): #3717.
- The MME does not run a NAS security mode control when it prefers another algorithm (§8.5.2 step 7).

## Tests

- `eps_request_tests` (amfd): a message protected by other programs (HMAC-SHA-256, AES-CMAC); one test
  for each refusal.
- `move_to_eps_tests` (amfd): the Context Request over a socket, with MSV set; refusals carry the cause
  only.
- `move_from_5gs_tests` (mmed): the UE's keys, this MME and the real AMF, from the TAU REQUEST to the
  MAC of the TAU ACCEPT; a changed message and a repeated one are refused.

`mmed` and `amfd` are updated together where N26 is on.
