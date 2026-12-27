# amfd: the EPS NAS algorithms for a UE with S1 mode (#3717)

## Problem

With N26 the AMF selects the EPS NAS algorithms of a UE, tells it in a SECURITY MODE COMMAND and stores
them (TS 33.501 §6.7.2). The AMF did not: the UE got none, and the MME got the numbers of the 5GS
algorithms, whatever the UE supports in EPS.

## Behaviour

- **Who.** N26 is on, the UE has the S1 mode bit, and its S1 UE network capability came in a message that it
  protected. Otherwise the messages are as before.
- **Selection.** From the EPS capability of the UE, in the order of `security.integrity_order` and
  `security.ciphering_order`. EIA0 is for the unauthenticated emergency UE only, which gets EIA0 and
  EEA0. A UE without an EIA in common gets none, with a warning, and its registration goes on.
- **Message.** Selected EPS NAS security algorithms (0x57) and Replayed S1 UE security capabilities (0x19),
  always both. The second has the octets of the UE.
- **One control or two.** S1 mode and the capability are not cleartext IEs (TS 24.501 §4.4.6). When the
  request was read whole under a security context, the first command has the IEs. At a first registration
  they come with the SECURITY MODE COMPLETE, and another control follows (§5.4.2.4). It is under the same
  keys, so both NAS COUNTs go on. An update under the current context of a UE that was not told yet starts
  one too (§5.4.2.2), but not for disaster roaming.
- **K_gNB.** From the uplink NAS COUNT of the most recent SECURITY MODE COMPLETE (TS 33.501 §6.8.1.1.2.2).
  A gNB that has AS security gets one new key, after the last control.
- **Answers.** The UE answers each copy of a command. As many answers to the first command as it had
  retransmissions are discarded in the second control. The command for the algorithms asks for nothing, so
  its answer has no optional IE.
- **Failure.** A SECURITY MODE REJECT or the last expiry of T3560 ends the registration (§5.4.2.5, §5.4.2.7).
  The security context stays in use and nothing is stored.
- **The pause after it.** For one hour the subscriber gets no second control, so that its registrations do
  not all end the same way. The first unanswered T3560 counts already: T3510 of the UE (15 s) runs out
  before the last one (30 s). A first command that is due anyway has the algorithms still; when the UE
  rejects that one, or does not answer it either, it goes without them too. A retransmission is the same
  message as the first. Any answer to a command with the algorithms ends the pause: also one to a
  retransmission, and one that comes when the control was ended already. The last has no other effect: it
  is checked under the security context in use, and what it contains is not read. At most 4096 subscribers are kept, the oldest go first, and only an
  authenticated UE sets it.
- **Other requests.** A REGISTRATION REQUEST or a SERVICE REQUEST ends the second control (§5.4.2.7 c).
- **Kept and given on.** The algorithms are in the stored UE context and in the UE context for another AMF
  (`epsNasSecurityMode`, `s1UeNetworkCapability`, TS 29.518). A record without them is of a UE that was
  not told. After a move from EPS they are those that the MME used (TS 33.501 §8.4.2).
- **To the MME.** The Context Response and the Forward Relocation Request have the stored algorithms, and
  the EPS capability with its UMTS octets. For a UE that was not told they are as before.

## Tests

- `ngap_path/tests/eps_algorithms_tests.rs`: one and two controls with the COUNTs and the K_gNB, late and
  repeated answers, UEs that need none, reject and silence, updates, colliding requests, both messages to
  the MME, the stored record.
- `ngap_path/eps_algorithms_tests.rs`: selection, replayed octets, the memory of refusals.
- `namf_server.rs`: the transfer to another AMF. `libs/nextgcore-nas/tests/tv_ies.rs`: the octets.
