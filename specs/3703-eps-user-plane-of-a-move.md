# #3703: a UE that moves from 5GS to EPS in idle mode has a user plane

TS 23.502 §4.11.1.3.2 steps 7 to 14 are TS 23.401 §5.3.3.1 steps 6 to 12, a TAU with a change of the
Serving GW. The MME took the context over from the AMF and accepted the TAU, but no Serving GW knew
the sessions, and the PGW-C (smfd) never heard of a new downlink.

## mmed as a library

`src/lib.rs` has the modules, `src/main.rs` is the program around them, as in sgwcd and amfd. Tests
of smfd can then drive the real handlers. No behaviour changes.
