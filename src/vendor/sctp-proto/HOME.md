# Where this crate lives (nextgcore #467)

This directory is the single home of sctp-proto 0.6.0 with the PPID patch
recorded in `NEXTGSIM-PATCH.md`. Every file except this one is byte-identical to
nextgsim's `vendor/sctp-proto` at NextgCoreLab/nextgsim#224, where the patch was
first made (#220). The file name `NEXTGSIM-PATCH.md` is kept unchanged because
the patched source cites it.

nextgcore uses it through `[patch.crates-io]` in `src/Cargo.toml`. nextgsim
already consumes `nextgcore-sctp` from nextgcore by git rev (#205) and should take
this crate the same way, dropping its own copy: two copies of one patch drift,
which is the problem #205 exists to prevent.

To change the patch, change it here and record it in `NEXTGSIM-PATCH.md`.

## Second patch (nextgcore #813)

Two changes in `src/association/mod.rs`, both about stream counts:

- `Association::max_num_outbound_streams()`, a read-only getter for the
  negotiated outbound-stream count. amfd needs it to put UE-associated NGAP on a
  stream the peer accepts (TS 38.412 §7).
- `handle_init` / `handle_init_ack` bound this endpoint's outbound streams by the
  peer's MIS and its inbound streams by the peer's OS (RFC 9260 §5.1.1).
  Upstream compared inbound with inbound and outbound with outbound, so the
  "negotiated" outbound count was the peer's OS, which can exceed the streams
  the peer accepts. The upstream unit test `test_assoc_handle_init` is updated to
  the RFC values.

No wire octet changes except the counts advertised in an INIT ACK, which are now
the RFC ones. Since this patch the crate is no longer byte-identical to
nextgsim's copy; the PPID patch is unchanged.

## Third patch (nextgcore #2673)

An association that ends is noticed, reported and released.

Off by default, set in `TransportConfig`:

- `with_heartbeat_interval_ms`: HEARTBEAT on an idle association (RFC 9260 §8.3).
  A HEARTBEAT ACK counts only if it returns the random value of the outstanding
  HEARTBEAT.
- `with_max_association_retransmits`: Association.Max.Retrans for unanswered
  retransmissions and HEARTBEATs (§8.1), SHUTDOWN and SHUTDOWN ACK (§9.2).

For every user of the crate:

- A HEARTBEAT ACK is parsed. Upstream dropped the packet it was in.
- Every end gives one `Event::AssociationLost` with its reason, except a call of
  `close()`, and one `Drained` for the endpoint. Upstream reported only a failed
  handshake, and queued `Drained` when `shutdown()` was called, before the end.
- The side that starts a SHUTDOWN closes after its SHUTDOWN COMPLETE (§9.2).
- An ERROR chunk is logged and ends nothing, except a "Stale Cookie" during the
  handshake it answers (§3.3.10, §5.2.6).
- `Endpoint::num_associations()`.

## Fourth patch: lengths

- Each chunk and parameter parser checks the length of its own chunk or parameter against
  the fields it reads (RFC 9260 sections 3.2 and 3.3); the bytes that follow do not count.
  A shorter one is an error.
- An endpoint without a server configuration ignores an INIT.
- TSNs and request sequence numbers wrap around (section 1.6), a FORWARD TSN moves the
  cumulative TSN in one step (RFC 3758 section 3.6), and the queues sort serial numbers by
  their distance from the first one.

`src/malformed_test.rs` has the tests. Of what the crate sends,
only the gap blocks of a SACK change, when the TSN wraps around between them.

## Fifth patch: stateless handshake (nextgcore #2674)

- The endpoint answers an INIT itself, with an INIT ACK, and keeps nothing (RFC 9260 section
  5.1.3). Upstream made an `Association` for each INIT and gave an INIT to a live association
  whose local tag equalled its Initiate Tag. The packets to send come from
  `Endpoint::poll_transmit()`, which the owner must call after each `Endpoint::handle()`.
- `src/endpoint/cookie.rs` is the State Cookie: what the association needs, the time, and an
  HMAC-SHA-256 over both and the peer's address. The key is random and changes hourly. A cookie
  is valid for 60 s; an older one is answered with a "Stale Cookie" ERROR.
- `DatagramEvent::NewAssociation` comes with the COOKIE ECHO. The association is established
  then, and the DATA in the same packet is delivered.
- A repeated COOKIE ECHO of a live association gets a COOKIE ACK again (section 5.2.4 D). A
  peer that restarted gets a new association whose `replaces()` names its old one: the owner
  closes that first (A). A late cookie is dropped (C). Case B needs both sides to connect to
  each other from the same ports and is not handled. For a restart in SHUTDOWN-ACK-SENT the
  RFC has the endpoint repeat its SHUTDOWN ACK; here the new association is set up.
- `ServerConfig::with_concurrent_associations` is enforced at the COOKIE ECHO, with an ABORT,
  "Out of Resource". `Endpoint::num_refused()` counts them. Upstream never read the setting. Its
  default is still 100,000. At the limit the association that the owner named with
  `Endpoint::set_yielding()` ends for the new one, whose `replaces()` names it;
  `Association::num_unanswered()` tells the owner which peers are silent.
- New dependencies: `hmac` and `sha2`, which nextgcore uses already.

`src/endpoint/handshake_test.rs` has the tests. Upstream's `test_assoc_handle_init` is replaced
by `an_accepted_association_has_what_the_cookie_says`.

## Sixth patch: a limit for received data

- An association stores at most twice `max_receive_buffer_size`, counted as the user data plus
  256 bytes for each chunk (`Held`, `CHUNK_COST`).
- The window closes at three quarters of that, or when the user data reaches
  `max_receive_buffer_size`. It is given in user data for chunks of the size received so far. When
  the application reads, a SACK tells the peer that a closed window is open again.
- The last quarter is for chunks missing before the highest TSN received. When it is used up, the
  chunk is dropped if a message can be read. If none can, the highest TSNs are taken back for the
  lower one (RFC 9260 section 6.2), never the next one in sequence. If there is none to take back
  for that one, the association ends with an ABORT, "Out of Resource", and
  `AssociationError::OutOfRoom`.
- The sender keeps a chunk until the cumulative TSN covers it, and sends it again if a SACK does not
  report it any more (section 6.2.1 D iv). Upstream dropped the data at the first gap block, and
  the association stalled. Such a chunk is in flight again and waits for T3 or fast retransmit. What
  is kept has the same limit as received data. A TSN counts once for the congestion window, the
  round trip time and the error counter, however often a gap block reports it.
- T3 that is due stays due until `handle_timeout` runs. A packet handled first does not start it
  anew.
- TSNs more than 65,535 after the cumulative one are dropped: a gap block cannot report them. A
  SACK has as many gap blocks as fit in one packet. `ReceivedTsns` holds a bit for each TSN.
- DATA without user data ends the association with an ABORT, "No User Data" (section 6.2). DATA on a
  stream at or above the negotiated number is acknowledged, answered with an ERROR, "Invalid Stream
  Identifier", once for a packet, and discarded (section 6.5).
- Stream reset (RFC 6525): one request is outstanding in each direction, and requests are numbered
  one after the other. "In progress" is no final answer.
- A FORWARD TSN drops the fragments of ordered and of unordered messages in every stream. Upstream
  chose by how this side sends on it. A message that can be read because of it is announced.

`src/receive_limit_test.rs` has the tests; one measures what a stored chunk takes.

## Seventh patch: what waits to be sent

`Association::waiting()` tells the owner how much waits to be sent for the first time, and whether
that moves. `Association::give_up()` ends the association with an ABORT, "Out of Resource", and
`AssociationError::NotReading`. The crate itself sets no limit.
