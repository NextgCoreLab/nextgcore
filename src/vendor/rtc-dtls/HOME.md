# rtc-dtls 0.21.5, patched (nextgcore #2688)

DTLS 1.2 for N2 (`nextgcore-sctp`, feature `dtls`). This directory is the only copy: nextgsim takes
`nextgcore-sctp` from here by git rev and gets this crate with it.

| | |
|---|---|
| Crate | https://crates.io/crates/rtc-dtls/0.21.5 |
| SHA-256 of `rtc-dtls-0.21.5.crate` | `4435dc4ec580ec5faa26bd987deb1fbf60d8f77a4eaed4c12de385751ea796e9` |
| Repository | https://github.com/webrtc-rs/rtc, `rtc-dtls/` at `02962d805c232a65ea472dc2007af8bc595dd865` |
| Licence | MIT or Apache-2.0; the two texts come from the root of that repository |

`rtc-crypto` and `rtc-shared`, of the same release, come from crates.io without changes.

## Patches

RFC 6083 needs the first three. The second and the third are switches of `ConfigBuilder`, off by
default.

1. **Exporter** (`src/state.rs`): `export_keying_material` works as soon as the master secret
   exists. Upstream waits for the own ChangeCipherSpec. The server needs the key before that,
   because the client's Finished comes under it (RFC 6083 section 4.8).
2. **`without_replay_protection()`** (`src/config.rs`, `src/conn/mod.rs`): no replay check. RFC 6083
   section 3.3 forbids one. SCTP orders within a stream only, so with a window a message that
   waited for a lost packet would be dropped.
3. **`fail_on_discard()`** (`src/config.rs`, `src/conn/mod.rs`, `src/fragment_buffer/mod.rs`): a
   record or a handshake fragment that upstream drops without a word is an error of
   `Endpoint::read`, for example one that does not decrypt. Over UDP the silence is right. SCTP
   with SCTP-AUTH loses, repeats and forges nothing, so the record is a fault of the peer. No alert
   is sent for it. A handshake record after the handshake is such an error too.
4. **Feature `state-serialization`**, off by default (`Cargo.toml`, `src/state.rs`): only it brings
   `State::marshal_binary`, `State::unmarshal_binary` and the crate `rkyv`. Nobody here writes the
   keys of a session to octets, and `rkyv` implements `PartialEq` for types of `std`, which stops
   other crates of the workspace from compiling (`assert_eq!(list, vec![])`).
5. **Log level** (`src/conn/mod.rs`, `src/handshake/handshake_message_{client,server}_hello.rs`):
   lines that a peer causes with what it sends are `debug`, upstream has them as `warn`. One
   ClientHello can have thousands of unknown extensions, each with a line, before the peer has
   shown a certificate. `nextgcore-sctp` logs the end of a handshake itself.

Tests in `libs/nextgcore-sctp/src/dtls_tests.rs` that fail without a patch:

| Patch | Test |
|---|---|
| 1 | `keys_change_around_the_change_cipher_spec` |
| 2 | `records_are_taken_in_any_order` |
| 3 | `a_record_that_does_not_decrypt_ends_the_open_session`, `an_open_session_takes_nothing_of_the_old_epoch` |
| 4 | `comparing_types_of_std_needs_no_annotation` (does not compile) |
| 5 | `a_peer_cannot_fill_the_log` |

## Taking a new release

1. Read upstream's changes since this release, and whether they make a patch superfluous.
2. Save the patches: compare with the crate of the release above. Outside `src/` only `Cargo.toml`
   differs, and this file and the licence texts are added.

   ```
   curl -LO https://static.crates.io/crates/rtc-dtls/rtc-dtls-0.21.5.crate
   shasum -a 256 rtc-dtls-0.21.5.crate && tar xf rtc-dtls-0.21.5.crate
   diff -ru rtc-dtls-0.21.5 src/vendor/rtc-dtls > rtc-dtls.patch
   ```

3. Download the new `.crate` file, compare its SHA-256 with the one crates.io shows, and replace the
   files here with its content. Keep this file and the licence texts.
4. Apply the patch, correct the table above, and set `rtc-crypto` and `rtc-shared` in
   `libs/nextgcore-sctp/Cargo.toml` to the same release.
5. `src/Cargo.lock` changes too.
6. Run the crate's own tests and lints; it is no member of the workspace, and CI does not run them:

   ```
   cargo test --manifest-path src/vendor/rtc-dtls/Cargo.toml
   cargo clippy --manifest-path src/vendor/rtc-dtls/Cargo.toml --lib --tests -- -D warnings
   cd src && cargo test -p nextgcore-sctp --features dtls
   ```

7. Do a handshake with OpenSSL in both roles. It has to be built with `enable-sctp`.
