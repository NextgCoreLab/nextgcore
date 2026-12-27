# ngap-17.9.asn provenance

| field | value |
|---|---|
| specification | 3GPP TS 38.413 (NGAP), Release 17, V17.9.0 |
| copied from | `NextgCoreLab/nextgsim` `tools/ngap-17.9.asn` at `67a0d792b5b3990258ca0b3d7517dfdc17359e41` |
| upstream history | added in nextgsim `77f4b04` (2026-01-04); no later commit touches it -- still byte-identical at `2f27979f178fc68ab47f2d7f19c9d4733555f561`, the nextgsim rev the compiler was pinned to from nextgsim #253 / PR #256 until the compiler moved to NextgCoreLab/asn1-codegen v0.1.0 (`6d75c49`, its own repository; the schema itself stays here) (previously `f2d8a59`, before that `f545a28`, before that `aa3dc2b`, before that `fbc8284`, before that `6b97b4b`, before that `20495c0`, before that `67a0d79`) |
| lines | 12,004 |
| sha256 | `cac6d7255af905913fb84cf8983ff60d945b5be3afbcb4b1aad46834baa534fd` |

Copied byte for byte. Do not edit it here. It must stay identical to the module
nextgsim generates from, so that both repos compile one schema with one compiler
(see the dependency comment in the workspace `src/Cargo.toml`).

**What is not known.** The release comes from the file name. nextgsim does not
record how the module was extracted from the specification. If the file is ever
re-extracted, for example to move to a later release, use nextgsim #45's method:
take the ASN.1 from the `PL` paragraphs of the `.docx`, not from the flattened
`.txt`. In the `.txt`, wrapped comment tails survive as bare identifiers, and the
compiler's `parse_object_set` then loops forever. Record the source document, its
version and the extraction command here when you do.

# ngap-18-broadcast-transport.asn provenance

| field | value |
|---|---|
| specification | 3GPP TS 38.413 (NGAP), V19.3.0, modules `NGAP-IEs`, `NGAP-PDU-Contents` and `NGAP-Constants` |
| content | `BroadcastTransportFailureTransfer`, `BroadcastTransportRequestTransfer`, `BroadcastTransportResponseTransfer` and their extension sets; `BroadcastSessionTransportRequest`, `BroadcastSessionTransportResponse`, `BroadcastSessionTransportFailure`, their IE sets, the three IE ids and the procedure code |

Release 18 added these transfers and messages, so the Release 17 module does not
have them, and its `NGAP-PDU` does not have the procedure:
`src/broadcast_transport.rs` and `src/later_procedure.rs` make and read the PDU around the messages. They were copied by hand from the text of the
specification; the comments are not kept. The module name is ours: the file
imports what it uses from `ngap-17.9.asn`, which stays unchanged. Delete this file
when the full module moves to Release 18 or later.

# ngap-18-ng-removal.asn provenance

| field | value |
|---|---|
| specification | 3GPP TS 38.413 (NGAP), V19.3.0, modules `NGAP-PDU-Contents` and `NGAP-Constants` |
| content | `NGRemovalRequest`, `NGRemovalResponse`, `NGRemovalFailure`, their IE sets, and the procedure code |

As the file above: Release 18 added the procedure (§8.7.9), the text was copied by
hand, the module name is ours, `src/ng_removal.rs` has the PDUs, and the file goes when
the full module moves to Release 18 or later.
