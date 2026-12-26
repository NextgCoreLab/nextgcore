# smfd, amfd: the EPS PDN connection of a session that moves to EPS (#2736)

When a UE moves to EPS over N26, the AMF asks the SMF for each session (SM Context Retrieve, TS
29.502 §5.2.2.6) and hands the answer to the MME.

## Before

`ueEpsPdnConnection` had a layout of its own. The AMF built a PDN Connection from it with the PGW-C
F-TEID 0.0.0.0 and an APN-AMBR of 0, so the MME could install the bearer but not reach the PGW-C.
`sNssai.sd` was a number. The request body was not read.

## Now

- `eps_transfer` in smfd builds the PDN Connection IE of TS 29.274 Table 7.3.6-2: the APN with its
  Operator Identifier, the address, the linked EBI, the F-TEID of the PGW-C, a bearer context for
  each EPS bearer (EBI, TFT, reserved SGW F-TEID, F-TEID of the PGW-U, QoS) and the APN-AMBR.
- amfd puts this IE into the Forward Relocation Request and the Context Response octet for octet
  (Table 7.3.6-3 NOTE 5). It leaves out one that has no linked EBI, PGW-C F-TEID or bearer.
- `notToTransferEbiList`: 403 `DEFAULT_EBI_NOT_TRANSFERRED` if it has the default bearer; another
  bearer in it is left out.
- `targetMmeCap`: an Ethernet or Unstructured session goes as an Ethernet or non-IP PDN connection
  if the MME takes that, else 403 `TARGET_MME_CAPABILITY`.
- 403 `TARGET_MME_CAPABILITY` also for a session that no MME could take: with required integrity
  protection, with a 5QI that has no QCI or a GBR default flow, or without an S5/S8 address or a
  user plane.
- The container is empty if the session has no EPS bearer ID or the AMF asked for another type.
- `sd` has six hex digits, and is absent if there is none.

## Decisions

- TS 29.502 §6.1.6.3.2 has the container encode the IE, so smfd sends it with its header. Both
  NFs also read the value without the header, which amfd sends in the other direction.
- The PGW-U F-TEID of the default bearer is the N3 tunnel of the UPF: it takes packets without a
  QFI as well.
- The old layout is not read any more. smfd and amfd have to be updated together, amfd first:
  - A new amfd with an old smfd leaves the session out of the transfer, so it stays in 5GS.
  - An old amfd with a new smfd takes the first octet of the container for the length of the APN.
    The MME gets a PDN connection with a wrong APN and, as before, without the address of the
    PGW-C, so the session does not work in EPS.
- `smf.gtpc.server` has to be set to an address that the SGW reaches.

## Tests

- smfd `tests/eps_transfer.rs`: the octets written by hand, both EBI cases through the router,
  each refusal, the PDN types, a dedicated bearer.
- amfd: a stand-in SMF answers with hand-made octets, which are in the Forward Relocation Request.
- nextgcore-gtp: the container with and without header, cut off, and with more behind it.
- verify-smf, case `eps-move`.
