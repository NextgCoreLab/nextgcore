# #3738: the two digit orders of a PLMN, part 1 (AMF, LMF, MB-SMF)

With a 3-digit MNC the PLMN has two octet forms. 310/410 is `13 40 01` in the PLMN Identity of
NGAP, S1AP and NRPPa (TS 38.413 §9.3.3.5, TS 36.413 §9.2.3.8), and `13 00 14` in NAS, GTP-C,
Diameter and a TMGI (TS 24.501 §9.11.3.4, TS 29.274, TS 24.008 §10.5.6.13). The AMF, the LMF and
the MB-SMF used the second one on NG and NRPPa too.

- `nextgcore_core::plmn::PlmnDigits` has one function for each order and direction:
  `to_ran_octets`, `from_ran_octets`, `to_nas_octets`, `from_nas_octets`. The types of the AMF and
  of the NAS library have the same names; there is no plain `encode` or `decode`.
- Where octets change the interface they go through the digits: the target eNB of a handover to
  EPS (NGAP to GTP-C), and the tracking areas of a multicast group paging (TMGI to NGAP).
- The TMGI inside NGAP keeps the order of TS 24.008.
- Octets that hold no PLMN are read as digits that no PLMN has. The filler in the place of MNC
  digit 3 is such a case; it is not read as a 2-digit MNC.
- The stored UE contexts of the AMF have digits, not octets: nothing to convert.
- In `lmf.positioning.cells` an operator may have written an NR-CGI in hexadecimal. The manual
  says which order it has.

A 2-digit MNC has the same octets in both orders. The MME and the simulator follow in their own
changes.
