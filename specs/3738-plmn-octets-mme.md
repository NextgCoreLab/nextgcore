# #3738: the two digit orders of a PLMN, part 2 (MME)

Part 1 is in `3738-plmn-octets.md`. The MME used the order of NAS and GTP-C on S1 and SBc too.

- `PlmnId` of the MME has the same four functions as the one of the AMF. The copies in the S1AP,
  S11, N26, EMM and S6a files are gone.
- S1AP and SBc-AP have the order of TS 36.413 §9.2.3.8. TS 29.168 says `TBCD-STRING` and no more;
  its ASN.1 repeats the one of S1AP, so it is taken to have the same order.
- NAS (TS 24.301), S11 and N26 (TS 29.274) and Visited-PLMN-Id (TS 29.272 §7.3.9) keep theirs.
- The gNB of a HANDOVER REQUIRED goes to the AMF in a Target Identification. Its PLMN goes through
  the digits. A PLMN Identity that holds no PLMN makes the target malformed.
- The GTP library had three PLMN coders with a wrong order for every PLMN, and User Location
  Information types around them. Nothing used them; they are deleted, as is
  `PlmnId::from_bytes` of the NSSF.
