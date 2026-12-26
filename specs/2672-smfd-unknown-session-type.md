# smfd: 5GSM cause #28 for a PDU session type that a DNN does not have (#2672)

An Ethernet or Unstructured session was refused with #50, "PDU session type IPv4 only allowed",
or with #51 where the DNN has IPv6 alone. TS 24.501 §6.4.1.4.1 has #28, "unknown PDU session
type", for these.

| request | allowed by the DNN and the subscription together | cause |
|---|---|---|
| Unstructured, Ethernet, the reserved value 7 | any | #28 |
| IPv4, IPv6, IPv4v6, none | neither IPv4 nor IPv6 | #28 |
| IPv6 | IPv4 alone | #50, as before |
| IPv4 | IPv6 alone | #51, as before |

- "Neither" is for the two together, "the subscription, the SMF configuration, or both". With a
  DNN of IPv4 alone and a subscription of IPv6 alone, a request for IPv4 got #51 before. The UE
  then asks for IPv6 and gets #50, so neither cause is true.
- The unused type values 0 and 6 are read as IPv4v6 (Table 9.11.4.11.1). They got #50 before.
- The causes to the AMF stay: PDUTYPE_NOT_SUPPORTED for the DNN, PDUTYPE_DENIED for the
  subscription.
- With #28 the UE may ask at once for a session with another type (§6.4.1.4.3).

Mixed releases: the change is in what the UE gets. No other NF reads the cause.
