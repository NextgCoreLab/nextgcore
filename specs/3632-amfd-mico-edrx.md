# MICO mode and extended DRX in the AMF (#3632)

A UE can ask in its Registration Request for MICO mode (TS 24.501 §5.3.6) and for extended DRX
(§5.3.16). The AMF read neither, so it gave neither, and it never told an SMF how long a UE sleeps
(`maxWaitingTime`), which extended buffering (#3241) needs.

## What was there

- `ngap_path::parse_registration_request_pdu` walks past the MICO indication (B-), T3324 (6A), the
  requested T3512 and the requested extended DRX parameters (6E). `RegistrationAccept` of nextgcore-nas
  has no field for the answers.
- T3512 is one value for all UEs, and the mobile reachable timer is made from it once, at the start.
- Every CM-IDLE UE is paged. The page starts in `namf_handler` (`initiate_paging_for_idle_ue`,
  `page_idle_ue_and_watch`, `page_idle_ue_for_positioning`, `page_idle_ue_for_n1`) and is sent by
  `NgapServer::process_paging`.
- `extBufSupport` of N1N2MessageTransfer is not read.

## Parts

### 1. MICO mode

- **NAS:** the IEs in the request parser and in the Registration Accept.
- **Negotiation,** new file `power_saving.rs`: at every registration, only when the UE asks. Not with
  `micoAllowed: false` in the subscription, not for emergency registration and not with an emergency PDU
  session; one that starts later ends it. The active time and T3512 are those the UE asks for, within
  limits of the configuration. A registration without the indication ends MICO mode.
- **Timers:** T3512 for each UE. In MICO mode T3512 and then the implicit deregistration timer run
  from the moment the UE becomes idle, without a mobile reachable timer. With an active time the UE can be paged until that has passed.
- **Paging:** one function says whether an idle UE can be reached, and every start of a page asks it. If
  it cannot, N1N2MessageTransfer and EnableUeReachability answer 504 `UE_NOT_REACHABLE`, with
  `maxWaitingTime` until the next periodic registration when the request has `extBufSupport`.

It is one PR, since a MICO mode that is accepted without the paging decision would lose downlink data.

### 2. Extended DRX

- **Negotiation:** cycle and Paging Time Window for NR, from the request, the subscription
  (`edrxParametersList`, `ptwParametersList`) and the configuration. Not used while there is an emergency
  PDU session.
- **NGAP:** NR Paging eDRX Information in PAGING.
- **Paging Time Window:** for a cycle above 10.24 s the hyperframe is computed as in TS 38.304 §7. Outside
  the window the answer is 504 with `maxWaitingTime` until the next one. What the AMF itself has for the
  UE is paged for at its start.

### 3. The UE simulator (nextgsim)

nextgsim-nas has the MICO indication but not T3324 and the extended DRX parameters, and the UE asks for
none of them. For an end-to-end test it needs: settings for what the UE asks for, the IEs, T3324, and a UE
that ignores PAGING while it sleeps. It is a PR of its own in that repository. The unit tests of parts 1
and 2 do not need it: they use the octets of the messages.

## Decisions of part 1

- MICO mode is on by default: only a UE that asks gets it, and TS 29.503 has `micoAllowed` as an
  optional member, so its absence does not forbid it.
- T3512 is not shorter than that of the other UEs, so that a UE cannot raise the signalling load.
- Values are rounded down to one that GPRS timer 3 can have, and the AMF counts with the rounded one. Only the
  subscribed active time is rounded up, but not above T3512: somebody needs the UE for all of it.
- They are kept as that one octet: a UE record has to stay within 3 KiB
  (`the_default_limit_is_worth_the_memory_it_says`), and every UE has these fields.
- After an emergency session the UE has its long T3512 still. `Mico::is_over` keeps it for the mobile
  reachable timer.
- The subscribed `subsRegTimer` and `activeTime` come before what the UE asks for: an AF sets them by the
  longest time that it can wait for the UE (TS 23.502 §4.15.6.3a). They are the one request for
  reachability that MICO mode could break. Subscribers to the reachability and deferred location requests
  wait until the UE is back.
- `UeContext` and `MmContext` of TS 29.518 (release 20) have no member for MICO mode, so a UE context that
  goes to another AMF does not have it. The UE has to register at the new AMF, which negotiates again. An
  AMF of the same set that takes the UE from the stored contexts gets it.
- Every page starts at one of these places, and each asks first whether the UE sleeps:
  `namf_server::ue_pageable` (LPP, NRPPa, UE policy, EnableUEReachability, location, deferred location),
  the SM transfer, a queued transfer of a UE that became idle, the network-initiated deregistration
  (deregisters the UE here at once) and the information of the UDM for the UE (waits). A configuration
  update never pages. SMS over NAS is not in the AMF.

## Decisions of part 2 (`extended_drx.rs`)

- It is on by default, with 10.24 s as the longest cycle. A longer one works only when the gNBs and the AMF
  agree about the Hyper-SFN, which the AMF cannot see. Without that every page would be lost, so the operator
  has to ask for it (`amf.extended_drx.max_cycle_ms`).
- A UE never gets a longer cycle than it asks for.
- H-SFN is the GPS time in units of 10.24 s, modulo the cycle. The GPS time is 18 s ahead of UTC since its
  start in 1980. The AMF counts a window as open 2 s before it begins, since the H-SFNs agree within 1 to 2 s.
- The hashed ID is tested against the example of TS 38.304 Annex A.
- 504 at once for the SM transfer and EnableUEReachability: TS 23.502 §4.2.3.3 step 3b. LPP, NRPPa, UE policy and
  the current location are refused in the same way. A deferred location, a network-initiated deregistration,
  a transfer that finds the UE just gone and information of the UDM start a page, and the pump holds it until the window.
- A retransmission outside the window is not sent, but counts: the page ends in time.
- With a cycle up to 10.24 s the attempts of a page last for two cycles at least, so that the UE has listened
  before the page is given up. The default T3513 of 5 s is long enough for that.
  Those who wait for the page wait longer than one cycle: EnableUEReachability and the current location 30 s
  (`PAGE_WAIT`), the SMF 60 s, a location request at the LMF 20 s, unless it asks for a faster answer.
- "UE Reachability Status Change" stays REACHABLE between two windows (TS 29.518 §5.3.1 NOTE 4). "UE Reachable for
  DL Traffic" is reported when the window begins, if somebody has asked for the UE before.
- A page with the old 5G-GUTI, while the UE has not confirmed the new one, is without extended DRX
  (TS 24.501 §5.3.16).
- The RAT comes from the association: while the ACCEPT is made, the UE is not in the store.
- A UE context that goes to another AMF does not have it (TS 23.501 §5.31.7.2.1). A stored UE context has it.

## Stays out

- Core Network Assistance Information for RRC_INACTIVE, which the AMF does not send at all, and
  `maxWaitingTime` in the notification of a failed transfer.

- The "all PLMN" registration area and the strictly periodic timer: both are optional for the AMF, and
  the answer says that they are not used.
- Extended Connected Time, Expected UE Behaviour and NWDAF analytics as an input.
- Extended DRX for E-UTRA and NB-IoT cells and in RRC_INACTIVE.
