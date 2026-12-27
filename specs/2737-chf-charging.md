# Charging toward a CHF (#2737)

The SMF opens a charging session at a CHF for each PDU session, reports what the UPF measured
for it, and ends it at the release. Until now it only counted and logged that a PCC rule was to
be charged (`specs/2737-smfd-charging-not-supported.md`).

Followed: TS 32.255 V20.3.0, TS 32.290 V20.0.0, TS 32.291 V20.1.0 with its OpenAPI file
`TS32291_Nchf_ConvergedCharging.yaml`, TS 29.512 for the decisions of the PCF, TS 29.244 for the
URRs. 5G only.

## Order

1. **Offline charging** (`Refs #2737`). A charging session with Initial, Update and Termination;
   used units from URRs of the charging decisions; the default triggers and the limits per PDU
   session; the notifications of the CHF.
2. **A CHF that does not answer** (`Refs #2737`). The failure handling of TS 32.290 §5.5: requests
   are sent again with a growing wait, also after the PDU session has ended and after a restart;
   another CHF; what is kept is bounded; a setting for what happens to the PDU session.
3. **Online charging** (`Fixes #2737`). Requested and granted units, thresholds, validity time,
   holding time, final unit action, triggers per rating group.

## What is followed, and how

| Clause | What the SMF does |
|---|---|
| TS 32.255 §5.1.4 | One Charging Identifier per PDU session, given by the SMF, kept for the whole session and in the durable state. |
| §5.1.8 | The CHF: the PCF's `chargingInfo`, then the CHF found through the NRF (or by the SCP, with delegated discovery). A configured address stands in for the discovery. An address per charging characteristics of the UDM is not supported, and the characteristics are not sent. |
| §5.1.11 | Nchf_ConvergedCharging also for offline charging, not Nchf_OfflineOnlyCharging. |
| §5.2.1.4 and Table 5.2.1.4.1 | The default triggers, with the category that the CHF gives in its answer in place of the default one. |
| §5.2.2.2 | Initial at the establishment, Update, Termination at the release. |
| §6.1.1.2, §6.2.1 | The content of the messages. |
| TS 32.290 §5.4.4, §5.4.5 | Abort and re-authorization by the CHF; triggers in an answer replace those of before. |
| TS 29.512 §4.2.2.3 | `chargingInfo`; a rule whose `ChargingData` leaves the method open has the default one of the session (`offline`, `online` of the decision, else the setting). |

### Which usage

Each PCC rule names at most one `ChargingData` (`refChgData`). The rules with the same rating
group, and the same `serviceId` at the reporting level `SER_ID_LEVEL`, count together: one URR at
the UPF, named by the PDRs of these rules. A rule that shares the default flow with rules of
another rating group gets PDRs of its own, as for usage monitoring (#3157). A rule whose decision
has `offline` and `online` both false is not charged. `meteringMethod` says whether the URR counts
volume, time or both.

The URRs are in the plan of `usage_mon.rs`, which already keeps the URRs of the usage monitoring
limits in line with the decisions, with one PFCP Session Modification for both. The usage of a
charging URR goes to the charging session instead of the PCF.

One more URR counts all charged traffic of the session, for the volume limit per PDU session. The
time limit per PDU session is a timer of the SMF, since the time of a URR is not wall-clock time.

### When

- **Immediate** triggers (session limits, and by default a change of PLMN, RAT type, time zone or
  Session-AMBR): the UPF is asked for its counters (Query URR), and an Update goes out.
- **The last flow of a rating group ends** (`FINAL` of the rating group): the UPF gives the last count
  when its URR is removed, and an Update has it. The CHF cannot switch this off.
- **Deferred** triggers (by default a change of location, serving AMF or QoS): the counters are
  asked for and closed in a container, which goes with the next request.

The number of closed containers is a limit too (`maxNumberOfccc`).

### The establishment does not wait

Which CHFs there are is looked up in the background, at the start and every 30 s, and not for each
session. A session is opened from what is known, without a request to the NRF. The Initial goes out
from a task of its own after the session exists. A CHF that is down costs neither time nor the
session; its usage goes on being counted, and the Initial is sent again with a growing wait. After
the end of the PDU session a request is tried five times, then its usage is lost (a warning and
`smf_charging_sessions_lost_total`); keeping it is the second PR.

No CHF configured, given by the PCF, or ever listed: no charging, no URR, and one line in the log
when that begins, not one per session. While the NRF does not answer, what it said before holds; if
it never answered, sessions are charged, since the CHF may be there.

A CHF that stops its heartbeat is not listed any more, as one that is taken away. The first is an
outage, so both are taken as one: the profiles that were listed are remembered (64), and a session
that one of them served is charged and waits. The same with an SCP that found a CHF before. After
a restart the charging sessions of the state file say that there was a CHF. One warning when it
begins, one line when it ends. Only `smf.charging.enabled: false` takes the CHF away.

A session that begins while the NRF has not answered, and then has no CHF, is not charged. If it has
usage, that is a warning and counts as lost.

### Which CHF

A CHF that the NRF lists is used only if one entry of its `chfInfo` (TS 29.510 §6.1.6.2.32) covers
the subscriber in all that it states: `supiRangeList`, `gpsiRangeList` and `plmnRangeList`, the home
networks (TS 32.255 §5.1.9.2). A SUPI does not say whether its MNC has two or three digits; the
bounds of the range do, and a pattern is compared with both. Its slices count, too. Then comes the
order of `order_profiles`. The list that is kept in the background has the whole profiles.

The SCP gets the SUPI, the GPSI and the slice. `chf-supported-plmn` is not sent: the length of the
MNC is not known. The other CHF that the second PR tries is chosen in the same way.

### Online rules before the third PR

A rule with `online: true` is counted and reported like an offline one, so its traffic is not
free. There is no quota that stops it. The log has a warning, once for a PCF and DNN, and the
manual says it.

### The last usage

The last counters are in the UPF's answer to the Session Deletion. A release by the UE or the AMF, by
the PCF and by the UDM all go through `n4_release.rs`, which gives them to the charging session, and
the Termination waits for them, 10 s at most. A UPF that is lost gives none: the Termination goes out
with what is known, and the log says so.

### Restart of the SMF

With a state file, a charging session goes on with its number, its URRs and the request without an
answer. What the first PR does not keep is a charging session whose PDU session has ended: a stop in
the 30 s of its last attempts loses it. Without a state file the charging sessions of the SMF
stay open at the CHF, which has to close them itself.

An SMF of before reads the state file: the new members are ignored, and a charging URR is one of
a limit without a name, which no decision has, so it is removed at the UPF with the next decision. The
PDU session goes on. Its charging session gets no Termination.

### URR IDs

1 is the URR of the session, 2 that of the MAC addresses (#3509). Those of usage monitoring and
charging have one counter that starts above 256 and is kept with the session. A session without that
counter, from an older state file, starts there as well.

### The notifyUri

`/nsmf-callback/v1/{ref}/charging-notify/{token}`: a token of its own for each charging session,
checked as for the other callbacks, redacted in logs, and for the NF type CHF alone.

### One request at a time

The requests of a session are numbered (`invocationSequenceNumber`) and sent one after the other.
One without an answer is sent again as it was, with the same number and
`retransmissionIndicator`, before anything new (TS 32.290 §5.5).

A charging session that the CHF refuses (`CHARGING_NOT_APPLICABLE` or another 4xx) is over, and
the PDU session goes on without charging. One that the CHF does not know any more (404) is opened
again and gets the same usage; if that happens four times in a row it is over, too.

307, 308 and 401 are no refusal. The SBI client follows a redirect by itself to a CHF that is known
from the NRF. It does not follow one to another address, which nobody vouches for: the request is
sent again later.

After a restart the request without an answer goes out with `retransmissionIndicator`, since nobody
knows whether it was on its way when the SMF stopped.

The Charging IDs of a run begin at a random number that has no ID of a restored session among the
next 2^24. If 1000 tries find none, it is one that is not in use itself.

### Settings

`smf.charging`: `enabled` (true; false turns it off, also with a CHF at the NRF), `chf` (the apiRoot), `time_limit_seconds` (1800), `volume_limit_bytes` (10^9),
`max_condition_changes` (20), each 0 for none, and `default_rating_group` (none: traffic without a
rating group of the PCF is not charged). An unknown name or a bad URI stops the start.

## Where the OpenAPI file and the document differ

The file has 3.4.0-alpha.1 / "V20.0.0", the document V20.1.0. The names of the file are used, since
they are what a CHF parses:

| Document | OpenAPI file | Used |
|---|---|---|
| `ChargingDataResponse.invocationTimestamp` | `invocationTimeStamp` | the file's (we do not read it) |
| `PDUSessionChargingInformation.sMFChargingId` | `sMFchargingId` | neither: `chargingId`, without the feature SMF_Charging_Id |
| `userLocationTime` | missing | not sent |
| `hostingPlmnId` | missing | not sent |
| `ReauthorizationDetails.service` | `serviceId` | the file's |

## Not in these PRs

Flow based per QoS flow (QBC) and roaming; Nchf_OfflineOnlyCharging and `offlineChOnly`; the string
charging identifier (feature SMF_Charging_Id); triggers of functions this SMF does not have
(presence reporting areas, PS data off, I-SMF, MA PDU, MBS, satellite), handover start and cancel;
tariff time change (the UPF has no Monitoring Time); event based metering; sessions moved from EPS,
whose rules are not at the UPF in this form (as for usage monitoring); the spending limits of the
PCF (Nchf_SpendingLimitControl).
