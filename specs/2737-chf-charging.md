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
session; its usage goes on being counted, and the Initial is sent again with a growing wait.

### A CHF that does not answer

TS 32.290 §5.5.1.1 and §5.5.2, TS 32.291 Tables 6.1.6.3.11-1 and 6.1.6.3.12-1.

- A request is sent `attempts` times. Then another CHF is asked to go on, if the CHF said
  `FAILOVER_SUPPORTED`. What it said holds until it says something else. The request goes to the same
  resource path at the other CHF, with its number and `retransmissionIndicator`: a CHF of the same
  set knows the session, and another one should create it (§5.5.1.2). A 404 there opens the session
  at that CHF with the same usage. When each CHF was tried it begins with the first again.
- The other CHF is chosen as the first one is: it serves the subscriber and the slice. With the SCP
  the request goes out with the discovery factors in place of the address.
- `failureHandling` of the CHF, else the setting: `CONTINUE` goes on; `RETRY_AND_TERMINATE` releases
  the PDU session when no other CHF answers; `TERMINATE` releases it without asking one. The release
  is one by the network with 5GSM cause #38. It applies to requests without an answer (also 408,
  429, 5xx, 401, a redirect that is not followed, and no CHF listed any more), not to a refusal. While
  the NRF has not named a CHF yet nothing is released.
- An ended PDU session waits for the CHF in `keptCharging` of the state file, with its URRs until
  the UPF has given the last count. `keep_sessions` and `keep_hours` bound that; the oldest goes first.
  Only a session whose request was tried `attempts` times since the end counts for `keep_sessions` and
  the gauge, not one that is just ending. The state file has that mark (`waits`). A restart drops none:
  the bound applies again when a request has failed `attempts` times.
  A reference of a kept session is not given again, since the N4 SEID is made of it.
- After a restart the kept sessions begin 10 ms apart on average, not all at once.
- TS 32.290 lets the SMF mark stored requests, but TS 32.291 has no member for it.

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
MNC is not known.

### Online traffic

TS 32.290 §5.4, TS 32.255 §5.2.1.8, TS 32.291 §6.1.6.2.1.8. The code is in `quota.rs`.

- **One quota per rating group**, for all online rules of it in the session. The UPF gets one more
  URR for the group, named by all its PDRs, which counts volume and time and has the quota and the
  thresholds (Volume Quota, Time Quota, Volume and Time Threshold of TS 29.244). What is reported to
  the CHF comes from the URRs of the charging keys, asked at the same moment.
- **Before the first answer** the quota at the UPF is 0, so nothing goes through. `sdfHandl` true of
  the PCF opens it.
- **A quota counts from the request that it answers.** What the UPF reported since then is taken
  off by the SMF, and what it has not reported by the UPF itself.
- **More is asked for** (`requestedUnit` without a value: the CHF chooses) with QUOTA_THRESHOLD,
  QUOTA_EXHAUSTED, VALIDITY_TIME and FORCED_REAUTHORISATION. Every request that reports usage of the
  group asks too, since the CHF takes the rest of the quota back with the report (§5.4.8.1).
- **Holding time.** upfd refuses the Quota Holding Time IE, so the SMF has the timer and asks the UPF
  whether there was traffic. The quota is then given back (QHT), and the next packet asks for
  another one (START_OF_SERVICE_DATA_FLOW). That packet is dropped, unless `sdfHandl` is true.
- **Final units.** TERMINATE stops the traffic of the group. REDIRECT and RESTRICT_ACCESS need rules
  that the UPF does not have (it refuses Redirect Information); they stop it, too.
- **No quota and no action**: the setting `without_quota`, the Default Termination Action.
- **No CHF answers**: the group keeps what it has. With `CONTINUE` its traffic then goes on without a
  quota and is counted. A group that a CHF has stopped stays so.
- **Triggers per rating group**: volume limit, time limit and the categories of the others hold in
  place of those of the session. An empty list turns all off.
- **upfd** did count a packet in the other URRs that a URR without quota then dropped. It would have
  been charged. Now the URRs without a quota are looked at first, and no URR counts such a packet.

A rule for a rating group that is new in the session waits for the CHF from the moment when its URR
is at the UPF, which is right after the rule itself: a few packets may pass before. They are counted.

An SMF of before reads the state of such a session. The URR of a quota is one of a limit without a
name for it and is removed with the next decision; the traffic is then not stopped any more.

### The last usage

The last counters are in the UPF's answer to the Session Deletion. A release by the UE or the AMF, by
the PCF and by the UDM all go through `n4_release.rs`, which gives them to the charging session, and
the Termination waits for them, 10 s at most. A UPF that is lost gives none: the Termination goes out
with what is known, and the log says so.

### Restart of the SMF

With a state file, a charging session goes on with its number, its URRs and the request without an
answer. So does one whose PDU session has ended. Without a state file the charging sessions of the SMF
stay open at the CHF, which has to close them itself.

An SMF of before reads the state file: the new members are ignored, and a charging URR is one of
a limit without a name, which no decision has, so it is removed at the UPF with the next decision. The
PDU session goes on. Its charging session gets no Termination. An SMF without `keptCharging` drops the
ended ones.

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
rating group of the PCF is not charged); `without_quota` (stop) and `quota_holding_seconds` (0). An unknown name or a bad URI stops the start.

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
tariff time change (the UPF has no Monitoring Time); redirection and restricted access after the
final units; service specific units; a quota per UPF; event based metering; sessions moved from EPS,
whose rules are not at the UPF in this form (as for usage monitoring); the spending limits of the
PCF (Nchf_SpendingLimitControl).
