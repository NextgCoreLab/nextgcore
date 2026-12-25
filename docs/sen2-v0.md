# SEN2 `sen2/v0`: the gNB Sensing Entity to SenF wire schema (non-normative)

> **Non-normative.** TS 23.137 V20.0.0 defines SEN2 only as a reference
> point between the SenF and a gNB acting as Sensing Entity (SenE), and
> leaves its definition to RAN WG3:
>
> - §4.3.2 (l.173-175 of the vendored `6g_docs/specs/23137-k00.txt`):
>   "Editor's note: The definition of SEN2 needs to be coordinated with
>   RAN WG3."
> - §5.3 (l.281-283): "Editor's note: How the gNB acting as Sensing Entity establishes
>   the direct connection with SenF for sensing data will be in alignment
>   with RAN." and "Editor's note: The associated information if any from
>   gNB acting as Sensing Entity to SenF will be in alignment with RAN."
> - §5.5 (l.344, the parameters the SenF provides to the SenE), §5.6
>   (l.352-353, performance parameters) and §6.2.3 (l.415, l.426, the
>   SenF-gNB interaction on release): these also wait on RAN WG3.
>
> No Stage 3 exists. This page pins a **research shape**, not a
> conformance target. The paths, members, causes and limits are ours and
> may change; a breaking change gets a new path version (`/sen2/v1`).
> Tracking: NextgCoreLab/nextgcore#2438. Consumers: `nextgcore-senfd`
> (server, NextgCoreLab/nextgsim#469 C3c) and the nextgsim gNB SEN2
> client (NextgCoreLab/nextgsim#713).

Golden fixtures for every message on this page live in
[`src/bins/nextgcore-senfd/tests/fixtures/sen2-v0/`](../src/bins/nextgcore-senfd/tests/fixtures/sen2-v0/).
Both sides test against them: senfd decodes them, and the gNB's encoder
must produce JSON that matches them member for member.

## 1. Design decisions

1. **Detections, not tracks.** A report carries the SenE engine's
   detection-level output: one polar measurement per detection, in
   physical units, with its own 1-σ uncertainty. **senfd is the only
   tracker of what crosses SEN2.** It associates detections from every
   SenE, confirms tracks and assigns the Object Ids. A gNB-side track
   list (`tracks`) is accepted for forward compatibility but never
   reaches the tracker (§4.3).
2. **Physical units, world-aligned angles.** The gNB converts the
   engine's CFAR range and Doppler bins to metres and metres per second,
   and rotates its angles into the shared ENU frame before encoding. A
   report never carries bins, beam indices or antenna-relative angles.
3. **The gNB opens no listener.** The SenF's instructions ride the
   response to each gNB request (§5). Every request gets the SenF's
   current directive back.
4. **No UE identity on SEN2.** The schema has no member for a SUPI,
   GPSI, STI, IP address, RNTI or any other UE identity. Unknown members
   are refused (`INVALID_MSG_FORMAT`), so a leaked identity is rejected,
   not stored, logged or captured. The gNB's `SensingPolicy` consent gate
   runs before encoding (NextgCoreLab/nextgsim#713 item 3).
   **The consequence:** a gNB cannot add a member to a setup or report on
   its own. Any new member in a gNB→SenF body needs either a schema
   version bump (`/sen2/v1`) or a senfd change that accepts it, merged
   first. The opposite direction is tolerant (§5.3): senfd may add
   commands and command members without a bump.
5. **The shared SBI security policy applies**, with no SEN2 exemption.
   The gNB calls senfd like an AF: under `oauth2_required` it presents a
   token whose audience is `SENF` and whose scope is `sen2`. The
   development profile allows h2c with no token, as for the other NFs.

## 2. Conventions

| Item | Rule |
|---|---|
| Transport | HTTP/2 (h2c under the development profile, TLS otherwise), `POST` only |
| Request body | `Content-Type: application/json`, at most 64 KiB |
| Error body | `application/problem+json`, the TS 29.571 `ProblemDetails` shape (§6) |
| Member names | lowerCamelCase; units are part of the name (`rangeM`, `azDeg`, `tMs`) |
| Numbers | JSON numbers; `NaN` and `Infinity` are not JSON and are refused |
| Integers | `seq`, `tMs`, `reportPeriodMs` and `detectionId` are non-negative integers ≤ 2^53 − 1 |
| Time | `tMs` is Unix-epoch milliseconds (UTC), the **measurement** time of the radar frame, not the send time |
| Frame | The shared local ENU frame of the deployment (east, north, up; metres). Its origin is configuration shared by senfd and the gNBs; v0 carries no geodetic origin |
| Angles | `azDeg` is the bearing from north (+n) towards east (+e), clockwise, in [−180, 180). `elDeg` is the elevation above the e-n plane, in [−90, 90] |
| Doppler | `dopplerMps` is the radial velocity dr/dt; **positive means the range is growing (the object recedes)**, negative means it approaches. This is the opposite of the "closing velocity" some radar engines report; a gNB whose engine reports closing speed negates it before sending. `conventions/polar-doppler.json` (§8) pins the sign with worked cases |
| Uncertainty | Every σ is the 1-σ standard deviation of a zero-mean Gaussian error, in the unit of its member |

A detection at (`rangeM` r, `azDeg` az, `elDeg` el) seen by a SenE at
`positionEnuM` (e0, n0, u0) is at:

```
e = e0 + r · cos(el) · sin(az)
n = n0 + r · cos(el) · cos(az)
u = u0 + r · sin(el)
```

## 3. `POST /sen2/v0/setup`

The gNB registers as a SenE (TS 23.137 §6.2.1 step 0a). It sends a setup
at start, after any `409 SETUP_REQUIRED`, and after a lost session.

### 3.1 Request

```json
{
  "seneId": "gnb-west",
  "nci": "000000010",
  "positionEnuM": { "e": -60.0, "n": 0.0, "u": 10.0 },
  "sensingRangeM": 90.0,
  "sigma": { "rangeM": 0.5, "azDeg": 0.3, "elDeg": 0.3, "dopplerMps": 0.2 }
}
```

| Member | Type | Rule |
|---|---|---|
| `seneId` | string, mandatory | 1-64 characters from `[A-Za-z0-9._-]`. Names the SenE, not a UE. Stable across gNB restarts |
| `nci` | string, mandatory | The NR Cell Identity, the TS 29.571 `Nci` pattern `^[A-Fa-f0-9]{9}$` |
| `positionEnuM` | object, mandatory | `{e, n, u}` in metres; each finite with \|x\| ≤ 100 000 |
| `sensingRangeM` | number, mandatory | The maximum range the SenE reports, in (0, 10 000] metres. senfd uses it for SenE selection and range-checks every detection against it |
| `sigma` | object, mandatory | The SenE's **nominal** measurement noise: `rangeM`, `azDeg`, `elDeg` mandatory, `dopplerMps` optional. Each in (0, cap] (§4.2 caps). senfd uses it for SenE selection and consistency checks; the tracker uses the per-detection `sigma` (§4.2), which has the same shape |

### 3.2 Response `200 OK`

A **directive** (§5), the same shape every SEN2 success response has:

```json
{ "state": "IDLE", "reportPeriodMs": 1000, "commands": [] }
```

### 3.3 Session rules

- A setup creates the SenE's session. `seq` restarts at 0 (§4.1).
- A setup for a `seneId` that already has a session **replaces** it
  (a restarted gNB). senfd's tracks and Object Ids are senfd state and
  survive. If the SenF wants the SenE active, the response carries
  `state: "ACTIVE"` and an `ACTIVATE` command, so a restarted gNB
  resumes at once. senfd logs a rate-limited WARN when a setup replaces
  a session that was active less than one report period ago (two gNBs
  configured with one `seneId`).
- A session expires when senfd receives no request from the SenE for
  `max(10 000, 3 × reportPeriodMs)` ms. Expiry has the same effect as a
  gNB failure indication (TS 23.137 §6.2.3 step 0c and NOTE 3); the next report gets
  `409 SETUP_REQUIRED`. A senfd restart loses every session, with the
  same result.
- senfd holds at most 32 sessions. A setup for a 33rd `seneId` gets
  `500 INSUFFICIENT_RESOURCES` (the TS 29.500 Table 5.2.7.2-1 pairing).
- senfd may restrict which `seneId`s may set up (`senf.sen2.sene_ids`
  in its configuration). A refused `seneId` gets `403 SENE_NOT_ALLOWED`.
- **A session belongs to the caller that set it up**: the verified subject
  of its access token, else the identity of its client certificate (NF
  instance id, URI SAN or DNS SAN). A report or a new setup for that
  `seneId` from any other caller gets `403 SENE_NOT_ALLOWED`, changes
  nothing and spends none of the SenE's request rate, until the session
  expires. A gNB therefore keeps its identity across a restart. A session
  set up without a token and a certificate (the development profile) has no
  owner.
- `senf.sen2.sene_identities` maps each `seneId` to the one identity that may
  use it, and refuses a `seneId` it does not name. senfd does not start
  without it under the production SBI profile.

### 3.4 Which SenEs are ACTIVE

While the sensing window of a subscription is open, senfd keeps every SenE
ACTIVE whose sensing range reaches one of the requested areas (the target
area and the areas of the event conditions), whatever is tracked. A tracked
object adds the SenEs it is near or heading for. A SenE that is needed for
neither is IDLE. Without `senf.tracking.origin` senfd cannot place the areas,
and every SenE is ACTIVE. The demos `d442a-senf-tracking` and
`d442s-sense-to-connect` select by the tracked objects only.

## 4. `POST /sen2/v0/reports`

### 4.1 Request

```json
{
  "seneId": "gnb-west",
  "seq": 42,
  "tMs": 1797595200000,
  "detections": [
    {
      "detectionId": 0,
      "rangeM": 63.21,
      "azDeg": 47.9,
      "elDeg": 12.4,
      "dopplerMps": -4.1,
      "sigma": { "rangeM": 0.5, "azDeg": 0.3, "elDeg": 0.3, "dopplerMps": 0.2 }
    },
    {
      "detectionId": 1,
      "rangeM": 81.7,
      "azDeg": -133.0,
      "elDeg": 2.1,
      "sigma": { "rangeM": 0.5, "azDeg": 0.3, "elDeg": 0.3 }
    }
  ]
}
```

| Member | Type | Rule |
|---|---|---|
| `seneId` | string, mandatory | As in setup; must have a live session, else `409 SETUP_REQUIRED` |
| `seq` | integer, mandatory | 0 for the first report after a setup; the gNB adds 1 for **every report it POSTs**, whatever the answer. Gaps are therefore valid: a report senfd refused, or whose answer was lost, still used its `seq`, so the next one may skip numbers (`report-after-gap.json`). Only a repeat is refused: a `seq` senfd already accepted in this session gets `400 DUPLICATE_SEQ`. A lower `seq` that is new is valid (late arrival, §4.4). senfd never asks for a missing `seq` |
| `tMs` | integer, mandatory | Measurement time. \|`tMs` − senfd's clock\| ≤ 5 000 ms, else `400 CLOCK_SKEW` |
| `detections` | array, mandatory | 0-64 detections; more is `400 TOO_MANY_DETECTIONS`. An empty array is valid: "sensed nothing" when ACTIVE, a poll when IDLE (§5.2) |
| `tracks` | array, optional | §4.3 |

### 4.2 Detection

| Member | Type | Rule |
|---|---|---|
| `detectionId` | integer, mandatory | 0-65 535, unique within the report (else `400 DUPLICATE_DETECTION_ID`). A per-report index, **not** an identity; it means nothing across reports |
| `rangeM` | number, mandatory | (0, `sensingRangeM`] from the setup |
| `azDeg` | number, mandatory | [−180, 180) |
| `elDeg` | number, mandatory | [−90, 90] |
| `dopplerMps` | number, optional | [−300, 300]. Present only when the engine measured it |
| `sigma` | object, mandatory | The 1-σ of this detection, the same shape as the setup `sigma` (§3.1): `rangeM` in (0, 1 000], `azDeg` and `elDeg` in (0, 90]; `dopplerMps` in (0, 100], present if and only if `dopplerMps` is present |

A value outside its range gets `400 VALUE_OUT_OF_RANGE`, with the JSON
pointer of the first offending member in `invalidParams` (§6).

**The SenE drops or trims an out-of-range measurement rather than send
it**, because one bad detection makes senfd refuse the whole report. A
detection with a range beyond `sensingRangeM` (a sidelobe or a
multipath ghost) is dropped. A Doppler with |`dopplerMps`| > 300 (an
ambiguous or aliased bin) is omitted together with `sigma.dopplerMps`,
and the detection is kept without Doppler. The gNB counts both
(`sen2_detections_dropped_total{reason}`). `VALUE_OUT_OF_RANGE` from
senfd therefore means a gNB bug, not a noisy scene.

### 4.3 `tracks` (optional, ignored)

A gNB may attach its own track list. senfd validates the shape, counts
the report in `senf_sen2_tracks_ignored_total`, and **never** passes the
tracks to its tracker, its results or its capture of detections. At most
64 entries:

| Member | Type | Rule |
|---|---|---|
| `localTrackId` | integer, mandatory | 0-65 535; the gNB's own label, not an identity |
| `positionEnuM` | object, mandatory | `{e, n, u}`, as in setup |
| `velocityEnuMps` | object, optional | `{e, n, u}`, each finite with \|x\| ≤ 300 |

### 4.4 Validation order and effects

senfd checks a report in this order, and the first failure decides the
answer. A refused report changes no state: no `seq` is consumed, the
tracker sees nothing, and only the refusal counter
`senf_sen2_rejected_total{cause}` moves.

1. Body size ≤ 64 KiB (the SBI server, before parsing): `413
   MAX_JSON_SIZE_EXCEEDED` (TS 29.500 Table 5.2.7.2-1), from the shared
   SBI server (#2481).
2. Security policy: `401` / `403` (§6).
3. JSON syntax, member types, mandatory and conditional members
   (`sigma.dopplerMps` if and only if `dopplerMps`), string patterns
   (`seneId`, `nci`), no unknown members: `400 INVALID_MSG_FORMAT`.
4. The caller may use the `seneId` (§3.3): `403 SENE_NOT_ALLOWED`; then the
   rate (§7): `429 REPORT_RATE_EXCEEDED`.
5. Session: `409 SETUP_REQUIRED`.
6. `detections` length: `400 TOO_MANY_DETECTIONS`.
7. Value ranges: `400 VALUE_OUT_OF_RANGE`.
8. `detectionId` uniqueness: `400 DUPLICATE_DETECTION_ID`.
9. Clock: `400 CLOCK_SKEW`.
10. `seq`: `400 DUPLICATE_SEQ`.

A setup is checked in the same order, with steps 1-4 and then: the
`seneId` allow-list (`403 SENE_NOT_ALLOWED`), the value ranges of §3.1
(`400 VALUE_OUT_OF_RANGE`) and the session cap (`500
INSUFFICIENT_RESOURCES`, only for a `seneId` with no session).

An accepted report gets `200` with the directive. senfd holds it in a
200 ms reorder buffer keyed on `tMs`; a report that arrives after its
slot has been released to the tracker is still answered `200` but is
dropped and counted in `senf_sen2_late_dropped_total`. A report with
detections that arrives while the session is IDLE is answered `200` with
the IDLE directive; its detections are dropped and counted in
`senf_sen2_idle_dropped_total`.

## 5. The directive and its commands

### 5.1 Directive

Every `200` from setup and reports carries:

| Member | Type | Rule |
|---|---|---|
| `state` | string, mandatory | `ACTIVE` (report sensing data) or `IDLE` (send polls only) |
| `reportPeriodMs` | integer, mandatory | The period of the next request: [50, 60 000]. 50 ms is the 20 reports/s ceiling |
| `commands` | array, mandatory | 0-8 commands, applied in order. Often empty |

**`state` and `reportPeriodMs` are authoritative.** Commands are the
transitions that led to them: senfd sends each command once, in the
response to the first request after the SenF's decision. If that response
is lost, the next directive still carries the right `state` and period.
The gNB logs the commands (`SEN2 ACTIVATE received`) and applies any
command-only parameters (`PARAMS.maxDetections`).

**`maxDetections` is a random cut.** When the engine produced more
detections than `maxDetections` for a report, the gNB sends a uniformly
random subset of that size: it cuts after the shuffle that already
breaks the engine's range-bin order, so the cut never favours near
targets or one side of the scene. The gNB counts what it cut
(`detections_cut`, logged with each cut report and exported as
`sen2_detections_cut_total`); senfd cannot see the cut and does not
infer one from the count.

### 5.2 State behaviour at the gNB

- **ACTIVE:** one report every `reportPeriodMs`, carrying the engine's
  detections since the last report (after the consent gate).
- **IDLE:** one poll every `reportPeriodMs`: a report with
  `detections: []` and no `tracks`. No sensing data crosses SEN2 while
  IDLE. senfd sets a long period here (default 1 000 ms).
- **At most one SEN2 request in flight per SenE.** The next request
  waits for the previous answer or its timeout (2 s recommended). This
  keeps commands ordered.

### 5.3 Commands

| `type` | Members | Meaning (TS 23.137 §5.3, §5.5) |
|---|---|---|
| `ACTIVATE` | `reportPeriodMs` (integer, mandatory) | Start periodic reporting |
| `DEACTIVATE` | none | Stop reporting sensing data; poll only |
| `PARAMS` | `reportPeriodMs` (optional), `maxDetections` (integer 1-64, optional); at least one | Update the sensing parameters without a state change |
| `HINT` | §5.4 | A predicted change of a tracked object's nearest SenE (NextgCoreLab/nextgsim#451, demo `d442s-sense-to-connect` only). Not a sensing parameter: §5.4 |

The gNB **ignores** (DEBUG log) any command `type` it does not know,
together with any member it does not know inside a command. A gNB that
does not run demo `d442s-sense-to-connect` ignores a `HINT` the same way.
This is the one place SEN2 tolerates unknown content: it lets senfd add
commands without breaking older gNBs. The asymmetry is deliberate;
senfd stays strict about what it receives, for the privacy reason in §1.

### 5.4 `HINT` (demo `d442s-sense-to-connect`)

senfd sends a `HINT` only with demo `d442s-sense-to-connect` on, in mode
`hints` (NextgCoreLab/nextgsim#451). **It goes beyond TS 23.137**, which
gives a gNB acting as SenE sensing parameters only (§4.5.2, §5.5) and sends
sensing results to the NEF or an AF (§5.4.1). It is this page's research
extension, like the rest of SEN2 v0.

senfd predicts each confirmed object up to 3 s ahead and finds when its
nearest SenE (3-D distance between `positionEnuM`s) changes. In the
simulator's channel (RSRP = −distance) that is the radio crossing; in any
other channel it is only a geometric proxy.

```json
{
  "state": "ACTIVE",
  "reportPeriodMs": 100,
  "commands": [
    {
      "type": "HINT",
      "objectId": "42",
      "reportSeq": 311,
      "detectionIds": [0],
      "nextSenE": { "seneId": "gnb-east", "nci": "000000020" },
      "crossingInMs": 850,
      "predictedPositionEnuM": { "e": 60.1, "n": -5.0, "u": 40.0 },
      "unc95M": 1.4,
      "validation": "PASS",
      "validationN": 30
    }
  ]
}
```

| Member | Type | Rule |
|---|---|---|
| `objectId` | string, mandatory | A decimal u64 ≥ 1 (digits only, no sign, no leading zero): senfd's Object Id of the tracked object, the same string Nsenf gives the AF on S-P and S-E. A JSON integer is an error. Opaque: compare it only for equality. A restarted senfd gives new objects new Ids (its Ids count from its start time in microseconds), so an Id never passes to another object Not an identity of a UE |
| `reportSeq` | integer, mandatory | The `seq` of this SenE's own report whose detections `detectionIds` names. `detectionId` is a per-report index (§4.2), so the pair (`reportSeq`, `detectionId`) is what names a detection |
| `detectionIds` | array of integers, mandatory | 1-64 entries: the detections of report `reportSeq` that the tracker assigned to the object. Only this SenE's own |
| `nextSenE` | object, mandatory | The nearest SenE after the change: `seneId` and `nci`, as its setup gave them (§3.1) |
| `crossingInMs` | integer, mandatory | [−1 000, 3 000]: when the nearest SenE changes, in ms after senfd **sent this response**. Negative when it has just passed |
| `predictedPositionEnuM` | object, mandatory | `{e, n, u}`, metres: the object's predicted position at the change |
| `unc95M` | number, mandatory | ≥ 0: the largest semi-axis of the joint 3-D 95 % ellipsoid at the change, metres |
| `validation` | string, mandatory | `PASS`, `FAIL` or `UNKNOWN`: the object's rolling validation verdict against the AF's ground truth when senfd sent this response. senfd sends all three; acting on anything but `PASS` is the gNB's error |
| `validationN` | integer, mandatory | 0-30: the matched epochs the verdict rests on. Below 20 it is `UNKNOWN` |

**When senfd sends it.**
- A `HINT` is computed when a report of this SenE that hit the object
  reaches the tracker, after the 200 ms reorder buffer (§4.4). By then
  senfd has already answered that report, so the `HINT` rides the answer
  to this SenE's **next** report, and `reportSeq` names the earlier one.
  `crossingInMs` is measured from the send time of the response that
  carries it.
- A `HINT` computed more than 1 000 ms before that send time is dropped,
  and so is one whose `crossingInMs` at that time is outside
  [−1 000, 3 000]. So is every `HINT` held for a session that a setup
  replaced, that expired, or whose answer is a `DEACTIVATE`: a `HINT` only
  rides the answer to an `ACTIVE` report.
- At most one `HINT` per object per response, and one per SenE per
  object per second. At most 7 `HINT`s in one response, the earliest
  crossings first, so `commands` stays within 8.
- No `HINT` without a change of the nearest SenE in the next 3 s, and none
  whose `nextSenE` is the SenE it is sent to.
- In mode `no-hints` senfd computes and logs the same `HINT`s, and sends
  none.

A `HINT` carries no UE identity: the gNB links an object to a UE itself,
from its own detections, and only for UEs that consented (#451 §5).

## 6. Errors

Error bodies are TS 29.571 `ProblemDetails` with `cause` always set.
`status`, `cause` and each `invalidParams[].param` (an RFC 6901 JSON
pointer into the request) are pinned by this page; `title` and `detail`
are human text that a client must not parse. `INVALID_MSG_FORMAT`,
`MAX_JSON_SIZE_EXCEEDED` and `INSUFFICIENT_RESOURCES` are TS 29.500
Table 5.2.7.2-1 causes with that table's status codes (`29500-j70.txt`
l.4820, l.4837). The other causes are SEN2's own, as non-normative as
the rest of this page:

```json
{
  "title": "Bad Request",
  "status": 400,
  "cause": "VALUE_OUT_OF_RANGE",
  "detail": "azDeg must be in [-180, 180)",
  "invalidParams": [ { "param": "/detections/1/azDeg", "reason": "out of range" } ]
}
```

| Status | `cause` | When | gNB action |
|---|---|---|---|
| 400 | `INVALID_MSG_FORMAT` | Not JSON, wrong type, missing mandatory or conditional member, string pattern, unknown member | Drop the report; log at WARN, rate-limited (a gNB bug) |
| 400 | `VALUE_OUT_OF_RANGE` | §3.1, §4.2, §4.3 ranges; `invalidParams` names the member | As above |
| 400 | `TOO_MANY_DETECTIONS` | More than 64 detections | As above |
| 400 | `DUPLICATE_DETECTION_ID` | Two detections share a `detectionId` | As above |
| 400 | `CLOCK_SKEW` | \|`tMs` − now\| > 5 000 ms | As above; check NTP |
| 400 | `DUPLICATE_SEQ` | `seq` already accepted in this session | As above |
| 401 | (security policy) | No token under `oauth2_required` | Get a token, retry the setup |
| 403 | `insufficient_scope` / (policy) | Wrong audience or scope | Fix configuration; bounded retry |
| 403 | `SENE_NOT_ALLOWED` | Setup from a `seneId` senfd refuses, or a setup or report from another caller than the `seneId`'s (§3.3) | Bounded retry of the setup |
| 409 | `SETUP_REQUIRED` | Report with no live session (never set up, expired, senfd restarted) | Send a setup; `seq` restarts at 0 |
| 413 | `MAX_JSON_SIZE_EXCEEDED` | Body over 64 KiB | Drop the report |
| 429 | `REPORT_RATE_EXCEEDED` | Over the rate in §7; `Retry-After: 1` | Drop the report (sensing data is perishable), resume at the next period |
| 500 | `INSUFFICIENT_RESOURCES` | Setup beyond 32 sessions | Bounded retry of the setup |

**Only a `409 SETUP_REQUIRED` or a failed setup starts a new setup.**
A report that times out, finds senfd unreachable, or gets a `5xx`
(other than a setup's `500 INSUFFICIENT_RESOURCES`) is dropped, never
queued or resent, and the session is kept: the gNB sends its next
report at the next period, with the next `seq` (§4.1). If senfd did
restart, that next report gets `409` and the gNB sets up again. A setup
that fails (any non-`200`, a timeout, unreachable senfd) is retried with
bounded exponential backoff (NextgCoreLab/nextgsim#713 item 4); no
report is sent until a setup succeeds.

## 7. Limits

| Limit | Value | Over the limit |
|---|---|---|
| Request body | 64 KiB | `413 MAX_JSON_SIZE_EXCEEDED` |
| Detections per report | 64 (or `PARAMS.maxDetections`, which the gNB applies) | `400 TOO_MANY_DETECTIONS` above 64 |
| Requests per SenE | 20 per second: a token bucket of 20, refilled at 20/s, shared by setup and reports | `429 REPORT_RATE_EXCEEDED` |
| `tracks` per report | 64 | `400 VALUE_OUT_OF_RANGE` |
| Clock skew | 5 000 ms | `400 CLOCK_SKEW` |
| Reorder buffer | 200 ms | `200`, dropped and counted as late |
| Sessions | 32 | `500 INSUFFICIENT_RESOURCES` |
| Session idle expiry | `max(10 000, 3 × reportPeriodMs)` ms | next report: `409 SETUP_REQUIRED` |
| Commands per directive | 8 | (senfd never sends more) |
| `reportPeriodMs` | [50, 60 000] | (senfd never sends outside it) |

## 8. Fixtures

`src/bins/nextgcore-senfd/tests/fixtures/sen2-v0/`:

| File | Message |
|---|---|
| `setup-request.json` | §3.1 |
| `setup-response-idle.json` | §3.2, a SenE with nothing to sense |
| `setup-response-restart-active.json` | §3.3, a restarted gNB while a subscription is live |
| `report.json` | §4.1 |
| `report-poll.json` | §5.2, an IDLE poll |
| `report-with-tracks.json` | §4.3 |
| `report-after-gap.json` | §4.1, a valid report whose `seq` skips the refused or lost ones |
| `directive-activate.json`, `directive-deactivate.json`, `directive-params.json` | §5.3 |
| `directive-unknown-commands.json` | §5.3, a malformed `HINT` and an unknown type a gNB without demo d442s must ignore |
| `directive-hint.json` | §5.4 |
| `error-*.json` | §6, one per row except the security-policy ones |
| `invalid/*.json` and `invalid/manifest.json` | Requests senfd must refuse, each with the status, `cause` and pointer it must return |
| `conventions/polar-doppler.json` | §2, not a message: truth positions and velocities with the noise-free (`rangeM`, `azDeg`, `elDeg`, `dopplerMps`) a SenE at the setup position reports. It pins the bearing origin and direction, the −180 end of the azimuth range, and the Doppler sign (positive receding) |

Fixture times are fixed: tests run senfd with its clock at
`1797595200000` (2026-12-18T12:00:00Z), and the report fixtures assume
the session from `setup-request.json`.

`tests/sen2_v0_fixtures.rs` keeps the fixtures honest: every fixture
parses (except `invalid/report-not-json-nan.json`, which must not), the limits
on this page hold for the valid ones, and the manifest names every
invalid file.
