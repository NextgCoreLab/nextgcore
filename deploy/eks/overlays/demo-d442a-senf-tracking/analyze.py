#!/usr/bin/env python3
"""The verdict of a d442a-senf-tracking run (nextgsim#469 C8, Act 1).

    analyze.py <scenario dir> <honest|off> <none|biased|overconfident>

Reads what scenario.sh collected, prints one PASS or FAIL line per check, and
exits 0 when every check passes, 1 when one fails, 2 on a usage error.

Every arm:
  af_exit          the AF (nsenf_af_probe) exited 0 (/out/exit);
  af_subscribed    exactly two subscriptions, one S-P (periodic), one S-E (event);
  af_terminated    each ended by senfd's termination at the window's end;
  sp_period        S-P reports at the subscribed 1 s, their reportIds consecutive;
  relay_integrity  the AF's truth copy has the UE's line count, its t_ms rising
                   strictly with no gap over TRUTH_GAP_MAX_MS.
Honest (the demo on):
  assistance_accepted   every assistance POST accepted (2xx), none dropped,
                        no malformed or out-of-order truth line;
  sen2_capture     senfd opened its SEN2 capture and wrote to it;
  gnb_sen2_status  each gNB sent SEN2 reports and holds no last error;
  object_ids       every objectId a decimal u64 string >= 1;
  truth_track      the truth-associated track: the objectId whose S-P
                   locations lie within TRACK_GATE_M of the UE's truth (at
                   timestampOfLocationEstimate) most often, in at least
                   SP_MIN_TRACKED reports. Ghosts (up to 3 a run at the
                   100 ms SEN2 period) and a rare split are not failures;
  se_enter_leave   S-E: the drone ENTERING then LEAVING the no-fly area,
                   nothing else for it; the drone's events are those of a
                   drone id (within TRACK_GATE_M of the truth in DRONE_ID_MIN
                   reports or more: both halves of a split, never a ghost);
                   reportIds 1, 2, ... across the subscription       [C5b2].
The variant arms (biased, overconfident) run the honest checks except
truth_track and se_enter_leave: at 100 ms overconfident splits the drone in
most runs (C4a3 calibration_live), so their checks come with (b).
Off (no demo block; senfd's Nsenf and NRF registration are not demo-gated):
  assistance_404   every assistance POST met 404 (the demo's route is absent);
  sen2_no_capture  senfd ignored capture_path (its WARN) and captured nothing.

S-P objects are C4b2's final format (nextgcore report.rs): objectId a decimal
string, location a TS 29.572 POINT_ALTITUDE_UNCERTAINTY about the WGS-84
origin ORIGIN (senf.tracking.origin; test-scenario.sh holds them equal), and
timestampOfLocationEstimate RFC 3339 with milliseconds. The check marked
[C5b2] reads S-E members C5b2 fills in; it is tested against fixtures built
from the agreed wire contract and re-verified against real output when C5b2
lands. The selection and validation checks (which SenE saw the drone, the
track's error against the truth, the variants' effect) are added once C5
merges.
"""

import datetime
import json
import math
import re
import statistics
import sys
from pathlib import Path

# The longest gap between two truth points the AF may see: the UE writes one
# per RLS heartbeat round (1 s), so 1.5 s means none was lost.
TRUTH_GAP_MAX_MS = 1500
# The S-P period the AF subscribes (af.yaml --period-ms) and the spread its
# reports may show at the AF.
SP_PERIOD_MS = 1000
SP_PERIOD_TOLERANCE_MS = 150
# The share of the window's reports that must arrive.
SP_MIN_SHARE = 0.9
# S-P reports that must carry the drone: its flight is 90 s at 1 m/s inside
# both gNBs' range, with the 20 s hover before it.
SP_MIN_TRACKED = 60
# The tracking frame's origin (senf.tracking.origin): lat, lon (degrees),
# height (metres above the WGS-84 ellipsoid).
ORIGIN = (37.5665, 126.978, 0.0)
# How far (horizontal metres) an S-P location may be from the truth and still
# be the drone: well above the honest 95 % accuracy, well below the ghosts'
# 4 m extra range seen from 80 m and more.
TRACK_GATE_M = 5.0
# A drone id: an objectId within TRACK_GATE_M of the truth in at least this many
# S-P reports. A ghost (a few reports, metres off) is not one; both halves of
# a split are.
DRONE_ID_MIN = 5
ENTERING, LEAVING = "OBJECT_ENTERING_AREA", "OBJECT_LEAVING_AREA"
U64_MAX = 2**64 - 1
CAPTURE_PATH = "/var/lib/nextgcore/sen2.jsonl"


def jsonl(path):
    """The JSON lines of a file ([] when it is missing); a bad line is an error."""
    if not path.exists():
        return []
    out = []
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"{path.name}:{n}: {e}") from e
    return out


def truth_lines(path):
    """A truth file's points and its unreadable lines, a partial last line
    among them (relay_integrity judges both)."""
    rows, bad = [], 0
    for line in text(path).splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            bad += 1
    return rows, bad


def text(path):
    return path.read_text() if path.exists() else ""


# --- WGS-84 (as senfd's geo.rs: exact, through ECEF) ------------------------------
WGS84_A = 6_378_137.0
WGS84_F = 1 / 298.257_223_563
WGS84_E2 = WGS84_F * (2 - WGS84_F)


def ecef(lat, lon, h):
    la, lo = math.radians(lat), math.radians(lon)
    n = WGS84_A / math.sqrt(1 - WGS84_E2 * math.sin(la) ** 2)
    return ((n + h) * math.cos(la) * math.cos(lo), (n + h) * math.cos(la) * math.sin(lo),
            (n * (1 - WGS84_E2) + h) * math.sin(la))


def to_enu(lat, lon, h, origin=ORIGIN):
    """A WGS-84 point as (east, north, up) metres about `origin`."""
    x, y, z = ecef(lat, lon, h)
    x0, y0, z0 = ecef(*origin)
    dx, dy, dz = x - x0, y - y0, z - z0
    la, lo = math.radians(origin[0]), math.radians(origin[1])
    e = -math.sin(lo) * dx + math.cos(lo) * dy
    n = -math.sin(la) * math.cos(lo) * dx - math.sin(la) * math.sin(lo) * dy + math.cos(la) * dz
    u = math.cos(la) * math.cos(lo) * dx + math.cos(la) * math.sin(lo) * dy + math.sin(la) * dz
    return e, n, u


def rfc3339_ms(t):
    """An RFC 3339 time with a Z as Unix-epoch milliseconds."""
    d = datetime.datetime.strptime(t.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S.%f%z")
    return round(d.timestamp() * 1000)


def truth_at(truth, t_ms):
    """The truth's (x, y) at `t_ms`, linear between its points; None outside."""
    if not truth or not truth[0]["t_ms"] <= t_ms <= truth[-1]["t_ms"]:
        return None
    lo, hi = 0, len(truth) - 1
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if truth[mid]["t_ms"] <= t_ms:
            lo = mid
        else:
            hi = mid
    a, b = truth[lo], truth[hi]
    f = 0.0 if b["t_ms"] == a["t_ms"] else (t_ms - a["t_ms"]) / (b["t_ms"] - a["t_ms"])
    return a["x"] + f * (b["x"] - a["x"]), a["y"] + f * (b["y"] - a["y"])


class Run:
    def __init__(self, d):
        self.d = Path(d)
        self.actions = jsonl(self.d / "af" / "af.jsonl")
        self.notifies = jsonl(self.d / "af" / "af-notifies.jsonl")
        self.truth, self.truth_bad = truth_lines(self.d / "truth.jsonl")
        self.truth_af_text = text(self.d / "truth-af.jsonl")
        self.truth_af, self.truth_af_bad = truth_lines(self.d / "truth-af.jsonl")
        self.senf_log = text(self.d / "senf.log")

    def acts(self, action):
        return [a for a in self.actions if a.get("action") == action]

    def notes(self, kind, role):
        return [n for n in self.notifies if n.get("kind") == kind and n.get("role") == role]

    def track(self):
        """(truth-associated objectId, its matched reports, per-id matches):
        each S-P object's location against the truth at its own time."""
        if not hasattr(self, "_track"):
            hits = {}
            for n in self.notes("report", "periodic"):
                for o in n.get("body", {}).get("objects") or []:
                    loc = o.get("location") or {}
                    pt = loc.get("point") or {}
                    try:
                        e, nn, _ = to_enu(pt["lat"], pt["lon"], loc.get("altitude", 0.0))
                        at = truth_at(self.truth_af, rfc3339_ms(o["timestampOfLocationEstimate"]))
                    except (KeyError, TypeError, ValueError):
                        continue
                    if at is not None and math.hypot(e - at[0], nn - at[1]) <= TRACK_GATE_M:
                        oid = str(o.get("objectId"))
                        hits[oid] = hits.get(oid, 0) + 1
            best = max(hits, key=hits.get) if hits else None
            self._track = (best, hits.get(best, 0), hits)
        return self._track

    def object_ids(self):
        """Every objectId the AF was told about, as received."""
        ids = []
        for n in self.notes("report", "periodic"):
            for o in n.get("body", {}).get("objects") or []:
                ids.append(o.get("objectId"))
        for n in self.notes("event", "event"):
            ids.append((n.get("body", {}).get("event") or {}).get("objectId"))
        return ids


# --- every arm -------------------------------------------------------------------

def af_exit(r):
    rc = text(r.d / "af" / "exit").strip()
    return rc == "0", f"exit {rc or '(none)'}"


def af_subscribed(r):
    subs = r.acts("subscribed")
    roles = sorted(s.get("role") for s in subs)
    ok = roles == ["event", "periodic"] and len({s.get("sub") for s in subs}) == 2
    return ok, f"{len(subs)} subscribed, roles {roles}"


def af_terminated(r):
    subs = {s.get("sub") for s in r.acts("subscribed")}
    ended = [t.get("sub") for t in r.acts("terminated")]
    ok = len(ended) == 2 and set(ended) == subs
    return ok, f"terminated {sorted(map(str, ended))} of {sorted(map(str, subs))}"


def sp_period(r):
    reps = r.notes("report", "periodic")
    sub = next((s for s in r.acts("subscribed") if s.get("role") == "periodic"), None)
    if sub is None or len(reps) < 2:
        return False, f"{len(reps)} S-P reports"
    w0, w1 = sub.get("window", [0, 0])
    expected = (w1 - w0) * 1000 // SP_PERIOD_MS
    ids = [n.get("body", {}).get("reportId") for n in reps]
    consecutive = all(isinstance(i, int) for i in ids) and all(
        b == a + 1 for a, b in zip(ids, ids[1:]))
    gaps = [b["tMs"] - a["tMs"] for a, b in zip(reps, reps[1:])]
    med = statistics.median(gaps)
    ok = (consecutive and len(reps) >= SP_MIN_SHARE * expected
          and abs(med - SP_PERIOD_MS) <= SP_PERIOD_TOLERANCE_MS)
    return ok, (f"{len(reps)} reports of {expected} expected, median gap {med:.0f} ms, "
                f"reportIds {'consecutive' if consecutive else 'NOT consecutive'}")


def relay_integrity(r):
    ue, af = len(r.truth), len(r.truth_af)
    if ue == 0:
        return False, "the UE wrote no truth"
    if r.truth_af_text and not r.truth_af_text.endswith("\n"):
        return False, "the AF's copy ends in a partial line"
    if r.truth_bad or r.truth_af_bad:
        return False, f"unreadable truth lines: UE {r.truth_bad}, AF {r.truth_af_bad}"
    ts = [p.get("t_ms") for p in r.truth_af]
    if not all(isinstance(t, int) for t in ts):
        return False, "a truth line without an integer t_ms"
    bad = [(a, b) for a, b in zip(ts, ts[1:]) if b <= a]
    gap = max((b - a for a, b in zip(ts, ts[1:])), default=0)
    ok = ue == af and not bad and gap <= TRUTH_GAP_MAX_MS
    return ok, (f"UE {ue} lines, AF {af}, largest gap {gap} ms (max {TRUTH_GAP_MAX_MS}), "
                f"{len(bad)} not rising")


# --- honest ------------------------------------------------------------------------

def assistance_accepted(r):
    posts = r.acts("assistance")
    bad = [a for a in posts if a.get("dropped") or not 200 <= int(a.get("status", 0)) < 300]
    end = (r.acts("assistance-ended") or [{}])[-1]
    ok = (posts and not bad and end.get("sent", 0) > 0 and end.get("dropped") == 0
          and end.get("malformed") == 0 and end.get("outOfOrder") == 0)
    return ok, (f"{len(posts)} POSTs, {len(bad)} refused, sent {end.get('sent')}, "
                f"dropped {end.get('dropped')}, malformed {end.get('malformed')}, "
                f"out of order {end.get('outOfOrder')}")


def sen2_capture(r):
    opened = f"SEN2 capture to {CAPTURE_PATH}" in r.senf_log
    n = len(jsonl(r.d / "sen2.jsonl"))
    return opened and n > 0, f"opened {opened}, {n} captured lines"


def status_fields(t):
    """`key: value` or `key=value` pairs of an nr-cli sen2-status reply."""
    return {k: v.strip() for k, v in re.findall(r"(?m)^\s*([a-z_]+)\s*[:=]\s*(.*?)\s*$", t)}


def gnb_sen2_status(r):
    out, ok = [], True
    for g in ("west", "east"):
        f = status_fields(text(r.d / f"sen2-status-{g}.txt"))
        sent = f.get("reports_sent", "")
        err = f.get("last_error", "").strip("'\"")
        good = sent.isdigit() and int(sent) > 0 and err in ("", "-", "none", "null", "~")
        ok &= good
        out.append(f"{g} reports_sent={sent or '?'} last_error={err or '-'}")
    return ok, ", ".join(out)


def object_ids(r):
    ids = r.object_ids()
    bad = [i for i in ids if not (isinstance(i, str) and re.fullmatch(r"[1-9][0-9]*", i)
                                  and int(i) <= U64_MAX)]
    return bool(ids) and not bad, f"{len(ids)} objectIds, {len(bad)} not decimal u64 >= 1 {bad[:3]}"


def truth_track(r):
    oid, n, hits = r.track()
    others = sorted(set(map(str, r.object_ids())) - {oid})
    return n >= SP_MIN_TRACKED, (
        f"objectId {oid} within {TRACK_GATE_M:g} m of the truth in {n} S-P reports "
        f"(min {SP_MIN_TRACKED}); per id {dict(sorted(hits.items()))}; other ids {others[:5]}")


def se_enter_leave(r):
    drone = sorted(i for i, n in r.track()[2].items() if n >= DRONE_ID_MIN)
    evs = [n.get("body", {}) for n in r.notes("event", "event")]
    rids = [e.get("reportId") for e in evs]
    mine = [(e.get("event") or {}) for e in evs
            if str((e.get("event") or {}).get("objectId")) in drone]
    types = [m.get("type") for m in mine]
    times = [m.get("eventTime") or "" for m in mine]
    ok = (types == [ENTERING, LEAVING] and times[0] < times[1]
          and rids == list(range(1, len(rids) + 1)))
    return ok, (f"drone ids {drone}: events {types} at {times}; reportIds {rids} "
                f"({len(evs) - len(mine)} for other objects)")


# --- off -------------------------------------------------------------------------------

def assistance_404(r):
    posts = r.acts("assistance")
    st = sorted({str(a.get("status")) for a in posts})
    ok = bool(posts) and st == ["404"] and all(a.get("dropped") for a in posts)
    return ok, f"{len(posts)} POSTs, statuses {st}"


def sen2_no_capture(r):
    opened = "SEN2 capture to" in r.senf_log
    warned = any("capture_path" in line and "WARN" in line for line in r.senf_log.splitlines())
    n = len(jsonl(r.d / "sen2.jsonl"))
    return not opened and warned and n == 0, f"opened {opened}, WARN {warned}, {n} captured lines"


EVERY = [af_exit, af_subscribed, af_terminated, sp_period, relay_integrity]
HONEST = [assistance_accepted, sen2_capture, gnb_sen2_status, object_ids, truth_track,
          se_enter_leave]
# Not judged in the variant arms until (b) gives them their own checks.
NOT_IN_VARIANTS = {"truth_track", "se_enter_leave"}
OFF = [assistance_404, sen2_no_capture]
CONTRACT = {"se_enter_leave": "C5b2"}


def analyze(d, mode, variant="none"):
    r = Run(d)
    results = []
    checks = EVERY + (HONEST if mode == "honest" else OFF)
    if variant != "none":
        checks = [c for c in checks if c.__name__ not in NOT_IN_VARIANTS]
    for check in checks:
        try:
            ok, detail = check(r)
        except Exception as e:  # a check that cannot read its input fails
            ok, detail = False, f"{type(e).__name__}: {e}"
        tag = f" [contract {CONTRACT[check.__name__]}]" if check.__name__ in CONTRACT else ""
        results.append((check.__name__, bool(ok), detail + tag))
    return results


def main(argv):
    if len(argv) != 4 or argv[2] not in ("honest", "off") or argv[3] not in (
            "none", "biased", "overconfident") or (argv[2] == "off" and argv[3] != "none"):
        print(__doc__.splitlines()[2].strip(), file=sys.stderr)
        return 2
    try:
        results = analyze(argv[1], argv[2], argv[3])
    except ValueError as e:
        print(f"FAIL input: {e}")
        return 1
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
    failed = [n for n, ok, _ in results if not ok]
    print(f"d442a {argv[2]} variant={argv[3]}: "
          + ("PASS" if not failed else f"FAIL ({', '.join(failed)})"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
