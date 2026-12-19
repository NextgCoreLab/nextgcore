#!/usr/bin/env python3
"""analyze.py's fixtures and controls (nextgsim#469 C8), run by test-scenario.sh.

    fixtures.py --self-test           every control, in a temporary directory
    fixtures.py <dir> <honest|off>    write one passing run into <dir>

A fixture is a run directory as scenario.sh leaves it, built from the agreed
wire contracts, not from a real run:
  - the AF's records: nsenf_af_probe's af.jsonl and af-notifies.jsonl (C6);
  - S-P Notify {notificationCorrelationId, reportId (consecutive), objects[]}
    (C3b2), each object C4b2's (nextgcore report.rs): objectId a decimal u64
    string from 1, never reused; location a POINT_ALTITUDE_UNCERTAINTY about
    senf.tracking.origin; timestampOfLocationEstimate RFC 3339 ms. The passing
    run carries GHOSTS ghost tracks (each a few reports, metres off the drone),
    as the honest 100 ms tracker leaves up to 3 a run (C4a3 calibration_live);
  - S-E Notify {notificationCorrelationId, reportId from 1, event {type
    OBJECT_ENTERING_AREA | OBJECT_LEAVING_AREA, objectId, eventTime RFC 3339
    ms}}, one event each (C5b2, builder-pcc);
  - the UE's truth {"t_ms","x","y","z"}, one line per 1 s heartbeat round;
  - senfd's `SEN2 capture to <path>` line (#2495) and its WARN naming
    capture_path when the demo is off (capture.rs).
The S-E members are re-verified against real output when C5b2 merges.

The self-test runs analyze.py on the passing fixture of each arm (every check
must pass), then on each control: a fixture with one fault, which must fail
the check it names. Positive controls (a gap of exactly the maximum) must pass.
"""

import copy
import json
import math
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import analyze as A  # noqa: E402  (the geodesy and the origin)

T0_MS = 1_797_600_000_000
WINDOW_S = 240
FLIGHT = range(20, 130)  # the seconds of the run the drone is tracked
ENTER_S, LEAVE_S = 31, 50  # x 26.5 and 46.5 at 1 m/s from x 15 after 20 s
CAPTURE = "/var/lib/nextgcore/sen2.jsonl"
# The ghost tracks of the passing run: (objectId, first report, reports, metres
# east of the drone). 6 m and more: outside analyze.py's TRACK_GATE_M.
GHOSTS = [("2", 25, 2, 6.0), ("3", 60, 1, -8.0), ("4", 95, 3, 7.5)]


def to_geodetic(e, n, u, origin=A.ORIGIN):
    """A local ENU point about `origin` as (lat, lon, height): the inverse of
    analyze.to_enu, through ECEF (Bowring's iteration, converged far below a
    millimetre)."""
    la0, lo0 = math.radians(origin[0]), math.radians(origin[1])
    x0, y0, z0 = A.ecef(*origin)
    x = x0 - math.sin(lo0) * e - math.sin(la0) * math.cos(lo0) * n + math.cos(la0) * math.cos(lo0) * u
    y = y0 + math.cos(lo0) * e - math.sin(la0) * math.sin(lo0) * n + math.cos(la0) * math.sin(lo0) * u
    z = z0 + math.cos(la0) * n + math.sin(la0) * u
    lon = math.atan2(y, x)
    p = math.hypot(x, y)
    lat = math.atan2(z, p * (1 - A.WGS84_E2))
    for _ in range(10):
        nn = A.WGS84_A / math.sqrt(1 - A.WGS84_E2 * math.sin(lat) ** 2)
        h = p / math.cos(lat) - nn
        lat = math.atan2(z, p * (1 - A.WGS84_E2 * nn / (nn + h)))
    nn = A.WGS84_A / math.sqrt(1 - A.WGS84_E2 * math.sin(lat) ** 2)
    return math.degrees(lat), math.degrees(lon), p / math.cos(lat) - nn


def sp_object(oid, t_ms, e, n, u):
    """One S-P object as C4b2 writes it, at local ENU (e, n, u) at `t_ms`."""
    lat, lon, h = to_geodetic(e, n, u)
    return {"objectId": oid,
            "location": {"shape": "POINT_ALTITUDE_UNCERTAINTY",
                         "point": {"lon": lon, "lat": lat}, "altitude": h,
                         "uncertaintyEllipse": {"semiMajor": 1.2, "semiMinor": 0.8,
                                                "orientationMajor": 90},
                         "uncertaintyAltitude": 1.0, "confidence": 95},
            "velocity": {"hSpeed": 3.6, "bearing": 90, "vSpeed": 0.0,
                         "vDirection": "UPWARD"},
            "timestampOfLocationEstimate": rfc3339(t_ms),
            "detectionTime": rfc3339(t_ms - 40)}


def rfc3339(ms):
    import datetime
    t = datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def run(mode):
    """One passing run of the arm, as data."""
    on = mode == "honest"
    w0 = T0_MS // 1000
    subs = [{"action": "subscribed", "role": "periodic", "sub": "1", "correlationId": "c-p",
             "window": [w0, w0 + WINDOW_S]},
            {"action": "subscribed", "role": "event", "sub": "2", "correlationId": "c-e",
             "window": [w0, w0 + WINDOW_S]}]
    truth = [{"t_ms": T0_MS + 1000 * s, "x": 15 + max(0, s - 20) if s < 110 else 105,
              "y": 0, "z": 30} for s in range(0, 130)]
    actions = list(subs)
    for b in range(0, len(truth), 10):
        n = min(10, len(truth) - b)
        actions.append({"action": "assistance", "sub": "1", "n": n, "status": 204} if on else
                       {"action": "assistance", "sub": "1", "n": n, "status": 404,
                        "cause": "RESOURCE_NOT_FOUND", "dropped": True})
    actions.append({"action": "assistance-ended", "sent": len(truth) if on else 0,
                    "dropped": 0 if on else len(truth), "malformed": 0, "outOfOrder": 0})
    notes = []
    for i in range(WINDOW_S):
        objs = []
        if on and i in FLIGHT:
            p = truth[i]
            objs.append(sp_object("1", p["t_ms"], p["x"], p["y"], p["z"]))
            for oid, first, k, de in GHOSTS:
                if first <= i < first + k:
                    objs.append(sp_object(oid, p["t_ms"], p["x"] + de, p["y"], p["z"]))
        notes.append({"kind": "report", "role": "periodic", "sub": "1", "correlationId": "c-p",
                      "status": 204, "tMs": T0_MS + 1000 * i + 3,
                      "body": {"notificationCorrelationId": "c-p", "reportId": i, "objects": objs}})
    if on:
        for rid, (s, typ) in enumerate([(ENTER_S, "OBJECT_ENTERING_AREA"),
                                        (LEAVE_S, "OBJECT_LEAVING_AREA")], 1):
            notes.append({"kind": "event", "role": "event", "sub": "2", "correlationId": "c-e",
                          "status": 204, "tMs": T0_MS + 1000 * s + 200,
                          "body": {"notificationCorrelationId": "c-e", "reportId": rid,
                                   "event": {"type": typ, "objectId": "1",
                                             "eventTime": rfc3339(T0_MS + 1000 * s)}}})
    for sub, role in (("1", "periodic"), ("2", "event")):
        notes.append({"kind": "termination", "role": role, "sub": sub, "status": 204,
                      "tMs": T0_MS + 1000 * WINDOW_S + 5,
                      "body": {"terminationCause": "SENSING_WINDOW_EXPIRED"}})
        actions.append({"action": "terminated", "role": role, "sub": sub,
                        "cause": "SENSING_WINDOW_EXPIRED"})
    senf_log = ("2026-12-18T12:00:00Z [INFO] SENF registered with NRF (nfType SENF, id=x)\n"
                + (f"2026-12-18T12:00:00Z [INFO] SEN2 capture to {CAPTURE}\n" if on else
                   f"2026-12-18T12:00:00Z [WARN] senf.sen2.capture_path {CAPTURE} ignored: "
                   "the SEN2 capture belongs to demo d442a-senf-tracking\n"))
    status = "state: ACTIVE\nreports_sent: 118\nlast_error:\n" if on else ""
    return {"exit": "0\n", "actions": actions, "notes": notes, "truth": truth,
            "truth_af": copy.deepcopy(truth), "senf_log": senf_log,
            "sen2": [{"sene": "west", "report": {}}] * (5 if on else 0),
            "status": {"west": status, "east": status}}


def lines(rows):
    return "".join(json.dumps(r) + "\n" for r in rows)


def write(d, f):
    d = Path(d)
    (d / "af").mkdir(parents=True, exist_ok=True)
    (d / "af" / "exit").write_text(f["exit"])
    (d / "af" / "af.jsonl").write_text(lines(f["actions"]))
    (d / "af" / "af-notifies.jsonl").write_text(lines(f["notes"]))
    (d / "truth.jsonl").write_text(lines(f["truth"]))
    (d / "truth-af.jsonl").write_text(f.get("truth_af_raw", lines(f["truth_af"])))
    (d / "senf.log").write_text(f["senf_log"])
    (d / "sen2.jsonl").write_text(lines(f["sen2"]))
    for g, t in f["status"].items():
        (d / f"sen2-status-{g}.txt").write_text(t)


# --- the faults --------------------------------------------------------------------

def notes_of(f, kind, role):
    return [n for n in f["notes"] if n["kind"] == kind and n["role"] == role]


def drop_truth(f, i):
    for k in ("truth", "truth_af"):
        del f[k][i]


def shift_truth(f, i, ms):
    for k in ("truth", "truth_af"):
        f[k][i]["t_ms"] += ms


def set_exit(f):
    f["exit"] = "5\n"


def drop_event_sub(f):
    f["actions"] = [a for a in f["actions"] if not (a["action"] == "subscribed" and a["role"] == "event")]


def drop_termination(f):
    f["actions"] = [a for a in f["actions"] if not (a["action"] == "terminated" and a["role"] == "event")]


def halve_reports(f):
    keep = notes_of(f, "report", "periodic")[::2]
    f["notes"] = [n for n in f["notes"] if n["kind"] != "report" or n in keep]
    for i, n in enumerate(keep):
        n["body"]["reportId"] = i


def skip_report_id(f):
    for n in notes_of(f, "report", "periodic")[100:]:
        n["body"]["reportId"] += 1


def af_line_short(f):
    del f["truth_af"][-1]


def gap_over(f):
    # one heartbeat round lost: 2000 ms between two points, in both copies
    drop_truth(f, 60)


def gap_at_max(f):
    # 1500 ms exactly passes
    for k in ("truth", "truth_af"):
        for p in f[k][61:]:
            p["t_ms"] += 500


def not_rising(f):
    shift_truth(f, 70, -1000)


def partial_line(f):
    raw = lines(f["truth_af"])
    f["truth_af_raw"] = raw + '{"t_ms": 1797600130000, "x": 10'


def assistance_refused(f):
    a = next(a for a in f["actions"] if a["action"] == "assistance")
    a.update(status=403, cause="AF_NOT_ALLOWED", dropped=True)


def assistance_malformed(f):
    end = next(a for a in f["actions"] if a["action"] == "assistance-ended")
    end["malformed"] = 1


def no_capture(f):
    f["sen2"] = []


def capture_not_opened(f):
    f["senf_log"] = f["senf_log"].replace("SEN2 capture to", "SEN2 capture TO")


def east_error(f):
    f["status"]["east"] = "state: ACTIVE\nreports_sent: 40\nlast_error: token refused by the NRF\n"


def west_silent(f):
    f["status"]["west"] = "state: IDLE\nreports_sent: 0\nlast_error:\n"


def drone_reports(f):
    """The drone's S-P objects (objectId "1"), in report order."""
    return [o for n in notes_of(f, "report", "periodic") for o in n["body"]["objects"]
            if o["objectId"] == "1"]


def move_drone(f, de):
    """The drone's S-P locations `de` metres east of the truth."""
    for o in drone_reports(f):
        loc = o["location"]
        e, n, u = A.to_enu(loc["point"]["lat"], loc["point"]["lon"], loc["altitude"])
        lat, lon, h = to_geodetic(e + de, n, u)
        loc["point"].update(lat=lat, lon=lon)
        loc["altitude"] = h


def numeric_object_id(f):
    notes_of(f, "report", "periodic")[30]["body"]["objects"][0]["objectId"] = 1


def zero_object_id(f):
    for n in notes_of(f, "report", "periodic"):
        for o in n["body"]["objects"]:
            o["objectId"] = "0"
    for n in notes_of(f, "event", "event"):
        n["body"]["event"]["objectId"] = "0"


def biased_east(f):
    # 10 m east of the truth throughout: the honest arm's track is not the drone
    move_drone(f, 10.0)


def within_gate(f):
    # 4.5 m off: still the drone (TRACK_GATE_M 5)
    move_drone(f, 4.5)


def stale_timestamps(f):
    # right positions, each stamped 30 s late: compared with the wrong truth
    for o in drone_reports(f):
        t = A.rfc3339_ms(o["timestampOfLocationEstimate"]) + 30_000
        o["timestampOfLocationEstimate"] = rfc3339(t)


def late_split(f):
    # the tracker re-identifies the drone as "9" for the last 30 reports: id 1
    # keeps 80 matches, a pass
    for o in drone_reports(f)[80:]:
        o["objectId"] = "9"


def early_split(f):
    # split after 55 of 110 reports: neither id is the drone for SP_MIN_TRACKED
    for o in drone_reports(f)[55:]:
        o["objectId"] = "9"


def split_in_area(f):
    # split inside the no-fly area (report 20, x 35): ENTERING is id 1's and
    # LEAVING id 9's; both are drone ids, a pass
    for o in drone_reports(f)[20:]:
        o["objectId"] = "9"
    notes_of(f, "event", "event")[1]["body"]["event"]["objectId"] = "9"


def ghost_enters_and_leaves(f):
    # a ghost (3 reports, 6+ m off) given the drone's events: no drone event
    for n in notes_of(f, "event", "event"):
        n["body"]["event"]["objectId"] = "4"


def no_objects(f):
    for n in notes_of(f, "report", "periodic"):
        n["body"]["objects"] = []


def ghost_event(f):
    # a ghost's ENTERING between the drone's two events: reportIds stay
    # consecutive across the subscription, a pass
    ev = notes_of(f, "event", "event")
    ghost = copy.deepcopy(ev[0])
    ghost["body"]["event"]["objectId"] = "3"
    ghost["tMs"] += 1000
    ghost["body"]["reportId"] = 2
    ev[1]["body"]["reportId"] = 3
    f["notes"].insert(f["notes"].index(ev[1]), ghost)


def events_for_ghost(f):
    for n in notes_of(f, "event", "event"):
        n["body"]["event"]["objectId"] = "2"


def leaving_only(f):
    ev = notes_of(f, "event", "event")
    f["notes"].remove(ev[0])
    ev[1]["body"]["reportId"] = 1


def swapped_events(f):
    a, b = notes_of(f, "event", "event")
    a["body"]["event"]["type"], b["body"]["event"]["type"] = (
        b["body"]["event"]["type"], a["body"]["event"]["type"])


def off_assistance_accepted(f):
    a = next(a for a in f["actions"] if a["action"] == "assistance")
    a.update(status=204)
    a.pop("dropped")
    a.pop("cause")


def off_capture_opened(f):
    f["senf_log"] += f"2026-12-18T12:00:01Z [INFO] SEN2 capture to {CAPTURE}\n"


def off_no_warn(f):
    f["senf_log"] = "".join(l + "\n" for l in f["senf_log"].splitlines() if "WARN" not in l)


# (arm, fault, the check that must fail; None: a positive control, all pass)
CONTROLS = [
    ("honest", set_exit, "af_exit"),
    ("honest", drop_event_sub, "af_subscribed"),
    ("honest", drop_termination, "af_terminated"),
    ("honest", halve_reports, "sp_period"),
    ("honest", skip_report_id, "sp_period"),
    ("honest", af_line_short, "relay_integrity"),
    ("honest", gap_over, "relay_integrity"),
    ("honest", gap_at_max, None),
    ("honest", not_rising, "relay_integrity"),
    ("honest", partial_line, "relay_integrity"),
    ("honest", assistance_refused, "assistance_accepted"),
    ("honest", assistance_malformed, "assistance_accepted"),
    ("honest", no_capture, "sen2_capture"),
    ("honest", capture_not_opened, "sen2_capture"),
    ("honest", east_error, "gnb_sen2_status"),
    ("honest", west_silent, "gnb_sen2_status"),
    ("honest", numeric_object_id, "object_ids"),
    ("honest", zero_object_id, "object_ids"),
    ("honest", biased_east, "truth_track"),
    ("honest", within_gate, None),
    ("honest", stale_timestamps, "truth_track"),
    ("honest", late_split, None),
    ("honest", early_split, "truth_track"),
    ("honest", split_in_area, None),
    ("honest", ghost_enters_and_leaves, "se_enter_leave"),
    ("honest", no_objects, "truth_track"),
    ("honest", ghost_event, None),
    ("honest", events_for_ghost, "se_enter_leave"),
    ("honest", leaving_only, "se_enter_leave"),
    ("honest", swapped_events, "se_enter_leave"),
    ("off", set_exit, "af_exit"),
    ("off", gap_over, "relay_integrity"),
    ("off", off_assistance_accepted, "assistance_404"),
    ("off", off_capture_opened, "sen2_no_capture"),
    ("off", off_no_warn, "sen2_no_capture"),
]


def analyze(d, mode, variant="none"):
    p = subprocess.run([sys.executable, str(HERE / "analyze.py"), str(d), mode, variant],
                       capture_output=True, text=True, check=False)
    failed = {l.split()[1].rstrip(":") for l in p.stdout.splitlines() if l.startswith("FAIL ")}
    return p.returncode, failed, p.stdout + p.stderr


def self_test():
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("honest", "off"):
            d = Path(tmp) / f"pass-{mode}"
            write(d, run(mode))
            rc, failed, out = analyze(d, mode)
            if rc != 0:
                bad += 1
                print(f"FAIL passing {mode} fixture: rc {rc}\n{out}")
            else:
                print(f"ok   passing {mode} fixture")
        for mode, fault, check in CONTROLS:
            f = run(mode)
            fault(f)
            d = Path(tmp) / f"{mode}-{fault.__name__}"
            write(d, f)
            rc, failed, out = analyze(d, mode)
            if check is None:
                good = rc == 0
            else:
                # the named check fails; nothing beyond what the fault touches
                good = rc == 1 and check in failed
            if not good:
                bad += 1
                print(f"FAIL control {mode}/{fault.__name__} (want {check or 'pass'}): "
                      f"rc {rc}, failed {sorted(failed)}\n{out}")
            else:
                print(f"ok   control {mode}/{fault.__name__} -> "
                      f"{check or 'pass'} (failed {sorted(failed)})")
        # the variant arms skip truth_track and se_enter_leave (they come with (b))
        f = run("honest")
        biased_east(f)
        d = Path(tmp) / "variant-biased"
        write(d, f)
        rc, failed, out = analyze(d, "honest", "biased")
        if rc != 0 or "truth_track" in out or "se_enter_leave" in out:
            bad += 1
            print(f"FAIL variant biased: rc {rc}, failed {sorted(failed)}\n{out}")
        else:
            print("ok   variant biased: the honest-only checks are not judged")
        rc = subprocess.run([sys.executable, str(HERE / "analyze.py"), tmp, "off", "biased"],
                            capture_output=True, check=False).returncode
        if rc != 2:
            bad += 1
            print(f"FAIL usage: off with a variant gave rc {rc}, want 2")
        else:
            print("ok   usage: off with a variant is refused (2)")
    print(f"fixtures self-test: {len(CONTROLS) + 4 - bad}/{len(CONTROLS) + 4} ok")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) == 3 and sys.argv[2] in ("honest", "off"):
        write(sys.argv[1], run(sys.argv[2]))
        sys.exit(0)
    print(__doc__.splitlines()[2].strip(), file=sys.stderr)
    sys.exit(2)
