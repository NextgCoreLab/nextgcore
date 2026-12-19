#!/usr/bin/env python3
"""analyze.py's fixtures and controls (nextgsim#469 C8), run by test-scenario.sh.

    fixtures.py --self-test           every control, in a temporary directory
    fixtures.py <dir> <honest|off>    write one passing run into <dir>

A fixture is a run directory as scenario.sh leaves it, built from the agreed
wire contracts, not from a real run:
  - the AF's records: nsenf_af_probe's af.jsonl and af-notifies.jsonl (C6);
  - S-P Notify {notificationCorrelationId, reportId (consecutive), objects[]}
    (C3b2), each object's objectId a decimal u64 string from 1, never reused
    (C4b, builder-627);
  - S-E Notify {notificationCorrelationId, reportId from 1, event {type
    OBJECT_ENTERING_AREA | OBJECT_LEAVING_AREA, objectId, eventTime RFC 3339
    ms}}, one event each (C5b2, builder-pcc);
  - the UE's truth {"t_ms","x","y","z"}, one line per 1 s heartbeat round;
  - senfd's `SEN2 capture to <path>` line (#2495) and its WARN naming
    capture_path when the demo is off.
The objectId, S-P object and S-E members are re-verified against real output
when C4b2 and C5b2 merge.

The self-test runs analyze.py on the passing fixture of each arm (every check
must pass), then on each control: a fixture with one fault, which must fail
the check it names. Positive controls (a gap of exactly the maximum) must pass.
"""

import copy
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
T0_MS = 1_797_600_000_000
WINDOW_S = 240
FLIGHT = range(20, 130)  # the seconds of the run the drone is tracked
ENTER_S, LEAVE_S = 31, 50  # x 26.5 and 46.5 at 1 m/s from x 15 after 20 s
CAPTURE = "/var/lib/nextgcore/sen2.jsonl"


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
        objs = [{"objectId": "1"}] if on and i in FLIGHT else []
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
                   "2026-12-18T12:00:00Z [WARN] senf.sen2.capture_path is set but demo "
                   "d442a-senf-tracking is not active; ignored\n"))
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


def numeric_object_id(f):
    notes_of(f, "report", "periodic")[30]["body"]["objects"][0]["objectId"] = 1


def zero_object_id(f):
    for n in notes_of(f, "report", "periodic"):
        for o in n["body"]["objects"]:
            o["objectId"] = "0"
    for n in notes_of(f, "event", "event"):
        n["body"]["event"]["objectId"] = "0"


def second_object(f):
    notes_of(f, "report", "periodic")[40]["body"]["objects"].append({"objectId": "2"})


def no_objects(f):
    for n in notes_of(f, "report", "periodic"):
        n["body"]["objects"] = []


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
    ("honest", second_object, "one_object"),
    ("honest", no_objects, "sp_objects"),
    ("honest", leaving_only, "se_enter_leave"),
    ("honest", swapped_events, "se_enter_leave"),
    ("off", set_exit, "af_exit"),
    ("off", gap_over, "relay_integrity"),
    ("off", off_assistance_accepted, "assistance_404"),
    ("off", off_capture_opened, "sen2_no_capture"),
    ("off", off_no_warn, "sen2_no_capture"),
]


def analyze(d, mode):
    p = subprocess.run([sys.executable, str(HERE / "analyze.py"), str(d), mode, "none"],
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
        rc = subprocess.run([sys.executable, str(HERE / "analyze.py"), tmp, "off", "biased"],
                            capture_output=True, check=False).returncode
        if rc != 2:
            bad += 1
            print(f"FAIL usage: off with a variant gave rc {rc}, want 2")
        else:
            print("ok   usage: off with a variant is refused (2)")
    print(f"fixtures self-test: {len(CONTROLS) + 3 - bad}/{len(CONTROLS) + 3} ok")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) == 3 and sys.argv[2] in ("honest", "off"):
        write(sys.argv[1], run(sys.argv[2]))
        sys.exit(0)
    print(__doc__.splitlines()[2].strip(), file=sys.stderr)
    sys.exit(2)
