#!/usr/bin/env python3
"""analyze.py's fixtures and controls (nextgsim#469 C8), run by test-scenario.sh.

    fixtures.py --self-test           every control, in a temporary directory
    fixtures.py <dir> <honest|off>    write one passing run into <dir>

A fixture is the k8s side of a run directory as scenario.sh leaves it (the
layout nextgsim's d442a_score.py reads), built from the agreed contracts, not
from a real run:
  - the AF's records: nsenf_af_probe's af.jsonl and af-notifies.jsonl (C6),
    and its exit status (af-exit);
  - S-P Notify {notificationCorrelationId, reportId (consecutive), objects[]}
    (C3b2); the objects are the scorer's, so they are left empty here;
  - the UE's truth {"t_ms","x","y","z"}, one line per 1 s heartbeat round,
    and the AF's relayed copy of it;
  - senfd's `SEN2 capture to <path>` line (#2495) and its capture file;
  - each gNB's nr-cli sen2-status reply (nextgsim's Status, JSON) and its log:
    the first SEN2 setup fails (the NRF does not trust the gNB's JWK yet) and
    recovers once scenario.sh has put the JWK in the NRF's trust store, as on
    the first k8s run, so `last_error` holds that setup failure.
The demo's own verdict (track, selection, validation, area events, the off
arm) is tested in test-scenario.sh on nextgsim's scorer fixtures.

The self-test runs analyze.py on the passing fixture of each arm (every check
must pass), then on each control: a fixture with one fault, which must fail
the check it names. Positive controls (a gap of exactly the maximum) must pass.
"""

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

T0_MS = 1_797_600_000_000
WINDOW_S = 240
CAPTURE = "/var/lib/nextgcore/sen2.jsonl"
END_MS = T0_MS + 1000 * WINDOW_S
SETUP_ERROR = ('setup: the NRF refused the access token request: status 400, '
               'error Some("invalid_client")')


def status(sene, sent):
    """An nr-cli sen2-status reply, as the gNB prints it."""
    return json.dumps({
        "sene_id": sene, "state": "IDLE", "senf": None, "setups": 1,
        "last_setup_ms": T0_MS - 5000, "report_period_ms": 1000, "reports_sent": sent,
        "reports_failed": 0, "periods_skipped": 0, "consent_denied": 0, "detections_cut": 0,
        "dropped_beyond_range": 0, "doppler_omitted": 0, "max_detections": 64,
        "last_error": SETUP_ERROR, "d442a_bias_dropped": 0, "hints_ignored": 0,
    }, indent=2) + "\n"


def gnb_log_line(t, level, msg):
    """One gNB log line as `kubectl logs --timestamps` gives it (ANSI and all)."""
    return (f"2026-12-18T12:00:{t:02d}.000000000Z 2026-12-18T12:00:{t:02d}.000000Z "
            f"\x1b[32m{level}\x1b[0m \x1b[2mnextgsim_gnb::sene\x1b[0m: {msg}\n")


def gnb_log(sene):
    """The gNB's first setup refused, then its recovery and setup."""
    return (gnb_log_line(1, " INFO", f"SEN2 client started sene={sene}")
            + gnb_log_line(2, " WARN", f"SEN2 setup failed sene={sene}: {SETUP_ERROR[7:]}")
            + gnb_log_line(9, " INFO", f"SEN2 recovered sene={sene}")
            + gnb_log_line(9, " INFO", f"SEN2 setup sene={sene} state=IDLE period_ms=1000"))


def run(mode):
    """One passing run of the arm, as data."""
    on = mode == "honest"
    w0 = T0_MS // 1000
    subs = [{"action": "subscribed", "role": "periodic", "sub": "1", "correlationId": "c-p",
             "window": [w0, w0 + WINDOW_S], "tMs": T0_MS},
            {"action": "subscribed", "role": "event", "sub": "2", "correlationId": "c-e",
             "window": [w0, w0 + WINDOW_S], "tMs": T0_MS + 9}]
    truth = [{"t_ms": T0_MS + 1000 * s, "x": 15 + max(0, s - 20) if s < 110 else 105,
              "y": 0, "z": 30} for s in range(0, 130)]
    actions = list(subs)
    for b in range(0, len(truth), 10):
        n = min(10, len(truth) - b)
        t = T0_MS + 1000 * (b + n) + 2
        actions.append({"action": "assistance", "sub": "1", "n": n, "status": 204, "tMs": t}
                       if on else
                       {"action": "assistance", "sub": "1", "n": n, "status": 404,
                        "cause": "RESOURCE_NOT_FOUND", "dropped": True, "tMs": t})
    actions.append({"action": "assistance-ended", "sent": len(truth) if on else 0,
                    "dropped": 0 if on else len(truth), "malformed": 0, "outOfOrder": 0,
                    "tMs": END_MS + 1000})
    notes = []
    for i in range(WINDOW_S):
        notes.append({"kind": "report", "role": "periodic", "sub": "1", "correlationId": "c-p",
                      "status": 204, "tMs": T0_MS + 1000 * i + 3,
                      "body": {"notificationCorrelationId": "c-p", "reportId": i, "objects": []}})
    for sub, role in (("1", "periodic"), ("2", "event")):
        notes.append({"kind": "termination", "role": role, "sub": sub, "status": 204,
                      "tMs": T0_MS + 1000 * WINDOW_S + 5,
                      "body": {"terminationCause": "SENSING_WINDOW_EXPIRED"}})
        actions.append({"action": "terminated", "role": role, "sub": sub,
                        "cause": "SENSING_WINDOW_EXPIRED", "tMs": END_MS + 5})
    senf_log = ("2026-12-18T12:00:00.000000000Z INFO SENF registered with NRF (nfType SENF, id=x)\n"
                + (f"2026-12-18T12:00:00.000000000Z INFO SEN2 capture to {CAPTURE}\n" if on else
                   f"2026-12-18T12:00:00.000000000Z WARN senf.sen2.capture_path {CAPTURE} ignored: "
                   "the SEN2 capture belongs to demo d442a-senf-tracking\n"))
    return {"exit": "0\n", "actions": actions, "notes": notes, "truth": truth,
            "truth_af": copy.deepcopy(truth), "senf_log": senf_log,
            "sen2": [{"endpoint": "reports", "request": {}}] * (5 if on else 0),
            "status": {g: status(g, 118) if on else "" for g in ("west", "east")},
            "gnb_log": {g: gnb_log(g) if on else "" for g in ("west", "east")}}


def lines(rows):
    return "".join(json.dumps(r) + "\n" for r in rows)


def write(d, f):
    d = Path(d)
    (d / "sen2").mkdir(parents=True, exist_ok=True)
    (d / "af-exit").write_text(f["exit"])
    (d / "af.jsonl").write_text(lines(f["actions"]))
    (d / "af-notifies.jsonl").write_text(lines(f["notes"]))
    (d / "truth.jsonl").write_text(lines(f["truth"]))
    (d / "truth-af.jsonl").write_text(f.get("truth_af_raw", lines(f["truth_af"])))
    (d / "senf.log").write_text(f["senf_log"])
    (d / "sen2" / "sen2.jsonl").write_text(lines(f["sen2"]))
    for g, t in f["status"].items():
        (d / f"sen2-status-{g}.txt").write_text(t)
    for g, t in f["gnb_log"].items():
        (d / f"gnb-{g}.log").write_text(t)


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


def no_sp_window(f):
    for a in f["actions"]:
        if a["action"] == "subscribed" and a["role"] == "periodic":
            del a["window"]


def ue_past_window(f):
    # the UE writes on after the relay stops: past the window's end only
    f["truth"] += [{"t_ms": END_MS + 1 + 1000 * i, "x": 105, "y": 0, "z": 30} for i in range(3)]


def ue_at_window_end(f):
    # a point at the window's end itself is one the AF needed
    f["truth"].append({"t_ms": END_MS, "x": 105, "y": 0, "z": 30})


def af_copy_differs(f):
    f["truth_af"][50]["x"] += 1


def late_post(f, dt_ms, cause="SUBSCRIPTION_NOT_FOUND", sub="1", dropped=1):
    """An assistance POST refused 404 at END_MS + dt_ms, before the feed ends."""
    i = next(i for i, a in enumerate(f["actions"]) if a["action"] == "assistance-ended")
    f["actions"].insert(i, {"action": "assistance", "sub": sub, "n": 1, "status": 404,
                            "cause": cause, "dropped": True, "tMs": END_MS + dt_ms})
    f["actions"][i + 1]["dropped"] = dropped


def late_404(f):
    late_post(f, 98)


def late_404_at_end(f):
    late_post(f, 0)


def late_404_in_window(f):
    late_post(f, -1)


def late_other_cause(f):
    late_post(f, 98, cause="RESOURCE_NOT_FOUND")


def late_other_sub(f):
    late_post(f, 98, sub="2")


def late_drop_mismatch(f):
    late_post(f, 98, dropped=2)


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


def set_status(f, g, **kv):
    s = json.loads(f["status"][g])
    s.update(kv)
    f["status"][g] = json.dumps(s)


def east_error(f):
    # failing and never recovered
    f["gnb_log"]["east"] = "".join(l + "\n" for l in f["gnb_log"]["east"].splitlines()
                                   if "recovered" not in l)


def east_failed_again(f):
    # recovered, then a new spell: a report refused after the recovery
    f["gnb_log"]["east"] += gnb_log_line(30, " WARN", "SEN2 report failed sene=east: 500")


def east_other_recovered(f):
    # the recovery in east's log is another SenE's
    f["gnb_log"]["east"] = f["gnb_log"]["east"].replace("recovered sene=east", "recovered sene=west")


def west_no_log(f):
    # a last error and no log to show the recovery
    f["gnb_log"]["west"] = ""


def west_silent(f):
    set_status(f, "west", reports_sent=0)


def west_report_failed(f):
    set_status(f, "west", reports_failed=2)


def west_no_setup(f):
    set_status(f, "west", setups=0)


def west_never_failed(f):
    # no failure at all, and no log needed
    set_status(f, "west", last_error=None)
    f["gnb_log"]["west"] = ""


def west_text_status(f):
    # the text form an older nr-cli never printed: unreadable
    f["status"]["west"] = "state: IDLE\nreports_sent: 118\nlast_error:\n"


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
    ("honest", no_sp_window, "relay_integrity"),
    ("honest", ue_past_window, None),
    ("honest", ue_at_window_end, "relay_integrity"),
    ("honest", af_copy_differs, "relay_integrity"),
    ("honest", assistance_refused, "assistance_accepted"),
    ("honest", assistance_malformed, "assistance_accepted"),
    ("honest", late_404, None),
    ("honest", late_404_at_end, None),
    ("honest", late_404_in_window, "assistance_accepted"),
    ("honest", late_other_cause, "assistance_accepted"),
    ("honest", late_other_sub, "assistance_accepted"),
    ("honest", late_drop_mismatch, "assistance_accepted"),
    ("honest", no_capture, "sen2_capture"),
    ("honest", capture_not_opened, "sen2_capture"),
    ("honest", east_error, "gnb_sen2_status"),
    ("honest", east_failed_again, "gnb_sen2_status"),
    ("honest", east_other_recovered, "gnb_sen2_status"),
    ("honest", west_no_log, "gnb_sen2_status"),
    ("honest", west_silent, "gnb_sen2_status"),
    ("honest", west_report_failed, "gnb_sen2_status"),
    ("honest", west_no_setup, "gnb_sen2_status"),
    ("honest", west_never_failed, None),
    ("honest", west_text_status, "gnb_sen2_status"),
    ("off", ue_past_window, None),
    ("off", set_exit, "af_exit"),
    ("off", gap_over, "relay_integrity"),
]


def analyze(d, mode):
    p = subprocess.run([sys.executable, str(HERE / "analyze.py"), str(d), mode],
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
        rc = subprocess.run([sys.executable, str(HERE / "analyze.py"), tmp, "biased"],
                            capture_output=True, check=False).returncode
        if rc != 2:
            bad += 1
            print(f"FAIL usage: mode biased gave rc {rc}, want 2")
        else:
            print("ok   usage: a variant is not a mode (2)")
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
