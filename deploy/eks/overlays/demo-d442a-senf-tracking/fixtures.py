#!/usr/bin/env python3
"""analyze.py's fixtures and controls (nextgsim#469 C8), run by test-scenario.sh.

    fixtures.py --self-test                         every control, in a temporary directory
    fixtures.py <dir> <honest|off> [senf-restart]   write one passing run into <dir>

A fixture is the k8s side of a run directory as scenario.sh leaves it (the
layout nextgsim's d442a_score.py reads). Every record, line and reply is
built on a template from real-run/, lines copied verbatim from the first k8s
run on a real cluster (honest arm, 2026-12-22), so the fixtures cannot drift
into a format no component writes; the self-test also holds each generated
record's keys to its template's. real-run/ leaves out only the AF's `senf`
record, which names the cluster's namespace. The parts:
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
    the first k8s run, so `last_error` holds that setup failure;
  - senf-restart: no real restart record exists yet (compose or k8s), so
    its lines are the real lines' layouts, restamped, carrying texts from
    their sources' format strings (SENF_START, SENF_SIGTERM, REFUSED,
    LAST_409 below), to be replaced by the first real run's lines. senfd's
    start line once per life (nextgcore #2520, which the real run's image
    predates), its SIGTERM line, the second life's capture and NRF lines;
    each gNB's report refused while senfd is down, then its recovery and
    setup again; each sen2-status with that second setup and those failures
    (the gNB counts a report refused or not sent, the 409 SETUP_REQUIRED
    among them); run.json's restart_ms and senf_restart_count.
The demo's own verdict (track, selection, validation, area events, the off
arm) is tested in test-scenario.sh on nextgsim's scorer fixtures.

The self-test runs analyze.py on the passing fixture of each arm (every check
must pass), then on each control: a fixture with one fault, which must fail
the check it names. Positive controls (a gap of exactly the maximum) must pass.
"""

import copy
import datetime as dt
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

REAL = HERE / "real-run"
T0_MS = 1_797_600_000_000
WINDOW_S = 240
CAPTURE = "/var/lib/nextgcore/sen2.jsonl"
END_MS = T0_MS + 1000 * WINDOW_S
# The arms: (mode, variant).
ARMS = {"honest": ("honest", "none"), "off": ("off", "none"),
        "senf-restart": ("honest", "senf-restart")}
# senf-restart: senfd's second start, after the real run's setups (01:13:01).
RESTART_AT = "2026-12-22T01:14:30"
STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?=[.Z])")


# --- the real run's templates ------------------------------------------------------

def real_rows(name):
    return [json.loads(l) for l in (REAL / name).read_text().splitlines() if l.strip()]


# west's nr-cli sen2-status reply, as printed (JSON, indent 2)
REAL_STATUS = (REAL / "sen2-status-west.txt").read_text()
# west's SEN2 lines, `kubectl logs --timestamps` with the gNB's ANSI: the first
# setup refused (invalid_client), then the recovery and the setup
REAL_GNB_LOG = (REAL / "gnb-west.log").read_text()
REAL_SENF_LOG = (REAL / "senf.log").read_text()
REAL_ACTIONS = real_rows("af.jsonl")
REAL_NOTES = real_rows("af-notifies.jsonl")
REAL_TRUTH = real_rows("truth.jsonl")


def template(rows, **match):
    """A copy of the first real row whose fields match."""
    row = next(r for r in rows if all(r.get(k) == v for k, v in match.items()))
    return copy.deepcopy(row)


def like(rows, match, **fields):
    """A real row with some fields replaced (none added)."""
    row = template(rows, **match)
    assert set(fields) <= set(row), f"{sorted(set(fields) - set(row))} not in {match}"
    row.update(fields)
    return row


def status(sene, sent):
    """An nr-cli sen2-status reply: the real one, for this SenE."""
    s = json.loads(REAL_STATUS)
    s.update(sene_id=sene, reports_sent=sent)
    return json.dumps(s, indent=2) + "\n"


def gnb_log(sene):
    """The gNB's real SEN2 lines, for this SenE."""
    return REAL_GNB_LOG.replace("sene=west", f"sene={sene}")


def gnb_warn_line(sene, what_why):
    """The real WARN line, for `SEN2 <what> failed sene=<sene>: <why>`."""
    line = REAL_GNB_LOG.splitlines()[0]
    head, _, _ = line.partition("SEN2 setup failed")
    assert head != line, "real-run/gnb-west.log starts with the setup WARN"
    what, why = what_why
    return f"{head}SEN2 {what} failed sene={sene}: {why}\n"


def restamp(line, at, s=0):
    """A real line with each of its stamps moved to `at` plus s seconds (the
    fractions kept)."""
    t = re.sub(r"(\d\d)$", lambda m: f"{int(m.group(1)) + s:02d}", at)
    return STAMP.sub(t, line)


def stamped_ms(line):
    """The kubectl stamp of a line, in Unix ms."""
    t = dt.datetime.fromisoformat(line[:19] + "+00:00").timestamp()
    return int(t) * 1000 + int(line[20:23])


def real_line(log, has):
    return next(l for l in log.splitlines() if has in l)


def senf_line(target, text):
    """A senfd line on the real NRF line's layout, with this target and text."""
    reg = real_line(REAL_SENF_LOG, "SENF registered with NRF")
    return re.sub(r"nextgcore_senfd::nrf\] .*$", lambda _: f"{target}] {text}", reg)


# senf-restart's texts no real run has logged yet (there is no real restart
# record, compose or k8s): each is its source's format string, filled in.
#   senfd main.rs started_line (#2520) and setup_signal_handlers:
SENF_START = senf_line("nextgcore_senfd", "SENF started with no track state mode=Honest origin=set")
SENF_SIGTERM = senf_line("nextgcore_senfd", "Received shutdown signal")
#   nextgsim-gnb sene/mod.rs failed() WARNs `SEN2 report failed sene=<id>:
#   <why>`; a refused connection's why is nextgsim-sbi-client's
#   SbiError::Connect, `connect to {authority} failed: {source}` (the
#   authority senf's advertised pod IP and SBI port, the address made up);
REFUSED = "connect to 10.128.2.41:7820 failed: Connection refused (os error 111)"
#   the 409's why, whose spell is already WARNed (a DEBUG line), is the last
#   error the gNB keeps (failed() prefixes `report: `).
LAST_409 = "report: 409 SETUP_REQUIRED; setting up again"


def restarted(f):
    """The senf-restart arm on a passing honest run: senfd's SIGTERM 2 s
    before its second start, each gNB's first report failure 1 s before it,
    then its recovery and setup again 2 s after; the counters to match."""
    reg = real_line(REAL_SENF_LOG, "SENF registered with NRF")
    # the first life's start line on its NRF line's stamp, its SIGTERM, then
    # the second life
    f["senf_log"] += (SENF_START + "\n" + restamp(SENF_SIGTERM, RESTART_AT, -2) + "\n" + "".join(
        restamp(l, RESTART_AT) + "\n"
        for l in (SENF_START, real_line(REAL_SENF_LOG, "SEN2 capture to"), reg)))
    for g in ("west", "east"):
        rec = real_line(f["gnb_log"][g], "SEN2 recovered")
        setup = real_line(f["gnb_log"][g], "SEN2 setup sene=")
        f["gnb_log"][g] += (restamp(gnb_warn_line(g, ("report", REFUSED)), RESTART_AT, -1)
                            + restamp(rec, RESTART_AT, 2) + "\n" + restamp(setup, RESTART_AT, 2) + "\n")
        st = json.loads(f["status"][g])
        st.update(setups=2, reports_failed=3, last_error=LAST_409,
                  last_setup_ms=stamped_ms(restamp(setup, RESTART_AT, 2)))
        f["status"][g] = json.dumps(st, indent=2) + "\n"
    f["facts"] = {"restart_ms": T0_MS + 55_000, "senf_restart_count": 1}
    return f


def run(mode, variant="none"):
    """One passing run of the arm, as data."""
    if variant == "senf-restart":
        return restarted(run(mode))
    on = mode == "honest"
    w0 = T0_MS // 1000
    window = [w0, w0 + WINDOW_S]
    corr = {"periodic": "c-p", "event": "c-e"}
    sub_of = {"periodic": "1", "event": "2"}
    actions = [like(REAL_ACTIONS, {"action": "subscribed", "role": role}, sub=sub_of[role],
                    correlationId=corr[role], window=window, tMs=T0_MS + 9 * i)
               for i, role in enumerate(("periodic", "event"))]
    truth = [like(REAL_TRUTH, {}, t_ms=T0_MS + 1000 * s,
                  x=15 + max(0, s - 20) if s < 110 else 105, y=0, z=30) for s in range(0, 130)]
    for b in range(0, len(truth), 10):
        n = min(10, len(truth) - b)
        t = T0_MS + 1000 * (b + n) + 2
        # the off arm's cause is not from a real run yet (its first run was cut
        # short); nothing reads it, the scorer wants 404 and dropped
        actions.append(like(REAL_ACTIONS, {"action": "assistance", "status": 204},
                            sub="1", n=n, tMs=t) if on else
                       like(REAL_ACTIONS, {"action": "assistance", "status": 404}, sub="1", n=n,
                            cause="RESOURCE_NOT_FOUND", tMs=t))
    actions.append(like(REAL_ACTIONS, {"action": "assistance-ended"},
                        sent=len(truth) if on else 0, dropped=0 if on else len(truth),
                        malformed=0, outOfOrder=0, tMs=END_MS + 1000))
    notes = []
    for i in range(WINDOW_S):
        n = like(REAL_NOTES, {"kind": "report"}, sub="1", correlationId="c-p",
                 tMs=T0_MS + 1000 * i + 3)
        n["body"].update(notificationCorrelationId="c-p", reportId=i)
        notes.append(n)
    for role in ("periodic", "event"):
        n = like(REAL_NOTES, {"kind": "termination", "role": role}, sub=sub_of[role],
                 correlationId=corr[role], tMs=END_MS + 5)
        n["body"]["notificationCorrelationId"] = corr[role]
        notes.append(n)
        actions.append(like(REAL_ACTIONS, {"action": "terminated", "role": role},
                            sub=sub_of[role], tMs=END_MS + 5))
    # senfd's real lines; the off arm's WARN (the capture ignored) is not from a
    # real run yet, and sen2_capture is honest-only
    senf_log = (REAL_SENF_LOG if on else
                "".join(l + "\n" for l in REAL_SENF_LOG.splitlines() if "SEN2 capture" not in l)
                + f"WARN senf.sen2.capture_path {CAPTURE} ignored: "
                "the SEN2 capture belongs to demo d442a-senf-tracking\n")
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
    if "facts" in f:
        (d / "run.json").write_text(json.dumps(f["facts"]))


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
    f["truth"] += [like(REAL_TRUTH, {}, t_ms=END_MS + 1 + 1000 * i, x=105, y=0, z=30)
                   for i in range(3)]


def ue_at_window_end(f):
    # a point at the window's end itself is one the AF needed
    f["truth"].append(like(REAL_TRUTH, {}, t_ms=END_MS, x=105, y=0, z=30))


def af_copy_differs(f):
    f["truth_af"][50]["x"] += 1


def late_post(f, dt_ms, cause="SUBSCRIPTION_NOT_FOUND", sub="1", dropped=1):
    """The real late refusal (404 SUBSCRIPTION_NOT_FOUND) at END_MS + dt_ms."""
    i = next(i for i, a in enumerate(f["actions"]) if a["action"] == "assistance-ended")
    f["actions"].insert(i, like(REAL_ACTIONS, {"action": "assistance", "status": 404},
                                sub=sub, n=1, cause=cause, tMs=END_MS + dt_ms))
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
    f["gnb_log"]["east"] += gnb_warn_line("east", ("report", "500"))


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


def gnb_fails_at(f, g, s, recover=True):
    """g's report refused at RESTART_AT + s seconds, recovered a second later."""
    rec = real_line(f["gnb_log"][g], "SEN2 recovered")
    f["gnb_log"][g] += restamp(gnb_warn_line(g, ("report", REFUSED)), RESTART_AT, s)
    if recover:
        f["gnb_log"][g] += restamp(rec, RESTART_AT, s + 1) + "\n"


def failure_after_resetup(f):
    gnb_fails_at(f, "east", 5)


def failure_before_restart(f):
    # a refusal 10 s before senfd's SIGTERM: not the restart's
    gnb_fails_at(f, "west", -10)


def no_recovery(f):
    f["gnb_log"]["west"] = "".join(l for l in f["gnb_log"]["west"].splitlines(True)
                                   if not (RESTART_AT[:-2] in l and "SEN2 recovered" in l))


def one_setup(f):
    set_status(f, "east", setups=1)


def no_sigterm_line(f):
    # a crash: the first life ends at its last line, the failure still after it
    f["senf_log"] = "".join(l for l in f["senf_log"].splitlines(True) if "Received shutdown signal" not in l)


def honest_report_refused(f):
    # the restart's refusal and recovery on the honest arm, which has no restart
    gnb_fails_at(f, "east", -1)
    set_status(f, "east", reports_failed=1, last_error=f"report: {REFUSED}")


def restart_count(n):
    def fault(f):
        f["facts"]["senf_restart_count"] = n
    fault.__name__ = f"restart_count_{n}"
    return fault


def no_restart_ms(f):
    del f["facts"]["restart_ms"]


def one_start_line(f):
    # an image before nextgcore #2520, or the first life cut from senf.log
    lines = f["senf_log"].splitlines(True)
    f["senf_log"] = "".join(l for l in lines if "SENF started" not in l or RESTART_AT in l)


def east_not_set_up_again(f):
    f["gnb_log"]["east"] = "".join(l for l in f["gnb_log"]["east"].splitlines(True)
                                   if not (RESTART_AT[:-2] in l and "SEN2 setup sene=" in l))


def west_set_up_before_restart(f):
    # the second setup stamped before senfd's second start: not a re-setup
    f["gnb_log"]["west"] = "".join(restamp(l, RESTART_AT, -1) if "SEN2 setup sene=" in l and RESTART_AT[:-2] in l
                                   else l for l in f["gnb_log"]["west"].splitlines(True))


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
    ("honest", honest_report_refused, "gnb_sen2_status"),
    ("off", ue_past_window, None),
    ("off", set_exit, "af_exit"),
    ("off", gap_over, "relay_integrity"),
    ("senf-restart", restart_count(0), "senf_restarted"),
    ("senf-restart", restart_count(2), "senf_restarted"),
    ("senf-restart", no_restart_ms, "senf_restarted"),
    ("senf-restart", one_start_line, "senf_restarted"),
    ("senf-restart", east_not_set_up_again, "sen2_set_up_again"),
    ("senf-restart", west_set_up_before_restart, "sen2_set_up_again"),
    # what the restart ends is SKIPped; the rest still holds
    ("senf-restart", set_exit, None),
    ("senf-restart", drop_termination, None),
    ("senf-restart", halve_reports, None),
    ("senf-restart", assistance_refused, None),
    ("senf-restart", gap_over, "relay_integrity"),
    ("senf-restart", no_capture, "sen2_capture"),
    ("senf-restart", failure_after_resetup, "gnb_sen2_status"),
    ("senf-restart", failure_before_restart, "gnb_sen2_status"),
    ("senf-restart", no_recovery, "gnb_sen2_status"),
    ("senf-restart", one_setup, "gnb_sen2_status"),
    ("senf-restart", no_sigterm_line, None),
]


def keys(row):
    """A record's shape: its keys, and its body's keys."""
    return (frozenset(row), frozenset(row.get("body", {})))


def parity(f):
    """Where a fixture's records leave the real run's shapes: each AF action
    and Notify has the keys of a real one of its kind, each truth line the
    real keys, each status the real reply's keys."""
    out = []
    for rows, real, kind in ((f["actions"], REAL_ACTIONS, "action"),
                             (f["notes"], REAL_NOTES, "kind")):
        for r in rows:
            shapes = {keys(x) for x in real if x.get(kind) == r.get(kind)}
            if keys(r) not in shapes:
                out.append(f"{kind} {r.get(kind)}: keys {sorted(r)} not a real shape")
    for r in f["truth"] + f["truth_af"]:
        if set(r) != set(REAL_TRUTH[0]):
            out.append(f"truth keys {sorted(r)}")
    for g, t in f["status"].items():
        if t and set(json.loads(t)) != set(json.loads(REAL_STATUS)):
            out.append(f"{g} status keys differ from the real reply's")
    return out


def analyze(d, arm):
    mode, variant = ARMS[arm]
    p = subprocess.run([sys.executable, str(HERE / "analyze.py"), str(d), mode, variant],
                       capture_output=True, text=True, check=False)
    failed = {l.split()[1].rstrip(":") for l in p.stdout.splitlines() if l.startswith("FAIL ")}
    return p.returncode, failed, p.stdout + p.stderr


def self_test():
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for arm in ARMS:
            drift = parity(run(*ARMS[arm]))
            if drift:
                bad += 1
                print(f"FAIL {arm} fixture left the real run's shapes: " + "; ".join(drift[:3]))
            else:
                print(f"ok   {arm} fixture has the real run's shapes")
            d = Path(tmp) / f"pass-{arm}"
            write(d, run(*ARMS[arm]))
            rc, failed, out = analyze(d, arm)
            if rc != 0:
                bad += 1
                print(f"FAIL passing {arm} fixture: rc {rc}\n{out}")
            else:
                print(f"ok   passing {arm} fixture")
        for arm, fault, check in CONTROLS:
            f = run(*ARMS[arm])
            fault(f)
            d = Path(tmp) / f"{arm}-{fault.__name__}"
            write(d, f)
            rc, failed, out = analyze(d, arm)
            if check is None:
                good = rc == 0
            else:
                # the named check fails; nothing beyond what the fault touches
                good = rc == 1 and check in failed
            if not good:
                bad += 1
                print(f"FAIL control {arm}/{fault.__name__} (want {check or 'pass'}): "
                      f"rc {rc}, failed {sorted(failed)}\n{out}")
            else:
                print(f"ok   control {arm}/{fault.__name__} -> "
                      f"{check or 'pass'} (failed {sorted(failed)})")
        usage = [(["biased"], "a variant is not a mode"),
                 (["off", "senf-restart"], "a variant needs honest"),
                 (["honest", "bogus"], "an unknown variant")]
        for args, what in usage:
            rc = subprocess.run([sys.executable, str(HERE / "analyze.py"), tmp, *args],
                                capture_output=True, check=False).returncode
            if rc != 2:
                bad += 1
                print(f"FAIL usage: {' '.join(args)} gave rc {rc}, want 2")
            else:
                print(f"ok   usage: {what} (2)")
    total = len(CONTROLS) + 2 * len(ARMS) + len(usage)
    print(f"fixtures self-test: {total - bad}/{total} ok")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) == 3 and sys.argv[2] in ("honest", "off"):
        write(sys.argv[1], run(sys.argv[2]))
        sys.exit(0)
    if sys.argv[2:] == ["honest", "senf-restart"]:
        write(sys.argv[1], run("honest", "senf-restart"))
        sys.exit(0)
    print(__doc__.splitlines()[2].strip(), file=sys.stderr)
    sys.exit(2)
