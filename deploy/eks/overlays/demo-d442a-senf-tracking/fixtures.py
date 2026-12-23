#!/usr/bin/env python3
"""analyze.py's fixtures and controls (nextgsim#469 C8), run by test-scenario.sh.

    fixtures.py --self-test                         every control, in a temporary directory
    fixtures.py <dir> <mode> [<variant>]            write one passing run of an arm into <dir>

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
  - senf-restart: the first real run of the arm (OpenShift, real-run/restart/)
    appended to the honest run: senfd's start line in each life, its SIGTERM
    and shutdown, the second life's capture, NRF and SETUP_REQUIRED lines;
    each gNB's refused report (connection refused), its recovery and its
    setup again; each gNB's sen2-status (setups 2, the failed reports, the
    409 as last_error); run.json's restart_ms and senf_restart_count. The
    namespace in the refused authority is the overlay's nextg-system. The
    AF's side: the lost S-P's POST that failed in transport and its POST
    that met 404 SUBSCRIPTION_NOT_FOUND (real-run/restart/af.jsonl), then
    nextgcore#2543's re-subscribe records (its source's shapes: no run has
    them yet), the reports and assistance under the new S-P and its
    terminations.
  - nextgsim#469's closing arms, none of them run on a cluster yet, so their
    lines take the shapes of their sources (the real lines' prefixes, the
    texts the code formats) until a real run replaces them:
    the story's withdraw (nextgsim sene withdrawn_line and its sen2-status);
    mode-switch (senf-restart's run with the second life started PerSene by
    a new pod: senf_pods, senf_restart_count 0); no-senf (each gNB's setup
    failing in transport, setups 0); invalid-senf and invalid-gnb
    (refusal.json, the UnknownMode text of nextgcore-demo and nextgsim-demo,
    the gNB's audit line and `show` reply). per-sene and rls-revert are the
    honest run (their difference is the scorer's).
The demo's own verdict (track, selection, validation, area events, the off
arm) is tested in test-scenario.sh on nextgsim's scorer fixtures.

The self-test runs analyze.py on the passing fixture of each arm (every check
must pass), then on each control: a fixture with one fault, which must fail
the check it names. Positive controls (a gap of exactly the maximum) must pass.
"""

import copy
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
        "senf-restart": ("honest", "senf-restart"), "per-sene": ("per-sene", "none"),
        "mode-switch": ("honest", "mode-switch"), "no-senf": ("honest", "no-senf"),
        "rls-revert": ("honest", "rls-revert"), "invalid-senf": ("honest", "invalid-senf"),
        "invalid-gnb": ("honest", "invalid-gnb")}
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


def real_line(log, has):
    return next(l for l in log.splitlines() if has in l)


# senf-restart's real lines (real-run/restart/), from the first k8s run of
# the arm (OpenShift, 2026-12-22 09:16-09:20, after the honest run's
# 01:09-01:13): senfd's start line in each life, its SIGTERM and shutdown, the
# second life's capture and NRF lines and its SETUP_REQUIRED summary; each
# gNB's refused report, its recovery and its setup again; each gNB's
# sen2-status at the end; run.json's restart facts. One substitution: the
# cluster's namespace in the refused authority is the overlay's nextg-system.
REAL_RESTART = REAL / "restart"
REAL_RESTART_SENF = (REAL_RESTART / "senf.log").read_text()
# senfd's second start (09:19:50.248): every line of the restart that a
# control finds by its stamp starts with this second, or the next minute's.
RESTART_AT = "2026-12-22T09:19:50"
RESETUP_AT = "2026-12-22T09:20"


# The AF's side of the restart, on the AF's clock (T0_MS): senfd is down from
# T0 + 55 s; the AF's POST at T0 + 60 s fails in transport and the one at
# T0 + 70 s meets 404 SUBSCRIPTION_NOT_FOUND (the real run's two records,
# real-run/restart/af.jsonl); it re-subscribes 2 s later (nextgcore#2543's
# records: no real run has them yet), and the new S-P reports from T0 + 73 s.
REAL_RESTART_ACTIONS = real_rows("restart/af.jsonl")
# nextgcore#2543's re-subscribe records, as nsenf_af_probe writes them (its
# Resubscriber); no run has made them yet, so they are the source's shapes.
SOURCE_RESTART_ACTIONS = [
    {"action": "resubscribe", "attempt": 1, "lost": "1", "cause": "SUBSCRIPTION_NOT_FOUND",
     "tMs": 0},
    {"action": "resubscribe-delete", "role": "event", "sub": "2", "status": "404", "tMs": 0},
    {"action": "subscribed", "role": "periodic", "sub": "3", "correlationId": "c",
     "window": [0, 1], "resubscribe": 1, "tMs": 0},
]
AF_DOWN_MS = T0_MS + 55_000
AF_RESUB_MS = T0_MS + 72_002
AF_BACK_MS = T0_MS + 73_000
NEW_SUB = {"periodic": "3", "event": "4"}


def af_restarted(f):
    """The AF's records of a senfd restart: the lost S-P's failed POSTs, one
    re-subscribe making S-P 3 and S-E 4, the reports under each S-P, and the
    terminations of the new ones."""
    old = {"1": NEW_SUB["periodic"], "2": NEW_SUB["event"]}
    actions, dropped = [], 0
    for a in f["actions"]:
        t = a.get("tMs", 0)
        if a["action"] == "assistance" and AF_DOWN_MS < t < AF_RESUB_MS:
            # the last before the re-subscribe met the 404, the earlier failed
            # in transport
            snf = t > AF_RESUB_MS - 5000
            row = copy.deepcopy(next(r for r in REAL_RESTART_ACTIONS if ("error" in r) != snf))
            row.update(sub="1", n=a["n"], tMs=t)
            dropped += a["n"]
            a = row
        elif a["action"] == "assistance" and t > AF_RESUB_MS:
            a["sub"] = NEW_SUB["periodic"]
        elif a["action"] == "terminated":
            a["sub"] = old[a["sub"]]
        elif a["action"] == "assistance-ended":
            a.update(sent=a["sent"] - dropped, dropped=a["dropped"] + dropped)
        actions.append(a)
    first = {a["role"]: a for a in f["actions"] if a["action"] == "subscribed"}
    actions += [
        like(SOURCE_RESTART_ACTIONS, {"action": "resubscribe"}, tMs=AF_RESUB_MS),
        like(SOURCE_RESTART_ACTIONS, {"action": "resubscribe-delete"}, tMs=AF_RESUB_MS + 3),
    ] + [like(SOURCE_RESTART_ACTIONS, {"action": "subscribed"}, role=role, sub=NEW_SUB[role],
              correlationId=first[role]["correlationId"], window=first[role]["window"],
              tMs=AF_RESUB_MS + 5 + i)
         for i, role in enumerate(("periodic", "event"))]
    f["actions"] = sorted(actions, key=lambda a: a.get("tMs", 0))
    notes, k = [], 0
    for n in f["notes"]:
        if n["kind"] == "report" and AF_DOWN_MS < n["tMs"] < AF_BACK_MS:
            continue
        if n["kind"] == "report" and n["tMs"] > AF_BACK_MS:
            n["sub"], n["body"]["reportId"], k = NEW_SUB["periodic"], k, k + 1
        elif n["kind"] == "termination":
            n["sub"] = old[n["sub"]]
        notes.append(n)
    f["notes"] = notes


def restarted(f):
    """The senf-restart arm on a passing honest run: the real restart's
    lines appended to each log, its sen2-status replies and its facts, and
    the AF's records of it."""
    f["senf_log"] += REAL_RESTART_SENF
    for g in ("west", "east"):
        f["gnb_log"][g] += (REAL_RESTART / f"gnb-{g}.log").read_text()
        f["status"][g] = (REAL_RESTART / f"sen2-status-{g}.txt").read_text()
    f["facts"] = json.loads((REAL_RESTART / "run-facts.json").read_text())
    af_restarted(f)
    return f


def info_line(sene, message):
    """A real INFO line of the gNB's SEN2 client, carrying another message."""
    line = real_line(REAL_GNB_LOG, f"SEN2 setup sene=west state=")
    return re.sub(r"SEN2 setup sene=west state=.*$", message.replace("\\", r"\\"), line) + "\n"


def withdraw_files(sent=118, state="WITHDRAWN", line=True):
    """The story's withdraw after the capture: gnb-east's log from then on,
    and its sen2-status twice."""
    s = json.loads(REAL_STATUS)
    s.update(sene_id="east", state=state, reports_sent=sent)
    reply = json.dumps(s, indent=2) + "\n"
    log = info_line("east", "SEN2 withdrawn sene=east (isac-config disable)") if line else ""
    return {"withdraw-gnb-east.log": log, "withdraw-status-1.txt": reply, "withdraw-status-2.txt": reply}


def restored(*apps):
    """restore.jsonl: each app's pod replaced again on its config as before."""
    return {"restore.jsonl": "".join(json.dumps(
        {"app": a, "configmap": "senf-config" if a == "senf" else "nextgsim-configs",
         "key": f"{'senf' if a == 'senf' else a}.yaml", "old_pod": f"{a}-5f7d9c-d3e4f",
         "new_pod": f"{a}-5f7d9c-g5h6i", "ready": True, "ready_after_s": 14,
         "config_restored": True}) + "\n" for a in apps)}


# What a new senfd pod on per-sene logs before its start line (OpenShift,
# 2026-12-23, #2584).
SWITCH_BANNER = (
    "INFO  nextgcore_senfd] NextGCore SENF v0.1.0",
    "INFO  nextgcore_senfd] Sensing Function (TS 23.137); SEN2 is a non-normative stand-in",
    "WARN  nextgcore_demo] DEMO MODE ACTIVE: d442a-senf-tracking=per-sene",
    "INFO  nextgcore_senfd] Nsenf: 1 AF(s) authorised",
    "WARN  nextgcore_senfd] Tracking: mode PerSene (a demo arm, not the story)",
)


def without_shutdown(log):
    return "".join(l for l in log.splitlines(True)
                   if "Received shutdown signal" not in l and "SENF shutdown complete" not in l)


def switched(f):
    """mode-switch on senf-restart's run: the second life is a new pod's,
    started PerSene. The first life's log was saved before its pod was
    deleted, so it has no shutdown line; the new pod's opens with the lines
    senfd logs before its start line (SWITCH_BANNER)."""
    second = real_line(f["senf_log"], RESTART_AT)
    assert "mode=Honest" in second, second
    stamp = second[:len("2026-12-22T09:19:50.248")]
    banner = "".join(f"{stamp}000000Z [{stamp}Z {t}\n" for t in SWITCH_BANNER)
    f["senf_log"] = without_shutdown(f["senf_log"]).replace(
        second, banner + second.replace("mode=Honest", "mode=PerSene"))
    f["facts"].update(senf_restart_count=0, senf_pods=["senf-7c9d4b-x2kq8", "senf-7c9d4b-m4tz6"])
    f["files"] = restored("senf")
    return f


def no_senf(f):
    """no-senf on the honest run: each gNB's setups fail in transport, none
    succeeds, nothing is reported or captured."""
    for g in ("west", "east"):
        f["gnb_log"][g] = gnb_warn_line(g, ("setup", "transport: error sending request for url "
                                                    "(http://127.0.0.1:7899/sen2/v0/setup)"))
        s = json.loads(REAL_STATUS)
        s.update(sene_id=g, setups=0, reports_sent=0, last_setup_ms=None,
                 last_error="setup: connect to 127.0.0.1:7899 failed: Connection refused (os error 111)")
        f["status"][g] = json.dumps(s, indent=2) + "\n"
    f["sen2"] = []
    f["files"] = restored("gnb", "gnb-east")
    return f


REFUSED = {"senf": "[2026-12-22T09:30:01.002Z ERROR nextgcore_senfd] demo config: unknown mode \"bogus\" "
                   "for demo \"d442a-senf-tracking\" (known modes [\"honest\", \"per-sene\", "
                   "\"static-selection\", \"hold\", \"one-of-one\"])\n",
           "gnb-east": "Error: Invalid demo block in /etc/nextgsim/gnb.yaml\n\nCaused by:\n    demo config: "
                       "unknown mode \"bogus\" for demo \"d442a-senf-tracking\" (known modes "
                       "[\"honest\", \"biased\", \"overconfident\"])\n"}


def refused(app):
    """A refusal arm: the new pod's log and refusal.json; no flight, no AF."""
    files = {"refusal.json": json.dumps({"app": app, "old_pod": f"{app}-5f7d9c-a1b2c",
                                         "new_pod": f"{app}-5f7d9c-d3e4f", "mode": "bogus",
                                         "ready": False, "restart_count": 3, "hold_s": 30,
                                         "window_s": 44, "refused_after_s": 12}),
             "refused.log": "2026-12-22T09:30:01.002345678Z " + REFUSED[app]}
    files.update(restored(app))
    if app == "gnb-east":
        files["gnb-east-life1.log"] = info_line("east", 'audit: rejected set mode="bogus" from nr-cli')
        files["show-after-bogus.txt"] = "demo=d442a-senf-tracking active=true mode=honest since=nr-cli\n"
    return {"files": files}


def run(mode, variant="none"):
    """One passing run of the arm, as data."""
    if variant == "senf-restart":
        return restarted(run(mode))
    if variant == "mode-switch":
        return switched(restarted(run(mode)))
    if variant == "no-senf":
        return no_senf(run(mode))
    if variant in ("invalid-senf", "invalid-gnb"):
        return refused({"invalid-senf": "senf", "invalid-gnb": "gnb-east"}[variant])
    on = mode != "off"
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
    files = withdraw_files() if mode == "honest" and variant == "none" else {}
    return {"exit": "0\n", "actions": actions, "notes": notes, "truth": truth, "files": files,
            "truth_af": copy.deepcopy(truth), "senf_log": senf_log,
            "sen2": [{"endpoint": "reports", "request": {}}] * (5 if on else 0),
            "status": {g: status(g, 118) if on else "" for g in ("west", "east")},
            "gnb_log": {g: gnb_log(g) if on else "" for g in ("west", "east")}}


def lines(rows):
    return "".join(json.dumps(r) + "\n" for r in rows)


def write(d, f):
    d = Path(d)
    (d / "sen2").mkdir(parents=True, exist_ok=True)
    for name, t in f.get("files", {}).items():
        (d / name).write_text(t)
    if "actions" not in f:
        return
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


def gnb_fails_at(f, g, at, recover=True):
    """g's real refused report (from the restart) stamped at `at`, recovered
    a second later."""
    log = (REAL_RESTART / f"gnb-{g}.log").read_text()
    f["gnb_log"][g] += restamp(real_line(log, "SEN2 report failed"), at) + "\n"
    if recover:
        f["gnb_log"][g] += restamp(real_line(log, "SEN2 recovered"), at, 1) + "\n"


def failure_after_resetup(f):
    # east set up again at 09:20:03.529
    gnb_fails_at(f, "east", "2026-12-22T09:20:10")


def failure_before_restart(f):
    # 19 s before senfd's SIGTERM (09:19:49.593): not the restart's
    gnb_fails_at(f, "west", "2026-12-22T09:19:30")


def failure_just_before_restart(f):
    # 2.6 s before the SIGTERM: inside restart_ms's clock allowance, but the
    # shutdown line says when the first life ended
    gnb_fails_at(f, "west", "2026-12-22T09:19:47")


def no_recovery(f):
    f["gnb_log"]["west"] = "".join(l for l in f["gnb_log"]["west"].splitlines(True)
                                   if not (RESETUP_AT in l and "SEN2 recovered" in l))


def one_setup(f):
    set_status(f, "east", setups=1)


def no_sigterm_line(f):
    # a crash: no SIGTERM or shutdown line; the first life ends at restart_ms
    f["senf_log"] = without_shutdown(f["senf_log"])


def crash_quiet_first_life(f):
    # a crash, and a first life that logged nothing after its start (moved to
    # 01:09:02): the first life still ends at restart_ms, not at that line
    out = []
    for l in f["senf_log"].splitlines(True):
        if "Received shutdown signal" in l or "SENF shutdown complete" in l:
            continue
        if "SENF started" in l and "2026-12-22T09:16:04" in l:
            l = restamp(l, "2026-12-22T01:09:02")
        out.append(l)
    f["senf_log"] = "".join(out)


def no_resubscribe(f):
    f["actions"] = [a for a in f["actions"] if a["action"] != "resubscribe"]


def resubscribe_refused(f):
    f["actions"].append({"action": "resubscribe-refused", "role": "event", "status": "403",
                         "cause": "SUBSCRIPTION_NOT_ALLOWED", "attempt": 1,
                         "tMs": AF_RESUB_MS + 9})


def two_attempts(f):
    f["actions"].append({"action": "resubscribe", "attempt": 2, "lost": "1",
                         "cause": "SUBSCRIPTION_NOT_FOUND", "tMs": AF_RESUB_MS + 4000})


def event_not_resubscribed(f):
    f["actions"] = [a for a in f["actions"]
                    if not (a["action"] == "subscribed" and a.get("resubscribe")
                            and a["role"] == "event")]


def resubscribed_same_id(f):
    for a in f["actions"]:
        if a["action"] == "subscribed" and a.get("resubscribe") and a["role"] == "periodic":
            a["sub"] = "1"


def old_sub_terminated(f):
    for a in f["actions"]:
        if a["action"] == "terminated" and a["role"] == "periodic":
            a["sub"] = "1"


def reports_one_life(f):
    for n in notes_of(f, "report", "periodic"):
        n["sub"] = "1"


def outage(f, ms):
    """The new S-P's first report `ms` after the first S-P's last."""
    reps = notes_of(f, "report", "periodic")
    last = max(n["tMs"] for n in reps if n["sub"] == "1")
    f["notes"] = [n for n in f["notes"] if not (n in reps and n["sub"] != "1"
                                                and n["tMs"] < last + ms)]


def outage_over(f):
    outage(f, 46_000)


def outage_at_max(f):
    outage(f, 45_000)


def drop_post(f, **fields):
    """The new S-P's first POST refused as `fields` say, its points counted
    dropped as the AF counts them."""
    a = next(a for a in f["actions"] if a["action"] == "assistance" and a["sub"] == "3")
    a.update(status=404, cause="SUBSCRIPTION_NOT_FOUND", dropped=True, **fields)
    end = next(e for e in f["actions"] if e["action"] == "assistance-ended")
    end.update(sent=end["sent"] - a["n"], dropped=end["dropped"] + a["n"])


def new_sp_refused(f):
    drop_post(f)


def lost_after_resubscribe(f):
    # a POST to the lost S-P after the re-subscribe is not the restart's
    drop_post(f, sub="1")


def attempt_two(f):
    next(a for a in f["actions"] if a["action"] == "resubscribe")["attempt"] = 2


def lost_other(f):
    # the re-subscribe names the S-E as the lost subscription
    next(a for a in f["actions"] if a["action"] == "resubscribe")["lost"] = "2"


def reports_under_other_sub(f):
    # the second run of reports under an id that is not the new S-P's
    for n in notes_of(f, "report", "periodic"):
        if n["sub"] == "3":
            n["sub"] = "4"


def nothing_to_new_sp(f):
    for a in f["actions"]:
        if a["action"] == "assistance" and a.get("sub") == "3":
            a["sub"] = "1"


def honest_resubscribed(f):
    f["actions"].append({"action": "resubscribe", "attempt": 1, "lost": "1",
                         "cause": "SUBSCRIPTION_NOT_FOUND", "tMs": T0_MS + 72_002})


def honest_report_refused(f):
    # the restart's real refusal and recovery on the honest arm, which has no
    # restart
    gnb_fails_at(f, "east", "2026-12-22T01:14:30")
    set_status(f, "east", reports_failed=1)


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
                                   if not (RESETUP_AT in l and "SEN2 setup sene=" in l))


def west_set_up_before_restart(f):
    # the second setup stamped before senfd's second start: not a re-setup
    f["gnb_log"]["west"] = "".join(restamp(l, "2026-12-22T09:19:45") if "SEN2 setup sene=" in l and RESETUP_AT in l
                                   else l for l in f["gnb_log"]["west"].splitlines(True))


def files_fault(name, **kw):
    """A fault that rebuilds the story's withdraw evidence with kw."""
    def fault(f):
        f["files"] = withdraw_files(**kw)
    fault.__name__ = name
    return fault


def withdraw_sent_moved(f):
    f["files"]["withdraw-status-2.txt"] = withdraw_files(sent=121)["withdraw-status-2.txt"]


def same_pod(f):
    f["facts"]["senf_pods"] = [f["facts"]["senf_pods"][0]] * 2


def second_life_honest(f):
    f["senf_log"] = f["senf_log"].replace("mode=PerSene", "mode=Honest")


def west_set_up(f):
    s = json.loads(f["status"]["west"])
    s["setups"] = 1
    f["status"]["west"] = json.dumps(s, indent=2) + "\n"


def east_reported(f):
    s = json.loads(f["status"]["east"])
    s["reports_sent"] = 3
    f["status"]["east"] = json.dumps(s, indent=2) + "\n"


def east_token_error(f):
    # the setups failed, but on the token: not the missing SenF
    s = json.loads(f["status"]["east"])
    s["last_error"] = "setup: the NRF refused the access token request: status 400"
    f["status"]["east"] = json.dumps(s, indent=2) + "\n"


def west_other_address(f):
    s = json.loads(f["status"]["west"])
    s["last_error"] = "setup: connect to senf.nextg-system.svc.cluster.local:7820 failed: Connection refused (os error 111)"
    f["status"]["west"] = json.dumps(s, indent=2) + "\n"


def restore_row(app, **kv):
    """A fault on one restore.jsonl row (None: the row dropped)."""
    def fault(f):
        rows = [json.loads(l) for l in f["files"]["restore.jsonl"].splitlines()]
        rows = [dict(r, **kv) if r["app"] == app else r for r in rows if not (r["app"] == app and kv == {})]
        f["files"]["restore.jsonl"] = "".join(json.dumps(r) + "\n" for r in rows)
    fault.__name__ = f"restore_{app}_" + ("dropped" if not kv else "_".join(kv))
    return fault


def east_no_failure_line(f):
    f["gnb_log"]["east"] = ""


def refusal_field(name, **kv):
    def fault(f):
        j = json.loads(f["files"]["refusal.json"])
        j.update(kv)
        f["files"]["refusal.json"] = json.dumps(j)
    fault.__name__ = name
    return fault


def no_unknown_mode(f):
    f["files"]["refused.log"] = f["files"]["refused.log"].replace("unknown mode", "unknown key")


def no_audit_line(f):
    f["files"]["gnb-east-life1.log"] = ""


def show_biased(f):
    f["files"]["show-after-bogus.txt"] = f["files"]["show-after-bogus.txt"].replace("mode=honest", "mode=biased")


def east_set_up_after(f):
    f["files"]["refused.log"] += info_line("east", "SEN2 setup sene=east state=IDLE period_ms=1000")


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
    ("honest", honest_resubscribed, "af_subscribed"),
    ("off", ue_past_window, None),
    ("off", set_exit, "af_exit"),
    ("off", gap_over, "relay_integrity"),
    ("senf-restart", restart_count(0), "senf_restarted"),
    ("senf-restart", restart_count(2), "senf_restarted"),
    ("senf-restart", no_restart_ms, "senf_restarted"),
    ("senf-restart", one_start_line, "senf_restarted"),
    ("senf-restart", east_not_set_up_again, "sen2_set_up_again"),
    ("senf-restart", west_set_up_before_restart, "sen2_set_up_again"),
    # the AF's checks judge the re-created subscriptions
    ("senf-restart", set_exit, "af_exit"),
    ("senf-restart", drop_termination, "af_terminated"),
    ("senf-restart", halve_reports, "sp_period"),
    ("senf-restart", assistance_refused, "assistance_accepted"),
    ("senf-restart", no_resubscribe, "af_subscribed"),
    ("senf-restart", resubscribe_refused, "af_subscribed"),
    ("senf-restart", two_attempts, "af_subscribed"),
    ("senf-restart", attempt_two, "af_subscribed"),
    ("senf-restart", lost_other, "af_subscribed"),
    ("senf-restart", event_not_resubscribed, "af_subscribed"),
    ("senf-restart", resubscribed_same_id, "af_subscribed"),
    ("senf-restart", old_sub_terminated, "af_terminated"),
    ("senf-restart", reports_one_life, "sp_period"),
    ("senf-restart", reports_under_other_sub, "sp_period"),
    ("senf-restart", outage_over, "sp_period"),
    ("senf-restart", outage_at_max, None),
    ("senf-restart", new_sp_refused, "assistance_accepted"),
    ("senf-restart", lost_after_resubscribe, "assistance_accepted"),
    ("senf-restart", nothing_to_new_sp, "assistance_accepted"),
    ("senf-restart", gap_over, "relay_integrity"),
    ("senf-restart", no_capture, "sen2_capture"),
    ("senf-restart", failure_after_resetup, "gnb_sen2_status"),
    ("senf-restart", failure_before_restart, "gnb_sen2_status"),
    ("senf-restart", failure_just_before_restart, "gnb_sen2_status"),
    ("senf-restart", no_recovery, "gnb_sen2_status"),
    ("senf-restart", one_setup, "gnb_sen2_status"),
    ("senf-restart", no_sigterm_line, None),
    ("senf-restart", crash_quiet_first_life, None),
    # the story's withdraw, after the scored capture
    ("honest", files_fault("no_withdrawn_line", line=False), "east_withdrawn"),
    ("honest", files_fault("east_not_withdrawn", state="ACTIVE"), "east_withdrawn"),
    ("honest", withdraw_sent_moved, "east_withdrawn"),
    # a senf-only mode is the demo on
    ("per-sene", no_capture, "sen2_capture"),
    ("per-sene", west_report_failed, "gnb_sen2_status"),
    # mode-switch: a new pod, and senf-restart's judgement of the AF and gNBs
    ("mode-switch", restart_count(1), "senf_replaced"),
    ("mode-switch", same_pod, "senf_replaced"),
    ("mode-switch", second_life_honest, "senf_replaced"),
    ("mode-switch", no_restart_ms, "senf_replaced"),
    ("mode-switch", no_resubscribe, "af_subscribed"),
    ("mode-switch", reports_one_life, "sp_period"),
    ("mode-switch", east_not_set_up_again, "sen2_set_up_again"),
    ("mode-switch", one_setup, "gnb_sen2_status"),
    ("mode-switch", failure_before_restart, "gnb_sen2_status"),
    ("mode-switch", failure_after_resetup, "gnb_sen2_status"),
    # no-senf
    ("no-senf", west_set_up, "gnb_setups_failed"),
    ("no-senf", east_reported, "gnb_setups_failed"),
    ("no-senf", east_no_failure_line, "gnb_setups_failed"),
    ("no-senf", east_token_error, "gnb_setups_failed"),
    ("no-senf", west_other_address, "gnb_setups_failed"),
    ("no-senf", restore_row("gnb-east"), "pair_restored"),
    ("no-senf", restore_row("gnb", config_restored=False), "pair_restored"),
    ("mode-switch", restore_row("senf", ready=False), "pair_restored"),
    ("invalid-senf", restore_row("senf"), "pair_restored"),
    ("invalid-gnb", restore_row("gnb-east", new_pod="gnb-east-5f7d9c-d3e4f"), "pair_restored"),
    ("invalid-senf", refusal_field("senf_short_window", window_s=35), "senf_refused"),
    ("invalid-senf", refusal_field("senf_never_refused", refused_after_s=None), "senf_refused"),
    ("no-senf", assistance_refused, "assistance_accepted"),
    ("rls-revert", no_capture, "sen2_capture"),
    # the refusal arms
    ("invalid-senf", refusal_field("senf_ready", ready=True), "senf_refused"),
    ("invalid-senf", refusal_field("senf_same_pod", new_pod="senf-5f7d9c-a1b2c"), "senf_refused"),
    ("invalid-senf", refusal_field("senf_other_app", app="gnb-east"), "senf_refused"),
    ("invalid-senf", no_unknown_mode, "senf_refused"),
    ("invalid-gnb", no_audit_line, "gnb_set_refused"),
    ("invalid-gnb", show_biased, "gnb_set_refused"),
    ("invalid-gnb", refusal_field("gnb_ready", ready=True), "gnb_refused"),
    ("invalid-gnb", no_unknown_mode, "gnb_refused"),
    ("invalid-gnb", east_set_up_after, "gnb_refused"),
]


def keys(row):
    """A record's shape: its keys, and its body's keys."""
    return (frozenset(row), frozenset(row.get("body", {})))


def parity(f):
    """Where a fixture's records leave the real run's shapes: each AF action
    and Notify has the keys of a real one of its kind, each truth line the
    real keys, each status the real reply's keys."""
    out = []
    if "actions" not in f:
        return out
    for rows, real, kind in ((f["actions"], REAL_ACTIONS + REAL_RESTART_ACTIONS
                              + SOURCE_RESTART_ACTIONS, "action"),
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
                 (["per-sene", "mode-switch"], "a variant needs honest, not a senf-only mode"),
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
    arm = tuple(sys.argv[2:]) if len(sys.argv) == 4 else (tuple(sys.argv[2:]) + ("none",))
    if len(sys.argv) in (3, 4) and arm in ARMS.values():
        write(sys.argv[1], run(*arm))
        sys.exit(0)
    print(__doc__.splitlines()[2].strip(), file=sys.stderr)
    sys.exit(2)
