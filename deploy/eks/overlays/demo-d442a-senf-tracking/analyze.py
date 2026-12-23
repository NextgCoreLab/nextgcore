#!/usr/bin/env python3
"""The k8s plumbing checks of a d442a-senf-tracking run (nextgsim#469 C8, Act 1).

    analyze.py <run dir> <mode> [<variant>]

    mode     honest | off | per-sene | static-selection | hold | one-of-one
    variant  none | biased | overconfident | senf-restart | mode-switch |
             no-senf | rls-revert | invalid-senf | invalid-gnb

The demo's verdict is nextgsim's scripts/demo/d442a_score.py: scenario.sh
lays the run out as that scorer reads it and scores it per arm. That covers
the truth-associated track, the selection chain, the per-phase, per-epoch and
prediction validation, the S-E area events, the gNBs' Echo and frame,
privacy, and the off arm's 404s and ignored capture. This file checks only
what the k8s run itself adds: the AF Job, the truth relay between two pods,
and the files scenario.sh collects. It reads the same run directory, prints
one PASS or FAIL line per check, and exits 0 when none fails, 1 when one
does, 2 on a usage error. A variant needs honest; none is the default.
The senf-only modes (toggles.yaml pins both gNBs honest, so DEMO_MODE reaches
senfd alone) are the demo on: they get the honest checks.

Every arm:
  af_exit          the AF (nsenf_af_probe) exited 0 (its /out/exit, af-exit);
  af_subscribed    exactly two subscriptions, one S-P (periodic), one S-E (event),
                   and no re-subscribe (on senf-restart, see below);
  af_terminated    each current subscription (the last per role) ended by
                   senfd's termination at the window's end;
  sp_period        S-P reports at the subscribed 1 s, their reportIds consecutive
                   (on senf-restart, within each subscription);
  relay_integrity  the AF's truth copy is a prefix of the UE's log holding
                   every UE point up to the S-P window's end (the UE writes
                   on past it, after the relay stops), its t_ms rising
                   strictly with no gap over TRUTH_GAP_MAX_MS.
Honest (the demo on):
  assistance_accepted   every assistance POST accepted (2xx), none dropped,
                        no malformed or out-of-order truth line; a POST that
                        senfd refused 404 SUBSCRIPTION_NOT_FOUND at or after
                        the S-P window's end (in flight when the window
                        ended) is late, not dropped, and the AF's drop count
                        must equal its points. On senf-restart, a POST to the
                        lost S-P that failed in transport or met 404
                        SUBSCRIPTION_NOT_FOUND by the AF's re-subscribe is
                        the restart's, not dropped, and some POST to the new
                        S-P was accepted;
  sen2_capture     senfd opened its SEN2 capture and scenario.sh collected it;
  gnb_sen2_status  each gNB's nr-cli sen2-status (JSON): reports sent, none
                   failed, a setup done, and no failure the gNB's log does not
                   show it recovered from (the first setup fails until
                   scenario.sh puts the gNB's JWK in the NRF's trust store).
                   On senf-restart, failed reports are allowed when the gNB
                   set up twice (setups >= 2), its last failure is recovered,
                   and every failure it logged after its first setup lies
                   from senfd's first-life end (`Received shutdown signal`,
                   else 5 s before restart_ms) to its setup after it.
story (honest, no variant), after the scored logs are captured:
  east_withdrawn   `isac-config disable` on gnb-east: its log shows
                   `SEN2 withdrawn sene=east (isac-config disable)`, and its
                   sen2-status, read twice WITHDRAW_QUIET_S apart, is
                   WITHDRAWN both times with reports_sent unchanged.
senf-restart (honest, senfd restarted mid-flight; the scorer judges the
track before and after):
  senf_restarted     run.json has restart_ms, senf's container restarted
                     exactly once (restartCount 1: an earlier crash would cut
                     the first life from senf.log), and senf.log holds a
                     `SENF started with no track state` line per life (2);
  sen2_set_up_again  each gNB logged a `SEN2 setup sene=<x> state=` stamped
                     after senfd's second start: the restarted senfd keeps no
                     SEN2 session, so the gNB's next report meets 409
                     SETUP_REQUIRED and it sets up again. Both stamps are the
                     cluster's (kubectl --timestamps), not the harness's.
  senfd keeps its Nsenf subscriptions in memory, so the restart loses them,
  and the AF re-creates them (nextgcore#2543). af_subscribed then wants
  exactly one re-subscribe (attempt 1, for the first S-P, cause
  SUBSCRIPTION_NOT_FOUND, none refused) that created a new S-P and S-E;
  sp_period wants two runs of reports, the first S-P's then the new one's,
  apart by at most RESTART_OUTAGE_MAX_MS, and counts the window less that
  gap; af_exit and af_terminated judge the new subscriptions like any.
mode-switch (honest, senfd's config set to per-sene and its pod replaced:
the config is a subPath mount, so only a new pod reads it). Judged as
senf-restart (the AF's re-subscribe, the gNBs' re-setup), but with:
  senf_replaced    run.json names the old and the new senf pod (different),
                   the new pod's senf container never restarted
                   (senf_restart_count 0), restart_ms is set, and senf.log's
                   start lines name Honest, then PerSene.
no-senf (honest, each gNB's sen2.senf_uri on an address with no SenF): the
scorer must fail the story on its setups; here
  gnb_setups_failed  takes the place of sen2_capture and gnb_sen2_status:
                     each gNB's sen2-status has setups 0 and reports_sent 0,
                     its log a `SEN2 setup failed sene=<x>` line, and its
                     last_error the cause: `setup: connect to 127.0.0.1:7899
                     failed: ... refused` (the log WARNs the first failure
                     only, often the token's before the NRF trusts the new
                     pods; last_error is the latest).
invalid-senf, invalid-gnb (honest; after both setups the mode is set to
bogus in the ConfigMap and the pod replaced; no flight, no AF): only
  senf_refused     (invalid-senf) refusal.json: app senf, a new pod, never
                   Ready in its window (from the replacement to the hold past
                   the refusal line, at least the hold); refused.log names
                   the unknown mode;
  gnb_set_refused  (invalid-gnb) the run-time `set mode=bogus` first: the
                   audit line in gnb-east's log before the restart, and
                   `show` still honest;
  gnb_refused      (invalid-gnb) as senf_refused for gnb-east, and its log
                   holds no SEN2 setup.
mode-switch, no-senf, invalid-senf, invalid-gnb:
  pair_restored    restore.jsonl: each pod the arm changed (senf; both gNBs;
                   senf; gnb-east) replaced again on its ConfigMap value as
                   before the run, read back equal, and Ready.
"""

import datetime as dt
import json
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
# senf-restart: the longest gap between the first S-P's last report and the
# new S-P's first (the restart, the AF's first 404 and its 2 s settle; the
# first k8s run met its first 404 12.8 s after senfd's second start).
RESTART_OUTAGE_MAX_MS = 45000
CAPTURE_PATH = "/var/lib/nextgcore/sen2.jsonl"
# senfd's own demo modes: toggles.yaml pins both gNBs honest, so these reach
# senfd alone.
SENF_ONLY = ("per-sene", "static-selection", "hold", "one-of-one")
MODES = ("honest", "off") + SENF_ONLY
VARIANTS = ("none", "biased", "overconfident", "senf-restart", "mode-switch", "no-senf",
            "rls-revert", "invalid-senf", "invalid-gnb")
# The variants with a second senfd life: the AF re-subscribes and the gNBs
# set up again.
RESTARTS = ("senf-restart", "mode-switch")
# The refusal arms: no flight and no AF, so none of the flight's checks.
REFUSALS = ("invalid-senf", "invalid-gnb")
# What senfd's and the gNB's demo registries print for a mode they lack
# (nextgcore-demo, nextgsim-demo: DemoConfigError::UnknownMode).
UNKNOWN_MODE = 'unknown mode "bogus" for demo "d442a-senf-tracking"'
# The gNB's audit line for a refused run-time switch (nextgsim-demo).
AUDIT_REJECTED = 'audit: rejected set mode="bogus" from nr-cli'
# The gNB's line for `isac-config disable` (nextgsim sene withdrawn_line).
WITHDRAWN = "SEN2 withdrawn sene=east (isac-config disable)"
# no-senf's address (scenario.sh NO_SENF_URI) and the gNB's last_error for a
# refused connect to it (nextgsim-sbi-client SbiError::Connect).
NO_SENF_CONNECT = "setup: connect to 127.0.0.1:7899 failed:"
# The pods each arm changes and must put back.
RESTORED = {"mode-switch": ["senf"], "no-senf": ["gnb", "gnb-east"],
            "invalid-senf": ["senf"], "invalid-gnb": ["gnb-east"]}
# senfd's start-up line, one per life (nextgcore #2520).
NO_TRACK_STATE = "SENF started with no track state"
START_MODE = re.compile(r"SENF started with no track state mode=(\w+)")
# senfd's SIGTERM line (main.rs setup_signal_handlers).
SHUTDOWN = "Received shutdown signal"
# How far the harness's clock (run.json's restart_ms) may be ahead of the
# cluster's.
CLOCK_ALLOWANCE_MS = 5_000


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


def sp_window_end_ms(run):
    """The S-P subscription's window end in Unix ms, None without one (a
    helper, not a check: test-scenario.sh sweeps every `def <name>(r):`)."""
    sub = next((s for s in run.acts("subscribed") if s.get("role") == "periodic"), None)
    w = (sub or {}).get("window")
    if not (isinstance(w, list) and len(w) == 2 and all(isinstance(x, int) for x in w)):
        return None
    return w[1] * 1000


def current_subs(run):
    """{role: the sub of its last `subscribed` record}: the first one's, or
    the one a re-subscribe created (a helper, not a check)."""
    return {s.get("role"): s.get("sub") for s in run.acts("subscribed")}


def first_sp_sub(run):
    """The first S-P subscription's id (a helper, not a check)."""
    return next((s.get("sub") for s in run.acts("subscribed")
                 if s.get("role") == "periodic" and "resubscribe" not in s), None)


def stamped(log):
    """[(ms, line)] of a log's `kubectl logs --timestamps` lines (RFC 3339,
    UTC); an unstamped line is left out."""
    out = []
    for line in log.splitlines():
        m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z\s(.*)$", line)
        if m:
            t = dt.datetime.fromisoformat(m.group(1) + "+00:00").timestamp()
            out.append((int(t) * 1000 + int((m.group(2) or "0").ljust(3, "0")[:3]), m.group(3)))
    return out


class Run:
    def __init__(self, d, variant="none"):
        self.d = Path(d)
        self.variant = variant
        p = self.d / "run.json"
        self.facts = json.loads(p.read_text()) if p.exists() else {}
        self.actions = jsonl(self.d / "af.jsonl")
        self.notifies = jsonl(self.d / "af-notifies.jsonl")
        self.truth, self.truth_bad = truth_lines(self.d / "truth.jsonl")
        self.truth_af_text = text(self.d / "truth-af.jsonl")
        self.truth_af, self.truth_af_bad = truth_lines(self.d / "truth-af.jsonl")
        self.senf_log = text(self.d / "senf.log")

    def acts(self, action):
        return [a for a in self.actions if a.get("action") == action]

    def notes(self, kind, role):
        return [n for n in self.notifies if n.get("kind") == kind and n.get("role") == role]


# --- every arm -------------------------------------------------------------------

def af_exit(r):
    rc = text(r.d / "af-exit").strip()
    return rc == "0", f"exit {rc or '(none)'}"


def af_subscribed(r):
    subs = r.acts("subscribed")
    first = [s for s in subs if "resubscribe" not in s]
    again = [s for s in subs if "resubscribe" in s]
    attempts, refused = r.acts("resubscribe"), r.acts("resubscribe-refused")
    roles = sorted(s.get("role") for s in first)
    ok = roles == ["event", "periodic"] and len({s.get("sub") for s in first}) == 2
    detail = f"{len(first)} subscribed, roles {roles}"
    if getattr(r, "variant", "none") not in RESTARTS:
        return (ok and not again and not attempts and not refused,
                detail + f", {len(attempts)} re-subscribe(s), {len(again)} re-subscribed")
    again_roles = sorted(s.get("role") for s in again)
    fresh = {s.get("sub") for s in again}
    one = attempts[0] if len(attempts) == 1 else {}
    ok = (ok and one.get("attempt") == 1 and one.get("lost") == first_sp_sub(r)
          and one.get("cause") == "SUBSCRIPTION_NOT_FOUND" and not refused
          and again_roles == ["event", "periodic"] and len(fresh) == 2
          and all(s.get("resubscribe") == 1 for s in again)
          and not fresh & {s.get("sub") for s in first})
    return ok, (detail + f"; {len(attempts)} re-subscribe(s), lost {one.get('lost')} "
                f"({one.get('cause')}), re-subscribed roles {again_roles}, "
                f"{len(refused)} refused")


def af_terminated(r):
    subs = set(current_subs(r).values())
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
    # The runs of reports under one subscription: one, or on senf-restart the
    # first S-P's and then the new one's.
    lives = []
    for n in reps:
        if not lives or lives[-1][0] != n.get("sub"):
            lives.append((n.get("sub"), []))
        lives[-1][1].append(n)
    restart = getattr(r, "variant", "none") in RESTARTS
    want = [first_sp_sub(r), current_subs(r).get("periodic")] if restart else [sub.get("sub")]
    ids = [[n.get("body", {}).get("reportId") for n in life] for _, life in lives]
    consecutive = all(all(isinstance(i, int) for i in l) and all(b == a + 1 for a, b in zip(l, l[1:]))
                      for l in ids)
    gaps = [b["tMs"] - a["tMs"] for _, life in lives for a, b in zip(life, life[1:])]
    med = statistics.median(gaps) if gaps else 0
    outage = lives[1][1][0]["tMs"] - lives[0][1][-1]["tMs"] if len(lives) == 2 else 0
    expected -= outage // SP_PERIOD_MS
    ok = ([s for s, _ in lives] == want and consecutive and outage <= RESTART_OUTAGE_MAX_MS
          and len(reps) >= SP_MIN_SHARE * expected and abs(med - SP_PERIOD_MS) <= SP_PERIOD_TOLERANCE_MS)
    return ok, (f"{len(reps)} reports of {expected} expected under {len(lives)} subscription(s) "
                f"(want {len(want)}), median gap {med:.0f} ms, "
                f"reportIds {'consecutive' if consecutive else 'NOT consecutive'}"
                + (f", {outage} ms without reports (max {RESTART_OUTAGE_MAX_MS})" if restart else ""))


def relay_integrity(r):
    ue, af = len(r.truth), len(r.truth_af)
    if ue == 0:
        return False, "the UE wrote no truth"
    end = sp_window_end_ms(r)
    if end is None:
        return False, "no S-P window to judge the relay by"
    if r.truth_af_text and not r.truth_af_text.endswith("\n"):
        return False, "the AF's copy ends in a partial line"
    if r.truth_bad or r.truth_af_bad:
        return False, f"unreadable truth lines: UE {r.truth_bad}, AF {r.truth_af_bad}"
    ts = [p.get("t_ms") for p in r.truth_af]
    if not all(isinstance(t, int) for t in ts):
        return False, "a truth line without an integer t_ms"
    bad = [(a, b) for a, b in zip(ts, ts[1:]) if b <= a]
    gap = max((b - a for a, b in zip(ts, ts[1:])), default=0)
    # The UE writes truth until teardown and scenario.sh reads its log after
    # the relay stops: the AF's copy is the UE's log cut short, and only the
    # points past the window's end may be missing from it.
    prefix = r.truth[:af] == r.truth_af
    missing = [p for p in r.truth[af:]
               if not (isinstance(p.get("t_ms"), int) and p["t_ms"] > end)]
    ok = prefix and not missing and not bad and gap <= TRUTH_GAP_MAX_MS
    return ok, (f"UE {ue} lines, AF {af} ({'a prefix of' if prefix else 'NOT a prefix of'} "
                f"the UE's), {len(missing)} UE line(s) by the window end missing, "
                f"largest gap {gap} ms (max {TRUTH_GAP_MAX_MS}), {len(bad)} not rising")


# --- honest ------------------------------------------------------------------------

def late_refusal(a, sp_sub, end_ms):
    """A POST senfd refused because it had already ended the S-P window: the
    POST was in flight when the window ended, and its points are past need."""
    t = a.get("tMs")
    return (end_ms is not None and a.get("sub") == sp_sub and a.get("status") == 404
            and a.get("cause") == "SUBSCRIPTION_NOT_FOUND" and isinstance(t, int) and t >= end_ms)


def restart_refusal(a, lost, resubscribed_ms):
    """senf-restart: a POST to the lost S-P that failed in transport (senfd
    down) or met 404 SUBSCRIPTION_NOT_FOUND (senfd up, the subscription gone),
    by the time the AF re-subscribed."""
    t = a.get("tMs")
    return (lost is not None and resubscribed_ms is not None and a.get("sub") == lost
            and isinstance(t, int) and t <= resubscribed_ms
            and (str(a.get("error", "")).startswith("transport:")
                 or (a.get("status") == 404 and a.get("cause") == "SUBSCRIPTION_NOT_FOUND")))


def assistance_accepted(r):
    posts = r.acts("assistance")
    sp_sub = current_subs(r).get("periodic")
    end_ms = sp_window_end_ms(r)
    restart = getattr(r, "variant", "none") in RESTARTS
    lost = first_sp_sub(r) if restart else None
    resub = next((a.get("tMs") for a in r.acts("resubscribe")), None)
    late = [a for a in posts if late_refusal(a, sp_sub, end_ms)]
    gone = [a for a in posts if restart_refusal(a, lost, resub)]
    dropped_n = sum(a.get("n", 0) for a in late + gone)
    bad = [a for a in posts if a not in late and a not in gone
           and (a.get("dropped") or not 200 <= int(a.get("status", 0)) < 300)]
    after = [a for a in posts if a.get("sub") == sp_sub and a not in late and a not in bad]
    end = (r.acts("assistance-ended") or [{}])[-1]
    ok = (posts and not bad and end.get("sent", 0) > 0 and end.get("dropped") == dropped_n
          and end.get("malformed") == 0 and end.get("outOfOrder") == 0
          and (not restart or (gone and after and sp_sub != lost)))
    return ok, (f"{len(posts)} POSTs, {len(bad)} refused, {len(late)} late, "
                + (f"{len(gone)} lost to the restart, {len(after)} accepted by the new S-P, "
                   if restart else "")
                + f"({dropped_n} point(s) not needed), sent {end.get('sent')}, "
                f"dropped {end.get('dropped')}, malformed {end.get('malformed')}, "
                f"out of order {end.get('outOfOrder')}")


def sen2_capture(r):
    opened = f"SEN2 capture to {CAPTURE_PATH}" in r.senf_log
    n = len(jsonl(r.d / "sen2" / "sen2.jsonl"))
    return opened and n > 0, f"opened {opened}, {n} captured lines"


ANSI = re.compile(r"\x1b\[[0-9;]*m")


def sen2_status(t):
    """An nr-cli sen2-status reply: the gNB's Status as a JSON object (nextgsim
    nextgsim-gnb src/sene/mod.rs); None when it is not one."""
    try:
        v = json.loads(t)
    except json.JSONDecodeError:
        return None
    return v if isinstance(v, dict) else None


def recovered(log, sene):
    """Whether the gNB's last failing SEN2 spell ended. The gNB WARNs
    `SEN2 <what> failed sene=<id>: ...` once when a spell starts and INFOs
    `SEN2 recovered sene=<id>` when it ends; `last_error` is never cleared."""
    fail = re.compile(rf"\bSEN2 \S+ failed sene={re.escape(sene)}:")
    rec = re.compile(rf"\bSEN2 recovered sene={re.escape(sene)}\s*$")
    last_fail = last_rec = -1
    for i, line in enumerate(ANSI.sub("", log).splitlines()):
        if fail.search(line):
            last_fail = i
        elif rec.search(line):
            last_rec = i
    return last_fail < last_rec


def first_life_end(senf_log, restart_ms):
    """When senfd's first life ended, for senf.log (both lives, the first
    first): its `Received shutdown signal` line, else (a crash; mode-switch,
    which saves the first life's log before it deletes the pod) when
    scenario.sh asked for the restart, less the clock allowance; None without
    a second life or either time. A last-line guess would read the second
    life: senfd logs five lines before its start line (#2584)."""
    lines = stamped(ANSI.sub("", senf_log))
    starts = [i for i, (_, t) in enumerate(lines) if NO_TRACK_STATE in t]
    if len(starts) < 2:
        return None
    sig = [ms for ms, t in lines[:starts[1]] if SHUTDOWN in t]
    if sig:
        return sig[-1]
    return restart_ms - CLOCK_ALLOWANCE_MS if isinstance(restart_ms, int) else None


def restart_spell(log, sene, senf_end):
    """senf-restart: whether every SEN2 failure the gNB logged after its first
    setup lies in senfd's restart, from its first life's end to the gNB's
    setup again; and a detail."""
    if senf_end is None:
        return False, "no senfd first-life end in senf.log"
    lines = stamped(ANSI.sub("", log))
    setup = re.compile(rf"\bSEN2 setup sene={re.escape(sene)} state=")
    fail = re.compile(rf"\bSEN2 \S+ failed sene={re.escape(sene)}:")
    setups = [ms for ms, t in lines if setup.search(t)]
    if not setups:
        return False, "no SEN2 setup in the log"
    # the gNB's setup again: a setup after its first, once senfd's first life
    # had ended
    again = next((ms for ms in setups[1:] if ms >= senf_end), None)
    if again is None:
        return False, "no second setup after senfd's first life ended"
    fails = [ms for ms, t in lines if fail.search(t) and ms > setups[0]]
    outside = [ms for ms in fails if not senf_end <= ms <= again]
    return not outside, (f"{len(fails)} failure(s) after the first setup, "
                         f"{len(outside)} outside senfd's restart")


def gnb_sen2_status(r):
    restart = getattr(r, "variant", "none") in RESTARTS
    senf_end = first_life_end(r.senf_log, r.facts.get("restart_ms")) if restart else None
    out, ok = [], True
    for g in ("west", "east"):
        s = sen2_status(text(r.d / f"sen2-status-{g}.txt"))
        if s is None:
            ok = False
            out.append(f"{g} sen2-status unreadable (not a JSON object)")
            continue
        sent, failed, setups = s.get("reports_sent"), s.get("reports_failed"), s.get("setups")
        err = s.get("last_error")
        counts = all(isinstance(v, int) for v in (sent, failed, setups))
        log, sene = text(r.d / f"gnb-{g}.log"), s.get("sene_id") or g
        settled = err is None or recovered(log, sene)
        if restart:
            # senfd's restart fails the gNB's reports until it has set up
            # again (a refused connection, then 409 SETUP_REQUIRED)
            spell, why = restart_spell(log, sene, senf_end)
            good = counts and sent > 0 and setups >= 2 and settled and spell
        else:
            why = None
            good = counts and sent > 0 and failed == 0 and setups >= 1 and settled
        ok &= good
        out.append(f"{g} reports_sent={sent} reports_failed={failed} setups={setups} "
                   f"last_error={'-' if err is None else ('recovered' if settled else 'NOT recovered')}"
                   + (f" ({why})" if why else ""))
    return ok, ", ".join(out)


# --- senf-restart ------------------------------------------------------------------

def senf_restarted(r):
    f = r.facts
    starts = [ms for ms, t in stamped(r.senf_log) if NO_TRACK_STATE in t]
    count = f.get("senf_restart_count")
    ok = isinstance(f.get("restart_ms"), int) and count == 1 and len(starts) == 2
    return ok, (f"restart_ms {f.get('restart_ms')}, restartCount {count} (want 1), "
                f"{len(starts)} start line(s) in senf.log (one per life: 2)")


def sen2_set_up_again(r):
    starts = [ms for ms, t in stamped(r.senf_log) if NO_TRACK_STATE in t]
    if len(starts) < 2:
        return False, f"{len(starts)} start line(s) in senf.log: no second life to set up with"
    out, ok = [], True
    for g in ("west", "east"):
        log = stamped(ANSI.sub("", text(r.d / f"gnb-{g}.log")))
        setup = re.compile(rf"\bSEN2 setup sene={re.escape(g)} state=")
        after = [ms for ms, t in log if setup.search(t) and ms >= starts[1]]
        ok &= bool(after)
        out.append(f"{g} {f'set up {after[0] - starts[1]} ms after' if after else 'NOT set up again after'}"
                   " senfd's second start")
    return ok, ", ".join(out)


# --- mode-switch ---------------------------------------------------------------

def senf_replaced(r):
    f = r.facts
    pods = f.get("senf_pods")
    modes = START_MODE.findall(r.senf_log)
    two = isinstance(pods, list) and len(pods) == 2 and all(pods) and pods[0] != pods[1]
    count = f.get("senf_restart_count")
    ok = two and count == 0 and isinstance(f.get("restart_ms"), int) and modes == ["Honest", "PerSene"]
    return ok, (f"senf pods {pods} (two, different), restartCount {count} (want 0), "
                f"restart_ms {f.get('restart_ms')}, start modes {modes} (want Honest, PerSene)")


# --- no-senf --------------------------------------------------------------------

def gnb_setups_failed(r):
    out, ok = [], True
    for g in ("west", "east"):
        s = sen2_status(text(r.d / f"sen2-status-{g}.txt"))
        failed = re.search(rf"\bSEN2 setup failed sene={g}:", ANSI.sub("", text(r.d / f"gnb-{g}.log")))
        if s is None:
            ok = False
            out.append(f"{g} sen2-status unreadable")
            continue
        err = str(s.get("last_error") or "")
        refused = err.startswith(NO_SENF_CONNECT) and "refused" in err.lower()
        good = s.get("setups") == 0 and s.get("reports_sent") == 0 and failed is not None and refused
        ok &= good
        out.append(f"{g} setups={s.get('setups')} reports_sent={s.get('reports_sent')} "
                   f"setup failure logged: {failed is not None}, last_error {err[:90]!r}")
    return ok, ", ".join(out)


# --- the refusal arms -----------------------------------------------------------

def refusal(r, app):
    """refusal.json's verdict for <app>: (ok, detail). A new pod that never
    got Ready over the hold and logged the unknown mode."""
    p = r.d / "refusal.json"
    j = json.loads(p.read_text()) if p.exists() else {}
    log = ANSI.sub("", text(r.d / "refused.log"))
    new, old = j.get("new_pod"), j.get("old_pod")
    hold, window, after = j.get("hold_s"), j.get("window_s"), j.get("refused_after_s")
    timed = (isinstance(hold, int) and hold > 0 and isinstance(after, int)
             and isinstance(window, int) and window >= after + hold)
    ok = (j.get("app") == app and bool(new) and bool(old) and new != old
          and j.get("ready") is False and timed and UNKNOWN_MODE in log)
    return ok, (f"app {j.get('app')} (want {app}), pod {old} -> {new}, ready {j.get('ready')} "
                f"in a {window} s window (refused after {after} s, hold {hold} s), "
                f"restartCount {j.get('restart_count')}, unknown mode logged: {UNKNOWN_MODE in log}")


def senf_refused(r):
    return refusal(r, "senf")


def gnb_set_refused(r):
    before = ANSI.sub("", text(r.d / "gnb-east-life1.log"))
    show = text(r.d / "show-after-bogus.txt")
    ok = AUDIT_REJECTED in before and "mode=honest " in show
    return ok, (f"audit line before the restart: {AUDIT_REJECTED in before}, "
                f"show after the refused set: {show.strip()[:80] or '(none)'}")


def gnb_refused(r):
    ok, detail = refusal(r, "gnb-east")
    setup = "SEN2 setup sene=east state=" in ANSI.sub("", text(r.d / "refused.log"))
    return ok and not setup, detail + f", SEN2 set up after the refusal: {setup}"


# --- the pair put back ----------------------------------------------------------

def pair_restored(r):
    rows = jsonl(r.d / "restore.jsonl")
    want = RESTORED.get(r.variant, [])
    got = {x.get("app"): x for x in rows}
    out, ok = [], sorted(got) == sorted(want) and len(rows) == len(want)
    for app in want:
        x = got.get(app, {})
        good = (x.get("ready") is True and x.get("config_restored") is True
                and bool(x.get("new_pod")) and x.get("new_pod") != x.get("old_pod"))
        ok &= good
        out.append(f"{app}: {'Ready on its config as before' if good else 'NOT restored'}"
                   f" ({x.get('old_pod')} -> {x.get('new_pod')})")
    return ok, f"restored {sorted(got)} (want {want}): " + "; ".join(out)


# --- the story's withdraw -------------------------------------------------------

def east_withdrawn(r):
    log = ANSI.sub("", text(r.d / "withdraw-gnb-east.log"))
    a, b = (sen2_status(text(r.d / f"withdraw-status-{i}.txt")) for i in (1, 2))
    states = [x.get("state") if x else None for x in (a, b)]
    sent = [x.get("reports_sent") if x else None for x in (a, b)]
    ok = (WITHDRAWN in log and states == ["WITHDRAWN", "WITHDRAWN"]
          and isinstance(sent[0], int) and sent[0] == sent[1])
    return ok, f"withdrawn line: {WITHDRAWN in log}, states {states}, reports_sent {sent} (unchanged)"


EVERY = [af_exit, af_subscribed, af_terminated, sp_period, relay_integrity]
HONEST = [assistance_accepted, sen2_capture, gnb_sen2_status]
RESTART = [senf_restarted, sen2_set_up_again]
SWITCH = [senf_replaced, sen2_set_up_again, pair_restored]
NO_SENF = [assistance_accepted, gnb_setups_failed, pair_restored]
REFUSAL = {"invalid-senf": [senf_refused, pair_restored],
           "invalid-gnb": [gnb_set_refused, gnb_refused, pair_restored]}


def checks_for(mode, variant):
    """The checks an arm runs (a helper, not a check)."""
    if variant in REFUSAL:
        return REFUSAL[variant]
    if mode == "off":
        return EVERY
    on = NO_SENF if variant == "no-senf" else HONEST
    extra = {"senf-restart": RESTART, "mode-switch": SWITCH}.get(variant, [])
    story = [east_withdrawn] if mode == "honest" and variant == "none" else []
    return EVERY + on + extra + story


def analyze(d, mode, variant="none"):
    r = Run(d, variant)
    results = []
    checks = checks_for(mode, variant)
    for check in checks:
        try:
            ok, detail = check(r)
        except Exception as e:  # a check that cannot read its input fails
            ok, detail = False, f"{type(e).__name__}: {e}"
        results.append((check.__name__, bool(ok), detail))
    return results


def main(argv):
    variant = argv[3] if len(argv) == 4 else "none"
    if len(argv) not in (3, 4) or argv[2] not in MODES or variant not in VARIANTS \
            or (variant != "none" and argv[2] != "honest"):
        print(__doc__.splitlines()[2].strip(), "(a variant needs honest)", file=sys.stderr)
        return 2
    try:
        results = analyze(argv[1], argv[2], variant)
    except ValueError as e:
        print(f"FAIL input: {e}")
        return 1
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
    failed = [n for n, ok, _ in results if not ok]
    label = argv[2] if variant == "none" else f"{argv[2]}+{variant}"
    print(f"d442a k8s plumbing ({label}): "
          + ("PASS" if not failed else f"FAIL ({', '.join(failed)})"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
