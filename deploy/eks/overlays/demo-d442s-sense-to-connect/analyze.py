#!/usr/bin/env python3
"""The k8s plumbing checks of a d442s-sense-to-connect run (nextgsim#451 K).

    analyze.py <run dir> <hints|no-hints|off> <none|observe|truth-offset|consent-off|senf-restart>

The demo's verdict is nextgsim's scripts/demo/d442s_score.py, which scenario.sh
runs on the same directory (run layout d442s-run/1): the HINT chain, the
handover window, the A3 chain, the hint records, the pings, the off arm. This
file checks only what the k8s run itself adds. It reuses D442A's checks
(../demo-d442a-senf-tracking/analyze.py: the AF Job, the truth relay between
two pods, senfd's capture, the gNBs' SEN2 status) and adds D442S's. It prints
one PASS or FAIL line per check and exits 0 when none fails, 1 when one
does, 2 on a usage error.

D442A's, every arm: af_exit, af_subscribed, af_terminated, sp_period,
relay_integrity. With the demo on (hints, no-hints): assistance_accepted,
sen2_capture, gnb_sen2_status. On senf-restart they take D442A's restart
rules: senfd keeps its subscriptions in memory, so the AF re-creates them
(nextgcore#2543) and af_subscribed, af_terminated, sp_period and
assistance_accepted judge the re-created ones; gnb_sen2_status allows failed
reports inside senfd's restart (the gNB set up twice and recovered).

D442S's, every arm:
  one_clock          ue, gnb, gnb-east, amf, senf and the AF ran on one node
                     (run.json nodes): the scorer compares amfd's
                     HandoverRequired stamp with t_c from the UE's truth, so a
                     second node's clock would move the 1.75 s window. Fails,
                     never warns;
  senf_restarts      senfd's container restarted exactly as often as the arm
                     restarts it: once on senf-restart, never otherwise (a
                     crash would cut senf.log's first life);
  ping_collected     ping.txt holds the summary of 20 pings sent (the scorer
                     judges how many came back);
  isac_hints_collected  both gNBs' `nr-cli isac-hints` replies were collected:
                     the nextgsim.isac-hints/1 record with the demo on, the
                     "not active" refusal with it off;
  ue_log_complete    the streamed UE log covers the run: `Simulated motion
                     started`, at least HOVER_MIN_S of hover logged before it
                     (nothing at the start was cut), and the stream stopped at
                     collection with at most one drop.
With a variant:
  variant_applied    observe: gnb-west read back mode observe, and run.json
                     has switch_ms; truth-offset: the AF echoed the offset
                     run.json gives; consent-off: nr-cli's reply revoked
                     run.json's consent_ue; senf-restart: run.json has
                     restart_ms, senf.log holds both lives' start lines, and
                     the restart was event-gated: gate1_ms + run_on_s <=
                     restart_ms <= gate2_ms, with hold_s (nextgsim#451, the
                     gates of d442s-gates.sh).
"""

import datetime as dt
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "d442a_analyze", HERE.parent / "demo-d442a-senf-tracking" / "analyze.py")
a = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a)

KEY = "d442s-sense-to-connect"
MODES = ("hints", "no-hints", "off")
VARIANTS = ("none", "observe", "truth-offset", "consent-off", "senf-restart")
# The six pods of the one-clock patches (patches/colocate*.yaml).
ONE_CLOCK = ("amf", "gnb", "gnb-east", "ue", "senf", "af")
PINGS = 20
# The route's hover is 30 s (start_after_secs); a stream that missed the UE's
# first seconds still shows most of it.
HOVER_MIN_S = 25
ISAC_SCHEMA = "nextgsim.isac-hints/1"
REFUSED_INACTIVE = f"demo {KEY} is not active in this gNB"
PING_SUMMARY = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")
NO_TRACK_STATE = "SENF started with no track state"


class Run(a.Run):
    def __init__(self, d, mode, variant):
        super().__init__(d)
        self.mode, self.variant = mode, variant
        p = self.d / "run.json"
        self.facts = json.loads(p.read_text()) if p.exists() else {}
        self.ue_log = a.text(self.d / "ue.log")
        self.af_log = a.text(self.d / "af.log")


def stamps(text):
    """[(ms, line)] of the RFC 3339-stamped lines of a log (kubectl --timestamps)."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z\s(.*)$", line)
        if m:
            t = dt.datetime.fromisoformat(m.group(1) + "+00:00").timestamp()
            out.append((int(t) * 1000 + int((m.group(2) or "0").ljust(3, "0")[:3]), m.group(3)))
    return out


# --- every arm ---------------------------------------------------------------------

def one_clock(r):
    nodes = r.facts.get("nodes") or {}
    got = {p: nodes.get(p) for p in ONE_CLOCK}
    missing = sorted(p for p, n in got.items() if not n)
    distinct = sorted({n for n in got.values() if n})
    ok = not missing and len(distinct) == 1
    return ok, (f"one node {distinct[0]}" if ok else
                f"nodes {got}" + (f", none for {missing}" if missing else ""))


def senf_restarts(r):
    want = 1 if r.variant == "senf-restart" else 0
    got = r.facts.get("senf_restart_count")
    return got == want, f"restartCount {got}, the arm restarts senfd {want} time(s)"


def ping_collected(r):
    m = PING_SUMMARY.search(a.text(r.d / "ping.txt"))
    if not m:
        return False, "no ping summary in ping.txt"
    return int(m.group(1)) == PINGS, f"{m.group(1)} sent, {m.group(2)} received (want {PINGS} sent)"


def isac_record(text):
    i = text.find("{")
    if i < 0:
        return None
    try:
        v = json.loads(text[i:text.rfind("}") + 1])
    except ValueError:
        return None
    return v if isinstance(v, dict) and v.get("schema") == ISAC_SCHEMA else None


def isac_hints_collected(r):
    out, ok = [], True
    for g in ("west", "east"):
        t = a.text(r.d / f"gnb-{g}.isac-hints")
        if r.mode == "off":
            good = REFUSED_INACTIVE in t
            out.append(f"{g} {'refused (demo off)' if good else 'not the refusal'}")
        else:
            good = isac_record(t) is not None
            out.append(f"{g} {ISAC_SCHEMA if good else 'no ' + ISAC_SCHEMA + ' record'}")
        ok &= good
    return ok, ", ".join(out)


def ue_log_complete(r):
    lines = stamps(r.ue_log)
    motion = next((ms for ms, t in lines if "Simulated motion started" in t), None)
    if motion is None:
        return False, f"no 'Simulated motion started' in the UE's log ({len(lines)} lines)"
    hover = (motion - lines[0][0]) / 1000
    stream = a.text(r.d / "ue-stream.txt")
    drops = len(re.findall(r"(?m) dropped \(\d+\)$", stream))
    stopped = re.search(r"(?m) stopped \(drops \d+\)$", stream) is not None
    ok = hover >= HOVER_MIN_S and stopped and drops <= 1
    return ok, (f"{hover:.1f} s logged before the motion (min {HOVER_MIN_S}), "
                f"stream {'stopped at collection' if stopped else 'NOT stopped at collection'}, {drops} drop(s)")


# --- with a variant ----------------------------------------------------------------

def variant_applied(r):
    v, f = r.variant, r.facts
    if v == "observe":
        show = a.text(r.d / "variant-show.txt")
        ok = f"demo={KEY} active=true mode=observe " in show and isinstance(f.get("switch_ms"), int)
        return ok, f"show {'observe' if ok else repr(show.strip()[:80])}, switch_ms {f.get('switch_ms')}"
    if v == "truth-offset":
        m = f.get("truth_offset_m")
        echo = re.search(r"AF: truth offset east=(\S+) m", r.af_log)
        ok = m is not None and echo is not None and float(echo.group(1)) == float(m)
        return ok, f"run.json {m} m, the AF echoed {echo.group(1) if echo else 'nothing'}"
    if v == "consent-off":
        u = f.get("consent_ue")
        reply = a.text(r.d / "variant-consent.txt")
        ok = isinstance(u, int) and f"isac-consent: UE {u} off" in reply
        return ok, f"consent_ue {u}, nr-cli {reply.strip()[:80]!r}"
    if v == "senf-restart":
        starts = r.senf_log.count(NO_TRACK_STATE)
        keys = ("restart_ms", "hold_s", "run_on_s", "gate1_ms", "gate2_ms")
        t = {k: f.get(k) for k in keys}
        typed = all(isinstance(t[k], int) and not isinstance(t[k], bool) for k in keys)
        gated = typed and t["gate1_ms"] + 1000 * t["run_on_s"] <= t["restart_ms"] <= t["gate2_ms"]
        ok = gated and starts >= 2
        return ok, (f"restart_ms {t['restart_ms']}, gate 1 {t['gate1_ms']} + run-on {t['run_on_s']} s, "
                    f"gate 2 {t['gate2_ms']} (hold {t['hold_s']} s): {'gated' if gated else 'NOT gated'}; "
                    f"{starts} start line(s) in senf.log (both lives: 2)")
    return False, f"no variant {v!r}"


EVERY = [a.af_exit, a.af_subscribed, a.af_terminated, a.sp_period, a.relay_integrity,
         one_clock, senf_restarts, ping_collected, isac_hints_collected, ue_log_complete]
ON = [a.assistance_accepted, a.sen2_capture, a.gnb_sen2_status]


def analyze(d, mode, variant):
    r = Run(d, mode, variant)
    checks = EVERY + (ON if mode != "off" else []) + ([variant_applied] if variant != "none" else [])
    results = []
    for check in checks:
        try:
            ok, detail = check(r)
        except Exception as e:  # a check that cannot read its input fails
            ok, detail = False, f"{type(e).__name__}: {e}"
        results.append((check.__name__, bool(ok), detail))
    return results


def main(argv):
    if len(argv) != 4 or argv[2] not in MODES or argv[3] not in VARIANTS \
            or (argv[3] != "none" and argv[2] != "hints"):
        print(__doc__.splitlines()[2].strip(), "(a variant needs hints)", file=sys.stderr)
        return 2
    try:
        results = analyze(*argv[1:])
    except ValueError as e:
        print(f"FAIL input: {e}")
        return 1
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
    failed = [n for n, ok, _ in results if not ok]
    print(f"d442s k8s plumbing ({argv[2]}, {argv[3]}): "
          + ("PASS" if not failed else f"FAIL ({', '.join(failed)})"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
