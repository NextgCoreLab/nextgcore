#!/usr/bin/env python3
"""The k8s plumbing checks of a d442a-senf-tracking run (nextgsim#469 C8, Act 1).

    analyze.py <run dir> <honest|off>

The demo's verdict is nextgsim's scripts/demo/d442a_score.py: scenario.sh
lays the run out as that scorer reads it and scores it per arm. That covers
the truth-associated track, the selection chain, the per-phase, per-epoch and
prediction validation, the S-E area events, the gNBs' Echo and frame,
privacy, and the off arm's 404s and ignored capture. This file checks only
what the k8s run itself adds: the AF Job, the truth relay between two pods,
and the files scenario.sh collects. It reads the same run directory, prints
one PASS or FAIL line per check, and exits 0 when every check passes, 1 when
one fails, 2 on a usage error.

Every arm:
  af_exit          the AF (nsenf_af_probe) exited 0 (its /out/exit, af-exit);
  af_subscribed    exactly two subscriptions, one S-P (periodic), one S-E (event);
  af_terminated    each ended by senfd's termination at the window's end;
  sp_period        S-P reports at the subscribed 1 s, their reportIds consecutive;
  relay_integrity  the AF's truth copy has the UE's line count, its t_ms rising
                   strictly with no gap over TRUTH_GAP_MAX_MS.
Honest (the demo on):
  assistance_accepted   every assistance POST accepted (2xx), none dropped,
                        no malformed or out-of-order truth line;
  sen2_capture     senfd opened its SEN2 capture and scenario.sh collected it;
  gnb_sen2_status  each gNB sent SEN2 reports and holds no last error.
"""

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


class Run:
    def __init__(self, d):
        self.d = Path(d)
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
    n = len(jsonl(r.d / "sen2" / "sen2.jsonl"))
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


EVERY = [af_exit, af_subscribed, af_terminated, sp_period, relay_integrity]
HONEST = [assistance_accepted, sen2_capture, gnb_sen2_status]


def analyze(d, mode):
    r = Run(d)
    results = []
    for check in EVERY + (HONEST if mode == "honest" else []):
        try:
            ok, detail = check(r)
        except Exception as e:  # a check that cannot read its input fails
            ok, detail = False, f"{type(e).__name__}: {e}"
        results.append((check.__name__, bool(ok), detail))
    return results


def main(argv):
    if len(argv) != 3 or argv[2] not in ("honest", "off"):
        print(__doc__.splitlines()[2].strip(), file=sys.stderr)
        return 2
    try:
        results = analyze(argv[1], argv[2])
    except ValueError as e:
        print(f"FAIL input: {e}")
        return 1
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
    failed = [n for n, ok, _ in results if not ok]
    print(f"d442a k8s plumbing ({argv[2]}): "
          + ("PASS" if not failed else f"FAIL ({', '.join(failed)})"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
