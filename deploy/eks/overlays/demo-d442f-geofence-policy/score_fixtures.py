#!/usr/bin/env python3
"""Run directories for the D442F scorer, as a k8s run leaves them (nextgsim#798).

    score_fixtures.py <nextgsim dir> <case> <out dir>

Each case is a run of one arm in layout d442f-run/1, built by nextgsim's own scorer
self-test (scripts/demo/test_d442f_score.py: Flight(arm), and its revert runs), so
the fixtures follow the scorer. Its logs are then rewritten as `kubectl logs
--timestamps` writes them, and the traffic and the drops as what scenario.sh reads
them from: iperf3's server lines (iperf-dn.log) and upfd's reads (upf-drops.txt).
test-scenario.sh turns those into the .jsonl files with scenario.sh's parsers and
scores the run through d442f_score, so the arm map, the parsers, the k8s log
format and the scorer are tested together.

Cases: the scorer's arms (restrict, observe, track-lost, pcf-restart, off, off-all,
invalid), its two revert runs (revert-cap, revert-restore), and dead, a restrict
run whose AF made no app session: no revert arm may take it for its failure.
"""
import datetime as dt
import json
import os
import re
import sys

ARMS = ("restrict", "observe", "track-lost", "pcf-restart", "off", "off-all", "invalid")
CASES = ARMS + ("revert-cap", "revert-restore", "dead")
STAMP = re.compile(r"(?m)^\S+\s*\|\s*(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z ")


def kubectl(text):
    """`docker compose logs -t` lines as kubectl --timestamps writes them."""
    return STAMP.sub(lambda m: f"{m.group(1)}.{(m.group(2) or '').ljust(9, '0')[:9]}Z ", text)


def iperf(rows):
    """traffic.jsonl's rows as the lines iperf3 -s prints, stamped by the kubelet;
    a cut last interval and the summary, which are not seconds, at the end."""
    out = []

    def line(ms, a, b, bps):
        t = dt.datetime.fromtimestamp(ms // 1000, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        rate = (f"{bps / 1e6:.2f} Mbits/sec" if bps >= 1e6 else f"{bps / 1e3:.0f} Kbits/sec" if bps else "0.00 bits/sec")
        out.append(f"{t}.{ms % 1000:03d}000000Z [  5] {a:6.2f}-{b:<6.2f} sec  {bps / 8192:.1f} KBytes  {rate}"
                   "  0.031 ms  0/417 (0%)\n")

    for k, (ms, bps) in enumerate(rows):
        line(int(ms), k, k + 1, bps)
    n, end = len(rows), int(rows[-1][0])
    line(end + 40, n, n + 0.04, 9e9)
    line(end + 41, 0, n + 0.04, 9e9)
    return "".join(out)


def build(sim, case, out):
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.join(sim, "scripts", "demo"))
    import test_d442f_score as t  # noqa: E402  (nextgsim's fixtures)

    if case == "revert-cap":
        f = t.ScoreTest("no_cap").no_cap()
    elif case == "revert-restore":
        f = t.ScoreTest("no_restore").no_restore()
    elif case == "dead":
        f = t.ScoreTest("no_cap").no_cap()
        f.actions = [x for x in f.actions if not x["action"].startswith("app-session")]
        f.pcf = [x for x in f.pcf if "app_session" not in x[1]]
    else:
        f = t.Flight(case)
    if case == "invalid":
        f.facts["pcf_started"] = False
        f.pcf.append((t.T0, 'ERROR demo config: unknown mode "bogus" for demo "d442f-geofence-policy" (known modes [])'))
    f.facts.update(platform="k8s", senf_restart_count=0, pcf_restart_count=int(case == "pcf-restart"))
    os.makedirs(out, exist_ok=True)
    f.write(out)
    for name in os.listdir(out):
        if name.endswith(".log"):
            p = os.path.join(out, name)
            with open(p, encoding="utf-8") as h:
                s = h.read()
            with open(p, "w", encoding="utf-8") as h:
                h.write(kubectl(s))
    with open(os.path.join(out, "iperf-dn.log"), "w", encoding="utf-8") as h:
        h.write(iperf(f.traffic))
    with open(os.path.join(out, "upf-drops.txt"), "w", encoding="utf-8") as h:
        # the last read was cut
        h.write("".join(f"{t_ms} {n}\n" for t_ms, n in f.drops) + str(f.drops[-1][0])[:7])
    for name in ("traffic.jsonl", "upf-drops.jsonl"):
        os.remove(os.path.join(out, name))
    print(json.dumps({"traffic": len(f.traffic), "drops": len(f.drops), "from": int(f.traffic[0][0])}))


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[2] not in CASES:
        print(__doc__.splitlines()[2].strip(), "; cases:", " ".join(CASES), file=sys.stderr)
        sys.exit(2)
    build(*sys.argv[1:])
