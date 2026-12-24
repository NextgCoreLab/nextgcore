#!/usr/bin/env python3
"""The k8s plumbing checks of a d442f-geofence-policy run (nextgsim#798).

    analyze.py <run dir> <restrict|observe|off> <none|track-lost|pcf-restart|policy-off|invalid|revert-cap|revert-restore>

The demo's verdict is nextgsim's scripts/demo/d442f_score.py, which scenario.sh
runs on the same directory (run layout d442f-run/1). This file checks only what the
k8s run itself adds. It reuses D442A's checks (../demo-d442a-senf-tracking/
analyze.py) and adds D442F's. It prints one PASS or FAIL line per check and exits 0
when none fails, 1 when one does, 2 on a usage error.

D442A's, every arm with a flight: af_exit, af_subscribed, af_terminated, sp_period,
relay_integrity. With D442A on (every arm but off): assistance_accepted,
sen2_capture, gnb_sen2_status.

D442F's, every arm with a flight:
  one_clock          amf, gnb, gnb-east, ue, senf, pcf, smf, upf and the AF ran on
                     one node (run.json nodes): the scorer orders their lines;
  restarts           pcfd's container restarted once on pcf-restart and never
                     otherwise, senfd's never;
  traffic_from_ue    iperf-dn's peer is the address the UE had (run.json ue_ipv4):
                     the traffic went through the drone's PDU session. Each second
                     of it was read: no gap over ROW_GAP_MAX_MS;
  drops_read         upfd's counter was read all through the traffic, with no gap
                     over ROW_GAP_MAX_MS.
With a variant:
  sensing_stopped    (track-lost) each gNB logged its SEN2 withdrawal after the
                     harness asked for it, the two at most WITHDRAW_SPREAD_MS apart;
  pcf_came_back      (pcf-restart) run.json has the SIGTERM and the time pcfd was
                     Ready again, at most PCF_BACK_MAX_MS later;
  acted_inside       (track-lost, pcf-restart) the SMF confirmed the lift, or the
                     reinstated cap, before the drone left the area by its truth log;
  times_measured     (these two, and the story) measured.json has how long the SMF
                     took to confirm each change, and pcfd to stop and start;
  revert_image       (revert-*) pcfd ran the image of this arm's patch, and the
                     patch is the one in reverts/ (its SHA-256);
  pair_restored      (policy-off, invalid) D442A's: pcf.yaml put back as it was, on
                     a new pod;
  pcf_refused        (invalid, with pair_restored its only checks) D442A's refusal:
                     a new pcfd pod that never got Ready and named the unknown mode.
"""

import hashlib
import importlib.util
import json
import math
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "d442a_analyze", HERE.parent / "demo-d442a-senf-tracking" / "analyze.py")
a = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a)

KEY = "d442f-geofence-policy"
MODES = ("restrict", "observe", "off")
VARIANTS = ("none", "track-lost", "pcf-restart", "policy-off", "invalid", "revert-cap", "revert-restore")
REVERTS = {"revert-cap": "798-no-cap-on-create", "revert-restore": "798-no-restore-on-delete"}
# The pods of patches/clock-*.yaml.
ONE_CLOCK = ("amf", "gnb", "gnb-east", "ue", "senf", "pcf", "smf", "upf", "af")
# The rows are a second apart; a kubelet or a scrape may be late by one or two.
ROW_GAP_MAX_MS = 3_500
WITHDRAW_SPREAD_MS = 3_000
# scenario.sh's PCF_RESTART_WAIT_S, and a poll.
PCF_BACK_MAX_MS = 17_000
# D442A's refusal and pair_restored, for this demo's pod.
a.UNKNOWN_MODE = f'unknown mode "bogus" for demo "{KEY}"'
a.RESTORED = {"policy-off": ["pcf"], "invalid": ["pcf"]}
PEER = re.compile(r"local 10\.45\.0\.1 port 5201 connected to ([\d.]+) port \d+")


ACTION = re.compile(r"geofence: action=(restrict|reinstate|restore) .*?sm_policy_id=(\S+)")
CONFIRMED = re.compile(r"geofence: confirmed by the SMF sm_policy_id=(\S+) cap=(in-force|lifted) ")


class Run(a.Run):
    def __init__(self, d, mode, variant):
        super().__init__(d, variant)
        self.mode = mode


def largest_gap(rows):
    """The largest step between two rows' t_ms (a helper, not a check)."""
    ts = [x["t_ms"] for x in rows]
    return max((y - x for x, y in zip(ts, ts[1:])), default=0)


# --- every arm with a flight -------------------------------------------------------

def one_clock(r):
    nodes = r.facts.get("nodes") or {}
    got = {p: nodes.get(p) for p in ONE_CLOCK}
    ok = all(got.values()) and len(set(got.values())) == 1
    return ok, f"one node {got['upf']}" if ok else f"nodes {got}"


def restarts(r):
    want = {"pcf_restart_count": 1 if r.variant == "pcf-restart" else 0, "senf_restart_count": 0}
    got = {k: r.facts.get(k) for k in want}
    return got == want, f"{got} (want {want})"


def traffic_from_ue(r):
    # The upf pod may have served an earlier run's UE: this UE's start on.
    log, since = a.text(r.d / "iperf-dn.log"), r.facts["ue_up_ms"]
    peers = sorted({ip for ms, t in a.stamped(log) if ms >= since for ip in PEER.findall(t)})
    rows, ue = a.jsonl(r.d / "traffic.jsonl"), r.facts.get("ue_ipv4")
    gap = largest_gap(rows)
    ok = bool(ue) and peers == [ue] and len(rows) > 1 and gap <= ROW_GAP_MAX_MS
    return ok, f"received from {peers} (the UE is {ue}), {len(rows)} seconds, largest gap {gap} ms (max {ROW_GAP_MAX_MS})"


def drops_read(r):
    rows, traffic = a.jsonl(r.d / "upf-drops.jsonl"), a.jsonl(r.d / "traffic.jsonl")
    if not rows or not traffic:
        return False, f"{len(rows)} reads, {len(traffic)} seconds of traffic"
    gap = largest_gap(rows)
    late, early = rows[0]["t_ms"] - traffic[0]["t_ms"], traffic[-1]["t_ms"] - rows[-1]["t_ms"]
    ok = max(gap, late, early) <= ROW_GAP_MAX_MS
    return ok, (f"{len(rows)} reads, largest gap {gap} ms, first {late} ms after the traffic's first second, "
                f"last {early} ms before its last (each max {ROW_GAP_MAX_MS})")


# --- with a variant ----------------------------------------------------------------

def sensing_stopped(r):
    asked, at = r.facts.get("sensing_off_ms"), {}
    for g in ("west", "east"):
        log = a.stamped(a.ANSI.sub("", a.text(r.d / f"gnb-{g}.log")))
        at[g] = next((ms for ms, t in log if f"SEN2 withdrawn sene={g} (isac-config disable)" in t), None)
    known = isinstance(asked, int) and None not in at.values()
    after = {g: ms - asked for g, ms in at.items()} if known else {}
    ok = known and min(after.values()) >= -a.CLOCK_ALLOWANCE_MS and abs(at["west"] - at["east"]) <= WITHDRAW_SPREAD_MS
    return ok, f"asked at {asked}, withdrawn at {at}" + (f" ({after} ms after)" if known else "")


def pcf_came_back(r):
    t0, t1 = r.facts.get("pcf_restart_ms"), r.facts.get("pcf_back_ms")
    ok = isinstance(t0, int) and isinstance(t1, int) and 0 < t1 - t0 <= PCF_BACK_MAX_MS
    return ok, f"SIGTERM at {t0}, Ready at {t1} (max {PCF_BACK_MAX_MS} ms later)"


def smf_confirms(log):
    """[(action, its ms, ms until the SMF confirmed it)] of pcfd's log (a helper)."""
    out, asked = [], {}
    for ms, t in log:
        if m := ACTION.search(t):
            asked[m.group(2)] = (m.group(1), ms)
        elif (m := CONFIRMED.search(t)) and m.group(1) in asked:
            action, at = asked.pop(m.group(1))
            if (action == "restore") == (m.group(2) == "lifted"):
                out.append((action, at, ms - at))
    return out


def east_edge_m(d):
    """How far east of the tracking origin the run's no-fly area ends (a helper)."""
    lat, lon = map(float, re.search(r"--geofence-origin ([\d.]+),([\d.]+)", (HERE / "patches/af-d442f.yaml").read_text()).groups())
    phi = math.radians(lat)
    per_rad = 6378137.0 / math.sqrt(1 - 6.69437999014e-3 * math.sin(phi) ** 2) * math.cos(phi)  # WGS 84
    return max(math.radians(p["lon"] - lon) * per_rad for p in json.loads(a.text(d / "no-fly-area.json"))["pointList"])


def acted_inside(r):
    """The lift (track-lost) or the reinstated cap (pcf-restart) confirmed while the
    drone was inside by the truth log: later, its leaving could explain it."""
    want = {"track-lost": "restore", "pcf-restart": "reinstate"}[r.variant]
    done = [at + took for action, at, took in smf_confirms(a.stamped(a.ANSI.sub("", a.text(r.d / "pcf.log")))) if action == want]
    east = east_edge_m(r.d)
    left = next((p["t_ms"] for p in r.truth if p["x"] >= east), None)
    if len(done) != 1 or left is None:
        return False, f"{len(done)} confirmed {want}(s), the drone at x = {east:.0f} m at {left}"
    return done[0] < left, f"{want} confirmed {(left - done[0]) / 1000:.1f} s before the drone reached x = {east:.0f} m"


def times_measured(r):
    """Records measured.json: what test-scenario.sh's timing assumes until a run
    has measured it (SMF_S, and pcfd's stop inside PCF_RESTART_WAIT_S). All on
    the node's clock. It fails when a time cannot be read, not when it is long."""
    log = a.stamped(a.ANSI.sub("", a.text(r.d / "pcf.log")))
    got = {"smf_confirm_ms": [{"action": action, "ms": took} for action, _, took in smf_confirms(log)]}
    want = ["restrict", "restore"]
    if r.variant == "pcf-restart":
        want.insert(1, "reinstate")
        term = next((ms for ms, t in log if "Received shutdown signal" in t), None)
        stop = next((i for i, (_, t) in enumerate(log) if "NextGCore PCF stopped" in t), None)
        again = log[stop + 1][0] if stop is not None and stop + 1 < len(log) else None
        got["pcf_stop_ms"] = None if None in (term, stop) else log[stop][0] - term
        got["pcf_down_ms"] = None if again is None else again - log[stop][0]
    (r.d / "measured.json").write_text(json.dumps(got) + "\n")
    ok = [x["action"] for x in got["smf_confirm_ms"]] == want and None not in got.values()
    return ok, json.dumps(got) + ("" if ok else f" (want the SMF's answer to {want})")


def revert_image(r):
    want = REVERTS[r.variant]
    sha = hashlib.sha256((HERE / "reverts" / f"{want}.patch").read_bytes()).hexdigest()
    image = str(r.facts.get("pcf_image")).split("@")[0]
    ok = image.endswith(f"revert-{want}") and r.facts.get("revert_patch_sha256") == sha
    return ok, f"pcf ran {image}, patch {r.facts.get('revert_patch')} {str(r.facts.get('revert_patch_sha256'))[:12]} (want {want} {sha[:12]})"


def pcf_refused(r):
    return a.refusal(r, "pcf")


FLIGHT = [a.af_exit, a.af_subscribed, a.af_terminated, a.sp_period, a.relay_integrity,
          one_clock, restarts, traffic_from_ue, drops_read]
SENSED = [a.assistance_accepted, a.sen2_capture, a.gnb_sen2_status]
EXTRA = {"track-lost": [sensing_stopped, acted_inside, times_measured],
         "pcf-restart": [pcf_came_back, acted_inside, times_measured], "policy-off": [a.pair_restored],
         "revert-cap": [revert_image], "revert-restore": [revert_image]}


def analyze(d, mode, variant):
    r = Run(d, mode, variant)
    if variant == "invalid":
        checks = [pcf_refused, a.pair_restored]
    else:
        checks = FLIGHT + (SENSED if mode != "off" else []) + EXTRA.get(variant, [])
        if (mode, variant) == ("restrict", "none"):
            checks.append(times_measured)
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
            or (argv[3] != "none" and argv[2] != "restrict"):
        print(__doc__.splitlines()[2].strip(), "(a variant needs restrict)", file=sys.stderr)
        return 2
    try:
        results = analyze(*argv[1:])
    except ValueError as e:
        print(f"FAIL input: {e}")
        return 1
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
    failed = [n for n, ok, _ in results if not ok]
    print(f"d442f k8s plumbing ({argv[2]}, {argv[3]}): "
          + ("PASS" if not failed else f"FAIL ({', '.join(failed)})"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
