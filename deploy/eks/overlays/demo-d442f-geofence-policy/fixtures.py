#!/usr/bin/env python3
"""analyze.py's fixtures and controls (nextgsim#798), run by test-scenario.sh.

    fixtures.py --self-test                      every control, in a temporary directory
    fixtures.py <dir> <mode> <variant>           write one passing run into <dir>

A fixture is the k8s side of a run directory as scenario.sh leaves it: D442A's
(../demo-d442a-senf-tracking/fixtures.py, from a real run), with D442F's on top,
built from scenario.sh's contract, not from a real run: run.json's facts, iperf-dn's
connection line, the traffic and drop rows, the gNBs' withdrawal lines, and
D442A's refusal and restore records for pcf.

The self-test runs analyze.py on the passing fixture of each arm, then on each
control: a fixture with one fault, which must fail the check it names. Positive
controls (a value at its limit) must pass.
"""

import copy
import datetime as dt
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "d442a_fixtures", HERE.parent / "demo-d442a-senf-tracking" / "fixtures.py")
c8 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(c8)

KEY = "d442f-geofence-policy"
NODE = "ip-10-0-1-17.ec2.internal"
PODS = ("amf", "gnb", "gnb-east", "ue", "senf", "pcf", "smf", "upf", "af")
REVERTS = {"revert-cap": "798-no-cap-on-create", "revert-restore": "798-no-restore-on-delete"}
ARMS = [("restrict", "none"), ("observe", "none"), ("off", "none")] + [
    ("restrict", v) for v in ("track-lost", "pcf-restart", "policy-off", "invalid", *REVERTS)]
# When the gNBs withdrew, as gnb_log's stamps say it (after the real lines).
WITHDRAWN = "2026-12-22T09:30:00"
WITHDRAWN_MS = 1_797_931_800_000


def restored():
    row = json.loads(c8.restored("senf")["restore.jsonl"].replace("senf", "pcf"))
    row.update(configmap="nextgcore-configs")
    return {"restore.jsonl": json.dumps(row) + "\n"}


def refused():
    files = c8.refused("senf")["files"]
    return {"files": {"refusal.json": files["refusal.json"].replace("senf", "pcf"),
                      "refused.log": f'2026-12-22T09:30:01.002345678Z ERROR demo config: unknown mode "bogus" for '
                                     f'demo "{KEY}" (known modes ["restrict", "observe"])\n', **restored()}}


def withdrawn(sene, s=0):
    return c8.restamp(c8.info_line(sene, f"SEN2 withdrawn sene={sene} (isac-config disable)"), WITHDRAWN, s)


def at(s):
    """The kubelet's stamp, s seconds into the fixture."""
    return dt.datetime.fromtimestamp(c8.T0_MS / 1000 + s, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"


def pcf_log(variant):
    """[[s, line]]: pcfd's lines of an arm. The drone enters at 30 s, and leaves at
    50 s, or at 80 s in the longer area."""
    g, sm = f"INFO [demo:{KEY}] geofence: ", "sm_policy_id=3"
    cap, sub = "ambr=1000000/1000000 bps", "ambr=1000000000/1000000000 bps"
    out = [[31.0, f"{g}action=restrict app_session=17 {sm} {cap}"], [31.2, f"{g}confirmed by the SMF {sm} cap=in-force {cap}"]]
    if variant == "pcf-restart":
        out += [[40.0, "INFO Received shutdown signal"], [40.3, "INFO NextGCore PCF stopped"], [41.1, "INFO NextGCore PCF starting"],
                [41.4, f"{g}action=reinstate {sm} {cap}"], [41.6, f"{g}confirmed by the SMF {sm} cap=in-force {cap}"]]
    up = {"track-lost": 55.0, "pcf-restart": 80.5}.get(variant, 50.5)
    return out + [[up, f"{g}action=restore app_session=17 deleted {sm} {sub}"], [up + 0.2, f"{g}confirmed by the SMF {sm} cap=lifted {sub}"]]


def run(mode, variant):
    """One passing run of the arm, as data."""
    if variant == "invalid":
        return refused()
    f = c8.run("off" if mode == "off" else "honest")
    f["files"] = {}
    f["facts"] = {"platform": "k8s", "nodes": {p: NODE for p in PODS}, "ue_ipv4": "10.45.0.3",
                  "pcf_restart_count": 0, "senf_restart_count": 0, "pcf_image": "reg/nextg/pcf:demo-d442f-1-2"}
    # An earlier run's UE, and this one's a minute later.
    f["facts"]["ue_up_ms"] = 1_797_930_030_000
    f["peers"] = ["10.45.0.2", "10.45.0.3"]
    f["traffic"] = [c8.T0_MS + 1000 * k for k in range(110)]
    f["drops"] = [c8.T0_MS - 500 + 1000 * k for k in range(114)]
    if mode == "restrict" and variant in ("none", "track-lost", "pcf-restart"):
        f["pcf"] = pcf_log(variant)
        area = HERE.parent / "demo-d442a-senf-tracking/areas/no-fly-area.json" if variant == "none" else HERE / "areas/no-fly-area-long.json"
        f["files"]["no-fly-area.json"] = area.read_text()
    if variant == "track-lost":
        f["facts"]["sensing_off_ms"] = WITHDRAWN_MS - 400
        for i, g in enumerate(("west", "east")):
            f["gnb_log"][g] += withdrawn(g, i)
    elif variant == "pcf-restart":
        f["facts"].update(pcf_restart_count=1, pcf_restart_ms=c8.T0_MS + 40_000, pcf_back_ms=c8.T0_MS + 45_000)
    elif variant == "policy-off":
        f["files"] = restored()
    elif variant in REVERTS:
        p = REVERTS[variant]
        f["facts"].update(pcf_image=f"reg/nextg/pcf:d442f-1-revert-{p}", revert_patch=p, revert_patch_sha256=hashlib
                          .sha256((HERE / "reverts" / f"{p}.patch").read_bytes()).hexdigest())
    return f


def write(d, f):
    d = Path(d)
    c8.write(d, f)
    if "pcf" in f:
        (d / "pcf.log").write_text("".join(f"{at(s)} {t}\n" for s, t in f["pcf"]))
    if "traffic" not in f:
        return
    (d / "iperf-dn.log").write_text("".join(
        f"2026-12-22T09:0{i}:00.000000001Z [  5] local 10.45.0.1 port 5201 connected to {p} port 40123\n"
        for i, p in enumerate(f["peers"])))
    (d / "traffic.jsonl").write_text(c8.lines({"t_ms": t, "bps": 1} for t in f["traffic"]))
    (d / "upf-drops.jsonl").write_text(c8.lines({"t_ms": t, "qer_gate": 0} for t in f["drops"]))


def fact(name, **kv):
    def fault(f):
        f["facts"].update(kv)
    fault.__name__ = name
    return fault


def upf_elsewhere(f):
    f["facts"]["nodes"]["upf"] = "ip-10-0-2-40.ec2.internal"


def pcf_node_unknown(f):
    f["facts"]["nodes"]["pcf"] = ""


def other_peer(f):
    f["peers"] = ["10.45.0.3", "10.45.0.2"]


def traffic_hole(f):
    del f["traffic"][50:53]


def traffic_gap_ok(f):
    del f["traffic"][50:52]


def drops_hole(f):
    del f["drops"][50:53]


def drops_late(f):
    del f["drops"][:5]


def drops_end_early(f):
    del f["drops"][100:]


def one_withdrew(f):
    f["gnb_log"]["east"] = c8.gnb_log("east")


def far_apart(f):
    f["gnb_log"]["east"] = c8.gnb_log("east") + withdrawn("east", 4)


def withdrew_before(f):
    f["facts"]["sensing_off_ms"] = WITHDRAWN_MS + 60_000


def pcf_later(name, text, by):
    """pcfd's lines from the first with `text` on, `by` seconds later."""
    def fault(f):
        i = next(i for i, (_, t) in enumerate(f["pcf"]) if text in t)
        for row in f["pcf"][i:]:
            row[0] += by
    fault.__name__ = name
    return fault


def pcf_without(name, text):
    def fault(f):
        f["pcf"] = [row for row in f["pcf"] if text not in row[1]]
    fault.__name__ = name
    return fault


def short_area(f):
    f["files"]["no-fly-area.json"] = (HERE.parent / "demo-d442a-senf-tracking/areas/no-fly-area.json").read_text()


def not_restored(f):
    f["files"]["restore.jsonl"] = f["files"]["restore.jsonl"].replace('"config_restored": true', '"config_restored": false')


def other_demo(f):
    f["files"]["refused.log"] = f["files"]["refused.log"].replace(KEY, "d442a-senf-tracking")


def got_ready(f):
    f["files"]["refusal.json"] = f["files"]["refusal.json"].replace('"ready": false', '"ready": true')


# (mode, variant, fault, the check that must fail; None: a positive control, all pass)
CONTROLS = [
    ("restrict", "none", upf_elsewhere, "one_clock"),
    ("off", "none", upf_elsewhere, "one_clock"),
    ("restrict", "none", pcf_node_unknown, "one_clock"),
    ("restrict", "none", fact("pcf_crashed", pcf_restart_count=1), "restarts"),
    ("restrict", "none", fact("senf_crashed", senf_restart_count=1), "restarts"),
    ("restrict", "pcf-restart", fact("pcf_not_restarted", pcf_restart_count=0), "restarts"),
    ("restrict", "pcf-restart", fact("pcf_twice", pcf_restart_count=2), "restarts"),
    ("restrict", "none", other_peer, "traffic_from_ue"),
    ("restrict", "none", fact("no_address", ue_ipv4=""), "traffic_from_ue"),
    ("restrict", "none", traffic_hole, "traffic_from_ue"),
    ("restrict", "none", traffic_gap_ok, None),
    ("restrict", "none", drops_hole, "drops_read"),
    ("restrict", "none", drops_late, "drops_read"),
    ("restrict", "none", drops_end_early, "drops_read"),
    ("restrict", "track-lost", one_withdrew, "sensing_stopped"),
    ("restrict", "track-lost", far_apart, "sensing_stopped"),
    ("restrict", "track-lost", withdrew_before, "sensing_stopped"),
    ("restrict", "track-lost", fact("not_asked", sensing_off_ms=None), "sensing_stopped"),
    ("restrict", "pcf-restart", fact("back_late", pcf_back_ms=c8.T0_MS + 57_001), "pcf_came_back"),
    ("restrict", "pcf-restart", fact("back_at_limit", pcf_back_ms=c8.T0_MS + 57_000), None),
    ("restrict", "pcf-restart", fact("no_restart_ms", pcf_restart_ms=None), "pcf_came_back"),
    ("restrict", "track-lost", pcf_later("lift_after_leaving", "action=restore", 26), "acted_inside"),
    ("restrict", "track-lost", pcf_later("lift_just_inside", "action=restore", 24), None),
    ("restrict", "track-lost", short_area, "acted_inside"),
    ("restrict", "pcf-restart", pcf_later("cap_back_after_leaving", "action=reinstate", 40), "acted_inside"),
    ("restrict", "none", pcf_without("lift_unconfirmed", "cap=lifted"), "times_measured"),
    ("restrict", "none", pcf_later("smf_slow_is_recorded", "cap=lifted", 9), None),
    ("restrict", "pcf-restart", pcf_without("no_clean_stop", "PCF stopped"), "times_measured"),
    ("restrict", "policy-off", not_restored, "pair_restored"),
    ("restrict", "invalid", not_restored, "pair_restored"),
    ("restrict", "invalid", other_demo, "pcf_refused"),
    ("restrict", "invalid", got_ready, "pcf_refused"),
    ("restrict", "revert-cap", fact("plain_image", pcf_image="reg/nextg/pcf:demo-d442f-1-2"), "revert_image"),
    ("restrict", "revert-restore", fact("other_patch", revert_patch_sha256="0" * 64), "revert_image"),
    # D442A's run on every arm with a flight.
    ("restrict", "none", c8.set_exit, "af_exit"),
    ("off", "none", c8.gap_over, "relay_integrity"),
    ("observe", "none", c8.halve_reports, "sp_period"),
]


def analyze(d, mode, variant):
    p = subprocess.run([sys.executable, str(HERE / "analyze.py"), str(d), mode, variant],
                       capture_output=True, text=True, check=False)
    failed = {l.split()[1].rstrip(":") for l in p.stdout.splitlines() if l.startswith("FAIL ")}
    return p.returncode, failed, p.stdout + p.stderr


def self_test():
    bad = 0

    def judge(good, label, out):
        nonlocal bad
        bad += not good
        print(f"{'ok  ' if good else 'FAIL'} {label}" + ("" if good else f"\n{out}"))

    with tempfile.TemporaryDirectory() as tmp:
        for mode, variant in ARMS:
            d = Path(tmp) / f"pass-{mode}-{variant}"
            write(d, run(mode, variant))
            rc, _, out = analyze(d, mode, variant)
            judge(rc == 0, f"passing {mode}/{variant} fixture", out)
        for mode, variant, fault, check in CONTROLS:
            f = copy.deepcopy(run(mode, variant))
            fault(f)
            d = Path(tmp) / f"{mode}-{variant}-{fault.__name__}"
            write(d, f)
            rc, failed, out = analyze(d, mode, variant)
            # D442F's faults touch one check each.
            good = rc == 0 if check is None else rc == 1 and failed == {check}
            judge(good, f"control {mode}/{variant}/{fault.__name__} -> {check or 'pass'}", f"rc {rc}, failed {sorted(failed)}\n{out}")
        for mode, variant in (("restrict", "bogus"), ("honest", "none"), ("observe", "track-lost"), ("off", "policy-off")):
            rc, _, out = analyze(tmp, mode, variant)
            judge(rc == 2, f"usage {mode}/{variant} refused", out)
    print(f"analyze fixtures: {len(ARMS)} arms and {len(CONTROLS)} controls, {bad} wrong")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) != 4 or (sys.argv[2], sys.argv[3]) not in ARMS:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    write(sys.argv[1], run(sys.argv[2], sys.argv[3]))
