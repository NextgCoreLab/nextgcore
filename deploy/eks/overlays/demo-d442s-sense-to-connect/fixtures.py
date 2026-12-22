#!/usr/bin/env python3
"""analyze.py's fixtures and controls (nextgsim#451 K), run by test-scenario.sh.

    fixtures.py --self-test                      every control, in a temporary directory
    fixtures.py <dir> <mode> <variant>           write one passing run into <dir>

A fixture is the k8s side of a run directory as scenario.sh leaves it: D442A's
(../demo-d442a-senf-tracking/fixtures.py: the AF's records and exit, the
truth and its relayed copy, senfd's capture, the gNBs' sen2-status), with
D442S's on top, built from the agreed contracts, not from a real run:
  - run.json's k8s facts: nodes {pod: nodeName}, senf_restart_count, and the
    variant's (switch_ms, truth_offset_m, consent_off_ms and consent_ue,
    restart_ms, and senf-restart's gates: hold_s, run_on_s, gate1_ms, gate2_ms);
  - ping.txt, iputils' summary;
  - each gNB's `nr-cli isac-hints` reply: the nextgsim.isac-hints/1 record
    (nextgsim's sensing_hints.rs), or the "not active" refusal with the demo off;
  - the UE's streamed log, kubectl --timestamps lines, and ue-stream.txt. Its
    lines are a live run's (#2535), in tracing's ANSI layout: the banner, the
    TUN line scenario.sh waits for, the motion and the handover command;
  - the variant's own files: nr-cli's show and isac-consent replies, the
    AF's offset echo; senf-restart's lines and counters are D442A's
    (fixtures.py restarted: both lives' start lines, senfd's SIGTERM, each
    gNB's refused report, recovery and setup again).
The demo's own verdict is tested in test-scenario.sh on nextgsim's scorer
fixtures.

The self-test runs analyze.py on the passing fixture of each arm (no check may
fail), then on each control: a fixture with one fault, which must fail the
check it names. Positive controls (a value at its limit) must pass.
"""

import copy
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

KEY = "d442s-sense-to-connect"
NODE = "ip-10-0-1-17.ec2.internal"
UE_ID = 2
ARMS = [("hints", "none"), ("no-hints", "none"), ("off", "none"), ("hints", "observe"),
        ("hints", "truth-offset"), ("hints", "consent-off"), ("hints", "senf-restart")]


def stamp(s):
    """kubectl's --timestamps form of second s of the run."""
    return f"2026-12-20T10:{int(s) // 60:02d}:{s % 60:012.9f}Z"


# The UE's lines as a live run logged them (kubectl logs --timestamps of the
# nr-ue container, #2535): tracing's ANSI layout after the kubelet's stamp.
BANNER = "nextgsim UE - 5G User Equipment Simulator"
TUN_UP = ("nextgsim_ue::tun::task",
          "Created TUN interface uesimtun0 for PSI 1 with address 10.45.0.2/255.255.255.0")
MOTION = ("nextgsim_ue::rls::task",
          "Simulated motion started: sim_route from (30, -32, 40) at 30.0 s after start-up")
HO_COMMAND = ("nextgsim_ue::rrc::task",
              "Received handover command: target_pci=32 (local cell resolved later) serving=-69 target=-73")


def traced(line):
    target, text = line
    return (f"\x1b[2m2026-12-20T10:00:00.000000Z\x1b[0m \x1b[32m INFO\x1b[0m "
            f"\x1b[2m{target}\x1b[0m\x1b[2m:\x1b[0m {text}")


def isac(hints=None):
    return json.dumps({"schema": "nextgsim.isac-hints/1", "lead_ms": 1000, "late_cap_ms": -300,
                       "hold_off_ms": 5000, "consent_default": True,
                       "counters": {"received": 1, "acted": 1}, "objects": hints or []}) + "\n"


def run(mode, variant):
    """One passing run of the arm, as data."""
    f = c8.run("off" if mode == "off" else "honest")
    on = mode != "off"
    f["facts"] = {"arm": "main", "seed": 1, "ue_up_ms": c8.T0_MS, "path": "p1",
                  "variant": variant, "platform": "k8s", "senf_restart_count": 0,
                  "nodes": {p: NODE for p in ("amf", "gnb", "gnb-east", "ue", "senf", "af")}}
    f["ping"] = ("PING 10.45.0.1 (10.45.0.1) from 10.45.0.2 uesimtun0: 56(84) bytes of data.\n\n"
                 "--- 10.45.0.1 ping statistics ---\n"
                 "20 packets transmitted, 20 received, 0% packet loss, time 9512ms\n")
    refusal = f"Error: isac-hints: demo {KEY} is not active in this gNB\n"
    f["isac"] = {"west": isac([{"obj": "7", "decision": "acted"}]) if on else refusal,
                 "east": isac() if on else refusal}
    f["ue_log"] = [(0, BANNER), (5, traced(TUN_UP)), (30, traced(MOTION)), (45, traced(HO_COMMAND))]
    f["ue_stream"] = ["2026-12-20T10:00:00Z start at the container start pid 4242",
                      "2026-12-20T10:04:10Z stopped (drops 0)"]
    f["files"] = {}
    f["af_log"] = "2026-12-20T10:00:00.1Z AF: SUBSCRIBED sub=1 mode=periodic\n"
    if variant == "observe":
        f["facts"]["switch_ms"] = c8.T0_MS + 8000
        f["files"]["variant-show.txt"] = (f"demo={KEY} active=true mode=observe modes=act,observe "
                                         "requires=d442a-senf-tracking\n")
    elif variant == "truth-offset":
        f["facts"]["truth_offset_m"] = 15
        f["af_log"] += "2026-12-20T10:00:00.2Z AF: truth offset east=15 m (a control: the validation verdict must FAIL)\n"
    elif variant == "consent-off":
        f["facts"].update(consent_off_ms=c8.T0_MS + 8000, consent_ue=UE_ID)
        f["files"]["variant-consent.txt"] = f"isac-consent: UE {UE_ID} off\n"
    elif variant == "senf-restart":
        # D442A's restart: both lives' start lines, senfd's SIGTERM, each
        # gNB's refused report, recovery and setup again, and the counters
        facts = f["facts"]
        c8.restarted(f)
        f["facts"] = {**facts, "restart_ms": c8.T0_MS + 33000, "senf_restart_count": 1,
                      "hold_s": 40, "run_on_s": 15, "gate1_ms": c8.T0_MS + 18000,
                      "gate2_ms": c8.T0_MS + 50000}
    return f


def write(d, f):
    d = Path(d)
    c8.write(d, f)
    (d / "run.json").write_text(json.dumps(f["facts"]))
    (d / "ping.txt").write_text(f["ping"])
    for g, t in f["isac"].items():
        (d / f"gnb-{g}.isac-hints").write_text(t)
    (d / "ue.log").write_text("".join(f"{stamp(s)} {t}\n" for s, t in f["ue_log"]))
    (d / "ue-stream.txt").write_text("".join(l + "\n" for l in f["ue_stream"]))
    (d / "af.log").write_text(f["af_log"])
    for name, t in f["files"].items():
        (d / name).write_text(t)


# --- the faults --------------------------------------------------------------------

def af_on_another_node(f):
    f["facts"]["nodes"]["af"] = "ip-10-0-2-40.ec2.internal"


def ue_node_unknown(f):
    f["facts"]["nodes"]["ue"] = ""


def senf_restarted(f):
    f["facts"]["senf_restart_count"] = 1


def senf_not_restarted(f):
    f["facts"]["senf_restart_count"] = 0


def no_ping_summary(f):
    f["ping"] = "ping: sendmsg: Network is unreachable\n"


def nineteen_pings(f):
    f["ping"] = f["ping"].replace("20 packets transmitted, 20 received", "19 packets transmitted, 19 received")


def busybox_ping(f):
    f["ping"] = "--- 10.45.0.1 ping statistics ---\n20 packets transmitted, 20 packets received, 0% packet loss\n"


def west_refused(f):
    f["isac"]["west"] = f"Error: isac-hints: demo {KEY} is not active in this gNB\n"


def east_record_when_off(f):
    f["isac"]["east"] = isac()


def other_schema(f):
    f["isac"]["east"] = f["isac"]["east"].replace("isac-hints/1", "isac-hints/2")


def stream_started_late(f):
    f["ue_log"] = f["ue_log"][2:]
    f["ue_log"].insert(0, (20, traced(TUN_UP)))


def hover_at_limit(f):
    f["ue_log"][0] = (5, BANNER)


def no_motion_line(f):
    f["ue_log"] = [l for l in f["ue_log"] if "Simulated motion started" not in l[1]]


def stream_not_stopped(f):
    f["ue_stream"] = f["ue_stream"][:1]


def stream_dropped_twice(f):
    f["ue_stream"] = [f["ue_stream"][0], "2026-12-20T10:01:00Z dropped (1)",
                      "2026-12-20T10:01:00Z start 2026-12-20T10:00:59.9Z pid 4243",
                      "2026-12-20T10:02:00Z dropped (2)", "2026-12-20T10:04:10Z stopped (drops 2)"]


def stream_dropped_once(f):
    f["ue_stream"] = [f["ue_stream"][0], "2026-12-20T10:01:00Z dropped (1)",
                      "2026-12-20T10:01:00Z start 2026-12-20T10:00:59.9Z pid 4243",
                      "2026-12-20T10:04:10Z stopped (drops 1)"]


def show_says_act(f):
    f["files"]["variant-show.txt"] = f["files"]["variant-show.txt"].replace("mode=observe ", "mode=act ")


def no_switch_ms(f):
    del f["facts"]["switch_ms"]


def offset_echo_differs(f):
    f["af_log"] = f["af_log"].replace("east=15 m", "east=10 m")


def no_offset_echo(f):
    f["af_log"] = "".join(l + "\n" for l in f["af_log"].splitlines() if "truth offset" not in l)


def consent_other_ue(f):
    f["files"]["variant-consent.txt"] = f"isac-consent: UE {UE_ID + 1} off\n"


def consent_on(f):
    f["files"]["variant-consent.txt"] = f"isac-consent: UE {UE_ID} on\n"


def one_life(f):
    f["senf_log"] = "".join(l + "\n" for l in f["senf_log"].splitlines()
                            if c8.RESTART_AT not in l or "no track state" not in l)


def no_restart_ms(f):
    del f["facts"]["restart_ms"]


def restart_before_run_on(f):
    f["facts"]["restart_ms"] = f["facts"]["gate1_ms"] + 1000 * f["facts"]["run_on_s"] - 1


def gate2_before_restart(f):
    f["facts"]["gate2_ms"] = f["facts"]["restart_ms"] - 1


def no_gate_facts(f):
    for k in ("hold_s", "gate1_ms", "gate2_ms"):
        del f["facts"][k]


def restart_at_run_on(f):
    f["facts"]["restart_ms"] = f["facts"]["gate1_ms"] + 1000 * f["facts"]["run_on_s"]


def af_exit_failed(f):
    c8.set_exit(f)


# (mode, variant, fault, the check that must fail; None: a positive control, all pass)
CONTROLS = [
    ("hints", "none", af_on_another_node, "one_clock"),
    ("off", "none", af_on_another_node, "one_clock"),
    ("hints", "none", ue_node_unknown, "one_clock"),
    ("hints", "none", senf_restarted, "senf_restarts"),
    ("hints", "senf-restart", senf_not_restarted, "senf_restarts"),
    ("hints", "none", no_ping_summary, "ping_collected"),
    ("off", "none", nineteen_pings, "ping_collected"),
    ("hints", "none", busybox_ping, None),
    ("hints", "none", west_refused, "isac_hints_collected"),
    ("off", "none", east_record_when_off, "isac_hints_collected"),
    ("no-hints", "none", other_schema, "isac_hints_collected"),
    ("hints", "none", stream_started_late, "ue_log_complete"),
    ("hints", "none", hover_at_limit, None),
    ("hints", "none", no_motion_line, "ue_log_complete"),
    ("hints", "none", stream_not_stopped, "ue_log_complete"),
    ("hints", "none", stream_dropped_twice, "ue_log_complete"),
    ("hints", "none", stream_dropped_once, None),
    ("hints", "observe", show_says_act, "variant_applied"),
    ("hints", "observe", no_switch_ms, "variant_applied"),
    ("hints", "truth-offset", offset_echo_differs, "variant_applied"),
    ("hints", "truth-offset", no_offset_echo, "variant_applied"),
    ("hints", "consent-off", consent_other_ue, "variant_applied"),
    ("hints", "consent-off", consent_on, "variant_applied"),
    ("hints", "senf-restart", one_life, "variant_applied"),
    ("hints", "senf-restart", no_restart_ms, "variant_applied"),
    ("hints", "senf-restart", restart_before_run_on, "variant_applied"),
    ("hints", "senf-restart", gate2_before_restart, "variant_applied"),
    ("hints", "senf-restart", no_gate_facts, "variant_applied"),
    ("hints", "senf-restart", restart_at_run_on, None),
    # D442A's checks run on every arm; on senf-restart they judge the AF's
    # re-created subscriptions (nextgcore#2543).
    ("hints", "none", af_exit_failed, "af_exit"),
    ("hints", "senf-restart", af_exit_failed, "af_exit"),
    ("hints", "senf-restart", c8.no_resubscribe, "af_subscribed"),
    ("hints", "senf-restart", c8.reports_one_life, "sp_period"),
    ("off", "none", c8.gap_over, "relay_integrity"),
    ("hints", "senf-restart", c8.gap_over, "relay_integrity"),
]


def analyze(d, mode, variant):
    p = subprocess.run([sys.executable, str(HERE / "analyze.py"), str(d), mode, variant],
                       capture_output=True, text=True, check=False)
    failed = {l.split()[1].rstrip(":") for l in p.stdout.splitlines() if l.startswith("FAIL ")}
    skipped = {l.split()[1].rstrip(":") for l in p.stdout.splitlines() if l.startswith("SKIP ")}
    return p.returncode, failed, skipped, p.stdout + p.stderr


def self_test():
    bad = 0
    usage = [("hints", "bogus"), ("biased", "none"), ("no-hints", "observe"), ("off", "senf-restart")]
    with tempfile.TemporaryDirectory() as tmp:
        for mode, variant in ARMS:
            d = Path(tmp) / f"pass-{mode}-{variant}"
            write(d, run(mode, variant))
            rc, failed, skipped, out = analyze(d, mode, variant)
            if rc != 0 or skipped:
                bad += 1
                print(f"FAIL passing {mode}/{variant} fixture: rc {rc}, skipped {sorted(skipped)}\n{out}")
            else:
                print(f"ok   passing {mode}/{variant} fixture" + (f" (skipped {sorted(skipped)})" if skipped else ""))
        for mode, variant, fault, check in CONTROLS:
            f = copy.deepcopy(run(mode, variant))
            fault(f)
            d = Path(tmp) / f"{mode}-{variant}-{fault.__name__}"
            write(d, f)
            rc, failed, _, out = analyze(d, mode, variant)
            good = rc == 0 if check is None else (rc == 1 and check in failed)
            if not good:
                bad += 1
                print(f"FAIL control {mode}/{variant}/{fault.__name__} (want {check or 'pass'}): "
                      f"rc {rc}, failed {sorted(failed)}\n{out}")
            else:
                print(f"ok   control {mode}/{variant}/{fault.__name__} -> {check or 'pass'} "
                      f"(failed {sorted(failed)})")
        for mode, variant in usage:
            rc = subprocess.run([sys.executable, str(HERE / "analyze.py"), tmp, mode, variant],
                                capture_output=True, check=False).returncode
            if rc != 2:
                bad += 1
                print(f"FAIL usage: {mode} {variant} gave rc {rc}, want 2")
            else:
                print(f"ok   usage: {mode} {variant} is not an arm (2)")
    total = len(ARMS) + len(CONTROLS) + len(usage)
    print(f"fixtures self-test: {total - bad}/{total} ok")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) == 4 and (sys.argv[2], sys.argv[3]) in ARMS:
        write(sys.argv[1], run(sys.argv[2], sys.argv[3]))
        sys.exit(0)
    print(__doc__.splitlines()[2].strip(), file=sys.stderr)
    sys.exit(2)
