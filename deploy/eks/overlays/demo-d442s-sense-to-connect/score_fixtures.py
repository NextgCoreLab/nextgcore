#!/usr/bin/env python3
"""Run directories for the D442S scorer, as a k8s run leaves them (nextgsim#451 K).

    score_fixtures.py <nextgsim dir> <case> <out dir>

Each case is a run of one arm in layout d442s-run/1, built by nextgsim's own
scorer self-test (scripts/demo/test_d442s_score.py: Run(arm, path), and the
faults its own tests plant), so the fixtures follow the scorer, not a copy of
it. Its logs are then rewritten as `kubectl logs --timestamps` writes them: no
`<service> |` prefix, RFC 3339 with nanoseconds. run.json gets the k8s facts
scenario.sh writes (platform, nodes, senf_restart_count), which the scorer
must ignore. test-scenario.sh scores each through scenario.sh's d442s_score,
so the arm mapping, the k8s log format and the scorer are tested together.

Passing cases (the arm K scores, then the path):
  main-p1 main-p2 no-hints runtime-switch truth-offset consent-off senf-restart
  off-all
Controls, each failing its arm (main-wrong-path: exit 3, a run the scorer
cannot score):
  main-two-ho            a second HandoverRequired;
  main-hint-after-a3     the UE's A3 entering for pci 32 before its handover
                         command;
  main-validation-fail   the HINT's validation FAIL;
  consent-off-acted      gnb-west acts on the hint after the consent is off;
  senf-restart-no-start-line   senf.log holds one life's start line;
  off-all-d442s-line     a [demo:d442s-sense-to-connect] line on gnb-west;
  main-wrong-path        run.json says p2 (scored with --path p1).
Reverts, each what a revert arm's image does to its base arm's run: revert-hint-arm,
revert-lead, revert-validation-gate and revert-consent are nextgsim's own (its
test's revert_runs); revert-verdict is truth-offset with senfd's HINT at PASS and
acted on.
"""
import os
import re
import sys

PASSING = ("main-p1", "main-p2", "no-hints", "runtime-switch", "truth-offset", "consent-off",
           "senf-restart", "off-all")
CONTROLS = ("main-two-ho", "main-hint-after-a3", "main-validation-fail", "consent-off-acted",
            "senf-restart-no-start-line", "off-all-d442s-line", "main-wrong-path")
REVERTS = {"revert-hint-arm": "451-hint-arm", "revert-lead": "451-lead",
           "revert-validation-gate": "451-validation-gate", "revert-consent": "451-consent",
           "revert-verdict": "451-validation-gate"}
CASES = PASSING + CONTROLS + tuple(REVERTS)
STAMP = re.compile(r"(?m)^\S+\s*\|\s*(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z ")


def kubectl(text):
    """`docker compose logs -t` lines as kubectl --timestamps writes them."""
    return STAMP.sub(lambda m: f"{m.group(1)}.{(m.group(2) or '').ljust(9, '0')[:9]}Z ", text)


def build(sim, case, out):
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.join(sim, "scripts", "demo"))
    import test_d442s_score as t  # noqa: E402  (nextgsim's fixtures)

    arm = {"main-p1": "main", "main-p2": "main", "main-two-ho": "main", "main-hint-after-a3": "main",
           "main-validation-fail": "main", "main-wrong-path": "main", "consent-off-acted": "consent-off",
           "senf-restart-no-start-line": "senf-restart", "off-all-d442s-line": "off-all"}.get(case, case)
    if case in REVERTS:
        r = t.ScoreTest("revert_runs").revert_runs()[REVERTS[case]]()
        if case == "revert-verdict":
            r.senf = [x for x in r.senf if "mobility-hint" not in x[1]]
            r.senf_hint(r.hint_at, validation="PASS")
    else:
        r = t.Run(arm, "p2" if case in ("main-p2", "main-wrong-path") else "p1")
    if case == "main-two-ho":
        r.a3_chain()
    elif case == "main-hint-after-a3":
        r.ue.append((r.hint_at + 100, t.E + "nextgsim_ue::rrc: MEAS: A3 entering pci=32 serving=-84 neighbour=-87"))
    elif case == "main-validation-fail":
        r.senf = [x for x in r.senf if "mobility-hint" not in x[1]]
        r.senf_hint(r.t_c - 1_100, validation="FAIL")
    elif case == "consent-off-acted":
        r.gnb(f"ISAC: SEN2 hint obj={t.OID} acted (UE {t.UE_ID})", r.t_c - 900)
    elif case == "senf-restart-no-start-line":
        r.senf = [x for x in r.senf if not (x[0] > t.T0 and "SENF started with no track state" in x[1])]
    elif case == "off-all-d442s-line":
        r.gnb("no HINT received yet sene=west (is senfd d442s on?)", t.T0 + 34_000)
    r.facts.update(platform="k8s", senf_restart_count=1 if arm == "senf-restart" else 0,
                   nodes={p: "ip-10-0-1-17.ec2.internal" for p in ("amf", "gnb", "gnb-east", "ue", "senf", "af")})
    os.makedirs(out, exist_ok=True)
    r.write(out)
    for name in os.listdir(out):
        if name.endswith(".log"):
            p = os.path.join(out, name)
            with open(p, encoding="utf-8") as f:
                s = f.read()
            with open(p, "w", encoding="utf-8") as f:
                f.write(kubectl(s))


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[2] not in CASES:
        print(__doc__.splitlines()[2].strip(), "; cases:", " ".join(CASES), file=sys.stderr)
        sys.exit(2)
    build(*sys.argv[1:])
