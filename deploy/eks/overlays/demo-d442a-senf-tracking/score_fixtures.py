#!/usr/bin/env python3
"""Run directories for the scorer, as a k8s run leaves them (nextgsim#469 C8).

    score_fixtures.py <nextgsim dir> <case> <out dir>

Each case is a run of one arm, built by nextgsim's own scorer self-test
(scripts/demo/test_d442a_score.py: Capture, and its off-side builder) so the
fixtures follow the scorer, not a copy of it. Its logs are then rewritten as
`kubectl logs --timestamps` writes them: no `<service> |` prefix, RFC 3339
with nanoseconds. test-scenario.sh scores each through scenario.sh's
d442a_score, so the arm mapping, the k8s log format and the scorer are tested
together.

Passing cases: story, biased, overconfident, off (both sides), senf-restart
(the scorer's own restarted run: a second start line, the notifies stopped, a
track confirmed after it), mode-switch (the scorer's switched run: life 2
starts PerSene and tracks two ids), and senfd's own modes: per-sene (its WARN,
each report carrying the drone twice), static-selection (its start-up line,
no selection change), hold (its WARN, a prediction FAIL), one-of-one (its
WARN, a ghost).
Controls, each failing its arm: story-phase-fail ({east} verdict FAIL),
story-no-prediction (no validation-prediction line), story-sums-off (a phase
line one over its epoch lines), senf-restart-one-life (no second start line),
senf-restart-no-track (no track confirmed after the restart),
mode-switch-no-edit (life 2 started Honest: the ConfigMap edit not read),
per-sene-one-id (its WARN, one id).
Story arms that must fail (scenario.sh's d442a_expect): no-senf (no gNB set
up, nothing captured, no objects reported), rls-revert (no detection near the
drone: the RLS handles the #452 defect drops).
"""
import json
import os
import re
import sys

CASES = ("story", "biased", "overconfident", "off", "senf-restart", "story-phase-fail",
         "story-no-prediction", "story-sums-off", "senf-restart-one-life", "senf-restart-no-track",
         "mode-switch", "mode-switch-no-edit", "per-sene", "per-sene-one-id", "static-selection",
         "hold", "one-of-one", "no-senf", "rls-revert")
# senfd's Tracking WARN of each mode that has one.
WARNS = {"per-sene": "PerSene", "per-sene-one-id": "PerSene", "hold": "Hold", "one-of-one": "OneOfOne"}
TWIN = "2"


def build(sim, case, out):
    sys.path.insert(0, os.path.join(sim, "scripts", "demo"))
    import test_d442a_score as t  # noqa: E402  (nextgsim's fixtures)

    scorer_test = t.ScoreTest("test_a_healthy_story_passes")
    if case == "off":
        c = scorer_test._off("both")
    elif case.startswith("senf-restart"):
        c = scorer_test._restarted(
            start=case != "senf-restart-one-life", confirm=case != "senf-restart-no-track")
    elif case == "mode-switch":
        c = scorer_test._switched()
    elif case == "mode-switch-no-edit":
        c = scorer_test._switched(mode="Honest", warn=False, twin=None)
    else:
        c = t.Capture()
    if case in WARNS:
        c.senf.append((t.T0 - 29_000, t.W + f"nextgcore_senfd: Tracking: mode {WARNS[case]} "
                       "(a demo arm, not the story)"))
    if case == "hold":
        c.predictions["{west,east}"] = (46, 12, 41, "FAIL")
    elif case == "one-of-one":
        c.ghost_epochs = 3
    elif case == "static-selection":
        c.senf = [x for x in c.senf if "SENF selection active" not in x[1]]
        c.senf.append((t.T0 - 29_000, t.E + "nextgcore_senfd: SENF selection mode=static-selection: "
                       "every SenE stays active"))
    elif case == "no-senf":
        c.west = [x for x in c.west if "SEN2 setup sene=" not in x[1]]
        c.east = [x for x in c.east if "SEN2 setup sene=" not in x[1]]
        c.no_capture = True
    elif case == "rls-revert":
        c.no_echo = True
    if case == "biased":
        c.east_bad = "acc"
    elif case == "overconfident":
        c.east_bad = "cov"
    elif case == "story-phase-fail":
        c.phase_edit = {"{east}": {"verdict": "FAIL"}}
    elif case == "story-sums-off":
        c.phase_edit = {"{west}": {"no_velocity": 1}}
    os.makedirs(out, exist_ok=True)
    c.write(out)
    if case in ("per-sene", "no-senf"):
        # per-sene: each report carries the drone twice (one id per SenE);
        # no-senf: no report carries anything
        p = os.path.join(out, "af-notifies.jsonl")
        with open(p, encoding="utf-8") as f:
            rows = [json.loads(l) for l in f if l.strip()]
        for r in rows:
            objs = r.get("body", {}).get("objects")
            if objs is None:
                continue
            r["body"]["objects"] = ([] if case == "no-senf" else
                                    objs + [dict(o, objectId=TWIN) for o in objs if o["objectId"] == t.OID])
        with open(p, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(r) + "\n" for r in rows)
    for name in os.listdir(out):
        if not name.endswith(".log"):
            continue
        p = os.path.join(out, name)
        with open(p, encoding="utf-8") as f:
            s = f.read()
        s = re.sub(r"(?m)^\S+\s*\|\s*", "", s)
        if case == "story-no-prediction" and name == "senf.log":
            s = "".join(l for l in s.splitlines(True) if "SENF validation-prediction" not in l)
        with open(p, "w", encoding="utf-8") as f:
            f.write(s)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[2] not in CASES:
        print(__doc__.splitlines()[2].strip(), "; cases:", " ".join(CASES), file=sys.stderr)
        sys.exit(2)
    build(*sys.argv[1:])
