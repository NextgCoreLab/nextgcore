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

Passing cases: story, biased, overconfident, off (both sides).
Controls, each failing its arm: story-phase-fail ({east} verdict FAIL),
story-no-prediction (no validation-prediction line), story-sums-off (a phase
line one over its epoch lines).
"""
import os
import re
import sys

CASES = ("story", "biased", "overconfident", "off", "story-phase-fail", "story-no-prediction",
         "story-sums-off")


def build(sim, case, out):
    sys.path.insert(0, os.path.join(sim, "scripts", "demo"))
    import test_d442a_score as t  # noqa: E402  (nextgsim's fixtures)

    if case == "off":
        c = t.ScoreTest("test_a_healthy_story_passes")._off("both")
    else:
        c = t.Capture()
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
