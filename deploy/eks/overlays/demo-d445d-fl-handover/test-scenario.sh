#!/usr/bin/env bash
# Self-test of the D445D checks (nextgsim#481). No cluster, no network.
#
#   deploy/eks/overlays/demo-d445d-fl-handover/test-scenario.sh
#
# checks.py --self-test: a complete run of every arm holds; every check fails,
# and is the first to fail, on the same run with one thing wrong; an arm that
# must fail does not hold when another check fails first, when none fails, or
# when its check fails for another reason.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 "${here}/checks.py" --self-test
