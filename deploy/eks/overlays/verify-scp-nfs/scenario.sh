#!/usr/bin/env bash
# The run of verify-scp-nfs, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is a case of cases.sh, or `all`. The run is that of verify-two-nfs.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES_FILE="${here}/cases.sh" exec "${here}/../verify-two-nfs/scenario.sh"
