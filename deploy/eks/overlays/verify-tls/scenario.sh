#!/usr/bin/env bash
# The run of verify-tls, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT
# set. VERIFY_CASE is a step of cases.txt, or `all`. The steps build on each other, so
# every run does all of them, and VERIFY_CASE says which one counts.
#
#   1. starts the pod; its init container makes the certificates (tls.sh init);
#   2. runs the steps in the pod (tls.sh run) and compares what they saw with cases.txt;
#   3. checks that no container restarted: all of it without a restart is the point.
#
# Everything goes through kubectl inside the namespace. Captures under $OUT/scenario/; no
# key is among them.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
rows() { grep -vE '^(#|$)' "${here}/cases.txt" | tr -s ' '; }
cases="$(rows | cut -d' ' -f1 | xargs)"
[[ " all ${cases} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${cases}"
mkdir -p "${S}" || die "cannot write ${S}"

"${K[@]}" scale deployment/tls-verify --replicas=1 >/dev/null || die "cannot start tls-verify"
"${K[@]}" rollout status deployment/tls-verify --timeout=180s >/dev/null || die "tls-verify did not become ready"
for _ in $(seq 30); do
  "${K[@]}" logs deploy/tls-verify -c nrf 2>/dev/null | grep -F 'SBI HTTP/2 HTTPS server listening' >/dev/null && break
  sleep "${VERIFY_POLL:-2}"
done
"${K[@]}" exec deploy/tls-verify -c peer -- bash /verify/tls.sh run >"${S}/seen.txt" 2>"${S}/seen.err" \
  || die "the steps did not run to their end (scenario/seen.err)"
"${K[@]}" logs deploy/tls-verify -c nrf >"${S}/nrf.log" 2>/dev/null

failed="" total=0
while read -r -u 3 want; do
  step="${want%% *}"
  [[ "${CASE}" == all || "${CASE}" == "${step}" ]] || continue
  got="$(grep "^${step} " "${S}/seen.txt")" || got="nothing"
  total=$((total + 1)) verdict=PASS
  [[ "${got}" == "${want}" ]] || { verdict=FAIL; failed+=" ${step}"; }
  say "case ${step}: ${verdict} (seen ${got}, expected ${want})"
done 3< <(rows)

restarts="$("${K[@]}" get pods -l app.kubernetes.io/name=tls-verify \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' | tr ' ' '\n' | sort | xargs)"
[[ "${restarts}" == "nrf=0 peer=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every step gave what it must:${failed}"
say "PASS: ${total} steps"
