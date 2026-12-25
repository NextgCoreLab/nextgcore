#!/usr/bin/env bash
# The run of verify-sbi, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`:
#
#   heartbeat  #2917  The NRF sets a heart-beat time of 2 s, though the NF proposes 10 s. The
#                     NF keeps to it: looked at 30 times in 15 s, it is always REGISTERED. An
#                     NF that sends one every 5 s is SUSPENDED after 4 s, again and again.
#
# Prints PASS or FAIL with what was seen; exit 0 only if all pass. The requests are sent in the
# pod of sbi-verify, which listens on loopback only. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="heartbeat"
NF=6b1d7e3c-0000-4000-8000-000000000b0f # NEXTGCORE_BSF_INSTANCE_ID in nf.yaml
LOOKS=30
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

# looks: the profile of the NF, LOOKS times half a second apart, one line each.
looks() {
  # shellcheck disable=SC2016  # the loop runs in the pod
  "${K[@]}" exec deploy/sbi-verify -c nrf -- sh -c '
    i=0
    while [ "$i" -lt "$1" ]; do
      curl -sS --http2 --cacert /etc/nextgcore/certs/ca.crt --resolve nrf:7777:127.0.0.1 --max-time 5 "$2"; echo
      i=$((i + 1)); sleep 0.5
    done' sh "${LOOKS}" "https://nrf:7777/nnrf-nfm/v1/nf-instances/${NF}" \
    >"${S}/heartbeat.jsonl" 2>"${S}/heartbeat.err" </dev/null
}

"${K[@]}" rollout status deployment/sbi-verify --timeout=180s >/dev/null || die "sbi-verify did not become ready"
looks
seen="$(python3 "${here}/seen.py" <"${S}/heartbeat.jsonl")"
want="${LOOKS}xREGISTERED/2s"
if [[ "${seen}" == "${want}" ]]; then v="PASS heartbeat: ${seen}"
else v="FAIL heartbeat: saw '${seen}', want '${want}'"; fi
printf '%s\n' "${v}" | tee "${S}/results.txt"
for c in nrf bsf; do "${K[@]}" logs deploy/sbi-verify -c "${c}" >"${S}/${c}.log" 2>/dev/null; done
[[ "${v}" == PASS* ]] || die "not every case gave what it must: heartbeat"
say "PASS: 1 case(s)"
