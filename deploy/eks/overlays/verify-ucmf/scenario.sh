#!/usr/bin/env bash
# The run of verify-ucmf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   list      #3129  A provisioned container list resolves in both formats, and the AF reads
#                    what it sent. Octets that are no container list are refused.
#   patch     #3130  A PATCH of one RACS ID leaves the entry of the other one. An ID that
#                    fails keeps its entry. The last ones can be removed.
#   switch    #3132  A UE type that the operator switched to manufacturer-assigned IDs gets
#                    no PLMN-assigned ID. Another type does.
#
# A case that fails does not stop the other. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. in-pod.sh sends the requests in the pod of the UCMF.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASE="${VERIFY_CASE:-all}"
CASES="list patch switch"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

want() { # NAME VALUE: what in-pod.sh printed for NAME
  local got
  got="$(sed -n "s/^$1 //p" "${S}/${c}.txt")"
  [[ "${got}" == "$2" ]] || wrong+="; $1 is '${got}', want '$2'"
}
list() {
  want wrong 500
  want right 201
  want 5gs 200
  want eps 200
  want read 100202
  seen="a container list resolves in both formats, other octets are refused"
}
patch() {
  want change 200
  want other kept
  want named new
  want bad 500
  want after-bad 200
  want last 200
  want after-last 404
  want delete 204
  seen="a PATCH changes the RACS ID it names only, and the last ones can be removed"
}
switch() {
  want switched 403
  want normal 201
  seen="the switched UE type gets no PLMN-assigned ID, another type gets one"
}

"${K[@]}" rollout status deployment/ucmf --timeout=180s >/dev/null || die "ucmf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" seen=""
  "${K[@]}" exec -i deploy/ucmf -c ucmf -- sh -s "${c}" <"${here}/in-pod.sh" \
    >"${S}/${c}.txt" 2>"${S}/${c}.err" || wrong="; in-pod.sh failed"
  "${c}"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${seen}"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/ucmf -c ucmf >"${S}/ucmf.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
