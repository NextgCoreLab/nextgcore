#!/usr/bin/env bash
# The run of verify-senf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   altitude  #3101  An altitudeRange is above sea level. A SenF that has no geoid height
#                    refuses it.
#   areas     #3100  With an object tracked in front of one SenE, the other SenE that covers
#                    the requested area stays active. A SenE far from the area is idle.
#   notch     #3103  An area in the opening of a U-shaped allowed area is refused, one in
#                    an arm of the U is accepted.
#
# A case that fails does not stop the other. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. in-pod.sh sends the requests in the pod of the SenF.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASE="${VERIFY_CASE:-all}"
CASES="altitude areas notch"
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
altitude() {
  want status 400
  want cause OPTIONAL_IE_INCORRECT
  seen="an altitudeRange is refused without a geoid height"
}
areas() {
  want west ACTIVE
  want east ACTIVE
  want out IDLE
  want tracked 1
  seen="one object tracked, both SenEs of the area active, the far one idle"
}
notch() {
  want notch 403
  want cause AREA_NOT_ALLOWED
  want arm 201
  seen="the opening of the U is refused, its arm is accepted"
}

"${K[@]}" rollout status deployment/senf --timeout=180s >/dev/null || die "senf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" seen=""
  "${K[@]}" exec -i deploy/senf -c senf -- sh -s "${c}" <"${here}/in-pod.sh" \
    >"${S}/${c}.txt" 2>"${S}/${c}.err" || wrong="; in-pod.sh failed"
  "${c}"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${seen}"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/senf -c senf >"${S}/senf.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
