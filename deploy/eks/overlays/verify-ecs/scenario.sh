#!/usr/bin/env bash
# The run of verify-ecs, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   register  #3040  An EES whose ECS starts 20 s later still registers, and its metric says so.
#             #3028  The registration says whether an EEC has to register at the EES.
#   provision #3026  An EEC gets the EESs for its AC profiles with the data network, and 204
#                    when there is none.
#   target    #3027  A source EES gets the other EES that has the EAS, never itself.
#   expiry    #3029  A registration that is not updated is gone at its expTime.
#   eec-token #3186  An EEC with a token of its ECS registers at an EES for the UE of the token, and
#                    for no other. With a token of another key it is refused. The log of the EES
#                    has no GPSI and no token.
#   requestor #3727  The requestorId of a discovery is an object with one identifier. A string is
#                    taken as well, two identifiers are refused.
#
# A case that fails does not stop the other. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. in-pod.sh sends the requests in the pod, in the container of an EES.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASE="${VERIFY_CASE:-all}"
CASES="register provision target expiry eec-token requestor"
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
register() {
  want found ees-verify
  want eec-registration true
  want metric 1
  seen="the EES is registered at an ECS that started later"
}
provision() {
  want match "200 ees-a"
  want dnn edge
  want no-match 204
  want no-eec 400
  seen="the EES of the AC profile with its data network, and 204 without one"
}
target() {
  want other "200 ees-b"
  want none 404
  want no-source 400
  seen="the other EES with the EAS, and not the source"
}
expiry() {
  want registered 201
  want before 200
  want after 404
  seen="the registration is gone at its expTime"
}

eec-token() {
  want own 201
  want other-ue 403
  want other-key 401
  "${K[@]}" logs deploy/ecs -c ees-eec >"${S}/ees-eec.log" 2>/dev/null
  grep -q 'EEC registered' "${S}/ees-eec.log" || wrong+="; the log has no registration"
  # A JWT begins with eyJ, the base64 of {".
  ! grep -qE '82100000(3186|9999)|eyJ' "${S}/ees-eec.log" || wrong+="; the log has a GPSI or a token"
  seen="the token is good for its UE only, and one of another key for none"
}
requestor() {
  want object 204
  want string 204
  want two 400
  seen="one identifier, also as a string, but not two"
}

"${K[@]}" rollout status deployment/ecs --timeout=180s >/dev/null || die "ecs did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" seen=""
  [[ "${c}" == eec-token || "${c}" == requestor ]] && of=ees-eec || of=ees
  "${K[@]}" exec -i deploy/ecs -c "${of}" -- sh -s "${c}" <"${here}/in-pod.sh" \
    >"${S}/${c}.txt" 2>"${S}/${c}.err" || wrong="; in-pod.sh failed"
  "${c}"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${seen}"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/ecs -c ees >"${S}/ecs.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
