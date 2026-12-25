#!/usr/bin/env bash
# The run of verify-ausf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   network  #2650  An authentication is served only for the serving network that the
#                   3gpp-Sbi-Originating-Network-Id header names, and without the header only for
#                   one of ausf.serving_networks.
#   result   #2649  The UDM is told the result by an AUSF that has only UDM_SBI_ADDR and no NRF.
#   removal  #2645  A DELETE of the authentication also removes the result.
#
# cases.txt has the requests of each case and the answers. A case that fails does not stop
# the others. Each prints PASS or FAIL with what was seen; exit 0 only if all pass.
#
# The requests are sent in the pod ausf-verify, whose NFs listen on loopback only: the AUSF on
# port 7777, the UDR on 7779. Captures under $OUT/scenario/. The answers to a POST have a RAND
# and an AUTN of the subscriber of the demo base, but no key.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="network result removal"
WAIT="${VERIFY_WAIT:-10}" # seconds for the result at the UDR
SUPI=imsi-001010123456789
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

# send NAME CURL-ARGUMENTS: the answer and its status into $S/NAME.json.
send() {
  local name="$1"
  shift
  "${K[@]}" exec deploy/ausf-verify -c ausf -- curl -sS --http2-prior-knowledge --max-time 10 \
    -w '\n%{http_code}\n' "$@" >"${S}/${name}.json" 2>"${S}/${name}.err" </dev/null
}
# ask NAME METHOD NETWORK SNN: one request of cases.txt.
ask() {
  local auths=http://127.0.0.1:7777/nausf-auth/v1/ue-authentications snn="5G:$4.3gppnetwork.org" args
  local held="http://127.0.0.1:7779/nudr-dr/v2/subscription-data/${SUPI}/authentication-data/authentication-status"
  case "$2" in
    POST)
      args=(-X POST -H 'Content-Type: application/json')
      [[ "$3" == - ]] || args+=(-H "3gpp-Sbi-Originating-Network-Id: $3")
      send "$1" "${args[@]}" --data "{\"supiOrSuci\":\"${SUPI}\",\"servingNetworkName\":\"${snn}\"}" "${auths}"
      ctx="$(python3 "${here}/seen.py" id <"${S}/$1.json")" ;;
    PUT) send "$1" -X PUT -H 'Content-Type: application/json' \
      --data '{"resStar":"00000000000000000000000000000000"}' "${auths}/${ctx}/5g-aka-confirmation" ;;
    DELETE) send "$1" -X DELETE "${auths}/${ctx}" ;;
    HELD) send "$1" "${held}/${snn}" ;;
  esac
}

"${K[@]}" rollout status deployment/ausf-verify --timeout=180s >/dev/null || die "ausf-verify did not become ready"
: >"${S}/results.txt"
failed="" ctx=-
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" sent=0
  while read -r name in_case method network snn answer; do
    [[ "${in_case}" == "${c}" ]] || continue
    sent=$((sent + 1)) end=$((SECONDS + WAIT))
    while :; do
      ask "${name}" "${method}" "${network}" "${snn}"
      seen="$(python3 "${here}/seen.py" <"${S}/${name}.json")"
      # The AUSF tells the UDM after it has answered.
      [[ "${method}" == HELD && "${seen}" != "${answer}" && "${SECONDS}" -lt "${end}" ]] || break
      sleep 1
    done
    printf '%s: %s\n' "${name}" "${seen}" >>"${S}/seen.txt"
    [[ "${seen}" == "${answer}" ]] || wrong+="; ${name} gave '${seen}', want '${answer}'"
  done < <(grep -vE '^(#|$)' "${here}/cases.txt")
  [[ "${sent}" -gt 0 ]] || wrong="; no request in cases.txt"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${sent} answers"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
for nf in ausf udm udr; do "${K[@]}" logs deploy/ausf-verify -c "${nf}" >"${S}/${nf}.log" 2>/dev/null; done
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
