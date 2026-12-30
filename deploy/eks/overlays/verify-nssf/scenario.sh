#!/usr/bin/env bash
# The run of verify-nssf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   ranges     #2988  An area in a taiRangeList has the slices of the entry, for a registration
#                     and a session; one next to it has not. A range that cannot be read is 400.
#   changes    #2987  An area that is not in the new document any more is notified, and nothing
#                     is for an area that stays as it was.
#   merged     #2991  Two AMFs in one area are one entry, with the restrictions per home PLMN.
#   home-plmn  #2993  The slice that is closed for the home PLMN 001-01 is not allowed to its
#                     UEs, and is to those of 001-02.
#   groups     #2989  Allowed slices have a group (NSSRG) in common, and a UE that does not know
#                     groups is configured with those of the default slice.
#   home-nssf  #2982 #2983 #2984 #2985
#                     A home-routed session of 001-02 gets the NRF of its home slice from the
#                     home NSSF, one for local breakout the NRF of the serving PLMN. Without a
#                     home slice it is 403, without a home NSSF 504.
#   nsag       #2990  A UE that supports slice groups (NSAG) gets those of its area for its
#                     Configured NSSAI, at registration and at an update; another UE gets none.
#   replacement  #2994
#                     A consumer hears once that a slice is replaced and by which one, nothing
#                     after a restart of the NSSF, and then that the slice is back. This is an
#                     NSSF of its own in the same pod, see replacement.pl.
#
# cases.txt has the requests of each case and the answers. A case that fails does not stop
# the others. Each prints PASS or FAIL with what was seen; exit 0 only if all pass.
#
# The requests are sent in the pod of nssf-verify, whose NSSF listens on loopback only. The
# notifications go to a closed port of the pod, and the NSSF logs each one that failed.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="ranges changes merged home-plmn groups home-nssf nsag replacement"
WAIT="${VERIFY_WAIT:-10}" # seconds for a notification
RUN="run$(date -u +%H%M%S)$$"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

# ask NAME METHOD OF BODY: the answer and its status into $S/NAME.json.
ask() {
  local docs=/nnssf-nssaiavailability/v1/nssai-availability body="${4//@RUN@/${RUN}}" parts part args=()
  if [[ "$2" == GET ]]; then
    IFS='&' read -ra parts <<<"nf-type=AMF&nf-id=amf-verify&${body}"
    for part in "${parts[@]}"; do args+=(--data-urlencode "${part}"); done
    args=(-G "${args[@]}" "http://127.0.0.1:7777/nnssf-nsselection/v2/network-slice-information")
  else
    [[ "$2" == POST ]] && docs+=/subscriptions || docs+="/$3"
    args=(-X "$2" -H 'Content-Type: application/json' --data "${body}" "http://127.0.0.1:7777${docs}")
  fi
  "${K[@]}" exec deploy/nssf-verify -c nssf -- curl -sS --http2-prior-knowledge --max-time 10 \
    -w '\n%{http_code}\n' "${args[@]}" >"${S}/$1.json" 2>"${S}/$1.err" </dev/null
}
# step N: line N of what replacement.pl prints. It runs at step 1.
step() {
  [[ "$1" != 1 ]] || "${K[@]}" exec deploy/nssf-verify -c nssf -- perl /verify/replacement.pl \
    >"${S}/replacement.txt" 2>"${S}/replacement.err" </dev/null
  sed -n "$1p" "${S}/replacement.txt"
}
# told SUBSCRIPTION WANT: how many notifications were tried, once it is WANT or $WAIT is over.
# A second more, for one too many.
told() {
  local count="" seen_before="" end=$((SECONDS + WAIT))
  while :; do
    count="$("${K[@]}" logs deploy/nssf-verify -c nssf 2>/dev/null </dev/null \
      | grep -c "notification to http://127.0.0.1:9/${RUN}-$1/.* failed")"
    [[ "${SECONDS}" -lt "${end}" ]] || break
    if [[ "${count}" == "$2" ]]; then
      [[ -z "${seen_before}" ]] || break
      seen_before=1
    fi
    sleep 1
  done
  printf '%s\n' "${count}"
}

"${K[@]}" rollout status deployment/nssf-verify --timeout=180s >/dev/null || die "nssf-verify did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" sent=0
  while read -r name in_case method of body answer; do
    [[ "${in_case}" == "${c}" ]] || continue
    sent=$((sent + 1))
    if [[ "${method}" == TOLD ]]; then
      seen="$(told "${of}" "${answer}")"
    elif [[ "${method}" == STEP ]]; then
      seen="$(step "${of}")"
    else
      ask "${name}" "${method}" "${of}" "${body}"
      seen="$(python3 "${here}/seen.py" <"${S}/${name}.json")"
    fi
    printf '%s: %s\n' "${name}" "${seen}" >>"${S}/seen.txt"
    [[ "${seen}" == "${answer}" ]] || wrong+="; ${name} gave '${seen}', want '${answer}'"
  done < <(grep -vE '^(#|$)' "${here}/cases.txt")
  [[ "${sent}" -gt 0 ]] || wrong="; no request in cases.txt"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${sent} answers"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/nssf-verify -c nssf >"${S}/nssf.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
