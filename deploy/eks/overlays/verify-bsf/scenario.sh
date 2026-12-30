#!/usr/bin/env bash
# The run of verify-bsf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# In the pod verify-bsf, peer.pl starts the BSF of the image and is everything around it: the NRF,
# the PCFs that register, and the consumer that subscribes. VERIFY_CASE is one of these cases, or
# `all`, in this order:
#
#   known      #3013  A subscription is answered with the bindings that are there, and so is its
#                     replacement.
#   event      #3015  A notification has the addresses of the PCF and of the UE, and the PCF set.
#   same-pcf   #3016  The values in paraCom are compared, and of many registrations at the same time
#                     one is taken.
#   pairs      #3012  A subscription about PDU sessions has to name an S-NSSAI and DNN pair, and only
#                     sessions of its pairs and its GPSI are told.
#   combination #3014 The first and the last session of a pair are told, once each when 40 come and
#                     go at the same time; an event the BSF does not know is not in the answer.
#   consumers  #3017  The profile lets every consumer of TS 29.521 use the service.
#   stale      #3210  The PCF is asked about its bindings of a PDU session, a UE and an MBS session.
#                     Those that it calls invalid go, the others stay. Takes a minute.
#   stop       #3415  The NRF asks for a pause (503 with Retry-After) and the BSF is stopped. It still
#                     deregisters, with a priority that a pause does not hold back.
#   stop-ees   #3415  The same for an EES, at the NRF and at the ECS. Takes a minute.
#
# cases.txt has the answers. A case that fails does not stop the others. Each prints PASS or FAIL
# with what was seen; exit 0 only if all pass. At the end no container may have restarted.
#
# All of it is on the loopback of one pod. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="known event same-pcf pairs combination consumers stale stop stop-ees"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"
in_pod() { "${K[@]}" exec deploy/verify-bsf -c "${of}" -- "$@" </dev/null; } # in the container ${of}

# judge CASE: `wrong` is empty if $S/CASE.txt has the lines of CASE in cases.txt and no others.
judge() {
  local want line n=0
  wrong=""
  exec 3<"${S}/$1.txt"
  while read -r want; do
    n=$((n + 1))
    IFS= read -r line <&3 || line="no line ${n}"
    [[ "${line}" =~ ^${want}$ ]] || wrong+="; got '${line}', want '${want}'"
  done < <(sed -n "s/^$1 //p" "${here}/cases.txt")
  while IFS= read -r line <&3; do wrong+="; got '${line}' too"; done
  exec 3<&-
  ((n > 0)) || wrong="; nothing about it in cases.txt"
}

"${K[@]}" rollout status deployment/verify-bsf --timeout=180s >/dev/null || die "verify-bsf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  [[ "${c}" == *-ees ]] && of=ees || of=bsf
  in_pod perl /verify/peer.pl "${c}" dir=/tmp/verify-bsf >"${S}/${c}.txt" 2>"${S}/${c}.err"
  rc=$?
  in_pod cat /tmp/verify-bsf/bsf.log >"${S}/${c}.bsf.log" 2>/dev/null
  judge "${c}"
  ((rc == 0)) || wrong+="; peer.pl ended with ${rc}"
  if [[ -z "${wrong}" ]]; then
    v="PASS ${c}: $(paste -sd '|' "${S}/${c}.txt" | sed 's/|/ | /g')"
  else
    v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"
  fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
restarts="$("${K[@]}" get pods -l app.kubernetes.io/name=verify-bsf \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' | tr ' ' '\n' | sort -u | xargs)"
[[ "${restarts}" == "bsf=0 ees=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
