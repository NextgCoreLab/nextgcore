#!/usr/bin/env bash
# The run of verify-tsctsf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# In the pod verify-tsctsf, peer.pl starts the TSCTSF of the image and is everything around it: the
# NRF, the PCF, and the AF with its subscribers. VERIFY_CASE is one of these cases, or `all`, in
# this order:
#
#   refused      #3123  An update that is answered with 400 changes nothing: a time synchronisation
#                       configuration, an access stratum configuration and a QoS session.
#   updates      #3124  An update of a QoS session reaches the PCF, and stays out if the PCF refuses.
#                #3125  The PCF gets the flows of the session, and that one is gone.
#   ue-moves     #3124  A configuration for another UE address gets a new app session at the PCF.
#   no-target    #3126  A session without a notification target sends nothing to the PCF.
#   silent       #3127  Subscribers that do not answer do not hold up an update, and one that
#                       answers is told.
#
# cases.txt has the answers. A case that fails does not stop the others. Each prints PASS or FAIL
# with what was seen; exit 0 only if all pass. At the end no container may have restarted.
#
# All of it is on the loopback of one pod. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="refused updates ue-moves no-target silent"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"
in_pod() { "${K[@]}" exec deploy/verify-tsctsf -c tsctsf -- "$@" </dev/null; }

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

"${K[@]}" rollout status deployment/verify-tsctsf --timeout=180s >/dev/null || die "verify-tsctsf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  in_pod perl /verify/peer.pl "${c}" dir=/tmp/verify-tsctsf >"${S}/${c}.txt" 2>"${S}/${c}.err"
  rc=$?
  in_pod cat /tmp/verify-tsctsf/tsctsf.log >"${S}/${c}.tsctsf.log" 2>/dev/null
  judge "${c}"
  ((rc == 0)) || wrong+="; peer.pl ended with ${rc}"
  if [[ -z "${wrong}" ]]; then
    v="PASS ${c}: $(paste -sd '|' "${S}/${c}.txt" | sed 's/|/ | /g')"
  else
    v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"
  fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
restarts="$("${K[@]}" get pods -l app.kubernetes.io/name=verify-tsctsf \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' | tr ' ' '\n' | sort -u | xargs)"
[[ "${restarts}" == "tsctsf=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
