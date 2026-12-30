#!/usr/bin/env bash
# The run of verify-nsacf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# In the pod verify-nsacf, peer.pl starts the NSACF of the image, or three for the last cases, and
# is everything around it: the NRF, two AMFs, an SMF and an NWDAF. VERIFY_CASE is one of these
# cases, or `all`, in this order:
#
#   amf-change   #2995  A UE that moved to another AMF stays counted when the old AMF takes it out.
#   restart      #2996  A slice that is full is full after a restart, and after a second one. The
#                       quota of an S-NSSAI with an SD and that of its SST are two.
#   two-legs     #2997  A multi-access PDU session counts until its last leg is released.
#   move         #3003  A session does not move to an access type that is full, and stays.
#   one-access   #3004  A slice that is limited for 3GPP access only takes others without counting
#                       them; a limit for one access type can be set in the YAML.
#   new-limit    #3007  A new limit changes the EAC mode at once, and the AMF is told.
#   threshold    #2998  A threshold that is reached at the subscription is told at once, and then each
#                       time the count falls below it or reaches it again.
#   periodic     #2999  Periodic reports come while no UE does, until maxReports or the expiry.
#   at-once      #3000  With immediateFlag the count is in the answer, and nothing is notified.
#   per-access   #3001  A subscription for one access type gets its count. One for a service area is
#                       refused.
#   smf-change   #3441  A PDU session set up again at another SMF stays counted when the old SMF
#                       releases it, and is not when only the new one does.
#   roaming      #3002  A visited PLMN is told its own quota, and never the limit of the slice,
#                       also after a new limit for one SD at runtime, and a restart.
#   shares       #3008  Two NSACFs, each for an area, take no more UEs and sessions together than the
#                       primary one allows, while it is away and after its restart too.
#   area-change  #3008  A UE that goes to the other area keeps the slice when it is full for others.
#                       Its place is free again when it leaves while the primary one is away.
#   shares-back  #3008  What one area does not use, the other one gets.
#
# cases.txt has the answers. A case that fails does not stop the others. Each prints PASS or FAIL
# with what was seen; exit 0 only if all pass. At the end no container may have restarted.
#
# All of it is on the loopback of one pod. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="amf-change restart two-legs move one-access new-limit threshold periodic at-once per-access smf-change roaming shares area-change shares-back"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"
in_pod() { "${K[@]}" exec deploy/verify-nsacf -c nsacf -- "$@" </dev/null; }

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

"${K[@]}" rollout status deployment/verify-nsacf --timeout=180s >/dev/null || die "verify-nsacf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  in_pod perl /verify/peer.pl "${c}" dir=/tmp/verify-nsacf >"${S}/${c}.txt" 2>"${S}/${c}.err"
  rc=$?
  in_pod cat /tmp/verify-nsacf/nsacf.log >"${S}/${c}.nsacf.log" 2>/dev/null
  judge "${c}"
  ((rc == 0)) || wrong+="; peer.pl ended with ${rc}"
  if [[ -z "${wrong}" ]]; then
    v="PASS ${c}: $(paste -sd '|' "${S}/${c}.txt" | sed 's/|/ | /g')"
  else
    v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"
  fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
restarts="$("${K[@]}" get pods -l app.kubernetes.io/name=verify-nsacf \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' | tr ' ' '\n' | sort -u | xargs)"
[[ "${restarts}" == "nsacf=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
