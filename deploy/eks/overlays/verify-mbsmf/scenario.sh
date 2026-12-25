#!/usr/bin/env bash
# The run of verify-mbsmf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# In the pod verify-mbsmf, peer.pl starts the MB-SMF of the image and is everything around it: the
# NRF, the AMF, an AF and an SMF. VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   qos-flows          #3110  The AMF gets the QoS flows that the AF asked for, with their rates.
#   bad-service-info   #3110  Service information or an area that cannot be used is refused. The
#                             AMF hears nothing, and the TMGI can still be used.
#   own-events         #3111  The release of a session is told to its own subscriber, one time.
#                             A subscription without a session is refused.
#   immediate-report   #3112  A subscription is answered with the present QoS flows, state and
#                             area, and a new 5QI is reported.
#   one-time           #3112  A ONE_TIME event is reported once.
#   expiry             #3112  A subscription ends at its expiry time, and each one gets one.
#   session-restart    #3119  The AMF reports a restarted gNB: the MB-SMF starts the session there
#                             again, and once more when the AMF answers 503. Not for a lost gNB.
#   transport-request  #3119  A gNB asks for the transport of the session: a failure transfer with
#                             its ID, or 400 when the TMGI is of another session.
#   n4mb               #2759  The MB-SMF's own N4mb messages at a real UPF, which has no data plane
#                             here. That it forwards such a session is a case of verify-upf.
#                             VERIFY_N4MB_EXPECT says what must be seen, and without it the case
#                             fails: `accepted` for an MB-SMF from before #3108, `refused` for one
#                             from after it, since the UPF does not serve MBS (#3252).
#
# cases.txt has the answers. A case that fails does not stop the others. Each prints PASS or FAIL
# with what was seen; exit 0 only if all pass. At the end no container may have restarted.
#
# Not here: user data at a gNB, because no UPF replicates it (#3252), and what the real AMF does
# with the containers at its gNBs.
#
# All of it is on the loopback of one pod. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
EXPECT="${VERIFY_N4MB_EXPECT:-}"
CASES="qos-flows bad-service-info own-events immediate-report one-time expiry session-restart"
CASES+=" transport-request n4mb"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
[[ "${EXPECT}" =~ ^(accepted|refused)?$ ]] || die "VERIFY_N4MB_EXPECT is '${EXPECT}': accepted or refused"
mkdir -p "${S}" || die "cannot write ${S}"
in_pod() { "${K[@]}" exec deploy/verify-mbsmf -c "$1" -- "${@:2}" </dev/null; }

# The UPF of the case n4mb, for as long as that runs. The MB-SMF is the only peer it allows.
UPF_ON='export UPF_PFCP_ALLOWED_PEERS=127.0.0.1 UPF_METRICS_PORT=9091 RUST_LOG=info
/usr/local/bin/nf-binary -c /etc/nextgcore/upf.yaml --pfcp-addr 127.0.0.7 --gtpu-addr 127.0.0.7 --no-dataplane >/tmp/upf.log 2>&1 &
echo $! >/tmp/upf.pid'
# shellcheck disable=SC2016  # expanded in the pod
UPF_OFF='kill "$(cat /tmp/upf.pid)"; cat /tmp/upf.log'

# judge CASE KEY: `wrong` is empty if $S/CASE.txt has the lines of KEY in cases.txt and no others.
judge() {
  local want line n=0
  wrong=""
  exec 3<"${S}/$1.txt"
  while read -r want; do
    n=$((n + 1))
    IFS= read -r line <&3 || line="no line ${n}"
    [[ "${line}" =~ ^${want}$ ]] || wrong+="; got '${line}', want '${want}'"
  done < <(sed -n "s/^$2 //p" "${here}/cases.txt")
  while IFS= read -r line <&3; do wrong+="; got '${line}' too"; done
  exec 3<&-
  ((n > 0)) || wrong="; nothing about it in cases.txt"
}

"${K[@]}" rollout status deployment/verify-mbsmf --timeout=180s >/dev/null || die "verify-mbsmf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  key="${c}"
  if [[ "${c}" == n4mb ]]; then
    key="n4mb-${EXPECT}"
    in_pod upf sh -c "${UPF_ON}" 2>"${S}/upf.err"
  fi
  in_pod mbsmf perl /verify/peer.pl "${c}" dir=/tmp/verify-mbsmf >"${S}/${c}.txt" 2>"${S}/${c}.err"
  rc=$?
  in_pod mbsmf cat /tmp/verify-mbsmf/mbsmf.log >"${S}/${c}.mbsmf.log" 2>/dev/null
  [[ "${c}" != n4mb ]] || in_pod upf sh -c "${UPF_OFF}" >"${S}/upf.log" 2>&1
  judge "${c}" "${key}"
  ((rc == 0)) || wrong+="; peer.pl ended with ${rc}"
  [[ "${key}" != n4mb- ]] || wrong="; VERIFY_N4MB_EXPECT is not set (accepted or refused), seen: $(xargs <"${S}/${c}.txt")"
  if [[ -z "${wrong}" ]]; then
    v="PASS ${c}: $(paste -sd '|' "${S}/${c}.txt" | sed 's/|/ | /g')"
  else
    v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"
  fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
restarts="$("${K[@]}" get pods -l app.kubernetes.io/name=verify-mbsmf \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' | tr ' ' '\n' | sort -u | xargs)"
[[ "${restarts}" == "mbsmf=0 upf=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
