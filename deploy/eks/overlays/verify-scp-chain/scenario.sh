#!/usr/bin/env bash
# The run of verify-scp-chain, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT
# set. The NFs leave the choice of the producer to the SCP. VERIFY_CASE is one of these cases,
# or `all`, in this order:
#
#   chain   #2931  The first UE registers and gets a PDU session, and the NRF has issued the
#                  access tokens for the requests from AMF, AUSF, SMF and UDM.
#   only    #2931  Without the SCP the UE does not register, so no NF goes past it. With the SCP
#                  back the UE registers.
#   lost    #2931  One of two UDMs is killed while the NRF still lists it. The UE registers and
#                  gets a PDU session with the other one.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. Nothing is published, and no port is forwarded.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="chain only lost"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}" LONG="${VERIFY_LONG:-180}" SHORT="${VERIFY_SHORT:-60}"
UDM_2=6b1d7e3c-0000-4000-8000-000000000d12
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

wait_for() { # SECS CMD...: until CMD succeeds
  local end=$(($(date +%s) + $1)); shift
  until "$@"; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}
ready() { "${K[@]}" rollout status "deployment/$1" --timeout=180s >/dev/null; }
restart_ue() { "${K[@]}" rollout restart deployment/ue >/dev/null && ready ue; }
registered() {
  local node
  node="$("${K[@]}" exec deploy/ue -c ue -- nr-cli --dump 2>/dev/null | head -1 | tr -d '\r')"
  "${K[@]}" exec deploy/ue -c ue -- nr-cli "${node:-none}" --exec status 2>/dev/null | grep -qE '^rm-state: "?RM-REGISTERED"?'
}
session() { "${K[@]}" logs deploy/ue -c ue 2>/dev/null | grep -E 'is now ACTIVE \(IPv4: Some' >/dev/null; }
ue_state() { # SECS: what the UE reaches in that time, after it was started again
  restart_ue || { printf 'the UE does not start'; return; }
  wait_for "$1" registered || { printf 'not registered'; return; }
  wait_for "${SHORT}" session && printf 'registered with a session' || printf 'registered without a session'
}
udm_2_listed() { # by the NRF, for an AMF: the UDM is there for its consumers only (allowedNfTypes)
  "${K[@]}" exec deploy/amf -c amf -- curl -s --http2 --max-time 10 --cacert /etc/nextgcore/certs/ca.crt \
    --cert /etc/nextgcore/certs/amf.crt --key /etc/nextgcore/certs/amf.key \
    'https://nrf:7777/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type=AMF' \
    </dev/null 2>/dev/null >"${S}/udms.json"
  grep -q "${UDM_2}" "${S}/udms.json"
}
scp_pods_gone() { [[ -z "$("${K[@]}" get pods -l app.kubernetes.io/name=scp -o name)" ]]; }

# Each case_* sets `seen`, and returns 0 if that is what must be seen.
case_chain() {
  local pair tokens=""
  seen="$(ue_state "${LONG}")"
  "${K[@]}" logs deploy/nrf -c nrf >"${S}/chain-nrf.log" 2>/dev/null
  # The NFs request no token of their own for these: the SCP did, with their assertions.
  for pair in AMF:AUSF AUSF:UDM AMF:UDM SMF:UDM UDM:UDR; do
    grep -qE "Issued access token for [0-9a-f-]+ \\(${pair%:*}\\) -> ${pair#*:} " "${S}/chain-nrf.log" || tokens+=" ${pair}"
  done
  seen+="; without a token:${tokens:- none}"
  [[ "${seen}" == "registered with a session; without a token: none" ]]
}
case_only() {
  if ! "${K[@]}" scale deployment/scp --replicas=0 >/dev/null || ! wait_for 120 scp_pods_gone; then
    seen="the SCP does not stop"
    scp_back
    return 1
  fi
  seen="without the SCP: $(ue_state "${SHORT}")"
  scp_back || { seen+="; the SCP does not start again"; return 1; }
  seen+="; with it: $(ue_state "${LONG}")"
  [[ "${seen}" == "without the SCP: not registered; with it: registered with a session" ]]
}
scp_back() { "${K[@]}" scale deployment/scp --replicas=1 >/dev/null && ready scp; }
case_lost() {
  local listed=no rc=0
  wait_for "${SHORT}" udm_2_listed || { seen="the NRF does not list the second UDM"; return 1; }
  # shellcheck disable=SC2016  # the shell in the container reads its own file
  "${K[@]}" exec deploy/udm-2 -c udm-2 -- sh -c 'kill -9 "$(cat /tmp/nf.pid)"' || { seen="the second UDM cannot be killed"; return 1; }
  ! udm_2_listed || listed=yes
  seen="listed after its end: ${listed}; $(ue_state "${LONG}")"
  [[ "${seen}" == "listed after its end: yes; registered with a session" ]] || rc=1
  if ! "${K[@]}" rollout restart deployment/udm-2 >/dev/null || ! ready udm-2; then
    seen+="; it does not start again"
    rc=1
  fi
  return "${rc}"
}

for d in scp udm-2 ue; do ready "${d}" || die "${d} is not ready"; done
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  seen=""
  if "case_${c}"; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
done
for d in scp nrf ausf udm udm-2 amf ue; do "${K[@]}" logs "deploy/${d}" -c "${d}" >"${S}/${d}.log" 2>/dev/null; done
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
