#!/usr/bin/env bash
# The run of verify-udm, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   context  #2784  The UE context in AMF data of the first UE is its serving AMF, with GUAMI
#                   and access type, and nothing else of the registration.
#   events   #2792  A subscription to an event that the UDM does not report is refused, and one
#                   to it and another event names it as failed.
#   gpsi     #2789  A subscription for the GPSI of the first UE is made, one for an unknown GPSI
#                   or for a group is refused.
#   silent   #2776  A PDU session is registered and deregistered within 3 s each while the
#                   callback of a subscriber to it does not answer.
#   auth     #2787  The first UE is authenticated in two invented serving networks. Each result
#                   is removed by its own ID only, and that of the other network stays.
#   outage   #3163  Without a UDR the UE context in AMF data is 503, not 404. The UDR is stopped
#                   for this and started again.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass.
#
# The requests are sent in the pod of the PCF: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="context events gpsi silent auth outage"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}"
UDM=http://udm:7777
SUPI=imsi-999700000000001
CONTEXT="/nudm-sdm/v2/${SUPI}/ue-context-in-amf-data"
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
ask() { # NAME PATH [CURL ARGS]: the answer into $S/NAME.json, its status printed
  local name="$1" path="$2"; shift 2
  "${K[@]}" exec deploy/pcf -c pcf -- curl -s --http2-prior-knowledge --max-time 40 -w '\n%{http_code}' "$@" \
    "${UDM}${path}" </dev/null >"${S}/${name}.txt" 2>/dev/null
  tail -1 "${S}/${name}.txt"
  sed '$d' "${S}/${name}.txt" >"${S}/${name}.json"
}
get() { # NAME EXPR: EXPR of the answer, as Python with the document in `d`
  python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(eval(sys.argv[2]))
except (ValueError, KeyError, IndexError, TypeError):
    print("none")' "${S}/$1.json" "$2"
}
subscribe() { # NAME UE EVENT...: a Nudm_EE subscription, deleted again; its status printed
  local name="$1" ue="$2" events="" status id; shift 2
  for e in "$@"; do events+="${events:+,}\"${e}\":{\"eventType\":\"${e}\"}"; done
  status="$(ask "${name}" "/nudm-ee/v1/${ue}/ee-subscriptions" -X POST -H 'content-type: application/json' \
    -d "{\"callbackReference\":\"http://127.0.0.1:9/ee\",\"monitoringConfigurations\":{${events}}}")"
  if [[ "${status}" == 201 ]]; then
    id="$(get "${name}" 'd["eeSubscription"]["subscriptionId"]')"
    ask "${name}-end" "/nudm-ee/v1/${ue}/ee-subscriptions/${id}" -X DELETE >/dev/null
  fi
  printf '%s' "${status}"
}
context_is() { [[ "$(ask context "${CONTEXT}")" == "$1" ]]; }

"${K[@]}" rollout status deployment/udm --timeout=180s >/dev/null || die "the UDM is not ready"
wait_for 180 context_is 200 || die "the UDM has no AMF registration of the first UE"

# Each case_* sets `seen`, and returns 0 if that is what must be seen.
case_context() {
  ask context "${CONTEXT}" >/dev/null
  seen="$(get context 'str(sorted(d)) + " " + str([sorted(a) for a in d["amfInfo"]]) + " " + d["amfInfo"][0]["accessType"]')"
  [[ "${seen}" == "['amfInfo'] [['accessType', 'amfInstanceId', 'guami']] 3GPP_ACCESS" ]]
}
case_events() {
  local none mixed
  none="$(subscribe events-none "${SUPI}" ROAMING_STATUS)" mixed="$(subscribe events-mixed "${SUPI}" ROAMING_STATUS PDN_CONNECTIVITY_STATUS)"
  seen="unsupported=${none} $(get events-none 'd["cause"]') mixed=${mixed} failed=$(get events-mixed '",".join(d["failedMonitoringConfigs"])')"
  seen+=" monitored=$(get events-mixed '",".join(d["eeSubscription"]["monitoringConfigurations"])')"
  [[ "${seen}" == "unsupported=501 UNSUPPORTED_MONITORING_EVENT_TYPE mixed=201 failed=ROAMING_STATUS monitored=PDN_CONNECTIVITY_STATUS" ]]
}
case_gpsi() {
  local gpsi
  ask ids "/nudm-sdm/v2/${SUPI}/id-translation-result" >/dev/null
  gpsi="$(get ids 'd["gpsi"]')"
  [[ "${gpsi}" != none ]] || { seen="the first UE has no GPSI"; return 1; }
  seen="known=$(subscribe gpsi "${gpsi}" PDN_CONNECTIVITY_STATUS)"
  seen+=" unknown=$(subscribe gpsi-unknown msisdn-999999999999999 PDN_CONNECTIVITY_STATUS) $(get gpsi-unknown 'd["cause"]')"
  seen+=" group=$(subscribe gpsi-group extgroupid-verify@example.org PDN_CONNECTIVITY_STATUS)"
  [[ "${seen}" == "known=201 unknown=404 USER_NOT_FOUND group=501" ]]
}
case_silent() { # 192.0.2.1 (RFC 5737) is nobody's address
  local id made gone session="/nudm-uecm/v1/${SUPI}/registrations/smf-registrations/15"
  ask silent "/nudm-ee/v1/${SUPI}/ee-subscriptions" -X POST -H 'content-type: application/json' \
    -d '{"callbackReference":"http://192.0.2.1:9/ee","monitoringConfigurations":{"1":{"eventType":"PDN_CONNECTIVITY_STATUS"}}}' >/dev/null
  id="$(get silent 'd["eeSubscription"]["subscriptionId"]')"
  [[ "${id}" != none ]] || { seen="no subscription"; return 1; }
  made="$(ask silent-made "${session}" --max-time 3 -X PUT -H 'content-type: application/json' \
    -d '{"smfInstanceId":"5a4e8f2c-0000-4000-8000-000000002776","pduSessionId":15,"singleNssai":{"sst":1},"dnn":"verify","plmnId":{"mcc":"999","mnc":"70"}}')"
  gone="$(ask silent-gone "${session}" --max-time 3 -X DELETE)"
  ask silent-end "/nudm-ee/v1/${SUPI}/ee-subscriptions/${id}" -X DELETE >/dev/null
  seen="registered=${made} deregistered=${gone}"
  [[ "${seen}" == "registered=201 deregistered=204" ]]
}
auth_event() { # NAME PATH METHOD NETWORK: an AuthEvent of NETWORK is sent, its status printed
  ask "$1" "/nudm-ueau/v1/${SUPI}/auth-events$2" -D - -X "$3" -H 'content-type: application/json' \
    -d "{\"nfInstanceId\":\"5a4e8f2c-0000-4000-8000-000000002787\",\"success\":true,\"timeStamp\":\"2026-01-01T00:00:00Z\",\"authType\":\"5G_AKA\",\"servingNetworkName\":\"$4\"}"
}
case_auth() {
  local a=5G:mnc997.mcc999.3gppnetwork.org b=5G:mnc998.mcc999.3gppnetwork.org id_a id_b
  id_of() { tr -d '\r' <"${S}/$1.txt" | sed -nE 's|^[Ll]ocation: .*/auth-events/([^/]+)$|/\1|p'; }
  seen="made=$(auth_event auth-a "" POST "${a}"),$(auth_event auth-b "" POST "${b}")"
  id_a="$(id_of auth-a)" id_b="$(id_of auth-b)"
  [[ -n "${id_a}" && -n "${id_b}" ]] || { seen+=" without an ID"; return 1; }
  seen+=" by the other ID=$(auth_event auth-other "${id_b}" PUT "${a}")"
  seen+=" removed=$(auth_event auth-end-a "${id_a}" PUT "${a}"),$(auth_event auth-end-b "${id_b}" PUT "${b}")"
  seen+=" again=$(auth_event auth-again "${id_a}" PUT "${a}")"
  [[ "${seen}" == "made=201,201 by the other ID=404 removed=204,204 again=404" ]]
}
case_outage() {
  local status
  gone() { [[ -z "$("${K[@]}" get pods -l app.kubernetes.io/name=udr -o name)" ]]; }
  "${K[@]}" scale deployment/udr --replicas=0 >/dev/null
  wait_for 120 gone
  status="$(ask outage "${CONTEXT}")"
  start_udr || { seen="without a UDR: ${status}; the UDR did not start again"; return 1; }
  seen="without a UDR: ${status}"
  [[ "${status}" == 503 ]]
}
start_udr() {
  "${K[@]}" scale deployment/udr --replicas=1 >/dev/null && "${K[@]}" rollout status deployment/udr --timeout=180s >/dev/null
}

: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  seen=""
  if "case_${c}"; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/udm -c udm >"${S}/udm.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
