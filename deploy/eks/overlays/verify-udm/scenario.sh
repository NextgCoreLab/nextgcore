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
#   report   #4134  A consumer gets the reports of the UDM as TS 29.503 §6.4.5.2 has them: a bare
#                   list, the key of the subscription as a number, and the member of the event:
#                   the status of a PDU session that is registered and deregistered, and the
#                   access type of an SMSF that is registered for non-3GPP access.
#   auth     #2787  The first UE is authenticated in two invented serving networks. Each result
#                   is removed by its own ID only, and that of the other network stays.
#   access   #3202  The first UE gets a vector at a CAG cell only with a CAG that its record allows
#            #2657  in this PLMN; not for Disaster Roaming, which is not configured, and not
#                   for NSWO, which its record does not allow, nor with the name of the PLMN.
#   sqn      #2782  10 vectors of the first UE asked for at the same time move the SQN in the
#                   database by 10 steps.
#   purge    #2774  A purge of the AMF registration of the first UE without a GUAMI, and one with
#                   that of another AMF, are refused; the registration stays.
#   smdata   #2783  The session AMBR of the first UE is changed in the database: a subscriber to
#            #2786  the sm-data of its DNN is notified, one to that of another DNN is not. The
#                   sm-data of a DNN that is not subscribed is 404.
#   consent  #3355  Without a consent of the first UE its uc-data is 404. A consent given in the
#                   database is answered for its purpose, and it and its revocation are notified
#                   to the subscribers to that purpose only.
#   outage   #3163  Without a UDR the UE context in AMF data is 504, not 404. The UDR is stopped
#                   for this and started again.
#   key      #3201  With a wrong home network key in the UDM the first UE, which registers with a
#                   SUCI of profile A, is rejected with 5GMM cause #90. With the right key it
#                   registers on its own, without being started again. Up to 15 minutes: after
#                   the fifth rejection the UE waits for T3502.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass.
#
# The requests are sent in the pod of the PCF: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="context events gpsi silent report auth access sqn purge smdata consent outage key"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}"
UDM=http://udm:7777
SUPI=imsi-999700000000001
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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
# What the UDM itself has reported, one after the other: the form of the body, and of each report
# its key, its event and the other members. A notification of the AMF has `type` and is left out.
reports() {
  sed -n 's/^body //p' "${S}/report-consumer.txt" | python3 -c '
import json, sys
told = []
for line in sys.stdin:
    try: d = json.loads(line)
    except ValueError: told.append("no JSON"); continue
    form, items = ("list", d) if isinstance(d, list) else ("object", d.get("reportList") or [])
    for r in items:
        if "eventType" not in r: continue
        time = "" if r.pop("timeStamp", None) else " no time"
        key, event = json.dumps(r.pop("referenceId", None)), r.pop("eventType")
        told.append(f"{form} {key} {event} {json.dumps(r, sort_keys=True)}{time}")
print("; ".join(told) or "nothing")'
}
reported() { [[ "$(reports)" == *";"*";"* ]]; } # three of them
case_report() {
  local consumer id="" at="" session="/nudm-uecm/v1/${SUPI}/registrations/smf-registrations/14"
  local smsf="/nudm-uecm/v1/${SUPI}/registrations/smsf-non-3gpp-access" json='content-type: application/json'
  "${K[@]}" exec -i deploy/pcf -c pcf -- perl - 180 <"${here}/reports.pl" >"${S}/report-consumer.txt" 2>"${S}/report-consumer.err" &
  consumer=$!
  for _ in {1..60}; do
    at="$(sed -n 's/^listening //p' "${S}/report-consumer.txt")"
    [[ -z "${at}" ]] || break
    sleep 0.5
  done
  if [[ -z "${at}" ]]; then seen="the consumer does not listen: $(tail -1 "${S}/report-consumer.err")"
  else
    ask report "/nudm-ee/v1/${SUPI}/ee-subscriptions" -X POST -H "${json}" \
      -d "{\"callbackReference\":\"http://${at}/ee\",\"monitoringConfigurations\":{\"1\":{\"eventType\":\"PDN_CONNECTIVITY_STATUS\"},\"2\":{\"eventType\":\"UE_REACHABILITY_FOR_SMS\"}}}" >/dev/null
    id="$(get report 'd["eeSubscription"]["subscriptionId"]')"
    if [[ "${id}" == none ]]; then seen="no subscription"
    else
      seen="$(ask report-made "${session}" -X PUT -H "${json}" \
        -d '{"smfInstanceId":"5a4e8f2c-0000-4000-8000-000000004134","pduSessionId":14,"singleNssai":{"sst":1},"dnn":"verify","plmnId":{"mcc":"999","mnc":"70"}}')"
      seen+=",$(ask report-gone "${session}" -X DELETE)"
      seen+=",$(ask report-smsf "${smsf}" -X PUT -H "${json}" \
        -d '{"smsfInstanceId":"5a4e8f2c-0000-4000-8000-000000004135","plmnId":{"mcc":"999","mnc":"70"}}')"
      seen+=",$(ask report-smsf-gone "${smsf}" -X DELETE)"
      wait_for 30 reported
      ask report-end "/nudm-ee/v1/${SUPI}/ee-subscriptions/${id}" -X DELETE >/dev/null
      seen+=": $(reports)"
    fi
  fi
  { kill "${consumer}" && wait "${consumer}"; } 2>/dev/null
  [[ "${seen}" == '201,204,201,204: list 1 PDN_CONNECTIVITY_STATUS {"report": {"pdnConnStat": "ESTABLISHED"}}; list 1 PDN_CONNECTIVITY_STATUS {"report": {"pdnConnStat": "RELEASED"}}; list 2 UE_REACHABILITY_FOR_SMS {"reachabilityForSmsReport": {"smsfAccessType": "NON_3GPP_ACCESS"}}' ]]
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
# A subscriber to a change is an address that the PCF answers with 404. The UDM ends a
# subscription that is answered so (TS 29.503 Table 6.1.5.2-3): it is gone once it was notified.
watch_data() { # NAME DATA: an SDM subscription to DATA, its ID into $S/NAME.id
  ask "$1" "/nudm-sdm/v2/${SUPI}/sdm-subscriptions" -X POST -H 'content-type: application/json' \
    -d "{\"nfInstanceId\":\"5a4e8f2c-0000-4000-8000-000000002783\",\"callbackReference\":\"http://pcf:7777/verify/$1\",\"monitoredResourceUris\":[\"/nudm-sdm/v2/${SUPI}/$2\"]}" >/dev/null
  get "$1" 'd["subscriptionId"]' >"${S}/$1.id"
  [[ "$(cat "${S}/$1.id")" != none ]]
}
watched() { ask "$1-$2" "/nudm-sdm/v2/${SUPI}/sdm-subscriptions/$(cat "${S}/$1.id")" -X "$2" -H 'content-type: application/json' -d '{}'; }
notified() { [[ "$(watched "$1" PATCH)" == 404 ]]; }
told() { # NAME: whether the subscriber is notified within 60 s
  wait_for 60 notified "$1" && printf 'notified' || printf 'not notified'
}
kept() { # NAME: whether the subscription is still there, and end it
  [[ "$(watched "$1" DELETE)" == 204 ]] && printf 'not notified' || printf 'notified'
}
record() { # UPDATE: of the first UE in the database, JavaScript with its document in `s`
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval "
    const who = {imsi: '${SUPI#imsi-}'}, s = db.subscribers.findOne(who);
    print('changed ' + db.subscribers.updateOne(who, $1).modifiedCount);" >"${S}/record.txt" 2>&1
  grep -q '^changed 1$' "${S}/record.txt"
}
vector() { # NAME [MEMBERS [NETWORK]]: a vector of the first UE is asked for; the status and the cause.
  # The keys in the answer are not kept.
  "${K[@]}" exec deploy/pcf -c pcf -- curl -s --http2-prior-knowledge --max-time 40 -w '\n%{http_code}' -X POST \
    -H 'content-type: application/json' \
    -d "{\"servingNetworkName\":\"${3:-5G:mnc070.mcc999.3gppnetwork.org}\",\"ausfInstanceId\":\"5a4e8f2c-0000-4000-8000-000000003202\"${2:-}}" \
    "${UDM}/nudm-ueau/v1/${SUPI}/security-information/generate-auth-data" </dev/null 2>/dev/null | python3 -c '
import json, sys
body, _, status = sys.stdin.read().rpartition("\n")
try:
    cause = json.loads(body).get("cause", "")
except ValueError:
    cause = ""
print(" ".join(filter(None, [status, cause])), end="")' >"${S}/$1.txt"
  cat "${S}/$1.txt"
}
case_access() {
  local rc=0 at=',"cellCagInfo":["0000000A"]'
  seen="not subscribed: $(vector access-none "${at}")"
  record "{\$set: {cag_infos: {'999-70': {allowedCagList: ['0000000A']}}}}" || { seen+=" the database is not changed: $(tail -1 "${S}/record.txt")"; return 1; }
  seen+="; subscribed: $(vector access-allowed "${at}"); another CAG: $(vector access-other ',"cellCagInfo":["0000000B"]')"
  record '{$unset: {cag_infos: 1}}' || { seen+="; the CAG is not removed"; rc=1; }
  seen+="; disaster: $(vector access-disaster ',"disasterRoamingInd":true'); NSWO: $(vector access-nswo ',"nswoInd":true' 5G:NSWO)"
  seen+="; NSWO in the PLMN: $(vector access-nswo-plmn ',"nswoInd":true')"
  [[ "${rc}" == 0 && "${seen}" == "not subscribed: 403 AUTHENTICATION_REJECTED; subscribed: 200; another CAG: 403 AUTHENTICATION_REJECTED; disaster: 403 AUTHENTICATION_REJECTED; NSWO: 403 AUTHENTICATION_REJECTED; NSWO in the PLMN: 403 SERVING_NETWORK_NOT_AUTHORIZED" ]]
}
steps() { # the SQN of the first UE in the database, in steps of 32
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval "
    const who = {imsi: '${SUPI#imsi-}'};
    print('steps ' + Math.floor(Number(db.subscribers.findOne(who).security.sqn) / 32));" 2>/dev/null \
    | sed -nE 's/^steps ([0-9]+)$/\1/p'
}
case_sqn() {
  local before after i n=0
  before="$(steps)"
  for i in {1..10}; do vector "sqn-${i}" >/dev/null & done
  wait
  after="$(steps)"
  [[ -n "${before}" && -n "${after}" ]] || { seen="no SQN in the database"; return 1; }
  for i in {1..10}; do [[ "$(cat "${S}/sqn-${i}.txt")" != 200 ]] || n=$((n + 1)); done
  seen="${n} vectors, $((after - before)) steps"
  [[ "${seen}" == "10 vectors, 10 steps" ]]
}
case_purge() {
  local at="/nudm-uecm/v1/${SUPI}/registrations/amf-3gpp-access"
  purge() { printf '%s %s' "$(ask "$1" "${at}" -X PATCH -H 'content-type: application/merge-patch+json' -d "{\"purgeFlag\":true$2}")" "$(get "$1" 'd["cause"]')"; }
  seen="no GUAMI: $(purge purge-none '')"
  seen+="; another: $(purge purge-other ',"guami":{"plmnId":{"mcc":"999","mnc":"70"},"amfId":"fffffe"}')"
  seen+="; registration: $(ask purge-after "${CONTEXT}")"
  [[ "${seen}" == "no GUAMI: 400 MANDATORY_IE_MISSING; another: 403 INVALID_GUAMI; registration: 200" ]]
}
AMBR=slice.0.session.0.ambr.downlink.value
case_smdata() {
  local dnn rc=0
  ask smdata "/nudm-sdm/v2/${SUPI}/sm-data" >/dev/null
  dnn="$(get smdata 'list(d[0]["dnnConfigurations"])[0]')"
  [[ "${dnn}" != none ]] || { seen="the first UE has no sm-data"; return 1; }
  watch_data smdata-same "sm-data?dnn=${dnn}" && watch_data smdata-other "sm-data?dnn=verify-other" || { seen="no subscription"; return 1; }
  record "{\$inc: {'${AMBR}': 1}}" || { seen="the database is not changed: $(tail -1 "${S}/record.txt")"; return 1; }
  seen="this DNN: $(told smdata-same); another: $(kept smdata-other)"
  record "{\$inc: {'${AMBR}': -1}}" || { seen+="; the AMBR is not back"; rc=1; }
  seen+="; not subscribed: $(ask smdata-none "/nudm-sdm/v2/${SUPI}/sm-data?dnn=verify-other")"
  [[ "${rc}" == 0 && "${seen}" == "this DNN: notified; another: not notified; not subscribed: 404" ]]
}
consent() { # NAME: the consent of the first UE for ANALYTICS
  printf '%s' "$(ask "$1" "/nudm-sdm/v2/${SUPI}/uc-data?uc-purpose=ANALYTICS")"
  [[ ! -s "${S}/$1.json" ]] || printf ' %s' "$(get "$1" 'd["userConsentPerPurposeList"]["ANALYTICS"]')"
}
case_consent() {
  local rc=0
  consent consent-before >"${S}/consent.txt"
  seen="before: $(cut -c1-3 "${S}/consent.txt")"
  watch_data consent-first 'uc-data?uc-purpose=ANALYTICS' && watch_data consent-other 'uc-data?uc-purpose=ENERGY' || { seen+=" no subscription"; return 1; }
  record "{\$set: {user_consent: {ANALYTICS: 'CONSENT_GIVEN'}}}" || { seen+=" the database is not changed: $(tail -1 "${S}/record.txt")"; return 1; }
  seen+="; given: $(told consent-first), $(consent consent-given)"
  watch_data consent-second 'uc-data?uc-purpose=ANALYTICS' || seen+=" no subscription"
  sleep "${VERIFY_SETTLE:-10}" # until the UDR has seen this subscription
  record "{\$set: {user_consent: {ANALYTICS: 'CONSENT_NOT_GIVEN'}}}" || seen+=" not revoked"
  seen+="; revoked: $(told consent-second), $(consent consent-revoked)"
  seen+="; another purpose: $(kept consent-other)"
  record '{$unset: {user_consent: 1}}' || { seen+="; the consent is not removed"; rc=1; }
  [[ "${rc}" == 0 && "${seen}" == "before: 404; given: notified, 200 CONSENT_GIVEN; revoked: notified, 200 CONSENT_NOT_GIVEN; another purpose: not notified" ]]
}
case_outage() {
  local status
  gone() { [[ -z "$("${K[@]}" get pods -l app.kubernetes.io/name=udr -o name)" ]]; }
  "${K[@]}" scale deployment/udr --replicas=0 >/dev/null
  wait_for 120 gone
  status="$(ask outage "${CONTEXT}")"
  start_udr || { seen="without a UDR: ${status}; the UDR did not start again"; return 1; }
  seen="without a UDR: ${status}"
  [[ "${status}" == 504 ]]
}
start_udr() {
  "${K[@]}" scale deployment/udr --replicas=1 >/dev/null && "${K[@]}" rollout status deployment/udr --timeout=180s >/dev/null
}
# The home network key pair of profile A in TS 33.501 Annex C.4.3: public test data.
HN_PRIVATE=c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d
HN_PUBLIC=5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650
patch_file() { # CONFIGMAP KEY FILE
  "${K[@]}" patch configmap "$1" --type merge \
    -p "$(python3 -c 'import json, sys; print(json.dumps({"data": {sys.argv[1]: open(sys.argv[2]).read()}}))' "$2" "$3")" >/dev/null
}
roll() { "${K[@]}" rollout restart "deployment/$1" >/dev/null && "${K[@]}" rollout status "deployment/$1" --timeout=180s >/dev/null; }
udm_with() { patch_file nextgcore-configs udm.yaml "$1" && roll udm; }
ue_with() { patch_file nextgsim-configs ue.yaml "$1" && roll ue; }
ue_pod() { "${K[@]}" get pods -l app.kubernetes.io/name=ue -o jsonpath='{range .items[*]}{.metadata.name} {.status.containerStatuses[0].restartCount}{end}'; }
ue_registered() {
  local node
  node="$("${K[@]}" exec deploy/ue -c ue -- nr-cli --dump 2>/dev/null | head -1 | tr -d '\r')"
  "${K[@]}" exec deploy/ue -c ue -- nr-cli "${node:-none}" --exec status 2>/dev/null | grep -qE '^rm-state: "?RM-REGISTERED"?'
}
rejections() { # the causes with which the first UE was rejected
  "${K[@]}" logs deploy/ue -c ue 2>/dev/null | sed -nE 's/.*Registration Reject: cause .*\(#([0-9]+)\).*/\1/p' | sort -un | xargs
}
rejected() { [[ -n "$(rejections)" ]]; }
case_key() {
  local cm pod early key='s|^( *key: ).*/curve25519-1\.key$|\1'
  for cm in nextgcore-configs/udm nextgsim-configs/ue; do
    "${K[@]}" get configmap "${cm%/*}" -o jsonpath="{.data.${cm#*/}\\.yaml}" >"${S}/${cm#*/}.yaml" || { seen="no ${cm#*/}.yaml"; return 1; }
  done
  sed -E "${key}\"${HN_PRIVATE}\"|" "${S}/udm.yaml" >"${S}/udm-right.yaml"
  sed -E "${key}\"$(printf '42%.0s' {1..32})\"|" "${S}/udm.yaml" >"${S}/udm-wrong.yaml"
  sed -E -e 's/^protection_scheme: .*/protection_scheme: 1/' -e 's/^home_network_public_key_id: .*/home_network_public_key_id: 1/' \
    -e "s/^home_network_public_key: .*/home_network_public_key: [$(sed -E 's/(..)/0x\1, /g; s/, $//' <<<"${HN_PUBLIC}")]/" \
    "${S}/ue.yaml" >"${S}/ue-profile-a.yaml"
  grep -q "${HN_PRIVATE}" "${S}/udm-right.yaml" && grep -q '^home_network_public_key: \[0x5a, ' "${S}/ue-profile-a.yaml" \
    || { seen="udm.yaml or ue.yaml has not the lines to change"; return 1; }
  trap 'key_restore || say "the UDM and the first UE have not their configuration back"' EXIT
  udm_with "${S}/udm-wrong.yaml" && ue_with "${S}/ue-profile-a.yaml" || { seen="the UDM or the first UE did not start"; return 1; }
  pod="$(ue_pod)"
  wait_for 180 rejected
  ue_registered && early=yes || early=no
  udm_with "${S}/udm-right.yaml" || { seen="the UDM did not start with the right key"; return 1; }
  wait_for 900 ue_registered && seen="registered" || seen="not registered"
  seen="wrong key: registered=${early} causes=$(rejections); right key: ${seen}"
  [[ "$(ue_pod)" == "${pod}" ]] || seen+=", started again"
  trap - EXIT
  key_restore || { seen+="; the UDM and the first UE have not their configuration back"; return 1; }
  [[ "${seen}" == "wrong key: registered=no causes=90; right key: registered" ]]
}
key_restore() { udm_with "${S}/udm.yaml" && ue_with "${S}/ue.yaml"; }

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
