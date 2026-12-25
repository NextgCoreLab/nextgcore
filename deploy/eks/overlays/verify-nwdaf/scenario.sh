#!/usr/bin/env bash
# The run of verify-nwdaf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   statistics  #2887, #2888  The load of the AMF in a past period in which it did not change
#                             is the one that held. No confidence, no CPU usage.
#   prediction  #2886         For a period in the future the answer has a confidence. A day
#                             ahead is further than the NWDAF has seen: 204.
#   thresholds  #2888         A threshold on the CPU usage, which is not collected, is
#                             reported as failed in the answer to the subscription.
#   reporting   #2880 to #2882  A subscription without a method and a threshold gets 400. The
#                             answer to one with a method, a period and an end has them.
#   scope       #2883 #2885 #2892  The answer has the NF set, the slice and the offset asked
#                             for. A period from the past into the future gets 400.
#   immediate   #2884         With immRep the answer to the subscription has the load.
#   status      #2889         The NWDAF tells the NRF that it is undiscoverable; its next
#                             heartbeat makes it registered again. The analytics of the NWDAF
#                             itself have a share of time for both.
#   consent     #2893         Without the consent of the first UE its location is refused with
#                             403. With it, the location is served after the UE registered
#                             again. When it is taken back, 403 within a minute, and with a
#                             new consent the history is empty: 204. Up to 10 minutes: an
#                             answer without a consent is used for a minute.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. The requests are sent in the pod of the NWDAF.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="statistics prediction thresholds reporting scope immediate status consent"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
BASE=http://127.0.0.1:7777
# --nf-instance-id in nwdaf.yaml
NWDAF_ID=6b1d7e3c-0000-4000-8000-00000000fdaf
SUBSCRIPTIONS=/nnwdaf-eventssubscription/v1/subscriptions
SUPI=imsi-999700000000001
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

# send CURL-ARGS...: the body, then the status on a line of its own.
send() {
  "${K[@]}" exec deploy/nwdaf -c nwdaf -- curl -sS --max-time 20 --http2-prior-knowledge \
    -w '\n%{http_code}\n' "$@" </dev/null 2>>"${S}/curl.err"
}
# load OFFSET: "<status> <attributes>" of the AMF's load for that period (ana-req.offsetPeriod).
load() {
  send -G "${BASE}/nnwdaf-analyticsinfo/v1/analytics" --data-urlencode event-id=NF_LOAD \
    --data-urlencode 'event-filter={"nfTypes":["AMF"]}' \
    --data-urlencode "ana-req={\"offsetPeriod\":$1}" | tee "${S}/load$1.txt" | python3 -c '
import json, sys
body, status = sys.stdin.read().rstrip("\n").rsplit("\n", 1)
infos = json.loads(body)["nfLoadLevelInfos"] if status == "200" else []
names = sorted(set(infos[0]) & {"confidence", "nfCpuUsage", "nfLoadLevelAverage"}) if infos else []
print(status, ",".join(names))' 2>/dev/null
}
# load_when_seen OFFSET: load, once the NWDAF has seen the AMF long enough for an answer.
load_when_seen() {
  local got=""
  for _ in $(seq 40); do
    got="$(load "$1")"
    [[ "${got}" != 200* ]] || break
    sleep "${POLL_SECONDS:-5}"
  done
  printf '%s' "${got}"
}

statistics() {
  local got
  # The NWDAF has seen the AMF for a minute then, so nothing new comes in the 10 s asked for
  # unless the load of the AMF changes.
  load_when_seen 60 >/dev/null
  got="$(load -10)"
  [[ "${got}" == "200 nfLoadLevelAverage" ]] || wrong+="; the last 10 s gave '${got}', want 200 and the load only"
  seen="the load alone"
}

prediction() {
  local got
  got="$(load_when_seen 60)"
  [[ "${got}" == "200 confidence,nfLoadLevelAverage" ]] || wrong+="; the next minute gave '${got}', want 200, a load and a confidence"
  got="$(load 86400)"
  [[ "${got}" == "204 " ]] || wrong+="; the next day gave '${got}', want 204"
  seen="the next minute with a confidence, the next day 204"
}

thresholds() {
  local got id
  got="$(send -X POST -H 'content-type: application/json' "${BASE}${SUBSCRIPTIONS}" --data-raw \
    '{"notificationURI":"http://127.0.0.1:9/n","eventSubscriptions":[{"event":"NF_LOAD","notificationMethod":"THRESHOLD","nfLoadLvlThds":[{"nfCpuUsage":50}]}]}' \
    | tee "${S}/subscription.txt" | python3 -c '
import json, sys
body, status = sys.stdin.read().rstrip("\n").rsplit("\n", 1)
sub = json.loads(body)
failed = ",".join(f["event"] for f in sub.get("failEventReports", [])) or "-"
print(status, failed, sub["subscriptionId"])' 2>/dev/null)"
  id="${got##* }"
  [[ "${got% *}" == "201 NF_LOAD" ]] || wrong+="; the subscription gave '${got% *}', want 201 with NF_LOAD failed"
  [[ -z "${id}" ]] || send -X DELETE "${BASE}${SUBSCRIPTIONS}/${id}" >/dev/null
  seen="NF_LOAD is reported as failed"
}

# subscribe EVENT EVT_REQ: the status, and evtReq of the answer or the cause.
subscribe() {
  send -X POST -H 'content-type: application/json' "${BASE}${SUBSCRIPTIONS}" --data-raw \
    "{\"notificationURI\":\"http://127.0.0.1:9/n\",\"eventSubscriptions\":[$1],\"evtReq\":$2}" \
    | python3 -c '
import json, sys
body, status = sys.stdin.read().rstrip("\n").rsplit("\n", 1)
sub = json.loads(body)
print(status, sub.get("cause") or json.dumps(sub.get("evtReq"), sort_keys=True), sub.get("subscriptionId", "-"))' 2>/dev/null
}

reporting() {
  local got id req='{"monDur": "2050-01-01T00:00:00Z", "notifMethod": "PERIODIC", "repPeriod": 2}'
  got="$(subscribe '{"event":"NF_LOAD"}' '{}')"
  [[ "${got% *}" == "400 MANDATORY_IE_MISSING" ]] || wrong+="; no threshold and no method gave '${got% *}', want 400"
  got="$(subscribe '{"event":"NF_LOAD"}' "${req}")"
  id="${got##* }"
  [[ "${got% *}" == "201 ${req}" ]] || wrong+="; a period of 2 s gave '${got% *}', want 201 with the same evtReq"
  [[ -z "${id}" || "${id}" == - ]] || send -X DELETE "${BASE}${SUBSCRIPTIONS}/${id}" >/dev/null
  seen="a threshold is asked for, and evtReq is in the answer"
}

scope() {
  local got id out="${S}/scope.txt" req='{"notifMethod": "PERIODIC", "repPeriod": 60}'
  got="$(subscribe '{"event":"NF_LOAD","extraReportReq":{"startTs":"2020-01-01T00:00:00Z","endTs":"2050-01-01T00:00:00Z"}}' "${req}")"
  [[ "${got% *}" == "400 BOTH_STAT_PRED_NOT_ALLOWED" ]] || wrong+="; a period over the present gave '${got% *}', want 400"
  send -X POST -H 'content-type: application/json' "${BASE}${SUBSCRIPTIONS}" --data-raw \
    "{\"notificationURI\":\"http://127.0.0.1:9/n\",\"evtReq\":${req},\"eventSubscriptions\":[{\"event\":\"NF_LOAD\",\"nfSetIds\":[\"none\"],\"snssais\":[{\"sst\":1,\"sd\":\"00000a\"}],\"extraReportReq\":{\"offsetPeriod\":-60}}]}" >"${out}"
  got="$(python3 - "${out}" <<'PY' 2>/dev/null
import json, sys
body, status = open(sys.argv[1]).read().rstrip("\n").rsplit("\n", 1)
sub = json.loads(body)
e = sub["eventSubscriptions"][0]
print(status, json.dumps([e.get("nfSetIds"), e.get("snssais"), e.get("extraReportReq")]).replace(" ", ""), sub["subscriptionId"])
PY
)"
  id="${got##* }"
  [[ "${got% *}" == '201 [["none"],[{"sst":1,"sd":"00000a"}],{"offsetPeriod":-60}]' || "${got% *}" == '201 [["none"],[{"sd":"00000a","sst":1}],{"offsetPeriod":-60}]' ]] \
    || wrong+="; the subscription gave '${got% *}', want 201 with the set, the slice and the offset"
  [[ -z "${id}" ]] || send -X DELETE "${BASE}${SUBSCRIPTIONS}/${id}" >/dev/null
  seen="the answer has the set, the slice and the offset; a mixed period is refused"
}

immediate() {
  local got id
  got="$(send -X POST -H 'content-type: application/json' "${BASE}${SUBSCRIPTIONS}" --data-raw \
    '{"notificationURI":"http://127.0.0.1:9/n","eventSubscriptions":[{"event":"NF_LOAD","nfTypes":["AMF"]}],"evtReq":{"notifMethod":"PERIODIC","repPeriod":600,"immRep":true}}' \
    | tee "${S}/immediate.txt" | python3 -c '
import json, sys
body, status = sys.stdin.read().rstrip("\n").rsplit("\n", 1)
sub = json.loads(body)
reports = [len(n.get("nfLoadLevelInfos", [])) > 0 for n in sub.get("eventNotifications", [])]
print(status, reports, sub["subscriptionId"])' 2>/dev/null)"
  id="${got##* }"
  [[ "${got% *}" == "201 [True]" ]] || wrong+="; the subscription gave '${got% *}', want 201 with one report of the load"
  [[ -z "${id}" ]] || send -X DELETE "${BASE}${SUBSCRIPTIONS}/${id}" >/dev/null
  seen="the answer has the load of the AMF"
}

status() {
  local got="" want="statusRegistered,statusUndiscoverable"
  # Again when a heartbeat came in the same second, or the NWDAF was not registered yet.
  for _ in $(seq 10); do
    "${K[@]}" exec deploy/nwdaf -c nwdaf -- curl -sS --max-time 20 --http2 -o /dev/null -X PATCH \
      --cacert /etc/nextgcore/certs/ca.crt --cert /etc/nextgcore/certs/nwdaf.crt \
      --key /etc/nextgcore/certs/nwdaf.key -H 'content-type: application/json-patch+json' --data-raw \
      '[{"op":"replace","path":"/nfStatus","value":"UNDISCOVERABLE"},{"op":"add","path":"/load","value":1}]' \
      "https://nrf:7777/nnrf-nfm/v1/nf-instances/${NWDAF_ID}" </dev/null 2>>"${S}/curl.err"
    sleep "${POLL_SECONDS:-3}"
    got="$(send -G "${BASE}/nnwdaf-analyticsinfo/v1/analytics" --data-urlencode event-id=NF_LOAD \
      --data-urlencode "event-filter={\"nfInstanceIds\":[\"${NWDAF_ID}\"]}" | tee "${S}/status.txt" | python3 -c '
import json, sys
body, status = sys.stdin.read().rstrip("\n").rsplit("\n", 1)
shares = json.loads(body)["nfLoadLevelInfos"][0]["nfStatus"] if status == "200" else {}
print(",".join(sorted(shares)) if sum(shares.values()) <= 100 else "more than 100 %")' 2>/dev/null)"
    [[ "${got}" != "${want}" ]] || break
  done
  [[ "${got}" == "${want}" ]] || wrong+="; the status is '${got}', want ${want}"
  seen="a share of time registered and one undiscoverable"
}

# location: of the first UE, "<status> <the cells or the cause>".
location() {
  send -G "${BASE}/nnwdaf-analyticsinfo/v1/analytics" --data-urlencode event-id=UE_MOBILITY \
    --data-urlencode "tgt-ue={\"supis\":[\"${SUPI}\"]}" | tee "${S}/location.txt" | python3 -c '
import json, sys
body, status = sys.stdin.read().rstrip("\n").rsplit("\n", 1)
d = json.loads(body) if body.strip() else {}
cells = {i["loc"]["nrLocation"]["ncgi"]["nrCellId"] for m in d.get("ueMobs", []) for i in m["locInfos"]}
print(status, d.get("cause") or ",".join(sorted(cells)) or "-")' 2>/dev/null
}
# location_is WANT: location, once it is WANT, for two minutes at most.
location_is() {
  local got="" end=$(($(date +%s) + ${WAIT_SECONDS:-120}))
  while :; do
    got="$(location)"
    # shellcheck disable=SC2053  # WANT is a pattern
    [[ "${got}" != $1 && "$(date +%s)" -lt "${end}" ]] || break
    sleep "${POLL_SECONDS:-5}"
  done
  printf '%s' "${got}"
}
record() { # UPDATE: of the first UE in the database
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval \
    "print('matched ' + db.subscribers.updateOne({imsi: '${SUPI#imsi-}'}, $1).matchedCount)" </dev/null >"${S}/record.txt" 2>&1
  grep -q '^matched 1$' "${S}/record.txt"
}

consent() {
  local got refused="403 USER_CONSENT_NOT_GRANTED"
  record '{$unset: {user_consent: 1}}' || { wrong+="; the database is not changed: $(tail -1 "${S}/record.txt")"; return; }
  got="$(location_is "${refused}")"
  [[ "${got}" == "${refused}" ]] || wrong+="; without a consent '${got}', want ${refused}"
  record "{\$set: {user_consent: {ANALYTICS: 'CONSENT_GIVEN'}}}" || wrong+="; the consent is not in the database"
  got="$(location_is '20*')"
  [[ "${got}" == 20* ]] || wrong+="; with a consent '${got}', want 204 until the UE is seen"
  "${K[@]}" rollout restart deployment/ue >/dev/null && "${K[@]}" rollout status deployment/ue --timeout=180s >/dev/null \
    || wrong+="; the UE did not start again"
  got="$(location_is '200 0*')"
  [[ "${got}" == "200 0"* ]] || wrong+="; the UE registered with a consent, and its location is '${got}', want 200 and a cell"
  sleep "${SETTLE_SECONDS:-10}" # until the UDR tells the UDM of changes
  record "{\$set: {user_consent: {ANALYTICS: 'CONSENT_NOT_GIVEN'}}}" || wrong+="; the consent is not taken back"
  got="$(location_is "${refused}")"
  [[ "${got}" == "${refused}" ]] || wrong+="; after the consent was taken back '${got}', want ${refused}"
  record "{\$set: {user_consent: {ANALYTICS: 'CONSENT_GIVEN'}}}" || wrong+="; the consent is not given again"
  got="$(location_is '20*')"
  [[ "${got}" == "204 -" ]] || wrong+="; given again '${got}', want 204: the history is gone"
  record '{$unset: {user_consent: 1}}' || wrong+="; the consent is not removed"
  seen="the location with the consent only, and no history after it was taken back"
}

"${K[@]}" rollout status deployment/nwdaf --timeout=180s >/dev/null || die "nwdaf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" seen=""
  "${c}"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${seen}"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/nwdaf -c nwdaf >"${S}/nwdaf.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
