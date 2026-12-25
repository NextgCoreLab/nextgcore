#!/usr/bin/env bash
# The run of verify-dccf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   registered  #2904, #2907  An ADRF and an AF find the DCCF at the NRF with the services
#                             they may use, under their standard names.
#   collect     #2897, #2898, Two consumers ask for the location of one UE and a third for
#               #2900, #2901  that of another: the DCCF finds the AMF, subscribes there once
#                             for each UE, and deletes both at the AMF when the consumers left.
#   refused     #2899, #2900  A source that is not registered and one the DCCF cannot collect
#                             from are refused, not answered 201.
#   ends        #3280, #2905  Two equal requests for one report have a subscription each at
#                             the AMF. An instruction to format the data is refused.
#   api         #3279         The two collections of TS 29.574, each with its own attributes:
#                             update and unsubscribe work there, the names of before do not.
#   shutdown    #2903         The DCCF gets a SIGTERM while it has a subscription at the AMF. It
#                             deletes that before it stops. Its container starts again.
#   consent     #2906         With dccf.user_consent.required, the location of a UE is refused
#                             with 403 without its consent, and collected with it. When the
#                             consent is taken back the subscription ends, here and at the AMF.
#                             The DCCF starts again before and after it.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. The requests are sent in the pod of the DCCF.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="registered collect refused ends api shutdown consent"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
API=/ndccf-datamanagement/v1
SUBSCRIPTIONS="${API}/data-subscriptions"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

in_pod() { "${K[@]}" exec deploy/dccf -c dccf -- curl -sS --max-time 20 "$@" </dev/null; }
# send METHOD PATH [BODY]: "<status> <location>".
send() {
  local body=()
  [[ $# -lt 3 ]] || body=(-H 'content-type: application/json' --data-raw "$3")
  in_pod --http2-prior-knowledge -o /dev/null -D - -X "$1" ${body[@]+"${body[@]}"} \
    "http://127.0.0.1:7777$2" 2>>"${S}/curl.err" | tr -d '\r' \
    | awk 'tolower($1) ~ /^http/ {s = $2} tolower($1) == "location:" {l = $2} END {print s, l}'
}
# subscription CONSUMER DATA [MORE]: the body of a data subscription.
subscription() {
  printf '{"dataNotifCorrId":"%s","dataNotifUri":"http://127.0.0.1:9/%s","dataSub":%s%s}' "$1" "$1" "$2" "${3:-}"
}
location_of() { printf '{"amfDataSub":{"eventList":[{"type":"LOCATION_REPORT"}],"supi":"%s"}}' "$1"; }
# logged TEXT: how many lines of the DCCF's log have it.
logged() { "${K[@]}" logs deploy/dccf -c dccf --tail=-1 2>/dev/null | grep -c -- "$1"; }

registered() { # the services an NF of each type is shown
  local type want got
  while read -r type want; do
    got="$(in_pod --http2 --cacert /etc/nextgcore/certs/ca.crt --cert /etc/nextgcore/certs/dccf.crt \
      --key /etc/nextgcore/certs/dccf.key -G --data-urlencode target-nf-type=DCCF \
      --data-urlencode "requester-nf-type=${type}" https://nrf:7777/nnrf-disc/v1/nf-instances \
      2>>"${S}/curl.err" | tee "${S}/registered-${type}.json" | python3 -c '
import json, sys
nfs = json.load(sys.stdin)["nfInstances"]
print(",".join(sorted(s["serviceName"] for nf in nfs for s in nf.get("nfServices", []))) or "-")' 2>/dev/null)"
    [[ "${got}" == "${want}" ]] || wrong+="; an ${type} sees '${got}', want '${want}'"
  done <<'WANT'
ADRF ndccf-contextmanagement,ndccf-datamanagement
AF ndccf-datamanagement
WANT
  seen="an ADRF finds both services and an AF data management"
}

collect() {
  local created reused deleted n=0 got uris=() supi uri
  created="$(logged 'created producer subscription on')"
  reused="$(logged 'reusing producer subscription on')"
  deleted="$(logged 'deleted producer subscription .*/namf-evts/v1/subscriptions/.* status=204')"
  for supi in imsi-999700000000001 imsi-999700000000001 imsi-999700000000002; do
    n=$((n + 1))
    got="$(send POST "${SUBSCRIPTIONS}" "$(subscription "c${n}" "$(location_of "${supi}")")")"
    [[ "${got}" == "201 "?* ]] && uris+=("${got#* }") || wrong+="; subscribe ${n} gave '${got}', want 201 and a Location"
  done
  created=$(($(logged 'created producer subscription on') - created))
  reused=$(($(logged 'reusing producer subscription on') - reused))
  [[ "${created} ${reused}" == "2 1" ]] || wrong+="; ${created} subscriptions at the AMF and ${reused} shared, want 2 and 1"
  for uri in ${uris[@]+"${uris[@]}"}; do
    got="$(send DELETE "${uri}")"
    [[ "${got}" == "204 " ]] || wrong+="; unsubscribe gave '${got}', want 204"
  done
  deleted=$(($(logged 'deleted producer subscription .*/namf-evts/v1/subscriptions/.* status=204') - deleted))
  [[ "${deleted}" == 2 ]] || wrong+="; ${deleted} deleted at the AMF, want 2"
  seen="3 consumers, 2 subscriptions at the AMF, both deleted"
}

refused() {
  local got
  got="$(send POST "${SUBSCRIPTIONS}" "$(subscription r1 "$(location_of imsi-999700000000001)" \
    ',"targetNfId":"00000000-0000-4000-8000-000000002899"')")"
  [[ "${got}" == "400 " ]] || wrong+="; an unknown AMF gave '${got}', want 400"
  got="$(send POST "${SUBSCRIPTIONS}" "$(subscription r2 '{"udmDataSub":{}}')")"
  [[ "${got}" == "501 " ]] || wrong+="; a UDM as the source gave '${got}', want 501"
  seen="an unknown AMF 400, a UDM 501"
}

ends() {
  local created n got uris=() uri one
  one='{"amfDataSub":{"eventList":[{"type":"LOCATION_REPORT"}],"supi":"imsi-999700000000003","options":{"trigger":"CONTINUOUS","maxReports":1}}}'
  created="$(logged 'created producer subscription on')"
  for n in 1 2; do
    got="$(send POST "${SUBSCRIPTIONS}" "$(subscription "e${n}" "${one}")")"
    [[ "${got}" == "201 "?* ]] && uris+=("${got#* }") || wrong+="; subscribe ${n} gave '${got}', want 201 and a Location"
  done
  created=$(($(logged 'created producer subscription on') - created))
  [[ "${created}" == 2 ]] || wrong+="; ${created} subscriptions at the AMF, want 2"
  for uri in ${uris[@]+"${uris[@]}"}; do send DELETE "${uri}" >/dev/null; done
  got="$(send POST "${SUBSCRIPTIONS}" "$(subscription e3 "$(location_of imsi-999700000000003)" ',"formatInstruct":{}')")"
  [[ "${got}" == "501 " ]] || wrong+="; formatInstruct gave '${got}', want 501"
  seen="2 subscriptions at the AMF for 2 single reports, formatInstruct 501"
}

api() {
  local got uri id data old
  data="$(subscription a1 "$(location_of imsi-999700000000004)")"
  got="$(send POST "${SUBSCRIPTIONS}" "${data}")"
  uri="${got#* }" id="${got##*/}"
  [[ "${got}" == "201 "*"${SUBSCRIPTIONS}/"?* ]] || wrong+="; subscribe gave '${got}', want 201 and a data subscription"
  got="$(send DELETE "${API}/analytics-subscriptions/${id}")"
  [[ "${got}" == "404 " ]] || wrong+="; it is also an analytics subscription: '${got}', want 404"
  got="$(send PUT "${uri}" "$(subscription a2 "$(location_of imsi-999700000000005)")")"
  [[ "${got}" == "200 " ]] || wrong+="; the update gave '${got}', want 200"
  got="$(send DELETE "${uri}")"
  [[ "${got}" == "204 " ]] || wrong+="; unsubscribe gave '${got}', want 204"
  got="$(send POST "${API}/analytics-subscriptions" "${data}")"
  [[ "${got}" == "400 " ]] || wrong+="; data in the analytics collection gave '${got}', want 400"
  old="${data/dataNotifCorrId/notifCorrId}"
  got="$(send POST "${SUBSCRIPTIONS}" "${old/dataNotifUri/notificURI}")"
  [[ "${got}" == "400 " ]] || wrong+="; the old attribute names gave '${got}', want 400"
  got="$(send POST "${API}/subscriptions" "${data}")"
  [[ "${got}" == "404 " ]] || wrong+="; the old path gave '${got}', want 404"
  seen="subscribe, update and unsubscribe in the data collection; old names 400, old path 404"
}

shutdown() {
  local got ended=0
  got="$(send POST "${SUBSCRIPTIONS}" "$(subscription s1 "$(location_of imsi-999700000000006)")")"
  [[ "${got}" == "201 "?* ]] || wrong+="; subscribe gave '${got}', want 201"
  "${K[@]}" exec deploy/dccf -c dccf -- sh -c 'kill -TERM 1' </dev/null >/dev/null 2>>"${S}/curl.err"
  for _ in $(seq 30); do
    "${K[@]}" logs deploy/dccf -c dccf --previous --tail=-1 >"${S}/dccf-before.log" 2>/dev/null
    ! grep -q 'DCCF shutdown complete' "${S}/dccf-before.log" || { ended=1; break; }
    sleep "${POLL_SECONDS:-2}"
  done
  [[ "${ended}" == 1 ]] || wrong+="; the DCCF did not stop"
  got="$(sed -n '/DCCF shutting down/,$p' "${S}/dccf-before.log" \
    | grep -c 'deleted producer subscription .*/namf-evts/v1/subscriptions/.* status=204')"
  # More than one when a case before it failed and left its own.
  [[ "${got}" -ge 1 ]] || wrong+="; nothing deleted at the AMF during the shutdown"
  "${K[@]}" rollout status deployment/dccf --timeout=120s >/dev/null || wrong+="; the DCCF is not ready again"
  seen="the subscription at the AMF is deleted before the DCCF stops"
}

# shellcheck disable=SC2016  # mongosh has the $ in single quotes
record() { # UPDATE: of the first UE in the database
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval \
    "print('matched ' + db.subscribers.updateOne({imsi: '999700000000001'}, $1).matchedCount)" </dev/null >"${S}/record.txt" 2>&1
  grep -q '^matched 1$' "${S}/record.txt"
}
# with_consent OP: add the config file to the command line of the DCCF, or remove it.
with_consent() {
  local at=/spec/template/spec/containers/0/args/0 patch
  patch="{\"op\":\"$1\",\"path\":\"${at}\",\"value\":\"--config=/etc/nextgcore/config/consent.yaml\"}"
  "${K[@]}" patch deployment/dccf --type=json -p "[${patch}]" >/dev/null 2>>"${S}/curl.err" \
    && "${K[@]}" rollout status deployment/dccf --timeout=120s >/dev/null && registered_at_nrf
}
# subscribe_until STATUS: ask for the location of the first UE, for two minutes at most: a
# consent that is not given is looked at again after a minute.
subscribe_until() {
  local got="" end=$(($(date +%s) + ${WAIT_SECONDS:-120}))
  while :; do
    got="$(send POST "${SUBSCRIPTIONS}" "$(subscription u1 "$(location_of imsi-999700000000001)" \
      ',"dataCollectPurposes":["ANALYTICS_GENERATION"]')")"
    [[ "${got%% *}" != "$1" && "$(date +%s)" -lt "${end}" ]] || break
    sleep "${POLL_SECONDS:-5}"
  done
  printf '%s' "${got}"
}

consent() {
  local got uri
  record '{$unset: {user_consent: 1}}' || { wrong+="; the database is not changed: $(tail -1 "${S}/record.txt")"; return; }
  if with_consent add; then
    got="$(subscribe_until 403)"
    [[ "${got}" == "403 " ]] || wrong+="; without a consent '${got}', want 403"
    [[ "$(logged 'created producer subscription on')" == 0 ]] || wrong+="; the AMF was asked without a consent"
    record "{\$set: {user_consent: {ANALYTICS: 'CONSENT_GIVEN'}}}" || wrong+="; the consent is not in the database"
    got="$(subscribe_until 201)" uri="${got#* }"
    [[ "${got}" == "201 "?* ]] || wrong+="; with a consent '${got}', want 201"
    sleep "${SETTLE_SECONDS:-10}" # until the UDR tells the UDM of changes
    record "{\$set: {user_consent: {ANALYTICS: 'CONSENT_NOT_GIVEN'}}}" || wrong+="; the consent is not taken back"
    for _ in $(seq 30); do
      got="$(logged 'deleted producer subscription .*/namf-evts/v1/subscriptions/.* status=204')"
      [[ "${got}" == 0 ]] || break
      sleep "${POLL_SECONDS:-2}"
    done
    [[ "${got}" == 1 ]] || wrong+="; ${got} deleted at the AMF after the consent was taken back, want 1"
    got="$(send DELETE "${uri}")"
    [[ "${got}" == "404 " ]] || wrong+="; the subscription is still there: '${got}', want 404"
    "${K[@]}" logs deploy/dccf -c dccf >"${S}/dccf-consent.log" 2>/dev/null
  else
    wrong+="; the DCCF does not start with consent required"
  fi
  with_consent remove || wrong+="; the DCCF is not as before again"
  record '{$unset: {user_consent: 1}}' || wrong+="; the consent is not removed"
  seen="403 without the consent, collected with it, ended when it was taken back"
}

registered_at_nrf() { # The DCCF registers after it listens.
  for _ in $(seq 30); do
    [[ "$(logged 'DCCF registered with NRF successfully')" == 0 ]] || return 0
    sleep "${POLL_SECONDS:-2}"
  done
  return 1
}

"${K[@]}" rollout status deployment/dccf --timeout=180s >/dev/null || die "dccf did not become ready"
registered_at_nrf || say "the DCCF did not register at the NRF"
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
"${K[@]}" logs deploy/dccf -c dccf >"${S}/dccf.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
