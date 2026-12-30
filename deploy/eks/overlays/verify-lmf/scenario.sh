#!/usr/bin/env bash
# The run of verify-lmf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   cell      #3085, #3089,  A UE without LPP, in a network without NRPPa measurements, is at
#             #3090, #3093   its serving cell: the radius is the uncertainty. An ASSURED
#                            request for 50 m fails. A UE that must not notice, in an unknown
#                            cell, is 403.
#   periodic  #3088          A periodic request for a UE that no AMF has is answered 504, and
#                            nothing of it is left to cancel.
#   transfer  #3086          A transferred request that cannot go on here is refused.
#   refused   #3094, #3095   What the LMF does not have is 501: a user plane connection, its
#                            status, and data for AI/ML positioning.
#   event     #3098, #3386   The AMF is asked for the area event of an idle UE: 204 at once. The
#             nextgsim#974   UE is paged and takes the request, and the LMF gets its reports. After
#                            a cancellation at the AMF the UE stops.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. The requests are sent in the pod of the LMF, those of `event` in the
# pod of the AMF. The notifications of the LMF go to a port that nobody serves.
# Captures under $OUT/scenario/.
set -uo pipefail
set +B # bash 3.2 expands the braces of a JSON body inside "$(...)"
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="cell periodic transfer refused event"
POLL="${VERIFY_POLL:-3}"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
CALLBACK=http://127.0.0.1:9/gmlc
# shellcheck source=deploy/eks/lib/own-sbi.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/own-sbi.sh"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

# ask OPERATION BODY [SERVICE]: "<status> <cause, or method and uncertainty of the position>".
ask() {
  "${K[@]}" exec deploy/lmf -c lmf -- curl -sS --max-time 60 --http2-prior-knowledge \
    -w '\n%{http_code}\n' -X POST -H 'content-type: application/json' --data-raw "$2" \
    "http://127.0.0.1:7777/${3:-nlmf-loc}/v1/$1" </dev/null 2>>"${S}/curl.err" \
    | tee -a "${S}/answers.txt" | python3 -c '
import json, sys
body, status = sys.stdin.read().rstrip("\n").rsplit("\n", 1)
b = json.loads(body) if body.strip() else {}
methods = [p["method"] for p in b.get("positioningDataList", [])]
print(status, b.get("cause") or " ".join(methods + [str(b["locationEstimate"]["uncertainty"])] if methods else []))' 2>/dev/null
}
# want GOT EXPECTED WHAT
want() { [[ "$1" == "$2" ]] || wrong+="; $3 gave '$1', want '$2'"; }
# located CELL MORE: DetermineLocation of a UE without LPP that CELL serves.
located() {
  ask determine-location "{\"supi\":\"imsi-999700000003085\",\"ncgi\":{\"plmnId\":{\"mcc\":\"999\",\"mnc\":\"70\"},\"nrCellId\":\"$1\"},\"supportedGADShapes\":[\"POINT_UNCERTAINTY_CIRCLE\"]$2}"
}

cell() {
  local no_lpp=',"ueLcsCap":{"lppSupport":false}'
  want "$(located 000003085 "${no_lpp}")" "200 CELLID 800.0" "a UE without LPP"
  want "$(located 000003085 "${no_lpp},\"locationQoS\":{\"hAccuracy\":50,\"lcsQosClass\":\"ASSURED\"}")" \
    "500 POSITIONING_FAILED" "ASSURED 50 m"
  want "$(located 000003086 ',"ueUnawareInd":true')" "403 PAGING_NOT_ALLOWED" "a UE that must not notice"
  seen="the serving cell with its radius, ASSURED 50 m refused, an unnoticed UE elsewhere 403"
}

periodic() {
  local reference=3088
  want "$(ask determine-location "{\"supi\":\"imsi-999700000003088\",\"ldrType\":\"PERIODIC\",\"ldrReference\":\"${reference}\",\"hgmlcCallBackURI\":\"${CALLBACK}\",\"periodicEventInfo\":{\"reportingAmount\":5,\"reportingInterval\":60}}")" \
    "504 UNREACHABLE_USER" "a UE that no AMF has"
  want "$(ask cancel-location "{\"hgmlcCallBackURI\":\"${CALLBACK}\",\"ldrReference\":\"${reference}\"}")" \
    "403 LOCATION_SESSION_UNKNOWN" "its cancel"
  seen="504 for an unknown UE, and nothing left to cancel"
}

transfer() {
  local context
  context="{\"amfId\":\"6b1d7e3c-0000-4000-8000-0000000000af\",\"supi\":\"imsi-999700000003086\",\"ldrReference\":\"3086\",\"hgmlcCallBackURI\":\"${CALLBACK}\",\"eventReportMessage\":{\"eventClass\":\"SUPPLEMENTARY_SERVICES\",\"eventContent\":{}}"
  want "$(ask location-context-transfer "${context},\"ldrType\":\"ENTERING_INTO_AREA\"}")" \
    "403 LOCATION_TRANSFER_NOT_SUPPORTED" "an area request"
  want "$(ask location-context-transfer "${context},\"ldrType\":\"PERIODIC\"}")" \
    "400 MANDATORY_IE_MISSING" "a periodic one without its period"
  seen="an area request 403, a periodic one without its period 400"
}

refused() {
  local up='{"upNotifyCallBackUri":"http://127.0.0.1:9/up","notifCorrelationId":"n","supi":"imsi-999700000003094"}'
  want "$(ask configure-up "${up}")" "501 " "configure-up"
  want "$(ask up-subscriptions "${up}")" "501 UNSUPPORTED_EVENT_TYPE" "up-subscriptions"
  want "$(ask subscriptions '{"notificationUri":"http://127.0.0.1:9/x","notifyCorrelationId":"c","aoi":{"praId":"1"}}' nlmf-dataexposure)" \
    "501 " "a data exposure subscription"
  seen="user plane connection, its status and data exposure 501"
}

wait_for() { # SECS CMD...: until CMD succeeds
  local end=$(($(date +%s) + $1)); shift
  until "$@"; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}
# namf OPERATION BODY: the answer of Namf_Location for the first UE, and its status.
namf() {
  own_sbi amf "namf-loc/v1/imsi-999700000000001/$1" -S --max-time 40 -w ' %{http_code}' \
    -X POST -H 'content-type: application/json' --data-raw "$2" </dev/null 2>>"${S}/curl.err" \
    | tee -a "${S}/answers.txt"
}
is_idle() { # the AMF knows the cell of an idle UE only as the last one, without the access
  local last
  last="$(namf provide-loc-info '{}')"
  [[ "${last}" == *currentLoc* && "${last}" != *ratType* ]]
}
release_ue() { # at the gNB, which has one UE
  local id node
  gnb_cli() { "${K[@]}" exec deploy/gnb -c gnb -- /tmp/nr-cli "$@" 2>&1; }
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/ue -c ue -- sh -c 'cat "$(command -v nr-cli)"' 2>/dev/null \
    | "${K[@]}" exec -i deploy/gnb -c gnb -- sh -c 'cat >/tmp/nr-cli && chmod +x /tmp/nr-cli' || return 1
  node="$(gnb_cli --dump | head -1 | tr -d '\r')"
  gnb_cli "${node:-none}" --exec ue-list >"${S}/ue-list.txt"
  id="$(awk '$1 == "-" {sub(/^ *- */, "")} $1 == "ue_id:" {print $2; exit}' "${S}/ue-list.txt")"
  [[ "${id}" =~ ^[0-9]+$ ]] || return 1
  gnb_cli "${node}" --exec "ue-release ${id}" >"${S}/ue-release.txt"
  wait_for 30 is_idle
}

event() {
  local key reference sent before
  # A reference of its own, because the logs may be those of an earlier run too.
  reference="$(printf '%08x' "$(date +%s)")"
  key="\"ldrReference\":\"${reference}\",\"hgmlcCallBackURI\":\"${CALLBACK}\""
  reports() { "${K[@]}" logs deploy/lmf -c lmf 2>/dev/null | grep -cF "LDR [${reference}]: BEING_INSIDE_AREA_EVENT"; }
  reported() { (($(reports) >= 2)); }
  stopped() { (($("${K[@]}" logs deploy/ue -c ue 2>/dev/null | grep -c 'LCS: the network cancelled a location request') > before)); }
  before="$("${K[@]}" logs deploy/ue -c ue 2>/dev/null | grep -c 'LCS: the network cancelled a location request')"
  release_ue || { wrong="; the UE is not idle"; return; }
  want "$(namf provide-pos-info "{\"lcsClientType\":\"VALUE_ADDED_SERVICES\",\"lcsLocation\":\"DEFERRED_LOCATION\",\"ldrType\":\"BEING_INSIDE_AREA\",${key},\"areaEventInfo\":{\"areaDefinition\":[{\"areaType\":\"5GS_TRACKING_AREA_IDENTITY\",\"tai\":{\"plmnId\":{\"mcc\":\"999\",\"mnc\":\"70\"},\"tac\":\"000001\"}}],\"occurrenceInfo\":\"MULTIPLE_TIME_EVENT\",\"minimumInterval\":5,\"reportingDuration\":600,\"reportingLocationReq\":false}}")" \
    " 204" "the request for an idle UE"
  wait_for 90 reported || wrong+="; $(reports) reports within 90 s, want 2"
  want "$(namf cancel-pos-info "{\"supi\":\"imsi-999700000000001\",${key},\"servingLMFIdentification\":\"6b1d7e3c-0000-4000-8000-0000000001f0\"}")" \
    " 204" "the cancellation"
  wait_for 40 stopped || wrong+="; the UE was not told of the cancellation"
  sent="$(reports)"
  sleep "$((POLL * 4))"
  want "$(reports)" "${sent}" "the reports after the cancellation"
  "${K[@]}" logs deploy/ue -c ue >"${S}/ue.log" 2>/dev/null
  seen="the idle UE took the request, sent ${sent} reports and stopped when it was cancelled"
}

"${K[@]}" rollout status deployment/lmf --timeout=180s >/dev/null || die "lmf did not become ready"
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
"${K[@]}" logs deploy/lmf -c lmf >"${S}/lmf.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
