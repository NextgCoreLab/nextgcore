#!/usr/bin/env bash
# The run of verify-pin, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   join      #3138  A UE that the PIN does not allow is refused, one that it allows joins.
#   gateway   #3134  Two PINs share a gateway. When it is removed, neither names it, and the
#                    next gateway of the second PIN is its default.
#   silent    #3135  A PEMC without a heartbeat is not available, and the second one takes
#                    over. A plain element without a heartbeat stays as it is.
#   expiry    #3136  At its expiration time a PIN that is still valid is not active. It is
#                    activated again with a new expiration time. One without is deleted.
#   handover  #3368  The PEMC gives its role to a plain element that can take it. One that
#                    cannot is refused, and so is a UE that does not manage the PIN.
#   update    #3372  A gateway changes its address and keeps its role; another UE gets 403.
#   server    #3373  An application server registers, and the owner of a PIN finds it by its
#                    service. Another identity is refused, and it is gone at its time.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. The requests are sent in the pod of the PIN server.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="join gateway silent expiry handover update server"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
WAIT="${VERIFY_WAIT_S:-15}"
# A run's own owners: a PIN of an earlier run counts for its owner.
RUN="${VERIFY_RUN:-$(date +%s)}"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

# ask CALLER METHOD PATH BODY: the status, then the body.
ask() {
  "${K[@]}" exec deploy/pin -c pin -- curl -sS --max-time 20 --http2-prior-knowledge \
    -w '\n%{http_code}\n' -X "$2" -H "x-caller-supi: $1" -H 'content-type: application/json' \
    --data-raw "$4" "http://127.0.0.1:7777/pinapp/v1/$3" </dev/null 2>>"${S}/curl.err" \
    | tee -a "${S}/answers.txt" | python3 -c '
import sys
body, status = sys.stdin.read().rstrip("\n").rsplit("\n", 1)
print(status, body)' 2>/dev/null
}
# field NAME: that member of the body in an answer of ask; - for null or none.
field() {
  python3 -c '
import json, sys
body = sys.stdin.read().partition(" ")[2].strip()
v = json.loads(body or "{}").get(sys.argv[1])
print("-" if v is None else str(v).lower() if isinstance(v, bool) else v)' "$1" 2>/dev/null
}
want() { [[ "$1" == "$2" ]] || wrong+="; $3 gave '$1', want '$2'"; }
pin() { ask "$1" POST pins "{\"ueId\":\"$1\",\"securityCredentials\":\"verify\"$2}" | field pinId; }
# element CALLER PIN TYPE [CAPABILITY]
element() {
  ask "$1" POST "pins/$2/elements" "{\"elementType\":\"$3\",\"ueIdentifier\":\"$1\",\"securityCredentials\":\"verify\",\"capabilities\":[\"${4:-}\"],\"pineAddress\":\"192.0.2.7\",\"port\":7000}"
}
of_pin() { ask "$1" GET "pins/$2" '{}' | field "$3"; }

join() {
  local owner="verify-${RUN}-join" p a
  p="$(pin "${owner}" ',"allowedUeIds":["verify-friend"]')"
  a="$(element verify-stranger "${p}" ELEMENT)"
  want "${a%% *} $(field cause <<<"${a}")" "403 ELEMENT_NOT_ALLOWED" "a stranger"
  a="$(element verify-friend "${p}" ELEMENT)"
  want "${a%% *}" 201 "a UE that the PIN allows"
  seen="a stranger 403, a UE that the PIN allows 201"
}

gateway() {
  local owner="verify-${RUN}-gateway" one two shared next
  one="$(pin "${owner}" '')"
  shared="$(element "${owner}" "${one}" GATEWAY | field elementId)"
  two="$(pin "${owner}" '')"
  want "$(of_pin "${owner}" "${two}" defaultPegcId)" "${shared}" "the second PIN"
  ask "${owner}" DELETE "pins/${one}/elements/${shared}" '{}' >/dev/null
  want "$(of_pin "${owner}" "${one}" defaultPegcId)" - "the first PIN after the removal"
  want "$(of_pin "${owner}" "${two}" defaultPegcId)" - "the second PIN after the removal"
  next="$(element "${owner}" "${two}" GATEWAY | field elementId)"
  want "$(of_pin "${owner}" "${two}" defaultPegcId)" "${next}" "the second PIN with its own gateway"
  seen="a removed gateway is the default of no PIN, the next one is"
}

silent() {
  local owner="verify-${RUN}-silent" p sensor first second i
  p="$(pin "${owner}" '')"
  sensor="$(element "${owner}" "${p}" ELEMENT | field elementId)"
  first="$(element "${owner}" "${p}" MANAGEMENT | field elementId)"
  second="$(element "${owner}" "${p}" MANAGEMENT | field elementId)"
  want "$(of_pin "${owner}" "${p}" primaryPemcId)" "${first}" "the primary PEMC"
  for ((i = 0; i < WAIT; i++)); do
    ask "${owner}" PUT "pins/${p}/elements/${second}/heartbeat" '{}' >/dev/null
    [[ "$(of_pin "${owner}" "${p}" primaryPemcId)" == "${first}" ]] || break
    sleep 1
  done
  want "$(of_pin "${owner}" "${p}" primaryPemcId)" "${second}" "the primary PEMC after the silence"
  want "$(ask "${owner}" GET "pins/${p}/elements/${first}" '{}' | field available)" false "the silent PEMC"
  want "$(ask "${owner}" GET "pins/${p}/elements/${sensor}" '{}' | field available)" true "the silent element"
  seen="the silent PEMC is not available and the second one took over, the element stays"
}

expiry() {
  local owner="verify-${RUN}-expiry" kept gone at i a
  kept="$(pin "${owner}" ',"validityDuration":3600')"
  gone="$(pin "${owner}" '')"
  at=$(($("${K[@]}" exec deploy/pin -c pin -- date +%s </dev/null) + 8))
  for i in "${kept}" "${gone}"; do
    a="$(ask "${owner}" PATCH "pins/${i}" "{\"expirationTime\":${at}}")"
    want "$(field expirationTime <<<"${a}")" "${at}" "the new expiration time"
  done
  for ((i = 0; i < WAIT; i++)); do
    [[ "$(of_pin "${owner}" "${kept}" active)" == true ]] || break
    sleep 1
  done
  want "$(of_pin "${owner}" "${kept}" active)" false "the valid PIN after its time"
  a="$(ask "${owner}" GET "pins/${gone}" '{}')"
  want "${a%% *}" 404 "the other PIN after its time"
  a="$(element "${owner}" "${kept}" ELEMENT)"
  want "${a%% *}" 409 "an element for the PIN that is not active"
  a="$(ask "${owner}" PATCH "pins/${kept}" '{"active":true}')"
  want "${a%% *} $(field active <<<"${a}")" "200 true" "the activation"
  (($(field expirationTime <<<"${a}") > at)) || wrong+="; the activated PIN has no new time"
  seen="a valid PIN is not active after its time and is activated again, another one is deleted"
}

handover() {
  local owner="verify-${RUN}-handover" p first able plain a
  p="$(pin "${owner}" ',"allowedUeIds":["verify-friend"]')"
  first="$(element "${owner}" "${p}" MANAGEMENT | field elementId)"
  able="$(element verify-friend "${p}" ELEMENT PEMC | field elementId)"
  plain="$(element "${owner}" "${p}" ELEMENT | field elementId)"
  # give CALLER REQUESTER SUCCESSOR
  give() {
    ask "$1" POST "pins/${p}/configuration" "{\"requesterPineId\":\"$2\",\"authorizationType\":\"PEMC_ROLE_CHANGE\",\"predecessorPineId\":\"${first}\",\"successorPineId\":\"$3\"}"
  }
  a="$(give verify-friend "${able}" "${able}")"
  want "${a%% *}" 403 "a UE that takes the role itself"
  a="$(give "${owner}" "${first}" "${plain}")"
  want "${a%% *} $(field cause <<<"${a}")" "409 NO_SUCCESSOR" "an element that cannot manage"
  want "$(of_pin "${owner}" "${p}" primaryPemcId)" "${first}" "the primary PEMC after the refusals"
  a="$(give "${owner}" "${first}" "${able}")"
  want "${a%% *} $(field successorPineId <<<"${a}")" "200 ${able}" "the hand-over"
  want "$(of_pin "${owner}" "${p}" primaryPemcId)" "${able}" "the primary PEMC after the hand-over"
  seen="a plain element that can manage the PIN is its PEMC on request, others are refused"
}

update() {
  local owner="verify-${RUN}-update" p gate a
  p="$(pin "${owner}" ',"allowedUeIds":["verify-friend"]')"
  gate="$(element "${owner}" "${p}" GATEWAY | field elementId)"
  a="$(ask verify-friend PATCH "pins/${p}/elements/${gate}" '{"port":5999}')"
  want "${a%% *} $(field cause <<<"${a}")" "403 PEMC_REQUIRES_OWNER" "an update by another UE"
  a="$(ask "${owner}" PATCH "pins/${p}/elements/${gate}" '{"pineAddress":"192.0.2.99","port":5998}')"
  want "${a%% *}" 200 "the update"
  a="$(ask "${owner}" GET "pins/${p}/elements/${gate}" '{}')"
  want "$(field pineAddress <<<"${a}") $(field port <<<"${a}")" "192.0.2.99 5998" "the address after it"
  want "$(of_pin "${owner}" "${p}" defaultPegcId)" "${gate}" "the default gateway after it"
  seen="a gateway has its new address and is still the default, another UE cannot change it"
}

server() {
  local owner="verify-${RUN}-server" service="verify-${RUN}" a at i
  pin "${owner}" '' >/dev/null
  # offer CALLER: register the service
  offer() {
    ask "$1" POST application-servers "{\"asId\":\"$1\",\"serviceId\":\"${service}\",\"connectivityInfo\":\"192.0.2.20\",\"expirationTime\":${at}}"
  }
  at=$(($("${K[@]}" exec deploy/pin -c pin -- date +%s </dev/null) + 8))
  a="$(offer "${owner}")"
  want "${a%% *} $(field cause <<<"${a}")" "403 AS_NOT_ALLOWED" "a server that is not named"
  a="$(offer verify-as)"
  want "${a%% *}" 201 "the registration"
  a="$(ask verify-stranger GET "application-servers?service-id=${service}" '{}')"
  want "${a%% *}" 403 "a discovery by a UE without a PIN"
  a="$(ask "${owner}" GET "application-servers?service-id=${service}" '{}')"
  want "${a%% *} $(grep -o '192\.0\.2\.20' <<<"${a}")" "200 192.0.2.20" "the discovery"
  a="$(ask "${owner}" GET "application-servers?service-id=${service}-other" '{}')"
  want "${a%% *}" 404 "the discovery of another service"
  for ((i = 0; i < WAIT; i++)); do
    a="$(ask "${owner}" GET "application-servers?service-id=${service}" '{}')"
    [[ "${a%% *}" == 200 ]] || break
    sleep 1
  done
  want "${a%% *}" 404 "the discovery after its time"
  seen="a named server registers and is found by its service until its time ends"
}

"${K[@]}" rollout status deployment/pin --timeout=180s >/dev/null || die "pin did not become ready"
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
"${K[@]}" logs deploy/pin -c pin >"${S}/pin.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
