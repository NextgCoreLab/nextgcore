#!/usr/bin/env bash
# The run of verify-callbacks, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT
# set. VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   ue        #3265, #3666  A consumer subscribes at the AMF, SMF, UDM, BSF and UDR, at each once
#                           with an `https` callback URI and once with an `http` one. The UE of
#                           the base starts anew: it registers and gets a session. Each NF sends
#                           one notification over TLS, with its certificate, and one in clear.
#   slices    #3666         The same at the NSSF, which is told that an AMF serves a slice.
#
# A listener with TLS takes nothing in clear, and one in clear no TLS (consumer.pl). Each NF has
# its own two ports there, so the port says who sent.
#
# A case that fails does not stop the other. Each prints PASS or FAIL with what was seen; exit 0
# only if both pass and no container has restarted. Everything goes through kubectl inside the
# namespace: no port-forward, nothing published. Captures under $OUT/scenario/.
set -uo pipefail
CASES="ue slices"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"
SUPI="imsi-${FIRST_UE}"
CONSUMER=6b1d7e3c-0000-4000-8000-0000000480af # of probe-af.crt
AVAILABILITY=nnssf-nssaiavailability/v1/nssai-availability
SENDERS=(amf smf udm bsf udr nssf) # of the ports 7781 to 7786, and 7791 to 7796

ask() { # NF METHOD PATH [BODY]: the consumer asks an NF; the path of the Location, then the status
  "${K[@]}" exec deploy/consumer -c consumer -- curl -s --http2-prior-knowledge --max-time 20 -o /dev/null \
    -w '%header{location} %{http_code}' -X "$2" -H 'Content-Type: application/json' ${4:+-d "$4"} "http://$1:7777/$3" \
    </dev/null 2>/dev/null | sed -E 's|^https?://[^/]*||; s|^/||'
}
subscription() { # NF URI: the path and the body of a subscription
  case "$1" in
    amf) echo namf-evts/v1/subscriptions "{\"subscription\":{\"eventList\":[{\"type\":\"REGISTRATION_STATE_REPORT\"}],\
\"eventNotifyUri\":\"$2\",\"notifyCorrelationId\":\"verify\",\"nfId\":\"${CONSUMER}\",\"supi\":\"${SUPI}\"}}" ;;
    smf) echo nsmf-event-exposure/v1/subscriptions "{\"notifId\":\"verify\",\"notifUri\":\"$2\",\"supi\":\"${SUPI}\",\
\"eventSubs\":[{\"event\":\"PDU_SES_EST\"}]}" ;;
    udm) echo "nudm-ee/v1/${SUPI}/ee-subscriptions" "{\"callbackReference\":\"$2\",\
\"monitoringConfigurations\":{\"1\":{\"eventType\":\"PDN_CONNECTIVITY_STATUS\"}}}" ;;
    bsf) echo nbsf-management/v1/subscriptions "{\"events\":[\"PCF_PDU_SESSION_BINDING_REGISTRATION\"],\"notifUri\":\"$2\",\
\"notifCorreId\":\"verify\",\"supi\":\"${SUPI}\",\"snssaiDnnPairs\":{\"dnn\":\"internet\",\"snssai\":{\"sst\":1}}}" ;;
    udr) echo nudr-dr/v2/subscription-data/subs-to-notify "{\"ueId\":\"${SUPI}\",\"callbackReference\":\"$2\",\
\"monitoredResourceUris\":[\"/nudr-dr/v2/subscription-data/${SUPI}/context-data/smf-registrations\"]}" ;;
    nssf) echo "${AVAILABILITY}/subscriptions" "{\"nfNssaiAvailabilityUri\":\"$2\",\"event\":\"SNSSAI_STATUS_CHANGE_REPORT\",\
\"taiList\":[${TAI}]}" ;;
  esac
}
TAI='{"plmnId":{"mcc":"999","mnc":"70"},"tac":"00abcd"}' # an area that no AMF of the base serves

subscribe() { # NF...: two subscriptions at each; `subscribed` gets the NF and the path of each
  local nf i path body uri answer
  subscribed=()
  for i in "${!SENDERS[@]}"; do
    nf="${SENDERS[i]}"
    [[ " $* " == *" ${nf} "* ]] || continue
    for uri in "https://probe-af:$((7781 + i))" "http://probe-af:$((7791 + i))"; do
      read -r path body <<<"$(subscription "${nf}" "${uri}/verify")"
      answer="$(ask "${nf}" POST "${path}" "${body}")"
      [[ "${answer}" == *" 201" ]] || { seen="${nf} answered '${answer##* }' to a subscription with ${uri%%:*}"; return 1; }
      subscribed+=("${nf} ${answer% *}")
    done
  done
}
heard() { # NF: how it has sent since the mark: tls, clear, or both
  local i how=""
  for i in "${!SENDERS[@]}"; do [[ "${SENDERS[i]}" != "$1" ]] || break; done
  log_of consumer | tail -n "+$((from + 1))" >"${S}/consumer.log"
  if grep -q "^got $((7781 + i)) " "${S}/consumer.log"; then
    grep -qE "^depth=0 .*CN ?= ?$1\$" "${S}/consumer.log" && how=tls || how="tls of another"
  fi
  ! grep -q "^got $((7791 + i)) " "${S}/consumer.log" || how+="${how:++}clear"
  printf '%s' "${how:-nothing}"
}
heard_all() { # NF...
  local nf
  for nf in "$@"; do [[ "$(heard "${nf}")" == tls+clear ]] || return 1; done
}
notified() { # NF...: what each has sent, and the end of the subscriptions; false if one is wrong
  local nf s status rc=0
  wait_for 60 heard_all "$@" || rc=1
  for nf in "$@"; do seen+="${seen:+ }${nf}=$(heard "${nf}")"; done
  cp "${S}/consumer.log" "${S}/consumer-$1.log"
  for s in "${subscribed[@]}"; do
    status="$(ask "${s%% *}" DELETE "${s#* }")"
    [[ "${status##* }" == 204 ]] || { seen+="; ${s%% *} answered ${status##* } to the end of a subscription"; rc=1; }
  done
  return "${rc}"
}
mark() { from="$(log_of consumer | wc -l | tr -d ' ')"; }

case_ue() {
  subscribe amf smf udm bsf udr || return 1
  mark
  roll ue && wait_for 180 has_address ue || { seen="the UE has no session"; return 1; }
  notified amf smf udm bsf udr
}
case_slices() {
  local rc=0 status
  subscribe nssf || return 1
  mark
  status="$(ask nssf PUT "${AVAILABILITY}/${CONSUMER}" \
    "{\"supportedNssaiAvailabilityData\":[{\"tai\":${TAI},\"supportedSnssaiList\":[{\"sst\":1}]}]}")"
  [[ "${status##* }" == 200 ]] || { seen="the NSSF answered ${status##* } to the slices"; return 1; }
  notified nssf || rc=1
  ask nssf DELETE "${AVAILABILITY}/${CONSUMER}" >/dev/null
  return "${rc}"
}

for nf in consumer "${SENDERS[@]}"; do rolled "${nf}" || die "${nf} did not become ready"; done
wait_for 60 in_log consumer '^the consumer listens$' || die "the consumer does not listen"
run_cases
for nf in "${SENDERS[@]}"; do log_of "${nf}" >"${S}/${nf}.log"; done
[[ "$(restarts consumer "${SENDERS[@]}" | tee "${S}/restarts.txt")" == "amf=0 bsf=0 consumer=0 nssf=0 smf=0 udm=0 udr=0" ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
verdict
