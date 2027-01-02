#!/usr/bin/env bash
# The run of verify-scp, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   query     #3061  Two consumers of another NF type get the producers that allow them, not
#                    the cached answer of each other.
#   address   #3074  The producer is reached at the address of its service. That of its NF
#                    answers nothing (192.0.2.1).
#   share     #3075  Two equal producers both get requests.
#   location  #3066  A creation is answered with an absolute Location at the producer, and an
#                    answer without a Location names the producer too.
#   token     #3072  The consumer's own token is good for a producer that takes it.
#             #3081  A request to a known producer that has the discovery headers and no token
#                    is one that the SCP must get a token for. Here the consumer does
#                    not say who it is, so it is refused, as with discovery. Without the
#                    headers the request goes on (Model C).
#   binding   #3063  A binding that this SCP never saw finds its producer. #3065 As the bound
#                    one is down, another member of the NF set serves, and it is named.
#             #3062  So it goes for a target that is down, by the binding or the discovery
#                    headers. With neither the answer is 504.
#
#   next      #3069  An SCP without an NRF leaves the selection to the next one, and the
#                    request passes both.
#   plmn      #3068  A target in another PLMN is reached through the SEPP. Without a SEPP the
#                    answer is 504, also for an address where a producer listens.
#   area      #3514  Of two SMFs with a tracking area each, the one that serves the TAI, also when
#                    one was asked for right after the other.
#   notify    #3070  A notification gets to the default subscription for its class of N1
#                    messages, at the callback URI of that. Without one it is refused.
#
#   errors    #3067  When the discovery fails, the SCP says why, in its own name: no such producer,
#                    an NRF that cannot be reached, one that refuses, and one that fails.
#   retry     #3071  With no-retries one producer is tried, without it each. The answer names those
#                    that were tried.
#             #3073  The SCP goes to the NRF that the consumer names, if it is one of its own.
#   hops      #3078  Max-Forward-Hops 0 stops a request on its way to another SCP, not to a producer.
#             #3079  The assertion of the consumer goes to a producer that is in its audience, and
#                    to no other.
#   overload  #2931  A producer that answers 503 with Retry-After gets no request in that time.
#                    Another one serves, and without one the SCP answers 503 with Retry-After.
#   dead      #4135  The first producer gives no answer to a connect, and the consumer gives up
#                    before the SCP does. After the five failures of the circuit breaker the
#                    second producer gets the request.
#   requester #2931  Under the production profile a consumer is the NF instance, of the type and the
#                    PLMN, of its certificate. For another one the NRF is not asked. A SEPP speaks
#                    for the PLMN that it names.
#
# cases.txt has the requests of each case and the answers, except of the last six, which relay.sh
# runs in the pod of scp-relay. A case that fails does not stop the others. Each prints PASS or
# FAIL with what was seen; exit 0 only if all pass.
#
# The requests are sent in those pods, whose NFs listen on loopback only.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
RELAY="errors retry hops overload dead requester"
CASES="query address share location token binding next plmn area notify ${RELAY}"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
SCP=http://127.0.0.1:7790
SCP_2=http://127.0.0.1:7791
BINDING="bl=nf-instance; nfinst=6b1d7e3c-0000-4000-8000-000000306106; nfset=set1.nrfset.5gc.mnc001.mcc001"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

created=""
# ask NAME TIMES WAY AS TOKEN METHOD: the answers into $S/NAME.txt.
ask() {
  local args=(-X "$6") to="${SCP}" url time
  [[ "$3" != next && "$3" != abroad ]] || to="${SCP_2}"
  url="${to}/nnrf-nfm/v1/nf-instances"
  [[ "$4" == - ]] || args+=(-A "$4-verify-scp")
  [[ "$3" != *disc && "$3" != pinned && "$3" != next ]] || args+=(
    -H "3gpp-Sbi-Discovery-target-nf-type: NRF"
    -H "3gpp-Sbi-Discovery-requester-nf-type: $4"
    -H "3gpp-Sbi-Discovery-service-names: nnrf-nfm")
  [[ "$3" != *bound ]] || args+=(-H "3gpp-Sbi-Routing-Binding: ${BINDING}")
  case "$3" in
    pinned | target) args+=(-H "3gpp-Sbi-Target-apiRoot: http://127.0.0.1:7801") ;;
    # Its own port: the SCP stops trying one that failed five times (503).
    down) args+=(-H "3gpp-Sbi-Target-apiRoot: http://127.0.0.1:8") ;;
    down-*) args+=(-H "3gpp-Sbi-Target-apiRoot: http://127.0.0.1:9") ;;
    abroad) args+=(-H "3gpp-Sbi-Target-apiRoot: http://udm.5gc.mnc002.mcc002.3gppnetwork.org") ;;
    abroad-pinned)
      args+=(-H "3gpp-Sbi-Target-apiRoot: http://127.0.0.1:7801"
        -H '3gpp-Sbi-Discovery-target-plmn-list: [{"mcc":"002","mnc":"02"}]')
      ;;
    area-*)
      args+=(-H "3gpp-Sbi-Discovery-target-nf-type: SMF"
        -H "3gpp-Sbi-Discovery-requester-nf-type: $4"
        -H "3gpp-Sbi-Discovery-service-names: nnrf-nfm"
        -H "3gpp-Sbi-Discovery-tai: {\"plmnId\":{\"mcc\":\"999\",\"mnc\":\"70\"},\"tac\":\"${3#area-}\"}")
      ;;
    notify-*)
      args+=(-H "3gpp-Sbi-Callback: Namf_Communication_N1MessageNotify"
        -H "3gpp-Sbi-Discovery-target-nf-type: AMF"
        -H "3gpp-Sbi-Discovery-requester-nf-type: $4"
        -H "3gpp-Sbi-Discovery-notification-type: N1_MESSAGES"
        -H "3gpp-Sbi-Discovery-n1-msg-class: ${3#notify-}")
      ;;
  esac
  [[ "$5" == - ]] || args+=(-H "Authorization: Bearer verify-scp")
  case "$6" in
    POST)
      url="${SCP}/nnrf-nfm/v1/subscriptions"
      args+=(-H "Content-Type: application/json"
        -d '{"nfStatusNotificationUri":"http://127.0.0.1:9/verify-scp","reqNotifEvents":["NF_REGISTERED"]}')
      ;;
    DELETE) url="${SCP}/nnrf-nfm/v1/subscriptions/${created:-none}" ;;
  esac
  [[ "$3" != notify-* ]] || url="${SCP}/scp-default-sub-notify-uri"
  : >"${S}/$1.txt"
  for ((time = 0; time < $2; time++)); do
    "${K[@]}" exec deploy/scp-verify -c scp -- curl -sS -i --http2-prior-knowledge --max-time 15 \
      "${args[@]}" "${url}" >>"${S}/$1.txt" 2>>"${S}/$1.err" </dev/null
    echo >>"${S}/$1.txt"
  done
  [[ "$6" != POST ]] || created="$(sed -n 's/.*"subscriptionId":"\([^"]*\)".*/\1/p' "${S}/$1.txt")"
}

# What relay.sh must print.
RELAYED="errors none=400:NF_DISCOVERY_FAILURE:SCP-scp-7811 down=504:NRF_NOT_REACHABLE:SCP-scp-7811 refused=403:VERIFY_REFUSED:SCP-scp-7811 failed=502:NF_DISCOVERY_ERROR:SCP-scp-7811
retry all=504:TARGET_NF_NOT_REACHABLE:SCP-scp-7811 again=yes tried=gone-1,gone-2
retry no-retries=504:TARGET_NF_NOT_REACHABLE:SCP-scp-7811 again=0 producer=one
retry token=403:ACCESS_TOKEN_DENIED:SCP-scp-7811 asked=1
retry unlisted=400 asked=0
hops 0-to-producer=200:-:- 1-to-scp=200:-:- 0-to-scp=502:MAX_SCP_HOPS_REACHED:SCP-scp-7812
hops assertion-for=NRF 200:-:- arrived=no
hops assertion-for=NRF,UDM 200:-:- arrived=yes
overload busy=503:NF_CONGESTION:-
overload with-another=10x200:-:- busy-got=1
overload alone=503:-:SCP-scp-7811 retry-after=yes busy-got=1
dead given-up=5 then=200:-:- second-got=1
requester right=200:-:- producer=07 asked-for=AMF
requester other-instance=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none
requester other-type=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none
requester other-plmn=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none
requester no-token=403:ACCESS_TOKEN_DENIED:SCP-scp-7821 producer=none asked-for=none
requester sepp=200:-:- producer=08 asked-for=AMF
requester sepp-without=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none"
relay() { # CASE
  local line seen
  "${K[@]}" exec deploy/scp-relay -c relay -- bash /verify/relay.sh "$1" >"${S}/$1.txt" 2>"${S}/$1.err" </dev/null
  while read -r line; do
    sent=$((sent + 1))
    seen="$(sed -n "${sent}p" "${S}/$1.txt")"
    [[ "${seen}" == "${line}" ]] || wrong+="; relay.sh gave '${seen:-nothing}', want '${line}'"
  done < <(grep "^$1 " <<<"${RELAYED}")
}

for d in scp-verify scp-relay; do
  "${K[@]}" rollout status "deployment/${d}" --timeout=180s >/dev/null || die "${d} did not become ready"
done
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" sent=0
  while read -r name in_case times way as token method answer; do
    [[ "${in_case}" == "${c}" ]] || continue
    sent=$((sent + 1))
    ask "${name}" "${times}" "${way}" "${as}" "${token}" "${method}"
    seen="$(python3 "${here}/seen.py" "${here}/profiles.json" <"${S}/${name}.txt")"
    printf '%s: %s\n' "${name}" "${seen}" >>"${S}/seen.txt"
    [[ "${seen}" == "${answer}" ]] || wrong+="; ${name} gave '${seen}', want '${answer}'"
  done < <(grep -vE '^(#|$)' "${here}/cases.txt")
  [[ " ${RELAY} " != *" ${c} "* ]] || relay "${c}"
  [[ "${sent}" -gt 0 ]] || wrong="; no request in cases.txt"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${sent} answers"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
for container in scp scp-2 nrf producer-7801 producer-7802; do
  "${K[@]}" logs deploy/scp-verify -c "${container}" >"${S}/${container}.log" 2>/dev/null
done
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
