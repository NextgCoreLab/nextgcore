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
# cases.txt has the requests of each case and the answers. A case that fails does not stop
# the others. Each prints PASS or FAIL with what was seen; exit 0 only if all pass.
#
# The requests are sent in the pod of scp-verify, whose NFs listen on loopback only.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="query address share location token binding next plmn area notify"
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

"${K[@]}" rollout status deployment/scp-verify --timeout=180s >/dev/null || die "scp-verify did not become ready"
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
