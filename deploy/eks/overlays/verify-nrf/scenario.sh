#!/usr/bin/env bash
# The run of verify-nrf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   service-map    #2707  Services in the map nfServiceList are found and come back in the form
#                         that the consumer's features ask for.
#   allowed-types  #2714  A service that does not allow the requester's NF type is not in the
#                         answer. The NF is, as it allows any type itself, unless the query
#                         names that service.
#   slices         #2708  perPlmnSnssaiList, sdRanges and wildcardSd count, a service with its
#                         own slices follows them, and the answer has the common slices.
#   dnn            #2717  The DNN is served in a slice that was asked for.
#   subscribers    #2710  The ranges of a map entry, of the CHF and of the PCF count, and one
#                         entry covers all that was asked for. Digits do not cover a NAI (#3540).
#   area           #3514  Of two SMFs with a tracking area each, the one that serves the TAI.
#   mbs            #3629  The MB-SMF of an MBS session, by its range of TMGIs or its list of sessions.
#   access         #2709  allowedNssais, allowedPlmns and allowedNfDomains hide an NF from others,
#                         and from a requester whose value is not known. The producer's own PLMN
#                         is allowed, the list of a service prevails, and the slices of a
#                         registered requester count before those it sends.
#   cut            #2701  An answer cut by `limit` has the number of NFs that matched, and its
#                         searchId gives them all, without one that fails the filter.
#   nsac-areas     #3008  An NSACF is found by its NSAC service area, and the primary one by the
#                         area ENTIRE_PLMN.
#   token          #2709  A token for an NF type names the producers that allow the consumer when
#                         others do not. A slice that its registered profile does not have does not
#                         count, and a PLMN that it does not have gets no token.
#   store          #2706  With an ETag a profile is changed only as long as it is the one that the
#                  #2715  consumer knows, and a member that is not there cannot be replaced.
#                  #2713  Two subscriptions with one callback URI are told each by its own ID.
#                  #2711  Heartbeats with the load of an NF are not written to the state file.
#                  #2702  An NRF that has ended, or was killed, comes back with its instance ID, its
#                         key, the profiles and the subscriptions. Takes half a minute.
#
# cases.txt has the requests of each case and the answers, except of `store`, which store.sh runs
# with a second NRF process in the pod. A case that fails does not stop
# the others. Each prints PASS or FAIL with what was seen; exit 0 only if all pass.
#
# The requests are sent in the pod of nrf-verify, whose NRF listens on loopback only.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="service-map allowed-types slices dnn subscribers area mbs access cut nsac-areas token store"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

# id NAME: the nfInstanceId of a profile in profiles.json.
id() {
  python3 -c '
import json, sys
print(next(p["nfInstanceId"] for p in json.load(open(sys.argv[1]))["profiles"]
           if p["nfInstanceName"] == sys.argv[2]))' "${here}/profiles.json" "$1"
}
# search_id NAME: the searchId in the answer to that request, or `none`.
search_id() {
  python3 -c '
import json, sys
try:
    print(json.load(open(sys.argv[1]))["searchId"])
except (OSError, ValueError, KeyError, TypeError):
    print("none")' "${S}/$1.json"
}
# ask NAME RESOURCE QUERY: the answer into $S/NAME.json. Of an access token only its claims.
ask() {
  local path=/nnrf-disc/v1/nf-instances parts part args=() get=-G
  case "$2" in
    disc) ;;
    token) path=/oauth2/token get="" ;;
    rest:*) path="/nnrf-disc/v1/searches/$(search_id "${2#*:}")/complete" ;;
    *) path="/nnrf-nfm/v1/nf-instances/$(id "$2")" ;;
  esac
  if [[ "$3" != - ]]; then
    IFS='&' read -ra parts <<<"$3"
    for part in "${parts[@]}"; do
      [[ "${part}" != *-nf-instance-id=* && "${part}" != nfInstanceId=* ]] || part="${part%%=*}=$(id "${part#*=}")"
      args+=(--data-urlencode "${part}")
    done
  fi
  "${K[@]}" exec deploy/nrf-verify -c nrf -- curl -sS --http2-prior-knowledge --max-time 10 ${get:+"${get}"} \
    ${args[@]+"${args[@]}"} "http://127.0.0.1:7777${path}" 2>"${S}/$1.err" </dev/null \
    | sed -E 's/("access_token":")[^".]*\.([^".]*)\.[^"]*/\1-.\2.-/' >"${S}/$1.json"
}

# What store.sh must print.
STORED='without_token=401
registered=201,201
discovery=200
subscribed=201,201
same_tag=200
old_tag=412
tag_changed=yes
absent=409
notified=each
heartbeats=200,200,200 tag=no written=no
restarted_token=200 capacity=20 heartbeat=200 change=200
restarted_notified=each
killed_token=200 capacity=40 heartbeat=200 change=200
killed_notified=each
issuer=own runs_as=3'
store() {
  local line
  "${K[@]}" exec deploy/nrf-verify -c nrf -- bash /verify/store.sh >"${S}/store.txt" 2>"${S}/store.err" </dev/null
  while read -r line; do
    sent=$((sent + 1))
    grep -qxF -- "${line}" "${S}/store.txt" \
      || wrong+="; store gave '$(grep -m 1 -F -- "${line%%=*}=" "${S}/store.txt" || grep -m 1 '^error=' "${S}/store.txt")', want '${line}'"
  done <<<"${STORED}"
}

"${K[@]}" rollout status deployment/nrf-verify --timeout=180s >/dev/null || die "nrf-verify did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" sent=0
  while read -r name in_case resource query answer; do
    [[ "${in_case}" == "${c}" ]] || continue
    sent=$((sent + 1))
    ask "${name}" "${resource}" "${query}"
    seen="$(python3 "${here}/seen.py" <"${S}/${name}.json")"
    printf '%s: %s\n' "${name}" "${seen}" >>"${S}/seen.txt"
    [[ "${seen}" == "${answer}" ]] || wrong+="; ${name} gave '${seen}', want '${answer}'"
  done < <(grep -vE '^(#|$)' "${here}/cases.txt")
  [[ "${c}" != store ]] || store
  [[ "${sent}" -gt 0 ]] || wrong="; no request in cases.txt"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${sent} answers"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/nrf-verify -c nrf >"${S}/nrf.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
