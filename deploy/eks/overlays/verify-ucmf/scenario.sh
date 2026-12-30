#!/usr/bin/env bash
# The run of verify-ucmf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   list      #3129  A provisioned container list resolves in both formats, and the AF reads
#                    what it sent. Octets that are no container list are refused.
#   patch     #3130  A PATCH of one RACS ID leaves the entry of the other one. An ID that
#                    fails keeps its entry. The last ones can be removed.
#   switch    #3132  A UE type that the operator switched to manufacturer-assigned IDs gets
#                    no PLMN-assigned ID. Another type does.
#   switch-type       The operator switches the type of the first UE, which is connected and has
#             #3344  an ID from the AMF. The UE is told to delete it in a Configuration Update,
#                    and the AMF asks for no other one, also when the UE registers again. The
#                    UCMF, the AMF and the UE are started again for this case, the UCMF's
#                    container a second time with the new list.
#
# A case that fails does not stop the other. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. in-pod.sh sends the requests in the pod of the UCMF.
# Captures under $OUT/scenario/.
set -uo pipefail
CASES="list patch switch switch-type"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"

want() { # NAME VALUE: what in-pod.sh printed for NAME
  local got
  got="$(sed -n "s/^$1 //p" "${S}/${c}.txt")"
  [[ "${got}" == "$2" ]] || wrong+="; $1 is '${got}', want '$2'"
}
list() {
  want wrong 500
  want right 201
  want 5gs 200
  want eps 200
  want read 100202
  seen="a container list resolves in both formats, other octets are refused"
}
patch() {
  want change 200
  want other kept
  want named new
  want bad 500
  want after-bad 200
  want last 200
  want after-last 404
  want delete 204
  seen="a PATCH changes the RACS ID it names only, and the last ones can be removed"
}
switch() {
  want switched 403
  want normal 201
  seen="the switched UE type gets no PLMN-assigned ID, another type gets one"
}

# in_time SECS WHAT CMD...: CMD succeeds in this time, or WHAT is wrong
in_time() { wait_for "$1" "${@:3}" || { wrong+="; not in $1 s: $2"; return 1; }; }
switch-type() {
  local tac
  roll ucmf && roll amf || { wrong="; the UCMF or the AMF did not start"; return; }
  in_time 120 "the AMF subscribes at the UCMF" in_log amf 'Subscribed to UCMF dictionary notifications' || return
  roll ue || { wrong="; the UE did not start"; return; }
  in_time 180 "the UE has an ID" in_log ue '(Configuration Update|Registration Accept) assigned UE radio capability ID' || return
  tac="$(log_of amf | sed -nE 's/.*UCMF assigned UE radio capability ID .*\(TAC ([0-9]{8})\).*/\1/p' | tail -1)"
  [[ -n "${tac}" ]] || { wrong="; the AMF does not name the type of the UE"; return; }
  # The container ends with this, so its status says nothing.
  "${K[@]}" exec deploy/ucmf -c ucmf -- sh -c \
    "sed 's/tacs: .*/tacs: [\"35999999\", \"${tac}\"]/' /etc/ucmf/ucmf.yaml >/var/lib/ucmf/ucmf.yaml && kill 1" >/dev/null 2>&1
  in_time 120 "the UCMF starts with its entries" in_log ucmf 'Restored [1-9][0-9]* dictionary entries' || return
  in_time 60 "the UE deletes its ID" in_log ue 'Configuration Update deleted the network-assigned UE radio capability ID'
  log_of ue >"${S}/ue.log"
  roll ue && in_time 180 "the UE registers again" has_address ue
  sleep 5 # for an Assign that must not come
  # The log of the UCMF begins at its second start.
  log_of ucmf | grep -q 'POST /nucmf-uecm/v1/dic-entries' && wrong+="; the AMF asks for an ID of the switched type"
  in_log ue 'assigned UE radio capability ID' && wrong+="; the UE has an ID again"
  log_of amf >"${S}/amf.log"
  seen="the connected UE of type ${tac} deletes its ID, and nobody asks for another one"
}

"${K[@]}" rollout status deployment/ucmf --timeout=180s >/dev/null || die "ucmf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  wrong="" seen=""
  [[ "${c}" == switch-type ]] || "${K[@]}" exec -i deploy/ucmf -c ucmf -- sh -s "${c}" <"${here}/in-pod.sh" \
    >"${S}/${c}.txt" 2>"${S}/${c}.err" || wrong="; in-pod.sh failed"
  "${c}"
  if [[ -z "${wrong}" ]]; then v="PASS ${c}: ${seen}"
  else v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"; fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/ucmf -c ucmf >"${S}/ucmf.log" 2>/dev/null
verdict
