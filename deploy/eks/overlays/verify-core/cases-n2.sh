# shellcheck shell=bash disable=SC2034,SC2154  # shared with scenario.sh
# The cases that look at N2, and more of the AMF with the UDM, sourced by scenario.sh. A capture at
# the gNB goes through n2.py, which says only what counts in the messages of the AMF.
#
#   setup       #3522  The gNB has the equivalent PLMNs of the Registration Accept with the first
#               #3501  context setup, and no UE-AMBR. That comes with the first session, not again
#               #2832  with the second one, and with the sessions of a UE that comes back. The
#                      RFSP index of the PCF is in the context setups too.
#   forbidden   #2805  The tracking area becomes a forbidden one. A UE that is not registered then
#               #3474  registers for emergency services. A connected one is deregistered with
#                      5GMM #15, and refused with it when it comes back.
#   limited     #2805  A UE that was refused with 5GMM #15 registers for emergency services. Needs
#                      a UE with nextgsim #1084.
#   restricted  #2805  The tracking area becomes a non-allowed one in the subscription: the UE and
#               #3474  the gNB are told. Downlink data for the idle UE is refused without a page,
#                      and arrives after the end of the restriction, which both are told. A UE
#                      that registers with the restriction is told with the accept, and the gNB with
#                      the context setup. Its session is sent back with 5GMM #28.
#   restore     #3567  The UDR loses its data while the UE is idle: the registration is there again,
#                      and one change is one notification. The same with the UDM off for two
#                      minutes. The UE stays registered.
#   ambr-number-kinds
#               #3930  The bit rates of the record are 64-bit integers, and then doubles: the UDM,
#                      the gNB and the SMF have them.
CASES+=" setup forbidden limited restricted restore ambr-number-kinds"

N2=/dev/null N2_FROM=0 # what n2.py says, of this case
capture() { # CASE: at the gNB, until the next capture or for 15 minutes
  end_capture
  N2="${S}/$1.n2" N2_FROM=0
  : >"${N2}"
  "${K[@]}" exec -i deploy/gnb -c gnb -- perl - tap 900 38412 <"${here}/../verify-ran/wire.pl" 2>&1 \
    | python3 "${here}/n2.py" >>"${N2}" &
  tapping() { grep -q '^tapping' "${N2}"; }
  wait_for 60 tapping || { seen="no capture: $(cat "${N2}")"; return 1; }
}
end_capture() { # captures are the only jobs of the scenario
  # shellcheck disable=SC2046  # a word for each
  { kill $(jobs -p) && wait; } 2>/dev/null
  N2=/dev/null
}
since_n2() { tail -n "+$((N2_FROM + 1))" "${N2}"; }
last_n2() { since_n2 | sed -nE "$1" | tail -1 | grep . || echo nothing; } # SED COMMAND
context() { last_n2 's/^context (.*) forbidden=.*/\1/p'; } # the last context setup, but for the areas
session_ambr() { last_n2 's/^sessions ambr=//p'; }
gnb_area() { last_n2 's/^(context|downlink) .* area=(.*)/\2/p'; }
two_sessions() { [[ "$(sessions | wc -w | xargs)" == 2 ]]; }
READABLE='supported_algs: {nia1: true, nia2: true, nia3: true, nea1: false, nea2: false, nea3: false}' # NAS is not ciphered
NOT_HERE="{restrictionType: 'NOT_ALLOWED_AREAS', areas: [{tacs: ['000001']}]}" FORBIDDEN="[{tacs: ['000001']}]"

case_setup() {
  local plmns='plmns=999-71,999-72' all=1000000000/1000000000 less=50000000/40000000
  amf_is amf-core && capture setup || return 1
  start_ue 's.am_data = {rfspIndex: 5};' </dev/null && wait_for 120 registered || { seen="ue-core has not registered"; return 1; }
  wait_for 60 one_session && wait_for 30 said n2 '^sessions '
  seen="registered: $(context)"
  seen+="; first session: $(session_ambr)"
  mark; establish --apn internet; wait_for 60 two_sessions && wait_for 30 said n2 '^sessions '
  seen+="; second: $(session_ambr)"
  mark; category verify-fast || { seen+="; the policy data is not stored"; return 1; }
  wait_for 60 said n2 '^modify '
  seen+="; policy: $(last_n2 's/^modify //p')"
  release || { seen+="; ue-core is not idle"; return 1; }
  mark; "${K[@]}" exec deploy/ue-core -c ue -- ping -c 5 -W 2 -I uesimtun0 10.45.0.1 >"${S}/uplink.txt" 2>&1
  wait_for 30 said n2 '^context '
  seen+="; back with data: $(context)"
  mark; again; wait_for 30 said n2 '^context '
  seen+="; again: $(context)"
  category || { seen+="; the policy data is not removed"; return 1; }
  [[ "${seen}" == "registered: ambr=none rfsp=5 sessions=no ${plmns}; first session: ${all}; second: none; policy: ambr=${less} rfsp=7; back with data: ambr=${less} rfsp=7 sessions=yes ${plmns}; again: ambr=none rfsp=7 sessions=no ${plmns}" ]]
}
case_forbidden() { # first the emergency registration, as a UE that got #15 takes the area for a forbidden one
  amf_is amf-core && capture forbidden && fresh <<<"${READABLE}" || return 1
  leave normal && record "{\$set: {'am_data.forbiddenAreas': ${FORBIDDEN}}}" || { seen="the area is not forbidden"; return 1; }
  emergency; wait_for 60 registered
  seen="emergency: registered=$(yes_if registered)"
  fresh <<<"${READABLE}" || return 1
  mark
  record "{\$set: {'am_data.forbiddenAreas': ${FORBIDDEN}}}" || { seen+="; the area is not forbidden"; return 1; }
  wait_for 60 said n2 '^end ' && wait_for 30 not_registered
  seen+="; connected: $(last_n2 's/^end //p') registered=$(yes_if registered)"
  mark; UE_FROM=0; roll ue-core; wait_for 120 rejected
  seen+="; back: $(last_n2 's/^reject //p') registered=$(yes_if registered)"
  [[ "${seen}" == "emergency: registered=yes; connected: cause=15 registered=no; back: cause=15 registered=no" ]]
}
case_limited() {
  amf_is amf-core && start_ue "s.am_data = {forbiddenAreas: ${FORBIDDEN}};" </dev/null || { seen="ue-core did not start"; return 1; }
  wait_for 120 rejected
  seen="refused: cause=$(rejection)"
  emergency; wait_for 60 registered
  seen+="; emergency: registered=$(yes_if registered)"
  [[ "${seen}" == "refused: cause=15; emergency: registered=yes" ]]
}
case_restricted() {
  local refused='N1N2MessageTransfer for PDU session [0-9]+ refused: the UE is in a non-allowed area'
  amf_is amf-core && capture restricted && fresh <<<"${READABLE}" || return 1
  ue_area() { last_n2 "s/^$1 area=//p"; } # accept|command
  mark
  record "{\$set: {'am_data.serviceAreaRestriction': ${NOT_HERE}}}" || { seen="the area is not restricted"; return 1; }
  wait_for 60 said n2 '^command '
  seen="connected: UE=$(ue_area command) gNB=$(gnb_area)"
  release || { seen+="; ue-core is not idle"; return 1; }
  mark
  seen+="; idle: ping=$(yes_if ping_ue) refused=$(yes_if said amf "${refused}") pages=$(times amf 'Paging sent to')"
  record "{\$unset: {'am_data.serviceAreaRestriction': 1}}" || { seen+="; the restriction does not end"; return 1; }
  seen+="; ended: ping=$(yes_if wait_for 90 ping_ue)"
  wait_for 30 said n2 '^command '
  seen+=" UE=$(ue_area command) gNB=$(gnb_area)"
  start_ue "s.am_data = {serviceAreaRestriction: ${NOT_HERE}};" <<<"${READABLE}" && wait_for 120 registered || { seen+="; ue-core has not registered"; return 1; }
  came_back() { said ue 'DL NAS Transport with 5GMM cause #28: payload not forwarded'; }
  wait_for 30 said n2 '^accept ' && wait_for 60 came_back
  seen+="; anew: UE=$(ue_area accept) gNB=$(gnb_area) session sent back=$(yes_if came_back)"
  [[ "${seen}" == "connected: UE=not:000001 gNB=not:000001; idle: ping=no refused=yes pages=0; ended: ping=yes UE=all gNB=none; anew: UE=not:000001 gNB=not:000001 session sent back=yes" ]]
}
case_restore() {
  # shellcheck disable=SC2016  # expanded in the pod
  local lose='rm "${NEXTGCORE_UDR_STATE_FILE:?}"' applied='Nudm_SDM data change notification applied'
  start_core </dev/null || return 1
  to_restore() { said amf 'A data loss at the UDR: 1 UEs of this AMF are to be restored'; }
  is_there() { [[ "$(ask restore "${UE_DATA}/context-data/amf-3gpp-access") $(metric amf amf_udm_restoration_waiting_ues)" == "200 0" ]]; }
  outcome() { # MBIT/S: after the loss, and after a change of the UE-AMBR to this
    wait_for 120 to_restore; wait_for 90 is_there
    seen+="told=$(yes_if to_restore) restored=$(yes_if is_there)"
    mark
    record "{\$set: {'ambr.uplink': {value: $1, unit: 2}}}" || { seen+="; the UE-AMBR is not changed"; return 1; }
    wait_for 60 at_least 1 amf "${applied}"
    wait_for 20 at_least 2 amf "${applied}" # one with each subscription, if it had two
    seen+=" notifications=$(times amf "${applied}")"
  }
  wait_for 30 is_there && release || { seen="ue-core is not idle, or has no registration at the UDR"; return 1; }
  restart_udr "${lose}" || { seen="the UDR did not start again"; return 1; }
  seen="idle: " && outcome 400 || return 1
  stop udm && restart_udr "${lose}" || { seen+="; the UDM is not off, or the UDR did not start again"; return 1; }
  wait_for 120 to_restore # it cannot be told yet
  seen+="; no UDM: told=$(yes_if to_restore)"
  scale udm 1 || { seen+="; the UDM did not start again"; return 1; }
  seen+="; UDM back: " && outcome 300 || return 1
  seen+="; ue-core: registered=$(yes_if registered) ping=$(yes_if ping_ue)"
  [[ "${seen}" == "idle: told=yes restored=yes notifications=1; no UDM: told=no; UDM back: told=yes restored=yes notifications=1; ue-core: registered=yes ping=yes" ]]
}
case_ambr-number-kinds() {
  ambrs() { since_gnb | sed -nE 's/.*UE-AMBR in use, bit\/s: DL Some\(([0-9]+)\), UL Some\(([0-9]+)\).*/\1\/\2/p' | uniq | xargs; } # that of the UE, and then no more than its session's
  local kind data="${UDM}/nudm-sdm/v2/imsi-${UE}" must="" rates="{'uplink': '%s Mbps', 'downlink': '%s Mbps'}" all
  for kind in NumberLong Double; do
    start_core "
      const rates = (up, down) => ({uplink: {value: ${kind}(up), unit: 2}, downlink: {value: ${kind}(down), unit: 2}});
      s.ambr = rates(400, 500);
      s.slice[0].session[0].ambr = rates(40, 50);" </dev/null || return 1
    of_session() { [[ "$(ambrs)" == *" "* ]]; }
    wait_for 30 of_session
    seen+="${kind}: UE $(ask kinds-am "${data}/am-data") $(get kinds-am 'd["subscribedUeAmbr"]') gNB=$(ambrs)"
    seen+=" session $(ask kinds-sm "${data}/sm-data") $(get kinds-sm 'list(d[0]["dnnConfigurations"].values())[0]["sessionAmbr"]')"
    seen+=" SMF=$(since_smf | sed -nE 's/.*SM policy created: .* AMBR UL\/DL=([0-9]+\/[0-9]+) bps.*/\1/p' | tail -1); "
    # shellcheck disable=SC2059  # `rates` is the format
    printf -v all "%s: UE 200 ${rates} gNB=500000000/400000000 50000000/40000000 session 200 ${rates} SMF=40000000/50000000; " "${kind}" 400 500 40 50
    must+="${all}"
  done
  [[ "${seen}" == "${must}" ]]
}
