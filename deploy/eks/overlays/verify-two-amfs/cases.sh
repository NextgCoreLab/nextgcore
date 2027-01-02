# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154  # `seen` is read by scenario.sh, which sets the others
# The steps of the cases of cases.txt, for scenario.sh. Each case_* leaves what was seen in
# `seen`, and returns early with the reason in it when it cannot go on.

# --- one AMF Set -----------------------------------------------------------------------------
both_at_gnb() { # gNB 0 is connected to both AMFs
  gnb "amf_configs: [{address: ${AMF_HOST}, port: 38412}, {address: ${AMF_HOST/amf./amf-2.}, port: 38412}]" "$@" \
    && start_gnbs && await_n 60 2 gnb-0 ng-setup || { seen="${seen:-the gNB has not both AMFs}"; return 1; }
}
accepted() { echo $(($(count "$1" service-accept) + $(count "$1" accept-in-setup))); } # AMF: with sessions to set up or without
case_amf_choice() {
  local first second one two good
  amfs "${SAME_SET}" 's/^( *)amf_name: .*/&\
\1relative_capacity: 200/' 's/^( *)amf_name: .*/&\
\1relative_capacity: 100/' && both_at_gnb 'inactivity_timer_secs: 10' || return
  start_ues 30 && await_n 180 30 ue session-active || { seen="${seen:-the UEs have no sessions: $(count ue session-active)}"; return; }
  first="$(ues_at amf)" second="$(ues_at amf-2)"
  await_n 90 30 ue rrc-released || { seen="idle: $(count ue rrc-released)"; return; }
  # shellcheck disable=SC2016  # expanded in the pod
  good="$(on ue-two sh -c 'for t in $(ls /sys/class/net | grep uesimtun); do
      ping -c 1 -W 15 -I "$t" 10.45.0.1 >/dev/null 2>&1 && echo good & done; wait' | grep -c good)"
  one="$(accepted amf)" two="$(accepted amf-2)"
  seen="first=${first} second=${second} accepted-as-registered=$(yes_no test "${one}+${two}" = "${first}+${second}")"
  seen+=" registrations=$(count ue registering) ping=${good}"
}
stored_at() { mongo 'print((db.amf_ue_contexts.findOne({_id: "imsi-999700000001001"}) || {}).amf_instance_id)' | which_amf; }
is_stored_at() { [[ "$(stored_at)" == "$1" ]]; }
moved_to_second() { count pcf moved "$1" "$(id_of amf-2)"; } # OPERATION: how many policy associations
with_store() { # [LINE...] of the UE: an AMF Set with a store of the UE contexts, and the UE at its first AMF
  # The first new UE goes to the AMF with the greater capacity, and the next ones too.
  amfs "${SAME_SET}" '' 's/^( *)amf_name: .*/&\
\1relative_capacity: 1/' "AMF_UE_CONTEXT_DB_URI=mongodb://mongodb.${DOMAIN}:27017/nextgcore" && both_at_gnb && start_ue "$@" || return
  wait_for 30 is_stored_at first || true # the case says where it is
}
to_second() { # the first AMF is stopped, and the idle UE sends a SERVICE REQUEST
  release_ue || return
  sleep 5 # the store has the UE as it is now
  stop amf || { seen+=" and the first AMF does not stop"; return 1; }
  wait_for 60 answered || true
}
case_amf_set() {
  # The log of the PCF goes on from case to case.
  local n am ue
  am="$(moved_to_second Npcf_AMPolicyControl_Update)" ue="$(moved_to_second Npcf_UEPolicyControl_Update)"
  with_store || return
  seen="registered-at=$(stored_at)"
  to_second || return
  seen+=" taken-over=$(count amf-2 taken-over) accepted=$(accepted amf-2) ping=$(ping_dn)"
  wait_for 30 is_stored_at second
  seen+=" stored=$(stored_at)"
  seen+=" policies=$(($(moved_to_second Npcf_AMPolicyControl_Update) - am))+$(($(moved_to_second Npcf_UEPolicyControl_Update) - ue))"
  n="$(count gnb-0 ng-setup)"
  start amf && await_n 120 $((n + 1)) gnb-0 ng-setup || { seen+=" and the first AMF is not back"; return; }
  # Without a state file the UE has no 5G-GUTI, so it registers with its SUCI.
  kill_ue && wait_for 120 has_session || { seen+=" and the UE is not back"; return; }
  await 40 amf-2 dereg-notify
  seen+=" notified=$(last_of reason amf-2 dereg-notify) $(ues 1 0)"
  wait_for 30 is_stored_at first
  seen+=" stored=$(stored_at)"
}
sms() { python3 -B "${here}/../verify-sms/sms.py" "$@"; }
has_sms() { cli status | grep -xE 'sms: "?allowed"?' >/dev/null; }
smsf_has() { # the AMF of the UE in the state file of the SMSF, where the last record counts
  on smsf cat /var/lib/nextgcore/smsf-state.json 2>/dev/null | python3 -c 'import json, sys
amf = None
for line in sys.stdin:
    for op in json.loads(line.split(" ", 1)[1]):
        if (op["t"], op["k"]) == ("ue", "imsi-999700000001001"): amf = (op.get("v") or {}).get("amf_id")
print(amf)' 2>/dev/null | which_amf
}
smsf_knows() { [[ "$(smsf_has)" == "$1" ]]; }
sms_in_set() {
  local own=821000001001 text='quokka in a set' id
  with_store 'sms: {enabled: true, service_centre: "+15550100000", storage: 100}' || return
  wait_for 30 has_sms || { seen="the UE has no SMS"; return; }
  seen="smsf-has=$(smsf_has)"
  to_second || return
  wait_for 30 smsf_knows second
  seen+=" taken-over=$(count amf-2 taken-over) ping=$(ping_dn) smsf-has=$(smsf_has)"
  id="$(cli "sms-send --to +${own} --report --text ${text}" | sms id)"
  [[ "${id}" != none ]] || { seen+=" and the UE cannot send"; return; }
  is_reported() { [[ "$(cli sms-list | sms sent "${id}")" == *report=delivered ]]; }
  wait_for 90 is_reported
  sleep 10 # a second copy would come after the first one
  seen+=" sent: $(cli sms-list | sms sent "${id}"); received: $(cli sms-list | sms got "${own}" "${text}")"
}
case_amf_set_sms() {
  start smsf && wait_for 60 is_registered smsf || { seen="the SMSF does not start"; stop smsf; return; }
  sms_in_set
  start amf || seen+=" and the first AMF is not back"
  [[ "$(restarts smsf)" == smsf=0 ]] || restarted+=" [amf-set-sms: $(restarts smsf)]"
  mkdir -p "${S}/amf-set-sms" && log_of smsf >"${S}/amf-set-sms/smsf.log" # it ends with the pod
  stop smsf || seen+=" and the SMSF does not stop"
}

# --- two AMF Sets at one gNB -----------------------------------------------------------------
selected() { # AMF: the slices of its last registration
  lines "$1" allowed | tail -1 | sed -nE 's/, ([0-9])/+\1/g; s/.*Allowed NSSAI \[([^]]*)\][^[]*\[([^]]*)\][^[]*\[([^]]*)\].*/allowed=\1 rejected=\2\/\3/p' | grep . || echo allowed=none
}
case_amf_of_slices() {
  nssf_names_second || { seen="${seen:-the NSSF does not start}"; return; }
  # No AMF serves SST 3, so the gNB does not choose the AMF by the slices, but by the capacity.
  amfs 's/^( *set:) 1$/\1 2/' '' "${SST_2}"'
s/^( *)amf_name: .*/&\
\1relative_capacity: 1/' \
    && both_at_gnb 'nssai: [{sst: 1, sd: null}, {sst: 2, sd: null}]' \
    && start_ue 'configured_nssai: {slices: [{sst: 1, sd: null}, {sst: 2, sd: null}, {sst: 3, sd: null}]}' || return
  wait_for 40 answered
  seen="passed-on=$(count amf passed-on) taken=$(count amf-2 passed-to-it) $(selected amf-2) ping=$(ping_dn) at=$(settled_at second) $(ues 0 1)"
  # The NRF takes an AMF without a heartbeat out after 8 s or more. The first restart of a container
  # is without a delay, so the UE registers before that.
  signal amf-2 nf-binary STOP || { seen+=" and the second AMF does not stop"; return; }
  # Without an answer it is open what became of the registration, and without a connection it is not.
  unanswered() { echo $(($(count amf left-open) + $(count amf turned-down))); }
  is_unanswered() { (($(unanswered) > 0)); }
  kill_ue && wait_for 60 is_unanswered && wait_for 120 has_session || { seen+=" and then the UE has no session"; return; }
  wait_for 40 answered
  seen+="; no answer: passed-on=$(count amf passed-on) unanswered=$(unanswered) $(selected amf) ping=$(ping_dn) at=$(settled_at first)"
  signal amf-2 nf-binary CONT
  mkdir -p "${S}/amf-of-slices" && log_of amf-2 >"${S}/amf-of-slices/amf-2-first.log" # it ends with the pod
  stop amf-2 && kill_ue && await_n 90 2 amf allowed && wait_for 120 has_session || { seen+=" and the UE is not back"; return; }
  wait_for 40 answered
  seen+="; not there: passed-on=$(count amf passed-on) unanswered=$(unanswered) selections=$(count amf allowed) $(selected amf)"
  seen+=" ping=$(ping_dn) at=$(settled_at first) $(ues 1 0)"
  start amf-2 || seen+=" and the second AMF does not start again"
}

# --- two AMF Sets, an idle UE ----------------------------------------------------------------
two_gnbs() { gnb && gnb "$@" && start_gnbs; } # [LINE...] of the second one
case_mobility_registration() {
  local address
  amfs "${OWN_SET}" '' '' && two_gnbs && start_ue "$(route 10 80,0)" || return
  address="$(ue_address)"
  sleep 60 # it is at x = 80 now, and still connected to gNB 0
  release_ue && await_n 90 2 ue registered || { seen="${seen:-the UE does not register anew}"; return; }
  seen="context=$(last_of reason amf transfer)"
  await 40 amf transfer-status TRANSFERRED && await 40 amf served-elsewhere
  seen+=" told=$(last_of RegistrationStatusUpdate amf transfer-status) told-by-udm=$(yes_no seen_times 1 amf served-elsewhere)"
  wait_for 40 answered
  seen+=" ping=$(ping_dn) address=$([[ -n "${address}" && "$(ue_address)" == "${address}" ]] && echo same || echo other)"
  seen+=" released=$(count smf release) at=$(settled_at second) $(ues 0 1)"
}
# The session that the first AMF had ends by its request, or by the SMF, when that hears of the new one first.
released() { echo $(($(count smf release) + $(count smf status-notify RELEASED))); }
case_initial_registration() {
  local before
  # Between the two gNBs it hears both, the first one a little better.
  amfs "${OWN_SET}" '' '' && two_gnbs && start_ue 'sim_position: {x: 48, y: 0, z: 0}' 'state_file: /state/ue.json' || return
  before="$(released)"
  is_released() { (($(released) > before)); }
  release_ue || return
  signal gnb-0 nr-gnb STOP && kill_ue && await 120 ue registered && wait_for 60 has_session \
    || { seen="the UE is not at the second gNB"; return; }
  await 40 amf served-elsewhere && wait_for 40 is_released
  seen="context=$(last_of reason amf transfer) told-by-udm=$(yes_no seen_times 1 amf served-elsewhere) released=$(yes_no is_released)"
  seen+=" ping=$(ping_dn) at=$(settled_at second) $(ues 0 1)"
}
case_cut_transfer() {
  local before cutting n
  # gNB 1 begins later, when all is ready for the UE to go there.
  amfs "${OWN_SET}" '' '' && two_gnbs '# off' && start_ue "$(route 10 70,0)" || return
  before="$(count upf session-deleted)"
  sleep 60
  release_ue || return
  "${K[@]}" exec -i gnb-two-1 -c gnb -- perl - 90 <"${here}/cut.pl" >"${S}/cut.txt" 2>&1 & cutting=$!
  watching() { [[ -s "${S}/cut.txt" ]]; }
  wait_for 30 watching
  signal smf nf-binary STOP || { seen="the SMF does not stop"; return; }
  on gnb-1 rm /two/off
  # The SMF goes on as soon as the gNB is gone for the AMF, and the UE does not look for another cell.
  while kill -0 "${cutting}" 2>/dev/null && ! grep -qE '^(cut|nothing|no )' "${S}/cut.txt"; do sleep 0.2; done
  signal smf nf-binary CONT & n=$!
  signal ue-two nr-ue STOP
  wait "${n}" "${cutting}"
  grep -q '^cut' "${S}/cut.txt" || { seen="the gNB was not cut off: $(tail -1 "${S}/cut.txt")"; return; }
  await 60 amf transfer-status NOT_TRANSFERRED
  is_deleted() { seen_times $((before + 1)) upf session-deleted; }
  wait_for 40 is_deleted && await 40 amf-2 purged
  seen="context=$(last_of reason amf transfer) told=$(last_of RegistrationStatusUpdate amf transfer-status)"
  seen+=" deleted=$(yes_no is_deleted) purged=$(count amf-2 purged) $(ues 0 0)"
  signal ue-two nr-ue CONT
  wait_for 120 answered
  seen+=" ping=$(ping_dn) at=$(settled_at first) $(ues 1 0)"
}

# --- two AMF Sets, a UE with a connection ----------------------------------------------------
NEIGHBOURS=('handover_neighbours: [{nci: 512, tac: 2}]' 'handover_neighbours: [{nci: 256, tac: 1}]')
neighbours() { gnb "${NEIGHBOURS[0]}" && gnb "${NEIGHBOURS[1]}" && start_gnbs; }
# The first registration has one, or two when the UE knows a later SQN (TS 33.102 §6.3.5).
challenges() { echo $(($(count amf challenged) + $(count amf-2 challenged))); }
handed_over() { # N: the UE is registered after its Nth handover
  await_n 180 "$1" ue handed-over && await_n 60 $(($1 + 1)) ue registered
}
guti_set() { on ue-two cat /state/ue.json 2>/dev/null | from_json 'd["guti"][-6] << 2 | d["guti"][-5] >> 6'; }
case_handover() {
  local before
  amfs "${OWN_SET}" '' '' && neighbours && start_ue "$(route 5 100,0)" 'state_file: /state/ue.json' || return
  before="$(challenges)"
  seen="ping=$(ping_dn)"
  handed_over 1
  seen+=" handed-over=$(count ue handed-over)"
  wait_for 40 answered
  await 40 amf gone-to
  seen+=" ping=$(ping_dn) at=$(settled_at second) smf-has=$(smf_has) told=$(count amf gone-to) guti-set=$(guti_set) new-challenges=$(($(challenges) - before)) $(ues 0 1)"
}
SST_2='s/^( *)- sst: 1$/&\
\1- sst: 2/'
case_handover_slice() {
  local s='is_emergency: false, type: Ipv4, apn: "internet"' two='nssai: [{sst: 1, sd: null}, {sst: 2, sd: null}]' before
  amfs "${OWN_SET}" "${SST_2}" '' && gnb "${NEIGHBOURS[0]}" "${two}" && gnb "${NEIGHBOURS[1]}" && start_gnbs \
    && start_ue "$(route 5 100,0)" "sessions: [{s_nssai: {sst: 1, sd: null}, ${s}}, {s_nssai: {sst: 2, sd: null}, ${s}}]" \
      'configured_nssai: {slices: [{sst: 1, sd: null}, {sst: 2, sd: null}]}' || return
  await_n 40 2 ue session-active
  before="$(sessions)"
  handed_over 1
  one_session() { [[ "$(sessions)" == 1 ]]; }
  wait_for 40 one_session && wait_for 40 seen_times 1 smf release
  seen="sessions=${before} handed-over=$(count ue handed-over) not-taken=$(count amf-2 not-taken '[0-9]+' '.*' '\[[0-9]+\]')"
  seen+=" told=$(count amf gone-to) sessions=$(sessions) released=$(count smf release) ping=$(ping_dn) second=$(ues_at amf-2)"
}
case_handover_refused() {
  amfs "${OWN_SET}" '' 's/^( *)amf_name: .*/&\
\1inter_amf_handover: false/' && neighbours && start_ue "$(route 5 70,0)" || return
  await 120 gnb-0 preparation-failed
  sleep 10
  seen="refused=$(count gnb-0 preparation-failed) for-the-setting=$(yes_no seen_times 1 amf-2 handovers-off)"
  seen+=" handed-over=$(count ue handed-over) ping=$(ping_dn) at=$(at) $(ues 1 0)"
}
case_other_amf() {
  # The first AMF has this address already.
  amfs "${OWN_SET}" '' '' NEXTGCORE_SBI_ADVERTISE=amf && neighbours && start_ue "$(route 5 70,0)" || return
  await 120 gnb-0 preparation-failed
  sleep 10
  seen="registered=$(yes_no is_registered amf-2) refused=$(count gnb-0 preparation-failed)"
  seen+=" not-given=$(yes_no seen_times 1 amf handover-failed '[0-9]+' "AMF $(id_of amf-2) was not given the UE: ")"
  seen+=" handed-over=$(count ue handed-over) ping=$(ping_dn) at=$(at) $(ues 1 0)"
}
case_handover_fails() {
  amfs "${OWN_SET}" "${BOTH}" "${BOTH}" || return
  # gNB 0 takes the cell with the PCI 513 for one of gNB 1. What the UE hears with that PCI is gNB 2,
  # on the other side, where the UE does not hear gNB 1 any more. gNB 0 offers a neighbour that is
  # 10 dB weaker, so it stays the best cell, and the UE comes back to it.
  gnb 'handover_neighbours: [{nci: 513, tac: 2}, {nci: 512, tac: 2}]' 'cho_a3_offset_db: -10' && gnb "${NEIGHBOURS[1]}" \
    && gnb 'nci: 1521' 'tac: 1' 'sim_position: {x: -60, y: 0, z: 0}' && start_gnbs || return
  # Halfway to gNB 2, where it stays for 10 s, as the UE measures every 2.5 s and the event needs two
  # measurements. Then back, a minute far from both others, and to gNB 1.
  start_ue "$(route 2 -29,0 -29,10 -29,0 0,0 0,60 100,0)" || return
  await 90 ue t304-end && await 30 gnb-0 returned
  sleep 10
  seen="expired=$(count ue t304-end) old-keys=$(yes_no seen_times 1 ue old-keys) returned=$(yes_no seen_times 1 gnb-0 returned)"
  seen+=" cancelled=$(yes_no seen_times 1 gnb-0 cancel) ended=$(yes_no seen_times 1 amf-2 arrival-ended)"
  wait_for 30 answered
  seen+=" ping=$(ping_dn) at=$(at) second=$(ues_at amf-2)"
  handed_over 1
  seen+=" handed-over=$(count ue handed-over)"
  wait_for 40 answered
  seen+=" ping=$(ping_dn) at=$(settled_at second) $(ues 0 1)"
}
case_there_and_back() {
  local before
  amfs "${OWN_SET}" "${BOTH}" "${BOTH}" && neighbours && start_ue "$(route 1.5 100,0 0,0)" || return
  before="$(challenges)"
  seen="ping=$(ping_dn)"
  handed_over 1
  seen+=" handed-over=$(count ue handed-over) registered=$(count ue registered) ping=$(ping_dn) at=$(settled_at second)"
  handed_over 2
  seen+=" handed-over=$(count ue handed-over) registered=$(count ue registered)"
  wait_for 40 answered
  seen+=" ping=$(ping_dn) at=$(settled_at first) new-kamf=$(count ue container '[0-9]' '[0-9]' true)"
  seen+=" new-challenges=$(($(challenges) - before)) $(ues 1 0)"
}
case_other_integrity() {
  local before
  amfs "${OWN_SET}" '' 's/^( *integrity_order:) .*/\1 [NIA1]/' && neighbours && start_ue "$(route 5 100,0)" || return
  before="$(challenges)"
  handed_over 1
  seen="handed-over=$(count ue handed-over) nia=$(lines ue container | sed -nE 's/.*\/NIA([0-9]).*/\1/p' | xargs)"
  wait_for 40 answered
  seen+=" registered=$(count ue registered) ping=$(ping_dn) new-challenges=$(($(challenges) - before)) second=$(ues_at amf-2)"
}

# --- NSAC service areas ----------------------------------------------------------------------
in_area() { printf '%s' 's/^( *)amf_name: .*/&\
\1nsac_service_area: '"$1/"; } # AREA: a change of an AMF's settings
areas() { # [NAME=VALUE...] of the AMFs. They are in north and south, the SMF in south, and there are the three NSACFs
  local nf
  areas_on=1
  for nf in ${NSACFS}; do start "${nf}" || { seen="${nf} did not start"; return 1; }; done
  amfs "${OWN_SET}" "$(in_area north)" "$(in_area south)" "$@" || return
  config nextgcore-configs smf.yaml >"${S}/smf.yaml" && cp "${S}/smf.yaml" "${S}/smf-south.yaml" || return
  sed -E 's/^smf:$/&\
  nsac_service_area: south/' "${S}/smf.yaml" >"${S}/smf-south.yaml"
  grep -q nsac_service_area "${S}/smf-south.yaml" || { seen="smf.yaml has not what the case changes"; return 1; }
  smf_changed=1
  patch_file nextgcore-configs smf.yaml "${S}/smf-south.yaml" && roll smf || { seen="the SMF did not start"; return 1; }
  smf_from=0
}
quota() { # NSACF: `UES SESSIONS` that it counts itself, or `- -`
  on "$1" curl -s --http2-prior-knowledge --max-time 5 http://127.0.0.1:7790/nnsacf-nsac/v1/slice-quotas/quota-1 2>/dev/null \
    | from_json '"%d %d" % (d["currentUes"], d["currentPduSessions"])' | grep . || echo "- -"
}
quotas() { # UES/SESSIONS, each at north+south+primary
  printf '%s %s %s\n' "$(quota nsacf-north)" "$(quota nsacf-south)" "$(quota nsacf)" | awk '{print $1 "+" $3 "+" $5 "/" $2 "+" $4 "+" $6}'
}
are_quotas() { [[ " $* " == *" $(quotas) "* ]]; }
counted() { wait_for 60 are_quotas "$@"; quotas; } # WANT...: the counts, once they are one of WANT or after a while
other_ue() { # NSACF INCREASE|DECREASE N: a UE of another AMF
  local status
  status="$(ask_as amf AMF "$1" NSACF nnsacf-nsac/v1/slices/ues -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"nfId\": \"$(id_of amf)\",
    \"ueACRequestInfo\": [{\"supi\": \"imsi-99970000000$3\", \"anType\": \"3GPP_ACCESS\",
    \"acuOperationList\": [{\"updateFlag\": \"$2\", \"snssai\": {\"sst\": 1}}]}]}")"
  [[ "${status}" == 204 ]] || { seen+=" and $1 answers ${status} to the other UE"; return 1; }
}
leaves() { # the UE and the other one in the south, until nothing is counted
  cli deregister normal >/dev/null
  other_ue nsacf-south DECREASE 3012 || return
  seen+=" left=$(counted 0+0+0/0+0+0)"
}
case_slice_areas() {
  areas && two_gnbs && other_ue nsacf-north INCREASE 3011 && other_ue nsacf-south INCREASE 3012 \
    && start_ues 1 "$(route 10 80,0)" || return
  await 90 amf nsac-refused
  seen="refused=$(count amf nsac-refused)"
  other_ue nsacf-north DECREASE 3011 || return
  kill_ue && wait_for 120 has_session || { seen+=" and then the UE has no session"; return; }
  seen+=" north=$(counted 1+1+0/0+1+0)"
  sleep 60 # it is at x = 80 now, and still connected to gNB 0
  release_ue && await_n 90 2 ue registered || { seen+=" and the UE does not register anew"; return; }
  wait_for 40 answered
  seen+=" ping=$(ping_dn) at=$(settled_at second) moved=$(counted 0+1+1/0+1+0)"
  leaves && stop nsacf-north || return
  sleep 10 # the NRF tells the AMF
  kill_ue && wait_for 120 has_session || { seen+=" and the UE is not back"; return; }
  seen+=" without-north=$(counted -+0+1/-+1+0) told=$(count amf nsacf-of-plmn)"
}
case_slice_areas_handover() {
  areas && neighbours && other_ue nsacf-south INCREASE 3012 && start_ue "$(route 5 100,0)" || return
  seen="north=$(counted 1+1+0/0+1+0)"
  handed_over 1
  seen+=" handed-over=$(count ue handed-over)"
  wait_for 40 answered
  seen+=" ping=$(ping_dn) at=$(settled_at second) moved=$(counted 0+2+0/0+1+0 0+1+1/0+1+0)"
  leaves && stop nsacf-south || return
  # The first session finds that the NSACF does not answer, and is not counted.
  kill_ue && wait_for 120 has_session && sleep 10 && kill_ue && wait_for 120 has_session || { seen+=" and the UE is not back"; return; }
  seen+=" without-south=$(counted 1+-+0/0+-+1 0+-+1/0+-+1) told=$(count smf nsacf-of-plmn)"
}
case_no_answer() {
  areas AMF_MOBILE_REACHABLE_SECS=20 AMF_IMPLICIT_DEREG_SECS=20 && two_gnbs && start_ue || return
  release_ue || return
  signal ue-two nr-ue STOP || { seen="the UE does not stop"; return; }
  seen="counted=$(counted 1+0+0/0+1+0)"
  await 90 amf implicit
  seen+=" implicit=$(count amf implicit)"
  await 40 amf purged && await 40 amf unsubscribed && await 40 amf policy-ended
  seen+=" purged=$(count amf purged) unsubscribed=$(count amf unsubscribed) policy-ended=$(count amf policy-ended)"
  seen+=" left=$(counted 0+0+0/0+0+0) $(ues 0 0)"
}

# --- MBS -------------------------------------------------------------------------------------
# NG SETUP REQUESTs of gNB 77 with TAC 1 and of gNB 78 with TAC 2, PLMN 999-70, S-NSSAI 1. Then the
# answers to the BROADCAST SESSION SETUP REQUEST and RELEASE REQUEST of the TMGI 003235.
SETUP_77=00150025000003001b00080099f9071000004d0066000d00000000010099f907000000080015400140
SETUP_78=00150025000003001b00080099f9071000004e0066000d00000000020099f907000000080015400140
SET_UP=2044000e000001012b00070000323599f907
RELEASED=2043000e000001012b00070000323599f907
mbs_peer() { # AMF SETUP: a gNB for 120 s, a program in the AMF's own pod
  "${K[@]}" exec -i "deployment/$1" -c "$1" -- perl - 127.0.0.1 38412 gnb 120 "$2" "0044=${SET_UP}" "0043=${RELEASED}" \
    <"${here}/../verify-n2/peer.pl" >"${S}/peer-$1.txt" 2>"${S}/peer-$1.err"
}
ngap() { awk '/^ngap=/ {printf "%s%s", (n++ ? "," : ""), substr($1, 6, 4)}' "${S}/peer-$1.txt"; } # AMF: what its gNB got
got() { [[ ",$(ngap "$1")," == *",$2,"* ]]; }
at_mbsmf() { # PATH [CURL-ARGUMENT...]: the answer to the first AMF, then its status
  ask_as amf AMF mbsmf MB_SMF "nmbsmf-mbssession/v1/mbs-sessions$1" -w '\n%{http_code}' "${@:2}"
}
case_broadcast() {
  local plmn='"plmnId": {"mcc": "999", "mnc": "70"}' one two created ref deleted
  amfs "${OWN_SET}" '' '' && start mbsmf || { seen="${seen:-the MB-SMF did not start}"; return; }
  mbs_peer amf "${SETUP_77}" & one=$!
  mbs_peer amf-2 "${SETUP_78}" & two=$!
  wait_for 40 got amf 2015 && wait_for 40 got amf-2 2015 || { seen="a gNB has no AMF: $(ngap amf) $(ngap amf-2)"; return; }
  created="$(at_mbsmf '' -i -H 'Content-Type: application/json' -d "{\"mbsSession\": {
    \"mbsSessionId\": {\"tmgi\": {\"mbsServiceId\": \"003235\", ${plmn}}}, \"serviceType\": \"BROADCAST\", \"snssai\": {\"sst\": 1},
    \"mbsServiceArea\": {\"taiList\": [{${plmn}, \"tac\": \"000001\"}, {${plmn}, \"tac\": \"000002\"}]}}}" | tr -d '\r' | tee "${S}/mbs-create.txt")"
  ref="$(sed -nE 's/^[Ll]ocation: .*\/mbs-sessions\/([A-Za-z0-9-]+)$/\1/p' <<<"${created}")"
  wait_for 30 got amf 0044; wait_for 30 got amf-2 0044
  await 10 amf mbs-set-up '.*' '.*' 'set up the session' && await 10 amf-2 mbs-set-up '.*' '.*' 'set up the session'
  seen="created=$(tail -1 <<<"${created}") first=$(ngap amf) second=$(ngap amf-2)"
  seen+=" set-up=$(count amf mbs-set-up '.*' '.*' 'set up the session')+$(count amf-2 mbs-set-up '.*' '.*' 'set up the session')"
  deleted="$(at_mbsmf "/${ref:-none}" -X DELETE | tail -1)"
  # Until their 120 s are over, so that a second message would be seen.
  wait "${one}" "${two}"
  seen+=" deleted=${deleted} first=$(ngap amf) second=$(ngap amf-2)"
  stop mbsmf
}
