# shellcheck shell=bash disable=SC2034  # UE_FROM is scenario.sh's
# The cases of the AMF, sourced by scenario.sh. The AMF has a T3512 of 60 s and two equivalent
# PLMNs, and the PCF three categories of AM policies: `verify-fast` with an RFSP index and a
# UE-AMBR, `verify-fenced` with the tracking area of the gNB as a non-allowed one, and
# `verify-open` with no restriction.
#
#   plmns       #3522  The Registration Accept has the equivalent PLMNs of the configuration.
#   resync      #2799  The SQN of the UE is ahead of the one in the database, two times. Each
#                      registration has one resynchronisation and succeeds.
#   guti        #2801  Each periodic registration update gives the UE a new 5G-TMSI. The UE
#                      confirms it, and its next request is verified under it.
#   paged       #2801  The UE is paged for downlink data, gets a new 5G-GUTI after its Service
#                      Request, and is paged under it the next time. Both pings are answered.
#   dnn         #2814  A session without a DNN is on the default DNN of the subscriber, one with a
#                      subscribed DNN on that, and one with another DNN is sent back with 5GMM #91
#                      and reaches no SMF. After the default has changed the next one is on the new.
#   slice       #3473  No subscribed slice is served: the UE gets a protected Registration Reject
#                      with 5GMM #62, and does not wait for T3510.
#   sos         #2804  The key of the subscriber is not the one of the UE. An emergency
#                      registration goes on without authentication, or gets an Authentication
#                      Reject when amf.emergency.allow_unauthenticated is false.
#   policy      #2832  The PCF gives a connected UE an RFSP index and a UE-AMBR: the gNB gets them,
#                      and gets the UE-AMBR again with the next registration. For an emergency
#                      registration there is no AM policy association, and for the next normal one
#                      there is one again.
#   ambr        #3501  A UE without a session has no UE-AMBR at the gNB. It has one with its first
#                      session, and again when it comes back from CM-IDLE. A change of the
#                      subscription reaches the gNB.
#   area        #2832  The tracking area becomes a non-allowed one: the UE is told, and a new
#               #3474  session is sent back with 5GMM #28. Downlink data for the idle UE is refused
#               #2805  without a page. Once the area is allowed again the data arrives.
#   barred      #2973  The operator bars all packet services: the UE is deregistered, and refused
#                      with 5GMM #15 when it comes back. Without the bar it has a session again.
#   withdrawn   #2806  The subscription of an idle UE ends: it is paged and gets a Deregistration
#                      Request. One that does not answer is deregistered after the last page.
#   silent      #2807  A connected UE that does not answer the Deregistration Request is
#                      deregistered: no AMF registration and no SDM subscription are left at the
#                      UDM, and no AM policy association at the PCF.
#   create      #2823  The creation of a UE context is refused with 403 HANDOVER_FAILURE, for a UE
#                      that is registered and for one that is not. The first keeps its session.
#   congestion  #2809  One idle UE is registered, which is the threshold. New UEs are refused with
#               #2812  T3346 values from 46 to 62 s that differ. The idle UE is paged and served.
#               #3864
CASES+=" plmns resync guti paged dnn slice sos policy ambr area barred withdrawn silent create congestion"

set_up_amf() { # amf-core.yaml, amf-refuses.yaml and pcf-core.yaml from what the NFs have
  local f="${S}/amf-core.yaml"
  [[ "$(grep -c '^      value: 540$' "${S}/amf.yaml") $(grep -c '^      s_nssai:$' "${S}/amf.yaml")" == "1 1" \
    && "$(grep -c '^amf:$' "${S}/amf.yaml") $(grep -c '^  policy:$' "${S}/pcf.yaml")" == "1 1" ]] || return 1
  awk '/^      value: 540$/ {sub(/540/, "60")} /^      s_nssai:$/ {
    print "      equivalent_plmns: [{mcc: \"999\", mnc: \"71\"}, {mcc: \"999\", mnc: \"72\"}]"} {print}' "${S}/amf.yaml" >"${f}"
  awk '{print} /^amf:$/ {print "  emergency: {allow_unauthenticated: false}"}' "${f}" >"${S}/amf-refuses.yaml"
  awk '{print} /^  policy:$/ {
    print "    am_categories:"
    print "      - {category: verify-fast, rfsp: 7, ue_ambr: {uplink: \"40 Mbps\", downlink: \"50 Mbps\"}}"
    print "      - {category: verify-fenced, service_area: {restrictionType: NOT_ALLOWED_AREAS, areas: [{tacs: [\"000001\"]}]}}"
    print "      - {category: verify-open, service_area: {}}"}' "${S}/pcf.yaml" >"${S}/pcf-core.yaml"
}
category() { # [NAME]: the subscriber category of ue-core at the UDR, none without a NAME
  CATEGORY="${1:-${CATEGORY}}"
  [[ "$(ask category "${UDR}/policy-data/ues/imsi-${UE}/am-data" -X PUT -d "{\"subscCats\":[${1:+\"$1\"}]}")" =~ ^20[014]$ ]] || return 1
  CATEGORY="${1:-}"
}
establish() { ue_cli ue-core "ps-establish --type IPv4 --sst 1 $*" >"${S}/establish.txt"; } # [--apn DNN]

case_plmns() {
  amf_is amf-core && fresh </dev/null || return 1
  # Which ones: the case setup.
  seen="PLMNs: $(ue_log | sed -nE 's/.*Registration Accept signalled ([0-9]+) equivalent PLMN.*/\1/p' | tail -1)"
  [[ "${seen}" == "PLMNs: 2" ]]
}
case_resync() {
  local i
  amf_is amf-core && fresh </dev/null || return 1
  again || { seen="ue-core has not registered again"; return 1; } # its SQN is not the first one now
  for i in 1 2; do
    record "{\$set: {'security.sqn': NumberLong(0)}}" || { seen+=" the SQN is not changed"; return 1; }
    mark
    again && seen+="${i}: registered" || seen+="${i}: not registered"
    seen+=" after $(times ue 'Sending Authentication Failure \(cause #21\)')/$(times amf 'Calling AUSF authenticate: .*resync=true'); "
  done
  [[ "${seen}" == "1: registered after 1/1; 2: registered after 1/1; " ]]
}
tmsis() { since_amf | sed -nE "s/.*$1.*5G-TMSI=(0x[0-9a-f]{8}).*/\1/p" | xargs; } # REGEX before it
case_guti() {
  local first given confirmed verified
  amf_is amf-core && fresh </dev/null || return 1
  first="$(tmsis 'Registration Complete \(')"
  release || { seen="ue-core is not idle"; return 1; }
  mark
  confirmed_two() { at_least 2 amf 'Registration Complete \(5G-TMSI'; }
  wait_for 240 confirmed_two
  given="$(tmsis 'Registration Accept \(update\) sent ')" confirmed="$(tmsis 'Registration Complete \(')"
  verified="$(times amf 'Registration Request from CM-IDLE: UE [0-9]+ resumes as [0-9]+ \(integrity verified')"
  seen="updates=$(wc -w <<<"${given}" | xargs) different=$(tr ' ' '\n' <<<"${first} ${given}" | sort -u | grep -c .)"
  seen+=" confirmed=$(yes_if [ "${given}" = "${confirmed}" ]) verified=${verified}"
  [[ "${seen}" == "updates=2 different=3 confirmed=yes verified=2" ]]
}
case_paged() {
  local first new second
  amf_is amf-core && fresh </dev/null || return 1
  page() { # 5G-TMSI of the first page of a ping
    release || return 1
    mark
    ping_ue && seen+="answered " || seen+="not answered "
    since_amf | sed -nE 's/.*Paging sent to [1-9].*5G-S-TMSI=\([^)]*(0x[0-9a-f]{8})\).*/\1/p' | head -1 >"${S}/page.txt"
  }
  page || { seen="ue-core is not idle"; return 1; }
  first="$(cat "${S}/page.txt")"
  reallocated() { said amf 'Configuration Update Complete: 5G-GUTI reallocated'; }
  wait_for 30 reallocated
  new="$(tmsis 'Configuration Update Complete: 5G-GUTI reallocated ')"
  page || { seen+="ue-core is not idle again"; return 1; }
  second="$(cat "${S}/page.txt")"
  seen+="paged=$(yes_if [ -n "${first}" ]) new=$(yes_if [ -n "${new}" -a "${new}" != "${first}" ]) used=$(yes_if [ -n "${second}" -a "${second}" = "${new}" ])"
  [[ "${seen}" == "answered answered paged=yes new=yes used=yes" ]]
}
dnns() { since_amf | sed -nE 's/.*Calling SMF SM Context Create: .*, DNN=([^,]*), .*/\1/p' | xargs; }
case_dnn() {
  local default='{type: Ipv4, s_nssai: {sst: 1, sd: null}, apn: null, is_emergency: false}'
  amf_is amf-core && fresh '
    const one = s.slice[0].session[0];
    s.slice[0].session = [{...one, name: "internet", default_dnn_indicator: true},
                          {...one, name: "verify", default_dnn_indicator: false}];' <<<"sessions: [${default}]" || return 1
  seen="none: $(dnns)"
  asked() { [[ -n "$(dnns)" ]]; }
  mark; establish --apn verify; wait_for 30 asked
  seen+="; verify: $(dnns)"
  sent_back() { said ue 'DL NAS Transport with 5GMM cause #91: payload not forwarded'; }
  mark; establish --apn nowhere; wait_for 30 sent_back
  seen+="; nowhere: sent back=$(yes_if sent_back) SMF=$(dnns)"
  record "{\$set: {'slice.0.session.0.default_dnn_indicator': false, 'slice.0.session.1.default_dnn_indicator': true}}" \
    || { seen+="; the default is not changed"; return 1; }
  mark; again; wait_for 30 asked
  seen+="; new default: $(dnns)"
  [[ "${seen}" == "none: internet; verify: verify; nowhere: sent back=yes SMF=; new default: verify" ]]
}
rejection() { since_ue | sed -nE 's/.*Registration Reject: cause .*\(#([0-9]+)\).*/\1/p' | sort -un | xargs; }
rejected() { [[ -n "$(rejection)" ]]; }
case_slice() {
  amf_is amf-core && start_ue 's.slice[0].sst = 2;' </dev/null || { seen="ue-core did not start"; return 1; }
  wait_for 120 rejected
  seen="cause=$(rejection) protected=$(yes_if [ "$(times ue 'without integrity protection')" = 0 ]) T3510=$(times ue 'T3510 expired')"
  [[ "${seen}" == "cause=62 protected=yes T3510=0" ]]
}
emergency() { # ue-core, which has left, registers for emergency services
  called() { ue_cli ue-core emergency-register | grep 'Initiating emergency registration' >/dev/null; }
  wait_for 60 called
}
wrong_key() { # an emergency registration with another key in the database, until REGEX is in the AMF's log
  fresh </dev/null || return 1
  leave normal && record "{\$set: {'security.k': '0'.repeat(32)}}" || { seen+="the key is not changed"; return 1; }
  mark
  emergency
  decided() { said amf "its authentication failed, next: "; }
  wait_for 60 decided
  next="$(since_amf | sed -nE 's/.*its authentication failed, next: ([A-Za-z]+).*/\1/p' | tail -1)"
}
case_sos() {
  local next=""
  amf_is amf-core && wrong_key || return 1
  wait_for 30 registered
  seen="allowed: ${next:-none} registered=$(yes_if registered) null algorithms=$(yes_if said amf 'NULL algorithms \(NIA0/NEA0\)')"
  next=""
  amf_is amf-refuses && wrong_key || return 1
  told_no() { said ue 'Authentication Reject received'; }
  wait_for 30 told_no
  seen+="; refused: ${next:-none} told=$(yes_if told_no) registered=$(yes_if registered)"
  [[ "${seen}" == "allowed: Unauthenticated registered=yes null algorithms=yes; refused: Reject told=yes registered=no" ]]
}
gnb_ambr() { # downlink/uplink in bit/s
  since_gnb | sed -nE 's/.*UE-AMBR in use, bit\/s: DL Some\(([0-9]+)\), UL Some\(([0-9]+)\).*/\1\/\2/p' | tail -1
}
has_ambr() { [[ -n "$(gnb_ambr)" ]]; }
case_policy() {
  local new='Npcf_AMPolicyControl_Create OK' end='Npcf_AMPolicyControl_Delete OK'
  amf_is amf-core && fresh </dev/null || return 1
  mark
  category verify-fast || { seen="the policy data is not stored"; return 1; }
  modified() { said amf 'UE Context Modification Request sent with UE-AMBR \(DL, UL\) Some\(\(50000000, 40000000\)\) bps, RFSP index Some\(7\)'; }
  wait_for 60 modified && wait_for 30 has_ambr
  seen="changed: sent=$(yes_if modified) gNB=$(gnb_ambr)"
  mark; again; wait_for 60 has_ambr
  seen+="; again: associations=$(times amf "${new}") gNB=$(gnb_ambr)"
  mark; leave normal; emergency; wait_for 60 registered
  seen+="; emergency: registered=$(yes_if registered) associations=$(times amf "${new}") ended=$(times amf "${end}")"
  mark; again; wait_for 60 has_ambr
  seen+="; normal: associations=$(times amf "${new}") gNB=$(gnb_ambr)"
  category || { seen+="; the policy data is not removed"; return 1; }
  [[ "${seen}" == "changed: sent=yes gNB=50000000/40000000; again: associations=1 gNB=50000000/40000000; emergency: registered=yes associations=0 ended=1; normal: associations=1 gNB=50000000/40000000" ]]
}
case_ambr() {
  local none=$'sessions: []\nno_default_session: true'
  amf_is amf-core && start_ue <<<"${none}" && wait_for 120 registered || { seen="ue-core has not registered"; return 1; }
  seen="no session: $(gnb_ambr)"
  mark; establish --apn internet; wait_for 60 has_ambr
  seen+="; first session: $(gnb_ambr)"
  wait_for 30 has_address ue-core && release || { seen+="; ue-core is not idle"; return 1; }
  mark
  "${K[@]}" exec deploy/ue-core -c ue -- ping -c 5 -W 2 -I uesimtun0 10.45.0.1 >"${S}/uplink.txt" 2>&1
  wait_for 30 has_ambr
  seen+="; back with data: $(gnb_ambr)"
  mark
  record '{$set: {ambr: {uplink: {value: 400, unit: 2}, downlink: {value: 500, unit: 2}}}}' || { seen+="; the UE-AMBR is not changed"; return 1; }
  wait_for 60 has_ambr
  seen+="; changed: $(gnb_ambr)"
  [[ "${seen}" == "no session: ; first session: 1000000000/1000000000; back with data: 1000000000/1000000000; changed: 500000000/400000000" ]]
}
case_area() {
  local refused
  amf_is amf-core && fresh </dev/null || return 1
  mark
  category verify-fenced || { seen="the policy data is not stored"; return 1; }
  told() { said amf 'Configuration Update Command sent to UE [0-9]+ \(5G-GUTI, service area'; }
  wait_for 60 told
  seen="told=$(yes_if told)"
  sent_back() { said ue 'DL NAS Transport with 5GMM cause #28: payload not forwarded'; }
  establish --apn internet; wait_for 30 sent_back
  seen+=" sent back=$(yes_if sent_back)"
  release || { seen+="; ue-core is not idle"; return 1; }
  mark
  refused='N1N2MessageTransfer for PDU session [0-9]+ refused: the UE is in a non-allowed area'
  seen+="; ping=$(yes_if ping_ue) refused=$(yes_if said amf "${refused}") pages=$(times amf 'Paging sent to')"
  category verify-open || { seen+="; the policy data is not stored"; return 1; }
  seen+="; allowed again: ping=$(yes_if wait_for 90 ping_ue)"
  category || { seen+="; the policy data is not removed"; return 1; }
  [[ "${seen}" == "told=yes sent back=yes; ping=no refused=yes pages=0; allowed again: ping=yes" ]]
}
case_barred() {
  amf_is amf-core && fresh </dev/null || return 1
  mark
  record '{$set: {subscriber_status: 1, operator_determined_barring: 0}}' || { seen="the bar is not set"; return 1; }
  ended() { said ue 'Network-initiated de-registration: sending Deregistration Accept'; }
  wait_for 60 ended && wait_for 30 not_registered
  seen="ended=$(yes_if ended) registered=$(yes_if registered)"
  mark; UE_FROM=0; roll ue-core; wait_for 120 rejected
  seen+="; back: cause=$(rejection) registered=$(yes_if registered)"
  record '{$set: {subscriber_status: 0}}' || { seen+="; the bar is not lifted"; return 1; }
  roll ue-core; wait_for 120 registered && wait_for 60 has_address ue-core
  seen+="; lifted: registered=$(yes_if registered) session=$(yes_if has_address ue-core)"
  [[ "${seen}" == "ended=yes registered=no; back: cause=15 registered=no; lifted: registered=yes session=yes" ]]
}
withdraw() { # the HSS withdraws the subscription of ue-core
  ask withdraw "${UDM}/nudm-uecm/v1/imsi-${UE}/registrations/amf-3gpp-access/dereg-amf" -X POST -d '{"deregReason":"SUBSCRIPTION_WITHDRAWN"}'
}
sent_request() { said amf 'Network-initiated Deregistration Request sent to UE'; }
case_withdrawn() {
  local paged='Paging sent to [1-9]'
  amf_is amf-core && fresh </dev/null || return 1
  release || { seen="ue-core is not idle"; return 1; }
  mark
  seen="answers: $(withdraw)"
  accepted() { said amf 'Deregistration Accept from UE [0-9]+ \(network-initiated procedure done\)'; }
  wait_for 90 accepted
  seen+=" paged=$(yes_if said amf "${paged}") request=$(yes_if sent_request) accepted=$(yes_if accepted)"
  fresh </dev/null || return 1
  release && mute || { seen+="; ue-core is not idle, or not mute"; return 1; }
  mark
  seen+="; mute: $(withdraw)"
  given_up() { said amf 'not reached for its deregistration, deregistered here'; }
  wait_for 120 given_up
  seen+=" paged=$(yes_if said amf "${paged}") request=$(yes_if sent_request) deregistered=$(yes_if given_up)"
  [[ "${seen}" == "answers: 204 paged=yes request=yes accepted=yes; mute: 204 paged=yes request=no deregistered=yes" ]]
}
case_silent() {
  local context="${UDM}/nudm-uecm/v1/imsi-${UE}/registrations/amf-3gpp-access"
  amf_is amf-core && fresh </dev/null || return 1
  seen="registration: $(ask registration "${context}")"
  mute || { seen+="; ue-core is not mute"; return 1; }
  mark
  seen+="; mute: $(withdraw)"
  purged() { said amf 'Nudm_UECM amf-3gpp-access purge OK'; }
  wait_for 120 purged
  policy_ended() { said amf 'Npcf_AMPolicyControl_Delete OK'; }
  unsubscribed() { said amf 'Nudm_SDM_Unsubscribe OK'; }
  wait_for 30 policy_ended && wait_for 30 unsubscribed
  seen+=" request=$(yes_if sent_request) policy ended=$(yes_if policy_ended) unsubscribed=$(yes_if unsubscribed)"
  # The UDM keeps the registration that it ended, with this mark.
  seen+=" registration: $(ask registration-after "${context}") purgeFlag=$(get registration-after 'd.get("purgeFlag")')"
  [[ "${seen}" == "registration: 200; mute: 204 request=yes policy ended=yes unsubscribed=yes registration: 200 purgeFlag=True" ]]
}
create() { # NAME IMSI: another AMF hands over a UE to this one; the status and the cause
  printf '%s %s' "$(ask "$1" "http://amf:7777/namf-comm/v1/ue-contexts/imsi-$2" -X PUT -d '{
    "ueContext": {"supi": "imsi-'"$2"'", "pei": "imeisv-0000000000740010", "mmContextList": [{"accessType": "3GPP_ACCESS"}]},
    "targetId": {"ranNodeId": {"gNbId": {"bitLength": 24, "gNBValue": "000074"}}, "tai": {"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "000001"}},
    "sourceToTargetData": {"ngapIeType": "SRC_TO_TAR_CONTAINER", "ngapData": {"contentId": "n2SrcToTar"}},
    "pduSessionList": [{"pduSessionId": 5, "n2InfoContent": {"ngapData": {"contentId": "n2Sm5"}}}]}')" "$(get "$1" 'd["error"]["cause"]')"
}
case_create() {
  amf_is amf-core && fresh </dev/null || return 1
  seen="unknown: $(create create-unknown 999700000000109); registered: $(create create-registered "${UE}")"
  seen+="; after it: registered=$(yes_if registered) ping=$(yes_if ping_ue)"
  [[ "${seen}" == "unknown: 403 HANDOVER_FAILURE; registered: 403 HANDOVER_FAILURE; after it: registered=yes ping=yes" ]]
}
back_offs() { since_amf | sed -nE 's/.*NAS congestion: rejecting registration .* and a ([0-9]+)s T3346 back-off.*/\1/p'; }
case_congestion() { # the values are random, one of nine, so there are at least six
  # A UE gives one: the refusal has no integrity protection, and so the UE waits 15 to 30 minutes
  # (TS 24.501 §5.3.9). The others run beside the one of ue-core.
  local rc=0 values
  scale ue-core 0 && amf_is amf-core 1 && scale ue 1 && wait_for 180 has_address ue || { seen="the first UE has no session"; rc=1; }
  if ((rc == 0)); then
    mark
    ue_file "${UE}" </dev/null >"${S}/ue-core.yaml" && patch_file verify-core-ue ue.yaml "${S}/ue-core.yaml" && scale ue-core 1
    "${K[@]}" exec deploy/ue-core -c ue -- timeout 60 nr-ue -c /etc/nextgsim/ue.yaml -n 8 >"${S}/more-ues.log" 2>&1 </dev/null &
    six() { (($(back_offs | grep -c .) >= 6)); }
    wait_for 240 six
    values="$(back_offs)"
    seen="refused: six=$(yes_if six) from 46 to 62 s=$(yes_if awk '$1 < 46 || $1 > 62 {bad = 1} END {exit bad || !NR}' <<<"${values}")"
    seen+=" different=$(yes_if [ "$(sort -u <<<"${values}" | wc -l)" -gt 1 ])"
    release ue || seen+="; the first UE is not idle"
    mark
    seen+="; first UE: ping=$(yes_if ping_ue ue) paged=$(yes_if said amf 'Paging sent to [1-9]')"
  fi
  scale ue-core 0 && scale ue 0 && amf_is amf-core || { seen+="; the AMF is not as before"; rc=1; }
  [[ "${rc}" == 0 && "${seen}" == "refused: six=yes from 46 to 62 s=yes different=yes; first UE: ping=yes paged=yes" ]]
}
