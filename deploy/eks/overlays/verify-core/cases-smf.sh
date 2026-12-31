# shellcheck shell=bash
# The cases of the SMF and the PCF, sourced by scenario.sh.
#
#   rules       #2851  The record has a PCC rule with a flow and one whose flow has no description:
#               #2853  the session has the first one, and the PCF names the other. A policy create
#                      with a session ID above 255 is refused, and the session keeps its policy.
#   group       #3211  A subscription to the sessions of a group hears of the UE while it is in the
#                      group, not after it has left, and again when it is back.
#   static      #2732  The subscriber has a static address, which the session gets. A second session
#                      is refused with #26 and a timer as long as the first one has the address,
#                      and gets it afterwards.
#   qos         #3245  The default 5QI changes while the UE is idle: it is paged, and gets and
#                      confirms one command. Traffic goes on.
#               #3658  The 5QI and then the Session-AMBR change while the UE does not hear the page:
#                      it has both once it is back.
#   ended       #3552  The AMF is told of a session that the UE releases, and not of the one that
#                      the AMF ends itself with the deregistration.
#   idle        #3567  The UDR loses its data while the UE is idle: the registration of the session
#                      is there again, and one change is one notification. A session that ends while
#                      the UDM is off has no registration once the UDM is back.
#   rat         #3860  The SMF and the UDR have the RAT type of a RedCap UE and of another one.
CASES+=" rules group static qos ended idle rat"

NOTIFIED='SmContextStatusNotification \(RELEASED\) ' SESSION_DATA='changes nothing this session depends on'
SMF_DATA="${UE_DATA}/context-data/smf-registrations"

no_session() { [[ -z "$(sessions)" ]]; }
one_session() { [[ "$(sessions | wc -w | xargs)" == 1 ]]; }
end_session() { # ue-core releases it
  hang_up && wait_for 60 no_session
}
unmute() { # what ue-core sends reaches the gNB again
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/ue-core -c ue -- sh -c 'ip route del blackhole "$(getent hosts gnb | awk "NR == 1 {print \$1}")"' >"${S}/unmute.txt" 2>&1
}

case_rules() {
  local rule='qos: {index: 9, arp: {priority_level: 8, pre_emption_capability: 1, pre_emption_vulnerability: 1}}' policy
  start_core "
    s.slice[0].session[0].pcc_rule = [
      {flow: [{direction: 1, description: 'permit out ip from 192.0.2.10 to assigned'}], ${rule}},
      {flow: [{direction: 1}], ${rule}}];" </dev/null || return 1
  seen="rules=$(since_smf | sed -nE 's/.*SM policy created: .*, ([0-9]+) PCC rule\(s\).*/\1/p' | tail -1)"
  seen+=" named=$(yes_if said pcf 'provisioned PCC rule internet-n2: 1 flow\(s\) have no valid description, the rule is not used')"
  policy="$(since_smf | sed -nE 's/.*SM policy created: id=([^,]+),.*/\1/p' | tail -1)"
  seen+="; 257: $(ask policy-257 http://pcf:7777/npcf-smpolicycontrol/v1/sm-policies -X POST -d '{"supi": "imsi-'"${UE}"'",
    "pduSessionId": 257, "pduSessionType": "IPV4", "dnn": "internet", "sliceInfo": {"sst": 1},
    "notificationUri": "http://192.0.2.1:9/notify"}') $(get policy-257 'd["cause"]')"
  seen+="; policy: $(ask policy "http://pcf:7777/npcf-smpolicycontrol/v1/sm-policies/${policy:-none}") ping=$(yes_if ping_ue)"
  [[ "${seen}" == "rules=1 named=yes; 257: 400 MANDATORY_IE_INCORRECT; policy: 200 ping=yes" ]]
}
heard() { # EVENT: how many notifications of it the SMF has sent. The AUSF is no consumer and refuses each.
  times smf "Event subscription [^ ]+: the consumer answered [0-9]+ to PDU_SES_$1;"
}
case_group() {
  local id='0000000a-001-01-0A' subscriptions=http://smf:7777/nsmf-event-exposure/v1/subscriptions
  start_core "s.internal_group_ids = ['${id}'];" </dev/null || return 1
  seen="subscribed: $(ask group "${subscriptions}" -X POST -d '{"notifId": "verify", "notifUri": "http://ausf:7777/verify",
    "groupId": "'"${id}"'", "eventSubs": [{"event": "PDU_SES_EST"}, {"event": "PDU_SES_REL"}]}')"
  [[ "${seen}" == "subscribed: 201" ]] || return 1
  told() { (($(heard EST) + $(heard REL) >= 2)); }
  exchange() { # NAME: the session is released, and another one is set up
    mark
    end_session && establish --apn internet && wait_for 60 one_session || { seen+="; ue-core has no other session"; return 1; }
    wait_for 30 told
    seen+="; $1: $(heard REL)/$(heard EST)"
    return 0 # a count of none is no failure
  }
  regroup() { # UPDATE
    mark
    record "$1" || { seen+="; the groups are not changed"; return 1; }
    wait_for 60 at_least 1 smf "${SESSION_DATA}" || { seen+="; the SMF has not read the groups"; return 1; }
  }
  exchange member && regroup '{$unset: {internal_group_ids: 1}}' && exchange left \
    && regroup "{\$set: {internal_group_ids: ['${id}']}}" && exchange back || return 1
  seen+="; removed: $(ask group-removed "${subscriptions}/$(get group 'd["subId"]')" -X DELETE)"
  [[ "${seen}" == "subscribed: 201; member: 1/1; left: 0/0; back: 1/1; removed: 204" ]]
}
addresses() { # of the sessions of ue-core
  "${K[@]}" exec deploy/ue-core -c ue -- ip -4 -o addr show 2>/dev/null | awk '$2 ~ /^uesimtun/ {sub(/\/.*/, "", $4); print $4}' | xargs
}
case_static() {
  local fixed=10.45.200.7 timer
  start_core "s.slice[0].session[0].ue = {ipv4: '${fixed}'};" </dev/null || return 1
  seen="first: $(addresses) ping=$(yes_if ping_ue)"
  mark; establish --apn internet
  refused() { said ue 'PDU Session Establishment Reject: cause .*\(#26\)'; }
  wait_for 30 refused
  timer="$(since_ue | sed -nE 's/.*Back-off timer started for .*: ([0-9]+)s \(T3396\).*/\1/p' | tail -1)"
  seen+="; second: refused=$(yes_if refused) from 30 to 62 s=$(yes_if [ "${timer:-0}" -ge 30 -a "${timer:-0}" -le 62 ]) sessions=$(sessions | wc -w | xargs)"
  one_session || return 1
  end_session || { seen+="; ue-core has not released its session"; return 1; }
  has_one() { [[ -n "$(addresses)" ]]; }
  again_asked() { establish --apn internet; wait_for 10 has_one; } # not before the timer has ended
  wait_for 120 again_asked
  seen+="; after the release: $(addresses) ping=$(yes_if ping_to "${fixed}")"
  [[ "${seen}" == "first: ${fixed} ping=yes; second: refused=yes from 30 to 62 s=yes sessions=1; after the release: ${fixed} ping=yes" ]]
}
five_qi() { ue_cli ue-core status | sed -nE 's/^[ -]*five-qi: ([0-9]+).*/\1/p' | head -1; }
is_five_qi() { [[ "$(five_qi)" == "$1" ]]; }
ue_ambr() { # downlink/uplink in Mbit/s; the unit is a power of 4 of 1 kbit/s, 1 Mbit/s, ... (TS 24.501 §9.11.4.14)
  since_ue | sed -nE 's/.*Session-AMBR now DL ([0-9]+) \(unit ([0-9]+)\) \/ UL ([0-9]+) \(unit ([0-9]+)\).*/\1 \2 \3 \4/p' | tail -1 \
    | awk 'function rate(n, unit) {return n * 4 ^ ((unit - 1) % 5) * 1000 ^ int((unit - 1) / 5) / 1000} {print rate($1, $2) "/" rate($3, $4)}'
}
case_qos() {
  local command='network-requested PDU Session Modification \(' confirmed='Sending PDU Session Modification Complete'
  start_core </dev/null || return 1
  release || { seen="ue-core is not idle"; return 1; }
  mark
  record "{\$set: {'slice.0.session.0.qos.index': 7}}" || { seen="the 5QI is not changed"; return 1; }
  wait_for 90 at_least 1 ue "${confirmed}"
  wait_for 40 at_least 2 ue "${confirmed}" # T3591 is 16 s
  seen="idle: paged=$(yes_if said amf 'Paging sent to [1-9]') commands=$(times smf "${command}")"
  seen+=" sent=$(times smf 'N1N2MessageTransfer \(policy modification') confirmed=$(times ue "${confirmed}") 5QI=$(five_qi) ping=$(yes_if ping_ue)"
  release && mute || { seen+="; ue-core is not idle, or not mute"; return 1; }
  mark
  record "{\$set: {'slice.0.session.0.qos.index': 8}}" || { seen+="; the 5QI is not changed"; return 1; }
  wait_for 60 at_least 1 smf "${command}"
  record "{\$set: {'slice.0.session.0.ambr': {uplink: {value: 40, unit: 2}, downlink: {value: 50, unit: 2}}}}" || { seen+="; the Session-AMBR is not changed"; return 1; }
  wait_for 60 at_least 2 smf "${command}"
  seen+="; mute: commands=$(times smf "${command}") confirmed=$(times ue "${confirmed}")"
  unmute || { seen+="; ue-core is still mute"; return 1; }
  has_both() { is_five_qi 8 && [[ "$(ue_ambr)" == 50/40 ]]; }
  wait_for 120 has_both
  seen+="; back: 5QI=$(five_qi) Session-AMBR=$(ue_ambr)"
  [[ "${seen}" == "idle: paged=yes commands=1 sent=1 confirmed=1 5QI=7 ping=yes; mute: commands=2 confirmed=0; back: 5QI=8 Session-AMBR=50/40" ]]
}
case_ended() {
  start_core </dev/null || return 1
  mark
  end_session || { seen="ue-core has not released its session"; return 1; }
  wait_for 30 at_least 1 smf "${NOTIFIED}"
  seen="by the UE: told=$(times smf "${NOTIFIED}")"
  establish --apn internet && wait_for 60 one_session || { seen+="; ue-core has no other session"; return 1; }
  mark
  leave normal || { seen+="; ue-core has not left"; return 1; }
  wait_for 30 at_least 1 smf 'SM Context Release request for ref='
  wait_for 20 at_least 1 smf "${NOTIFIED}"
  seen+="; by the AMF: asked=$(times smf 'SM Context Release request for ref=') told=$(times smf "${NOTIFIED}")"
  seen+=" refused=$(times amf 'SM context status notification on a callback token')"
  [[ "${seen}" == "by the UE: told=1; by the AMF: asked=1 told=0 refused=0" ]]
}
case_idle() {
  local change="'slice.0.session.0.ambr.uplink': {value: 40, unit: 2}"
  start_core </dev/null || return 1
  registration() { ask idle-smf "${SMF_DATA}/1"; }
  there() { [[ "$(registration)" == 200 && "$(metric smf smf_udm_restoration_waiting_sessions)" == 0 ]]; }
  gone() { [[ "$(registration)" == 404 ]]; }
  release || { seen="ue-core is not idle"; return 1; }
  # shellcheck disable=SC2016  # expanded in the pod
  restart_udr 'rm "${NEXTGCORE_UDR_STATE_FILE:?}"' || { seen="the UDR did not start again"; return 1; }
  # The first UE has a session too.
  restoring() { said smf 'A data loss at the UDR: [1-9][0-9]* PDU sessions of this SMF are to be restored'; }
  wait_for 120 restoring && wait_for 90 there
  seen="told=$(yes_if restoring) restored=$(yes_if there) idle=$(yes_if idle)"
  mark
  record "{\$set: {${change}}}" || { seen+="; the Session-AMBR is not changed"; return 1; }
  wait_for 60 at_least 1 smf 'Nudm_SDM_Notification for ref=' && wait_for 30 at_least 2 smf 'Nudm_SDM_Notification for ref='
  seen+=" notifications=$(times smf 'Nudm_SDM_Notification for ref=')"
  wait_for 60 at_least 1 ue 'Sending PDU Session Modification Complete'
  stop udm || { seen+="; the UDM is not off"; return 1; }
  end_session || { seen+="; ue-core has not released its session"; return 1; }
  seen+="; no UDM: registration=$(registration)"
  scale udm 1 || { seen+="; the UDM did not start again"; return 1; }
  wait_for 240 gone # the SMF tries again after 30 s, and later every 60 s
  seen+=" back: registration=$(registration)"
  [[ "${seen}" == "told=yes restored=yes idle=yes notifications=1; no UDM: registration=200 back: registration=404" ]]
}
case_rat() {
  local settings
  udm_is udm && amf_is amf-core || return 1
  rat() { # the RAT type of the session at the SMF, and of the UE at the UDR
    ask rat "${UE_DATA}/context-data/amf-3gpp-access" >/dev/null
    printf '%s %s' "$(since_smf | sed -nE 's/.*SM Context Create: .* ratType=([A-Z_]+),.*/\1/p' | tail -1)" "$(get rat 'd["ratType"]')"
  }
  seen=""
  for settings in 'redcap: true' 'redcap: false'; do
    fresh <<<"${settings}" || return 1
    seen+="${settings}: $(rat) no access type=$(times smf 'SmContextCreateData without anType'); "
  done
  [[ "${seen}" == "redcap: true: NR_REDCAP NR_REDCAP no access type=0; redcap: false: NR NR no access type=0; " ]]
}
