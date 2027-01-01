# shellcheck shell=bash
# The cases of the UDM, the UDR and the AUSF, sourced by scenario.sh.
#
#   steering    #3494  The UDM has a steering list and UE parameters in its configuration. The UE
#                      gets both with its registration, and the UDM verifies both answers.
#   update      #2790  UE parameters come into the record of a connected UE: it gets them, and the
#                      UDM verifies the answer. The next registration does not bring them again.
#   replaced    #4094  The UE starts again and its deregistration has not reached the AMF, which has
#                      its earlier context. The AMF ends the SDM subscription of that one, and a
#                      steering list that comes into the record arrives at the UE at once. That the
#                      UDM goes on after a refused subscription is not seen here: none is left.
#   result      #3162  The UDR has the authentication result of a registered UE. The AUSF and the
#                      UDR have none after the deregistration.
#   purge       #2779  The UDM knows the PDU session of a UE. An HSS ends the registration, as for a
#               #2780  UE that is in the EPS now: the UDR marks it with `purgeFlag` and the UDM
#               #2785  names no AMF. The next registration has no mark.
#   outage      #3415  The UE deregisters while the UDM is off. The purge and the end of the SDM
#               #3699  subscription arrive once the UDM is back. While the UDR is off the AUSF
#               #3569  has no vector and says why, and a UE registers by itself after its start.
#   emergency   #3524  The operator bars a UE with a normal and an emergency session. The normal
#                      one ends, and the UE is deregistered when it releases the other one. It
#                      stays when the bar is lifted before that.
#   loss        #2979  The UDR starts with a state file that it cannot read, and without one. The
#               #3567  UDM, the AMF and the SMF are told, and the registrations of the UE and of its
#                      session are there again, and a change of the record arrives. After a
#                      normal start nobody is told.
#   takeover    #3567  Another AMF restores a registration that is older than the one of the
#                      serving AMF: refused. A new registration of it is accepted. A third AMF
#                      with an old one is refused, also after a restart of the UDM.
#   framed      #2974  The UDM has the framed route and the local breakout of the record, and the
#                      session works as before.
#   nested      #3385  The UDR stores a document of 64 levels, and refuses one of 65.
#   quiet       #2656  The log of the UDM names no subscriber at info, and neither does
#               #2811  that of the AMF, with a page of the idle UE (#2654). At debug the line of a
#                      request at the UDM says which subscriber a name stands for, but no SUCI
#                      with its SUPI.
CASES+=" steering update replaced result purge outage emergency loss takeover framed nested quiet"

UE_DATA="${UDR}/subscription-data/imsi-${UE}"
AMF_CONTEXT="${UDM}/nudm-uecm/v1/imsi-${UE}/registrations/amf-3gpp-access"

set_up_udm() { # udm-steer.yaml from what the UDM has
  [[ "$(grep -c '^udm:$' "${S}/udm.yaml")" == 1 ]] || return 1
  awk '{print} /^udm:$/ {
    print "  sor: {ack_ind: true, steering: [{plmnId: {mcc: \"001\", mnc: \"01\"}, accessTechList: [NR]}]}"
    print "  upu: {ack_ind: true, data: [{defaultConfNssai: [{sst: 1}]}]}"}' "${S}/udm.yaml" >"${S}/udm-steer.yaml"
}
udm_is() { # NAME [RUST_LOG]: the UDM runs with $S/NAME.yaml and this log level
  [[ "${UDM_NOW}" != "$*" ]] || return 0
  UDM_NOW="not known"
  stop udm && patch_file nextgcore-configs udm.yaml "${S}/$1.yaml" \
    && "${K[@]}" set env deployment/udm "RUST_LOG=${2:-info}" >/dev/null && scale udm 1 && UDM_NOW="$*"
}
start_core() { # the NFs and ue-core with its session, as the base has them
  udm_is udm && amf_is amf-core && fresh "$@"
}
sessions() { # the PDU sessions of ue-core
  ue_cli ue-core status | awk '/^[a-z-]+:/ {on = /^pdu-sessions:/} on && $1 == "-" {print $2}' | xargs
}
metric() { # NF NAME
  "${K[@]}" exec "deploy/$1" -c "$1" -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | awk -v name="$2" '$1 == name {print $2}'
}
STEERED='Steering of roaming: 1 preferred PLMN\(s\)'
UPDATED='sent a new default configured NSSAI'

case_steering() {
  udm_is udm-steer && amf_is amf-core && fresh </dev/null || return 1
  wait_for 60 at_least 1 udm 'SoR-MAC-I_UE verified' && wait_for 60 at_least 1 udm 'UPU-MAC-I_UE verified'
  seen="steering=$(times ue "${STEERED}")/$(times udm 'SoR-MAC-I_UE verified')"
  seen+=" parameters=$(times ue "${UPDATED}")/$(times udm 'UPU-MAC-I_UE verified') refused=$(times udm 'MAC-I_UE mismatch')"
  [[ "${seen}" == "steering=1/1 parameters=1/1 refused=0" ]]
}
case_update() {
  start_core </dev/null || return 1
  mark
  record '{$set: {upu_info: {upuDataList: [{defaultConfNssai: [{sst: 1}]}], upuAckInd: true}}}' || { seen="the UE parameters are not set"; return 1; }
  wait_for 60 at_least 1 udm 'UPU-MAC-I_UE verified'
  seen="changed: parameters=$(times ue "${UPDATED}")/$(times udm 'UPU-MAC-I_UE verified')"
  mark
  again || { seen+="; ue-core has not registered again"; return 1; }
  wait_for 30 at_least 1 ue "${UPDATED}"
  seen+="; again: parameters=$(times ue "${UPDATED}")/$(times udm 'UPU-MAC-I_UE verified')"
  [[ "${seen}" == "changed: parameters=1/1; again: parameters=0/0" ]]
}
case_replaced() {
  start_core </dev/null || return 1
  mute || { seen="ue-core is not mute"; return 1; }
  mark; UE_FROM=0
  roll ue-core; wait_for 120 registered && wait_for 60 has_address ue-core || { seen="ue-core has not registered again"; return 1; }
  ended() { said amf 'Nudm_SDM_Unsubscribe OK'; }
  wait_for 30 ended
  seen="anew: replaced=$(yes_if said amf 'Initial registration of a genuine UE .*deleting its earlier context') subscription ended=$(yes_if ended)"
  mark
  record '{$set: {sor_info: {steeringContainer: [{plmnId: {mcc: "001", mnc: "01"}, accessTechList: ["NR"]}], ackInd: true}}}' \
    || { seen+="; the steering list is not set"; return 1; }
  wait_for 60 at_least 1 udm 'SoR-MAC-I_UE verified'
  seen+="; changed: steering=$(times ue "${STEERED}")/$(times udm 'SoR-MAC-I_UE verified') registrations=$(times amf 'Registration Complete')"
  [[ "${seen}" == "anew: replaced=yes subscription ended=yes; changed: steering=1/1 registrations=0" ]]
}
case_result() {
  local at="${UE_DATA}/authentication-data/authentication-status" before
  start_core </dev/null || return 1
  seen="registered: $(ask result "${at}") success=$(get result 'd["success"]')"
  deleted() { log_of ausf | grep -cE 'Authentication [^ ]+ deleted'; }
  before="$(deleted)"
  leave normal || { seen+="; ue-core has not left"; return 1; }
  one_more() { (($(deleted) > before)); }
  wait_for 30 one_more
  gone() { [[ "$(ask result-after "${at}")" == 404 || "$(get result-after 'd["authRemovalInd"]')" == True ]]; }
  wait_for 30 gone
  seen+="; left: AUSF=$(yes_if one_more) UDR=$(yes_if gone)"
  [[ "${seen}" == "registered: 200 success=True; left: AUSF=yes UDR=yes" ]]
}
case_purge() {
  local context="${UDM}/nudm-sdm/v2/imsi-${UE}"
  start_core </dev/null || return 1
  held() { [[ "$(ask smf-data "${context}/ue-context-in-smf-data")" == 200 && "$(get smf-data 'len(d["pduSessions"])')" == 1 ]]; }
  wait_for 30 held
  seen="session: $(get smf-data '" ".join([list(d["pduSessions"])[0]] + [str(s[k]) for s in d["pduSessions"].values() for k in ("dnn", "singleNssai", "plmnId")])')"
  seen+=" SMF=$(yes_if [ "$(get smf-data 'len(list(d["pduSessions"].values())[0]["smfInstanceId"])')" = 36 ])"
  mark
  seen+="; ended: $(ask dereg "${AMF_CONTEXT}/dereg-amf" -X POST -d '{"deregReason":"5GS_TO_EPS_MOBILITY"}')"
  told() { said amf 'Deregistration notify: reason=FiveGsToEpsMobility'; }
  wait_for 30 told
  ask purged "${UE_DATA}/context-data/amf-3gpp-access" >/dev/null
  seen+=" AMF told=$(yes_if told) purgeFlag=$(get purged 'd["purgeFlag"]') AMF data: $(ask amf-data "${context}/ue-context-in-amf-data")"
  again || { seen+="; ue-core has not registered again"; return 1; }
  ask renewed "${UE_DATA}/context-data/amf-3gpp-access" >/dev/null
  seen+="; again: purgeFlag=$(get renewed 'd.get("purgeFlag")') AMF data: $(ask amf-data-after "${context}/ue-context-in-amf-data")"
  [[ "${seen}" == "session: 1 internet {'sst': 1} {'mcc': '999', 'mnc': '70'} SMF=yes; ended: 204 AMF told=yes purgeFlag=True AMF data: 404; again: purgeFlag=None AMF data: 200" ]]
}
case_outage() { # the AMF tries five times, so the UDM is started at once
  local rc=0
  start_core </dev/null || return 1
  stop udm || { seen="the UDM is not off"; return 1; }
  mark
  ue_cli ue-core 'deregister normal' >"${S}/deregister.txt"
  scale udm 1 || { seen="the UDM did not start again"; return 1; }
  purged() { said amf 'Nudm_UECM amf-3gpp-access purge OK'; }
  unsubscribed() { said amf 'Nudm_SDM_Unsubscribe OK'; }
  wait_for 120 purged && wait_for 60 unsubscribed
  # The end of the subscription comes after the purge, and can find the new UDM at once (#4007).
  seen="no UDM: failed=$(yes_if said amf 'the purge of the registration at the UDM.* failed \(attempt 1')"
  seen+=" arrived=$(yes_if purged)/$(yes_if unsubscribed) registration: $(ask outage "${AMF_CONTEXT}")"
  stop udr && start_ue </dev/null && wait_for 90 rejected || { seen+="; ue-core is not refused without a UDR"; rc=1; }
  seen+="; no UDR: AUSF $(ask vector http://ausf:7777/nausf-auth/v1/ue-authentications -X POST \
    -d "{\"supiOrSuci\":\"imsi-${UE}\",\"servingNetworkName\":\"5G:mnc070.mcc999.3gppnetwork.org\"}") $(get vector 'd["cause"]')"
  seen+=" registered=$(yes_if registered)"
  scale udr 1 || { seen+="; the UDR did not start again"; return 1; }
  seen+="; UDR back: registered=$(yes_if wait_for 300 registered)"
  [[ "${rc}" == 0 && "${seen}" == "no UDM: failed=yes arrived=yes/yes registration: 404; no UDR: AUSF 500 AV_GENERATION_PROBLEM registered=no; UDR back: registered=yes" ]]
}
barred_call() { # ue-core has both sessions, and then only the emergency session and a bar
  fresh <<<'reestablish_configured_sessions: false
sessions: [{type: Ipv4, s_nssai: {sst: 1, sd: null}, apn: "internet", is_emergency: false}, {type: Ipv4, s_nssai: null, apn: null, is_emergency: true}]' || return 1
  both() { [[ "$(sessions | wc -w | xargs)" == 2 ]]; }
  one() { [[ "$(sessions | wc -w | xargs)" == 1 ]]; }
  held() { said amf 'not deregistered as long as it uses emergency services'; }
  wait_for 60 both || { seen+="ue-core has not both sessions"; return 1; }
  mark
  record '{$set: {subscriber_status: 1, operator_determined_barring: 0}}' || { seen+="the bar is not set"; return 1; }
  wait_for 60 held && wait_for 30 one
  seen+="held=$(yes_if held) sessions=$(sessions | wc -w | xargs) registered=$(yes_if registered)"
  held && one # or there is no emergency session alone that ue-core can release
}
hang_up() { ue_cli ue-core "ps-release $(sessions)" >"${S}/ps-release.txt"; }
case_emergency() {
  udm_is udm && amf_is amf-core && seen="barred: " && barred_call || return 1
  hang_up
  ended() { said amf 'its emergency session has ended, and it is deregistered now'; }
  wait_for 60 ended && wait_for 30 not_registered
  seen+=" ended=$(yes_if ended) registered=$(yes_if registered); lifted: "
  barred_call || return 1
  mark
  record '{$set: {subscriber_status: 0}}' || { seen+="; the bar is not lifted"; return 1; }
  wait_for 60 at_least 1 amf 'Nudm_SDM data change notification applied'
  hang_up
  stays() { said amf 'its emergency session has ended, and it may stay'; }
  wait_for 60 stays
  seen+=" stays=$(yes_if stays) registered=$(yes_if registered)"
  [[ "${seen}" == "barred: held=yes sessions=1 registered=yes ended=yes registered=no; lifted: held=yes sessions=1 registered=yes stays=yes registered=yes" ]]
}
restart_udr() { # SHELL COMMAND in the UDR's pod before it, which is replaced; only a claim keeps its state file
  "${K[@]}" exec deploy/udr -c udr -- sh -c "$1" >"${S}/state-file.txt" 2>&1 && mark && stop udr && scale udr 1
}
udr_again() { # N SHELL COMMAND: the command, and then the Nth restart of the container in its pod
  "${K[@]}" exec deploy/udr -c udr -- sh -c "$2" >"${S}/state-file.txt" 2>&1 && mark || return 1
  # The UDR is process 1, and the kubelet starts the container again. One restart more is a crash.
  "${K[@]}" exec deploy/udr -c udr -- sh -c 'kill 1' >"${S}/kill.txt" 2>&1
  started() { [[ "$(restarts udr)" == "udr=$1" ]]; }
  wait_for 120 started "$1" && rolled udr && started "$1"
}
case_loss() {
  local rc=0
  losses || rc=1
  # A new pod: at the end of the run a container that has restarted is one that has crashed.
  stop udr && scale udr 1 || { seen+="; the UDR has no new pod"; return 1; }
  wait_for 120 restored
  return "${rc}"
}
losses() { # all in one pod: on kind and OpenShift the state file is on an emptyDir, which ends with it
  local file='"${NEXTGCORE_UDR_STATE_FILE:?}"'
  start_core </dev/null || return 1
  lost() { said udm 'A UDR may have lost data'; }
  amf_told() { said amf 'A data loss at the UDR: [1-9][0-9]* UEs of this AMF are to be restored'; }
  smf_told() { said smf 'A data loss at the UDR: [1-9][0-9]* PDU sessions of this SMF are to be restored'; }
  restored() { [[ "$(ask lost-amf "${UE_DATA}/context-data/amf-3gpp-access") $(ask lost-smf "${UE_DATA}/context-data/smf-registrations/1")" == "200 200" ]]; }
  none_waits() { [[ "$(metric amf amf_udm_restoration_waiting_ues) $(metric smf smf_udm_restoration_waiting_sessions)" == "0 0" ]]; }
  wait_for 30 restored || { seen="the UDR has not both registrations"; return 1; }
  lose() { # N SHELL COMMAND
    udr_again "$1" "$2" || { seen+="the UDR did not start again"; return 1; }
    wait_for 120 lost && wait_for 60 amf_told && wait_for 60 smf_told && wait_for 90 restored && wait_for 60 none_waits
    seen+="told=$(yes_if lost)/$(yes_if amf_told)/$(yes_if smf_told) restored=$(yes_if restored) waiting=$(yes_if none_waits | sed 's/yes/none/; s/no$/some/')"
  }
  seen="damaged: " && lose 1 "echo damaged >${file}" || return 1
  seen+=" unreadable=$(yes_if in_log udr 'UDR state load failed')"
  seen+="; missing: " && lose 2 "rm ${file}" || return 1
  mark # the UDM would look at its subscriptions by itself after 300 s only
  record '{$set: {ambr: {uplink: {value: 400, unit: 2}, downlink: {value: 500, unit: 2}}}}' || { seen+="; the UE-AMBR is not changed"; return 1; }
  notified() { said amf 'Nudm_SDM data change notification applied'; }
  wait_for 60 notified
  seen+=" change=$(yes_if notified)"
  udr_again 3 true || { seen+="; the UDR did not start again"; return 1; }
  wait_for 60 lost
  seen+="; normal: told=$(yes_if lost) restored=$(yes_if restored); ue-core: registered=$(yes_if registered) ping=$(yes_if ping_ue)"
  [[ "${seen}" == "damaged: told=yes/yes/yes restored=yes waiting=none unreadable=yes; missing: told=yes/yes/yes restored=yes waiting=none change=yes; normal: told=no restored=yes; ue-core: registered=yes ping=yes" ]]
}
register_amf() { # NAME INSTANCE [MEMBERS]: the status and the cause; 192.0.2.1 (RFC 5737) is nobody's address
  printf '%s %s' "$(ask "$1" "${AMF_CONTEXT}" -X PUT -d '{"amfInstanceId": "'"$2"'", "ratType": "NR",
    "guami": {"plmnId": {"mcc": "999", "mnc": "70"}, "amfId": "fffffe"},
    "deregCallbackUri": "http://192.0.2.1:9/dereg"'"${3:-}"'}')" "$(get "$1" 'd.get("cause")')"
}
holder() { # the AMF that is registered
  ask holder "${UE_DATA}/context-data/amf-3gpp-access" >/dev/null
  get holder "{'${second}': 'second', '${third}': 'third'}.get(d['amfInstanceId'], 'first')"
}
case_takeover() {
  local second=7c0f3a52-0000-4000-8000-000000000002 third=7c0f3a52-0000-4000-8000-000000000003
  local old=', "udrRestartInd": true, "lastSynchronizationTime": "2020-01-01T00:00:00Z"'
  start_core </dev/null || return 1
  seen="older: $(register_amf older "${second}" "${old}") $(holder)"
  seen+="; new: $(register_amf newer "${second}") $(holder)"
  seen+=" time=$(yes_if [ "$(get holder 'd["registrationTime"][:2]')" = 20 ]) members=$(get holder 'len({"udrRestartInd", "lastSynchronizationTime"} & set(d))')"
  stop udm && scale udm 1 || { seen+="; the UDM did not start again"; return 1; }
  seen+="; UDM anew: $(register_amf third "${third}" "${old}") $(holder)"
  [[ "${seen}" == "older: 403 INVALID_GUAMI first; new: 200 None second time=yes members=0; UDM anew: 403 INVALID_GUAMI second" ]]
}
case_framed() {
  local data="${UDM}/nudm-sdm/v2/imsi-${UE}"
  start_core '
    s.slice[0].session[0].ipv4_framed_routes = ["192.0.2.0/24"];
    s.slice[0].session[0].lbo_roaming_allowed = true;' </dev/null || return 1
  seen="sm-data: $(ask sm-data "${data}/sm-data") $(get sm-data 'list(d[0]["dnnConfigurations"].values())[0]["ipv4FrameRouteList"]')"
  seen+="; selection: $(ask smf-select "${data}/smf-select-data") $(get smf-select 'list(d["subscribedSnssaiInfos"].values())[0]["dnnInfos"][0]["lboRoamingAllowed"]')"
  seen+="; ping=$(yes_if ping_ue)"
  [[ "${seen}" == "sm-data: 200 [{'ipv4Mask': '192.0.2.0/24'}]; selection: 200 True; ping=yes" ]]
}
case_nested() {
  local at="${UDR}/policy-data/ues/imsi-${UE}/am-data"
  levels() { python3 -c 'import sys; n = int(sys.argv[1]) - 1; print("{\"subscCats\":[],\"verify\":" + "[" * n + "]" * n + "}")' "$1"; }
  category || { seen="the policy data is not stored"; return 1; }
  seen="64: $(ask nested-64 "${at}" -X PUT -d "$(levels 64)"); 65: $(ask nested-65 "${at}" -X PUT -d "$(levels 65)") $(get nested-65 'd["cause"]')"
  seen+="; stored: $(ask nested "${at}") $(get nested '1 + str(d["verify"]).count("[")')"
  category || { seen+="; the policy data is not removed"; return 1; }
  [[ "${seen}" == "64: 204; 65: 400 INVALID_MSG_FORMAT; stored: 200 64" ]]
}
case_quiet() {
  local ids="imsi-|suci-|msisdn-|imei-|imeisv-|${UE}|821000000101" line='Request for ue-[0-9a-f]{8}: [A-Z]+ /'
  count() { log_of udm | grep -cE -- "$1"; } # REGEX
  start_core </dev/null && again || { seen="${seen:-ue-core has not registered again}"; return 1; }
  release && ping_ue || { seen="the idle UE has not answered its page"; return 1; }
  seen="AMF: names=$(yes_if in_log amf 'ue-[0-9a-f]{8}') pages=$(yes_if in_log amf 'Paging sent to [1-9]') identities=$(log_of amf | grep -cE -- "${ids}"); "
  seen+="info: names=$(yes_if in_log udm 'ue-[0-9a-f]{8}') identities=$(count "${ids}") requests=$(count "${line}")"
  udm_is udm info,nextgcore_udmd::app=debug && fresh </dev/null || { seen+="; ue-core has not registered with debug"; return 1; }
  seen+="; debug:"
  for service in ueau uecm sdm; do seen+=" ${service}=$(yes_if in_log udm "${line}nudm-${service}/v[0-9]+/(imsi|suci)-")"; done
  seen+=" names=$(log_of udm | sed -nE "s/.*Request for (ue-[0-9a-f]{8}): .*\/imsi-${UE}(\/.*)?$/\1/p" | sort -u | grep -c .)"
  seen+=" SUCI with SUPI=$(log_of udm | grep 'suci-' | grep -cE "imsi-|${UE}")"
  [[ "${seen}" == "AMF: names=yes pages=yes identities=0; info: names=yes identities=0 requests=0; debug: ueau=yes uecm=yes sdm=yes names=1 SUCI with SUPI=0" ]]
}
