# shellcheck shell=bash disable=SC2034,SC2154  # scenario.sh's
# The cases of verify-two-nfs, sourced by scenario.sh. "1/0" is what each of two NFs was asked.
#
#   slices         #2813   Two SMFs serve a slice each. Each gets the session of its slice only. For a
#                          DNN that no SMF has in its slice the UE is told so with a back-off timer,
#                          no SMF is asked, and the UE asks again after it.
#   restored       #2777   The AMF and the UE have lost their context. The UE sets its session up at
#                          another SMF. The first one is told by the UDM and ends its session, the new
#                          one goes on.
#   policy-retry   #2835   The PCF of a UE is down while the UE deregisters. It gets the deletes of both
#                  #3896   policy associations when it is back, and the other PCF gets none.
#   first-down     #3532   The preferred PCF and UDM are down but registered. A UE registers at the
#                  #3896   others, and these get its deletes also when the first ones are back.
#   ranges         #3511   Two UDRs with a database and a range of subscribers each. Each is asked for
#                          its own UE only. A new UE of a UDR that is down is refused, and the other UDR
#                          is not asked for it.
#   routing        #3511   Two AUSFs and two UDMs, by Routing Indicator and range: the same.
#   policy-data    #3529   The PCF subscribes at each group of UDRs. A change at one reaches the SM
#                          policy of its UE. A new group gets a subscription, and the others keep theirs
#                          when it ends.
#   groups         #3528   Two UDMs that have a group only. The NRF asks the UDR for the group of a
#                  #3540   subscriber, also when the UDR wants an access token, and answers with the
#                          UDM of that group. Without the UDR it answers with both, at once, and warns
#                          once without the subscriber.
#   easdf          #3060   Two EASDFs with a DNN each. Each gets the DNS context of its DNN. When one is
#                          down another one of that DNN gets it.
#   nef            #3548   A NEF without addresses of a UDM. Each of two UDMs is asked for its own UE
#                  #3883   only, the AF gets the reports, and for a UE of nobody the answer is 503.
CASES="slices restored policy-retry first-down ranges routing policy-data groups easdf nef"

UE_1=999700000001001 MSISDN_1=821000001001
UE_2=999700000002001 MSISDN_2=821000002001
RANGE_1="supi_ranges: [{start: '999700000001000', end: '999700000001999'}]"
RANGE_2="supi_ranges: [{start: '999700000002000', end: '999700000002999'}]"
IMS="s.slice[0].session.push({...s.slice[0].session[0], name: 'ims'});"
SST_2="s.slice.push({...JSON.parse(JSON.stringify(s.slice[0])), sst: 2, default_indicator: false});"
SECOND_DB=verify_two_nfs
session() { echo "{type: Ipv4, s_nssai: {sst: $1, sd: null}, apn: $2, is_emergency: false}"; } # SST DNN
one_ue() { subscriber "${UE_1}" "${MSISDN_1}" "${1:-}"; } # [JAVASCRIPT]
two_ues() { one_ue "${1:-}" && subscriber "${UE_2}" "${MSISDN_2}" "${1:-}"; }

CREATE='^nsmf-pdusession POST sm-contexts 201$'
RELEASE='^nsmf-pdusession POST sm-contexts/.id./release '
AM_DELETE='^npcf-am-policy-control DELETE policies/.id. '
UE_DELETE='^npcf-ue-policy-control DELETE policies/.id. '
associations_of() { metric "$2" "pcf_policy_associations{policy=\"$1\"}"; } # am|ue|sm PCF
associations() { # PCF: of all kinds, that it has now
  metrics "$1" | awk '/^pcf_policy_associations[{ ]/ {n += $2; found = 1} END {if (found) print n + 0; else print "none"}'
}
is_free() { [[ "$(associations "$1")" == 0 ]]; }

NOT_FORWARDED='5GMM cause #91: payload not forwarded'
case_slices() {
  one_ue "${IMS} ${SST_2}" || return
  nf amf; nf nssf
  nf smf 'served_slices: [{s_nssai: {sst: 1}, dnn: [internet]}]'
  nf smf-2 'served_slices: [{s_nssai: {sst: 2}, dnn: [internet]}]'
  change smf-2 's/10\.45\./10.46./; s/2001:db8:cafe:/2001:db8:caff:/'
  change amf 's/^( *)- sst: 1$/&\
\1- sst: 2/'
  cp "${S}/base-gnb.yaml" "${S}/now/gnb.yaml"
  change gnb 's/^( *)- sst: 1$/&\
\1  sd: null\
\1- sst: 2/'
  patch_file nextgsim-configs gnb.yaml "${S}/now/gnb.yaml" && rm "${S}/now/gnb.yaml" && core smf-2 || return
  mark smf smf-2
  ue ue-1 "${UE_1}" 'configured_nssai: {slices: [{sst: 1, sd: null}, {sst: 2, sd: null}]}' \
    "sessions: [$(session 1 internet), $(session 2 internet), $(session 1 ims)]" || return
  active ue-1 2
  wait_for 20 said ue-1 "${NOT_FORWARDED}"
  seen="no-smf=$(yes_no said ue-1 "${NOT_FORWARDED}") back-off=$(yes_no said ue-1 'Back-off timer started for .*"ims"')"
  seen+=" again=$(yes_no wait_for 240 said ue-1 "${NOT_FORWARDED}" 2)"
  seen+=" active=$(log_of_ue ue-1 | grep -c 'is now ACTIVE') asked=$(each '^nsmf-pdusession POST sm-contexts ' smf smf-2)"
  [[ "${seen}" == "no-smf=yes back-off=yes again=yes active=2 asked=1/1" ]]
}

case_restored() {
  one_ue || return
  nf smf; nf smf-2
  change smf-2 's/10\.45\./10.46./; s/2001:db8:cafe:/2001:db8:caff:/'
  with_env smf SMF_UDM=1 && with_env smf-2 SMF_UDM=1 && core smf-2 && priority smf 1 && priority smf-2 2 || return
  mark smf smf-2
  ue ue-1 "${UE_1}" && active ue-1 || return
  seen="first: $(each "${CREATE}" smf smf-2)"
  # The AMF first: so the UE cannot deregister when it ends.
  down amf && down ue-1 && priority smf 9 && scale amf 1 && wait_for 60 registered amf && gnb_ready || return
  mark smf smf-2 pcf
  ue ue-1 "${UE_1}" && active ue-1 || return
  settled
  seen+="; again: $(each "${CREATE}" smf smf-2) ended=$(yes_no in_log smf 'PFCP Session Deletion successful')"
  seen+=" policies=$(associations_of sm pcf) deleted=$(asked pcf '^npcf-smpolicycontrol POST sm-policies/.id./delete 204$')"
  seen+=" released=$(asked smf-2 "${RELEASE}")"
  [[ "${seen}" == "first: 1/0; again: 0/1 ended=yes policies=1 deleted=1 released=0" ]]
}

case_policy_retry() {
  one_ue && core pcf-2 && priority pcf 9 && priority pcf-2 1 || return
  mark pcf pcf-2
  ue ue-1 "${UE_1}" && active ue-1 || return
  seen="has=$(associations pcf)/$(associations pcf-2)"
  kill_nf pcf-2 || return
  leave ue-1
  # The AMF tries for 15 s.
  wait_for 14 in_log amf 'the delete of Am policy association .* failed \(attempt 1' || { seen+=" no try is seen"; return 1; }
  revive pcf-2 || return
  wait_for 60 is_free pcf-2
  seen+=" AM=$(each "${AM_DELETE}" pcf pcf-2) UE=$(each "${UE_DELETE}" pcf pcf-2) left=$(associations pcf)/$(associations pcf-2)"
  [[ "${seen}" == "has=0/3 AM=0/1 UE=0/1 left=0/0" ]]
}

case_first_down() {
  one_ue && core pcf-2 udm-2 && priority pcf 9 && priority udm 9 && priority pcf-2 1 && priority udm-2 1 \
    && kill_nf pcf-2 && kill_nf udm-2 || return
  mark pcf udm
  ue ue-1 "${UE_1}" || return
  seen="session=$(yes_no active ue-1) refused=$(log_of_ue ue-1 | grep -c 'Registration Reject')"
  revive pcf-2 && revive udm-2 && priority pcf-2 1 && priority udm-2 1 || return
  leave ue-1
  wait_for 60 is_free pcf
  settled
  seen+=" AM=$(each "${AM_DELETE}" pcf pcf-2) UE=$(each "${UE_DELETE}" pcf pcf-2) SDM=$(each '^nudm-sdm DELETE ' udm udm-2)"
  seen+=" left=$(associations pcf)/$(associations pcf-2) $(metric udm udm_sdm_subscriptions)/$(metric udm-2 udm_sdm_subscriptions)"
  [[ "${seen}" == "session=yes refused=0 AM=1/0 UE=1/0 SDM=1/0 left=0/0 0/0" ]]
}


OF_A_UE='^nudr-dr [A-Z]+ (subscription-data|policy-data/ues)/.id./'
case_ranges() {
  one_ue && in_second_db "${UE_2}" "${MSISDN_2}" || return
  nf udr "served_subscribers: {group_id: one, ${RANGE_1}}"
  nf udr-2 "served_subscribers: {group_id: two, ${RANGE_2}}"
  change udr-2 "s#^(db_uri: .*/)nextgcore\$#\1${SECOND_DB}#"
  core udr-2 || return
  mark udr udr-2
  ue ue-1 "${UE_1}" || return
  seen="one: $(yes_no active ue-1) $(which_of "${OF_A_UE}" udr udr-2)"
  mark udr udr-2
  ue ue-2 "${UE_2}" || return
  seen+="; two: $(yes_no active ue-2) $(which_of "${OF_A_UE}" udr udr-2)"
  down ue-2 udr-2 || return
  mark udr
  ue ue-2 999700000002002 || return
  seen+="; without: refused=$(yes_no wait_for 60 said ue-2 'Registration Reject') $(which_of "${OF_A_UE}" udr)"
  [[ "${seen}" == "one: yes udr; two: yes udr-2; without: refused=yes none" ]]
}

case_routing() {
  two_ues || return
  nf ausf "served_subscribers: {routing_indicators: ['0'], ${RANGE_1}}"
  nf ausf-2 "served_subscribers: {routing_indicators: ['17'], ${RANGE_2}}"
  nf udm "served_subscribers: {routing_indicators: ['0'], ${RANGE_1}}"
  nf udm-2 "served_subscribers: {routing_indicators: ['17'], ${RANGE_2}}"
  core ausf-2 udm-2 || return
  local n imsi ri of_ue='^nudm-(sdm|ueau|uecm) '
  for n in 1 2; do
    if [[ "${n}" == 1 ]]; then imsi="${UE_1}" ri=0; else imsi="${UE_2}" ri=17; fi
    mark ausf ausf-2 udm udm-2
    ue "ue-${n}" "${imsi}" "routing_indicator: '${ri}'" || return
    seen+="${seen:+; }${ri}: $(yes_no active "ue-${n}") $(which_of '^nausf-auth ' ausf ausf-2) $(which_of "${of_ue}" udm udm-2)"
    mark ausf ausf-2 udm udm-2
    leave "ue-${n}"
    settled
    seen+=" leaves: $(which_of '^nudm-sdm DELETE ' udm udm-2) $(which_of "${of_ue}" udm udm-2)"
  done
  [[ "${seen}" == "0: yes ausf udm leaves: udm udm; 17: yes ausf-2 udm-2 leaves: udm-2 udm-2" ]]
}

case_policy_data() {
  local notify='^npcf-callback POST policy-data-change-notify/.id. ' update='^nsmf-callback POST .id./sm-policy-notify/.id./update 204$'
  one_ue && in_second_db "${UE_2}" "${MSISDN_2}" || return
  nf udr "served_subscribers: {group_id: one, ${RANGE_1}}"
  nf udr-2 "served_subscribers: {group_id: two, ${RANGE_2}}"
  nf udr-3 "served_subscribers: {group_id: three, supi_ranges: [{start: '999700000003000', end: '999700000003999'}]}"
  change udr-2 "s#^(db_uri: .*/)nextgcore\$#\1${SECOND_DB}#"
  with_env pcf PCF_POLICY_DATA_AUDIT_SECS=5 && core udr-2 && ue ue-1 "${UE_1}" && active ue-1 && ue ue-2 "${UE_2}" && active ue-2 || return
  settled
  local d
  for d in udr udr-2; do
    mark pcf smf
    if [[ "${d}" == udr ]]; then services "${d}" "${UE_1}"; else services "${d}" "${UE_2}"; fi
    wait_for 30 was_asked smf "${update}"
    settled
    seen+="${d}: $(asked pcf "${notify}")/$(asked smf "${update}") "
  done
  mark udr udr-2
  start udr-3 || return
  wait_for 30 was_asked udr-3 "${SUBSCRIBE}"
  seen+="new=$(asked udr-3 "${SUBSCRIBE}")"
  down udr-3 && settled || return
  seen+=" others=$(each "${SUBSCRIBE}" udr udr-2)"
  [[ "${seen}" == "udr: 1/1 udr-2: 1/1 new=1 others=0/0" ]]
}
SUBSCRIBE='^nudr-dr POST policy-data/subs-to-notify 201$'
services() { # UDR IMSI: a change of the SM policy data at that UDR
  sbi 10 "$1" "nudr-dr/v2/policy-data/ues/imsi-$2/sm-data" -o /dev/null -X PATCH -H 'Content-Type: application/merge-patch+json' \
    -d '{"smPolicySnssaiData":{"01":{"snssai":{"sst":1},"smPolicyDnnData":{"internet":{"dnn":"internet","allowedServices":["verify"]}}}}}'
}

udms_of() { # SUPI: which UDMs the NRF gives for it, as the AMF asks, then the seconds that it took
  at_nrf smf "nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type=SMF&supi=imsi-$1" -w '\n%{time_total}' | python3 -c '
import json, sys
body, took = sys.stdin.read().rsplit("\n", 1)
names = {sys.argv[1]: "udm", sys.argv[2]: "udm-2"}
found = sorted(names.get(n["nfInstanceId"], "?") for n in json.loads(body)["nfInstances"])
print("+".join(found) or "none", "late" if float(took) > 2 else "")' "$(id_of udm)" "$(id_of udm-2)" 2>/dev/null | xargs
}
case_groups() {
  local d
  nf udm 'served_subscribers: {group_id: one}'
  nf udm-2 'served_subscribers: {group_id: two}'
  nf udr-2 "group_id_map: [{supi_prefix: imsi-999700000001, nf_group_ids: {UDM: one}}, {supi_prefix: imsi-999700000002, nf_group_ids: {UDM: two}}]"
  nf nrf # it asks the UDR with a token of its own
  for d in nrf udr-2; do change "${d}" $'s/^( +)sbi:$/&\\\n\\1  oauth2: {require: true}/'; done
  core udm-2 udr-2 && down udr || return
  seen="no-token=$(sbi 10 udr-2 "nudr-dr/v2/subscription-data/imsi-${UE_1}/context-data/amf-3gpp-access" -o /dev/null -w '%{http_code}')"
  seen+=" one=$(udms_of "${UE_1}") two=$(udms_of "${UE_2}")"
  kill_nf udr-2 || return # it stays registered
  seen+=" without=$(udms_of 999700000001002),$(udms_of 999700000002002)"
  seen+=" warned=$(log_of nrf | grep -c 'no UDR told the NF group of a subscriber') named=$(log_of nrf | grep -cE '99970000000[12]00')"
  [[ "${seen}" == "no-token=401 one=udm two=udm-2 without=udm+udm-2,udm+udm-2 warned=1 named=0" ]]
}

case_easdf() {
  local context='^neasdf-dnscontext POST dns-contexts 201$'
  dns() { echo "dns: {listeners: [{address: 0.0.0.0, port: 5353, dnn: $1, s_nssai: {sst: 1}}], advertise_addresses: ['192.0.2.$2']}"; } # DNN N
  one_ue "${IMS}" || return
  nf easdf "$(dns internet 1)" 'enabled: true'
  nf easdf-2 "$(dns ims 2)" 'enabled: true'
  nf easdf-3 "$(dns internet 3)" 'enabled: true'
  with_env smf SMF_EASDF=1 'SMF_EASDF_EDGE_FQDN=*.edge.example.com' && core easdf easdf-2 || return
  mark easdf easdf-2
  ue ue-1 "${UE_1}" "sessions: [$(session 1 internet), $(session 1 ims)]" && active ue-1 2 || return
  seen="both=$(each "${context}" easdf easdf-2)"
  kill_nf easdf && start easdf-3 && priority easdf-3 9 || return
  mark easdf-2 easdf-3
  ue_cli ue-1 'ps-establish IPv4 --sst 1 --dnn internet' >"${S}/establish.txt"
  active ue-1 3
  seen+=" then=$(each "${context}" easdf-2 easdf-3) active=$(log_of_ue ue-1 | grep -c 'is now ACTIVE')"
  [[ "${seen}" == "both=1/1 then=0/1 active=3" ]]
}

case_nef() {
  two_ues || return
  nf udm "served_subscribers: {${RANGE_1}, gpsi_ranges: [{pattern: '^msisdn-821000001[0-9]+\$'}]}"
  nf udm-2 "served_subscribers: {${RANGE_2}, gpsi_ranges: [{pattern: '^msisdn-821000002[0-9]+\$'}]}"
  core udm-2 nef && ue ue-1 "${UE_1}" && ue ue-2 "${UE_2}" && active ue-1 && active ue-2 || return
  local n msisdn answer
  reported() { [[ "$(reports_of "$1")" != 0 ]]; }
  for n in 1 2; do
    if [[ "${n}" == 1 ]]; then msisdn="${MSISDN_1}"; else msisdn="${MSISDN_2}"; fi
    mark udm udm-2
    answer="$(t8 "${msisdn}")"
    wait_for 60 reported "${msisdn}"
    seen+="${n}: ${answer##*$'\n'} $(which_of '^nudm-(ee|sdm) ' udm udm-2) report=$(reports_of "${msisdn}")"
    mark udm udm-2
    answer="$(sed -nE 's#^(https?://[^/]+)?(/3gpp-.*)#\2#p' <<<"${answer}")"
    seen+=" DELETE=$(sbi 20 nef "${answer#/}" -o /dev/null -w '%{http_code}' -X DELETE) $(which_of '^nudm-ee DELETE ' udm udm-2); "
  done
  mark udm udm-2
  answer="$(t8 821000003001)"
  seen+="nobody: ${answer##*$'\n'} $(which_of '^nudm-(ee|sdm) ' udm udm-2)"
  [[ "${seen}" == "1: 201 udm report=1 DELETE=204 udm; 2: 201 udm-2 report=1 DELETE=204 udm-2; nobody: 503 none" ]]
}
reports_of() { "${K[@]}" logs deploy/nef -c af 2>/dev/null | grep '^got ' | grep -c "\"trackingAreaId\".*\"msisdn\":\"$1\""; }
t8() { # MSISDN: the answer, its Location and its status, a line each
  sbi 40 nef 3gpp-monitoring-event/v1/verify/subscriptions -w '\n%header{location}\n%{http_code}' -d "{\"msisdn\":\"$1\",
    \"monitoringType\":\"LOCATION_REPORTING\",\"notificationDestination\":\"http://127.0.0.1:7780/\",\"monitorExpireTime\":\"2099-01-01T00:00:00Z\"}"
}
