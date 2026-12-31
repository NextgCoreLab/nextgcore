# shellcheck shell=bash disable=SC2034,SC2154  # scenario.sh's
# The cases of verify-scp-nfs, sourced by the scenario.sh of verify-two-nfs. "1/0" is what each of
# two NFs was asked, or was chosen for. Every NF sends its requests through the SCP. Which of them leave
# the choice of the producer to it, too (NEXTGCORE_SBI_SCP_DISCOVERY=scp), each case says.
#
#   callbacks    #3445   Each notification of an NF goes through the SCP, and arrives. Those of the NRF
#                        go to the AMF directly.
#   own          #2931   The AUSF and the UDM find their producers. The UDM of the first UE is killed,
#                        and the next UE registers.
#   auth         #2931   The same when the SCP finds the UDM for the AUSF, and the UDR for the UDM.
#   policy       #2931   The PCF. A change of the policy data reaches the session. Then the UDR that has
#                        the subscription is stopped, and a change at the other one reaches it too.
#   subscribed   #2931   The SMF. The session has the subscribed AMBR. Its UDM is killed, the session is
#                        released, and nothing of it is left at the UDR.
#   access       #2931   The AMF, with two AUSFs and two UDMs. The confirmation goes to the AUSF of the
#                        vector and the unsubscribe to the UDM of the subscription, also when others are
#                        preferred by then. The NSSF is asked for a slice that the AMF does not serve.
#   sessions     #2931   The AMF, with an SMF for each of two DNNs, and two PCFs. A DNN of no SMF gives #90
#                        without a timer, and an emergency session goes to any SMF. Everything is
#                        released where it is.
#   restoration  #3647   The AMF and the SMF, with a UDM for each of two groups. One is killed and the UDR
#                        loses its data. The UE of the other group is restored at once, and that of the
#                        killed one when it is back.
#   events       #3548   The NEF. Each of two UDMs is asked for its own UE only.
#   consent      #2931   The DCCF. It collects with the consent of a user only, and ends that when the
#                        consent is taken back.
#   ranging      #2931   The LMF. It gets the Application Layer ID of a UE from the NEF, and asks the UE for
#                        its measurements. The UE names itself by its ProSe Layer-2 ID, and the UDR has another
#                        one for it, so the LMF takes no range from the answer (TS 23.586 §4.3.5).
# shellcheck source=../verify-two-nfs/cases.sh
source "$(dirname "${BASH_SOURCE[0]}")/../verify-two-nfs/cases.sh"
CASES="callbacks own auth policy subscribed access sessions restoration events consent ranging"
FURTHER="dccf lmf" LOG=scp

before_case() { roll scp || { seen="the SCP did not start"; return 1; }; } # its log is that of the case
delegates() { # NF...: the SCP finds their producers
  local d
  for d; do with_env "${d}" NEXTGCORE_SBI_SCP_DISCOVERY=scp || return; done
}
since() { # NF...: `asked`, `chosen` and `relayed` count from here on
  mark "$@"
  log_of scp | grep -c '' >"${S}/scp.mark"
}
scp_log() { log_of scp | tail -n "+$(($(cat "${S}/scp.mark" 2>/dev/null || echo 0) + 1))"; }
chosen() { # REGEX NF...: `1/0`, how often the SCP chose each of them, of `<service> <METHOD> <path>`
  local rx="$1" d out=""; shift
  scp_log | sed -nE 's#^.*SCP: ([A-Z]+) (https?://[^/ ]+)?/([^/ ]+)/[^/ ]+/([^? ]*)[^ ]* -> .* \(producer ([^ ,]+), attempt [0-9]+\).*$#\5 \3 \1 \4#p' \
    >"${S}/chosen.txt"
  for d; do out+="/$(grep -cE -- "^$(id_of "${d}") ${rx#^}" "${S}/chosen.txt")"; done
  echo "${out#/}"
}
found_by() { # REGEX NF...: who found these NFs for the requests: `SCP`, or the `NF` that sent them
  local rx="$1" d n=0 c=0; shift
  for d; do n=$((n + $(asked "${d}" "${rx}"))) c=$((c + $(chosen "${rx}" "${d}"))); done
  if ((n && c == n)); then echo SCP; elif ((n && !c)); then echo NF; else echo "SCP(${c} of ${n})"; fi
}
relayed() { scp_log | grep -cE -- "SCP callback: POST [^ ]*/$1/"; } # NAME: notifications to `.../NAME/<token>`
arrived() { # NAME NF: `all`, or how many the SCP has relayed and how many the NF has taken
  local r n
  r="$(relayed "$1")" n="$(asked "$2" "-callback POST .*$1/.* 20[0-9]\$")"
  if ((n && r == n)); then echo all; else echo "${r}/${n}"; fi
}
change_record() { # IMSI UPDATE, in JavaScript
  local answer
  answer="$(mongo "print('changed ' + db.subscribers.updateOne({imsi: '$1'}, $2).matchedCount);")"
  [[ "${answer}" == 'changed 1' ]] || { seen+=" the record is not changed: ${answer}"; return 1; }
}
policy_data() { # UDR IMSI: keep the SM policy data for `service_is`
  sbi 10 "$1" "nudr-dr/v2/policy-data/ues/imsi-$2/sm-data" >"${S}/policy.json"
}
service_is() { # UDR IMSI NAME: a change of the SM policy data at that UDR
  python3 - "${S}/policy.json" "$3" >"${S}/changed.json" 2>/dev/null <<'PY' \
    && [[ "$(sbi 10 "$1" "nudr-dr/v2/policy-data/ues/imsi-$2/sm-data" -o /dev/null -w '%{http_code}' \
      -X PUT -d "$(cat "${S}/changed.json")")" == 20[0-9] ]] || { seen+=" the policy data at $1 is not changed"; return 1; }
import json, sys
doc = json.load(open(sys.argv[1]))
for of_slice in doc["smPolicySnssaiData"].values():
    of_slice["smPolicyDnnData"]["internet"]["allowedServices"] = [sys.argv[2]]
print(json.dumps(doc))
PY
}
at_udr() { # IMSI RESOURCE...: the status of each, `200/404`
  local imsi="$1" r out=""; shift
  for r; do out+="/$(sbi 10 udr "nudr-dr/v2/subscription-data/imsi-${imsi}/context-data/${r}" -o /dev/null -w '%{http_code}')"; done
  echo "${out#/}"
}
AT_AMF=amf-3gpp-access AT_SMF=smf-registrations/1
prefer() { priority "$1" 1 && priority "$2" 9; } # NF OTHER

UPDATE='^nsmf-callback POST .id./sm-policy-notify/.id./update 204$'
NF_STATUS='^namf-callback POST nf-status-notify/.id. 20'
case_callbacks() {
  one_ue && with_env smf SMF_UDM=1 && core || return
  since amf smf pcf udm
  ue ue-1 "${UE_1}" && active ue-1 && settled || return
  change_record "${UE_1}" '{$set: {ambr: {uplink: {value: 400, unit: 2}, downlink: {value: 500, unit: 2}},
    "slice.0.session.0.ambr": {uplink: {value: 200, unit: 2}, downlink: {value: 300, unit: 2}}}}' || return
  wait_for 60 was_asked amf '/sdmsubscription-notify/'
  wait_for 60 was_asked smf '/sdm-notify/'
  policy_data udr "${UE_1}" && service_is udr "${UE_1}" verify || return
  wait_for 60 was_asked smf "${UPDATE}"
  ue_cli ue-1 'ps-release 1' >"${S}/release.txt"
  wait_for 60 was_asked amf '/sm-context-status/'
  settled
  seen="UDR-UDM=$(arrived udr-data-change udm) UDM-AMF=$(arrived sdmsubscription-notify amf) UDM-SMF=$(arrived sdm-notify smf)"
  seen+=" UDR-PCF=$(arrived policy-data-change-notify pcf) PCF-SMF=$(arrived sm-policy-notify smf) SMF-AMF=$(arrived sm-context-status amf)"
  down ausf || return # the NRF tells the AMF
  wait_for 60 was_asked amf "${NF_STATUS}"
  seen+=" NRF-AMF: arrived=$(yes_no was_asked amf "${NF_STATUS}") relayed=$(relayed nf-status-notify)"
  [[ "${seen}" == "UDR-UDM=all UDM-AMF=all UDM-SMF=all UDR-PCF=all PCF-SMF=all SMF-AMF=all NRF-AMF: arrived=yes relayed=0" ]]
}

VECTOR='^nudm-ueau POST ' OF_THE_UDM='^nudr-dr [A-Z]+ subscription-data/'
registrations() { # with two UDMs, of which one is killed after the first UE
  # With a user consent: without one the UDR answers 404, and its metrics do not say to what.
  two_ues "s.user_consent = {ANALYTICS: 'CONSENT_GIVEN'};" && core udm-2 && prefer udm-2 udm || return
  since udm udm-2 udr
  ue ue-1 "${UE_1}" && active ue-1 && settled || return
  seen="first: $(which_of "${VECTOR}" udm udm-2) UDM=$(found_by "${VECTOR}" udm udm-2) UDR=$(found_by "${OF_THE_UDM}" udr)"
  kill_nf udm-2 || return
  since udm udr
  ue ue-2 "${UE_2}" || return
  seen+="; next: $(yes_no active ue-2)"
  settled
  seen+=" $(which_of "${VECTOR}" udm) UDM=$(found_by "${VECTOR}" udm) UDR=$(found_by "${OF_THE_UDM}" udr)"
}
case_own() {
  registrations && [[ "${seen}" == "first: udm-2 UDM=NF UDR=NF; next: yes udm UDM=NF UDR=NF" ]]
}
case_auth() {
  delegates ausf udm udm-2 && registrations \
    && [[ "${seen}" == "first: udm-2 UDM=SCP UDR=SCP; next: yes udm UDM=SCP UDR=SCP" ]]
}

case_policy() {
  local read='^nudr-dr GET policy-data/ues/'
  one_ue && delegates pcf && with_env pcf PCF_POLICY_DATA_AUDIT_SECS=5 && core udr-2 && prefer udr udr-2 || return
  since udr udr-2 smf
  ue ue-1 "${UE_1}" && active ue-1 && settled || return
  seen="session: $(which_of "${read}" udr udr-2) UDR=$(found_by "${read}" udr udr-2)"
  policy_data udr "${UE_1}" # a read here would count as one of the PCF
  since udr smf
  service_is udr "${UE_1}" first || return
  wait_for 60 was_asked smf "${UPDATE}"
  settled
  seen+="; change: updates=$(asked smf "${UPDATE}") UDR=$(found_by "${read}" udr)"
  since udr-2 smf
  down udr || return
  wait_for 90 was_asked udr-2 "${SUBSCRIBE}" || { seen+="; no subscription at the other UDR"; return 1; }
  service_is udr-2 "${UE_1}" second || return
  wait_for 60 was_asked smf "${UPDATE}"
  settled
  seen+="; other UDR: subscriptions=$(asked udr-2 "${SUBSCRIBE}") updates=$(asked smf "${UPDATE}") UDR=$(found_by "${read}" udr-2)"
  [[ "${seen}" == "session: udr UDR=SCP; change: updates=1 UDR=SCP; other UDR: subscriptions=1 updates=1 UDR=SCP" ]]
}

case_subscribed() {
  one_ue 's.slice[0].session[0].ambr = {uplink: {value: 200, unit: 2}, downlink: {value: 300, unit: 2}};' \
    && with_env smf SMF_UDM=1 && delegates smf && core udm-2 && prefer udm-2 udm || return
  since udm udm-2
  ue ue-1 "${UE_1}" && active ue-1 && settled || return
  seen="AMBR=$(yes_no in_log smf 'subscribed SM data for DNN internet: .*sess_ambr_ul_bps: Some\(200000000\)')"
  # Only the SMF leaves the choice to the SCP.
  seen+=" chosen: subscription=$(chosen '^nudm-sdm POST [^/]*/sdm-subscriptions' udm udm-2)"
  seen+=" registration=$(chosen '^nudm-uecm PUT [^/]*/registrations/smf-registrations' udm udm-2) record=$(at_udr "${UE_1}" "${AT_SMF}")"
  kill_nf udm-2 || return
  ue_cli ue-1 'ps-release 1' >"${S}/release.txt"
  released() { [[ "$(at_udr "${UE_1}" "${AT_SMF}")" == 404 ]] && in_log smf 'SDM subscription .* deleted'; }
  wait_for 90 released
  seen+="; released: record=$(at_udr "${UE_1}" "${AT_SMF}") unsubscribed=$(yes_no in_log smf 'SDM subscription .* deleted')"
  seen+=" left=$(yes_no in_log smf 'left behind and will|outlives its session')"
  [[ "${seen}" == "AMBR=yes chosen: subscription=0/1 registration=0/1 record=200; released: record=404 unsubscribed=yes left=no" ]]
}

case_access() {
  local vector='^nausf-auth POST ue-authentications( |$)' confirm='^nausf-auth PUT ue-authentications/'
  local slices='^nnssf-nsselection GET ' subscribe='^nudm-sdm POST [^/]*/sdm-subscriptions'
  local unsubscribe='^nudm-sdm DELETE [^/]*/sdm-subscriptions' purge='^nudm-uecm PATCH [^/]*/registrations/amf-3gpp-access'
  of() { echo "$(which_of "$1" "$2" "$3") by $(found_by "$1" "$2" "$3")"; } # REGEX NF NF
  one_ue "${SST_2}" || return
  cp "${S}/base-gnb.yaml" "${S}/now/gnb.yaml"
  change gnb 's/^( *)- sst: 1$/&\
\1  sd: null\
\1- sst: 2/'
  patch_file nextgsim-configs gnb.yaml "${S}/now/gnb.yaml" && rm "${S}/now/gnb.yaml" && delegates amf \
    && core ausf-2 udm-2 && prefer ausf-2 ausf && prefer udm-2 udm || return
  since ausf ausf-2 udm udm-2 nssf
  ue ue-1 "${UE_1}" 'configured_nssai: {slices: [{sst: 1, sd: null}, {sst: 2, sd: null}]}' && active ue-1 && settled || return
  seen="vector: $(of "${vector}" ausf ausf-2); confirmation: $(of "${confirm}" ausf ausf-2)"
  seen+="; subscription: $(of "${subscribe}" udm udm-2); NSSF by $(found_by "${slices}" nssf)"
  prefer ausf ausf-2 && prefer udm udm-2 || return
  since udm udm-2
  leave ue-1
  wait_for 60 was_asked udm "${purge}"
  settled
  seen+="; unsubscribed: $(of "${unsubscribe}" udm udm-2); purged: $(of "${purge}" udm udm-2)"
  [[ "${seen}" == "vector: ausf-2 by SCP; confirmation: ausf-2 by NF; subscription: udm-2 by SCP; NSSF by SCP; unsubscribed: udm-2 by NF; purged: udm by SCP" ]]
}

case_sessions() {
  local no_smf='5GMM cause #90: payload not forwarded'
  one_ue "${IMS} s.slice[0].session.push({...s.slice[0].session[0], name: 'mms'});" || return
  nf smf 'served_slices: [{s_nssai: {sst: 1}, dnn: [internet]}]'
  nf smf-2 'served_slices: [{s_nssai: {sst: 1}, dnn: [ims]}]'
  change smf-2 's/10\.45\./10.46./; s/2001:db8:cafe:/2001:db8:caff:/'
  delegates amf && core smf-2 pcf-2 && prefer smf smf-2 && prefer pcf-2 pcf || return
  since smf smf-2 pcf pcf-2
  ue ue-1 "${UE_1}" "sessions: [$(session 1 internet), $(session 1 ims), $(session 1 mms),
    {type: Ipv4, s_nssai: null, apn: null, is_emergency: true}]" || return
  active ue-1 3
  wait_for 30 said ue-1 "${no_smf}"
  settled
  # The emergency session is at the preferred SMF.
  seen="created=$(each "${CREATE}" smf smf-2) SMF=$(found_by '^nsmf-pdusession POST sm-contexts( |$)' smf smf-2)"
  seen+=" #90=$(yes_no said ue-1 "${no_smf}") timer=$(yes_no said ue-1 'Back-off timer started')"
  seen+=" AM=$(associations_of am pcf)/$(associations_of am pcf-2) UE=$(associations_of ue pcf)/$(associations_of ue pcf-2)"
  prefer pcf pcf-2 && prefer smf-2 smf || return
  leave ue-1
  all_free() { is_free pcf && is_free pcf-2; }
  wait_for 60 all_free
  settled
  seen+="; released=$(each "${RELEASE}" smf smf-2) AM=$(each "${AM_DELETE}" pcf pcf-2) UE=$(each "${UE_DELETE}" pcf pcf-2)"
  seen+=" left=$(associations pcf)/$(associations pcf-2) not-named=$(metric amf amf_sbi_producer_not_named)"
  [[ "${seen}" == "created=2/1 SMF=SCP #90=yes timer=no AM=0/1 UE=0/1; released=2/1 AM=0/1 UE=0/1 left=0/0 not-named=0" ]]
}

case_restoration() {
  two_ues || return
  nf udm "served_subscribers: {group_id: one, ${RANGE_1}}"
  nf udm-2 "served_subscribers: {group_id: two, ${RANGE_2}}"
  with_env smf SMF_UDM=1 && delegates amf smf && core udm-2 && ue ue-1 "${UE_1}" && ue ue-2 "${UE_2}" \
    && active ue-1 && active ue-2 || return
  records() { echo "$(at_udr "${UE_1}" "${AT_AMF}" "${AT_SMF}") $(at_udr "${UE_2}" "${AT_AMF}" "${AT_SMF}")"; }
  waiting() { echo "$(metric amf amf_udm_restoration_waiting_ues)/$(metric smf smf_udm_restoration_waiting_sessions)"; }
  are() { [[ "$("$1")" == "$2" ]]; } # FUNCTION OUTPUT
  wait_for 30 are records "200/200 200/200"
  seen="before: $(records)"
  kill_nf udm-2 || return
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/udr -c udr -- sh -c 'rm "${NEXTGCORE_UDR_STATE_FILE:?}"' >"${S}/state-file.txt" 2>&1 \
    && down udr && scale udr 1 || { seen+="; the UDR did not start again"; return 1; }
  wait_for 180 are records "200/200 404/404"
  settled
  seen+="; one UDM: $(records) waiting=$(waiting)"
  revive udm-2 || return
  wait_for 240 are waiting 0/0 # a pause for a UDM that does not answer grows up to a minute
  wait_for 30 are records "200/200 200/200"
  seen+="; both: $(records) waiting=$(waiting)"
  [[ "${seen}" == "before: 200/200 200/200; one UDM: 200/200 404/404 waiting=1/1; both: 200/200 200/200 waiting=0/0" ]]
}

case_events() {
  delegates nef && case_nef || return
  # Only the NEF leaves the choice to the SCP. It deletes a subscription where it is.
  seen+="; chosen: subscribe=$(chosen '^nudm-ee POST ' udm udm-2) delete=$(chosen '^nudm-ee DELETE ' udm udm-2)"
  [[ "${seen}" == *"; chosen: subscribe=1/1 delete=0/0" ]]
}

case_consent() {
  local at='nudm-sdm' answer where
  collect() { # IMSI: the status and the Location of a request for its location
    sbi 20 dccf ndccf-datamanagement/v1/data-subscriptions -o /dev/null -w '%{http_code} %header{location}' -d "{
      \"dataNotifCorrId\": \"verify\", \"dataNotifUri\": \"http://127.0.0.1:9/verify\", \"dataCollectPurposes\": [\"ANALYTICS_GENERATION\"],
      \"dataSub\": {\"amfDataSub\": {\"eventList\": [{\"type\": \"LOCATION_REPORT\"}], \"supi\": \"imsi-$1\"}}}"
  }
  one_ue "s.user_consent = {ANALYTICS: 'CONSENT_GIVEN'};" && subscriber "${UE_2}" "${MSISDN_2}" "delete s.user_consent;" || return
  nf dccf 'user_consent: {required: true}'
  delegates dccf && core dccf && ue ue-1 "${UE_1}" && active ue-1 || return
  answer="$(collect "${UE_2}")"
  seen="none: ${answer%% *}"
  answer="$(collect "${UE_1}")" where="$(sed -E 's#^[0-9]+ (https?://[^/]+)?/?##' <<<"${answer}")"
  wait_for 30 in_log dccf 'created producer subscription on'
  seen+="; given: ${answer%% *} collected=$(yes_no in_log dccf 'created producer subscription on')"
  # The DCCF alone leaves the choice to the SCP.
  seen+=" UDM=$([[ "$(chosen "^${at} " udm)" != 0 ]] && echo SCP || echo NF)"
  settled; settled # until the UDR tells the UDM of changes
  change_record "${UE_1}" "{\$set: {user_consent: {ANALYTICS: 'CONSENT_NOT_GIVEN'}}}" || return
  wait_for 90 in_log dccf 'deleted producer subscription .*/namf-evts/v1/subscriptions/.* status=204'
  seen+="; taken back: at the AMF deleted=$(yes_no in_log dccf 'deleted producer subscription .*/namf-evts/v1/subscriptions/.* status=204')"
  seen+=" at the DCCF $(sbi 20 dccf "${where:-none}" -o /dev/null -w '%{http_code}' -X DELETE)"
  [[ "${seen}" == "none: 403; given: 201 collected=yes UDM=SCP; taken back: at the AMF deleted=yes at the DCCF 404" ]]
}

case_ranging() {
  local lookup='^nnef-ueid POST get-ueid-mapping' mapping
  range() { # the status of a request for the location of the first UE and its range to another
    sbi 40 lmf nlmf-loc/v1/determine-location -o /dev/null -w '%{http_code}' -d "{\"supi\": \"imsi-${UE_1}\", \"gpsi\": \"msisdn-${MSISDN_1}\",
      \"ncgi\": {\"plmnId\": {\"mcc\": \"999\", \"mnc\": \"70\"}, \"nrCellId\": \"000000010\"}, \"maxRespTime\": 20,
      \"supportedGADShapes\": [\"POINT_UNCERTAINTY_CIRCLE\"], \"requestedRangingSlResult\": [\"RANGING\"],
      \"relatedUes\": [{\"applicationlayerId\": \"BBB\", \"relatedUeType\": \"REFERENCE_UE\"}]}"
  }
  one_ue || return
  nf lmf 'positioning: {cells: [{id: verify, lat: 37.5665, lon: 126.9780, nrCgi: 999-70-000000010, coverageRadius: 800}]}'
  delegates lmf && core nef lmf && ue ue-1 "${UE_1}" && active ue-1 || return
  seen="no ID: location=$(range) NEF=$(chosen "${lookup}" nef) told=$(yes_no in_log lmf 'the NEF maps no Application Layer ID to it')"
  since
  # An operator can store a mapping at the UDR (TS 23.586 §4.3.5).
  mapping="$(sbi 10 udr nudr-dr/v2/application-data/ueid-mappings/verify -o /dev/null -w '%{http_code}' -X PUT \
    -d "{\"rsUeIdMappingInfo\": {\"appLayerId\": \"AAA\", \"gpsi\": \"msisdn-${MSISDN_1}\"}}")"
  # By the GPSI, then by the ID that came back.
  seen+="; ID: stored=${mapping} location=$(range) NEF=$(chosen "${lookup}" nef)"
  seen+=" UE-asked=$(yes_no in_log lmf 'SLPP ranging for .*: its report names an applicationLayerID the network does not map to it')"
  [[ "${seen}" == "no ID: location=200 NEF=1 told=yes; ID: stored=201 location=200 NEF=2 UE-asked=yes" ]]
}
