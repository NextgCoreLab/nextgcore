# shellcheck shell=bash
# The cases with network slices, sourced by scenario.sh: the AMF with the NSSF, and with SMFs and
# NRFs of network slice instances (slice-nfs.yaml).
#
#   configured  #3274  A UE has two slices and asks for both, and the AMF serves one. The NSSF is
#               #3285  asked, and the UE gets the Configured NSSAI that it gives. When the AMF
#               #4025  serves both, the UE has both. It is told its Configured NSSAI here too, as it
#               #4033  has said that it asks for its default configured slices.
#   slice-groups       The two slices have no group in common (NSSRG): the UE has one of them, none
#               #3285  is rejected, and it is told a Configured NSSAI with that one. With a group in
#               #3909  common it has both, and is told so, as its subscription has changed. The NSSF,
#               #3959  asked for a slice that is not served, leaves out the one without the common
#                      group too.
#   instances   #3619  The NSSF names a network slice instance: the session is at the SMF that
#               #3724  lists it, also one with a comma in its name. Without that SMF it is at one
#                      that lists none, and then at one of another instance. The profiles at the
#                      NRF have the lists, also after a restart of the NRF.
#   other-nrf   #3619  The NSSF names another NRF for the instance. The AMF asks it over TLS and
#                      takes its SMF when that NRF is one of those it may ask, and else does not
#                      ask it.
#   nsag        #3716  Another AMF reports a slice group for the area. A connected UE is told, once,
#                      and again when the group is gone. An idle UE is not paged, and is told on
#                      its next connection only what holds then. The AMF ends its subscription.
#   report      #3716  The gNB names a slice group and the AMF reports it: the UE is told, and
#                      told the other one after the gNB has changed it. The report is there again
#                      after a restart of the NSSF. It is gone a while after the gNB, and at once
#                      when the AMF stops.
CASES+=" configured slice-groups instances other-nrf nsag report"

AVAILABILITY=http://nssf:7777/nnssf-nssaiavailability/v1/nssai-availability/7c0f3a52-0000-4000-8000-000000000002
OTHER_NRF=https://nrf-2:7777
TLS=(--http2 --cacert /etc/nextgcore/certs/ca.crt --cert /etc/nextgcore/certs/pcf.crt --key /etc/nextgcore/certs/pcf.key)

set_up_slices() { # what the AMF, the NSSF and the gNB get, from what they have
  config nextgsim-configs gnb.yaml >"${S}/gnb.yaml"
  [[ "$(grep -c '^amf:$' "${S}/amf.yaml") $(grep -c '^        - sst: 1$' "${S}/amf.yaml") $(grep -c '^      nsi:$' "${S}/nssf.yaml") $(grep -c '^nssai:$' "${S}/gnb.yaml")" == "1 1 1 1" ]] || return 1
  sed 's/^amf:$/&\n  ask_nssf: always/' "${S}/amf-core.yaml" >"${S}/amf-asks.yaml"
  sed 's/^amf:$/&\n  ask_nssf: always\n  report_slices: true/' "${S}/amf-core.yaml" >"${S}/amf-reports.yaml"
  sed 's/^        - sst: 1$/&\n        - sst: 2/' "${S}/amf-core.yaml" >"${S}/amf-two.yaml"
  local id
  for id in 7 8; do
    { cat "${S}/gnb.yaml"; printf 'slice_groups: [{id: %s, slices: [{sst: 1, sd: null}]}]\n' "${id}"; } >"${S}/gnb-${id}.yaml"
  done
  instance nsi-1 >"${S}/nssf-1.yaml" && instance 'Slice A, 1' >"${S}/nssf-comma.yaml" \
    && instance nsi-3 "${OTHER_NRF}" >"${S}/nssf-far.yaml"
}
instance() { # ID [NRF]: the NSSF's configuration, where SST 1 has this network slice instance
  awk -v id="$1" -v nrf="${2:-}" '/^      nsi:$/ {on = 1}
    on && /- uri: / {if (nrf) sub(/uri: .*/, "uri: " nrf); print; print "          nsi_id: \"" id "\""; on = 0; next} {print}' "${S}/nssf.yaml"
}
nssf_is() { # NAME: the NSSF runs with $S/NAME.yaml, and the AMF starts anew after it
  [[ "${NSSF_NOW}" != "$1" ]] || return 0
  NSSF_NOW="not known" AMF_NOW="not known"
  stop nssf && patch_file nextgcore-configs nssf.yaml "${S}/$1.yaml" && scale nssf 1 && NSSF_NOW="$1"
}
gnb_is() { # NAME: the gNB runs with $S/NAME.yaml. It gets nr-cli again from the first UE
  [[ "${GNB_NOW}" != "$1" ]] || return 0
  GNB_NOW="not known"
  patch_file nextgsim-configs gnb.yaml "${S}/$1.yaml" && roll gnb && scale ue 1 \
    && gnb_cli gnb ue-list >"${S}/gnb.txt" && scale ue 0 && GNB_NOW="$1"
}
other_nrfs() { # [URI]: the NRFs that the AMF may ask, but for its own
  [[ "${OTHERS_NOW}" != "${1:-}" ]] || return 0
  OTHERS_NOW="not known" AMF_NOW="not known"
  local name=NEXTGCORE_NRF_OTHER_INSTANCES
  "${K[@]}" set env deployment/amf "${name}${1:+=$1}$([[ -n "${1:-}" ]] || echo -)" >/dev/null && OTHERS_NOW="${1:-}"
}
restore_slices() {
  local rc=0 nf
  for nf in smf-nsi-1 smf-nsi-2 smf-nsi-3 nrf-2; do scale "${nf}" 0 || rc=1; done
  scale amf 1 && scale gnb 1 && scale smf 1 && nssf_is nssf && other_nrfs && gnb_is gnb || rc=1
  return "${rc}"
}

serving_smf() { # the SMF at which the last session was created
  local ip
  ip="$(since_amf | sed -nE 's/.*Calling SMF SM Context Create: ([0-9.]+):.*/\1/p' | tail -1)"
  "${K[@]}" get pods -l app.kubernetes.io/part-of=nextgcore \
    -o jsonpath='{range .items[*]}{.status.podIP} {.metadata.labels.app\.kubernetes\.io/name}{"\n"}{end}' \
    | awk -v ip="${ip:-none}" '$1 == ip {print $2; found = 1} END {if (!found) print "none"}'
}
id_of() { # DEPLOYMENT: its nfInstanceId. The one of the SMF is not that of the base (lib/smf_instance_id.py)
  local nf
  nf="$(tr '[:lower:]' '[:upper:]' <<<"${1%%-*}")"
  "${K[@]}" get deployment "$1" -o jsonpath="{.spec.template.spec.containers[0].env[?(@.name=='NEXTGCORE_${nf}_INSTANCE_ID')].value}"
}
at_nrf() { # NAME NRF DEPLOYMENT: the status of the DEPLOYMENT's profile there, which is $S/NAME.json
  # An SMF registers as UNDISCOVERABLE until it has its UPF, and no AMF gets it until then: that instead of 200.
  local id status
  id="$(id_of "$3")"
  [[ -n "${id}" ]] || { echo "no nfInstanceId of $3"; return; }
  status="$(ask "$1" "$2/nnrf-nfm/v1/nf-instances/${id}" "${TLS[@]}")"
  [[ "${status}" != 200 || "$(get "$1" 'd["nfStatus"]')" == REGISTERED ]] || status="$(get "$1" 'd["nfStatus"]')"
  echo "${status}"
}
profile() { # DEPLOYMENT: the status and `nsiList` of its profile at the NRF
  printf '%s %s' "$(at_nrf profile https://nrf:7777 "$1")" "$(get profile 'd.get("nsiList")')"
}
lists() { echo "$(profile smf-nsi-1); $(profile smf-nsi-2); $(profile smf)"; }
LISTS="200 ['nsi-1']; 200 ['Slice A, 1']; 200 None"
listed() { [[ "$(lists)" == "${LISTS}" ]]; }
all_known() { # the NRF has every NF that the cases need, after its restart
  local nf
  listed || return 1
  for nf in amf ausf udm udr pcf nssf; do [[ "$(profile "${nf}")" == "200 "* ]] || return 1; done
}
nssf_has() { [[ "$(metric nssf "$1")" == "$2" ]]; } # METRIC NUMBER
reported() { nssf_has nssf_nssai_availability_nfs 1; }
not_reported() { nssf_has nssf_nssai_availability_nfs 0; }
groups() { # what ue-core was told of its slice groups, all since `mark`
  since_ue | sed -nE 's/.*Slice groups \(NSAG\): \[(.*)\].*/\1/p' | sed -E 's/ with priority 255 for 1/ on 1/g; s/^$/none/' | paste -sd, -
}
told_groups() { [[ "$(groups)" == "$1" ]]; }

BOTH='configured_nssai: {slices: [{sst: 1, sd: null}, {sst: 2, sd: null}]}'
allowed() { since_amf | sed -nE 's/.*UE [0-9]+: Allowed NSSAI \[([^]]*)\], rejected for the PLMN \[([^]]*)\], for the registration area \[([^]]*)\].*/allowed \1, rejected \2\/\3/p' | tail -1; }
given() { since_ue | sed -nE 's/.*The network configured ([0-9]+) S-NSSAI.*/\1/p' | xargs; }

case_configured() {
  local add='s.slice.push({...s.slice[0], sst: 2, default_indicator: false});'
  udm_is udm && nssf_is nssf && amf_is amf-core && fresh "${add}" <<<"${BOTH}" || return 1
  seen="one is served: $(allowed), configured $(given)"
  amf_is amf-two && fresh "${add}" <<<"${BOTH}" || { seen="one is served; then: ${seen}"; return 1; }
  seen+="; both: $(allowed), configured $(given)"
  [[ "${seen}" == "one is served: allowed 1, rejected /2, configured 2; both: allowed 1, 2, rejected /, configured 2" ]]
}
case_slice-groups() {
  local data="${UDM}/nudm-sdm/v2/imsi-${UE}/am-data?supported-features=400"
  with() { # GROUPS of SST 2, in JavaScript; those of SST 1 are ['1']
    fresh "s.slice[0].nssrg = ['1']; s.slice.push({...s.slice[0], sst: 2, default_indicator: false, nssrg: $1});" <<<"${BOTH}"
  }
  in_data() { # what the AMF is told of them
    echo "$(ask am "${data}") $(get am '" ".join("%s:%s" % (k, "+".join(v["subscribedNsSrgList"])) for k, v in sorted(d["nssai"]["additionalSnssaiData"].items()))')"
  }
  udm_is udm && nssf_is nssf && amf_is amf-two && with "['2']" || return 1
  seen="none in common: $(in_data), $(allowed), configured $(given)"
  with "['1', '2']" || { seen+="; one in common: not registered"; return 1; }
  seen+="; one in common: $(in_data), $(allowed), configured $(given)"
  amf_is amf-core && with "['2']" || { seen+="; one is served: not registered"; return 1; }
  seen+="; one is served: $(allowed), configured $(given)"
  [[ "${seen}" == "none in common: 200 1:1 2:2, allowed 1, rejected /, configured 1; one in common: 200 1:1 2:1+2, allowed 1, 2, rejected /, configured 2; one is served: allowed 1, rejected /2, configured 1" ]]
}
case_instances() {
  local fits='PDU session on 1: the SMF is one of network slice instance' none='PDU session on 1: the SMF lists no network slice instance'
  local other='PDU session on 1: no SMF of network slice instance .* so it goes to one of another instance'
  SLICE_NFS="smf-nsi-1 smf-nsi-2"
  udm_is udm && scale smf-nsi-1 1 && scale smf-nsi-2 1 || { seen="the SMFs did not start"; return 1; }
  wait_for 90 listed
  seen="at the NRF: $(lists)"
  nssf_is nssf-1 && amf_is amf-asks && fresh </dev/null || { seen+="; nsi-1: no session"; return 1; }
  seen+="; nsi-1: $(serving_smf) $(yes_if said amf "${fits}")"
  nssf_is nssf-comma && amf_is amf-asks && fresh </dev/null || { seen+="; Slice A, 1: no session"; return 1; }
  seen+="; Slice A, 1: $(serving_smf) $(yes_if said amf "${fits}")"
  stop smf-nsi-2 && fresh </dev/null || { seen+="; without it: no session"; return 1; }
  seen+="; without it: $(serving_smf) $(yes_if said amf "${none}")"
  stop smf && fresh </dev/null || { seen+="; without smf: no session"; return 1; }
  seen+="; without smf: $(serving_smf) $(yes_if said amf "${other}")"
  scale smf 1 && scale smf-nsi-2 1 && roll nrf || { seen+="; the NRF did not start again"; return 1; }
  seen+="; the NRF anew: $(yes_if wait_for 240 all_known)"
  scale smf-nsi-1 0 && scale smf-nsi-2 0
  [[ "${seen}" == "at the NRF: ${LISTS}; nsi-1: smf-nsi-1 yes; Slice A, 1: smf-nsi-2 yes; without it: smf yes; without smf: smf-nsi-1 yes; the NRF anew: yes" ]]
}
case_other-nrf() {
  local not_asked='The NRF https://nrf-2:7777 of a network slice instance is not asked'
  asked() { log_of nrf-2 | grep -c 'NF Discovery: target=SMF, requester=AMF'; }
  far() { [[ "$(at_nrf far "${OTHER_NRF}" smf-nsi-3)" == 200 ]]; }
  SLICE_NFS="smf-nsi-3 nrf-2"
  udm_is udm && scale nrf-2 1 && scale smf-nsi-3 1 && wait_for 90 far || { seen="smf-nsi-3 is not at nrf-2"; return 1; }
  seen="own NRF: $(profile smf-nsi-3 | cut -d' ' -f1)"
  nssf_is nssf-far && other_nrfs "${OTHER_NRF}" && amf_is amf-asks && fresh </dev/null || { seen+="; may ask: no session"; return 1; }
  seen+="; may ask: $(serving_smf) asked=$(yes_if [ "$(asked)" -ge 1 ]) ping=$(yes_if ping_ue)"
  local before
  before="$(asked)"
  other_nrfs && amf_is amf-asks && fresh </dev/null || { seen+="; may not: no session"; return 1; }
  seen+="; may not: $(serving_smf) asked=$(yes_if [ "$(asked)" -gt "${before}" ]) said=$(yes_if said amf "${not_asked}")"
  scale smf-nsi-3 0 && scale nrf-2 0
  [[ "${seen}" == "own NRF: 404; may ask: smf-nsi-3 asked=yes ping=yes; may not: smf asked=no said=yes" ]]
}
report() { # [GROUP]: another AMF reports SST 1 for the area of the gNB, with this slice group
  local group=""
  [[ -z "${1:-}" ]] || group=', "nsagInfos": [{"nsagIds": ['"$1"'], "snssaiList": [{"sst": 1}]}]'
  ask availability "${AVAILABILITY}" -X PUT -d '{"supportedNssaiAvailabilityData": [{"tai": {"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "000001"},
    "supportedSnssaiList": [{"sst": 1}]'"${group}"'}]}'
}
case_nsag() {
  local status pages
  AMF_NOW="not known"
  udm_is udm && nssf_is nssf && amf_is amf-asks && fresh <<<'slice_groups: true' || return 1
  wait_for 60 nssf_has nssf_subscriptions 1
  seen="subscriptions=$(metric nssf nssf_subscriptions); connected:"
  NSSF_NOW="not known" # as long as it has the report of the other AMF
  mark
  status="$(report 5)"; wait_for 60 told_groups '5 on 1'
  seen+=" ${status} $(groups)"
  mark
  report 5 >/dev/null; wait_for 20 at_least 1 ue 'Slice groups'
  seen+=", again $(times ue 'Slice groups')"
  report >/dev/null; wait_for 60 told_groups none
  seen+=", gone $(groups) with $(times ue 'The network configured 1 S-NSSAI') Configured NSSAI"
  mark
  release || { seen+="; ue-core is not idle"; return 1; }
  report 5 >/dev/null; wait_for 10 at_least 1 amf 'Paging sent'
  report 6 >/dev/null; wait_for 20 at_least 1 amf 'Paging sent'
  pages="$(times amf 'Paging sent')"
  seen+="; idle: pages=${pages} told=$(times ue 'Slice groups')"
  ping_ue; wait_for 60 told_groups '6 on 1'
  seen+=", then $(groups)"
  "${K[@]}" exec deploy/pcf -c pcf -- curl -s --http2-prior-knowledge --max-time 20 -X DELETE "${AVAILABILITY}" >/dev/null 2>&1 </dev/null \
    && NSSF_NOW=nssf
  AMF_NOW="not known"
  stop amf; wait_for 60 nssf_has nssf_subscriptions 0
  seen+="; AMF off: subscriptions=$(metric nssf nssf_subscriptions)"
  scale amf 1 || return 1
  [[ "${seen}" == "subscriptions=1; connected: 200 5 on 1, again 0, gone none with 1 Configured NSSAI; idle: pages=0 told=0, then 6 on 1; AMF off: subscriptions=0" ]]
}
case_report() {
  AMF_NOW="not known"
  udm_is udm && nssf_is nssf && amf_is amf-reports && gnb_is gnb-7 && wait_for 60 reported || { seen="the AMF has not reported"; return 1; }
  fresh <<<'slice_groups: true' && wait_for 60 told_groups '7 on 1'
  seen="group $(groups)"
  gnb_is gnb-8 || { seen+="; the gNB did not start again"; return 1; }
  seen+="; gNB anew: reported=$(yes_if reported)"
  fresh <<<'slice_groups: true' # it has both groups until the first one is taken out after a minute
  only() { [[ "$(groups)" =~ (^|,)"8 on 1"$ ]]; }
  wait_for 150 only
  seen+=" group $(since_ue | grep 'Slice groups' | tail -1 | sed -E 's/.*\[(.*)\].*/\1/; s/ with priority 255 for 1/ on 1/g')"
  stop nssf && scale nssf 1 || { seen+="; the NSSF did not start again"; return 1; }
  seen+="; NSSF anew: $(yes_if wait_for 360 reported)"
  stop gnb || { seen+="; the gNB is not off"; return 1; }
  GNB_NOW="not known"
  seen+="; gNB off: reported=$(yes_if reported), then $(wait_for 150 not_reported; yes_if reported)"
  scale gnb 1 && wait_for 90 reported || { seen+="; not reported again"; return 1; }
  AMF_NOW="not known"
  stop amf; wait_for 20 not_reported
  seen+="; AMF off: reported=$(yes_if reported)"
  scale amf 1 && gnb_is gnb || return 1
  [[ "${seen}" == "group 7 on 1; gNB anew: reported=yes group 8 on 1; NSSF anew: yes; gNB off: reported=yes, then no; AMF off: reported=no" ]]
}
