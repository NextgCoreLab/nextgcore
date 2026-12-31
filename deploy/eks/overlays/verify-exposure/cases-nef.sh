# shellcheck shell=bash disable=SC2154  # scenario.sh's
# The cases of the NEF, sourced by scenario.sh.
#
#   location  #3498  An AF subscribes to the location of the UE (T8 LOCATION_REPORTING). The report
#                    has the tracking area with a TAC of six digits, and no cell.
#   events    #3019  An AF subscribes to UE_MOBILITY of two UEs (Nnef_EventExposure). A list with an
#                    event that the NEF does not serve is refused, and the answer names the entry.
#                    Another AF cannot read, change or delete the subscription. One UE moves to tracking area 2: the AF gets its
#                    SUPI and that area. A PUT to UE_REACHABILITY of one UE leaves one subscription
#                    at the UDM, a DELETE none.
#   consent   #3600  A location needs the consent of the user. It is refused for an AF that cannot
#                    be told of its end, and without the consent. When the consent is taken back
#                    the AF is told once, the subscription at the UDM ends, and the AF can delete
#                    its own. The same when the NEF was started anew in between.
#   refused   #3606  The UDM is off when an AF asks for a location, and the UDR when one stores a
#                    mapping: 503, with nothing in the answer about the core network. The NEF logs
#                    the reason.
#   late      #2638  The UE deregisters while the NEF is off. The AMF tries again, and the AF gets
#                    the loss of connectivity once.
#   loss      #3628  The UDR has lost its data. The AMF registers the UE at the UDM again, and then
#             #3675  the NEF its subscription; the authentication status is there again. The NEF
#                    stores its mappings of UE IDs again, counts them, and logs no MSISDN. The AF gets the loss
#                    of connectivity once when the UE leaves.
#   groups    #3602  Two UDRs have different subscribers, and udr-2 also the data of any UE. The
#                    NEF stores a mapping at udr-2 only.
#   framed    #3563  ue-exposure has the network 203.0.113.0/24 behind it (a framed route). A host
#                    there and the data network reach each other, the binding at the BSF has the
#                    route, and an AF gets QoS for the address of the host. When the subscriber
#                    gets another network instead, the session is released with cause 39, the AF is
#                    told that its session is over, and the UE comes back with the new network.
CASES+=" location events consent refused late loss groups framed"

# The Ranging/SL privacy profile that lets the AF store mappings for a UE (TS 29.503).
RANGING="s.ranging_sl_privacy = {rangingSlUnrelatedClass: {rangingSlExternalUnrelatedClass:
  {rangingSlAfExternals: [{afId: '6b1d7e3c-0000-4000-8000-0000000480af'}]}}};"
mapping() { # MSISDN
  printf '{"rsUeIdMappingInfo":{"appLayerId":"verify-%s","gpsi":"msisdn-%s"}}' "$1" "$1"
}
at() { sbi 10 "$1" "nudr-dr/v2/$2" "${@:3}"; } # udr|udr-2 PATH [CURL ARGS]: the answer of that UDR
mappings_at() { at "$1" "application-data/ueid-mappings?gpsis=msisdn-$2" | evaluate 'len(d)'; } # UDR MSISDN
leg_up() { said udm 'EE subscription .* forwarded to AMF'; } # the AMF reports to the NEF itself
lost() { got "' '.join(str(r['lossOfConnectReason']) for r in ${REPORTS})"; }

case_location() {
  nef_is nef && fresh || return 1
  mark
  seen="$(ask location probe-af POST "${T8}" "$(t8 LOCATION_REPORTING)")"
  wait_for 60 some_got "${REPORTS}"
  seen+=" area=$(got "${REPORTS}[0]['locationInfo']['trackingAreaId']") cell=$(got "'cellId' in ${REPORTS}[0]['locationInfo']")"
  ask location-end probe-af DELETE "${T8}/$(id_of location)" >/dev/null
  [[ "${seen}" == "201 area=99970000001 cell=False" ]]
}

events() { # EVENT SUPIS [ENTRY]: a subscription of Nnef_EventExposure, with another entry at its end
  printf '{"notifId":"verify","notifUri":"http://af:7780/","eventsSubs":[{"event":"%s","eventFilter":{"tgtUe":{"supis":[%s]}}}%s]}' \
    "$1" "$2" "${3:-}"
}
case_events() {
  local path=/nnef-eventexposure/v1/subscriptions one="\"imsi-${UE}\"" id
  local both="\"imsi-${UE}\",\"imsi-${FIRST_UE}\""
  nef_is nef && fresh || return 1
  token sbi-rt-af || { seen="the other AF has no token"; return 1; }
  mark
  seen="not served: $(ask unknown probe-af POST "${path}" "$(events UE_MOBILITY "${both}" ',{"event":"UE_COMM"}')")"
  seen+=" $(get unknown 'd["invalidParams"][0]["param"]') made=$(times udm 'EE Subscribe: ')"
  seen+="; made: $(ask events probe-af POST "${path}" "$(events UE_MOBILITY "${both}")")"
  id="$(id_of events)"
  seen+=" own=$(ask own probe-af GET "${path}/${id:-none}") other=$(ask other sbi-rt-af GET "${path}/${id:-none}")"
  seen+="/$(ask other-put sbi-rt-af PUT "${path}/${id:-none}" "$(events UE_REACHABILITY "${one}")")"
  seen+="/$(ask other-delete sbi-rt-af DELETE "${path}/${id:-none}")"

  release || { seen+="; ue-exposure is not idle"; return 1; }
  mark
  # What ue-exposure sends does not reach the gNB any more, so it takes the cell of gnb-2.
  # shellcheck disable=SC2016  # expanded in the pod
  { scale gnb-2 1 && "${K[@]}" exec deploy/ue-exposure -c ue -- \
    sh -c 'ip route add blackhole "$(getent hosts gnb | awk "NR == 1 {print \$1}")"' >"${S}/mute.txt" 2>&1; } \
    || { seen+="; ue-exposure cannot move"; return 1; }
  area() { # SUPI, TAC and cell of each place outside of tracking area 1
    got 'sorted({(m["supi"], l["tai"]["tac"], l["ncgi"]["nrCellId"], l["ignoreNcgi"]) for n in d
      for e in n["eventNotifs"] for m in e.get("ueMobilityInfos", [])
      for l in [m["ueTrajs"][-1]["location"]["nrLocation"]] if l["tai"]["tac"] != "000001"})'
  }
  moved() { [[ "$(area)" == *"("* ]]; }
  wait_for 120 moved
  seen+="; moved: $(area)"

  mark
  seen+="; PUT: $(ask put probe-af PUT "${path}/${id:-none}" "$(events UE_REACHABILITY "${one}")")"
  wait_for 30 at_least 2 udm 'EE Unsubscribe: '
  seen+=" made=$(times udm 'EE Subscribe: ') ended=$(times udm 'EE Unsubscribe: ')"
  seen+="; DELETE: $(ask delete probe-af DELETE "${path}/${id:-none}")"
  wait_for 30 at_least 3 udm 'EE Unsubscribe: '
  seen+=" ended=$(times udm 'EE Unsubscribe: ')"
  scale gnb-2 0
  [[ "${seen}" == "not served: 400 /eventsSubs/1/event made=0; made: 201 own=200 other=404/404/404; moved: [('imsi-${UE}', '000002', '000000000', True)]; PUT: 200 made=1 ended=2; DELETE: 204 ended=3" ]]
}

case_consent() {
  # User_consent_revocation (27) and, for the event, Location_notification (3).
  local extra=',"supportedFeatures":"4000004","revocationNotifUri":"http://af:7780/"' round want=""
  consent() { record "{\$set: {'user_consent.EDGEAPP_UE_LOCATION': '$1'}}"; }
  nef_is consent && fresh 'delete s.user_consent;' || return 1
  seen="cannot be told: $(ask no-feature probe-af POST "${T8}" "$(t8 LOCATION_REPORTING)") $(get no-feature 'd["cause"]')"
  seen+="; not asked: $(ask no-consent probe-af POST "${T8}" "$(t8 LOCATION_REPORTING "${extra}")") $(get no-consent 'd["cause"]')"
  given() { [[ "$(ask given probe-af POST "${T8}" "$(t8 LOCATION_REPORTING "${extra}")")" == 201 ]]; }
  for round in running restarted; do
    seen+="; ${round}: "
    consent CONSENT_GIVEN || return 1
    mark
    wait_for 90 given && seen+="201" || { seen+="not made"; return 1; }
    wait_for 60 some_got "${REPORTS}"
    seen+=" report=$(yes_if some_got "${REPORTS}")"
    if [[ "${round}" == restarted ]]; then
      { nef_off && nef_on; } || { seen+=" the NEF did not start"; return 1; }
    fi
    mark
    consent CONSENT_NOT_GIVEN || return 1
    wait_for 90 some_got "${REVOKED}"
    wait_for 30 said udm 'EE Unsubscribe: '
    seen+=" told=$(got "[(r['ucPurpose'], r['msisdn']) for r in ${REVOKED}]") reports=$(got "len(${REPORTS})")"
    seen+=" ended=$(yes_if said udm 'EE Unsubscribe: ') DELETE=$(ask consent-end probe-af DELETE "${T8}/$(id_of given)")"
    want+="; ${round}: 201 report=yes told=[('EDGEAPP_UE_LOCATION', '${MSISDN}')] reports=0 ended=yes DELETE=204"
  done
  [[ "${seen}" == "cannot be told: 403 CONSENT_REVOCATION_NOT_SUPPORTED; not asked: 403 USER_CONSENT_NOT_GRANTED${want}" ]]
}

case_refused() {
  discreet() { # NAME: its texts have no address, port, option or name of an NF
    get "$1" 'not re.search(r"\d+\.\d+\.\d+\.\d+|:\d|--|(?i:\b(amf|bsf|nef|nrf|scp|udm|udr)\b)",
      " ".join(str(v) for k, v in d.items() if k != "status"))'
  }
  nef_is oauth2 && subscriber "${UE}" "${MSISDN}" "${RANGING}" || { seen="${seen:-no subscriber}"; return 1; }
  off udm || { seen="the UDM is still there"; return 1; }
  mark
  seen="no UDM: $(ask no-udm probe-af POST "${T8}" "$(t8 LOCATION_REPORTING)") discreet=$(discreet no-udm)"
  seen+=" logged=$(yes_if said nef 'GPSI')"
  { scale udm 1 && off udr; } || { seen+="; the UDR is still there"; return 1; }
  mark
  seen+="; no UDR: $(ask no-udr probe-af POST "/3gpp-ueid/v1/${AF}/pp" "$(mapping "${MSISDN}")") discreet=$(discreet no-udr)"
  seen+=" logged=$(yes_if said nef 'UE ID mapping [a-z]+: ')"
  scale udr 1 || { seen+="; the UDR did not start"; return 1; }
  [[ "${seen}" == "no UDM: 503 discreet=True logged=yes; no UDR: 503 discreet=True logged=yes" ]]
}

case_late() {
  nef_is nef && fresh || return 1
  mark
  seen="$(ask late probe-af POST "${T8}" "$(t8 LOSS_OF_CONNECTIVITY)")"
  wait_for 30 leg_up || { seen+=" the AMF has no subscription"; return 1; }
  nef_off || { seen+=" the NEF is not off"; return 1; }
  mark
  leave || { seen+=" ue-exposure is still registered"; return 1; }
  wait_for 8 said amf 'Event notification delivery failed '
  seen+=" failed=$(yes_if said amf 'Event notification delivery failed ')"
  nef_on || { seen+=" the NEF did not start"; return 1; }
  wait_for 60 some_got "${REPORTS}"
  seen+=" delivered=$(times amf 'Event notification delivered: sub=.*, status=204') reasons=$(lost)"
  ask late-end probe-af DELETE "${T8}/$(id_of late)" >/dev/null
  [[ "${seen}" == "201 failed=yes delivered=1 reasons=6" ]]
}

case_loss() {
  local second=821000000112 m
  # The mappings need a NEF that verifies each AF. That NEF takes no notification of a UDR over
  # cleartext, so it runs without that when the data is lost; the mappings are in its state.
  nef_is oauth2 && fresh "${RANGING}" || return 1
  subscriber 999700000000112 "${second}" "${RANGING}" || { seen="no second subscriber"; return 1; }
  seen="mappings:"
  for m in "${MSISDN}" "${second}"; do seen+=" $(ask "mapping-${m}" probe-af POST "/3gpp-ueid/v1/${AF}/pp" "$(mapping "${m}")")"; done
  nef_is nef || return 1
  mark
  seen+="; made: $(ask loss probe-af POST "${T8}" "$(t8 LOSS_OF_CONNECTIVITY)")"
  wait_for 30 leg_up || { seen+=" the AMF has no subscription"; return 1; }

  "${K[@]}" exec deploy/udr -c udr -- sh -c 'rm -f /var/lib/nextgcore/udr-state.json*' && mark && roll udr \
    || { seen+="; the UDR did not start"; return 1; }
  order() { # whether the EE subscription of a UE came after its AMF registration
    since udm | awk '/AMF Registration \(/ {at[$NF] = 1} /EE Subscribe: / {print ($NF in at) ? "after" : "before"; exit}'
  }
  restored() {
    [[ "$(mappings_at udr "${MSISDN}") $(mappings_at udr "${second}") $(order)" == "1 1 after" && "$(status)" == 200 ]]
  }
  status() { # of the UE's authentication status at the UDR
    at udr "subscription-data/imsi-${UE}/authentication-data/authentication-status" -o /dev/null -w '%{http_code}'
  }
  restored_mappings() { # the counter of the NEF, which started anew after the mappings were made
    "${K[@]}" exec deploy/nef -c nef -- curl -s --max-time 10 http://127.0.0.1:9090/metrics </dev/null 2>/dev/null \
      | sed -n 's/^nef_udr_restoration_mappings_total{result="restored"} //p'
  }
  wait_for 180 restored
  seen+="; restored: mappings=$(mappings_at udr "${MSISDN}")$(mappings_at udr "${second}")"
  for m in "${MSISDN}" "${second}"; do
    seen+=" $(ask "found-${m}" probe-af POST /nnef-ueid/v1/get-ueid-mapping "{\"gpsi\":\"msisdn-${m}\"}") $(get "found-${m}" 'd["appLayerId"]')"
  done
  seen+=" counted=$(restored_mappings) event=$(order) authentication=$(status) logged=$(times nef "${MSISDN}|${second}")"
  seen+=" own=$(ask loss-own probe-af GET "${T8}/$(id_of loss)")"

  mark
  leave || { seen+="; ue-exposure is still registered"; return 1; }
  wait_for 60 some_got "${REPORTS}"
  seen+="; lost: reasons=$(lost)"
  ask loss-end probe-af DELETE "${T8}/$(id_of loss)" >/dev/null
  [[ "${seen}" == "mappings: 201 201; made: 201; restored: mappings=11 200 verify-${MSISDN} 200 verify-${second} counted=2 event=after authentication=200 logged=0 own=200; lost: reasons=6" ]]
}

case_groups() {
  local path="/3gpp-ueid/v1/${AF}/pp" msisdn=821000000113
  subscriber 999700000000113 "${msisdn}" "${RANGING}" || { seen="no subscriber"; return 1; }
  # The NEF starts after the UDRs, so that it finds both.
  { udr_is udr-1 && scale udr-2 1 && nef_off && nef_on; } || { seen="the UDRs or the NEF did not start"; return 1; }
  nef_is oauth2 || return 1
  seen="$(ask groups probe-af POST "${path}" "$(mapping "${msisdn}")") read=$(ask groups-read probe-af GET "${path}/$(id_of groups)")"
  seen+=" udr=$(mappings_at udr "${msisdn}") udr-2=$(mappings_at udr-2 "${msisdn}")"
  ask groups-end probe-af DELETE "${path}/$(id_of groups)" >/dev/null
  { scale udr-2 0 && udr_is udr; } || { seen+=" the UDR has not its configuration back"; return 1; }
  [[ "${seen}" == "201 read=200 udr=0 udr-2=1" ]]
}

case_framed() {
  local net=203.0.113 new=198.51.100 upf=10.45.0.1 qos=/3gpp-as-session-with-qos/v1/verify/subscriptions
  binding() { # NETWORK: whose session the BSF finds for a host of it, with the framed routes
    sbi 10 bsf "nbsf-management/v1/pcfBindings?ipv4Addr=$1.9" | evaluate 'd["supi"] + " " + ",".join(d["ipv4FrameRouteList"])'
  }
  bound() { [[ "$(binding "$1")" == "imsi-${UE} $1.0/24" ]]; } # NETWORK
  pings() { # POD CONTAINER ADDRESS [OPTIONS]: whether one of five is answered
    "${K[@]}" exec "deploy/$1" -c "$2" -- ping -c 5 -W 2 "${@:4}" "$3" </dev/null 2>&1 | tee "${S}/ping-$1.txt" \
      | grep -E '[1-9][0-9]* (packets )?received' >/dev/null
  }
  traffic() { # NETWORK: its host is an address in the pod of the UE, which answers by the session
    wait_for 60 has_address ue-exposure && "${K[@]}" exec deploy/ue-exposure -c ue -- \
      sh -c "ip addr replace $1.9/32 dev lo && ip route replace ${upf}/32 dev uesimtun0" >"${S}/host.txt" 2>&1 \
      || { printf 'no host'; return; }
    printf 'to the host=%s from it=%s' "$(yes_if pings upf upf "$1.9")" "$(yes_if pings ue-exposure ue "${upf}" -I "$1.9")"
  }
  told() { got '" ".join(e["event"] for n in d for e in n.get("eventReports", []))'; }
  told_of() { [[ " $(told) " == *" $1 "* ]]; } # EVENT
  released() { "${K[@]}" logs deploy/ue-exposure -c ue 2>/dev/null | grep -c 'PDU Session Release Command: .*(#39)'; }

  nef_is qos && fresh "s.slice[0].session[0].ipv4_framed_routes = ['${net}.0/24'];" || return 1
  wait_for 60 bound "${net}"
  seen="binding=$(binding "${net}") $(traffic "${net}")"
  mark
  seen+="; AF: $(ask framed probe-af POST "${qos}" "{\"ueIpv4Addr\":\"${net}.9\",\"qosReference\":\"verify\",\"notificationDestination\":\"http://af:7780/\",\"flowInfo\":[{\"flowId\":1,\"flowDescriptions\":[\"permit out 17 from ${upf} 7480 to ${net}.9\"]}]}")"
  wait_for 60 told_of SUCCESSFUL_RESOURCES_ALLOCATION
  seen+=" told=$(told) released=$(released)"

  record "{\$set: {'slice.0.session.0.ipv4_framed_routes': ['${new}.0/24']}}" || return 1
  wait_for 90 bound "${new}"
  wait_for 30 told_of SESSION_TERMINATION
  seen+="; changed: released=$(released) told=$(told) old=$(binding "${net}") binding=$(binding "${new}") $(traffic "${new}")"
  [[ "${seen}" == "binding=imsi-${UE} ${net}.0/24 to the host=yes from it=yes; AF: 201 told=SUCCESSFUL_RESOURCES_ALLOCATION released=0; changed: released=1 told=SUCCESSFUL_RESOURCES_ALLOCATION SESSION_TERMINATION old=none binding=imsi-${UE} ${new}.0/24 to the host=yes from it=yes" ]]
}
