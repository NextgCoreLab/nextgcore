# shellcheck shell=bash disable=SC2154  # scenario.sh's
# The case of a UDM that loses its state, sourced by scenario.sh.
#
#   udm-lost  #4048  The UDM starts again without what it had. It says so in its profile at the NRF
#                    and to its consumers. A change of the subscription reaches the AMF once and
#                    ue-exposure once, by the SMF. An AF is subscribed to the loss of connectivity:
#                    once while the UE is there, once while it is off, when only the UDM can ask the
#                    AMF for it later. Each time the AF gets one report, and nothing is left at the
#                    AMF. Not covered: an SMSF, and a UDR that does not answer at that time.
CASES+=" udm-lost"

UDM_ID=6b1d7e3c-0000-4000-8000-000000000d10 # of k8s/manifests/udm.yaml
lose_udm() { # the UDM in another pod, without a state
  "${K[@]}" exec deploy/udm -c udm -- sh -c 'rm -f /var/lib/nextgcore/udm-state.json*' && roll udm \
    && echo 0 >"${S}/udm.from" && wait_for 60 said udm 'This UDM started without a state: its consumers are told'
}

case_udm-lost() {
  local change="{value: 500, unit: 2}" applied='Nudm_SDM data change notification applied'
  recovery() { # whether the profile of the UDM says since when it has its state
    "${K[@]}" exec deploy/nrf -c nrf -- curl -s --http2 --cacert /etc/nextgcore/certs/ca.crt --max-time 10 \
      "https://nrf:7777/nnrf-nfm/v1/nf-instances/${UDM_ID}" </dev/null 2>/dev/null | evaluate '"recoveryTime" in d'
  }
  counted() { # NF WHAT: how many it has restored at the UDM so far, if none waits
    "${K[@]}" exec "deploy/$1" -c "$1" -- curl -s --max-time 10 http://127.0.0.1:9090/metrics </dev/null 2>/dev/null \
      | awk -v name="$1_udm_restoration" -v what="$2" '
        $1 == name "_waiting_" what {waiting = $2} $1 == name "_" what "_total{result=\"restored\"}" {done = $2}
        END {if (waiting == "0") print done + 0}'
  }
  again() { # NF WHAT: more than before
    local now
    now="$(counted "$1" "$2")"
    ((${now:-0} > $(cat "${S}/$1.restored")))
  }
  told_ue() { "${K[@]}" logs deploy/ue-exposure -c ue 2>/dev/null | grep -c 'network set Session-AMBR DL 500 '; }
  both_told() { said amf "${applied}" && (($(told_ue) > 0)); }
  reported() { # the UE leaves, and the AF ends its subscription NAME
    local ended='Namf_EventExposure_Unsubscribe .*: status=20[04]'
    leave || { seen+=" ue-exposure is still registered"; return 1; }
    wait_for 60 some_got "${REPORTS}"
    seen+=" reasons=$(lost) DELETE=$(ask end probe-af DELETE "${T8}/$(id_of "$1")")"
    wait_for 30 said udm "${ended}"
    seen+=" ended=$(times udm "${ended}")"
    return 0 # `times` fails when it counts none
  }
  nef_is nef && fresh || return 1
  wait_for 60 has_address ue-exposure || { seen="ue-exposure has no session"; return 1; }
  mark
  seen="there: $(ask lost probe-af POST "${T8}" "$(t8 LOSS_OF_CONNECTIVITY)")"
  wait_for 30 leg_up || { seen+=" the AMF has no subscription"; return 1; }
  # The case loss restores too.
  counted amf ues >"${S}/amf.restored" && counted smf sessions >"${S}/smf.restored"
  [[ -s "${S}/amf.restored" && -s "${S}/smf.restored" ]] || { seen+=" no metrics"; return 1; }
  lose_udm || { seen+=" the UDM has not started without its state"; return 1; }
  wait_for 120 again amf ues
  wait_for 60 again smf sessions
  wait_for 60 leg_up
  seen+=" recoveryTime=$(recovery) amf=$(yes_if again amf ues) smf=$(yes_if again smf sessions) nef=$(yes_if leg_up)"

  log_of amf | wc -l | tr -d ' ' >"${S}/amf.from"
  record "{\$set: {ambr: {uplink: ${change}, downlink: ${change}}, 'slice.0.session.0.ambr': {uplink: ${change}, downlink: ${change}}}}" || return 1
  wait_for 60 both_told
  sleep "$((POLL * 3))" # a second notification would come at once
  seen+="; changed: amf=$(times amf "${applied}") ue=$(told_ue)"
  reported lost || return 1

  mark
  seen+="; off: $(ask lost-off probe-af POST "${T8}" "$(t8 LOSS_OF_CONNECTIVITY)")"
  lose_udm || { seen+=" the UDM has not started without its state"; return 1; }
  wait_for 90 said udm 'EE Subscribe: '
  { off ue-exposure && scale ue-exposure 1 && wait_for 120 registered; } || { seen+=" ue-exposure has not registered"; return 1; }
  wait_for 60 leg_up
  seen+=" nef=$(yes_if said udm 'EE Subscribe: ') asked=$(yes_if leg_up)"
  reported lost-off || return 1
  [[ "${seen}" == "there: 201 recoveryTime=True amf=yes smf=yes nef=yes; changed: amf=1 ue=1 reasons=6 DELETE=204 ended=1; off: 201 nef=yes asked=yes reasons=6 DELETE=204 ended=1" ]]
}
