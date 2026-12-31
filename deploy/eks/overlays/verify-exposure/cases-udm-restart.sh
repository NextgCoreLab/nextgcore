# shellcheck shell=bash disable=SC2154  # scenario.sh's
# The case of a UDM that restarts, sourced by scenario.sh.
#
#   udm-restart #4044  The UDM has a state file, and starts again in another pod while an AF is
#                    subscribed to the loss of connectivity. The UDM ends its subscription at the
#                    AMF when the AF ends its own. A second subscription is made while the UE is
#                    off: only a UDM that still has it can ask the AMF for it once the UE is
#                    there. Each time the AF gets one report.
CASES+=" udm-restart"

new_udm() { # the UDM in another pod: whether it has event exposure subscriptions from before
  # shellcheck disable=SC2015  # either step that fails
  roll udm && echo 0 >"${S}/udm.from" && wait_for 30 said udm 'UDM state restored: ' || { printf 'no'; return; }
  yes_if said udm 'UDM state restored: .* [1-9][0-9]* EE subscriptions'
}

case_udm-restart() {
  reasons() { got "' '.join(str(r['lossOfConnectReason']) for r in ${REPORTS})"; }
  ends() { # NAME: the AF ends that subscription, and the UDM its own at the AMF
    local done='Namf_EventExposure_Unsubscribe .*: status=20[04]'
    seen+=" DELETE=$(ask end probe-af DELETE "${T8}/$(id_of "$1")")"
    wait_for 30 said udm "${done}"
    seen+=" ended=$(times udm "${done}")"
  }
  leaves() { leave || { seen+=" ue-exposure is still registered"; return 1; }; wait_for 60 some_got "${REPORTS}"; seen+=" reasons=$(reasons)"; }
  nef_is nef && fresh || return 1
  mark
  seen="first: $(ask first probe-af POST "${T8}" "$(t8 LOSS_OF_CONNECTIVITY)")"
  wait_for 30 leg_up || { seen+=" the AMF has no subscription"; return 1; }
  seen+=" restored=$(new_udm)"
  leaves || return 1
  seen+=" again=$(times udm 'EE subscription .* forwarded to AMF')"
  ends first

  mark
  seen+="; second: $(ask second probe-af POST "${T8}" "$(t8 LOSS_OF_CONNECTIVITY)") restored=$(new_udm)"
  { off ue-exposure && scale ue-exposure 1 && wait_for 120 registered; } || { seen+=" ue-exposure has not registered"; return 1; }
  wait_for 60 leg_up
  seen+=" asked=$(yes_if leg_up)"
  leaves || return 1
  ends second
  [[ "${seen}" == "first: 201 restored=yes reasons=6 again=0 DELETE=204 ended=1; second: 201 restored=yes asked=yes reasons=6 DELETE=204 ended=1" ]]
}
