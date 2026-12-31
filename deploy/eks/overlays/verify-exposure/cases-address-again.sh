# shellcheck shell=bash disable=SC2154  # scenario.sh's
# The case of an address that is given out again, sourced by scenario.sh. It is the last one: the
# SMF loses the sessions of all UEs, also that of the first UE of the base (see base_ue).
#
#   address-again  #4054  ue-exposure has a session, and an AF gets QoS for its address. The SMF is
#                    killed and has no state file, so it knows nothing of the session, and the
#                    PCF keeps the policy and the BSF the binding. Then another subscriber gets that address (a
#                    static one, so that it is the same each time). The BSF has one binding for
#                    it, that of the second UE. The AF is told that its first session is over and
#                    gets QoS for the second one. The log of the PCF names no address and no UE.
#                    Not covered: an IPv6 prefix.
CASES+=" address-again"

SMF_STOPS=0 BASE_UE=on
smf_ends() { log_of smf | grep -c '^the SMF has ended$'; }
kill_smf() { # it starts again in its pod, at the same address
  local ready associated
  ready="$(log_of smf | grep -c 'NextGCore SMF ready')" associated="$(log_of smf | grep -c 'PFCP association established')"
  BASE_UE=lost
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/smf -c smf -- sh -c 'kill -9 "$(cat /tmp/nf.pid)"' || return 1
  SMF_STOPS=$((SMF_STOPS + 1))
  smf_is_back() {
    (($(log_of smf | grep -c 'NextGCore SMF ready') > ready && $(log_of smf | grep -c 'PFCP association established') > associated))
  }
  wait_for 90 smf_is_back
}
base_ue() { # the first UE of the base has a session again, if the SMF lost it
  [[ "${BASE_UE}" == lost ]] || return 0
  off ue && scale ue 1 && wait_for 120 has_address ue && BASE_UE=on
}

case_address-again() {
  local ip id qos=/3gpp-as-session-with-qos/v1/verify/subscriptions second=999700000000112
  local ended='SM Policy [^ ]+ ended: its SMF gave the address of the UE to the session of SM Policy '
  of_address() { # the UE of the binding, or the cause of the refusal
    sbi 10 bsf "nbsf-management/v1/pcfBindings?ipv4Addr=${ip}" | evaluate 'd.get("supi") or d.get("cause")'
  }
  af_events() { got '" ".join(e["event"] for n in d for e in n.get("eventReports", []))'; }
  af_told() { [[ " $(af_events) " == *" $1 "* ]]; } # EVENT
  ask_qos() { # NAME: an AF session with QoS for the address
    ask "$1" probe-af POST "${qos}" "{\"ueIpv4Addr\":\"${ip}\",\"qosReference\":\"verify\",\"notificationDestination\":\"http://af:7780/\",\"flowInfo\":[{\"flowId\":1,\"flowDescriptions\":[\"permit out 17 from 10.45.0.1 7480 to ${ip}\"]}]}"
  }
  is_of() { [[ "$(of_address)" == "imsi-$1" ]]; } # IMSI
  nef_is qos && fresh || return 1
  wait_for 60 has_address ue-exposure || { seen="ue-exposure has no session"; return 1; }
  ip="$(address ue-exposure)" ip="${ip%/*}"
  wait_for 30 is_of "${UE}"
  mark
  log_of pcf | wc -l | tr -d ' ' >"${S}/pcf.from"
  seen="first: $(of_address) AF=$(ask_qos first)"
  wait_for 60 af_told SUCCESSFUL_RESOURCES_ALLOCATION
  seen+=" told=$(af_events)"

  kill_smf || { seen+="; the SMF is not back"; return 1; }
  off ue-exposure || { seen+="; ue-exposure is still there"; return 1; }
  seen+="; SMF killed: $(of_address)"

  mark
  UE="${second}" MSISDN=821000000112 fresh "s.slice[0].session[0].ue = {ipv4: '${ip}'};" || return 1
  wait_for 60 has_address ue-exposure
  wait_for 30 is_of "${second}"
  wait_for 30 af_told SESSION_TERMINATION
  seen+="; second: same=$(yes_if test "$(address ue-exposure | cut -d/ -f1)" == "${ip}") $(of_address) told=$(af_events)"
  seen+=" ended=$(times pcf "${ended}") named=$(since pcf | grep -E "${ended}" | grep -cE "${ip//./\\.}|${UE}|${second}")"
  mark
  seen+=" AF=$(ask_qos second)"
  wait_for 60 af_told SUCCESSFUL_RESOURCES_ALLOCATION
  seen+=" told=$(af_events)"
  id="$(id_of second)"
  ask second-end probe-af DELETE "${qos}/${id:-none}" >/dev/null
  [[ "${seen}" == "first: imsi-${UE} AF=201 told=SUCCESSFUL_RESOURCES_ALLOCATION; SMF killed: imsi-${UE}; second: same=yes imsi-${second} told=SESSION_TERMINATION ended=1 named=0 AF=201 told=SUCCESSFUL_RESOURCES_ALLOCATION" ]]
}
