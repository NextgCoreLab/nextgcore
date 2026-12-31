# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154  # `seen` is read by scenario.sh, which sets the others
# The case old-connection, for scenario.sh, as those of cases.sh.

radio_off() { signal gnb-ran nr-gnb STOP && signal gnb2-ran nr-gnb STOP || { seen+="${seen:+ and }a gNB is not stopped"; return 1; }; }
radio_on() { signal gnb-ran nr-gnb CONT; signal gnb2-ran nr-gnb CONT; }
case_old_connection() {
  comes_back "$@"
  radio_on
}
comes_back() {
  local old
  walk 0 1 50
  # A new AMF does not count UEs of earlier cases.
  roll amf || { seen="the AMF does not start"; return; }
  # Not neighbours: the UE stays where it comes back, and no gNB has it handed over.
  start_gnb && start_gnb2 'nci: 0x000000030' 'tac: 1' 'sim_position: {x: 120, y: 0, z: 0}' \
    && start_ue 1001 "${walk[0]}" 'sim_position: {x: 50, y: 0, z: 0}' || return
  [[ "$(new_session)" == yes ]] || { seen="the UE has not two sessions"; return; }
  # The UE gives its cell up after some 2 s and finds no other one for 1 s, so it goes to idle.
  # A gNB that is stopped tells the AMF nothing, and keeps its association for some 50 s.
  radio_off || return
  sleep 5
  signal gnb2-ran nr-gnb CONT
  await 30 amf old-connection
  old="$(lines amf old-connection | sed -nE 's/.*, as UE ([0-9]+), is released.*/\1/p' | head -1)"
  seen="released=$(count amf old-connection) deactivated=$(count amf up-deactivated "${old:-none}" '[12]')"
  seen+=" ping=$(ping_dn)+$(ping_dn 3 uesimtun1)"
  signal gnb-ran nr-gnb CONT
  no_ue() { [[ -z "$(ue_id)" ]]; }
  wait_for 30 no_ue && seen+=" listed=no" || seen+=" listed=yes"
  # The network de-registers the UE while it is away, and T3522 runs for 30 s.
  radio_off || return
  sleep 5
  seen+=" status=$(deregister 1001 SUBSCRIPTION_WITHDRAWN)"
  signal gnb-ran nr-gnb CONT
  await 25 ue network-dereg
  wait_for 20 are_registered 0
  seen+=" goes-on=$(count amf deregistration-goes-on) told=$(count ue network-dereg) registered=$(registered_ues)"
}
