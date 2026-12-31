# shellcheck shell=bash disable=SC2154  # scenario.sh's
# The case of another Session-AMBR for a RedCap UE, sourced by scenario.sh.
#
#   redcap-change #4045     The subscribed Session-AMBR is 1 Gbps, then 800 and then 20 Mbps. The SMF
#                           starts again in another pod, with its state file, and it is 900 Mbps. A
#                           RedCap UE never has more than 50 Mbps uplink and 150 Mbps downlink, also
#                           with a later decision of the PCF, and 20/20 when that is less. Another UE
#                           has each time what is subscribed. The UE is told each value that is new
#                           for it. Not covered: another ceiling (REDCAP_SESS_AMBR_*).
CASES+=" redcap-change"

ambr_is() { # MBPS: subscribed, both ways
  local pod rate="{value: $1, unit: 2}"
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval "
    print('changed ' + db.subscribers.updateOne({imsi: '${UE}'},
      {\$set: {'slice.0.session.0.ambr': {uplink: ${rate}, downlink: ${rate}}}}).matchedCount);" >"${S}/ambr.txt" 2>&1
  grep -qx 'changed 1' "${S}/ambr.txt"
}
decisions() { log_of smf | sed -nE 's|.*PCF re-authorised ref=.*: AMBR UL/DL [0-9]+/[0-9]+ -> ([0-9]+)000000/([0-9]+)000000 bps, .*|\1/\2|p'; }

case_redcap-change() {
  local setting before
  made() { # the downlink Session-AMBR of the accept, in Mbps
    ue_log | sed -nE 's/.*PDU Session Establishment Accept: .* AMBR DL unit ([0-9]+) value ([0-9]+)$/\1 \2/p' | tail -1 \
      | awk '{print ($1 == 11 ? $2 * 1000 : ($1 == 6 ? $2 : "unit " $1))}'
  }
  told() { # what the UE was told after that, uplink/downlink in Mbps
    ue_log | sed -nE 's|.*network set Session-AMBR DL ([0-9]+) \(unit 6\) / UL ([0-9]+) \(unit 6\).*|\2/\1|p' | xargs
  }
  decided() { (($(decisions | wc -l) > before)); }
  ue_has() { [[ "$(told)" == *"$1" || "$(made)" == "${1#*/}" ]]; } # UPLINK/DOWNLINK
  change() { # MBPS: what the SMF enforces then
    before="$(decisions | wc -l)"
    ambr_is "$1" || { printf ' the record is not changed'; return; }
    wait_for 90 decided || { printf ' no decision'; return; }
    wait_for 30 ue_has "$(decisions | tail -1)"
    printf ' %s' "$(decisions | tail -1)"
  }
  smf_again() { roll smf && wait_for 90 pods_are smf 1 && wait_for 60 in_log smf 'PFCP association established with'; }

  start redcap-change || return 1
  for setting in true false; do
    stop ue-features && ambr_is 1000 && start_ue <<<"redcap: ${setting}" || { seen+="ue-features did not start"; return 1; }
    wait_for 120 registered && wait_for 60 has_address ue-features || { seen+="redcap ${setting}: no session"; return 1; }
    seen+="redcap ${setting}: made=$(made) then$(change 800)$(change 20)"
    smf_again || { seen+=" the SMF did not start"; return 1; }
    seen+=" SMF anew$(change 900) told=$(told); "
  done
  [[ "${seen}" == "redcap true: made=150 then 50/150 20/20 SMF anew 50/150 told=20/20 50/150; redcap false: made=1000 then 800/800 20/20 SMF anew 900/900 told=800/800 20/20 900/900; " ]]
}
