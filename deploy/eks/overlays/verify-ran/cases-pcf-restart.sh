# shellcheck shell=bash disable=SC2034,SC2154  # scenario.sh's
# The case of a PCF that restarts, sourced by scenario.sh.

case_pcf_restart() {
  local id=999700000001030 ue am sm tap status
  nf_with pcf 's/^( *)policy:$/&\
\1  am_categories: [{category: verify-rfsp, rfsp: 7}]/' && start_gnb \
    && { wire_bg tap.txt gnb-ran tap 600 38412 || { seen="no capture: $(cat "${S}/tap.txt")"; false; }; } || return
  tap="${wired}"
  start_ue 1030 || return
  ue="$(ue_address)"
  am="$(lines pcf am-created | sed -nE 's/.*\(id=([^,]+),.*/\1/p' | tail -1)"
  pcf_status() { own_sbi pcf "$1/${2:-none}" -o /dev/null -w '%{http_code}' --max-time 20 2>/dev/null; } # COLLECTION ID: the status
  has_am() { pcf_status npcf-am-policy-control/v1/policies "${am}"; }
  has_sm() { pcf_status npcf-smpolicycontrol/v1/sm-policies "${sm}"; }
  subscribed_ambr() { # RATE: of the session, both ways
    mongo "const rate = $1; db.subscribers.updateOne({imsi: '${id}'},
      {\$set: {'slice.0.session.0.ambr': {uplink: rate, downlink: rate}}}); print('set');" >"${S}/ambr.txt"
  }
  # In a UE CONTEXT MODIFICATION REQUEST: IE 31, two octets, the second one the index less 1.
  index_at_gnb() {
    local last
    last="$(ngap in initiating/40 "${S}/tap.txt" | sed -nE 's/.*001f400200([0-9a-f]{2}).*/\1/p' | tail -1)"
    if [[ -n "${last}" ]]; then echo "$((16#${last} + 1))"; else echo none; fi
  }
  index_at_pcf() { own_sbi pcf "npcf-am-policy-control/v1/policies/${am:-none}" --max-time 20 2>/dev/null | from_json 'd.get("rfsp")'; }
  index_is() { [[ "$(index_at_gnb) $(index_at_pcf)" == "$1 $1" ]]; }
  index() { wait_for "$1" index_is "$2"; echo "gnb=$(index_at_gnb) pcf=$(index_at_pcf)"; } # SECS INDEX

  # Not a rollout: the old PCF is gone before anybody reports to it.
  stop pcf && scale pcf 1 || { seen="the PCF did not start"; return; }
  new_log pcf
  seen="lost=$(has_am)"

  # The AMF and the SMF each have something to report: the subscription changes.
  seen+="; UE: applied=$(am_data 1030 '{rfspIndex: 3}')"
  await 90 amf am-renewed
  am="$(lines amf am-renewed | sed -nE 's/.*AM policy association ([^ ]+) in the place.*/\1/p' | tail -1)"
  seen+=" new=$(count amf am-renewed) $(index 20 3)"
  subscribed_ambr '{value: 20, unit: 2}'
  await 90 smf sm-renewed
  sm="$(lines smf sm-renewed | sed -nE 's/.*SM policy ([^ ]+) in place of.*/\1/p' | tail -1)"
  await 20 ue ambr-changed && status=yes || status=no
  seen+="; session: new=$(count smf sm-renewed) ambr=$(lines smf sm-renewed | sed -nE 's/.*DL=([0-9/]+) bps.*/\1/p' | tail -1) ue=${status} pcf=$(has_sm)"

  # What the PCF decides later reaches the AMF and the SMF by the new associations.
  category 1030 verify-rfsp || seen+="; the policy data is not stored"
  seen+="; category: $(index 60 7)"
  category 1030 || seen+="; the policy data is not removed"
  status="$(gbr_flow "${ue}")"
  wait_for 30 two_flows
  seen+="; flow: created=${status} flows=$(grep -c 'qfi:' "${S}/ps-list.txt") ping=$(ping_dn) connections=$(count ue rrc-setup)"

  cli ue0 deregister normal >/dev/null
  none_left() { [[ "$(has_am) $(has_sm)" == "404 404" ]]; }
  wait_for 30 none_left
  seen+="; left: $(has_am) $(has_sm)"
  subscribed_ambr '{value: 1, unit: 3}' # as seeded
  kill "${tap}" 2>/dev/null
}
