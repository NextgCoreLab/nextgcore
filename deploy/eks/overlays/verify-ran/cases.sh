# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154  # `seen` is read by scenario.sh, which sets the others
# The steps of the cases of cases.txt, for scenario.sh. Each case_* leaves what was seen in
# `seen`, and returns early with the reason in it when it cannot go on.

# --- NAS security and rejects ----------------------------------------------------------------
case_wrong_key() {
  start_gnb && start_ues 1 1001 'key: [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]' || return
  await 90 ue auth-rejected
  sleep 10
  seen="failures=$(count ue auth-failure 20) rejected=$(count ue auth-rejected)"
  seen+=" secrets=$(log_of ue | grep -aciE '\b(x?mac|sqn|autn|rand|ak)[a-z_-]*[ =:"]+\[?(0x)?[0-9a-f]{6}')"
  seen+=" registered=$(count ue registered)"
}
case_overload() {
  local at after=never
  # Congested with four registered UEs, until two of them are gone.
  nf_env amf AMF_NAS_CONGESTION_THRESHOLD=4 AMF_OVERLOAD_REDUCE_PERCENT=99 AMF_T3346_SECS=600 || return
  start_gnb && start_ues 4 1001 || return
  await 90 gnb overloaded || { seen="overloaded=0"; return; }
  # Of 100 new UEs 99 are refused: the first may pass, and the AMF rejects it.
  second_ue 180 1005 2 || return
  await 60 gnb ue-refused && await 20 second wait-time
  at="$(log_of second | grep -aE -- "$(re ue wait-time)" | head -1 | clock)"
  again() { after="$(since "${at}" "$(lines second rrc-setup | clock | awk -v t="${at:-0}" '$1 > t {print; exit}')")"; [[ "${after}" != never ]]; }
  wait_for 40 again
  # nr-cli takes the newest of two nodes with one name, and the second process has no ue2.
  cli ue2 deregister normal >/dev/null
  cli ue3 deregister normal >/dev/null
  await 60 gnb not-overloaded && await 60 second registered
  seen="overloaded=$(count gnb overloaded) refused=$(count gnb ue-refused)"
  seen+=" wait-time=$(lines second wait-time | sed -nE 's/.*T302 started \(([0-9]+) s\).*/\1/p' | head -1) waited=${after}"
  seen+=" stopped=$(count gnb not-overloaded) registered=$(count second registered)"
}
case_congestion() {
  nf_env amf AMF_NAS_CONGESTION=1 AMF_T3346_SECS=5 || return
  start_gnb && start_ues 1 1001 && await 90 ue t3346 || { seen="${seen:-no T3346}"; return; }
  sleep 120
  seen="rejected=$(count amf congested) t3346=$(lines ue t3346 | sed -nE 's/.*started: ([0-9]+)s.*/\1/p' | head -1)"
  seen+=" registrations=$(count ue registering)"
}

# --- the RRC connection ----------------------------------------------------------------------
as_failures() { # [GNB...]
  local n who
  n=$(($(count ue as-refused) + $(count ue as-discarded)))
  for who in "${@:-gnb}"; do n=$((n + $(count "${who}" as-refused) + $(count "${who}" as-discarded))); done
  echo "${n}"
}
case_as_security() {
  start_gnb && start_ue 1001 || return
  await 20 gnb as-answer '[0-9]+' '[0-9]+' 'ACTIVE'
  seen="active=$(count gnb as-answer '[0-9]+' '[0-9]+' 'ACTIVE') ping=$(ping_dn)"
  release_ue || { seen+=" and the UE is not idle"; return; }
  seen+=" active=$(ping_dn >"${S}/ping.txt"; count gnb as-answer '[0-9]+' '[0-9]+' 'ACTIVE') ping=$(cat "${S}/ping.txt")"
  suspend_ue || { seen+=" and the UE is not suspended"; return; }
  ping_dn >"${S}/ping.txt"
  seen+=" rekeyed=$(count gnb rekeyed 'the RRC resume') ping=$(cat "${S}/ping.txt") failures=$(as_failures)"
}
case_inactive_resume() {
  local id fallbacks at
  start_gnb && start_ue 1001 || return
  id="$(ids ran_ngap_id)"
  suspend_ue && signal ue-ran nr-ue STOP || { seen="the UE is not suspended"; return; }
  sleep 6
  signal ue-ran nr-ue CONT
  seen="ping=$(ping_dn)"
  seen="same-id=$([[ -n "${id}" && "$(ids ran_ngap_id)" == "${id}" ]] && echo yes || echo no) ${seen}"
  # Without the UE the gNB releases it, so the resume names a context that is gone.
  suspend_ue && signal ue-ran nr-ue STOP || { seen+=" and the UE is not suspended again"; return; }
  fallbacks="$(count ue resume-fallback)"
  nb_cli "ue-release $(ue_id)" >/dev/null
  no_ue() { [[ -z "$(ue_id)" ]]; }
  wait_for 60 no_ue || { seen+=" and the gNB keeps the UE"; return; }
  signal ue-ran nr-ue CONT
  wait_for 60 answered && id=yes || id=no
  seen+=" fallback=$(($(count ue resume-fallback) - fallbacks)) back=${id} ping=$(ping_dn)"
  suspend_ue 5 && signal ue-ran nr-ue STOP || { seen+=" and the UE is not suspended a third time"; return; }
  at="$(when ue suspended)"
  await 480 gnb rna-missed
  seen+=" released-after=$(since "${at}" "$(when gnb rna-missed)")"
  signal ue-ran nr-ue CONT
}
case_inactive_paging() {
  local ue at
  start_gnb && start_ue 1007 || return
  ue="$(ue_address)"
  suspend_ue || { seen="the UE is not suspended"; return; }
  seen="ping=$(dn_pings "${ue}") resumed=$(count ue resumed)"
  suspend_ue || { seen+=" and the UE is not suspended again"; return; }
  # The UDM has the AMF send new UE parameters.
  mongo 'db.subscribers.updateOne({imsi: "999700000001007"}, {$set: {upu_info:
    {upuDataList: [{defaultConfNssai: [{sst: 1}, {sst: 2}]}], upuAckInd: true}}}); print("set");' >"${S}/upu.txt"
  await 60 ue default-nssai
  seen+=" update=$(count ue default-nssai) resumed=$(count ue resumed)"
  suspend_ue && signal ue-ran nr-ue STOP || { seen+=" and the UE is not suspended a third time"; return; }
  at="$(on gnb-ran date -u +%Y-%m-%dT%H:%M:%S | clock)"
  dn_pings "${ue}" >/dev/null
  await 30 gnb release-request '[0-9]+' '[0-9]+' '[0-9]+' '[0-9]+' RanPagingFailure
  seen+=" released-after=$(since "${at}" "$(when gnb release-request '[0-9]+' '[0-9]+' '[0-9]+' '[0-9]+' RanPagingFailure)")"
  signal ue-ran nr-ue CONT
}
case_access_barring() {
  local before times good
  start_gnb 'inactivity_timer_secs: 10' \
    'uac_barring: {info_sets: [{factor_percent: 50, time_s: 4, checked_identities: []}], common: [{access_category: 7, info_set: 1}]}' || return
  start_ues 20 1010 && await_n 180 20 ue session-active || { seen="${seen:-the UEs have no sessions: $(count ue session-active)}"; return; }
  before="$(count ue barred)"
  await_n 90 20 ue rrc-release || { seen="idle: $(count ue rrc-release)"; return; }
  # Each UE has one packet to send, all at once. The first one waits in the UE.
  # shellcheck disable=SC2016  # expanded in the pod
  good="$(on ue-ran sh -c 'for t in $(ls /sys/class/net | grep uesimtun); do
      ping -c 1 -W 90 -I "$t" 10.45.0.1 >/dev/null 2>&1 && echo good & done; wait' | grep -c good)"
  times="$(lines ue barred | sed -nE 's/.*T390 started \(([0-9]+) ms\).*/\1/p')"
  seen="at-registration=${before} barred=$(count ue barred)"
  seen+=" t390=$(awk '$1 < 2800 || $1 > 5200 {bad = 1} END {print (NR && !bad ? "in-range" : "wrong")}' <<<"${times}") ping=${good}"
  second_ue 90 1009 1 'access_identities: [1]' || return
  has_second() { [[ -n "$(ue_address second)" ]]; }
  wait_for 60 has_second && await 40 second rrc-released
  good="$(ping_dn 3 second)"
  seen+=" identity-1=$(count second barred) ping=${good}"
}
case_new_rrc_connection() {
  local id now
  start_gnb 'as_security_enabled: false' || return
  # At 116 to 118 m for ten seconds: the link is bad, the gNB still hears the UE.
  start_ue 1001 'as_security_enabled: false' 'sim_position: {x: 108, y: 0, z: 0}' \
    'sim_route: {speed_mps: 1.0, start_after_secs: 45, waypoints: [{x: 118, y: 0, z: 0}, {x: 116, y: 0, z: 0}, {x: 118, y: 0, z: 0}, {x: 116, y: 0, z: 0}, {x: 118, y: 0, z: 0}, {x: 100, y: 0, z: 0}]}' || return
  id="$(ids ran_ngap_id)"
  await 120 gnb new-connection && await_n 60 2 ue registered
  # The AMF releases the new connection right after the registration.
  now="$(lines gnb initial-message | sed -nE 's/.*ran_ue_ngap_id=([0-9]+).*/\1/p' | tail -1)"
  seen="new=$(count gnb new-connection) old-id-released=$([[ -n "${id}" ]] && seen_times 1 gnb release-request '[0-9]+' "${id}" && echo yes || echo no)"
  seen+=" other-id=$([[ -n "${now}" && "${now}" != "${id}" ]] && echo yes || echo no) registered=$(count ue registered)"
}
case_drb_setup_again() {
  local i psi pings="" n
  start_gnb && start_ue 1001 || return
  for i in 1 2 3; do
    psi="$(sessions | head -1)" n="$(count ue session-active)"
    cli ue0 "ps-release ${psi:-0}" >/dev/null
    wait_for 30 no_session || { seen="session ${psi:-none} is not released"; return; }
    cli ue0 ps-establish --type IPv4 --apn internet --sst 1 >/dev/null
    await_n 30 $((n + 1)) ue session-active && wait_for 20 has_session || { seen="no session after release ${i}"; return; }
    pings+="${pings:++}$(ping_dn)"
  done
  seen="drbs=$(lines gnb drb-setup | grep -aoE 'DRB [0-9]+ <-' | sort -u | wc -l | tr -d ' ') pings=${pings} re-established=$(count ue re-established)"
}
case_path_switch_key() {
  local ncc ue_ncc
  nf_with amf 's/integrity_order: \[/&NIA3, /; s/ciphering_order: \[/&NEA3, /' || return
  start_gnb && start_ue 1001 'supported_algs: {nia1: false, nia2: false, nia3: true, nea1: false, nea2: false, nea3: true}' || return
  nb_cli "xn-path-switch $(ue_id) $(ids amf_ngap_id)" >"${S}/path-switch.txt"
  await 30 gnb path-switched
  ncc="$(lines gnb path-switched | sed -nE 's/.*ncc=([0-9]+).*/\1/p' | tail -1)"
  seen="ncc=${ncc:-none} ping=$(ping_dn)"
  suspend_ue || { seen+=" and the UE is not suspended"; return; }
  ue_ncc="$(lines ue suspended | sed -nE 's/.*NCC=([0-9]+).*/\1/p' | tail -1)"
  seen+=" ue-ncc=$([[ "${ue_ncc}" == "${ncc}" ]] && echo same || echo "${ue_ncc:-none}")"
  ping_dn >"${S}/ping.txt"
  seen+=" rekeyed=$(count gnb rekeyed 'the RRC resume') ping=$(cat "${S}/ping.txt") failures=$(as_failures)"
}

# --- the user plane --------------------------------------------------------------------------
case_ue_ambr() {
  local ue up down
  start_gnb 'n3_dscp: {9: 10}' && start_ue 1002 || return
  ue="$(ue_address)"
  wire_bg tap.txt gnb-ran tap 12 2152 || { seen="no capture: $(cat "${S}/tap.txt")"; return; }
  local tap="${wired}"
  wire_bg sink-up.txt upf sink 8 5001 || { seen="no receiver in the UPF"; return; }
  wire ue-ran send 11 20 "${ue}" 10.45.0.1 5001 >"${S}/send-up.txt"
  wait "${wired}" "${tap}"
  up="$(sed -nE 's/^mbits=//p' "${S}/sink-up.txt")"
  wire_bg sink-down.txt ue-ran sink 8 5002 || { seen="no receiver in the UE"; return; }
  wire upf send 11 20 10.45.0.1 "${ue}" 5002 >"${S}/send-down.txt"
  wait "${wired}"
  down="$(sed -nE 's/^mbits=//p' "${S}/sink-down.txt")"
  seen="up=${up:-none} down=${down:-none}"
  seen+=" dscp=$(sed -nE 's/^out .* dscp=([0-9]+) type=255 .* to=5001$/\1/p' "${S}/tap.txt" | sort -u | xargs)"
}
gbr_flow() { # UE-ADDRESS: an AF asks for a flow for UDP with port 5001 of the server; the status of the PCF
  # A description is for one direction only (TS 29.214 §5.3.8).
  own_post pcf npcf-policyauthorization/v1/app-sessions "{\"ascReqData\": {
    \"notifUri\": \"http://127.0.0.1:1/af\", \"suppFeat\": \"0\", \"ueIpv4\": \"$1\", \"dnn\": \"internet\",
    \"medComponents\": {\"1\": {\"medCompN\": 1, \"medType\": \"AUDIO\", \"fStatus\": \"ENABLED\", \"marBwUl\": \"1 Mbps\", \"marBwDl\": \"1 Mbps\",
      \"medSubComps\": {\"1\": {\"fNum\": 1, \"fDescs\": [\"permit out 17 from 10.45.0.1 5001 to $1\",
        \"permit in 17 from $1 to 10.45.0.1 5001\"]}}}}}}"
}
two_flows() { cli ue0 ps-list >"${S}/ps-list.txt"; (($(grep -c 'qfi:' "${S}/ps-list.txt") == 2)); }
default_qfi() { awk '/qfi:/ {q = $NF} /five-qi: 9$/ {print q; exit}' "${S}/ps-list.txt"; }
case_qos_rules() {
  local ue status qfi default flows
  start_gnb && start_ue 1001 || return
  ue="$(ue_address)"
  status="$(gbr_flow "${ue}")"
  wait_for 30 two_flows
  flows="$(grep -c 'qfi:' "${S}/ps-list.txt")"
  wire_bg tap.txt gnb-ran tap 8 2152 || { seen="no capture: $(cat "${S}/tap.txt")"; return; }
  wire ue-ran send 3 0.2 "${ue}" 10.45.0.1 5001 5002 >"${S}/send.txt"
  wait "${wired}"
  qfi_to() { sed -nE "s/^out .* type=255 qfi=([0-9a-z]+) to=$1\$/\1/p" "${S}/tap.txt" | sort -u | xargs; }
  default="$(default_qfi)"
  qfi="$(qfi_to 5001)"
  seen="created=${status} flows=${flows} rates=$(grep -q 'fbr-uplink:' "${S}/ps-list.txt" && echo yes || echo no)"
  seen+=" port-5001=$([[ -n "${qfi}" && "${qfi}" == "${default}" ]] && echo default || echo "${qfi:-none}")"
  qfi="$(qfi_to 5002)"
  seen+=" port-5002=$([[ -n "${qfi}" && "${qfi}" == "${default}" ]] && echo default || echo "${qfi:-none}")"
}
case_gtpu_extension_headers() {
  local ue teid tap
  start_gnb && start_ue 1001 || return
  ue="$(ue_address)"
  teid="$(lines gnb tunnel | sed -nE 's/.* dl_teid=(0x[0-9a-f]+).*/\1/p' | tail -1)"
  wire_bg tap-n3.txt gnb-ran tap 8 2152 || { seen="no capture: $(cat "${S}/tap-n3.txt")"; return; }
  tap="${wired}"
  wire_bg tap-ue.txt ue-ran tap 8 4001 4002 4003 || { seen="no capture in the UE"; return; }
  wire upf gtp gnb-ran "${teid:-0}" 10.45.0.1 "${ue}" >"${S}/gtp.txt"
  wait "${wired}" "${tap}"
  arrived() { grep -cE "^in [^ ]+ ${ue}:$1 " "${S}/tap-ue.txt"; }
  seen="first=$(arrived 4001) second=$(arrived 4002) third=$(arrived 4003)"
  seen+=" notifications=$(grep -cE '^out .* type=31 ' "${S}/tap-n3.txt") errors=$(count gnb unknown-header)"
}
case_upf_loss() {
  start_gnb 'gtpu_echo_period_secs: 5' && start_ue 1001 || return
  stop upf || { seen="the UPF does not stop"; return; }
  await 60 gnb path-down && await 20 gnb notify && await 20 gnb drb-released
  seen="down=$(count gnb path-down) notify=$(count gnb notify) drb-released=$(count gnb drb-released)"
  scale upf 1 || { seen+=" and the UPF does not start"; return; }
  # The SMF finds the new UPF by itself.
  next_session() {
    has_session || cli ue0 ps-establish --type IPv4 --apn internet --sst 1 >/dev/null
    sleep 5
    answered && return
    cli ue0 ps-release-all >/dev/null
    sleep 5
    return 1
  }
  wait_for 180 next_session
  seen+=" ping=$(ping_dn)"
}

timing_advance() { # of the UE in microseconds, or `none`
  cli ue0 location | sed -nE 's/^timing_advance_us: ([0-9]+).*/\1/p' | grep . || echo none
}
case_satellite() {
  local ta=none first="" psi step command
  start_gnb 'location: {latitude_deg: 48.14, longitude_deg: 11.58}' \
    && start_ue 1001 'location: {latitude_deg: 48.14, longitude_deg: 11.58}' || return
  psi="$(sessions)"
  has_moved() { local now; now="$(timing_advance)"; [[ "${now}" != "${ta}" ]] && ta="${now}"; }
  # The fastest of five round trips, against the one on the ground at first: longer by the timing
  # advance, to some ms.
  round_trip() {
    local tun fastest
    tun="$(addresses | awk 'NR == 1 {print $1}')"
    on ue-ran ping -c 5 -W 5 -I "${tun:-none}" 10.45.0.1 >"${S}/round-trip.txt" 2>/dev/null
    fastest="$(sed -nE 's#.*min/avg/max.* = ([0-9.]+)/.*#\1#p' "${S}/round-trip.txt")"
    : "${first:=${fastest}}"
    seen+=" ping=$(received <"${S}/round-trip.txt") delay=$(awk -v now="${fastest}" -v first="${first}" -v ta="${ta}" '
      BEGIN {more = now - first - ta / 1000; low = ta == "none" ? -3 : -1; high = ta == "none" ? 3 : 6
        print (now != "" && more >= low && more <= high ? "right" : now "-" first)}')"
  }
  seen="ground=$(timing_advance)"
  round_trip
  for step in 'leo gnb satellite on leo' 'moved ue location 52.52 13.40' 'geo gnb satellite on geo' 'back gnb satellite off'; do
    command="${step#* }"
    if [[ "${command%% *}" == gnb ]]; then nb_cli "${command#* }"; else cli ue0 "${command#* }"; fi >"${S}/moved.txt"
    wait_for 60 has_moved || { seen+=" ${step%% *}=${ta}, as before"; return; }
    seen+=" ${step%% *}=${ta}"
    round_trip
  done
  seen+=" registered=$(count ue registered) released=$(count ue rrc-released)"
  seen+=" session=$([[ -n "${psi}" && "$(sessions)" == "${psi}" ]] && echo same || echo other)"
}

# --- the AMF goes away, many UEs -------------------------------------------------------------
case_amf_pause() {
  local at setups back=no
  start_gnb && start_ue 1001 || return
  setups="$(count gnb ng-setup)"
  at="$(on gnb-ran date -u +%Y-%m-%dT%H:%M:%S | clock)"
  signal amf nf-binary STOP || { seen="the AMF is not stopped"; return; }
  await 120 gnb amf-lost
  seen="lost-after=$(since "${at}" "$(when gnb amf-lost)")"
  await 10 gnb ues-released
  seen+=" released=$(lines gnb ues-released | sed -nE 's/.*releasing ([0-9]+) UE.*/\1/p' | tail -1)"
  signal amf nf-binary CONT
  await_n 90 $((setups + 1)) gnb ng-setup && back=yes
  wait_for 120 answered
  seen+=" back=${back} ping=$(ping_dn)"
}
nas_timeouts() { echo $(($(count ue t3510-end) + $(count ue t3517-end))); }
case_storm() {
  # The UEs look for a cell first, then the gNB comes. A new AMF does not count UEs of earlier cases.
  stop gnb-ran && roll amf && start_ues 200 2001 || { seen="${seen:-the gNB does not stop, or the AMF does not start}"; return; }
  sleep 30
  put_gnb && scale gnb-ran 1 || { seen="gnb-ran did not start"; return; }
  wait_for 300 are_registered 200
  nb_cli ue-list >"${S}/ue-list.txt"
  seen="registered=$(registered_ues) timers=$(nas_timeouts) listed=$(awk '
    NR == 1 {bad = $0 != "ues:"; next}
    /^  - ue_id: [0-9]+$/ && !($3 in ue) {ue[$3]; n++; next}
    /^    (ran|amf)_ngap_id: [0-9]+$/ && !($0 in id) {id[$0]; next}
    NF {bad = 1}
    END {print bad ? "invalid" : n + 0}' "${S}/ue-list.txt")"
}
load_of() { # DEPLOYMENT: what its container has missed so far, for want of CPU time or of a buffer
  # Its own cgroup: a privileged container may see that of the node at /sys/fs/cgroup.
  # shellcheck disable=SC2016  # expanded in the pod
  on "$1" sh -c 'cat "/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)/cpu.stat"; grep ^Udp: /proc/net/snmp' 2>/dev/null | awk '
    BEGIN {t = p = e = "?"}
    $1 == "nr_periods" {p = $2}
    $1 == "nr_throttled" {t = $2}
    $1 == "Udp:" && !n {for (n = NF; n > 1 && $n != "RcvbufErrors"; n--); next}
    $1 == "Udp:" {e = $n}
    END {printf "throttled in %s of %s periods, %s receive buffer errors\n", t, p, e}'
}
loads() { # WHEN
  local d
  for d in gnb-ran ue-ran; do say "gnb-task-queues, $1: ${d} $(load_of "${d}")"; done | tee -a "${S}/loads.txt"
}
case_gnb_task_queues() {
  local traffic id
  roll amf || { seen="the AMF does not start"; return; }
  : >"${S}/loads.txt"
  start_gnb && start_ues 300 2001 || return
  wait_for 300 are_registered 300
  seen="registered=$(registered_ues)"
  loads before
  send_all() { # each UE sends a packet
    # shellcheck disable=SC2016  # expanded in the pod
    on ue-ran sh -c 'for t in $(ls /sys/class/net | grep uesimtun); do
      ping -c 1 -W 5 -I "$t" 10.45.0.1 >/dev/null 2>&1 & done; wait' >/dev/null 2>&1
  }
  (for _ in 1 2 3 4; do send_all; done) & traffic=$!
  "${K[@]}" delete "$(pods_of amf | head -1)" --wait=false >/dev/null
  for id in $(ids ue_id | head -40); do nb_cli "ue-release ${id}" >/dev/null; done
  rolled amf
  wait "${traffic}"
  ngap_up() { nb_cli status >"${S}/gnb-status.txt"; grep -q 'is-ngap-up: true' "${S}/gnb-status.txt"; }
  wait_for 120 ngap_up
  all_back() { are_registered 300 || { send_all; are_registered 300; }; }
  wait_for 420 all_back
  loads after
  seen+=" gnb-restarts=$(restarts_of gnb-ran) ngap-up=$(sed -nE 's/^is-ngap-up: *//p' "${S}/gnb-status.txt") registered=$(registered_ues)"
}
case_warnings() {
  local restarts
  start_gnb && start_ue 1001 || return
  # The base gNB would answer as well.
  stop gnb || { seen="the gNB of the base does not stop"; return; }
  warn() { # as a CBCF: the status of the AMF
    python3 "${here}/pws.py" "$@" | own_sbi amf namf-comm/v1/non-ue-n2-messages/transfer -o /dev/null -w '%{http_code}' \
      --max-time 20 -H 'Content-Type: multipart/related; boundary=ran' --data-binary @- 2>/dev/null
  }
  shown() { cli ue0 warnings >"${S}/warnings.txt"; grep -c 'message-identifier:' "${S}/warnings.txt"; }
  is_shown() { (($(shown) >= 1)); }
  seen="status=$(warn write 0x1112 0x3000 1 'verify ran')"
  wait_for 40 is_shown
  # Repeated each 10 s: still one.
  sleep 25
  seen+=" shown=$(shown) text=$(grep -q 'text: verify ran' "${S}/warnings.txt" && echo yes || echo no) answers=$(count amf pws-answer)"
  warn write 0x1113 0x3010 2 'another area' >"${S}/other-area.txt"
  sleep 15
  seen+=" other-area=$(shown)"
  seen+=" status=$(warn cancel 0x1112 0x3000 1)"
  await_n 20 2 amf pws-answer
  seen+=" answers=$(count amf pws-answer)"
  mark amf
  restarts="$(restarts_of gnb-ran)"
  signal gnb-ran nr-gnb KILL
  gnb_new() { local n; n="$(restarts_of gnb-ran)"; [[ -n "${n}" && "${n}" != "${restarts}" ]]; }
  wait_for 60 gnb_new && await 60 amf pws-restart
  seen+=" restart=$(count amf pws-restart)"
  scale gnb 1
}

# --- registration ----------------------------------------------------------------------------
case_periodic_registration() {
  local connected
  nf_with amf '/t3512:/,/value:/ s/value: *[0-9]+/value: 60/' || return
  start_gnb && start_ue 1001 || return
  ping_dn 180 >"${S}/ping.txt"
  connected="$(count ue t3512-end)"
  release_ue || { seen="the UE is not idle"; return; }
  await 90 ue t3512-end && await_n 20 2 ue registered
  seen="connected=${connected} after=$(since "$(lines ue rrc-released | head -1 | clock)" "$(when ue t3512-end)") registered=$(count ue registered)"
}
suci_outputs() { # the ephemeral public keys of the SUCIs of profile A that went to the AMF
  sed -nE 's/^out .*hex=.*01(99f907....0101)([0-9a-f]{64}).*/\2/p' "${S}/tap.txt" | sort -u | wc -l | tr -d ' '
}
case_fresh_suci() {
  local key
  # The file has the 32 octets of the private key in hex; openssl wants them in their DER form.
  key="$(on udm bash -c 'printf "$({ printf 302e020100300506032b656e04220420; cat /etc/nextgcore/hnet/curve25519-1.key; } | tr -d "[:space:]" | sed "s/../\\\\x&/g")" \
    | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | od -An -v -tu1' | xargs | tr ' ' ',')"
  [[ "${key}" =~ ^([0-9]+,){31}[0-9]+$ ]] || { seen="no public key of the UDM"; return; }
  start_gnb || return
  wire_bg tap.txt gnb-ran tap 300 38412 || { seen="no capture: $(cat "${S}/tap.txt")"; return; }
  start_ue 1001 'protection_scheme: 1' 'home_network_public_key_id: 1' "home_network_public_key: [${key}]" || return
  seen="suci=$(suci_outputs) registered=yes"
  cli ue0 deregister normal >/dev/null
  wait_for 30 no_session
  sleep 60
  kill_ue || { seen+=" and the UE does not start again"; return; }
  wait_for 90 has_session
  seen+=" suci=$(suci_outputs) registered=$(has_session && echo yes || echo no)"
  kill "${wired}" 2>/dev/null
}
stored() { on ue-ran cat /state/ue.json 2>/dev/null | from_json "$1"; } # EXPRESSION over d
case_sqn_restart() {
  local sqn="int.from_bytes(bytes(d['sqn_ms']), 'big')" one two three failures=0
  start_gnb && start_ue 1001 'state_file: /state/ue.json' || return
  one="$(stored "${sqn}")"
  seen="registered=yes"
  again() { # an AMF that does not know the UE authenticates it
    failures=$((failures + $(count ue synch-failure)))
    roll amf
    kill_ue && wait_for 120 has_session && echo "registered=yes" >"${S}/again.txt" || echo "registered=no" >"${S}/again.txt"
  }
  again
  seen+=" $(cat "${S}/again.txt")"
  two="$(stored "${sqn}")"
  cli ue0 deregister normal >/dev/null
  wait_for 30 no_session
  again
  seen+=" $(cat "${S}/again.txt")"
  three="$(stored "${sqn}")"
  failures=$((failures + $(count ue synch-failure)))
  seen+=" synch-failures=${failures}"
  seen+=" sqn=$([[ -n "${one}" && -n "${two}" && -n "${three}" ]] && ((one > 0 && two > one && three > two)) && echo rises || echo "${one:-none},${two:-none},${three:-none}")"
}
case_network_rereg() {
  local status n
  start_gnb && start_ue 1001 'state_file: /state/ue.json' || return
  answered
  status="$(deregister 1001 REREGISTRATION_REQUIRED)"
  await 20 ue network-dereg && await_n 30 2 ue registered
  seen="status=${status} back-after=$(since "$(when ue network-dereg)" "$(when ue registered)")"
  seen+=" protected=$(lines ue registering | tail -1 | grep -q 'initial_protected=true' && echo yes || echo no)"
  wait_for 30 has_session
  seen+=" ping=$(ping_dn)"
  n="$(count ue network-dereg)"
  status="$(deregister 1001 SUBSCRIPTION_WITHDRAWN)"
  await_n 20 $((n + 1)) ue network-dereg
  sleep 3
  seen+=" status=${status} guti=$(stored "'no' if d.get('guti') is None else 'yes'") keys=$(stored "'no' if d.get('security') is None else 'yes'")"
  kill_ue || { seen+=" and the UE does not start again"; return; }
  await 60 ue registered
  seen+=" restarted=$(lines ue registering | head -1 | grep -q 'cleartext_only=true' && echo cleartext || echo protected)"
  seen+=" registered=$(seen_times 1 ue registered && echo yes || echo no)"
}
case_rereg_backoff() {
  local rest='s_nssai: {sst: 1, sd: null}, apn: "internet", is_emergency: false' n status at
  # The subscriber's address is with the first session, so the second one is refused. The UE takes
  # two entries that are the same for one session.
  start_gnb && start_ue 1004 "sessions: [{type: Ipv4, ${rest}}, {type: Ipv4v6, ${rest}}]" || return
  await 30 ue session-failed
  seen="refused=$(lines ue session-failed | sed -nE 's/.*\(#([0-9]+)\).*/\1/p' | tail -1)"
  n="$(count ue session-request)"
  status="$(deregister 1004 REREGISTRATION_REQUIRED)"
  await 20 ue network-dereg && await_n 40 $((n + 2)) ue session-request
  at="$(when ue network-dereg)"
  seen+=" status=${status} requests=$(($(count ue session-request) - n)) within=$(since "${at}" "$(when ue session-request)")"
}
case_sor_upu() {
  # Without slices in its file: the AMF gives a UE that asks for those of the file a Configured
  # NSSAI, and with one the default configured NSSAI is not used.
  start_gnb && start_ue 1006 'state_file: /state/ue.json' 'configured_nssai: {slices: []}' || return
  steer() { # PLMN-LIST
    mongo "db.subscribers.updateOne({imsi: \"999700000001006\"}, {\$set: {sor_info: {steeringContainer: [$1], ackInd: true}}}); print('set');" >>"${S}/sor.txt"
  }
  local one='{plmnId: {mcc: "001", mnc: "01"}, accessTechList: ["NR"]}' two='{plmnId: {mcc: "001", mnc: "02"}, accessTechList: ["NR"]}'
  steer "${one}"
  await 60 ue steering 1 && await_n 20 1 udm ack-verified SoR
  # shellcheck disable=SC2016  # `$set` is mongosh's operator
  mongo 'db.subscribers.updateOne({imsi: "999700000001006"}, {$set: {upu_info:
    {upuDataList: [{defaultConfNssai: [{sst: 1}, {sst: 2}]}], upuAckInd: true}}}); print("set");' >>"${S}/sor.txt"
  await 60 ue default-nssai && await_n 20 1 udm ack-verified UPU
  seen="steering=$(count ue steering 1) nssai=$(count ue default-nssai) verified=$(count udm ack-verified '(SoR|UPU)')"
  kill_ue && wait_for 120 has_session || { seen+=" and the UE is not back"; return; }
  seen+=" new-slice=$(count ue slices-rejected 1)" # asked for, and the AMF does not serve it
  steer "${one}, ${two}"
  await 60 ue steering 2 && await_n 20 2 udm ack-verified SoR
  seen+=" steering=$(lines ue steering | sed -nE 's/.*roaming: ([0-9]+) .*/\1/p' | tail -1)"
  seen+=" verified=$(count udm ack-verified '(SoR|UPU)') refused=$(count udm ack-refused)"
}

# --- PDU sessions ----------------------------------------------------------------------------
accepted_type() { lines ue session-accept | sed -nE 's/.*established: type ([A-Za-z0-9]+),.*/\1/p' | tail -1; }
case_session_type() {
  nf_with amf 's/^( *)- sst: 1$/&\
\1- sst: 2/' || return
  start_gnb 'nssai: [{sst: 1, sd: null}, {sst: 2, sd: null}]' && start_ue 1003 'sessions: [{type: Ipv4v6, s_nssai: {sst: 1, sd: null}, apn: "internet", is_emergency: false}]' \
    'configured_nssai: {slices: [{sst: 1, sd: null}, {sst: 2, sd: null}]}' || return
  seen="first=$(accepted_type)"
  cli ue0 ps-establish --type IPv6 --apn internet --sst 1 >/dev/null
  await_n 30 2 ue session-accept
  seen+=" second=$(accepted_type)"
  cli ue0 ps-establish --type IPv6 --apn internet --sst 2 >/dev/null
  await 30 ue session-refused '[A-Za-z0-9]+' 50 && seen+=" third=refused" || seen+=" third=$(accepted_type)"
  seen+=" overridden=$(count ue type-overridden Ipv6 Ipv4)"
}
case_unknown_dnn_backoff() {
  local s='s_nssai: {sst: 1, sd: null}, is_emergency: false' line psi
  # The subscription allows any DNN, so the AMF forwards the request; the SMF has addresses for one.
  nf_with smf 's/^( *)- subnet: .*/&\
\1  dnn: internet/' || return
  start_gnb && start_ue 1005 "sessions: [{type: Ipv4, apn: \"internet\", ${s}}, {type: Ipv4, apn: \"nosuchdnn\", ${s}}]" || return
  await 60 ue session-failed || { seen="the unknown DNN is not refused"; return; }
  line="$(lines ue session-failed | head -1)"
  psi="$(sed -nE 's/.*PDU session ([0-9]+) establishment.*/\1/p' <<<"${line}")"
  sleep 570
  # A later request may have another PSI: every one but that of the session that works.
  seen="cause=$(sed -nE 's/.*\(#([0-9]+)\).*/\1/p' <<<"${line}") requests=$(($(count ue session-request) - $(count ue session-active)))"
  await_n 90 3 ue session-request
  seen+=" next-after=$(since "$(lines ue session-failed | head -1 | clock)" "$(when ue session-request)") ping=$(ping_dn)"
  [[ -n "${psi}" ]] || seen="no PSI in: ${line}"
}
case_release_collision() {
  local psi uri status n
  start_gnb && start_ue 1001 'reestablish_configured_sessions: false' || return
  psi="$(sessions | head -1)"
  uri="$(dereg_uri 1001 "smf-registrations/${psi:-0}")"
  [[ -n "${uri}" ]] || { seen="the UDM has no registration of the SMF for session ${psi:-none}"; return; }
  # One release takes some milliseconds. The AMF has to hold the command of the SMF and the request
  # of the UE back, or one of them is over before the other begins.
  signal amf nf-binary STOP || { seen="the AMF is not stopped"; return; }
  status="$(post udm "${uri}" "{\"deregReason\": \"PDU_SESSION_REACTIVATION_REQUIRED\", \"accessType\": \"3GPP_ACCESS\", \"pduSessionId\": ${psi}}")"
  cli ue0 "ps-release ${psi}" >/dev/null
  signal amf nf-binary CONT
  await 30 ue session-released
  # The network may have asked the UE to set the session up again.
  sleep 10
  n="$(count ue session-active)"
  has_session || { cli ue0 ps-establish --type IPv4 --apn internet --sst 1 >/dev/null; await_n 30 $((n + 1)) ue session-active; }
  sleep 90
  seen="status=${status} commands=$(count ue release-command "${psi}" '[A-Za-z]+' 39) crossed=$(count ue request-aborted PDU_SESSION_RELEASE_REQUEST "${psi}")"
  seen+=" sessions=$(sessions | wc -l | tr -d ' ')"
  seen+=" registrations=$(sbi 20 udm nudm-uecm/v1/imsi-999700000001001/registrations/smf-registrations \
    | from_json 'len(d.get("smfRegistrationList", d) if isinstance(d, dict) else d)') ping=$(ping_dn)"
}
case_ursp() {
  local status rules='[
    {"precedence": 1, "reportEnforcement": true, "trafficDescriptor": {"connectionCapabilities": ["ims"]},
     "routeSelectionDescriptors": [{"precedence": 1, "dnn": "internet", "snssai": {"sst": 1},
       "timeWindow": {"startTime": "2026-01-01T00:00:00Z", "stopTime": "2036-01-01T00:00:00Z"},
       "locationCriteria": {"tais": [{"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "000001"}]}}]},
    {"precedence": 255, "trafficDescriptor": {"matchAll": true}, "routeSelectionDescriptors": [{"precedence": 1, "dnn": "internet", "snssai": {"sst": 1}}]}]'
  status="$(own_post udr nudr-dr/v1/policy-data/ues/imsi-999700000001008/ue-policy-set \
    "{\"subscPolicySections\": {}, \"urspRules\": ${rules}}" -X PUT)"
  start_gnb || return
  wire_bg tap.txt gnb-ran tap 90 38412 || { seen="no capture: $(cat "${S}/tap.txt")"; return; }
  # NEA0 only, so that the capture can be read: the capability "ims", the start of the window (the
  # seconds from 1970 to 2026) and the tracking area.
  start_ue 1008 'supported_algs: {nia1: true, nia2: true, nia3: true, nea1: false, nea2: false, nea3: false}' || return
  await 30 ue policy-reply
  wait "${wired}"
  seen="stored=${status} components=$(grep '^in .*hex=.*900101' "${S}/tap.txt" | grep '806955b900' | grep -q '99f907000001' && echo yes || echo no)"
  seen+=" rules=$(lines ue policy-rules | sed -nE 's/.* has ([0-9]+) URSP.*/\1/p' | tail -1) reply=$(count ue policy-reply)"
}
has_t3502() { # FILE: whether a Registration Accept to the UE has a T3502 of one minute
  grep -qE '^in .*hex=.*7e0042.*160121' "$1" && echo yes || echo no
}
case_t3502() {
  local algs='supported_algs: {nia1: true, nia2: true, nia3: true, nea1: false, nea2: false, nea3: false}' without
  start_gnb || return
  wire_bg tap-without.txt gnb-ran tap 40 38412 || { seen="no capture"; return; }
  start_ue 1001 "${algs}" || return
  wait "${wired}"
  without="$(has_t3502 "${S}/tap-without.txt")"
  nf_with amf 's/^( *)t3512:$/\1t3502:\
\1  value: 60\
&/' || return
  start_gnb || return
  wire_bg tap.txt gnb-ran tap 40 38412 || { seen="no capture"; return; }
  start_ue 1001 "${algs}" || return
  wait "${wired}"
  seen="sent=$(has_t3502 "${S}/tap.txt")"
  # Nobody can authenticate the UE, which the AMF does not know any more.
  stop ausf || { seen+=" and the AUSF does not stop"; return; }
  deregister 1001 REREGISTRATION_REQUIRED >"${S}/dereg.txt"
  await 240 ue t3502-start && await 90 ue t3502-end
  seen+=" failed=$(count ue t3502-start) after=$(since "$(when ue t3502-start)" "$(when ue t3502-end)") without=${without}"
  scale ausf 1
}

# --- configuration ---------------------------------------------------------------------------
case_gnb_bind_failure() {
  local code named=no
  stop ue-ran && stop gnb-ran && put_gnb 'gtp_ip: 192.0.2.1' && launch gnb-ran || { seen="gnb-ran was not started"; return; }
  ended() { code="$("${K[@]}" get pods -l app.kubernetes.io/name=gnb-ran \
    -o jsonpath='{.items[0].status.containerStatuses[0].lastState.terminated.exitCode}' 2>/dev/null)"; [[ -n "${code}" ]]; }
  wait_for 90 ended
  "${K[@]}" logs deployment/gnb-ran -c gnb --previous 2>/dev/null >"${S}/bind.txt"
  grep -qE -- "$(re gnb bind-failed '192\.0\.2\.1:2152')" "${S}/bind.txt" && named=yes
  seen="exit=${code:-none} named=${named}"
  start_gnb && start_ue 1001 && seen="exit=${code:-none} named=${named} registered=yes"
}
case_config_checks() {
  local refused=no sent key='misspelt_key: 1'
  start_gnb "${key}" && stop ue-ran || return
  # An IMSI of 999-70 with the home PLMN 001-01.
  second_config="$(ue_config 1001 'hplmn: {mcc: 1, mnc: 1, long_mnc: false}')"
  printf '%s\n' "${second_config}" >"${S}/ue-ran.yaml"
  patch_file verify-ran ue.yaml "${S}/ue-ran.yaml" && launch ue-ran
  told() { "${K[@]}" logs deployment/ue-ran -c ue >"${S}/refused.txt" 2>/dev/null; grep -qE -- "$(re ue wrong-supi)" "${S}/refused.txt"; }
  wait_for 90 told && grep -qi supi "${S}/refused.txt" && refused=yes
  sent="$(count gnb initial-message)"
  seen="refused=${refused} sent=${sent}"
  start_ue 1001 "${key}" || return
  # shellcheck disable=SC2016  # the backquotes are in the line
  seen="refused=${refused} sent=${sent} registered=yes ue-warnings=$(count ue unknown-key 'unknown key `misspelt_key`.*') gnb-warnings=$(count gnb unknown-key 'unknown key `misspelt_key`.*')"
}

# --- handovers -------------------------------------------------------------------------------
ngap() { grep -hE -- "^$1 .* ngap=$2 " "${@:3}"; } # WAY MESSAGE FILE...
RESTRICTIONS='002440[0-9a-f]{4}99f907' # the Mobility Restriction List (IE 36) of 999-70, up to its PLMN
has() { grep -qE -- "$1" && echo yes || echo no; }  # REGEX
tap_n2() { # SECS: at both gNBs, into tap.txt and tap2.txt
  wire_bg tap.txt gnb-ran tap "$1" 38412 && taps="${wired}" && wire_bg tap2.txt gnb2-ran tap "$1" 38412 \
    && taps+=" ${wired}" || { seen="no capture: $(cat "${S}/tap.txt" "${S}/tap2.txt")"; return 1; }
}
end_taps() {
  # shellcheck disable=SC2086  # one word for each process
  kill ${taps} 2>/dev/null
}
case_n2_handover() {
  local taps
  walk 60 2.5 85
  start_gnbs 1 && tap_n2 240 && start_ue 1001 "${walk[@]}" || return
  seen="ping=$(ping_dn)"
  release_ue || { seen+=" and the UE is not idle"; return; }
  seen+=" ping=$(ping_dn)"
  await 120 gnb2 ho-notify
  seen+=" notified=$(count gnb2 ho-notify) verified=$(count gnb2 ho-arrival) ping=$(ping_dn)"
  cli ue0 deregister normal >/dev/null
  wait_for 30 no_session
  sleep 5
  end_taps
  seen+=" failures=$(as_failures gnb gnb2)"
  seen+=" in-setup=$(ngap in initiating/14 "${S}/tap.txt" | head -1 | has "${RESTRICTIONS}")"
  seen+=" in-request=$(ngap in initiating/13 "${S}/tap2.txt" | has "${RESTRICTIONS}")"
  seen+=" errors=$(ngap '(in|out)' initiating/9 "${S}/tap.txt" "${S}/tap2.txt" | wc -l | tr -d ' ')"
}
case_cancel_for_release() {
  local uri status host
  # The UE goes to the cell of the base's gNB, PCI 16. gnb-ran takes that for the cell of gnb2-ran,
  # whose NCI gives the same PCI, and gnb2-ran is stopped: the preparation has no answer.
  start_gnb 'sim_position: {x: 120, y: 0, z: 0}' 'handover_neighbours: [{nci: 0x000000400, tac: 1}]' 'ngap_tngreloc_prep_secs: 30' \
    && start_gnb2 'nci: 0x000000400' 'sim_position: {x: 500, y: 0, z: 0}' || return
  walk 45 3 45 85
  host="$(sed -nE 's/^gnb_search_list: .*"gnb2-ran\.([^"]+)".*/\1/p' <<<"${walk[0]}")"
  # In single quotes the name stays that of the base's gNB.
  start_ue 1001 "gnb_search_list: [\"gnb.${host}\", 'gnb.${host}']" 'sim_position: {x: 85, y: 0, z: 0}' "${walk[2]}" || return
  # Not a second entry in `sessions`: the UE asks once for two that are the same.
  two_sessions() { (($(addresses | wc -l) == 2)); }
  [[ "$(new_session)" == yes ]] && wait_for 30 two_sessions || { seen="the UE has not two sessions"; return; }
  uri="$(dereg_uri 1001 smf-registrations/1)"
  [[ -n "${uri}" ]] || { seen="the UDM has no registration of the SMF for session 1"; return; }
  # Not sooner: without an answer for some 50 s its association is lost, and the AMF knows no such gNB.
  await 60 ue moves && signal gnb2-ran nr-gnb STOP || { seen="gnb2-ran is not stopped"; return; }
  await 90 gnb ho-required || { seen="no handover was asked for"; return; }
  status="$(post udm "${uri}" '{"deregReason": "PDU_SESSION_REACTIVATION_REQUIRED", "accessType": "3GPP_ACCESS", "pduSessionId": 1}')"
  await 30 ue session-released 1
  seen="status=${status} interrupted=$(count gnb ho-interrupted)"
  seen+=" order=$(in_order gnb ho-required ho-interrupted ho-cancel ho-cancelled session-released && echo yes || echo no)"
  seen+=" released=$(count ue session-released 1) ping=$(ping_dn 3 uesimtun1)"
  signal gnb2-ran nr-gnb CONT
}
case_qos_flows() {
  local ue status new old tap
  start_gnb && start_ue 1001 || return
  ue="$(ue_address)"
  status="$(gbr_flow "${ue}")"
  wait_for 30 two_flows && await 20 gnb flows-remapped
  old="$(default_qfi)" new="$(awk '/qfi:/ {print $NF}' "${S}/ps-list.txt" | grep -vx "${old:-none}" | head -1)"
  seen="created=${status} remapped=$(count gnb flows-remapped) new-drb=$(count gnb flows-remapped '[0-9]+' '.*new DRB.*' '')"
  wire_bg tap.txt gnb-ran tap 45 2152 || { seen="no capture: $(cat "${S}/tap.txt")"; return; }
  tap="${wired}"
  ping_dn >"${S}/ping.txt"
  status="$(sed -nE 's/^out .* type=255 qfi=([0-9a-z]+) to=none$/\1/p' "${S}/tap.txt" | sort -u | xargs)"
  seen+=" uplink=$([[ -n "${status}" && "${status}" == "${old}" ]] && echo default || echo "${status:-none}")"
  nb_cli "xn-path-switch $(ue_id) $(ids amf_ngap_id)" >"${S}/path-switch.txt"
  await 30 gnb path-switched
  seen+=" switched=$(count gnb path-switched)"
  # The flow is for what comes from port 5001 of the server.
  wire upf send 2 0.1 10.45.0.1:5001 "${ue}" 6001 >"${S}/send.txt"
  wire upf send 2 0.1 10.45.0.1 "${ue}" 6002 >>"${S}/send.txt"
  sleep 3
  kill "${tap}" 2>/dev/null
  flow_to() { # PORT
    local qfi
    qfi="$(sed -nE "s/^in .* type=255 qfi=([0-9a-z]+) to=$1\$/\1/p" "${S}/tap.txt" | sort -u | xargs)"
    case "${qfi:-none}" in "${new}") echo new ;; "${old}") echo default ;; *) echo "${qfi:-none}" ;; esac
  }
  seen+=" downlink=$(flow_to 6001)+$(flow_to 6002) ping=$(ping_dn)"
}
case_location() {
  local ip id ended
  walk 75 2.5 85
  start_gnbs 1 && start_ue 1001 "${walk[@]}" || return
  ip="$("${K[@]}" get pods -l app.kubernetes.io/name=ue-ran -o jsonpath='{.items[0].status.podIP}')"
  wire_bg notified.txt ue-ran notified 240 8080 || { seen="no consumer: $(cat "${S}/notified.txt")"; return; }
  asked() { echo "$(count amf location-control '[0-9]+' 'each change of the serving cell')+$(count amf location-control '[0-9]+' 'the presence in 1 area\(s\)')"; }
  presence() { grep -aoE '"presenceState": ?"[A-Z_]+"' "${S}/notified.txt" | tail -1 | cut -d'"' -f4; }
  is_present() { [[ "$(presence)" == "$1" ]]; }
  sbi 20 amf namf-evts/v1/subscriptions --data "{\"subscription\": {\"eventList\": [{\"type\": \"LOCATION_REPORT\", \"locationFilterList\": [\"CELL_ID\"]},
      {\"type\": \"PRESENCE_IN_AOI_REPORT\", \"areaList\": [{\"presenceInfo\": {\"ncgiList\": [
        {\"plmnId\": {\"mcc\": \"999\", \"mnc\": \"70\"}, \"nrCellId\": \"000000020\"}]}}]}],
    \"eventNotifyUri\": \"http://${ip}:8080/verify-ran\", \"notifyCorrelationId\": \"verify-ran\",
    \"nfId\": \"3fa85f64-5717-4562-b3fc-2c963f66afa6\", \"supi\": \"imsi-999700000001001\"}}" >"${S}/subscription.json"
  id="$(from_json 'd["subscriptionId"]' <"${S}/subscription.json")"
  [[ -n "${id}" ]] || { seen="no subscription: $(head -c 300 "${S}/subscription.json")"; return; }
  wait_for 30 is_present IN_AREA
  seen="asked=$(asked) presence=$(presence)"
  sbi 20 amf namf-loc/v1/imsi-999700000001001/provide-loc-info --data '{"reqCurrentLoc": true}' >"${S}/location.json"
  seen+=" current=$(from_json 'str(d["currentLoc"]).lower()' <"${S}/location.json")"
  mark amf
  await 120 gnb2 ho-notify
  wait_for 30 is_present OUT_OF_AREA
  seen+=" asked=$(asked) presence=$(presence)"
  seen+=" cell=$(grep -aoE '"nrCellId": ?"000000030"' "${S}/notified.txt" | tail -1 | cut -d'"' -f4)"
  sbi 20 amf "namf-evts/v1/subscriptions/${id}" -X DELETE >/dev/null
  await 20 amf location-control '[0-9]+' 'no more .*' && ended=yes || ended=no
  seen+=" ended=${ended}"
  kill "${wired}" 2>/dev/null
}
lose_radio() { # SECS: the gNB is silent; an exec for each signal would take too long
  # shellcheck disable=SC2016  # expanded in the pod
  on gnb-ran sh -c 'p="$(grep -lx nr-gnb /proc/[0-9]*/comm | cut -d/ -f3)"; kill -s STOP "$p" && sleep "$0"; kill -s CONT "$p"' "$1" 2>/dev/null
}
new_session() { # one more, by NAS
  local n
  n="$(count ue session-active)"
  cli ue0 ps-establish --type IPv4 --apn internet --sst 1 >/dev/null
  await_n 30 $((n + 1)) ue session-active && echo yes || echo no
}
case_srb2() {
  local again=no
  walk 120 2.5 85
  # gnb2-ran comes later: the UE would go there when it loses gnb-ran, and that gNB does not know it.
  first_gnb 1 && start_ue 1001 "${walk[@]}" || return
  await 20 gnb srb2
  # The UE gives a cell up after 2 to 2.5 s without an answer, and then looks for one for 1 s.
  for _ in 1 2 3 4 5; do
    answered
    lose_radio 2.2
    if await 6 ue re-established; then again=yes; break; fi
  done
  seen="srb2=$(count gnb srb2) re-established=${again} session=$(new_session)"
  other_gnb 1 || return
  await 180 gnb2 ho-notify
  seen+=" notified=$(count gnb2 ho-notify) session=$(new_session)"
  start_ues 1 1010 'sessions: []' 'no_default_session: true' && await 60 ue registered || { seen+=" and the UE without a session is not registered"; return; }
  sleep 3
  lose_radio 5
  await_n 60 2 ue registered
  seen+=" re-establishing=$(count ue re-establishing) registered=$(count ue registered)"
}

# --- areas -----------------------------------------------------------------------------------
two_areas() { # the AMF serves the tracking areas 1 and 2
  nf_with amf '/^ *tai:$/,/^ *tac:/ s/^( *)  tac: 1$/&\
\1- plmn_id: {mcc: "999", mnc: "70"}\
\1  tac: 2/'
}
FORBIDDEN='forbiddenAreas: [{tacs: ["000002"]}]'
service_area() { # TYPE TAC...
  local type="$1"; shift
  printf 'serviceAreaRestriction: {restrictionType: "%s", areas: [{tacs: [%s]}]}' "${type}" "$(printf '"%s"\n' "$@" | paste -sd, -)"
}
case_forbidden_area() {
  local taps
  walk 90 2 85 35 85
  two_areas && start_gnbs 2 && tap_n2 300 && start_ue 1001 "${walk[@]}" || return
  # Area 2 is forbidden, and what is allowed: 1, or 1 and 3. A list of n areas starts with n - 1.
  local first=0099f90700000000020499f90700000001 second=0099f90700000000020499f90710000001000003
  told() { # MESSAGE AREAS: the last list in it
    ngap in "$1" "${S}/tap.txt" | grep -E "${RESTRICTIONS}" | tail -1 | has "${RESTRICTIONS}$2"
  }
  is_told() { [[ "$(told "$@")" == yes ]]; }
  seen="applied=$(am_data 1001 "{${FORBIDDEN}, $(service_area ALLOWED_AREAS 000001)}")"
  wait_for 20 is_told initiating/4 "${first}"
  seen+=" told=$(told initiating/4 "${first}")"
  release_ue || { seen+=" and the UE is not idle"; return; }
  ping_dn >"${S}/ping.txt"
  seen+=" in-setup=$(told initiating/14 "${first}")"
  seen+=" applied=$(am_data 1001 "{${FORBIDDEN}, $(service_area ALLOWED_AREAS 000001 000003)}")"
  wait_for 20 is_told initiating/4 "${second}"
  seen+=" told=$(told initiating/4 "${second}")"
  await 120 gnb ho-forbidden '[0-9]+' 48
  sleep 5
  seen+=" forbidden=$(count gnb ho-forbidden '[0-9]+' 48) required=$(count gnb ho-required)"
  seen+=" applied=$(am_data 1001 "{}")"
  await 150 gnb2 ho-notify
  seen+=" notified=$(count gnb2 ho-notify) ping=$(ping_dn)"
  end_taps
}
case_forbidden_area_amf() {
  walk 75 2 85 35 85
  # 8 is the priority level of the subscribers' default flow.
  two_areas && start_gnbs 2 'emergency_arp_priority_level: 8' && start_ue 1001 "${walk[@]}" || return
  seen="applied=$(am_data 1001 "{${FORBIDDEN}}")"
  await 120 gnb ho-failure
  sleep 5
  seen+=" refused=$(count amf ho-not-allowed) cause=$(lines gnb ho-failure | sed -nE 's/.*(HoTargetNotAllowed).*/\1/p' | tail -1)"
  seen+=" prepared=$(count smf ho-preparing) requests=$(count gnb2 ho-request) ping=$(ping_dn)"
  seen+=" applied=$(am_data 1001 "{}")"
  await 150 gnb2 ho-notify
  seen+=" notified=$(count gnb2 ho-notify) ping=$(ping_dn)"
}
stream_over_handovers() { # 1000 packets/s to the UE, which goes to gnb2-ran and back
  local ue
  walk 60 5 85 35
  start_gnbs 1 && start_ue 1001 "${walk[@]}" || return
  ue="$(ue_address)"
  wire_bg numbers.txt ue-ran numbers 10 6001 || { seen="no receiver in the UE"; return; }
  wire upf send 90 9.824 10.45.0.1 "${ue}" 6001 >"${S}/send.txt"
  wait "${wired}"
  both() { echo $(($(count gnb "$1") + $(count gnb2 "$1"))); }
  seen="handovers=$(both ho-notify) $(sed -nE 's/^received=[1-9][0-9]* //p' "${S}/numbers.txt")"
  seen+=" forwarded=$(both forwarded) no-end-marker=$(both no-end-marker)"
}
case_forwarding() { stream_over_handovers; }
case_no_forwarding() { nf_env smf SMF_N2_INDIRECT_FORWARDING=off && stream_over_handovers; }
case_ng_removal() {
  local amf ue before n
  start_gnbs 1 && start_ue 1001 || return
  ue="$(ue_address)"
  amf="$(nb_cli amf-list | awk '$2 == "id:" {print $3; exit}')"
  before="$(count gnb page)" n="$(count ue rrc-released)"
  nb_cli "ng-removal ${amf:-none}" >"${S}/ng-removal.txt"
  await 30 gnb ng-removed
  seen="agreed=$(count amf ng-removed) removed=$(count gnb ng-removed)"
  seen+=" idle=$(await_n 30 $((n + 1)) ue rrc-released && echo yes || echo no)"
  dn_pings "${ue}" >"${S}/ping.txt"
  await 15 gnb2 page
  seen+=" paged=$(count gnb2 page) at-the-first=$(($(count gnb page) - before))"
}
case_rfsp_change() {
  local tap pings id tun reports
  nf_with pcf 's/^( *)policy:$/&\
\1  am_categories: [{category: verify-rfsp, rfsp: 7}]/' && start_gnb \
    && { wire_bg tap.txt gnb-ran tap 600 38412 || { seen="no capture: $(cat "${S}/tap.txt")"; false; }; } || return
  tap="${wired}"
  start_ue 1001 || return
  tun="$(addresses | awk 'NR == 1 {print $1}')"
  on ue-ran ping -c 1200 -i 0.5 -I "${tun}" 10.45.0.1 >"${S}/ping.txt" 2>&1 & pings=$!
  id="$(lines pcf am-created | sed -nE 's/.*\(id=([^,]+),.*/\1/p' | tail -1)"
  # In a UE CONTEXT MODIFICATION REQUEST: IE 31, two octets, the second one the index less 1.
  at_gnb() {
    local last
    last="$(ngap in initiating/40 "${S}/tap.txt" | sed -nE 's/.*001f400200([0-9a-f]{2}).*/\1/p' | tail -1)"
    if [[ -n "${last}" ]]; then echo "$((16#${last} + 1))"; else echo none; fi
  }
  at_pcf() { own_sbi pcf "npcf-am-policy-control/v1/policies/${id}" --max-time 20 2>/dev/null | from_json 'd.get("rfsp")'; }
  both() { [[ "$(at_gnb) $(at_pcf)" == "$1 $1" ]]; }
  indexes() { wait_for "$1" both "$2"; echo "gnb=$(at_gnb) pcf=$(at_pcf)"; } # SECS INDEX
  seen="3: applied=$(am_data 1001 '{rfspIndex: 3}') $(indexes 20 3)"
  seen+="; 4: applied=$(am_data 1001 '{rfspIndex: 4}') $(indexes 20 4)"
  category 1001 verify-rfsp || seen+="; the policy data is not stored"
  seen+="; category: $(indexes 60 7)"
  reports="$(count pcf am-updated)"
  seen+="; 5: applied=$(am_data 1001 '{rfspIndex: 5}')"
  await_n 20 $((reports + 1)) pcf am-updated && seen+=" reported=yes" || seen+=" reported=no"
  sleep 5
  seen+=" $(indexes 5 7)"
  category 1001 || seen+="; the policy data is not removed"
  seen+="; without: $(indexes 60 5)"
  signal ue-ran ping INT || kill "${pings}"
  wait "${pings}"
  seen+="; unanswered=$(($(ngap in initiating/40 "${S}/tap.txt" | wc -l) - $(ngap out successful/40 "${S}/tap.txt" | wc -l)))"
  seen+=" connections=$(count ue rrc-setup) lost=$(awk '/transmitted/ {print $1 - $4}' "${S}/ping.txt")"
  kill "${tap}" 2>/dev/null
}
case_non_allowed_area() {
  local ue applied
  walk 120 2.5 85
  two_areas && start_gnbs 2 && start_ue 1001 "${walk[@]}" || return
  ue="$(ue_address)"
  applied="$(am_data 1001 "{$(service_area NOT_ALLOWED_AREAS 000001)}")"
  sleep 5
  release_ue || { seen="the UE is not idle"; return; }
  wire_bg tap-ue.txt ue-ran tap 200 6001 || { seen="no capture in the UE"; return; }
  data() { wire upf send 2 0.01 10.45.0.1 "${ue}" 6001 >"${S}/send.txt"; }
  arrived() { grep -cE "^in [^ ]+ ${ue}:6001 " "${S}/tap-ue.txt"; }
  has_arrived() { (($(arrived) >= 1)); }
  for _ in 1 2 3; do data; sleep 5; done
  seen="applied=${applied} refused=$(count amf transfer-refused) unreachable=$(count smf unreachable)"
  seen+=" pages=$(($(count gnb page) + $(count gnb2 page))) before=$(arrived)"
  # The UPF keeps a packet for 60 s, and the walk takes longer.
  for _ in {1..15}; do data; await 10 smf paging-again && break; done
  wait_for 30 has_arrived
  seen+=" again=$(count smf paging-again) arrived=$(arrived)"
  kill "${wired}" 2>/dev/null
}
