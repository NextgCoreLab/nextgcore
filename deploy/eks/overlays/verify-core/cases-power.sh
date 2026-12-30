# shellcheck shell=bash
# The cases of a UE that saves power, sourced by scenario.sh.
#
#   mico   #3632  A UE in MICO mode is paged in its active time. After it no page goes out and the
#          #3241  UPF keeps the packet, for longer than it keeps others, until the UE is back by
#                 its periodic registration. One that does not come back is deregistered 4 minutes
#                 after that was due. Takes about 10 minutes.
#   edrx   #3632  With a cycle of 40.96 s a UE is paged at once in its Paging Time Window; between
#                 two windows no page goes out, and the packet arrives with the next one. With the
#                 longest cycle that an AMF gives by default, 10.24 s, it is always paged at once.
#
# In `edrx` the AMF and the gNB find the windows from the time of day, so the clocks of the nodes
# have to agree, as those of a cluster do.
CASES+=" mico edrx"

REFUSED='N1N2MessageTransfer \(paging, .*: status=504' BUFFERS='the UPF buffers downlink data for '
PAGED='Paging sent to [1-9]'
answers_in() { # SECS: one packet to ue-core, whose answer is waited for so long
  local ip
  ip="$(address ue-core)"
  "${K[@]}" exec deploy/upf -c upf -- ping -c 1 -W "$1" "${ip%/*}" >"${S}/held.txt" 2>&1
  grep -E '(^|[^0-9])1 (packets )?received' "${S}/held.txt" >/dev/null
}
took() { sed -nE 's/.* time=([0-9]+)(\.[0-9]+)? ms.*/\1/p' "${S}/held.txt" | head -1; } # in ms

case_mico() {
  local answered pages took
  amf_is amf-core && fresh <<<'power_saving: {mico: true, active_time_secs: 20, periodic_timer_secs: 120}' || return 1
  release || { seen="ue-core is not idle"; return 1; }
  mark
  answered="$(yes_if answers_in 15)"
  seen="active: paged=$(yes_if said amf "${PAGED}") ping=${answered}"
  release || { seen+="; ue-core is not idle"; return 1; }
  mark
  asleep() { said ue 'Not listening for pages: MICO mode' && said amf 'asleep in MICO mode, not paged until it is back'; }
  wait_for 60 asleep || { seen+="; ue-core does not sleep"; return 1; }
  answered="$(yes_if answers_in 200)" took="$(took)"
  # Once it is back it may be paged again for the packet, if its connection has ended before.
  back() { said amf 'Registration Request from CM-IDLE: UE [0-9]+ resumes'; }
  pages="$(since_amf | sed '/Registration Request from CM-IDLE/,$d' | grep -cE "${PAGED}")"
  seen+="; asleep: refused=$(yes_if said smf "${REFUSED}") buffers=$(yes_if said smf "${BUFFERS}") pages=${pages} back=$(yes_if back)"
  seen+=" ping=${answered} after more than 60 s=$(yes_if [ "${took:-0}" -gt 60000 ]) paged twice=$(yes_if at_least 2 amf "${PAGED}")"
  release && mute || { seen+="; ue-core is not idle, or not mute"; return 1; }
  mark
  late() { said amf 'in MICO mode, late with its registration'; }
  wait_for 200 late
  serving() { ask mico "${UDM}/nudm-uecm/v1/imsi-${UE}/registrations/amf-3gpp-access"; }
  seen+="; gone: late=$(yes_if late) registration=$(serving)"
  deregistered() { said amf 'Nudm_UECM amf-3gpp-access purge OK'; }
  wait_for 300 deregistered
  seen+=" 4 minutes later=$(serving)"
  [[ "${seen}" == "active: paged=yes ping=yes; asleep: refused=yes buffers=yes pages=0 back=yes ping=yes after more than 60 s=yes paged twice=no; gone: late=yes registration=200 4 minutes later=404" ]]
}

case_edrx() {
  local answered window="" between="" at_once=0
  awk '{print} /^amf:$/ {print "  extended_drx: {max_cycle_ms: 40960}"}' "${S}/amf-core.yaml" >"${S}/amf-edrx.yaml"
  cycle() { yes_if said ue "Extended DRX: cycle $1$"; }
  packet() { release && mark && answered="$(yes_if answers_in 45)"; }
  amf_is amf-edrx && fresh <<<'power_saving: {edrx_cycle_ms: 40960}' || return 1
  seen="40.96 s: given=$(cycle '40960 ms, Paging Time Window 20480 ms')"
  # Half of the time is a window, and a try takes some seconds: ten of them see both.
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [[ -z "${window}" || -z "${between}" ]] || break
    packet || { seen+="; ue-core is not idle"; return 1; }
    if said smf "${REFUSED}"; then
      between="buffers=$(yes_if said smf "${BUFFERS}") ping=${answered}"
    elif said amf "${PAGED}"; then
      window="gNB=$(yes_if said gnb 'PCCH Paging in extended DRX: cycle 40960 ms') ping=${answered}"
    fi
  done
  seen+=" in a window: ${window:-never paged at once}; between two: ${between:-never refused}"
  amf_is amf-core && fresh <<<'power_saving: {edrx_cycle_ms: 40960}' || return 1
  seen+="; 10.24 s: given=$(cycle '10240 ms')"
  for _ in 1 2 3; do
    packet || { seen+="; ue-core is not idle"; return 1; }
    [[ "${answered}" == yes ]] && said amf "${PAGED}" && ! said smf "${REFUSED}" && at_once=$((at_once + 1))
  done
  seen+=" paged at once=${at_once}/3"
  [[ "${seen}" == "40.96 s: given=yes in a window: gNB=yes ping=yes; between two: buffers=yes ping=yes; 10.24 s: given=yes paged at once=3/3" ]]
}
