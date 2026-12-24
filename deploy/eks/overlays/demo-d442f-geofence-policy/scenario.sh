#!/usr/bin/env bash
# The acceptance run of demo d442f-geofence-policy on a cluster (nextgsim#798),
# after the base e2e (k8s/demo-check.sh d442f-geofence-policy <mode>):
#
#   DEMO_MODE     restrict | observe | off
#   DEMO_VARIANT  with restrict only:
#     track-lost     both gNBs stop sensing once the cap is in force
#     pcf-restart    pcfd's container is restarted under the cap
#     policy-off     pcfd without its demo block and the AF without its flags,
#                    D442A as it is: the area events come, nothing else does
#     invalid        pcfd restarted on mode bogus: refused, no flight
#     revert-cap     a pcfd that does not cap when the app session is created
#     revert-restore a pcfd that does not restore when it is deleted
#
# off is the unchanged default: no demo block in any NF, D442A's neither, so the
# gNBs do not sense the drone.
#
# The verdict is nextgsim's scripts/demo/d442f_score.py: the run directory is laid
# out as it reads one (D442F_RUN_FILES, layout d442f-run/1), and the arm is
# d442f_score_args's: restrict, observe, track-lost and pcf-restart are their own;
# policy-off -> off; off -> off-all; a revert arm -> restrict with --expect-fail.
# D442F_SCORE names the scorer (default ../nextgsim/scripts/demo/d442f_score.py
# beside nextgcore, or NEXTGSIM_DIR's). analyze.py adds the checks only a k8s run
# has.
#
# The revert arms (d442f_revert) run on a pcf image built with one patch of
# reverts/, whose tag must end in `revert-<patch>`; no other arm runs on an image
# whose reference says `revert`. Besides the scorer's --expect-fail, the scorer
# must have passed the checks up to the rule taken out (d442f_expect): a dead stack
# does not count.
#
# It is D442A's run (../demo-d442a-senf-tracking/scenario.sh, sourced for its
# helpers and steps), with D442F's changes:
#   1. policy-off: the demo block taken out of pcf.yaml and pcfd's pod replaced;
#      then D442A's d442a_sen2_up;
#   2. d442f-af-env's `geofence` set (not on off and policy-off), then D442A's
#      d442a_af_up;
#   3. the route unparked and the UE restarted (D442A's), the truth relay;
#   4. inside the 20 s hover: the UE's address, written where the AF reads it at
#      each create; upfd's drop counter read once a second in its own pod; and
#      OFFERED_BPS of UDP uplink from the UE to iperf-dn in the upf pod, for
#      TRAFFIC_S;
#   5. track-lost and pcf-restart act as soon as pcfd logs that the SMF confirmed
#      the cap. The drone enters about 30 s after the UE's start. It is inside for
#      20 s (25 to 45 m east) in every arm but these two. They need up to 38.7 s
#      (track-lost) and 41 s (pcf-restart), so they get a longer no-fly area,
#      areas/no-fly-area-long.json: 50 s inside (25 to 75 m east), same flight:
#        track-lost   `isac-config disable` on both gNBs at once. senfd keeps
#                     listing the drone for 5 s, and the AF lifts the restriction
#                     HOLD_S after the last report that lists it, before the drone
#                     would have left;
#        pcf-restart  SIGTERM to pcfd (PID 1). The container restarts in the same
#                     pod with its state file (patches/pcf-d442f.yaml), and must
#                     answer again before LEAVING;
#   6. the capture tail and the AF's end (its window), as D442A;
#   7. the artefacts, every name in D442F_RUN_FILES; policy-off's pcfd put back;
#      the AF's Job deleted; the scorer, analyze.py. The exit is the scorer's when
#      it fails (1, or 3: the run cannot be scored), else analyze.py's.
#
# Everything goes through kubectl exec inside the namespace: no port-forward,
# nothing published. Sourced (test-scenario.sh), it defines its functions and
# constants and runs nothing.
# shellcheck disable=SC2154  # set by D442A's scenario.sh and its steps
set -uo pipefail
D442F_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# D442A's helpers and steps; it sets HERE to its own directory. It returns at its
# top level when sourced (see demo-d442s-sense-to-connect/scenario.sh).
# shellcheck source=/dev/null
. "${D442F_HERE}/../demo-d442a-senf-tracking/scenario.sh"
D442A_HERE="${HERE}"
HERE="${D442F_HERE}"

# shellcheck disable=SC2034  # read by D442A's d442a_set_demo_mode and d442a_refuse
KEY=d442f-geofence-policy
# The uplink the UE offers: above the cap of core-configs.yaml by more than the
# factor of 2 the scorer asks for, and far below the subscribed Session-AMBR.
OFFERED_BPS=4000000
# From inside the hover to the end of the capture (CAPTURE_END_S after the UE's
# start): the scorer wants 5 s before the cap, and after the restore.
TRAFFIC_S=110
# The UE's PDU session, from its pod's start: past it there is no time left for
# 5 s of traffic before the drone enters.
SESSION_WAIT_S=20
# track-lost and pcf-restart: every step from the UE's motion to the end of the arm
# must fit in the stay with 5 s left. test-scenario.sh adds the steps up.
# The cap confirmed by the SMF, from the UE's motion: the drone enters 10 s after,
# and recorded D442A runs reported ENTERING at 11.5 to 11.8 s.
CAP_WAIT_S=20
# One look of `within`: its 1 s step and the kubectl call.
# shellcheck disable=SC2034  # read by test-scenario.sh
POLL_S=2
# Both gNBs stopped, from the ask.
WITHDRAW_S=4
# pcf-restart: pcfd's shutdown, the container's restart and readiness. pcfd notices
# SIGTERM within 0.1 s. It then waits for its peers, each wait bounded: 8 s for a
# UDR subscription in flight, 5 s for its DELETE, 5 s for the NRF's (10 s with a
# registration in flight), 5 s for open streams. Peers that answer make that well
# under a second; with peers that do not, it can take 28 s and the arm fails here.
# The kubelet restarts a container at once, but waits 10 s when it had already
# restarted it in the last 10 minutes.
PCF_RESTART_WAIT_S=15
# An allowance, not a limit the run holds, until a run has measured it
# (measured.json, analyze.py's times_measured): from pcfd's decision (a cap reinstated, or
# lifted) to the SMF's confirmation.
# shellcheck disable=SC2034  # read by test-scenario.sh
SMF_S=3
# How long after its start the iperf3 client must still run.
IPERF_CHECK_S=2

D442F_SCORE="${D442F_SCORE:-${NEXTGSIM_DIR:-${HERE}/../../../../../nextgsim}/scripts/demo/d442f_score.py}"
D442F_LAYOUT="d442f-run/1"
# Every file the scorer reads from a run directory, each written by step 7
# (test-scenario.sh holds the list to the scorer's source).
# shellcheck disable=SC2034,SC2153  # read by test-scenario.sh; D442A's list
D442F_RUN_FILES="${D442A_RUN_FILES} pcf.log smf.log traffic.jsonl upf-drops.jsonl"

# d442f_revert <variant>: a revert arm's patch and the scorer's check that must
# fail; fails for any other variant.
d442f_revert() {
  case "$1" in
    revert-cap) echo "798-no-cap-on-create cap" ;;
    revert-restore) echo "798-no-restore-on-delete restore" ;;
    *) return 1 ;;
  esac
}

# d442f_score_args <mode> <variant>: the scorer's arguments for this run, on
# stdout; fails on a run that has no arm.
d442f_score_args() {
  local r
  case "$1+$2" in
    restrict+ | observe+) echo "--arm $1" ;;
    restrict+track-lost | restrict+pcf-restart | restrict+invalid) echo "--arm $2" ;;
    restrict+policy-off) echo "--arm off" ;;
    off+) echo "--arm off-all" ;;
    restrict+revert-*) r="$(d442f_revert "$2")" || return 1; echo "--arm restrict --expect-fail ${r#* }" ;;
    *) return 1 ;;
  esac
}

# d442f_expect <variant>: the checks the scorer must have passed on a revert arm,
# one per line; nothing for any other variant.
d442f_expect() {
  case "$1" in
    revert-cap) printf '%s\n' 'mode: pcfd started in restrict' 'af: app session ' ;;
    revert-restore) printf '%s\n' 'cap: pcfd capped app session' 'cap: smfd modified the session' \
      'cap: the UE was told' 'af: app session ' ;;
  esac
}

# d442f_chain_ok <variant> <scorer output>: each of d442f_expect's checks passed.
d442f_chain_ok() {
  local want n=0
  while IFS= read -r want; do
    n=$((n + 1))
    grep -qF -- "[score] ok   ${want}" "$2" || { echo "$1: the scorer did not pass '${want}': more than the reverted rule is broken"; return 1; }
  done < <(d442f_expect "$1")
  [[ ${n} -gt 0 ]] || { echo "$1: not a revert arm"; return 1; }
  echo "$1: the chain worked up to the reverted rule"
}

# d442f_image_ok <variant> <pcf image>: a revert arm has its patch's image, by tag,
# never latest; no other arm runs on an image whose reference says `revert`.
d442f_image_ok() {
  local ref="${2%%@*}" tag r
  [[ -n "$2" ]] || { echo "pcf has no image"; return 1; }
  if r="$(d442f_revert "$1")"; then
    tag="${ref##*/}"
    if [[ "${tag}" == *:* ]]; then tag="${tag##*:}"; else tag=""; fi
    [[ "${tag}" == *revert-"${r%% *}" ]] || { echo "$1 needs a pcf image tagged <...>-revert-${r%% *}, got $2"; return 1; }
  elif [[ "$2" == *revert* ]]; then
    echo "${1:-the story} must not run on pcf image $2"; return 1
  fi
  echo "${1:-the story} runs on pcf image $2"
}

# d442f_scorer_ok <scorer>: it is there, reads layout d442f-run/1 and has the
# off-all arm; any other scorer would misread the run.
d442f_scorer_ok() {
  [[ -f "$1" ]] || { echo "no scorer at $1 (nextgsim checked out beside nextgcore, or D442F_SCORE)"; return 1; }
  if ! grep -qF "LAYOUT = \"${D442F_LAYOUT}\"" "$1" || ! grep -qF '"off-all"' "$1"; then
    echo "$1 does not read run layout ${D442F_LAYOUT} or has no off-all arm"; return 1
  fi
}

# d442f_score <mode> <variant> <run dir>: the scorer's verdict.
d442f_score() {
  local args
  args="$(d442f_score_args "$1" "$2")" || { echo "no scorer arm for mode=$1 variant=${2:-none}"; return 2; }
  # shellcheck disable=SC2086  # the arguments are words
  python3 -I "${D442F_SCORE}" ${args} --dir "$3"
}

# d442f_area <variant>: the no-fly area's file. D442A's, or the longer one for the
# arms that do not fit in its 20 s.
d442f_area() {
  case "$1" in
    track-lost | pcf-restart) echo "${D442F_HERE}/areas/no-fly-area-long.json" ;;
    *) echo "${D442A_HERE}/areas/no-fly-area.json" ;;
  esac
}

# d442f_set_area <variant>: the area into the AF's ConfigMap, before the AF starts.
# Every arm writes it: the run before may have left the other one.
d442f_set_area() {
  local file patch
  file="$(d442f_area "$1")"
  patch="$(python3 -c '
import json, sys
text = open(sys.argv[1]).read()
json.loads(text)
print(json.dumps({"data": {"no-fly-area.json": text}}))' "${file}")" || die "cannot read the no-fly area ${file}"
  "${K[@]}" patch configmap d442a-af-areas --type=merge -p "${patch}" >/dev/null || die "cannot write d442a-af-areas"
  cm_key d442a-af-areas no-fly-area.json >"${S}/no-fly-area.json" || die "cannot read d442a-af-areas"
  [[ "$(<"${S}/no-fly-area.json")" == "$(<"${file}")" ]] || die "d442a-af-areas does not hold ${file##*/}"
  say "no-fly area: ${file##*/}"
}

# d442f_geofence <mode> <variant>: what d442f-af-env's `geofence` is set to.
d442f_geofence() {
  [[ "$1" == off || "$2" == policy-off ]] || echo on
}

# d442f_no_demo <config file>: the config without its demo block, on stdout. Fails
# when it has none.
d442f_no_demo() {
  python3 -c '
import sys, yaml
c = yaml.safe_load(open(sys.argv[1]))
assert c.pop("demo", None), "no demo block"
yaml.safe_dump(c, sys.stdout, default_flow_style=False, sort_keys=False)' "$1"
}

# d442f_cap <pcf.yaml>: the configured cap as JSON [uplink, downlink] in bps.
d442f_cap() {
  python3 -c '
import json, sys, yaml
UNIT = {"bps": 1, "Kbps": 10**3, "Mbps": 10**6, "Gbps": 10**9}
cap = yaml.safe_load(open(sys.argv[1]))["pcf"]["geofence_policy"]["ambr_cap"]
def bps(t):
    n, u = t.split()
    return round(float(n) * UNIT[u])
print(json.dumps([bps(cap["uplink"]), bps(cap["downlink"])]))' "$1"
}

# d442f_hold_s <af-d442f.yaml>: the AF's --geofence-hold-s.
d442f_hold_s() {
  sed -n 's/^[^#]*--geofence-hold-s \([0-9][0-9]*\).*/\1/p' "$1" | head -1
}

# d442f_traffic <iperf-dn log> <from ms>: traffic.jsonl on stdout. iperf3 -s prints
# a line when a second is over, which the kubelet stamps: that is t_ms. The
# summary and the last, cut interval are not seconds and are left out, and so is
# a run that ended before <from ms>.
d442f_traffic() {
  python3 -c '
import datetime as dt, json, re, sys
UNIT = {"": 1, "K": 10**3, "M": 10**6, "G": 10**9}
LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z\s+\[\s*\d+\]\s+([\d.]+)-([\d.]+)\s+sec\s+"
                  r"[\d.]+ \w*Bytes\s+([\d.]+) ([KMG]?)bits/sec")
for line in open(sys.argv[1], errors="replace"):
    m = LINE.match(line)
    if not m or not 0.9 <= float(m.group(4)) - float(m.group(3)) <= 1.1:
        continue
    t = int(dt.datetime.fromisoformat(m.group(1) + "+00:00").timestamp()) * 1000
    t += int((m.group(2) or "0").ljust(3, "0")[:3])
    if t >= int(sys.argv[2]):
        print(json.dumps({"t_ms": t, "bps": round(float(m.group(5)) * UNIT[m.group(6)])}))' "$1" "$2"
}

# d442f_drops <file of "<ms> <counter>" lines>: upf-drops.jsonl on stdout; a cut
# last line is left out.
d442f_drops() {
  python3 -c '
import json, re, sys
for line in open(sys.argv[1]).read().splitlines(True):
    m = re.fullmatch(r"(\d{13}) (\d+)\n", line)
    if m:
        print(json.dumps({"t_ms": int(m.group(1)), "qer_gate": int(m.group(2))}))' "$1"
}

# The drop counter once a second for <n> seconds, in the upf container's shell: its
# own clock, its own /metrics. A failed scrape prints nothing.
# shellcheck disable=SC2016  # expanded in the upf container's shell, not here
D442F_DROPS_LOOP='i=0; while [ "$i" -lt "$1" ]; do
  v="$(curl -s --max-time 2 "http://${POD_IP}:9090/metrics" | sed -n "s/^upf_dataplane_dropped_packets_by_reason_total{reason=\"qer_gate\"} //p")"
  [ -z "$v" ] || echo "$(date +%s%3N) $v"
  i=$((i + 1)); sleep 1
done'

now_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }
# within <seconds> <command...>: D442A's wait_for with a 1 s step, for the steps
# that must fit in the drone's stay in the area.
within() {
  local t="$1" end; shift
  end=$(( $(date +%s) + t ))
  until "$@" >/dev/null 2>&1; do
    relay_watch
    [[ $(date +%s) -ge ${end} ]] && return 1
    sleep 1
  done
}
# nr-cli in a gNB pod, against its one node: <pod> <out file> <command...>.
gnb_cli() {
  local pod="$1" out="$2" node
  shift 2
  node="$("${K[@]}" exec "${pod}" -c gnb -- "${NR_CLI}" --dump 2>/dev/null | head -1 | tr -d '\r')"
  [[ -n "${node}" ]] || { echo "(nr-cli --dump lists no node)" >"${out}"; return 1; }
  "${K[@]}" exec "${pod}" -c gnb -- "${NR_CLI}" "${node}" --exec "$*" >"${out}" 2>&1
}
node_of() { "${K[@]}" get pod "$1" -o 'jsonpath={.spec.nodeName}' 2>/dev/null; }
restarts_of() {   # <pod> <container>
  "${K[@]}" get pod "$1" -o "jsonpath={.status.containerStatuses[?(@.name==\"$2\")].restartCount}" 2>/dev/null
}
# shellcheck disable=SC2329  # called through within
pcf_back() {   # <restart count>: pcfd's container has restarted so often and is Ready
  [[ "$("${K[@]}" get pod "${PCF_POD}" -o 'jsonpath={range .status.containerStatuses[?(@.name=="pcf")]}{.restartCount} {.ready}{end}' 2>/dev/null)" == "$1 true" ]]
}
# shellcheck disable=SC2329  # called through within
ue_address() {   # sets UE_IP
  UE_IP="$("${K[@]}" exec "${UE_POD}" -c ue -- ip -o -4 addr show dev uesimtun0 2>/dev/null | sed -n 's/.* inet \([0-9.]*\).*/\1/p' | head -1)"
  [[ -n "${UE_IP}" ]]
}
# The cap is in force: pcfd logs it when the SMF has confirmed it.
CAP_LINE='geofence: confirmed by the SMF sm_policy_id=[^ ]+ cap=in-force '

# d442f_traffic_up: step 4. Sets UE_IP, UPF_POD, DROPS_PID and IPERF_PID.
d442f_traffic_up() {
  within "${SESSION_WAIT_S}" ue_address || die "the UE has no address on uesimtun0 within ${SESSION_WAIT_S} s of its start"
  "${K[@]}" exec "${AF_POD}" -c af -- sh -c "echo ${UE_IP} > /truth/ue-ipv4" || die "cannot write the UE's address for the AF"
  UPF_POD="$(pod_of upf)"
  "${K[@]}" exec "${UPF_POD}" -c upf -- sh -c "${D442F_DROPS_LOOP}" drops "$((TRAFFIC_S + 40))" >"${S}/upf-drops.txt" 2>"${S}/upf-drops.err" &
  DROPS_PID=$!
  "${K[@]}" exec "${UE_POD}" -c ue -- timeout "$((TRAFFIC_S + 30))" iperf3 -c 10.45.0.1 -B "${UE_IP}" -u \
    -b "${OFFERED_BPS}" -l 1200 -t "${TRAFFIC_S}" >"${S}/iperf-ue.txt" 2>&1 &
  IPERF_PID=$!
  # iperf-dn serves one client at a time, and one that an aborted run cut off may
  # still hold it: "the server is busy". Known now, not after the flight.
  sleep "${IPERF_CHECK_S}"
  kill -0 "${IPERF_PID}" 2>/dev/null \
    || die "the UE's iperf3 ended within ${IPERF_CHECK_S} s of its start: $(grep -v '^[[:space:]]*$' "${S}/iperf-ue.txt" | tail -1)"
  say "UE ${UE_IP}: ${OFFERED_BPS} bps of uplink for ${TRAFFIC_S} s, $(( $(date +%s) - T_UE )) s after its start"
}
d442f_traffic_stop() {
  local p
  for p in "${DROPS_PID}" "${IPERF_PID}"; do
    [[ -n "${p}" ]] || continue
    kill "${p}" 2>/dev/null
    wait "${p}" 2>/dev/null
  done
  DROPS_PID="" IPERF_PID=""
}

# d442f_wait_cap <what for>: the cap is in force. The drone enters 10 s after its
# motion starts.
d442f_wait_cap() {
  within "${CAP_WAIT_S}" grep_log "${PCF_POD}" pcf "${CAP_LINE}" \
    || die "pcfd logged no cap confirmed by the SMF within ${CAP_WAIT_S} s of the drone's motion: nothing to $1"
}
# d442f_stop_sensing: step 5's track-lost. Sets SENSING_OFF_MS.
d442f_stop_sensing() {
  local w e took
  d442f_wait_cap "lose the track under"
  SENSING_OFF_MS="$(now_ms)"
  gnb_cli "${GNB_WEST}" "${S}/withdraw-west.txt" isac-config disable & w=$!
  gnb_cli "${GNB_EAST}" "${S}/withdraw-east.txt" isac-config disable & e=$!
  wait "${w}" || die "gnb-west did not take isac-config disable ($(tr '\n' ' ' <"${S}/withdraw-west.txt"))"
  wait "${e}" || die "gnb-east did not take isac-config disable ($(tr '\n' ' ' <"${S}/withdraw-east.txt"))"
  took=$(( $(now_ms) - SENSING_OFF_MS ))
  [[ ${took} -le $((WITHDRAW_S * 1000)) ]] || die "the gNBs took ${took} ms to stop sensing (max ${WITHDRAW_S} s): the arm no longer fits the drone's stay"
  say "both gNBs stopped sensing under the cap, in ${took} ms"
}
# d442f_restart_pcf: step 5's pcf-restart. Sets PCF_RESTART_MS and PCF_BACK_MS. The
# exec may end with the container, so its status is not the outcome.
d442f_restart_pcf() {
  local before pid1
  pid1="$("${K[@]}" exec "${PCF_POD}" -c pcf -- cat /proc/1/comm 2>/dev/null | tr -d '\r')"
  [[ "${pid1}" == nf-binary ]] || die "PID 1 of the pcf container is '${pid1}', not pcfd (nf-binary): SIGTERM would not reach it"
  before="$(restarts_of "${PCF_POD}" pcf)"
  [[ "${before}" =~ ^[0-9]+$ ]] || die "cannot read pcf's restartCount in pod ${PCF_POD}"
  d442f_wait_cap "restart pcfd under"
  PCF_RESTART_MS="$(now_ms)"
  "${K[@]}" exec "${PCF_POD}" -c pcf -- sh -c 'kill -TERM 1' >/dev/null 2>&1
  within "${PCF_RESTART_WAIT_S}" pcf_back "$((before + 1))" \
    || die "pcfd was not back and Ready within ${PCF_RESTART_WAIT_S} s of SIGTERM (restartCount $(restarts_of "${PCF_POD}" pcf), was ${before})"
  PCF_BACK_MS="$(now_ms)"
  say "pcfd restarted in pod ${PCF_POD} and Ready $(( (PCF_BACK_MS - PCF_RESTART_MS) / 1000 )) s after SIGTERM"
}

[[ "${BASH_SOURCE[0]}" == "${0}" ]] || return 0

: "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
VARIANT="${DEMO_VARIANT:-}"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
mkdir -p "${S}/config"
NR_CLI=/opt/d442a/nr-cli
# shellcheck disable=SC2034  # D442A's relay reads and sets it
RELAY_PID=""
RELAY_DROPS=0
UE_POD="" AF_POD="" PCF_POD="" UPF_POD="" UE_IP="" DROPS_PID="" IPERF_PID=""
SENSING_OFF_MS="" PCF_RESTART_MS="" PCF_BACK_MS=""
trap 'relay_stop; d442f_traffic_stop' EXIT

CAPTURED=false
capture() {
  [[ "${CAPTURED}" == true ]] && return
  CAPTURED=true
  relay_stop
  d442f_traffic_stop
  local p
  # Each file by name: test-scenario.sh finds every file the scorer reads here.
  p="$(pod_of senf)"; [[ -n "${p}" ]] && logs_both_lives "${p}" senf >"${S}/senf.log"
  p="$(pod_of amf)"; [[ -n "${p}" ]] && logs_of "${p}" amf >"${S}/amf.log"
  p="$(pod_of gnb)"; [[ -n "${p}" ]] && logs_of "${p}" gnb >"${S}/gnb-west.log"
  p="$(pod_of gnb-east)"; [[ -n "${p}" ]] && logs_of "${p}" gnb >"${S}/gnb-east.log"
  p="$(pod_of pcf)"; [[ -n "${p}" ]] && logs_both_lives "${p}" pcf >"${S}/pcf.log"
  p="$(pod_of smf)"; [[ -n "${p}" ]] && logs_of "${p}" smf >"${S}/smf.log"
  p="$(pod_of nrf)"; [[ -n "${p}" ]] && logs_of "${p}" nrf >"${S}/nrf.log"
  p="$(pod_of upf)"
  [[ -n "${p}" ]] && { logs_of "${p}" upf >"${S}/upf.log"; logs_of "${p}" iperf-dn >"${S}/iperf-dn.log"; }
  [[ -n "${UE_POD}" ]] || UE_POD="$(pod_of ue)"
  [[ -n "${UE_POD}" ]] && logs_of "${UE_POD}" ue >"${S}/ue.log"
  [[ -n "${AF_POD}" ]] && "${K[@]}" logs "${AF_POD}" -c af --timestamps >"${S}/af.log" 2>/dev/null
}

SCORE_ARGS="$(d442f_score_args "${DEMO_MODE}" "${VARIANT}")" \
  || { say "FAIL: no arm mode=${DEMO_MODE} variant=${VARIANT:-none} (restrict [track-lost|pcf-restart|policy-off|invalid|revert-cap|revert-restore], observe or off)"; exit 1; }
why="$(d442f_scorer_ok "${D442F_SCORE}")" || { say "FAIL: ${why}"; exit 1; }
say "arm: mode=${DEMO_MODE} variant=${VARIANT:-none}, scored ${SCORE_ARGS} by ${D442F_SCORE}"
PCF_IMAGE="$("${K[@]}" get pods -l app.kubernetes.io/name=pcf -o 'jsonpath={.items[0].spec.containers[?(@.name=="pcf")].image}' 2>/dev/null)"
why="$(d442f_image_ok "${VARIANT}" "${PCF_IMAGE}")" || { say "FAIL: ${why}"; exit 1; }
say "${why}"
REVERT="" REVERT_SHA=""
if REVERT="$(d442f_revert "${VARIANT}")"; then
  REVERT="${REVERT%% *}"
  REVERT_SHA="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${HERE}/reverts/${REVERT}.patch")" \
    || { say "FAIL: no revert patch ${REVERT}"; exit 1; }
fi

# --- invalid: pcfd on mode bogus; no AF, no flight -------------------------------------
if [[ "${VARIANT}" == invalid ]]; then
  d442a_refuse pcf
  cp "${S}/refused.log" "${S}/pcf.log"
  python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
print(json.dumps({"arm": "invalid", "platform": "k8s", "pcf_started": r["ready"]}))' "${S}/refusal.json" >"${S}/run.json"
  d442a_restore pcf refuse-pcf
  d442f_score "${DEMO_MODE}" "${VARIANT}" "${S}" >"${S}/score.txt" 2>&1
  score_rc=$?
  cat "${S}/score.txt"
  python3 "${HERE}/analyze.py" "${S}" "${DEMO_MODE}" "${VARIANT}" | tee "${S}/analyze.txt"
  analyze_rc="${PIPESTATUS[0]}"
  say "scorer rc ${score_rc} (${SCORE_ARGS}), k8s checks rc ${analyze_rc}"
  [[ "${score_rc}" == 0 ]] || exit "${score_rc}"
  exit "${analyze_rc}"
fi

# The deployed configs: each gNB's identity and JWK directory, the UE's truth log,
# the cap.
for k in gnb.yaml gnb-east.yaml ue.yaml; do cm_key nextgsim-configs "${k}" >"${S}/deployed-${k}" || die "cannot read nextgsim-configs ${k}"; done
cm_key nextgcore-configs pcf.yaml >"${S}/deployed-pcf.yaml" || die "cannot read nextgcore-configs pcf.yaml"
TRUTH="$(yq_get "${S}/deployed-ue.yaml" 'd["sim_truth_log"]')" || die "no sim_truth_log in the deployed ue.yaml"
CAP_BPS="$(d442f_cap "${S}/deployed-pcf.yaml")" || die "no pcf.geofence_policy.ambr_cap in the deployed pcf.yaml"
HOLD_S="$(d442f_hold_s "${HERE}/patches/af-d442f.yaml")"

# --- 1. policy-off's pcfd; the gNBs' CCA keys and their SEN2 setups (D442A's) -----------
if [[ "${VARIANT}" == policy-off ]]; then
  old="$(pod_of pcf)"
  [[ -n "${old}" ]] || die "no pcf pod"
  d442a_cm_edit nextgcore-configs pcf.yaml policy-off d442f_no_demo || die "cannot take the demo block out of pcf.yaml"
  d442a_replace pcf "${old}"
  wait_for 180 new_pod_ready pcf "${old}" pcf || die "pcfd was not Ready within 180 s without its demo block"
  say "pcfd runs without its demo block"
fi
d442a_sen2_up
PCF_POD="$(pod_of pcf)"
[[ -n "${PCF_POD}" ]] || die "no pcf pod"

# --- 2. the AF, with or without its geofence flags ----------------------------------------
GEOFENCE="$(d442f_geofence "${DEMO_MODE}" "${VARIANT}")"
"${K[@]}" patch configmap d442f-af-env --type=merge -p "{\"data\":{\"geofence\":\"${GEOFENCE}\"}}" >/dev/null \
  || die "cannot write d442f-af-env geofence='${GEOFENCE}'"
d442f_set_area "${VARIANT}"
d442a_af_up
if [[ -n "${GEOFENCE}" ]]; then
  wait_for 20 grep_log "${AF_POD}" af 'AF: GEOFENCE on afAppId=' || die "the AF does not say its geofence is on"
fi

# --- 3. unpark the route, restart the UE, relay its truth (D442A's) --------------------------
say "unparking the route (start_after_secs ${ROUTE_START_SECS}) and restarting the UE"
"${K[@]}" get configmap nextgsim-configs -o json >"${S}/nextgsim-configs.json" || die "cannot read nextgsim-configs"
d442a_unpark "${S}/nextgsim-configs.json" >"${S}/nextgsim-configs-unparked.json" || die "cannot unpark the route"
"${K[@]}" replace -f "${S}/nextgsim-configs-unparked.json" >/dev/null || die "cannot replace nextgsim-configs"
d442a_restart_ue
wait_for 60 "${K[@]}" exec "${UE_POD}" -c ue -- test -e "${TRUTH}" || die "the restarted UE wrote no truth log at ${TRUTH}"
T_UE="$(date +%s)"
echo "t_sub ${T_SUB} t_ue ${T_UE} restart_s $((T_UE - T_SUB)) budget_s ${RESTART_BUDGET_S}" >"${S}/scenario-times.txt"
[[ $((T_UE - T_SUB)) -le ${RESTART_BUDGET_S} ]] \
  || die "the UE started $((T_UE - T_SUB)) s after the subscription (budget ${RESTART_BUDGET_S} s): the flight would leave the sensing window"
relay_start 1

# --- 4. the traffic, in the hover --------------------------------------------------------------
d442f_traffic_up

# --- 5. the variant, under the cap ----------------------------------------------------------------
within 60 grep_log "${UE_POD}" ue 'Simulated motion started' || say "no 'Simulated motion started' yet (the scorer decides)"
case "${VARIANT}" in
  track-lost) d442f_stop_sensing ;;
  pcf-restart) d442f_restart_pcf ;;
esac

# --- 6. the flight, the capture tail and the AF's end ---------------------------------------------
END_AT=$(( T_UE + CAPTURE_END_S ))
while [[ $(date +%s) -lt ${END_AT} ]]; do relay_watch; sleep 2; done
WINDOW_S="$(d442a_af_window_s "${D442A_HERE}/af.yaml")"
left=$(( T_SUB + WINDOW_S + AF_END_GRACE_S - $(date +%s) ))
[[ ${left} -lt 1 ]] && left=1
wait_for "${left}" "${K[@]}" exec "${AF_POD}" -c af -- test -s /out/exit || say "the AF had not ended by its window plus ${AF_END_GRACE_S} s (analyze.py decides)"

# --- 7. artefacts, release, verdict -------------------------------------------------------------------
nodes="$(for app in amf gnb gnb-east pcf senf smf ue upf af; do p="$(pod_of "${app}")"; echo "${app}=$([[ -n "${p}" ]] && node_of "${p}")"; done)"
nodes_json="$(python3 -c 'import json, sys; print(json.dumps(dict(l.split("=", 1) for l in sys.stdin.read().split())))' <<<"${nodes}")"
d442a_collect
cp "${S}/deployed-gnb.yaml" "${S}/config/gnb-west.yaml"
cp "${S}/deployed-gnb-east.yaml" "${S}/config/gnb-east.yaml"
pcf_restarts="$(restarts_of "${PCF_POD}" pcf)" senf_restarts="$(senf_restarts_of "$(pod_of senf)")"
facts=("platform=\"k8s\"" "mode=\"${DEMO_MODE}\"" "variant=\"${VARIANT:-none}\"" "nodes=${nodes_json}"
  "cap_bps=${CAP_BPS}" "offered_bps=${OFFERED_BPS}" "hold_s=${HOLD_S:-null}" "ue_ipv4=\"${UE_IP}\""
  "pcf_restart_count=${pcf_restarts:-null}" "senf_restart_count=${senf_restarts:-null}" "pcf_image=\"${PCF_IMAGE}\""
  "no_fly_area=\"$(basename "$(d442f_area "${VARIANT}")")\"")
[[ -n "${SENSING_OFF_MS}" ]] && facts+=("sensing_off_ms=${SENSING_OFF_MS}")
[[ -n "${PCF_RESTART_MS}" ]] && facts+=("pcf_restart_ms=${PCF_RESTART_MS}" "pcf_back_ms=${PCF_BACK_MS}")
[[ -n "${REVERT}" ]] && facts+=("revert_patch=\"${REVERT}\"" "revert_patch_sha256=\"${REVERT_SHA}\"")
d442a_run_json "${SCORE_ARGS}" "${S}/deployed-gnb.yaml" "${S}/deployed-gnb-east.yaml" "${UE_UP_MS}" "${facts[@]}" >"${S}/run.json" \
  || { rm -f "${S}/run.json"; say "run.json not written: the run cannot be scored"; }
gnb_cli "${GNB_WEST}" "${S}/sen2-status-west.txt" sen2-status
gnb_cli "${GNB_EAST}" "${S}/sen2-status-east.txt" sen2-status
echo "relay_drops ${RELAY_DROPS}" >>"${S}/scenario-times.txt"
capture
d442f_traffic "${S}/iperf-dn.log" "${UE_UP_MS}" >"${S}/traffic.jsonl"
d442f_drops "${S}/upf-drops.txt" >"${S}/upf-drops.jsonl"
# After the logs: pcfd as deployed, for demo-check.sh's banner and series.
[[ "${VARIANT}" == policy-off ]] && d442a_restore pcf policy-off
wait_for 60 sh -c "[ -z \"\$(kubectl -n ${NAMESPACE} get pods -l app.kubernetes.io/name=af --field-selector=status.phase=Running -o name)\" ]" \
  || say "the AF pod is still running after its release"
"${K[@]}" delete job af --wait=false >/dev/null 2>&1
d442f_score "${DEMO_MODE}" "${VARIANT}" "${S}" >"${S}/score.txt" 2>&1
score_rc=$?
cat "${S}/score.txt"
python3 "${HERE}/analyze.py" "${S}" "${DEMO_MODE}" "${VARIANT:-none}" | tee "${S}/analyze.txt"
analyze_rc="${PIPESTATUS[0]}"
say "scorer rc ${score_rc} (${SCORE_ARGS}), k8s checks rc ${analyze_rc}"
[[ "${score_rc}" == 0 ]] || exit "${score_rc}"
if [[ -n "${REVERT}" ]]; then
  d442f_chain_ok "${VARIANT}" "${S}/score.txt" | tee "${S}/expect.txt"
  [[ "${PIPESTATUS[0]}" == 0 ]] || exit 1
fi
exit "${analyze_rc}"
