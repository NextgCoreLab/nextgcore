#!/usr/bin/env bash
# The acceptance run of demo d442s-sense-to-connect on a cluster (nextgsim#451
# K), after the base e2e (k8s/demo-check.sh d442s-sense-to-connect <mode>):
#
#   DEMO_MODE     hints | no-hints | off
#   DEMO_VARIANT  with hints only: observe | truth-offset | consent-off |
#                 senf-restart
#   DEMO_PATH     p1 (2.5 m/s, the default) | p2 (1.5 m/s), on any arm
#
# The verdict is nextgsim's scripts/demo/d442s_score.py, the compose check's
# own scorer (one scorer for the demo, on both stacks): the run directory is
# laid out as run layout d442s-run/1 (D442S_RUN_FILES; the workspace's
# specs/451-k8s-d442s.md §10), and the arm is d442s_score_args's:
#   hints -> main, no-hints -> no-hints, off -> off-all (no demo anywhere:
#   the toggles render no block), hints+observe -> runtime-switch (the gNB is
#   switched at run time, as d442s-check.sh's runtime-switch arm does), and
#   truth-offset, consent-off and senf-restart -> their own arm.
# D442S_SCORE names the scorer (default ../nextgsim/scripts/demo/d442s_score.py
# beside nextgcore, or NEXTGSIM_DIR's); d442s_scorer_ok refuses, before
# anything runs, one that does not read layout d442s-run/1 or has no off-all
# arm. analyze.py adds the checks only a k8s run has.
#
# It is D442A's run (../demo-d442a-senf-tracking/scenario.sh, sourced for its
# helpers and steps), with D442S's changes:
#   1. the gNBs' CCA keys and both SEN2 setups, senfd registered: D442A's
#      d442a_sen2_up;
#   2. truth-offset only: d442s-af-env's truth_offset_m set to 15 first (the
#      AF reads it when its pod starts; a Job's template cannot change). Then
#      D442A's d442a_af_up: the AF unsuspended, both subscriptions made;
#   3. the run's UE config: for p2, ue-p2.yaml copied over ue.yaml. Then the
#      route unparked (86400 -> 30, D442A's d442a_unpark) and the UE restarted.
#      Its log is streamed from the restart (a rotation cannot cut it; one
#      dropped stream is restarted, a second fails the run), and its truth
#      relayed to the AF (D442A's relay);
#   4. once the UE's PDU session is up (UE_UP_LINE), inside its 30 s hover:
#        observe      gnb-west set to observe through nr-cli and read back;
#        consent-off  gnb-west's id for the UE (its Initial UE line since the
#                     restart) revoked with `isac-consent <ue> off`;
#      senf-restart: SIGTERM to senfd (PID 1) RESTART_AFTER_MOTION_S after
#      `Simulated motion started`, as d442s-check.sh's 33 s (p1) or 43 s (p2)
#      after the UE's start, about 12 s before t_c. The container restarts in
#      the same pod, its emptyDir and the SEN2 capture (appended) kept;
#   5. amfd's `relocated to target gNB` (within RUN_S of the UE's start), then
#      SETTLE_S for a second HandoverRequired to show, then 20 pings through
#      uesimtun0 and both gNBs' isac-hints;
#   6. the AF's end (its window), as D442A;
#   7. the artefacts, every name in D442S_RUN_FILES: D442A's d442a_collect,
#      the deployed configs (the UE's as unparked), run.json with the path,
#      the variant, its times (facts only: the harness's clock), each pod's
#      node and senfd's restartCount; senf.log holds both lives on
#      senf-restart (`kubectl logs --previous`, then the current one). Then
#      the AF's Job deleted, the scorer, analyze.py. The exit is the scorer's
#      when it fails (1, or 3: the run cannot be scored), else analyze.py's.
#
# Everything goes through kubectl exec inside the namespace: no port-forward,
# nothing published. Sourced (test-scenario.sh), it defines its functions and
# constants and runs nothing.
# shellcheck disable=SC2154  # set by D442A's scenario.sh and its steps
set -uo pipefail
D442S_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# D442A's helpers and steps; it sets HERE to its own directory. It returns at
# its top level when sourced, which shellcheck would read as the end of this
# file: its functions are checked with it, and the globals its steps set
# (GNB_WEST, GNB_EAST, SENF_POD, T_SUB, ...) are unknown here (SC2154).
# shellcheck source=/dev/null
. "${D442S_HERE}/../demo-d442a-senf-tracking/scenario.sh"
D442A_HERE="${HERE}"
HERE="${D442S_HERE}"

KEY=d442s-sense-to-connect
# nextgsim's committed start_after_secs (config/demo-d442s/ue.yaml and
# ue-slow.yaml), which d442a_unpark writes back; deployed parked at 86400.
ROUTE_START_SECS=30
# Per path: the longest wait for the relocation from the UE's start (d442s-
# check.sh's D442S_RUN_S), and senfd's restart after the motion starts
# (d442s-check.sh's 33 s and 43 s from the UE's start, less the 30 s hover).
run_s_of() { case "$1" in p1) echo 80 ;; p2) echo 100 ;; *) return 1 ;; esac; }
restart_after_motion_s_of() { case "$1" in p1) echo 3 ;; p2) echo 13 ;; *) return 1 ;; esac; }
SETTLE_S=10
PING_COUNT=20
# shellcheck disable=SC2034  # read by test-scenario.sh (the window budget)
PING_S=12
# The UPF's own TUN address, the UE session's gateway (k8s/e2e-test.sh pings it
# too): no hop beyond the core, so no node security group is involved.
PING_TARGET="${D442S_PING_TARGET:-10.45.0.1}"
TRUTH_OFFSET_M=15
# The UE's PDU session is up: the TUN line (nextgsim_ue::tun::task, at info
# under patches/ue-d442s.yaml). Not `is now ACTIVE`: that is logged by the
# binary's own target, nr_ue, which the overlay keeps at warn (#2535).
UE_UP_LINE='Created TUN interface uesimtun0 '

# The scorer: nextgsim's, beside nextgcore unless D442S_SCORE or NEXTGSIM_DIR
# says otherwise.
D442S_SCORE="${D442S_SCORE:-${NEXTGSIM_DIR:-${HERE}/../../../../../nextgsim}/scripts/demo/d442s_score.py}"
D442S_LAYOUT="d442s-run/1"
# Every name in a run directory of layout d442s-run/1, the scorer's RUN_FILES
# (test-scenario.sh holds the two equal, and each written by step 7).
# shellcheck disable=SC2034  # read by test-scenario.sh
D442S_RUN_FILES="senf.log gnb-west.log gnb-east.log ue.log af.log amf.log truth.jsonl af-notifies.jsonl af.jsonl sen2 metrics.prom run.json config gnb-west.isac-hints gnb-east.isac-hints ping.txt"

# d442s_score_args <mode> <variant> <path>: the scorer's arm and path for this
# run, as its arguments on stdout; fails on a run that has no arm.
d442s_score_args() {
  local arm
  case "$1+$2" in
    hints+) arm=main ;;
    no-hints+) arm=no-hints ;;
    hints+observe) arm=runtime-switch ;;
    hints+truth-offset | hints+consent-off | hints+senf-restart) arm="$2" ;;
    off+) arm=off-all ;;
    *) return 1 ;;
  esac
  case "$3" in p1 | p2) ;; *) return 1 ;; esac
  echo "--arm ${arm} --path $3"
}

# d442s_scorer_ok <scorer>: it is there, reads layout d442s-run/1 and has the
# off-all arm; any other scorer would misread the run.
d442s_scorer_ok() {
  [[ -f "$1" ]] || { echo "no scorer at $1 (nextgsim checked out beside nextgcore, or D442S_SCORE)"; return 1; }
  if ! grep -qF "LAYOUT = \"${D442S_LAYOUT}\"" "$1" || ! grep -qF '"off-all"' "$1"; then
    echo "$1 does not read run layout ${D442S_LAYOUT} or has no off-all arm"; return 1
  fi
}

# d442s_score <mode> <variant> <path> <run dir>: the scorer's verdict.
d442s_score() {
  local args
  args="$(d442s_score_args "$1" "$2" "$3")" || { echo "no scorer arm for mode=$1 variant=${2:-none} path=$3"; return 2; }
  # shellcheck disable=SC2086  # the arguments are words
  python3 -I "${D442S_SCORE}" ${args} --dir "$4"
}

# d442s_select_path <configmap json> <p1|p2>: the nextgsim-configs ConfigMap
# with the path's UE config as ue.yaml, on stdout: p2's ue-p2.yaml copied over
# ue.yaml, p1 as it is. Fails on another path or a missing key.
d442s_select_path() {
  python3 -c '
import json, sys
cm, path = json.load(open(sys.argv[1])), sys.argv[2]
assert path in ("p1", "p2"), "path %r: p1 or p2" % path
data = cm["data"]
assert "ue.yaml" in data and "ue-p2.yaml" in data, "nextgsim-configs has no ue.yaml or ue-p2.yaml"
if path == "p2":
    data["ue.yaml"] = data["ue-p2.yaml"]
json.dump(cm, sys.stdout)' "$1" "$2"
}

# d442s_run_json <score args> <west gnb.yaml> <east gnb.yaml> <ue_up_ms>
# <variant> [<key>=<JSON value>...]: D442A's run facts (d442a_run_json) plus
# the path, the variant (none for the main arms) and each given key, on
# stdout. A value that is not JSON is taken as a string.
d442s_run_json() {
  local args="$1" west="$2" east="$3" up="$4" variant="$5"
  shift 5
  d442a_run_json "${args}" "${west}" "${east}" "${up}" | python3 -c '
import json, sys
facts = json.load(sys.stdin)
args, variant = sys.argv[1].split(), sys.argv[2]
facts["path"] = args[args.index("--path") + 1]
facts["variant"] = variant or "none"
for kv in sys.argv[3:]:
    k, _, v = kv.partition("=")
    try:
        facts[k] = json.loads(v)
    except ValueError:
        facts[k] = v
json.dump(facts, sys.stdout)' "${args}" "${variant}" "$@"
}

# D442S_INITIAL_UE: the two lines nextgsim-gnb (src/rrc/task.rs) logs when it
# sends a UE's Initial UE Message, as a sed -E expression whose second group is
# the gNB's ue_id: the RRCSetupComplete path's `Initial UE Message via <decode
# path> RRCSetupComplete path (ue_id=<n>, nas_len=<k>)`, which every UE that
# sets up through RRC logs, and the raw-NAS path's `forwarding to NGAP as
# Initial UE (ue_id=<n>)`.
D442S_INITIAL_UE='(Initial UE Message via [^ ]+ RRCSetupComplete path|forwarding to NGAP as Initial UE) \(ue_id=([0-9]+)[,)]'

# d442s_consent_ue <gnb log>: the gNB's id for the first UE in the log (its
# first Initial UE line, either form), or a failure.
d442s_consent_ue() {
  local id
  id="$(sed -nE "s/.*${D442S_INITIAL_UE}.*/\\2/p" "$1" | head -1)"
  [[ -n "${id}" ]] || return 1
  echo "${id}"
}

[[ "${BASH_SOURCE[0]}" == "${0}" ]] || return 0

: "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
VARIANT="${DEMO_VARIANT:-}"
RUN_PATH="${DEMO_PATH:-p1}"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
mkdir -p "${S}"
NR_CLI=/opt/d442a/nr-cli
# shellcheck disable=SC2034  # D442A's relay reads and sets both
RELAY_PID=""
RELAY_DROPS=0
UE_POD=""
AF_POD=""
UE_STREAM_PID=""
UE_STREAM_DROPS=0

# The UE's log, streamed from its restart into ue.log; a dropped stream is
# restarted once from the drop (`--since-time`; the overlap's lines, equal to
# the nanosecond, are dropped at the end), a second drop fails the run.
ue_stream_start() {   # [<since RFC 3339>]
  local since=()
  [[ -n "${1:-}" ]] && since=(--since-time="$1")
  "${K[@]}" logs -f "${UE_POD}" -c ue --timestamps ${since[@]+"${since[@]}"} >>"${S}/ue.log" 2>>"${S}/ue-stream.err" &
  UE_STREAM_PID=$!
  echo "$(date -u +%FT%TZ) start ${1:-at the container start} pid ${UE_STREAM_PID}" >>"${S}/ue-stream.txt"
}
ue_stream_stop() {
  [[ -n "${UE_STREAM_PID}" ]] || return 0
  kill "${UE_STREAM_PID}" 2>/dev/null
  wait "${UE_STREAM_PID}" 2>/dev/null
  echo "$(date -u +%FT%TZ) stopped (drops ${UE_STREAM_DROPS})" >>"${S}/ue-stream.txt"
  UE_STREAM_PID=""
}
ue_stream_watch() {
  [[ -n "${UE_STREAM_PID}" ]] || return 0
  kill -0 "${UE_STREAM_PID}" 2>/dev/null && return 0
  UE_STREAM_DROPS=$((UE_STREAM_DROPS + 1))
  UE_STREAM_PID=""
  echo "$(date -u +%FT%TZ) dropped (${UE_STREAM_DROPS})" >>"${S}/ue-stream.txt"
  [[ ${UE_STREAM_DROPS} -ge 2 ]] && die "the UE's log stream dropped twice (ue-stream.txt, ue-stream.err)"
  say "the UE's log stream dropped; restarting it"
  ue_stream_start "$(tail -n 1 "${S}/ue.log" | cut -d' ' -f1)"
}
# D442A's wait_for watches the relay; it watches the UE's stream too.
eval "$(declare -f relay_watch | sed '1s/^relay_watch/d442a_relay_watch/')"
relay_watch() { d442a_relay_watch; ue_stream_watch; }
trap 'relay_stop; ue_stream_stop' EXIT

# The current container's log with timestamps, the previous one's first when
# the container has restarted (senf-restart): one file, both lives.
logs_both_lives() {   # <pod> <container>
  local restarts
  restarts="$("${K[@]}" get pod "$1" -o "jsonpath={.status.containerStatuses[?(@.name==\"$2\")].restartCount}" 2>/dev/null)"
  [[ "${restarts:-0}" -gt 0 ]] && "${K[@]}" logs "$1" -c "$2" --previous --timestamps 2>/dev/null
  logs_of "$1" "$2"
}

CAPTURED=false
capture() {
  [[ "${CAPTURED}" == true ]] && return
  CAPTURED=true
  relay_stop
  ue_stream_stop
  local p
  # Each file by name: test-scenario.sh finds every file the scorer reads here.
  p="$(pod_of senf)"; [[ -n "${p}" ]] && logs_both_lives "${p}" senf >"${S}/senf.log"
  p="$(pod_of nrf)"; [[ -n "${p}" ]] && logs_of "${p}" nrf >"${S}/nrf.log"
  p="$(pod_of amf)"; [[ -n "${p}" ]] && logs_of "${p}" amf >"${S}/amf.log"
  p="$(pod_of gnb)"; [[ -n "${p}" ]] && logs_of "${p}" gnb >"${S}/gnb-west.log"
  p="$(pod_of gnb-east)"; [[ -n "${p}" ]] && logs_of "${p}" gnb >"${S}/gnb-east.log"
  if [[ -s "${S}/ue.log" ]]; then
    # a restarted stream repeats its first second: keep each stamped line once
    awk '!seen[$0]++' "${S}/ue.log" >"${S}/ue.log.tmp" && mv "${S}/ue.log.tmp" "${S}/ue.log"
  else
    [[ -n "${UE_POD}" ]] || UE_POD="$(pod_of ue)"
    [[ -n "${UE_POD}" ]] && logs_of "${UE_POD}" ue >"${S}/ue.log"
  fi
  [[ -n "${AF_POD}" ]] && "${K[@]}" logs "${AF_POD}" -c af --timestamps >"${S}/af.log" 2>/dev/null
  # every run file is there, empty if need be (the scorer decides per arm)
  for p in gnb-west.isac-hints gnb-east.isac-hints ping.txt; do [[ -e "${S}/${p}" ]] || : >"${S}/${p}"; done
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
now_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }

SCORE_ARGS="$(d442s_score_args "${DEMO_MODE}" "${VARIANT}" "${RUN_PATH}")" \
  || { say "FAIL: no arm mode=${DEMO_MODE} variant=${VARIANT:-none} path=${RUN_PATH} (hints [observe|truth-offset|consent-off|senf-restart], no-hints or off; p1 or p2)"; exit 1; }
why="$(d442s_scorer_ok "${D442S_SCORE}")" || { say "FAIL: ${why}"; exit 1; }
say "arm: mode=${DEMO_MODE} variant=${VARIANT:-none} path=${RUN_PATH}, scored ${SCORE_ARGS} by ${D442S_SCORE}"

# The deployed configs: each gNB's identity and JWK directory, the UE's truth log.
for k in gnb.yaml gnb-east.yaml ue.yaml ue-p2.yaml; do cm_key nextgsim-configs "${k}" >"${S}/deployed-${k}" || die "cannot read nextgsim-configs ${k}"; done
TRUTH="$(yq_get "${S}/deployed-ue.yaml" 'd["sim_truth_log"]')" || die "no sim_truth_log in the deployed ue.yaml"

# --- 1. the gNBs' CCA keys and their SEN2 setups (D442A's) --------------------------
d442a_sen2_up

# --- 2. the AF, with the truth offset for truth-offset --------------------------------
OFFSET=""
[[ "${VARIANT}" == truth-offset ]] && OFFSET="${TRUTH_OFFSET_M}"
"${K[@]}" patch configmap d442s-af-env --type=merge -p "{\"data\":{\"truth_offset_m\":\"${OFFSET}\"}}" >/dev/null \
  || die "cannot write d442s-af-env truth_offset_m='${OFFSET}'"
d442a_af_up
if [[ -n "${OFFSET}" ]]; then
  wait_for 20 grep_log "${AF_POD}" af "AF: truth offset east=${OFFSET} m" || die "the AF does not echo the truth offset ${OFFSET} m"
  say "the AF moves the truth ${OFFSET} m east"
fi

# --- 3. the path, the unpark, the UE restarted ------------------------------------------
say "path ${RUN_PATH}: unparking the route (start_after_secs ${ROUTE_START_SECS}) and restarting the UE"
"${K[@]}" get configmap nextgsim-configs -o json >"${S}/nextgsim-configs.json" || die "cannot read nextgsim-configs"
d442s_select_path "${S}/nextgsim-configs.json" "${RUN_PATH}" >"${S}/nextgsim-configs-path.json" || die "cannot select path ${RUN_PATH}"
d442a_unpark "${S}/nextgsim-configs-path.json" >"${S}/nextgsim-configs-unparked.json" || die "cannot unpark the route"
"${K[@]}" replace -f "${S}/nextgsim-configs-unparked.json" >/dev/null || die "cannot replace nextgsim-configs"
UE_UP_MS="$(now_ms)"
UE_UP_RFC="$(date -u +%FT%TZ)"
"${K[@]}" rollout restart deployment/ue >/dev/null
"${K[@]}" rollout status deployment/ue --timeout=180s >/dev/null || die "UE rollout"
for _ in $(seq 1 30); do
  UE_POD="$(pod_of ue)"
  [[ -n "${UE_POD}" ]] && [[ "$("${K[@]}" get pods -l app.kubernetes.io/name=ue --no-headers 2>/dev/null | wc -l)" -eq 1 ]] && break
  sleep 2
done
[[ -n "${UE_POD}" ]] || die "no restarted UE pod"
: >"${S}/ue.log"
ue_stream_start
wait_for 60 "${K[@]}" exec "${UE_POD}" -c ue -- test -e "${TRUTH}" || die "the restarted UE wrote no truth log at ${TRUTH}"
T_UE="$(date +%s)"
echo "t_sub ${T_SUB} t_ue ${T_UE} restart_s $((T_UE - T_SUB)) budget_s ${RESTART_BUDGET_S}" >"${S}/scenario-times.txt"
[[ $((T_UE - T_SUB)) -le ${RESTART_BUDGET_S} ]] \
  || die "the UE started $((T_UE - T_SUB)) s after the subscription (budget ${RESTART_BUDGET_S} s): the flight would leave the sensing window"
say "UE pod ${UE_POD}, $((T_UE - T_SUB)) s after the subscription"
relay_start 1

# --- 4. the variant, in the hover ---------------------------------------------------------
SWITCH_MS="" CONSENT_MS="" CONSENT_UE="" RESTART_MS=""
wait_for 120 grep_log "${UE_POD}" ue "${UE_UP_LINE}" || say "the UE's PDU session is not up within 120 s (the scorer decides)"
case "${VARIANT}" in
  observe)
    SWITCH_MS="$(now_ms)"
    gnb_cli "${GNB_WEST}" "${S}/variant-set.txt" demo "${KEY}" set mode=observe \
      || die "nr-cli could not set observe on gnb-west ($(tr '\n' ' ' <"${S}/variant-set.txt"))"
    wait_for 20 grep_log "${GNB_WEST}" gnb "\\[demo:${KEY}\\] audit: mode act -> observe from nr-cli" \
      || die "gnb-west logged no audit line for the switch to observe"
    gnb_cli "${GNB_WEST}" "${S}/variant-show.txt" demo "${KEY}" show
    grep -q "demo=${KEY} active=true mode=observe " "${S}/variant-show.txt" \
      || die "gnb-west does not show mode observe ($(tr '\n' ' ' <"${S}/variant-show.txt"))"
    say "gnb-west switched to observe" ;;
  consent-off)
    "${K[@]}" logs "${GNB_WEST}" -c gnb --since-time="${UE_UP_RFC}" >"${S}/gnb-west-since-ue.log" 2>/dev/null
    CONSENT_UE="$(d442s_consent_ue "${S}/gnb-west-since-ue.log")" \
      || die "gnb-west logged no Initial UE for the restarted UE (the UE id for isac-consent)"
    CONSENT_MS="$(now_ms)"
    gnb_cli "${GNB_WEST}" "${S}/variant-consent.txt" isac-consent "${CONSENT_UE}" off \
      || die "nr-cli isac-consent ${CONSENT_UE} off failed ($(tr '\n' ' ' <"${S}/variant-consent.txt"))"
    wait_for 20 grep_log "${GNB_WEST}" gnb "\\[demo:${KEY}\\] isac-consent UE ${CONSENT_UE} off \\(from " \
      || die "gnb-west logged no isac-consent off for UE ${CONSENT_UE}"
    say "gnb-west: UE ${CONSENT_UE}'s consent revoked" ;;
  senf-restart)
    wait_for 60 grep_log "${UE_POD}" ue 'Simulated motion started' || die "the UE's motion never started"
    after="$(restart_after_motion_s_of "${RUN_PATH}")"
    end=$(( $(date +%s) + after ))
    while [[ $(date +%s) -lt ${end} ]]; do relay_watch; sleep 1; done
    RESTART_MS="$(now_ms)"
    "${K[@]}" exec "${SENF_POD}" -c senf -- sh -c 'kill -TERM 1' >/dev/null 2>&1
    wait_for 60 sh -c "[ \"\$(kubectl -n ${NAMESPACE} get pod ${SENF_POD} -o 'jsonpath={.status.containerStatuses[?(@.name==\"senf\")].restartCount}')\" = 1 ]" \
      || die "senf's container did not restart once within 60 s of SIGTERM"
    say "senfd restarted in pod ${SENF_POD}, ${after} s after the motion started" ;;
esac

# --- 5. the relocation, the settle, the pings, the gNBs' hint records ----------------------
RUN_S="$(run_s_of "${RUN_PATH}")"
left=$(( T_UE + RUN_S - $(date +%s) ))
[[ ${left} -lt 1 ]] && left=1
wait_for "${left}" grep_log "$(pod_of amf)" amf 'UE [0-9]+ relocated to target gNB' \
  || say "no relocation within ${RUN_S} s of the UE's start (the scorer decides)"
end=$(( $(date +%s) + SETTLE_S ))
while [[ $(date +%s) -lt ${end} ]]; do relay_watch; sleep 1; done
"${K[@]}" exec "${UE_POD}" -c ue -- ping -I uesimtun0 -c "${PING_COUNT}" -i 0.5 -W 2 "${PING_TARGET}" >"${S}/ping.txt" 2>&1
gnb_cli "${GNB_WEST}" "${S}/gnb-west.isac-hints" isac-hints
gnb_cli "${GNB_EAST}" "${S}/gnb-east.isac-hints" isac-hints

# --- 6. the AF's end ----------------------------------------------------------------------------
WINDOW_S="$(d442a_af_window_s "${D442A_HERE}/af.yaml")"
left=$(( T_SUB + WINDOW_S + AF_END_GRACE_S - $(date +%s) ))
[[ ${left} -lt 1 ]] && left=1
wait_for "${left}" "${K[@]}" exec "${AF_POD}" -c af -- test -s /out/exit || say "the AF had not ended by its window plus ${AF_END_GRACE_S} s (analyze.py decides)"

# --- 7. artefacts, release, verdict -----------------------------------------------------------
d442a_collect
cp "${S}/deployed-gnb.yaml" "${S}/config/gnb-west.yaml"
cp "${S}/deployed-gnb-east.yaml" "${S}/config/gnb-east.yaml"
python3 -c 'import json, sys; sys.stdout.write(json.load(open(sys.argv[1]))["data"]["ue.yaml"])' \
  "${S}/nextgsim-configs-unparked.json" >"${S}/config/ue.yaml"
nodes="$(for app in amf gnb gnb-east ue senf; do p="$(pod_of "${app}")"; echo "${app}=$([[ -n "${p}" ]] && node_of "${p}")"; done
  echo "af=$([[ -n "${AF_POD}" ]] && node_of "${AF_POD}")")"
nodes_json="$(python3 -c 'import json, sys; print(json.dumps(dict(l.split("=", 1) for l in sys.stdin.read().split())))' <<<"${nodes}")"
restarts="$("${K[@]}" get pod "$(pod_of senf)" -o 'jsonpath={.status.containerStatuses[?(@.name=="senf")].restartCount}' 2>/dev/null)"
facts=(platform=k8s "nodes=${nodes_json}" "senf_restart_count=${restarts:-null}")
[[ -n "${SWITCH_MS}" ]] && facts+=("switch_ms=${SWITCH_MS}")
[[ -n "${CONSENT_MS}" ]] && facts+=("consent_off_ms=${CONSENT_MS}" "consent_ue=${CONSENT_UE}")
[[ -n "${RESTART_MS}" ]] && facts+=("restart_ms=${RESTART_MS}")
[[ -n "${OFFSET}" ]] && facts+=("truth_offset_m=${OFFSET}")
d442s_run_json "${SCORE_ARGS}" "${S}/deployed-gnb.yaml" "${S}/deployed-gnb-east.yaml" "${UE_UP_MS}" "${VARIANT}" "${facts[@]}" >"${S}/run.json" \
  || { rm -f "${S}/run.json"; say "run.json not written: the run cannot be scored"; }
for g in west east; do
  pod="${GNB_WEST}"; [[ "${g}" == east ]] && pod="${GNB_EAST}"
  gnb_cli "${pod}" "${S}/sen2-status-${g}.txt" sen2-status
done
echo "relay_drops ${RELAY_DROPS} ue_stream_drops ${UE_STREAM_DROPS}" >>"${S}/scenario-times.txt"
capture
wait_for 60 sh -c "[ -z \"\$(kubectl -n ${NAMESPACE} get pods -l app.kubernetes.io/name=af --field-selector=status.phase=Running -o name)\" ]" \
  || say "the AF pod is still running after its release"
"${K[@]}" delete job af --wait=false >/dev/null 2>&1
d442s_score "${DEMO_MODE}" "${VARIANT}" "${RUN_PATH}" "${S}" >"${S}/score.txt" 2>&1
score_rc=$?
cat "${S}/score.txt"
python3 "${HERE}/analyze.py" "${S}" "${DEMO_MODE}" "${VARIANT:-none}" | tee "${S}/analyze.txt"
analyze_rc="${PIPESTATUS[0]}"
say "scorer rc ${score_rc} (${SCORE_ARGS}), k8s checks rc ${analyze_rc}"
[[ "${score_rc}" == 0 ]] || exit "${score_rc}"
exit "${analyze_rc}"
