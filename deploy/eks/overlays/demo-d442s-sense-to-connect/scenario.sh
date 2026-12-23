#!/usr/bin/env bash
# The acceptance run of demo d442s-sense-to-connect on a cluster (nextgsim#451
# K), after the base e2e (k8s/demo-check.sh d442s-sense-to-connect <mode>):
#
#   DEMO_MODE     hints | no-hints | off
#   DEMO_VARIANT  with hints only: observe | truth-offset | consent-off |
#                 senf-restart, or a revert arm: revert-hint-arm |
#                 revert-lead | revert-validation-gate | revert-consent |
#                 revert-verdict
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
# The revert arms (d442s_revert) run on one image built with a revert patch,
# which takes one rule of the demo out; the run is the base arm's, and it
# passes only when the scorer FAILS (rc 1) on the check that rule serves:
#   revert-hint-arm         gnb  main          gnb-west never gives RRC the HINT,
#                                              so no sensing-hinted handover
#   revert-lead             gnb  main          any crossing is near enough, so the
#                                              HandoverRequired comes before the
#                                              window around t_c
#   revert-validation-gate  gnb  truth-offset  the FAIL HINT is acted on
#   revert-consent          gnb  consent-off   the revoked UE is still linked
#   revert-verdict          senf truth-offset  senfd's HINT says PASS on wrong truth
# d442s_expect has the exact failures, and the check that must still pass, which
# shows the chain worked up to the rule taken out (a dead stack does not count).
# The gnb patches are nextgsim's scripts/demo/reverts/451-*.patch, senf's is
# reverts/451-verdict-always-pass.patch here. The image's tag must say `revert`
# and name the patch (gnb:<...>-revert-451-lead); no other arm runs on an image
# whose reference says `revert` (d442s_images_ok).
#
# It is D442A's run (../demo-d442a-senf-tracking/scenario.sh, sourced for its
# helpers and steps), with D442S's changes:
#   1. the gNBs' CCA keys and both SEN2 setups, senfd registered: D442A's
#      d442a_sen2_up;
#   2. truth-offset only: d442s-af-env's truth_offset_m set to 15 first (the
#      AF reads it when its pod starts; a Job's template cannot change). Then
#      D442A's d442a_af_up: the AF unsuspended, both subscriptions made;
#   3. the run's UE config: for p2, ue-p2.yaml copied over ue.yaml. Then the
#      route unparked (86400 -> 30, D442A's d442a_unpark; 30 + SENF_HOLD_S on
#      senf-restart, the hover held) and the UE restarted.
#      Its log is streamed from the restart (a rotation cannot cut it; one
#      dropped stream is restarted, a second fails the run), and its truth
#      relayed to the AF (D442A's relay);
#   4. once the UE's PDU session is up (UE_UP_LINE), inside its 30 s hover:
#        observe      gnb-west set to observe through nr-cli and read back;
#        consent-off  gnb-west's id for the UE (its Initial UE line since the
#                     restart) revoked with `isac-consent <ue> off`;
#      senf-restart, event-gated as d442s-check.sh's arm, with nextgsim's
#      scripts/demo/d442s-gates.sh (beside the scorer; d442s_gates_ok):
#        gate 1  senfd confirmed a track since the UE's restart (within
#                GATE1_S of its PDU session); SENF_RUN_ON_S later, SIGTERM
#                to senfd (PID 1).
#                The container restarts in the same pod, its emptyDir and the
#                SEN2 capture (appended) kept;
#        gate 2  within SENF_HOLD_S of the restart, while the drone still
#                hovers: senfd's second start and a track confirmed after it,
#                gnb-west's next SEN2 setup, the AF subscribed again after
#                RESUBSCRIBING. Each read from its own log, in file order;
#      then the motion, which must not have started before gate 2. A gate not
#      met, or an early motion, fails the run (1) naming each missing event;
#      a harness action that fails (the restart, the unpark) exits 3;
#   5. amfd's `relocated to target gNB` (within RUN_S of the UE's start, plus
#      SENF_HOLD_S on senf-restart), then
#      SETTLE_S for a second HandoverRequired to show, then 20 pings through
#      uesimtun0 and both gNBs' isac-hints;
#   6. the AF's end (its window), as D442A;
#   7. the artefacts, every name in D442S_RUN_FILES: D442A's d442a_collect,
#      the deployed configs (the UE's as unparked), run.json with the path,
#      the variant, its times (facts only: the harness's clock; senf-restart's
#      hold_s, run_on_s, gate1_ms, restart_ms and gate2_ms), each pod's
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
# check.sh's D442S_RUN_S); senf-restart adds SENF_HOLD_S.
run_s_of() { case "$1" in p1) echo 80 ;; p2) echo 100 ;; *) return 1 ;; esac; }
# senf-restart (d442s-check.sh's arm; test-scenario.sh holds each equal to
# nextgsim's d442s-gates.sh): the hover held SENF_HOLD_S longer, which also
# bounds senfd's second life after the restart (D442S_SENF_HOLD_S_DEFAULT);
# senfd's run after its first confirmed track before the restart, for the
# scorer's truth association (D442S_SENF_RUN_ON_S_DEFAULT); the bound for that
# track from the UE's start (d442s-check.sh's D442S_GATE1_S). The UE's start
# from the subscription gets SENF_RESTART_BUDGET_S, not RESTART_BUDGET_S: the
# held hover would leave the AF's window otherwise (test-scenario.sh).
SENF_HOLD_S=40
SENF_RUN_ON_S=15
GATE1_S=60
SENF_RESTART_BUDGET_S=60
# senf-restart: the longest senfd's container may take to restart after SIGTERM.
SENF_RESTART_WAIT_S=60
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
# senf-restart's event gates: nextgsim's, beside the scorer.
D442S_GATES="${D442S_GATES:-$(dirname "${D442S_SCORE}")/d442s-gates.sh}"
D442S_LAYOUT="d442s-run/1"
# Every name in a run directory of layout d442s-run/1, the scorer's RUN_FILES
# (test-scenario.sh holds the two equal, and each written by step 7).
# shellcheck disable=SC2034  # read by test-scenario.sh
D442S_RUN_FILES="senf.log gnb-west.log gnb-east.log ue.log af.log amf.log truth.jsonl af-notifies.jsonl af.jsonl sen2 metrics.prom run.json config gnb-west.isac-hints gnb-east.isac-hints ping.txt"

# d442s_revert <variant>: a revert arm's patch name, the workload whose image
# carries it, and the arm it runs as; fails for any other variant.
d442s_revert() {
  case "$1" in
    revert-hint-arm) echo "451-hint-arm gnb none" ;;
    revert-lead) echo "451-lead gnb none" ;;
    revert-validation-gate) echo "451-validation-gate gnb truth-offset" ;;
    revert-consent) echo "451-consent gnb consent-off" ;;
    revert-verdict) echo "451-verdict-always-pass senf truth-offset" ;;
    *) return 1 ;;
  esac
}

# d442s_base_variant <variant>: the variant whose steps, scorer arm and k8s
# checks the run uses: itself, or a revert arm's base (empty for main).
d442s_base_variant() {
  local r
  r="$(d442s_revert "$1")" || { echo "$1"; return; }
  r="${r##* }"
  [[ "${r}" == none ]] || echo "${r}"
}

# d442s_revert_patch <patch name> <gnb|senf>: the patch's file.
d442s_revert_patch() {
  if [[ "$2" == senf ]]; then echo "${D442S_HERE}/reverts/$1.patch"; else echo "$(dirname "${D442S_SCORE}")/reverts/$1.patch"; fi
}

# d442s_expect <variant>: what the scorer must print on a revert arm, one per
# line: `fail <text>` in a DEMO CHECK FAILED line, `ok <text>` in a passed
# check. Nothing for any other variant.
d442s_expect() {
  case "$1" in
    revert-hint-arm)
      printf '%s\n' 'ok main: HINT validation=PASS' 'fail main: gnb-west: 0 sensing-hinted handover(s), 0 acted' ;;
    revert-lead)
      # t_c-: early. A late one is the A3's, which any dead HINT chain gives.
      printf '%s\n' 'ok main: HINT validation=PASS' 'fail main: HandoverRequired at t_c-' 'fail outside [-1300, +450] ms' ;;
    revert-validation-gate)
      printf '%s\n' 'ok truth-offset: HINT validation=FAIL' 'fail truth-offset: expected refused validation=FAIL' \
        'fail truth-offset: gnb-west started a sensing-hinted handover' ;;
    revert-consent)
      printf '%s\n' 'ok consent-off: gnb-west logged isac-consent UE' 'fail consent-off: expected unlinked' \
        'fail consent-off: gnb-west started a sensing-hinted handover' ;;
    revert-verdict)
      printf '%s\n' 'ok truth-offset: the HINT sent' 'fail truth-offset: HINT validation=PASS, expected FAIL' \
        'fail truth-offset: gnb-west started a sensing-hinted handover' ;;
  esac
}

# d442s_expected_fail <variant> <scorer rc> <scorer output>: the revert arm's
# verdict: the scorer judged the run (rc 1; 0 is a revert it did not catch, 3 a
# run it could not score) and printed every line of d442s_expect.
d442s_expected_fail() {
  local want kind text n=0
  [[ "$2" == 1 ]] || { echo "$1: the scorer exited $2, want 1 (a FAIL verdict naming the reverted rule)"; return 1; }
  while read -r kind text; do
    n=$((n + 1))
    case "${kind}" in
      fail) want="DEMO CHECK FAILED: " ;;
      ok) want="[score] ok   " ;;
      *) echo "$1: unknown expectation ${kind}"; return 1 ;;
    esac
    grep -F -- "${want}" "$3" | grep -qF -- "${text}" \
      || { echo "$1: the scorer has no '${want}...${text}'"; return 1; }
  done < <(d442s_expect "$1")
  [[ ${n} -gt 0 ]] || { echo "$1: not a revert arm"; return 1; }
  echo "$1: the scorer failed as the arm expects: $(d442s_expect "$1" | sed -n 's/^fail //p' | tr '\n' ';')"
}

# d442s_images_ok <variant> <gnb image> <gnb-east image> <senf image>: a revert
# arm has its patch's image, by tag (`revert` and the patch name, never
# latest), on its workload (both gNBs for gnb) and only there; no other arm
# runs on an image whose reference says `revert`.
d442s_images_ok() {
  local variant="$1" patch="" app="" r ref tag i name
  if r="$(d442s_revert "${variant}")"; then read -r patch app _ <<<"${r}"; fi
  shift
  for i in gnb gnb-east senf; do
    ref="${1%%@*}" name="${1:-none}"; shift
    [[ "${name}" != none ]] || { echo "${i} has no image"; return 1; }
    tag="${ref##*/}"
    if [[ "${tag}" == *:* ]]; then tag="${tag##*:}"; else tag=""; fi
    if [[ -n "${app}" && "${i%-east}" == "${app}" ]]; then
      [[ "${tag}" == *revert-"${patch}" ]] \
        || { echo "${variant} needs a ${i} image tagged <...>-revert-${patch}, got ${name}"; return 1; }
    elif [[ "${name}" == *revert* ]]; then
      echo "${variant:-main} must not run on ${i} image ${name}"; return 1
    fi
  done
  echo "${variant:-main}: the images are the arm's${patch:+ (${patch} on ${app})}"
}

# d442s_score_args <mode> <variant> <path>: the scorer's arm and path for this
# run, as its arguments on stdout; fails on a run that has no arm.
d442s_score_args() {
  local arm
  [[ "$1" == hints ]] || ! d442s_revert "$2" >/dev/null || return 1
  case "$1+$(d442s_base_variant "$2")" in
    hints+) arm=main ;;
    no-hints+) arm=no-hints ;;
    hints+observe) arm=runtime-switch ;;
    hints+truth-offset | hints+consent-off | hints+senf-restart) arm="$(d442s_base_variant "$2")" ;;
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

# d442s_gates_ok <gates file>: it is there and defines both gates and the
# hold (a nextgsim older than nextgsim#793 has none).
d442s_gates_ok() {
  [[ -f "$1" ]] || { echo "no event gates at $1 (nextgsim with nextgsim#793 beside nextgcore, or D442S_GATES)"; return 1; }
  local g
  for g in 'd442s_gate1_missing()' 'd442s_gate2_missing()' 'D442S_SENF_HOLD_S_DEFAULT='; do
    grep -qF "${g}" "$1" || { echo "$1 defines no ${g%()}"; return 1; }
  done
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

# d442s_route_start_s <variant>: the route's start_after_secs as unparked:
# ROUTE_START_SECS, and SENF_HOLD_S more on senf-restart.
d442s_route_start_s() {
  if [[ "$1" == senf-restart ]]; then echo $((ROUTE_START_SECS + SENF_HOLD_S)); else echo "${ROUTE_START_SECS}"; fi
}

# d442s_restart_budget_s <variant>: the longest the UE restart may take, from
# the AF's subscription to the new UE's start.
d442s_restart_budget_s() {
  if [[ "$1" == senf-restart ]]; then echo "${SENF_RESTART_BUDGET_S}"; else echo "${RESTART_BUDGET_S}"; fi
}

# d442s_run_s <path> <variant>: the longest wait for the relocation from the
# UE's start.
d442s_run_s() {
  local run
  run="$(run_s_of "$1")" || return 1
  if [[ "$2" == senf-restart ]]; then echo $((run + SENF_HOLD_S)); else echo "${run}"; fi
}

# d442s_restart_facts <restart_ms> <gate1_ms> <gate2_ms>: senf-restart's
# run.json facts (key=value words for d442s_run_json): the restart, the hold,
# the run-on and both gates' times.
d442s_restart_facts() {
  echo "restart_ms=$1 hold_s=${SENF_HOLD_S} run_on_s=${SENF_RUN_ON_S} gate1_ms=$2 gate2_ms=$3"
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

# The current container's log with timestamps, the previous one's first when
# the container has restarted (senf-restart): one file, both lives.
logs_both_lives() {   # <pod> <container>
  local restarts
  restarts="$("${K[@]}" get pod "$1" -o "jsonpath={.status.containerStatuses[?(@.name==\"$2\")].restartCount}" 2>/dev/null)"
  [[ "${restarts:-0}" -gt 0 ]] && "${K[@]}" logs "$1" -c "$2" --previous --timestamps 2>/dev/null
  logs_of "$1" "$2"
}

# senf-restart's gates on files of this run (d442s-gates.sh reads files).
# Gate 1 reads senfd's log since the new UE's container started (UE_START_RFC,
# else the rollout's start): the parked drone's track, confirmed before, is
# not this flight's, so its line is left out, and no start line is in that
# file (d442s_gate1_missing reads the first life from its start). Gate 2 reads
# senfd's both lives, gnb-west's and the AF's logs; senf_gate2_missing <west
# setups before the restart> prints one line per missing event.
# shellcheck disable=SC2329  # called through wait_for
senf_gate1_met() {
  "${K[@]}" logs "${SENF_POD}" -c senf --since-time="${UE_START_RFC}" --timestamps >"${S}/gate1-senf.log" 2>/dev/null
  grep -qE -- "${D442S_GATE_CONFIRMED_RE}" "${S}/gate1-senf.log"
}
senf_gate2_missing() {
  logs_both_lives "${SENF_POD}" senf >"${S}/gate-senf.log"
  logs_of "${GNB_WEST}" gnb >"${S}/gate-gnb-west.log"
  "${K[@]}" logs "${AF_POD}" -c af --timestamps >"${S}/gate-af.log" 2>/dev/null
  d442s_gate2_missing "${S}/gate-senf.log" "${S}/gate-gnb-west.log" "${S}/gate-af.log" "$1"
}

# shellcheck disable=SC2329  # called through wait_for
senf_restarted_once() {
  [[ "$("${K[@]}" get pod "${SENF_POD}" -o 'jsonpath={.status.containerStatuses[?(@.name=="senf")].restartCount}' 2>/dev/null)" == 1 ]]
}

now_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }
# die_harness <message>: a harness action failed, the run cannot be scored (3).
die_harness() { printf '[scenario] FAIL (harness): %s\n' "$*"; echo "FAIL (harness): $*" >>"${S}/scenario-fail.txt"; capture; exit 3; }

# senf_restart_gated: step 4 on senf-restart (the header's gates): gate 1,
# SENF_RUN_ON_S, senfd's SIGTERM, its container's restart (within
# SENF_RESTART_WAIT_S), gate 2 within SENF_HOLD_S of the restart, then the
# drone still hovering. Sets GATE1_MS, RESTART_MS and GATE2_MS. A gate not met
# or an early motion dies naming it (1); a restart that never shows, 3.
senf_restart_gated() {
  local i west_before end missing
  # Gate 1: a track confirmed since the UE's restart (the parked drone's
  # earlier tracks are not this flight's).
  wait_for "${GATE1_S}" senf_gate1_met \
    || die "senf-restart: not restarted, senfd confirmed no track within ${GATE1_S} s of the UE's start; missing: senfd's first-life track confirmation ('track obj=<n> confirmed')"
  GATE1_MS="$(now_ms)"
  say "senfd confirmed a track; restarting it in ${SENF_RUN_ON_S} s"
  # Whole seconds, so never short of SENF_RUN_ON_S.
  for (( i = 0; i < SENF_RUN_ON_S; i++ )); do relay_watch; sleep 1; done
  logs_of "${GNB_WEST}" gnb >"${S}/gate-gnb-west.log"
  west_before="$(d442s_gate_count "${S}/gate-gnb-west.log" "${D442S_GATE_WEST_SETUP_RE}")"
  RESTART_MS="$(now_ms)"
  # The exec's own status is not the signal's: the container dies under it.
  "${K[@]}" exec "${SENF_POD}" -c senf -- sh -c 'kill -TERM 1' >/dev/null 2>&1
  wait_for "${SENF_RESTART_WAIT_S}" senf_restarted_once \
    || die_harness "senf's container did not restart once within ${SENF_RESTART_WAIT_S} s of SIGTERM"
  say "senfd restarted in pod ${SENF_POD}; waiting up to ${SENF_HOLD_S} s for its second life"
  # Gate 2: senfd's second life ready, within SENF_HOLD_S of the restart.
  end=$(( RESTART_MS / 1000 + SENF_HOLD_S ))
  while :; do
    missing="$(senf_gate2_missing "${west_before}")"
    [[ -z "${missing}" ]] && break
    if [[ $(date +%s) -ge ${end} ]]; then
      die "senf-restart: senfd's second life not ready within ${SENF_HOLD_S} s of the restart; missing: $(tr '\n' ';' <<<"${missing}" | sed 's/;$//; s/;/; /g')"
    fi
    relay_watch
    sleep 1
  done
  GATE2_MS="$(now_ms)"
  if grep -q 'Simulated motion started' "${S}/ue.log"; then
    die "senf-restart: the drone moved before senfd's second life was ready"
  fi
  say "senfd's second life ready $(( (GATE2_MS - RESTART_MS) / 1000 )) s after the restart"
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

SCORE_ARGS="$(d442s_score_args "${DEMO_MODE}" "${VARIANT}" "${RUN_PATH}")" \
  || { say "FAIL: no arm mode=${DEMO_MODE} variant=${VARIANT:-none} path=${RUN_PATH} (hints [observe|truth-offset|consent-off|senf-restart|revert-hint-arm|revert-lead|revert-validation-gate|revert-consent|revert-verdict], no-hints or off; p1 or p2)"; exit 1; }
why="$(d442s_scorer_ok "${D442S_SCORE}")" || { say "FAIL: ${why}"; exit 1; }
if [[ "${VARIANT}" == senf-restart ]]; then
  why="$(d442s_gates_ok "${D442S_GATES}")" || { say "FAIL: ${why}"; exit 1; }
  # shellcheck source=/dev/null
  . "${D442S_GATES}"
fi
say "arm: mode=${DEMO_MODE} variant=${VARIANT:-none} path=${RUN_PATH}, scored ${SCORE_ARGS} by ${D442S_SCORE}"
# A revert arm runs as its base arm from here on: VARIANT is the base's, and
# ARM_VARIANT the run's own (the images, run.json, the expected failure).
ARM_VARIANT="${VARIANT}" REVERT_PATCH_NAME="" REVERT_SHA=""
if revert="$(d442s_revert "${ARM_VARIANT}")"; then
  read -r REVERT_PATCH_NAME revert_app _ <<<"${revert}"
  patch="$(d442s_revert_patch "${REVERT_PATCH_NAME}" "${revert_app}")"
  [[ -f "${patch}" ]] || { say "FAIL: no revert patch at ${patch}"; exit 1; }
  REVERT_SHA="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${patch}")" || exit 1
  say "revert arm: ${REVERT_PATCH_NAME} on ${revert_app}; the scorer must: $(d442s_expect "${ARM_VARIANT}" | tr '\n' ';')"
fi
VARIANT="$(d442s_base_variant "${ARM_VARIANT}")"
image_of() {   # <app> <container>
  "${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o "jsonpath={.items[0].spec.containers[?(@.name==\"$2\")].image}" 2>/dev/null
}
IMG_WEST="$(image_of gnb gnb)" IMG_EAST="$(image_of gnb-east gnb)" IMG_SENF="$(image_of senf senf)"
why="$(d442s_images_ok "${ARM_VARIANT}" "${IMG_WEST}" "${IMG_EAST}" "${IMG_SENF}")" || { say "FAIL: ${why}"; exit 1; }
say "${why}"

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
ROUTE_START_RUN="$(d442s_route_start_s "${VARIANT}")"
say "path ${RUN_PATH}: unparking the route (start_after_secs ${ROUTE_START_RUN}) and restarting the UE"
"${K[@]}" get configmap nextgsim-configs -o json >"${S}/nextgsim-configs.json" || die "cannot read nextgsim-configs"
d442s_select_path "${S}/nextgsim-configs.json" "${RUN_PATH}" >"${S}/nextgsim-configs-path.json" || die "cannot select path ${RUN_PATH}"
ROUTE_START_SECS="${ROUTE_START_RUN}" d442a_unpark "${S}/nextgsim-configs-path.json" >"${S}/nextgsim-configs-unparked.json" \
  || die_harness "cannot unpark the route"
"${K[@]}" replace -f "${S}/nextgsim-configs-unparked.json" >/dev/null || die_harness "cannot replace nextgsim-configs"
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
# The UE container's own start (gate 1 reads senfd's log from it); the truth
# file shows up a few seconds later, so T_UE would be too late.
UE_START_RFC="$("${K[@]}" get pod "${UE_POD}" -o 'jsonpath={.status.containerStatuses[?(@.name=="ue")].state.running.startedAt}' 2>/dev/null)"
[[ -n "${UE_START_RFC}" ]] || UE_START_RFC="${UE_UP_RFC}"
BUDGET_S="$(d442s_restart_budget_s "${VARIANT}")"
echo "t_sub ${T_SUB} t_ue ${T_UE} restart_s $((T_UE - T_SUB)) budget_s ${BUDGET_S}" >"${S}/scenario-times.txt"
if [[ $((T_UE - T_SUB)) -gt ${BUDGET_S} ]]; then
  if [[ "${VARIANT}" == senf-restart ]]; then
    die_harness "UE start $((T_UE - T_SUB)) s > senf-restart budget ${BUDGET_S} s (the held hover would leave the sensing window)"
  fi
  die "the UE started $((T_UE - T_SUB)) s after the subscription (budget ${BUDGET_S} s): the flight would leave the sensing window"
fi
say "UE pod ${UE_POD}, $((T_UE - T_SUB)) s after the subscription"
relay_start 1

# --- 4. the variant, in the hover ---------------------------------------------------------
SWITCH_MS="" CONSENT_MS="" CONSENT_UE="" RESTART_MS="" GATE1_MS="" GATE2_MS=""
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
    senf_restart_gated
    wait_for $((ROUTE_START_RUN + 30)) grep -q 'Simulated motion started' "${S}/ue.log" || die "the UE's motion never started" ;;
esac

# --- 5. the relocation, the settle, the pings, the gNBs' hint records ----------------------
RUN_S="$(d442s_run_s "${RUN_PATH}" "${VARIANT}")"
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
if [[ -n "${RESTART_MS}" ]]; then
  read -r -a restart_facts <<<"$(d442s_restart_facts "${RESTART_MS}" "${GATE1_MS}" "${GATE2_MS}")"
  facts+=("${restart_facts[@]}")
fi
[[ -n "${OFFSET}" ]] && facts+=("truth_offset_m=${OFFSET}")
facts+=("images=$(python3 -c 'import json, sys; print(json.dumps(dict(zip(("gnb", "gnb-east", "senf"), sys.argv[1:]))))' "${IMG_WEST}" "${IMG_EAST}" "${IMG_SENF}")")
[[ -n "${REVERT_PATCH_NAME}" ]] && facts+=("base_variant=${VARIANT:-none}" "revert_patch=${REVERT_PATCH_NAME}" "revert_patch_sha256=\"${REVERT_SHA}\"")
d442s_run_json "${SCORE_ARGS}" "${S}/deployed-gnb.yaml" "${S}/deployed-gnb-east.yaml" "${UE_UP_MS}" "${ARM_VARIANT}" "${facts[@]}" >"${S}/run.json" \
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
if [[ -n "${REVERT_PATCH_NAME}" ]]; then
  # The base arm must fail, on the reverted rule: a pass, another failure or an
  # unscorable run fails the arm.
  d442s_expected_fail "${ARM_VARIANT}" "${score_rc}" "${S}/score.txt" | tee "${S}/expect.txt"
  [[ "${PIPESTATUS[0]}" == 0 ]] || exit 1
  exit "${analyze_rc}"
fi
[[ "${score_rc}" == 0 ]] || exit "${score_rc}"
exit "${analyze_rc}"
