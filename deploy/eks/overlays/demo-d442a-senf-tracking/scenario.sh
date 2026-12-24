#!/usr/bin/env bash
# Acceptance run of demo d442a-senf-tracking, Act 1 (nextgsim#469 C8), called by
# k8s/demo-check.sh with NAMESPACE, DEMO_MODE, DEMO_VARIANT and OUT set.
#
#   k8s/demo-check.sh d442a-senf-tracking honest                       the story
#   DEMO_VARIANT=biased k8s/demo-check.sh d442a-senf-tracking honest   gnb-east biased
#   DEMO_VARIANT=overconfident k8s/demo-check.sh d442a-senf-tracking honest
#   DEMO_VARIANT=senf-restart k8s/demo-check.sh d442a-senf-tracking honest  senfd restarted mid-flight
#   k8s/demo-check.sh d442a-senf-tracking off                          no demo block
#   k8s/demo-check.sh d442a-senf-tracking per-sene      (static-selection, hold, one-of-one)
#                                                       senfd's own mode; the gNBs stay honest
#   DEMO_VARIANT=mode-switch k8s/demo-check.sh d442a-senf-tracking honest   senfd per-sene in a new pod
#   DEMO_VARIANT=no-senf ...       each gNB's sen2.senf_uri on an address with no SenF
#   DEMO_VARIANT=rls-revert ...    gNB images built with 442a-rls-handles.patch
#   DEMO_VARIANT=invalid-senf ...  senfd restarted on mode bogus: refused
#   DEMO_VARIANT=invalid-gnb ...   gnb-east set to bogus at run time, then started on it: refused
#
# nextgsim#469's closing arms (specs: the closing note §3, §9):
#   - per-sene, static-selection, hold, one-of-one: toggles.yaml pins both gNBs
#     honest, so DEMO_MODE reaches senfd alone; each scores as its arm.
#   - mode-switch: senf-restart's steps until senfd has run on past a confirmed
#     track; then life 1's log and SEN2 capture are saved, senf-config's mode
#     set to per-sene and the senf pod replaced (the config is a subPath
#     mount: a restarted container would read the old file). Scored as
#     mode-switch: one objectId honest, then two per-sene.
#   - no-senf, rls-revert: scored as the story, which must fail, and fail
#     naming d442a_expect's checks (rc 1; an unscorable run, rc 3, is a FAIL).
#     no-senf sets both gNBs' senf_uri before step 1, whose setups must then
#     fail. rls-revert runs only on gNB images whose reference says `revert`,
#     and no other arm runs on one (d442a_image_ok).
#   - invalid-senf, invalid-gnb: after step 1, the mode is set to bogus in the
#     ConfigMap and the pod replaced; the new pod must log the unknown mode and
#     never be Ready over REFUSAL_HOLD_S. invalid-gnb first sets bogus at run
#     time through nr-cli (refused, `show` still honest). No AF, no flight:
#     analyze.py judges refusal.json and the logs. The deploy is honest's, so
#     demo-check.sh's Available wait and mode proof hold (DEMO_MODE=bogus
#     could pass neither).
#   - the story (honest, no variant): after the scored logs are captured,
#     `isac-config disable` on gnb-east; analyze.py's east_withdrawn.
#
# One mode for every target (toggles.yaml): senfd's and the gNB's modes share
# only `honest`, so the run is honest or off. The gNB's biased and overconfident
# are run-time switches on gnb-east (`demo d442a-senf-tracking set mode=<m>`
# through nr-cli), so they come in as DEMO_VARIANT; so does senf-restart, which
# restarts senfd's container mid-flight (step 6).
#
# The verdict is nextgsim's scripts/demo/d442a_score.py, the compose check's
# own scorer (one scorer for the demo): the run directory is laid out as it
# reads one (D442A_RUN_FILES), and the arm is d442a_score_args's:
#   honest -> story, honest+biased -> biased, honest+overconfident ->
#   overconfident (d442a-check.sh switches those at run time too, after both
#   setups and before the UE), honest+senf-restart -> senf-restart, off -> off
#   --off-side both (the toggles take the demo block out of senfd's config and
#   both gNBs').
# D442A_SCORE names it (default ../nextgsim/scripts/demo/d442a_score.py beside
# nextgcore, or NEXTGSIM_DIR's); d442a_scorer_ok refuses, before anything
# runs, a scorer that predates C5b2c's validation-prediction line. analyze.py
# adds the checks only a k8s run has (the AF Job, the truth relay, the
# collection).
#
# The run (the base e2e has run first, with the route parked and no AF):
#   1. both arms: the two gNBs' CCA JWKs into the NRF's trust store
#      (d442a-cca-trusted), then each gNB's `SEN2 setup sene=<x>` (SEN2 is base
#      behaviour, #713: the off arm sets up too). A gNB whose
#      token request met an unknown key retries its whole setup on a 1 s..30 s
#      backoff with no cap (#469 S2), so nothing is restarted: the wait covers
#      the kubelet's ConfigMap sync (~60 s) and one backoff (<= 37.5 s);
#   2. the AF Job is unsuspended; its two `AF: SUBSCRIBED` lines (S-P, S-E)
#      open the 240 s sensing window. In both arms: Nsenf and senfd's NRF
#      registration are not demo-gated (senfd's "Demo gating", #2438), only the
#      demo's modes, its SEN2 capture and the assistance route are, so off is
#      the same run with those three absent;
#   3. the variant, if any, on gnb-east (read back with `show`);
#   4. the route is unparked (start_after_secs 86400 -> 20) and the UE restarted,
#      so the whole flight lies inside the window: the UE must start within
#      RESTART_BUDGET_S of the subscription (test-scenario.sh holds
#      RESTART_BUDGET_S + the hover + the flight + the capture tail + a margin
#      to the AF's --window-s). The old UE is stopped first, and the new one
#      starts once senfd has dropped the parked drone's track
#      (d442a_restart_ue, nextgcore#2617);
#   5. the truth relay (off too: the AF's assistance must meet a 404 there). The UE's sim_truth_log is in its own pod; the AF
#      reads a copy in its own (af.yaml). `kubectl exec ue -- tail -F` is piped
#      into `kubectl exec -i af -- cat >>`, in the background, its PID tracked
#      and killed on every exit. A dropped stream is restarted once from the
#      first line the AF's copy lacks (a partial last line cut first); a second
#      drop fails the run;
#   6. the flight (20 s hover, 90 s at 1 m/s) and the capture tail to 130 s;
#      the AF's end (its window), at most the window plus 60 s.
#      senf-restart, as d442a-check.sh's arm: once senfd has confirmed a
#      track (within TRACK_WAIT_S of `Simulated motion started`), it runs on
#      RESTART_AFTER_CONFIRM_S and then gets SIGTERM as PID 1
#      (d442a_senf_restart, the D442S overlay's mechanism). The container
#      restarts in the same pod, which keeps its emptyDir and so the SEN2
#      capture (appended): restartCount 1 and the container Ready again
#      within SENF_RESTART_WAIT_S, its time restart_ms in run.json. senfd keeps
#      no track and no SEN2 session across the restart, so each gNB's next
#      report meets 409 SETUP_REQUIRED and sets up again; it also keeps its
#      Nsenf subscriptions in memory, so the AF's assistance meets 404
#      SUBSCRIPTION_NOT_FOUND and the AF creates both again (nextgcore#2543;
#      analyze.py judges the new subscriptions, the scorer wants a
#      truth-associated track in each of senfd's lives);
#   7. the artefacts (the UE's truth, the AF's copy and its /out, senfd's SEN2
#      capture and /metrics, each gNB's deployed config and sen2-status, every
#      log, both of senfd's lives in senf.log, run.json), the AF released and
#      its Job deleted; then the scorer and analyze.py. The exit is the
#      scorer's when it fails (1, or 3: the run cannot be scored), else
#      analyze.py's.
#
# Everything goes through kubectl exec inside the namespace: no port-forward,
# nothing published, no ephemeral container. Sourced (test-scenario.sh), it
# defines its functions and constants and runs nothing.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

KEY=d442a-senf-tracking
# nextgsim's committed start_after_secs (config/demo-d442a/ue.yaml); the
# deployed one is 86400 (sim-configs.yaml). test-scenario.sh checks both.
ROUTE_START_SECS=20
PARKED_SECS=86400
# The capture runs to 130 s from the UE's start (plan §5): 20 s past the
# route's end (a 20 s hover and 90 s of flight).
CAPTURE_END_S=130
# The longest the UE restart may take, from the AF's subscription to the new
# UE's start, and the slack kept at the window's end.
RESTART_BUDGET_S=90
# The longest senfd may hold the parked drone's track once the old UE is gone:
# the gNB's scene keeps a source 3 s after its last Echo, senfd then deletes the
# track after its misses, or after 5 s without a hit. Part of the restart budget.
PARKED_TRACK_WAIT_S=20
# shellcheck disable=SC2034  # read by test-scenario.sh
WINDOW_MARGIN_S=10
# The AF's longest gap between two relayed truth points, and its wait for the
# window's end past the window itself. analyze.py holds the same gap
# (test-scenario.sh checks they agree).
# shellcheck disable=SC2034  # read by test-scenario.sh
TRUTH_GAP_MAX_MS=1500
AF_END_GRACE_S=60
# senf-restart (d442a-check.sh's arm): the wait for senfd's first confirmed
# track from the UE's motion, the time it runs on before its restart, and the
# wait for the restarted container (restartCount, then Ready).
TRACK_WAIT_S=60
RESTART_AFTER_CONFIRM_S=15
SENF_RESTART_WAIT_S=60
# mode-switch: senfd's mode in its new pod, and the wait for that pod's Ready.
SWITCH_MODE=per-sene
SENF_REPLACE_WAIT_S=180
# The refusal arms: the wait for the new pod's refusal line, and how long it
# must then stay not Ready.
REFUSAL_WAIT_S=180
REFUSAL_HOLD_S=30
# no-senf: an address with no SenF behind it. Nothing listens on the gNB's
# own loopback 7899, so each setup is refused at once (a ClusterIP port with
# no Service port may be dropped instead, and each attempt would time out).
NO_SENF_URI=http://127.0.0.1:7899
# no-senf: past the NRF's trust in the gNBs' keys, more than one setup
# backoff (<= 37.5 s), so the setups still failing are SenF-less, not the
# token's.
NO_SENF_SETTLE_S=40
# The story's withdraw: the wait for gnb-east's line, and the time its
# reports_sent must then stay still.
WITHDRAW_WAIT_S=30
WITHDRAW_QUIET_S=5
# rls-revert: the patch its gNB images carry, recorded by its sha256, and the
# part of the image tag that names it.
REVERT_TAG_PART=442a-rls-handles
REVERT_PATCH="${REVERT_PATCH:-${NEXTGSIM_DIR:-${HERE}/../../../../../nextgsim}/scripts/demo/reverts/442a-rls-handles.patch}"

# d442a_unpark <configmap json>: the nextgsim-configs ConfigMap with ue.yaml's
# one parked start_after_secs set back to ROUTE_START_SECS, on stdout. Fails
# unless exactly one line holds the parked value.
d442a_unpark() {
  python3 -c '
import json, re, sys
cm = json.load(open(sys.argv[1]))
ue, n = re.subn(r"(?m)^(\s*start_after_secs:)\s*" + sys.argv[3] + r"\b.*$",
                r"\g<1> " + sys.argv[2], cm["data"]["ue.yaml"])
assert n == 1, "the deployed route is not parked at %s (%d lines)" % (sys.argv[3], n)
cm["data"]["ue.yaml"] = ue
for k in ("resourceVersion", "uid", "creationTimestamp", "managedFields"):
    cm["metadata"].pop(k, None)
json.dump(cm, sys.stdout)' "$1" "${ROUTE_START_SECS}" "${PARKED_SECS}"
}

# d442a_route_s <ue.yaml>: "<hover s> <flight s>" of the route in a UE config.
d442a_route_s() {
  python3 -c '
import math, sys, yaml
u = yaml.safe_load(open(sys.argv[1]))
r, p = u["sim_route"], u["sim_position"]
pts = [(p["x"], p["y"], p["z"])] + [(w["x"], w["y"], w["z"]) for w in r["waypoints"]]
d = sum(math.dist(a, b) for a, b in zip(pts, pts[1:]))
print("%g %g" % (r["start_after_secs"], d / r["speed_mps"]))' "$1"
}

# d442a_af_window_s <af.yaml>: the AF Job's --window-s.
d442a_af_window_s() {
  sed -n 's/.*--window-s \([0-9][0-9]*\).*/\1/p' "$1" | head -1
}

# The scorer: nextgsim's, beside nextgcore unless D442A_SCORE or NEXTGSIM_DIR
# says otherwise.
D442A_SCORE="${D442A_SCORE:-${NEXTGSIM_DIR:-${HERE}/../../../../../nextgsim}/scripts/demo/d442a_score.py}"
# Every file the scorer reads from a run directory (d442a_score.py's Run),
# each written by step 7; test-scenario.sh holds the two lists equal.
# shellcheck disable=SC2034  # read by test-scenario.sh
D442A_RUN_FILES="senf.log gnb-west.log gnb-east.log ue.log af.log amf.log truth.jsonl af-notifies.jsonl af.jsonl sen2 metrics.prom run.json config"

# d442a_score_args <mode> <variant>: the scorer's arm for this run, as its
# arguments on stdout; fails on a run that has no arm.
d442a_score_args() {
  case "$1+$2" in
    honest+) echo "--arm story" ;;
    honest+biased) echo "--arm biased" ;;
    honest+overconfident) echo "--arm overconfident" ;;
    honest+senf-restart) echo "--arm senf-restart" ;;
    honest+mode-switch) echo "--arm mode-switch" ;;
    honest+no-senf | honest+rls-revert) echo "--arm story" ;;
    per-sene+ | static-selection+ | hold+ | one-of-one+) echo "--arm $1" ;;
    off+) echo "--arm off --off-side both" ;;
    *) return 1 ;;
  esac
}

# d442a_expect <mode> <variant>: the checks the scorer must fail on, one per
# line, for an arm whose story must fail; nothing for any other arm.
d442a_expect() {
  case "$1+$2" in
    honest+no-senf) printf '%s\n' 'no SEN2 setup sene=west' 'no SEN2 setup sene=east' ;;
    honest+rls-revert) printf '%s\n' 'first echo from RLS: no SEN2 report from sene=west' ;;
  esac
}

# d442a_expected_fail <scorer rc> <scorer output> <text>...: the scorer gave a
# verdict (rc 1) and failed on each text. rc 0 (the fault was not caught) and
# rc 3 (the run could not be scored) both fail.
d442a_expected_fail() {
  local rc="$1" out="$2" t; shift 2
  [[ "${rc}" == 1 ]] || { echo "the scorer exited ${rc}, want 1 (a FAIL verdict naming the fault)"; return 1; }
  for t in "$@"; do
    grep -qF -- "DEMO CHECK FAILED: ${t}" "${out}" || { echo "the scorer failed, but not on: ${t}"; return 1; }
  done
  echo "the scorer failed as the arm expects: $*"
}

# d442a_refusal <mode> <variant>: the app a refusal arm restarts on mode
# bogus (senf, gnb-east); nothing for any other arm.
d442a_refusal() {
  case "$1+$2" in
    honest+invalid-senf) echo senf ;;
    honest+invalid-gnb) echo gnb-east ;;
  esac
}

# d442a_image_ok <variant> <image>: rls-revert runs on a revert image, whose
# tag names the patch (REVERT_TAG_PART) and is never `latest`; no other arm
# runs on an image whose reference says `revert`.
d442a_image_ok() {
  if [[ "$1" == rls-revert ]]; then
    local ref="${2%%@*}" tag
    tag="${ref##*/}"; [[ "${tag}" == *:* ]] && tag="${tag##*:}" || tag=""
    [[ -n "${tag}" && "${tag}" != latest ]] || { echo "rls-revert needs a tagged revert gNB image, never latest, got ${2:-none}"; return 1; }
    [[ "${tag}" == *revert* && "${tag}" == *"${REVERT_TAG_PART}"* ]] \
      || { echo "rls-revert needs a gNB image tag naming the revert patch (${REVERT_TAG_PART}), got ${2:-none}"; return 1; }
  else
    [[ -n "$2" && "$2" != *revert* ]] || { echo "${1:-the story} must not run on gNB image ${2:-none}"; return 1; }
  fi
  echo "${1:-the story} runs on gNB image $2"
}

# d442a_record_image_deleted <run.json> <image> <how>: after the run, the
# revert image's deletion recorded in its run.json (the scenario cannot
# delete a registry image; the run's operator does, then records it here).
# Only an rls-revert run.json with that image among its gnb_images takes it.
d442a_record_image_deleted() {
  python3 -c '
import json, sys, time
p, image, how = sys.argv[1:]
r = json.load(open(p))
assert r.get("arm") == "story" and r.get("revert_patch_sha256"), "not an rls-revert run.json"
assert image in r.get("gnb_images", []), "%s is not among its gnb_images %s" % (image, r.get("gnb_images"))
r["revert_image_deleted"] = {"image": image, "how": how,
                             "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
json.dump(r, open(p + ".tmp", "w"), indent=1, sort_keys=True)' "$1" "$2" "$3" && mv "$1.tmp" "$1"
}

# d442a_listening <port> <file>: some socket in /proc/net/tcp{,6} text listens
# on the port (state 0A); prints the line.
d442a_listening() {
  python3 -c '
import sys
port = "%04X" % int(sys.argv[1])
hits = [l for l in open(sys.argv[2]).read().splitlines()
        if len(l.split()) > 3 and ":" in l.split()[1]
        and l.split()[1].rsplit(":", 1)[1].upper() == port and l.split()[3] == "0A"]
print("\n".join(hits))
sys.exit(0 if hits else 1)' "$1" "$2"
}

# d442a_port_free <pod> <container> <port>: nothing in the pod (one network
# namespace for its containers) listens on the port. 1 when something does or
# the socket tables cannot be read.
d442a_port_free() {
  local f="${S}/proc-net-$1.txt"
  "${K[@]}" exec "$1" -c "$2" -- sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' >"${f}" 2>/dev/null
  grep -q 'local_address' "${f}" || { echo "$1: cannot read /proc/net/tcp"; return 1; }
  if d442a_listening "$3" "${f}" >/dev/null; then echo "$1: something listens on ${3}"; return 1; fi
  echo "$1: nothing listens on $3"
}

# d442a_set_demo_mode <mode> <config file>: the config with the mode under its
# d442a-senf-tracking block set, on stdout. Fails unless the block exists once
# and holds exactly one mode line.
d442a_set_demo_mode() {
  python3 -c '
import re, sys
mode, key, lines = sys.argv[1], sys.argv[2], open(sys.argv[3]).read().splitlines(True)
heads = [i for i, l in enumerate(lines) if re.match(r"^\s+" + re.escape(key) + r":\s*$", l)]
assert len(heads) == 1, "%d %s blocks" % (len(heads), key)
h = heads[0]
indent = len(lines[h]) - len(lines[h].lstrip())
body = []
for j in range(h + 1, len(lines)):
    if lines[j].strip() and len(lines[j]) - len(lines[j].lstrip()) <= indent:
        break
    body.append(j)
modes = [j for j in body if re.match(r"^\s+mode:", lines[j])]
assert len(modes) == 1, "%d mode lines in the %s block" % (len(modes), key)
lines[modes[0]] = re.sub(r"(mode:)[ \t]*[^ \t\n#]*", r"\g<1> " + mode, lines[modes[0]], count=1)
sys.stdout.write("".join(lines))' "$1" "${KEY}" "$2"
}

# d442a_set_senf_uri <uri> <gNB config file>: the config with its one
# sen2.senf_uri line set to <uri>, on stdout.
d442a_set_senf_uri() {
  python3 -c '
import re, sys
s, n = re.subn(r"(?m)^(\s+senf_uri:)[ \t]*\S+[ \t]*$", r"\g<1> " + sys.argv[1], open(sys.argv[2]).read())
assert n == 1, "%d senf_uri lines" % n
sys.stdout.write(s)' "$1" "$2"
}

# d442a_cm_put <configmap json> <data key> <value file>: the ConfigMap with
# that key's value replaced, ready for kubectl replace, on stdout.
d442a_cm_put() {
  python3 -c '
import json, sys
cm = json.load(open(sys.argv[1]))
assert sys.argv[2] in cm.get("data", {}), "no %s in %s" % (sys.argv[2], cm["metadata"]["name"])
cm["data"][sys.argv[2]] = open(sys.argv[3]).read()
for k in ("resourceVersion", "uid", "creationTimestamp", "managedFields"):
    cm["metadata"].pop(k, None)
json.dump(cm, sys.stdout)' "$1" "$2" "$3"
}

# d442a_east_mode <variant>: the mode step 3 sets on gnb-east through nr-cli,
# on stdout; nothing for a variant that is not a gNB mode (none, senf-restart).
d442a_east_mode() {
  case "$1" in
    biased | overconfident) echo "$1" ;;
  esac
}

# d442a_scorer_ok <scorer>: it is there and reads C5b2c's validation lines and
# the off arm's sides; an older scorer would refuse every run.
d442a_scorer_ok() {
  [[ -f "$1" ]] || { echo "no scorer at $1 (nextgsim checked out beside nextgcore, or D442A_SCORE)"; return 1; }
  if ! grep -q 'SENF validation-prediction' "$1" || ! grep -q -- '--off-side' "$1"; then
    echo "$1 predates C5b2c's validation-prediction line or the off sides"; return 1
  fi
  grep -q '^TRUTH_GAP_MS' "$1" || { echo "$1 predates senfd's validation at the report's own time (nextgcore#2536)"; return 1; }
  grep -q 'def check_mode_switch' "$1" || { echo "$1 has no mode-switch arm (nextgsim#469's closing work)"; return 1; }
}

# d442a_score <mode> <variant> <run dir>: the scorer's verdict on the run.
d442a_score() {
  local args
  args="$(d442a_score_args "$1" "$2")" || { echo "no scorer arm for mode=$1 variant=${2:-none}"; return 2; }
  # shellcheck disable=SC2086  # the arguments are words
  python3 -I "${D442A_SCORE}" ${args} --dir "$3"
}

# d442a_run_json <scorer args> <west gnb.yaml> <east gnb.yaml> <ue_up_ms>
# [<key>=<JSON value>...]: the run's facts for the scorer, on stdout: the arm,
# sen2.seed, the UE's start, the host, and each gNB's deployed sim_position as
# `sim_positions` (the scorer's frame check compares each SEN2 setup's
# position with it); then the k8s facts given (senf_restart_count,
# restart_ms), each a JSON value, none of them one of those keys. Fails when a
# config has no whole-metre sim_position, or on a malformed fact.
d442a_run_json() {
  python3 -c '
import json, os, sys, yaml
args, west, east, ue_up = sys.argv[1:5]
cfg = {"west": yaml.safe_load(open(west)), "east": yaml.safe_load(open(east))}
pos = {}
for sene, c in cfg.items():
    p = c["sim_position"]
    pos[sene] = [p["x"], p["y"], p["z"]]
    assert all(isinstance(v, int) for v in pos[sene]), "gnb-%s sim_position %r" % (sene, p)
facts = {"arm": args.split()[1], "seed": cfg["west"]["sen2"].get("seed"), "ue_up_ms": int(ue_up),
         "sim_positions": pos, "cpus": os.cpu_count(),
         "loadavg": " ".join("%.2f" % x for x in os.getloadavg())}
for kv in sys.argv[5:]:
    k, eq, v = kv.partition("=")
    assert eq and k and k not in facts, "fact %r" % kv
    facts[k] = json.loads(v)
json.dump(facts, sys.stdout)' "$@"
}

# The relay's restart point: the AF copy's complete lines, a partial last line
# cut first (the AF reads complete lines only, and a restart from line n+1
# would otherwise glue two points together).
# shellcheck disable=SC2016  # expanded in the AF's shell, not here
D442A_AF_TRIM='f=/truth/truth.jsonl; [ -e "$f" ] || : > "$f"; n=$(($(wc -l < "$f"))); if [ -n "$(tail -c 1 "$f")" ]; then head -n "$n" "$f" > /tmp/truth.cut && cat /tmp/truth.cut > "$f"; fi; echo "$n"'

# The run's helpers, defined when sourced too (the D442S overlay's scenario.sh
# runs on them). They read the run's globals (K, S, TRUTH, UE_POD, AF_POD,
# RELAY_PID, RELAY_DROPS) only when called; die calls the sourcing script's
# capture.
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; echo "FAIL: $*" >>"${S}/scenario-fail.txt"; capture; exit 1; }
# wait_for <seconds> <command...>: poll until the command succeeds, watching
# the relay while it runs.
wait_for() {
  local t="$1"; shift
  local end=$(( $(date +%s) + t ))
  until "$@" >/dev/null 2>&1; do
    relay_watch
    [[ $(date +%s) -ge ${end} ]] && return 1
    sleep 2
  done
}
# The Running, not-terminating pod with this app.kubernetes.io/name.
pod_of() {
  "${K[@]}" get pods -l "app.kubernetes.io/name=$1" \
    -o jsonpath='{range .items[?(@.status.phase=="Running")]}{.metadata.name} {.metadata.deletionTimestamp}{"\n"}{end}' \
    2>/dev/null | awk 'NF == 1 { print $1; exit }'
}
logs_of() { "${K[@]}" logs "$1" -c "$2" --timestamps 2>/dev/null; }
# Through a file, never `logs | grep -q` (a SIGPIPE under pipefail).
# shellcheck disable=SC2329  # called through wait_for
grep_log() {
  local f="${S}/.grep_log.tmp"
  logs_of "$1" "$2" >"${f}"
  grep -qE -- "$3" "${f}"
  local rc=$?
  rm -f "${f}"
  return "${rc}"
}
# The current container's log with timestamps, the previous one's first when
# the container has restarted (senf-restart): one file, both lives.
logs_both_lives() {   # <pod> <container>
  local restarts
  restarts="$("${K[@]}" get pod "$1" -o "jsonpath={.status.containerStatuses[?(@.name==\"$2\")].restartCount}" 2>/dev/null)"
  [[ "${restarts:-0}" -gt 0 ]] && "${K[@]}" logs "$1" -c "$2" --previous --timestamps 2>/dev/null
  logs_of "$1" "$2"
}
# senf's container's restartCount in pod <pod>; empty when it cannot be read.
senf_restarts_of() {
  "${K[@]}" get pod "$1" -o 'jsonpath={.status.containerStatuses[?(@.name=="senf")].restartCount}' 2>/dev/null
}
# senf_ready_after <pod> <count>: senf's container has restarted <count> times
# and is Ready.
# shellcheck disable=SC2329  # called through wait_for
senf_ready_after() {
  local got
  got="$("${K[@]}" get pod "$1" -o 'jsonpath={range .status.containerStatuses[?(@.name=="senf")]}{.restartCount} {.ready}{end}' 2>/dev/null)"
  [[ "${got}" == "$2 true" ]]
}
# d442a_senf_restart: step 6's senf-restart. SIGTERM to senfd (PID 1, which
# ends on it), the container restarted by the kubelet in the same pod, and
# Ready again. Sets RESTART_MS (the harness's clock); reads SENF_POD. The exec
# may end with the container, so its status is not the outcome: the
# restartCount is.
d442a_senf_restart() {
  local before
  before="$(senf_restarts_of "${SENF_POD}")"
  [[ "${before}" =~ ^[0-9]+$ ]] || die "cannot read senf's restartCount in pod ${SENF_POD}"
  RESTART_MS="$(python3 -c 'import time; print(int(time.time() * 1000))')"
  "${K[@]}" exec "${SENF_POD}" -c senf -- sh -c 'kill -TERM 1' >/dev/null 2>&1
  wait_for "${SENF_RESTART_WAIT_S}" senf_ready_after "${SENF_POD}" "$((before + 1))" \
    || die "senf's container was not restarted once and Ready within ${SENF_RESTART_WAIT_S} s of SIGTERM (restartCount $(senf_restarts_of "${SENF_POD}"), was ${before})"
}
# pod_ready <pod> <container>: the container is Ready.
pod_ready() {
  [[ "$("${K[@]}" get pod "$1" -o "jsonpath={.status.containerStatuses[?(@.name==\"$2\")].ready}" 2>/dev/null)" == true ]]
}
# newest_pod <app> <old pod>: the app's newest pod other than <old> and not
# terminating, whatever its phase (a refused pod never runs for long).
newest_pod() {
  "${K[@]}" get pods -l "app.kubernetes.io/name=$1" --sort-by=.metadata.creationTimestamp \
    -o jsonpath='{range .items[*]}{.metadata.name} {.metadata.deletionTimestamp}{"\n"}{end}' 2>/dev/null \
    | awk -v old="$2" 'NF == 1 && $1 != old { p = $1 } END { if (p != "") print p }'
}
# shellcheck disable=SC2329  # called through wait_for
has_new_pod() { [[ -n "$(newest_pod "$1" "$2")" ]]; }
# shellcheck disable=SC2329  # called through wait_for
new_pod_ready() {   # <app> <old pod> <container>
  local p; p="$(newest_pod "$1" "$2")"
  [[ -n "${p}" ]] && pod_ready "${p}" "$3"
}
# Both lives' log through a file, a fixed string (a refused pod restarts).
# shellcheck disable=SC2329  # called through wait_for
grep_lives() {   # <pod> <container> <text>
  local f="${S}/.grep_lives.tmp"
  logs_both_lives "$1" "$2" >"${f}"
  grep -qF -- "$3" "${f}"
  local rc=$?
  rm -f "${f}"
  return "${rc}"
}
# d442a_cm_edit <configmap> <data key> <tag> <command...>: the key's value
# put through the command (given the value's file last) and written back; the
# before and after kept as ${S}/<tag>-*.
d442a_cm_edit() {
  local cm="$1" key="$2" tag="$3"; shift 3
  "${K[@]}" get configmap "${cm}" -o json >"${S}/${tag}-cm.json" || return 1
  python3 -c 'import json, sys; sys.stdout.write(json.load(open(sys.argv[1]))["data"][sys.argv[2]])' \
    "${S}/${tag}-cm.json" "${key}" >"${S}/${tag}-before.yaml" || return 1
  "$@" "${S}/${tag}-before.yaml" >"${S}/${tag}-after.yaml" || return 1
  d442a_cm_put "${S}/${tag}-cm.json" "${key}" "${S}/${tag}-after.yaml" >"${S}/${tag}-cm-after.json" || return 1
  "${K[@]}" replace -f "${S}/${tag}-cm-after.json" >/dev/null
}
# d442a_replace <app> <old pod>: the pod deleted and a new one made by its
# Deployment; RESTART_MS is the harness's clock at the delete.
d442a_replace() {
  RESTART_MS="$(python3 -c 'import time; print(int(time.time() * 1000))')"
  "${K[@]}" delete pod "$2" --wait=false >/dev/null || die "cannot delete $1's pod $2"
  wait_for 60 has_new_pod "$1" "$2" || die "no new $1 pod within 60 s of deleting $2"
}
# d442a_mode_switch: step 6's mode-switch. Life 1's log and SEN2 capture are
# saved (the new pod has a new emptyDir), senf-config's mode set to
# SWITCH_MODE, the pod replaced, and the new pod Ready and reading the edited
# file. Sets OLD_SENF_POD, SENF_POD (the new pod) and RESTART_MS.
d442a_mode_switch() {
  OLD_SENF_POD="${SENF_POD}"
  mkdir -p "${S}/sen2"
  logs_both_lives "${OLD_SENF_POD}" senf >"${S}/senf-life1.log"
  # Before the new pod's sen2.jsonl.1 and sen2.jsonl in the scorer's sorted read.
  "${K[@]}" exec "${OLD_SENF_POD}" -c senf -- sh -c 'cat /var/lib/nextgcore/sen2.jsonl.1 2>/dev/null' >"${S}/sen2/sen2-0a.jsonl"
  "${K[@]}" exec "${OLD_SENF_POD}" -c senf -- sh -c 'cat /var/lib/nextgcore/sen2.jsonl 2>/dev/null' >"${S}/sen2/sen2-0b.jsonl"
  [[ -s "${S}/sen2/sen2-0a.jsonl" ]] || rm -f "${S}/sen2/sen2-0a.jsonl"
  d442a_cm_edit senf-config senf.yaml mode-switch d442a_set_demo_mode "${SWITCH_MODE}" \
    || die "cannot set senf-config's mode to ${SWITCH_MODE}"
  d442a_replace senf "${OLD_SENF_POD}"
  wait_for "${SENF_REPLACE_WAIT_S}" new_pod_ready senf "${OLD_SENF_POD}" senf \
    || die "senf's new pod was not Ready within ${SENF_REPLACE_WAIT_S} s of deleting ${OLD_SENF_POD}"
  SENF_POD="$(newest_pod senf "${OLD_SENF_POD}")"
  "${K[@]}" exec "${SENF_POD}" -c senf -- cat /etc/nextgcore/senf.yaml >"${S}/senf-life2.yaml" 2>/dev/null
  cmp -s "${S}/senf-life2.yaml" "${S}/mode-switch-after.yaml" \
    || die "senf's new pod ${SENF_POD} does not read the edited senf.yaml (senf-life2.yaml)"
}
# d442a_set_refused: invalid-gnb's run-time half, as d442a-check.sh's switch
# arm: `set mode=bogus` through nr-cli is refused with the audit line, and
# `show` still says honest. gnb-east's log so far is kept (its pod is
# replaced next).
d442a_set_refused() {
  local node
  node="$("${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" --dump 2>/dev/null | head -1 | tr -d '\r')"
  [[ -n "${node}" ]] || die "nr-cli --dump lists no node in gnb-east"
  "${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" "${node}" --exec "demo ${KEY} set mode=bogus" >"${S}/set-bogus.txt" 2>&1
  wait_for 20 grep_log "${GNB_EAST}" gnb 'audit: rejected set mode="bogus" from nr-cli' \
    || say "no audit line for the refused set within 20 s (analyze.py decides)"
  "${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" "${node}" --exec "demo ${KEY} show" >"${S}/show-after-bogus.txt" 2>&1
  logs_of "${GNB_EAST}" gnb >"${S}/gnb-east-life1.log"
}
# d442a_refuse <app>: a refusal arm's step: the app's mode set to bogus in its
# ConfigMap and its pod replaced. The new pod must log the unknown mode and
# stay not Ready for REFUSAL_HOLD_S. Writes refused.log and refusal.json for
# analyze.py.
d442a_refuse() {
  local app="$1" cm key container old new ready=false n end
  case "${app}" in
    senf) cm=senf-config; key=senf.yaml; container=senf; old="${SENF_POD}" ;;
    gnb-east) cm=nextgsim-configs; key=gnb-east.yaml; container=gnb; old="${GNB_EAST}" ;;
    # The D442F overlay's (nextgsim#798).
    pcf) cm=nextgcore-configs; key=pcf.yaml; container=pcf; old="$(pod_of pcf)" ;;
    *) die "no refusal arm for ${app}" ;;
  esac
  d442a_cm_edit "${cm}" "${key}" "refuse-${app}" d442a_set_demo_mode bogus || die "cannot set ${app}'s mode to bogus in ${cm}"
  d442a_replace "${app}" "${old}"
  new="$(newest_pod "${app}" "${old}")"
  # The window: from the replacement until REFUSAL_HOLD_S past the refusal
  # line (REFUSAL_WAIT_S without one); Ready is sampled through all of it.
  local t0 refused_at="" window
  t0=$(date +%s); end=$(( t0 + REFUSAL_WAIT_S ))
  while :; do
    pod_ready "${new}" "${container}" && ready=true
    if [[ -z "${refused_at}" ]] && grep_lives "${new}" "${container}" "unknown mode \"bogus\" for demo \"${KEY}\""; then
      refused_at=$(date +%s); end=$(( refused_at + REFUSAL_HOLD_S ))
    fi
    [[ $(date +%s) -ge ${end} ]] && break
    sleep 2
  done
  window=$(( $(date +%s) - t0 ))
  [[ -n "${refused_at}" ]] || say "${app}'s new pod ${new} logged no refusal within ${REFUSAL_WAIT_S} s (analyze.py decides)"
  logs_both_lives "${new}" "${container}" >"${S}/refused.log"
  n="$("${K[@]}" get pod "${new}" -o "jsonpath={.status.containerStatuses[?(@.name==\"${container}\")].restartCount}" 2>/dev/null)"
  python3 -c '
import json, sys
app, old, new, ready, n, hold, window, after = sys.argv[1:]
print(json.dumps({"app": app, "old_pod": old, "new_pod": new, "mode": "bogus", "ready": ready == "true",
                  "restart_count": int(n) if n.isdigit() else None, "hold_s": int(hold),
                  "window_s": int(window), "refused_after_s": int(after) if after else None}))' \
    "${app}" "${old}" "${new}" "${ready}" "${n:-}" "${REFUSAL_HOLD_S}" "${window}" \
    "${refused_at:+$(( refused_at - t0 ))}" >"${S}/refusal.json"
  say "${app}: pod ${old} replaced by ${new} on mode bogus; Ready in the ${window} s window: ${ready}"
}
# d442a_restore <app> <tag>: the ConfigMap key d442a_cm_edit changed under
# <tag> put back, and the app's pod replaced and Ready on it. senfd is the
# only process with the d442a banner and nextg_demo_enabled series, and
# demo-check.sh reads both from the pods left after the scenario: mode-switch
# would leave senfd per-sene and invalid-senf a refused senfd. invalid-gnb is
# put back too, so no arm leaves a pod down.
d442a_restore() {
  local app="$1" tag="$2" cm key container old
  case "${app}" in
    senf) cm=senf-config; key=senf.yaml; container=senf ;;
    gnb) cm=nextgsim-configs; key=gnb.yaml; container=gnb ;;
    gnb-east) cm=nextgsim-configs; key=gnb-east.yaml; container=gnb ;;
    pcf) cm=nextgcore-configs; key=pcf.yaml; container=pcf ;;
    *) die "no restore for ${app}" ;;
  esac
  [[ -s "${S}/${tag}-before.yaml" ]] || die "no saved ${key} to restore (${tag}-before.yaml)"
  "${K[@]}" get configmap "${cm}" -o json >"${S}/${tag}-restore-cm.json" || die "cannot read ${cm} to restore it"
  d442a_cm_put "${S}/${tag}-restore-cm.json" "${key}" "${S}/${tag}-before.yaml" >"${S}/${tag}-restore-put.json" \
    || die "cannot put ${cm} ${key} back"
  "${K[@]}" replace -f "${S}/${tag}-restore-put.json" >/dev/null || die "cannot put ${cm} ${key} back"
  old="$(newest_pod "${app}" "")"
  [[ -n "${old}" ]] || die "no ${app} pod to replace on the restored ${key}"
  d442a_replace "${app}" "${old}"
  local t0 new back=false
  t0=$(date +%s)
  wait_for "${SENF_REPLACE_WAIT_S}" new_pod_ready "${app}" "${old}" "${container}" \
    || die "${app} was not Ready within ${SENF_REPLACE_WAIT_S} s of its restore"
  new="$(newest_pod "${app}" "${old}")"
  # The ConfigMap read back: the value the run started with.
  cm_key "${cm}" "${key}" >"${S}/${tag}-restored.yaml" 2>/dev/null
  cmp -s "${S}/${tag}-restored.yaml" "${S}/${tag}-before.yaml" && back=true
  python3 -c '
import json, sys
app, cm, key, old, new, after, back = sys.argv[1:]
print(json.dumps({"app": app, "configmap": cm, "key": key, "old_pod": old, "new_pod": new,
                  "ready": True, "ready_after_s": int(after), "config_restored": back == "true"}))' \
    "${app}" "${cm}" "${key}" "${old}" "${new}" "$(( $(date +%s) - t0 ))" "${back}" >>"${S}/restore.jsonl"
  [[ "${back}" == true ]] || die "${cm} ${key} does not read back as it was before the run"
  say "${app} restored: ${cm} ${key} put back, pod ${old} replaced by ${new}, Ready"
}
# d442a_withdraw: the story's `isac-config disable` on gnb-east, after the
# scored logs are captured: its log from then on, and its sen2-status twice,
# WITHDRAW_QUIET_S apart (WITHDRAWN, reports_sent still).
d442a_withdraw() {
  local node
  node="$("${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" --dump 2>/dev/null | head -1 | tr -d '\r')"
  [[ -n "${node}" ]] || { say "nr-cli --dump lists no node in gnb-east: no withdraw (analyze.py decides)"; return 0; }
  "${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" "${node}" --exec "isac-config disable" >"${S}/withdraw-cli.txt" 2>&1
  wait_for "${WITHDRAW_WAIT_S}" grep_log "${GNB_EAST}" gnb 'SEN2 withdrawn sene=east \(isac-config disable\)' \
    || say "gnb-east logged no withdraw within ${WITHDRAW_WAIT_S} s (analyze.py decides)"
  "${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" "${node}" --exec sen2-status >"${S}/withdraw-status-1.txt" 2>&1
  sleep "${WITHDRAW_QUIET_S}"
  "${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" "${node}" --exec sen2-status >"${S}/withdraw-status-2.txt" 2>&1
  logs_of "${GNB_EAST}" gnb >"${S}/withdraw-gnb-east.log"
}
cm_key() { "${K[@]}" get configmap "$1" -o "jsonpath={.data.${2//./\\.}}"; }
yq_get() {   # <file> <python expression on d>
  python3 -c 'import sys, yaml; d = yaml.safe_load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2"
}

relay_start() {   # <first line to send>
  ( "${K[@]}" exec "${UE_POD}" -c ue -- tail -n "+$1" -F "${TRUTH}" 2>>"${S}/relay.err" \
      | "${K[@]}" exec -i "${AF_POD}" -c af -- sh -c 'cat >> /truth/truth.jsonl' 2>>"${S}/relay.err" ) &
  RELAY_PID=$!
  echo "$(date -u +%FT%TZ) start from line $1 pid ${RELAY_PID}" >>"${S}/relay.txt"
}
relay_stop() {
  [[ -n "${RELAY_PID}" ]] || return 0
  pkill -P "${RELAY_PID}" 2>/dev/null
  kill "${RELAY_PID}" 2>/dev/null
  wait "${RELAY_PID}" 2>/dev/null
  echo "$(date -u +%FT%TZ) stopped (drops ${RELAY_DROPS})" >>"${S}/relay.txt"
  RELAY_PID=""
}
relay_watch() {
  [[ -n "${RELAY_PID}" ]] || return 0
  kill -0 "${RELAY_PID}" 2>/dev/null && return 0
  RELAY_DROPS=$((RELAY_DROPS + 1))
  RELAY_PID=""
  echo "$(date -u +%FT%TZ) dropped (${RELAY_DROPS})" >>"${S}/relay.txt"
  [[ ${RELAY_DROPS} -ge 2 ]] && die "the truth relay dropped twice (relay.txt, relay.err)"
  local n
  n="$("${K[@]}" exec "${AF_POD}" -c af -- sh -c "${D442A_AF_TRIM}" 2>/dev/null | tr -d '\r')"
  [[ "${n}" =~ ^[0-9]+$ ]] || die "the truth relay dropped and the AF's copy cannot be read"
  say "the truth relay dropped; restarting it from line $((n + 1))"
  relay_start $((n + 1))
}

# d442a_sen2_up [failed]: step 1 below, the gNBs' CCA keys into the NRF's
# trust store and both SEN2 setups, then senfd's NRF registration. Sets
# GNB_WEST, GNB_EAST, NRF_POD and SENF_POD; reads S's deployed-gnb*.yaml.
# With `failed` (no-senf), each gNB's setup must fail instead, and the run
# waits NO_SENF_SETTLE_S past the NRF's trust so no failure is the token's.
d442a_sen2_up() {
  GNB_WEST="$(pod_of gnb)"; GNB_EAST="$(pod_of gnb-east)"
  [[ -n "${GNB_WEST}" && -n "${GNB_EAST}" ]] || die "a gNB pod is missing (west '${GNB_WEST}', east '${GNB_EAST}')"
  # SEN2 is base behaviour (#713): the off arm's gNBs set up as well.
  from_file=()
  for g in west east; do
    pod="${GNB_WEST}"; cfg="${S}/deployed-gnb.yaml"
    [[ "${g}" == east ]] && { pod="${GNB_EAST}"; cfg="${S}/deployed-gnb-east.yaml"; }
    id="$(yq_get "${cfg}" 'd["sen2"]["nf_instance_id"]')" || die "no sen2.nf_instance_id for ${g}"
    dir="$(yq_get "${cfg}" 'd["sen2"]["cca_public_jwk_dir"]')" || die "no sen2.cca_public_jwk_dir for ${g}"
    wait_for 180 "${K[@]}" exec "${pod}" -c gnb -- test -s "${dir}/${id}.jwk" \
      || die "gNB ${g} published no CCA JWK at ${dir}/${id}.jwk within 180 s"
    "${K[@]}" exec "${pod}" -c gnb -- cat "${dir}/${id}.jwk" >"${S}/${id}.jwk" 2>/dev/null
    grep -q 'PRIVATE' "${S}/${id}.jwk" && die "gNB ${g}'s published JWK holds private material"
    from_file+=(--from-file="${id}.jwk=${S}/${id}.jwk")
    echo "${g} ${id}" >>"${S}/gnb-ids.txt"
  done
  "${K[@]}" create configmap d442a-cca-trusted "${from_file[@]}" --dry-run=client -o yaml \
    | "${K[@]}" replace -f - >/dev/null || die "cannot write the NRF's trust store d442a-cca-trusted"
  say "both gNBs' JWKs are in the NRF's trust store; waiting for the kubelet sync"
  NRF_POD="$(pod_of nrf)"
  while read -r g id; do
    wait_for 120 "${K[@]}" exec "${NRF_POD}" -c nrf -- test -s "/etc/nextgcore/cca-trusted/${id}.jwk" \
      || die "the NRF never saw gNB ${g}'s JWK (${id}.jwk) within 120 s"
  done <"${S}/gnb-ids.txt"
  # No restart: each gNB retries its setup (and its token) on its backoff.
  if [[ "${1:-}" == failed ]]; then
    sleep "${NO_SENF_SETTLE_S}"
    wait_for 120 grep_log "${GNB_WEST}" gnb 'SEN2 setup failed sene=west' || die "gNB west logged no failed SEN2 setup"
    wait_for 120 grep_log "${GNB_EAST}" gnb 'SEN2 setup failed sene=east' || die "gNB east logged no failed SEN2 setup"
  else
    wait_for 120 grep_log "${GNB_WEST}" gnb 'SEN2 setup sene=west' || die "gNB west never completed its SEN2 setup"
    wait_for 120 grep_log "${GNB_EAST}" gnb 'SEN2 setup sene=east' || die "gNB east never completed its SEN2 setup"
  fi
  SENF_POD="$(pod_of senf)"
  wait_for 60 grep_log "${SENF_POD}" senf 'SENF registered with NRF' || die "senfd never registered with the NRF"
}

# d442a_af_up: step 2 below, the AF Job unsuspended and both its subscriptions
# made. Sets AF_POD and T_SUB.
d442a_af_up() {
  "${K[@]}" patch job af --type=merge -p '{"spec":{"suspend":false}}' >/dev/null || die "cannot unsuspend the AF Job"
  wait_for 120 sh -c "[ -n \"\$(kubectl -n ${NAMESPACE} get pods -l app.kubernetes.io/name=af --field-selector=status.phase=Running -o name)\" ]" \
    || die "the AF pod never ran"
  AF_POD="$(pod_of af)"
  wait_for 90 grep_log "${AF_POD}" af 'AF: SUBSCRIBED sub=.* mode=periodic' || die "the AF's S-P Subscribe never succeeded"
  wait_for 30 grep_log "${AF_POD}" af 'AF: SUBSCRIBED sub=.* mode=event' || die "the AF's S-E Subscribe never succeeded"
  T_SUB="$(date +%s)"
  say "AF subscribed at $(date -u +%FT%TZ)"
}

# d442a_collect: step 7's AF and senfd artefacts (the relay stopped first): the
# UE's truth and the AF's copy, the AF's /out (released after), senfd's SEN2
# capture and /metrics. Sets SENF_POD.
d442a_collect() {
  relay_stop
  "${K[@]}" exec "${UE_POD}" -c ue -- cat "${TRUTH}" >"${S}/truth.jsonl" 2>/dev/null
  "${K[@]}" exec "${AF_POD}" -c af -- sh -c 'cat /truth/truth.jsonl 2>/dev/null' >"${S}/truth-af.jsonl"
  "${K[@]}" exec "${AF_POD}" -c af -- sh -c 'cat /out/af.jsonl 2>/dev/null' >"${S}/af.jsonl"
  "${K[@]}" exec "${AF_POD}" -c af -- sh -c 'cat /out/af-notifies.jsonl 2>/dev/null' >"${S}/af-notifies.jsonl"
  "${K[@]}" exec "${AF_POD}" -c af -- sh -c 'cat /out/exit 2>/dev/null' >"${S}/af-exit"
  "${K[@]}" exec "${AF_POD}" -c af -- touch /out/.collected >/dev/null 2>&1
  SENF_POD="$(pod_of senf)"
  mkdir -p "${S}/sen2" "${S}/config"
  if [[ -n "${SENF_POD}" ]]; then
    "${K[@]}" exec "${SENF_POD}" -c senf -- sh -c 'cat /var/lib/nextgcore/sen2.jsonl 2>/dev/null' >"${S}/sen2/sen2.jsonl"
    # The capture rotates to sen2.jsonl.1 (capture.rs, two files): the older half
    # as sen2-1.jsonl, which the scorer's sorted sen2/*.jsonl reads first.
    "${K[@]}" exec "${SENF_POD}" -c senf -- sh -c 'cat /var/lib/nextgcore/sen2.jsonl.1 2>/dev/null' >"${S}/sen2/sen2-1.jsonl"
    [[ -s "${S}/sen2/sen2-1.jsonl" ]] || rm -f "${S}/sen2/sen2-1.jsonl"
    # /metrics, from inside the pod; a failed scrape leaves no metrics.prom,
    # which the scorer reports as a harness error.
    if "${K[@]}" exec "${SENF_POD}" -c senf -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics >"${S}/metrics.prom.tmp" 2>/dev/null; then
      mv "${S}/metrics.prom.tmp" "${S}/metrics.prom"
    else
      rm -f "${S}/metrics.prom.tmp"; say "senf metrics: not scraped"
    fi
  fi
}

# d442a_open_tracks <senfd log>: the Object Ids confirmed and not lost, one per
# line (tracking.rs logs both events).
d442a_open_tracks() {
  sed -nE 's/.*track obj=([0-9]+) (confirmed|lost).*/\1 \2/p' "$1" \
    | awk '$2 == "confirmed" { o[$1] = 1 } $2 == "lost" { delete o[$1] } END { for (i in o) print i }' | sort -n
}
# d442a_parked_track_dropped: with the old UE gone, senfd holds no track of it.
# The first Object Ids found open are the ones waited for (PARKED_IDS): a false
# alarm's track that opens later is not the drone's. With none open, a track not
# confirmed yet may be the drone's, so senfd must hold no track at all
# (senf_tracker_tracks 0). The log is the current container's: a senfd that has
# restarted holds nothing from before. PARKED_WHY says what is still missing.
# shellcheck disable=SC2329  # called through wait_for
d442a_parked_track_dropped() {
  local log="${S}/parked-track-senf.log" open left held
  logs_of "${SENF_POD}" senf >"${log}" || { PARKED_WHY="the log of senfd's pod '${SENF_POD}' cannot be read"; return 1; }
  open="$(d442a_open_tracks "${log}")"
  [[ -n "${PARKED_IDS}" ]] || PARKED_IDS="${open}"
  if [[ -n "${PARKED_IDS}" ]]; then
    left="$(grep -xF -- "${PARKED_IDS}" <<<"${open}" | paste -sd, -)"
    PARKED_WHY="no 'track obj=<n> lost' for the open track obj=${left}"
    [[ -z "${left}" ]]; return
  fi
  held="$("${K[@]}" exec "${SENF_POD}" -c senf -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | sed -n 's/^senf_tracker_tracks //p')"
  PARKED_WHY="senfd holds ${held:-an unknown number of} unconfirmed track(s) (senf_tracker_tracks, want 0)"
  [[ "${held}" == 0 ]]
}
# d442a_restart_ue: the UE stopped, its pod gone, the parked drone's track
# dropped by senfd, then the UE started on the config now in nextgsim-configs.
# A new UE sensed at the same place while the old track lives would feed that
# track, and no new object would be confirmed (nextgcore#2617). Reads SENF_POD;
# sets UE_UP_MS and UE_UP_RFC (just before the new UE's start) and UE_POD.
d442a_restart_ue() {
  local pods gone_at
  "${K[@]}" scale deployment/ue --replicas=0 >/dev/null || die "cannot stop the parked UE"
  # `wait` fails when no pod is left to wait for.
  "${K[@]}" wait --for=delete pod -l app.kubernetes.io/name=ue --timeout=120s >/dev/null 2>&1 \
    || { pods="$("${K[@]}" get pods -l app.kubernetes.io/name=ue -o name)" && [[ -z "${pods}" ]]; } \
    || die "the parked UE's pod did not go away"
  gone_at="$(date +%s)"
  PARKED_IDS="" PARKED_WHY=""
  if ! wait_for "${PARKED_TRACK_WAIT_S}" d442a_parked_track_dropped; then
    # Do not leave the deployment without its UE.
    "${K[@]}" scale deployment/ue --replicas=1 >/dev/null
    die "senfd did not drop the parked drone's track within ${PARKED_TRACK_WAIT_S} s of the old UE's end: ${PARKED_WHY}"
  fi
  if [[ -n "${PARKED_IDS}" ]]; then
    say "senfd dropped the parked drone's track (obj=$(paste -sd, - <<<"${PARKED_IDS}")), seen $(( $(date +%s) - gone_at )) s after the old UE's end"
  else
    say "senfd holds no track: nothing of the parked drone to wait for"
  fi
  UE_UP_MS="$(python3 -c 'import time; print(int(time.time() * 1000))')"
  # shellcheck disable=SC2034  # read by the D442S scenario
  UE_UP_RFC="$(date -u +%FT%TZ)"
  "${K[@]}" scale deployment/ue --replicas=1 >/dev/null || die "cannot start the UE"
  "${K[@]}" rollout status deployment/ue --timeout=180s >/dev/null || die "UE rollout"
  wait_for 60 d442a_ue_pod || die "no restarted UE pod"
}
# shellcheck disable=SC2329  # called through wait_for
d442a_ue_pod() { UE_POD="$(pod_of ue)"; [[ -n "${UE_POD}" ]]; }

[[ "${BASH_SOURCE[0]}" == "${0}" ]] || return 0

: "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
VARIANT="${DEMO_VARIANT:-}"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
mkdir -p "${S}"
NR_CLI=/opt/d442a/nr-cli
RELAY_PID=""
RELAY_DROPS=0
RESTART_MS=""
UE_POD=""
AF_POD=""
trap 'relay_stop' EXIT

CAPTURED=false
capture() {
  [[ "${CAPTURED}" == true ]] && return
  CAPTURED=true
  relay_stop
  local p
  # Each file by name: test-scenario.sh finds every file the scorer reads here.
  # mode-switch: the replaced pod's life first (saved before its delete).
  p="$(pod_of senf)"
  [[ -n "${p}" ]] && { [[ -s "${S}/senf-life1.log" ]] && cat "${S}/senf-life1.log"; logs_both_lives "${p}" senf; } >"${S}/senf.log"
  p="$(pod_of nrf)"; [[ -n "${p}" ]] && logs_of "${p}" nrf >"${S}/nrf.log"
  p="$(pod_of amf)"; [[ -n "${p}" ]] && logs_of "${p}" amf >"${S}/amf.log"
  p="$(pod_of gnb)"; [[ -n "${p}" ]] && logs_of "${p}" gnb >"${S}/gnb-west.log"
  p="$(pod_of gnb-east)"; [[ -n "${p}" ]] && logs_of "${p}" gnb >"${S}/gnb-east.log"
  [[ -n "${UE_POD}" ]] || UE_POD="$(pod_of ue)"
  [[ -n "${UE_POD}" ]] && logs_of "${UE_POD}" ue >"${S}/ue.log"
  [[ -n "${AF_POD}" ]] && "${K[@]}" logs "${AF_POD}" -c af --timestamps >"${S}/af.log" 2>/dev/null
}

OLD_SENF_POD=""
REFUSAL="$(d442a_refusal "${DEMO_MODE}" "${VARIANT}")"
EXPECT=()
while IFS= read -r t; do EXPECT+=("${t}"); done < <(d442a_expect "${DEMO_MODE}" "${VARIANT}")
if [[ -n "${REFUSAL}" ]]; then
  SCORE_ARGS=""
  say "arm: mode=${DEMO_MODE} variant=${VARIANT}: ${REFUSAL} refuses mode bogus (no flight; analyze.py's verdict)"
else
  SCORE_ARGS="$(d442a_score_args "${DEMO_MODE}" "${VARIANT}")" \
    || { say "FAIL: no arm mode=${DEMO_MODE} variant=${VARIANT:-none}"; exit 1; }
  why="$(d442a_scorer_ok "${D442A_SCORE}")" || { say "FAIL: ${why}"; exit 1; }
  say "arm: mode=${DEMO_MODE} variant=${VARIANT:-none}, scored ${SCORE_ARGS} by ${D442A_SCORE}${EXPECT[0]:+, which must fail on: ${EXPECT[*]}}"
fi
# The gNB images: a revert image only for rls-revert (d442a_image_ok).
GNB_IMAGES=()
for app in gnb gnb-east; do
  img="$("${K[@]}" get pods -l "app.kubernetes.io/name=${app}" -o jsonpath='{.items[0].spec.containers[?(@.name=="gnb")].image}' 2>/dev/null)"
  why="$(d442a_image_ok "${VARIANT}" "${img}")" || { say "FAIL: ${app}: ${why}"; exit 1; }
  GNB_IMAGES+=("${img}")
done

# The deployed configs: each gNB's identity and JWK directory, the UE's truth log.
for k in gnb.yaml gnb-east.yaml ue.yaml; do cm_key nextgsim-configs "${k}" >"${S}/deployed-${k}" || die "cannot read nextgsim-configs ${k}"; done
TRUTH="$(yq_get "${S}/deployed-ue.yaml" 'd["sim_truth_log"]')" || die "no sim_truth_log in the deployed ue.yaml"

# no-senf: both gNBs on an address with no SenF, then restarted on it (their
# config is a subPath mount too). Their JWKs are published again by the new
# pods, before step 1 reads them.
if [[ "${VARIANT}" == no-senf ]]; then
  for app in gnb gnb-east; do
    d442a_cm_edit nextgsim-configs "${app}.yaml" "no-senf-${app}" d442a_set_senf_uri "${NO_SENF_URI}" \
      || die "cannot set ${app}'s sen2.senf_uri to ${NO_SENF_URI}"
    cm_key nextgsim-configs "${app}.yaml" >"${S}/deployed-${app}.yaml" || die "cannot read nextgsim-configs ${app}.yaml"
    old="$(pod_of "${app}")"
    [[ -n "${old}" ]] || die "no ${app} pod to restart"
    d442a_replace "${app}" "${old}"
    wait_for 180 new_pod_ready "${app}" "${old}" gnb || die "${app}'s new pod was not Ready within 180 s"
  done
  RESTART_MS=""
  say "both gNBs restarted with sen2.senf_uri ${NO_SENF_URI}"
  # The address must have nothing behind it: a listener on the gNB pod's own
  # loopback would make the arm test something else. Unprovable is rc 3 too.
  port="${NO_SENF_URI##*:}"; port="${port%%/*}"
  for app in gnb gnb-east; do
    why="$(d442a_port_free "$(pod_of "${app}")" gnb "${port}")" \
      || { say "FAIL (harness): ${why}; no-senf needs ${NO_SENF_URI} unanswered"; exit 3; }
    say "${why}"
  done
fi

# --- 1. the gNBs' CCA keys and their SEN2 setups ---------------------------------
if [[ "${VARIANT}" == no-senf ]]; then d442a_sen2_up failed; else d442a_sen2_up; fi

# The refusal arms end here: no AF, no flight.
if [[ -n "${REFUSAL}" ]]; then
  [[ "${REFUSAL}" == gnb-east ]] && d442a_set_refused
  d442a_refuse "${REFUSAL}"
  capture
  d442a_restore "${REFUSAL}" "refuse-${REFUSAL}"
  python3 "${HERE}/analyze.py" "${S}" "${DEMO_MODE}" "${VARIANT}" | tee "${S}/analyze.txt"
  analyze_rc="${PIPESTATUS[0]}"
  say "k8s checks rc ${analyze_rc} (the refusal arm ${VARIANT})"
  exit "${analyze_rc}"
fi

# --- 2. the AF -------------------------------------------------------------------
d442a_af_up

# --- 3. the variant ----------------------------------------------------------------
EAST_MODE="$(d442a_east_mode "${VARIANT}")"
if [[ -n "${EAST_MODE}" ]]; then
  node="$("${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" --dump 2>/dev/null | head -1 | tr -d '\r')"
  [[ -n "${node}" ]] || die "nr-cli --dump lists no node in gnb-east"
  "${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" "${node}" --exec "demo ${KEY} set mode=${VARIANT}" >"${S}/variant-set.txt" 2>&1 \
    || die "nr-cli could not set ${VARIANT} on gnb-east ($(tr '\n' ' ' <"${S}/variant-set.txt"))"
  "${K[@]}" exec "${GNB_EAST}" -c gnb -- "${NR_CLI}" "${node}" --exec "demo ${KEY} show" >"${S}/variant-show.txt" 2>&1
  grep -q "${VARIANT}" "${S}/variant-show.txt" || die "gnb-east does not show mode ${VARIANT} ($(tr '\n' ' ' <"${S}/variant-show.txt"))"
  say "gnb-east set to ${VARIANT}"
fi

# --- 4. unpark the route, restart the UE -----------------------------------------------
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
say "UE pod ${UE_POD}, $((T_UE - T_SUB)) s after the subscription"

# --- 5. the truth relay ------------------------------------------------------------------
relay_start 1

# --- 6. the flight, and the AF's end ------------------------------------------------------
wait_for 60 grep_log "${UE_POD}" ue 'Simulated motion started' || say "no 'Simulated motion started' yet (analyze.py decides)"
if [[ "${VARIANT}" == senf-restart || "${VARIANT}" == mode-switch ]]; then
  wait_for "${TRACK_WAIT_S}" grep_log "${SENF_POD}" senf 'track obj=[^ ]+ confirmed' \
    || die "senfd confirmed no track within ${TRACK_WAIT_S} s: no track for the ${VARIANT} to lose"
  end=$(( $(date +%s) + RESTART_AFTER_CONFIRM_S ))
  while [[ $(date +%s) -lt ${end} ]]; do relay_watch; sleep 1; done
  if [[ "${VARIANT}" == senf-restart ]]; then
    d442a_senf_restart
    say "senfd restarted in pod ${SENF_POD}, $(( RESTART_MS / 1000 - T_UE )) s after the UE's start"
  else
    d442a_mode_switch
    say "senfd's pod replaced (${OLD_SENF_POD} -> ${SENF_POD}) on mode ${SWITCH_MODE}, $(( RESTART_MS / 1000 - T_UE )) s after the UE's start"
  fi
fi
END_AT=$(( T_UE + CAPTURE_END_S ))
while [[ $(date +%s) -lt ${END_AT} ]]; do relay_watch; sleep 2; done
say "the capture window (${CAPTURE_END_S} s from the UE's start) is over"
WINDOW_S="$(d442a_af_window_s "${HERE}/af.yaml")"
left=$(( T_SUB + WINDOW_S + AF_END_GRACE_S - $(date +%s) ))
[[ ${left} -lt 1 ]] && left=1
wait_for "${left}" "${K[@]}" exec "${AF_POD}" -c af -- test -s /out/exit || say "the AF had not ended by its window plus ${AF_END_GRACE_S} s (analyze.py decides)"

# --- 7. artefacts, release, verdict -----------------------------------------------------
d442a_collect
cp "${S}/deployed-gnb.yaml" "${S}/config/gnb-west.yaml"
cp "${S}/deployed-gnb-east.yaml" "${S}/config/gnb-east.yaml"
restarts="$(senf_restarts_of "$(pod_of senf)")"
facts=("senf_restart_count=${restarts:-null}")
[[ -n "${RESTART_MS}" ]] && facts+=("restart_ms=${RESTART_MS}")
[[ -n "${OLD_SENF_POD}" ]] && facts+=("senf_pods=$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${OLD_SENF_POD}" "${SENF_POD}")")
facts+=("gnb_images=$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${GNB_IMAGES[@]}")")
if [[ "${VARIANT}" == rls-revert ]]; then
  sha="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${REVERT_PATCH}" 2>/dev/null)"
  facts+=("revert_patch_sha256=\"${sha:-unknown}\"")
  # d442a_record_image_deleted fills it in once the image is deleted.
  facts+=("revert_image_deleted=null")
fi
d442a_run_json "${SCORE_ARGS}" "${S}/deployed-gnb.yaml" "${S}/deployed-gnb-east.yaml" "${UE_UP_MS}" "${facts[@]}" >"${S}/run.json" \
  || { rm -f "${S}/run.json"; say "run.json not written: the scorer falls back to the UE's log and its own gNB positions"; }
for g in west east; do
  pod="${GNB_WEST}"; [[ "${g}" == east ]] && pod="${GNB_EAST}"
  node="$("${K[@]}" exec "${pod}" -c gnb -- "${NR_CLI}" --dump 2>/dev/null | head -1 | tr -d '\r')"
  [[ -n "${node}" ]] && "${K[@]}" exec "${pod}" -c gnb -- "${NR_CLI}" "${node}" --exec sen2-status >"${S}/sen2-status-${g}.txt" 2>&1
done
echo "relay_drops ${RELAY_DROPS}" >>"${S}/scenario-times.txt"
capture
# The story's withdraw: after the scored logs, so it changes nothing scored.
[[ "${DEMO_MODE}+${VARIANT}" == honest+ ]] && d442a_withdraw
# mode-switch: senfd back on honest for demo-check.sh's banner and series;
# no-senf: both gNBs back on senfd. No arm leaves the pair changed.
[[ "${VARIANT}" == mode-switch ]] && d442a_restore senf mode-switch
if [[ "${VARIANT}" == no-senf ]]; then
  d442a_restore gnb no-senf-gnb
  d442a_restore gnb-east no-senf-gnb-east
fi
wait_for 60 sh -c "[ -z \"\$(kubectl -n ${NAMESPACE} get pods -l app.kubernetes.io/name=af --field-selector=status.phase=Running -o name)\" ]" \
  || say "the AF pod is still running after its release"
"${K[@]}" delete job af --wait=false >/dev/null 2>&1
d442a_score "${DEMO_MODE}" "${VARIANT}" "${S}" >"${S}/score.txt" 2>&1
score_rc=$?
cat "${S}/score.txt"
[[ -f "${S}/phases.txt" ]] && cat "${S}/phases.txt"
python3 "${HERE}/analyze.py" "${S}" "${DEMO_MODE}" "${VARIANT:-none}" | tee "${S}/analyze.txt"
analyze_rc="${PIPESTATUS[0]}"
say "scorer rc ${score_rc} (${SCORE_ARGS}), k8s checks rc ${analyze_rc}"
if [[ ${#EXPECT[@]} -gt 0 ]]; then
  # The story must fail, on the arm's checks: a pass, or an unscorable run, fails the arm.
  d442a_expected_fail "${score_rc}" "${S}/score.txt" "${EXPECT[@]}" | tee "${S}/expect.txt"
  [[ "${PIPESTATUS[0]}" == 0 ]] || exit 1
  exit "${analyze_rc}"
fi
[[ "${score_rc}" == 0 ]] || exit "${score_rc}"
exit "${analyze_rc}"
