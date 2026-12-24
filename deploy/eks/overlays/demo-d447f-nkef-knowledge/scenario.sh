#!/usr/bin/env bash
# The acceptance run of demo d447f-nkef-knowledge (nextgsim#491), called by
# k8s/demo-check.sh after the base e2e, with NAMESPACE, DEMO_KEY, DEMO_MODE,
# DEMO_VARIANT, OUT and KUBECONFIG set.
#
# It drives the demo and leaves a run directory OUT/d447f in layout d447f-run/1;
# nextgsim's scripts/demo/d447f_score.py judges it (nextgsim checked out beside
# nextgcore, or NEXTGSIM_DIR, or D447F_SCORE). Nothing here decides whether the
# demo works, except that a step which cannot be done ends the run as a FAIL.
#
# Mode on:
#   1. the walk is unparked, and both gNBs and the UE start anew, so that each
#      history has one UE that comes once and leaves once;
#   2. gnb-west answers one nkef-query, which reads the AMF's location;
#   3. two ping bursts, both before the walk starts;
#   4. the UE walks from x 35 to x 85 and is handed over to gnb-east;
#   5. the BSF loses its egress (bsf-no-egress.yaml, deleted on every exit), so
#      that the NRF suspends it. Whether the policy is enforced is probed from the BSF's pod;
#   6. agent-a and agent-b read the sources, each query written to queries.tsv
#      before it is sent and never sent again;
#   7. the state is read, and scored.
# Mode legacy: 1, 4, what is refused, then gnb-west is set to `on`.
# Mode off: 1, 4, and every command of the demo is refused.
#
# DEMO_VARIANT=revert-budget, revert-history or revert-release-gate (mode on, a
# gNB image with nextgsim's scripts/demo/reverts/447f-<name>.patch): the run
# passes only if the scorer fails the check made for that revert.
#
# Everything is read with kubectl exec and kubectl logs: no port is opened.
# Sourcing this file defines its functions and runs nothing.
D447F_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
D447F_LAYOUT="d447f-run/1"
D447F_SCORE="${D447F_SCORE:-${NEXTGSIM_DIR:-${D447F_HERE}/../../../../../nextgsim}/scripts/demo/d447f_score.py}"
D447F_KEY=d447f-nkef-knowledge
D447F_PARKED_SECS=86400
D447F_WALK_SECS=20      # 50 m at 2.5 m/s
# Time from the UE's start to its walk. Mode on needs room for both bursts.
D447F_START_ON=150
D447F_START_OTHER=60

# d447f_scorer_ok SCORER: it is there and reads this layout.
d447f_scorer_ok() {
  [[ -f "$1" ]] || { echo "no scorer at $1 (nextgsim checked out beside nextgcore, NEXTGSIM_DIR or D447F_SCORE)"; return 1; }
  grep -qF "LAYOUT = \"${D447F_LAYOUT}\"" "$1" || { echo "$1 does not read run layout ${D447F_LAYOUT}"; return 1; }
}

# d447f_expected VARIANT: the check that must fail under it, or nothing.
d447f_expected() {
  case "$1" in
    "") ;;
    revert-budget) echo budget ;;
    revert-history) echo level-history ;;
    revert-release-gate) echo after-release ;;
    *) return 1 ;;
  esac
}

# d447f_verdict RC EXPECTED SCOREJSON: whether the run passes. Without a revert
# the scorer must pass; under one, the named check must be among those it failed.
d447f_verdict() {
  if [[ -z "$2" ]]; then [[ "$1" == 0 ]]; return; fi
  [[ "$1" == 1 ]] && python3 -I -c '
import json, sys
sys.exit(sys.argv[2] not in json.load(open(sys.argv[1]))["failed"])' "$3" "$2" 2>/dev/null
}

# d447f_unpark CONFIGMAP.json SECS: the ConfigMap with ue.yaml's one parked
# start_after_secs set to SECS.
d447f_unpark() {
  python3 -I -c '
import json, re, sys
cm = json.load(open(sys.argv[1]))
ue, n = re.subn(r"(?m)^(\s*start_after_secs:)\s*" + sys.argv[3] + r"\s*$", r"\g<1> " + sys.argv[2], cm["data"]["ue.yaml"])
if n != 1:
    sys.exit("the walk is not parked at %s (%d lines)" % (sys.argv[3], n))
cm["data"]["ue.yaml"] = ue
for k in ("resourceVersion", "uid", "creationTimestamp", "managedFields"):
    cm["metadata"].pop(k, None)
json.dump(cm, sys.stdout)' "$1" "$2" "${D447F_PARKED_SECS}"
}

# d447f_times LEVELS UES: the times nkef-at is asked for, one line "BURST BEFORE":
# the middle of the first burst, and 5 s before the last UE left. Fails when
# the changes hold no such times.
d447f_times() {
  python3 -I -c '
import re, sys
from datetime import datetime, timedelta
def changes(path):
    return [(m[1], m[2], datetime.strptime(m[3], "%Y-%m-%dT%H:%M:%S.%fZ"))
            for m in re.finditer(r"(\S+)->(\S+) at=(\S+)", open(path).read())]
show = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
levels, ues = changes(sys.argv[1]), changes(sys.argv[2])
up = next(i for i, c in enumerate(levels) if c[0] == "Low")
left = [t for old, new, t in ues if new == "0" and old != "none"]
print(show(levels[up][2] + (levels[up + 1][2] - levels[up][2]) / 2), show(left[-1] - timedelta(seconds=5)))' "$1" "$2" 2>/dev/null
}

# d447f_levels FILE: how many level changes a reply lists.
d447f_levels() { grep -cE '^change seq=.* kind=level ' "$1" 2>/dev/null || true; }

# d447f_enforced BEFORE AFTER: from whether the BSF reached the NRF (yes or no)
# before and under the policy. Not reached before proves nothing.
d447f_enforced() {
  case "$1:$2" in yes:no) echo true ;; yes:yes) echo false ;; *) echo null ;; esac
}

# d447f_bsf_id BUNDLE: the BSF's nfInstanceId in an nkef-query answer.
d447f_bsf_id() {
  grep -E 'nfType=BSF( |$)' "$1" 2>/dev/null | head -1 | grep -oE 'nfInstanceId=[0-9a-f-]+' | head -1 | cut -d= -f2
}

# The policy of bsf-no-egress.yaml. The project of an OpenShift deploy outlives
# the run, and its teardown knows only the deploy's objects, so the scenario
# deletes the policy itself.
D447F_POLICY="bsf-no-egress"
# d447f_no_policy: fails, and says why, if the policy is there or cannot be read.
d447f_no_policy() {
  local found
  found="$(kubectl -n "${NAMESPACE}" get networkpolicy "${D447F_POLICY}" --ignore-not-found -o name)" \
    || { echo "cannot read whether NetworkPolicy ${D447F_POLICY} is in ${NAMESPACE}"; return 1; }
  [[ -z "${found}" ]] || {
    echo "NetworkPolicy ${D447F_POLICY} of an earlier run is still in ${NAMESPACE}, so the BSF has no egress; delete it first"
    return 1
  }
}
# d447f_drop_policy: the EXIT trap. Exits with the run's status, or 1 if that was
# 0 and the policy could not be deleted. A second signal does not stop it.
# shellcheck disable=SC2329  # reached through the trap
d447f_drop_policy() {
  local rc=$? try
  trap - EXIT
  trap '' INT TERM HUP
  for try in 1 2 3; do
    kubectl -n "${NAMESPACE}" delete networkpolicy "${D447F_POLICY}" --ignore-not-found --timeout=60s && exit "${rc}"
    echo "[d447f] NetworkPolicy ${D447F_POLICY} was not deleted (attempt ${try} of 3)"
    sleep 2
  done
  echo "[d447f] FAIL: NetworkPolicy ${D447F_POLICY} is still in ${NAMESPACE}: the BSF of every later deploy there has no egress until it is deleted"
  [[ "${rc}" -ne 0 ]] || rc=1
  exit "${rc}"
}

d447f_main() {
  set -uo pipefail
  : "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
  local K=(kubectl -n "${NAMESPACE}") D="${OUT}/d447f" VARIANT="${DEMO_VARIANT:-}"
  local why expected start west east ue tun target node_west node_east t_ue rc n bsf hb before after subs0 subs1 times end
  mkdir -p "${D}" || return 2
  say() { echo "[d447f] $*"; }
  die() { say "FAIL: $*"; exit 1; }

  case "${DEMO_MODE}" in on | legacy | off) ;; *) die "unknown mode ${DEMO_MODE}" ;; esac
  expected="$(d447f_expected "${VARIANT}")" || die "unknown variant ${VARIANT}"
  [[ -z "${VARIANT}" || "${DEMO_MODE}" == on ]] || die "variant ${VARIANT} runs with mode on"
  why="$(d447f_scorer_ok "${D447F_SCORE}")" || die "${why}"
  why="$(d447f_no_policy)" || die "${why}"

  # wait_for SECS CMD...: until CMD holds.
  wait_for() {
    local until=$(($(date +%s) + $1)); shift
    until "$@"; do [[ $(date +%s) -lt ${until} ]] || return 1; sleep 1; done
  }
  pod_of() { "${K[@]}" get pods -l "app.kubernetes.io/name=$1" --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null; }
  # cli SIDE FILE COMMAND: one nr-cli reply, standard error included. kubectl's
  # own line about the exit code is not part of it.
  cli() {
    local pod="${west}" node="${node_west}"
    [[ "$1" == east ]] && pod="${east}" node="${node_east}"
    "${K[@]}" exec "${pod}" -c gnb -- nr-cli "${node}" -e "$3" 2>&1 \
      | grep -v '^command terminated with exit code' >"${D}/$2"
  }
  node_of() { "${K[@]}" exec "$1" -c gnb -- nr-cli --dump 2>/dev/null | grep -m1 -i gnb | tr -d '\r'; }
  save_log() { "${K[@]}" logs "$1" -c "$2" --tail=-1 --timestamps >"${D}/$3" 2>&1; }

  # --- 1. unpark the walk; fresh gNBs, then a fresh UE ---------------------------
  start="${D447F_START_OTHER}"; [[ "${DEMO_MODE}" == on ]] && start="${D447F_START_ON}"
  "${K[@]}" get configmap nextgsim-configs -o json >"${D}/configs.json" || die "cannot read nextgsim-configs"
  d447f_unpark "${D}/configs.json" "${start}" >"${D}/configs-unparked.json" || die "cannot unpark the walk"
  "${K[@]}" replace -f "${D}/configs-unparked.json" >/dev/null || die "cannot replace nextgsim-configs"
  "${K[@]}" scale deployment/ue --replicas=0 >/dev/null || die "cannot stop the UE"
  "${K[@]}" wait --for=delete pod -l app.kubernetes.io/name=ue --timeout=120s >/dev/null 2>&1 || die "the UE did not stop"
  "${K[@]}" rollout restart deployment/gnb deployment/gnb-east >/dev/null || die "cannot restart the gNBs"
  for n in gnb gnb-east; do
    "${K[@]}" rollout status "deployment/${n}" --timeout=300s >/dev/null || die "${n} did not come back"
    wait_for 120 one_pod "${n}" || die "${n} does not have one pod"
  done
  west="$(pod_of gnb)"; east="$(pod_of gnb-east)"
  wait_for 120 logged "${west}" gnb 'Received NG Setup Response' || die "gnb-west has no NG setup"
  wait_for 120 logged "${east}" gnb 'Received NG Setup Response' || die "gnb-east has no NG setup"
  node_west="$(node_of "${west}")"; node_east="$(node_of "${east}")"
  [[ -n "${node_west}" && -n "${node_east}" ]] || die "nr-cli --dump lists no node"
  # The UE looks the gNBs up once, at its start: not before DNS has the new pods.
  wait_for 90 resolves gnb "${west}" || say "gnb does not resolve to ${west} alone"
  wait_for 90 resolves gnb-east "${east}" || say "gnb-east does not resolve to ${east} alone"
  "${K[@]}" scale deployment/ue --replicas=1 >/dev/null || die "cannot start the UE"
  "${K[@]}" rollout status deployment/ue --timeout=180s >/dev/null || die "the UE did not start"
  ue="$(pod_of ue)"; [[ -n "${ue}" ]] || die "no UE pod"
  t_ue="$("${K[@]}" get pod "${ue}" -o json | python3 -I -c '
import json, sys
from datetime import datetime, timezone
s = [c for c in json.load(sys.stdin)["status"]["containerStatuses"] if c["name"] == "ue"][0]["state"]["running"]["startedAt"]
print(int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()))')" || die "no start time of the UE"
  wait_for 60 has_tun || die "the UE has no PDU session"
  target="${E2E_INCLUSTER_TARGET:-$("${K[@]}" get pods -l app.kubernetes.io/name=upf -o jsonpath='{.items[0].status.hostIP}' 2>/dev/null)}"
  target="${target%%[, ]*}"
  [[ -n "${target}" ]] || die "no in-cluster ping target"
  say "UE ${ue} up on ${tun}, walking ${start} s after its start"

  # --- 2, 3. the first query, the bursts -------------------------------------------
  if [[ "${DEMO_MODE}" == on ]]; then
    wait_for 30 bsf_known || die "NKEF knows no BSF"
    bsf="$(d447f_bsf_id "${D}/query.txt")"
    # The first level, before the load.
    wait_for 20 levels_are 1 || say "gnb-west tells $(d447f_levels "${D}/changes-level.txt") levels, not 1"
    for n in 1 2; do
      "${K[@]}" exec "${ue}" -c ue -- ping -D -I "${tun}" -i 0.01 -s 1200 -c 800 "${target}" >"${D}/ping-burst-${n}.txt" 2>&1
      wait_for 15 levels_are $((1 + 2 * n)) || say "after burst ${n}: $(d447f_levels "${D}/changes-level.txt") levels"
    done
    [[ $(date +%s) -lt $((t_ue + start - 5)) ]] || die "the bursts ran into the walk"
  fi

  # --- 4. the walk and the handover ---------------------------------------------------
  end=$((t_ue + start + D447F_WALK_SECS + 5 - $(date +%s)))
  [[ ${end} -gt 0 ]] && sleep "${end}"
  wait_for 60 logged "${west}" gnb 'UE Context Release Command:' || say "gnb-west got no UE Context Release Command"
  if [[ "${DEMO_MODE}" == on ]]; then
    wait_for 15 logged "${west}" gnb 'NKEF amf-location trigger=post-ho ' || say "no reading after the handover"
    wait_for 15 logged "${east}" gnb 'NKEF amf-location trigger=arrival ' || say "no reading at the arrival"
  fi
  "${K[@]}" exec "${ue}" -c ue -- ping -I "${tun}" -i 0.2 -c 20 "${target}" >"${D}/ping-after.txt" 2>&1

  case "${DEMO_MODE}" in
  on)
    # --- 5. the BSF goes silent --------------------------------------------------------
    "${K[@]}" exec deploy/amf -c amf -- curl -s --max-time 5 --http2 --cacert /etc/nextgcore/certs/ca.crt \
      "https://nrf:7777/nnrf-nfm/v1/nf-instances/${bsf}" >"${D}/nrf-bsf.json" 2>/dev/null
    hb="$(grep -oE '"heartBeatTimer" *: *[0-9]+' "${D}/nrf-bsf.json" | grep -oE '[0-9]+$')"
    [[ -n "${hb}" ]] || die "the NRF names no heartBeatTimer for the BSF ${bsf}"
    before="$(bsf_reaches_nrf)"
    # Before the apply: one that is cut short may still have created it.
    trap d447f_drop_policy EXIT
    trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
    "${K[@]}" apply -f "${D447F_HERE}/bsf-no-egress.yaml" >/dev/null || die "cannot apply NetworkPolicy bsf-no-egress"
    # The NRF suspends within 2 heartbeats, NKEF polls every 5 s.
    wait_for $((2 * hb + 35)) nf_changes 2 || say "the history of the BSF has no expiry"
    after="$(bsf_reaches_nrf)"
    say "the BSF reached the NRF before the policy: ${before}, under it: ${after}"

    # --- 6. the sources --------------------------------------------------------------------
    : >"${D}/queries.tsv"
    n=0
    # ask_q CONSUMER CLASS SOURCE BUDGET EXPECT
    ask_q() {
      n=$((n + 1))
      local file; file="$(printf 'q%02d.txt' "${n}")"
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "${file}" >>"${D}/queries.tsv"
      cli west "${file}" "nkef-retrieve --consumer $1 --source $3 --budget $4"
    }
    subs0="$(amf_subs)"
    cli west usage-start.txt nkef-usage
    for source in nrf-profiles ran-load network-changes handover-boundary; do
      for budget in 64 256 1024; do ask_q agent-a internal "${source}" "${budget}" ok; done
    done
    ask_q agent-a internal ran-load 3 small
    ask_q agent-b external ran-load 64 ok
    ask_q agent-b external network-changes 256 ok
    ask_q agent-b external nrf-profiles 256 restriction
    ask_q agent-b external handover-boundary 256 restriction
    ask_q agent-c external ran-load 64 unknown-consumer
    ask_q agent-a internal weather 64 unknown-source
    cli west usage-end.txt nkef-usage
    subs1="$(amf_subs)"

    # --- 7. the state ---------------------------------------------------------------------------
    cli west changes-ues.txt "nkef-changes --entity cell-16 --kind membership"
    cli west changes-external.txt "nkef-changes --as external"
    cli west sources.txt nkef-sources
    # Without such times the history is not what it should be, and the scorer
    # says so; it still needs the files.
    times="$(d447f_times "${D}/changes-level.txt" "${D}/changes-ues.txt")" || times="-0s -0s"
    cli west at-burst.txt "nkef-at cell-16 --t ${times% *}"
    cli west at-before.txt "nkef-at cell-16 --t ${times#* }"
    cli west at-after.txt "nkef-at cell-16 --t -0s"
    save_log deploy/nrf nrf nrf.log
    ;;
  legacy)
    cli west at-now.txt "nkef-at cell-16 --t -0s"
    cli west retrieve.txt "nkef-retrieve --consumer agent-a --source ran-load --budget 256"
    ;;
  off)
    : >"${D}/refused.txt"
    for n in nkef-changes nkef-sources nkef-usage nkef-boundary nkef-bins; do
      cli west one.txt "${n}"; cat "${D}/one.txt" >>"${D}/refused.txt"
    done
    ;;
  esac
  for n in west east; do
    cli "${n}" "boundary-${n}.txt" nkef-boundary
    cli "${n}" "bins-${n}.txt" nkef-bins
    cli "${n}" "status-${n}.txt" nkef-status
  done
  cli west changes-level.txt "nkef-changes --entity cell-16 --kind level"
  if [[ "${DEMO_MODE}" == legacy ]]; then
    cli west set-on.txt "demo ${D447F_KEY} set mode=on"
    cli west sources-on.txt nkef-sources
  fi
  save_log "${west}" gnb gnb-west.log
  save_log "${east}" gnb gnb-east.log

  python3 -I -c '
import json, sys
layout, arm, bsf, enforced, before, after = sys.argv[1:]
run = {"layout": layout, "arm": arm}
if arm == "on":
    run.update(bsf=bsf, policy_enforced=json.loads(enforced), amf_subs_before=int(before), amf_subs_after=int(after))
print(json.dumps(run))' "${D447F_LAYOUT}" "${DEMO_MODE}" "${bsf:-}" "$(d447f_enforced "${before:-no}" "${after:-no}")" \
    "${subs0:-0}" "${subs1:-0}" >"${D}/run.json" || die "cannot write run.json"

  python3 -I "${D447F_SCORE}" --arm "${DEMO_MODE}" --dir "${D}" | tee "${D}/verdict.txt"
  rc=${PIPESTATUS[0]}
  if d447f_verdict "${rc}" "${expected}" "${D}/score.json"; then
    say "PASS${expected:+: under ${VARIANT} the check ${expected} fails, as it must}"
    return 0
  fi
  if [[ -n "${expected}" ]]; then
    say "FAIL: under ${VARIANT} the check ${expected} must fail (scorer rc ${rc})"
  else
    say "FAIL: scorer rc ${rc}"
  fi
  return 1
}

# Steps of d447f_main that wait_for polls; they read its variables.
# shellcheck disable=SC2154
one_pod() { [[ "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" --no-headers 2>/dev/null | wc -l)" -eq 1 ]]; }
# logged POD CONTAINER ERE
logged() { "${K[@]}" logs "$1" -c "$2" --tail=-1 2>/dev/null | grep -E -- "$3" >/dev/null; }
has_tun() {
  tun="$("${K[@]}" exec "${ue}" -c ue -- sh -c \
    "ip -4 -o addr show | awk '\$2 ~ /^uesimtun/ { print \$2; exit }'" 2>/dev/null)"
  [[ -n "${tun}" ]]
}
# Whether the headless Service $1 resolves to the address of pod $2.
resolves() {
  local ip
  ip="$("${K[@]}" get pod "$2" -o jsonpath='{.status.podIP}' 2>/dev/null)"
  [[ -n "${ip}" ]] && "${K[@]}" exec deploy/amf -c amf -- getent ahostsv4 "$1.${NAMESPACE}.svc.cluster.local" 2>/dev/null \
    | awk -v ip="${ip}" '$1 != ip { other = 1 } { n++ } END { exit !(n && !other) }'
}
bsf_known() { cli west query.txt "nkef-query bsf instance"; [[ -n "$(d447f_bsf_id "${D}/query.txt")" ]]; }
levels_are() {
  cli west changes-level.txt "nkef-changes --entity cell-16 --kind level"
  [[ "$(d447f_levels "${D}/changes-level.txt")" -eq "$1" ]]
}
nf_changes() {
  cli west changes-nf.txt "nkef-changes --entity nf-${bsf}"
  [[ "$(grep -c '^change ' "${D}/changes-nf.txt")" -ge "$1" ]]
}
amf_subs() { "${K[@]}" logs deploy/amf -c amf --tail=-1 2>/dev/null | grep -c 'Event subscription created'; }
# Whether a request from the BSF's pod gets an answer of the NRF, any answer.
bsf_reaches_nrf() {
  local code
  code="$("${K[@]}" exec deploy/bsf -c bsf -- curl -s -o /dev/null -w '%{http_code}' --max-time 5 --http2 \
    --cacert /etc/nextgcore/certs/ca.crt https://nrf:7777/nnrf-nfm/v1/nf-instances 2>/dev/null)"
  if [[ "${code}" =~ ^[1-5][0-9][0-9]$ ]]; then echo yes; else echo no; fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  d447f_main
  exit $?
fi
