#!/usr/bin/env bash
# D446B seeded acceptance run on k8s (nextgsim#484), called by k8s/demo-check.sh
# with NAMESPACE, DEMO_KEY, DEMO_MODE, DEMO_VARIANT and OUT set, after the
# deploy and the base e2e.
#
# The k8s arm of nextgsim's scripts/demo/d446b-check.sh: the same steps and the
# same verdict (nextgsim scripts/demo/d446b-verdict.sh, sourced), on the files
# that check writes, collected with kubectl. Then analyze.py's k8s-only checks
# on the same directory.
#
# Arms (the verdict's kinds):
#   mode arbitrated                       arbitrated
#   mode no-agents                        no-agents
#   mode off                              off (no demo block anywhere)
#   mode no-agents + runtime-switch       runtime-switch: an uncapped run, then
#                                         nr-cli `set mode=arbitrated`, a capped run
#   mode no-agents + invalid              invalid: the deployed gnb.yaml's mode is
#                                         set to bogus and the gNB restarted; it
#                                         must refuse to start, naming the mode
# The invalid arm cannot be deployed with mode bogus: demo-check.sh runs this
# script only when every Deployment became Available, and that gNB never does.
# The revert arms are compose-only (nextgsim's d446b-reverts.sh).
#
# Steps, as d446b-check.sh's:
#   1. the UE's PDU session (the base e2e already pinged through it), the TUN
#      and iperf-dn listening on 10.45.0.1:5201 (60 s);
#   2. a 5-ping uplink burst, which makes the UE a served UE;
#   3. per arm: the 201 within D446B_TIMEOUT and smfd's install within 60 s,
#      then one iperf3 run (-u -R, D446B_RATE, 20 s) between two scrapes of
#      upfd's /metrics, then the hold to 30 s after the 201 (a late second
#      create is counted); no-agents and off wait 30 s instead of the 201;
#   4. the logs, nr-cli's `agent-audit --json` and `demo metrics`, the pods,
#      the Services, the deployed configs and the images;
#   5. d446b_verdict DIR KIND, then analyze.py DIR KIND.
# Exit: the verdict's status when it fails, else analyze.py's; 3 when the run
# cannot be scored (no verdict that knows D446B_DEMO_GNB, a pod missing).
#
# Evidence, in ${OUT}/d446b-<kind>/ (the verdict's layout with D446B_DEMO_GNB=gnb):
#   gnb.log ue.log pcf.log smf.log upf.log   `kubectl logs`, no --timestamps (the
#                                            verdict compares the NFs' own stamps)
#   iperf-dn.log                             the sidecar's log
#   ss.txt ss<sfx>.txt                       iperf-dn's `ss -ltnu`
#   iperf<sfx>.json iperf<sfx>.err           the UE's iperf3 -J
#   upf-metrics<sfx>-{before,after}.prom     upfd's /metrics around each run
#   ping-burst<sfx>.txt                      the uplink burst
#   demo-metrics.prom agent-audit.json       nr-cli in the gNB
#   nr-cli.status                            `ok`, or why nr-cli is not in the gNB
#   set.txt                                  runtime-switch: nr-cli's answer
#   config/gnb.yaml config/smf.yaml          the deployed ConfigMap values
#   pods-before.json pods-after.json         `kubectl get pods -o json`
#   services.json                            `kubectl get services -o json`
#   images.txt                               D446B_IMAGES (build-images.sh's), then
#                                            `<pod> <container> <image> <imageID>`
#   run.json                                 the run's parameters (evidence only)
#   chain.txt verdict.txt                    d446b_verdict
#   analyze.txt                              analyze.py
#
# Environment:
#   NEXTGSIM_DIR    nextgsim checkout (default: ../nextgsim beside nextgcore)
#   D446B_RATE      iperf3 -b (default 20M, as compose)
#   D446B_TIMEOUT   seconds to wait for the 201 after the burst (default 180)
#   D446B_IMAGES    build-images.sh's images.txt (optional; analyze.py then
#                   holds the pods to it)
#   D446B_RATE_TOL, D446B_XCHECK_TOL   passed to the verdict
# D446B_MBR_BPS and D446B_UE_IP are read from the deployed gnb.yaml, never
# defaulted: fair-1's mar_bw_dl and policy_authorization.ue_ipv4.
# Nothing is port-forwarded; everything is read with kubectl logs/exec.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIM_DIR="${NEXTGSIM_DIR:-${HERE}/../../../../../nextgsim}"
D446B_KEY_NAME=d446b-agent-mbr

# d446b_kind MODE VARIANT: the verdict's kind for a demo-check arm, or nothing.
d446b_kind() {
  case "$1/$2" in
    arbitrated/|no-agents/|off/) printf '%s\n' "$1" ;;
    no-agents/runtime-switch|no-agents/invalid) printf '%s\n' "$2" ;;
    *) return 1 ;;
  esac
}
# d446b_bps "1 Mbps": the rate in bit/s (nextgsim's BitRate units), or nothing.
d446b_bps() {
  awk -v s="$1" 'BEGIN {
    if (match(s, /^[0-9]+( [KMGT]?bps)$/) == 0) exit 1
    split(s, p, " "); m = 1
    if (p[2] == "Kbps") m = 1e3; else if (p[2] == "Mbps") m = 1e6
    else if (p[2] == "Gbps") m = 1e9; else if (p[2] == "Tbps") m = 1e12
    printf "%.0f\n", p[1] * m }'
}
# d446b_cfg GNB_YAML: `<ue_ipv4> <fair-1 mar_bw_dl>` from the deployed gnb.yaml.
d446b_cfg() {
  python3 -c '
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
fair = [a for a in d.get("agents") or [] if a.get("id") == "fair-1"]
if len(fair) != 1 or "mar_bw_dl" not in fair[0]:
    sys.exit("gnb.yaml: no single fair-1 agent with mar_bw_dl")
print(d["policy_authorization"]["ue_ipv4"], fair[0]["mar_bw_dl"])' "$1"
}
# d446b_set_mode CM_JSON MODE: the nextgsim-configs ConfigMap JSON with
# gnb.yaml's demo.d446b-agent-mbr.mode set to MODE (the invalid arm).
d446b_set_mode() {
  python3 -c '
import json, sys, yaml
cm = json.load(open(sys.argv[1]))
g = yaml.safe_load(cm["data"]["gnb.yaml"])
block = (g.get("demo") or {}).get(sys.argv[3])
if not isinstance(block, dict) or "mode" not in block:
    sys.exit("gnb.yaml has no demo." + sys.argv[3] + ".mode to change")
block["mode"] = sys.argv[2]
cm["data"]["gnb.yaml"] = yaml.safe_dump(g, sort_keys=False)
for k in ("resourceVersion", "uid", "creationTimestamp", "managedFields"):
    cm["metadata"].pop(k, None)
json.dump(cm, sys.stdout)' "$1" "$2" "${D446B_KEY_NAME}"
}

# Sourced by test-scenario.sh for the functions above; run, the steps below.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

KIND="$(d446b_kind "${DEMO_MODE:-}" "${DEMO_VARIANT:-}")" || {
  echo "[scenario] no D446B arm for mode '${DEMO_MODE:-}' variant '${DEMO_VARIANT:-}' (runtime-switch and invalid run on no-agents)"
  exit 2
}
RATE="${D446B_RATE:-20M}"
case "${RATE}" in *[!0-9KMG]*|'') echo "[scenario] D446B_RATE '${RATE}' is not an iperf3 -b rate such as 20M"; exit 2 ;; esac
TIMEOUT_S="${D446B_TIMEOUT:-180}"
[[ "${TIMEOUT_S}" =~ ^[0-9]+$ ]] || { echo "[scenario] D446B_TIMEOUT must be seconds"; exit 2; }
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/d446b-${KIND}"
mkdir -p "${S}/config"

say() { printf '[scenario] %s\n' "$*"; }
cannot() { say "cannot score: $*"; echo "cannot score: $*" >>"${S}/scenario-fail.txt"; exit 3; }

# The verdict, the fixtures' formats and D446B_DEMO_GNB are S484-3b's.
for f in lib.sh d446b-verdict.sh; do
  [[ -f "${SIM_DIR}/scripts/demo/${f}" ]] || cannot "no ${SIM_DIR}/scripts/demo/${f} (set NEXTGSIM_DIR)"
done
grep -q 'D446B_DEMO_GNB' "${SIM_DIR}/scripts/demo/d446b-verdict.sh" \
  || cannot "nextgsim's d446b-verdict.sh predates D446B_DEMO_GNB (S484-3b, main e530ba55 or later); this run would score gnb-east.log"
# shellcheck source=/dev/null
source "${SIM_DIR}/scripts/demo/lib.sh"
# shellcheck source=/dev/null
source "${SIM_DIR}/scripts/demo/d446b-verdict.sh"
export D446B_DEMO_GNB=gnb

# The newest pod of an app (a restarted gNB's replacement, crash-looping or not).
newest_pod() {
  "${K[@]}" get pods -l "app.kubernetes.io/name=$1" --sort-by=.metadata.creationTimestamp \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | tail -1
}
# Through a file, never `logs | grep -q` (a SIGPIPE under pipefail).
grep_log() {   # POD CONTAINER ERE
  local f="${S}/.grep_log.tmp" rc
  "${K[@]}" logs "$1" -c "$2" >"${f}" 2>/dev/null
  grep -qE -- "$3" "${f}"; rc=$?
  rm -f "${f}"
  return "${rc}"
}
wait_log() {   # POD CONTAINER ERE SECONDS: soft, as compose's wait_soft
  local end=$(( $(date +%s) + $4 ))
  until grep_log "$1" "$2" "$3"; do
    if [[ $(date +%s) -ge ${end} ]]; then say "no /$3/ from $1/$2 within $4 s"; return 1; fi
    sleep 2
  done
}
cm_key() { "${K[@]}" get configmap "$1" -o "jsonpath={.data.${2//./\\.}}"; }

GNB="$(newest_pod gnb)"; UE="$(newest_pod ue)"; UPF="$(newest_pod upf)"
SMF="$(newest_pod smf)"; PCF="$(newest_pod pcf)"
for p in gnb:GNB ue:UE upf:UPF smf:SMF pcf:PCF; do
  v="${p#*:}"; [[ -n "${!v}" ]] || cannot "no ${p%%:*} pod in ${NAMESPACE}"
done
"${K[@]}" get pods -o json >"${S}/pods-before.json"
cm_key nextgsim-configs gnb.yaml >"${S}/config/gnb.yaml" || cannot "cannot read nextgsim-configs gnb.yaml"
cm_key nextgcore-configs smf.yaml >"${S}/config/smf.yaml" || cannot "cannot read nextgcore-configs smf.yaml"
read -r UE_IPV4 MBR_TEXT_A MBR_TEXT_B < <(d446b_cfg "${S}/config/gnb.yaml") \
  || cannot "the deployed gnb.yaml has no ue_ipv4 or fair-1 mar_bw_dl"
D446B_MBR_BPS="$(d446b_bps "${MBR_TEXT_A} ${MBR_TEXT_B}")" || cannot "fair-1's mar_bw_dl '${MBR_TEXT_A} ${MBR_TEXT_B}' is not a bit rate"
export D446B_MBR_BPS D446B_UE_IP="${UE_IPV4}"
say "arm ${KIND}: UE ${D446B_UE_IP}, fair-1 MBR ${D446B_MBR_BPS} bps, rate ${RATE}"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# nr-cli in the gNB, streamed from the UE image (the gNB image ships nr-gnb
# only and may have no tar for `kubectl cp`).
cli_ready=false
gnb_cli_install() {
  if "${K[@]}" exec "${UE}" -c ue -- cat /usr/local/bin/nr-cli \
      | "${K[@]}" exec -i "${GNB}" -c gnb -- sh -c 'cat >/tmp/nr-cli && chmod 755 /tmp/nr-cli && test -s /tmp/nr-cli'; then
    cli_ready=true; echo ok >"${S}/nr-cli.status"
  else
    echo "failed: nr-cli could not be streamed from ${UE} into ${GNB}:/tmp/nr-cli" >"${S}/nr-cli.status"
    say "$(cat "${S}/nr-cli.status")"
  fi
}
cli_gnb() {   # FILE COMMAND...
  local out="$1"; shift
  [[ "${cli_ready}" == true ]] || { echo "(no nr-cli in the gNB: $(cat "${S}/nr-cli.status"))" >"${out}"; return 0; }
  local node
  node="$("${K[@]}" exec "${GNB}" -c gnb -- /tmp/nr-cli --dump 2>/dev/null | head -1 | tr -d '\r')"
  "${K[@]}" exec "${GNB}" -c gnb -- /tmp/nr-cli "${node}" -e "$*" >"${out}" 2>&1 || true
}

capture() {
  "${K[@]}" logs "${UE}" -c ue >"${S}/ue.log" 2>&1
  "${K[@]}" logs "${PCF}" -c pcf >"${S}/pcf.log" 2>&1
  "${K[@]}" logs "${SMF}" -c smf >"${S}/smf.log" 2>&1
  "${K[@]}" logs "${UPF}" -c upf >"${S}/upf.log" 2>&1
  "${K[@]}" logs "${UPF}" -c iperf-dn >"${S}/iperf-dn.log" 2>&1
  "${K[@]}" get pods -o json >"${S}/pods-after.json"
  "${K[@]}" get services -o json >"${S}/services.json"
  { [[ -n "${D446B_IMAGES:-}" && -f "${D446B_IMAGES}" ]] && cat "${D446B_IMAGES}"
    python3 -c '
import json, sys
for p in json.load(open(sys.argv[1]))["items"]:
    for c in p.get("status", {}).get("containerStatuses") or []:
        print(p["metadata"]["name"], c["name"], c.get("image", ""), c.get("imageID", ""))' "${S}/pods-after.json"
  } >"${S}/images.txt"
}

finish() {   # score and exit
  local v_rc=0 a_rc=0
  python3 - "${S}/run.json" "${KIND}" "${DEMO_MODE}" "${DEMO_VARIANT:-}" "${RATE}" "${D446B_UE_IP}" \
    "${D446B_MBR_BPS}" "${STARTED}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${S}/pods-after.json" "${GNB}" <<'PY'
import json, sys
path, kind, mode, variant, rate, ue_ip, mbr, started, ended, pods, gnb = sys.argv[1:12]
nodes = {}
for p in json.load(open(pods))["items"]:
    app = p["metadata"].get("labels", {}).get("app.kubernetes.io/name")
    if app in ("smf", "upf", "gnb", "ue"):
        nodes[app] = p["spec"].get("nodeName", "")
json.dump({"kind": kind, "mode": mode, "variant": variant, "rate": rate, "ue_ip": ue_ip,
           "mbr_bps": int(mbr), "started": started, "ended": ended, "gnb_pod": gnb,
           "nodes": nodes}, open(path, "w"), indent=1)
PY
  d446b_verdict "${S}" "${KIND}" || v_rc=$?
  python3 "${HERE}/analyze.py" "${S}" "${KIND}" | tee "${S}/analyze.txt"
  a_rc="${PIPESTATUS[0]}"
  say "verdict rc ${v_rc}, k8s checks rc ${a_rc} (evidence in ${S})"
  [[ "${v_rc}" == 0 ]] || exit "${v_rc}"
  exit "${a_rc}"
}

# --- invalid: bogus mode, restart the gNB, read its refusal ---------------------
if [[ "${KIND}" == invalid ]]; then
  "${K[@]}" get configmap nextgsim-configs -o json >"${S}/nextgsim-configs.json" || cannot "cannot read nextgsim-configs"
  d446b_set_mode "${S}/nextgsim-configs.json" bogus >"${S}/nextgsim-configs-bogus.json" || cannot "cannot set mode bogus"
  "${K[@]}" replace -f "${S}/nextgsim-configs-bogus.json" >/dev/null || cannot "cannot replace nextgsim-configs"
  cm_key nextgsim-configs gnb.yaml >"${S}/config/gnb.yaml"
  # gnb.log must be the restarted pod's: the pod running before the restart
  # logged the no-agents banner, which the gate fails ("never announced a demo
  # mode"). Until the replacement exists, newest_pod still names that pod.
  OLD_GNB="${GNB}"
  "${K[@]}" rollout restart deployment/gnb >/dev/null || cannot "cannot restart the gNB"
  refusal='unknown mode "bogus" for demo'
  end=$(( $(date +%s) + 120 ))
  : >"${S}/gnb.log"
  while [[ $(date +%s) -lt ${end} ]]; do
    sleep 3
    GNB="$(newest_pod gnb)"
    [[ -n "${GNB}" && "${GNB}" != "${OLD_GNB}" ]] || continue
    # The refusal is in the current attempt until it exits, then in --previous.
    "${K[@]}" logs "${GNB}" -c gnb >"${S}/gnb.log" 2>/dev/null
    grep -qF -- "${refusal}" "${S}/gnb.log" && break
    "${K[@]}" logs "${GNB}" -c gnb --previous >"${S}/gnb.log" 2>/dev/null
    grep -qF -- "${refusal}" "${S}/gnb.log" && break
  done
  [[ "${GNB}" != "${OLD_GNB}" ]] || { say "no gNB pod replaced ${OLD_GNB} within 120 s"; : >"${S}/gnb.log"; }
  echo "skipped: the invalid arm's gNB does not run" >"${S}/nr-cli.status"
  capture
  finish
fi

# --- 1. the session, the TUN and the listener -----------------------------------
gnb_cli_install
wait_log "${UE}" ue 'PDU Session [0-9]+ established with IP' 120
TUN="$("${K[@]}" exec "${UE}" -c ue -- ip -o -4 addr show 2>/dev/null | awk '$2 ~ /^uesimtun/ { print $2; exit }')"
[[ -n "${TUN}" ]] || say "no uesimtun interface with an IPv4 address in ${UE}"
for _ in $(seq 60); do
  "${K[@]}" exec "${UPF}" -c iperf-dn -- ss -ltnu >"${S}/ss.txt" 2>&1
  grep -qE '[[:space:]]10\.45\.0\.1:5201[[:space:]]' "${S}/ss.txt" && break
  sleep 1
done

scrape() {
  local ip
  ip="$("${K[@]}" get pod "${UPF}" -o jsonpath='{.status.podIP}')"
  "${K[@]}" exec "${UPF}" -c upf -- sh -c \
    "curl -s --max-time 5 http://${ip}:9090/metrics || curl -s --max-time 5 http://127.0.0.1:9090/metrics" >"$1" 2>&1
}
burst() {
  "${K[@]}" exec "${UE}" -c ue -- ping -I "${TUN:-uesimtun0}" -c 5 -i 0.2 -W 2 10.45.0.1 >"${S}/ping-burst$1.txt" 2>&1
}
run_iperf() {   # SUFFIX
  "${K[@]}" exec "${UPF}" -c iperf-dn -- ss -ltnu >"${S}/ss$1.txt" 2>&1
  grep -qE '[[:space:]]10\.45\.0\.1:5201[[:space:]]' "${S}/ss$1.txt" \
    || say "iperf-dn no longer listens on 10.45.0.1:5201 before run '$1'"
  scrape "${S}/upf-metrics$1-before.prom"
  "${K[@]}" exec "${UE}" -c ue -- timeout 60 iperf3 -c 10.45.0.1 -B "${D446B_UE_IP}" -u -R \
    -b "${RATE}" -l 1200 -t 20 -J >"${S}/iperf$1.json" 2>"${S}/iperf$1.err"
  scrape "${S}/upf-metrics$1-after.prom"
  say "iperf3 run '$1': $(jq -r '"\(.end.sum.bits_per_second // "?") bps, lost \(.end.sum.lost_packets // "?")/\(.end.sum.packets // "?")\(if .error then ", error: " + .error else "" end)"' "${S}/iperf$1.json" 2>/dev/null || echo 'no JSON')"
}
actuated_at=""
wait_actuation() {
  wait_log "${GNB}" gnb 'audit #[0-9]+: ActuationSucceeded \(fair-1\)' "${TIMEOUT_S}"
  actuated_at="$(date +%s)"
  wait_log "${SMF}" smf 'Installed PCF PCC rule PccRule-af-' 60
}
hold_after_actuation() {
  [[ -n "${actuated_at}" ]] || return 0
  local left=$(( actuated_at + 30 - $(date +%s) ))
  if (( left > 0 )); then sleep "${left}"; fi
}

# --- 2-3. the arm -------------------------------------------------------------------
case "${KIND}" in
  arbitrated)
    burst ""; wait_actuation; run_iperf ""; hold_after_actuation ;;
  no-agents|off)
    burst ""
    # Time for the contest to have run, had the mode or the kill switch not held it.
    sleep 30
    run_iperf "" ;;
  runtime-switch)
    burst "-1"; sleep 15; run_iperf "-1"
    cli_gnb "${S}/set.txt" demo "${D446B_KEY_NAME}" set mode=arbitrated
    say "set mode: $(tr '\n' ' ' <"${S}/set.txt")"
    wait_log "${GNB}" gnb 'audit: mode no-agents -> arbitrated from nr-cli' 30
    burst "-2"; wait_actuation; run_iperf "-2"; hold_after_actuation ;;
esac

# --- 4-5. collect and score ---------------------------------------------------------
"${K[@]}" logs "${GNB}" -c gnb >"${S}/gnb.log" 2>&1
cli_gnb "${S}/agent-audit.json" agent-audit --json
cli_gnb "${S}/demo-metrics.prom" demo metrics
capture
finish
