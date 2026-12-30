#!/usr/bin/env bash
# UE-to-internet check for a deployed EKS profile.
#
#   PROFILE=5g ./e2e-internet.sh            # default namespace for the profile
#   NAMESPACE=nextg-system ./e2e-internet.sh
#
# What it proves, from INSIDE the UE pod's network namespace, with the UE's own
# PDU-session address as the source of every packet:
#
#  1a. ping -I <tun> -c 10 <the node of each UPF pod> has 0% loss: every hop
#      the core owns (UE, gNB, N3, UPF, N6 NAT, pod network), both ways, and
#      nothing outside the cluster (nextgcore#2477). E2E_INCLUSTER_TARGET="<ip>
#      ..." replaces the targets. On EKS the echoes leave the UPF's N6 with
#      the UPF pod's address, so the node security groups must allow ICMP from
#      it to the target node; a target that answers no echo FAILs, saying so.
#   1. ping -I <tun> -c 10 8.8.8.8 has 0% loss. A lossy burst is run once
#      more, only when 1a passed, and passes only if the retry loses nothing;
#      both bursts' loss is printed, tagged #2477 (lib/e2e-ping.sh). Loss
#      beyond the cluster (a Mac's Wi-Fi under kind) no longer fails the run.
#   2. DNS through the tunnel: dig @8.8.8.8 -b <UE IP> example.com answers
#   3. HTTPS through the tunnel: curl --interface <tun> --resolve <dig answer>
#      returns 200
#   4. the UPF's "Data plane stats" UL and DL packet counters both increased,
#      so the traffic really crossed the UPF and was not leaked out of eth0
#      (summed over every Running pod UPF_SELECTOR matches: an overlay with a
#      UPF pool, demo d443f-compute-upf's upf and upf-b, puts the session on
#      either, nextgcore#2466)
#
# No image change is needed: the tools come from an ephemeral
# `kubectl debug --target=<ue> --profile=netadmin` netshoot container. The pod
# shares one network namespace, so the debug container sees the UE's TUN.
#
# E2E_TOOLS_CONTAINER=<name>: the tools are in this container of the UE pod and of
# the UPF pod instead, which the deploy put there, and nothing is added to a pod
# (PLATFORM=openshift with OPENSHIFT_E2E_TOOLS=true: a tenant may not add
# ephemeral containers). The PROFILE=6g PFCP capture then runs at the UPF, which
# sends the Heartbeat Request, not at the SMF, which receives it.
#
# Why a policy route. The UE container's main routing table only knows eth0.
# `ping -I`/`curl --interface` bind to the TUN, but DNS (dig -b) and any reply
# path would otherwise follow the main table out of eth0 - "internet works"
# without ever touching the 5G core. A temporary rule
#     ip rule add from <UE IP> lookup 145
#     ip route add default dev <tun> table 145
# sends every packet sourced from the UE address into the PDU session. It is
# removed on exit, including on failure or Ctrl-C.
#
# Each run adds one (terminated after DEBUG_TTL seconds) ephemeral container to
# the UE pod: Kubernetes cannot remove ephemeral containers. They go away with
# the pod at the next rollout.
#
# Exit status: 0 when every step PASSes, 1 when any step FAILs, 2 on a usage or
# environment error (no UE pod, no TUN, ...). PROFILE=epc additionally checks
# the LTE attach (S1 Setup, EMM-REGISTERED, default bearer, and the dedicated
# bearer of the PGW-C's local PCC rule) from the logs.
# PROFILE=6g runs the 5G checks against nextg-6g plus a 6G feature smoke: each
# runtime feature the profile builds in shows its signature (see that section).
# PROFILE=demo (#1395) is the 6G profile in nextg-demo and runs the same checks;
# k8s/demo-check.sh uses it as every demo run's base e2e.
set -uo pipefail

PROFILE="${PROFILE:-5g}"
for arg in "$@"; do
  case "${arg}" in
    PROFILE=*) PROFILE="${arg#PROFILE=}" ;;
    NAMESPACE=*) NAMESPACE="${arg#NAMESPACE=}" ;;
    -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
    *) echo "unknown argument: ${arg}" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/profile.sh
source "${SCRIPT_DIR}/lib/profile.sh"
# shellcheck source=lib/e2e-ping.sh
source "${SCRIPT_DIR}/lib/e2e-ping.sh"
nextg_load_profile "${PROFILE}" || exit 2

case "${PROFILE}" in
  5g|6g|demo)
    # PROFILE=6g is the 5G core and gNB/UE built with the 6G features, so the
    # pods and the TUN are the same; PROFILE=demo is the 6G profile.
    NAMESPACE="${NAMESPACE:-${PROFILE_NAMESPACE}}"
    UE_SELECTOR="${UE_SELECTOR:-app.kubernetes.io/name=ue}"
    UE_CONTAINER="${UE_CONTAINER:-ue}"
    # PROFILE=demo: demo d443f-compute-upf runs a two-UPF pool, upf (UPF A) and
    # upf-b, and smfd puts the session on either; the counters below are summed
    # over both. Every other overlay has no upf-b pod: upf alone, as before.
    if [[ "${PROFILE}" == demo ]]; then
      UPF_SELECTOR="${UPF_SELECTOR:-app.kubernetes.io/name in (upf,upf-b)}"
    fi
    UPF_SELECTOR="${UPF_SELECTOR:-app.kubernetes.io/name=upf}"
    UPF_CONTAINER="${UPF_CONTAINER:-upf}"
    # nextgsim's UE names each PDU session's interface <tun_name><N> (nextgsim
    # #427), so the name depends on its config and on how many sessions it
    # has. Found below as the first uesimtun* interface with an IPv4 address,
    # as docker/rust/ue-flow-check.sh does; TUN=<name> pins one (#1326).
    TUN="${TUN:-}"
    TUN_PREFIX="${TUN_PREFIX:-uesimtun}"
    ;;
  epc)
    # The LTE UE puts the default bearer's PDN address on lteuetun<EBI>; the
    # default bearer is EBI 5. The PGW-U is upfd, so it logs the same
    # "Data plane stats" line as the 5G UPF.
    NAMESPACE="${NAMESPACE:-${PROFILE_NAMESPACE}}"
    UE_SELECTOR="${UE_SELECTOR:-app.kubernetes.io/name=lte-ue}"
    UE_CONTAINER="${UE_CONTAINER:-lte-ue}"
    UPF_SELECTOR="${UPF_SELECTOR:-app.kubernetes.io/name=pgwu}"
    UPF_CONTAINER="${UPF_CONTAINER:-pgwu}"
    TUN="${TUN:-lteuetun5}"
    ;;
  # A new profile adds a section here, setting the same six knobs: the UE pod
  # selector and container, the core user-plane pod (whose log carries the
  # "Data plane stats" line) and container, and the UE tunnel interface.
  # NAMESPACE comes from the profile's profile.env.
  *)
    echo "PROFILE=${PROFILE} has no e2e-internet section yet (5g, epc, 6g, demo)" >&2
    exit 2
    ;;
esac

PING_TARGET="${PING_TARGET:-8.8.8.8}"
DNS_SERVER="${DNS_SERVER:-8.8.8.8}"
HTTP_HOST="${HTTP_HOST:-example.com}"
DEBUG_IMAGE="${DEBUG_IMAGE:-nicolaka/netshoot:v0.13}"
DEBUG_TTL="${DEBUG_TTL:-300}"
E2E_TOOLS_CONTAINER="${E2E_TOOLS_CONTAINER:-}"
RT_TABLE="${RT_TABLE:-145}"
# The UPF logs its counters every 30 s; allow one full period plus slack.
STATS_WAIT="${STATS_WAIT:-45}"

KUBECTL=(kubectl -n "${NAMESPACE}")
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }
die()  { echo "ERROR $*" >&2; exit 2; }

running_pod() {
  "${KUBECTL[@]}" get pods -l "$1" --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null
}

UE_POD="$(running_pod "${UE_SELECTOR}")"
[[ -n "${UE_POD}" ]] || die "no Running UE pod (${UE_SELECTOR}) in ${NAMESPACE}"
# Every Running UPF pod the selector matches (a pool overlay has two).
UPF_PODS=()
read -r -a UPF_PODS < <("${KUBECTL[@]}" get pods -l "${UPF_SELECTOR}" --field-selector=status.phase=Running \
  -o jsonpath='{.items[*].metadata.name}' 2>/dev/null; echo)
[[ ${#UPF_PODS[@]} -gt 0 ]] || die "no Running UPF pod (${UPF_SELECTOR}) in ${NAMESPACE}"
echo "profile=${PROFILE} namespace=${NAMESPACE} ue=${UE_POD} upf=${UPF_PODS[*]}"
# Step 1a's targets: E2E_INCLUSTER_TARGET (space- or comma-separated), else the
# node (status.hostIP) of each UPF pod, once each.
INCLUSTER_TARGETS=()
if [[ -n "${E2E_INCLUSTER_TARGET:-}" ]]; then
  read -r -a INCLUSTER_TARGETS <<<"${E2E_INCLUSTER_TARGET//,/ }"
else
  read -r -a INCLUSTER_TARGETS < <(for pod in "${UPF_PODS[@]}"; do
      "${KUBECTL[@]}" get pod "${pod}" -o jsonpath='{.status.hostIP}{"\n"}' 2>/dev/null
    done | grep -E '^[0-9a-fA-F.:]+$' | sort -u | tr '\n' ' '; echo)
fi
# ${a[@]+...}: an empty array is "unbound" under set -u in bash before 4.4.
echo "in-cluster ping target(s): ${INCLUSTER_TARGETS[*]+${INCLUSTER_TARGETS[*]}}"

# ---- EPC signalling ---------------------------------------------------------
# The attach chain, from the full logs of the running pods, with the patterns of
# docker/rust/epc-attach-check.sh (the nightly EPC stage): S1 Setup accepted,
# EMM-REGISTERED, and the SAME default-bearer EBI on the UE and the MME.
if [[ "${PROFILE}" == epc ]]; then
  MME_LOG="$("${KUBECTL[@]}" logs deployment/mme -c mme --tail=-1 2>/dev/null)"
  UE_LOG="$("${KUBECTL[@]}" logs "${UE_POD}" -c "${UE_CONTAINER}" --tail=-1 2>/dev/null)"
  if line="$(grep -Em1 'S1 Setup: eNB 0x[0-9a-fA-F]+ .*accepted' <<<"${MME_LOG}")"; then
    pass "S1 Setup accepted by the MME: ${line##*] }"
  else
    fail "S1 Setup: no 'S1 Setup: eNB ... accepted' in the mme log"
  fi
  if grep -q 'EMM-REGISTERED' <<<"${UE_LOG}"; then
    pass "UE reached EMM-REGISTERED"
  else
    fail "UE never logged EMM-REGISTERED"
  fi
  EBI="$(grep -Eo 'default EPS bearer [0-9]+ activated' <<<"${UE_LOG}" | head -n1 | awk '{print $4}')"
  if [[ -n "${EBI}" ]] && grep -Eq "Default EPS bearer \(ebi=${EBI}\) activated" <<<"${MME_LOG}"; then
    pass "default EPS bearer EBI ${EBI} activated on the UE and the MME"
  else
    fail "default EPS bearer: UE EBI '${EBI:-none}' not activated in the mme log"
  fi
  # #1336: the PGW-C's local PCC rule (docker/rust/configs/epc/pgwc.yaml) makes
  # every attach activate a dedicated bearer; the same EBI on both ends.
  DED="$(grep -Eo 'dedicated EPS bearer [0-9]+ activated' <<<"${UE_LOG}" | tail -n1 | awk '{print $4}')"
  if [[ -n "${DED}" ]] && grep -Eq "Dedicated EPS bearer \(ebi=${DED}\) activated" <<<"${MME_LOG}"; then
    pass "dedicated EPS bearer EBI ${DED} activated on the UE and the MME"
  else
    fail "dedicated EPS bearer: UE EBI '${DED:-none}' not activated in the mme log (pgwc pcc_rules?)"
  fi
fi

# ---- UPF counters ---------------------------------------------------------
# "Data plane stats: UL=47 pkts/4590 B, DL=44 pkts/13675 B, dropped=9 ..."
# Prints "<ul_pkts> <dl_pkts>": each UPF pod's newest stats line ("0 0" for a
# pod with none yet), summed over the pods.
upf_counters() {
  local pod ul dl sum_ul=0 sum_dl=0
  for pod in "${UPF_PODS[@]}"; do
    read -r ul dl < <("${KUBECTL[@]}" logs "${pod}" -c "${UPF_CONTAINER}" --tail=400 2>/dev/null \
      | sed -n 's/.*Data plane stats: UL=\([0-9]*\) pkts.*DL=\([0-9]*\) pkts.*/\1 \2/p' \
      | tail -n 1 | grep . || echo "0 0")
    sum_ul=$((sum_ul + ul)); sum_dl=$((sum_dl + dl))
  done
  echo "${sum_ul} ${sum_dl}"
}
read -r UL0 DL0 < <(upf_counters)
echo "UPF counters before: UL=${UL0} DL=${DL0} pkts"

# ---- debug container ------------------------------------------------------
if [[ -n "${E2E_TOOLS_CONTAINER}" ]]; then
  DBG="${E2E_TOOLS_CONTAINER}" STATUSES=containerStatuses
else
  DBG="e2e-inet-$(date +%s)" STATUSES=ephemeralContainerStatuses
  "${KUBECTL[@]}" debug "${UE_POD}" --target="${UE_CONTAINER}" --profile=netadmin \
    --image="${DEBUG_IMAGE}" --container="${DBG}" -- sleep "${DEBUG_TTL}" >/dev/null \
    || die "kubectl debug failed"
fi
for _ in $(seq 1 60); do
  state="$("${KUBECTL[@]}" get pod "${UE_POD}" \
    -o jsonpath="{.status.${STATUSES}[?(@.name=='${DBG}')].state.running.startedAt}")"
  [[ -n "${state}" ]] && break
  sleep 2
done
[[ -n "${state:-}" ]] || die "container ${DBG} of ${UE_POD} does not run"
dbg() { "${KUBECTL[@]}" exec "${UE_POD}" -c "${DBG}" -- "$@"; }

if [[ -z "${TUN}" ]]; then
  TUN="$(dbg sh -c "ip -4 -o addr show | awk '\$2 ~ /^${TUN_PREFIX}/ { print \$2; exit }'")"
  [[ -n "${TUN}" ]] \
    || die "no ${TUN_PREFIX}* interface with an IPv4 address in ${UE_POD} (interfaces: $(dbg sh -c "ip -o link show | awk -F': ' '{print \$2}' | tr '\n' ' '")): is the PDU session up?"
fi
UE_IP="$(dbg sh -c "ip -4 -o addr show dev ${TUN} | awk '{print \$4}' | cut -d/ -f1 | head -n1")"
[[ "${UE_IP}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || die "no IPv4 address on ${TUN} in ${UE_POD} (interfaces: $(dbg sh -c "ip -o link show | awk -F': ' '{print \$2}' | tr '\n' ' '")): is the PDU session up?"
echo "UE IP on ${TUN}: ${UE_IP}"

# The PROFILE=6g PFCP capture container this run created on the smf pod, if any
# (stopped by cleanup unless the caller set CAPTURE_TTL to keep it).
CAP_CREATED=""
CAP_POD=""

# shellcheck disable=SC2317  # invoked by the EXIT trap
stop_capture() {
  [[ -n "${CAP_CREATED}" ]] || return 0
  # The container shares the smf pod's process namespace (--target=smf), so its
  # PID 1 is not its own: kill exactly the sleep it recorded at start.
  # shellcheck disable=SC2016  # expanded by the container's shell
  if "${KUBECTL[@]}" exec "${CAP_POD}" -c "${CAP_CREATED}" -- \
       sh -c 'kill "$(cat /tmp/e2e-capture.pid)"' >/dev/null 2>&1; then
    echo "capture container ${CAP_CREATED} stopped"
  else
    echo "WARN could not stop capture container ${CAP_CREATED} on ${CAP_POD}; it exits by itself after ${CAPTURE_TTL} s" >&2
  fi
}

# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  stop_capture
  dbg sh -c "ip rule del from ${UE_IP} lookup ${RT_TABLE} priority ${RT_TABLE} 2>/dev/null; \
             ip route flush table ${RT_TABLE} 2>/dev/null; true" >/dev/null 2>&1 \
    && echo "policy route removed" \
    || echo "WARN could not remove the policy route; run: kubectl -n ${NAMESPACE} exec ${UE_POD} -c ${DBG} -- ip rule del from ${UE_IP} lookup ${RT_TABLE}" >&2
}
trap cleanup EXIT
trap 'exit 130' INT TERM

dbg sh -c "set -e
  ip route replace default dev ${TUN} table ${RT_TABLE}
  ip rule del from ${UE_IP} lookup ${RT_TABLE} priority ${RT_TABLE} 2>/dev/null || true
  ip rule add from ${UE_IP} lookup ${RT_TABLE} priority ${RT_TABLE}" \
  || die "could not install the policy route"
echo "policy route: from ${UE_IP} lookup ${RT_TABLE}; default dev ${TUN} table ${RT_TABLE}"

# ---- 1a. ping in the cluster, 1. ping the internet (lib/e2e-ping.sh) ------
ue_ping() { dbg ping -I "${TUN}" -c 10 -W 2 "$1"; }
e2e_ping_steps ue_ping "${TUN}" "${PING_TARGET}" ${INCLUSTER_TARGETS[@]+"${INCLUSTER_TARGETS[@]}"}

# ---- 2. DNS through the tunnel ---------------------------------------------
DIG_OUT="$(dbg dig +short +time=3 +tries=2 "@${DNS_SERVER}" -b "${UE_IP}" "${HTTP_HOST}" A 2>&1)"
HTTP_IP="$(grep -Eo '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' <<<"${DIG_OUT}" | head -n 1)"
if [[ -n "${HTTP_IP}" ]]; then
  pass "dig @${DNS_SERVER} -b ${UE_IP} ${HTTP_HOST}: ${HTTP_IP}"
else
  fail "dig @${DNS_SERVER} -b ${UE_IP} ${HTTP_HOST}: no A record ($(head -n1 <<<"${DIG_OUT}"))"
fi

# ---- 3. HTTPS through the tunnel -------------------------------------------
if [[ -n "${HTTP_IP}" ]]; then
  CODE="$(dbg curl --interface "${TUN}" --resolve "${HTTP_HOST}:443:${HTTP_IP}" \
    -sS -o /dev/null -m 20 -w '%{http_code}' "https://${HTTP_HOST}/" 2>&1)"
  if [[ "${CODE}" == "200" ]]; then
    pass "curl --interface ${TUN} https://${HTTP_HOST} (${HTTP_IP}): 200"
  else
    fail "curl --interface ${TUN} https://${HTTP_HOST} (${HTTP_IP}): ${CODE}"
  fi
else
  fail "curl --interface ${TUN} https://${HTTP_HOST}: skipped, DNS gave no address"
fi

# ---- 4. UPF counters ------------------------------------------------------
UL1="${UL0}"; DL1="${DL0}"
for _ in $(seq 1 $((STATS_WAIT / 5))); do
  read -r UL1 DL1 < <(upf_counters)
  (( UL1 > UL0 && DL1 > DL0 )) && break
  sleep 5
done
if (( UL1 > UL0 && DL1 > DL0 )); then
  pass "UPF data plane stats: UL ${UL0}->${UL1} pkts, DL ${DL0}->${DL1} pkts"
else
  fail "UPF data plane stats did not increase within ${STATS_WAIT}s: UL ${UL0}->${UL1}, DL ${DL0}->${DL1}"
fi

# ---- 6G feature smoke --------------------------------------------------------
# One runtime signature per feature profiles/6g/profile.env builds in and
# switches on. Read from the running pods, so a default (featureless) binary
# under a -6g tag fails here rather than passing the 5G checks above.
if [[ "${PROFILE}" == 6g || "${PROFILE}" == demo ]]; then
  nf_log() { "${KUBECTL[@]}" logs "deployment/$1" -c "$1" --tail=-1 2>/dev/null; }

  # udmd nes: the NES state machine started, and its energy gauges are served
  # on the pod's loopback (not on the pod IP: nothing outside the pod reads it).
  if line="$(grep -m1 'NES enabled:' <<<"$(nf_log udm)")"; then
    pass "UDM NES: ${line##*NES enabled: }"
  else
    fail "UDM NES: no 'NES enabled:' line in the udm log (built without --features nes?)"
  fi
  # Read in the udm container itself: the gauges are on its loopback. curl is in
  # the core image (Dockerfile.core); wget is the fallback, and with neither the
  # check says so rather than reporting missing gauges (#1333 review).
  NES_URL="http://127.0.0.1:${NES_METRICS_PORT}/metrics"
  NES_OUT="$("${KUBECTL[@]}" exec deployment/udm -c udm -- sh -c "
    if command -v curl >/dev/null 2>&1; then curl -fsS -m 5 '${NES_URL}'
    elif command -v wget >/dev/null 2>&1; then wget -qO- -T 5 '${NES_URL}'
    else echo 'no curl or wget in the udm image'; fi" 2>&1)"
  if grep -q '^energy_consumption_watts{' <<<"${NES_OUT}"; then
    pass "UDM NES gauges on 127.0.0.1:${NES_METRICS_PORT}: $(grep -m1 '^energy_consumption_watts{' <<<"${NES_OUT}")"
  else
    fail "UDM NES gauges: no energy_consumption_watts on 127.0.0.1:${NES_METRICS_PORT} ($(head -n1 <<<"${NES_OUT}"))"
  fi

  # pcfd intent-loop: the intent was translated and the loop is monitoring.
  PCF_LOG="$(nf_log pcf)"
  if grep -q 'intent-loop: intent translated' <<<"${PCF_LOG}" \
     && line="$(grep 'intent-loop: monitor' <<<"${PCF_LOG}" | tail -n1)"; then
    pass "PCF intent loop: ${line##*intent-loop: }"
  else
    fail "PCF intent loop: no 'intent translated' + 'monitor' lines in the pcf log (built without --features intent-loop?)"
  fi

  # upfd compute-aware-upf: the UPF's PFCP Heartbeat Requests carry Load
  # Control Information (IE 51), which the SMF's selection reads. Captured on
  # the SMF pod for two heartbeat periods (the UPF sends one every 10 s).
  #
  # The capture has to run in the smf pod's network namespace, so it is an
  # ephemeral container, which Kubernetes never removes (a rollout clears them).
  # A NET_ADMIN container should not outlive the run that needed it (#1329
  # review): its `sleep` lasts CAPTURE_TTL s, by default one validation run
  # (1800 s), and the EXIT trap stops it when this run created it. A caller that
  # sets CAPTURE_TTL explicitly asks for it to outlive the run, so it is kept
  # until then, and a capture container still running is REUSED within its TTL
  # rather than adding another (#1333 review). With E2E_TOOLS_CONTAINER the
  # capture runs in that container of the UPF pod, and none of this applies.
  CAP_AT="$(running_pod app.kubernetes.io/name=smf)"
  if [[ -n "${CAPTURE_TTL:-}" ]]; then
    CAPTURE_KEEP=true
  else
    CAPTURE_KEEP=false
    CAPTURE_TTL=1800
  fi
  [[ "${CAPTURE_TTL}" =~ ^[1-9][0-9]*$ ]] \
    || die "CAPTURE_TTL must be a whole number of seconds (got '${CAPTURE_TTL}')"
  CAP="$("${KUBECTL[@]}" get pod "${CAP_AT}" -o json 2>/dev/null | python3 -c '
import json, sys
st = json.load(sys.stdin).get("status", {}).get("ephemeralContainerStatuses", [])
up = [c["name"] for c in st if c["name"].startswith("e2e-6g-pfcp") and "running" in c.get("state", {})]
print(up[0] if up else "")' 2>/dev/null)"
  attached=false
  CAP_STATUSES=ephemeralContainerStatuses
  if [[ -n "${E2E_TOOLS_CONTAINER}" ]]; then
    attached=true
    CAP="${E2E_TOOLS_CONTAINER}" CAP_AT="${UPF_PODS[0]}" CAP_STATUSES=containerStatuses
  elif [[ -n "${CAP}" ]]; then
    attached=true
    echo "reusing capture container ${CAP} on ${CAP_AT}"
  elif [[ -n "${CAP_AT}" ]]; then
    CAP="e2e-6g-pfcp-$(date +%s)"
    "${KUBECTL[@]}" debug "${CAP_AT}" --target=smf --profile=netadmin \
      --image="${DEBUG_IMAGE}" --container="${CAP}" -- \
      sh -c "echo \$\$ > /tmp/e2e-capture.pid; exec sleep ${CAPTURE_TTL}" >/dev/null 2>&1 \
      && attached=true
    if "${attached}" && ! "${CAPTURE_KEEP}"; then
      CAP_CREATED="${CAP}"
      CAP_POD="${CAP_AT}"
    fi
  fi
  if "${attached}"; then
    for _ in $(seq 1 60); do
      st="$("${KUBECTL[@]}" get pod "${CAP_AT}" \
        -o jsonpath="{.status.${CAP_STATUSES}[?(@.name=='${CAP}')].state.running.startedAt}")"
      [[ -n "${st}" ]] && break
      sleep 2
    done
    HB="$("${KUBECTL[@]}" exec "${CAP_AT}" -c "${CAP}" -- \
      tshark -i any -f 'udp port 8805' -a duration:25 -Y 'pfcp.msg_type == 1' -V 2>/dev/null)"
    if grep -q 'Load Control Information' <<<"${HB}"; then
      pass "UPF compute-aware-upf: PFCP Heartbeat Request carries Load Control Information ($(grep -m1 -E 'Load Metric|Metric:' <<<"${HB}" | sed 's/^ *//'))"
    elif grep -q 'Heartbeat Request' <<<"${HB}"; then
      fail "UPF compute-aware-upf: Heartbeat Requests seen without Load Control Information (built without --features compute-aware-upf?)"
    else
      fail "UPF compute-aware-upf: no PFCP Heartbeat Request captured on ${CAP_AT} in 25 s"
    fi
  else
    fail "UPF compute-aware-upf: could not attach a capture container to the smf pod"
  fi
fi

# ---- NF -> NRF over TLS (#1617) ----------------------------------------------
# Every core NF REGISTERED at the NRF, which serves only TLS, and no NF-management
# request without a verified client certificate (k8s/nrf-tls-gate.sh). The epc
# profile has no NRF.
if [[ "${PROFILE}" != epc ]]; then
  if gate_out="$(bash "${SCRIPT_DIR}/../../k8s/nrf-tls-gate.sh" "${NAMESPACE}" 2>&1)"; then
    pass "${gate_out}"
  else
    fail "NF -> NRF over TLS: ${gate_out}"
  fi
fi

echo
if (( FAILS == 0 )); then
  echo "e2e-internet PROFILE=${PROFILE}: PASS"
  exit 0
fi
echo "e2e-internet PROFILE=${PROFILE}: FAIL (${FAILS} step(s))"
exit 1
