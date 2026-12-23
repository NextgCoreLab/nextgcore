#!/usr/bin/env bash
# Self-test of the D443F Kubernetes harness (nextgcore#2466). No cluster, no
# network.
#
#   deploy/eks/overlays/demo-d443f-compute-upf/test-scenario.sh
#
# 1. scenario.sh and verdict.sh parse (bash -n), and sourcing scenario.sh runs
#    nothing (d443f_main only when executed).
# 2. verdict.sh, the kind port of nextgsim's scripts/demo/d443f-verdict.sh, on
#    canned timelines: nextgsim's scripts/demo/d443f-selftest.sh case for case,
#    in the formats `kubectl logs` gives on kind (the lines are copied from a
#    kind run: nextgcore's `[<ts> INFO  <target>] <msg>`, nextgsim's tracing
#    line, an EAS sidecar's `[eas-x] ` prefix), with the UPFs at pod IPs and
#    smfd naming them by their headless Services' FQDNs (upf-map.txt). A good
#    timeline passes with no failure line; a broken one fails with the
#    compose verdict's message. Plus the kind-only cases: no UPF map, a peer
#    name whose dots are not dots, and a pod IP that is a prefix of the other.
# 3. test-sidecar.sh: the EAS sidecar against stubs.
# `cond && ok ... || not_ok ...` throughout: ok only prints and cannot fail.
# shellcheck disable=SC2015
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash -n "${here}/scenario.sh"
bash -n "${here}/verdict.sh"
# shellcheck source=deploy/eks/overlays/demo-d443f-compute-upf/scenario.sh
out="$(. "${here}/scenario.sh" 2>&1)" \
  || { echo "not ok - sourcing scenario.sh failed: ${out}"; exit 1; }
[[ -z "${out}" ]] || { echo "not ok - sourcing scenario.sh ran something: ${out}"; exit 1; }
# shellcheck source=deploy/eks/overlays/demo-d443f-compute-upf/verdict.sh
. "${here}/verdict.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

pass=0
ok() { pass=$((pass + 1)); printf 'ok %d - %s\n' "${pass}" "$*"; }
not_ok() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

NS=nextg-demo
PA="upf-a-pods.${NS}.svc.cluster.local"
PB="upf-b-pods.${NS}.svc.cluster.local"
IPA=10.244.0.24
IPB=10.244.0.25
ts() { printf '2026-12-18T17:13:56.053Z'; }
# TARGET MESSAGE...: nextgcore's log format, as `kubectl logs` prints it.
core() { local t="$1"; shift; printf '[%s INFO  %s] %s\n' "$(ts)" "${t}" "$*"; }
# SERVICE MESSAGE...: nextgsim's (tracing) format; an EAS sidecar prefixes its
# EAS's name.
sim() {
  local s="$1"; shift
  case "${s}" in eas-*) printf '[%s] ' "${s}" ;; esac
  printf '%sZ  INFO nextgsim_ue::she_client::d443a: %s\n' "2026-12-18T17:13:56.058658" "$*"
}

# DIR KIND: one good phase of KIND (compute, sessions, upf-b-down) under the
# default pool order upf-b,upf-a.
timeline() {
  local d="$1" kind="$2" mode=colocated-eas a=90 up="${PB}" ip="${IPB}" eas=eas-b other=eas-a dn=dn-b
  local cands="${PB} load=10 assoc=true, ${PA} load=90 assoc=true" reason=least-loaded
  local rtt=5 res=ok avl=50 compute=2ms seq0=1797594078 seq=1797594128 i
  case "${kind}" in
    sessions) mode=sessions a=0 up="${PA}" ip="${IPA}" eas=eas-a other=eas-b dn=dn-a
      cands="${PB} load=10 assoc=true, ${PA} load=0 assoc=true" rtt=24 res=deadline-miss avl=5 compute=20ms ;;
    upf-b-down) up="${PA}" ip="${IPA}" eas=eas-a other=eas-b dn=dn-a
      cands="${PB} load=none assoc=false, ${PA} load=90 assoc=true" reason=only-associated
      rtt=24 res=deadline-miss avl=5 compute=20ms ;;
  esac
  mkdir -p "${d}"
  printf 'upf-a %s %s\nupf-b %s %s\n' "${IPA}" "${PA}" "${IPB}" "${PB}" >"${d}/upf-map.txt"
  local S=nextgcore_smfd::demo_d443f U=nextgcore_upfd::demo_d443f
  {
    core nextgcore_demo "DEMO MODE ACTIVE: d443f-compute-upf=${mode}"
    core nextgcore_smfd::pfcp_path "PFCP association established with ${IPB}:8805 (UP features=Some((true, true, false)))"
    core nextgcore_smfd::pfcp_path "PFCP association established with ${IPA}:8805 (UP features=Some((true, true, false)))"
    core "${S}" "[demo:d443f-compute-upf] LCI peer=${PA} metric=0 seq=${seq0}"
    core "${S}" "[demo:d443f-compute-upf] LCI peer=${PB} metric=0 seq=${seq0}"
    if [[ "${kind}" != sessions ]]; then core "${S}" "[demo:d443f-compute-upf] LCI peer=${PA} metric=90 seq=${seq}"; fi
    if [[ "${kind}" == upf-b-down ]]; then
      core nextgcore_smfd::pfcp_path "Marking PFCP association with ${IPB}:8805 as DOWN"
    else
      core "${S}" "[demo:d443f-compute-upf] select_upf pool=2 candidates=[${PB} load=0 assoc=true, ${PA} load=${a} assoc=true] chosen=${PB} mode=${mode} reason=$([[ "${a}" == 0 ]] && echo tie-break || echo least-loaded)"
      core nextgcore_smfd "PFCP Session Establishment: UPF=${IPB}:8805, UE IP=10.45.0.2"
      core "${S}" "[demo:d443f-compute-upf] LCI peer=${PB} metric=10 seq=1797594158"
    fi
    core "${S}" "[demo:d443f-compute-upf] select_upf pool=2 candidates=[${cands}] chosen=${up} mode=${mode} reason=${reason}"
    core nextgcore_smfd "PFCP Session Establishment: UPF=${ip}:8805, UE IP=10.45.0.3"
  } >"${d}/smf.log"
  {
    core nextgcore_demo "DEMO MODE ACTIVE: d443f-compute-upf=${mode}"
    core "${U}" "[demo:d443f-compute-upf] LCI metric=0 lci_seq=${seq0} (eas load unusable: missing; occupancy 0% of 10)"
    if [[ "${kind}" != sessions ]]; then
      core "${U}" "[demo:d443f-compute-upf] LCI metric=90 lci_seq=${seq} (eas busy 90%, occupancy 0% of 10)"
    fi
    if [[ "${up}" == "${PA}" ]]; then
      core nextgcore_upfd "Session established: UPF_SEID=0x1, SMF_SEID=0x1000000000002, UE_IP=Some(10.45.0.3), UL_TEID=0x10000, DL_TEID=0x0"
    fi
  } >"${d}/upf-a.log"
  {
    core nextgcore_demo "DEMO MODE ACTIVE: d443f-compute-upf=${mode}"
    core "${U}" "[demo:d443f-compute-upf] LCI metric=0 lci_seq=${seq0} (eas load unusable: missing; occupancy 0% of 10)"
    if [[ "${kind}" != upf-b-down ]]; then
      core nextgcore_upfd "Session established: UPF_SEID=0x1, SMF_SEID=0x1000000000001, UE_IP=Some(10.45.0.2), UL_TEID=0x10000, DL_TEID=0x0"
      core "${U}" "[demo:d443f-compute-upf] LCI metric=10 lci_seq=1797594158 (eas busy 0%, occupancy 10% of 10)"
    fi
    if [[ "${up}" == "${PB}" ]]; then
      core nextgcore_upfd "Session established: UPF_SEID=0x2, SMF_SEID=0x1000000000002, UE_IP=Some(10.45.0.3), UL_TEID=0x10001, DL_TEID=0x0"
    fi
  } >"${d}/upf-b.log"
  {
    core nextgcore_demo "DEMO MODE ACTIVE: d443a-edge-budget=static,d443f-compute-upf=${mode}"
    for i in 1 2 3 4 5 6 7 8 9 10; do
      core nextgcore_eesd::compute_upf "[demo:d443f-compute-upf] EES-EDN src=${ip} edn=${dn} kept=[${eas}] dropped=[${other}]"
      core nextgcore_eesd::edge_budget "[demo:d443a-edge-budget] EES-SEL ac=ac-d443f src=static selected=[${eas}] budget=[${eas}=10] deadline=15 result=201"
    done
  } >"${d}/ees.log"
  {
    sim eas-a "DEMO MODE ACTIVE: d443a-edge-budget=static,d443f-compute-upf=${mode}"
    sim eas-a "[demo:d443a-edge-budget] LOAD eas=eas-a avlComp 50 -> 5"
  } >"${d}/eas-a.log"
  sim eas-b "DEMO MODE ACTIVE: d443a-edge-budget=static,d443f-compute-upf=${mode}" >"${d}/eas-b.log"
  {
    sim ue "PDU Session 1 established with IP 10.45.0.3"
    sim ue "[demo:d443a-edge-budget] EEC eec-d443f-ue1 -> EES http://10.96.155.146:7777 via uesimtun0"
    for i in 1 2 3 4 5 6 7 8 9 10; do
      sim ue "[demo:d443a-edge-budget] JOB job=${i} eas=${eas} rtt=${rtt} predicted=10 src=static deadline=15 mode=static result=${res}"
    done
  } >"${d}/ue.log"
  for i in 1 2 3 4 5 6 7 8 9 10; do
    sim "${eas}" "[demo:d443a-edge-budget] EAS-EXEC job=${i} src=10.45.0.3 eas=${eas} reqComp=100 avlComp=${avl} compute=${compute}"
  done >>"${d}/${eas}.log"
  if [[ "${kind}" == upf-b-down ]]; then
    : >"${d}/ue-tenant.log"
  else
    sim ue-tenant "PDU Session 1 established with IP 10.45.0.2" >"${d}/ue-tenant.log"
  fi
  printf 'upf_d443f_lci_fallback_total{why="missing"} 1\nupf_d443f_lci_fallback_total{why="stale"} 0\n' >"${d}/metrics-upf-a.before.txt"
  cp "${d}/metrics-upf-a.before.txt" "${d}/metrics-upf-a.txt"
  printf 'smf_d443f_upf_load{peer="%s"} %s\nsmf_d443f_upf_load{peer="%s"} 20\n' "${PA}" "${a}" "${PB}" >"${d}/metrics-smf.txt"
}

# FILE SED-SCRIPT: portable in-place edit (BSD and GNU sed).
edit() { sed -e "$2" "$1" >"$1.new" && mv "$1.new" "$1"; }

# NAME KIND ORDER [WANT]: d443f_verdict on $work/NAME must pass (no WANT) or
# fail with WANT among its failure lines.
expect() {
  local name="$1" kind="$2" order="$3" want="${4:-}" rc=0 err
  err="$(d443f_verdict "${work}/${name}" "${kind}" "${order}" 2>&1 >/dev/null)" || rc=$?
  if [[ -z "${want}" ]]; then
    [[ "${rc}" -eq 0 && -z "${err}" ]] && grep -qx PASS "${work}/${name}/verdict.txt" \
      && ok "${name}: passes" || not_ok "${name}: should pass (rc=${rc}): ${err}"
  else
    [[ "${rc}" -ne 0 ]] && printf '%s\n' "${err}" | grep -qF -- "DEMO CHECK FAILED: ${want}" \
      && { [[ ! -e "${work}/${name}/verdict.txt" ]] || grep -qx FAIL "${work}/${name}/verdict.txt"; } \
      && ok "${name}: fails with '${want}'" || not_ok "${name}: should fail with '${want}' (rc=${rc}): ${err}"
  fi
}
# NAME KIND ORDER UNWANTED: the run must not print UNWANTED.
expect_not() {
  local err
  err="$(d443f_verdict "${work}/$1" "$2" "$3" 2>&1 >/dev/null)" || true
  printf '%s\n' "${err}" | grep -qF -- "$4" && not_ok "$1: printed '$4': ${err}" || ok "$1: no '$4'"
}
# Regex-escaped FQDNs and addresses for the sed edits below.
qa="${PA//./\\.}" qb="${PB//./\\.}" qia="${IPA//./\\.}" qib="${IPB//./\\.}"

# --- the good timelines -------------------------------------------------------
timeline "${work}/good" compute
expect good compute upf-b,upf-a
grep -q '^1,eas-b,5,10,ok$' "${work}/good/rtt.csv" && [[ "$(wc -l <"${work}/good/rtt.csv")" -eq 11 ]] \
  && ok "rtt.csv: a header and one row per job" || not_ok "rtt.csv: $(cat "${work}/good/rtt.csv")"
grep -q "C2: upfd-a LCI metric=90 lci_seq=1797594128 .* seq=1797594128" "${work}/good/chain.txt" \
  && ok "chain.txt names the seq pair" || not_ok "chain.txt: $(cat "${work}/good/chain.txt")"
timeline "${work}/sessions" sessions
expect sessions sessions upf-b,upf-a
timeline "${work}/down" upf-b-down
expect down upf-b-down upf-b,upf-a

# --- kind: the UPF map --------------------------------------------------------
timeline "${work}/no-map" compute
rm "${work}/no-map/upf-map.txt"
expect no-map compute upf-b,upf-a "d443f_verdict: ${work}/no-map/upf-map.txt does not name upf-a's and upf-b's pod IP and peer"
timeline "${work}/half-map" compute
edit "${work}/half-map/upf-map.txt" '/^upf-b /d'
expect half-map compute upf-b,upf-a "d443f_verdict: ${work}/half-map/upf-map.txt does not name upf-a's and upf-b's pod IP and peer"
# The FQDN's dots are literal: smfd naming upf-b `upf-b-podsXnextg-demo...`
# is not upf-b.
timeline "${work}/dots" compute
edit "${work}/dots/smf.log" "s/chosen=${qb} mode=colocated-eas reason=least-loaded\$/chosen=upf-b-podsXnextg-demo.svc.cluster.local mode=colocated-eas reason=least-loaded/"
expect dots compute upf-b,upf-a "[C4] step 1/2 missing"
# ... and so in the candidate list (C4) and in the tenant's LCI line (C3).
timeline "${work}/dots-cands" compute
edit "${work}/dots-cands/smf.log" "s/candidates=\\[${qb} load=10 assoc=true, ${qa} load=90/candidates=[upf-b-podsXnextg-demo.svc.cluster.local load=10 assoc=true, upf-aXpods.nextg-demo.svc.cluster.local load=90/"
expect dots-cands compute upf-b,upf-a "[C4] step 1/2 missing"
timeline "${work}/dots-lci" compute
edit "${work}/dots-lci/smf.log" "s/LCI peer=${qb} metric=10 /LCI peer=upf-b-pods.nextg-demoXsvc.cluster.local metric=10 /"
expect dots-lci compute upf-b,upf-a "[C3] step 2/2 missing"
timeline "${work}/dots-lci-a" compute
edit "${work}/dots-lci-a/smf.log" "s/LCI peer=${qa} metric=90 /LCI peer=upf-a-pods.nextg-demo.svcXcluster.local metric=90 /"
expect dots-lci-a compute upf-b,upf-a "C2: no smf 'LCI peer=upf-a metric=90 seq=<s>' with upfd-a's lci_seq"
# Pod IPs where one is a prefix of the other (10.244.0.2 and 10.244.0.25).
timeline "${work}/ip-prefix" compute
edit "${work}/ip-prefix/upf-map.txt" "s/^upf-a ${qia} /upf-a 10.244.0.2 /"
edit "${work}/ip-prefix/smf.log" "s/${qia}:8805/10.244.0.2:8805/g"
expect ip-prefix compute upf-b,upf-a
timeline "${work}/ip-prefix-wrong" compute
edit "${work}/ip-prefix-wrong/upf-map.txt" "s/^upf-a ${qia} /upf-a 10.244.0.2 /"
edit "${work}/ip-prefix-wrong/smf.log" "s/${qia}:8805/10.244.0.2:8805/g; s/chosen=${qb} mode=colocated-eas reason=least-loaded\$/chosen=${PA} mode=colocated-eas reason=least-loaded/; s/UPF=${qib}:8805, UE IP=10\\.45\\.0\\.3\$/UPF=10.244.0.2:8805, UE IP=10.45.0.3/"
expect ip-prefix-wrong compute upf-b,upf-a "B1: demo UE on upf-a (10.244.0.2), expected upf-b (${IPB})"

# --- C2: the LCI pair, by equal seq -------------------------------------------
timeline "${work}/seq-off" compute
edit "${work}/seq-off/smf.log" "s/LCI peer=${qa} metric=90 seq=1797594128/LCI peer=${PA} metric=90 seq=1797594129/"
expect seq-off compute upf-b,upf-a "C2: no smf 'LCI peer=upf-a metric=90 seq=<s>' with upfd-a's lci_seq (upfd-a: 1797594128; smf: 1797594129)"
# Two 90s from upfd-a (90, fell back to 0, 90 again); smf's line, logged first
# in its own file, carries the second seq. Equal seq pairs them; order does not.
timeline "${work}/seq-any-order" compute
cat >>"${work}/seq-any-order/upf-a.log" <<'EOF'
[2026-12-18T17:50:00.000Z INFO  nextgcore_upfd::demo_d443f] [demo:d443f-compute-upf] LCI metric=0 lci_seq=1797594600 (eas load unusable: stale; occupancy 0% of 10)
[2026-12-18T17:50:10.000Z INFO  nextgcore_upfd::demo_d443f] [demo:d443f-compute-upf] LCI metric=90 lci_seq=1797594610 (eas busy 90%, occupancy 0% of 10)
EOF
edit "${work}/seq-any-order/smf.log" "s/LCI peer=${qa} metric=90 seq=1797594128/LCI peer=${PA} metric=90 seq=1797594610/"
expect seq-any-order compute upf-b,upf-a
# A 90 in upfd-a's log for another reason is not the colocated-eas line.
timeline "${work}/seq-why" compute
edit "${work}/seq-why/upf-a.log" 's/LCI metric=90 lci_seq=1797594128 (eas busy 90%, occupancy 0% of 10)/LCI metric=90 lci_seq=1797594128 (eas busy 0%, occupancy 90% of 10)/'
expect seq-why compute upf-b,upf-a "C2: upfd-a logged no 'LCI metric=90 lci_seq=<s> (eas busy 90%, occupancy 0% of 10)'"
timeline "${work}/sessions-load" sessions
core nextgcore_smfd::demo_d443f "[demo:d443f-compute-upf] LCI peer=${PA} metric=90 seq=1797594600" >>"${work}/sessions-load/smf.log"
expect sessions-load sessions upf-b,upf-a "C2: sessions mode let the EAS load reach upf-a's LCI: smf non-zero LCI lines 1"

# --- B1 -----------------------------------------------------------------------
timeline "${work}/upf-a" compute
edit "${work}/upf-a/smf.log" "s/chosen=${qb} mode=colocated-eas reason=least-loaded\$/chosen=${PA} mode=colocated-eas reason=least-loaded/; s/UPF=${qib}:8805, UE IP=10\\.45\\.0\\.3\$/UPF=${IPA}:8805, UE IP=10.45.0.3/"
expect upf-a compute upf-b,upf-a "B1: demo UE on upf-a (${IPA}), expected upf-b (${IPB})"
# No select_upf line at all (smfd without the demo or the compute feature).
timeline "${work}/no-select" compute
edit "${work}/no-select/smf.log" "/select_upf/d; s/UPF=${qib}:8805, UE IP=10\\.45\\.0\\.3\$/UPF=${IPA}:8805, UE IP=10.45.0.3/"
expect no-select compute upf-a,upf-b "B1: demo UE on upf-a (${IPA}), expected upf-b (${IPB})"
expect_not no-select compute upf-a,upf-b "B1: single UPF"
timeline "${work}/single" compute
edit "${work}/single/smf.log" "s/select_upf pool=2 candidates=\\[${qb} load=10 assoc=true, ${qa} load=90 assoc=true\\] chosen=${qb} mode=colocated-eas reason=least-loaded/select_upf pool=1 candidates=[${PB} load=10 assoc=true] chosen=${PB} mode=colocated-eas (single UPF: default peer)/"
expect single compute upf-b "B1: single UPF: the demo UE's select_upf had a pool of one"
timeline "${work}/tie" compute
edit "${work}/tie/smf.log" "s/${qb} load=10 assoc=true, ${qa} load=90 assoc=true\\] chosen=${qb} mode=colocated-eas reason=least-loaded/${PB} load=10 assoc=true, ${PA} load=10 assoc=true] chosen=${PB} mode=colocated-eas reason=tie-break/"
expect tie compute upf-b,upf-a "B1: decided by tie-break, not by load"
# The tenant's tie-break (sessions: both UPFs at 0) is not the demo UE's.
expect_not sessions sessions upf-b,upf-a "tie-break"
# The demo UE's own select_upf line missing: the tenant's (a tie-break, just
# before the tenant's session) must not be read as the demo UE's.
timeline "${work}/demo-no-select" sessions
edit "${work}/demo-no-select/smf.log" "/chosen=${qa} mode=sessions/d"
expect demo-no-select sessions upf-b,upf-a "[C4] step 1/2 missing"
expect_not demo-no-select sessions upf-b,upf-a "B1:"
# Another UE's session at 10.45.0.30 on upf-a does not count as the demo UE's.
timeline "${work}/prefix" compute
core nextgcore_smfd "PFCP Session Establishment: UPF=${IPA}:8805, UE IP=10.45.0.30" >>"${work}/prefix/smf.log"
core nextgcore_upfd "Session established: UPF_SEID=0x9, SMF_SEID=0x9, UE_IP=Some(10.45.0.30), UL_TEID=0x1, DL_TEID=0x0" >>"${work}/prefix/upf-a.log"
expect prefix compute upf-b,upf-a
timeline "${work}/no-ip" compute
edit "${work}/no-ip/ue.log" '/established with IP/d'
expect no-ip compute upf-b,upf-a "B1: the demo UE logged no 'PDU Session N established with IP'"

# --- B2 -----------------------------------------------------------------------
timeline "${work}/both" compute
core nextgcore_upfd "Session established: UPF_SEID=0x9, SMF_SEID=0x9, UE_IP=Some(10.45.0.3), UL_TEID=0x1, DL_TEID=0x0" >>"${work}/both/upf-a.log"
expect both compute upf-b,upf-a "B2: demo UE's session (10.45.0.3) established on upf-b 1 time(s), on upf-a 1 time(s)"

# --- B3 -----------------------------------------------------------------------
# No edn_policy: the AC profile's order picks eas-a, which upf-b cannot reach.
timeline "${work}/eas-a" compute
edit "${work}/eas-a/ue.log" 's/JOB job=\([0-9]*\) eas=eas-b rtt=5 predicted=10 src=static deadline=15 mode=static result=ok/JOB job=\1 eas=eas-a rtt=? deadline=15 mode=static result=deadline-miss (no answer)/'
edit "${work}/eas-a/eas-b.log" '/EAS-EXEC/d'
expect eas-a compute upf-b,upf-a "B3: eesd selected eas-a for the demo UE's jobs, expected eas-b (EAS-EXEC from 10.45.0.3: eas-a 0, eas-b 0; no job reached an EAS)"
# The wrong EAS, reached: the counts say so, and nothing claims that no job ran.
cp -R "${work}/eas-a" "${work}/eas-a-ran"
for i in 1 2 3 4 5 6 7 8 9 10; do
  sim eas-a "[demo:d443a-edge-budget] EAS-EXEC job=${i} src=10.45.0.3 eas=eas-a reqComp=100 avlComp=5 compute=20ms"
done >>"${work}/eas-a-ran/eas-a.log"
expect eas-a-ran compute upf-b,upf-a "B3: eesd selected eas-a for the demo UE's jobs, expected eas-b (EAS-EXEC from 10.45.0.3: eas-a 10, eas-b 0)"
expect_not eas-a-ran compute upf-b,upf-a "no job reached an EAS"
timeline "${work}/exec-other" compute
sim eas-a "[demo:d443a-edge-budget] EAS-EXEC job=3 src=10.45.0.3 eas=eas-a reqComp=100 avlComp=5 compute=20ms" >>"${work}/exec-other/eas-a.log"
expect exec-other compute upf-b,upf-a "B3: EAS-EXEC on eas-a for the demo UE, expected eas-b only"
timeline "${work}/on-device" compute
edit "${work}/on-device/ue.log" 's/JOB job=\([0-9]*\) eas=eas-b .*/JOB job=\1 on-device fallback reason=ees-unreachable mode=static/'
expect on-device compute upf-b,upf-a "B3: the demo UE ran its jobs on-device, expected eas-b"

# --- B4 -----------------------------------------------------------------------
timeline "${work}/seven" compute
edit "${work}/seven/ue.log" 's/JOB job=\([123]\) eas=eas-b rtt=5 predicted=10 src=static deadline=15 mode=static result=ok/JOB job=\1 eas=eas-b rtt=17 predicted=10 src=static deadline=15 mode=static result=deadline-miss/'
expect seven compute upf-b,upf-a "B4: 7/10 jobs result=ok on eas-b, need 8 of 10"
timeline "${work}/eight" compute
edit "${work}/eight/ue.log" 's/JOB job=\([12]\) eas=eas-b rtt=5 predicted=10 src=static deadline=15 mode=static result=ok/JOB job=\1 eas=eas-b rtt=17 predicted=10 src=static deadline=15 mode=static result=deadline-miss/'
expect eight compute upf-b,upf-a
# sessions: late answers, not lost ones, and the EAS's 20 ms compute.
timeline "${work}/sessions-lost" sessions
edit "${work}/sessions-lost/ue.log" 's/rtt=24 predicted=10 src=static/rtt=?/'
expect sessions-lost sessions upf-b,upf-a "B4: 0/10 jobs answered late (deadline-miss) by eas-a"
timeline "${work}/sessions-fast" sessions
edit "${work}/sessions-fast/eas-a.log" 's/compute=20ms/compute=2ms/'
expect sessions-fast sessions upf-b,upf-a "B4: 10/10 jobs answered late (deadline-miss) by eas-a and 0 EAS-EXEC with compute=20ms"

# --- C4: the pool order -------------------------------------------------------
timeline "${work}/flip" compute
edit "${work}/flip/smf.log" "s/candidates=\\[${qb} load=10 assoc=true, ${qa} load=90 assoc=true\\]/candidates=[${PA} load=90 assoc=true, ${PB} load=10 assoc=true]/"
expect flip compute upf-a,upf-b
expect flip compute upf-b,upf-a "[C4] step 1/2 missing"

# --- C6, C7 -------------------------------------------------------------------
timeline "${work}/fallback" compute
printf 'upf_d443f_lci_fallback_total{why="missing"} 1\nupf_d443f_lci_fallback_total{why="stale"} 2\n' >"${work}/fallback/metrics-upf-a.txt"
expect fallback compute upf-b,upf-a "C6: upf-a fell back to occupancy from the load act on: upf_d443f_lci_fallback_total 1 -> 3"
timeline "${work}/mismatch" compute
edit "${work}/mismatch/upf-b.log" 's/DEMO MODE ACTIVE: d443f-compute-upf=colocated-eas/DEMO MODE ACTIVE: d443f-compute-upf=sessions/'
expect mismatch compute upf-b,upf-a "C7: upf-b runs 'DEMO MODE ACTIVE: d443f-compute-upf=sessions', expected d443f-compute-upf=colocated-eas"
# eesd in the other mode is fine (it behaves the same in both); with no d443f
# banner at all it is not.
timeline "${work}/ees-other" compute
edit "${work}/ees-other/ees.log" 's/d443f-compute-upf=colocated-eas/d443f-compute-upf=sessions/'
expect ees-other compute upf-b,upf-a
timeline "${work}/ees-none" compute
edit "${work}/ees-none/ees.log" 's/,d443f-compute-upf=colocated-eas//'
expect ees-none compute upf-b,upf-a "C7: ees runs 'DEMO MODE ACTIVE: d443a-edge-budget=static', expected d443f-compute-upf=colocated-eas|sessions"

echo "all ${pass} d443f verdict checks passed"

# --- 3. The EAS sidecar
"${here}/test-sidecar.sh"
