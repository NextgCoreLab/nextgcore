#!/usr/bin/env bash
# Self-test of PROFILE=demo's profile_rollout (nextgsim#480 review round 6):
# every Deployment a demo overlay renders gets a rollout wait, whatever image
# backs it. Renders the real overlays with kubectl kustomize, then runs
# profile_rollout against a stub kubectl that records each call.
#
#   d445a-fl-t8         nef and the member UEs ue-2..ue-5 are waited on
#   d441e-model-retrain nwdaf-mtlf and nwdaf-anlf are waited on, and no
#                       Deployment named after the nwdaf image is
#   d445e-nwdaf-hfl     the FL server and both clients are waited on
#   d446c-agent-oauth   nwdaf and the gNB, whose agents run in it, are waited on
#   every overlay       its core images are in PROFILE_CORE_NFS
#   a failing rollout   warns, and profile_rollout still returns 0
#   no render           warns, and only the 5G waits run
#   a partial render    (OpenShift's p1, #2561) no wait on what it lacks; one
#                       line names those
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EKS="$(cd "${HERE}/../.." && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "not ok - kubectl is needed to render the overlays"; exit 1; }
T="$(mktemp -d)"; trap 'rm -rf "${T}"' EXIT
mkdir -p "${T}/bin"
# The stub: records every call; `rollout status` fails for the Deployment in
# STUB_FAIL, everything else succeeds.
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"${STUB_LOG}"
[[ "$1 $2" == "rollout status" && -n "${STUB_FAIL:-}" && "$3" == "deployment/${STUB_FAIL}" ]] && exit 1
exit 0
STUB
chmod +x "${T}/bin/kubectl"

n=0 bad=0
ok()  { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

# run OVERLAY RENDER [FAIL] -> the stub log in ${T}/log, the output in ${T}/out
run() {
  : >"${T}/log"
  (
    log()  { echo "[log] $*"; }
    warn() { echo "[warn] $*"; }
    # shellcheck source=../../lib/profile.sh
    source "${EKS}/lib/profile.sh"
    DEMO_OVERLAY="$1" nextg_load_profile demo || exit 3
    NAMESPACE=nextg-demo RENDERED="$2" STUB_LOG="${T}/log" STUB_FAIL="${3:-}" \
      PATH="${T}/bin:${PATH}" profile_rollout
  ) >"${T}/out" 2>&1
}
waited() { grep -qx "rollout status deployment/$1 -n nextg-demo --timeout=300s" "${T}/log"; }

for o in demo-d445a-fl-t8 demo-d441e-model-retrain demo-d445e-nwdaf-hfl demo-d446c-agent-oauth; do
  "${REAL_KUBECTL}" kustomize "${EKS}/overlays/${o}" >"${T}/${o}.yaml" \
    || { nok "render ${o}"; continue; }
done

run demo-d445a-fl-t8 "${T}/demo-d445a-fl-t8.yaml"; rc=$?
[[ ${rc} == 0 ]] && ok "d445a: profile_rollout returns 0" || nok "d445a: rc ${rc}: $(cat "${T}/out")"
for d in nef ue-2 ue-3 ue-4 ue-5 nrf upf; do
  waited "${d}" && ok "d445a: waits on ${d}" || nok "d445a: no wait on ${d}"
done
grep -q "rollout status statefulset/mongodb" "${T}/log" \
  && ok "d445a: the 5G waits still run first" || nok "d445a: no 5G mongodb wait"

run demo-d441e-model-retrain "${T}/demo-d441e-model-retrain.yaml"; rc=$?
[[ ${rc} == 0 ]] && ok "d441e: profile_rollout returns 0" || nok "d441e: rc ${rc}: $(cat "${T}/out")"
for d in nwdaf-mtlf nwdaf-anlf; do
  waited "${d}" && ok "d441e: waits on ${d}" || nok "d441e: no wait on ${d}"
done
waited nwdaf && nok "d441e: waits on a Deployment named after the nwdaf image" \
  || ok "d441e: no wait on the nonexistent nwdaf Deployment"

run demo-d445e-nwdaf-hfl "${T}/demo-d445e-nwdaf-hfl.yaml"; rc=$?
[[ ${rc} == 0 ]] && ok "d445e: profile_rollout returns 0" || nok "d445e: rc ${rc}: $(cat "${T}/out")"
for d in nwdaf-fl-server nwdaf-fl-c1 nwdaf-fl-c2; do
  waited "${d}" && ok "d445e: waits on ${d}" || nok "d445e: no wait on ${d}"
done

run demo-d446c-agent-oauth "${T}/demo-d446c-agent-oauth.yaml"; rc=$?
[[ ${rc} == 0 ]] && ok "d446c: profile_rollout returns 0" || nok "d446c: rc ${rc}: $(cat "${T}/out")"
for d in nwdaf gnb; do
  waited "${d}" && ok "d446c: waits on ${d}" || nok "d446c: no wait on ${d}"
done

run demo-d445a-fl-t8 "${T}/demo-d445a-fl-t8.yaml" nef; rc=$?
[[ ${rc} == 0 ]] && grep -q '^\[warn\] nef not ready' "${T}/out" \
  && ok "a failing rollout warns and returns 0" || nok "failing rollout: rc ${rc}: $(cat "${T}/out")"

# OpenShift's p1 drops the data plane, the RAN and observability: the same
# render without them (needs python3 with PyYAML, as deploy-eks.sh does).
python3 -c '
import sys, yaml
drop = {"upf", "gnb", "prometheus", "grafana", "jaeger"}
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and not (
    d["kind"] == "Deployment" and (d["metadata"]["name"] in drop or d["metadata"]["name"].startswith("ue")))]
yaml.safe_dump_all(docs, open(sys.argv[2], "w"))' "${T}/demo-d445a-fl-t8.yaml" "${T}/p1.yaml"
run demo-d445a-fl-t8 "${T}/p1.yaml"; rc=$?
skipped="not rendered, no wait: deployment/upf deployment/prometheus deployment/grafana deployment/jaeger deployment/gnb deployment/ue"
if [[ ${rc} == 0 ]] && grep -qx "\[log\] ${skipped}" "${T}/out" && waited nrf && waited amf && waited nef \
  && ! waited upf && ! waited gnb && ! waited ue && ! waited ue-2 && ! grep -q 'not ready' "${T}/out"; then
  ok "partial render: no wait on what it lacks, one line names them"
else nok "partial render: rc ${rc}: $(cat "${T}/out")"; fi
run demo-d445a-fl-t8 "${T}/demo-d445a-fl-t8.yaml"
if grep -q 'not rendered' "${T}/out"; then nok "full render: logs a skipped wait"; else ok "full render: no skipped wait"; fi

run demo-d445a-fl-t8 ""; rc=$?
if [[ ${rc} == 0 ]] && grep -q '^\[warn\] no rendered manifest' "${T}/out" && ! waited nef && waited nrf; then
  ok "no render: warns, only the 5G waits"
else nok "no render: rc ${rc}: $(cat "${T}/out")"; fi

# Every core image of an overlay is in its list, so that build-and-push.sh builds it. An overlay
# with a build-images.sh of its own builds others as well.
unlisted() { # OVERLAY: the images of its render that PROFILE_CORE_NFS does not have
  "${REAL_KUBECTL}" kustomize "${EKS}/overlays/$1" >"${T}/images.yaml" || { echo "no render"; return; }
  comm -13 <(
    log() { :; }; warn() { :; }
    # shellcheck source=../../lib/profile.sh
    source "${EKS}/lib/profile.sh"
    DEMO_OVERLAY="$1" nextg_load_profile demo >/dev/null 2>&1 && printf '%s\n' "${PROFILE_CORE_NFS[@]%%:*}" | sort -u
  ) <(sed -nE 's|^ *-? *image: "?nextgcore-rust/([a-z0-9-]+).*|\1|p' "${T}/images.yaml" | sort -u) | xargs
}
missing=""
for d in "${EKS}"/overlays/*/kustomization.yaml; do
  o="$(basename "$(dirname "${d}")")"
  [[ ! -e "${EKS}/overlays/${o}/build-images.sh" ]] || continue
  m="$(unlisted "${o}")"
  [[ -z "${m}" ]] || missing+=" ${o}: ${m};"
done
[[ -z "${missing}" ]] && ok "each overlay's core images are in its list" || nok "not in PROFILE_CORE_NFS:${missing}"
echo "1..${n}"
[[ ${bad} == 0 ]]
