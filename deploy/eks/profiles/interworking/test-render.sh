#!/usr/bin/env bash
# Self-test of PROFILE=interworking (#3835), with no cluster. Needs kubectl (kustomize),
# python3 with PyYAML and the nextgsim checkout next to nextgcore, as deploy-eks.sh DRY_RUN.
#
#   renders    each platform with N26 on and off: one core (no second gateway, store or policy
#              function), the settings of the NFs, the switch on all of them together, no more
#              privilege than PROFILE=epc and PROFILE=5g have
#   start      epc-run.sh of every pod that runs it, on the files that the render mounts, where
#              only the Services of the render resolve: every address of the EPC compose file is
#              replaced, and N26 has the pods' addresses on both sides
#   refusals   N26 with another value
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EKS="$(cd "${HERE}/../.." && pwd)"
T="$(mktemp -d -t nextg-iwk-XXXXXX)"
trap 'rm -rf "${T}"' EXIT

render() {   # PROFILE PLATFORM N26 DATAPLANE <file>
  local suffix="" name=".$1"
  [[ "$2" == eks ]] || suffix=".$2"
  [[ "$1" != 5g ]] || name=""
  env -u REGISTRY -u REPO_PREFIX -u EPHEMERAL_STORAGE -u S1AP_PROTOCOL DRY_RUN=true PROFILE="$1" PLATFORM="$2" \
    N26="$3" ENABLE_DATAPLANE="$4" OPENSHIFT_PROJECT=some-project OPENSHIFT_PHASE=p2 \
    "${EKS}/deploy-eks.sh" >"${T}/log" 2>&1 || { cat "${T}/log"; echo "FAIL: $1 $2 N26=$3"; exit 1; }
  mv "${EKS}/rendered.dryrun${name}${suffix}.yaml" "$5"
}

for platform in eks kind openshift; do
  render 5g "${platform}" true true "${T}/5g.yaml"
  render epc "${platform}" true true "${T}/epc.yaml"
  for n26 in true false; do
    render interworking "${platform}" "${n26}" true "${T}/iwk.yaml"
    python3 "${HERE}/check_render.py" "${platform}" "${n26}" "${T}"
    echo "ok: PLATFORM=${platform} N26=${n26}"
  done
done

if DRY_RUN=true PROFILE=interworking N26=1 "${EKS}/deploy-eks.sh" >"${T}/log" 2>&1; then
  echo "FAIL: N26=1 rendered"; exit 1
fi
grep -q '^N26=1: true or false$' "${T}/log" || { cat "${T}/log"; echo "FAIL: N26=1 refused for another reason"; exit 1; }
echo "ok: N26=1 refused"
