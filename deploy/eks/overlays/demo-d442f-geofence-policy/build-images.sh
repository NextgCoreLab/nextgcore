#!/usr/bin/env bash
# Build and push the D442F images for a cluster run (nextgsim#798): D442A's
# build-images.sh (../demo-d442a-senf-tracking/build-images.sh --help) for this
# overlay, every image tagged demo-d442f-geofence-policy-<nextgcore sha8>-<nextgsim
# sha8>, and then the UE image once more with iperf3, as <tag>-iperf: nextgsim's
# docker/demo/build-ue-iperf.sh, which proves the base was reused. The UE sends the
# uplink with it and the upf pod's iperf-dn receives it. Then:
#   CORE_IMAGE_TAG=<tag> SIM_IMAGE_TAG=<tag> UE_IMAGE_TAG=<tag>-iperf SIM_SHA=<nextgsim sha> \
#     k8s/demo-check.sh d442f-geofence-policy restrict
#
# The revert arms (DEMO_VARIANT=revert-cap, revert-restore) need a pcf image built
# with reverts/<patch>.patch applied, tagged <...>-revert-<patch>
# (scenario.sh refuses any other). Nothing here builds it.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$(cd "${HERE}/../../../.." && pwd)"
SIM_DIR="${CORE_DIR}/../nextgsim"
D442A_BUILD="${D442A_BUILD:-${HERE}/../demo-d442a-senf-tracking/build-images.sh}"
if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
  exit 0
fi
die() { echo "build-images: $*" >&2; exit 1; }
# shellcheck source=/dev/null
source "${CORE_DIR}/deploy/eks/lib/image-tag.sh"
HELPER="${UE_IPERF_BUILD:-${SIM_DIR}/docker/demo/build-ue-iperf.sh}"
[[ -x "${HELPER}" ]] || die "${HELPER} is missing (nextgsim beside nextgcore)"
REGION="${AWS_REGION:-us-west-2}"
REPO_PREFIX="${REPO_PREFIX:-nextg}"
if nextg_registry_is_ecr "${REGISTRY:-}"; then
  command -v aws >/dev/null || die "aws not found; it is needed for ${REGISTRY:-the default ECR registry}"
  ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
  REGISTRY="${REGISTRY:-${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com}"
fi
export REGISTRY REPO_PREFIX
TAG="demo-d442f-geofence-policy-$(git -C "${CORE_DIR}" rev-parse --short=8 HEAD)-$(git -C "${SIM_DIR}" rev-parse --short=8 HEAD)"
if nextg_registry_has_tag "${REGISTRY}" "${REPO_PREFIX}/ue" "${TAG}-iperf" "${REGION}"; then
  die "${REPO_PREFIX}/ue:${TAG}-iperf already exists; not overwriting"
fi
D442_OVERLAY=demo-d442f-geofence-policy "${D442A_BUILD}"
UE="${REGISTRY}/${REPO_PREFIX}/ue:${TAG}"
"${HELPER}" "${UE}" "${UE}-iperf"
docker push "${UE}-iperf"
echo "CORE_IMAGE_TAG=${TAG} SIM_IMAGE_TAG=${TAG} UE_IMAGE_TAG=${TAG}-iperf SIM_SHA=$(git -C "${SIM_DIR}" rev-parse --short=12 HEAD)"
