#!/usr/bin/env bash
# Build and push the D446C gNB image for a k8s run (nextgsim#485).
#
#   [REGISTRY=<registry>] deploy/eks/overlays/demo-d446c-agent-oauth/build-images.sh
#
# <prefix>/gnb:demo-d446c-agent-oauth-<nextgsim short sha> is nextgsim's
# Dockerfile.gnb-local over nr-gnb built with `--features demo-d446c-agent-oauth`. That
# feature turns on raw-bearer, which sends a forged token (agent C), so this image is a
# demo image and never a release. The UE is the stock one: pass UE_IMAGE_TAG.
# REGISTRY is the account's ECR by default, or any registry (kind's localhost:5002,
# say), as build-and-push.sh takes it (#2343). A tag that exists is never overwritten.
#
# The core images come from build-and-push.sh with PROFILE=demo and
# DEMO_OVERLAY=demo-d446c-agent-oauth, which builds nwdafd with the demo's feature. The
# nwdaf image of a revert arm is built the same way from a tree with that patch of
# reverts/ applied; its tag must end in revert-<patch name> (scenario.sh checks it).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$(cd "${HERE}/../../../.." && pwd)"
SIM_DIR="$(cd "${SIM_DIR:-${CORE_DIR}/../nextgsim}" && pwd)"
# shellcheck source=../../lib/image-tag.sh
source "${CORE_DIR}/deploy/eks/lib/image-tag.sh"
REGION="${AWS_REGION:-us-west-2}"
REPO_PREFIX="${REPO_PREFIX:-nextg}"
TAG="demo-d446c-agent-oauth-$(git -C "${SIM_DIR}" rev-parse --short=12 HEAD)"
# Tracked changes would make the tag lie about what was built.
[[ -z "$(git -C "${SIM_DIR}" status --porcelain --untracked-files=no)" ]] \
  || { echo "nextgsim tree has uncommitted changes" >&2; exit 1; }
TARGET_DIR="${D446C_TARGET_DIR:-/tmp/nextg-d446c-target}"
mkdir -p "${TARGET_DIR}"

if nextg_registry_is_ecr "${REGISTRY:-}"; then
  command -v aws >/dev/null || { echo "aws not found; for kind, set REGISTRY" >&2; exit 1; }
  ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
  REGISTRY="${REGISTRY:-${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com}"
fi
GNB="${REGISTRY}/${REPO_PREFIX}/gnb:${TAG}"
if nextg_registry_has_tag "${REGISTRY}" "${REPO_PREFIX}/gnb" "${TAG}" "${REGION}"; then
  echo "${GNB} already exists; not overwriting" >&2; exit 1
fi

# In the pinned toolchain image the other demo builds use (bookworm glibc, matching the
# runtime image), then into nextgsim's binaries/ (gitignored), which the Dockerfile reads.
docker run --rm -v "${SIM_DIR}:/src:ro" -v "${TARGET_DIR}:/tgt" -w /src -e CARGO_TARGET_DIR=/tgt \
  rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 \
  cargo build --release --locked -p nextgsim-gnb --features demo-d446c-agent-oauth --bin nr-gnb
mkdir -p "${SIM_DIR}/binaries"
cp "${TARGET_DIR}/release/nr-gnb" "${SIM_DIR}/binaries/"
docker build -f "${SIM_DIR}/Dockerfile.gnb-local" -t "${GNB}" "${SIM_DIR}"

if nextg_registry_is_ecr "${REGISTRY}"; then
  aws ecr get-login-password --region "${REGION}" | docker login --username AWS --password-stdin "${REGISTRY}"
fi
docker push "${GNB}"
echo "SIM_IMAGE_TAG=${TAG}"
