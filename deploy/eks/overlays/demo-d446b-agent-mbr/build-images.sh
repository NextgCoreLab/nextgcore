#!/usr/bin/env bash
# Build and push the D446B images for a k8s run (nextgsim#484).
#
#   [REGISTRY=<registry>] deploy/eks/overlays/demo-d446b-agent-mbr/build-images.sh
#
# Images, both tagged demo-d446b-agent-mbr-<nextgsim short sha>:
#   <prefix>/gnb  nextgsim's Dockerfile.gnb-local over nr-gnb built with
#                 `--features demo-d446b-agent-mbr` (the compose arms' build).
#   <prefix>/ue   the demo-only nextgsim-ue-iperf: nextgsim's Dockerfile.ue-local
#                 over the stock nr-ue and nr-cli, then nextgsim's
#                 docker/demo/build-ue-iperf.sh, which adds the pinned iperf3 and
#                 proves the base was reused. The upf pod's iperf-dn container
#                 runs this same image; nr-cli is streamed from it into the gNB.
# REGISTRY is the account's ECR by default, or any registry (kind's
# localhost:5002, say), as build-and-push.sh takes it (#2343). A tag that is
# already there is never overwritten: the script stops (nextg_registry_has_tag,
# the check build-and-push.sh uses). These are demo images, never published.
#
# Then: SIM_IMAGE_TAG=<tag> CORE_IMAGE_TAG=<an existing -6g core tag> \
#         k8s/demo-check.sh d446b-agent-mbr <mode>
# The core image needs no demo feature: pcfd, smfd and upfd run their base
# builds, as in the compose arms. It must be built from 753f257e (#2510) or
# later, whose smfd PCC rule lines name upfd's SEID form (the core chain). The gNB and UE are built without the 6g
# feature, as compose builds them; the 6g post-render does not touch gnb.yaml.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$(cd "${HERE}/../../../.." && pwd)"
SIM_DIR="$(cd "${SIM_DIR:-${CORE_DIR}/../nextgsim}" && pwd)"
# shellcheck source=../../lib/image-tag.sh
source "${CORE_DIR}/deploy/eks/lib/image-tag.sh"
REGION="${AWS_REGION:-us-west-2}"
REPO_PREFIX="${REPO_PREFIX:-nextg}"
HELPER="${SIM_DIR}/docker/demo/build-ue-iperf.sh"
[[ -x "${HELPER}" ]] \
  || { echo "${HELPER} is missing: nextgsim needs #484 S484-3a, main e530ba55 or later (the iperf image helper)" >&2; exit 1; }
TAG="demo-d446b-agent-mbr-$(git -C "${SIM_DIR}" rev-parse --short=12 HEAD)"
# Tracked changes would make the tag lie about what was built.
[[ -z "$(git -C "${SIM_DIR}" status --porcelain --untracked-files=no)" ]] \
  || { echo "nextgsim tree has uncommitted changes" >&2; exit 1; }
# The cargo target dir is outside the source tree. The binaries are then copied
# into nextgsim's binaries/ (gitignored), the build context Dockerfile.*-local expect.
TARGET_DIR="${D446B_TARGET_DIR:-/tmp/nextg-d446b-target}"
mkdir -p "${TARGET_DIR}"

if nextg_registry_is_ecr "${REGISTRY:-}"; then
  command -v aws >/dev/null || { echo "aws not found; for kind, set REGISTRY" >&2; exit 1; }
  ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
  REGISTRY="${REGISTRY:-${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com}"
fi
for repo in gnb ue; do
  if nextg_registry_has_tag "${REGISTRY}" "${REPO_PREFIX}/${repo}" "${TAG}" "${REGION}"; then
    echo "${REGISTRY}/${REPO_PREFIX}/${repo}:${TAG} already exists; not overwriting" >&2; exit 1
  fi
done

# The binaries, in the pinned toolchain image the other demo builds use
# (bookworm glibc, matching the runtime images).
docker run --rm -v "${SIM_DIR}:/src:ro" -v "${TARGET_DIR}:/tgt" -w /src -e CARGO_TARGET_DIR=/tgt \
  rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 \
  sh -c 'cargo build --release --locked -p nextgsim-gnb --features demo-d446b-agent-mbr --bin nr-gnb &&
         cargo build --release --locked -p nextgsim-ue --bin nr-ue &&
         cargo build --release --locked -p nextgsim-cli --bin nr-cli'
mkdir -p "${SIM_DIR}/binaries"
for b in nr-gnb nr-ue nr-cli; do cp "${TARGET_DIR}/release/${b}" "${SIM_DIR}/binaries/"; done

GNB="${REGISTRY}/${REPO_PREFIX}/gnb:${TAG}"
UE="${REGISTRY}/${REPO_PREFIX}/ue:${TAG}"
UE_BASE="nextgsim-ue:${TAG}-base"
docker build -f "${SIM_DIR}/Dockerfile.gnb-local" -t "${GNB}" "${SIM_DIR}"
docker build -f "${SIM_DIR}/Dockerfile.ue-local" -t "${UE_BASE}" "${SIM_DIR}"
# The UE image must carry nr-cli: scenario.sh streams it into the gNB for
# `demo metrics`, `agent-audit --json` and the runtime switch.
docker run --rm --entrypoint sh "${UE_BASE}" -c 'command -v nr-cli' >/dev/null \
  || { echo "${UE_BASE} lacks nr-cli" >&2; exit 1; }
# The helper's two ID lines (base and image) are the run's images.txt evidence.
"${HELPER}" "${UE_BASE}" "${UE}" | tee "${TARGET_DIR}/images.txt"

if nextg_registry_is_ecr "${REGISTRY}"; then
  aws ecr get-login-password --region "${REGION}" | docker login --username AWS --password-stdin "${REGISTRY}"
fi
docker push "${GNB}"
docker push "${UE}"
echo "SIM_IMAGE_TAG=${TAG}"
echo "images: ${TARGET_DIR}/images.txt (pass it to the run as D446B_IMAGES)"
