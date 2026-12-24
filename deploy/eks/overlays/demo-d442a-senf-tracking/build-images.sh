#!/usr/bin/env bash
# Build and push the D442A images for a cluster run (nextgsim#469 C8, Act 1).
#
#   deploy/eks/overlays/demo-d442a-senf-tracking/build-images.sh
#   REGISTRY=localhost:5002 deploy/eks/overlays/demo-d442a-senf-tracking/build-images.sh
#
# D442_OVERLAY picks the overlay the images are for (default this one):
# demo-d442s-sense-to-connect (nextgsim#451 K, whose build-images.sh sets it)
# builds senfd and the gNB with demo-d442s-sense-to-connect instead, which
# implies demo-d442a-senf-tracking in both trees. demo-d442f-geofence-policy
# (nextgsim#798) builds pcfd with its feature, and senfd and the gNB as here.
# Everything else is the same.
#
# One tag for every image, <overlay>-<nextgcore sha8>-<nextgsim sha8>,
# the HEADs of the two trees the binaries are built from:
#   <prefix>/{nrf,amf,smf,upf,ausf,udm,udr,pcf,nssf,bsf,senf}
#            the demo profile's NFs (PROFILE=demo DEMO_OVERLAY=this overlay):
#            the 6G features plus senfd's overlay feature, from
#            build-and-push.sh;
#   <prefix>/afprobe   the AF, the nextgcore-sbi example nsenf_af_probe, in
#            Dockerfile.nf (the nextgcore user, uid 999). It is not a workspace
#            package, so the profile does not list it and this script builds
#            and pushes it itself (deploy-eks.sh rewrites
#            nextgcore-rust/afprobe:latest like any core image);
#   <prefix>/gnb  nr-gnb with the overlay's feature (demo-d442a-senf-tracking);
#   <prefix>/ue   the default nr-ue, carrying nr-cli (built beside it into
#            nextgsim's binaries/, gitignored): both gNB pods copy nr-cli from
#            the UE image for the biased and overconfident variants.
#
# REGISTRY: unset or an ECR host, the account's ECR (aws CLI and credentials;
# every <prefix>/<repo> must exist, none is created). Anything else, kind's
# local registry say, is read with `docker manifest inspect` and pushed with
# docker alone (deploy/eks/overlays/README.md, #2343).
#
# The binaries must be Linux ELF for the nodes' architecture (DOCKER_ARCH, amd64
# or arm64, default the host's): a host build on macOS is Mach-O, and its pods
# would fail with an exec format error. Run this on Linux, or in
# rust:1.95.0-bookworm (the base of docker/rust/Dockerfile.builder) with docker
# reachable; the images are bookworm-slim, and a binary linked against a newer
# glibc fails there.
#
# It refuses to start when a tree has uncommitted changes, when nextgsim is not
# checked out beside nextgcore, or when the tag already exists for any image (a
# tag is never overwritten), and to push when a binary is not an ELF for
# DOCKER_ARCH. Every build goes to one target directory, D442A_TARGET_DIR
# (default /tmp/nextg-d442a-target), core/ and sim/ beneath it.
#
# Then:
#   CORE_IMAGE_TAG=<tag> SIM_IMAGE_TAG=<tag> SIM_SHA=<nextgsim sha> \
#     k8s/demo-check.sh d442a-senf-tracking honest
set -euo pipefail
OVERLAY="${D442_OVERLAY:-demo-d442a-senf-tracking}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$(cd "${HERE}/../../../.." && pwd)"
SIM_DIR="${CORE_DIR}/../nextgsim"
if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
  exit 0
fi
die() { echo "build-images: $*" >&2; exit 1; }
case "${OVERLAY}" in
  demo-d442a-senf-tracking | demo-d442s-sense-to-connect) GNB_FEATURE="${OVERLAY}" ;;
  demo-d442f-geofence-policy) GNB_FEATURE=demo-d442a-senf-tracking ;;
  *) die "D442_OVERLAY=${OVERLAY}: demo-d442a-senf-tracking, demo-d442s-sense-to-connect or demo-d442f-geofence-policy" ;;
esac
[[ -d "${SIM_DIR}/.git" || -f "${SIM_DIR}/.git" ]] || die "no nextgsim checkout at ${SIM_DIR}"
SIM_DIR="$(cd "${SIM_DIR}" && pwd)"
for d in "${CORE_DIR}" "${SIM_DIR}"; do
  [[ -z "$(git -C "${d}" status --porcelain --untracked-files=no)" ]] \
    || die "${d} has uncommitted changes"
done
TAG="${OVERLAY}-$(git -C "${CORE_DIR}" rev-parse --short=8 HEAD)-$(git -C "${SIM_DIR}" rev-parse --short=8 HEAD)"
TARGET_DIR="${D442A_TARGET_DIR:-/tmp/nextg-d442a-target}"
CORE_BIN_DIR="${TARGET_DIR}/core-bin"
REGION="${AWS_REGION:-us-west-2}"
REPO_PREFIX="${REPO_PREFIX:-nextg}"

case "${DOCKER_ARCH:-$(uname -m)}" in
  amd64 | x86_64) DOCKER_ARCH=amd64; ELF_MACHINE=x86-64 ;;
  arm64 | aarch64) DOCKER_ARCH=arm64; ELF_MACHINE="ARM aarch64" ;;
  *) die "DOCKER_ARCH ${DOCKER_ARCH:-$(uname -m)}: amd64 or arm64" ;;
esac
# check_elf FILE...: each is an ELF 64-bit executable for DOCKER_ARCH.
check_elf() {
  local f desc
  for f in "$@"; do
    [[ -f "${f}" ]] || die "${f}: missing"
    desc="$(file -b "${f}" | head -1)"
    [[ "${desc}" == "ELF 64-bit LSB "*", ${ELF_MACHINE},"* ]] \
      || die "${f}: not an ELF 64-bit LSB file for linux/${DOCKER_ARCH} (${desc}); build it on Linux or in rust:1.95.0-bookworm"
  done
}

# The demo profile's NF list and features, for this overlay.
# shellcheck disable=SC1091  # deploy/eks/lib/profile.sh, resolved at run time
source "${CORE_DIR}/deploy/eks/lib/profile.sh"
# shellcheck disable=SC1091  # deploy/eks/lib/image-tag.sh, resolved at run time
source "${CORE_DIR}/deploy/eks/lib/image-tag.sh"
export DEMO_OVERLAY="${OVERLAY}"
nextg_load_profile demo
[[ " ${PROFILE_CORE_NFS[*]} " == *" senf:nextgcore-senfd "* ]] \
  || die "profiles/demo/profile.env lists no senf for ${OVERLAY}"

# Every image's repo, and the tag nowhere yet.
REPOS=(afprobe gnb ue)
for e in "${PROFILE_CORE_NFS[@]}"; do REPOS+=("${e%%:*}"); done
ECR=false
if nextg_registry_is_ecr "${REGISTRY:-}"; then
  ECR=true
  command -v aws >/dev/null || die "aws not found; it is needed for ${REGISTRY:-the default ECR registry}"
  ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
  REGISTRY="${REGISTRY:-${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com}"
fi
exists() {   # <repo>: whether <repo>:TAG is in the registry
  if [[ "${ECR}" == true ]]; then
    aws ecr describe-images --region "${REGION}" --repository-name "${REPO_PREFIX}/$1" \
      --image-ids imageTag="${TAG}" >/dev/null 2>&1
    return
  fi
  case "${REGISTRY}" in
    localhost | localhost:* | 127.* | '[::1]' | '[::1]':*)
      docker manifest inspect --insecure "${REGISTRY}/${REPO_PREFIX}/$1:${TAG}" >/dev/null 2>&1 ;;
    *) docker manifest inspect "${REGISTRY}/${REPO_PREFIX}/$1:${TAG}" >/dev/null 2>&1 ;;
  esac
}
for repo in "${REPOS[@]}"; do
  if [[ "${ECR}" == true ]]; then
    aws ecr describe-repositories --region "${REGION}" --repository-names "${REPO_PREFIX}/${repo}" \
      >/dev/null 2>&1 || die "ECR repository ${REPO_PREFIX}/${repo} is missing; not creating it"
  fi
  if exists "${repo}"; then die "${REPO_PREFIX}/${repo}:${TAG} already exists; not overwriting"; fi
done

# The core binaries: exactly the demo profile's NFs and cargo features, and the AF.
pkgs=(); feats=()
for e in "${PROFILE_CORE_NFS[@]}"; do pkgs+=(-p "${e#*:}"); done
for f in ${PROFILE_CARGO_FEATURES}; do feats+=(--features "${f}"); done
(cd "${CORE_DIR}/src" && CARGO_TARGET_DIR="${TARGET_DIR}/core" cargo build --release --locked "${pkgs[@]}" "${feats[@]}")
(cd "${CORE_DIR}/src" && CARGO_TARGET_DIR="${TARGET_DIR}/core" cargo build --release --locked -p nextgcore-sbi --example nsenf_af_probe)
mkdir -p "${CORE_BIN_DIR}"
for e in "${PROFILE_CORE_NFS[@]}"; do cp "${TARGET_DIR}/core/release/${e#*:}" "${CORE_BIN_DIR}/"; done
AF_CTX="$(mktemp -d -t nextg-d442a-af-XXXXXX)"
trap 'rm -rf -- "${AF_CTX}"' EXIT
mkdir -p "${AF_CTX}/binaries"
cp "${TARGET_DIR}/core/release/examples/nsenf_af_probe" "${AF_CTX}/binaries/"

# The simulator binaries, into nextgsim's binaries/ (the Dockerfiles' context).
(cd "${SIM_DIR}" && CARGO_TARGET_DIR="${TARGET_DIR}/sim" GNB_FEATURE="${GNB_FEATURE}" sh -c '
  cargo build --release --locked -p nextgsim-gnb --features "${GNB_FEATURE}" --bin nr-gnb &&
  cargo build --release --locked -p nextgsim-ue --bin nr-ue &&
  cargo build --release --locked -p nextgsim-cli --bin nr-cli')
mkdir -p "${SIM_DIR}/binaries"
for b in nr-gnb nr-ue nr-cli; do
  if [[ -f "${SIM_DIR}/binaries/${b}" ]] && ! cmp -s "${TARGET_DIR}/sim/release/${b}" "${SIM_DIR}/binaries/${b}"; then
    echo "note: replacing ${SIM_DIR}/binaries/${b} (a different file) with this build's"
  fi
  cp "${TARGET_DIR}/sim/release/${b}" "${SIM_DIR}/binaries/"
done
check_elf "${CORE_BIN_DIR}"/* "${AF_CTX}/binaries/nsenf_af_probe" \
  "${SIM_DIR}/binaries/nr-gnb" "${SIM_DIR}/binaries/nr-ue" "${SIM_DIR}/binaries/nr-cli"
echo "every binary is an ELF for linux/${DOCKER_ARCH} (${ELF_MACHINE})"

if [[ "${ECR}" == true ]]; then
  aws ecr get-login-password --region "${REGION}" | docker login --username AWS --password-stdin "${REGISTRY}"
fi
# The AF first; build-and-push.sh then builds nextgcore-core:latest again (a
# no-op from the cache) and every profile image.
docker build -f "${CORE_DIR}/docker/rust/Dockerfile.core" -t nextgcore-core:latest "${CORE_DIR}/docker/rust"
docker build -f "${CORE_DIR}/docker/rust/Dockerfile.nf" --build-arg CORE_IMAGE=nextgcore-core:latest \
  --build-arg NF_NAME=nsenf_af_probe -t "${REGISTRY}/${REPO_PREFIX}/afprobe:${TAG}" "${AF_CTX}"
docker push "${REGISTRY}/${REPO_PREFIX}/afprobe:${TAG}"

# The core NFs, the gNB and the UE. build-and-push.sh never re-pushes an
# existing tag; on ECR every repo exists (above), so it creates none.
PROFILE=demo DEMO_OVERLAY="${OVERLAY}" IMAGE_TAG="${TAG}" CORE_BIN_DIR="${CORE_BIN_DIR}" \
  REGISTRY="${REGISTRY}" REPO_PREFIX="${REPO_PREFIX}" "${CORE_DIR}/deploy/eks/build-and-push.sh"
echo "CORE_IMAGE_TAG=${TAG} SIM_IMAGE_TAG=${TAG} SIM_SHA=$(git -C "${SIM_DIR}" rev-parse --short=12 HEAD)"
