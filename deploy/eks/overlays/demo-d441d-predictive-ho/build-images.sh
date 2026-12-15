#!/usr/bin/env bash
# Build and push the D441D images for an EKS run (nextgsim#467).
#
#   deploy/eks/overlays/demo-d441d-predictive-ho/build-images.sh <onnxruntime wheel>
#   deploy/eks/overlays/demo-d441d-predictive-ho/build-images.sh --help   # the pins
#
# The wheel is onnxruntime 1.23.2 for cp311 manylinux_2_27 and the images'
# architecture, from PyPI (`pip download onnxruntime==1.23.2 --no-deps
# --only-binary=:all: --platform manylinux_2_27_<x86_64|aarch64>
# --python-version 3.11`, or nextgsim's scripts/fetch-onnxruntime.sh).
#
# The images are built for the Docker server's architecture (amd64 -> x86_64,
# arm64 -> aarch64): every build, here and in build-and-push.sh, runs with
# DOCKER_DEFAULT_PLATFORM=linux/<that architecture>, which replaces any value
# the shell had (the docker CLI applies it to every build). ORT_PLATFORM, if
# set, must name that same architecture, or the script stops. EKS nodes are x86_64
# (devtest1: t3.xlarge, AL2023_x86_64_STANDARD), so EKS images need an amd64
# Docker server; aarch64 images are for kind on Docker Desktop (Apple silicon).
#
# The pins, both architectures' wheel and library sha256s, are nextgsim's
# scripts/ort-pins.env (nextgsim#635), committed in the sibling checkout, as
# scenario.sh reads d441d_score.py there. There is no override: build-and-push.sh
# builds the UE from that same checkout. A re-pin is one edit, in nextgsim.
# The wheel's sha256 is checked before anything is extracted, then that of the
# libonnxruntime it carries; either mismatch stops the build, and both are
# logged. Only the C library is used.
#
# kind (Docker Desktop on arm64, nextgsim#467; not EKS): the local recipe of
# nextgcore#1346: a local registry stands in for ECR, and an `aws` stub answers
# only the calls this script and deploy-eks.sh make. The cluster runs
# kindest/node:v1.34.0. Then
#   KUBE_CONTEXT=kind-<cluster> KIND_SKIP_INTERNET_TCP=true OUT_ROOT=/tmp/kind-val/demos \
#     IMAGE_TAG=<tag> CORE_IMAGE_TAG=<tag> SIM_IMAGE_TAG=<tag> SIM_SHA=<sha> \
#     k8s/demo-check.sh d441d-predictive-ho <mode>
# IMAGE_TAG is set explicitly: deploy-eks.sh otherwise derives the nextgcore
# tag with git, and under an x86_64 Homebrew bash on Apple silicon that git goes
# through an xcrun that cannot load ("cannot derive nextgcore image tag").
# KIND_SKIP_INTERNET_TCP is nextgcore#2339 (#2325): it reports the base e2e's
# internet-TCP check, which a pod on Docker Desktop cannot pass, as SKIPPED. A
# demo-check.sh without that change ignores the variable.
#
# One tag for every image, demo-d441d-predictive-ho-<nextgcore sha8>-<nextgsim sha8>,
# the HEADs of the two trees the binaries are built from (the D440C scheme):
#   nextg/{nrf,amf,smf,upf,ausf,udm,udr,pcf,nssf,bsf}
#            the demo profile's NFs and features (PROFILE=demo, this overlay):
#            stock 6G core, D441D changes no core NF; from build-and-push.sh.
#   nextg/gnb  nextgsim's Dockerfile.gnb-local over nr-gnb built with
#            `demo-d441d-predictive-ho,demo-d446a-agent-conflict` (one image for
#            every arm; the D446A key is set only in the conflict variant), plus
#            ONE layer adding nr-cli (scenario.sh reads the gNB through it) and
#            libonnxruntime at /usr/local/lib/onnxruntime/ (mode onnx). Pushed
#            first, so build-and-push.sh finds the tag and does not build its own.
#   nextg/ue   the default nr-ue, from build-and-push.sh.
#
# Every binary that goes into an image must be an ELF 64-bit LSB executable or
# library for the image's architecture (`file -b`), or no image is built:
#   - the core NFs, nr-gnb, nr-ue, nr-cli and libonnxruntime, built or
#     extracted here (nr-cli is copied where both sim images read it);
#   - every other binaries/ file the sim images' Dockerfiles COPY. The list is
#     read from the Dockerfiles, so a newly copied binary is checked too; a
#     binaries/ source that is a directory or holds a variable cannot be
#     listed, and stops the script. One this script does not build
#     (semantic-sink, when present) is checked for its architecture, not its
#     commit.
# A host build on macOS is Mach-O, and its pods would fail with an exec format
# error. Build in rust:1.95.0-bookworm for the image's architecture (the base of
# docker/rust/Dockerfile.builder): the images are bookworm-slim, and a binary
# linked against a newer glibc fails there.
# It overwrites nextgsim's binaries/nr-gnb, nr-ue and nr-cli (gitignored) with
# this build's, and says so when a different file was there: an nr-cli staged
# there by hand (d440a and d440c copy it into their gNBs) is replaced.
# It refuses to start when a tree has uncommitted changes, when a nextg/<repo>
# is missing (it never creates one), or when the tag already exists in any of
# them (a tag is never overwritten). These are devtest1 demo images only.
# Every build goes to one target directory, D441D_TARGET_DIR (default
# /tmp/nextg-d441d-target), core/ and sim/ beneath it.
#
# Then:
#   CORE_IMAGE_TAG=<tag> SIM_IMAGE_TAG=<tag> SIM_SHA=<nextgsim sha> \
#     flock /tmp/eks-nextg-demo.lock k8s/demo-check.sh d441d-predictive-ho <mode>
set -euo pipefail
OVERLAY=demo-d441d-predictive-ho

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$(cd "${HERE}/../../../.." && pwd)"
SIM_DIR="${CORE_DIR}/../nextgsim"
PINS="${SIM_DIR}/scripts/ort-pins.env"
if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
  if [[ -f "${PINS}" ]]; then
    # shellcheck disable=SC1090,SC1091  # nextgsim's scripts/ort-pins.env, resolved at run time
    source "${PINS}"
    echo "pins (${PINS}): onnxruntime ${ORT_VERSION}, ${ORT_LIB}"
    echo "  x86_64   wheel ${ORT_WHEEL_SHA256_X86_64}  lib ${ORT_LIB_SHA256_X86_64}"
    echo "  aarch64  wheel ${ORT_WHEEL_SHA256_AARCH64}  lib ${ORT_LIB_SHA256_AARCH64}"
  else
    echo "pins: no ${PINS} (nextgsim, with nextgsim#635, checked out beside nextgcore)"
  fi
  exit 0
fi
command -v file >/dev/null \
  || { echo "no file(1): it checks every binary's architecture (Debian: apt-get install file)" >&2; exit 1; }
[[ -d "${SIM_DIR}" ]] || { echo "no nextgsim checked out beside nextgcore (${SIM_DIR})" >&2; exit 1; }
SIM_DIR="$(cd "${SIM_DIR}" && pwd)"
PINS="${SIM_DIR}/scripts/ort-pins.env"
[[ -f "${PINS}" ]] || { echo "no ${PINS}: the ONNX Runtime pins are nextgsim's (nextgsim#635)" >&2; exit 1; }
git -C "${SIM_DIR}" ls-files --error-unmatch scripts/ort-pins.env >/dev/null 2>&1 \
  || { echo "${PINS} is untracked: the pins must be nextgsim's committed ones (nextgsim#635)" >&2; exit 1; }
# shellcheck disable=SC1090,SC1091  # nextgsim's scripts/ort-pins.env, resolved at run time
source "${PINS}"
WHEEL="${1:?usage: $0 <onnxruntime ${ORT_VERSION} cp311 manylinux_2_27 wheel for the image architecture> (or --help)}"
# The images are the Docker server's architecture (pinned below for every
# build): the binaries and the ONNX Runtime must be that one too.
SERVER_ARCH="$(docker version -f '{{.Server.Arch}}' 2>/dev/null || true)"
case "${SERVER_ARCH}" in
  amd64 | x86_64) SERVER_PLATFORM=x86_64; DOCKER_ARCH=amd64 ;;
  arm64 | aarch64) SERVER_PLATFORM=aarch64; DOCKER_ARCH=arm64 ;;
  *) echo "unknown Docker server architecture '${SERVER_ARCH}' (is the Docker server up?)" >&2; exit 1 ;;
esac
# The docker CLI builds for DOCKER_DEFAULT_PLATFORM when it is set: pin it to the
# server's, for every build here and in build-and-push.sh.
if [[ -n "${DOCKER_DEFAULT_PLATFORM:-}" && "${DOCKER_DEFAULT_PLATFORM}" != "linux/${DOCKER_ARCH}" ]]; then
  echo "note: DOCKER_DEFAULT_PLATFORM=${DOCKER_DEFAULT_PLATFORM} replaced by linux/${DOCKER_ARCH}, the Docker server's"
fi
export DOCKER_DEFAULT_PLATFORM="linux/${DOCKER_ARCH}"
case "${ORT_PLATFORM:-${SERVER_PLATFORM}}" in
  x86_64 | aarch64) ;;
  *) echo "ORT_PLATFORM=${ORT_PLATFORM}: no pinned ONNX Runtime for it (x86_64 or aarch64)" >&2; exit 1 ;;
esac
if [[ "${ORT_PLATFORM:-${SERVER_PLATFORM}}" != "${SERVER_PLATFORM}" ]]; then
  want=amd64
  if [[ "${ORT_PLATFORM}" == aarch64 ]]; then want=arm64; fi
  echo "ORT_PLATFORM=${ORT_PLATFORM}, but the Docker server builds ${DOCKER_ARCH} images;" \
    "build where the Docker server is ${want}" >&2
  exit 1
fi
ORT_PLATFORM="${SERVER_PLATFORM}"
case "${ORT_PLATFORM}" in
  x86_64) WHEEL_SHA256="${ORT_WHEEL_SHA256_X86_64}"; LIB_SHA256="${ORT_LIB_SHA256_X86_64}"; ELF_MACHINE="x86-64" ;;
  aarch64) WHEEL_SHA256="${ORT_WHEEL_SHA256_AARCH64}"; LIB_SHA256="${ORT_LIB_SHA256_AARCH64}"; ELF_MACHINE="ARM aarch64" ;;
esac
LIB="${ORT_LIB}"
# Each file must be an ELF of the image's architecture, or no image is built.
check_elf() {
  local f desc
  for f in "$@"; do
    desc="$(file -b "${f}" | head -1)"
    [[ "${desc}" == "ELF 64-bit LSB "*", ${ELF_MACHINE},"* ]] || {
      echo "${f}: not an ELF 64-bit LSB file for ${ORT_PLATFORM} (${desc});" \
        "build it in rust:1.95.0-bookworm for linux/${DOCKER_ARCH}" >&2
      exit 1
    }
  done
}
# sim_copied: every file the sim images COPY from binaries/, one per line: the
# binaries/ sources of Dockerfile.gnb-local (the gNB base, built below) and of
# each of the profile's sim Dockerfiles, expanded in that image's build context
# as Docker expands them (binaries/nr-cl[i] names nr-cli only when it is there).
# Every token of every non-comment line is read, so a COPY split over lines is
# read too. A binaries/ source that holds a variable, or names a directory,
# cannot be listed file by file: it fails, so nothing goes in unchecked.
sim_copied() {
  local entry df ctx dir line tok f
  local -a toks
  for entry in "gnb:Dockerfile.gnb-local:.:" "${PROFILE_SIM_IMAGES[@]}"; do
    IFS=: read -r _ df ctx _ <<< "${entry}"
    dir="${SIM_DIR}"
    if [[ "${ctx}" != . ]]; then dir="${SIM_DIR}/${ctx}"; fi
    [[ -f "${SIM_DIR}/${df}" ]] || { echo "no ${SIM_DIR}/${df}" >&2; return 1; }
    while IFS= read -r line; do
      if [[ "${line}" =~ ^[[:space:]]*# ]]; then continue; fi
      read -r -a toks <<< "${line}"
      for tok in "${toks[@]+"${toks[@]}"}"; do
        # The JSON form, ["binaries/x", "dest"], quotes each source.
        tok="${tok#\[}"; tok="${tok#\"}"; tok="${tok%\",}"; tok="${tok%\"\]}"; tok="${tok%\"}"
        if [[ "${tok}" != binaries/* ]]; then continue; fi
        if [[ "${tok}" == *'$'* ]]; then
          echo "${df}: COPY source ${tok} holds a variable: list its binaries by name" >&2
          return 1
        fi
        # shellcheck disable=SC2206  # tok is a pattern, expanded in the context
        for f in "${dir}/"${tok}; do
          if [[ -d "${f}" ]]; then
            echo "${df}: COPY source ${tok} matches directory ${f#"${dir}/"}: list its binaries by name" >&2
            return 1
          fi
          if [[ -f "${f}" ]]; then echo "${f}"; fi
        done
      done
    done < "${SIM_DIR}/${df}"
  done
}
REGION="${AWS_REGION:-us-west-2}"
REPO_PREFIX="${REPO_PREFIX:-nextg}"
for d in "${CORE_DIR}" "${SIM_DIR}"; do
  [[ -z "$(git -C "${d}" status --porcelain --untracked-files=no)" ]] \
    || { echo "${d} has uncommitted changes" >&2; exit 1; }
done
TAG="${OVERLAY}-$(git -C "${CORE_DIR}" rev-parse --short=8 HEAD)-$(git -C "${SIM_DIR}" rev-parse --short=8 HEAD)"
TARGET_DIR="${D441D_TARGET_DIR:-/tmp/nextg-d441d-target}"
CORE_BIN_DIR="${TARGET_DIR}/core-bin"

echo "ONNX Runtime ${ORT_VERSION} ${ORT_PLATFORM}: wheel sha256 ${WHEEL_SHA256}, library sha256 ${LIB_SHA256}"
echo "${WHEEL_SHA256}  ${WHEEL}" | sha256sum -c -
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT
python3 -I - "${WHEEL}" "${STAGE}/${LIB}" "${LIB}" <<'PY'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
open(sys.argv[2], 'wb').write(z.read('onnxruntime/capi/' + sys.argv[3]))
PY
echo "${LIB_SHA256}  ${STAGE}/${LIB}" | sha256sum -c -

# The demo profile's NF list and features, for this overlay.
# shellcheck disable=SC1091  # deploy/eks/lib/profile.sh, resolved at run time
source "${CORE_DIR}/deploy/eks/lib/profile.sh"
export DEMO_OVERLAY="${OVERLAY}"
nextg_load_profile demo

ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
REGISTRY="${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com"
REPOS=(gnb ue)
for e in "${PROFILE_CORE_NFS[@]}"; do REPOS+=("${e%%:*}"); done
for repo in "${REPOS[@]}"; do
  aws ecr describe-repositories --region "${REGION}" --repository-names "${REPO_PREFIX}/${repo}" \
    >/dev/null 2>&1 || { echo "ECR repository ${REPO_PREFIX}/${repo} is missing; not creating it" >&2; exit 1; }
  if aws ecr describe-images --region "${REGION}" --repository-name "${REPO_PREFIX}/${repo}" \
      --image-ids imageTag="${TAG}" >/dev/null 2>&1; then
    echo "${REPO_PREFIX}/${repo}:${TAG} already exists; not overwriting" >&2; exit 1
  fi
done

# The core binaries: exactly the demo profile's NFs and cargo features.
pkgs=(); feats=()
for e in "${PROFILE_CORE_NFS[@]}"; do pkgs+=(-p "${e#*:}"); done
for f in ${PROFILE_CARGO_FEATURES}; do feats+=(--features "${f}"); done
(cd "${CORE_DIR}/src" && CARGO_TARGET_DIR="${TARGET_DIR}/core" cargo build --release --locked "${pkgs[@]}" "${feats[@]}")
mkdir -p "${CORE_BIN_DIR}"
for e in "${PROFILE_CORE_NFS[@]}"; do cp "${TARGET_DIR}/core/release/${e#*:}" "${CORE_BIN_DIR}/"; done

# The simulator binaries, into nextgsim's binaries/ (gitignored; the Dockerfiles' context).
(cd "${SIM_DIR}" && CARGO_TARGET_DIR="${TARGET_DIR}/sim" sh -c '
  cargo build --release --locked -p nextgsim-gnb --features demo-d441d-predictive-ho,demo-d446a-agent-conflict --bin nr-gnb &&
  cargo build --release --locked -p nextgsim-ue --bin nr-ue &&
  cargo build --release --locked -p nextgsim-cli --bin nr-cli')
mkdir -p "${SIM_DIR}/binaries"
# nr-cli too: the UE image copies binaries/nr-cl[i] (nr-ue-deregister needs it).
for b in nr-gnb nr-ue nr-cli; do
  if [[ -f "${SIM_DIR}/binaries/${b}" ]] && ! cmp -s "${TARGET_DIR}/sim/release/${b}" "${SIM_DIR}/binaries/${b}"; then
    echo "note: replacing ${SIM_DIR}/binaries/${b} (a different file) with this build's"
  fi
  cp "${TARGET_DIR}/sim/release/${b}" "${SIM_DIR}/binaries/"
done
cp "${TARGET_DIR}/sim/release/nr-cli" "${STAGE}/"
sim_files="$(sim_copied | sort -u)"
sim_bins=()
while IFS= read -r f; do
  if [[ -n "${f}" ]]; then sim_bins+=("${f}"); fi
done <<< "${sim_files}"
# The profile's own sim binaries must be among them, or the Dockerfiles were misread.
for entry in "${PROFILE_SIM_IMAGES[@]}"; do
  IFS=: read -r _ _ _ bins <<< "${entry}"
  IFS=, read -r -a want <<< "${bins}"
  for b in "${want[@]}"; do
    grep -q "/binaries/${b}\$" <<< "${sim_files}" \
      || { echo "cannot find binaries/${b} among the sim Dockerfiles' COPY sources" >&2; exit 1; }
  done
done
check_elf "${CORE_BIN_DIR}"/* "${sim_bins[@]}" "${STAGE}/nr-cli" "${STAGE}/${LIB}"
for f in "${sim_bins[@]}"; do
  case "${f##*/}" in
    nr-gnb | nr-ue | nr-cli) ;;
    *) echo "note: ${f} is not built here: its architecture is checked, its commit is not" ;;
  esac
done
echo "every binary is an ELF for ${ORT_PLATFORM} (${ELF_MACHINE}): the core NFs, ${sim_bins[*]##*/}, ${LIB}"

aws ecr get-login-password --region "${REGION}" | docker login --username AWS --password-stdin "${REGISTRY}"
# The gNB first, with nr-cli and ONNX Runtime: build-and-push.sh then skips gnb.
docker build -f "${SIM_DIR}/Dockerfile.gnb-local" -t "d441d-gnb-base:${TAG}" "${SIM_DIR}"
docker build -t "${REGISTRY}/${REPO_PREFIX}/gnb:${TAG}" -f - "${STAGE}" <<DOCKERFILE
FROM d441d-gnb-base:${TAG}
COPY nr-cli /usr/local/bin/nr-cli
COPY ${LIB} /usr/local/lib/onnxruntime/${LIB}
ENV ORT_DYLIB_PATH=/usr/local/lib/onnxruntime/${LIB}
DOCKERFILE
docker push "${REGISTRY}/${REPO_PREFIX}/gnb:${TAG}"

# The core NFs and the UE. build-and-push.sh never re-pushes an existing tag, and
# every repo exists (above), so its ensure_repo creates nothing.
PROFILE=demo DEMO_OVERLAY="${OVERLAY}" IMAGE_TAG="${TAG}" CORE_BIN_DIR="${CORE_BIN_DIR}" \
  REGISTRY="${REGISTRY}" REPO_PREFIX="${REPO_PREFIX}" "${CORE_DIR}/deploy/eks/build-and-push.sh"
echo "CORE_IMAGE_TAG=${TAG} SIM_IMAGE_TAG=${TAG} SIM_SHA=$(git -C "${SIM_DIR}" rev-parse --short=12 HEAD)"
