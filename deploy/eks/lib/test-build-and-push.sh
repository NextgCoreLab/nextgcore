#!/usr/bin/env bash
# Self-test of build-and-push.sh's registries (#2343): only an ECR registry
# needs the aws CLI and AWS credentials; any other REGISTRY (kind's local
# registry) is pushed to with docker alone, and its tags do not move either.
# Runs a copy of deploy/eks beside empty prebuilt binaries, with a docker stub
# that logs every call (`manifest inspect` finds the refs in STUB_PRESENT) and
# an aws stub that logs every call (STUB_AWS_FAIL: sts fails, as with expired
# credentials).
#
#   REGISTRY=localhost:5002               aws never runs, no docker login; every
#                                         image of the profile pushed there
#   ... with AWS credentials expired      the same
#   ... with two tags already there       those two skipped, the rest pushed
#                                         (`docker manifest inspect --insecure`:
#                                         a loopback registry is plain HTTP)
#   REGISTRY=registry.example.org:5000    the same, asked without --insecure
#   ... and FORCE_PUSH=true               all pushed
#   SMSF=true or emptydir, and without    smsf pushed too, and not
#   REGISTRY unset                        aws names the account; ECR login,
#                                         repositories and tag lookups via aws;
#                                         pushed to the account's ECR registry
#   REGISTRY=<an ECR host>                the same, to that registry
#   REGISTRY unset, credentials expired   exit 1 before any build
#   no aws on PATH                        REGISTRY unset: exit 1 naming the
#                                         default registry; localhost:5002: ok
# Needs bash (3.2 or later) only: no docker, no registry, no AWS.
# shellcheck disable=SC2016,SC2034,SC2329  # check() evals its single-quoted conditions
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EKS="$(cd "${HERE}/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "${T}"' EXIT
CORE="${T}/ws/nextgcore"
mkdir -p "${CORE}/deploy" "${CORE}/binaries" "${CORE}/docker/rust" \
  "${T}/ws/nextgsim/binaries" "${T}/bin" "${T}/noaws"
cp -R "${EKS}" "${CORE}/deploy/eks"

# Empty binaries for every image the 5g profile packages.
# shellcheck source=/dev/null  # the copy of profile.sh
( source "${CORE}/deploy/eks/lib/profile.sh" && nextg_load_profile 5g >/dev/null \
  && for e in "${PROFILE_CORE_NFS[@]}"; do : >"${CORE}/binaries/${e#*:}"; done \
  && for e in "${PROFILE_SIM_IMAGES[@]}"; do
       IFS=: read -r _ _ _ bins <<<"${e}"; IFS=, read -r -a b <<<"${bins}"
       for x in "${b[@]}"; do : >"${T}/ws/nextgsim/binaries/${x}"; done
     done
  echo $(( ${#PROFILE_CORE_NFS[@]} + ${#PROFILE_SIM_IMAGES[@]} )) >"${T}/count" ) \
  || { echo "cannot load the 5g profile"; exit 1; }
N="$(cat "${T}/count")"

cat >"${T}/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"${STUB_DOCKER_LOG}"
case "$1 ${2:-}" in
  "manifest inspect") [[ " ${STUB_PRESENT:-} " == *" ${!#} "* ]] && exit 0; exit 1 ;;
  "login "*) cat >/dev/null ;;
esac
exit 0
STUB
cat >"${T}/bin/aws" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"${STUB_AWS_LOG}"
case "$*" in
  "sts get-caller-identity"*)
    [[ -z "${STUB_AWS_FAIL:-}" ]] || { echo 'ExpiredToken' >&2; exit 254; }
    echo 123456789012 ;;
  "ecr get-login-password"*) echo pw ;;
  "ecr describe-images"*) exit 1 ;;
esac
exit 0
STUB
cp "${T}/bin/docker" "${T}/noaws/docker"
chmod +x "${T}/bin/docker" "${T}/bin/aws" "${T}/noaws/docker"

bad=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; sed 's/^/     | /' "${T}/out"; bad=1; fi; }
# run <bin dir> [VAR=value ...]: build-and-push.sh for PROFILE=5g, tag t1.
run() {
  local bin="$1"; shift
  : >"${T}/aws.log"; : >"${T}/docker.log"
  env -u REGISTRY -u SMSF -u REPO_PREFIX -u AWS_REGION -u AWS_DEFAULT_REGION -u FORCE_PUSH -u CORE_BIN_DIR \
    PATH="${bin}:${PATH}" STUB_AWS_LOG="${T}/aws.log" STUB_DOCKER_LOG="${T}/docker.log" \
    IMAGE_TAG=t1 PROFILE=5g "$@" "${BASH}" "${CORE}/deploy/eks/build-and-push.sh" >"${T}/out" 2>&1
  rc=$?
}
pushes() { grep -c '^push ' "${T}/docker.log"; }
pushed() { grep -qx "push $1" "${T}/docker.log"; }

run "${T}/bin" REGISTRY=localhost:5002
check "kind registry: aws never runs, no docker login" \
  '[[ ${rc} == 0 && ! -s ${T}/aws.log ]] && ! grep -q "^login" "${T}/docker.log"'
check "kind registry: all ${N} images pushed there, the summary names it" \
  '[[ $(pushes) == "${N}" ]] && pushed localhost:5002/nextg/amf:t1 && pushed localhost:5002/nextg/gnb:t1 && grep -q "All ${N} images are in localhost:5002: ${N} pushed, 0 already present" "${T}/out"'
run "${T}/bin" REGISTRY=localhost:5002 STUB_AWS_FAIL=1
check "kind registry, AWS credentials expired: aws never runs, exit 0" \
  '[[ ${rc} == 0 && ! -s ${T}/aws.log && $(pushes) == "${N}" ]]'

PRESENT="localhost:5002/nextg/amf:t1 localhost:5002/nextg/gnb:t1"
run "${T}/bin" REGISTRY=localhost:5002 STUB_PRESENT="${PRESENT}"
check "kind registry, amf:t1 and gnb:t1 already there: not re-pushed (docker manifest inspect --insecure)" \
  '[[ ${rc} == 0 && $(pushes) == $((N - 2)) ]] && ! pushed localhost:5002/nextg/amf:t1 && ! pushed localhost:5002/nextg/gnb:t1 && grep -q "amf:t1 is already in localhost:5002; not re-pushing" "${T}/out" && grep -qx "manifest inspect --insecure localhost:5002/nextg/smf:t1" "${T}/docker.log"'
run "${T}/bin" REGISTRY=localhost:5002 STUB_PRESENT="${PRESENT}" FORCE_PUSH=true
check "... and FORCE_PUSH=true: all ${N} pushed" \
  '[[ ${rc} == 0 && $(pushes) == "${N}" ]] && pushed localhost:5002/nextg/amf:t1'
run "${T}/bin" REGISTRY=registry.example.org:5000 STUB_PRESENT="registry.example.org:5000/nextg/amf:t1"
check "a remote registry: aws never runs; amf:t1 found over TLS (no --insecure) and kept" \
  '[[ ${rc} == 0 && ! -s ${T}/aws.log && $(pushes) == $((N - 1)) ]] && grep -qx "manifest inspect registry.example.org:5000/nextg/amf:t1" "${T}/docker.log" && ! grep -q -- "--insecure" "${T}/docker.log"'

# The SMSF is in no profile; its image follows SMSF.
run "${T}/bin" REGISTRY=localhost:5002 SMSF=true
check "SMSF=true without its binary: exit 1 before any build, naming it" \
  '[[ ${rc} == 1 && ! -s ${T}/docker.log ]] && grep -q "nextgcore/binaries/nextgcore-smsfd" "${T}/out"'
: >"${CORE}/binaries/nextgcore-smsfd"
for v in SMSF=true SMSF=pvc SMSF=emptydir; do
  run "${T}/bin" REGISTRY=localhost:5002 "${v}"
  check "${v} with its binary: smsf pushed too" \
    '[[ ${rc} == 0 && $(pushes) == $((N + 1)) ]] && pushed localhost:5002/nextg/smsf:t1'
done
for v in SMSF=false SMSF=; do
  run "${T}/bin" REGISTRY=localhost:5002 "${v}"
  check "${v}: no smsf, with its binary there" '[[ ${rc} == 0 && $(pushes) == "${N}" ]]'
done
run "${T}/bin" REGISTRY=localhost:5002 SMSF=yes
check "another SMSF: refused" '[[ ${rc} == 1 && ! -s ${T}/docker.log ]]'
rm -f "${CORE}/binaries/nextgcore-smsfd"

ECR_HOST=123456789012.dkr.ecr.us-west-2.amazonaws.com
run "${T}/bin"
check "no REGISTRY: aws names the account, logs docker in, looks up repositories and tags" \
  '[[ ${rc} == 0 ]] && grep -q "^sts get-caller-identity" "${T}/aws.log" && grep -q "^ecr get-login-password" "${T}/aws.log" && grep -qx "login --username AWS --password-stdin ${ECR_HOST}" "${T}/docker.log" && grep -q "^ecr describe-repositories --repository-names nextg/amf" "${T}/aws.log" && grep -q "^ecr describe-images --repository-name nextg/amf --image-ids imageTag=t1" "${T}/aws.log"'
check "no REGISTRY: all ${N} pushed to the account's ECR registry, no docker manifest inspect" \
  '[[ $(pushes) == "${N}" ]] && pushed "${ECR_HOST}/nextg/amf:t1" && ! grep -q "^manifest" "${T}/docker.log"'
run "${T}/bin" REGISTRY=210987654321.dkr.ecr.eu-west-1.amazonaws.com
check "an ECR REGISTRY: aws checks the credentials, the images go to that registry" \
  '[[ ${rc} == 0 ]] && grep -q "^sts get-caller-identity" "${T}/aws.log" && pushed 210987654321.dkr.ecr.eu-west-1.amazonaws.com/nextg/amf:t1'
run "${T}/bin" STUB_AWS_FAIL=1
check "no REGISTRY, AWS credentials expired: exit 1 before any build" \
  '[[ ${rc} == 1 ]] && grep -q "AWS credentials invalid or expired" "${T}/out" && ! grep -q "^build" "${T}/docker.log"'

if ! PATH="/usr/bin:/bin" command -v aws >/dev/null; then
  run_noaws() {
    : >"${T}/docker.log"
    env -u REGISTRY -u SMSF -u REPO_PREFIX -u FORCE_PUSH -u CORE_BIN_DIR PATH="${T}/noaws:/usr/bin:/bin" \
      STUB_DOCKER_LOG="${T}/docker.log" IMAGE_TAG=t1 PROFILE=5g "$@" \
      "${BASH}" "${CORE}/deploy/eks/build-and-push.sh" >"${T}/out" 2>&1
    rc=$?
  }
  run_noaws
  check "no REGISTRY and no aws: exit 1, naming the default registry and REGISTRY for kind" \
    '[[ ${rc} == 1 ]] && grep -q "aws not found. It is needed for the default ECR registry; for kind, set REGISTRY" "${T}/out"'
  run_noaws REGISTRY=localhost:5002
  check "kind registry and no aws: all ${N} pushed" '[[ ${rc} == 0 && $(pushes) == "${N}" ]]'
else
  echo "skip no-aws cases: /usr/bin:/bin has aws"
fi

[[ ${bad} == 0 ]] && echo "build-and-push registry self-test ok"
exit "${bad}"
