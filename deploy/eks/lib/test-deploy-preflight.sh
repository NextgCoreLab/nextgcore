#!/usr/bin/env bash
# Self-test of deploy-eks.sh's preflight (#2343): only an ECR registry needs the
# aws CLI and AWS credentials. Runs a copy of deploy/eks up to its confirmation
# prompt, answers no, and reads what it asked aws for. The kubectl stub has a
# kind context and no live objects; the aws stub logs every call and answers
# sts get-caller-identity (STUB_AWS_FAIL: it fails, as with expired
# credentials).
#
#   REGISTRY=localhost:5002 (local kind)  aws never runs; the prompt shows
#                                         localhost:5002/nextg; exit 0 (aborted)
#   REGISTRY=localhost:5002, aws failing  the same: its credentials do not matter
#   REGISTRY unset                        aws sts get-caller-identity runs; the
#                                         prompt shows the account's ECR registry
#   REGISTRY unset, aws failing           exit 1, "AWS credentials invalid"
#   REGISTRY=<an ECR host>                aws runs (the credentials check), and
#                                         the prompt shows that registry; so do
#                                         <host>:<port>/<path> and an .amazonaws.com.cn
#                                         host
#   nextg_registry_is_ecr (lib/image-tag.sh), the rule both scripts use: every
#                                         arm (.amazonaws.com, :port, /path, .cn,
#                                         .cn:port, .cn/path, unset) is ECR; kind,
#                                         remote and look-alike hosts are not
#   REGISTRY unset, no aws on PATH        exit 1, naming the default registry
#                                         and the REGISTRY setting for kind
#   PLATFORM=kind                         aws never runs; the prompt shows the
#                                         platform, localhost:5002/nextg and
#                                         MongoDB on an emptyDir
#   PLATFORM=kind, an ECR REGISTRY        aws checks the credentials, as without
#                                         PLATFORM
#   PLATFORM=eks                          the prompt of an unset PLATFORM
#   PLATFORM=nope                         exit 1 before any aws call
# Needs bash (3.2 or later) and python3 (lib/live_modes.py), no cluster.
# shellcheck disable=SC2016,SC2034  # check() evals its single-quoted conditions
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EKS="$(cd "${HERE}/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "${T}"' EXIT
mkdir -p "${T}/core/deploy" "${T}/nextgsim" "${T}/bin" "${T}/noaws"
cp -R "${EKS}" "${T}/core/deploy/eks"

cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "config current-context") echo "kind-nextg" ;;
  *" --ignore-not-found "*) ;; # as kubectl: no output and exit 0
  *) echo 'Error from server (NotFound): not found' >&2; exit 1 ;;
esac
STUB
cat >"${T}/bin/aws" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"${STUB_AWS_LOG}"
[[ -z "${STUB_AWS_FAIL:-}" ]] || { echo 'ExpiredToken' >&2; exit 254; }
[[ "$*" == "sts get-caller-identity --query Account --output text" ]] && echo 123456789012
STUB
cp "${T}/bin/kubectl" "${T}/noaws/kubectl"
chmod +x "${T}/bin/kubectl" "${T}/bin/aws" "${T}/noaws/kubectl"

bad=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; sed 's/^/     | /' "${T}/out"; bad=1; fi; }
# run <bin dir> [VAR=value ...]: deploy-eks.sh up to its prompt, answered "n".
run() {
  local bin="$1"; shift
  : >"${T}/aws.log"
  echo n | env -u REGISTRY -u AWS_REGION -u AWS_DEFAULT_REGION -u DRY_RUN -u PLATFORM -u EPHEMERAL_STORAGE \
    PATH="${bin}:${PATH}" STUB_AWS_LOG="${T}/aws.log" IMAGE_TAG=t1 PROFILE=5g "$@" \
    "${BASH}" "${T}/core/deploy/eks/deploy-eks.sh" >"${T}/out" 2>&1
  rc=$?
}

run "${T}/bin" REGISTRY=localhost:5002
check "kind registry: aws never runs" '[[ ! -s ${T}/aws.log ]]'
check "kind registry: the prompt names localhost:5002, then aborts (exit 0)" \
  '[[ ${rc} == 0 ]] && grep -q "registry       : localhost:5002/nextg$" "${T}/out" && grep -qx "aborted." "${T}/out"'
run "${T}/bin" REGISTRY=localhost:5002 STUB_AWS_FAIL=1
check "kind registry, AWS credentials expired: aws never runs, exit 0" \
  '[[ ${rc} == 0 && ! -s ${T}/aws.log ]] && grep -qx "aborted." "${T}/out"'

run "${T}/bin"
check "no REGISTRY: aws names the account, the prompt its ECR registry" \
  '[[ ${rc} == 0 ]] && grep -qx "sts get-caller-identity --query Account --output text" "${T}/aws.log" && grep -q "registry       : 123456789012.dkr.ecr.us-west-2.amazonaws.com/nextg$" "${T}/out"'
for r in 210987654321.dkr.ecr.eu-west-1.amazonaws.com:443/team 210987654321.dkr.ecr.cn-north-1.amazonaws.com.cn; do
  run "${T}/bin" REGISTRY="${r}"
  check "REGISTRY=${r}: aws checks the credentials, the prompt keeps that registry" \
    '[[ ${rc} == 0 ]] && grep -q "^sts get-caller-identity" "${T}/aws.log" && grep -qF "registry       : ${r}/nextg" "${T}/out"'
done
# The rule itself, arm by arm.
# shellcheck disable=SC1091  # the copy under test, as run() uses
is_ecr() { ( source "${EKS}/lib/image-tag.sh" && nextg_registry_is_ecr "$1" ); }
wrong=""
for r in '' a.dkr.ecr.us-west-2.amazonaws.com a.dkr.ecr.us-west-2.amazonaws.com:443 \
         a.dkr.ecr.us-west-2.amazonaws.com/team a.dkr.ecr.cn-north-1.amazonaws.com.cn \
         a.dkr.ecr.cn-north-1.amazonaws.com.cn:443 a.dkr.ecr.cn-north-1.amazonaws.com.cn/team; do
  is_ecr "${r}" || wrong+=" '${r}' (ECR)"
done
for r in localhost:5002 127.0.0.1:5002 registry.example.org:5000/team amazonaws.com.example.org \
         myamazonaws.com a.amazonaws.com.cnx a.amazonaws.comx; do
  is_ecr "${r}" && wrong+=" '${r}' (not ECR)"
done
check "nextg_registry_is_ecr: each ECR form (port, path, .cn) yes; kind, remote and look-alikes no" \
  '[[ -z "${wrong}" ]] || { echo "     | misjudged:${wrong}"; false; }'
run "${T}/bin" STUB_AWS_FAIL=1
check "no REGISTRY, AWS credentials expired: exit 1 before the prompt" \
  '[[ ${rc} == 1 ]] && grep -q "AWS credentials invalid or expired" "${T}/out" && ! grep -q "registry       :" "${T}/out"'
run "${T}/bin" REGISTRY=210987654321.dkr.ecr.eu-west-1.amazonaws.com
check "an ECR REGISTRY: aws checks the credentials, the prompt keeps that registry" \
  '[[ ${rc} == 0 ]] && grep -q "^sts get-caller-identity" "${T}/aws.log" && grep -q "registry       : 210987654321.dkr.ecr.eu-west-1.amazonaws.com/nextg$" "${T}/out"'

# PLATFORM (lib/platform.sh): kind's defaults, eks the default.
run "${T}/bin" PLATFORM=kind STUB_AWS_FAIL=1
check "PLATFORM=kind: aws never runs; the prompt shows kind, localhost:5002 and an emptyDir" \
  '[[ ${rc} == 0 && ! -s ${T}/aws.log ]] && grep -q "platform       : kind$" "${T}/out" && grep -q "registry       : localhost:5002/nextg$" "${T}/out" && grep -q "mongo and UDR  : emptyDir" "${T}/out" && grep -qx "aborted." "${T}/out"'
run "${T}/bin" PLATFORM=kind REGISTRY=210987654321.dkr.ecr.eu-west-1.amazonaws.com
check "PLATFORM=kind with an ECR REGISTRY: aws checks the credentials" \
  '[[ ${rc} == 0 ]] && grep -q "^sts get-caller-identity" "${T}/aws.log" && grep -q "registry       : 210987654321.dkr.ecr.eu-west-1.amazonaws.com/nextg$" "${T}/out"'
run "${T}/bin"
grep -v "^  platform       :" "${T}/out" >"${T}/unset.out"
check "PLATFORM unset: the prompt says eks" 'grep -q "platform       : eks$" "${T}/out"'
run "${T}/bin" PLATFORM=eks
check "PLATFORM=eks: the same aws call and prompt as unset" \
  '[[ ${rc} == 0 ]] && grep -qx "sts get-caller-identity --query Account --output text" "${T}/aws.log" && grep -v "^  platform       :" "${T}/out" | diff -q - "${T}/unset.out" >/dev/null'
run "${T}/bin" PLATFORM=nope
check "PLATFORM=nope: exit 1 before any aws call or prompt" \
  '[[ ${rc} == 1 && ! -s ${T}/aws.log ]] && grep -q "^unknown PLATFORM=nope; available: eks kind" "${T}/out" && ! grep -q "registry       :" "${T}/out"'

# A PATH holding no aws at all: the stub's directory only, plus the system's.
run_noaws() {
  echo n | env -u REGISTRY -u DRY_RUN -u PLATFORM -u EPHEMERAL_STORAGE PATH="${T}/noaws:/usr/bin:/bin" IMAGE_TAG=t1 PROFILE=5g \
    "$@" "${BASH}" "${T}/core/deploy/eks/deploy-eks.sh" >"${T}/out" 2>&1
  rc=$?
}
if PATH="/usr/bin:/bin" command -v python3 >/dev/null && ! PATH="/usr/bin:/bin" command -v aws >/dev/null; then
  run_noaws
  check "no REGISTRY and no aws: exit 1, naming the default registry and REGISTRY for kind" \
    '[[ ${rc} == 1 ]] && grep -q "aws not found. It is needed for the default ECR registry; on kind, set REGISTRY" "${T}/out"'
  run_noaws REGISTRY=localhost:5002
  check "kind registry and no aws: exit 0 at the prompt" \
    '[[ ${rc} == 0 ]] && grep -qx "aborted." "${T}/out"'
else
  echo "skip no-aws cases: /usr/bin:/bin has aws, or no python3"
fi

[[ ${bad} == 0 ]] && echo "deploy-eks preflight self-test ok"
exit "${bad}"
