#!/usr/bin/env bash
# Self-test of the platform loader (lib/platform.sh) and of deploy-eks.sh's
# PLATFORM, with no cluster. Needs bash (3.2 or later); the DRY_RUN renders also
# need kubectl (kustomize), python3 with PyYAML and the nextgsim checkout next
# to nextgcore, as the DRY_RUN CI step does.
#
#   loader      eks and kind load; empty, path-like (../x, linux/amd64) and
#               hidden names are invalid; an unknown one lists the platforms; a
#               platform.env that fails, or lacks a required hook, is a load
#               error, even when an earlier load or the caller defined that hook;
#               the optional hooks are no-ops unless the platform defines them
#   kind        REGISTRY=localhost:5002 and EPHEMERAL_STORAGE=true by default,
#               a user's value wins; refuses a profile whose namespace is given
#               (PROFILE=openshift)
#   deploy-eks  an unknown or invalid PLATFORM and PLATFORM=kind PROFILE=openshift
#               stop it before anything is rendered; PLATFORM=kind renders the
#               localhost:5002 images and MongoDB on an emptyDir; a platform's
#               postrender is the render's last rewrite and its failure stops
#               the deploy; against a stub kubectl, the platform's preflight,
#               namespace and privilege hooks run in that order, and a refusing
#               privilege check stops it before any Secret or apply; the shared
#               code never tests PLATFORM itself
# shellcheck disable=SC2016,SC2034  # is() evals its single-quoted conditions
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EKS="$(cd "${HERE}/.." && pwd)"
T="$(mktemp -d)"
OUT="${EKS}/rendered.dryrun.yaml"
[[ -e "${OUT}" ]] && mv "${OUT}" "${T}/kept-dryrun.yaml"
# A throwaway platform in the real platforms/, for deploy-eks.sh to load: eks's
# steps, each hook logged, plus a postrender marker and a privilege refusal on
# demand.
PROBE_PLATFORM="test-probe-$$"
cleanup() {
  rm -rf "${EKS}/platforms/${PROBE_PLATFORM}"
  rm -f "${OUT}"
  [[ -e "${T}/kept-dryrun.yaml" ]] && mv "${T}/kept-dryrun.yaml" "${OUT}"
  rm -rf "${T}"
}
trap cleanup EXIT
# A signal ends the script through exit, so the EXIT trap removes the probe.
trap 'exit 130' INT TERM

n=0 bad=0
ok()  { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; sed 's/^/     | /' "${T}/out" | tail -15; }
is()  { if eval "$2"; then ok "$1"; else nok "$1"; fi; }

# A copy of lib/ and platforms/ with test platforms beside eks and kind.
mkdir -p "${T}/eks/lib"
cp "${EKS}/lib/platform.sh" "${EKS}/lib/profile.sh" "${T}/eks/lib/"
cp -R "${EKS}/platforms" "${EKS}/profiles" "${T}/eks/"
# PROFILE=openshift loads the demo profile, which checks its overlay is there.
mkdir -p "${T}/eks/overlays/demo"
cp "${EKS}/overlays/demo/kustomization.yaml" "${T}/eks/overlays/demo/"
mkdir -p "${T}/eks/platforms/nohook" "${T}/eks/platforms/broken" "${T}/eks/platforms/extra" \
  "${T}/eks/platforms/notaplatform"
echo 'platform_preflight() { :; }' >"${T}/eks/platforms/nohook/platform.env"
printf 'platform_preflight() { :; }\nplatform_namespace() { :; }\nreturn 1\n' \
  >"${T}/eks/platforms/broken/platform.env"
printf 'platform_preflight() { :; }\nplatform_namespace() { :; }\nplatform_postrender() { echo extra-postrender; }\n' \
  >"${T}/eks/platforms/extra/platform.env"

# load <profile> <platform> [VAR=value ...]: loads both in a fresh shell from the
# copy, then runs ${PROBE}; output in ${T}/out, status in rc.
PROBE=':'
load() {
  local profile="$1" platform="$2"; shift 2
  env -u REGISTRY -u REPO_PREFIX -u EPHEMERAL_STORAGE -u PLATFORM "$@" "${BASH}" -c '
    set -uo pipefail
    source "$1/lib/profile.sh"; source "$1/lib/platform.sh"
    nextg_load_profile "$2" >/dev/null || exit 9
    eval "${PRE:-:}"
    nextg_load_platform "$3" || exit 1
    eval "$4"' _ "${T}/eks" "${profile}" "${platform}" "${PROBE}" >"${T}/out" 2>&1
  rc=$?
}

PROBE='echo "name=${PLATFORM_NAME} dir=${PLATFORM_DIR##*/} registry=${REGISTRY:-unset} storage=${EPHEMERAL_STORAGE:-unset}"; declare -F platform_preflight platform_namespace platform_privilege_check platform_postrender | wc -l | tr -d " "'
load 5g eks
is "eks loads: its four hooks, no knob defaults" \
  '[[ ${rc} == 0 ]] && grep -qx "name=eks dir=eks registry=unset storage=unset" "${T}/out" && grep -qx 4 "${T}/out"'
load 5g kind
is "kind loads: REGISTRY=localhost:5002 and EPHEMERAL_STORAGE=true by default" \
  '[[ ${rc} == 0 ]] && grep -qx "name=kind dir=kind registry=localhost:5002 storage=true" "${T}/out" && grep -qx 4 "${T}/out"'
load 5g kind REGISTRY=reg.example:5000 EPHEMERAL_STORAGE=false
is "kind: a user's REGISTRY and EPHEMERAL_STORAGE win" \
  '[[ ${rc} == 0 ]] && grep -qx "name=kind dir=kind registry=reg.example:5000 storage=false" "${T}/out"'
load 5g kind EPHEMERAL_STORAGE=auto
is "kind: an explicit EPHEMERAL_STORAGE=auto stays auto (the live StatefulSet decides)" \
  '[[ ${rc} == 0 ]] && grep -q " storage=auto$" "${T}/out"'

PROBE=':'
for name in '' ../eks .hidden linux/amd64 eks/; do
  load 5g "${name}"
  is "PLATFORM='${name}' is invalid: the message names the variable, says to unset it, lists the platforms" \
    '[[ ${rc} == 1 ]] && grep -q "^invalid PLATFORM=" "${T}/out" && grep -q "unset PLATFORM or set it to one of: broken eks extra kind nohook$" "${T}/out"'
done
load 5g nope
is "an unknown PLATFORM lists the platforms with a platform.env" \
  '[[ ${rc} == 1 ]] && grep -qx "unknown PLATFORM=nope; available: broken eks extra kind nohook " "${T}/out" && grep -q "unset PLATFORM or set it to one of: broken eks extra kind nohook$" "${T}/out"'
load 5g notaplatform
is "a platforms/ directory without platform.env is unknown" \
  '[[ ${rc} == 1 ]] && grep -q "^unknown PLATFORM=notaplatform" "${T}/out"'
load 5g nohook
is "a platform without a required hook is a load error naming it" \
  '[[ ${rc} == 1 ]] && grep -qx "platform nohook defines no platform_namespace" "${T}/out"'
load 5g broken
is "a platform.env that fails is a load error" \
  '[[ ${rc} == 1 ]] && grep -qx "platform broken: platform.env failed" "${T}/out"'
PRE='nextg_load_platform eks' load 5g nohook
is "an earlier load's hook does not satisfy the next load's contract" \
  '[[ ${rc} == 1 ]] && grep -qx "platform nohook defines no platform_namespace" "${T}/out"'
PRE='platform_namespace() { :; }' load 5g nohook
is "nor does a function of that name defined before the load" \
  '[[ ${rc} == 1 ]] && grep -qx "platform nohook defines no platform_namespace" "${T}/out"'

PROBE='platform_postrender /nonexistent && platform_privilege_check && echo noop-ok'
load 5g eks
is "the optional hooks are no-ops by default" '[[ ${rc} == 0 ]] && grep -qx noop-ok "${T}/out"'
PROBE='platform_postrender x'
load 5g extra
is "a platform's own optional hook runs" '[[ ${rc} == 0 ]] && grep -qx extra-postrender "${T}/out"'
PRE='nextg_load_platform extra >/dev/null' load 5g eks
is "and the next load resets it to the no-op" '[[ ${rc} == 0 ]] && ! grep -q extra-postrender "${T}/out"'

PROBE=':'
load openshift kind
is "kind refuses a profile whose namespace is given, naming PLATFORM=eks" \
  '[[ ${rc} == 1 ]] && grep -q "^PLATFORM=kind creates and labels its namespace, but PROFILE=openshift is deployed into a given one" "${T}/out" && grep -q "runs on PLATFORM=eks$" "${T}/out"'
load openshift eks
is "PROFILE=openshift loads on eks (until the openshift platform)" '[[ ${rc} == 0 ]]'

# --- deploy-eks.sh ---------------------------------------------------------
deploy() {   # [VAR=value ...]
  rm -f "${OUT}"
  env -u REGISTRY -u REPO_PREFIX -u EPHEMERAL_STORAGE -u ENABLE_DATAPLANE -u PLATFORM -u PROFILE \
    DRY_RUN=true IMAGE_TAG=t1 "$@" "${BASH}" "${EKS}/deploy-eks.sh" >"${T}/out" 2>&1
  rc=$?
}
deploy PLATFORM=nope
is "deploy-eks.sh: an unknown PLATFORM stops it before the render" \
  '[[ ${rc} == 1 ]] && grep -q "^unknown PLATFORM=nope" "${T}/out" && ! grep -q "rendering kustomize" "${T}/out" && [[ ! -e ${OUT} ]]'
deploy PLATFORM=linux/amd64
is "deploy-eks.sh: a docker-style PLATFORM from the environment is refused, not read as eks, and the message says to unset it" \
  '[[ ${rc} == 1 ]] && grep -q "^invalid PLATFORM=linux/amd64. PLATFORM names where deploy-eks.sh deploys (default eks); if your environment set it for something else, unset PLATFORM or set it to one of: eks kind$" "${T}/out" && [[ ! -e ${OUT} ]]'
deploy PLATFORM=kind PROFILE=openshift
is "deploy-eks.sh: PLATFORM=kind PROFILE=openshift is refused before the render" \
  '[[ ${rc} == 1 ]] && grep -q "^PLATFORM=kind creates and labels its namespace" "${T}/out" && ! grep -q "rendering kustomize" "${T}/out"'
if command -v kubectl >/dev/null && [[ -d "${EKS}/../../../nextgsim" ]]; then
  deploy PLATFORM=kind
  is "deploy-eks.sh PLATFORM=kind: the log names it, the images are localhost:5002's" \
    '[[ ${rc} == 0 ]] && grep -q "DRY_RUN (platform kind)" "${T}/out" && grep -q "image: localhost:5002/nextg/amf:t1$" "${OUT}" && ! grep -q "dkr.ecr" "${OUT}"'
  is "deploy-eks.sh PLATFORM=kind: MongoDB on an emptyDir, no claim template" \
    'python3 -c "import sys, yaml
s = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d[\"kind\"] == \"StatefulSet\" and d[\"metadata\"][\"name\"] == \"mongodb\"][0]
v = [x for x in s[\"spec\"][\"template\"][\"spec\"][\"volumes\"] if x[\"name\"] == \"mongodb-data\"]
sys.exit(0 if \"volumeClaimTemplates\" not in s[\"spec\"] and v == [{\"name\": \"mongodb-data\", \"emptyDir\": {}}] else 1)" "${OUT}"'
  deploy
  is "deploy-eks.sh without PLATFORM: eks, the ECR placeholder images and the gp3 claim" \
    '[[ ${rc} == 0 ]] && grep -q "DRY_RUN (platform eks)" "${T}/out" && grep -q "image: 000000000000.dkr.ecr.us-west-2.amazonaws.com/nextg/amf:t1$" "${OUT}" && grep -q "volumeClaimTemplates" "${OUT}"'
else
  echo "# skipped the DRY_RUN renders: no kubectl or no nextgsim checkout beside nextgcore"
fi

mkdir -p "${EKS}/platforms/${PROBE_PLATFORM}"
cat >"${EKS}/platforms/${PROBE_PLATFORM}/platform.env" <<'ENV'
# shellcheck shell=bash
hook_log() { [[ -z "${PROBE_LOG:-}" ]] || echo "$1" >>"${PROBE_LOG}"; }
platform_preflight() { hook_log preflight; nextg_platform_ecr_preflight; }
platform_namespace() { hook_log namespace; nextg_platform_namespace_psa; }
platform_privilege_check() { hook_log privilege; [[ -z "${PROBE_REFUSE:-}" ]]; }
platform_postrender() {
  hook_log postrender
  [[ -z "${PROBE_POSTRENDER_FAIL:-}" ]] || return 1
  printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: probe-postrender\n  namespace: nextg-system\n' >>"$1"
}
ENV
if command -v kubectl >/dev/null && [[ -d "${EKS}/../../../nextgsim" ]]; then
  deploy PLATFORM="${PROBE_PLATFORM}"
  is "deploy-eks.sh: the platform's postrender runs and its rewrite is in the render" \
    '[[ ${rc} == 0 ]] && grep -q "name: probe-postrender$" "${OUT}"'
  deploy PLATFORM="${PROBE_PLATFORM}" PROBE_POSTRENDER_FAIL=1
  is "deploy-eks.sh: a failing platform postrender stops it, nothing written" \
    '[[ ${rc} == 1 ]] && grep -q "platform ${PROBE_PLATFORM} post-render failed" "${T}/out" && [[ ! -e ${OUT} ]]'
fi

# The apply path against a stub kubectl (kustomize goes to the real one) and a
# stub aws: every call recorded; Secrets refused, which stops the deploy there.
mkdir -p "${T}/bin"
REAL_KUBECTL="$(command -v kubectl || echo kubectl)"
cat >"${T}/bin/kubectl" <<STUB
#!/usr/bin/env bash
case "\$1" in kustomize) exec "${REAL_KUBECTL}" "\$@" ;; esac
echo "kubectl \$*" >>"\${PROBE_LOG}"
case "\$*" in
  *secret*) exit 1 ;;
  "config current-context") echo stub-context ;;
  "get --raw /version") echo '{"major":"1"}' ;;
  "get namespace "*) echo "namespace/\$3" ;;
  "get "*) echo 'Error from server (NotFound)' >&2; exit 1 ;;
  "apply -f -") cat >/dev/null ;;
esac
exit 0
STUB
printf '#!/usr/bin/env bash\necho "aws $*" >>"${PROBE_LOG}"\necho 123456789012\n' >"${T}/bin/aws"
chmod +x "${T}/bin/kubectl" "${T}/bin/aws"
apply() {   # [VAR=value ...]
  : >"${T}/hooks"
  echo y | env -u REGISTRY -u REPO_PREFIX -u EPHEMERAL_STORAGE -u ENABLE_DATAPLANE -u PLATFORM -u PROFILE -u DRY_RUN \
    PATH="${T}/bin:${PATH}" PROBE_LOG="${T}/hooks" IMAGE_TAG=t1 UDM_DURABLE_STATE=false ENABLE_DATAPLANE=false \
    PLATFORM="${PROBE_PLATFORM}" "$@" "${BASH}" "${EKS}/deploy-eks.sh" >"${T}/out" 2>&1
  rc=$?
}
if command -v kubectl >/dev/null && [[ -d "${EKS}/../../../nextgsim" ]]; then
  apply
  # One letter per step: P preflight, A aws, N namespace, C the namespace
  # manifest applied, L labelled, V privilege, S the first Secret.
  seq="$(awk '/^preflight$/ {printf "P"} /^aws sts / {printf "A"} /^namespace$/ {printf "N"}
              /^kubectl apply -f .*namespace\.yaml$/ {printf "C"} /^kubectl label namespace / {printf "L"}
              /^privilege$/ {printf "V"} /^kubectl create secret / {printf "S"}' "${T}/hooks")"
  is "deploy-eks.sh apply: preflight (aws), then namespace (created, labelled), then privilege, then the Secrets" \
    '[[ ${rc} != 0 && ${seq} == PANCLVS ]] || { echo "     | steps: ${seq}"; false; }'
  apply PROBE_REFUSE=1
  is "deploy-eks.sh apply: a refusing privilege check stops it after the namespace, before any Secret or apply" \
    '[[ ${rc} == 1 ]] && grep -q "platform ${PROBE_PLATFORM}: namespace nextg-system may not run this render" "${T}/out" && grep -qx privilege "${T}/hooks" && ! grep -qE "secret|^kubectl apply -f /(tmp|var)" "${T}/hooks"'
fi

# The shared code calls hooks; it never branches on the platform's name.
raw="$(grep -nE 'PLATFORM(_NAME)?\}?"? *(==|!=)|case "\$\{?PLATFORM' "${EKS}/deploy-eks.sh" "${EKS}/lib/profile.sh" "${EKS}/lib/platform.sh")"
if [[ -z "${raw}" ]]; then ok "no inline PLATFORM test in deploy-eks.sh or lib/"
else : >"${T}/out"; nok "inline PLATFORM tests: ${raw}"; fi

echo "1..${n}"
[[ ${bad} == 0 ]]
