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
#               (the data-plane placement keeps the pin); openshift gives the
#               project as the namespace; nextg_rendered; the profile/platform
#               knob rule, which every profile of the tree keeps
#   kind        REGISTRY=localhost:5002 and EPHEMERAL_STORAGE=true by default,
#               a user's value wins; refuses a profile whose namespace is given
#   deploy-eks  an unknown or invalid PLATFORM, the PROFILE=openshift alias on
#               another platform and a profile that sets a platform knob stop
#               it before anything is rendered; PLATFORM=kind renders the
#               localhost:5002 images and MongoDB on an emptyDir, into
#               rendered.dryrun.kind.yaml; PROFILE=5g on openshift names no
#               nextg-system Service; a platform's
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
OUT_KIND="${EKS}/rendered.dryrun.kind.yaml"
OUT_OS="${EKS}/rendered.dryrun.openshift.yaml"
[[ -e "${OUT}" ]] && mv "${OUT}" "${T}/kept-dryrun.yaml"
[[ -e "${OUT_KIND}" ]] && mv "${OUT_KIND}" "${T}/kept-dryrun-kind.yaml"
[[ -e "${OUT_OS}" ]] && mv "${OUT_OS}" "${T}/kept-dryrun-openshift.yaml"
# A throwaway platform in the real platforms/, for deploy-eks.sh to load: eks's
# steps, each hook logged, plus a postrender marker and a privilege refusal on
# demand. And a throwaway profile that sets a platform knob.
PROBE_PLATFORM="test-probe-$$"
PROBE_PROFILE="test-knob-$$"
PROBE_NS_PROFILE="test-ns-$$"
cleanup() {
  rm -rf "${EKS}/platforms/${PROBE_PLATFORM}" "${EKS}/profiles/${PROBE_PROFILE}" "${EKS}/profiles/${PROBE_NS_PROFILE}"
  rm -f "${OUT}" "${OUT_KIND}" "${OUT_OS}" "${EKS}/rendered.dryrun.${PROBE_NS_PROFILE}.yaml"
  [[ -e "${T}/kept-dryrun.yaml" ]] && mv "${T}/kept-dryrun.yaml" "${OUT}"
  [[ -e "${T}/kept-dryrun-kind.yaml" ]] && mv "${T}/kept-dryrun-kind.yaml" "${OUT_KIND}"
  [[ -e "${T}/kept-dryrun-openshift.yaml" ]] && mv "${T}/kept-dryrun-openshift.yaml" "${OUT_OS}"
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
    '[[ ${rc} == 1 ]] && grep -q "^invalid PLATFORM=" "${T}/out" && grep -q "unset PLATFORM or set it to one of: broken eks extra kind nohook openshift$" "${T}/out"'
done
load 5g nope
is "an unknown PLATFORM lists the platforms with a platform.env" \
  '[[ ${rc} == 1 ]] && grep -qx "unknown PLATFORM=nope; available: broken eks extra kind nohook openshift " "${T}/out" && grep -q "unset PLATFORM or set it to one of: broken eks extra kind nohook openshift$" "${T}/out"'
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

PROBE='platform_postrender /nonexistent && platform_privilege_check && platform_summary && echo "noop-ok placement=$(platform_dataplane_placement) suffix=${PLATFORM_DRYRUN_SUFFIX}"'
load 5g eks
is "the optional hooks are no-ops by default; the data plane keeps its pin; no DRY_RUN suffix" \
  '[[ ${rc} == 0 ]] && grep -qx "noop-ok placement=keep suffix=" "${T}/out"'
load 5g kind
is "kind: the same defaults, and the DRY_RUN suffix .kind" '[[ ${rc} == 0 ]] && grep -qx "noop-ok placement=keep suffix=.kind" "${T}/out"'

# platform_exec: a stub kubectl prints its arguments, one per line.
PROBE='kubectl() { printf "[%s]" "$@"; echo; cat; }; echo leaked | platform_exec ees ees -- sh -c "a b" x'
load demo kind
is "platform_exec: kubectl exec in the profile's namespace, the container named, the words kept, no stdin" \
  '[[ ${rc} == 0 ]] && grep -qxF "[-n][nextg-demo][exec][deploy/ees][-c][ees][--][sh][-c][a b][x]" "${T}/out" && ! grep -q leaked "${T}/out"'
load demo openshift OPENSHIFT_PROJECT=proj-a
is "platform_exec: on openshift, in the given project" \
  '[[ ${rc} == 0 ]] && grep -qF "[-n][proj-a][exec][deploy/ees][-c][ees][--]" "${T}/out"'
for args in 'ees ees sh -c x' 'ees ees --' 'ees "" -- id' 'ees -- id now'; do
  PROBE='kubectl() { echo called; }; platform_exec '"${args}"
  load demo kind
  is "platform_exec ${args}: refused, nothing run" '[[ ${rc} == 2 ]] && grep -q "^usage: platform_exec " "${T}/out" && ! grep -q called "${T}/out"'
done
PROBE='platform_postrender x'
load 5g extra
is "a platform's own optional hook runs" '[[ ${rc} == 0 ]] && grep -qx extra-postrender "${T}/out"'
PRE='nextg_load_platform extra >/dev/null' load 5g eks
is "and the next load resets it to the no-op" '[[ ${rc} == 0 ]] && ! grep -q extra-postrender "${T}/out"'

PROBE=':'
# A profile whose namespace is given (none in the tree since #2561: the
# openshift platform gives it); kind refuses it.
mkdir -p "${T}/eks/profiles/given"
printf 'source "%s/eks/profiles/5g/profile.env"\nPROFILE_NAMESPACE=proj-given\nPROFILE_NAMESPACE_OWNED=false\n' "${T}" \
  >"${T}/eks/profiles/given/profile.env"
load given kind
is "kind refuses a profile whose namespace is given, naming PLATFORM=eks" \
  '[[ ${rc} == 1 ]] && grep -q "^PLATFORM=kind creates and labels its namespace, but PROFILE=given is deployed into a given one (proj-given)" "${T}/out" && grep -q "runs on PLATFORM=eks$" "${T}/out"'
load openshift kind
is "the PROFILE=openshift alias loads (deploy-eks.sh, not the loader, refuses its PLATFORM)" '[[ ${rc} == 0 ]]'

PROBE='echo "ns=${PROFILE_NAMESPACE} owned=${PROFILE_NAMESPACE_OWNED} registry=${REGISTRY} prefix=${REPO_PREFIX} storage=${EPHEMERAL_STORAGE} dp=${ENABLE_DATAPLANE} suffix=${PLATFORM_DRYRUN_SUFFIX}"'
load demo openshift OPENSHIFT_PROJECT=proj-a
is "openshift: the project is the namespace, given; the internal registry, the project prefix, an emptyDir, no data plane in p1" \
  '[[ ${rc} == 0 ]] && grep -qx "ns=proj-a owned=false registry=image-registry.openshift-image-registry.svc:5000 prefix=proj-a storage=true dp=false suffix=.openshift" "${T}/out"'
load 5g openshift OPENSHIFT_PROJECT=proj-a OPENSHIFT_PHASE=p2 REGISTRY=reg.example:5000
is "openshift: p2 defaults the data plane on; a user's REGISTRY wins" \
  '[[ ${rc} == 0 ]] && grep -q "registry=reg.example:5000 prefix=proj-a storage=true dp=true" "${T}/out"'
PROBE='platform_dataplane_placement'
load demo openshift
is "openshift: the data-plane UPF's pin dropped unless a labelled node is stated" '[[ ${rc} == 0 ]] && grep -qx drop "${T}/out"'
load demo openshift OPENSHIFT_DATAPLANE_NODE_LABELLED=true
is "openshift: OPENSHIFT_DATAPLANE_NODE_LABELLED=true keeps it" '[[ ${rc} == 0 ]] && grep -qx keep "${T}/out"'

PROBE='NAMESPACE="${PROFILE_NAMESPACE}" platform_summary'
load demo openshift OPENSHIFT_PROJECT=proj-a OPENSHIFT_PHASE=p1b
is "openshift: the summary names the project, the phase and the teardown of the saved render" \
  '[[ ${rc} == 0 ]] && grep -q "OpenShift project proj-a, phase p1b" "${T}/out" && grep -q "^    OPENSHIFT_PROJECT=proj-a deploy/eks/platforms/openshift/teardown.sh .*/rendered\.applied\.openshift\.yaml$" "${T}/out"'

# nextg_rendered: a profile's rollout skips what the render does not hold.
printf 'kind: Deployment\nmetadata:\n  name: amf\n---\nkind: StatefulSet\nmetadata:\n  name: mongodb\n' >"${T}/render.yaml"
"${BASH}" -c 'source "$1/lib/profile.sh"
  RENDERED="$2"
  nextg_rendered Deployment amf && echo has-amf
  nextg_rendered StatefulSet mongodb && echo has-mongodb
  nextg_rendered Deployment upf || echo no-upf
  nextg_rendered StatefulSet amf || echo amf-not-a-statefulset
  RENDERED=""; nextg_rendered Deployment upf && echo unset-means-yes
  RENDERED="$2.missing"; nextg_rendered Deployment upf && echo missing-means-yes' _ "${T}/eks" "${T}/render.yaml" >"${T}/out" 2>&1
is "nextg_rendered: by kind and name; with no render to read, every workload counts as rendered" \
  '[[ "$(tr "\n" " " <"${T}/out")" == "has-amf has-mongodb no-upf amf-not-a-statefulset unset-means-yes missing-means-yes " ]]'

# PROFILE=epc's rollout under OpenShift's p1: no wait on what the render lacks.
printf 'kind: Deployment\nmetadata:\n  name: %s\n---\n' hss pcrf pgwc sgwc mme >"${T}/epc-p1.yaml"
PROBE='log() { echo "[log] $*"; }; warn() { echo "[warn] $*"; }; kubectl() { :; }
  nextg_rollout_wait() { echo "wait $1"; }
  NAMESPACE=proj-a RENDERED='"${T}/epc-p1.yaml"' profile_rollout'
load epc openshift
is "epc rollout on a p1 render: waits on the control plane only, one line names the rest" \
  '[[ ${rc} == 0 ]] && [[ "$(grep "^wait deployment/" "${T}/out" | tr "\n" " ")" == "wait deployment/hss wait deployment/pcrf wait deployment/pgwc wait deployment/sgwc wait deployment/mme " ]] && grep -qx "\[log\] not rendered, no wait: deployment/pgwu deployment/sgwu deployment/enb deployment/lte-ue" "${T}/out" && ! grep -q "not ready" "${T}/out"'

# The knob rule: a profile may not set a knob the platform owns.
knobs() {   # <profile> [VAR=value ...]: the rule's verdict after loading it
  local profile="$1"; shift
  env -u REGISTRY -u REPO_PREFIX -u EPHEMERAL_STORAGE "$@" "${BASH}" -c '
    source "$1/lib/profile.sh"; source "$1/lib/platform.sh"
    before="$(nextg_platform_knobs)"
    nextg_load_profile "$2" >/dev/null || exit 9
    nextg_profile_knob_check "${before}"' _ "${T}/eks" "${profile}" >"${T}/out" 2>&1
  rc=$?
}
mkdir -p "${T}/eks/profiles/knobby"
printf 'source "%s/eks/profiles/5g/profile.env"\nREGISTRY=reg.profile:5000\nEPHEMERAL_STORAGE="${EPHEMERAL_STORAGE:-true}"\n' "${T}" \
  >"${T}/eks/profiles/knobby/profile.env"
knobs knobby
is "knob rule: a profile that sets REGISTRY and defaults EPHEMERAL_STORAGE is refused, naming both" \
  '[[ ${rc} == 1 ]] && grep -qx "profile knobby sets REGISTRY EPHEMERAL_STORAGE, which the platform owns (lib/platform.sh); set it in the environment or in platforms/<name>/platform.env" "${T}/out"'
knobs knobby EPHEMERAL_STORAGE=false
is "knob rule: a user's EPHEMERAL_STORAGE is kept, and REGISTRY is still the profile's: refused, naming REGISTRY only" \
  '[[ ${rc} == 1 ]] && grep -q "^profile knobby sets REGISTRY, which" "${T}/out"'
good=() badp=()
for d in "${EKS}"/profiles/*/; do
  p="$(basename "${d}")"
  [[ "${p}" == "${PROBE_PROFILE}" ]] && continue
  knobs "${p}"
  if [[ ${rc} == 0 ]]; then good+=("${p}"); else badp+=("${p}: $(tail -1 "${T}/out")"); fi
  knobs "${p}" REGISTRY=reg.user:5000 REPO_PREFIX=team EPHEMERAL_STORAGE=false
  [[ ${rc} == 0 ]] || badp+=("${p} with user knobs: $(tail -1 "${T}/out")")
done
: >"${T}/out"; printf '%s\n' ${badp[@]+"${badp[@]}"} >"${T}/out"
is "knob rule: every profile of the tree (${good[*]}) sets no platform knob, with and without user values" '[[ ${#badp[@]} == 0 ]]'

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
  '[[ ${rc} == 1 ]] && grep -q "^invalid PLATFORM=linux/amd64. PLATFORM names where deploy-eks.sh deploys (default eks); if your environment set it for something else, unset PLATFORM or set it to one of: eks kind openshift$" "${T}/out" && [[ ! -e ${OUT} ]]'
deploy PLATFORM=kind PROFILE=openshift
is "deploy-eks.sh: PLATFORM=kind PROFILE=openshift (the alias of PLATFORM=openshift) is refused before the render" \
  '[[ ${rc} == 1 ]] && grep -qx "PROFILE=openshift is PROFILE=demo PLATFORM=openshift; it does not run on PLATFORM=kind" "${T}/out" && ! grep -q "rendering kustomize" "${T}/out"'
mkdir -p "${EKS}/profiles/${PROBE_PROFILE}"
printf '# shellcheck shell=bash\nsource "%s/profiles/5g/profile.env"\nREPO_PREFIX=profile-prefix\n' "${EKS}" \
  >"${EKS}/profiles/${PROBE_PROFILE}/profile.env"
deploy PROFILE="${PROBE_PROFILE}"
is "deploy-eks.sh: a profile that sets a platform knob is refused before the render" \
  '[[ ${rc} == 1 ]] && grep -q "^profile ${PROBE_PROFILE} sets REPO_PREFIX, which the platform owns" "${T}/out" && ! grep -q "rendering kustomize" "${T}/out"'
rm -rf "${EKS}/profiles/${PROBE_PROFILE}"
if command -v kubectl >/dev/null && [[ -d "${EKS}/../../../nextgsim" ]]; then
  deploy PLATFORM=kind
  is "deploy-eks.sh PLATFORM=kind: the log names it, the images are localhost:5002's, in rendered.dryrun.kind.yaml" \
    '[[ ${rc} == 0 ]] && grep -q "DRY_RUN (platform kind)" "${T}/out" && [[ ! -e ${OUT} ]] && grep -q "image: localhost:5002/nextg/amf:t1$" "${OUT_KIND}" && ! grep -q "dkr.ecr" "${OUT_KIND}"'
  is "deploy-eks.sh PLATFORM=kind: MongoDB on an emptyDir, no claim template" \
    'python3 -c "import sys, yaml
s = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d[\"kind\"] == \"StatefulSet\" and d[\"metadata\"][\"name\"] == \"mongodb\"][0]
v = [x for x in s[\"spec\"][\"template\"][\"spec\"][\"volumes\"] if x[\"name\"] == \"mongodb-data\"]
sys.exit(0 if \"volumeClaimTemplates\" not in s[\"spec\"] and v == [{\"name\": \"mongodb-data\", \"emptyDir\": {}}] else 1)" "${OUT_KIND}"'
  rm -f "${OUT_KIND}"
  deploy PROFILE=5g PLATFORM=openshift OPENSHIFT_PROJECT=proj-a OPENSHIFT_PHASE=p2
  is "deploy-eks.sh PROFILE=5g PLATFORM=openshift: renders into the project, no nextg-system Service name left" \
    '[[ ${rc} == 0 ]] && grep -q "nrf.proj-a.svc.cluster.local" "${OUT_OS}" && ! grep -q "nextg-system" "${OUT_OS}"'
  rm -f "${OUT_OS}"
  # #2569: on eks too, a profile that sources 5g into another namespace gets
  # its Service FQDNs retargeted (a probe profile: 5g's own is nextg-system).
  mkdir -p "${EKS}/profiles/${PROBE_NS_PROFILE}"
  printf '# shellcheck shell=bash\nsource "%s/profiles/5g/profile.env"\nPROFILE_NAMESPACE=nextg-probe\nPROFILE_SMF_INSTANCE_ID="6b1d7e3c-7e57-4000-8000-0000000005f0"\n' "${EKS}" \
    >"${EKS}/profiles/${PROBE_NS_PROFILE}/profile.env"
  printf 'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: nextg-probe\nresources:\n  - ../5g\n' \
    >"${EKS}/profiles/${PROBE_NS_PROFILE}/kustomization.yaml"
  OUT_NS="${EKS}/rendered.dryrun.${PROBE_NS_PROFILE}.yaml"
  deploy PROFILE="${PROBE_NS_PROFILE}"
  is "deploy-eks.sh: a 5g-based profile in another namespace on eks: the FQDNs retargeted, no nextg-system Service name left (#2569)" \
    '[[ ${rc} == 0 ]] && grep -q "nrf.nextg-probe.svc.cluster.local" "${OUT_NS}" && ! grep -q "\.nextg-system\.svc" "${OUT_NS}"'
  rm -rf "${EKS}/profiles/${PROBE_NS_PROFILE}" "${OUT_NS}"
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
  "get "*" --ignore-not-found "*) ;; # as kubectl: no output and exit 0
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

# A stubbed apply never reaches the summary (it stops at the Secrets), so the
# call is checked where it is: the platform's summary right after the profile's.
if awk '/^profile_summary$/ {getline n; found = (n == "platform_summary")} END {exit !found}' "${EKS}/deploy-eks.sh"; then
  ok "deploy-eks.sh: the summary step calls platform_summary after profile_summary"
else : >"${T}/out"; nok "deploy-eks.sh: no platform_summary right after profile_summary"; fi

# The shared code calls hooks; it never branches on a platform's name (it may
# compare PLATFORM with the profile's PROFILE_PLATFORM, a variable).
raw="$(grep -nE 'PLATFORM(_NAME)?\}?"? *(==|!=) *"?[A-Za-z]|case "\$\{?(PROFILE_)?PLATFORM' "${EKS}/deploy-eks.sh" "${EKS}/lib/profile.sh" "${EKS}/lib/platform.sh")"
if [[ -z "${raw}" ]]; then ok "no inline PLATFORM test in deploy-eks.sh or lib/"
else : >"${T}/out"; nok "inline PLATFORM tests: ${raw}"; fi

echo "1..${n}"
[[ ${bad} == 0 ]]
