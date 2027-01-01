# shellcheck shell=bash
# shellcheck disable=SC2034  # variables are read by the scripts that source this
# Platform loader for deploy-eks.sh: WHERE a profile is deployed, next to the
# profile's WHAT (lib/profile.sh).
#
# A platform is a directory deploy/eks/platforms/<name>/ holding platform.env,
# sourced bash that sets the platform's knob defaults and defines its hooks.
# deploy-eks.sh loads it after the profile and calls the hooks; it never tests
# PLATFORM itself. PLATFORM=eks is the default and reproduces the behaviour from
# before the platform axis exactly.
#
# The knobs a platform owns get their defaults at load, each `${VAR:-default}`,
# so a user's env var still wins: REGISTRY and REPO_PREFIX, EPHEMERAL_STORAGE
# (NEXTG_PLATFORM_KNOBS). A profile may not set them (nextg_profile_knob_check).
# A platform may also set:
#   PLATFORM_DRYRUN_SUFFIX    added to the profile's DRY_RUN file name
#                             (rendered.dryrun.demo.yaml ->
#                             rendered.dryrun.demo.openshift.yaml); empty on eks
#   PLATFORM_COMPONENTS       the directory of the components with a claim: by
#                             default k8s/components (the cluster's default
#                             class); eks has its own, on gp3
#   PROFILE_NAMESPACE and PROFILE_NAMESPACE_OWNED/_MANIFEST, PROFILE_POD_SECURITY
#                             when the platform decides the namespace: an
#                             OpenShift project is given, whatever the profile
#
# Hooks, each called by deploy-eks.sh (required ones must be defined by
# platform.env; the others default to a no-op):
#   platform_preflight        required. Not on a DRY_RUN, before the
#                             confirmation: what the platform needs before it
#                             can deploy (eks and kind: the aws CLI and AWS
#                             credentials when REGISTRY is ECR, and the
#                             account's ECR registry when REGISTRY is unset)
#   platform_namespace        required. The namespace step: create it and set
#                             its admission, or check a given one exists
#   platform_privilege_check  after the namespace step: whether the namespace
#                             may run what the render asks for
#   platform_postrender <render>
#                             the render's last platform rewrite, after the
#                             profile's profile_finalize and before the DRY_RUN
#                             exit and the apply
#   platform_dataplane_placement
#                             prints keep (the default) or drop: whether the
#                             data-plane UPF keeps its nextg.io/dataplane=true
#                             nodeSelector (a tenant that cannot label nodes
#                             drops it)
#   platform_summary          after the profile's profile_summary: what the
#                             platform adds to the end-of-run summary
#   platform_exec <deployment> <container> -- <command...>
#                             not called by deploy-eks.sh: a demo's scripts run
#                             a command in a container of the deploy with it.
#                             Default: kubectl exec in PROFILE_NAMESPACE, stdin
#                             not passed
NEXTG_PLATFORM_REQUIRED_HOOKS="platform_preflight platform_namespace"
NEXTG_PLATFORM_KNOBS="REGISTRY REPO_PREFIX EPHEMERAL_STORAGE"

# nextg_load_platform <name>
#   Sources platforms/<name>/platform.env after unsetting the required hooks and
#   resetting the optional ones to no-ops, so neither an earlier load nor the
#   profile can satisfy the contract. A missing required hook is a load error.
#   Sets PLATFORM_NAME and PLATFORM_DIR. Call it after nextg_load_profile: a
#   platform may refuse a profile it cannot deploy.
nextg_load_platform() {
  local name="$1" eks_dir hook available hint
  eks_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  available="$(cd "${eks_dir}/platforms" && for d in */; do [[ -f "${d}platform.env" ]] && printf '%s ' "${d%/}"; done)"
  # PLATFORM is a common name: other tooling (docker builds, say) may have
  # exported it with its own meaning, which must not read as a deploy target.
  hint="PLATFORM names where deploy-eks.sh deploys (default eks); if your environment set it for something else, unset PLATFORM or set it to one of: ${available% }"
  case "${name}" in
    ''|*/*|.*) printf 'invalid PLATFORM=%q. %s\n' "${name}" "${hint}" >&2; return 1 ;;
  esac
  if [[ ! -f "${eks_dir}/platforms/${name}/platform.env" ]]; then
    printf 'unknown PLATFORM=%s; available: %s\n%s\n' "${name}" "${available}" "${hint}" >&2
    return 1
  fi

  PLATFORM_NAME="${name}"
  PLATFORM_DIR="${eks_dir}/platforms/${name}"

  for hook in ${NEXTG_PLATFORM_REQUIRED_HOOKS}; do
    unset -f "${hook}"
  done
  # shellcheck disable=SC2317,SC2329  # defaults, overridden by platform.env
  platform_privilege_check() { :; }
  # shellcheck disable=SC2317,SC2329
  platform_postrender() { :; }
  # shellcheck disable=SC2317,SC2329
  platform_dataplane_placement() { echo keep; }
  # shellcheck disable=SC2317,SC2329
  platform_summary() { :; }
  # shellcheck disable=SC2317,SC2329
  platform_exec() {
    if [[ $# -lt 4 || "$3" != -- || -z "$1" || -z "$2" ]]; then
      printf 'usage: platform_exec <deployment> <container> -- <command...>\n' >&2
      return 2
    fi
    kubectl -n "${PROFILE_NAMESPACE:?}" exec "deploy/$1" -c "$2" -- "${@:4}" </dev/null
  }
  PLATFORM_DRYRUN_SUFFIX=""
  PLATFORM_COMPONENTS="${eks_dir}/../../k8s/components"

  # shellcheck source=/dev/null
  source "${PLATFORM_DIR}/platform.env" || {
    printf 'platform %s: platform.env failed\n' "${name}" >&2
    return 1
  }

  for hook in ${NEXTG_PLATFORM_REQUIRED_HOOKS}; do
    declare -F "${hook}" >/dev/null || {
      printf 'platform %s defines no %s\n' "${name}" "${hook}" >&2
      return 1
    }
  done
}

# nextg_platform_knobs
#   One line per platform-owned knob: its name, whether it is set, its value.
#   deploy-eks.sh takes this before the profile loads, so
#   nextg_profile_knob_check can tell a value the profile set from the user's.
nextg_platform_knobs() {
  local v
  for v in ${NEXTG_PLATFORM_KNOBS}; do
    printf '%s %s %s\n' "${v}" "${!v+set}" "${!v-}"
  done
}

# nextg_profile_knob_check <snapshot from before the profile load>
#   The profile/platform conflict rule (specs/deploy-platforms.md §4): a
#   profile states WHAT is deployed and may not set a knob the platform owns.
#   Fails naming each knob the loaded profile changed.
nextg_profile_knob_check() {
  local before="$1" now line bad=()
  now="$(nextg_platform_knobs)"
  [[ "${now}" == "${before}" ]] && return 0
  while IFS= read -r line; do
    grep -qxF -- "${line}" <<<"${before}" || bad+=("${line%% *}")
  done <<<"${now}"
  printf 'profile %s sets %s, which the platform owns (lib/platform.sh); set it in the environment or in platforms/<name>/platform.env\n' \
    "${PROFILE_NAME}" "${bad[*]}" >&2
  return 1
}

# --- shared steps, called by the platforms that use them -------------------

# nextg_platform_ecr_preflight (#2343)
#   AWS only for an ECR registry (nextg_registry_is_ecr in lib/image-tag.sh):
#   the default one, which the account ID names, or a REGISTRY on
#   amazonaws.com, where the check also catches expired credentials before an
#   EKS deploy. Any other REGISTRY (local kind pulling from localhost:5002, say)
#   needs no aws CLI and no AWS credentials. Sets REGISTRY to the account's ECR
#   registry when it is unset. Reads REGION; fails through die.
nextg_platform_ecr_preflight() {
  if nextg_registry_is_ecr "${REGISTRY:-}"; then
    command -v aws >/dev/null \
      || die "aws not found. It is needed for ${REGISTRY:-the default ECR registry}; on kind, set REGISTRY to the registry the nodes pull from (deploy/eks/overlays/README.md)"
    ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)" \
      || die "AWS credentials invalid or expired. Refresh them and retry."
    REGISTRY="${REGISTRY:-${ACCOUNT_ID}.dkr.ecr.${REGION}.amazonaws.com}"
  fi
}

# nextg_platform_namespace_psa
#   The namespace step of a cluster where the deploy owns its namespace: create
#   it (from the profile's manifest, or `kubectl create namespace`) and label its
#   Pod Security admission level: the profile's PROFILE_POD_SECURITY, else
#   privileged for the data plane, else baseline. A profile whose namespace is
#   given (PROFILE_NAMESPACE_OWNED=false, an OpenShift project) is only checked
#   to exist: neither created nor labelled, its admission (the SCCs) is the
#   cluster's. Reads NAMESPACE, CORE_DIR, ENABLE_DATAPLANE and the profile.
nextg_platform_namespace_psa() {
  if [[ "${PROFILE_NAMESPACE_OWNED}" != "true" ]]; then
    log "namespace ${NAMESPACE} is given (profile ${PROFILE_NAME}): checking it exists..."
    kubectl get namespace "${NAMESPACE}" -o name >/dev/null \
      || die "namespace ${NAMESPACE} does not exist or is not readable; profile ${PROFILE_NAME} does not create it"
    return 0
  fi
  log "creating namespace..."
  if [[ -n "${PROFILE_NAMESPACE_MANIFEST}" ]]; then
    kubectl apply -f "${CORE_DIR}/${PROFILE_NAMESPACE_MANIFEST}"
  else
    kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f -
  fi

  if [[ -n "${PROFILE_POD_SECURITY}" ]]; then
    log "labelling namespace pod-security enforce=${PROFILE_POD_SECURITY} (profile ${PROFILE_NAME})..."
    kubectl label namespace "${NAMESPACE}" \
      "pod-security.kubernetes.io/enforce=${PROFILE_POD_SECURITY}" --overwrite
  elif [[ "${ENABLE_DATAPLANE}" == "true" ]]; then
    # The UPF cannot create a TUN device under baseline/restricted admission.
    log "labelling namespace pod-security enforce=privileged (data plane)..."
    kubectl label namespace "${NAMESPACE}" \
      pod-security.kubernetes.io/enforce=privileged --overwrite
  else
    log "labelling namespace pod-security enforce=baseline..."
    kubectl label namespace "${NAMESPACE}" \
      pod-security.kubernetes.io/enforce=baseline --overwrite
  fi
}
