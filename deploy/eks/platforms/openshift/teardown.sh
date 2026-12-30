#!/usr/bin/env bash
# PLATFORM=openshift teardown: removes what deploy-eks.sh applied to the
# project, and only that. The project itself (a given namespace) is never
# deleted or patched, nor are objects the deploy did not create (the project's
# ServiceAccounts, RoleBindings, BuildConfigs, ImageStreams).
#
#   KUBECONFIG=<the project's kubeconfig> OPENSHIFT_PROJECT=<project> \
#     deploy/eks/platforms/openshift/teardown.sh [render]
#
# (deploy/eks/profiles/openshift/teardown.sh, the alias's, runs this one.)
# render: the file platform_postrender saved before the apply (default
# deploy/eks/rendered.applied.openshift.yaml). Its objects are deleted by kind
# and name in the project, then the Secrets deploy-eks.sh created next to them:
# the nf-tls-* and n2-tls-* ones (by their labels) and udm-hnet-keys, grafana-admin
# and mongodb-exporter; and the Secrets a scenario made (label nextg.io/scenario).
# Exits non-zero when any of them is still there.
set -euo pipefail

EKS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib/profile.sh
source "${EKS_DIR}/lib/profile.sh"
# shellcheck source=../../lib/platform.sh
source "${EKS_DIR}/lib/platform.sh"
# The project and the saved render are the platform's; any profile names them
# the same way. demo, the profile PLATFORM=openshift has run.
nextg_load_profile "${PROFILE:-demo}" || exit 1
nextg_load_platform openshift || exit 1
[[ "${OPENSHIFT_PROJECT_GIVEN}" == yes ]] \
  || { printf 'teardown: set OPENSHIFT_PROJECT to the project the deploy went to\n' >&2; exit 1; }
NS="${PROFILE_NAMESPACE}"
RENDER="${1:-${OPENSHIFT_APPLIED}}"
SECRETS=(udm-hnet-keys grafana-admin mongodb-exporter)

[[ -s "${RENDER}" ]] || { printf 'teardown: no saved render at %s\n' "${RENDER}" >&2; exit 1; }
kubectl get namespace "${NS}" -o name >/dev/null

# kind/name of every object in the render; each must be in the project
OBJS=()
LIST="$(python3 - "${RENDER}" "${NS}" <<'PY'
import sys, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if not isinstance(d, dict):
        continue
    ns = d["metadata"].get("namespace")
    if ns != sys.argv[2]:
        sys.exit(f"{d['kind']}/{d['metadata']['name']} is in namespace {ns!r}, not {sys.argv[2]}: refusing")
    print(f"{d['kind'].lower()}/{d['metadata']['name']}")
PY
)" || exit 1
while IFS= read -r o; do [[ -z "${o}" ]] || OBJS+=("${o}"); done <<<"${LIST}"
[[ "${#OBJS[@]}" -gt 0 ]] || { printf 'teardown: %s holds no object\n' "${RENDER}" >&2; exit 1; }

printf 'teardown: deleting %d objects from %s in %s\n' "${#OBJS[@]}" "${RENDER}" "${NS}"
# foreground: the wait covers the Jobs' and ReplicaSets' pods as well
kubectl delete -n "${NS}" --ignore-not-found --cascade=foreground --wait=true --timeout=180s "${OBJS[@]}"
kubectl delete secret -n "${NS}" --ignore-not-found -l nextg.io/nf-tls-ca
kubectl delete secret -n "${NS}" --ignore-not-found -l nextg.io/n2-tls-ca
kubectl delete secret -n "${NS}" --ignore-not-found -l nextg.io/scenario
kubectl delete secret -n "${NS}" --ignore-not-found "${SECRETS[@]}"

# nothing of ours may be left: the render's objects, their pods, our Secrets.
# A failed check fails the teardown (set -e), never reads as "nothing left".
left="$(kubectl get -n "${NS}" --ignore-not-found -o name "${OBJS[@]}" "${SECRETS[@]/#/secret/}")"
left+="$(kubectl get secret -n "${NS}" -l nextg.io/nf-tls-ca -o name)"
left+="$(kubectl get secret -n "${NS}" -l nextg.io/n2-tls-ca -o name)"
left+="$(kubectl get secret -n "${NS}" -l nextg.io/scenario -o name)"
left+="$(kubectl get pods -n "${NS}" -l 'app.kubernetes.io/part-of in (nextg,nextgcore,nextgsim,nextg-epc)' -o name)"
if [[ -n "${left}" ]]; then
  printf 'teardown: still present in %s:\n%s\n' "${NS}" "${left}" >&2
  exit 1
fi
printf 'teardown: %s holds nothing this deploy created\n' "${NS}"
