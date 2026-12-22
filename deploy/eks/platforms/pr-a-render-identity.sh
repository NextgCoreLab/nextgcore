#!/usr/bin/env bash
# PLATFORM PR A's proof that lib/platform.sh and platforms/{eks,kind} moved
# deploy-eks.sh's behaviour without changing it. Temporary: PR B (the openshift
# platform) deletes this file and pr-a-render-hashes.txt; no golden file is kept.
#
#   pr-a-render-identity.sh --env main|head --write FILE [--tree DIR]
#   pr-a-render-identity.sh --env main|head --check FILE [--tree DIR]
#   ... [--only REGEX] [--keep DIR]   only the cells whose name matches (a
#                                     check then compares those lines only);
#                                     each cell's output and call log into DIR
#
# Every cell runs deploy-eks.sh in the nextgcore tree DIR (default: this one),
# with the nextgsim checkout beside it, under `env -i`:
#   render cells  DRY_RUN=true; the cell's line is the sha256 of the render
#                 (or "none") and deploy-eks.sh's exit status
#   apply cells   not DRY_RUN, against a stub kubectl and aws that record every
#                 call. The stub stops the deploy at its first Secret call (the
#                 nf-tls certificates are random) or at the `apply -f` of the
#                 render, whichever comes first: after the namespace step either
#                 way. The line is the sha256 of the call log (temp paths and the
#                 tree normalised; the bytes of every `apply -f` input hashed
#                 in), plus that of the saved OpenShift render, and the exit
#                 status
# A cell has a main env and a head env. They differ only on the platform: a kind
# cell is REGISTRY=localhost:5002 EPHEMERAL_STORAGE=true on main and PLATFORM=kind
# on the head; an eks cell sets nothing on main and PLATFORM=eks on the head.
# The cell's own variables come after, so a user value wins on both.
#
# The list's header holds a fingerprint of the nextgsim files the renders read
# (k8s/ and config/); --check refuses to compare against another nextgsim.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_SIDE="" ACTION="" LIST="" ONLY="" KEEP="" TREE="$(cd "${HERE}/../../.." && pwd)"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --env) ENV_SIDE="$2"; shift 2 ;;
    --write|--check) ACTION="${1#--}"; LIST="$2"; shift 2 ;;
    --tree) TREE="$(cd "$2" && pwd)"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    --keep) KEEP="$(mkdir -p "$2" && cd "$2" && pwd)"; shift 2 ;;
    *) echo "usage: $0 --env main|head --write|--check FILE [--tree DIR]" >&2; exit 2 ;;
  esac
done
case "${ENV_SIDE}" in main|head) ;; *) echo "--env must be main or head" >&2; exit 2 ;; esac
[[ -n "${ACTION}" ]] || { echo "--write FILE or --check FILE" >&2; exit 2; }
SIM="$(cd "${TREE}/../nextgsim" && pwd)" || { echo "no nextgsim beside ${TREE}" >&2; exit 2; }
EKS="${TREE}/deploy/eks"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed (kustomize)" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 with PyYAML is needed" >&2; exit 2; }

sha() { shasum -a 256 "$@" | cut -d' ' -f1; }
sim_fingerprint() {
  (cd "${SIM}" && find k8s config -type f -print | LC_ALL=C sort | while IFS= read -r f; do
     printf '%s %s\n' "$(sha "${f}")" "${f}"; done) | sha
}

T="$(mktemp -d)"
kept=()
for f in "${EKS}"/rendered.dryrun*.yaml; do
  [[ -e "${f}" ]] || continue
  mv "${f}" "${T}/kept.$(basename "${f}")"; kept+=("$(basename "${f}")")
done
cleanup() {
  rm -f "${EKS}"/rendered.dryrun*.yaml
  local k
  for k in ${kept[@]+"${kept[@]}"}; do mv "${T}/kept.${k}" "${EKS}/${k}"; done
  rm -rf "${T}"
}
trap cleanup EXIT
mkdir -p "${T}/bin" "${T}/tmp"

# The stub kubectl: kustomize goes to the real one; the rest is recorded.
cat >"${T}/bin/kubectl" <<STUB
#!/usr/bin/env bash
log() { printf '%s\n' "\$*" >>"\${STUB_LOG}"; }
case "\$1" in
  kustomize) exec "${REAL_KUBECTL}" "\$@" ;;
esac
# The right side of a pipeline logs after its stdin's EOF, so after the left
# side has logged and exited: the order does not depend on the scheduler.
if [[ "\$*" == "apply -f -" ]]; then
  sum="\$(shasum -a 256 | cut -d' ' -f1)"
  log "kubectl \$*"; log "  stdin sha256 \${sum}"
  exit 0
fi
log "kubectl \$*"
case "\$*" in
  *secret*) exit 1 ;;
  "config current-context") echo stub-context ;;
  "get --raw /version") echo '{"major":"1"}' ;;
  "get namespace "*) echo "namespace/\$3" ;;
  "get "*) echo 'Error from server (NotFound)' >&2; exit 1 ;;
  "auth can-i "*) echo yes ;;
  "create namespace "*) printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n' "\$3" ;;
  "apply -f "*) log "  file sha256 \$(shasum -a 256 <"\$3" | cut -d' ' -f1)"
               # A file of the tree (a namespace manifest) goes on; the render stops here.
               [[ "\$3" == "${TREE}/"* ]] || exit 1 ;;
esac
exit 0
STUB
cat >"${T}/bin/aws" <<'STUB'
#!/usr/bin/env bash
printf 'aws %s\n' "$*" >>"${STUB_LOG}"
[[ "$*" == "sts get-caller-identity --query Account --output text" ]] && echo 123456789012
exit 0
STUB
chmod +x "${T}/bin/kubectl" "${T}/bin/aws"

KIND_MAIN="REGISTRY=localhost:5002 EPHEMERAL_STORAGE=true"
# cells: one "<name>|<render or apply>|<main env>|<head env>|<cell env>" per line
cells() {
  local p plat ov key dp ph
  for p in 5g 6g epc; do
    for plat in unset eks kind; do
      for dp in false true; do
        [[ "${p}" == epc && "${dp}" == true ]] && continue
        cell "${p}.${plat}.dp-${dp}" render "${plat}" "PROFILE=${p} ENABLE_DATAPLANE=${dp}"
        cell "${p}.${plat}.dp-${dp}" apply "${plat}" "PROFILE=${p} ENABLE_DATAPLANE=${dp}"
      done
    done
    cell "${p}.eks.ephemeral" render eks "PROFILE=${p} EPHEMERAL_STORAGE=true"
    cell "${p}.kind.pvc" render kind "PROFILE=${p} EPHEMERAL_STORAGE=false"
    cell "${p}.kind.registry" render kind "PROFILE=${p} REGISTRY=reg.example:5000"
    cell "${p}.kind.registry" apply kind "PROFILE=${p} REGISTRY=reg.example:5000"
    cell "${p}.kind.ecr" apply kind "PROFILE=${p} REGISTRY=210987654321.dkr.ecr.eu-west-1.amazonaws.com"
    cell "${p}.eks.prefix-ue" render eks "PROFILE=${p} REPO_PREFIX=team UE_IMAGE_TAG=u-identity"
  done
  for p in 5g 6g; do
    for plat in eks kind; do
      cell "${p}.${plat}.udm-pvc" render "${plat}" "PROFILE=${p} UDM_DURABLE_STATE=pvc"
      cell "${p}.${plat}.udm-emptydir" render "${plat}" "PROFILE=${p} UDM_DURABLE_STATE=emptydir"
    done
  done
  cell 5g.eks.amf-store render eks "PROFILE=5g AMF_UE_CONTEXT_STORE=true"
  cell 5g.kind.amf-store render kind "PROFILE=5g AMF_UE_CONTEXT_STORE=true"
  cell 5g.eks.smf-id render eks "PROFILE=5g SMF_INSTANCE_ID=6b1d7e3c-1d00-4000-8000-0000000005f0"
  for ov in "${EKS}"/overlays/demo*/; do
    ov="$(basename "${ov}")"
    key="${ov#demo-}"
    if [[ "${ov}" == demo ]]; then
      cell "demo.${ov}.eks" render eks "PROFILE=demo DEMO_OVERLAY=demo"
      cell "demo.${ov}.kind" render kind "PROFILE=demo DEMO_OVERLAY=demo ENABLE_DATAPLANE=true"
      cell "demo.${ov}.kind" apply kind "PROFILE=demo DEMO_OVERLAY=demo ENABLE_DATAPLANE=true"
      continue
    fi
    cell "demo.${ov}.eks" render eks "PROFILE=demo DEMO_OVERLAY=${ov} DEMO_KEY=${key} DEMO_MODE=on"
    cell "demo.${ov}.kind" render kind "PROFILE=demo DEMO_OVERLAY=${ov} DEMO_KEY=${key} DEMO_MODE=on ENABLE_DATAPLANE=true"
    cell "demo.${ov}.kind.off" render kind "PROFILE=demo DEMO_OVERLAY=${ov} DEMO_KEY=${key} DEMO_MODE=off ENABLE_DATAPLANE=true"
  done
  cell demo.demo-d443f-compute-upf.eks.dp render eks \
    "PROFILE=demo DEMO_OVERLAY=demo-d443f-compute-upf DEMO_KEY=d443f-compute-upf DEMO_MODE=colocated-eas ENABLE_DATAPLANE=true"
  for plat in unset eks; do
    for ov in demo-d442a-senf-tracking demo-d442s-sense-to-connect demo-d446b-agent-mbr; do
      key="${ov#demo-}"
      for ph in p1 p1b p2; do
        cell "openshift.${plat}.${ph}.${ov}" render "${plat}" \
          "PROFILE=openshift OPENSHIFT_PROJECT=proj-identity OPENSHIFT_PHASE=${ph} DEMO_OVERLAY=${ov} DEMO_KEY=${key} DEMO_MODE=on"
      done
    done
    cell "openshift.${plat}.p2.mirror-tags" render "${plat}" \
      "PROFILE=openshift OPENSHIFT_PROJECT=proj-identity OPENSHIFT_PHASE=p2 DEMO_OVERLAY=demo-d442a-senf-tracking DEMO_KEY=d442a-senf-tracking DEMO_MODE=on OPENSHIFT_IMAGE_MIRROR=true OPENSHIFT_IMAGE_TAGS=senf=s-identity"
    cell "openshift.${plat}.p1.observability" render "${plat}" \
      "PROFILE=openshift OPENSHIFT_PROJECT=proj-identity OPENSHIFT_PHASE=p1 DEMO_OVERLAY=demo-d442a-senf-tracking DEMO_KEY=d442a-senf-tracking DEMO_MODE=on OPENSHIFT_OBSERVABILITY=true"
    for ph in p1 p2; do
      cell "openshift.${plat}.${ph}" apply "${plat}" \
        "PROFILE=openshift OPENSHIFT_PROJECT=proj-identity OPENSHIFT_PHASE=${ph} DEMO_OVERLAY=demo-d446b-agent-mbr DEMO_KEY=d446b-agent-mbr DEMO_MODE=on"
    done
  done
}
cell() {   # name kind platform vars
  local main="" head=""
  case "$3" in
    unset) ;;
    eks) head="PLATFORM=eks" ;;
    kind) main="${KIND_MAIN}"; head="PLATFORM=kind" ;;
  esac
  printf '%s|%s|%s|%s|%s\n' "$1" "$2" "${main}" "${head}" "$4"
}

dryrun_file() { case "$1" in 5g) echo rendered.dryrun.yaml ;; *) echo "rendered.dryrun.$1.yaml" ;; esac; }

# run_cell <name> <kind> <vars...>: prints "<hash> rc=<n>"
run_cell() {
  local name="$1" what="$2"; shift 2
  local profile=5g v rc=0 out h
  for v in "$@"; do [[ "${v}" == PROFILE=* ]] && profile="${v#PROFILE=}"; done
  rm -f "${EKS}"/rendered.dryrun*.yaml
  if [[ "${what}" == render ]]; then
    (cd "${EKS}" && env -i PATH="${PATH}" HOME="${HOME}" TMPDIR="${T}/tmp" LC_ALL=C \
      DRY_RUN=true IMAGE_TAG=t-identity "$@" bash ./deploy-eks.sh) >"${T}/out" 2>&1 || rc=$?
    [[ -z "${KEEP}" ]] || cp "${T}/out" "${KEEP}/${name}.${what}.out"
    out="${EKS}/$(dryrun_file "${profile}")"
    if [[ -f "${out}" ]]; then h="$(sha "${out}")"; else h=none; fi
    printf '%s rc=%s\n' "${h}" "${rc}"
    return
  fi
  : >"${T}/log"; rm -f "${T}/applied.yaml"
  (cd "${EKS}" && echo y | env -i PATH="${T}/bin:${PATH}" HOME="${HOME}" TMPDIR="${T}/tmp" LC_ALL=C \
    STUB_LOG="${T}/log" OPENSHIFT_APPLIED="${T}/applied.yaml" IMAGE_TAG=t-identity \
    UDM_DURABLE_STATE=false "$@" bash ./deploy-eks.sh) >"${T}/out" 2>&1 || rc=$?
  # mktemp -t: /tmp/nextg-eks-AbC123.yaml (GNU), $TMPDIR/nextg-eks-XXXXXX.yaml.AbC123 (BSD)
  sed -E -e "s#${TREE}#<core>#g" -e 's#[^ ]*/nextg-[a-z0-9-]+-[A-Za-z0-9]{6}[^ ]*#<tmp>#g' \
    "${T}/log" >"${T}/log.norm"
  [[ -z "${KEEP}" ]] || { cp "${T}/out" "${KEEP}/${name}.${what}.out"; cp "${T}/log.norm" "${KEEP}/${name}.${what}.log"; }
  h="$(sha "${T}/log.norm")"
  [[ -f "${T}/applied.yaml" ]] && h="${h}+$(sha "${T}/applied.yaml")"
  printf '%s rc=%s\n' "${h}" "${rc}"
}

FP="$(sim_fingerprint)"
RESULT="${T}/result.txt"
: >"${RESULT}"
n=0
while IFS='|' read -r name what main head vars; do
  [[ -z "${ONLY}" || "${name}" =~ ${ONLY} ]] || continue
  if [[ "${ENV_SIDE}" == main ]]; then side="${main}"; else side="${head}"; fi
  # shellcheck disable=SC2086  # word lists of VAR=value
  printf '%s %s %s\n' "$(run_cell "${name}" "${what}" ${side} ${vars})" "${what}" "${name}" >>"${RESULT}"
  n=$((n + 1))
done < <(cells)

if [[ "${ACTION}" == write ]]; then
  {
    echo "# PLATFORM PR A render identity (deploy/eks/platforms/pr-a-render-identity.sh)"
    echo "# nextgsim-fingerprint ${FP}"
    cat "${RESULT}"
  } >"${LIST}"
  echo "wrote ${n} cells to ${LIST}"
  exit 0
fi
want_fp="$(sed -n 's/^# nextgsim-fingerprint //p' "${LIST}")"
if [[ "${want_fp}" != "${FP}" ]]; then
  echo "nextgsim beside ${TREE} is not the one ${LIST} was written against (fingerprint ${FP}, want ${want_fp}); not comparing" >&2
  exit 2
fi
if diff <(grep -v '^#' "${LIST}" | while IFS= read -r l; do
           c="${l##* }"; [[ -z "${ONLY}" || "${c}" =~ ${ONLY} ]] && printf '%s\n' "${l}"; done) \
     "${RESULT}" >"${T}/diff"; then
  echo "identical: ${n} cells (--env ${ENV_SIDE}, tree ${TREE})"
else
  echo "DIFFERENT (--env ${ENV_SIDE}, tree ${TREE}):"
  cat "${T}/diff"
  exit 1
fi
