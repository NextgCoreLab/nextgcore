#!/usr/bin/env bash
# SMS over NAS is off in every way of deployment until it is switched on
# (docs-book/src/configuration/smsf.md, "SMS on and off"). No cluster, no image.
#
#   off        no object of an SMSF: Compose, k8s/, the 5g and 6g profiles, the chart
#   true       the SMSF with its state file on a claim; gp3 on EKS
#   emptydir   the same on an emptyDir
#   the chart  the switch changes no other object, so it restarts no other NF
#   kind       k8s/deploy.sh without SMSF warns about one that runs, with the command
#              that removes it (deploy-eks.sh: platforms/openshift/test-render.sh)
#
# Needs kubectl, helm, docker compose, python3 with PyYAML, and the nextgsim checkout
# next to nextgcore.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
CORE="$(pwd -P)"
T="$(cd "$(mktemp -d "${TMPDIR:-/tmp}/smsf-switch.XXXXXX")" && pwd -P)"
trap 'rm -rf "${T:?}"' EXIT
fail() { echo "FAIL $*" >&2; exit 1; }

# --- Compose ---
compose() { (cd docker/rust && GRAFANA_ADMIN_PASSWORD=unused docker compose -f docker-compose.yml "$@" config --services); }
compose > "$T/off.txt"
compose --profile sms > "$T/on.txt"
[[ "$(sort "$T/off.txt" "$T/on.txt" | uniq -u)" == smsf ]] \
  || fail "Compose: --profile sms must add the service smsf and nothing else"
grep -qx smsf "$T/on.txt" || fail "Compose: smsf runs without --profile sms"
echo "ok   Compose: smsf with --profile sms only"

# --- k8s/ and its components ---
kubectl kustomize k8s > "$T/base.yaml"
args=(--nf smsf --none "$T/base.yaml")
up="$(printf '%s' "${T#/}" | sed 's:[^/][^/]*:..:g')"   # from $T to /
for c in smsf:pvc smsf-emptydir:emptydir; do
  d="$T/${c%%:*}"; mkdir "$d"
  printf 'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - %s\ncomponents:\n  - %s\n' \
    "../$up$CORE/k8s" "../$up$CORE/k8s/components/${c%%:*}" > "$d/kustomization.yaml"
  kubectl kustomize "$d" > "$d.yaml"
  args+=(--on "${c##*:}:$d.yaml")
done

# --- k8s/deploy.sh, up to its first change of the cluster, which the kubectl stand-in refuses ---
mkdir "$T/bin"
# shellcheck disable=SC2016  # $1 and $2 are for the stand-in
printf '#!/bin/sh\n[ "$1 $2" != "get clusters" ] || echo nextg\n' > "$T/bin/kind"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/docker"
cat > "$T/bin/kubectl" <<'SH'
#!/bin/sh
case "$*" in
  *"get --raw /version") ;;
  *"get deployment smsf -n nextg-system "*) [ "$LIVE" != error ] || exit 1; echo "$LIVE" ;;
  *) echo "STOP $*" >&2; exit 9 ;;
esac
SH
chmod +x "$T/bin/kind" "$T/bin/docker" "$T/bin/kubectl"
# LIVE SMSF: "warned" or "quiet" for a run that went on, else "stopped".
kind_run() {
  LIVE="$1" SMSF="$2" PATH="$T/bin:$PATH" "$BASH" k8s/deploy.sh > "$T/kind.log" 2>&1 || true
  grep -q '^STOP apply ' "$T/kind.log" || { echo stopped; return; }
  if grep -q 'WARNING: SMSF=false, but one RUNS' "$T/kind.log" \
    && grep -q 'kubectl delete -n nextg-system deployment/smsf service/smsf configmap/smsf-config$' "$T/kind.log"
  then echo warned; else echo quiet; fi
}
while read -r live smsf want; do
  [[ "$live" != none ]] || live=""
  [[ "$smsf" != unset ]] || smsf=""
  got="$(kind_run "$live" "$smsf")"
  [[ "$got" == "$want" ]] || { cat "$T/kind.log" >&2; fail "k8s/deploy.sh, live '$live', SMSF='$smsf': $got, not $want"; }
done <<'CASES'
deployment.apps/smsf unset warned
deployment.apps/smsf false warned
deployment.apps/smsf true quiet
deployment.apps/smsf emptydir quiet
none unset quiet
error unset stopped
none yes stopped
CASES
echo "ok   k8s/deploy.sh: warns about an SMSF that it leaves out"

# --- deploy-eks.sh, which writes its render next to itself: run in a copy ---
mkdir "$T/core" "$T/nextgsim"
cp -R deploy k8s docker "$T/core/"
cp -R ../nextgsim/k8s "$T/nextgsim/"
eks() {   # PROFILE OUT [SMSF=value]
  local p="$1" out="$2" f=rendered.dryrun.yaml; shift 2
  [[ "$p" == 5g ]] || f="rendered.dryrun.$p.yaml"
  (cd "$T/core/deploy/eks" && env -u SMSF -u PLATFORM DRY_RUN=true IMAGE_TAG=t1 PROFILE="$p" "$@" ./deploy-eks.sh) \
    > "$T/eks.log" 2>&1 || { cat "$T/eks.log" >&2; fail "deploy-eks.sh PROFILE=$p $*"; }
  mv "$T/core/deploy/eks/$f" "$out"
}
for p in 5g 6g; do
  eks "$p" "$T/$p-unset.yaml"
  eks "$p" "$T/$p-false.yaml" SMSF=false
  eks "$p" "$T/$p-true.yaml" SMSF=true
  eks "$p" "$T/$p-emptydir.yaml" SMSF=emptydir
  args+=(--none "$T/$p-unset.yaml" --none "$T/$p-false.yaml"
         --on "pvc:$T/$p-true.yaml" --on "emptydir:$T/$p-emptydir.yaml")
  python3 - "$T/$p-true.yaml" <<'PY' || fail "PROFILE=$p SMSF=true: the claim is not on gp3"
import sys, yaml
c = [d['spec'].get('storageClassName') for d in yaml.safe_load_all(open(sys.argv[1]))
     if d and d['kind'] == 'PersistentVolumeClaim' and d['metadata']['name'] == 'smsf-state']
sys.exit(c != ['gp3'])
PY
done

# --- the chart ---
chart() { helm template t deploy/helm/nextgcore --set global.siteId=ci "$@"; }
chart > "$T/h-off.yaml"
chart --set smsf.enabled=true > "$T/h-on.yaml"
chart --set smsf.enabled=true --set smsf.durableState.type=emptyDir > "$T/h-emptydir.yaml"
args+=(--none "$T/h-off.yaml" --on "pvc:$T/h-on.yaml" --on "emptydir:$T/h-emptydir.yaml")
python3 deploy/check_nf_state_volume.py "${args[@]}"
if diff "$T/h-off.yaml" "$T/h-on.yaml" | grep '^<'; then
  fail "the chart: smsf.enabled=true changes the lines above"
fi
echo "ok   the chart: smsf.enabled=true changes nothing else"
