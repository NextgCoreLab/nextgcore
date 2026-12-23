# shellcheck shell=bash
# How ecsp-standin.sh, scaler.sh and scenario.sh reach the pods of demo d443b-eas-lifecycle
# (nextgsim#472) on Kubernetes. Sourced. Everything goes through the platform's
# platform_exec (deploy/eks/lib/platform.sh), so nothing here names a platform.
#
#   d443b_kube                    load the profile and the platform; call it first
#   d443b_exec_ees <command...>   in eesd's own container, as eesd's uid: the
#                                 spool is 0700 to it, and nrf-standin in the
#                                 same pod must not read it
#   d443b_start_eas <id> [flags]  ask the EAS sidecar's watcher to start <id>
#   d443b_stop_eas <id>           ... to stop it
#   d443b_set_load <avlComp>      tell eas-local its free compute (--load-in's file
#                                 and SIGUSR1); it tells eesd
#   d443b_eas_log                 the newest lines of the EAS sidecar's log
#
# KUBECONFIG must be set: never the default context by accident. When NAMESPACE
# is set (scenario.sh), it must be the one the platform resolves to.
D443B_EKS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

d443b_kube() {
  [[ -n "${KUBECONFIG:-}" ]] || { echo "d443b: set KUBECONFIG to the cluster's own file" >&2; return 1; }
  # shellcheck source=/dev/null
  source "${D443B_EKS}/lib/profile.sh"
  # shellcheck source=/dev/null
  source "${D443B_EKS}/lib/platform.sh"
  nextg_load_profile "${PROFILE:-demo}" || return 1
  nextg_load_platform "${PLATFORM:-eks}" || return 1
  if [[ -n "${NAMESPACE:-}" && "${NAMESPACE}" != "${PROFILE_NAMESPACE}" ]]; then
    echo "d443b: NAMESPACE=${NAMESPACE}, but PLATFORM=${PLATFORM:-eks} deploys into ${PROFILE_NAMESPACE}: set PLATFORM (and OPENSHIFT_PROJECT) as for the deploy" >&2
    return 1
  fi
}

d443b_exec_ees() { platform_exec ees ees -- "$@"; }

# The watcher takes a whole file, by rename. The id and the flags are data to the
# remote shell ($1, $2), never part of its script.
d443b_watcher_file() {   # start|stop <id> [flags]
  [[ "$2" =~ ^[a-z0-9-]{1,32}$ ]] || { echo "d443b: bad EAS id" >&2; return 1; }
  # shellcheck disable=SC2016  # expanded by the remote shell
  platform_exec upf she-eas -- sh -c \
    'printf "%s\n" "$2" >"/tmp/d443a/.$1" && mv "/tmp/d443a/.$1" "/tmp/d443a/$1"' _ "$1-$2" "${3:-}"
}
d443b_start_eas() { d443b_watcher_file start "$1" "${2:-}"; }
d443b_stop_eas() { d443b_watcher_file stop "$1"; }

# As eas-local's own uid: the sidecar has no KILL capability.
d443b_set_load() {
  [[ "$1" =~ ^[1-9][0-9]{0,5}$ ]] || { echo "d443b: bad avlComp" >&2; return 1; }
  # shellcheck disable=SC2016  # expanded by the remote shell
  platform_exec upf she-eas -- sh -c '
    u="$(printf "%s\n" "$D443A_EASES" | sed -n "s/^eas-local .* \([0-9][0-9]*\) *\$/\1/p")"
    [ -n "$u" ] && p="$(cat /tmp/d443a/eas-local.pid)" || exit 1
    printf "avl_comp=%s\n" "$1" >/tmp/d443a/.load && mv /tmp/d443a/.load /tmp/d443a/load-eas-local \
      && setpriv --reuid="$u" --regid="$u" --clear-groups --no-new-privs sh -c "kill -s USR1 $p"' _ "$1"
}
d443b_eas_log() {
  kubectl -n "${PROFILE_NAMESPACE}" --request-timeout=30s logs deploy/upf -c she-eas --timestamps --tail=400
}
