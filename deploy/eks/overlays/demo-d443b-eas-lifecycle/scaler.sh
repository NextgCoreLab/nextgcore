#!/usr/bin/env bash
# The scaler of demo d443b-eas-lifecycle, Act 2 (nextgsim#472), LABELLED: a
# threshold script in the place of the ECSP's management system. It is not an
# autoscaling policy and the demo does not claim one.
#
#   scaler.sh <target.sh> [<target function>]
#
# <target.sh> is sourced and gives d443b_eas_log, d443b_start_eas and
# d443b_stop_eas (kube.sh on Kubernetes); <target function>, if named, is called
# once first (d443b_kube).
#
# Its input is what eas-local advertises: the periodic
#   EAS-KPI eas=eas-local avlComp=<n> reqRate=<r>
# lines of nr-she-eas, each read once. avlComp <= 5 twice in a row starts
# eas-local-2, >= 40 twice in a row stops it; anything between resets the count.
# One line per action, `scaler: scale-out|scale-in eas-local-2 seq=<n> avlComp=<n>`
# (seq is this script's own), and one per sample. Runs until SIGTERM.
set -uo pipefail

say() { echo "$(date -u +%FT%TZ) scaler: $*"; }

OUT_AT=5 IN_AT=40 TWICE=2
LAST="" REPLICAS=1 LOW=0 HIGH=0 SEQ=0
# <kubectl's timestamp> ... EAS-KPI eas=eas-local avlComp=<n> reqRate=...
KPI_RE='^([0-9TZ:.+-]+) .*EAS-KPI eas=eas-local avlComp=([0-9]{1,9}) reqRate='

act() {   # out|in avlComp: SEQ moves only when the action was taken
  local verb=d443b_start_eas
  [[ "$1" == out ]] || verb=d443b_stop_eas
  if "${verb}" eas-local-2 >/dev/null 2>&1; then
    SEQ=$((SEQ + 1)); LOW=0; HIGH=0
    [[ "$1" == out ]] && REPLICAS=2 || REPLICAS=1
    say "scale-$1 eas-local-2 seq=${SEQ} avlComp=$2"
  else
    say "WARN scale-$1 eas-local-2 failed; trying again at the next sample"
  fi
}

sample() {   # avlComp
  if (( 10#$1 <= OUT_AT )); then LOW=$((LOW + 1)); HIGH=0
  elif (( 10#$1 >= IN_AT )); then HIGH=$((HIGH + 1)); LOW=0
  else LOW=0; HIGH=0; fi
  say "sample avlComp=$1 replicas=${REPLICAS}"
  if (( REPLICAS == 1 && LOW >= TWICE )); then act out "$1"
  elif (( REPLICAS == 2 && HIGH >= TWICE )); then act in "$1"; fi
}

# The new samples of the log's tail, in order. The first pass takes only the
# newest: older ones are from before this script watched.
poll() {
  local log line first="${LAST}" ts av
  if ! log="$(d443b_eas_log 2>/dev/null)"; then
    say "WARN the EAS log could not be read"
    return 1
  fi
  while IFS= read -r line; do
    [[ "${line}" =~ ${KPI_RE} ]] || continue
    ts="${BASH_REMATCH[1]}"; av="${BASH_REMATCH[2]}"
    # RFC 3339 in UTC with nine decimals: the order is the text's.
    [[ "${ts}" > "${LAST}" ]] || continue
    LAST="${ts}"
    [[ -z "${first}" ]] || sample "${av}"
  done <<<"${log}"
  [[ -n "${first}" || -z "${LAST}" ]] || sample "${av}"
}

scaler_main() {
  # shellcheck source=/dev/null
  source "${1:?usage: scaler.sh <target.sh> [<target function>]}" || return 1
  [[ -z "${2:-}" ]] || "$2" || return 1
  trap 'say "stopped"; exit 0' TERM INT
  say "watching eas-local (out: avlComp <= ${OUT_AT} twice, in: >= ${IN_AT} twice)"
  while :; do
    poll || true
    sleep 1
  done
}

[[ "${BASH_SOURCE[0]}" != "$0" ]] || scaler_main "$@"
