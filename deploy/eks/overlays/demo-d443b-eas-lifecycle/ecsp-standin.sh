#!/usr/bin/env bash
# The ECSP stand-in of demo d443b-eas-lifecycle (nextgsim#472), LABELLED: TS
# 23.558 leaves how an EES gets an EAS instantiated to the ECSP's management
# system, which this demo has not. eesd writes one trigger file per request into
# its spool; this script is the only reader, and starts the EAS.
#
#   ecsp-standin.sh <target.sh> [<target function>]
#
# <target.sh> is sourced and gives d443b_exec_ees and d443b_start_eas (kube.sh on
# Kubernetes); <target function>, if named, is called once first (d443b_kube).
#
# A trigger file is <32 hex>.trigger with one line,
#   seq=<n> easId=<id> reqComp=<digits|?> ts=<unix>
# Anything else is ignored, with one warning. An easId outside
# D443B_INSTANTIABLE (default eas-ar) is never started. The file's content never
# reaches a shell, and its name (eesd's nonce) is never logged. Files are read, not
# removed: the scenario counts them.
#
# One line per start, `ecsp-standin: start <easId> seq=<n>`, which goes with
# eesd's `EES-INST trigger ... seq=<n>`; and every 5 s `ecsp-standin: heartbeat
# spool=<files>`, which shows it was watching when nothing was triggered.
# Runs until SIGTERM.
set -uo pipefail

say() { echo "$(date -u +%FT%TZ) ecsp-standin: $*"; }

# Prints <name> TAB <first line> per file, then `end`: a listing without `end` was
# cut short and is not used. No spool (mode control, demo off) lists nothing.
# shellcheck disable=SC2016  # the remote shell's
D443B_LIST='cd /run/d443b/spool 2>/dev/null || { echo end; exit 0; }
for f in *.trigger; do [ -f "$f" ] || continue
  printf "%s\t%s\n" "$f" "$(head -c 200 "$f" | head -n 1)"
done; echo end'

NAME_RE='^[0-9a-f]{32}\.trigger$'
LINE_RE='^seq=([0-9]{1,19}) easId=([A-Za-z0-9._-]{1,64}) reqComp=([0-9]{1,6}|\?) ts=[0-9]{1,20}$'
STARTED=" " WARNED=" " SPOOL=0

warn_once() {   # key message
  case "${WARNED}" in *" $1 "*) return 0 ;; esac
  WARNED="${WARNED}$1 "
  say "WARN $2"
}

# One pass over the spool. A file seen half-written fails LINE_RE and is read
# again on the next pass; a failed start is tried again too.
poll() {
  local listing name line n=0 seq id
  if ! listing="$(d443b_exec_ees sh -c "${D443B_LIST}" 2>/dev/null)" || [[ "${listing##*$'\n'}" != end ]]; then
    say "WARN the spool could not be read"
    return 1
  fi
  while IFS=$'\t' read -r name line; do
    [[ "${name}" != end || -n "${line}" ]] || continue
    n=$((n + 1))
    if [[ ! "${name}" =~ ${NAME_RE} ]]; then
      warn_once bad-name "a spool file whose name is not <32 hex>.trigger: ignored"
      continue
    fi
    case "${STARTED}" in *" ${name} "*) continue ;; esac
    if [[ ! "${line}" =~ ${LINE_RE} ]]; then
      warn_once "line-${name}" "a trigger file with a malformed line: ignored"
      continue
    fi
    seq="${BASH_REMATCH[1]}"; id="${BASH_REMATCH[2]}"
    case " ${D443B_INSTANTIABLE:-eas-ar} " in
      *" ${id} "*) ;;
      *) warn_once "id-${name}" "seq=${seq}: easId ${id} is not instantiable here: ignored"; continue ;;
    esac
    if d443b_start_eas "${id}" >/dev/null 2>&1; then
      STARTED="${STARTED}${name} "
      say "start ${id} seq=${seq}"
    else
      say "WARN start ${id} seq=${seq} failed; trying again"
    fi
  done <<<"${listing}"
  SPOOL="${n}"
}

standin_main() {
  local beat=0
  # shellcheck source=/dev/null
  source "${1:?usage: ecsp-standin.sh <target.sh> [<target function>]}" || return 1
  [[ -z "${2:-}" ]] || "$2" || return 1
  trap 'say "stopped"; exit 0' TERM INT
  say "watching eesd's spool (instantiable: ${D443B_INSTANTIABLE:-eas-ar})"
  while :; do
    if poll && (( SECONDS >= beat )); then
      say "heartbeat spool=${SPOOL}"
      beat=$((SECONDS + 5))
    fi
    sleep 1
  done
}

[[ "${BASH_SOURCE[0]}" != "$0" ]] || standin_main "$@"
