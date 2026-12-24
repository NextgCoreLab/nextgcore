#!/usr/bin/env bash
# Self-test of the EAS sidecar's watcher and netem knob (eas.yaml's sidecar.sh;
# D443B, nextgsim#472, overlays this demo). No cluster, no netns: stub `ip`,
# `tc`, `iptables`, `setpriv` and `nr-she-eas` on PATH record what the sidecar
# does, and the stub EAS logs the signals it gets.
#
#   deploy/eks/overlays/demo-d443a-edge-budget/test-sidecar.sh
#   SIDECAR_SH=dash deploy/eks/overlays/demo-d443a-edge-budget/test-sidecar.sh
#
# 1. A deferred EAS: built at boot, not started by $D/start; the watcher starts
#    it, refuses a second start while it runs, stops it with SIGUSR2, restarts
#    it, falls back to SIGTERM 5 s after an ignored SIGUSR2 and to SIGKILL 5 s
#    after an ignored SIGTERM (each by a line), logs one line for
#    a stop of an EAS never started, and refuses a flag list with a shell
#    character. Its CCA key and JWK outlive a stop and serve the next start, but
#    only while they are its own uid's with the modes it set; an EAS that is not
#    deferred keeps neither.
# 2. D443A's rows (no deferred column): no watcher, the EASes start on $D/start
#    and the sidecar idles once they exit, as before.
# 3. D443_NETEM with a tc that has no netem ("Specified qdisc kind is unknown"):
#    required stops before dn is built, naming sch_netem; optional records
#    absent, sets no netem and starts the EASes.
# 4. Refusals before anything is built: no NET_ADMIN (either mode), a bad
#    D443_NETEM, a bad eighth column.
# 5. D443_NETEM=relay (no node change, nextgsim#472 P4b), with a stub
#    nr-delay-relay: no probe and no tc at all; one relay per EAS namespace,
#    deferred ones included, as the EAS's uid + 100, half the distance each way
#    (an odd one as .5), the jitter knob; each EAS binds 127.0.0.1 behind it;
#    $D/netem says relay only once every relay logged its routes, else
#    relay-failed naming the silent one; a relay that exits later is named in
#    $D/relay-exited; the EASes alone end the idle wait; and the refusals
#    before anything is built (no relay binary, a missing port, a bad jitter,
#    a fractional distance).
# 6. D443A_AC_IDS: an EAS named there registers with those acIds, any other EAS
#    states none, and a bad line is refused before anything is built.
# 7. D443A_INFER_PORT (the cascade arms, nextgsim#474): each relay has a third
#    route for it and each EAS's config names it; a relay without that route is
#    relay-failed; a bad port is refused before anything is built. Unset, neither
#    the relay's command line nor the config has a word of it.
# SC2015: every `A && B || fail` here means "fail unless both hold".
# SC2016: the single-quoted $ are the stubs' and the sidecar's, not ours.
# shellcheck disable=SC2015,SC2016
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SH="${SIDECAR_SH:-sh}"
t="$(mktemp -d)"
SPS=()
cleanup() {
  # Only this test's processes: the sidecars (an idle one is `sleep infinity`
  # by exec, same pid) and the rest, which have ${t} on their command line.
  # KILL, and wait until they are gone: on TERM the stub EASes still write to
  # their logs, and a file made while rm runs fails it, and with it the test.
  local n=50
  if (( ${#SPS[@]} )); then
    kill -KILL "${SPS[@]}" 2>/dev/null || true
    wait "${SPS[@]}" 2>/dev/null || true
  fi
  while (( n-- > 0 )) && pkill -KILL -f "${t}/" 2>/dev/null; do sleep 0.1; done
  rm -rf "${t}"
}
trap cleanup EXIT
fail() { echo "not ok - $*"; for f in "${t}"/run-*/sidecar.log; do echo "--- ${f}"; cat "${f}"; done; exit 1; }

python3 - "${here}/eas.yaml" "${t}" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))['data']
open(sys.argv[2] + '/sidecar.sh', 'w').write(d['sidecar.sh'])
open(sys.argv[2] + '/netem-preflight.sh', 'w').write(d['netem-preflight.sh'])
PY

mkdir -p "${t}/bin"
cat >"${t}/bin/ip" <<'STUB'
#!/bin/sh
echo "ip $*" >>"${STUB_LOG}"
case "$*" in
  "link add d4np"*)
    if [ -n "${STUB_NO_NET_ADMIN:-}" ]; then echo "RTNETLINK answers: Operation not permitted" >&2; exit 2; fi ;;
  "netns exec "*|"-n "*|*"type bridge"*) echo "not on every node: ip $*" >&2; exit 1 ;;
esac
exit 0
STUB
cat >"${t}/bin/tc" <<'STUB'
#!/bin/sh
echo "tc $*" >>"${STUB_LOG}"
case "${STUB_NETEM:-present} $*" in
  "absent "*netem*) echo "Error: Specified qdisc kind is unknown." >&2; exit 2 ;;
esac
exit 0
STUB
cat >"${t}/bin/iptables" <<'STUB'
#!/bin/sh
echo "iptables $*" >>"${STUB_LOG}"
[ "$3" != -C ]   # a first start: no rule yet
STUB
cat >"${t}/bin/nsenter" <<'STUB'
#!/bin/sh
echo "nsenter $*" >>"${STUB_LOG}"
shift; exec "$@"
STUB
cat >"${t}/bin/setpriv" <<'STUB'
#!/bin/sh
echo "setpriv $*" >>"${STUB_LOG}"
while [ $# -gt 0 ]; do case "$1" in --*) shift ;; *) break ;; esac; done
exec "$@"
STUB
cat >"${t}/bin/nr-she-eas" <<'STUB'
#!/bin/sh
# nr-she-eas -c <cfg> [flags]: logs its start and every signal it gets.
id="$(sed -n 's/^eas_id: //p' "$2")"; shift 2
echo "stub-eas ${id} start pid=$$ flags=$*" >>"${EAS_LOG}"
trap 'echo "stub-eas ${id} USR2" >>"${EAS_LOG}"; [ -e "${STUB_DIR}/ignore-usr2-${id}" ] || exit 0' USR2
trap 'echo "stub-eas ${id} TERM" >>"${EAS_LOG}"; [ -e "${STUB_DIR}/ignore-term-${id}" ] || exit 0' TERM
while :; do sleep 1 & wait $! || true; done
STUB
chmod +x "${t}/bin/"*
# The relay, in a directory of its own: only the relay runs put it on PATH.
mkdir -p "${t}/relay"
cat >"${t}/relay/nr-delay-relay" <<'STUB'
#!/bin/sh
# nr-delay-relay --route <fields>... : logs its call, the banner and one line
# per route in the real relay's form; silent (and exit 1) for the EAS named in
# STUB_RELAY_SILENT.
echo "nr-delay-relay $*" >>"${STUB_LOG}"
id=""; lines=""
for a in "$@"; do
  case "$a" in
    name=*) n="${a#name=}"; n="${n%%,*}"; id="${n%-*}"
      lines="${lines}2026-12-22T00:00:00Z  INFO nr_delay_relay: relay route $(echo "$a" | sed 's/,/ /g') src_map=loopback24 (delay emulated in userspace relay)
" ;;
  esac
done
[ "${STUB_RELAY_HALF:-}" != "${id}" ] || lines="$(printf '%s' "${lines}" | grep -- '-stamp ')
"
[ "${STUB_RELAY_NO_INFER:-}" != "${id}" ] || lines="$(printf '%s' "${lines}" | grep -v -- '-infer ')
"
[ "${STUB_RELAY_SILENT:-}" != "${id}" ] || { echo "stub relay ${id}: bind failed" >&2; exit 1; }
echo $$ >"${STUB_DIR}/relay-${id}.pid"
echo "nr-delay-relay: delay emulated in userspace relay (no tc/netem), routes=2 seed=1 control=127.0.0.1:9479 src_map=loopback24"
printf '%s' "${lines}"
trap 'exit 0' TERM
while :; do sleep 1 & wait $! || true; done
STUB
chmod +x "${t}/relay/nr-delay-relay"
for id in eas-local eas-regional eas-ar eas-x; do
  mkdir -p "${t}/certs/${id}"; echo "key of ${id}" >"${t}/certs/${id}/${id}.key"
done

# wait_for <seconds> <command...>: polls every 0.2 s.
wait_for() {
  local n=$(( $1 * 5 )); shift
  while (( n-- > 0 )); do "$@" && return 0; sleep 0.2; done
  return 1
}
has() { grep -q -- "$2" "$1" 2>/dev/null; }
count() { grep -c -- "$2" "$1" 2>/dev/null || true; }
count_is() { [[ "$(count "$1" "$2")" == "$3" ]]; }
# put <file> <content>: as scenario.sh does, a whole file by rename.
put() { printf '%s\n' "$2" >"$1.tmp" && mv "$1.tmp" "$1"; }

# run <name> <eases> [VAR=value...]: the sidecar in the background, in
# ${t}/run-<name>; sets R (the run dir), D (its $D) and SP (its pid).
run() {
  R="${t}/run-$1"; D="${R}/d443a"; local eases="$2"; shift 2
  mkdir -p "${R}/tmp"
  (cd "${R}" && exec env PATH="${t}/bin:${PATH}" STUB_LOG="${R}/calls" EAS_LOG="${R}/eas.log" \
    STUB_DIR="${R}" D443A_DIR="${D}" D443A_TMP="${R}/tmp" D443A_CERTS="${t}/certs" \
    D443A_EASES="${eases}" D443A_EAS_YAML='nf: "@ID@" key_dir: /tmp/d443a-key-@EAS@' \
    D443A_NETEM_PREFLIGHT_SH="$(cat "${t}/netem-preflight.sh")" NODE_NAME=test-node "$@" \
    "${SH}" "${t}/sidecar.sh" >"${R}/sidecar.log" 2>&1) &
  SP=$!; SPS+=("${SP}")
}
# ended <seconds>: the sidecar exited within the time; sets RC.
ended() {
  wait_for "$1" sh -c "! kill -0 ${SP} 2>/dev/null" || return 1
  RC=0; wait "${SP}" || RC=$?
}

# eas-ar's uid is this test's own: the stub setpriv changes none, and a kept key
# directory must be its EAS's uid's.
U="$(id -u)"
ROWS="eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-ar 10.60.0.15 10 50 nf-ar 6 ${U} deferred
eas-x 10.60.0.16 10 50 nf-x 8 65528 deferred"

# --- 1. The watcher -------------------------------------------------------
run watcher "${ROWS}"
wait_for 10 test -e "${D}/ready" || fail "the sidecar never got ready"
[[ "$(cat "${D}/netem")" == present ]] || fail "\$D/netem is not present"
has "${R}/sidecar.log" 'sch_netem=present (D443_NETEM=required)' || fail "no sch_netem=present line"
for d in 4 6 8; do
  has "${R}/calls" "^tc qdisc add dev eth0 root netem delay ${d}ms$" || fail "no ${d} ms netem (a deferred EAS's too)"
done
has "${R}/calls" '^ip netns add eas-ar$' || fail "the deferred EAS's namespace was not built at boot"
# dn: routed veth pairs, each EAS's own namespace entered with nsenter --net.
for want in '^iptables -t nat -A POSTROUTING -s 10.60.0.0/24 ! -d 10.60.0.0/24 -j MASQUERADE$' \
    '^ip addr add 10.60.0.1/32 dev ar-up$' '^ip link set ar-up up$' '^ip route add 10.60.0.15/32 dev ar-up src 10.60.0.1$' \
    '^nsenter --net=/var/run/netns/eas-ar ip addr add 10.60.0.15/32 dev eth0$' \
    '^nsenter --net=/var/run/netns/eas-ar ip route add 10.60.0.1 dev eth0 scope link$' \
    '^nsenter --net=/var/run/netns/eas-ar ip route add default via 10.60.0.1$'; do
  has "${R}/calls" "${want}" || fail "dn: no call ${want}"
done
put "${D}/start" 'eas-local: --load 5'
wait_for 10 has "${R}/eas.log" 'stub-eas eas-local start .* flags=--load 5$' || fail "eas-local did not start on \$D/start"
wait_for 10 has "${R}/sidecar.log" 'watcher: ' || fail "no watcher with a deferred row"
[[ ! -e "${D}/eas-ar.pid" ]] && ! has "${R}/eas.log" 'stub-eas eas-ar' || fail "\$D/start started a deferred EAS"
echo "ok - a deferred EAS is built at boot and not started by \$D/start"

put "${D}/start-eas-ar" '--no-kpi-patch'
wait_for 10 has "${R}/eas.log" 'stub-eas eas-ar start .* flags=--no-kpi-patch$' || fail "start-eas-ar did not start it"
wait_for 5 test -s "${D}/eas-ar.pid" || fail "no eas-ar.pid"
pid="$(cat "${D}/eas-ar.pid")"
has "${R}/eas.log" "stub-eas eas-ar start pid=${pid} " || fail "eas-ar.pid (${pid}) is not the EAS's pid"
[[ ! -e "${D}/start-eas-ar" ]] || fail "start-eas-ar was not consumed"
echo "ok - start-<id> starts a deferred EAS with its flag list"

put "${D}/start-eas-ar" ''
wait_for 10 has "${R}/sidecar.log" "eas-ar: start refused: already running (pid ${pid})" || fail "a second start was not refused"
[[ "$(count "${R}/eas.log" 'stub-eas eas-ar start')" == 1 ]] || fail "a second eas-ar ran"
echo "ok - a second start while it runs is refused, by a line"

s=${SECONDS}
put "${D}/stop-eas-ar" ''
wait_for 10 has "${R}/sidecar.log" "eas-ar: stopped (pid ${pid})" || fail "stop-eas-ar did not stop it"
has "${R}/sidecar.log" "eas-ar: stop: SIGUSR2 to pid ${pid}" || fail "no SIGUSR2 line"
has "${R}/eas.log" 'stub-eas eas-ar USR2' || fail "the EAS got no SIGUSR2"
! has "${R}/eas.log" 'stub-eas eas-ar TERM' || fail "SIGTERM sent though SIGUSR2 ended it"
(( SECONDS - s < 5 )) || fail "the stop waited the SIGTERM grace though SIGUSR2 ended it"
[[ ! -e "${D}/eas-ar.pid" ]] || fail "eas-ar.pid left after the stop"
[[ ! -e "${R}/tmp/d443a-tls-eas-ar" ]] || fail "its TLS directory left after the stop"
[[ -d "${R}/tmp/d443a-key-eas-ar" && -d "${R}/tmp/d443a-jwk-eas-ar" ]] || fail "a deferred EAS's key or JWK did not outlive the stop"
has "${R}/calls" "^setpriv --reuid=${U} --regid=${U} --clear-groups --no-new-privs sh -c kill -s \"\\\$1\" \"\\\$2\" _ USR2 " \
  || fail "SIGUSR2 not sent as the EAS's own uid"
echo "ok - stop-<id> sends SIGUSR2 as the EAS's uid and removes its pid file and TLS directory, not a deferred EAS's key"

put "${D}/start-eas-ar" ''
wait_for 10 count_is "${R}/eas.log" 'stub-eas eas-ar start' 2 || fail "eas-ar did not restart"
wait_for 5 test -s "${D}/eas-ar.pid" || fail "no eas-ar.pid after the restart"
pid="$(cat "${D}/eas-ar.pid")"
echo "ok - a stopped EAS starts again"

touch "${R}/ignore-usr2-eas-ar"
s=${SECONDS}
put "${D}/stop-eas-ar" ''
wait_for 20 has "${R}/sidecar.log" "eas-ar: stopped (pid ${pid})" || fail "an EAS ignoring SIGUSR2 was not stopped"
(( SECONDS - s >= 5 )) || fail "SIGTERM came before the 5 s grace"
has "${R}/sidecar.log" "eas-ar: stop: pid ${pid} still running 5 s after SIGUSR2; SIGTERM" || fail "no SIGTERM line"
[[ "$(grep -o 'stub-eas eas-ar [A-Z0-9]*$' "${R}/eas.log" | tail -2 | tr '\n' ' ')" == "stub-eas eas-ar USR2 stub-eas eas-ar TERM " ]] \
  || fail "the EAS did not get SIGUSR2 then SIGTERM"
! has "${R}/sidecar.log" 'SIGKILL' || fail "SIGKILL though SIGTERM ended it"
[[ ! -e "${D}/eas-ar.pid" ]] || fail "eas-ar.pid left after the SIGTERM stop"
echo "ok - an ignored SIGUSR2 is followed by SIGTERM after 5 s"

put "${D}/start-eas-ar" ''
wait_for 10 count_is "${R}/eas.log" 'stub-eas eas-ar start' 3 || fail "eas-ar did not start a third time"
wait_for 5 test -s "${D}/eas-ar.pid" || fail "no eas-ar.pid for the SIGKILL case"
pid="$(cat "${D}/eas-ar.pid")"
touch "${R}/ignore-term-eas-ar"
s=${SECONDS}
put "${D}/stop-eas-ar" ''
wait_for 25 has "${R}/sidecar.log" "eas-ar: stopped (pid ${pid})" || fail "an EAS ignoring SIGUSR2 and SIGTERM was not stopped"
(( SECONDS - s >= 10 )) || fail "SIGKILL came before the two 5 s graces"
has "${R}/sidecar.log" "eas-ar: stop: pid ${pid} still running 5 s after SIGTERM; SIGKILL" || fail "no SIGKILL line"
! has "${R}/sidecar.log" "eas-ar: stop: pid ${pid} survived SIGKILL" || fail "SIGKILL did not end it"
! kill -0 "${pid}" 2>/dev/null || fail "the EAS still runs after SIGKILL"
[[ ! -e "${D}/eas-ar.pid" ]] || fail "eas-ar.pid left after the SIGKILL stop"
echo "ok - an ignored SIGTERM is followed by SIGKILL after 5 s, by a line"

put "${D}/stop-eas-x" ''
wait_for 10 has "${R}/sidecar.log" 'eas-x: stop: not running, nothing to do' || fail "no line for a stop of an EAS never started"
sleep 2
[[ "$(grep -c 'eas-x: ' "${R}/sidecar.log")" == 2 ]] || fail "a stop of an EAS never started logged more than one line (the other is its namespace)"
! has "${R}/calls" 'setpriv --reuid=65528' || fail "a stop of an EAS never started ran something as its uid"
[[ ! -e "${D}/stop-eas-x" ]] || fail "stop-eas-x was not consumed"
echo "ok - a stop of an EAS never started is a no-op that logs one line"

put "${D}/start-eas-x" "--load 5; touch ${t}/pwned"
wait_for 10 has "${R}/sidecar.log" 'eas-x: start refused: its flag list has a character outside' || fail "a flag list with ';' was not refused"
sleep 2
[[ ! -e "${t}/pwned" ]] && ! has "${R}/eas.log" 'stub-eas eas-x' || fail "a refused flag list ran"
echo "ok - a flag list with a shell character is refused"

# An EAS that is not deferred: nothing outlives a stop.
[[ -d "${R}/tmp/d443a-key-eas-local" ]] || fail "eas-local made no key directory"
put "${D}/stop-eas-local" ''
wait_for 10 has "${R}/sidecar.log" 'eas-local: stopped (pid ' || fail "stop-eas-local did not stop it"
[[ ! -e "${R}/tmp/d443a-key-eas-local" && ! -e "${R}/tmp/d443a-jwk-eas-local" && ! -e "${R}/tmp/d443a-tls-eas-local" ]] \
  || fail "a directory of an EAS that is not deferred outlived its stop"
echo "ok - an EAS that is not deferred keeps no key across a stop"

# The kept key.
run kept "eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-ar 10.60.0.15 10 50 nf-ar 6 ${U} deferred"
wait_for 10 test -e "${D}/ready" || fail "kept: the sidecar never got ready"
put "${D}/start" ''
put "${D}/start-eas-ar" ''
wait_for 10 count_is "${R}/eas.log" 'stub-eas eas-ar start' 1 || fail "kept: eas-ar did not start"
K="${R}/tmp/d443a-key-eas-ar"; J="${R}/tmp/d443a-jwk-eas-ar"
echo key1 >"${K}/cca.key"; echo jwk1 >"${J}/x.jwk"
put "${D}/stop-eas-ar" ''
wait_for 10 has "${R}/sidecar.log" 'eas-ar: stopped (pid ' || fail "kept: eas-ar did not stop"
put "${D}/start-eas-ar" ''
wait_for 10 count_is "${R}/eas.log" 'stub-eas eas-ar start' 2 || fail "kept: eas-ar did not start on its kept key"
has "${R}/sidecar.log" 'eas-ar: its CCA key of an earlier start is kept' || fail "kept: no line"
[[ "$(cat "${K}/cca.key") $(cat "${J}/x.jwk")" == "key1 jwk1" ]] || fail "kept: the key or JWK changed"
echo "ok - a deferred EAS starts again on the CCA key it had"
n=2
for bad in "chmod 0750 ${K}" "chmod 0777 ${J}" "mv ${K} ${K}.real && ln -s ${K}.real ${K}"; do
  put "${D}/stop-eas-ar" ''
  wait_for 10 count_is "${R}/sidecar.log" 'eas-ar: stopped (pid ' "${n}" || fail "kept: stop before '${bad%% *}' failed"
  sh -c "${bad}"
  put "${D}/start-eas-ar" ''
  wait_for 15 count_is "${R}/sidecar.log" 'eas-ar: nr-she-eas exited' $(( n * 2 - 1 )) || fail "kept: after '${bad}' the EAS did not refuse to start"
  count_is "${R}/eas.log" 'stub-eas eas-ar start' "${n}" || fail "kept: after '${bad}' the EAS ran"
  # Back to a state it accepts, and running, for the next one.
  sh -c "[ ! -L ${K} ] || { rm ${K} && mv ${K}.real ${K}; }; chmod 0700 ${K}; chmod 0755 ${J}"
  rm -f "${D}/eas-ar.pid"
  put "${D}/start-eas-ar" ''
  n=$((n + 1))
  wait_for 10 count_is "${R}/eas.log" 'stub-eas eas-ar start' "${n}" || fail "kept: eas-ar did not start after the state was put back"
  wait_for 5 test -s "${D}/eas-ar.pid" || fail "kept: no eas-ar.pid"
done
echo "ok - a kept key or JWK directory with another mode, or a link, is refused"
run other-uid "eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-ar 10.60.0.15 10 50 nf-ar 6 65529 deferred"
wait_for 10 test -e "${D}/ready" || fail "other-uid: the sidecar never got ready"
put "${D}/start" ''
mkdir -m 0700 "${R}/tmp/d443a-key-eas-ar"; mkdir -m 0755 "${R}/tmp/d443a-jwk-eas-ar"
put "${D}/start-eas-ar" ''
wait_for 10 has "${R}/sidecar.log" 'eas-ar: nr-she-eas exited' || fail "other-uid: the EAS did not refuse a directory of another uid"
! has "${R}/eas.log" 'stub-eas eas-ar' || fail "other-uid: the EAS ran on another uid's key directory"
echo "ok - a key directory of another uid is refused"
kill -0 "${SP}" 2>/dev/null || fail "the sidecar exited"

# --- 2. D443A's rows: no watcher -----------------------------------------
run d443a 'eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-regional 10.60.0.12 14 50 nf-regional 6 65532'
wait_for 10 test -e "${D}/ready" || fail "D443A: the sidecar never got ready"
put "${D}/start" 'eas-local: --load 5'
wait_for 10 count_is "${R}/eas.log" ' start pid=' 2 || fail "D443A: both EASes did not start on \$D/start"
put "${D}/start-eas-local" ''
put "${D}/stop-eas-regional" ''
sleep 3
[[ -e "${D}/start-eas-local" && -e "${D}/stop-eas-regional" ]] || fail "D443A: a watcher consumed a file"
! has "${R}/sidecar.log" 'watcher' || fail "D443A: a watcher runs without a deferred row"
[[ "$(count "${R}/eas.log" ' start pid=')" == 2 ]] || fail "D443A: an EAS started twice"
kill -TERM "$(cat "${D}/eas-local.pid")" "$(cat "${D}/eas-regional.pid")"
wait_for 10 has "${R}/sidecar.log" 'every nr-she-eas has exited; idling' || fail "D443A: the sidecar does not idle once its EASes exit"
echo "ok - D443A's rows: no watcher, the EASes start on \$D/start, the sidecar idles once they exit"

# --- 3. D443_NETEM with no sch_netem -------------------------------------
run required 'eas-local 10.60.0.11 10 50 nf-local 4 65531' STUB_NETEM=absent
ended 10 || fail "required, no sch_netem: the sidecar did not stop"
(( RC != 0 )) || fail "required, no sch_netem: exit 0"
has "${R}/sidecar.log" 'FATAL: D443A netem preflight FAILED (she-eas): sch_netem missing' || fail "required, no sch_netem: sch_netem not named"
[[ "$(cat "${D}/netem")" == absent ]] || fail "required, no sch_netem: \$D/netem is not absent"
! has "${R}/calls" '^ip netns add eas-' || fail "required, no sch_netem: dn was built"
echo "ok - D443_NETEM unset (required) and no sch_netem: stops before dn, naming the module"

run optional 'eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-ar 10.60.0.15 10 50 nf-ar 6 65529 deferred' STUB_NETEM=absent D443_NETEM=optional
wait_for 10 test -e "${D}/ready" || fail "optional, no sch_netem: the sidecar never got ready"
[[ "$(cat "${D}/netem")" == absent ]] || fail "optional, no sch_netem: \$D/netem is not absent"
has "${R}/sidecar.log" 'sch_netem=absent (D443_NETEM=optional)' || fail "optional: no sch_netem=absent line"
has "${R}/sidecar.log" 'd443: sch_netem absent, EAS distances not emulated' || fail "optional: no distances line"
! has "${R}/calls" 'dev eth0 root netem' || fail "optional, no sch_netem: a netem was set on an EAS"
has "${R}/sidecar.log" 'eas-ar: namespace eas-ar, 10.60.0.15 via 10.60.0.1, no netem' || fail "optional: the no-netem namespace line is missing"
put "${D}/start" ''
wait_for 10 has "${R}/eas.log" 'stub-eas eas-local start' || fail "optional, no sch_netem: eas-local did not start"
! grep -q '^bind_address:' "${D}/eas-local.yaml" || fail "optional: bind_address set with no relay in front"
put "${D}/start-eas-ar" ''
wait_for 10 has "${R}/eas.log" 'stub-eas eas-ar start' || fail "optional, no sch_netem: the watcher did not start eas-ar"
echo "ok - D443_NETEM=optional and no sch_netem: absent recorded, no netem, the EASes start"

# --- 4. Refusals before anything is built --------------------------------
run no-net-admin 'eas-local 10.60.0.11 10 50 nf-local 4 65531' STUB_NO_NET_ADMIN=1 D443_NETEM=optional
ended 10 || fail "no NET_ADMIN: the sidecar did not stop"
(( RC != 0 )) && has "${R}/sidecar.log" 'FATAL: D443A netem preflight FAILED (she-eas): NET_ADMIN missing' \
  || fail "no NET_ADMIN under optional: not a named stop"
! has "${R}/calls" '^ip netns add eas-' && [[ ! -e "${D}/netem" ]] || fail "no NET_ADMIN: dn built or \$D/netem written"
echo "ok - no NET_ADMIN stops the sidecar, by name, even with D443_NETEM=optional"

run bad-knob 'eas-local 10.60.0.11 10 50 nf-local 4 65531' D443_NETEM=maybe
ended 10 && (( RC != 0 )) || fail "D443_NETEM=maybe: not refused"
has "${R}/sidecar.log" 'FATAL: D443_NETEM="maybe": expected required, optional or relay' && [[ ! -e "${D}" ]] \
  || fail "D443_NETEM=maybe: no FATAL line, or \$D made"
run bad-column 'eas-ar 10.60.0.15 10 50 nf-ar 6 65529 later'
ended 10 && (( RC != 0 )) || fail "an eighth column 'later': not refused"
has "${R}/sidecar.log" 'FATAL: eases row eas-ar: eighth column "later": expected deferred or nothing' && [[ ! -e "${D}" ]] \
  || fail "an eighth column 'later': no FATAL line, or \$D made"
echo "ok - a bad D443_NETEM or eighth column is refused before anything is built"

# --- 5. D443_NETEM=relay --------------------------------------------------
RP="PATH=${t}/bin:${t}/relay:${PATH}"
PORTS='nf: "@ID@" key_dir: /tmp/d443a-key-@EAS@
stamp_port: 8620
job_port: 9471'
run relay 'eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-ar 10.60.0.15 10 50 nf-ar 7 65529 deferred' "${RP}" D443A_EAS_YAML="${PORTS}" \
  D443_NETEM=relay D443_RELAY_JITTER_MS=0.5
wait_for 15 test -e "${D}/ready" || fail "relay: the sidecar never got ready"
[[ "$(cat "${D}/netem")" == relay ]] || fail "relay: \$D/netem is not relay"
! has "${R}/calls" '^tc ' || fail "relay: a tc call"
! has "${R}/calls" '^ip link add d4np' && [[ ! -e "${D}/netem-preflight.sh" ]] || fail "relay: the netem probe ran"
has "${R}/sidecar.log" 'd443: EAS distances by userspace relay (D443_NETEM=relay; no tc, no netem probe)' \
  || fail "relay: no mode line"
for r in 'eas-local 65631 10.60.0.11 2' 'eas-ar 65629 10.60.0.15 3.5'; do
  read -r id ru ip h <<<"${r}"
  has "${R}/calls" "^setpriv --reuid=${ru} --regid=${ru} --clear-groups --inh-caps=-all --no-new-privs nr-delay-relay " \
    || fail "relay: ${id}'s relay not run as uid ${ru} with no capabilities"
  has "${R}/calls" "^nr-delay-relay --route name=${id}-stamp,proto=udp,listen=${ip}:8620,target=127.0.0.1:8620,delay_ms=${h},jitter_ms=0.5 --route name=${id}-job,proto=udp,listen=${ip}:9471,target=127.0.0.1:9471,delay_ms=${h},jitter_ms=0.5 --control 127.0.0.1:9479 --src-map loopback24$" \
    || fail "relay: ${id}'s relay routes are not ${ip}:8620/9471 -> 127.0.0.1 at ${h} ms each way"
  has "${R}/sidecar.log" "${id}: relay delay_ms=${h} jitter_ms=0.5 each way on ${ip}:8620 and ${ip}:9471 (its route lines; delay emulated in userspace relay)" \
    || fail "relay: ${id}'s delay not read back from its route lines"
  has "${R}/sidecar.log" "\[${id}-relay\] .*relay route name=${id}-job " || fail "relay: ${id}'s relay lines are not in the log"
done
echo "ok - relay: no probe, no tc; one relay per EAS namespace (deferred too) as uid + 100, half the distance each way, read back"

put "${D}/start" ''
wait_for 10 has "${R}/eas.log" 'stub-eas eas-local start' || fail "relay: eas-local did not start"
grep -qx 'address: 10.60.0.11' "${D}/eas-local.yaml" && grep -qx 'bind_address: 127.0.0.1' "${D}/eas-local.yaml" \
  || fail "relay: eas-local's config does not keep address and bind 127.0.0.1"
put "${D}/start-eas-ar" ''
wait_for 10 has "${R}/eas.log" 'stub-eas eas-ar start' || fail "relay: the watcher did not start eas-ar"
grep -qx 'bind_address: 127.0.0.1' "${D}/eas-ar.yaml" || fail "relay: the deferred eas-ar does not bind 127.0.0.1"
echo "ok - relay: each EAS binds 127.0.0.1 behind its relay and keeps <ip> as its address"

kill -TERM "$(cat "${R}/relay-eas-ar.pid")"
wait_for 10 has "${R}/sidecar.log" 'eas-ar: nr-delay-relay exited' || fail "relay: no line for a relay that exited"
grep -qx eas-ar "${D}/relay-exited" || fail "relay: \$D/relay-exited does not name eas-ar"
kill -0 "${SP}" 2>/dev/null || fail "relay: the sidecar exited with a relay"
echo "ok - relay: a relay that exits is logged and named in \$D/relay-exited"

run relay-d443a 'eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-regional 10.60.0.12 14 50 nf-regional 6 65532' "${RP}" D443A_EAS_YAML="${PORTS}" D443_NETEM=relay
wait_for 15 test -e "${D}/ready" || fail "relay, D443A rows: the sidecar never got ready"
grep -q 'nr-delay-relay --route name=eas-regional-stamp,.*delay_ms=3,jitter_ms=0 ' "${R}/calls" \
  || fail "relay, D443A rows: eas-regional not at 3 ms each way, jitter 0 by default"
put "${D}/start" ''
wait_for 10 count_is "${R}/eas.log" ' start pid=' 2 || fail "relay, D443A rows: both EASes did not start"
kill -TERM "$(cat "${D}/eas-local.pid")" "$(cat "${D}/eas-regional.pid")"
wait_for 10 has "${R}/sidecar.log" 'every nr-she-eas has exited; idling' || fail "relay, D443A rows: the relays kept the sidecar from idling"
kill -0 "$(cat "${R}/relay-eas-local.pid")" || fail "relay, D443A rows: a relay ended with its EAS"
echo "ok - relay, D443A's rows: the EASes alone end the wait; the relays keep running"

run relay-silent 'eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-regional 10.60.0.12 14 50 nf-regional 6 65532' "${RP}" D443A_EAS_YAML="${PORTS}" D443_NETEM=relay \
  STUB_RELAY_SILENT=eas-local D443A_RELAY_WAIT_S=2
wait_for 15 test -e "${D}/ready" || fail "relay, a silent relay: the sidecar never got ready"
[[ "$(cat "${D}/netem")" == 'relay-failed eas-local' ]] || fail "relay, a silent relay: \$D/netem is $(cat "${D}/netem")"
has "${R}/sidecar.log" 'd443: no relay route lines from: eas-local within 2 s; no delay is emulated for them' \
  || fail "relay, a silent relay: not named"
! has "${R}/sidecar.log" 'eas-local: relay delay_ms=' || fail "relay, a silent relay: a delay claimed for it"
has "${R}/sidecar.log" 'eas-regional: relay delay_ms=3 jitter_ms=0 ' || fail "relay, a silent relay: the other relay's delay not read back"
put "${D}/start" ''
wait_for 10 count_is "${R}/eas.log" ' start pid=' 2 || fail "relay, a silent relay: the EASes did not start"
echo "ok - relay: a relay with no route lines is relay-failed by name; no delay claimed; the EASes still start"

run relay-half 'eas-local 10.60.0.11 10 50 nf-local 4 65531' "${RP}" D443A_EAS_YAML="${PORTS}" D443_NETEM=relay \
  STUB_RELAY_HALF=eas-local D443A_RELAY_WAIT_S=1
wait_for 15 test -e "${D}/ready" || fail "relay, one route of two: the sidecar never got ready"
[[ "$(cat "${D}/netem")" == 'relay-failed eas-local' ]] || fail "relay, one route of two: \$D/netem is $(cat "${D}/netem")"
echo "ok - relay: a relay that logs only one of its two routes is relay-failed"

run relay-no-bin 'eas-local 10.60.0.11 10 50 nf-local 4 65531' D443A_EAS_YAML="${PORTS}" D443_NETEM=relay
ended 10 && (( RC != 0 )) || fail "relay, no binary: not refused"
has "${R}/sidecar.log" 'FATAL: D443_NETEM=relay: nr-delay-relay is not in this image' && [[ ! -e "${D}" ]] \
  || fail "relay, no binary: no FATAL line, or \$D made"
run relay-no-port 'eas-local 10.60.0.11 10 50 nf-local 4 65531' "${RP}" D443_NETEM=relay \
  D443A_EAS_YAML='stamp_port: 8620'
ended 10 && (( RC != 0 )) || fail "relay, no job_port: not refused"
has "${R}/sidecar.log" 'FATAL: D443_NETEM=relay: eas.yaml must set stamp_port and job_port once each' && [[ ! -e "${D}" ]] \
  || fail "relay, no job_port: no FATAL line, or \$D made"
for j in 1.2.3 -1 x ''; do
  run relay-jitter 'eas-local 10.60.0.11 10 50 nf-local 4 65531' "${RP}" D443A_EAS_YAML="${PORTS}" D443_NETEM=relay \
    D443_RELAY_JITTER_MS="${j}"
  if [[ -z "${j}" ]]; then
    # Set but empty is the unset default (0).
    wait_for 15 test -e "${D}/ready" || fail "relay, empty jitter: the sidecar never got ready"
    continue
  fi
  ended 10 && (( RC != 0 )) || fail "relay, jitter ${j}: not refused"
  has "${R}/sidecar.log" "FATAL: D443_RELAY_JITTER_MS=\"${j}\": expected a number of ms" && [[ ! -e "${D}" ]] \
    || fail "relay, jitter ${j}: no FATAL line, or \$D made"
done
run relay-frac 'eas-local 10.60.0.11 10 50 nf-local 4.5 65531' "${RP}" D443A_EAS_YAML="${PORTS}" D443_NETEM=relay
ended 10 && (( RC != 0 )) || fail "relay, a fractional distance: not refused"
has "${R}/sidecar.log" 'FATAL: eases row eas-local: distance_ms "4.5" and uid "65531" must be whole numbers under relay' \
  && [[ ! -e "${D}" ]] || fail "relay, a fractional distance: no FATAL line, or \$D made"
echo "ok - relay: no relay binary, a missing port, a bad jitter or a fractional distance is refused before anything is built"

# --- 6. D443A_AC_IDS -------------------------------------------------------
run ac-ids 'eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-regional 10.60.0.12 10 50 nf-regional 4 65532
eas-ar 10.60.0.15 10 50 nf-ar 6 65529 deferred' D443A_AC_IDS='eas-local ac-d443a
eas-ar ac-ar  ac-2'
wait_for 10 test -e "${D}/ready" || fail "ac-ids: the sidecar never got ready"
put "${D}/start" ''
put "${D}/start-eas-ar" ''
wait_for 10 count_is "${R}/eas.log" ' start pid=' 3 || fail "ac-ids: not every EAS started"
[[ "$(grep '^ac_ids:' "${D}/eas-local.yaml")" == 'ac_ids: [ac-d443a]' ]] || fail "ac-ids: eas-local's"
[[ "$(grep '^ac_ids:' "${D}/eas-ar.yaml")" == 'ac_ids: [ac-ar, ac-2]' ]] || fail "ac-ids: eas-ar's two"
! has "${D}/eas-regional.yaml" '^ac_ids:' || fail "ac-ids: an EAS not named has acIds"
for bad in 'eas-ar' 'eas-ar ac-ar]'; do
  run "ac-bad-${#bad}" 'eas-ar 10.60.0.15 10 50 nf-ar 6 65529 deferred' D443A_AC_IDS="${bad}"
  ended 10 && (( RC != 0 )) && has "${R}/sidecar.log" 'FATAL: D443A_AC_IDS eas-ar: ' && [[ ! -e "${D}" ]] \
    || fail "ac-ids '${bad}': not refused before anything was built"
done
echo "ok - D443A_AC_IDS gives the named EASes their acIds, and a bad line is refused"

# --- 7. D443A_INFER_PORT ---------------------------------------------------
ROWS2='eas-local 10.60.0.11 10 50 nf-local 4 65531
eas-regional 10.60.0.12 14 50 nf-regional 6 65532'
run infer "${ROWS2}" "${RP}" D443A_EAS_YAML="${PORTS}" D443_NETEM=relay D443A_INFER_PORT=9474
wait_for 15 test -e "${D}/ready" || fail "infer: the sidecar never got ready"
[[ "$(cat "${D}/netem")" == relay ]] || fail "infer: \$D/netem is $(cat "${D}/netem")"
for r in 'eas-local 10.60.0.11 2' 'eas-regional 10.60.0.12 3'; do
  read -r id ip h <<<"${r}"
  has "${R}/calls" "^nr-delay-relay .* --route name=${id}-infer,proto=udp,listen=${ip}:9474,target=127.0.0.1:9474,delay_ms=${h},jitter_ms=0 --control " \
    || fail "infer: ${id}'s relay has no infer route at ${h} ms each way"
done
put "${D}/start" 'eas-local: --load 5 --infer abc
eas-regional: --infer abc'
wait_for 10 has "${R}/eas.log" 'stub-eas eas-local start .* flags=--load 5 --infer abc$' || fail "infer: eas-local's flags"
wait_for 10 has "${R}/eas.log" 'stub-eas eas-regional start .* flags=--infer abc$' || fail "infer: eas-regional's flags"
grep -qx 'infer_port: 9474' "${D}/eas-regional.yaml" || fail "infer: no infer_port in the EAS's config"
! grep -rq infer "${t}/run-relay-d443a/calls" "${t}/run-relay-d443a/d443a" || fail "infer: an infer route or port without D443A_INFER_PORT"
run infer-missing "${ROWS2}" "${RP}" D443A_EAS_YAML="${PORTS}" D443_NETEM=relay D443A_INFER_PORT=9474 \
  STUB_RELAY_NO_INFER=eas-regional D443A_RELAY_WAIT_S=1
wait_for 15 test -e "${D}/ready" || fail "infer, no route: the sidecar never got ready"
[[ "$(cat "${D}/netem")" == 'relay-failed eas-regional' ]] || fail "infer, no route: \$D/netem is $(cat "${D}/netem")"
run infer-bad "${ROWS2}" "${RP}" D443A_EAS_YAML="${PORTS}" D443_NETEM=relay D443A_INFER_PORT=9474x
ended 10 && (( RC != 0 )) && has "${R}/sidecar.log" 'FATAL: D443A_INFER_PORT="9474x"' && [[ ! -e "${D}" ]] \
  || fail "infer: a bad port not refused before anything was built"
echo "ok - D443A_INFER_PORT gives each EAS an infer port behind its relay; unset, there is none"
