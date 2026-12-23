#!/usr/bin/env bash
# Self-test of the EAS sidecar (eas.yaml's sidecar.sh, #2588). No cluster, no
# netns: stub `ip`, `iptables`, `nsenter`, `setpriv` and `nr-she-eas` on PATH
# record what it does. The stub `ip` refuses what an OpenShift node refuses: a
# bridge, `ip netns exec` and `ip -n`.
#
#   deploy/eks/overlays/demo-d443f-compute-upf/test-sidecar.sh
#
# 1. Each pod's own EAS line (patches/upf-a.yaml, upf-b.yaml) builds its dn, a
#    routed veth pair, and the EAS runs in its namespace as its own uid, with
#    its load file and its start-file flags, and its key from stdin.
# 2. A restarted container (the masquerade rule is there) stops at the guard
#    before touching anything, and idles.
# 3. A malformed EAS line builds nothing; without the demo: block no --load-file.
# SC2015: every `A && B || fail` here means "fail unless both hold".
# shellcheck disable=SC2015
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
t="$(mktemp -d)"
SPS=()
cleanup() {
  if (( ${#SPS[@]} )); then kill "${SPS[@]}" 2>/dev/null || true; fi
  rm -rf "${t}"
}
trap cleanup EXIT
fail() { echo "not ok - $*"; for f in "${t}"/run-*/sidecar.log "${t}"/run-*/calls; do echo "--- ${f}"; cat "${f}"; done; exit 1; }

python3 - "${here}" "${t}" <<'PY'
import sys, yaml
here, t = sys.argv[1:]
d = next(x for x in yaml.safe_load_all(open(here + '/eas.yaml')) if x)['data']
open(t + '/sidecar.sh', 'w').write(d['sidecar.sh'])
open(t + '/eas.yaml', 'w').write(d['eas.yaml'])
for u in 'ab':
    p = yaml.safe_load(open(f'{here}/patches/upf-{u}.yaml'))
    env = next(c for c in p['spec']['template']['spec']['containers'] if c['name'] == 'she-eas')['env']
    open(f'{t}/line-{u}', 'w').write(next(e['value'] for e in env if e['name'] == 'D443F_EAS_LINE'))
PY

mkdir -p "${t}/bin" "${t}/certs"
echo 'key of eas-a' >"${t}/certs/eas-a.key"; echo 'key of eas-b' >"${t}/certs/eas-b.key"
cat >"${t}/bin/ip" <<'STUB'
#!/bin/sh
echo "ip $*" >>"${STUB_LOG}"
case "$*" in
  "netns exec "*|"-n "*|*"type bridge"*) echo "not on every node: ip $*" >&2; exit 1 ;;
esac
STUB
cat >"${t}/bin/iptables" <<'STUB'
#!/bin/sh
echo "iptables $*" >>"${STUB_LOG}"
[ "$3" != -C ] || [ -n "${STUB_RESTARTED:-}" ]   # -C finds the rule only after a restart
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
echo "nr-she-eas $* key=$(cat "${NEXTGCORE_NRF_TLS_CLIENT_KEY}")" >>"${STUB_LOG}"
STUB
# `sleep infinity` (an idle sidecar) is recorded and returns: macOS has none.
cat >"${t}/bin/sleep" <<'STUB'
#!/bin/sh
[ "$1" != infinity ] || { echo "sleep infinity" >>"${STUB_LOG}"; exit 0; }
exec /bin/sleep "$@"
STUB
chmod +x "${t}/bin/"*

wait_for() {  # seconds command...: polls every 0.2 s
  local n=$(( $1 * 5 )); shift
  while (( n-- > 0 )); do "$@" && return 0; sleep 0.2; done
  return 1
}
has() { grep -qF -- "$2" "$1" 2>/dev/null; }
line_is() { grep -qxF -- "$2" "$1" 2>/dev/null; }
run() {  # name eas-line eas-yaml [VAR=value...]: sets R, the run's directory
  R="${t}/run-$1"; local line="$2" yaml="$3"; shift 3
  mkdir -p "${R}/tmp" "${R}/load"; : >"${R}/calls"
  (cd "${R}" && exec env PATH="${t}/bin:${PATH}" STUB_LOG="${R}/calls" D443F_DIR="${R}/d" \
    D443F_TMP="${R}/tmp" D443F_LOAD_DIR="${R}/load" D443F_CERTS="${t}/certs" \
    D443F_EAS_LINE="${line}" D443F_EAS_YAML="${yaml}" "$@" \
    sh "${t}/sidecar.sh" >"${R}/sidecar.log" 2>&1) &
  SPS+=("$!")
}
off="$(cat "${t}/eas.yaml")"
on="${off}"$'\ndemo:\n  enabled: true\n  d443f-compute-upf:\n    enabled: true\n    mode: colocated-eas'

# --- 1. Each pod's dn and EAS
for u in a b; do
  read -r id ip net _ _ nf uid <"${t}/line-${u}" || true
  run "${u}" "$(cat "${t}/line-${u}")" "${on}"
  wait_for 10 test -e "${R}/d/ready" || fail "${id}: the sidecar never got ready"
  want="iptables -t nat -C POSTROUTING -s ${net}.0/24 ! -d ${net}.0/24 -j MASQUERADE
iptables -t nat -A POSTROUTING -s ${net}.0/24 ! -d ${net}.0/24 -j MASQUERADE
ip netns add ${id}
ip link add ${u}-up type veth peer name eth0 netns ${id}
ip addr add ${net}.1/32 dev ${u}-up
ip link set ${u}-up up
ip route add ${ip}/32 dev ${u}-up src ${net}.1"
  for c in "ip addr add ${ip}/32 dev eth0" "ip link set lo up" "ip link set eth0 up" \
      "ip route add ${net}.1 dev eth0 scope link" "ip route add default via ${net}.1"; do
    want+=$'\n'"nsenter --net=/var/run/netns/${id} ${c}"$'\n'"${c}"
  done
  [[ "$(cat "${R}/calls")" == "${want}" ]] || fail "${id}: its dn is not the routed veth pair"
  printf '%s: --load 5\n' "${id}" >"${R}/d/start.tmp"; mv "${R}/d/start.tmp" "${R}/d/start"
  wait_for 10 has "${R}/sidecar.log" "${id}: nr-she-eas exited" || fail "${id}: nr-she-eas did not run"
  has "${R}/calls" "nsenter --net=/var/run/netns/${id} setpriv --reuid=${uid} --regid=${uid} --clear-groups --inh-caps=-all --no-new-privs" \
    || fail "${id}: not run in its namespace as uid ${uid} with no capabilities"
  line_is "${R}/calls" "nr-she-eas -c ${R}/d/${id}.yaml --load-file ${R}/load/eas/eas-load --refresh-s 5 --load 5 key=key of ${id}" \
    || fail "${id}: nr-she-eas flags or key"
  has "${R}/d/${id}.yaml" "nf_instance_id: \"${nf}\"" && line_is "${R}/d/${id}.yaml" "address: ${ip}" || fail "${id}: its config"
  [[ -s "${R}/d/${id}.pid" ]] || fail "${id}: no pid file"
  echo "ok - ${id}: a routed veth pair, no bridge, and nr-she-eas in its namespace as uid ${uid}"
done

# --- 2. The restart guard
run restarted "$(cat "${t}/line-a")" "${on}" STUB_RESTARTED=1
wait_for 10 has "${R}/sidecar.log" 'FATAL: the dn already exists' || fail "no restart guard"
wait_for 10 line_is "${R}/calls" 'sleep infinity' || fail "the guard does not idle"
[[ "$(cat "${R}/calls")" == "iptables -t nat -C "*$'\nsleep infinity' && "$(wc -l <"${R}/calls")" -eq 2 && ! -e "${R}/d" ]] \
  || fail "the guard ran after the dn was touched"
echo "ok - a restarted sidecar stops at the guard and idles"

# --- 3. A bad line, and the demo off
run badline 'eas-a 10.61.0.11 10.61.0' "${on}"
wait_for 10 has "${R}/sidecar.log" 'FATAL: D443F_EAS_LINE' || fail "a malformed EAS line was not refused"
wait_for 10 line_is "${R}/calls" 'sleep infinity' || fail "a malformed EAS line does not idle"
[[ "$(cat "${R}/calls")" == 'sleep infinity' ]] || fail "a malformed EAS line built something"
run off "$(cat "${t}/line-a")" "${off}"
wait_for 10 test -e "${R}/d/ready" || fail "demo off: never ready"
echo 'eas-a:' >"${R}/d/start"
wait_for 10 has "${R}/calls" 'nr-she-eas -c' || fail "demo off: nr-she-eas did not run"
! has "${R}/calls" '--load-file' || fail "demo off: --load-file given"
echo "ok - a malformed line builds nothing, and no --load-file with the demo off"
