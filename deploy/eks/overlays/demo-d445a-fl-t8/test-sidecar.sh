#!/usr/bin/env bash
# Self-test of the AF sidecar (af.yaml's sidecar.sh, #2588). No cluster, no
# netns: stubs on PATH record what it does. The stub `ip` refuses what an
# OpenShift node refuses: a bridge, `ip netns exec` and `ip -n`.
#
#   deploy/eks/overlays/demo-d445a-fl-t8/test-sidecar.sh
#
# 1. fl-dn, its rules and pcap, then the AF in fl-dn as nobody, with its flags.
# 2. A start line naming another binary or flag starts nothing.
# 3. scenario.sh's one-shot AF (the gates arm) enters fl-dn the same way.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
t="$(mktemp -d)"
trap 'rm -rf "${t}"' EXIT
fail() { echo "not ok - $*"; for f in "${t}"/run-*/sidecar.log "${t}"/run-*/calls; do echo "--- ${f}"; cat "${f}"; done; exit 1; }
python3 - "${here}/af.yaml" "${t}" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))['data']
open(sys.argv[2] + '/sidecar.sh', 'w').write(d['sidecar.sh'])
open(sys.argv[2] + '/af.yaml', 'w').write(d['af.yaml'])
PY
mkdir -p "${t}/bin" "${t}/certs"
touch "${t}/certs/ca.crt" "${t}/certs/fl-af.crt" "${t}/certs/fl-af.key"
cat >"${t}/bin/ip" <<'STUB'
#!/bin/sh
echo "ip $*" >>"${STUB_LOG}"
case "$*" in
  "netns exec "*|"-n "*|*"type bridge"*) echo "not on every node: ip $*" >&2; exit 1 ;;
  "link del "*|"netns del "*) exit 1 ;;   # a first start: nothing to delete
esac
STUB
cat >"${t}/bin/iptables" <<'STUB'
#!/bin/sh
echo "iptables $*" >>"${STUB_LOG}"
case " $* " in *" -C "*) exit 1 ;; esac   # a first start: no rule yet
STUB
cat >"${t}/bin/nsenter" <<'STUB'
#!/bin/sh
echo "nsenter $*" >>"${STUB_LOG}"
shift; exec "$@"
STUB
cat >"${t}/bin/setpriv" <<'STUB'
#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in --*) shift ;; *) break ;; esac; done
exec "$@"
STUB
# shellcheck disable=SC2016  # the stub's own $*
for b in tcpdump chown nr-fl-server nr-fl-server-revert-hooks; do
  printf '#!/bin/sh\necho "%s $*" >>"${STUB_LOG}"\n' "${b}" >"${t}/bin/${b}"
done
chmod +x "${t}/bin/"*

run() {  # name start-line: the sidecar to its end; sets R and RC
  R="${t}/run-$1"; mkdir -p "${R}/d"; : >"${R}/calls"
  printf '%s\n' "$2" >"${R}/d/start"
  RC=0
  PATH="${t}/bin:${PATH}" STUB_LOG="${R}/calls" D445A_DIR="${R}/d" D445A_CERTS="${t}/certs" \
    POD_IP=10.244.0.9 D445A_AF_YAML="$(cat "${t}/af.yaml")" sh "${t}/sidecar.sh" >"${R}/sidecar.log" 2>&1 || RC=$?
  sleep 0.5   # the background tcpdump stub's line
}
called() { grep -qxF -- "$1" "${R}/calls" || fail "no call: $1"; }

# --- 1. fl-dn and the AF
run main 'nr-fl-server-revert-hooks --no-t8'
[[ "${RC}" == 0 ]] || fail "the sidecar ended with ${RC}"
N='nsenter --net=/var/run/netns/fl-dn'
for c in 'ip netns add fl-dn' 'ip link add fl-up type veth peer name fl-af netns fl-dn' \
    'ip addr add 10.46.0.1/24 dev fl-up' 'ip link set fl-up up' \
    "${N} ip addr add 10.46.0.10/24 dev fl-af" "${N} ip link set lo up" "${N} ip link set fl-af up" \
    "${N} ip route add default via 10.46.0.1" \
    'iptables -t nat -A PREROUTING -d 10.244.0.9 -p tcp --dport 7481 -j DNAT --to-destination 10.46.0.10:7481' \
    'iptables -I FORWARD 1 -s 10.45.0.0/16 -d 10.46.0.10 -p tcp --dport 7481 -j DROP' \
    'iptables -t nat -A POSTROUTING -s 10.46.0.0/24 -o eth0 -j MASQUERADE' \
    "tcpdump -Z root -i fl-up -nn -U -s 128 -w ${R}/d/fl-dn.pcap tcp port 7480" \
    "${N} setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs nr-fl-server-revert-hooks -c ${R}/d/af.yaml --no-t8" \
    "nr-fl-server-revert-hooks -c ${R}/d/af.yaml --no-t8"; do
  called "${c}"
done
grep -qF 't8_notify_base: http://10.244.0.9:7481' "${R}/d/af.yaml" || fail "af.yaml has no pod IP"
echo "ok - fl-dn is built and the AF runs in it as nobody, entered with nsenter --net"

# --- 2. Refused start lines
for s in 'sh -c id' 'nr-fl-server --other'; do
  run "refused-${s%% *}" "${s}"
  if [[ "${RC}" != 1 ]] || grep -q 'setpriv' "${R}/calls"; then fail "start line '${s}' was not refused"; fi
done
echo "ok - a start line naming another binary or flag starts nothing"

# --- 3. The gates arm's one-shot AF
grep -qF "${N} setpriv --reuid=65534 --regid=65534" "${here}/scenario.sh" || fail "scenario.sh does not enter fl-dn with nsenter --net"
echo "ok - the gates arm's AF enters fl-dn with nsenter --net"
