#!/usr/bin/env bash
# Self-test of the gnb pod's N3 relay container (patches/gnb-n3-relay.yaml,
# nextgsim#795) against a stub getent and nr-delay-relay. No cluster.
#
#   deploy/eks/overlays/demo-d443a-edge-budget/test-n3-relay.sh
#
# 1. No demo block in gnb.yaml: it idles, and never takes <pod IP>:2152.
# 2. With it: one relay, both routes at 0 ms between the addresses of n3_relay,
#    the pod IP and the resolved UPF; SIGTERM ends both.
# 3. A UPF at a new address: the relay is started again toward it. While the old
#    address still resolves, it is kept.
# 4. The relay exiting ends the container (the kubelet restarts it).
# 5. A missing n3_relay key is refused, by name.
# SC2016: the single-quoted $ are the stubs' own.
# shellcheck disable=SC2016
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
t="$(mktemp -d)"
cleanup() { pkill -f "${t}/" 2>/dev/null || true; rm -rf "${t}"; }
trap cleanup EXIT
fail() { echo "not ok - $*"; cat "${t}/log" "${t}/calls" 2>/dev/null; exit 1; }
python3 - "${here}" "${t}" <<'PY'
import sys, yaml
here, t = sys.argv[1:]
c = yaml.safe_load(open(here + '/patches/gnb-n3-relay.yaml'))[0]['value']
assert c['command'][:2] == ['sh', '-c']
open(t + '/relay.sh', 'w').write(c['command'][2])
cm = yaml.safe_load(open(here + '/sim-configs.yaml'))['data']['gnb.yaml']
open(t + '/off.yaml', 'w').write(cm)
open(t + '/on.yaml', 'w').write(cm + 'demo:\n  enabled: true\n  d443a-edge-budget:\n    enabled: true\n    mode: static\n')
PY
mkdir "${t}/bin"
printf '#!/bin/sh\nfor ip in $(cat "%s/upf"); do echo "$ip STREAM $2"; done\n' "${t}" >"${t}/bin/getent"
printf '#!/bin/sh\necho $$ >"%s/pid"\necho "relay $*" >>"%s/calls"\nexec tail -f /dev/null "%s/hold"\n' "${t}" "${t}" "${t}" \
  >"${t}/bin/nr-delay-relay"
# 0.1 s for each second the script waits.
printf '#!/bin/sh\nexec %s "$(awk "BEGIN{print $1/10}")"\n' "$(command -v sleep)" >"${t}/bin/sleep"
chmod +x "${t}"/bin/*
: >"${t}/hold"
start() {  # gnb.yaml: the container, in the background
  : >"${t}/calls"; : >"${t}/log"
  PATH="${t}/bin:${PATH}" POD_IP=10.1.2.3 GNB_YAML="$(cat "$1")" sh "${t}/relay.sh" >"${t}/log" 2>&1 &
  sp=$!
}
wait_calls() {  # N: that many relay starts, within 5 s
  for _ in $(seq 50); do [[ "$(grep -c '^relay' "${t}/calls")" == "$1" ]] && return; sleep 0.1; done
  fail "$1 relay start(s) expected"
}
finished() { for _ in $(seq 50); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done; return 1; }
upf=upf.nextg-system.svc.cluster.local
echo 10.9.9.1 >"${t}/upf"

start "${t}/off.yaml"; sleep 1
kill -0 "${sp}" 2>/dev/null || fail "without the demo it does not idle"
[[ ! -s "${t}/calls" ]] || fail "a relay runs without the demo"
grep -q 'no relay' "${t}/log" || fail "it does not say why it idles"
kill "${sp}"; wait "${sp}" || true
echo "ok - without the demo's block it idles and takes no address"

start "${t}/on.yaml"; wait_calls 1
want='relay --route name=n3-dl,proto=udp,listen=10.1.2.3:2152,target=127.0.0.1:2152,delay_ms=0 --route name=n3-ul,proto=udp,listen=127.0.0.1:2153,target=UPF:2152,delay_ms=0 --control 127.0.0.1:9478'
[[ "$(cat "${t}/calls")" == "${want/UPF/10.9.9.1}" ]] || fail "the routes"
grep -q "UPF ${upf} is 10.9.9.1" "${t}/log" || fail "the UPF line"
echo "ok - N3 both ways, 0 ms, between the pod IP, the gNB's loopback and the UPF"

first="$(cat "${t}/pid")"
printf '10.9.9.0\n10.9.9.1\n' >"${t}/upf"; sleep 1
[[ "$(grep -c '^relay' "${t}/calls")" == 1 ]] || fail "it left a UPF address that still resolves"
: >"${t}/upf"; sleep 1
[[ "$(grep -c '^relay' "${t}/calls")" == 1 ]] || fail "it restarted on an empty answer"
echo 10.9.9.2 >"${t}/upf"; wait_calls 2
[[ "$(tail -n 1 "${t}/calls")" == "${want/UPF/10.9.9.2}" ]] || fail "the new UPF"
finished "${first}" || fail "the old relay still runs"
echo "ok - it follows a restarted UPF, and only then"

second="$(cat "${t}/pid")"
kill "${sp}"; finished "${sp}" || fail "SIGTERM does not end it"
finished "${second}" || fail "SIGTERM leaves the relay running"
start "${t}/on.yaml"; wait_calls 1; sleep 0.3; kill "$(cat "${t}/pid")"
finished "${sp}" || fail "it outlives its relay"
rc=0; wait "${sp}" || rc=$?
[[ "${rc}" == 1 ]] && grep -q 'FATAL: nr-delay-relay exited' "${t}/log" || fail "rc ${rc} after the relay ended"
echo "ok - SIGTERM ends the relay with it, and a relay that ends, ends the container"

grep -v 'uplink:' "${t}/on.yaml" >"${t}/bad.yaml"
start "${t}/bad.yaml"; finished "${sp}" || fail "it runs without an uplink"
rc=0; wait "${sp}" || rc=$?
[[ "${rc}" == 1 && ! -s "${t}/calls" ]] && grep -q 'n3_relay.uplink' "${t}/log" || fail "rc ${rc} without an uplink"
echo "ok - a gnb.yaml without n3_relay is refused"
