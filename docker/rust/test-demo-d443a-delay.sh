#!/usr/bin/env bash
# Self-test of the D443A compose stack's emulated delays (#2571): the entry
# scripts of an EAS, the gNB and n3-relay against stubs. No docker, no network.
#
#   docker/rust/test-demo-d443a-delay.sh
#
# 1. D443_NETEM unset is relay: each EAS's relay owns its two ports, half the
#    distance each way (a half ms kept), as uid + 100, before the EAS starts, and
#    the EAS binds loopback. No tc, no netem preflight.
# 2. A relay that does not start stops the container; the EAS never runs.
# 3. required: the preflight, then tc with the whole distance; no relay, and the
#    EAS's config as before the relay.
# 4. The gNB: n3_relay and the demo block only under relay. n3-relay: both N3
#    routes at 0 ms, whose addresses are the gNB's; under required it idles.
# 5. Any other D443_NETEM is refused.
# 6. The compose file: every service the setting reaches has it, the UE waits for
#    n3-relay, and gnb-netem is in the netem profile only.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
conf="${here}/configs/demo-d443a"
t="$(mktemp -d)"
trap 'rm -rf "${t}"' EXIT
fail() { echo "not ok - $*"; cat "${t}/out" "${t}/calls" 2>/dev/null; exit 1; }
mkdir -p "${t}/bin" "${t}/etc" "${t}/tmp" "${t}/cca"
cp "${conf}"/* "${t}/etc/"
# The scripts' fixed paths, in the scratch directory.
# /tmp/ first: the scratch directory can itself be under /tmp.
for f in eas-entry gnb-entry n3-relay; do
  sed -e "s#/tmp/#${t}/tmp/#g" -e "s#/etc/d443a/#${t}/etc/#g" -e "s#/var/lib/d443a/cca#${t}/cca#g" "${conf}/${f}.sh" >"${t}/etc/${f}.sh"
done
printf 'echo "isolate $*" >>"%s/calls"\n' "${t}" >"${t}/etc/dn-isolate.sh"
printf 'echo "preflight $*" >>"%s/calls"\n' "${t}" >"${t}/etc/netem-preflight.sh"
stub() { printf '#!/bin/sh\n%s\n' "$2" >"${t}/bin/$1"; chmod +x "${t}/bin/$1"; }
for c in ip tc nr-gnb nr-she-eas; do stub "${c}" "echo \"${c} \$*\" >>\"${t}/calls\""; done
stub sleep ':'
# Runs the command after its own flags, naming the uid.
stub setpriv "for a; do case \"\$a\" in --reuid=*) u=\${a#*=} ;; --*) ;; *) break ;; esac; shift; done
echo \"as \$u: \$*\" >>\"${t}/calls\"; exec \"\$@\""
# The relay serves (its control answers) from its start, unless told not to.
stub nr-delay-relay "if [ \"\$1\" = ctl ]; then [ -e \"${t}/up\" ]; exit; fi
echo \"relay \$*\" >>\"${t}/calls\"; [ -e \"${t}/broken\" ] || : >\"${t}/up\""
run() {  # script [VAR=value ...]: its exit status in rc
  local s="$1"; shift
  rm -f "${t}/up" "${t}"/tmp/*; : >"${t}/calls"; rc=0
  env -u D443_NETEM PATH="${t}/bin:${PATH}" D443A_MODE=static EAS_ID=eas-x EAS_UID=65531 EAS_IP=10.60.0.11 EAS_DIST_MS=5 \
    EAS_MR=10 EAS_AVL=50 EAS_NF_ID=id EAS_CORE_NET=172.23.0 EAS_DN_NET=10.60.0 N3_GNB=172.23.0.100 N3_UPF=172.23.0.7 \
    "$@" sh "${t}/etc/${s}" >"${t}/out" 2>&1 || rc=$?
}
has() { grep -qF -- "$1" "${t}/calls" || fail "$2"; }
hasnt() { ! grep -qE -- "$1" "${t}/calls" || fail "$2"; }

run eas-entry.sh
[[ ${rc} == 0 ]] || fail "relay: rc ${rc}"
has "as 65631: nr-delay-relay --route name=eas-x-stamp,proto=udp,listen=10.60.0.11:8620,target=127.0.0.1:8620,delay_ms=2.5 --route name=eas-x-job,proto=udp,listen=10.60.0.11:9471,target=127.0.0.1:9471,delay_ms=2.5 --control 127.0.0.1:9479 --src-map loopback24" "the relay's routes"
has "as 65531: nr-she-eas" "the EAS as its own uid"
[[ "$(grep -n '^relay' "${t}/calls" | cut -d: -f1)" -lt "$(grep -n '^nr-she-eas' "${t}/calls" | cut -d: -f1)" ]] || fail "the EAS starts before its relay"
hasnt '^(tc|preflight)' "relay runs tc or the netem preflight"
python3 - "${t}/tmp/eas.yaml" <<'PY' || fail "the EAS's config"
import sys, yaml
c = yaml.safe_load(open(sys.argv[1]))
assert (c['address'], c['bind_address']) == ('10.60.0.11', '127.0.0.1') and c['demo']['enabled'], c
PY
run eas-entry.sh EAS_DIST_MS=40; has "delay_ms=20 " "an even distance"
echo "ok - relay by default: half the distance each way, the EAS on loopback, no tc"

: >"${t}/broken"; run eas-entry.sh; rm "${t}/broken"
[[ ${rc} == 1 ]] && grep -q 'nr-delay-relay did not start' "${t}/out" || fail "rc ${rc} without a relay"
hasnt '^nr-she-eas' "the EAS runs without its relay"
echo "ok - without its relay the EAS does not run"

run eas-entry.sh D443_NETEM=required
[[ ${rc} == 0 ]] || fail "required: rc ${rc}"
has "preflight eas-x" "required runs no preflight"
has "tc qdisc add dev eth0 root netem delay 5ms" "required: the distance"
hasnt '^relay' "required runs a relay"
! grep -q bind_address "${t}/tmp/eas.yaml" || fail "required: the EAS binds loopback"
echo "ok - required: the preflight and tc, no relay"

run gnb-entry.sh
[[ ${rc} == 0 ]] || fail "gnb: rc ${rc}"
has "nr-gnb -c ${t}/tmp/gnb.yaml" "the gNB"
run n3-relay.sh; cp "${t}/calls" "${t}/n3"
run gnb-entry.sh
python3 - "${t}/tmp/gnb.yaml" "${conf}/gnb.yaml" "${t}/n3" <<'PY' || fail "the gNB's config, or the N3 routes"
import re, sys, yaml
got, src = (yaml.safe_load(open(p)) for p in sys.argv[1:3])
r = got.pop('n3_relay')
assert got.pop('demo') == {'enabled': True, 'd443a-edge-budget': {'enabled': True, 'mode': 'static'}}
assert got == src
want = {'n3-dl': (src['gtp_ip'] + ':2152', r['bind_ip'] + ':2152'), 'n3-ul': (r['uplink'], src['upf_addr'] + ':2152')}
routes = dict((n, (l, g)) for n, l, g in re.findall(r'name=(\S+?),proto=udp,listen=([^,]+),target=([^,]+),delay_ms=0 ', open(sys.argv[3]).read()))
assert routes == want, routes
PY
run gnb-entry.sh D443_NETEM=required
cmp -s "${t}/tmp/gnb.yaml" "${conf}/gnb.yaml" || fail "required changes gnb.yaml"
stub sleep 'kill -TERM $PPID'
run n3-relay.sh D443_NETEM=required; stub sleep ':'
[[ ${rc} == 0 ]] || fail "n3-relay under required: rc ${rc}"
hasnt '^relay' "required runs the N3 relay"
echo "ok - N3: the gNB on loopback behind both routes under relay, untouched under required"

for s in eas-entry gnb-entry n3-relay; do
  run "${s}.sh" D443_NETEM=optional
  [[ ${rc} == 1 ]] && grep -q 'relay or required' "${t}/out" || fail "${s}: rc ${rc} for D443_NETEM=optional"
  hasnt '^(relay|tc|nr-)' "${s} goes on with D443_NETEM=optional"
done
echo "ok - any other D443_NETEM is refused"

python3 - "${here}/docker-compose.demo-d443a.yml" <<'PY' || fail "the compose file"
import sys, yaml
s = yaml.safe_load(open(sys.argv[1]))['services']
for n in ('eas-local', 'eas-regional', 'eas-cloud', 'gnb', 'n3-relay'):
    assert s[n]['environment']['D443_NETEM'] == '${D443_NETEM:-relay}', n
assert s['ue']['depends_on']['n3-relay'] == {'condition': 'service_healthy'}
assert s['gnb-netem']['profiles'] == ['netem']
r = s['n3-relay']
assert r['cap_drop'] == ['ALL'] and 'cap_add' not in r and r['user'] == '65534:65534' and r['network_mode'] == 'service:gnb'
PY
echo "ok - the compose file passes the setting on, and n3-relay has no capability"
