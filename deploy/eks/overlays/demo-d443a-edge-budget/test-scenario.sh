#!/usr/bin/env bash
# Self-test of the D443A harness (nextgsim#471). No cluster, no network.
#
#   deploy/eks/overlays/demo-d443a-edge-budget/test-scenario.sh
#
# 1. analyze.py --self-test: every check passes on a complete fixture, FAILS on
#    each of its negative controls (one per condition), and, forced to PASS,
#    makes the arm's verdict hold on that control (so the check alone catches
#    it). The revert arm's target fails on its fixture and passes on main's.
# 2. gate(): run 20261116T011728Z's real eesd `mode: bogus` output (its
#    OpenTelemetry preamble puts the error past character 1100) through
#    scenario.sh's d443a_gate: the gate line keeps the error and rc.
# 3. The sidecar's restart guard: eas.yaml's sidecar.sh, with stub `ip` and
#    `sleep` that report an existing dn, stops with its FATAL line before
#    touching anything (a real run needs a netns and NET_ADMIN).
# 4. cca.py --self-test (with `cryptography`): a generated key and its JWK agree.
# 5. eas.yaml's netem-preflight.sh is a byte copy of the compose stack's, and
#    analyze.py's stand-in check matches what both stand-ins log.
# 6. test-sidecar.sh: the sidecar's watcher and D443_NETEM.
# 7. Act 2's delay (eas_away): under the relay, half of the distance each way on
#    all of eas-local's routes, and an answer for fewer fails; under netem, tc.
#    Act 3's (gnb_away) the same, 10 ms each way on the gnb pod's N3 relay.
# 8. The render: the relays, no netem sidecar; and the netem opt-in the
#    kustomization names still builds.
# 9. test-n3-relay.sh: the gnb pod's N3 relay container against stubs.
# 10. test-cascade.sh: the cascade arms (nextgsim#474), driver and scorer.
# 11. callers.py --self-test, and the `callers` arm's steps in scenario.sh.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
t="$(mktemp -d)"; trap 'rm -rf "${t}"' EXIT
bash -n "${here}/scenario.sh"
python3 "${here}/analyze.py" --self-test
python3 "${here}/callers.py" --self-test

# 2. gate()
# shellcheck source=/dev/null
source "${here}/scenario.sh"
raw="$(cat "${here}/fixture-eesd-bogus-20261116T011728Z.txt"; echo "rc=1")"
pos="$(python3 -c 'import sys; print(sys.stdin.read().find("unknown mode"))' <<<"${raw}")"
[[ "${pos}" -gt 400 ]] || { echo "not ok - the fixture no longer exercises a long preamble (${pos})"; exit 1; }
d443a_gate "${t}" "${t}/gates.txt" eesd bogus "${raw}"
line="$(cat "${t}/gates.txt")"
[[ "${line}" == "eesd bogus: "*'unknown mode "bogus" for demo "d443a-edge-budget"'*"rc=1"* ]] \
  || { echo "not ok - gate() lost the error or rc: ${line:0:300}"; exit 1; }
[[ -s "${t}/gates-out/eesd-bogus.txt" ]] || { echo "not ok - gate() kept no full output"; exit 1; }
echo "ok - gate() keeps the error past the preamble (at ${pos})"

# 3. The restart guard
python3 - "${here}/eas.yaml" "${t}/sidecar.sh" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
open(sys.argv[2], 'w').write(d['data']['sidecar.sh'])
PY
mkdir -p "${t}/bin"
cat >"${t}/bin/ip" <<'STUB'
#!/bin/sh
echo "ip $*" >>"${STUB_LOG}"
exit 1
STUB
printf '#!/bin/sh\necho "iptables $*" >>"${STUB_LOG}"\n' >"${t}/bin/iptables"   # the rule is there
printf '#!/bin/sh\necho "sleep $*" >>"${STUB_LOG}"\n' >"${t}/bin/sleep"
chmod +x "${t}/bin/ip" "${t}/bin/sleep" "${t}/bin/iptables"
# D443A_DIR/D443A_TMP: a regressed guard writes into ${t}, never the host's /tmp.
out="$(cd "${t}" && STUB_LOG="${t}/calls" PATH="${t}/bin:${PATH}" D443A_EASES='eas-local 10.60.0.11 10 50 x 4 65531' \
  D443A_DIR="${t}/d443a" D443A_TMP="${t}" sh "${t}/sidecar.sh" 2>&1 || true)"
grep -q 'FATAL: dn already exists' <<<"${out}" || { echo "not ok - no restart guard: ${out}"; exit 1; }
! grep -qE '^ip (link|netns) add|^iptables .* -A' "${t}/calls" || { echo "not ok - the guard ran after dn was touched"; exit 1; }
grep -q '^sleep infinity' "${t}/calls" || { echo "not ok - the guard does not idle"; exit 1; }
[[ ! -e "${t}/d443a" ]] || { echo "not ok - the guard ran after the sidecar made its directory"; exit 1; }
echo "ok - a restarted sidecar stops at the guard and idles"

if python3 -c 'import cryptography' 2>/dev/null; then
  python3 "${here}/cca.py" --self-test
else
  echo "cca.py self-test skipped: no python3 cryptography"
fi

# 5. Copies and the stand-in line
python3 - "${here}" <<'PY'
import importlib.util, re, sys, yaml
here = sys.argv[1]
root = here + '/../../../..'
d = yaml.safe_load(open(here + '/eas.yaml'))['data']
assert d['netem-preflight.sh'] == open(root + '/docker/rust/configs/demo-d443a/netem-preflight.sh').read(), \
    'not ok - eas.yaml netem-preflight.sh differs from docker/rust/configs/demo-d443a/netem-preflight.sh'
spec = importlib.util.spec_from_file_location('analyze', here + '/analyze.py')
analyze = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyze)
k8s = next(x for x in yaml.safe_load_all(open(here + '/ees.yaml'))
           if x and x['kind'] == 'ConfigMap' and x['metadata']['name'] == 'ees-config')['data']['nrf-standin.sh']
compose = open(root + '/docker/rust/configs/demo-d443a/ees-entry.sh').read()
for name, text in (('ees.yaml', k8s), ('ees-entry.sh', compose)):
    echo = [l for l in text.splitlines() if 'stand-in EES profile' in l and 'PUT -> $' in l and 'WARN' not in l]
    assert len(echo) == 1, f'not ok - {name}: {len(echo)} stand-in PUT lines'
    line = re.sub(r'\$\{?(id|code)\}?', lambda m: {'id': 'x', 'code': '201'}[m.group(1)], echo[0])
    assert analyze.STANDIN.search(line), f'not ok - analyze.py STANDIN does not match {name}: {line}'
print('ok - netem-preflight.sh is a byte copy, and analyze.py matches both stand-in lines')
PY

# 6. The sidecar's watcher and D443_NETEM
"${here}/test-sidecar.sh"

# 7. Act 2's delay
# shellcheck disable=SC2034  # eas_away reads S, K, DELAY and EAS_ROUTES
(
  eval "$(sed -n '/^  eas_away() {/,/^  }$/p' "${here}/scenario.sh")"
  S="${t}" K=(k) EAS_ROUTES=2
  k() { echo "$*" >>"${t}/k.log"; cat "${t}/answer"; }
  nok() { echo "not ok - eas_away: $*"; exit 1; }
  printf 'ok eas-local-stamp delay_ms=10\nok eas-local-job delay_ms=10\n' >"${t}/answer"
  DELAY=relay; eas_away add && eas_away del || nok "relay refused"
  want='exec deploy/upf -c she-eas -- nsenter --net=/var/run/netns/eas-local nr-delay-relay ctl --control 127.0.0.1:9479 set eas-local-* delay_ms='
  [[ "$(cat "${t}/k.log")" == "${want}10"$'\n'"${want}2" ]] || nok "$(cat "${t}/k.log")"
  echo 'ok eas-local-stamp delay_ms=10' >"${t}/answer"
  ! eas_away add || nok "one route of two was enough"
  EAS_ROUTES=3   # the cascade arms' infer route too
  printf 'ok eas-local-stamp delay_ms=10\nok eas-local-job delay_ms=10\n' >"${t}/answer"
  ! eas_away add || nok "two routes of three were enough"
  echo 'ok eas-local-infer delay_ms=10' >>"${t}/answer"; eas_away add || nok "three routes refused"
  : >"${t}/k.log"; DELAY=netem; eas_away add >/dev/null || nok "netem refused"
  [[ "$(cat "${t}/k.log")" == *'nsenter --net=/var/run/netns/eas-local tc qdisc change dev eth0 root netem delay 20ms' ]] || nok "$(cat "${t}/k.log")"
)
# shellcheck disable=SC2034  # gnb_away reads S, K and DELAY
(
  eval "$(sed -n '/^  gnb_away() {/,/^  }$/p' "${here}/scenario.sh")"
  S="${t}" K=(k)
  k() { echo "$*" >>"${t}/k3.log"; cat "${t}/answer"; }
  nok() { echo "not ok - gnb_away: $*"; exit 1; }
  printf 'ok relay route update name=n3-dl\nok relay route update name=n3-ul\n' >"${t}/answer"
  DELAY=relay; gnb_away add && gnb_away del || nok "relay refused"
  want='exec deploy/gnb -c n3-relay -- nr-delay-relay ctl --control 127.0.0.1:9478 set n3-* delay_ms='
  [[ "$(cat "${t}/k3.log")" == "${want}10"$'\n'"${want}0" ]] || nok "$(cat "${t}/k3.log")"
  echo 'ok relay route update name=n3-dl' >"${t}/answer"
  ! gnb_away add || nok "one route of two was enough"
  : >"${t}/k3.log"; DELAY=netem; gnb_away add >/dev/null || nok "netem refused"
  [[ "$(cat "${t}/k3.log")" == 'exec deploy/gnb -c netem -- tc qdisc add dev eth0 root netem delay 20ms' ]] || nok "$(cat "${t}/k3.log")"
)
echo "ok - Act 3 slows N3 by the gnb pod's relay, both directions, or by netem"
echo "ok - Act 2 moves eas-local by the relay's control socket, both routes, or by netem"

# 8. The render, and the netem opt-in the kustomization names (in a copy)
root="$(cd "${here}/../../../.." && pwd)"
if command -v kubectl >/dev/null && [[ -d "${root}/../nextgsim/k8s" ]]; then
  kubectl kustomize "${here}" >"${t}/relay.yaml"
  mkdir -p "${t}/r/deploy" "${t}/nextgsim"
  cp -R "${root}/k8s" "${t}/r/k8s"; cp -R "${root}/deploy/eks" "${t}/r/deploy/eks"
  cp -R "${root}/../nextgsim/k8s" "${t}/nextgsim/k8s"
  o="${t}/r/deploy/eks/overlays/$(basename "${here}")"
  sed -i.bak 's/value: relay$/value: required/' "${o}/patches/upf-eas.yaml"
  printf '  - path: patches/gnb-netem.yaml\n    target:\n      kind: Deployment\n      name: gnb\n' >>"${o}/kustomization.yaml"
  kubectl kustomize "${o}" >"${t}/netem.yaml"
  python3 - "${t}" <<'PY'
import sys, yaml
for f, want, sidecar in (('relay', 'relay', False), ('netem', 'required', True)):
    d = {x['metadata']['name']: x['spec']['template']['spec']['containers']
         for x in yaml.safe_load_all(open(f'{sys.argv[1]}/{f}.yaml')) if x and x['kind'] == 'Deployment'}
    env = {e['name']: e.get('value') for c in d['upf'] if c['name'] == 'she-eas' for e in c['env']}
    assert env['D443_NETEM'] == want, f'not ok - {f}: D443_NETEM={env["D443_NETEM"]}'
    assert ('netem' in [c['name'] for c in d['gnb']]) == sidecar, f'not ok - {f}: the gnb netem sidecar'
docs = [x for x in yaml.safe_load_all(open(f'{sys.argv[1]}/relay.yaml')) if x]
gnb = next(x for x in docs if x['kind'] == 'Deployment' and x['metadata']['name'] == 'gnb')['spec']['template']['spec']
n3 = gnb['initContainers'][-1]
assert (n3['name'], n3.get('restartPolicy')) == ('n3-relay', 'Always'), 'not ok - n3-relay is not a native sidecar'
assert [c['name'] for c in gnb['containers']] == ['gnb'], 'not ok - the gNB is not alone in containers'
sc = n3['securityContext']
assert sc['runAsNonRoot'] and sc['capabilities'] == {'drop': ['ALL']} and not sc['allowPrivilegeEscalation'], sc
cfg = yaml.safe_load(next(x['data']['gnb.yaml'] for x in docs if x['kind'] == 'ConfigMap' and 'gnb.yaml' in x.get('data', {})))
assert cfg['n3_relay'] == {'bind_ip': '127.0.0.1', 'uplink': '127.0.0.1:2153'} and 'demo' not in cfg, cfg
print('ok - the render uses the relay and no netem sidecar; the netem opt-in builds')
PY
else
  echo "render test skipped: no kubectl or no nextgsim checkout beside this one"
fi

# 9. The gnb pod's N3 relay
"${here}/test-n3-relay.sh"

# 10. The cascade arms
"${here}/test-cascade.sh"
