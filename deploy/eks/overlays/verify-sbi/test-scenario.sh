#!/usr/bin/env bash
# Self-tests of verify-sbi, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl: it passes when the NF is always REGISTERED with the
#      time of the NRF, and fails when it is SUSPENDED once, has another time, is unknown to the
#      NRF, or when an answer or the pod is missing;
#   2. the render: nothing of it is reachable from outside the pod, and it has no privilege.
# Needs kubectl (kustomize only) and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

mkdir -p "${T}/bin"
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env python3
"""kubectl of the self-test. STUB_BREAK is the fault, in the tenth of the answers."""
import json, os, sys
BREAK = os.environ['STUB_BREAK']
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
if args[0] == 'rollout':
    sys.exit(BREAK == 'rollout')
if args[0] == 'logs':
    sys.exit(0)
assert args[:7] == 'exec deploy/sbi-verify -c nrf -- sh -c'.split(), args
count, url = args[9:]
assert url.startswith('https://nrf:7777/nnrf-nfm/v1/nf-instances/'), url
for i in range(int(count)):
    status, timer = 'REGISTERED', 2
    if i == 9:
        if BREAK == 'missing':
            continue
        if BREAK == 'unknown':
            print('{"status":404,"cause":"NF_NOT_FOUND"}')
            continue
        status = 'SUSPENDED' if BREAK == 'suspended' else status
        timer = 10 if BREAK == 'timer' else timer
    print(json.dumps({'nfInstanceId': url.rsplit('/', 1)[1], 'nfStatus': status, 'heartBeatTimer': timer}))
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_CASE="$2" OUT="${T}/$1" \
    "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
for c in all heartbeat; do
  run "good-${c}" "${c}" && grep -q '^PASS heartbeat: 30xREGISTERED/2s$' "${T}/good-${c}/log" \
    && ok "a good run of ${c} passes" || { nok "a good run of ${c} passes"; cat "${T}/good-${c}/log"; }
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout all rollout && nok "a pod that does not start" || ok "a pod that does not start fails the run"
while read -r fault seen; do
  run "${fault}" all "${fault}" && { nok "${fault}"; continue; }
  grep -qF "FAIL heartbeat: saw '${seen}', want" "${T}/${fault}/log" && ok "${fault} fails" \
    || { nok "${fault}"; cat "${T}/${fault}/log"; }
done <<'FAULTS'
suspended 29xREGISTERED/2s 1xSUSPENDED/2s
timer 1xREGISTERED/10s 29xREGISTERED/2s
unknown 29xREGISTERED/2s 1xnone
missing 29xREGISTERED/2s
FAULTS

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/scenario.sh" <<'PY' && ok "the render" || nok "the render"
import re, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
nrf = yaml.safe_load(get('ConfigMap', 'verify-sbi-nrf')['data']['nrf.yaml'])['nrf']
(server,) = nrf.pop('sbi')['server']
assert nrf == {'heartBeatTimer': 2, 'heartBeatTimerMax': 2}, nrf
assert server['address'] == '127.0.0.1' and server['tls']['enabled'] is True
d = get('Deployment', 'sbi-verify')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
assert pod['securityContext'] == get('Deployment', 'nrf')['spec']['template']['spec']['securityContext'] == {'fsGroup': 999}
assert [c['name'] for c in pod['containers']] == ['nrf', 'bsf'] and 'initContainers' not in pod
for c in pod['containers']:
    base = get('Deployment', c['name'])['spec']['template']['spec']['containers'][0]
    assert c['image'] == base['image'] and 'ports' not in c
    assert c['args'][c['args'].index('--sbi-addr') + 1] == '127.0.0.1'
    assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
env = {e['name']: e['value'] for e in pod['containers'][1]['env']}
assert re.search(r'^NF=(\S+)', open(sys.argv[2]).read(), re.M).group(1) == env['NEXTGCORE_BSF_INSTANCE_ID']
assert not any('hostPath' in v for v in pod['volumes'])
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
