#!/usr/bin/env bash
# Self-tests of verify-scp-chain, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl with a small network behind it. It passes, each case
#      can be run alone, and each fault fails its case;
#   2. the render: every NF has the settings and its own key for assertions, the NRF and the
#      SCP check them, the second UDM can be killed, and the base has none of it.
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
"""kubectl of the self-test. State: which of `scp` and `udm-2` is down. STUB_BREAK is a fault:
start (the SCP is not ready), refused (the UE is never registered), session (no PDU session),
token (no token for the SMF), past (the NFs go past the SCP), away (the SCP does not come
back), unlisted (the NRF drops the second UDM at once), unknown (it never lists it), stuck (the
SCP keeps to the dead UDM), dead (the second UDM does not start again)."""
import os, sys
BREAK, STATE = os.environ['STUB_BREAK'], os.environ['STUB_STATE']
down = set(open(STATE).read().split()) if os.path.exists(STATE) else set()
a = sys.argv[1:]
assert a[:2] == ['-n', 't'], a
a = a[2:]
def end(status=0, out=''):
    open(STATE, 'w').write(' '.join(down))
    print(out, end='')
    sys.exit(status)
works = BREAK != 'refused' and not ('scp' in down and BREAK != 'past') \
    and not ('udm-2' in down and BREAK == 'stuck')
if a[:2] == ['rollout', 'status']:
    end(int(a[2] == 'deployment/scp' and ('scp' in down or BREAK == 'start')
            or a[2] == 'deployment/udm-2' and 'udm-2' in down))
if a[:2] == ['rollout', 'restart']:
    if a[2] == 'deployment/udm-2' and BREAK != 'dead':
        down.discard('udm-2')
    end()
if a[0] == 'scale':
    assert a[1] == 'deployment/scp'
    if a[2] == '--replicas=0':
        down.add('scp')
    elif BREAK != 'away':
        down.discard('scp')
    end()
if a[0] == 'get':
    end(out='' if 'scp' in down else 'pod/scp-1\n')
if a[0] == 'logs':
    if a[1] == 'deploy/ue' and works and BREAK != 'session':
        end(out='PDU Session 1 is now ACTIVE (IPv4: Some([10, 45, 0, 2]))\n')
    if a[1] == 'deploy/nrf':
        pairs = ['AMF AUSF', 'AUSF UDM', 'AMF UDM', 'UDM UDR'] + ['SMF UDM'] * (BREAK != 'token')
        end(out=''.join('Issued access token for 6b1d7e3c-0000 (%s) -> %s scope=x\n' % tuple(p.split())
                        for p in pairs))
    end()
assert a[0] == 'exec', a
if a[1] == 'deploy/ue':
    end(out='UE-1\n' if '--dump' in a else 'rm-state: %sREGISTERED\n' % ('RM-' if works else 'RM-DE'))
if a[1] == 'deploy/udm-2':
    assert a[4:7] == ['--', 'sh', '-c'] and a[7] == 'kill -9 "$(cat /tmp/nf.pid)"', a
    down.add('udm-2')
    end()
# The NRF gives an NF type that the UDM does not name in allowedNfTypes no UDM.
assert a[1] == 'deploy/amf' and a[-1] == 'https://nrf:7777/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type=AMF', a
assert a[a.index('--cert') + 1] == '/etc/nextgcore/certs/amf.crt', a
gone = BREAK == 'unknown' or BREAK == 'unlisted' and 'udm-2' in down
end(out='{"nfInstances":[%s]}' % ('' if gone else '{"nfInstanceId":"6b1d7e3c-0000-4000-8000-000000000d12"}'))
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_STATE="${T}/$1/state" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_CASE="$2" \
    VERIFY_POLL=0.1 VERIFY_LONG=1 VERIFY_SHORT=1 OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 3 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
for c in chain only lost; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run none nothing && nok "an unknown case is refused" || ok "an unknown case is refused"
run start all start && nok "an SCP that does not start fails the run" || ok "an SCP that does not start fails the run"
fails() { # BREAK CASE TEXT: with this fault the case fails and says so
  run "$1-$2" "$2" "$1" && { nok "$1 fails $2"; return; }
  grep -q "^FAIL $2: .*$3" "${T}/$1-$2/log" && ok "$1 fails $2" || { nok "$1 fails $2"; cat "${T}/$1-$2/log"; }
}
fails refused chain "not registered"
fails session chain "without a session"
fails token chain "without a token: SMF:UDM"
fails past only "without the SCP: registered"
fails away only "does not start again"
fails unlisted lost "listed after its end: no"
fails unknown lost "does not list the second UDM"
fails stuck lost "not registered"
fails dead lost "does not start again"
run after all refused; [[ "$(grep -c '^FAIL' "${T}/after/log")" == 3 ]] && ok "the other cases run after a failure" || nok "the other cases run after a failure"

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && "${REAL_KUBECTL}" kustomize "${here}/../demo" >"${T}/base.yaml" \
  && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${T}/base.yaml" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs, base = ([d for d in yaml.safe_load_all(open(p)) if d] for p in sys.argv[1:])
def get(kind, name, among=docs):
    return next(d for d in among if d['kind'] == kind and d['metadata']['name'] == name)
CA = '/etc/nextgcore/certs/ca.crt'
for nf in 'amf ausf bsf nssf pcf smf udm udm-2 udr'.split():
    pod = get('Deployment', nf)['spec']['template']['spec']
    (c,) = pod['containers']
    env = {e['name']: e.get('value') for e in c['env']}
    assert env['NEXTGCORE_SBI_SCP'].startswith('http://scp.'), nf
    assert env['NEXTGCORE_SBI_SCP_DISCOVERY'] == 'scp', nf
    assert env['NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE'] == '/etc/nextgcore/cca/%s-cca.key' % nf
    assert env['NEXTGCORE_SBI_CCA_CERT_FILE'] == '/etc/nextgcore/cca/%s-cca.crt' % nf
    assert env.get('SMF_UDM') == ('1' if nf == 'smf' else None), nf
    (v,) = [v for v in pod['volumes'] if v['name'] == 'cca']
    assert v['secret'] == {'secretName': 'nf-tls-%s-cca' % nf, 'defaultMode': 0o440}, nf
nrf = yaml.safe_load(get('ConfigMap', 'nextgcore-configs')['data']['nrf.yaml'])
assert nrf['nrf']['sbi']['oauth2'] == {'cca_trust_anchors': CA}
scp = yaml.safe_load(get('ConfigMap', 'verify-scp-chain-config')['data']['scp.yaml'])['scp']
assert scp['sbi']['oauth2'] == {'cca_trust_anchors': CA}
(c,) = get('Deployment', 'udm-2')['spec']['template']['spec']['containers']
assert 'livenessProbe' not in c and '>/tmp/nf.pid' in c['args'][0] and c['command'] == ['sh', '-c']
labels = get('Deployment', 'udm-2')['spec']['template']['metadata']['labels'].items()
for d in docs:
    selector = d['spec'].get('selector') if d['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, d['metadata']['name']
for name in ('scp', 'udm-2'):
    pod = get('Deployment', name)['spec']['template']['spec']
    assert not pod.get('hostNetwork') and not any('hostPath' in v for v in pod['volumes'])
    assert pod['containers'][0]['securityContext'] == \
        {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
for word in ('_SCP', '-cca', 'cca_trust_anchors'):
    assert word not in yaml.dump(base), word
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
