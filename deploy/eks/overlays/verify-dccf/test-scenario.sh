#!/usr/bin/env bash
# Self-tests of verify-dccf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl whose DCCF answers and logs as dccfd does. It
#      passes, each case can be run alone, and each fault fails its case;
#   2. the render: the DCCF has no Service and no privilege, and its own certificate.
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
"""kubectl of the self-test. STUB_BREAK: rollout, or how the DCCF is wrong: off (coordination
off), accepts (201 whatever the source), shares (by event only), alone (never shares), leaks
(no DELETE at the AMF), old-name (of the context service), old-list (of the consumers),
joins (shares requests for one report), ignores (takes formatInstruct), before (the API of
before #3279), mixes (one collection for both),
leaves (its subscriptions when it stops), open (collects without a consent), strict (never
collects), deaf (goes on when a consent is taken back), no-config (does not start with the
config file), no-database. For `transfer`: no-token (the NRF gives none), open-door (no token is
needed), no-feature, no-report, still-source (the DCCF can delete it later too), not-owner (the
NWDAF cannot), logs-id."""
import json, os, sys
STATE, BREAK = os.environ['STUB_STATE'], os.environ['STUB_BREAK']
state = json.load(open(STATE)) if os.path.exists(STATE) else {
    'log': ['DCCF registered with NRF successfully (id=d)'], 'subs': {}, 'made': 0,
    'required': False, 'consent': False}
def end(code=0):
    json.dump(state, open(STATE, 'w'))
    sys.exit(code)
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
if args[0] == 'rollout':
    end(BREAK == 'rollout' or BREAK == 'no-config' and (state['required'] or state.get('tokens', False)))
if args[:4] == ['patch', 'deployment/dccf', '--type=json', '-p']:
    (patch,) = json.loads(args[4])
    which = patch['value'].removeprefix('--config=/etc/nextgcore/config/')
    assert patch['path'].endswith('/containers/0/args/0') and which in ('consent.yaml', 'transfer.yaml')
    on = {'add': True, 'remove': False}[patch['op']]
    state['required'], state['tokens'] = on and which == 'consent.yaml', on and which == 'transfer.yaml'
    state['log'], state['subs'] = ['DCCF registered with NRF successfully (id=d)'], {}
    end()
if args == ['get', 'pod', '-l', 'app.kubernetes.io/name=mongodb', '-o', 'jsonpath={.items[0].metadata.name}']:
    print('mongodb-1', end='')
    end()
def drop(key):
    state['log'].append(f'[DCCF] deleted producer subscription http://amf:7777/namf-evts/v1/subscriptions/{key} -> status=204')
if args[:-1] == 'exec mongodb-1 -- mongosh --quiet nextgcore --eval'.split():
    assert "updateOne({imsi: '999700000000001'}, {$" in args[-1], args
    if BREAK == 'no-database':
        sys.exit('MongoServerError')
    state['consent'] = "ANALYTICS: 'CONSENT_GIVEN'" in args[-1]
    if state['required'] and not state['consent'] and BREAK not in ('deaf', 'leaks'):
        for key in set(state['subs'].values()):
            drop(key)
        state['subs'] = {}
    print('matched 1')
    end()
if args[0] == 'logs' and args[1] != 'deploy/dccf':
    assert args[1:] == ['deploy/amf', '-c', 'amf', '--tail=-1'], args
    print('a line')
    end()
if args[0] == 'logs':
    print('\n'.join(state['before'] if '--previous' in args else state['log']))
    end()
if args[-3:] == ['sh', '-c', 'kill -TERM 1']:
    state['before'] = state['log'] + ['DCCF shutting down']
    if BREAK != 'leaves':
        state['before'] += [f'[DCCF] deleted producer subscription http://amf:7777/namf-evts/v1/subscriptions/{key} -> status=204'
                            for key in sorted(set(state['subs'].values()))]
    state['before'].append('DCCF shutdown complete')
    state['log'], state['subs'] = ['DCCF registered with NRF successfully (id=d)'], {}
    end()
assert args[:3] == ['exec', 'deploy/dccf', '-c'] and args[4] == '--', args
container = args[3]
if args[5:7] == ['sh', '-c'] and args[8] == 'at-nrf':
    assert args[9] == container.upper() and container in ('dccf', 'nwdaf'), args
    state[container] = args[10] == 'token' and BREAK != 'no-token'
    end(args[10] == 'token' and not state[container])
assert args[5] == 'curl', args
url = args[-1]
if url.startswith('https://nrf:7777/nnrf-disc/'):
    asked = [a.partition('=')[2] for a in args if a.startswith('requester-nf-type=')]
    context = 'ndccf-context' + ('document' if BREAK == 'old-name' else 'management')
    services = {'ADRF': ['ndccf-datamanagement', context], 'AF': ['ndccf-datamanagement']}[asked[0]]
    if BREAK in ('old-list', 'off'):
        services = []
    print(json.dumps({'nfInstances': [{'nfServices': [{'serviceName': s} for s in services]}] if services else []}))
    end()
def answer(status, location=None):
    print(f'HTTP/2 {status}\r' + (f'\nlocation: {location}\r' if location else ''))
    end()
api = 'http://127.0.0.1:7777/ndccf-datamanagement/v1/'
assert url.startswith(api), url
method = args[args.index('-X') + 1]
if state.get('tokens'):
    caller = container if '@/tmp/verify-token' in args else None
    if caller is None and BREAK != 'open-door':
        answer(401)
    assert caller is None or state[caller]
    held = state.get('moved')
    if url == api + 'transfer-data-sub' and caller is None:
        answer(200)
    if url == api + 'transfer-data-sub':
        body = json.loads(args[args.index('--data-raw') + 1])
        assert caller == 'dccf' and body['suppFeat'] == '48' and body['dataSub']['amfDataSub']['eventList'][0]['immediateFlag']
        if BREAK in ('off', 'before'):
            print('{"status": 501}')
            end()
        state['moved'] = {'owner': None}
        if BREAK != 'no-report':
            state['log'].append('WARN [DCCF] fanout POST a1b2 failed: refused')
        if BREAK == 'logs-id':
            state['log'].append('INFO [DCCF] took over new-id')
        print(json.dumps({'newSubscriptionUri': 'http://10.0.0.7:7777/ndccf-datamanagement/v1/data-subscriptions/new-id'}
                         | ({} if BREAK == 'no-feature' else {'suppFeat': '48'})))
        end()
    assert url == api + 'data-subscriptions/new-id' or BREAK in ('off', 'before'), url
    if not held:
        answer(404)
    if caller == 'nwdaf' and BREAK != 'not-owner':
        held['owner'] = caller
    elif BREAK != 'still-source':
        answer(403)
    if method == 'DELETE':
        del state['moved']
    answer(200 if method == 'PUT' else 204)
collection, _, sub_id = url[len(api):].partition('/')
if BREAK != 'mixes' and collection not in (['subscriptions'] if BREAK == 'before' else ['data-subscriptions', 'analytics-subscriptions']):
    answer(404)
if collection == 'analytics-subscriptions' and BREAK != 'mixes':
    answer(404 if sub_id else 400 if BREAK != 'off' else 501)
if method == 'PUT':
    answer(200 if sub_id in state['subs'] else 404)
if method == 'DELETE':
    if sub_id not in state['subs']:
        answer(404)
    key = state['subs'].pop(sub_id)
    if key not in state['subs'].values() and BREAK != 'leaks':
        drop(key)
    answer(204)
body = json.loads(args[args.index('--data-raw') + 1])
if BREAK == 'off':
    answer(501)
if 'dataNotifUri' not in body and BREAK not in ('before', 'mixes'):
    answer(400)
if BREAK != 'accepts':
    if 'amfDataSub' not in body['dataSub']:
        answer(501)
    if 'targetNfId' in body:
        answer(400)
    if 'formatInstruct' in body and BREAK != 'ignores':
        answer(501)
if state['required'] and BREAK != 'open' and (BREAK == 'strict' or not state['consent'] or not body.get('dataCollectPurposes')):
    answer(403)
state['made'] += 1
key = {'shares': 'one', 'alone': str(state['made'])}.get(BREAK) or body['dataSub'].get('amfDataSub', {}).get('supi', '')
if 'maxReports' in body['dataSub'].get('amfDataSub', {}).get('options', {}) and BREAK not in ('shares', 'joins'):
    key += f'-{state["made"]}'
state['log'].append('[DCCF] ' + ('reusing' if key in state['subs'].values() else 'created') + ' producer subscription on amf for {"LOCATION_REPORT"}')
state['subs'][str(state['made'])] = key
answer(201, f'/ndccf-datamanagement/v1/data-subscriptions/{state["made"]}')
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_STATE="${T}/$1/state" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_CASE="$2" \
    OUT="${T}/$1" POLL_SECONDS=0 WAIT_SECONDS=0 SETTLE_SECONDS=0 "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 8 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
for c in registered collect refused ends api shutdown consent transfer; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout all rollout && nok "a DCCF that does not start" || ok "a DCCF that does not start fails the run"
while read -r fault cases; do
  run "bad-${fault}" all "${fault}" && { nok "${fault} fails the run"; continue; }
  [[ "$(sed -n 's/^FAIL \([a-z]*\):.*/\1/p' "${T}/bad-${fault}/log" | xargs)" == "${cases}" ]] \
    && ok "${fault} fails ${cases}" || { nok "${fault} fails ${cases}"; cat "${T}/bad-${fault}/log"; }
done <<'FAULTS'
off registered collect refused ends api shutdown consent transfer
before collect refused ends api shutdown consent transfer
mixes api
accepts refused ends
leaves shutdown
shares collect ends
joins ends
ignores ends
alone collect
leaks collect consent
open consent
strict consent
deaf consent
no-config consent transfer
no-database consent
old-name registered
old-list registered
no-token transfer
open-door transfer
no-feature transfer
no-report transfer
still-source transfer
not-owner transfer
logs-id transfer
FAULTS

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'dccf')
assert 'amf' in [c['name'] for c in get('Deployment', 'amf')['spec']['template']['spec']['containers']] # its log is read
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
(c, nwdaf) = pod['containers']
assert nwdaf['name'] == 'nwdaf' and nwdaf['command'][0] == 'sh' and nwdaf['securityContext'] == c['securityContext']
assert [m['name'] for m in nwdaf['volumeMounts']] == ['nf-tls-nwdaf']
assert '--coordination' in c['args'] and not any('config' in a for a in c['args'])
assert yaml.safe_load(get('ConfigMap', 'dccf-config')['data']['consent.yaml']) == {'dccf': {'user_consent': {'required': True}}}
assert yaml.safe_load(get('ConfigMap', 'dccf-config')['data']['transfer.yaml']) == {'dccf': {'sbi': {'oauth2': {'require': True}}}}
assert c['image'].startswith('nextgcore-rust/dccf')
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert [v.get('secret', {}).get('secretName') for v in pod['volumes']] == ['nf-tls-dccf', 'nf-tls-nwdaf', None]
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
