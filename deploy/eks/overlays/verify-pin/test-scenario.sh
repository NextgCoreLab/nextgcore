#!/usr/bin/env bash
# Self-tests of verify-pin, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl whose PIN server answers as pind does. It passes, each
#      case can be run alone, and each fault fails its case;
#   2. peer.pl answers curl;
#   3. the render: the PIN server has no Service and no privilege, and its own certificate.
# Needs kubectl (kustomize only), perl, curl with HTTP/2 and python3 with PyYAML.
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
"""kubectl of the self-test, with a small PIN server. Its clock goes on by one second with
each request. STUB_BREAK: rollout, or a fault: open (anybody joins), keeps-gateway (a removed
one stays the default of other PINs), reaps-all (every silent element is gone), no-takeover,
deletes-valid (an expired PIN is deleted though valid), never-expires, takes-role (anybody
changes the PEMC), any-successor (one that cannot manage too), keeps-role (200, no change), any-update (anybody
changes an element), new-element (an update registers another element),
any-server (each identity registers as a server), any-service (a discovery takes no notice of the
service), any-discovery (everybody discovers), stays-registered (no end of a registration), unasked (no word to the PEMC), always (the server is told
of a refused switch), same-phone (the target is the phone), keeps-way (the camera keeps its gateway),
untold (nor the server told), gone-way (a gateway that is gone is still used), forever (a service has no
end), kept (it cannot be taken back), own-service (each UE names services)."""
import json, os, sys
BREAK, STATE = os.environ['STUB_BREAK'], os.environ['STUB_STATE']
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
if args[0] == 'rollout':
    sys.exit(BREAK == 'rollout')
if args[0] == 'logs':
    if args[-1] == 'peer' and os.path.exists(STATE):
        print('the peer listens on 7780', 'got null', *json.load(open(STATE)).get('told', []), sep=chr(10))
    sys.exit()
assert args[:5] == ['exec', 'deploy/pin', '-c', 'pin', '--'], args
s = json.load(open(STATE)) if os.path.exists(STATE) else {'now': 1000, 'pins': {}, 'n': 0}
if os.path.exists(STATE + '.slept'):
    s['now'] += sum(int(n) for n in open(STATE + '.slept').read().split())
    os.remove(STATE + '.slept')
pins, now = s['pins'], s['now']
if args[5] == 'date':
    print(now)
    sys.exit()
def answer(status, body=None):
    s['now'] += 1
    json.dump(s, open(STATE, 'w'))
    print((json.dumps(body) if body is not None else '') + chr(10) + str(status))
    sys.exit()
def new(prefix):
    s['n'] += 1
    return f'{prefix}-{s["n"]}'
def tell(**members):
    s.setdefault('told', []).append('got ' + json.dumps(members))
def settle():
    for p in pins.values():
        for role, kind in (('primaryPemcId', 'MANAGEMENT'), ('defaultPegcId', 'GATEWAY')):
            alive = [i for i, e in p['e'].items() if e['type'] == kind and e['available']]
            held = p[role]
            known = any(held in q['e'] and q['e'][held]['available'] for q in pins.values())
            if known or held and (kind == 'GATEWAY' and BREAK == 'keeps-gateway'
                                  or kind == 'MANAGEMENT' and BREAK == 'no-takeover'):
                continue
            p[role] = alive[0] if alive else None
for i, p in list(pins.items()):
    for e in p['e'].values():
        if now - e['seen'] > 6 and (e['type'] == 'MANAGEMENT' or BREAK == 'reaps-all'):
            e['available'] = False
    if now > p['expirationTime'] and BREAK != 'never-expires':
        if p['valid'] and BREAK != 'deletes-valid':
            p['active'] = False
        else:
            del pins[i]
settle()
caller = args[args.index('-H') + 1].removeprefix('x-caller-supi: ')
method, body = args[args.index('-X') + 1], json.loads(args[args.index('--data-raw') + 1])
path = args[-1].removeprefix('http://127.0.0.1:7777/pinapp/v1/').split('/')
if path[0].startswith('application-servers'):
    servers = s.setdefault('as', {})
    if method == 'POST':
        assert body['asId'] == caller
        if caller != 'verify-as' and BREAK != 'any-server':
            answer(403, {'cause': 'AS_NOT_ALLOWED'})
        servers[body['serviceId']] = body
        answer(201, {'registrationId': new('as')})
    if BREAK != 'any-discovery' and caller not in [p['owner'] for p in pins.values()]:
        answer(403, {'cause': 'PEMC_REQUIRES_OWNER'})
    found = [a for i, a in servers.items()
             if (path[0].endswith('?service-id=' + i) or BREAK == 'any-service')
             and (now < a['expirationTime'] or BREAK == 'stays-registered')]
    answer(*(200, {'applicationServers': found}) if found else (404, {'cause': 'AS_NOT_FOUND'}))
if path[0].endswith('-subscriptions'):
    assert caller == body['asId'] == 'verify-as' and body['notificationUri'] == 'http://127.0.0.1:7780/as'
    event = path[0].removesuffix('-subscriptions').replace('-', '_').upper()
    assert body['subscribedEvent'] == event and body['pinId'] in pins
    pins[body['pinId']]['subscribed'] = event
    answer(201, {'subscriptionId': 'sub'})
if path == ['pins']:
    assert body['ueId'] == caller
    i = new('pin')
    shared = [g for p in pins.values() if p['owner'] == caller
              for g, e in p['e'].items() if e['type'] == 'GATEWAY']
    pins[i] = {'owner': caller, 'allowed': body.get('allowedUeIds', []), 'active': True, 'e': {},
               'valid': body.get('validityDuration'), 'expirationTime': now + 86400,
               'primaryPemcId': None, 'defaultPegcId': shared[0] if shared else None}
    answer(201, {'pinId': i})
if path[1] not in pins:
    answer(404, {'cause': 'PIN_NOT_FOUND'})
p = pins[path[1]]
if path[2:] == ['configuration']:
    if caller != p['owner'] and BREAK != 'takes-role':
        answer(403, {'cause': 'PEMC_REQUIRES_OWNER'})
    assert p['e'][body['requesterPineId']]['host'] == caller
    assert body['authorizationType'] == 'PEMC_ROLE_CHANGE'
    assert body['predecessorPineId'] == p['primaryPemcId'] or BREAK
    to = body['successorPineId']
    if 'PEMC' not in p['e'][to]['can'] and BREAK != 'any-successor':
        answer(409, {'cause': 'NO_SUCCESSOR'})
    if BREAK != 'keeps-role':
        p['primaryPemcId'], p['e'][to]['type'], p['e'][to]['seen'] = to, 'MANAGEMENT', now
    answer(200, {'successorPineId': to})
def client(i):
    return 'pinc-' + i
if path[2:] == ['service-switch']:
    phone = next(i for i in p['e'] if client(i) == body['pinClientId'])
    assert p['e'][phone]['host'] == caller and p['subscribed'] == 'SERVICE_SWITCH'
    pemc = p['e'][p['primaryPemcId']]
    assert pemc['available'] and pemc['notificationUri'] == 'http://127.0.0.1:7780/pemc'
    able = [i for i, e in p['e'].items() if body['applicationClientId'] in e['can'] and i != phone]
    about = {'pinId': path[1], 'applicationSessionId': body['applicationSessionId'],
             'targetPinClientId': client(phone if BREAK == 'same-phone' else able[0])}
    if BREAK != 'unasked':
        tell(requestType='SERVICE_SWITCH_CONFIGURE', **about)
    refused = body['applicationSessionId'] == 'refused'
    if not refused or BREAK == 'always':
        tell(event='SERVICE_SWITCH', **about)
    if refused:
        answer(409, {'cause': 'SWITCH_REFUSED'})
    answer(200, {'targetPinClientId': client(able[0])})
if path[2:] == ['service-continuity']:
    assert p['e'][body['requesterPineId']]['host'] == caller and p['subscribed'] == 'SERVICE_CONTINUITY'
    assert body['sourcePegcId'] == p['defaultPegcId'] and body['applicationServerId'] == 'verify-as'
    if BREAK != 'keeps-way':
        p['e'][body['pineId']]['given'] = body['targetPegcId']
    if BREAK != 'untold':
        tell(event='SERVICE_CONTINUITY', pinId=path[1], pegcId=body['targetPegcId'], pineIds=[body['pineId']])
    answer(200, {'pegcId': body['targetPegcId']})
if len(path) == 2:
    assert caller == p['owner']
    if method == 'PATCH':
        p['expirationTime'] = body.get('expirationTime', now + 86400)
        p['active'] = body.get('active', p['active'])
    answer(200, p)
if len(path) == 3:
    if caller != p['owner'] and caller not in p['allowed'] and BREAK != 'open':
        answer(403, {'cause': 'ELEMENT_NOT_ALLOWED'})
    if not p['active']:
        answer(409, {'cause': 'PIN_NOT_ACTIVE'})
    i = new('pe')
    p['e'][i] = {'type': body['elementType'], 'seen': now, 'available': True, 'host': caller,
                 'can': body['capabilities'], 'pineAddress': body['pineAddress'], 'port': body['port'],
                 'notificationUri': body.get('notificationUri'), 'services': {}}
    settle()
    answer(201, {'elementId': i, 'pinClientId': client(i)})
e = p['e'][path[3]]
if method == 'DELETE':
    del p['e'][path[3]]
    settle()
    answer(204)
if method == 'PATCH':
    if caller not in (p['owner'], e['host']) and BREAK != 'any-update':
        answer(403, {'cause': 'PEMC_REQUIRES_OWNER'})
    if BREAK == 'new-element':
        e = p['e'][new('pe')] = p['e'].pop(path[3]) | {'seen': now}
        p['e'][path[3]] = e | {'type': 'ELEMENT'}
        p['defaultPegcId'] = list(p['e'])[-2]
    p['e'][path[3]].update(body)
    answer(200, e)
if path[4:] == ['heartbeat']:
    e['seen'] = now
    answer(200, {})
def services():
    return [{'serviceId': i} for i, end in e['services'].items() if end is None or now < end or BREAK == 'forever']
if path[4:5] == ['services']:
    if caller != p['owner'] and BREAK != 'own-service':
        answer(403, {'cause': 'PEMC_REQUIRES_OWNER'})
    for service in body['services']:
        if len(path) == 5:
            lasts = service.get('validityDuration')
            e['services'][service['serviceId']] = lasts and now + lasts
        elif BREAK != 'kept':
            del e['services'][service['serviceId']]
    answer(200, {'services': services()})
if path[4:] == ['availability']:
    e['available'] = body['available']
    answer(200, {})
given = e.get('given')
way = given if given and (p['e'][given]['available'] or BREAK == 'gone-way') else p['defaultPegcId']
answer(200, {**e, 'services': services(), 'gatewayId': way})
STUB
# The stub's clock goes on instead.
printf '#!/bin/sh\necho "$1" >>"${STUB_STATE}.slept"\n' >"${T}/bin/sleep"
chmod +x "${T}/bin/kubectl" "${T}/bin/sleep"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" VERIFY_RUN=1 STUB_STATE="${T}/$1/state" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_CASE="$2" \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 10 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
for c in join gateway silent expiry handover update server switch gateways services; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout all rollout && nok "a PIN server that does not start" || ok "a PIN server that does not start fails the run"
while read -r fault cases; do
  run "bad-${fault}" all "${fault}" && { nok "${fault} fails the run"; continue; }
  [[ "$(sed -n 's/^FAIL \([a-z]*\):.*/\1/p' "${T}/bad-${fault}/log" | xargs)" == "${cases}" ]] \
    && ok "${fault} fails ${cases}" || { nok "${fault} fails ${cases}"; cat "${T}/bad-${fault}/log"; }
done <<'FAULTS'
open join
keeps-gateway gateway
reaps-all silent gateways
no-takeover silent
deletes-valid expiry
never-expires expiry
takes-role handover
any-successor handover
keeps-role handover
any-update update
new-element update
any-server server
any-service server
any-discovery server
stays-registered server
unasked switch
always switch
same-phone switch
keeps-way gateways
untold gateways
gone-way gateways
forever services
kept services
own-service services
FAULTS

perl "${here}/peer.pl" 0 >"${T}/peer.log" &
peer=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do port="$(sed -n 's/^the peer listens on //p' "${T}/peer.log")"; [[ -z "${port}" ]] || break; sleep 1; done
said=""
for session in film refused; do
  said+="$(curl -s --http2-prior-knowledge --max-time 10 -w ' %{http_code};' -d "{\"applicationSessionId\":\"${session}\"}" "http://127.0.0.1:${port:-1}/pemc")"
done
kill "${peer}"; wait "${peer}" 2>/dev/null
[[ "${said}" == '{"response":"ACCEPT"} 200;{"response":"REJECT"} 200;' \
  && "$(grep -c '^got {"applicationSessionId":"[a-z]*"}$' "${T}/peer.log")" == 2 ]] \
  && ok "peer.pl" || { nok "peer.pl: ${said}"; cat "${T}/peer.log"; }

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'pin')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
assert [c['name'] for c in pod['containers']] == ['pin', 'peer']
for c in pod['containers']:
    assert c['image'].startswith('nextgcore-rust/pin')
    assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert list(get('ConfigMap', 'verify-pin-peer')['data']) == ['peer.pl']
assert [v['secret']['secretName'] for v in pod['volumes'] if 'secret' in v] == ['nf-tls-pin']
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
