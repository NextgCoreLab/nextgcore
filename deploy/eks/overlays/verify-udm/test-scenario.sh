#!/usr/bin/env bash
# Self-tests of verify-udm, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl. It passes, one case can be run alone, and each case
#      fails, alone, on every answer that is not the one it needs, those before the fix among
#      them. In `report` the consumer is the real one, and curl sends what a UDM would;
#   2. the render: the Deployments that scenario.sh uses, and no toggles.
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

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
for nf in 'udm', 'udr', 'pcf', 'ue':
    (d,) = [d for d in docs if d['kind'] == 'Deployment' and d['metadata']['name'] == nf]
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 1
    assert d['spec']['template']['metadata']['labels']['app.kubernetes.io/name'] == nf
    assert [c['name'] for c in d['spec']['template']['spec']['containers']] == [nf]
(d,) = [d for d in docs if d['kind'] == 'StatefulSet' and d['metadata']['name'] == 'mongodb']
assert d['spec']['template']['metadata']['labels']['app.kubernetes.io/name'] == 'mongodb'
# What the stub gives scenario.sh is what the cluster has.
for name, key in ('nextgcore-configs', 'udm.yaml'), ('nextgsim-configs', 'ue.yaml'):
    (d,) = [d for d in docs if d['kind'] == 'ConfigMap' and d['metadata']['name'] == name]
    open(sys.argv[1].replace('render.yaml', key), 'w').write(d['data'][key])
PY

mkdir "${T}/bin"
# Each call is 10 s later than the one before, so that a wait that fails ends at once.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env python3
import json, os, subprocess, sys
STUB, FAULT = os.environ['STUB'], os.environ['FAULT']
assert sys.argv[1:3] == ['-n', 'nextg-demo'], sys.argv
args = sys.argv[3:]
down = os.path.join(STUB, 'udr-down')
line = ' '.join(args)
if line == 'scale deployment/udr --replicas=0':
    open(down, 'w').close(); sys.exit()
if line == 'scale deployment/udr --replicas=1':
    if FAULT != 'udr-stays-down': os.remove(down)
    sys.exit()
# The configuration that the first UE and the UDM run with, since their last restart.
FILES = os.path.dirname(os.path.dirname(STUB))
def config(key, running=False):
    path = os.path.join(STUB, key + ('.running' if running else ''))
    return open(path if os.path.exists(path) else os.path.join(FILES, key)).read()
def registered():
    ue, udm = config('ue.yaml', True), config('udm.yaml', True)
    return 'protection_scheme: 1' not in ue or 'key: "c53c2220' in udm and FAULT != 'barred'
if args[:2] == ['get', 'configmap']:
    print(config(args[4].split('.data.')[1].replace('\\', '').rstrip('}')) if FAULT != 'no-key' else '', end=''); sys.exit()
if args[:2] == ['patch', 'configmap']:
    for key, text in json.loads(args[-1])['data'].items(): open(os.path.join(STUB, key), 'w').write(text)
    sys.exit()
if line in ('rollout restart deployment/udm', 'rollout restart deployment/ue'):
    nf = args[-1].split('/')[1]
    open(os.path.join(STUB, nf + '.yaml.running'), 'w').write(config(nf + '.yaml')); sys.exit()
if line.startswith('get pods -l app.kubernetes.io/name=ue -o jsonpath='):
    print('ue-1', int(FAULT == 'restarted' and 'c53c' in config('udm.yaml', True)), end=''); sys.exit()
if line == 'exec deploy/ue -c ue -- nr-cli --dump':
    print('ue-999700000000001'); sys.exit()
if line == 'exec deploy/ue -c ue -- nr-cli ue-999700000000001 --exec status':
    print('rm-state: RM-' + ('' if registered() or FAULT == 'accepted' else 'DE') + 'REGISTERED'); sys.exit()
if line == 'logs deploy/ue -c ue':
    if FAULT != 'accepted':
        print('2026-12-25T10:00:00Z  WARN nextgsim_ue::nas::mm::orchestrator: Registration Reject: cause X (#%d)' % (7 if FAULT == 'barred' else 90))
    sys.exit()
if line.startswith('rollout status deployment/'):
    sys.exit('deployment/udr ' in line and os.path.exists(down) or FAULT == 'not-ready')
if line == 'get pods -l app.kubernetes.io/name=udr -o name':
    if not os.path.exists(down): print('pod/udr-1')
    sys.exit()
if args[0] == 'logs':
    sys.exit()
# The subscriber of the first UE, and the SDM subscriptions: ID -> what is monitored.
kept = os.path.join(STUB, 'kept.json')
state = json.load(open(kept)) if os.path.exists(kept) else {'ambr': 1, 'consent': {}, 'subs': {}, 'made': 0}
def keep(): json.dump(state, open(kept, 'w'))
def tell(data): # one that is notified is gone
    if FAULT != 'silent-udm': state['subs'] = {i: d for i, d in state['subs'].items() if d != data and FAULT != 'tells-all'}
if line == "get pod -l app.kubernetes.io/name=mongodb -o jsonpath={.items[0].metadata.name}":
    print('mongodb-1', end=''); sys.exit()
if line.startswith('exec mongodb-1 -- mongosh --quiet nextgcore --eval '):
    script = args[-1]
    assert "who = {imsi: '999700000000001'}" in script, script
    if FAULT == 'no-database': print('MongoServerError'); sys.exit()
    if '.security.sqn' in script:
        taken = os.path.join(STUB, 'vectors')
        print('steps', 100 + (os.path.getsize(taken) if os.path.exists(taken) else 0)); sys.exit()
    if 'cag_infos' in script:
        assert "{$set: {cag_infos: {'999-70': {allowedCagList: ['0000000A']}}}}" in script or '{$unset: {cag_infos: 1}}' in script, script
        state['cag'] = '$set' in script
    elif '$inc' in script:
        assert "{$inc: {'slice.0.session.0.ambr.downlink.value': " in script, script
        state['ambr'] += -1 if ': -1}' in script else 1
        tell('sm-data?dnn=internet')
    elif '$set' in script:
        state['consent'] = {'ANALYTICS': 'CONSENT_NOT_GIVEN' if 'NOT_GIVEN' in script else 'CONSENT_GIVEN'}
        tell('uc-data?uc-purpose=ANALYTICS')
    else:
        assert '{$unset: {user_consent: 1}}' in script, script
        state['consent'] = {}
    keep(); print('changed 1'); sys.exit()
if args == 'exec -i deploy/pcf -c pcf -- perl - 180'.split():
    if FAULT == 'no-consumer': sys.exit('no listener: x')
    os.execvp('perl', ['perl', '-', '180'])
def report(key, event, **member): # to the consumer of the case `report`
    sub = state.get('ee')
    if not sub or FAULT == 'silent-ee': return
    (key, _), = [(k, v) for k, v in sub['monitoringConfigurations'].items() if v['eventType'] == event]
    item = {'referenceId': key if FAULT in ('old-body', 'text-key') else int(key), 'eventType': event, 'timeStamp': '2027-01-01T00:00:00Z', **member}
    if FAULT == 'no-time': del item['timeStamp']
    if FAULT == 'sms-in-report' and 'reachabilityForSmsReport' in item: item['report'] = item.pop('reachabilityForSmsReport')
    if FAULT in ('old-body', 'no-status') and 'pdnConnStat' in item.get('report', {}): item['report'] = {'supi': supi}
    if FAULT == 'one-status' and 'report' in item: item['report'] = {'pdnConnStat': 'ESTABLISHED'}
    body = {'reportList': [item]} if FAULT in ('old-body', 'object') else [item]
    send(sub, body)
def send(sub, body):
    out = subprocess.run(['curl', '-s', '--http2-prior-knowledge', '--max-time', '10', '-o', os.devnull, '-w', '%{http_code}',
                          '-H', 'content-type: application/json', '-d', json.dumps(body), sub['callbackReference']], capture_output=True, text=True).stdout
    assert out == '204', out
head = 'exec deploy/pcf -c pcf -- curl -s --http2-prior-knowledge --max-time 40 -w'.split() + ['\\n%{http_code}']
assert args[:len(head)] == head, args
args = args[len(head):]
path = args[-1].removeprefix('http://udm:7777')
def answer(status, body=None):
    print(json.dumps(body) if body is not None else '', status, sep='\n', end=''); sys.exit()
supi = 'imsi-999700000000001'
if path == f'/nudm-sdm/v2/{supi}/ue-context-in-amf-data':
    if FAULT == 'no-ue' or os.path.exists(down):
        answer({'no-ue': 404, 'outage-404': 404, 'outage-503': 503}.get(FAULT, 504), {'cause': 'x'})
    amf = {'amfInstanceId': 'amf-1', 'guami': {}, 'accessType': '3GPP_ACCESS'}
    if FAULT == 'raw': answer(200, {'amfInstanceId': 'amf-1', 'guami': {}, 'deregCallbackUri': 'http://amf/x'})
    if FAULT == 'extra': amf['deregCallbackUri'] = 'http://amf/x'
    answer(200, {'amfInfo': [amf]})
if path == f'/nudm-sdm/v2/{supi}/id-translation-result':
    answer(200, {'supi': supi} if FAULT == 'no-gpsi' else {'supi': supi, 'gpsi': 'msisdn-49'})
if path.startswith(f'/nudm-sdm/v2/{supi}/sm-data'):
    if path.endswith('?dnn=verify-other') and FAULT != 'all-sm-data': answer(404)
    answer(200, [] if FAULT == 'no-sm-data' else [{'singleNssai': {'sst': 1}, 'dnnConfigurations': {'internet': {}}}])
if path == f'/nudm-sdm/v2/{supi}/uc-data?uc-purpose=ANALYTICS':
    if not state['consent'] or FAULT == 'no-uc-data': answer(404, {'cause': 'DATA_NOT_FOUND'})
    answer(200, {'userConsentPerPurposeList': {'ANALYTICS': 'CONSENT_GIVEN'} if FAULT == 'keeps-consent' else state['consent']})
if path.startswith(f'/nudm-sdm/v2/{supi}/sdm-subscriptions'):
    if args[1] == 'POST':
        body = json.loads(args[args.index('-d') + 1])
        (uri,) = body['monitoredResourceUris']
        assert body['callbackReference'].startswith('http://pcf:7777/verify/') and body['nfInstanceId'], body
        if FAULT == 'no-watch': answer(501, {'cause': 'x'})
        state['made'] += 1
        state['subs'][f"w-{state['made']}"] = uri.removeprefix(f'/nudm-sdm/v2/{supi}/')
        keep(); answer(201, {'subscriptionId': f"w-{state['made']}"})
    held = path.split('/')[5] in state['subs']
    if args[1] == 'DELETE': state['subs'].pop(path.split('/')[5], None); keep()
    else: assert args[1] == 'PATCH' and args[-2] == '{}', args
    answer(204 if held else 404)
parts = path.split('/')
if parts[1:3] == ['nudm-uecm', 'v1'] and parts[4:] == ['registrations', 'amf-3gpp-access']:
    assert args[:2] == ['-X', 'PATCH'], args
    body = json.loads(args[args.index('-d') + 1])
    assert body.pop('purgeFlag') is True, body
    if FAULT == 'purges': answer(204)
    if not body: answer(400, {'cause': 'MANDATORY_IE_MISSING'})
    assert body == {'guami': {'plmnId': {'mcc': '999', 'mnc': '70'}, 'amfId': 'fffffe'}}, body
    answer(403, {'cause': 'INVALID_GUAMI'})
if parts[4:] == ['security-information', 'generate-auth-data']:
    assert parts[1:4] == ['nudm-ueau', 'v1', supi] and args[:2] == ['-X', 'POST'], args
    body = json.loads(args[args.index('-d') + 1])
    network, plmn = body.pop('servingNetworkName'), '5G:mnc070.mcc999.3gppnetwork.org'
    assert network in (plmn, '5G:NSWO') and body.pop('ausfInstanceId'), body
    rejected = {'cause': 'AUTHENTICATION_REJECTED'}
    if FAULT != 'ignores-access':
        if network != ('5G:NSWO' if body.get('nswoInd') else plmn): answer(403, {'cause': 'SERVING_NETWORK_NOT_AUTHORIZED'})
        if body.get('nswoInd') and FAULT != 'allows-nswo': answer(403, rejected)
        if body.get('disasterRoamingInd'): answer(403, rejected)
        if 'cellCagInfo' in body and not (state.get('cag') and body['cellCagInfo'] == ['0000000A'] and FAULT != 'no-cag'): answer(403, rejected)
    if FAULT != 'same-sqn' or not os.path.exists(os.path.join(STUB, 'vectors')):
        open(os.path.join(STUB, 'vectors'), 'a').write('x')
    answer(200, {'authenticationVector': {'kausf': 'a key'}})
if parts[1] == 'nudm-uecm' and parts[5] in ('smf-registrations', 'smsf-non-3gpp-access') and parts[-1] != '15':
    made = args[1] == 'PUT'
    assert args[0] == '-X' and args[1] in ('PUT', 'DELETE') and parts[3] == supi, args
    if parts[5] == 'smf-registrations':
        assert parts[6:] == ['14'] and (not made or json.loads(args[5])['pduSessionId'] == 14), args
        report('1', 'PDN_CONNECTIVITY_STATUS', report={'pdnConnStat': 'ESTABLISHED' if made else 'RELEASED'})
    else:
        assert not made or json.loads(args[5])['smsfInstanceId'], args
        if made: report('2', 'UE_REACHABILITY_FOR_SMS', reachabilityForSmsReport={'smsfAccessType': 'NON_3GPP_ACCESS'})
    answer(201 if made else 204)
if parts[1] == 'nudm-uecm':
    assert path == f'/nudm-uecm/v1/{supi}/registrations/smf-registrations/15' and args[:2] == ['--max-time', '3'], args
    if FAULT == 'waits': answer('000')
    answer({'PUT': 201, 'DELETE': 204}[args[3]])
if parts[1] == 'nudm-ueau':
    assert parts[3:5] == [supi, 'auth-events'] and args[:3] == ['-D', '-', '-X'], args
    held = os.path.join(STUB, 'auth-')
    network = json.loads(args[args.index('-d') + 1])['servingNetworkName'][6:9]
    if args[3] == 'POST':
        open(held + network, 'w').close()
        print('HTTP/2 201 \r' + ('' if FAULT == 'no-id' else f'\nlocation: http://udm:7777{path}/id-{network}\r'))
        answer(201, {})
    print('HTTP/2 \r')
    if FAULT != 'any-id' and parts[5] != 'id-' + network or not os.path.exists(held + network): answer(404)
    for gone in ('997', '998') if FAULT == 'all-networks' else (network,):
        if os.path.exists(held + gone): os.remove(held + gone)
    answer(204)
assert parts[1:3] == ['nudm-ee', 'v1'] and parts[4] == 'ee-subscriptions', path
if args[:2] == ['-X', 'DELETE']:
    assert parts[5] == 'sub-1'; state.pop('ee', None); keep(); answer(204)
assert args[:4] == ['-X', 'POST', '-H', 'content-type: application/json'] and args[4] == '-d'
sub = json.loads(args[5])
configs = sub['monitoringConfigurations']
ue = parts[3]
if FAULT != 'any-ue':
    if ue == 'msisdn-999999999999999': answer(404, {'cause': 'USER_NOT_FOUND'})
    if ue.startswith('extgroupid-') and FAULT != 'group': answer(501, {'cause': 'NOT_SUPPORTED'})
    if ue == 'msisdn-49' and FAULT == 'gpsi-refused': answer(404, {'cause': 'USER_NOT_FOUND'})
failed = {k: v for k, v in configs.items() if v['eventType'] == 'ROAMING_STATUS'}
if FAULT == 'any-event': failed = {}
if failed and (failed == configs or FAULT == 'mixed-refused'):
    answer(501, {'cause': 'UNSUPPORTED_MONITORING_EVENT_TYPE'})
sub['monitoringConfigurations'] = {k: v for k, v in configs.items() if k not in failed}
sub['subscriptionId'] = 'sub-1'
made = {'eeSubscription': sub}
if configs.keys() == {'1', '2'}:
    if FAULT == 'no-ee': answer(403, {'cause': 'x'})
    state['ee'] = sub; keep()
    # The AMF tells at once that the UE can be reached, in its own form.
    send(sub, {'notifyCorrelationId': '1', 'reportList': [{'type': 'REACHABILITY_REPORT', 'reachability': 'REACHABLE'}]})
if failed and FAULT != 'not-named': made['failedMonitoringConfigs'] = failed
answer(201, made)
STUB
printf '#!/bin/sh\necho 127.0.0.1 ::1\n' >"${T}/bin/hostname" # of the pod
chmod +x "${T}/bin/date" "${T}/bin/kubectl" "${T}/bin/hostname"

run() { # NAME CASE [FAULT]
  mkdir -p "${T}/$1/stub"
  echo 1000 >"${T}/$1/stub/clock"
  PATH="${T}/bin:${PATH}" STUB="${T}/$1/stub" FAULT="${3:-}" NAMESPACE=nextg-demo VERIFY_CASE="$2" VERIFY_POLL=0 VERIFY_SETTLE=0 \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
fails() { # FAULT CASES TEXT: with FAULT, CASES fail and no other; TEXT is what was seen
  if run "fault-$1" all "$1"; then nok "$1: the run passed"; cat "${T}/fault-$1/log"; return; fi
  if [[ "$(sed -nE 's/^FAIL ([a-z]+): .*/\1/p' "${T}/fault-$1/log" | xargs)" == "$2" ]] \
    && grep -qF -- "$3" "${T}/fault-$1/log"; then ok "$1: fails${2:+ $2}"; else nok "$1"; cat "${T}/fault-$1/log"; fi
}
run good all && grep -qxF '[scenario] PASS: 13 case(s)' "${T}/good/log" && ok "every case passes" || { nok "every case passes"; cat "${T}/good/log"; }
sed 's/^/# /' "${T}/good/log"
[[ ! -e "${T}/good/stub/udr-down" ]] && ok "the UDR runs again" || nok "the UDR runs again"
for f in udm.yaml ue.yaml; do
  cmp "${T}/${f}" "${T}/good/stub/${f}.running" && ok "${f} is back" || nok "${f} is back"
done
python3 - "${T}" <<'PY' && ok "what the UDM and the first UE are given" || nok "what the UDM and the first UE are given"
import sys, yaml
load = lambda f: yaml.safe_load(open(sys.argv[1] + '/' + f))
was, ue = load('ue.yaml'), load('good/scenario/ue-profile-a.yaml')
key = bytes(ue.pop('home_network_public_key'))
assert key.hex() == '5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650'
assert (ue.pop('protection_scheme'), ue.pop('home_network_public_key_id')) == (1, 1)
assert ue == {k: v for k, v in was.items() if k in ue} and len(was) == len(ue) + 3
was, wrong, right = (load(f) for f in ('udm.yaml', 'good/scenario/udm-wrong.yaml', 'good/scenario/udm-right.yaml'))
keys = [d['udm']['hnet'][0].pop('key') for d in (wrong, right, was)]
assert all(len(bytes.fromhex(k)) == 32 for k in keys[:2]) and keys[0] != keys[1]
assert was == wrong == right and was['udm']['hnet'][0] == {'id': 1, 'scheme': 1}
PY
python3 - "${T}/good/stub/kept.json" <<'PY' && ok "the subscriber is as before" || nok "the subscriber is as before"
import json, sys
kept = json.load(open(sys.argv[1]))
assert (kept['ambr'], kept['consent'], kept['subs']) == (1, {}, {}), kept
assert kept['cag'] is False
PY
! grep -rq 'a key' "${T}/good/scenario" && ok "no key is kept" || nok "no key is kept"
for c in context events gpsi silent report auth access sqn purge smdata consent outage key; do
  run "alone-${c}" "${c}" && grep -qxF '[scenario] PASS: 1 case(s)' "${T}/alone-${c}/log" && ok "${c} alone" \
    || { nok "${c} alone"; cat "${T}/alone-${c}/log"; }
done
while IFS='|' read -r f c text; do fails "${f}" "${c}" "${text}"; done <<'FAULTS'
raw|context|context: none
extra|context|deregCallbackUri
any-event|events|unsupported=201 none mixed=201 failed=none
not-named|events|mixed=201 failed=none monitored=PDN_CONNECTIVITY_STATUS
mixed-refused|events|mixed=501
any-ue|gpsi|known=201 unknown=201 none group=201
group|gpsi|group=201
gpsi-refused|gpsi|known=404
no-gpsi|gpsi|the first UE has no GPSI
waits|silent|registered=000 deregistered=000
old-body|report|201,204,201,204: object "1" PDN_CONNECTIVITY_STATUS {"report": {"supi": "imsi-999700000000001"}}; object "1"
object|report|object 2 UE_REACHABILITY_FOR_SMS
text-key|report|list "1" PDN_CONNECTIVITY_STATUS {"report": {"pdnConnStat": "ESTABLISHED"}}
no-status|report|list 1 PDN_CONNECTIVITY_STATUS {"report": {"supi"
one-status|report|"ESTABLISHED"}}; list 1 PDN_CONNECTIVITY_STATUS {"report": {"pdnConnStat": "ESTABLISHED"}}
sms-in-report|report|list 2 UE_REACHABILITY_FOR_SMS {"report": {"smsfAccessType": "NON_3GPP_ACCESS"}}
no-time|report|"ESTABLISHED"}} no time
silent-ee|report|201,204,201,204: nothing
no-ee|report|no subscription
no-consumer|report|the consumer does not listen: no listener: x
no-id|auth|made=201,201 without an ID
any-id|auth|by the other ID=204
all-networks|auth|removed=204,404
ignores-access|access|not subscribed: 200; subscribed: 200; another CAG: 200; disaster: 200; NSWO: 200; NSWO in the PLMN: 200
allows-nswo|access|NSWO: 200; NSWO in the PLMN: 403 SERVING_NETWORK_NOT_AUTHORIZED
no-cag|access|subscribed: 403 AUTHENTICATION_REJECTED; another
same-sqn|sqn|10 vectors, 0 steps
purges|purge|no GUAMI: 204 none; another: 204 none; registration: 200
no-sm-data|smdata|the first UE has no sm-data
all-sm-data|smdata|not subscribed: 200
no-watch|smdata consent|no subscription
no-database|access sqn smdata consent|the database is not changed: MongoServerError
silent-udm|smdata consent|this DNN: not notified; another: not notified
tells-all|smdata consent|another purpose: notified
no-uc-data|consent|given: notified, 404
keeps-consent|consent|revoked: notified, 200 CONSENT_GIVEN
outage-404|outage|without a UDR: 404
outage-503|outage|without a UDR: 503
udr-stays-down|outage|the UDR did not start again
no-key|key|udm.yaml or ue.yaml has not the lines to change
barred|key|registered=no causes=7; right key: not registered
accepted|key|wrong key: registered=yes causes=;
restarted|key|right key: registered, started again
no-ue||the UDM has no AMF registration of the first UE
not-ready||the UDM is not ready
FAULTS
run nothing nothing && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
