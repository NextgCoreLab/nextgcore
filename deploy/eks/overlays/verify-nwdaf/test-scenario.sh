#!/usr/bin/env bash
# Self-tests of verify-nwdaf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl whose NWDAF answers as nwdafd does. It passes,
#      each case can be run alone, and each fault fails its case;
#   2. the render: the NWDAF has no Service and no privilege, and its own certificate.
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
"""kubectl of the self-test. STUB_BREAK: rollout, or how the NWDAF is wrong: changes (only a
change of the load counts), confident (statistics have a confidence), cpu (the load is also
the CPU usage), mean (no prediction, so no confidence), oracle (predicts any period), silent
(drops the threshold without notice), lenient (takes a subscription without a threshold),
forgetful (has no evtReq in its answer),
mixed (takes a period over the present), terse (does not show the filters),
later (has no report in its answer), last (has the last status only), blind (never has data),
open (gives a location without a consent), strict (never gives one), deaf (is not told that a
consent is taken back), hoarder (keeps the history then), no-database."""
import json, os, sys
STATE, BREAK = os.environ['STUB_STATE'], os.environ['STUB_BREAK']
asked = int(open(STATE).read()) if os.path.exists(STATE) else 0
open(STATE, 'w').write(str(asked + 1))
# The first UE: its consent, and whether the NWDAF has a location of it.
UE = STATE + '-ue'
consent, located = json.load(open(UE)) if os.path.exists(UE) else (False, False)
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
if args[:2] == ['rollout', 'status']:
    sys.exit(BREAK == 'rollout')
if args[0] == 'logs':
    sys.exit()
if args == ['get', 'pod', '-l', 'app.kubernetes.io/name=mongodb', '-o', 'jsonpath={.items[0].metadata.name}']:
    print('mongodb-1', end='')
    sys.exit()
if args == ['rollout', 'restart', 'deployment/ue']:
    json.dump([consent, located or consent], open(UE, 'w'))
    sys.exit()
if args[:-1] == 'exec mongodb-1 -- mongosh --quiet nextgcore --eval'.split():
    assert "updateOne({imsi: '999700000000001'}, {$" in args[-1], args
    if BREAK == 'no-database':
        sys.exit('MongoServerError')
    given = "ANALYTICS: 'CONSENT_GIVEN'" in args[-1]
    if BREAK == 'deaf' and located:
        given = True
    json.dump([given, located and (given or BREAK == 'hoarder')], open(UE, 'w'))
    print('matched 1')
    sys.exit()
assert args[:6] == ['exec', 'deploy/nwdaf', '-c', 'nwdaf', '--', 'curl'], args
def answer(status, body=None):
    print(json.dumps(body) if body else '')
    print(status)
    sys.exit()
if 'PATCH' in args:
    assert args[-1] == 'https://nrf:7777/nnrf-nfm/v1/nf-instances/6b1d7e3c-0000-4000-8000-00000000fdaf'
    assert json.loads(args[args.index('--data-raw') + 1])[0]['value'] == 'UNDISCOVERABLE'
    sys.exit()
url = next(a for a in args if a.startswith('http://127.0.0.1:7777/'))
if '/nnwdaf-eventssubscription/' in url:
    if 'DELETE' in args:
        assert url.endswith('/subscriptions/sub-1'), url
        answer(204)
    sub = json.loads(args[args.index('--data-raw') + 1])
    (event,) = sub['eventSubscriptions']
    extra = event.get('extraReportReq', {})
    if 'endTs' in extra and BREAK != 'mixed':
        answer(400, {'status': 400, 'cause': 'BOTH_STAT_PRED_NOT_ALLOWED'})
    if 'offsetPeriod' in extra:
        shown = {'event': 'NF_LOAD'} if BREAK == 'terse' else event
        answer(201, {'subscriptionId': 'sub-1', 'eventSubscriptions': [shown]})
    if sub.get('evtReq', {}).get('immRep'):
        report = {'event': 'NF_LOAD', 'nfLoadLevelInfos': [{'nfLoadLevelAverage': 1}]}
        answer(201, {'subscriptionId': 'sub-1', **({} if BREAK == 'later' else {'eventNotifications': [report]})})
    if 'evtReq' in sub:
        if not sub['evtReq'] and BREAK != 'lenient':
            answer(400, {'status': 400, 'cause': 'MANDATORY_IE_MISSING'})
        kept = {} if BREAK == 'forgetful' else {'evtReq': sub['evtReq']}
        answer(201, {'subscriptionId': 'sub-1', **kept})
    assert event['nfLoadLvlThds'] == [{'nfCpuUsage': 50}]
    failed = {} if BREAK == 'silent' else {'failEventReports': [{'event': 'NF_LOAD', 'failureCode': 'UNAVAILABLE_DATA'}]}
    answer(201, {'subscriptionId': 'sub-1', **failed})
query = dict(a.split('=', 1) for a in args if a.startswith(('event-', 'ana-req')))
if query['event-id'] == 'UE_MOBILITY':
    assert '{"supis":["imsi-999700000000001"]}' in [a.removeprefix('tgt-ue=') for a in args], args
    if BREAK == 'strict' or not consent and BREAK != 'open':
        answer(403, {'status': 403, 'cause': 'USER_CONSENT_NOT_GRANTED'})
    if not located:
        answer(204)
    cell = {'nrLocation': {'ncgi': {'nrCellId': '000000010'}}}
    answer(200, {'ueMobs': [{'locInfos': [{'loc': cell}]}]})
if 'nfInstanceIds' in query['event-filter']:
    if BREAK == 'blind':
        answer(204)
    shares = {'statusUndiscoverable': 100} if BREAK == 'last' else {'statusRegistered': 97, 'statusUndiscoverable': 3}
    answer(200, {'nfLoadLevelInfos': [{'nfStatus': shares}]})
assert query['event-id'] == 'NF_LOAD' and json.loads(query['event-filter']) == {'nfTypes': ['AMF']}
offset = json.loads(query['ana-req'])['offsetPeriod']
if BREAK == 'blind' or asked < 3 or (offset > 3600 and BREAK != 'oracle'):
    answer(500 if offset < 0 else 204)
if offset < 0 and BREAK == 'changes':
    answer(500, {'cause': 'UNAVAILABLE_DATA'})
info = {'nfType': 'AMF', 'nfInstanceId': 'a', 'nfLoadLevelAverage': 1}
if BREAK == 'cpu':
    info['nfCpuUsage'] = 1
if BREAK == 'confident' or (offset > 0 and BREAK != 'mean'):
    info['confidence'] = 100
answer(200, {'nfLoadLevelInfos': [info]})
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_STATE="${T}/$1/state" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_CASE="$2" \
    OUT="${T}/$1" POLL_SECONDS=0 SETTLE_SECONDS=0 WAIT_SECONDS=1 "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 8 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
for c in statistics prediction thresholds reporting scope immediate status consent; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout all rollout && nok "an NWDAF that does not start" || ok "an NWDAF that does not start fails the run"
while read -r fault cases; do
  run "bad-${fault}" all "${fault}" && { nok "${fault} fails the run"; continue; }
  [[ "$(sed -n 's/^FAIL \([a-z]*\):.*/\1/p' "${T}/bad-${fault}/log" | xargs)" == "${cases}" ]] \
    && ok "${fault} fails ${cases}" || { nok "${fault} fails ${cases}"; cat "${T}/bad-${fault}/log"; }
done <<'FAULTS'
changes statistics
confident statistics
cpu statistics prediction
mean prediction
oracle prediction
silent thresholds
lenient reporting
forgetful reporting
mixed scope
terse scope
later immediate
last status
blind statistics prediction status
open consent
strict consent
deaf consent
hoarder consent
no-database consent
FAULTS

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
d = next(d for d in docs if d['kind'] == 'Deployment' and d['metadata']['name'] == 'nwdaf')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
(c,) = pod['containers']
assert c['image'].startswith('nextgcore-rust/nwdaf')
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert [v.get('secret', {}).get('secretName') for v in pod['volumes']] == ['nf-tls-nwdaf', None]
config = next(d for d in docs if d['kind'] == 'ConfigMap' and d['metadata']['name'] == 'nwdaf-config')
config = yaml.safe_load(config['data']['nwdaf.yaml'])['nwdaf']
assert config == {'amf_mobility': {'enabled': True}, 'user_consent': {'required': True}}, config
assert '/etc/nextgcore/nwdaf.yaml' in c['args']
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
