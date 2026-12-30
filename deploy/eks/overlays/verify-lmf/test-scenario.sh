#!/usr/bin/env bash
# Self-tests of verify-lmf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl whose LMF answers as lmfd does. It passes, each
#      case can be run alone, and each fault fails its case;
#   2. the render: the LMF has no Service and no privilege, its own certificate, and the cell
#      that scenario.sh asks for.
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
"""kubectl of the self-test. STUB_BREAK: rollout, or how the LMF is wrong: no-cell-id (no
position without measurements), lenient (ASSURED does not count), pages (sends LPP whatever
the request says), leftover (a failed periodic request stays), takes-all (any transfer),
accepts (what it does not have). For `event`: stays-connected (the gNB does not release the UE),
no-deferred (the AMF refuses), silent (the UE reports nothing), goes-on (it reports after the
cancellation), untold (it does not hear of that). For `lpp`: no-lpp-bit (the UE says with RACS that
it has no LPP), mute (it does not answer), unregistered (it does not register without RACS),
no-config (its configuration is not there)."""
import json, os, sys
STATE, BREAK = os.environ['STUB_STATE'], os.environ['STUB_BREAK']
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
def there(name):
    return os.path.exists(f'{STATE}.{name}')
if args[0] == 'rollout':
    if args[1:] == ['restart', 'deployment/ue']:
        for name in ('answered', 'cancelled', 'idle'):
            if there(name):
                os.remove(f'{STATE}.{name}')
    sys.exit(BREAK == 'rollout')
CONFIG = os.path.dirname(STATE) + '/ue.yaml'
def racs(): # what the UE runs with
    text = open(CONFIG).read() if os.path.exists(CONFIG) else ''
    return 'racs_store_assigned_id: false' not in text
if args[:3] == ['get', 'configmap', 'nextgsim-configs']:
    assert args[3:] == ['-o', r'jsonpath={.data.ue\.yaml}'], args
    if BREAK != 'no-config':
        print(open(os.environ['STUB_UE']).read(), end='')
    sys.exit()
if args[:3] == ['patch', 'configmap', 'nextgsim-configs']:
    open(CONFIG, 'w').write(json.loads(args[-1])['data']['ue.yaml'])
    sys.exit()
if args[1:6] == ['deploy/ue', '-c', 'ue', '--', 'nr-cli']:
    if args[6:] == ['--dump']:
        print('ue-1')
    else:
        assert args[6:] == ['ue-1', '--exec', 'status'], args
        print('rm-state: RM-' + ('DEREGISTERED' if BREAK == 'unregistered' and not racs() else 'REGISTERED'))
    sys.exit()
def note(name, text=''):
    with open(f'{STATE}.{name}', 'a') as f:
        f.write(text)
CANCELLED = ' INFO nextgsim_ue: LCS: the network cancelled a location request'
if args[0] == 'logs':
    # The UE's log has a line of an earlier run. The LMF's has one more report at each look.
    if args[1] == 'deploy/ue':
        print(CANCELLED + ('\n' + CANCELLED if there('cancelled') and BREAK != 'untold' else ''))
        if there('answered'):
            print(' INFO nextgsim_ue::nas::lpp: LPP RequestCapabilities (E-CID asked for: true, NR E-CID: true); answering')
            print(' INFO nextgsim_ue::nas::lpp: LPP RequestLocationInformation NR E-CID (ss-rsrp=true ss-rsrq=true); '
                  'reporting PCI 1 ssb-ARFCN 632628 ss-rsrp=Some(76)')
    elif there('asked'):
        if BREAK != 'silent' and (BREAK == 'goes-on' or not there('cancelled')):
            note('reports', 'x')
        reference = open(f'{STATE}.asked').read()
        for _ in open(f'{STATE}.reports').read() if there('reports') else '':
            print(f' INFO lmfd: LDR [{reference}]: BEING_INSIDE_AREA_EVENT')
    sys.exit()
if args[1:6] == ['deploy/ue', '-c', 'ue', '--', 'sh']:
    print('nr-cli')
    sys.exit()
if args[1:3] == ['-i', 'deploy/gnb']:
    sys.exit(sys.stdin.read() != 'nr-cli\n')
if args[1:6] == ['deploy/gnb', '-c', 'gnb', '--', 'test']:
    sys.exit(1) # no nr-cli yet
if args[1:6] == ['deploy/gnb', '-c', 'gnb', '--', '/tmp/nr-cli']:
    if args[6:] == ['--dump']:
        print('gnb-1')
    elif args[6:] == ['gnb-1', '--exec', 'ue-list']:
        print('- ue_id: 7\n  amf_ngap_id: 1')
    else:
        assert args[6:] == ['gnb-1', '--exec', 'ue-release 7'], args
        if BREAK != 'stays-connected':
            note('idle')
    sys.exit()
if args[1:7] == ['deploy/amf', '-c', 'amf', '--', 'sh', '-c'] and args[8] == 'own-sbi':
    operation = args[9].removeprefix('namf-loc/v1/imsi-999700000000001/')
    b = json.loads(args[args.index('--data-raw') + 1])
    if operation == 'provide-loc-info':
        print('{"currentLoc":false} 200' if there('idle') else '{"currentLoc":true,"ratType":"NR"} 200', end='')
    elif operation == 'provide-pos-info' and b['lcsLocation'] == 'CURRENT_LOCATION':
        assert b == {'lcsClientType': 'VALUE_ADDED_SERVICES', 'lcsLocation': 'CURRENT_LOCATION'}
        if BREAK == 'mute': # the AMF answers with what it has
            print('{"ncgi":{"nrCellId":"000000010"}} 200', end='')
            sys.exit()
        if not (BREAK == 'no-lpp-bit' and racs()):
            note('answered')
        print('{"locationEstimate":{"shape":"POINT_UNCERTAINTY_CIRCLE","uncertainty":500.0},"positioningDataList":'
              '[{"method":"CELLID","mode":"CONVENTIONAL","usage":"SUCCESS_RESULTS_USED"}],"ncgi":{"nrCellId":"000000010"}} 200', end='')
    elif operation == 'provide-pos-info':
        assert b['lcsLocation'] == 'DEFERRED_LOCATION' and b['ldrType'] == 'BEING_INSIDE_AREA'
        info = b['areaEventInfo']
        assert info['areaDefinition'][0]['tai']['tac'] == '000001' and info['minimumInterval'] == 5
        if BREAK == 'no-deferred':
            print('{"cause":"UNSPECIFIED"} 403', end='')
        else:
            note('asked', b['ldrReference'])
            print(' 204', end='')
    else:
        assert operation == 'cancel-pos-info' and b['supi'] == 'imsi-999700000000001'
        assert not there('asked') or b['ldrReference'] == open(f'{STATE}.asked').read()
        note('cancelled')
        print(' 204', end='')
    sys.exit()
assert args[:6] == ['exec', 'deploy/lmf', '-c', 'lmf', '--', 'curl'], args
def answer(status, cause=None, body=None):
    print(json.dumps(body or ({'cause': cause} if cause else None)) if body or cause else '')
    print(status)
    sys.exit()
url = args[-1].removeprefix('http://127.0.0.1:7777/')
b = json.loads(args[args.index('--data-raw') + 1])
if url in ('nlmf-loc/v1/configure-up', 'nlmf-loc/v1/up-subscriptions',
           'nlmf-dataexposure/v1/subscriptions'):
    if BREAK == 'accepts':
        answer(201)
    if url.endswith('up-subscriptions'):
        answer(501, 'UNSUPPORTED_EVENT_TYPE')
    answer(501, body={'status': 501})
operation = url.removeprefix('nlmf-loc/v1/')
if operation == 'cancel-location':
    if os.path.exists(STATE):
        answer(204)
    answer(403, 'LOCATION_SESSION_UNKNOWN')
if operation == 'location-context-transfer':
    if BREAK == 'takes-all':
        answer(204)
    if b['ldrType'] != 'PERIODIC':
        answer(403, 'LOCATION_TRANSFER_NOT_SUPPORTED')
    assert 'periodicEventInfo' not in b
    answer(400, 'MANDATORY_IE_MISSING')
assert operation == 'determine-location', operation
if 'ldrType' in b:
    assert b['periodicEventInfo'] and b['hgmlcCallBackURI']
    if BREAK == 'leftover':
        open(STATE, 'w').close()
    answer(504, 'UNREACHABLE_USER')
unaware = b.get('ueUnawareInd', False)
assert unaware or b['ueLcsCap'] == {'lppSupport': False}
if BREAK == 'pages':
    answer(504, 'UNREACHABLE_USER')
if b['ncgi']['nrCellId'] != '000003085' or BREAK == 'no-cell-id':
    answer(403 if unaware else 500, 'PAGING_NOT_ALLOWED' if unaware else 'POSITIONING_FAILED')
if b.get('locationQoS', {}).get('lcsQosClass') == 'ASSURED' and BREAK != 'lenient':
    answer(500, 'POSITIONING_FAILED')
answer(200, body={'locationEstimate': {'shape': 'POINT_UNCERTAINTY_CIRCLE', 'uncertainty': 800.0},
                  'positioningDataList': [{'method': 'CELLID'}]})
STUB
# A clock that goes 10 s further at each look, so that nothing waits.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
[[ "$*" == +%s ]] || exit 1
printf x >>"${STUB_STATE}.clock"
echo $((1700000000 + 10 * $(wc -c <"${STUB_STATE}.clock")))
STUB
chmod +x "${T}/bin/kubectl" "${T}/bin/date"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_STATE="${T}/$1/state" STUB_BREAK="${3:-}" STUB_UE="${T}/ue.yaml" NAMESPACE=t VERIFY_POLL=0 VERIFY_CASE="$2" \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}" <<'PY' || nok "no ue.yaml in the render"
import sys, yaml
maps = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d and d['metadata']['name'] == 'nextgsim-configs']
open(sys.argv[1] + '/ue.yaml', 'w').write(maps[0]['data']['ue.yaml'])
PY
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 6 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
for c in cell periodic transfer refused event lpp; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout all rollout && nok "an LMF that does not start" || ok "an LMF that does not start fails the run"
while read -r fault cases; do
  run "bad-${fault}" all "${fault}" && { nok "${fault} fails the run"; continue; }
  [[ "$(sed -n 's/^FAIL \([a-z]*\):.*/\1/p' "${T}/bad-${fault}/log" | xargs)" == "${cases}" ]] \
    && ok "${fault} fails ${cases}" || { nok "${fault} fails ${cases}"; cat "${T}/bad-${fault}/log"; }
done <<'FAULTS'
no-cell-id cell
lenient cell
pages cell
leftover periodic
takes-all transfer
accepts refused
stays-connected event
no-deferred event
silent event
goes-on event
untold event
no-lpp-bit lpp
mute lpp
unregistered lpp
no-config lpp
FAULTS
python3 - "${T}" <<'PY' && ok "the UE gets each configuration, and its own back" || nok "the configurations of the UE"
import sys, yaml
load = lambda f: yaml.safe_load(open(f'{sys.argv[1]}/{f}'))
own = load('ue.yaml')
assert own['supi'] and load('good/ue.yaml') == own and load('bad-unregistered/ue.yaml') == own
for racs in ('true', 'false'):
    assert load(f'good/scenario/ue-racs-{racs}.yaml') == dict(own, racs_store_assigned_id=racs == 'true')
PY

python3 - "${T}/render.yaml" "${here}/scenario.sh" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'lmf')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
(c,) = pod['containers']
assert c['image'].startswith('nextgcore-rust/lmf')
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert [v['secret']['secretName'] for v in pod['volumes'] if 'secret' in v] == ['nf-tls-lmf']
cell, gnb = yaml.safe_load(get('ConfigMap', 'verify-lmf-config')['data']['lmf.yaml'])['lmf']['positioning']['cells']
nci = yaml.safe_load(get('ConfigMap', 'nextgsim-configs')['data']['gnb.yaml'])['nci']
assert gnb['nrCgi'] == f'999-70-{nci:09x}'
mcc, mnc, nci = cell['nrCgi'].split('-')
assert f'located {nci} ' in open(sys.argv[2]).read() and (mcc, mnc) == ('999', '70')
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
