#!/usr/bin/env bash
# Self-tests of verify-ucmf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that runs in-pod.sh here, with a stub curl that
#      answers as ucmfd does. It passes, each case can be run alone, and each fault fails
#      its case;
#   2. the render: the UCMF has no Service and no privilege, and its own certificate.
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
#!/bin/sh
# kubectl of the self-test: `exec` runs the command here. STUB_BREAK=rollout: no start.
# For switch-type, $STUB_STATE.TIME is there from then on: amf, ue (it has an ID), switched, again
# (the UE registers with the new list). The faults: no-subscription, no-id, stateless (the
# UCMF starts empty), kept (the UE keeps its ID), asks (the AMF asks for an ID), id-again.
[ "$1 $2" = "-n t" ] || exit 64
shift 2
case "$1" in
  rollout)
    [ "${STUB_BREAK}" != rollout ] || exit 1
    case "$2 $3" in
      "restart deployment/ucmf") rm -f "${STUB_STATE}".* ;;
      "restart deployment/amf") : >"${STUB_STATE}.amf" ;;
      "restart deployment/ue")
        [ ! -e "${STUB_STATE}.switched" ] || : >"${STUB_STATE}.again"
        : >"${STUB_STATE}.ue"
        ;;
    esac
    ;;
  logs)
    at() { [ -e "${STUB_STATE}.$1" ]; }
    but() { [ "${STUB_BREAK}" != "$1" ]; }
    case "$2" in
      deploy/amf)
        at amf && but no-subscription && echo 'INFO Subscribed to UCMF dictionary notifications'
        at ue && echo 'INFO UCMF assigned UE radio capability ID [21, 00] to UE 1 (TAC 35693803)'
        ;;
      deploy/ue)
        if at again; then
          but id-again || echo 'INFO Registration Accept assigned UE radio capability ID 1200'
          exit 0
        fi
        at ue && but no-id && echo 'INFO Configuration Update assigned UE radio capability ID 1200'
        at switched && but kept && echo 'INFO Configuration Update deleted the network-assigned UE radio capability ID'
        ;;
      deploy/ucmf)
        if at switched; then
          but stateless && echo 'INFO Restored 3 dictionary entries'
          but asks || echo 'DEBUG UCMF SBI: POST /nucmf-uecm/v1/dic-entries'
        else
          echo 'DEBUG UCMF SBI: POST /nucmf-uecm/v1/dic-entries'
        fi
        ;;
    esac
    exit 0
    ;;
  exec)
    case "$*" in
      "exec deploy/ue -c ue -- ip -4 -o addr show uesimtun0")
        echo '2: uesimtun0 inet 10.45.0.2/24 scope global uesimtun0'
        exit
        ;;
      "exec deploy/ucmf -c ucmf -- sh -c "*)
        [ "$8" = "sed 's/tacs: .*/tacs: [\"35999999\", \"35693803\"]/' /etc/ucmf/ucmf.yaml >/var/lib/ucmf/ucmf.yaml && kill 1" ] || exit 64
        : >"${STUB_STATE}.switched"
        exit 137
        ;;
    esac
    [ "$2 $3 $4 $5 $6" = "-i deploy/ucmf -c ucmf --" ] || exit 64
    shift 6
    exec "$@"
    ;;
  *) exit 64 ;;
esac
STUB
cat >"${T}/bin/curl" <<'STUB'
#!/usr/bin/env python3
"""curl of the self-test, with a small UCMF. STUB_BREAK is a fault: takes-any (every octet
string is a list), one-format (no EPS form), renews-all (a PATCH makes every entry new),
drops-failed (an ID that fails loses its entry), keeps-last (the last ID cannot go),
assigns-all (the switched UE type gets an ID)."""
import json, os, sys
BREAK, STATE = os.environ['STUB_BREAK'], os.environ['STUB_STATE']
s = json.load(open(STATE)) if os.path.exists(STATE) else {'next': 1, 'res': None, 'entries': {}}
IDS = {'ZwoAAHDeCQAAAKDL': '000007ed900000000abc', 'ZwoAAHDeCQAAAKDb': '000007ed900000000abd'}
args = sys.argv[1:]
def answer(status, body=None, head=''):
    json.dump(s, open(STATE, 'w'))
    print(f'HTTP/2 {status} \r\n{head}\r\n'
          + (json.dumps(body, separators=(',', ':')) if body is not None else ''))
    sys.exit()
def entry(k):
    s['entries'][k] = s['next']
    s['next'] += 1
def good(c):
    return c['racsParam5Gs'].startswith('1002') or BREAK == 'takes-any'
if '-G' in args:
    q = dict(a.split('=', 1) for f, a in zip(args, args[1:]) if f == '--data-urlencode')
    k = IDS[json.loads(q['ue-radio-capa-id'])['manAssiUeRadioCapId']]
    if k not in s['entries'] or q['rac-format'] == 'EPS' and BREAK == 'one-format':
        answer(404)
    answer(200, {'dicEntryId': s['entries'][k], 'typeAllocationCode': '35123456'})
method, data = args[args.index('-X') + 1], args[args.index('--data-raw') + 1]
path = args[-1].removeprefix('http://127.0.0.1:7821')
if path == '/nucmf-uecm/v1/dic-entries':
    assert method == 'POST' and 'content-type: multipart/related; boundary=part' in args
    head, meta, part, end = data.split('--part')
    assert (head, end.strip()) == ('', '--') and '\r\n\r\ncapability\r\n' in part, data
    tac = json.loads(meta.split('\r\n\r\n')[1])['typeAllocationCode']
    answer(403 if tac == '35999999' and BREAK != 'assigns-all' else 201, {})
if method == 'POST':
    assert path == '/nucmf-provisioning/v1/provisionings', path
    configs = json.loads(data)['racsConfigs']
    if not all(map(good, configs.values())):
        answer(500, [{'failureCode': 'OTHER_REASON'}])
    s['res'] = configs
    for k in configs:
        entry(k)
    answer(201, {'racsConfigs': configs}, f'location: http://ucmf:7821{path}/1\r\n')
assert path == '/nucmf-provisioning/v1/provisionings/1', path
if method == 'DELETE':
    s['res'], s['entries'] = None, {}
    answer(204)
if method == 'PATCH':
    assert 'content-type: application/merge-patch+json' in args
    patch = json.loads(data)['racsConfigs']
    if all(c is None for c in patch.values()) and BREAK == 'keeps-last':
        answer(500, [])
    if not all(c is None or good(c) for c in patch.values()):
        if BREAK == 'drops-failed':
            for k in patch:
                del s['entries'][k]
        answer(500, [{'failureCode': 'OTHER_REASON'}])
    for k in list(s['res']) if BREAK == 'renews-all' else patch:
        if k in patch and patch[k] is None:
            del s['res'][k], s['entries'][k]
        else:
            s['res'][k].update(patch.get(k) or {})
            entry(k)
answer(200, {'racsConfigs': s['res']})
STUB
# Each look at the clock is 10 s later, so that nothing waits.
cat >"${T}/bin/date" <<'STUB'
#!/bin/sh
printf x >>"${STUB_STATE}-clock"
echo $((1700000000 + 10 * $(wc -c <"${STUB_STATE}-clock")))
STUB
printf '#!/bin/sh\n' >"${T}/bin/sleep"
chmod +x "${T}/bin/"*
run() { # DIR CASE [BREAK]: scenario.sh with the stubs; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_STATE="${T}/$1/state" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_POLL=0 VERIFY_CASE="$2" \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 4 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log" "${T}/good/scenario/"*; }
for c in list patch switch switch-type; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout all rollout && nok "a UCMF that does not start" || ok "a UCMF that does not start fails the run"
while read -r fault cases; do
  run "bad-${fault}" all "${fault}" && { nok "${fault} fails the run"; continue; }
  [[ "$(sed -n 's/^FAIL \([a-z-]*\):.*/\1/p' "${T}/bad-${fault}/log" | xargs)" == "${cases}" ]] \
    && ok "${fault} fails ${cases}" || { nok "${fault} fails ${cases}"; cat "${T}/bad-${fault}/log"; }
done <<'FAULTS'
takes-any list patch
one-format list
renews-all patch
drops-failed patch
keeps-last patch
assigns-all switch
no-subscription switch-type
no-id switch-type
stateless switch-type
kept switch-type
asks switch-type
id-again switch-type
FAULTS

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'ucmf')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
(c,) = pod['containers']
assert c['image'].startswith('nextgcore-rust/ucmf')
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert [v['secret']['secretName'] for v in pod['volumes'] if 'secret' in v] == ['nf-tls-ucmf']
config = yaml.safe_load(get('ConfigMap', 'verify-ucmf-config')['data']['ucmf.yaml'])
assert config['ucmf']['manufacturer_assigned']['tacs'] == ['35999999']
assert config['ucmf']['state_file'].startswith('/var/lib/ucmf/')
assert '/etc/ucmf/ucmf.yaml' in c['command'][2] and '--config "$c" "$@"' in c['command'][2]
assert c['command'][3:] == ['ucmf'] and c['args'][0] == '--sbi-addr'
assert [v['name'] for v in pod['volumes'] if 'emptyDir' in v] == ['state']
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
