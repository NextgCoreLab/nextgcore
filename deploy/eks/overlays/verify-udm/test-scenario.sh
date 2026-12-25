#!/usr/bin/env bash
# Self-tests of verify-udm, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl. It passes, one case can be run alone, and each case
#      fails, alone, on every answer that is not the one it needs, those before the fix among
#      them;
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
for nf in 'udm', 'udr', 'pcf':
    (d,) = [d for d in docs if d['kind'] == 'Deployment' and d['metadata']['name'] == nf]
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 1
    assert d['spec']['template']['metadata']['labels']['app.kubernetes.io/name'] == nf
    assert [c['name'] for c in d['spec']['template']['spec']['containers']] == [nf]
PY

mkdir "${T}/bin"
# Each call is 10 s later than the one before, so that a wait that fails ends at once.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env python3
import json, os, sys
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
if line.startswith('rollout status deployment/'):
    sys.exit('deployment/udr ' in line and os.path.exists(down) or FAULT == 'not-ready')
if line == 'get pods -l app.kubernetes.io/name=udr -o name':
    if not os.path.exists(down): print('pod/udr-1')
    sys.exit()
if args[0] == 'logs':
    sys.exit()
head = 'exec deploy/pcf -c pcf -- curl -s --http2-prior-knowledge --max-time 40 -w'.split() + ['\\n%{http_code}']
assert args[:len(head)] == head, args
args = args[len(head):]
path = args[-1].removeprefix('http://udm:7777')
def answer(status, body=None):
    print(json.dumps(body) if body is not None else '', status, sep='\n', end=''); sys.exit()
supi = 'imsi-999700000000001'
if path == f'/nudm-sdm/v2/{supi}/ue-context-in-amf-data':
    if FAULT == 'no-ue' or os.path.exists(down):
        answer(503 if FAULT not in ('no-ue', 'outage-404') else 404, {'cause': 'x'})
    amf = {'amfInstanceId': 'amf-1', 'guami': {}, 'accessType': '3GPP_ACCESS'}
    if FAULT == 'raw': answer(200, {'amfInstanceId': 'amf-1', 'guami': {}, 'deregCallbackUri': 'http://amf/x'})
    if FAULT == 'extra': amf['deregCallbackUri'] = 'http://amf/x'
    answer(200, {'amfInfo': [amf]})
if path == f'/nudm-sdm/v2/{supi}/id-translation-result':
    answer(200, {'supi': supi} if FAULT == 'no-gpsi' else {'supi': supi, 'gpsi': 'msisdn-49'})
parts = path.split('/')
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
    assert parts[5] == 'sub-1'; answer(204)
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
if failed and FAULT != 'not-named': made['failedMonitoringConfigs'] = failed
answer(201, made)
STUB
chmod +x "${T}/bin/date" "${T}/bin/kubectl"

run() { # NAME CASE [FAULT]
  mkdir -p "${T}/$1/stub"
  echo 1000 >"${T}/$1/stub/clock"
  PATH="${T}/bin:${PATH}" STUB="${T}/$1/stub" FAULT="${3:-}" NAMESPACE=nextg-demo VERIFY_CASE="$2" VERIFY_POLL=0 \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
fails() { # FAULT CASES TEXT: with FAULT, CASES fail and no other; TEXT is what was seen
  if run "fault-$1" all "$1"; then nok "$1: the run passed"; cat "${T}/fault-$1/log"; return; fi
  if [[ "$(sed -nE 's/^FAIL ([a-z]+): .*/\1/p' "${T}/fault-$1/log" | xargs)" == "$2" ]] \
    && grep -qF -- "$3" "${T}/fault-$1/log"; then ok "$1: fails${2:+ $2}"; else nok "$1"; cat "${T}/fault-$1/log"; fi
}
run good all && grep -qxF '[scenario] PASS: 6 case(s)' "${T}/good/log" && ok "every case passes" || { nok "every case passes"; cat "${T}/good/log"; }
sed 's/^/# /' "${T}/good/log"
[[ ! -e "${T}/good/stub/udr-down" ]] && ok "the UDR runs again" || nok "the UDR runs again"
for c in context events gpsi silent auth outage; do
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
no-id|auth|made=201,201 without an ID
any-id|auth|by the other ID=204
all-networks|auth|removed=204,404
outage-404|outage|without a UDR: 404
udr-stays-down|outage|the UDR did not start again
no-ue||the UDM has no AMF registration of the first UE
not-ready||the UDM is not ready
FAULTS
run nothing nothing && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
