#!/usr/bin/env bash
# Self-tests of verify-scp, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that gives the recorded answers of recorded.txt, each
#      only to the request that it was recorded for. It passes, each case can be run alone, and
#      each request, alone, fails its case with an answer that an SCP without the fix gives;
#   2. the render: the pod has no Service, no port and no privilege.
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
"""kubectl of the self-test. STUB_BREAK: rollout, or <request>:<fault> with the fault
producer (another one answers), one (always the same one), relative (Location), silent (no
3gpp-Sbi-Target-apiRoot), refused (403), forwarded (200) or gone (curl fails)."""
import json, os, re, sys
HERE, BREAK, STATE = os.environ['STUB_HERE'], os.environ['STUB_BREAK'], os.environ['STUB_STATE']
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
if args[0] == 'rollout':
    sys.exit(BREAK == 'rollout')
if args[0] == 'logs':
    sys.exit(0)
head = 'exec deploy/scp-verify -c scp -- curl -sS -i --http2-prior-knowledge --max-time 15'.split()
assert args[:len(head)] == head, args
args = args[len(head):]
answers = {}
for block in re.split(r'(?m)^== ', open(os.path.join(HERE, 'recorded.txt')).read())[1:]:
    name, _, text = block.partition('\n')
    answers.setdefault(name, []).append(text)
created = json.loads(answers['location-create'][0].split('\n\n')[1])['subscriptionId']
SCP = 'http://127.0.0.1:7790'
def sent(row):  # the arguments that the row of cases.txt must become
    name, _, _, way, nf, token, method = row.split()[:7]
    out = ['-X', method]
    if nf != '-':
        out += ['-A', nf + '-verify-scp']
    if way.endswith('disc') or way == 'pinned':
        out += ['-H', '3gpp-Sbi-Discovery-target-nf-type: NRF',
                '-H', f'3gpp-Sbi-Discovery-requester-nf-type: {nf}',
                '-H', '3gpp-Sbi-Discovery-service-names: nnrf-nfm']
    if way.endswith('bound'):
        out += ['-H', '3gpp-Sbi-Routing-Binding: bl=nf-instance; '
                'nfinst=6b1d7e3c-0000-4000-8000-000000306106; nfset=set1.nrfset.5gc.mnc001.mcc001']
    if way in ('pinned', 'target') or way.startswith('down'):
        port = {'down': 8, 'down-bound': 9, 'down-disc': 9}.get(way, 7801)
        out += ['-H', f'3gpp-Sbi-Target-apiRoot: http://127.0.0.1:{port}']
    if token == 'own':
        out += ['-H', 'Authorization: Bearer verify-scp']
    if method == 'POST':
        out += ['-H', 'Content-Type: application/json', '-d',
                '{"nfStatusNotificationUri":"http://127.0.0.1:9/verify-scp","reqNotifEvents":["NF_REGISTERED"]}']
    return name, out + [SCP + '/nnrf-nfm/v1/' + {'GET': 'nf-instances', 'POST': 'subscriptions',
                                'DELETE': 'subscriptions/' + created}[method]]
rows = [r for r in open(os.path.join(HERE, 'cases.txt')) if r.strip() and r[0] != '#']
matching = [name for name, want in map(sent, rows) if want == args]
# Two rows can send the same: the next one that was not sent yet.
with open(STATE, 'a+') as state:
    state.seek(0)
    before = state.read().split()
    times = {r.split()[0]: int(r.split()[2]) for r in rows}
    wanted = {r.split()[1] for r in rows} if os.environ['VERIFY_CASE'] == 'all' else {os.environ['VERIFY_CASE']}
    name = next(m for m in matching if before.count(m) < times[m]
                and next(r.split()[1] for r in rows if r.split()[0] == m) in wanted)
    state.write(name + '\n')
of = answers[name]
answer = of[before.count(name) % len(of)]
fault = BREAK.partition(':')[2] if BREAK.partition(':')[0] == name else ''
if fault == 'gone':
    sys.exit(28)
elif fault == 'refused':
    answer = 'HTTP/2 403 \n\n{"status":403,"cause":"ACCESS_TOKEN_DENIED"}'
elif fault == 'forwarded':
    answer = 'HTTP/2 200 \n\n{}'
elif fault == 'one':
    answer = of[0]
elif fault == 'producer':
    answer = re.sub('nfinst=[^;\n]*', 'nfinst=6b1d7e3c-0000-4000-8000-000000306105', answer)
elif fault == 'relative':
    answer = re.sub('location: http://[^/]*', 'location: ', answer)
elif fault == 'silent':
    answer = re.sub('3gpp-sbi-target-apiroot: .*\n', '', answer)
print(answer.replace('\n', '\r\n'), end='')
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_HERE="${here}" STUB_BREAK="${3:-}" STUB_STATE="${T}/$1/state" NAMESPACE=t VERIFY_CASE="$2" \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 6 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
[[ "$(sed 's/:.*//' "${T}/good/scenario/seen.txt")" == "$(awk '!/^(#|$)/ {print $1}' "${here}/cases.txt")" ]] \
  && ok "every request is sent" || nok "every request is sent"
for c in query address share location token binding; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout share rollout && nok "an SCP that does not start" || ok "an SCP that does not start fails the run"

while read -r name c fault; do # the case fails for that request and no other
  run "${name}-${fault}" "${c}" "${name}:${fault}" && { nok "${name} with the fault ${fault}"; continue; }
  grep -qE "^FAIL ${c}: ${name} gave '[^;]*$" "${T}/${name}-${fault}/log" && ok "${name} with the fault ${fault} fails" \
    || { nok "${name} with the fault ${fault}"; cat "${T}/${name}-${fault}/log"; }
done <<'FAULTS'
query-amf query producer
query-smf query producer
query-again query producer
address address gone
share share one
location-create location relative
location-create location silent
location-delete location silent
token-own token refused
token-none token forwarded
token-disc token forwarded
token-model-c token refused
bound binding refused
bound binding producer
down-bound binding gone
down-disc binding silent
down binding forwarded
FAULTS

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/profiles.json" <<'PY' && ok "the render" || nok "the render"
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
text = open(sys.argv[2]).read()
assert get('ConfigMap', 'verify-scp-profiles')['data']['profiles.json'] == text
d = get('Deployment', 'scp-verify')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork') and 'securityContext' not in pod
containers = {c['name']: c for c in pod['containers']}
assert set(containers) == {'scp', 'nrf', 'producer-7801', 'producer-7802'}
nrf_image = get('Deployment', 'nrf')['spec']['template']['spec']['containers'][0]['image']
assert containers['scp']['image'] == nrf_image.replace('/nrf:', '/scp:')
for name, c in containers.items():
    assert name == 'scp' or c['image'] == nrf_image, name
    assert 'ports' not in c and '--sbi-addr 127.0.0.1' in ' '.join(c['args']), name
    assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}, name
assert not any('hostPath' in v for v in pod['volumes'])
# Each profile is a producer of the pod, but for the one that is down.
for p in json.loads(text)['profiles']:
    port = p['nfServices'][0]['ipEndPoints'][0]['port']
    if p['nfInstanceName'] == 'member-1':
        assert port == 9
        continue
    assert str(port) in containers[f'producer-{port}']['args'], p['nfInstanceName']
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
