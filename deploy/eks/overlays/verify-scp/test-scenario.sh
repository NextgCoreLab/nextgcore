#!/usr/bin/env bash
# Self-tests of verify-scp, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that gives the recorded answers of recorded.txt, each
#      only to the request that it was recorded for. It passes, each case can be run alone, and
#      each request, alone, fails its case with an answer that an SCP without the fix gives;
#   2. the render: the pods have no Service, no port and no privilege.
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
"""kubectl of the self-test. STUB_BREAK: rollout, relay|<from>|<to> (of relay.txt), or <request>:<fault> with the fault
producer (another one answers), one (always the same one), relative (Location), silent (no
3gpp-Sbi-Target-apiRoot), refused (403), forwarded (200), missing (404), unavailable (503),
unreachable (504) or gone (curl fails)."""
import json, os, re, sys
HERE, BREAK, STATE = os.environ['STUB_HERE'], os.environ['STUB_BREAK'], os.environ['STUB_STATE']
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
if args[0] == 'rollout':
    sys.exit(BREAK == 'rollout' and args[2] == 'deployment/' + os.environ['STUB_DOWN'])
if args[0] == 'logs':
    sys.exit(0)
if args[:-1] == 'exec deploy/scp-relay -c relay -- bash /verify/relay.sh'.split():
    told = ''.join(l for l in open(os.environ['STUB_RELAY']) if l.startswith(args[-1] + ' '))
    if BREAK == 'relay':
        told = 'error=nrf does not start\n'
    elif BREAK.startswith('relay|'):
        _, was, now = BREAK.split('|')
        assert told.count(was) == 1, was
        told = told.replace(was, now)
    print(told, end='')
    sys.exit(0)
head = 'exec deploy/scp-verify -c scp -- curl -sS -i --http2-prior-knowledge --max-time 15'.split()
assert args[:len(head)] == head, args
args = args[len(head):]
answers = {}
for block in re.split(r'(?m)^== ', open(os.path.join(HERE, 'recorded.txt')).read())[1:]:
    name, _, text = block.partition('\n')
    answers.setdefault(name, []).append(text)
created = json.loads(answers['location-create'][0].split('\n\n')[1])['subscriptionId']
SCP, SCP_2 = 'http://127.0.0.1:7790', 'http://127.0.0.1:7791'
def sent(row):  # the arguments that the row of cases.txt must become
    name, _, _, way, nf, token, method = row.split()[:7]
    out = ['-X', method]
    if nf != '-':
        out += ['-A', nf + '-verify-scp']
    if way.endswith('disc') or way in ('pinned', 'next'):
        out += ['-H', '3gpp-Sbi-Discovery-target-nf-type: NRF',
                '-H', f'3gpp-Sbi-Discovery-requester-nf-type: {nf}',
                '-H', '3gpp-Sbi-Discovery-service-names: nnrf-nfm']
    if way.endswith('bound'):
        out += ['-H', '3gpp-Sbi-Routing-Binding: bl=nf-instance; '
                'nfinst=6b1d7e3c-0000-4000-8000-000000306106; nfset=set1.nrfset.5gc.mnc001.mcc001']
    if way in ('pinned', 'target') or way.startswith('down'):
        port = {'down': 8, 'down-bound': 9, 'down-disc': 9}.get(way, 7801)
        out += ['-H', f'3gpp-Sbi-Target-apiRoot: http://127.0.0.1:{port}']
    if way == 'abroad':
        out += ['-H', '3gpp-Sbi-Target-apiRoot: http://udm.5gc.mnc002.mcc002.3gppnetwork.org']
    if way == 'abroad-pinned':
        out += ['-H', '3gpp-Sbi-Target-apiRoot: http://127.0.0.1:7801',
                '-H', '3gpp-Sbi-Discovery-target-plmn-list: [{"mcc":"002","mnc":"02"}]']
    if way.startswith('area-'):
        out += ['-H', '3gpp-Sbi-Discovery-target-nf-type: SMF',
                '-H', f'3gpp-Sbi-Discovery-requester-nf-type: {nf}',
                '-H', '3gpp-Sbi-Discovery-service-names: nnrf-nfm',
                '-H', '3gpp-Sbi-Discovery-tai: {"plmnId":{"mcc":"999","mnc":"70"},"tac":"%s"}' % way[5:]]
    if way.startswith('notify-'):
        out += ['-H', '3gpp-Sbi-Callback: Namf_Communication_N1MessageNotify',
                '-H', '3gpp-Sbi-Discovery-target-nf-type: AMF',
                '-H', f'3gpp-Sbi-Discovery-requester-nf-type: {nf}',
                '-H', '3gpp-Sbi-Discovery-notification-type: N1_MESSAGES',
                '-H', '3gpp-Sbi-Discovery-n1-msg-class: ' + way.partition('-')[2]]
    if token == 'own':
        out += ['-H', 'Authorization: Bearer verify-scp']
    if method == 'POST':
        out += ['-H', 'Content-Type: application/json', '-d',
                '{"nfStatusNotificationUri":"http://127.0.0.1:9/verify-scp","reqNotifEvents":["NF_REGISTERED"]}']
    if way.startswith('notify-'):
        return name, out + [SCP + '/scp-default-sub-notify-uri']
    return name, out + [(SCP_2 if way in ('next', 'abroad') else SCP) + '/nnrf-nfm/v1/' + {'GET': 'nf-instances', 'POST': 'subscriptions',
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
elif fault == 'missing':
    answer = 'HTTP/2 404 \n\n{"status":404}'
elif fault == 'unavailable':
    answer = 'HTTP/2 503 \n\n{"status":503,"cause":"NRF_NOT_AVAILABLE"}'
elif fault == 'unreachable':
    answer = 'HTTP/2 504 \n\n{"status":504,"cause":"TARGET_NF_NOT_REACHABLE"}'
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
# What relay.sh printed with a real SCP and NRF.
cat >"${T}/relay.txt" <<'RELAY'
errors none=400:NF_DISCOVERY_FAILURE:SCP-scp-7811 down=504:NRF_NOT_REACHABLE:SCP-scp-7811 refused=403:VERIFY_REFUSED:SCP-scp-7811 failed=502:NF_DISCOVERY_ERROR:SCP-scp-7811
retry all=504:TARGET_NF_NOT_REACHABLE:SCP-scp-7811 again=yes tried=gone-1,gone-2
retry no-retries=504:TARGET_NF_NOT_REACHABLE:SCP-scp-7811 again=0 producer=one
retry token=403:ACCESS_TOKEN_DENIED:SCP-scp-7811 asked=1
retry unlisted=400 asked=0
hops 0-to-producer=200:-:- 1-to-scp=200:-:- 0-to-scp=502:MAX_SCP_HOPS_REACHED:SCP-scp-7812
hops assertion-for=NRF 200:-:- arrived=no
hops assertion-for=NRF,UDM 200:-:- arrived=yes
overload busy=503:NF_CONGESTION:-
overload with-another=10x200:-:- busy-got=1
overload alone=503:-:SCP-scp-7811 retry-after=yes busy-got=1
dead given-up=5 then=200:-:- second-got=1
requester right=200:-:- producer=07 asked-for=AMF
requester other-instance=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none
requester other-type=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none
requester other-plmn=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none
requester no-token=403:ACCESS_TOKEN_DENIED:SCP-scp-7821 producer=none asked-for=none
requester sepp=200:-:- producer=08 asked-for=AMF
requester sepp-without=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none
RELAY
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_HERE="${here}" STUB_BREAK="${3:-}" STUB_DOWN="${4:-}" STUB_RELAY="${T}/relay.txt" STUB_STATE="${T}/$1/state" NAMESPACE=t VERIFY_CASE="$2" \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 16 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
[[ "$(sed 's/:.*//' "${T}/good/scenario/seen.txt")" == "$(awk '!/^(#|$)/ {print $1}' "${here}/cases.txt")" ]] \
  && ok "every request is sent" || nok "every request is sent"
for c in query address share location token binding next plmn area notify errors retry hops overload dead requester; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
for d in scp-verify scp-relay; do
  run "rollout-${d}" share rollout "${d}" && nok "no ${d}" || ok "a ${d} that does not start fails the run"
done
run no-relay errors relay && nok "a relay.sh that cannot run" || { grep -q "gave 'error=nrf" "${T}/no-relay/log" && ok "a relay.sh that cannot run fails the case"; }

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
next next unavailable
abroad plmn unreachable
abroad-no-sepp plmn forwarded
area-1 area producer
area-2 area producer
area-1-again area producer
area-none area forwarded
notify-5gmm notify missing
notify-lpp notify missing
notify-none notify missing
FAULTS
while IFS='|' read -r c was now; do
  run relay "${c}" "relay|${was}|${now}" && { nok "${c}: ${now}"; continue; }
  [[ "$(grep "^FAIL ${c}: " "${T}/relay/log" | grep -o 'relay.sh gave' | grep -c .)" == 1 ]] && ok "${c} fails: ${now}" \
    || { nok "${c}: ${now}"; cat "${T}/relay/log"; }
done <<'FAULTS'
errors|none=400:NF_DISCOVERY_FAILURE|none=404:-
errors|down=504:NRF_NOT_REACHABLE|down=504:TARGET_NF_NOT_REACHABLE
errors|refused=403:VERIFY_REFUSED|refused=502:NF_DISCOVERY_ERROR
errors|failed=502:NF_DISCOVERY_ERROR:SCP-scp-7811|failed=502:NF_DISCOVERY_ERROR:-
retry|again=yes|again=no
retry|tried=gone-1,gone-2|tried=gone-1
retry|again=0|again=1
retry|producer=one|producer=none
retry|SCP-scp-7811 asked=1|SCP-scp-7811 asked=0
retry|unlisted=400 asked=0|unlisted=200 asked=1
hops|0-to-producer=200:-:-|0-to-producer=502:MAX_SCP_HOPS_REACHED:SCP-scp-7811
hops|1-to-scp=200:-:-|1-to-scp=502:MAX_SCP_HOPS_REACHED:SCP-scp-7812
hops|0-to-scp=502:MAX_SCP_HOPS_REACHED:SCP-scp-7812|0-to-scp=200:-:-
hops|arrived=no|arrived=yes
hops|arrived=yes|arrived=no
overload|busy=503:NF_CONGESTION:-|busy=none:-:-
overload|10x200:-:- busy-got=1|10x200:-:- busy-got=6
overload|10x200:-:-|5x200:-:- 5x503:NF_CONGESTION:-
overload|retry-after=yes|retry-after=none
overload|retry-after=yes busy-got=1|retry-after=yes busy-got=2
dead|given-up=5 then=200:-:- second-got=1|given-up=8 then=none:-:- second-got=0
dead|given-up=5|given-up=0
dead|second-got=1|second-got=2
requester|right=200:-:- producer=07|right=400:INVALID_CLIENT:SCP-scp-7821 producer=none
requester|other-instance=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none|other-instance=200:-:- producer=07 asked-for=AMF
requester|other-type=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none|other-type=400:NF_DISCOVERY_FAILURE:SCP-scp-7821 producer=none asked-for=SMF
requester|other-plmn=400:INVALID_CLIENT:SCP-scp-7821 producer=none|other-plmn=200:-:- producer=08
requester|no-token=403:ACCESS_TOKEN_DENIED|no-token=400:INVALID_CLIENT
requester|sepp=200:-:- producer=08|sepp=200:-:- producer=07
requester|sepp-without=400:INVALID_CLIENT:SCP-scp-7821 producer=none asked-for=none|sepp-without=200:-:- producer=07 asked-for=AMF
FAULTS

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/profiles.json" "${here}/scp-2.yaml" <<'PY' && ok "the render" || nok "the render"
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
text = open(sys.argv[2]).read()
assert get('ConfigMap', 'verify-scp-profiles')['data']['profiles.json'] == text
second = open(sys.argv[3]).read()
assert get('ConfigMap', 'verify-scp-profiles')['data']['scp-2.yaml'] == second
d = get('Deployment', 'scp-verify')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork') and 'securityContext' not in pod
containers = {c['name']: c for c in pod['containers']}
assert set(containers) == {'scp', 'scp-2', 'nrf', 'producer-7801', 'producer-7802'}
nrf_image = get('Deployment', 'nrf')['spec']['template']['spec']['containers'][0]['image']
assert containers['scp']['image'] == nrf_image.replace('/nrf:', '/scp:')
assert containers['scp-2']['image'] == containers['scp']['image']
hops = yaml.safe_load(second)['scp']
assert hops['sbi']['server'] == [{'address': '127.0.0.1', 'port': 7791}]
assert str(hops['next_hop_scps'][0]['uri'][-4:]) in containers['scp']['args']
for name, c in containers.items():
    assert name.startswith('scp') or c['image'] == nrf_image, name
    assert 'ports' not in c, name
    assert name == 'scp-2' or '--sbi-addr 127.0.0.1' in ' '.join(c['args']), name
    assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}, name
assert not any('hostPath' in v for v in pod['volumes'])
# Each profile is a producer of the pod, but for the one that is down.
for p in json.loads(text)['profiles']:
    if p['nfInstanceName'] == 'notified':
        for s in p['defaultNotificationSubscriptions']:
            port = s['callbackUri'].split('/')[2].partition(':')[2]
            assert port in containers[f'producer-{port}']['args'], s
        continue
    port = p['nfServices'][0]['ipEndPoints'][0]['port']
    if p['nfInstanceName'] == 'member-1':
        assert port == 9
        continue
    assert str(port) in containers[f'producer-{port}']['args'], p['nfInstanceName']
relay = get('Deployment', 'scp-relay')
pod = relay['spec']['template']['spec']
assert set(get('ConfigMap', 'verify-scp-relay')['data']) == {'relay.sh', 'relay.json', 'upstream.pl'}
assert not pod.get('hostNetwork') and 'securityContext' not in pod and not any('hostPath' in v for v in pod['volumes'])
(program,), (runs,) = pod['initContainers'], pod['containers']
assert (program['image'], runs['image']) == (containers['scp']['image'], nrf_image)
assert all('ports' not in c and c['securityContext'] == containers['scp']['securityContext'] for c in (program, runs))
for of in (d, relay):
    labels = of['spec']['template']['metadata']['labels'].items()
    for s in docs:
        selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
        assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
