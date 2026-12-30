#!/usr/bin/env bash
# Self-tests of verify-two-nfs, no cluster (CI runs every overlay's):
#   1. the render: the further NFs and the UEs are there and not started, each NF with a
#      certificate and an instance ID of its own, no published port and no toggles;
#   2. counts.py, and the start of an NF in its pod;
#   3. af.pl takes the notifications of an HTTP/2 client;
#   4. scenario.sh with cluster.py as its kubectl. Every case passes, together and alone, and each
#      one fails on the deviations that it is there for. After every run the base has its files,
#      its environment and its pods back.
# Needs kubectl (kustomize only), perl, curl with HTTP/2 and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stub expands later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"
root="$(cd "${here}/../../../.." && pwd)"
export OVERLAY="${here}" IDS="${root}/docker/rust/certs/nf-identities.txt" VERIFY_SETTLE=0

render
python3 - "${T}" "${root}" <<'PY' && ok "the render" || nok "the render"
import re, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
rows = [l.split() for l in open(sys.argv[2] + '/docker/rust/certs/nf-identities.txt') if l.strip() and l[0] != '#']
ids = {r[0]: (r[1], r[2]) for r in rows}
assert len({r[2] for r in rows}) == len(rows), 'two rows have one ID'
seconds = ['ausf-2', 'udm-2', 'udr-2', 'udr-3', 'pcf-2', 'smf-2', 'easdf', 'easdf-2', 'easdf-3', 'nef']
for name in seconds + ['ue-1', 'ue-2']:
    d = get('Deployment', name)
    pod = d['spec']['template']['spec']
    c = pod['containers'][0]
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0, name
    assert d['spec']['selector']['matchLabels']['app.kubernetes.io/name'] == name, name
    assert not any(pod.get(k) for k in ('hostNetwork', 'hostPID', 'nodeSelector', 'nodeName')), name
    assert all('hostPort' not in p for x in pod['containers'] for p in x.get('ports', [])), name
    paths = [v['hostPath']['path'] for v in pod['volumes'] if 'hostPath' in v]
    if name.startswith('ue-'):
        assert paths == ['/dev/net/tun'] and c['volumeMounts'][0]['subPath'] == f'{name}.yaml', name
        continue
    assert paths == [] and not c['securityContext']['allowPrivilegeEscalation'], name
    type_, id_ = ids[name]
    env = {e['name']: e.get('value') for e in c['env']}
    assert env[f'NEXTGCORE_{type_}_INSTANCE_ID'] == id_, name
    assert env['NEXTGCORE_NRF_TLS_CLIENT_CERT'].endswith(f'/{name}.crt'), name
    assert env['NEXTGCORE_NRF_TLS_CLIENT_KEY'].endswith(f'/{name}.key'), name
    assert {'name': 'nf-tls', 'secret': {'secretName': f'nf-tls-{name}', 'defaultMode': 0o440}} in pod['volumes'], name
    assert c['name'] == name and c['image'] == f"nextgcore-rust/{re.sub('-[0-9]$', '', name)}:latest", name
    assert c['volumeMounts'][0]['subPath'] == f'{name}.yaml', name
template = open(sys.argv[2] + '/deploy/eks/overlays/verify-two-nfs/pods/nf/nf.yaml').read()
placeholder = re.search(r'- name: nf\n +image: (\S+)', template)[1]
for d in docs:
    pod = d.get('spec', {}).get('template', {}).get('spec', {})
    for c in pod.get('containers', []) + pod.get('initContainers', []):
        assert c['image'] != placeholder, f"{d['metadata']['name']} has no image of its own"
peers = {e['name']: e.get('value') for e in get('Deployment', 'upf')['spec']['template']['spec']['containers'][0]['env']}
node = {e['name']: e.get('value') for e in get('Deployment', 'smf-2')['spec']['template']['spec']['containers'][0]['env']}
assert node['SMF_PFCP_NODE_ID'] in peers['UPF_PFCP_ALLOWED_PEERS'].split(',')
assert get('Service', 'smf-2-pfcp')['spec']['selector']['app.kubernetes.io/name'] == 'smf-2'
assert all(d['spec'].get('type', 'ClusterIP') == 'ClusterIP' for d in docs if d['kind'] == 'Service')
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
env = open(sys.argv[2] + '/deploy/eks/profiles/demo/profile.env').read().split('  verify-two-nfs)')[1].split(';;')[0]
assert all(x in env for x in ('nef:nextgcore-nefd', 'easdf:nextgcore-easdfd', 'nextgcore-easdfd/dns-udp'))
# What the stand-in gives scenario.sh is what the cluster has.
for nf in ('nrf', 'udr', 'udm', 'ausf', 'nssf', 'pcf', 'bsf', 'smf', 'amf'):
    open(f'{sys.argv[1]}/{nf}.yaml', 'w').write(get('ConfigMap', 'nextgcore-configs')['data'][f'{nf}.yaml'])
for name in ('gnb', 'ue'):
    open(f'{sys.argv[1]}/{name}.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data'][f'{name}.yaml'])
open(sys.argv[1] + '/start.sh', 'w').write(get('Deployment', 'udm-2')['spec']['template']['spec']['containers'][0]['args'][0])
PY

# --- counts.py -----------------------------------------------------------------------------------
sample() { # START N M
  printf 'process_start_time_seconds %s\n' "$1"
  printf 'nextgcore_sbi_request_total{service="nudr-dr",operation="GET policy-data/ues/{id}/sm-data",status="200"} %s\n' "$2"
  printf 'nextgcore_sbi_request_total{service="nudr-dr",operation="POST policy-data/subs-to-notify",status="201"} %s\n' "$3"
}
sample 1 2 1 >"${T}/one"; sample 1 5 1 >"${T}/two"; sample 9 1 0 >"${T}/new"
count() { python3 "${here}/counts.py" "$@"; }
[[ "$(count "${T}/one" "${T}/two")" == "3 nudr-dr GET policy-data/ues/{id}/sm-data 200" ]] \
  && [[ "$(count "${T}/one" "${T}/two" ' 200$')$(count "${T}/one" "${T}/two" '^nudr-dr POST ')" == 30 ]] \
  && [[ "$(count "${T}/none" "${T}/two" .)$(count "${T}/one" "${T}/new" .)$(count "${T}/one" "${T}/none" .)" == 610 ]] \
  && ok "counts.py" || nok "counts.py"

# --- a further NF in its pod -----------------------------------------------------------------------
mkdir "${T}/pod" "${T}/pod/state" "${T}/pod/config"
printf 'udm:\n  sbi:\n    server:\n      - address: 0.0.0.0\n        port: 7777\n' >"${T}/pod/config/nf.yaml"
printf '#!/bin/sh\necho "nf $*" >>"%s/pod/ran"\nexec sleep 60\n' "${T}" >"${T}/pod/nf-binary"
chmod +x "${T}/pod/nf-binary"
sed "s# /config/# ${T}/pod/config/#; s#/state/#${T}/pod/state/#g" "${T}/start.sh" >"${T}/pod/start.sh"
PATH="${T}/pod:${PATH}" NEXTGCORE_SBI_ADVERTISE=10.0.0.9 NF_ARGS='--one 1' sh "${T}/pod/start.sh" >"${T}/pod/log" 2>&1 &
pod=$!
ran() { [[ "$(grep -c . "${T}/pod/ran" 2>/dev/null)" == "$1" ]]; }
soon() { local i; for ((i = 0; i < 100; i++)); do "$@" && return; sleep 0.1; done; return 1; }
ended() { grep -q 'the NF has ended' "${T}/pod/log"; }
one=no two=no
soon ran 1 && soon test -s "${T}/pod/state/nf.pid" && grep -q 'address: 10.0.0.9$' "${T}/pod/state/nf.yaml" \
  && grep -qxF "nf -c ${T}/pod/state/nf.yaml --one 1" "${T}/pod/ran" && one=yes
: >"${T}/pod/state/off"
kill -s KILL "$(cat "${T}/pod/state/nf.pid")" && soon ended && sleep 1 && ran 1 && rm "${T}/pod/state/off" && soon ran 2 && two=yes
kill "${pod}"; wait "${pod}" 2>/dev/null
sleep 0.3; kill "$(cat "${T}/pod/state/nf.pid")" 2>/dev/null
[[ "${one}${two}" == yesyes ]] && ok "a further NF starts, stays down and starts again" || { nok "the start of an NF: ${one} ${two}"; cat "${T}/pod/log"; }

# --- the AF ------------------------------------------------------------------------------------
perl "${here}/pods/nef/af.pl" 0 >"${T}/af.log" 2>&1 &
af=$!
soon grep -q listens "${T}/af.log"
url="http://127.0.0.1:$(sed -nE 's/^the AF listens on ([0-9]+)$/\1/p' "${T}/af.log")/any"
status="$(curl -s --http2-prior-knowledge --max-time 10 -w '%{http_code}' -d '{"a": 1}' "${url}")"
kill "${af}"; wait "${af}" 2>/dev/null
[[ "${status}" == 204 ]] && grep -qxF 'got {"a": 1}' "${T}/af.log" && ok "af.pl logs a notification" || nok "af.pl: ${status}"

# --- the scenario ------------------------------------------------------------------------------
stub_kubectl <<'STUB'
exec python3 "${OVERLAY}/cluster.py" "$@"
STUB
as_before() { # DIR: the base has its files, its environment and its pods back
  python3 - "$1/stub" "${T}" <<'PY'
import json, os, sys
stub, files = sys.argv[1:]
state = json.load(open(stub + '/state.json'))
for f in ('nrf', 'udr', 'udm', 'ausf', 'nssf', 'pcf', 'bsf', 'smf', 'amf', 'gnb'):
    path = f'{stub}/{f}.yaml'
    assert not os.path.exists(path) or open(path).read() == open(f'{files}/{f}.yaml').read(), f
assert not any(state['env'].values()), state['env']
assert {n for n, up in state['pods'].items() if up} == {'nrf', 'udr', 'udm', 'ausf', 'nssf', 'pcf', 'bsf', 'smf', 'amf', 'gnb', 'ue'}
assert not any(db == 'verify_two_nfs' for db, _ in state['subscribers'])
assert not os.path.exists(stub + '/unexpected'), open(stub + '/unexpected').read()
PY
}
cases=(slices restored policy-retry first-down ranges routing policy-data groups easdf nef)
faults=()
fails() { faults+=("$1|$2|$3"); } # FAULT CASES TEXT: with FAULT each of CASES fails, with TEXT in one of them
fails any-smf slices 'asked=2/1'
fails not-again slices 'again=no'
fails no-back-off slices 'back-off=no'
fails first-keeps restored 'ended=no policies=2 deleted=0'
fails second-released restored 'released=1'
fails to-the-other policy-retry 'AM=1/0 UE=1/0 left=0/2'
fails given-up policy-retry 'AM=0/0 UE=0/1 left=0/1'
fails refused-first first-down 'refused=1'
fails one-left first-down 'UE=0/0'
fails both-udrs ranges 'one: yes udr+udr-2'
fails wrong-udr ranges 'refused=yes udr'
fails not-refused ranges 'refused=no'
fails no-second-db 'ranges policy-data' 'no such database'
fails other-ausf routing 'ausf+ausf-2'
fails other-udm routing 'leaves: udm udm+udm-2'
fails one-udr-only policy-data 'udr-2: 0/0'
fails not-applied policy-data 'udr: 1/0'
fails no-new-subscription policy-data 'new=0'
fails all-subscribe-again policy-data 'others=1/0'
fails no-token-needed groups 'no-token=200'
fails no-groups groups 'one=udm+udm-2'
fails waits-long groups 'late'
fails warns-twice groups 'warned=2'
fails names-the-subscriber groups 'named=1'
fails any-easdf easdf 'both=0/2'
fails as-unknown nef 'nobody: 404'
fails asks-both nef '1: 201 udm+udm-2'
fails no-report nef 'report=0'
fails deleted-at-first nef '2: 201 udm-2 report=1 DELETE=204 udm;'
fails no-priority 'restored policy-retry first-down easdf' 'the NRF answers smf 403'
fails not-registered 'first-down routing groups nef' 'udm-2 is not registered'
fails no-start 'slices restored' 'smf-2 did not start'

# All of these runs take minutes one after the other: some at a time, and `run` gives what came out
one_run() { # NAME CASE FAULT
  local rc=0
  run "$@" || rc=$?
  echo "${rc}" >"${T}/$1/rc"
}
at_once="$(getconf _NPROCESSORS_ONLN)"
queue() {
  while (($(jobs -rp | grep -c .) >= at_once)); do sleep 0.2; done
  one_run "$@" &
}
queue good all ''
for c in "${cases[@]}"; do queue "alone-${c}" "${c}" ''; done
queue nothing nothing ''
queue stays all stays
for f in "${faults[@]}"; do
  IFS='|' read -r fault of _ <<<"${f}"
  for c in ${of}; do queue "fault-${fault}-${c}" "${c}" "${fault}"; done
done
wait
run() { return "$(cat "${T}/$1/rc")"; }
passes "${cases[@]}"
as_before "${T}/good" && ok "the base is as before" || nok "the base is not as before"
for f in "${faults[@]}"; do
  IFS='|' read -r fault of text <<<"${f}"
  good=yes logs=()
  for c in ${of}; do
    d="${T}/fault-${fault}-${c}" logs+=("${T}/fault-${fault}-${c}/log")
    grep -q "^FAIL ${c}: " "${d}/log" && [[ "$(cat "${d}/rc")" != 0 ]] && as_before "${d}" || good=no
  done
  [[ "${good}" == yes ]] && grep -qF -- "${text}" "${logs[@]}" && ok "${fault}: ${of} fails" || { nok "${fault}"; cat "${logs[@]}"; }
done
stops stays 'the UE of the base does not stop'
finish
