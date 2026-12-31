#!/usr/bin/env bash
# Self-tests of verify-update, no cluster (CI runs every overlay's):
#   1. the render: the database is not started, is on a volume and has no right;
#   2. old.py: the Deployments of 0.1.0 have the images of the registry of the base with the tag, its
#      resources, rights, group and node and no more, as on EKS and as on OpenShift;
#   3. start.sh: what each program of 0.1.0 is started with, and that no name or 0.0.0.0 is left where
#      it wants an address;
#   4. records.py: what is gone, changed or behind;
#   5. scenario.sh against cluster.py, a kubectl with a small model of the namespace: every case passes,
#      each deviation fails its case with what was seen, and after each run the base is as it was.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stand-ins expand for themselves
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" <<'PY' && ok "the render" || nok "the render"
import copy, json, sys, yaml
T = sys.argv[1]
docs = [d for d in yaml.safe_load_all(open(T + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'mongodb-update')
p = d['spec']['template']['spec']
(c,) = p['containers']
assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0
assert not p.get('securityContext') and not c.get('securityContext') and c['image'] == 'mongo:6.0'
assert p['volumes'] == [{'name': 'data', 'persistentVolumeClaim': {'claimName': 'verify-update-db'}}]
claim = get('PersistentVolumeClaim', 'verify-update-db')
assert claim['metadata']['namespace'] == 'nextg-demo' and 'storageClassName' not in claim['spec']
assert get('Service', 'mongodb')['spec']['selector'] == {'app.kubernetes.io/name': 'mongodb'}
for nf in 'nrf amf smf upf ausf udm udr pcf nssf bsf gnb ue'.split():
    assert get('Service', nf)['spec']['selector'] == {'app.kubernetes.io/name': nf}, nf
open(T + '/ue.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data']['ue.yaml'])
# The Deployments as deploy-eks.sh makes them: images of a registry, a tun device for the UPF, and of EKS a node for it.
base = [d for d in docs if d['kind'] == 'Deployment']
for d in base:
    p = d['spec']['template']['spec']
    for c in p['containers']:
        c['image'] = 'registry.example:5000/nextg/' + c['image'].rsplit('/', 1)[-1].split(':')[0] + ':1a2b3c4d'
        c['imagePullPolicy'] = 'Always'
    if d['metadata']['name'] == 'upf':
        p['nodeSelector'] = {'nextg.io/dataplane': 'true'}
        p.setdefault('volumes', []).append({'name': 'dev-tun', 'hostPath': {'path': '/dev/net/tun', 'type': 'CharDevice'}})
        p['containers'][0].setdefault('volumeMounts', []).append({'name': 'dev-tun', 'mountPath': '/dev/net/tun'})
json.dump({'items': base}, open(T + '/base.json', 'w'))
other = copy.deepcopy(base)
for d in other:
    p = d['spec']['template']['spec']
    p.pop('securityContext', None)
    p.pop('nodeSelector', None)
    if d['metadata']['name'] in ('ue', 'upf'):
        p['serviceAccountName'] = 'default'
        p['containers'].append({'name': 'e2e-tools', 'image': 'registry.example:5000/nextg/netshoot:v0.13'})
json.dump({'items': other}, open(T + '/other.json', 'w'))
PY

for f in base other; do
  python3 "${here}/old.py" "${T}/${f}.json" 0.1.0 >"${T}/old-${f}.json" \
    && python3 - "${T}" "${f}" <<'PY' && ok "old.py: ${f}" || nok "old.py: ${f}"
import json, sys
T, f = sys.argv[1:]
base = {d['metadata']['name']: d['spec']['template']['spec'] for d in json.load(open(f'{T}/{f}.json'))['items']}
old = {d['metadata']['name']: d for d in json.load(open(f'{T}/old-{f}.json'))['items']}
names = 'nrf amf smf upf ausf udm udr pcf nssf bsf gnb ue'.split()
assert sorted(old) == sorted('old-' + n for n in names)
host = lambda p: [v['hostPath']['path'] for v in p.get('volumes') or [] if 'hostPath' in v]
for n in names:
    d = old['old-' + n]
    labels = d['spec']['template']['metadata']['labels']
    assert labels == {'app.kubernetes.io/name': n, 'nextg.io/scenario': 'verify-update'} == d['spec']['selector']['matchLabels'] == d['metadata']['labels']
    assert d['spec']['replicas'] == 0
    p, b = d['spec']['template']['spec'], base[n]
    (c,), o = p['containers'], next(c for c in b['containers'] if c['name'] == n)
    assert c['image'] == f'registry.example:5000/nextg/{o["image"].split("/")[-1].split(":")[0]}:0.1.0', c['image']
    assert c['command'] == ['/bin/sh', '/etc/0.1.0/start.sh', n]
    for k in ('resources', 'securityContext', 'imagePullPolicy'):
        assert c.get(k) == o.get(k), (n, k)
    # 0.1.0 has no metrics port, so a probe of it would never pass.
    probe = c.get('readinessProbe') or {}
    assert 'httpGet' not in probe and bool(probe) == (n != 'ue'), (n, probe)
    assert n in ('upf', 'gnb', 'ue') or probe['tcpSocket'] == {'port': 7777}, (n, probe)
    for k in ('securityContext', 'nodeSelector', 'serviceAccountName'):
        assert p.get(k) == b.get(k), (n, k)
    assert host(p) == host(b) and host(p) in ([], ['/dev/net/tun']) and bool(host(p)) == (n in ('ue', 'upf')), n
    assert {m['name'] for m in c['volumeMounts']} == {v['name'] for v in p['volumes']}, n
    assert not any(k in p for k in ('hostNetwork', 'hostPID', 'initContainers'))
PY
done
python3 "${here}/old.py" "${T}/base.json" 1a2b3c4d >/dev/null 2>"${T}/same.txt" && nok "the tag of the base" \
  || { grep -qF 'nothing would be updated' "${T}/same.txt" && ok "the tag of the base is refused" || nok "the tag of the base"; }

# start.sh with stand-ins for the programs, which print their arguments, environment and file.
mkdir "${T}/old" "${T}/oldbin"
for p in nf-binary nr-gnb nr-ue; do
  printf '#!/bin/sh\necho "%s $*"; env | grep -E "^(AMF|SMF|AUSF|UDM|UDR|UPF)_" | sort; cat "$2"\n' "${p}" >"${T}/oldbin/${p}"
done
printf '#!/bin/sh\necho "10.0.0.$(printf %%s "$2" | wc -c | tr -d " ") STREAM $2"\n' >"${T}/oldbin/getent"
printf '#!/bin/sh\necho "ip $*"\n' >"${T}/oldbin/ip"
# The sed of the images is the one of GNU, whose -i has no argument of its own.
cat >"${T}/oldbin/sed" <<'STUB'
#!/usr/bin/env python3
import os, subprocess, sys
a = sys.argv[1:]
if a[0] == '-i':
    f = a[-1]
    out = subprocess.run(['/usr/bin/sed'] + a[1:], capture_output=True, text=True, check=True).stdout
    open(f, 'w').write(out)
else:
    os.execv('/usr/bin/sed', ['sed'] + a)
STUB
chmod +x "${T}/oldbin"/*
/usr/bin/sed -e "s#/etc/0.1.0/#${here}/0.1.0/#" -e "s#/tmp/#${T}/old/#" "${here}/0.1.0/start.sh" >"${T}/start.sh"
for name in nrf amf smf upf ausf udm udr pcf nssf bsf gnb ue; do
  PATH="${T}/oldbin:${PATH}" POD_IP=10.0.0.99 sh "${T}/start.sh" "${name}" >"${T}/old/${name}.out" 2>&1 || nok "start.sh ${name}"
done
python3 - "${T}/old" "${here}/0.1.0" <<'PY' && ok "start.sh" || nok "start.sh"
import sys, yaml
T, files = sys.argv[1:]
for n in 'nrf amf smf upf ausf udm udr pcf nssf bsf gnb ue'.split():
    head, out = [], open(f'{T}/{n}.out').read()
    program = {'gnb': 'nr-gnb', 'ue': 'nr-ue'}.get(n, 'nf-binary')
    extra = ' --pfcp-addr 10.0.0.99 --gtpu-addr 10.0.0.99' if n == 'upf' else ''
    assert f'{program} -c {T}/{n}.yaml{extra}\n' in out, (n, out[:300])
    now, was = yaml.safe_load(open(f'{T}/{n}.yaml')), yaml.safe_load(open(f'{files}/{n}.yaml'))
    text = open(f'{T}/{n}.yaml').read()
    assert '0.0.0.0' not in text and set(now) == set(was), n
    want = {'amf': ['AMF_SBI_ADDR=10.0.0.99', 'SMF_SBI_ADDR=smf', 'AUSF_SBI_ADDR=ausf'], 'ausf': ['UDM_SBI_ADDR=udm'],
            'udm': ['UDR_SBI_ADDR=udr'], 'smf': ['UPF_PFCP_ADDR=10.0.0.3', 'UPF_PFCP_PORT=8805'],
            'upf': ['ip addr add 10.45.0.1/16 dev ogstun']}.get(n, [])
    assert all(w + '\n' in out for w in want), (n, out[:600])
    if n == 'gnb':
        assert (now['amf_configs'][0]['address'], now['upf_addr'], now['link_ip'], now['gtp_ip']) == ('10.0.0.3', '10.0.0.3', '10.0.0.99', '10.0.0.99')
    if n == 'ue':
        assert now['gnb_search_list'] == ['10.0.0.3']
PY

list() { printf '%s\n' "$@"; }
b=("1 security.k a" "1 security.sqn 33" "2 security.k b" "2 security.sqn 5")
compare() { python3 "${here}/records.py" <(list "${b[@]}") <(list "$@") 1 2>/dev/null; }
[[ "$(compare "1 security.k a" "1 security.sqn 64" "1 imeisv x" "2 security.k b" "2 security.sqn 5")" == "subscribers=2 lost=0 changed=0 sqn=on" \
  && "$(compare "1 security.k a" "1 security.sqn 33" "2 security.k b" "2 security.sqn 5")" == *" sqn=back" \
  && "$(compare "1 security.k a" "1 security.sqn 64" "2 security.k b" "2 security.sqn 4")" == *" sqn=back" \
  && "$(compare "1 security.k c" "1 security.sqn 64")" == "subscribers=2 lost=1 changed=1 sqn=back" ]] && ok "records.py" || nok "records.py"

printf '#!/usr/bin/env bash\nexec python3 "%s/cluster.py" "$@"\n' "${here}" >"${T}/bin/kubectl"
chmod +x "${T}/bin/kubectl"
as_it_was() { # DIR: the base runs as before, and nothing of 0.1.0 is left
  python3 - "${T}" "$1" <<'PY'
import json, sys
T, run = sys.argv[1:]
state = json.load(open(run + '/stub/state.json'))
was = {d['metadata']['name']: d['spec'].get('replicas', 1) for d in json.load(open(T + '/base.json'))['items']}
assert state['replicas'] == was, {k: v for k, v in state['replicas'].items() if v != was.get(k)}
assert not state['old'] and not state['files'] and state['leads'] == 'mongodb'
assert open(run + '/stub/ue.yaml').read() == open(T + '/ue.yaml').read()
PY
}
after_fault() { as_it_was "$1"; }

passes before session added kept
as_it_was "${T}/good" && ok "the base is as it was" || nok "the base is as it was"

fails_all <<'LIST'
no-ping-before|before|ping=no
no-session|session added kept|the UE has no session
no-ping|session added|down=1000000kbps ping=no
built-in|before session added|down=100000kbps
changed|kept|changed=1
value-gone|kept|lost=1
sqn-back|kept|sqn=back
LIST
stops_all <<'LIST'
not-seeded|the database is not seeded
not-added|no subscriber added
old-not-ready|the UE has no session on 0.1.0
no-session-before|the UE has no session on 0.1.0
volume-lost|not every case gave what it must: session added kept
restarted|containers restarted
stays|the base is not as it was
stays-led|the base is not as it was
base-off|the base is not as it was
LIST
for f in not-added old-not-ready no-session-before volume-lost restarted; do
  as_it_was "${T}/${f}" && ok "the base is as it was after ${f}" || nok "the base is as it was after ${f}"
done
finish
