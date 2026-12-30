#!/usr/bin/env bash
# Self-tests of verify-helm, no cluster (CI runs every overlay's):
#   1. the render: mongodb-auth is not started, has its passwords from the Secret and no right;
#   2. values.py: the chart, rendered with its values, has the images, the group and the node of the
#      base, as on EKS and as on OpenShift, and leaks.py finds each form of the password;
#   3. scenario.sh against cluster.py, a kubectl and a helm with a small model of the namespace, which
#      renders the chart with the real helm: every case passes, each deviation fails its case with what
#      was seen, and after each run the base is as it was and no capture holds the password.
# Needs kubectl (kustomize only), helm, openssl, and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"
REAL_HELM="$(command -v helm)" || { echo "helm is needed" >&2; exit 1; }
export REAL_KUBECTL REAL_HELM

render
python3 - "${T}" <<'PY' && ok "the render" || nok "the render"
import copy, json, sys, yaml
T = sys.argv[1]
docs = [d for d in yaml.safe_load_all(open(T + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'mongodb-auth')
p = d['spec']['template']['spec']
(c,) = p['containers']
assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0
assert not p.get('securityContext') and not c.get('securityContext') and not any('hostPath' in v for v in p['volumes'])
env = {e['name']: e.get('value') or e['valueFrom']['secretKeyRef'] for e in c['env']}
key = lambda k: {'name': 'verify-helm-db', 'key': k}
assert env == {'MONGO_INITDB_ROOT_USERNAME': 'root', 'MONGO_INITDB_ROOT_PASSWORD': key('root'), 'DB_PASSWORD': key('password'), 'DB_URI': key('uri')}
assert get('Service', 'mongodb-auth')['spec']['clusterIP'] == 'None'
assert 'DB_PASSWORD' in get('ConfigMap', 'verify-helm')['data']['user.js']
assert not any(d['kind'] == 'Secret' for d in docs)
gnb = get('ConfigMap', 'nextgsim-configs')['data']['gnb.yaml']
open(T + '/gnb.yaml', 'w').write(gnb)
# The Deployments as deploy-eks.sh makes them: images of a registry, and of EKS a node for the UPF.
base = [d for d in docs if d['kind'] == 'Deployment']
for d in base:
    p = d['spec']['template']['spec']
    for c in p['containers']:
        c['image'] = 'registry.example:5000/nextg/' + c['image'].rsplit('/', 1)[-1].split(':')[0] + ':1a2b3c4d'
        c['imagePullPolicy'] = 'Always'
    if d['metadata']['name'] == 'upf':
        p['nodeSelector'] = {'nextg.io/dataplane': 'true'}
        p['volumes'].append({'name': 'dev-tun', 'hostPath': {'path': '/dev/net/tun'}})
json.dump({'items': base}, open(T + '/base.json', 'w'))
other = copy.deepcopy(base)
for d in other:
    p = d['spec']['template']['spec']
    p.pop('securityContext', None)
    p.pop('nodeSelector', None)
    for c in p.get('initContainers') or []:
        c['image'] = c['image'].replace('busybox:', 'registry.example:5000/nextg/busybox:')
json.dump({'items': other}, open(T + '/other.json', 'w'))
PY

for f in base other; do
  python3 "${here}/values.py" "${T}/${f}.json" >"${T}/${f}.yaml" \
    && "${REAL_HELM}" template chart "${here}/../../../helm/nextgcore" -n nextg-demo -f "${T}/${f}.yaml" >"${T}/chart-${f}.yaml" \
    && python3 - "${T}" "${f}" <<'PY' && ok "the values: ${f}" || nok "the values: ${f}"
import json, sys, yaml
T, f = sys.argv[1:]
base = {d['metadata']['name']: d['spec']['template']['spec'] for d in json.load(open(f'{T}/{f}.json'))['items']}
docs = [d for d in yaml.safe_load_all(open(f'{T}/chart-{f}.yaml')) if d]
pods = {d['metadata']['name'].removeprefix('chart-'): d['spec']['template']['spec'] for d in docs if d['kind'] in ('Deployment', 'Job')}
assert sorted(pods) == sorted('amf ausf bsf mongodb-init nrf nssf pcf smf udm udr upf'.split()), sorted(pods)
assert not any(d['kind'] in ('StatefulSet', 'PersistentVolumeClaim') for d in docs)
busybox = 'busybox:1.36' if f == 'base' else 'registry.example:5000/nextg/busybox:1.36'
for name, p in pods.items():
    for c in p.get('initContainers') or []:
        assert c['image'] == busybox, (name, c['image'])
    for c in (p.get('initContainers') or []) + p['containers']:
        assert c['resources']['limits']['cpu'] and c['resources']['limits']['memory'], (name, c['name'])
    if name == 'mongodb-init':
        assert p['containers'][0]['image'] == base['mongodb-auth']['containers'][0]['image']
        continue
    (c,) = p['containers']
    o = next(c for c in base[name]['containers'] if c['name'] == name)
    assert (c['image'], c['imagePullPolicy'], c['resources']) == (o['image'], 'Always', o['resources']), name
    if name != 'upf':
        assert (p.get('securityContext') or {}).get('fsGroup') == (999 if f == 'base' else None), name
assert pods['upf'].get('nodeSelector') == ({'nextg.io/dataplane': 'true'} if f == 'base' else None)
assert pods['upf']['containers'][0]['securityContext']['privileged']
assert next(v for v in pods['udm']['volumes'] if 'hnet' in v['name'])['secret']['secretName'] == 'udm-hnet-keys'
PY
done

mkdir "${T}/secret"
printf 'abcdefgh12345678@/ABCDEFGH87654321' >"${T}/secret/password"
{ echo abcdefgh12345678; echo ABCDEFGH87654321; echo 'u:abcdefgh12345678%40%2FABCDEFGH87654321@h'; } >"${T}/clear"
for before in '' x xy; do printf '%sabcdefgh12345678@/ABCDEFGH87654321' "${before}" | base64; done >"${T}/base64"
echo 'abcdefgh ABCDEFGH' >"${T}/without"
[[ "$(python3 "${here}/leaks.py" "${T}/secret" "${T}/clear" "${T}/base64" "${T}/without")" == "clear=4 base64=6 without=0" ]] \
  && ok "leaks.py" || nok "leaks.py: $(python3 "${here}/leaks.py" "${T}/secret" "${T}/clear" "${T}/base64" "${T}/without")"

for tool in kubectl helm; do
  printf '#!/usr/bin/env bash\nexec python3 "%s/cluster.py" %s "$@"\n' "${here}" "${tool}" >"${T}/bin/${tool}"
  chmod +x "${T}/bin/${tool}"
done
# The certificates take the most time, so all runs have the same ones.
mkdir "${T}/tls"
PATH="${T}/bin:${PATH}" STUB="${T}/tls" FILES="${T}" "${here}/../../../helm/nf-tls-secrets.sh" chart nextg-demo -f "${T}/base.yaml" >"${T}/tls/version" \
  && python3 -c 'import json, sys; json.dump(json.load(open(sys.argv[1]))["tls"], open(sys.argv[2], "w"))' "${T}/tls/state.json" "${T}/tls.json" \
  && ok "the certificates" || nok "the certificates"
as_it_was() { # DIR: the base runs as before, nothing is left, and no capture holds the password
  python3 - "${T}" "$1" "${here}" <<'PY'
import base64, json, os, subprocess, sys
T, run, here = sys.argv[1:]
state = json.load(open(run + '/stub/state.json'))
was = {d['metadata']['name']: d['spec'].get('replicas', 1) for d in json.load(open(T + '/base.json'))['items']}
assert state['replicas'] == was, {k: v for k, v in state['replicas'].items() if v != was[k]}
assert not state['secrets'] and not state['tls'] and not state['release'] and not state['job']
assert open(run + '/stub/gnb.yaml').read() == open(T + '/gnb.yaml').read()
os.makedirs(run + '/stub/secret', exist_ok=True)
open(run + '/stub/secret/password', 'wb').write(base64.b64decode(json.load(open(run + '/stub/password.json'))['password']))
files = [run + '/log'] + [os.path.join(run, 'scenario', f) for f in os.listdir(run + '/scenario')]
found = subprocess.run([sys.executable, here + '/leaks.py', run + '/stub/secret'] + files, capture_output=True, text=True, check=True).stdout
assert all(w.endswith('=0') for w in found.split()), found
PY
}
after_fault() { as_it_was "$1"; }

passes seed ready session store secret
as_it_was "${T}/good" && ok "the base is as it was" || nok "the base is as it was"

fails_all <<'LIST'
job-runs|seed|job=0
not-seeded|seed|subscribers=0
open|seed|without-password=answered
not-ready|ready|pcf= amf=1
pcf-without|ready|opened=udr,amf
amf-without|ready|opened=udr,pcf
no-session|session store secret|the UE has no session
no-record|session store secret|the record of the UE is not changed
other-ambr|session|down=1000000kbps
no-ping|session|ping=no
no-context|store|contexts=none
in-configmap|secret|configmaps=2
in-pod|secret|workloads=2
in-event|secret|events=2
in-log|secret|logs=2
in-seed|secret|logs=1
in-release|secret|release=2
blind|secret|secret=0
no-logs|secret|logs-of=0
LIST
stops_all <<'LIST'
restarted|containers restarted
install|the chart is not installed
stays|the base is not as it was
base-off|the base is not as it was
LIST
as_it_was "${T}/install" && ok "the base is as it was after a failed install" || nok "the base is as it was after a failed install"
finish
