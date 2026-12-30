#!/usr/bin/env bash
# Self-tests of verify-scp-nfs, no cluster (CI runs every overlay's):
#   1. the render: each NF sends its requests to the SCP and has the key to sign for them, and
#      none leaves the choice of the producer to it before a case says so; the DCCF and the LMF are
#      there and not started; the NRF differs from the base's in two settings; no published port and
#      no toggles;
#   2. scenario.sh with behind_scp.py as its kubectl. Every case passes, together and alone, and
#      each one fails on the deviations that it is there for. After every run the base has its
#      files, its environment and its pods back.
# Needs kubectl (kustomize only) and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016,SC2034  # ok and nok never fail; the stub expands later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"
root="$(cd "${here}/../../../.." && pwd)"
export OVERLAY="${here}" IDS="${root}/docker/rust/certs/nf-identities.txt" VERIFY_SETTLE=0

render
python3 - "${T}" "${root}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
rows = [l.split() for l in open(sys.argv[2] + '/docker/rust/certs/nf-identities.txt') if l.strip() and l[0] != '#']
ids = {r[0]: (r[1], r[2]) for r in rows}
SCP = 'http://scp.nextg-system.svc.cluster.local:7777'
nfs = 'amf ausf bsf nssf pcf smf udm udr ausf-2 pcf-2 smf-2 udm-2 udr-2 nef dccf lmf'.split()
for name in nfs:
    pod = get('Deployment', name)['spec']['template']
    c = pod['spec']['containers'][0]
    env = {e['name']: e.get('value') for e in c['env']}
    label = next(e for e in c['env'] if e['name'] == 'NF_NAME')['valueFrom']['fieldRef']['fieldPath']
    assert label == "metadata.labels['app.kubernetes.io/name']" and pod['metadata']['labels']['app.kubernetes.io/name'] == name, name
    assert env['NEXTGCORE_SBI_SCP'] == SCP and 'NEXTGCORE_SBI_SCP_DISCOVERY' not in env, name
    assert env['NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE'] == '/etc/nextgcore/cca/$(NF_NAME)-cca.key', name
    assert env['NEXTGCORE_SBI_CCA_CERT_FILE'] == '/etc/nextgcore/cca/$(NF_NAME)-cca.crt', name
    names = [e['name'] for e in c['env']]
    assert names.index('NF_NAME') < names.index('NEXTGCORE_SBI_CCA_CERT_FILE'), f'{name}: $(NF_NAME) is not expanded'
    assert {'name': 'cca', 'secret': {'secretName': f'nf-tls-{name}-cca', 'defaultMode': 0o440}} in pod['spec']['volumes'], name
    assert {'name': 'cca', 'mountPath': '/etc/nextgcore/cca', 'readOnly': True} in c['volumeMounts'], name
for name in ('dccf', 'lmf'):
    d = get('Deployment', name)
    pod = d['spec']['template']['spec']
    c = pod['containers'][0]
    env = {e['name']: e.get('value') for e in c['env']}
    type_, id_ = ids[name]
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0, name
    assert d['spec']['selector']['matchLabels']['app.kubernetes.io/name'] == name, name
    assert env[f'NEXTGCORE_{type_}_INSTANCE_ID'] == id_ and c['image'] == f'nextgcore-rust/{name}:latest' and c['name'] == name
    assert env['NEXTGCORE_NRF_TLS_CLIENT_CERT'].endswith(f'/{name}.crt') and env['NEXTGCORE_NRF_TLS_CLIENT_KEY'].endswith(f'/{name}.key')
    assert {'name': 'nf-tls', 'secret': {'secretName': f'nf-tls-{name}', 'defaultMode': 0o440}} in pod['volumes'], name
    assert c['volumeMounts'][0]['subPath'] == f'{name}.yaml' and ('--coordination' in env['NF_ARGS']) == (name == 'dccf')
    assert not any('hostPath' in v for v in pod['volumes']) and not c['securityContext']['allowPrivilegeEscalation'], name
scp = get('Deployment', 'scp')['spec']['template']['spec']['containers'][0]
assert [e['value'] for e in scp['env'] if e['name'] == 'RUST_LOG'] == ['info,nextgcore_scpd=debug']
config = yaml.safe_load(get('ConfigMap', 'verify-scp-chain-config')['data']['scp.yaml'])
assert config['scp']['sbi']['oauth2']['cca_trust_anchors'] and config['scp']['nf_instance_id'] == ids['scp'][1]
nrf = yaml.safe_load(get('ConfigMap', 'nextgcore-configs')['data']['nrf.yaml'])['nrf']
assert nrf['sbi']['oauth2']['cca_trust_anchors'] and nrf['discovery'] == {'validity_period': 1}
assert all(d['spec'].get('type', 'ClusterIP') == 'ClusterIP' for d in docs if d['kind'] == 'Service')
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
env = open(sys.argv[2] + '/deploy/eks/profiles/demo/profile.env').read().split('  verify-scp-nfs)')[1].split(';;')[0]
assert all(x in env for x in ('scp:nextgcore-scpd', 'dccf:nextgcore-dccfd', 'lmf:nextgcore-lmfd', 'nef:nextgcore-nefd',
                              'easdf:nextgcore-easdfd', 'nextgcore-easdfd/dns-udp'))
# What the stand-in gives scenario.sh is what the cluster has.
for nf in ('nrf', 'udr', 'udm', 'ausf', 'nssf', 'pcf', 'bsf', 'smf', 'amf'):
    open(f'{sys.argv[1]}/{nf}.yaml', 'w').write(get('ConfigMap', 'nextgcore-configs')['data'][f'{nf}.yaml'])
for name in ('gnb', 'ue'):
    open(f'{sys.argv[1]}/{name}.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data'][f'{name}.yaml'])
PY

stub_kubectl <<'STUB'
exec python3 "${OVERLAY}/behind_scp.py" "$@"
STUB
MORE_PODS=scp
# shellcheck source=../verify-two-nfs/test-cases.sh
source "${here}/../verify-two-nfs/test-cases.sh"
fails past-the-scp-sm-context-status callbacks 'SMF-AMF=0/1'
fails past-the-scp-sdmsubscription-notify callbacks 'UDM-AMF=0/1'
fails refused-sdm-notify callbacks 'UDM-SMF=1/0'
fails refused-policy-data-change-notify callbacks 'UDR-PCF=1/0'
fails no-update 'callbacks policy' 'change: updates=0'
fails nobody-told callbacks 'NRF-AMF: arrived=no'
fails no-record 'callbacks consent' 'the record is not changed'
fails chooses-always 'own access' 'first: udm-2 UDM=SCP UDR=SCP'
fails ausf-finds-itself auth 'UDM=NF UDR=SCP'
fails udm-2-finds-itself auth 'first: udm-2 UDM=SCP UDR=NF'
fails udm-finds-itself auth 'next: yes udm UDM=SCP UDR=NF'
fails refused-after-loss 'own auth' 'next: no'
fails pcf-finds-itself policy 'session: udr UDR=NF'
fails not-subscribed-again policy 'no subscription at the other UDR'
fails smf-finds-itself subscribed 'chosen: subscription=0/0 registration=0/0'
fails no-ambr subscribed 'AMBR=no'
fails record-stays subscribed 'released: record=200'
fails left-behind subscribed 'left=yes'
fails amf-finds-itself 'access sessions' 'vector: ausf-2 by NF'
fails confirms-elsewhere access 'confirmation: ausf by NF'
fails unsubscribes-elsewhere access 'unsubscribed: udm by NF'
fails no-nssf access 'NSSF by SCP(0 of 0)'
fails no-emergency sessions 'created=1/1'
fails a-timer sessions 'timer=yes'
fails two-pcfs sessions 'UE=1/0'
fails released-elsewhere sessions 'released=0/3'
fails not-released sessions 'released=0/0'
fails deleted-elsewhere sessions 'AM=1/0'
fails not-named sessions 'not-named=1'
fails one-holds-up-all restoration 'one UDM: 404/404 404/404 waiting=2/2'
fails waits-for-ever restoration 'both: 200/200 404/404 waiting=1/1'
fails nef-finds-itself events 'chosen: subscribe=0/0'
fails deletes-anywhere events 'delete=1/1'
fails asks-both events '1: 201 udm+udm-2'
fails without-consent consent 'none: 201'
fails goes-on consent 'deleted=no at the DCCF 204'
fails dccf-finds-itself consent 'UDM=NF'
fails lmf-finds-itself ranging 'NEF=0'
fails mapping-not-read ranging 'NEF=1 UE-asked=no'
fails ue-not-asked ranging 'UE-asked=no'
fails no-priority 'own auth policy subscribed access sessions' 'the NRF answers'
fails not-registered 'own auth subscribed access restoration events' 'udm-2 is not registered'
test_cases callbacks own auth policy subscribed access sessions restoration events consent ranging
finish
