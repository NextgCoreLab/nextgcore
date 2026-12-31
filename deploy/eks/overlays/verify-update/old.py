"""The Deployments of 0.1.0, from those of the demo base.

    old.py <deployments.json> <tag>    a List on stdout, for `kubectl create -f -`

`old-<name>` is the Deployment <name> of the base with the image of this tag and the files of 0.1.0:
the same registry, resources, rights, group and node, and none of the settings that 0.1.0 does not
have. Its pods have the name of the NF in their labels, so the Services of the base lead to them while
the base is stopped."""
import json
import sys

NAMES = 'nrf amf smf upf ausf udm udr pcf nssf bsf gnb ue'.split()
base = {d['metadata']['name']: d for d in json.load(open(sys.argv[1]))['items']}
tag = sys.argv[2]
missing = [n for n in NAMES if n not in base]
if missing:
    sys.exit(f"the base has no {', '.join(missing)}")


def old(name):
    pod = base[name]['spec']['template']['spec']
    c = next(c for c in pod['containers'] if c['name'] == name)
    repository, _, now = c['image'].partition('@')[0].rpartition(':')
    if not repository or '/' in now:
        sys.exit(f"{name} has the image {c['image']}, without a tag")
    if now == tag:
        sys.exit(f'{name} of the base has the tag {tag} already: nothing would be updated')
    host = [v for v in pod.get('volumes') or [] if 'hostPath' in v]
    mounts = [m for m in c.get('volumeMounts') or [] if m['name'] in [v['name'] for v in host]]
    container = {
        'name': name,
        'image': f'{repository}:{tag}',
        'command': ['/bin/sh', '/etc/0.1.0/start.sh', name],
        'env': [{'name': 'POD_IP', 'valueFrom': {'fieldRef': {'fieldPath': 'status.podIP'}}},
                {'name': 'RUST_LOG', 'value': 'info'}],
        'volumeMounts': [{'name': 'files', 'mountPath': '/etc/0.1.0', 'readOnly': True},
                         {'name': 'logs', 'mountPath': '/var/log/nextgcore'}] + mounts}
    for key in ('imagePullPolicy', 'resources', 'securityContext', 'ports', 'readinessProbe'):
        if c.get(key):
            container[key] = c[key]
    # 0.1.0 serves no metrics port and no /ready on it; its manifests ask for the port of the SBI.
    if 'httpGet' in container.get('readinessProbe', {}):
        container['readinessProbe'] = {'initialDelaySeconds': 5, 'periodSeconds': 10, 'tcpSocket': {'port': 7777}}
    spec = {k: pod[k] for k in ('securityContext', 'nodeSelector', 'serviceAccountName', 'imagePullSecrets') if pod.get(k)}
    spec['containers'] = [container]
    spec['volumes'] = [{'name': 'files', 'configMap': {'name': 'verify-update-0-1-0'}}, {'name': 'logs', 'emptyDir': {}}] + host
    labels = {'app.kubernetes.io/name': name, 'nextg.io/scenario': 'verify-update'}
    return {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': f'old-{name}', 'labels': labels},
            'spec': {'replicas': 0, 'strategy': {'type': 'Recreate'}, 'selector': {'matchLabels': labels},
                     'template': {'metadata': {'labels': labels}, 'spec': spec}}}


json.dump({'apiVersion': 'v1', 'kind': 'List', 'items': [old(n) for n in NAMES]}, sys.stdout, indent=1)
