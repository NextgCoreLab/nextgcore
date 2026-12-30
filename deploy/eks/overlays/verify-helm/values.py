"""The values of the release, from the Deployments of the demo base.

    values.py <deployments.json> <release>    the values file on stdout

The chart gets the images that the base runs, for its init containers too, and what the platform
gave the pods of the base: their group (none on OpenShift, which chooses one) and the node of the
UPF."""
import json
import sys

NFS = 'nrf amf smf upf ausf udm udr pcf nssf bsf'.split()
base = {d['metadata']['name']: d['spec']['template']['spec'] for d in json.load(open(sys.argv[1]))['items']}


def image(container):
    repository, _, tag = container['image'].rpartition(':')
    if not repository or '/' in tag or '@' in repository:
        sys.exit(f"{container['name']} has the image {container['image']}, without a tag")
    return {'repository': repository, 'tag': tag}


missing = [nf for nf in NFS + ['mongodb-auth'] if nf not in base]
if missing:
    sys.exit(f"the base has no {', '.join(missing)}")
own = {nf: next(c for c in base[nf]['containers'] if c['name'] == nf) for nf in NFS}
values = {nf: {'image': image(own[nf]), 'resources': own[nf].get('resources') or {}} for nf in NFS}
values['upf']['dataPlane'] = {
    'enabled': any((v.get('hostPath') or {}).get('path') == '/dev/net/tun' for v in base['upf'].get('volumes') or []),
    'nodeSelector': base['upf'].get('nodeSelector') or {}}
# The state of the UDR is not looked at here, and not every cluster has a volume for it.
values['udr']['durableState'] = {'type': 'emptyDir'}
values['amf']['ueContextStore'] = {'enabled': True}
(first,) = {c['image'] for nf in NFS for c in base[nf].get('initContainers') or [] if 'busybox' in c['image']}
limits = {'requests': {'cpu': '10m', 'memory': '32Mi'}, 'limits': {'cpu': '100m', 'memory': '64Mi'}}
values['global'] = {
    'siteId': 'verify-helm',
    'image': {'pullPolicy': own['amf'].get('imagePullPolicy') or 'IfNotPresent'},
    'initContainers': {'image': first, 'resources': limits},
    'fsGroup': (base['udr'].get('securityContext') or {}).get('fsGroup') or ''}
values['hnetKeys'] = {'existingSecret': 'udm-hnet-keys'}
values['mongodb'] = {
    'enabled': False,
    'uriSecret': {'name': 'verify-helm-db', 'key': 'uri'},
    'image': image(base['mongodb-auth']['containers'][0]),
    'init': {'resources': {'requests': {'cpu': '50m', 'memory': '128Mi'}, 'limits': {'cpu': '500m', 'memory': '512Mi'}}},
    'exporter': {'enabled': False}}
json.dump(values, sys.stdout, indent=1)  # JSON is YAML
