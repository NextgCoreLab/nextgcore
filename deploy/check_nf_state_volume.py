#!/usr/bin/env python3
"""The state file of udmd (#1885), udrd (#2965) and smsfd is on a volume of its own.

Each keeps state in the file NEXTGCORE_<NF>_STATE_FILE names. udmd's is off unless
it is enabled; udrd's is on in k8s/ and in the Helm chart; smsfd's is on wherever
there is an SMSF, which the base and the chart's defaults do not have. This checks rendered
manifests (`helm template`, `kubectl kustomize`), offline:

  --nf NAME    the NF of the options after it, udm, udr or smsf. udm without it.
  --none FILE  the render has no Deployment, Service, ConfigMap or claim of it.
  --off FILE   its Deployment has no state file variable, no <nf>-state volume or
               mount, and the render no <nf>-state claim: it is memory-only.
  --on MODE:FILE  (MODE pvc or emptydir) its Deployment sets the variable to a
               file directly in the <nf>-state mount; the volume is a claim (pvc)
               or an emptyDir, and then without a claim in the render; the pod
               keeps an fsGroup so the non-root container can write it, and no
               container of the pod runs privileged or as root. For pvc: one
               replica, strategy Recreate, and a ReadWriteOnce(Pod) claim of that
               name in the render: one writer per file.

Every option may repeat. --self-test runs the checks against synthetic
manifests that must pass and fail; a check that silently stopped matching
would otherwise pass every render.
"""

import copy
import posixpath
import sys

import yaml

NFS = ('udm', 'udr', 'smsf')
ONE_WRITER_MODES = ('ReadWriteOnce', 'ReadWriteOncePod')


def _docs(path):
    with open(path) as f:
        return [d for d in yaml.safe_load_all(f) if isinstance(d, dict)]


def _deployments(docs, nf):
    return [d for d in docs if d.get('kind') == 'Deployment'
            and (d.get('metadata', {}).get('name') == nf
                 or d.get('metadata', {}).get('name', '').endswith('-' + nf))]


def _container(pod, nf):
    return next((c for c in pod.get('containers', []) if c.get('name') == nf), None)


def _claims(docs):
    return {d['metadata']['name']: d for d in docs
            if d.get('kind') == 'PersistentVolumeClaim'}


def _names(nf):
    return f'NEXTGCORE_{nf.upper()}_STATE_FILE', f'{nf}-state'


def check_off(docs, nf):
    env_name, volume = _names(nf)
    errs = []
    deps = _deployments(docs, nf)
    if not deps:
        return [f'no {nf} Deployment in the render']
    for d in deps:
        pod = d['spec']['template']['spec']
        c = _container(pod, nf) or {}
        if any(e.get('name') == env_name for e in c.get('env') or []):
            errs.append(f'{d["metadata"]["name"]}: {env_name} is set with durable state off')
        if any(v.get('name') == volume for v in pod.get('volumes') or []):
            errs.append(f'{d["metadata"]["name"]}: a {volume} volume with durable state off')
        if any(m.get('name') == volume for m in c.get('volumeMounts') or []):
            errs.append(f'{d["metadata"]["name"]}: a {volume} mount with durable state off')
    for name in _claims(docs):
        if name == volume or name.endswith('-' + volume):
            errs.append(f'PersistentVolumeClaim {name} rendered with durable state off')
    return errs


def check_none(docs, nf):
    """No object of an optional NF: nothing named <nf>, <nf>-... or <release>-<nf>..."""
    return [f'{d["kind"]} {d["metadata"]["name"]} rendered without {nf}' for d in docs
            if nf in (d.get('metadata', {}).get('name') or '').split('-')]


def check_on(docs, mode, nf):
    env_name, volume = _names(nf)
    deps = _deployments(docs, nf)
    if len(deps) != 1:
        return [f'expected one {nf} Deployment, found {len(deps)}']
    d = deps[0]
    name = d['metadata']['name']
    pod = d['spec']['template']['spec']
    c = _container(pod, nf)
    if c is None:
        return [f'{name}: no {nf} container']
    errs = []
    env = next((e for e in c.get('env') or [] if e.get('name') == env_name), None)
    mount = next((m for m in c.get('volumeMounts') or [] if m.get('name') == volume), None)
    vol = next((v for v in pod.get('volumes') or [] if v.get('name') == volume), None)
    if env is None or not env.get('value'):
        errs.append(f'{name}: {env_name} is not set')
    if mount is None:
        errs.append(f'{name}: no {volume} mount on the {nf} container')
    elif mount.get('readOnly'):
        errs.append(f'{name}: the {volume} mount is read-only')
    elif mount.get('subPath'):
        errs.append(f'{name}: the {volume} mount uses a subPath')
    if env and env.get('value') and mount and \
            posixpath.dirname(env['value']) != posixpath.normpath(mount['mountPath']):
        errs.append(f'{name}: {env_name}={env["value"]} is not in the mount {mount["mountPath"]}')
    if vol is None:
        errs.append(f'{name}: no {volume} volume')
    elif mode == 'emptydir':
        if 'emptyDir' not in vol:
            errs.append(f'{name}: the {volume} volume is not an emptyDir: {vol}')
        errs += [f'PersistentVolumeClaim {c} rendered and not used' for c in _claims(docs)
                 if c == volume or c.endswith('-' + volume)]
    elif mode == 'pvc':
        claim = (vol.get('persistentVolumeClaim') or {}).get('claimName')
        if not claim:
            errs.append(f'{name}: the {volume} volume is not a claim: {vol}')
        else:
            pvc = _claims(docs).get(claim)
            if pvc is None:
                errs.append(f'{name}: claim {claim} is not in the render')
            else:
                modes = pvc.get('spec', {}).get('accessModes') or []
                if not modes or any(m not in ONE_WRITER_MODES for m in modes):
                    errs.append(f'claim {claim}: accessModes {modes}, not one-writer')
        replicas = d['spec'].get('replicas', 1)
        if replicas != 1:
            errs.append(f'{name}: replicas {replicas} share one state file')
        strategy = (d['spec'].get('strategy') or {}).get('type')
        if strategy != 'Recreate':
            errs.append(f'{name}: strategy {strategy or "RollingUpdate (default)"}, '
                        'so the old and new pod write one file')
    if (pod.get('securityContext') or {}).get('fsGroup') is None:
        errs.append(f'{name}: no pod fsGroup; the non-root {nf}d cannot write the volume')
    for k in pod.get('initContainers', []) + pod.get('containers', []):
        sc = k.get('securityContext') or {}
        if sc.get('privileged') or sc.get('runAsUser') == 0 or sc.get('allowPrivilegeEscalation'):
            errs.append(f'{name}: container {k.get("name")} securityContext weakened: {sc}')
    return errs


def _synthetic(mode, nf):
    """A Deployment and claim as k8s/ and the chart render them."""
    env_name, volume = _names(nf)
    dep = {'kind': 'Deployment', 'metadata': {'name': nf}, 'spec': {
        'replicas': 1, 'strategy': {'type': 'Recreate'},
        'template': {'spec': {
            'securityContext': {'fsGroup': 999},
            'initContainers': [{'name': 'wait-nrf'}],
            'containers': [{'name': nf,
                            'env': [{'name': env_name, 'value': f'/var/lib/nextgcore/{nf}-state.json'}],
                            'volumeMounts': [{'name': volume, 'mountPath': '/var/lib/nextgcore'}]}],
            'volumes': [{'name': volume, 'persistentVolumeClaim': {'claimName': volume}}
                        if mode == 'pvc' else {'name': volume, 'emptyDir': {}}]}}}}
    pvc = {'kind': 'PersistentVolumeClaim', 'metadata': {'name': volume},
           'spec': {'accessModes': ['ReadWriteOnce']}}
    return [dep, pvc] if mode == 'pvc' else [dep]


def _cases(nf):
    def pod(docs):
        return docs[0]['spec']['template']['spec']

    def mutate(mode, fn):
        docs = copy.deepcopy(_synthetic(mode, nf))
        fn(docs)
        return docs

    off = mutate('emptydir', lambda d: (pod(d)['containers'][0].update(env=[], volumeMounts=[]),
                                        pod(d).update(volumes=[])))
    return [
        ('pvc renders pass', check_on(_synthetic('pvc', nf), 'pvc', nf), False),
        ('emptydir renders pass', check_on(_synthetic('emptydir', nf), 'emptydir', nf), False),
        ('memory-only passes off', check_off(off, nf), False),
        ('enabled render fails off', check_off(_synthetic('pvc', nf), nf), True),
        ('a stray claim fails off', check_off(off + [_synthetic('pvc', nf)[1]], nf), True),
        ('no env', check_on(mutate('pvc', lambda d: pod(d)['containers'][0].update(env=[])), 'pvc', nf), True),
        ('no mount', check_on(mutate('pvc', lambda d: pod(d)['containers'][0].update(volumeMounts=[])), 'pvc', nf), True),
        ('no volume', check_on(mutate('pvc', lambda d: pod(d).update(volumes=[])), 'pvc', nf), True),
        ('env outside the mount', check_on(mutate('pvc', lambda d: pod(d)['containers'][0]['env'][0].update(
            value=f'/tmp/{nf}-state.json')), 'pvc', nf), True),
        ('emptyDir where a claim is wanted', check_on(_synthetic('emptydir', nf), 'pvc', nf), True),
        ('a stray claim with an emptyDir', check_on(
            _synthetic('emptydir', nf) + [_synthetic('pvc', nf)[1]], 'emptydir', nf), True),
        ('claim missing from the render', check_on(_synthetic('pvc', nf)[:1], 'pvc', nf), True),
        ('ReadWriteMany claim', check_on(mutate('pvc', lambda d: d[1]['spec'].update(
            accessModes=['ReadWriteMany'])), 'pvc', nf), True),
        ('two replicas', check_on(mutate('pvc', lambda d: d[0]['spec'].update(replicas=2)), 'pvc', nf), True),
        ('RollingUpdate', check_on(mutate('pvc', lambda d: d[0]['spec'].pop('strategy')), 'pvc', nf), True),
        ('no fsGroup', check_on(mutate('pvc', lambda d: pod(d).pop('securityContext')), 'pvc', nf), True),
        ('root container', check_on(mutate('emptydir', lambda d: pod(d)['containers'][0].update(
            securityContext={'runAsUser': 0})), 'emptydir', nf), True),
        ('read-only mount', check_on(mutate('pvc', lambda d: pod(d)['containers'][0]['volumeMounts'][0].update(
            readOnly=True)), 'pvc', nf), True),
        ('no Deployment', check_off([], nf), True),
        ('nothing of it', check_none([{'kind': 'Service', 'metadata': {'name': 'amf'}}], nf), False),
        ('a Deployment where none is wanted', check_none(off, nf), True),
        ('a stray claim where none is wanted', check_none(
            [{'kind': 'PersistentVolumeClaim', 'metadata': {'name': f't-{nf}-state'}}], nf), True),
    ]


def self_test():
    cases = [(f'{nf}: {name}', errs, want) for nf in NFS for name, errs, want in _cases(nf)]
    other = _synthetic('pvc', 'udr')
    cases.append(('udm: the state file of udr', check_on(other, 'pvc', 'udm'), True))
    bad = [f'{name}: expected {"failure" if want else "pass"}, got {errs}'
           for name, errs, want in cases if bool(errs) != want]
    for b in bad:
        print(f'self-test: {b}', file=sys.stderr)
    print(f'self-test: {len(cases) - len(bad)}/{len(cases)} cases as expected')
    return 1 if bad else 0


def main(argv):
    if argv[1:] == ['--self-test']:
        return self_test()
    args, errs, n, nf = argv[1:], [], 0, 'udm'
    if not args or len(args) % 2:
        print(__doc__, file=sys.stderr)
        return 2
    for opt, val in zip(args[::2], args[1::2]):
        if opt == '--nf' and val in NFS:
            nf = val
            continue
        if opt == '--off':
            found = check_off(_docs(val), nf)
        elif opt == '--none':
            found = check_none(_docs(val), nf)
        elif opt == '--on' and val.split(':', 1)[0] in ('pvc', 'emptydir') and ':' in val:
            mode, path = val.split(':', 1)
            found, val = check_on(_docs(path), mode, nf), path
        else:
            print(__doc__, file=sys.stderr)
            return 2
        errs += [f'{val}: {e}' for e in found]
        n += 1
    for e in errs:
        print(e, file=sys.stderr)
    print(f'{n} render(s) checked, {len(errs)} problem(s)')
    return 1 if errs else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
