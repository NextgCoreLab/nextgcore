#!/usr/bin/env python3
"""DTLS on N2 (TS 33.501 §9.2, #2688) for a rendered manifest stream: N2_DTLS=true of
deploy-eks.sh, for every profile and platform.

    n2_dtls.py RENDER        prints the changed render

The AMF gets the kernel SCTP backend (DTLS needs SCTP-AUTH, which the userspace one has not), the
port 38412 as SCTP, and amf.ngap.security with `mode: required`. Each gNB of this AMF gets
sctp_backend: kernel and n2_security. Each of these pods mounts the Secret n2-tls-<Deployment>
(k8s/n2-tls-secrets.sh) at /etc/nextgcore/n2, and the AMF knows which certificate may be which
gNB ID.

It runs before the image names are rewritten. A render that it does not understand is refused: a
second AMF, a gNB with another AMF as well, or a config with N2 security already. A gNB that knows
only another AMF (a test peer on its loopback) stays as it is.
"""
import json
import os
import re
import sys

import yaml

DIR = '/etc/nextgcore/n2'
DOMAIN = os.environ.get('N2_DOMAIN') or 'n2.example'
FILES = {'certificate': f'{DIR}/tls.crt', 'private_key': f'{DIR}/tls.key', 'ca': f'{DIR}/ca.crt'}


def fail(why):
    sys.exit(f'N2_DTLS: {why}')


def pod(deployment):
    return deployment['spec']['template']['spec']


def running(docs, image):
    """The Deployments with a container that runs the program of this image."""
    return [(d, c) for d in docs if d['kind'] == 'Deployment' for c in pod(d)['containers']
            if re.fullmatch(re.escape(image) + r':\S+', c.get('image', '')) and not c.get('command')]


def config_of(docs, deployment, is_it):
    """The one config file of this Deployment for which is_it(parsed) holds: its ConfigMap's data
    and the key in it."""
    spec, found = pod(deployment), []
    mounts = [m for c in spec['containers'] + spec.get('initContainers', []) for m in c.get('volumeMounts') or []]
    for v in spec.get('volumes') or []:
        source = v.get('configMap')
        for cm in docs:
            if not source or cm['kind'] != 'ConfigMap' or cm['metadata']['name'] != source['name']:
                continue
            used = {i['key'] for i in source.get('items') or []}
            if not used:
                paths = {m.get('subPath') for m in mounts if m['name'] == v['name']}
                used = set(cm['data']) if None in paths else paths
            found += [(cm['data'], key) for key in sorted(used & set(cm['data'])) if is_it(parsed(cm['data'][key]))]
    if len(found) != 1:
        fail(f'{deployment["metadata"]["name"]} has {len(found)} config files, not one')
    return found[0]


def parsed(text):
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return {}
    return doc if isinstance(doc, dict) else {}


def mount(deployment, container):
    """The Secret of this Deployment. It is for the group: the NFs do not run as root."""
    spec = pod(deployment)
    if any(v['name'] == 'n2-tls' for v in spec.get('volumes') or []):
        fail(f'{deployment["metadata"]["name"]} has a volume n2-tls already')
    spec.setdefault('volumes', []).append(
        {'name': 'n2-tls', 'secret': {'secretName': 'n2-tls-' + deployment['metadata']['name'], 'defaultMode': 0o440}})
    container.setdefault('volumeMounts', []).append({'name': 'n2-tls', 'mountPath': DIR, 'readOnly': True})
    spec['securityContext'] = {'fsGroup': 999, **(spec.get('securityContext') or {})}


def name(deployment):
    return f'{deployment["metadata"]["name"]}.{DOMAIN}'


def secure_gnb(docs, deployment, container, amf_name):
    """Returns the gNB ID, or None if this gNB has another AMF."""
    data, key = config_of(docs, deployment, lambda c: 'nci' in c and 'amf_configs' in c)
    config = parsed(data[key])
    own = [str(a['address']).split('.')[0] == 'amf' for a in config['amf_configs']]
    if not any(own):
        return None
    if not all(own):
        fail(f'the gNB {deployment["metadata"]["name"]} has more than one AMF')
    security = {'mode': 'required', **FILES, 'amf_name': amf_name}
    if 'n2_security' not in config:
        text = re.sub(r'^sctp_backend:.*\n?', '', data[key], flags=re.M).rstrip()
        data[key] = f'{text}\nsctp_backend: kernel\nn2_security: {json.dumps(security)}\n'
        if parsed(data[key]) != {**config, 'sctp_backend': 'kernel', 'n2_security': security}:
            fail(f'cannot add n2_security to {key}')
    elif config['n2_security'] != security:  # the same: another Deployment has this file too
        fail(f'{key} has n2_security already')
    mount(deployment, container)
    # As the gNB does it: the leading bits of its NR Cell Identity.
    return config['nci'] >> (36 - config['gnb_id_length'])


def secure_amf(docs, deployment, container, gnbs):
    data, key = config_of(docs, deployment, lambda c: 'ngap' in (c.get('amf') or {}))
    config = parsed(data[key])
    if 'security' in config['amf']['ngap']:
        fail(f'{key} has amf.ngap.security already')
    security = {'mode': 'required', **FILES, 'gnbs': gnbs}
    data[key] = re.sub(r'^( +)ngap:[ \t]*$', lambda m: f'{m[0]}\n{m[1]}  security: {json.dumps(security)}',
                       data[key], count=1, flags=re.M)
    config['amf']['ngap']['security'] = security
    if parsed(data[key]) != config:
        fail(f'cannot add amf.ngap.security to {key}')
    args = container.setdefault('args', [])
    if '--sctp-backend' in args:
        args[args.index('--sctp-backend') + 1] = 'kernel'
    else:
        args += ['--sctp-backend', 'kernel']
    mount(deployment, container)


def apply(docs):
    amfs = running(docs, 'nextgcore-rust/amf')
    if [d['metadata']['name'] for d, _ in amfs] != ['amf']:
        fail(f'the render must have the one AMF `amf`, not {[d["metadata"]["name"] for d, _ in amfs]}')
    amf, container = amfs[0]
    gnbs = []
    for deployment, c in running(docs, 'nextgsim-gnb'):
        gnb_id = secure_gnb(docs, deployment, c, name(amf))
        if gnb_id is not None:
            gnbs.append({'name': name(deployment), 'gnb_id': gnb_id})
    if not gnbs:
        fail('the render has no gNB of its AMF')
    secure_amf(docs, amf, container, gnbs)
    ports = [p for p in container['ports'] if p['containerPort'] == 38412]
    ports += [p for d in docs if d['kind'] == 'Service' for p in d['spec'].get('ports') or [] if p['port'] == 38412]
    for p in ports:
        p['protocol'] = 'SCTP'
    return gnbs


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    with open(argv[1]) as f:
        docs = [d for d in yaml.safe_load_all(f) if d]
    gnbs = apply(docs)
    yaml.safe_dump_all(docs, sys.stdout, default_flow_style=False)
    print('  N2 is under DTLS: the AMF and ' + ', '.join(f'{g["name"]} (gNB ID {g["gnb_id"]})' for g in gnbs),
          file=sys.stderr)


if __name__ == '__main__':
    main(sys.argv)
