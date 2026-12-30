"""The kubectl and the helm of test-scenario.sh: cluster.py kubectl|helm ARGS...

A small model of the namespace: the Deployments of the base as rendered, the Secrets that are made,
and the release as the real helm renders the chart. An NF of the release reads the URI where its
pod spec says so, from the Secret that scenario.sh made. The state is in $STUB between two calls.
$FAULT is one deviation, a name that the model below asks for."""
import base64
import json
import os
import re
import subprocess
import sys

STUB, FILES, FAULT = os.environ['STUB'], os.environ['FILES'], os.environ.get('FAULT', '')
STATE = STUB + '/state.json'
UE = '999700000000001'
tool, args = sys.argv[1], sys.argv[2:]
line = ' '.join(args)


def fault(name):
    return FAULT == name


def end(text='', code=0):
    if text != '':
        print(text)
    json.dump(state, open(STATE, 'w'))
    sys.exit(code)


def refuse(why):
    print(f'{tool}: {why}: {line[:300]}', file=sys.stderr)
    end(code=1)


try:
    state = json.load(open(STATE))
except FileNotFoundError:
    items = json.load(open(FILES + '/base.json'))['items']
    state = {'replicas': {d['metadata']['name']: d['spec'].get('replicas', 1) for d in items}, 'secrets': {}, 'tls': {},
             'release': None, 'text': '', 'job': False, 'ambr': None, 'attached': None, 'users': [], 'gnb': None}
    if os.path.exists(FILES + '/tls.json'):  # made by the first run
        state['tls'] = json.load(open(FILES + '/tls.json'))


def option(name):
    return args[args.index(name) + 1]


def secret(key='password'):
    return base64.b64decode(state['secrets']['verify-helm-db'][key]).decode()


def docs():
    return state['release'] or []


def workload(name):
    return next(d for d in docs() if d['kind'] in ('Deployment', 'Job') and d['metadata']['name'] == 'chart-' + name)


def uri_of(name, var):
    """What the variable of the workload holds."""
    env = workload(name)['spec']['template']['spec']['containers'][0].get('env') or []
    ref = next(e for e in env if e['name'] == var)['valueFrom']['secretKeyRef']
    return base64.b64decode(state['secrets'][ref['name']][ref['key']]).decode()


def opens(name, var):
    host = 'mongodb-auth.nextg-demo.svc.cluster.local:27017/nextgcore'
    user, _, password = uri_of(name, var).removeprefix('mongodb://').removesuffix('@' + host).partition(':')
    encoded = secret().replace('@', '%40').replace('/', '%2F')
    return state['replicas']['mongodb-auth'] == 1 and user == 'nextgcore' and password == encoded


# --- helm ------------------------------------------------------------------------------------
if tool == 'helm':
    if args[0] == 'template':
        json.dump(state, open(STATE, 'w'))
        os.execv(os.environ['REAL_HELM'], ['helm'] + args)
    if args[0] == 'status':
        end(code=0 if state['release'] else 1)
    if args[0] == 'install':
        base = [n for n in 'amf ausf bsf nrf nssf pcf smf udm udr upf gnb ue'.split() if state['replicas'][n]]
        if base:
            refuse(f'{base} run beside the release')
        assert '--wait' in args and option('-n') == 'nextg-demo'
        version = re.search(r'secretVersion=([0-9a-f]{16})', line).group(1)
        assert version in state['tls'], 'the certificates are not of this version'
        rest = [a for a in args[1:] if a != '--wait']
        del rest[rest.index('--timeout'):rest.index('--timeout') + 2]
        r = subprocess.run([os.environ['REAL_HELM'], 'template'] + rest, capture_output=True, text=True)
        if r.returncode:
            refuse(r.stderr)
        import yaml  # here only: it takes longer than all the rest of a call
        state['text'] = r.stdout
        state['release'] = [d for d in yaml.safe_load_all(r.stdout) if d]
        if fault('install') or not opens('mongodb-init', 'MONGODB_URI'):
            print('Error: INSTALLATION FAILED: failed post-install: job chart-mongodb-init failed: BackoffLimitExceeded'
                  + (' ' + uri_of('mongodb-init', 'MONGODB_URI') if fault('install') else ''))
            end(code=1)
        state['job'] = True
        end('STATUS: deployed')
    if args[:3] == ['get', 'all', 'chart']:
        end(state['text'] + (secret() if fault('in-release') else ''))
    if args[:2] == ['uninstall', 'chart']:
        state['release'] = None
        end(code=1 if fault('stays') else 0)
    refuse('no such call')

# --- kubectl: what the script of the certificates asks -----------------------------------------
if args[:2] != ['-n', 'nextg-demo']:
    if args[:2] == ['get', 'secrets']:
        end(json.dumps({'items': [s for v in state['tls'].values() for s in v]}))
    if '--dry-run=client' in args or '--local' in args:
        json.dump(state, open(STATE, 'w'))
        os.execv(os.environ['REAL_KUBECTL'], ['kubectl'] + args)
    if args[:3] == ['create', '-f', '-']:
        import yaml
        s = json.loads(json.dumps(yaml.safe_load(sys.stdin), default=str))
        s['metadata']['creationTimestamp'] = '2026-01-01T00:00:00Z'
        state['tls'].setdefault(s['metadata']['labels']['nextg.io/nf-tls-ca'], []).append(s)
        json.dump(state['tls'], open(FILES + '/tls.json', 'w'))
        end()
    refuse('outside the namespace')

# --- kubectl in the namespace ------------------------------------------------------------------
args = args[2:]
line = ' '.join(args)
NFS = 'amf ausf bsf nrf nssf pcf smf udm udr upf'.split()


def pods():
    """name -> (Deployment, containers) of what runs, of the base and of the release."""
    out = {}
    for d in json.load(open(FILES + '/base.json'))['items']:
        if state['replicas'][d['metadata']['name']]:
            out[d['metadata']['name'] + '-x'] = d
    for d in docs():
        if d['kind'] == 'Deployment':
            out[d['metadata']['name'] + '-x'] = d
    return out


def app(d):
    return d['metadata']['labels'].get('app.kubernetes.io/name')


def names(d, kind='containers'):
    return [c['name'] for c in d['spec']['template']['spec'].get(kind) or []]


def attached():
    """The UE runs with a gNB on the AMF of the release."""
    gnb = open(STUB + '/gnb.yaml').read() if os.path.exists(STUB + '/gnb.yaml') else ''
    return state['release'] and state['replicas']['ue'] and state['replicas']['gnb'] \
        and 'address: chart-amf.' in gnb and 'upf_addr: chart-upf.' in gnb and not fault('no-session')


def log(name, container):
    d = pods()[name + '-x']
    if name.startswith('chart-') and container in ('udr', 'pcf'):
        opened = opens(container, 'DB_URI') and not (fault('pcf-without') and container == 'pcf')
        text = "INFO MongoDB URI: 'mongodb://***@mongodb-auth.nextg-demo.svc.cluster.local:27017/nextgcore'" if opened else 'started'
        if fault('in-log') and container == 'udr':
            text += '\n' + uri_of('udr', 'DB_URI')
        return text
    if name.startswith('chart-') and container == 'amf':
        return 'UE context storage armed: 0 of 0' if opens('amf', 'AMF_UE_CONTEXT_DB_URI') and not fault('amf-without') else 'started'
    if container == 'ue':
        unit, value = (6, 1000) if fault('other-ambr') else (2, 18250) if state['ambr'] else (8, 63)
        return f'PDU Session Establishment Accept: PDU session 1 established: type 1, AMBR DL unit {unit} value {value}' if attached() else ''
    return f'{container} of {app(d)}'


if args[0] == 'scale':
    name = args[1].split('/')[1]
    if name.startswith('chart-'):
        refuse('a Deployment of the release')
    if name == 'mongodb-auth' and args[2] == '--replicas=1' and 'verify-helm-db' not in state['secrets']:
        refuse('the database has no Secret')
    state['replicas'][name] = 0 if fault('base-off') and os.path.exists(STUB + '/password.json') and name == 'smf' else int(args[2].split('=')[1])
    end()
if args[0] == 'rollout':
    name = args[2].split('/')[1]
    end(code=0 if state['replicas'].get(name) else 1)
if args[0] == 'patch':
    for k, v in json.loads(args[-1])['data'].items():
        open(f'{STUB}/{k}', 'w').write(v)
    end()
if args[:2] == ['delete', 'job']:
    state['job'] = False
    end()
if args[:3] == ['delete', 'secret', '-l']:
    del state['tls'][args[3].split('=')[1]]
    end()
if args[:2] == ['delete', 'secret']:
    state['secrets'].pop(args[2], None)
    end()
if args[:3] == ['create', 'secret', 'generic']:
    d = option('--from-file').rstrip('/') if '--from-file' in args else args[-1].split('=', 1)[1]
    if any('from-literal' in a for a in args) or os.stat(d).st_mode & 0o077:
        refuse('the password can be read by others')
    state['secrets'][args[3]] = {f: base64.b64encode(open(f'{d}/{f}', 'rb').read()).decode() for f in os.listdir(d)}
    json.dump(state['secrets'][args[3]], open(STUB + '/password.json', 'w'))
    end()
if args[:2] == ['label', 'secret']:
    end(code=0 if 'nextg.io/scenario=verify-helm' in args else 1)
if args[0] == 'logs':
    if args[1] == 'job/chart-mongodb-init':
        end('NextGCore MongoDB initialization completed.' + (' ' + secret()[17:] if fault('in-seed') else ''))
    name = args[1].removeprefix('deploy/').removesuffix('-x')
    if name + '-x' not in pods() or (fault('no-logs') and args[1].endswith('-x')):
        refuse('no such pod')
    end(log(name, option('-c')))
if args[0] == 'exec':
    if 'deploy/mongodb-auth' in args:
        if 'mongodb://127.0.0.1:27017/nextgcore' in args:
            end('1' if fault('open') else 'MongoServerError: command aggregate requires authentication')
        js = args[-1]
        if 'exec mongosh --quiet "$DB_URI"' not in line:
            refuse('not as the NFs')
        if 'amf_ue_contexts' in js:
            end('0' if fault('no-context') or not attached() else '1')
        if 'updateOne' in js:
            state['ambr'] = 'value: 37, unit: 2' in js and 'value: 73, unit: 2' in js
            end('changed 0' if fault('no-record') else 'changed 1')
        end('1' if state['job'] and not fault('not-seeded') else '0')
    if 'deploy/ue' in args and ' ip -4 -o addr show uesimtun0' in line:
        end('3: uesimtun0    inet 10.45.0.2/16 scope global uesimtun0' if attached() else '')
    if 'deploy/chart-upf' in args and ' ping ' in line:
        end('10 packets transmitted, 0 received' if fault('no-ping') or args[-1] != '10.45.0.2' else '10 packets transmitted, 9 received')
    refuse('no such command')
if args[0] == 'get':
    hidden = [secret()] if state['secrets'] and args[-2:] == ['-o', 'json'] else []
    if args[1] == 'deployments':
        end(open(FILES + '/base.json').read())
    if args[1] == 'configmap':
        key = re.search(r'\{\.data\.(.*)\}', line).group(1).replace('\\.', '.')
        sys.stdout.write(open(f'{STUB}/{key}' if os.path.exists(f'{STUB}/{key}') else f'{FILES}/{key}').read())
        end()
    if args[1] == 'configmaps':
        found = [d for d in docs() if d['kind'] == 'ConfigMap']
        end(json.dumps(found + (hidden if fault('in-configmap') else [])))
    if args[1].startswith('pods,deployments,'):
        encoded = [h.replace('@', '%40').replace('/', '%2F') for h in hidden]
        end(json.dumps(list(pods().values()) + (encoded if fault('in-pod') else [])))
    if args[1] == 'events':
        end(json.dumps([base64.b64encode(h.encode()).decode() for h in hidden] if fault('in-event') else []))
    if args[1] == 'secret':
        end(json.dumps({'data': {} if fault('blind') else state['secrets'][args[2]]}))
    if args[1] == 'job':
        if not state['job']:
            refuse('NotFound')
        end(json.dumps({'spec': workload('mongodb-init')['spec'], 'status': {} if fault('job-runs') else {'succeeded': 1}}))
    if args[1] == 'deployment' and args[2].startswith('chart-') and 'availableReplicas' in line:
        end('' if fault('not-ready') and args[2] == 'chart-pcf' else '1')
    if args[1] == 'pods' and '-l' in args:
        label = option('-l')
        want = re.search(r'\((.*)\)', label).group(1).split(',') if ' in (' in label else [label.split('=')[1]]
        found = {n: d for n, d in pods().items() if app(d) in want}
        if 'restartCount' in line:
            end(' '.join(f"{c}={int(fault('restarted') and c == 'udr')}" for d in found.values() for c in names(d)))
        if 'initContainers' in line:
            end('\n'.join(' '.join([n] + names(d, 'initContainers') + names(d)) for n, d in found.items()))
        end('\n'.join('pod/' + n for n in found))
    if args[1:] == ['pods', '-o', 'wide']:
        end('\n'.join(pods()))
refuse('no such call')
