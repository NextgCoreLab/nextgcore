"""The kubectl of test-scenario.sh: cluster.py ARGS...

A small model of the namespace: the Deployments of the base as rendered, those that scenario.sh makes
for 0.1.0, the database on its volume, and where the Service `mongodb` leads. A UE has a session when
the NFs, the gNB and the UE of one release run, nothing of the other one does, and the database that
the Service leads to has its record. The state is in $STUB between two calls. $FAULT is one deviation,
a name that the model below asks for."""
import json
import os
import re
import sys

STUB, FILES, FAULT = os.environ['STUB'], os.environ['FILES'], os.environ.get('FAULT', '')
STATE = STUB + '/state.json'
FIRST, OTHER, ADDED = '999700000000001', '001010123456789', '999700000000102'
NFS = 'amf ausf bsf nrf nssf pcf smf udm udr upf'.split()
BASE = json.load(open(FILES + '/base.json'))['items']
args = sys.argv[1:]
line = ' '.join(args)


def fault(name):
    return FAULT == name


def end(text='', code=0):
    if text != '':
        print(text)
    json.dump(state, open(STATE, 'w'))
    sys.exit(code)


def refuse(why):
    print(f'kubectl: {why}: {line[:300]}', file=sys.stderr)
    end(code=1)


try:
    state = json.load(open(STATE))
except FileNotFoundError:
    state = {'replicas': {d['metadata']['name']: d['spec'].get('replicas', 1) for d in BASE}, 'old': {}, 'files': False,
             'leads': 'mongodb', 'db': {'left': {'x': 1}}, 'starts': 0, 'updated': False}
if args[:2] != ['-n', 'nextg-demo']:
    refuse('outside the namespace')
args = args[2:]
line = ' '.join(args)
runs = {n for n, r in state['replicas'].items() if r}


def option(name):
    return args[args.index(name) + 1]


def supi():
    f = STUB + '/ue.yaml'
    return re.search(r'9997\d{11}', open(f if os.path.exists(f) else FILES + '/ue.yaml').read()).group(0)


def attached(release):
    """The UE of `old` or of the base has a session."""
    want = {('old-' if release == 'old' else '') + n for n in NFS + ['gnb', 'ue']}
    other = {n if release == 'old' else 'old-' + n for n in NFS + ['gnb', 'ue']}
    record = state['db'].get(FIRST if release == 'old' else supi())
    if release == 'old' and fault('no-session-before') or release != 'old' and fault('no-session'):
        return None
    return record if want <= runs and not other & runs and {'mongodb-update'} <= runs and state['leads'] == 'mongodb-update' else None


def registered(release):
    """The authentication raises the SQN of the record."""
    record = attached(release)
    if record is None:
        return
    record['security.sqn'] = record.get('security.sqn', 1) + 32
    if release == 'old':
        return
    state['updated'] = True
    record['imeisv'] = 'new'
    if fault('sqn-back'):
        record['security.sqn'] = 1
    if fault('changed'):
        state['db'][OTHER]['security.k'] = 'another'
    if fault('value-gone'):
        state['db'][OTHER].pop('security.opc', None)


if args[0] == 'scale':
    name, n = args[1].split('/')[1], int(args[2].split('=')[1])
    if name not in state['replicas']:
        refuse('NotFound')
    if n and name.startswith('old-') and not state['files']:
        refuse('the files of 0.1.0 are not there')
    if n and name == 'old-smf' and 'old-upf' not in runs:
        refuse('the UPF has no address yet')
    if name == 'mongodb-update' and n:
        state['starts'] += 1
        if fault('volume-lost') and state['starts'] == 2:
            state['db'] = {}
    if not (fault('base-off') and state['updated'] and name == 'smf' and n):
        state['replicas'][name] = n
    runs = {k for k, r in state['replicas'].items() if r}
    if name == 'old-ue' and n:
        registered('old')
    if name == 'ue' and n:
        registered('new')
    end()
if args[0] == 'rollout':
    name = args[2].split('/')[1]
    end(code=0 if name in runs and not (fault('old-not-ready') and name == 'old-amf') else 1)
if args[:2] == ['patch', 'service']:
    leads = json.loads(args[-1])['spec']['selector']['app.kubernetes.io/name']
    if fault('stays-led') and leads == 'mongodb':
        refuse('the Service is not changed')
    state['leads'] = leads
    end()
if args[0] == 'patch':
    for k, v in json.loads(args[-1])['data'].items():
        open(f'{STUB}/{k}', 'w').write(v)
    end()
if args[0] == 'delete':
    if args[1] == 'deployments' and option('-l') == 'nextg.io/scenario=verify-update':
        if fault('stays') and state['updated']:
            end(code=1)
        for n in state['old']:
            state['replicas'].pop(n)
        state['old'] = {}
        end()
    if args[1:3] == ['configmap', 'verify-update-0-1-0']:
        state['files'] = False
        end()
    refuse('no such object')
if args[:3] == ['create', 'configmap', 'verify-update-0-1-0']:
    there = set(os.listdir(args[-1].split('=', 1)[1]))
    if not {n + '.yaml' for n in NFS + ['gnb', 'ue']} | {'start.sh'} <= there:
        refuse('a file is missing')
    state['files'] = True
    end()
if args[:2] == ['create', '-f']:
    for d in json.load(open(args[2]))['items']:
        state['old'][d['metadata']['name']] = d
        state['replicas'][d['metadata']['name']] = d['spec']['replicas']
    end()


def record(**more):
    r = {p: p for p in ('_id', 'imsi', 'security.k', 'security.opc', 'slice.0.sst')}
    return {**r, 'ambr': 1000000, **more}


if args[0] == 'exec' and args[1] == 'deploy/mongodb-update':
    if 'mongodb-update' not in runs:
        refuse('no such pod')
    js = args[-1]
    if js == 'db.dropDatabase()':
        state['db'] = {}
        end('{ ok: 1 }')
    if 'initialization completed' in js:
        if fault('not-seeded'):
            end('MongoServerError: E11000 duplicate key error')
        state['db'] = {FIRST: record(), OTHER: record()}
        end('NextGCore MongoDB initialization completed.')
    if 'insertOne' in js:
        assert 'downlink: {value: 73, unit: 2}' in js and ADDED in js
        state['db'][ADDED] = record(ambr=73000)
        end('added 2' if fault('not-added') else 'added 3')
    if 'createHash' in js:
        end('\n'.join(f'{i} {p} {v}' for i in sorted(state['db']) for p, v in state['db'][i].items()))
    refuse('no such script')
if args[0] in ('exec', 'logs'):
    name = args[1].removeprefix('deploy/')
    if name not in runs:
        refuse('no such pod')
    old, app = name.startswith('old-'), name.removeprefix('old-')
    r = attached('old' if old else 'new')
    ip = None if r is None else '10.45.0.2'
    assert option('-c') == app
    if args[0] == 'logs':
        if app == 'ue' and r is not None:
            down = 100000 if old != fault('built-in') else r['ambr']
            unit, value = (11, down // 1000000) if down >= 1000000 else (6, down // 1000)
            end(f'PDU Session Establishment Accept: PDU session 1 established: type 1, AMBR DL unit {unit} value {value}')
        end(f'{app} started')
    if app == 'ue' and ' ip -4 -o addr show ' in line:
        end(f'3: {args[-1]}    inet {ip}/24 scope global' if ip and args[-1] == ('uesimtun' if old else 'uesimtun0') else '')
    if app == 'upf' and ' ping ' in line:
        lost = args[-1] != ip or fault('no-ping-before' if old else 'no-ping')
        end('10 packets transmitted, 0 received' if lost else '10 packets transmitted, 9 received')
    refuse('no such command')
if args[0] == 'get':
    if args[1] == 'deployments':
        end(open(FILES + '/base.json').read())
    if args[1] == 'configmap':
        f = f'{STUB}/ue.yaml'
        sys.stdout.write(open(f if os.path.exists(f) else f'{FILES}/ue.yaml').read())
        end()
    if args[1] == 'pods' and '-l' in args:
        label = option('-l')
        if label == 'nextg.io/scenario=verify-update':
            found = [n for n in runs if n.startswith('old-')]
        else:
            want = re.search(r'\((.*)\)', label).group(1).split(',') if ' in (' in label else [label.split('=')[1]]
            found = [n for n in runs if n.removeprefix('old-') in want]
        if 'restartCount' in line:
            end(' '.join(f"{n}={int(fault('restarted') and n == 'udr')}" for n in found))
        end('\n'.join('pod/' + n for n in found))
    if args[1:] == ['pods', '-o', 'wide']:
        end('\n'.join(sorted(runs)))
refuse('no such call')
