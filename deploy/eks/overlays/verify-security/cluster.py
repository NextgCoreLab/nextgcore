"""The kubectl of test-scenario.sh: a small model of the UE, of the UDM, the MB-SMF, the SCP and the NRF in
the production profile, and of the pod `callers`.

It knows the calls that scenario.sh makes. A request of a caller is answered by the certificate, by
what the token says and by the rule of the operation, with the statuses and the texts that the real
NFs gave to the same requests. The state is in $STUB between two calls. $FAULT is one deviation, a
name that the model below asks for."""
import json
import os
import re
import sys
import time

STUB = os.environ['STUB']
FAULT = os.environ.get('FAULT', '')
STATE = STUB + '/state.json'
IDS = {}
for line in open(os.environ['IDS']):
    if line.strip() and line[0] != '#':
        name, kind, uuid = line.split()[:3]
        IDS[name] = (uuid, kind)
SMF = '6b1d7e3c-de00-4000-8000-0000000005f0'  # nextg-demo has an ID of its own for it
BASE = ['amf', 'ausf', 'bsf', 'nrf', 'nssf', 'pcf', 'smf', 'udm', 'udr']
# Which NF types get a token for a service (allowedNfTypes).
USERS = {'nudm-uecm': ['AMF', 'SMF'], 'nudm-sdm': ['AMF', 'SMF'], 'nausf-auth': ['AMF', 'NSWOF'], 'nmbsmf-mbssession': ['NEF']}
GUAMI = {'plmnId': {'mcc': '999', 'mnc': '70'}, 'amfId': '020040'}

NRF = '''nrf:
      sbi:
        server:
          - tls:
              client_auth: optional
'''
CORE = ['amf', 'ausf', 'pcf', 'smf', 'udm']


def fault(name):
    return FAULT == name


def end(text='', code=0):
    if text != '':
        print(text)
    json.dump(state, open(STATE, 'w'))
    sys.exit(code)


def answer(status, body=None, location=''):
    end(f'{json.dumps(body) if body is not None else ""}\n{location}\n{status}')


def refuse(status, **more):
    answer(status, {'status': status, **more})


def start_ue():
    """The UE registers and gets its session, unless the UDM refuses the tokens of the core."""
    refused = state['issuer'] != IDS['nrf'][0] and not fault('any-issuer') or bool(state['old-key'])
    refused = refused or (fault('ue-stays-away') and state['left'])
    refused = refused or (state['relay'].get('amf', {}).get('NEXTGCORE_SBI_SCP') and not state['pods']['scp'] and not fault('past-the-scp'))
    state['ue'] = {'up': not refused, 'rejected': refused and not fault('no-reject')}
    if refused:
        return
    state['amf'] = None if fault('no-registration') else \
        {'amfInstanceId': IDS['amf-2' if fault('other-amf') else 'amf'][0], 'guami': GUAMI}
    state['smf'] = {'smfInstanceId': IDS['smf-2'][0] if fault('other-smf') else SMF, 'pduSessionId': 1}
    relayed('amf', 'PUT', 'amf-3gpp-access')
    relayed('smf', 'PUT', 'smf-registrations/1')


def relayed(nf, method, resource):
    """The SCP has a line for a request of an NF that has it."""
    if state['relay'].get(nf, {}).get('NEXTGCORE_SBI_SCP') and not fault('past-the-scp'):
        if state['relay'][nf].get('NEXTGCORE_SBI_SCP_DISCOVERY') and not fault('not-by-the-scp'):
            state['scp'].append(f'SCP: {method} /nudm-uecm/v1/<redacted>/registrations/{resource} -> https://udm:7777 '
                                f'(producer {IDS["udm"][0]}, attempt 1)')


try:
    state = json.load(open(STATE))
except FileNotFoundError:
    state = {'pods': {'mbsmf': 0, 'scp': 0}, 'scp': [], 'relay': {}, 'record': {}, 'nrf': NRF, 'running': NRF, 'issuer': IDS['nrf'][0], 'profiles': [], 'tokens': {}, 'mbs': [], 'left': False, 'old-key': []}
    start_ue()


# --- the callers -------------------------------------------------------------------------------
def token(cert, nf_id, kind, peer, service):
    """What the NRF says to a request for a token."""
    owner = next((n for n in IDS if IDS[n] == (nf_id, kind)), None)
    if (cert == '-' and not fault('nobody-gets-one')) or (cert not in ('-', owner) and not fault('any-name')):
        end('400 invalid_client')
    if kind not in USERS[service] and not fault('any-type'):
        end('400 unauthorized_client')
    if owner != 'pcf' and owner not in state['profiles']:
        end('400 invalid_client')
    if peer == 'MB_SMF' and not state['pods']['mbsmf']:
        end('400 invalid_client')
    state['tokens'][f'{cert}-{peer}'] = {'owner': owner, 'peer': peer, 'service': service, 'good': True}
    end('token')


def ask(cert, name, host, method, path, body=None):
    """The listener of the production profile, and then the UDM or the MB-SMF."""
    if host.startswith('scp'):
        assert state['pods']['scp'], 'no SCP'
        if cert == '-' and not fault('scp-asks-nobody'):
            answer('000')
        cert = 'smf-2' if cert == '-' else cert
        if ':' in name:
            # The SCP asks for the token with the certificate of the consumer, if the NRF takes it.
            assert host == 'scp' and 'trusted_xfcc_terminators' in state['running'], 'the SCP gets no token'
            uuid, kind, peer, service = name.split(':')
            if IDS[cert] != (uuid, kind) and not fault('scp-takes-any-name'):
                refuse(403, cause='ACCESS_TOKEN_DENIED')
            assert peer == 'UDM' and kind in USERS[service], name
            udm(cert, method, path, body)
        host = host.split('/')[1]
    if host == 'udm' and not state['pods'].get('udm', 1) or host == 'mbsmf' and not state['pods']['mbsmf']:
        answer('000')
    if (cert == '-' and not fault('no-client-check')) or (cert == 'foreign' and not fault('any-ca')):
        answer('000')
    held = state['tokens'].get(name)
    service = path.split('/')[0]
    if name == '-' and not fault('no-token-check'):
        refuse(401)
    if held:
        if not held['good'] and not fault('no-signature-check'):
            refuse(401)
        if host == 'udm' and state['issuer'] != IDS['nrf'][0] and not fault('any-issuer'):
            refuse(403, cause='ACCESS_TOKEN_CLAIM_MISMATCH', invalidParams=[{'param': 'aud' if fault('other-claim') else 'iss'}])
        if held['peer'] != {'udm': 'UDM', 'mbsmf': 'MB_SMF'}[host] and not fault('any-audience'):
            refuse(403, cause='ACCESS_TOKEN_CLAIM_MISMATCH', invalidParams=[{'param': 'aud'}])
        if held['service'] not in (service, 'nausf-auth') and not fault('any-service'):
            refuse(403)
        if cert not in ('-', 'foreign') and held['owner'] != cert and not fault('any-holder'):
            refuse(401)
    (udm if host == 'udm' else mbsmf)(cert, method, path, body)


def udm(cert, method, path, body):
    assert path.startswith('nudm-uecm/v1/imsi-999700000000001/registrations/'), path
    resource, _, query = path.split('/', 4)[4].partition('?')
    which = {'amf-3gpp-access': 'amf', 'smf-registrations/1': 'smf'}[resource]
    if method == 'GET':
        answer(200, state[which]) if state[which] else refuse(404)
    kind, body = IDS[cert][1], json.loads(body) if body else {}
    of_its_type = kind == which.upper()
    if method == 'PUT':
        # Its body is what the UDM has, so the instance in it is not the caller.
        assert body == state[which], 'the body is not the registration'
        if fault(f'{which}-by-{kind.lower()}') and (of_its_type or which == 'amf'):
            state[which] = {**body, 'registrationTime': 'now'}
            answer(200, state[which])
    elif fault(f'{which}-ends') or ('smf-instance-id=' in query and fault('query-counts')):
        assert method == 'DELETE' or body == {'guami': GUAMI, 'purgeFlag': True}, body
        state[which] = None
        answer(204)
    if fault(f'{which}-changes'):
        state[which] = {**state[which], 'changed': True}
    refuse(403)


def mbsmf(cert, method, path, body):
    root = 'nmbsmf-mbssession/v1/mbs-sessions'
    if path == root and method == 'POST':
        assert json.loads(body)['mbsSession']['tmgiAllocReq'] is True
        state['mbs'].append([f'mbs-sess-{1798641165079269 + len(state["mbs"])}', cert])
        answer(201, {'mbsSession': {}}, f'https://mbsmf:7777/{root}/{state["mbs"][-1][0]}')
    if path == root:
        mine = [s for s, owner in state['mbs'] if owner == cert or fault('lists-all')]
        answer(200, {'mbsSessions': [{'mbsSessionId': s} for s in mine[:0 if fault('lists-none') else None]]})
    session = path.split('/')[-1]
    owner = dict(map(tuple, state['mbs'])).get(session)
    if owner is None:
        refuse(404, cause='SESSION_NOT_FOUND')
    if method == 'GET':
        answer(200, {'mbsSessionId': session}) if cert == owner or fault('reads-all') else refuse(403)
    if cert != owner and not fault('ends-all'):
        refuse(403)
    state['mbs'] = [s for s in state['mbs'] if s[0] != session or fault('never-ends')]
    answer(204)


def nswo(name, network, imsi):
    """The AUSF and the UDM: who asks, for which network, and what the record allows."""
    assert sys.stdin.read() == '00aa 00bb\n' and imsi == '999700000000001'
    assert state['tokens'][f'{name}-AUSF']['service'] == 'nausf-auth'
    if network != '5G:NSWO' and not fault('nswof-for-the-5gs'):
        end('403 SERVING_NETWORK_NOT_AUTHORIZED')
    if IDS[name][1] != 'NSWOF' and not fault('amf-for-a-wlan'):
        end('403')
    if not state['record'].get('security.nswoAllowed') and not fault('nswo-for-all'):
        end('403 AUTHENTICATION_REJECTED')
    state['kausf-of-the-wlan'] = fault('kausf-replaced')
    end(f'EAP_AKA_PRIME AUTHENTICATION_SUCCESS msk={"other" if fault("other-msk") else "same"} '
        f'kSeaf={"yes" if fault("kseaf-too") else "no"}')


def caller(what, *more):
    if what == 'register':
        name, uuid, kind = more
        assert IDS[name] == (uuid, kind) and name != 'pcf', more
        if fault('no-profile'):
            end('403')
        state['profiles'] = sorted({*state['profiles'], name})
        end('201')
    if what == 'leave':
        assert IDS[more[0]][0] == more[1]
        state['profiles'] = [p for p in state['profiles'] if p != more[0]]
        end('204')
    if what == 'token':
        token(*more)
    if what == 'foreign':
        assert IDS[more[0]][0] == more[1]
        end(code=1 if fault('no-openssl') else 0)
    if what == 'changed':
        state['tokens']['changed'] = {**state['tokens'][f'{more[0]}-{more[1]}'], 'good': False}
        end()
    if what == 'plain':
        end('200' if fault('clear-too') else '000')
    assert what == 'ask', what
    ask(*more)


# --- the calls -----------------------------------------------------------------------------------
args = sys.argv[1:]
assert args[:2] == ['-n', 'nextg-demo'], args
args = args[2:]
text = ' '.join(args)
if args[:3] == ['exec', '-i', 'deploy/callers']:
    assert args[3:9] == ['-c', 'callers', '--', 'sh', '/verify/caller.sh', 'nswo'], args
    nswo(*args[9:])
if 'name=mongodb' in text:
    end('mongodb-0')
if args[:2] == ['exec', 'mongodb-0']:
    assert "updateOne({imsi: '999700000000001'}" in args[-1], args
    if fault('no-such-record'):
        end('matched 0')
    if '$unset' in args[-1]:
        state['record'] = {}
    for name in ('security.nswoAllowed', 'sor_info'):
        if '$set' in args[-1] and name in args[-1]:
            state['record'][name] = True
    end('matched 1')
if args[:3] == ['get', 'configmap', 'nextgsim-configs']:
    end('imsi: 1\nkey: [0x00, 0xAA]\nop: [0x00, 0xBB]\nop_type: Opc')
if args[:2] == ['exec', 'deploy/callers']:
    assert args[2:7] == ['-c', 'callers', '--', 'sh', '/verify/caller.sh'], args
    caller(*args[7:])
if args[0] == 'exec' and 'nextgcore_nrf_registered' not in text and text.endswith('http://127.0.0.1:9090/metrics'):
    end(f'nextgcore_nrf_registered {0 if fault("never-registers") and args[1] == "deploy/mbsmf" else 1}')
if args[:2] == ['exec', 'deploy/ue']:
    assert args[2:5] == ['-c', 'ue', '--'], args
    if args[5] == 'ip':
        end('5: uesimtun0    inet 10.45.0.2/24 scope global uesimtun0' if state['ue']['up'] else '')
    if args[5:] == ['nr-cli', '--dump']:
        end('imsi-999700000000001')
    assert args[5:8] == ['nr-cli', 'imsi-999700000000001', '--exec'], args
    if args[8] == 'ps-release-all':
        state['ue']['up'] = False
        state['smf'] = state['smf'] if fault('smf-stays') else None
        state['amf'] = None if fault('amf-goes') else state['amf']
    else:
        assert args[8] == 'deregister normal', args
        state['left'] = True
        state['amf'] = state['amf'] if fault('amf-stays') else None
    end('done')
if args[0] == 'logs':
    name = args[1].split('/')[1]
    if name == 'scp':
        end('\n'.join(state['scp']))
    if name == 'ue' and state['record'].get('sor_info') and not fault('no-steering'):
        end('SOR transparent container fails the security check: discarded' if state.get('kausf-of-the-wlan')
            else 'Steering of roaming: 2 preferred PLMN(s)')
    if name == 'ue' and state['ue']['rejected']:
        end('Registration Reject: cause ProtocolError (#111)')
    end('Bearer eyJhbGciOiJFUzI1NiIsImtp' if fault('logs-a-token') and name == 'udr' else 'a line')
if args[:3] == ['get', 'deployment', 'smf']:
    assert 'NEXTGCORE_SMF_INSTANCE_ID' in text
    end(SMF)
if args[:2] == ['get', 'pods'] and '-o name' in text:
    end('pod/x' if state['pods'].get(re.search(r'name=(\S+)', text)[1], 1) else '')
if args[:2] == ['get', 'pods']:
    asked = re.search(r'in \((.*?)\)', text)[1].split(',')
    assert sorted(asked) == sorted(['callers', *BASE]), asked
    end(' '.join(f'{c}={1 if c == "udm" and fault("restarted") else 0}' for c in asked if state['pods'].get(c, 1)))
if args[:2] == ['set', 'env'] and args[2] == 'deployment/amf':
    assert args[2:7] == ['deployment/' + n for n in CORE], args
    state['old-key'] = [nf for nf in state['old-key'] if nf not in CORE]
    for nf in CORE:
        for name, _, value in (a.partition('=') for a in args[7:]):
            state['relay'].setdefault(nf, {})[name.rstrip('-')] = value
    if state['relay']['amf'].get('NEXTGCORE_SBI_SCP_DISCOVERY') and 'client_auth: required' not in state['running']:
        sys.exit('the NRF does not take the certificates of the SCP')
    end()
if args[:3] == ['get', 'configmap', 'nextgcore-configs']:
    end(state['nrf'])
if args[:3] == ['patch', 'configmap', 'nextgcore-configs']:
    state['nrf'] = json.loads(args[-1])['data']['nrf.yaml']
    end()
if args[:3] == ['rollout', 'restart', 'deployment/nrf']:
    state['running'], state['old-key'] = state['nrf'], [nf for nf in BASE if nf != 'nrf']
    end()
if args[:2] == ['rollout', 'restart'] and args[2].split('/')[1] in state['old-key']:
    state['old-key'].remove(args[2].split('/')[1])
    end()
if args[:2] == ['set', 'env']:
    assert args[2] == 'deployment/udm' and not state['pods']['udm'], args
    if fault('waits') and not os.path.exists(STUB + '/waits'):
        state['issuer'] = args[3].split('=')[1]
        json.dump(state, open(STATE, 'w'))
        open(STUB + '/waits', 'w').close()
        while not os.path.exists(STUB + '/go'):
            time.sleep(0.1)
        sys.exit(0)
    state['issuer'] = re.fullmatch('NEXTGCORE_SBI_TOKEN_ISSUERS=(.*)', args[3])[1]
    end()
if args[0] == 'scale':
    state['pods'][args[1].split('/')[1]] = int(args[2].split('=')[1])
    if args[1] == 'deployment/scp':
        state['scp'] = []
    end()
if args[:2] == ['rollout', 'restart']:
    assert args[2] == 'deployment/ue', args
    start_ue()
    end()
if args[:2] == ['rollout', 'status']:
    end()
sys.exit(f'not known: {text}')
