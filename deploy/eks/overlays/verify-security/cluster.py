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
USERS = {'nudm-uecm': ['AMF', 'SMF'], 'nudm-sdm': ['AMF', 'SMF'], 'nausf-auth': ['AMF', 'NSWOF'], 'nmbsmf-mbssession': ['NEF'],
         'namf-comm': ['AMF', 'SMF']}
GUAMI = {'plmnId': {'mcc': '999', 'mnc': '70'}, 'amfId': '020040'}
# The NFs that have a key and a certificate for their assertions in the render.
SIGNERS = open(f'{os.environ["FILES"]}/signers').read().split()
# The configurations that the scenario changes, as test-scenario.sh has them from the render.
FILES = {n: open(f'{os.environ["FILES"]}/{n}.yaml').read() for n in ('nrf', 'amf', 'ausf', 'gnb', 'ue')}
FIRST, SECOND = '999700000000001', '001010000000001'
CORE = ['amf', 'ausf', 'pcf', 'smf', 'udm']


def fault(name):
    return FAULT == name


def save():
    """In one step: in a pipe of scenario.sh another call reads it meanwhile."""
    with open(f'{STATE}.{os.getpid()}', 'w') as new:
        json.dump(state, new)
    os.replace(new.name, STATE)


def end(text='', code=0):
    if text != '':
        print(text)
    save()
    sys.exit(code)


def answer(status, body=None, location=''):
    end(f'{json.dumps(body) if body is not None else ""}\n{location}\n{status}')


def refuse(status, **more):
    answer(status, {'status': status, **more})


def has_no_key(nf):
    """It leaves the discovery to the SCP and has no key to sign with, so it does not start."""
    return state['relay'].get(nf, {}).get('NEXTGCORE_SBI_SCP_DISCOVERY') and (nf not in SIGNERS or fault('no-key'))


def start_ue():
    """The UE registers and gets its session, unless the UDM refuses the tokens of the core."""
    refused = state['issuer'] != IDS['nrf'][0] and not fault('any-issuer') or bool(state['old-key'])
    refused = refused or (fault('ue-stays-away') and state['left'])
    refused = refused or (state['relay'].get('amf', {}).get('NEXTGCORE_SBI_SCP') and not state['pods']['scp'] and not fault('past-the-scp'))
    refused = refused or any(has_no_key(nf) for nf in CORE)
    # An NRF without the CA gives no token to an NF that signs assertions.
    refused = refused or ('amf' in SIGNERS and 'cca_trust_anchors: /etc/nextgcore/certs/ca.crt' not in state['runs']['nrf'])
    imsi = re.search('value: "([0-9]+)"', state['runs']['ue'])[1]
    refused = refused or not in_its_plmn(imsi)
    # A UE that starts has no address at the first look, and is not to start again for that.
    state['hasty'] = state['hasty'] or state['ue']['up'] and state['ue'].get('looks') == 1
    state['ue'] = {'up': not refused, 'rejected': refused and not fault('no-reject'), 'looks': 0}
    if refused:
        return
    if fault('old-registration') and state['runs']['nrf'] != FILES['nrf']:
        return
    state['starts'] += 1
    if imsi == SECOND:
        state['second'] = {'amfInstanceId': IDS['amf'][0], 'registrationTime': f'start {state["starts"]}'}
        return
    state['amf'] = None if fault('no-registration') else \
        {'amfInstanceId': IDS['amf-2' if fault('other-amf') else 'amf'][0], 'guami': GUAMI, 'registrationTime': f'start {state["starts"]}'}
    state['smf'] = {'smfInstanceId': IDS['smf-2'][0] if fault('other-smf') else SMF, 'pduSessionId': 1}
    relayed('amf', 'PUT', 'amf-3gpp-access')
    relayed('smf', 'PUT', 'smf-registrations/1')


def in_its_plmn(imsi):
    """Whether the gNB, the AMF, the AUSF and the NRF serve the PLMN of the UE, and its token is for it."""
    mcc, mnc = ('999', '70') if imsi == FIRST else ('001', '01')
    runs, entry = state['runs'], f'mcc: "{mcc}"\\s+mnc: "{mnc}"'
    if imsi == SECOND and not (state['seeded'] and 'hplmn: {mcc: 1, mnc: 1, long_mnc: false}' in runs['ue']):
        return False
    if imsi == SECOND and (fault('first-plmn-only') or fault('first-plmn-by-the-scp') and state['pods']['scp']):
        return False
    lists = re.search(r'^  tai:\n(.*)^  plmn_support:\n(.*?)^  \w', runs['amf'], re.M | re.S)
    networks = re.search(r'^ausf:\n  serving_networks: (.*)', runs['ausf'], re.M)
    return bool(re.search(rf'^  mcc: {int(mcc)}\n  mnc: {int(mnc)}$', runs['gnb'], re.M)
                and re.search(entry, lists[1]) and re.search(entry, lists[2])
                and (not networks or f'{mcc}-{mnc}' in json.loads(networks[1]))
                and re.search(rf'^  serving:\n(    .*\n)*?.*{entry}', runs['nrf'], re.M))


def relayed(nf, method, resource):
    """The SCP has a line for a request of an NF that has it."""
    if state['relay'].get(nf, {}).get('NEXTGCORE_SBI_SCP') and not fault('past-the-scp'):
        if state['relay'][nf].get('NEXTGCORE_SBI_SCP_DISCOVERY') and not fault('not-by-the-scp'):
            state['scp'].append(f'SCP: {method} /nudm-uecm/v1/<redacted>/registrations/{resource} -> https://udm:7777 '
                                f'(producer {IDS["udm"][0]}, attempt 1)')


def at_front():
    """The AMF has the NRF that redirects."""
    if 'https://nrf-front:7777' not in state['runs']['amf']:
        return False
    assert state['pods']['nrf-2'] and state['pods']['nrf-front'], 'no such NRF'
    return True


def at_nrf_2():
    return at_front() and (state['others'] == 'https://nrf-2:7777' and not fault('list-ignored') or fault('follows-any'))


try:
    state = json.load(open(STATE))
except FileNotFoundError:
    state = {'pods': {'mbsmf': 0, 'scp': 0, 'nrf-2': 0, 'nrf-front': 0}, 'others': '', 'scp': [], 'relay': {}, 'record': {}, 'files': dict(FILES), 'runs': dict(FILES), 'starts': 0, 'second': None, 'seeded': False, 'plmns': {}, 'issuer': IDS['nrf'][0], 'profiles': [], 'tokens': {}, 'mbs': [], 'left': False, 'old-key': [], 'ue': {'up': False}, 'hasty': False}
    start_ue()


# --- the callers -------------------------------------------------------------------------------
def token(cert, nf_id, kind, peer, service, plmn=None):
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
    of = state['plmns'].get(owner) or ['999-70']
    if plmn and plmn not in of and not fault('any-plmn'):
        end('400 invalid_request')
    state['tokens'][f'{cert}-{peer}'] = {'owner': owner, 'peer': peer, 'service': service, 'good': True,
                                         'plmn': of[0] if fault('token-of-the-first') else plmn or of[0]}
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
            assert host == 'scp' and 'trusted_xfcc_terminators' in state['runs']['nrf'], 'the SCP gets no token'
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
    if host == 'ausf':
        assert (method, path) == ('POST', 'nausf-auth/v1/ue-authentications') and held['service'] == 'nausf-auth' and cert == held['owner']
        body = json.loads(body)
        mnc, mcc = re.fullmatch(r'5G:mnc(\d{3})\.mcc(\d{3})\.3gppnetwork\.org', body['servingNetworkName']).groups()
        assert body['supiOrSuci'] == f'suci-0-{mcc}-{mnc[1:]}-0-0-0-0000000001'
        if held['plmn'] != f'{mcc}-{mnc[1:]}' and not fault('any-network'):
            refuse(403, cause='SERVING_NETWORK_NOT_AUTHORIZED')
        answer(201, {'authType': '5G_AKA'})
    service = path.split('/')[0]
    if name == '-' and not fault('no-token-check'):
        refuse(401)
    if held:
        if not held['good'] and not fault('no-signature-check'):
            refuse(401)
        if host == 'udm' and state['issuer'] != IDS['nrf'][0] and not fault('any-issuer'):
            refuse(403, cause='ACCESS_TOKEN_CLAIM_MISMATCH', invalidParams=[{'param': 'aud' if fault('other-claim') else 'iss'}])
        if held['peer'] != {'udm': 'UDM', 'mbsmf': 'MB_SMF', 'amf': 'AMF'}[host] and not fault('any-audience'):
            refuse(403, cause='ACCESS_TOKEN_CLAIM_MISMATCH', invalidParams=[{'param': 'aud'}])
        if held['service'] not in (service, 'nausf-auth') and not fault('any-service'):
            refuse(403)
        if cert not in ('-', 'foreign') and held['owner'] != cert and not fault('any-holder'):
            refuse(401)
    {'udm': udm, 'mbsmf': mbsmf, 'amf': amf}[host](cert, method, path, body)


def amf(cert, method, path, body):
    """CreateUEContext without a UE context: who sends it."""
    assert (method, path, body) == ('PUT', f'namf-comm/v1/ue-contexts/imsi-{FIRST}', '{}')
    if fault('takes-the-ue'):
        state['amf'] = {**state['amf'], 'amfInstanceId': IDS['amf-2'][0]}
    if (IDS[cert][1] != 'AMF' and not fault('from-any-type')) or (cert not in state['profiles'] and not fault('from-the-unlisted')) \
            or fault('from-nobody'):
        answer(403, {'error': {'status': 403, 'cause': 'HANDOVER_FAILURE'}})
    answer(400, {'error': {'status': 400, 'cause': 'MANDATORY_IE_MISSING'}})


def udm(cert, method, path, body):
    if (method, path) == ('GET', f'nudm-uecm/v1/imsi-{SECOND}/registrations/amf-3gpp-access'):
        answer(200, state['second']) if state['second'] else refuse(404)
    assert path.startswith(f'nudm-uecm/v1/imsi-{FIRST}/registrations/'), path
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
    assert re.fullmatch('[0-9a-f]{32} [0-9a-f]{32}\n', sys.stdin.read()) and imsi == FIRST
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
        name, uuid, kind, *plmns = more
        state['plmns'][name] = plmns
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
    if 'replaceOne' in args[-1]:
        assert f"s.imsi = '{SECOND}'" in args[-1], args
        state['seeded'] = not fault('not-seeded')
        end(f'seeded {SECOND}' if state['seeded'] else 'an error')
    assert "updateOne({imsi: '999700000000001'}" in args[-1], args
    if fault('no-such-record'):
        end('matched 0')
    if '$unset' in args[-1]:
        state['record'] = {}
    for name in ('security.nswoAllowed', 'sor_info'):
        if '$set' in args[-1] and name in args[-1]:
            state['record'][name] = True
    end('matched 1')
if args[:2] == ['exec', 'deploy/callers']:
    assert args[2:7] == ['-c', 'callers', '--', 'sh', '/verify/caller.sh'], args
    caller(*args[7:])
if args[0] == 'exec' and 'nextgcore_nrf_registered' not in text and text.endswith('http://127.0.0.1:9090/metrics'):
    if args[1] == 'deploy/amf' and at_front() and not at_nrf_2():
        end('nextgcore_nrf_registered 0')
    if args[1] == 'deploy/smf':
        # As a cluster gives it: the SMF has 11 kB after this line, and they come in a second part.
        save()
        print('nextgcore_nrf_registered 1', flush=True)
        time.sleep(0.1)
        try:
            print('# the rest', flush=True)
        except BrokenPipeError:
            os._exit(1)
        end()
    end(f'nextgcore_nrf_registered {0 if fault("never-registers") and args[1] == "deploy/mbsmf" else 1}')
if args[:2] == ['exec', 'deploy/ue']:
    assert args[2:5] == ['-c', 'ue', '--'], args
    if args[5] == 'ip':
        state['ue']['looks'] = state['ue']['looks'] + 1
        end('5: uesimtun0    inet 10.45.0.2/24 scope global uesimtun0' if state['ue']['up'] and state['ue']['looks'] > 1 else '')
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
    if name == 'amf' and at_front() and not at_nrf_2() and not fault('says-nothing'):
        end('not following a 307 redirect of the NRF to https://nrf-2:7777: it is not in NEXTGCORE_NRF_OTHER_INSTANCES')
    if name == 'nrf-2':
        assert state['pods'][name]
        end((f'NF {IDS["amf"][0]} (AMF) registered (heartbeat every 10s)\n' if at_nrf_2() and not fault('registers-elsewhere') else '')
            + (f'NF instance {IDS["amf"][0]} missed heartbeat, marking SUSPENDED' if at_nrf_2() and fault('no-heartbeat') else ''))
    if name == 'nrf-front':
        assert state['pods'][name]
        end('listening\nPOST /oauth2/token' + (f'\nPATCH /nnrf-nfm/v1/nf-instances/{IDS["amf"][0]}' if fault('asks-the-first') else ''))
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
if args[:3] == ['set', 'env', 'deployment/amf'] and args[3].startswith('NEXTGCORE_NRF_OTHER_INSTANCES'):
    state['others'] = '' if args[3].endswith('-') else args[3].split('=')[1]
    state['runs']['amf'] = state['files']['amf']
    end()
if args[:2] == ['set', 'env'] and args[2] == 'deployment/amf':
    assert args[2:7] == ['deployment/' + n for n in CORE], args
    state['old-key'] = [nf for nf in state['old-key'] if nf not in CORE]
    for nf in CORE:
        state['runs'].update({nf: state['files'][nf]} if nf in FILES else {})
        for name, _, value in (a.partition('=') for a in args[7:]):
            state['relay'].setdefault(nf, {})[name.rstrip('-')] = value
    if state['relay']['amf'].get('NEXTGCORE_SBI_SCP_DISCOVERY') and 'client_auth: required' not in state['runs']['nrf']:
        sys.exit('the NRF does not take the certificates of the SCP')
    end()
if args[:2] == ['get', 'configmap']:
    name = re.fullmatch(r'jsonpath=\{\.data\.(\w+)\\\.yaml\}', args[-1])[1]
    assert args[2] == ('nextgsim-configs' if name in ('gnb', 'ue') else 'nextgcore-configs'), args
    print(state['files'][name], end='')
    end()
if args[:2] == ['patch', 'configmap']:
    ((name, content),) = json.loads(args[-1])['data'].items()
    name = name.removesuffix('.yaml')
    assert args[2] == ('nextgsim-configs' if name in ('gnb', 'ue') else 'nextgcore-configs') and name in FILES, args
    state['files'][name] = content
    end()
if args[:2] == ['rollout', 'restart'] and args[2] != 'deployment/ue':
    name = args[2].split('/')[1]
    if name in FILES:
        state['runs'][name] = state['files'][name]
    if name == 'nrf':
        state['old-key'] = [nf for nf in BASE if nf != 'nrf']
    elif name != 'gnb':
        state['old-key'] = [nf for nf in state['old-key'] if nf != name]
    end()
if args[:2] == ['set', 'env']:
    assert args[2] == 'deployment/udm' and not state['pods']['udm'], args
    if fault('waits') and not os.path.exists(STUB + '/waits'):
        state['issuer'] = args[3].split('=')[1]
        save()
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
    state['runs']['ue'] = state['files']['ue']
    start_ue()
    end()
if args[:2] == ['rollout', 'status']:
    if has_no_key(args[2].split('/')[1]):
        sys.exit('error: timed out waiting for the condition')
    end()
sys.exit(f'not known: {text}')
