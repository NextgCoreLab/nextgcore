"""The kubectl of test-scenario.sh: a small model of the cluster, of the SMF with its CHF and its
DN-AAA server, of the PCF, and of the UPF with the data network behind it.

It knows the calls that scenario.sh makes and answers as the cluster would. The traffic of the UE
goes through a model of the quota and of the counters, and the log of the CHF is written as chf.pl
does it. The state is in $STUB between two calls. $FAULT is one deviation, a name that the model
below asks for."""
import json
import os
import re
import sys

STUB, FILES = os.environ['STUB'], os.environ['FILES']
FAULT = os.environ.get('FAULT', '')
STATE = STUB + '/state.json'
CHARGED = 'permit out 17 from 192.0.2.80 5004 to assigned'
ALL = 'permit out ip from any to assigned'


def fault(name):
    return FAULT == name


def end(text='', code=0):
    if text != '':
        print(text)
    json.dump(state, open(STATE, 'w'))
    sys.exit(code)


try:
    state = json.load(open(STATE))
except FileNotFoundError:
    state = {'pods': {}, 'smf': open(FILES + '/smf.yaml').read(), 'smf_log': [], 'chf': ['up'], 'plan': {}, 'runs': {},
             's': None, 'sessions': 0, 'rule': '', 'online': False, 'cell': 1, 'restarts': 0, 'apps': {}, 'policies': {},
             'asked': 0, 'window': 0, 'not_charged': 0, 'hosts': 0, 'env': '', 'secret': None, 'aaa': [], 'aaa_plan': {},
             'ue_log': [], 'udr_log': ['a line'], 'counts': {}, 'upf': 0, 'rate': None, 'address': '10.45.0.2', 'behind': False, 'routed': False, 'taken': []}
    state['smf_log'].append('Charging is off: no CHF is configured (smf.charging.chf), named by the PCF, or')


def file_of(key):
    """A key of a ConfigMap, as patched or as rendered."""
    path = f'{STUB}/{key}'
    return open(path if os.path.exists(path) else f'{FILES}/{key}').read()


# --- the charging session, as the SMF has it ---------------------------------------------------
def request(kind, triggers=(), used=(), asks=()):
    """A request to the CHF; `used` has (group, octets, how, why)."""
    s = state['s']
    s['n'] += 2 if fault('number-lost') and kind == 'release' else 1
    log, names = state['chf'], lambda l: ','.join(map(str, l)) or '-'
    if kind == 'create':
        state['sessions'] += 1
        s['id'] = state['sessions']
    log.append(f"{kind} session={s['id']} n={s['n']} triggers={names(triggers)} asks={names(asks)}")
    for group, octets, how, why in used:
        octets += 1000 if fault('charged-too-much') else 0
        log.append(f"used session={s['id']} n={s['n']} group={group} octets={octets} how={how}_CHARGING why={why}")
        if fault('again-as-new') and kind == 'release':
            log.append(log[-1])
    if asks:
        grants = state['plan'].get('grants') or []
        s['grant'] = grants.pop(0) if grants else None
        s['left'] = s['grant']['grantedUnit']['totalVolume'] if s['grant'] else 0
        s['over'] = False


def close(why, online=False):
    """What is counted goes into containers."""
    s = state['s']
    used = [(int(g), n, 'ONLINE' if online and not fault('how') else 'OFFLINE', why) for g, n in s['open'].items() if n]
    s['open'] = {}
    return s.pop('waiting', []) + used


def flush():
    """The CHF is back: what waits is sent."""
    s = state['s']
    if s and s.get('due') and not state['plan'].get('down') and not fault('never-back'):
        waiting = [tuple(w) for w in s.pop('waiting', [])]
        request('update', ['VOLUME_LIMIT'], [] if fault('usage-lost') else waiting)
        s['due'] = False


def packet(port):
    """One of 1000 octets through the UPF: whether it passes."""
    s = state['s']
    if s is None:
        if not state['rate']:
            return state['rate'] is None
        # Of 4 Mbps: the rate, and the bucket of who polices first. That is the gNB (65535 octets); a
        # gNB that does not police leaves it to the UPF (two seconds of the rate).
        sent, let = state.get('policed', (0, 0))
        bucket, rate = 500 if fault('gnb-polices-nothing') else 65, state['rate']
        if fault('upf-short-bucket'):
            bucket, rate = 0, 0.32  # the UPF with 10 ms of the rate, as it was: 160 of 2000
        passes = let < bucket + (sent + 1) * rate / 4
        state['policed'] = (sent + 1, let + passes)
        return passes
    group = 1
    if not state['rule']:
        group = 77 if port == 5004 and state['apps'].get('5004') and window() else 9
        if fault('group-stays') and state['apps'].get('5004'):
            group = 77
        if fault('group-of-the-other'):
            group = 77
        if fault('group-not-used'):
            group = 9
    count = lambda n=1000: s['open'].__setitem__(str(group), s['open'].get(str(group), 0) + n)
    if state['online']:
        if s['over'] or s['grant'] is None:
            if fault('dropped-is-counted'):
                count()
            return fault('goes-on')
        count()
        s['left'] -= 1000
        last = 'finalUnitIndication' in s['grant']
        if s['left'] <= 0:
            s['over'] = True
            request('update', ['QUOTA_EXHAUSTED'], close('QUOTA_EXHAUSTED', True), [] if last else [1])
        elif not last and s['left'] <= s['grant'].get('volumeQuotaThreshold', -1) and not fault('no-threshold'):
            left = s['left']
            request('update', ['QUOTA_THRESHOLD'], close('QUOTA_THRESHOLD', True), [1])
            if fault('quota-added'):
                s['left'] += left
        return True
    count()
    s['since'] += 1000
    if 'volume_limit_bytes: 1000000' in state['smf'] and s['since'] >= 1000000 and not fault('no-limit'):
        s['since'] = 0
        if state['plan'].get('down'):
            s['waiting'], s['due'] = close('VOLUME_LIMIT'), True
        else:
            request('update', ['VOLUME_LIMIT'], close('VOLUME_LIMIT'))
    return True


def window():
    """The transfer policy is valid for some looks at the PCF."""
    return state['window'] < 3


# --- the pods ----------------------------------------------------------------------------------
def web(host, port):
    """What `get` or `open` of net.pl sees."""
    s = state['s']
    stopped = bool(state['online'] and s and (s['over'] or s['grant'] is None))
    if state['restarts'] and fault('lost-at-restart') and stopped:
        return 'none'
    if state['restarts'] and fault('open-after-restart'):
        stopped = False
    page = host in ('page.example', '192.0.2.10')
    if not stopped:
        return 'none' if fault('no-web') else '200'
    last = s['grant'].get('finalUnitIndication', {}) if s['grant'] else {}
    action = last.get('finalUnitAction')
    if page and action in ('REDIRECT', 'RESTRICT_ACCESS') and not fault('no-page'):
        s['open']['1'] = s['open'].get('1', 0) + 500
        return '200'
    if port == 80 and action == 'REDIRECT' and not fault('no-redirect'):
        return '302:' + last['redirectServer']['redirectServerAddress'] + ('x' if fault('other-page') else '')
    if port == 443 and fault('https-passes'):
        return '200'
    if port == 80 and fault('web-passes'):
        return '200'
    return 'none'


def net(pod, args):
    mode = args[0]
    if mode == 'hosts':
        end('no port 53: Address already in use' if fault('no-hosts') else 'ready')
    if mode == 'stop':
        end()
    if mode == 'report':
        end(' '.join(map(str, state['runs'].get(args[1], (0, 0)))))
    if mode == 'send':
        run, first, last, port = args[1], int(args[2]), int(args[3]), int(args[5])
        came, row = state['runs'].get(run, (0, 0))
        for n in range(first, last + 1):
            if state['plan'].get('down') and fault('stops-without-chf'):
                break
            if fault('gap') and n == 900:
                continue
            if packet(port):
                came += 1
                row += n == row + 1
        state['runs'][run] = (came, row)
        if run == 'offline' and last == 2500:
            state['cell'] = 1 if fault('no-handover') else 2
            if state['s'] and not fault('no-cell'):
                state['s']['waiting'] = close('USER_LOCATION_CHANGE')
        end(f'sent {last - first + 1}')
    if mode == 'get':
        end(web(args[1], int(args[2])))
    if mode == 'open':
        end('no' if web(args[1], int(args[2])) == 'none' else 'yes')
    if mode == 'behind':
        assert args[1] == '192.0.2.65' and state['behind']
        end('ready')
    if mode == 'ask':
        # The pod filters strictly by the reverse path.
        end('0' if 'route' not in state['aaa_plan'] or not state['routed'] or fault('no-route') else args[2])
    if mode == 'lookup':
        s = state['s']
        end('none' if s and s['over'] and not fault('dns-passes') else '192.0.2.80')
    sys.exit(f'net.pl {mode}')


def count(name, result):
    key = f'{name}{{result="{result}"}}'
    state['counts'][key] = state['counts'].get(key, 0) + (0 if fault('result-not-counted') else 1)


def authentication(own):
    """Of the UE with this secondary_auth, by the DN-AAA server: whether it is accepted."""
    plan, log = state['aaa_plan'], state['aaa']
    says = lambda what: log.append(f'{what} user=known dnn=office' if what in ('identity', 'md5') else what)
    end_with = lambda result: state['smf_log'].append(f'ref=2: secondary authentication for DNN office: {result}') or \
        count('smf_secondary_authentication_total', result)
    eap = lambda how: state['ue_log'].append(f'\x1b[32m INFO\x1b[0m Secondary authentication of PDU session 1: EAP-{how}')
    if own is None:
        end_with('not_possible')
        return fault('accepted-without')
    says('identity')
    if plan.get('silent'):
        log += ['unanswered', 'identity user=known dnn=office', 'unanswered']
        end_with('no_server')
        return fault('open-without-server')
    log += ['challenge', 'md5 user=known dnn=office']
    right = own['password_file'] == '/dn-aaa/password' or fault('any-password')
    says('accept' if right else 'reject')
    end_with('accepted' if right else 'rejected')
    if not fault('no-eap-result'):
        eap('Success' if right else 'Failure')
    return right


def dn_aaa_session():
    """The session of the UE's file, in a core with a DN-AAA server for the DNN office."""
    session = re.search(r'^sessions: \[(.*)\]$', file_of('ue-1.yaml'), re.M)[1]
    dnn = re.search(r'apn: (\w+)', session)[1]
    own = re.search(r'secondary_auth: \{identity: u[0-9a-f]{32}@office\.example, password_file: ([\w/-]+)', session)
    assert state['env'] == 'SMF_UDM=1' and 'address: 10.0.0.9, secret_file: /dn-aaa/shared' in state['smf']
    assert dnn in ('office', 'internet') and ('identity' in session) == bool(own), session
    assert dnn != 'office' or "o.name = 'office'" in state['seed']
    state['upf'], state['rate'], state['address'], plan = 0, None, '10.45.0.2', state['aaa_plan']
    if fault('asks-twice') and 'identity_in_request: false' in session:
        state['aaa'].append('dropped')
    needed = dnn == 'office'
    if 'when: subscribed' in state['smf']:
        found = re.search(r"o\.secondary_auth = ([^;]+);", state['seed'])
        needed = found is not None and (found[1] == 'true' or fault('text-is-yes'))
        if found and found[1] != 'true' and not fault('text-is-yes') and not fault('text-is-no'):
            who = 'imsi-999700000000301: ' if fault('names-subscriber') else ''
            if not fault('no-warning'):
                state['udr_log'].append(f'WARN {who}the DNN "office" of a subscriber record is not served: its secondary_auth is neither true nor false')
            state['ue_log'].append(f"PDU Session Establishment Reject: cause X (#{'29' if fault('other-refusal') else '27'})")
            state['upf'] = 1 if fault('left-at-upf') else 0
            return
    if (needed or fault('asked-for-all')) and not fault('not-asked'):
        if not authentication(own and {'password_file': own[1]}):
            state['ue_log'].append(f"PDU Session Establishment Reject: cause X (#{'26' if fault('other-cause') else '29'})")
            state['upf'] = 1 if fault('left-at-upf') else 0
            return
        if not fault('not-authorized'):
            state['address'] = plan.get('address', state['address'])
    if state['address'] in state['taken']:
        state['address'] = '10.45.0.3'
    down = plan.get('ambr', '1000,1000').split(',')[1]
    state['ue_log'].append(f"PDU Session Establishment Accept: PDU session 1 established: type 1, AMBR DL unit 6 value {down}")
    state['upf'], state['ue'] = 1, True


def dn_aaa_asks():
    plan, log = state['aaa_plan'], state['aaa']
    if plan.get('disconnect') or plan.get('coa'):
        what = 'coa' if plan.get('coa') else 'disconnect'
        if plan.get('forged') and not fault('takes-forged'):
            count('smf_dn_aaa_requests_total', 'not_proven')
            log.append(f'{what} answer=none')
            return
        log.append(f"{what} answer={'nak:503' if fault('nak') else 'ack'}")
        if fault('nak') or fault('ack-alone'):
            return
        if what == 'coa':
            up, down = plan['coa'].split(',')
            state['ue_log'].append(f'PDU session 1: Session-AMBR now DL {down} (unit 6) / UL {up} (unit 6)')
            state['policed'] = (0, 0)
            state['rate'] = 0 if fault('all-stopped') else None if fault('not-at-upf') else int(up)
        else:
            state['ue_log'].append('PDU Session Release Command: PSI=1, cause X (#29)')
            state['ue'], state['upf'] = False, 1 if fault('left-at-upf') else 0
            if fault('address-kept'):
                state['taken'].append(state['address'])


def start_ue():
    state['ue_log'], state['behind'], state['routed'] = [], False, False
    if fault('no-session'):
        return
    if 'secondary_authentication:' in state['smf']:
        return dn_aaa_session()
    has_chf = 'chf: http://chf:8000' in state['smf']
    if has_chf and not fault('chf-not-asked'):
        state['s'] = {'n': 0, 'open': {}, 'since': 0, 'grant': None, 'left': 0, 'over': False}
        request('create', asks=[1] if state['online'] else [])
        state['smf_log'].append('ref=1 (ue-1): charged, Charging ID 1')
    elif not has_chf and state['rule']:
        state['not_charged'] += 0 if fault('not-counted') else 1
        state['smf_log'] += ['PCF x has traffic of DNN internet charged, and there is no CHF for the session: the'] * (2 if fault('warns-twice') else 1)
        if fault('charged-anyway'):
            state['smf_log'].append('ref=1 (ue-1): charged, Charging ID 1')
    state['smf_log'].append('SM policy created: id=policy-1, 5QI=9')
    state['apps'], state['window'] = {}, 0
    state['ue'] = True


def new_plan(plan):
    if fault('plan-ignored'):
        return
    log = state['chf']
    was_down = state['plan'].get('down')
    state['plan'] = plan
    log.append('plan')
    if bool(plan.get('down')) != bool(was_down):
        log.append('down' if plan.get('down') else 'up')
    if plan.get('notify') and state['s']:
        log.append(f"asked session={state['s']['id']} status={'404' if fault('asked-404') else '204'}")
        if not fault('asks-nothing'):
            why = 'FORCED_REAUTHORISATION'
            request('update', [why], close(why, not state['s']['over'] or fault('still-online')), [1])


def policy():
    state['window'] += 1
    rules, decisions = {}, {}
    for port, known in state['apps'].items():
        rules['af' + port] = {'flowInfos': [{'flowDescription': f'permit out 17 from 192.0.2.80 {port} to 10.45.0.2'}]}
        charged = known and (window() or fault('policy-stays')) and not fault('no-group-at-pcf') or fault('unknown-is-used')
        if charged:
            rules['af' + port]['refChgData'] = ['c']
            decisions['c'] = {'chgId': 'c', 'ratingGroup': 77}
    return {'context': {}, 'policy': {'pccRules': rules, 'chgDecs': decisions}}


def option(args, name):
    return args[args.index(name) + 1] if name in args else None


def own_sbi(pod, path, args):
    method, body = option(args, '-X') or 'GET', json.loads(option(args, '-d') or 'null')
    if pod == 'udr' and path.endswith('/sm-data'):
        assert method == 'PUT' and path == 'nudr-dr/v2/policy-data/ues/imsi-999700000000301/sm-data', path
        dnn = body['smPolicySnssaiData']['01']['smPolicyDnnData']['internet']
        assert dnn['online'] != dnn['offline'], dnn
        state['online'] = dnn['online']
        end('503' if fault('no-sm-data') else '204')
    if pod == 'udr':
        assert path == 'nudr-dr/v2/policy-data/bdt-data/verify-charging' and method == 'PUT', path
        times = body['transPolicy']['recTimeInt']
        assert times == {'startTime': '2026-01-01T00:00:00Z', 'stopTime': '2026-01-01T00:02:30Z'}, times
        assert body['aspId'] and body['bdtRefId'] == 'verify-charging' and body['transPolicy']['ratingGroup'] == 77
        end('400' if fault('no-bdt') else '201')
    if pod == 'pcf' and path == 'npcf-smpolicycontrol/v1/sm-policies/policy-1':
        end(json.dumps(policy()))
    if pod == 'pcf':
        assert path == 'npcf-policyauthorization/v1/app-sessions' and method == 'POST', path
        asked = body['ascReqData']
        port = re.search(r'192\.0\.2\.80 (\d+) to 10\.45\.0\.2', asked['medComponents']['1']['medSubComps']['1']['fDescs'][0])[1]
        known = asked['bdtRefId'] == 'verify-charging'
        state['apps'][port] = known
        auth = '' if known != fault('auth-swapped') else '"servAuthInfo": "TP_NOT_KNOWN", '
        end('HTTP/2 201 \r\nlocation: x\r\n\r\n{"ascRespData": {' + auth + '"suppFeat": "0"}}')
    if pod == 'smf':
        assert path == 'none', path
        end()
    sys.exit(f'{pod}: {path}')


def nr_cli(pod, command):
    if pod == 'gnb-2' and command == 'ue-list':
        end('- ue_id: 1\n  amf_ngap_id: 1' if state['cell'] == 2 else '[]')
    if pod == 'ue-1' and command == 'ps-release-all':
        flush()
        s = state['s']
        if s and not fault('no-release'):
            request('release', [], close('FINAL', state['online']))
        state['s'], state['ue'] = None, fault('interface-stays')
        end('released')
    sys.exit(f'nr-cli of {pod}: {command}')


def run(pod, command):
    text = ' '.join(command)
    if command[:2] == ['perl', '-']:
        assert 'perl - MODE' in sys.stdin.read()
        net(pod, command[2:])
    if command[0] == 'sh' and 'own-sbi' in command:
        own_sbi(pod, command[4], command[5:])
    if command[0] == 'sh' and '/tmp/plan' in command[2] and pod == 'aaa':
        words = sys.stdin.read().split()
        state['aaa_plan'] = dict(w.split('=', 1) if '=' in w else (w, '1') for w in words)
        dn_aaa_asks()
        end()
    if command[0] == 'sh' and '/tmp/plan' in command[2]:
        new_plan(json.loads(sys.stdin.read()))
        end()
    if text == 'sh -c kill -TERM 1':
        state['restarts'] += 0 if fault('smf-stays') else 1
        end()
    if command[0] == 'sh':
        assert 'nr-cli' in command[2], text
        end()
    if command[0].endswith('nr-cli'):
        end('node') if command[1] == '--dump' else nr_cli(pod, command[3])
    if text in ('true', 'test -x /tmp/nr-cli'):
        end()
    if text == 'ip addr add 192.0.2.65/32 dev lo' and pod == 'ue-1':
        state['behind'] = True
        end()
    if text == 'ip route replace 192.0.2.80/32 dev uesimtun0' and pod == 'ue-1':
        state['routed'] = True
        end()
    if text.startswith('ip addr add ') or text.startswith('ip addr del '):
        assert re.fullmatch(r'ip addr (add|del) 192\.0\.2\.(80|10|53)/32 dev lo', text), text
        state['hosts'] += 1 if command[2] == 'add' else -1
        end()
    if text == 'ip link show ogstun':
        end('Device "ogstun" does not exist.' if fault('no-dataplane') else '', 1 if fault('no-dataplane') else 0)
    if text == 'ip link show uesimtun0':
        end(code=0 if state.get('ue') else 1)
    if text == 'ip -4 -o addr show uesimtun0':
        end(f"9: uesimtun0    inet {state['address']}/24 scope global")
    if text == 'date +%s':
        end('1767225660')
    if text == 'curl -s --max-time 10 http://127.0.0.1:9090/metrics':
        end('\n'.join(['# HELP smf_pcc_rules_not_charged_total x', f'smf_pcc_rules_not_charged_total {state["not_charged"]}',
                        f'upf_pfcp_sessions {state["upf"]}', *(f'{k} {v}' for k, v in state['counts'].items())]))
    sys.exit(f'{pod}: {text}')


# --- the cluster -------------------------------------------------------------------------------
args = sys.argv[1:]
if args[:2] != ['-n', 'nextg-demo']:
    sys.exit(f'namespace: {args}')
args = args[2:]
text = ' '.join(args)
if args[0] == 'exec':
    args = args[2:] if args[1] == '-i' else args[1:]
    if args[0] == 'mongo-0':
        rule = re.search(r"description: '([^']*)'", args[-1])
        state['rule'] = rule[1] if rule else ''
        assert state['rule'] in ('', CHARGED, ALL), state['rule']
        state['seed'] = args[-1]
        end('seeded ' + re.search(r"s\.imsi = '(\d+)'", args[-1])[1])
    pod, command = args[0].split('/')[1], args[args.index('--') + 1:]
    if not state['pods'].get(pod, 0 if pod in ('aaa', 'ue-1', 'gnb-2') else 1):
        sys.exit(f'no pod of {pod}')
    run(pod, command)
if args[:2] == ['get', 'configmap']:
    end(file_of(re.search(r'\{\.data\.(.*)\}', text)[1].replace('\\', '')).rstrip('\n'))
if args[:2] == ['patch', 'configmap']:
    for key, value in json.loads(args[-1])['data'].items():
        open(f'{STUB}/{key}', 'w').write(value)
    end()
if args[:2] == ['rollout', 'restart']:
    assert not state['pods'].get('ue-1'), 'the UE is on while its network restarts'
    if args[2] == 'deployment/smf':
        state['smf'], state['smf_log'], state['restarts'], state['counts'] = file_of('smf.yaml'), [], 0, {}
        if 'chf:' not in state['smf']:
            state['smf_log'].append('Charging is off: no CHF is configured (smf.charging.chf)')
    end()
if args[:5] == ['set', 'env', 'deployment/smf', '-c', 'smf']:
    assert args[5:] in (['SMF_UDM=1'], ['SMF_UDM-']), text
    state['env'] = args[5].rstrip('-') if args[5].endswith('=1') else ''
    end()
if text == 'delete secret verify-dn-aaa --ignore-not-found':
    state['secret'] = None
    end()
if args[:4] == ['create', 'secret', 'generic', 'verify-dn-aaa']:
    files = args[4].split('=', 1)[1]
    state['secret'] = sorted(os.listdir(files))
    assert state['secret'] == ['identity', 'password', 'shared', 'wrong'], state['secret']
    values = {open(f'{files}/{name}').read() for name in state['secret']}
    assert len(values) == 4 and min(map(len, values)) >= 32
    open(STUB + '/secrets', 'w').write('\n'.join(sorted(values)))
    end(code=1 if fault('no-secret') else 0)
if args[:2] == ['rollout', 'status']:
    end()
if args[0] == 'scale':
    name, n = args[1].split('/')[1], int(args[2].split('=')[1])
    if name == 'ue-1':
        if n and not state['pods'].get(name):
            assert '999700000000301' in file_of('ue-1.yaml')
            start_ue()
        elif not n:
            state['ue'], state['s'] = False, None
    if name == 'aaa' and n:
        assert state['secret']
        state['aaa'] = [] if fault('no-server') else ['ready']
    state['pods'][name] = n
    end()
if args[:2] == ['get', 'pods'] and '-o name' in text:
    end('pod/x' if state['pods'].get(re.search(r'name=(\S+)', text)[1]) else '')
if args[:2] == ['get', 'pods'] and 'podIP' in text:
    end('10.0.0.9')
if args[:2] == ['get', 'pod']:
    end('mongo-0')
if args[:2] == ['get', 'pods']:
    counts = {c: 0 for c in ('aaa', 'chf', 'gnb', 'pcf', 'smf', 'udr', 'ue', 'upf')}
    counts['smf'] = state['restarts']
    counts['upf'] = 1 if fault('restarted') else 0
    asked = re.search(r'name in \((.*?)\)', text)[1].split(',')
    if not state['pods'].get('aaa'):
        del counts['aaa']
    end(' '.join(f'{c}={n}' for c, n in counts.items() if c in asked or c == 'ue' and 'ue-1' in asked))
if args[0] == 'logs':
    name = args[1].split('/')[1]
    if name == 'chf':
        flush()
    logs = {'chf': state['chf'], 'smf': state['smf_log'], 'aaa': state['aaa'], 'ue-1': state['ue_log'], 'udr': state['udr_log']}
    end('\n'.join(logs.get(name, ['a line'])))
sys.exit(f'not known: {text}')
