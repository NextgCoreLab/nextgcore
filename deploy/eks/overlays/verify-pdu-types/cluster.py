"""The kubectl of test-scenario.sh: a small model of the cluster, of the UPF with its two data
networks, of the PCF and of the two UEs.

It knows the calls that scenario.sh makes and answers as the cluster would. A packet that is sent
goes into the capture that is being made. The state is in $STUB between two calls. $FAULT is one
deviation, a name that the model below asks for."""
import json
import os
import re
import sys
import time

STUB, FILES = os.environ['STUB'], os.environ['FILES']
FAULT = os.environ.get('FAULT', '')
SCENARIO = os.path.join(os.environ['OUT'], 'scenario')
STATE = STUB + '/state.json'
MAC = {'ue-1': '02:00:00:00:00:11', 'ue-2': '02:00:00:00:00:12', 'upf': '02:00:00:00:00:01'}
GLOBAL = {'ue-1': '2001:db8:cafe:1::11', 'ue-2': '2001:db8:cafe:2::12'}
FOUR = {'ue-1': '10.45.0.2', 'ue-2': '10.45.0.3'}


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
    state = {'pods': {n: 1 for n in ('amf', 'gnb', 'pcf', 'smf', 'upf')}, 'ues': {}, 'smf': '', 'answers': {'arp': 0, 'nd': 0}, 'apps': {}, 'knows': [], 'host-has': [],
             'amf': '', 'udm': False, 'records': {}, 'warnings': 0, 'told': 0, 'seen': []}


def file_of(key):
    """A key of a ConfigMap, as patched or as rendered."""
    path = f'{STUB}/{key}'
    return open(path if os.path.exists(path) else f'{FILES}/{key}').read()


def factory(ue):
    """What the subscriber record of a UE has for the DNN `factory`: type, address, tag."""
    record = state['records'].get(ue, '')
    kind = re.search(r'type: (\d+)', record)
    mac = re.search(r"allowed_mac_addresses: \['([0-9a-f:]+)'\]", record)
    tag = re.search(r"vlanTagValue: '(\d{4})', vid: '(\d{3})'", record)
    return int(kind[1]) if kind else 3, mac and mac[1], tag and int(tag[2], 16)


def read_by_smf(ue):
    """The SMF reads the subscription: the 5GSM cause of its refusal, if it refuses."""
    kind, mac, tag = factory(ue)
    asked = state['ues'][ue]['kind']
    if not state['udm']:
        return None
    if kind not in (1, 2, 3, 4, 5):
        state['warnings'] += 1
        return 28 if fault('other-refusal') else 27
    if (kind == 5) != (asked == 'Ethernet') and not fault('any-type-' + asked):
        return 28
    state['ues'][ue]['limits'] = None if fault('no-limits') else [mac, tag]
    return None


def start_ims(name, text):
    """A UE of the case `ims`: its sessions, each with the addresses of the P-CSCF that it gets."""
    wanted = re.findall(r'\{type: (\w+), .*apn: (\w+)', text)
    told = re.search(r'^  ims: \[\{dnn: ims, p_cscf: \[(.*)\]\}\]$', state['smf'], re.M)
    assert 'dnn: ims, allowed: [IPV4V6]' in state['smf'], state['smf']
    roamer = 'hplmn: {mcc: 1, mnc: 1,' in text
    asks = 'ims: {enabled: true}' in text.splitlines()
    on = 'ims_voice_over_ps: true' in state['amf']
    sessions = []
    for kind, dnn in wanted[:1 if fault('one-session') else None]:
        given = told[1].replace('"', '').split(', ') if told and (dnn == 'ims' or fault('any-dnn')) else []
        if fault('kept-addresses') and dnn == 'ims':
            given = given or ['192.0.2.20']
        given = [a for a in given if ('v6' in kind if ':' in a else kind != 'Ipv6') or fault('any-version')]
        sessions.append({'kind': kind, 'p-cscf': sorted(given, key=lambda a: ':' in a) if fault('other-order') else given})
    voice = (on and (not roamer or fault('roamer-voice')) and not fault('no-voice')) or fault('always-voice')
    state['ues'][name] = {'kind': 'ims', 'up': True, 'addresses': [], 'cm': 'CM-CONNECTED', 'refused': None, 'sessions': sessions,
                          'shows': asks or fault('always-shown'), 'voice': voice, 'flow': None, 'dad': False}
    core = {'supportVoPS': voice and not fault('no-tads'), 'accessType': '3GPP_ACCESS', 'ratType': 'NR'}
    registration = {'amfInstanceId': 'amf-1', 'ratType': 'NR'}
    if (on or fault('always-told')) and not fault('udm-not-told'):
        registration['imsVoPs'] = 'HOMOGENEOUS_SUPPORT' if voice or fault('roamer-told') else 'HOMOGENEOUS_NON_SUPPORT'
    state['core'] = dict(state.get('core', {}), **{re.search(r'\d{15}', text)[0]: [core, registration]})


def ims_pod(name, command, text):
    """A command in the pod of such a UE."""
    sessions = state['ues'][name]['sessions']

    def addresses(i):
        kind = sessions[i]['kind']
        four = [f'inet 10.45.0.{10 + i}/24'] if kind != 'Ipv6' else []
        return four + ([f'inet6 fe80::1:{i}/64', f'inet6 2001:db8:cafe:{i}::11/64'] if 'v6' in kind and not fault('no-prefix') else [])

    found = re.fullmatch(r'ip -o address show(?: dev uesimtun(\d))?', text)
    if found:
        which = range(len(sessions)) if found[1] is None else [int(found[1])] if int(found[1]) < len(sessions) else []
        end('\n'.join(f'{9 + i}: uesimtun{i}    {a} scope global' for i in which for a in addresses(i)))
    if command[0] == 'ping':
        way, device = command[command.index('-I') - 1], int(command[command.index('-I') + 1][-1])
        family = {'-4': ('inet ', '10.45.0.1'), '-6': ('inet6 2001:', '2001:db8:46::1')}[way]
        good = device < len(sessions) and any(a.startswith(family[0]) for a in addresses(device)) and command[-1] == family[1]
        good = good and not (fault('no-data') and device == 2)
        end(f'3 packets transmitted, {3 if good else 0} received, {0 if good else 100}% packet loss', 0 if good else 1)


def start_ue(name):
    if 'apn: ims' in file_of(name + '.yaml'):
        return start_ims(name, file_of(name + '.yaml'))
    if name == 'ue-1':
        state['knows'] = []  # the UPF forgets with the session, the host does not
    kind = re.search(r'\{type: (\w+)', file_of(name + '.yaml'))[1]
    dnn = re.search(r'apn: (\w+)', file_of(name + '.yaml'))[1]
    allowed = re.search(rf'dnn: {dnn}, allowed: \[([\w, ]+)\]', state['smf'])
    allowed = allowed[1].split(', ') if allowed else ['IPV4']
    given = kind.upper() in allowed or ('IPV4V6' in allowed and kind != 'Ethernet')
    addresses = []
    if kind in ('Ipv4', 'Ipv4v6') and not fault('no-ipv4'):
        addresses.append(FOUR[name] + '/24')
    if kind == 'Ipv6' and fault('ipv4-too'):
        addresses.append(FOUR[name] + '/24')
    if 'v6' in kind:
        addresses.append('fe80::1:1/64')
        if not fault('no-prefix'):
            addresses.append(GLOBAL[name] + '/64')
    state['ues'][name] = {'kind': kind, 'up': given and not fault('no-session'), 'addresses': addresses,
                          'cm': 'CM-CONNECTED', 'flow': None, 'rule': None, 'gate': 'ENABLED', 'more': 0, 'dad': False}
    ue = state['ues'][name]
    ue['refused'] = read_by_smf(name) if dnn == 'factory' and given else None
    ue['up'] = ue['up'] and ue['refused'] is None


def capture(line, file='n3.txt'):
    with open(f'{SCENARIO}/{file}', 'a') as f:
        f.write(line + '\n')


def reach(ue):
    """A packet for an idle UE wakes it, one of its own too."""
    state['ues'][ue]['cm'] = 'CM-CONNECTED'


# --- the pods ----------------------------------------------------------------------------------
def ping(pod, args):
    to = args[-1].split('%')[0]
    size = int(args[args.index('-s') + 1]) if '-s' in args else 56
    ue = state['ues'].get(pod if pod != 'upf' else 'ue-1', {})
    have = [a.split('/')[0] for a in ue.get('addresses', [])]
    if pod == 'upf':
        good = to in have and (size + 28 <= 1378 or fault('long-passes')) and not (fault('long-lost') and size > 1000)
        reach('ue-1')
        # A request for the address, unless the host has it, and the answer teach the UPF.
        if good and to not in state['knows'] + state['host-has'] and not fault('nothing-learned'):
            state['knows'].append(to)
        state['host-has'] += [to] if good and to not in state['host-has'] else []
    else:
        other = state['ues'].get('ue-2', {})
        good = {
            '192.0.2.1': '192.0.2.11' in have,
            '192.0.2.12': '192.0.2.12/24' in other.get('addresses', []),
            'fe80::1': 'fe80::11' in have,
            '10.45.0.1': FOUR.get(pod) in have,
            '2001:db8:46::1': GLOBAL.get(pod) in have,
        }[to] and ue['up']
        reach(pod)
        if to == '192.0.2.1' and good:
            for one in ('192.0.2.11',):
                state['knows'] += [] if one in state['knows'] + state['host-has'] or fault('nothing-learned') else [one]
                state['host-has'] += [] if one in state['host-has'] else [one]
            state['mac-known'] = True
            if os.path.exists(SCENARIO + '/frames.txt'):
                capture(f'{MAC["ue-1"]} ff:ff:ff:ff:ff:ff 0806', 'frames.txt')
                if fault('floods'):
                    capture(f'{MAC["upf"]} {MAC["ue-1"]} 0800', 'frames.txt')
    n = 3 if good and not fault('no-ping-' + to) else 0
    end(f'3 packets transmitted, {n} received, {100 - 33 * n}% packet loss', 0 if n else 1)


def seen_on_n3(ue, way, what, kind):
    """A packet of `ue`; `kind` is `flow` when it is one of the AF's flow, else `other`. The simulator is without SDAP:
    the gNB gives every uplink packet the default QFI."""
    u = state['ues'][ue]
    reach(ue)
    flow = kind == 'flow' and u['flow'] is not None and not fault(f'{way}-on-default') or fault('all-in-flow')
    flow = flow and (way == 'out' or fault('sdap'))
    gate_closed = kind == 'flow' and u['gate'] == 'DISABLED' and not fault('gate-open')
    if gate_closed or (u['gate'] == 'DISABLED' and fault('all-stopped')):
        return
    for _ in range(3):
        capture(f'{way} qfi={2 if flow else 1} {what}')


def question(what, target):
    ue = state['ues']['ue-1']
    proxy = f'{"arp" if what == "arp" else "nd"}_proxy: true' in state['smf'] or fault('always-answers')
    if fault('silent'):
        end('none')
    if proxy and target in state['knows'] and not fault('never-answers'):
        state['answers']['arp' if what == 'arp' else 'nd'] += 0 if fault('not-counted') else 1
        if fault('paged-too'):
            reach('ue-1')
        end('02:00:00:00:00:99' if fault('other-answer') else MAC['ue-1'])
    if fault('not-paged'):
        end('none')
    reach('ue-1')
    end(MAC['ue-1'] if any(a.startswith(target + '/') for a in ue['addresses']) else 'none')


def limited(pod, args):
    """Frames in a session with one allowed address and tag."""
    to, kind, vlan = args[1], args[2], args[4]
    own = args[5] if len(args) > 5 else MAC[pod]
    mac, tag = state['ues']['ue-1'].get('limits') or [None, None]
    right = (tag is None or vlan == str(tag) or fault('any-tag') or (vlan == 'none' and fault('no-tag-passes')))
    if pod == 'upf':
        right = (right or fault('any-tag-down')) and to in state['seen'] and not fault('nothing-down')
    else:
        right = right and (mac in (None, own) or fault('any-address')) and not fault('nothing-up')
    line = ('out' if pod == 'upf' else 'in') + ' qfi=1 ' + (f'eth {kind}' if vlan == 'none' else f'vlan {vlan} {kind}')
    if pod == 'upf' and not right:
        end('sent 3')
    for _ in range(3):
        capture(line)
        if right:
            capture(f'{own} {to} {kind}', 'down.txt' if pod == 'upf' else 'up.txt')
    if right and pod != 'upf':
        state['seen'].append(own)
    end('sent 3')


def sm_data():
    """The answer of the UDM for ue-1."""
    if fault('waits'):  # the run is stopped here
        open(STUB + '/waits', 'w').close()
        while not os.path.exists(STUB + '/go'):
            time.sleep(0.1)
        sys.exit(1)
    kind, mac, tag = factory('ue-1')
    if kind == 9:
        state['warnings'] += 0 if fault('no-warning') else 1
        end(json.dumps([{'singleNssai': {'sst': 1}, 'dnnConfigurations': {'internet': {}}}]))
    config = {'pduSessionTypes': {'allowedSessionTypes': ['IPV4V6' if fault('sm-data-type') else {5: 'ETHERNET', 3: 'IPV4V6'}[kind]]}}
    if mac and not fault('sm-data-limits'):
        config.update(allowedMacAddresses=[mac.replace(':', '-')], vlanTagAllowed=[{'vlanTagValue': f'{tag:04x}'}])
    end(json.dumps([{'singleNssai': {'sst': 1}, 'dnnConfigurations': {'factory': config}}]))


def perl(pod, mode, args):
    if mode in ('n3', 'frames'):
        end('no packet socket: Operation not permitted' if fault('no-capture') else 'ready')
    if mode == 'send':
        kind = args[2]
        if kind.startswith('88d'):
            limited(pod, args)
        if len(args) > 4:
            way, file = ('out', 'down.txt') if pod == 'upf' else ('in', 'up.txt')
            for _ in range(3):
                capture(f'{way} qfi=1 ' + (f'eth {kind}' if fault('untagged-' + way) else f'vlan {args[4]} {kind}'))
                if not fault('tagged-lost-' + way):
                    capture(f'{MAC[pod]} {args[1]} {kind}', file)
            end('sent 3')
        seen_on_n3('ue-1', 'out' if pod == 'upf' else 'in', f'eth {kind}', 'flow' if kind == '88b5' else 'other')
        end('sent 3')
    if mode == 'udp':
        source, port, _, to_port = args[:4]
        ue = pod if pod != 'upf' else next(n for n in ('ue-1', 'ue-2') if args[2] in (GLOBAL[n], FOUR[n]))
        far = port if pod == 'upf' else to_port
        seen_on_n3(ue, 'out' if pod == 'upf' else 'in', f'udp {port} {to_port}', 'flow' if far == '5004' else 'other')
        end('sent 3')
    if mode in ('arp', 'ns'):
        question(mode, args[2])
    sys.exit(f'perl {mode}')


def status_of(name):
    ue = state['ues'][name]
    if 'sessions' in ue:
        lines = ['rm-state: RM-REGISTERED', 'cm-state: CM-CONNECTED']
        lines += ['ims-voice: ' + ('supported' if ue['voice'] else 'not supported')] * ue['shows']
        lines += ['pdu-sessions:'] + [f'- {n}' for n, _ in enumerate(ue['sessions'], 1)]
        lines += ['qos-flows:'] + [f'- psi: {n}\n  qfi: 1\n  five-qi: 9' for n, _ in enumerate(ue['sessions'], 1)]
        for n, s in enumerate(ue['sessions'] if ue['shows'] else [], 1):
            lines += ['p-cscf:'] * (n == 1) + [f'- psi: {n}', '  addresses:' + ('' if s['p-cscf'] else ' []')]
            lines += [f'  - {a}' for a in s['p-cscf']]
        return '\n'.join(lines)
    flows = [(1, 9)] + ([(2, 1)] if ue['flow'] is not None else []) + [(3, 1)] * ue['more']
    return '\n'.join(['rm-state: RM-REGISTERED', f'cm-state: {ue["cm"]}', 'pdu-sessions:', '- 1', 'qos-flows:']
                     + [f'- psi: 1\n  qfi: {q}\n  five-qi: {f}' for q, f in flows])


def nr_cli(pod, command):
    if pod == 'gnb':
        if command.startswith('ue-release'):
            ue = f'ue-{command.split()[1]}'
            if ue in state['ues'] and not (fault('stays-connected') and ue == 'ue-1'):
                state['ues'][ue]['cm'] = 'CM-IDLE'
            end('released')
        up = [n for n in ('ue-1', 'ue-2') if state['pods'].get(n) and state['ues'][n]['cm'] == 'CM-CONNECTED']
        end('\n'.join(f'- ue_id: {n[-1]}\n  amf_ngap_id: {n[-1]}' for n in up) or '[]')
    if command == 'status':
        end(status_of(pod))
    if command == 'ps-release-all':
        state['ues'][pod]['up'] = fault('interface-stays')
        end('released')
    if command == 'ps-establish --type Ethernet --apn factory --sst 1':
        ue = state['ues'][pod]
        kept = ue['limits'] if fault('old-limits') else None
        ue['refused'] = read_by_smf(pod)
        ue['up'], ue['limits'] = ue['refused'] is None, kept or ue['limits']
        end('Initiating PDU session establishment')
    sys.exit(f'nr-cli {command}')


def sessions():
    """The file in which the SMF writes down its sessions: what changed, one line for a write."""
    def line(*records):
        return '0123456789abcdef ' + json.dumps([{'t': t, 'k': k, **({'v': v} if v else {})} for t, k, v in records])

    def binding(ue, rules, unconfirmed):
        return 'policyBinding', f'ref-{ue}', {'supi': f'imsi-99970000000020{ue[-1]}', 'pcc_sdf': rules, 'qos_unsynced': {'ueRules': unconfirmed}}

    lines = [line(('version', '', 1), binding('ue-3', [], [])), line(('policyBinding', 'ref-ue-3', None))]
    for name, ue in state['ues'].items():
        lines.append(line(binding(name, [{'ruleId': 'default', 'flow': None, 'ue': None}], [])))
        if ue['flow'] is None:
            continue
        flow = (ue['rule'] or '').replace('5004', '5009').replace(str(0x88b5), '1') if fault('other-rule') else ue['rule']
        filters = [{'flow': flow, 'uplink': up, 'downlink': not up} for up in ((False,) if fault('rule-down-only') else (False, True))]
        own = {'ruleId': 'af', 'flow': {'qerId': 769, 'qfi': 2}, 'ue': flow and {'qri': 1, 'filters': filters}}
        lines.append(line(binding(name, [own], [1])))
        if not fault('rule-unconfirmed'):
            lines.append(line(binding(name, [own], [])))
    end('\n'.join(lines))


def http(status, headers=(), body=None):
    text = json.dumps(body) if body is not None else ''
    end('\r\n'.join([f'HTTP/2 {status} ', *headers, '', text]))


def af(method, path, body):
    asked = body['ascReqData']
    if method == 'PATCH':
        ue = state['apps'].get(path.split('/')[-1])
        if not ue or fault('no-change'):
            http(404, body={'cause': 'APPLICATION_SESSION_CONTEXT_NOT_FOUND'})
        gate = asked['medComponents']['1']['fStatus']
        if not (gate == 'ENABLED' and fault('stays-off')):
            state['ues'][ue]['gate'] = gate
        http(200, body={})
    sub = asked['medComponents']['1']['medSubComps']['1']
    ue = None
    for name, u in state['ues'].items():
        own = {'ueMac': MAC[name].replace(':', '-') if u['kind'] == 'Ethernet' and state.get('mac-known') else None,
               'ueIpv4': FOUR[name], 'ueIpv6': GLOBAL[name]}
        if any(key in asked and asked[key] == own[key] for key in own):
            ue = name
    if ue is None or fault('never-bound') or (fault('no-ipv6-binding') and state['ues'][ue]['kind'] == 'Ipv6'):
        http(500, body={'cause': 'PDU_SESSION_NOT_AVAILABLE'})
    if 'ethfDescs' in sub and 'fDescs' in sub:
        if fault('mixed-changes'):
            state['ues'][ue]['more'] += 1
        if not fault('mixed-taken'):
            http(400, body={'cause': 'OTHER' if fault('other-cause') else 'INVALID_SERVICE_INFORMATION'})
        http(201, ['location: http://pcf:7777/npcf-policyauthorization/v1/app-sessions/mixed'], {})
    if 'ethfDescs' in sub:
        ways = {d['fDir']: (d['ethType'], d['sourceMacAddr'], d['destMacAddr']) for d in sub['ethfDescs']}
        ue_mac, host = (MAC[n].replace(':', '-') for n in (ue, 'upf'))
        assert ways == {'DOWNLINK': ('88B5', host, ue_mac), 'UPLINK': ('88B5', ue_mac, host)}, ways
        rule = json.dumps({'remote': host, 'ue': ue_mac, 'ethertype': 0x88b5}, separators=(',', ':'))
    else:
        host, own = ('2001:db8:46::1', GLOBAL[ue]) if 'ueIpv6' in asked else ('10.45.0.1', FOUR[ue])
        want = [f'permit out 17 from {host} 5004 to {own}', f'permit in 17 from {own} to {host} 5004']
        assert sub['fDescs'] in (want, want[:1]), sub
        # Without a description for the uplink the UE gets no rule.
        rule = want[0] if sub['fDescs'] == want else None
    if not fault('no-flow'):
        state['ues'][ue]['flow'] = 1
        state['ues'][ue]['rule'] = None if fault('no-rule') else rule
    state['apps'][ue] = ue
    http(201, [f'location: http://10.0.0.7:7777/npcf-policyauthorization/v1/app-sessions/{ue}'], {})


def shell(pod, script, args):
    ue = state['ues'].get(pod)
    about = re.fullmatch(r'(nudm-uecm/v1|namf-mt/v1/ue-contexts)/imsi-(\d+)(/registrations/amf-3gpp-access|\?info-class=TADS)', args[0] if args else '')
    if 'exec curl' in script and about:
        assert pod == ('udm' if 'nudm' in args[0] else 'amf'), pod
        end('' if fault('no-answer') else json.dumps(state['core'][about[2]][pod == 'udm']))
    if 'exec curl' in script and pod == 'udm':
        assert args[0] == 'nudm-sdm/v2/imsi-999700000000201/sm-data', args
        sm_data()
    if 'command -v nr-cli' in script or script.startswith('cat >/tmp/nr-cli'):
        end('' if 'chmod' in script else 'nr-cli', 1 if fault('no-nr-cli') else 0)
    if script == 'ip rule && ip -6 rule':
        rules = ['0:	from all lookup local', '32766:	from all lookup main', '32767:	from all lookup default',
                 '0:	from all lookup local', '32766:	from all lookup main']
        end('\n'.join(rules + ['32765:	from 2001:db8:cafe:1::11 lookup 5201'] * fault('rules-stay')))
    if 'dad_transmits' in script:
        ue['addresses'] += args[1:]
        end('RTNETLINK answers: Operation not supported' if fault('no-address') else '', 2 if fault('no-address') else 0)
    sys.exit(f'sh -c {script}')


def run(pod, command):
    ue = state['ues'].get(pod)
    text = ' '.join(command)
    if ue and 'sessions' in ue:
        ims_pod(pod, command, text)
    if command[0] == 'ping':
        ping(pod, command[1:])
    if command[:2] == ['perl', '-']:
        sys.stdin.read()
        perl(pod, command[2], command[3:])
    if command[0] == 'sh':
        shell(pod, command[2], command[4:])
    if command[0].endswith('nr-cli'):
        end('node') if command[1] == '--dump' else nr_cli(pod, command[3])
    if text == 'test -x /tmp/nr-cli':
        end(code=1 if fault('no-nr-cli') else 0)
    if pod == 'smf' and text == 'cat /state/smf.state':
        end(code=1) if fault('no-state') else sessions()
    if text == 'ip neigh flush dev tap0':
        state['host-has'] = []
    if text == 'true' or text.startswith('ip neigh flush dev '):
        end()
    if text == 'ip neigh show dev tap0':
        end('\n'.join(f'{a} lladdr {MAC["ue-1"]} REACHABLE' for a in state['host-has']))
    if text == 'ip link show uesimtun0':
        end(code=0 if ue['up'] else 1)
    if text == 'ip link show tap0':
        end('Device "tap0" does not exist.' if fault('no-tap') else '', 1 if fault('no-tap') else 0)
    if text == 'ip -6 route show 2001:db8:cafe::/48':
        end('' if fault('no-route') else '2001:db8:cafe::/48 dev ogstun metric 1024 pref medium')
    if text == 'cat /sys/class/net/uesimtun0/mtu':
        end('1400' if fault('mtu') else '1378')
    if re.fullmatch(r'cat /sys/class/net/(uesimtun0|tap0)/address', text):
        end(MAC[pod])
    if text == 'ip -4 -o addr show uesimtun0':
        end('\n'.join(f'9: uesimtun0    inet {a} scope global' for a in ue['addresses'] if ':' not in a))
    if text == 'ip -o address show dev uesimtun0':
        lines = [f'9: uesimtun0    inet{"6" if ":" in a else ""} {a} scope global' for a in ue['addresses']]
        end('\n'.join(line + (' dadfailed tentative' if ue['dad'] and ' fe80::11/' in line else '') for line in lines))
    if text == 'ip address add fe80::11/64 dev uesimtun0':
        ue['addresses'].append('fe80::11/64')
        reach('ue-2')
        if fault('dad-answered-by-upf'):
            state['answers']['nd'] += 1
        elif not fault('no-objection'):
            reach('ue-1')
        ue['dad'] = not fault('no-objection')
        end()
    if text == 'curl -s --max-time 10 http://127.0.0.1:9090/metrics':
        if pod == 'smf':
            end(f'# HELP smf_upf_cp_tunnel_works x\nsmf_upf_cp_tunnel_works{{upf="10.0.0.4"}} {0 if fault("no-tunnel") else 1}')
        end('\n'.join(f'upf_ethernet_{k}_answers_total{{network_instance="factory"}} {n}' for k, n in state['answers'].items()))
    if pod == 'pcf' and command[0] == 'curl':
        method, url = command[command.index('-X') + 1], command[-1]
        kind = command[command.index('-H') + 1]
        assert kind == f'Content-Type: application/{"merge-patch+" if method == "PATCH" else ""}json', kind
        af(method, url.split('/npcf-policyauthorization/v1/')[1], json.loads(sys.stdin.read()))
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
        imsi = re.search(r"s\.imsi = '(\d+)'", args[-1])[1]
        ue = 'ue-' + imsi[-1]
        if "name: 'ims'" in args[-1]:
            end('seeded ' + imsi)
        state['records'][ue] = re.search(r"name: 'factory', default_dnn_indicator: false(.*)\}\];", args[-1])[1]
        if state['udm'] and state['pods'].get(ue) and state['ues'][ue]['up']:
            state['told'] += 0 if fault('not-told') else 1
            if fault('changes-at-once'):
                read_by_smf(ue)
        end('seeded ' + imsi)
    pod, command = args[0].split('/')[1], args[args.index('--') + 1:]
    if not state['pods'].get(pod, 0 if pod.startswith('ue-') else 1):
        sys.exit(f'no pod of {pod}')
    run(pod, command)
if args[:2] == ['get', 'configmap']:
    end(file_of(re.search(r'\{\.data\.(.*)\}', text)[1].replace('\\', '')).rstrip('\n'))
if args[:2] == ['patch', 'configmap']:
    for key, value in json.loads(args[-1])['data'].items():
        open(f'{STUB}/{key}', 'w').write(value)
    end()
if args[:2] == ['rollout', 'restart']:
    assert not any(state['pods'].get(u) for u in ('ue-1', 'ue-2')), 'the UEs are on while an NF restarts'
    nf = args[2].split('/')[1]
    state[nf] = '' if fault('no-restart-' + nf) else file_of(nf + '.yaml')
    end()
if args[:3] == ['set', 'env', 'deployment/smf']:
    assert args[3] in ('SMF_UDM=1', 'SMF_UDM-'), args
    if fault('no-set-env') and args[3] == 'SMF_UDM=1':
        sys.exit('forbidden')
    state['udm'] = args[3] == 'SMF_UDM=1'
    end()
if args[:2] == ['rollout', 'status']:
    end()
if args[0] == 'scale':
    name, n = args[1].split('/')[1], int(args[2].split('=')[1])
    if n and not state['pods'].get(name) and name.startswith('ue-'):
        start_ue(name)
    state['pods'][name] = n
    end()
if args[:2] == ['get', 'pods'] and '-o name' in text:
    name = re.search(r'name=(\S+)', text)[1]
    end('pod/x' if state['pods'].get(name) else '')
if args[:2] == ['get', 'pod']:
    end('mongo-0')
if args[:2] == ['get', 'pods']:
    # Only a pod that is there has containers.
    there = [n for n in re.search(r'name in \((.*)\)', text)[1].split(',') if state['pods'].get(n) and not fault('gone-' + n)]
    again = {'upf': fault('restarted'), 'ue-1': fault('ue-restarted')}
    end(' '.join(f'{"ue" if n.startswith("ue-") else n}={int(again.get(n, False))}' for n in there))
if args[0] == 'logs':
    pod = args[1].split('/')[1]
    if pod == 'udr':
        who = '[imsi-999700000000201] ' if fault('named') else ''
        end('\n'.join([f'{who}the DNN "factory" of a subscriber record is not served: its type 9 is not known'] * state['warnings']))
    if pod == 'smf':
        end('\n'.join(['Nudm_SDM_Notification for ref=1'] * state['told']) or 'a line')
    if pod.startswith('ue-') and state['ues'][pod].get('refused'):
        end(f'PDU Session Establishment Reject: cause X (#{state["ues"][pod]["refused"]})')
    end('a line')
sys.exit(f'not known: {text}')
