"""The kubectl of test-scenario.sh: a small model of the cluster, of the gNB and of the UEs.

It knows the calls that scenario.sh makes and answers as the cluster would. What the programs log
is made from lines.txt. The state is in $STUB between two calls; $STUB/clock is the time.

A line can be logged for later: it shows once the time has come.

$FAULT is one deviation: `-WHO.LINE`, this line is never logged; `+WHO.LINE`, it is logged twice;
`WHO.LINE=N=VALUE`, its Nth `{...}` has this value; or a name that the model below asks for."""
import fcntl
import json
import os
import re
import sys

HERE = os.environ['OVERLAY']
STUB = os.environ['STUB']
FAULT = os.environ.get('FAULT', '')
SCENARIO = os.path.join(os.environ['OUT'], 'scenario')
LINES = {}
for text in open(HERE + '/lines.txt'):
    if not text.startswith('#') and text.strip():
        who, name, line = text.rstrip('\n').split(None, 2)
        LINES[who, name] = line


def fault(name):
    return FAULT == name


class Cluster(dict):
    """The state: the pods that run, their logs, and the UEs."""

    def now(self):
        return int(open(STUB + '/clock').read())

    def log(self, who, text, later=0):
        t = self.now() + later
        line = f'1970-01-01T{t // 3600 % 24:02}:{t // 60 % 60:02}:{t % 60:02}.000000000Z {text}\n'
        if who == 'second':
            open(SCENARIO + '/second-ue.log', 'a').write(line)
        else:
            self['logs'][who] = self['logs'].get(who, '') + line

    def say(self, who, name, *values, later=0):
        """The line NAME of WHO, with VALUES for its {...}; 1 where none is given."""
        source = 'ue' if who == 'second' else who
        text, values = LINES[source, name], list(values)
        if FAULT == f'-{who}.{name}':
            return
        changed = re.fullmatch(rf'{who}\.{name}=(\d+)=(.*)', FAULT)
        n = 0

        def value(_):
            nonlocal n
            n += 1
            if changed and int(changed[1]) == n:
                return changed[2]
            return str(values[n - 1]) if n <= len(values) else '1'
        text = re.sub(r'\{[^}]*\}', value, text)
        for _ in range(2 if FAULT == f'+{who}.{name}' else 1):
            self.log(who, text, later)

    def packet(self, text, file='tap.txt'):
        with open(f'{SCENARIO}/{file}', 'a') as f:
            f.write(text + '\n')

    # --- what runs ---------------------------------------------------------------------------
    def config(self, name):
        path = f'{STUB}/{name}'
        return open(path if os.path.exists(path) else f'{os.environ["FILES"]}/{name}').read()

    def setting(self, name, file='ue.yaml'):
        found = re.search(rf'^{name}: *(.*)$', self.config('ran-' + file), re.M)
        return found[1] if found else None

    def scale(self, name, n):
        was, self['pods'][name] = self['pods'].get(name, 1), n
        if n == was:
            return
        if name in ('gnb-ran', 'ue-ran'):
            self['restarts'][name] = 0
        if name == 'ue-ran':
            self['ue'] = {}
            self['registered'] = 0
        if n:
            self.started(name)
        elif name == 'upf' and self['ue']:
            self.say('gnb', 'path-down', '10.1.1.1:2152', later=8)
            self.say('gnb', 'notify', 1, 1, 1, '[1]', later=8)
            self.say('gnb', 'drb-released', later=8)
            self['ue']['sessions'] = []
        elif name == 'ausf':
            self['ausf'] = 'gone'

    def started(self, name):
        if name == 'gnb-ran':
            self['logs']['gnb'] = ''
            if self.setting('gtp_ip', 'gnb.yaml') == '192.0.2.1':
                self['exit'] = 0 if fault('exit-0') else 1
                self['previous'] = 'Error: ' + LINES['gnb', 'bind-failed'].replace('{}', '192.0.2.1:2152')
                if fault('bind-unnamed'):
                    self['previous'] = 'Error: Address not available'
                return
            if self.setting('misspelt_key', 'gnb.yaml'):
                self.say('gnb', 'unknown-key', 'unknown key `misspelt_key` is ignored: check its spelling')
            self.say('gnb', 'ng-setup')
            if self['pods'].get('ue-ran'):
                self.register()
        elif name == 'ue-ran':
            self['logs']['ue'] = ''
            if not self.setting('hplmn') == '{mcc: 1, mnc: 1, long_mnc: false}':
                self.register()
            elif not fault('supi-taken'):
                self.log('ue', 'Error: supi: ' + LINES['ue', 'wrong-supi'].format('99970', home='00101'))
            if fault('sent-anyway') and self.setting('hplmn', 'ue.yaml') == '{mcc: 1, mnc: 1, long_mnc: false}':
                self.say('gnb', 'initial-message')
        elif name == 'upf':
            self['upf-new'] = True

    def count(self):
        return int(open(STUB + '/ues').read()) if os.path.exists(STUB + '/ues') else 1

    def connect(self, later=0):
        """A new RRC connection with AS security and the DRB."""
        ue = self['ue']
        ue['ran-id'] = ue.get('ran-id', 0) + 1
        ue['state'] = 'connected'
        self.say('ue', 'rrc-setup', later=later)
        self.say('gnb', 'initial-message', later=later)
        self.say('gnb', 'as-answer', 1, 1, 'ACTIVE: NIA2, NEA2', later=later)

    def drb(self):
        ue = self['ue']
        ue['drb'] = ue.get('drb', 0) + 1
        if self.case('drb-setup-again') and fault('one-drb'):
            ue['drb'] = 1
        self.say('gnb', 'drb-setup', 1, 1, f'DRB {ue["drb"]} <- QFIs [1]')
        self.say('gnb', 'tunnel', 1, 1, '0x1', '0x2a')

    def case(self, name):
        return self['case'] == name

    def register(self, protected=False, later=0):
        """The UEs of the process register and set their sessions up."""
        n, ue, case = self.count(), self['ue'], self['case']
        if self['pods'].get('gnb-ran') != 1:
            return
        if self.setting('misspelt_key'):
            self.say('ue', 'unknown-key', 'unknown key `misspelt_key` is ignored: check its spelling')
        if case == 'wrong-key':
            for _ in range(3):
                self.say('ue', 'auth-failure', 20)
            self.say('ue', 'auth-failures')
            self.say('ue', 'bar', 'true')
            if fault('secret'):
                self.log('ue', 'the MAC 0x1234567890abcdef is wrong')
            return
        self.say('ue', 'registering', 'Initial', 60, str(not protected).lower(), str(protected).lower(), later=later)
        if case == 'congestion':
            self.say('amf', 'congested')
            self.say('ue', 't3346', 5 if fault('unprotected-value') else 1200)
            if fault('impatient'):
                self.say('ue', 'registering', 'Initial', 60, 'true', 'false')
            return
        if self['ausf'] == 'gone':
            self.say('ue', 't3502-start', later=70)
            self.say('ue', 't3502-end', later=70 + (720 if fault('t3502-default') else 60))
            return
        self.connect(later=later)
        self.say('ue', 'registered', later=later)
        self['registered'] = n - (1 if fault('one-less') else 0)
        ue['sessions'], ue['next'] = [1], 2
        for _ in range(n):
            self.say('ue', 'session-request', 1)
            self.say('ue', 'session-active')
        self.drb()
        kinds = re.findall(r'\{type: (\w+)', self.setting('sessions') or '')
        self.say('ue', 'session-accept', 1, 'Ipv4' if case == 'session-type' and not fault('type-kept') else (kinds or ['Ipv4'])[0])
        t3502 = '' if 't3502:' not in self.config('amf.yaml') or fault('t3502-missing') else '160121'
        if fault('t3502-always'):
            t3502 = '160121'
        if case == 't3502':
            self.packet(f'in 10.0.0.1:38412 10.0.0.2:38412 dscp=0 hex=007e004200{t3502}',
                        'tap.txt' if 't3502:' in self.config('amf.yaml') else 'tap-without.txt')
        if case == 'overload' and n > 3:
            self.say('gnb', 'overloaded')
        if case == 'rereg-backoff' or case == 'unknown-dnn-backoff':
            cause = 26 if case == 'rereg-backoff' else 27
            self.say('ue', 'session-request', 2)
            self.say('ue', 'session-failed', 2, 'Unknown', cause)
            if case == 'unknown-dnn-backoff':
                self.say('ue', 'session-request', 2, later=300 if fault('asks-early') else 600)
        if case == 'sor-upu' and self['restarts'].get('ue-ran'):
            self.say('ue', 'slices-asked', 1 if fault('nssai-lost') else 2)
        if case == 'fresh-suci':
            key = ('ab' if fault('same-suci') else f'{self["restarts"].get("ue-ran", 0):02x}') * 32
            for way in ('in', 'out'):
                self.packet(f'{way} 10.0.0.2:38412 10.0.0.1:38412 dscp=0 hex=000f01000199f907f0ff0101{key}ffee')
        if case == 'storm' and fault('timers'):
            self.say('ue', 't3510-end')
        if case == 'ursp':
            octets = '900101' + ('80' + '6955b900' + '00000000' + '4004' + '99f907000001')
            if fault('ims-only'):
                octets = '900101'
            self.packet(f'in 10.0.0.1:38412 10.0.0.2:38412 dscp=0 hex=0004{octets}')
            self.say('ue', 'policy-rules', 1, 1)
            self.say('ue', 'policy-reply')
        if case == 'access-barring':
            for _ in range(n):
                self.say('ue', 'rrc-released', later=12)
            if fault('registration-barred'):
                self.say('ue', 'barred', 1, 50, 3000)
            ue['state'] = 'idle'

    def restart(self, name):  # the container
        self['restarts'][name] = self['restarts'].get(name, 0) + 1
        self['logs']['ue' if name == 'ue-ran' else 'gnb'] = ''
        if name == 'gnb-ran':
            self.say('gnb', 'ng-setup')
            self.say('amf', 'pws-restart')
        else:
            state = self['state-file']
            state['sqn'] += 0 if fault('sqn-stays') else 1
            self['ue'] = {}
            if self.case('sqn-restart') and fault('synch'):
                self.say('ue', 'synch-failure')
            if self.case('sqn-restart') and fault('second-restart') and self['restarts'][name] == 2:
                return
            self.register(protected=state['guti'] and not self.case('sqn-restart'))

    def sends(self):
        """The UE has something to send."""
        ue = self['ue']
        if ue.get('state') == 'idle':
            self.say('ue', 'service-accept')
            self.connect()
        elif ue.get('state') == 'inactive':
            if ue.get('released'):
                self.say('ue', 'resume-fallback')
                self.connect()
            else:
                self.say('ue', 'resumed')
                self.say('gnb', 'rekeyed', 'UE[1]: the RRC resume')
                ue['state'] = 'connected'
                if fault('new-ran-id'):
                    ue['ran-id'] += 1
            if fault('discards'):
                self.say('gnb', 'as-discarded')
        ue['released'] = False

    # --- the calls ---------------------------------------------------------------------------
    def ping(self, args, by_ue):
        n = int(args[args.index('-c') + 1])
        ue = self['ue']
        if by_ue and args[args.index('-I') + 1] == 'second':
            if self.case('access-barring') and fault('identity-1'):
                self.say('second', 'barred', 7, 50, 3000)
            return f'{n} packets transmitted, {n} received, 0% packet loss'
        if ue.get('state') == 'stopped':
            if self.case('inactive-paging'):
                self.say('gnb', 'release-request', 1, 1, 1, 1, 'RanPagingFailure', later=20 if fault('late-paging') else 0)
            return f'{n} packets transmitted, 0 received, 100% packet loss'
        if not ue.get('sessions') or fault('no-ping'):
            return f'{n} packets transmitted, 0 received, 100% packet loss'
        self.sends()
        if self.case('periodic-registration') and n > 100:
            for _ in range(3):
                self.say('ue', 't3512-end' if fault('connected-update') else 't3512-restart')
        return f'{n} packets transmitted, {n} received, 0% packet loss'

    def signal(self, name, which):
        ue = self['ue']
        if which == 'KILL':
            self.restart(name)
        elif name == 'ue-ran':
            if which == 'STOP':
                ue['before'], ue['state'] = ue['state'], 'stopped'
                if ue.get('t380') == 5:
                    self.say('gnb', 'rna-missed', later=60 if fault('early-release') else 360)
            elif ue.get('state') == 'stopped':
                ue['state'] = ue['before']
        elif name == 'amf' and which == 'STOP':
            self.say('gnb', 'amf-lost', later=100 if fault('slow-loss') else 40)
            self.say('gnb', 'ues-released', 1, later=41)
            self['amf-stopped'] = True
        elif name == 'amf' and self.pop('amf-stopped', False) and self['ue']:
            self.say('gnb', 'ng-setup', later=50)
            self.register(later=60)
        return 'sent'

    def cli_ue(self, node, command):
        ue, words = self['ue'], command.split()
        if words[0] == 'ps-list':
            text = 'rm-state: REGISTERED\npdu-sessions:' + ''.join(f'\n- {s}' for s in ue.get('sessions', [])) + '\n'
            if not ue.get('sessions'):
                text = 'rm-state: REGISTERED\npdu-sessions: []\n'
            flows = [(1, 9, '')]
            if ue.get('new-flow'):
                flows.append((2, 1, '' if fault('no-rates') else '  gfbr-uplink: 1000000\n  mfbr-uplink: 1000000\n'))
            return text + 'qos-flows:\n' + ''.join(f'- psi: 1\n  qfi: {q}\n  five-qi: {f}\n{r}' for q, f, r in flows)
        if words[0] == 'deregister':
            self['registered'] = 0
            ue['sessions'], ue['state'] = [], 'idle'
            if self.case('overload') and node == 'ue3':
                self.say('gnb', 'not-overloaded')
                self.say('second', 'registered')
        if words[0] == 'ps-release':
            ue['sessions'] = [s for s in ue['sessions'] if str(s) != words[1]]
            self.say('ue', 'session-released', words[1])
            if fault('reestablish') and self.case('drb-setup-again'):
                self.say('ue', 're-established')
        if words[0] == 'ps-release-all':
            ue['sessions'] = []
        if words[0] == 'ps-establish':
            psi = ue['next']
            ue['sessions'].append(psi)
            ue['next'] += 1
            asked, sst = words[words.index('--type') + 1], words[words.index('--sst') + 1]
            kind = asked.replace('IP', 'Ip')
            if self.case('session-type') and sst == '1':
                self.say('ue', 'type-overridden', 'Ipv6', 'Ipv4')
                kind = 'Ipv4'
            if self.case('session-type') and sst == '2' and fault('other-slice'):
                kind = 'Ipv4'
            self.say('ue', 'session-request', psi)
            self.say('ue', 'session-accept', psi, kind)
            self.say('ue', 'session-active', psi)
            self.drb()
        if words[0] == 'warnings':
            return ''.join(f'- kind: cmas\n  message-identifier: {m}\n  text: {t}\n' for m, t in self['warnings']) or '[]\n'
        return 'ok'

    def cli_gnb(self, command):
        ue, words = self['ue'], command.split()
        if words[0] == 'status':
            return f'is-ngap-up: {"false" if fault("ngap-down") else "true"}\n'
        if words[0] == 'ue-list':
            if not ue.get('ran-id') or ue.get('released'):
                return 'ues: []'
            n = self.count()
            ids = [ue['ran-id']] if n == 1 else range(1, n + 1)
            text = 'ues:' + ''.join(f'\n  - ue_id: {i}\n    ran_ngap_id: {i}\n    amf_ngap_id: {i}' for i in ids)
            if self.case('new-rrc-connection') and not self.get('moved') and not fault('no-new-connection'):
                self['moved'] = True
                old = ue['ran-id']
                self.say('gnb', 'new-connection')
                self.say('gnb', 'release-request', 1, old, 1, 1, 'RadioLinkFailure')
                self.say('ue', 'registered')
                ue['ran-id'] = old if fault('same-ran-id') else old + 1
            return text + ('\n  - ue_id: 1' if fault('bad-list') else '')
        if words[0] == 'ue-release':
            self.say('ue', 'rrc-released')
            if ue.get('state') == 'stopped':
                ue['released'] = True
                return 'ok'
            ue['state'] = 'idle'
            if self.case('periodic-registration'):
                after = 30 if fault('early-update') else 60
                self.say('ue', 't3512-end', later=after)
                self.say('ue', 'registered', later=after)
        if words[0] == 'ue-suspend':
            ncc = 0 if fault('old-ncc') else ue.get('ncc', 0)
            self.say('ue', 'suspended', '0x1', '5', 1, ncc)
            ue['state'], ue['t380'] = 'inactive', int(words[2]) if len(words) > 2 else 0
        if words[0] == 'xn-path-switch':
            ue['ncc'] = 2
            self.say('gnb', 'path-switched', 1, 1, 2, 1)
        return 'ok'

    def http(self, pod, args, body):
        url = args[-1]
        if url.endswith(':9090/metrics'):
            return f'# HELP x\namf_registered_ue_count {self["registered"]}\n'
        if 'non-ue-n2-messages' in url:
            octets = body.split(b'Content-Id: n2\r\n\r\n')[1].split(b'\r\n--ran--')[0]
            serial = 0x3010 if b'\x30\x10' in octets else 0x3000
            if octets[1] == 51 and (serial == 0x3000 or fault('every-area')):
                self['warnings'].append([0x1112, 'verify ran' if not fault('no-text') else 'v'])
            if fault('shown-twice'):
                self['warnings'].append([0x1112, 'verify ran'])
            if serial == 0x3000:
                self.say('amf', 'pws-answer')
            return '200'
        if url.endswith('registrations/amf-3gpp-access'):
            return json.dumps({'deregCallbackUri': 'http://amf:7777/dereg'})
        if url.endswith('registrations/smf-registrations/1'):
            return json.dumps({} if fault('no-registration') else {'deregCallbackUri': 'http://smf:7777/dereg'})
        if url.endswith('registrations/smf-registrations'):
            sessions = self['ue'].get('sessions', []) + ([9] if fault('registration-stays') else [])
            return json.dumps({'smfRegistrationList': [{'pduSessionId': s} for s in sessions]})
        data = json.loads(args[args.index('--data') + 1])
        if url == 'http://smf:7777/dereg':
            self['ue']['sessions'] = []
            self.say('ue', 'session-released', 1)
            return '404' if fault('smf-refuses') else '204'
        if url == 'http://amf:7777/dereg':
            self.deregister(data['deregReason'])
            return '204'
        if 'app-sessions' in url:
            self['ue']['new-flow'] = not fault('one-flow')
            return '201'
        if 'ue-policy-set' in url:
            rules = data['urspRules']
            return '204' if {'startTime', 'stopTime'} == set(rules[0]['routeSelectionDescriptors'][0]['timeWindow']) else '400'
        raise SystemExit(f'no answer for {url}')

    def deregister(self, reason):
        self.say('ue', 'network-dereg')
        state = self['state-file']
        if reason == 'SUBSCRIPTION_WITHDRAWN':
            state['guti'] = fault('guti-stays')
            state['keys'] = fault('keys-stay')
            self['ue']['sessions'] = []
        elif self.case('rereg-backoff'):
            for psi in (1, 2)[:1 if fault('still-backs-off') else 2]:
                self.say('ue', 'session-request', psi, later=2)
        else:
            self.register(protected=not fault('new-suci'), later=30 if fault('slow-return') else 2)

    def mongo(self, script):
        if 'bulkWrite' in script:
            return 'seeded 12' if fault('not-seeded') else 'seeded 330'
        if 'upu_info' in script:
            if self.case('inactive-paging'):
                self.sends()
            self.say('ue', 'default-nssai')
            self.say('udm', 'ack-verified', 'UPU')
        if 'sor_info' in script:
            self.say('ue', 'steering', script.count('plmnId'))
            if fault('ack-refused'):
                self.say('udm', 'ack-refused', 'SoR')
            else:
                self.say('udm', 'ack-verified', 'SoR')
        return 'set'

    def perl(self, pod, args):
        mode, ue = args[0], self['ue']
        if mode == 'tap':
            if fault('no-capture'):
                return 'no packet socket: Operation not permitted'
            if self.case('ue-ambr'):
                dscp = 0 if fault('no-dscp') else 10
                return f'tapping\nout 10.0.0.2:2152 10.0.0.3:2152 dscp={dscp} type=255 qfi=1 to=5001'
            return 'tapping'
        if mode == 'sink':
            wrong = 'up-unlimited' if pod == 'upf' else 'down-unlimited'
            return f'listening\nmbits={"19.8" if fault(wrong) else "9.8"}'
        if mode == 'send' and self.case('qos-rules'):
            for port, qfi in ((5001, 1 if fault('one-qfi') else 2), (5002, 2 if fault('all-to-new') else 1)):
                self.packet(f'out 10.0.0.2:2152 10.0.0.3:2152 dscp=0 type=255 qfi={qfi} to={port}')
        if mode == 'gtp':
            if args[1:] != ['gnb-ran', '0x2a', '10.45.0.1', '10.45.0.2']:
                raise SystemExit(f'gtp: {args}')
            for port in (4001, 4003) + ((4002,) if fault('second-passes') else ()):
                if not (fault('third-dropped') and port == 4003):
                    self.packet(f'in 10.45.0.1:4000 10.45.0.2:{port} dscp=0 hex=00', 'tap-ue.txt')
            if not fault('no-notification'):
                self.packet('out 10.0.0.2:2152 10.0.0.3:2152 dscp=0 type=31 qfi=none to=none', 'tap-n3.txt')
            self.say('gnb', 'unknown-header', '0x83')
        return 'sent=3'

    def shell(self, pod, args, body):
        """sh -c SCRIPT ARGUMENT..."""
        script, rest = args[2], args[3:]
        if '/comm' in script:
            return self.signal(pod, rest[1])
        if 'nr-ue -c /tmp/second.yaml' in script:
            open(STUB + '/second.yaml', 'wb').write(body)
            self.log('second', 'nr-ue')
            if self.case('overload'):
                self.say('gnb', 'ue-refused')
                self.say('second', 'wait-time', 10)
                self.say('second', 'rrc-setup', later=3 if fault('impatient-ue') else 12)
            else:
                self['second'] = True
                self.say('second', 'rrc-released', later=12)
            return None
        if 'curve25519' in script:
            return ' '.join(str(i) for i in range(32))
        if 'ping -c 1' in script:
            if self.case('access-barring'):
                for _ in range(9):
                    self.say('ue', 'barred', 1, 50, 9000 if fault('long-t390') else 4000)
                return 'good\n' * (19 if fault('one-silent') else 20)
            if self.case('gnb-task-queues') and fault('gnb-dies'):
                self['restarts']['gnb-ran'] = 1
            return ''
        raise SystemExit(f'sh: {script}')

    def exec(self, args, body):
        if args[0] == 'mongodb-0':
            return self.mongo(args[args.index('--eval') + 1])
        pod, args = args[0].split('/')[1], args[args.index('--') + 1:]
        if args[0] == 'perl':
            return self.perl(pod, args[2:])
        if args[0] == 'curl':
            return self.http(pod, args, body)
        if args[0] == 'ping':
            return self.ping(args, pod == 'ue-ran')
        if args[0] == 'sh':
            return self.shell(pod, args, body)
        if args[0] == 'date':
            t = self.now()
            return f'1970-01-01T{t // 3600 % 24:02}:{t // 60 % 60:02}:{t % 60:02}'
        if args[0] == 'ip':
            ue = self['ue']
            text = ''.join(f'{i}: uesimtun{i} inet 10.45.0.{i + 2}/32 scope global\n' for i, _ in enumerate(ue.get('sessions', [])))
            return text + ('9: second inet 10.45.0.99/32 scope global\n' if self.get('second') else '')
        if args[0] == '/ran/nr-cli':
            return 'gnb-1' if args[1] == '--dump' else self.cli_gnb(args[3])
        if args[0] == 'nr-cli':
            return self.cli_ue(args[1], args[3])
        if args[:2] == ['cat', '/state/ue.json']:
            s = self['state-file']
            return json.dumps({'guti': [1] if s['guti'] else None, 'security': {} if s['keys'] else None,
                               'sqn_ms': [0, 0, 0, 0, 0, s['sqn']]})
        raise SystemExit(f'exec: {args}')

    def logs(self, args):
        who = args[args.index('-c') + 1]
        if '--previous' in args:
            return self.get('previous', '')
        # What is to come is in the log already, with its time.
        now = self.now()
        lines = sorted(self['logs'].get(who, '').splitlines(True), key=lambda line: line[:20])
        text = ''.join(line for line in lines if sum(int(line[i:i + 2]) * s for i, s in ((11, 3600), (14, 60), (17, 1))) <= now)
        return text if '--timestamps' in args else re.sub(r'(?m)^\S+Z ', '', text)

    def rolled(self, name):
        """The AMF starts again."""
        self['logs'][name] = ''
        if name == 'amf':
            self['registered'] = 0
            self['rolls'] = self.get('rolls', 0) + 1
            if self.case('gnb-task-queues') and self['ue']:
                self['registered'] = 280 if fault('some-stay-away') else 300

    def get_(self, args, joined):
        if args[0] == 'configmap':
            key = re.search(r'\{\.data\.(\w+)\\\.yaml\}', joined)[1] + '.yaml'
            return self.config(key)
        app = re.search(r'app\.kubernetes\.io/name=([\w-]+)', joined)
        if app and app[1] == 'mongodb':
            return 'mongodb-0'
        if app and joined.endswith('-o name'):
            return f'pod/{app[1]}-0' if self['pods'].get(app[1], 1) else ''
        if app and 'exitCode' in joined:
            return str(self.get('exit', ''))
        if app:
            return str(self['restarts'].get(app[1], 0))
        return ' '.join(f'{nf}={1 if fault("restart") and nf == "smf" else 0}' for nf in ('amf', 'smf', 'udm', 'pcf')) + ' '

    def call(self, args):
        joined = ' '.join(args)
        verb, rest = args[0], args[1:]
        if verb == 'exec':
            body = b''
            if rest[0] == '-i':
                body, rest = sys.stdin.buffer.read(), rest[1:]
            return self.exec(rest, body)
        if verb == 'logs':
            return self.logs(args)
        if verb == 'get':
            return self.get_(rest, joined)
        if verb == 'scale':
            return self.scale(rest[0].split('/')[1], int(rest[1].split('=')[1]))
        if verb == 'patch':
            prefix = 'ran-' if rest[1] == 'verify-ran' else ''
            for key, text in json.loads(args[-1])['data'].items():
                open(f'{STUB}/{key if key == "ues" else prefix + key}', 'w').write(text)
            return ''
        if verb == 'delete':
            return self.rolled('amf')
        if verb == 'set':
            self['env'] = [e for e in rest[2:] if not e.endswith('-')]
            return self.rolled('amf')
        if verb == 'rollout':
            return self.rolled(rest[1].split('/')[1]) if rest[0] == 'restart' else ''
        raise SystemExit(f'kubectl {joined}')


NEW = {'pods': {'gnb-ran': 0, 'ue-ran': 0}, 'logs': {}, 'ue': {}, 'restarts': {}, 'registered': 0, 'warnings': [],
       'ausf': 'there', 'state-file': {'guti': True, 'keys': True, 'sqn': 1}}


def main():
    if sys.argv[1:3] != ['-n', 'nextg-demo']:
        raise SystemExit(f'namespace: {sys.argv}')
    args = sys.argv[3:]
    # One that goes on beside another must not hold the lock while it waits for its input.
    with open(STUB + '/lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = STUB + '/state.json'
        cluster = Cluster(json.load(open(path)) if os.path.exists(path) else NEW)
        case = open(SCENARIO + '/case').read().strip() if os.path.exists(SCENARIO + '/case') else ''
        if case != cluster.get('case'):  # each begins anew
            logs = cluster['logs']
            cluster = Cluster(json.loads(json.dumps(NEW)), case=case, logs={'amf': logs.get('amf', ''), 'udm': logs.get('udm', '')},
                              pods=cluster['pods'])
        answer = cluster.call(args)
        json.dump(cluster, open(path, 'w'))
    if answer:
        print(answer, end='' if str(answer).endswith('\n') else '\n')


main()
