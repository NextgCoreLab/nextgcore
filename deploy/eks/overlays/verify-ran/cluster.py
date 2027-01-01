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
import time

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
        source = {'second': 'ue', 'gnb2': 'gnb'}.get(who, who)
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
        if name in ('gnb-ran', 'gnb2-ran', 'ue-ran'):
            self['restarts'][name] = 0
        if name == 'ue-ran':
            self['ue'], self['due'] = {}, []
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
        elif name == 'gnb2-ran':
            self['logs']['gnb2'] = ''
            self.say('gnb2', 'ng-setup')
        elif name == 'ue-ran':
            self['logs']['ue'] = ''
            self.route()
            if not self.setting('hplmn') == '{mcc: 1, mnc: 1, long_mnc: false}':
                self.register()
            elif not fault('supi-taken'):
                self.log('ue', 'Error: supi: ' + LINES['ue', 'wrong-supi'].format('99970', home='00101'))
            if fault('sent-anyway') and self.setting('hplmn', 'ue.yaml') == '{mcc: 1, mnc: 1, long_mnc: false}':
                self.say('gnb', 'initial-message')
        elif name == 'upf':
            self['upf-new'] = True
        elif name == 'pcf':  # without what it had
            self['logs']['pcf'] = ''
            if not fault('keeps-associations'):
                self['policies'] = []

    # --- handovers ---------------------------------------------------------------------------
    def route(self):
        """When the UE passes into the other cell, and which one that is, for `due`."""
        found = re.search(r'speed_mps: ([\d.]+), start_after_secs: (\d+), waypoints: \[(.*)\]', self.setting('sim_route') or '')
        x = re.search(r'x: (\d+)', self.setting('sim_position') or 'x: 0')
        if not found or not (self['pods'].get('gnb2-ran') or self.case('srb2')):  # srb2 starts it later
            return
        at, x = self.now() + int(found[2]), int(x[1])
        far = x > 60
        self['due'].append([at, 'moves'])
        for to in map(int, re.findall(r'x: (\d+)', found[3])):
            if to <= 58 if far else to >= 62:
                far = not far
                self['due'].append([int(at + abs((62 if far else 58) - x) / float(found[1]) + 1), 'gnb2' if far else 'gnb'])
            at, x = at + abs(to - x) / float(found[1]), to

    def catch_up(self):
        while self['due'] and self['due'][0][0] <= self.now():
            self.crosses(self['due'].pop(0)[1])

    def ngap(self, way, message, octets='', file='tap.txt'):
        self.packet(f'{way} 10.0.0.1:38412 10.0.0.2:38412 octets=100 dscp=0 ngap={message} hex=00{octets}', file)

    def restrictions(self):
        """The octets of the Mobility Restriction List, as the codec writes them."""
        forbidden, area = self.get('forbidden', []), self.get('service-area', [])
        octets = '99f907'
        if forbidden:
            octets += '0099f9070000' + '0000' + '0000'.join(t[-2:] for t in forbidden)
        if area:
            octets += f'0499f907{len(area) - 1}0' + '0000' + '0000'.join(t[-2:] for t in area)
        return f'002440{len(octets) // 2 + 1:02x}{bool(forbidden) * 16 + bool(area) * 8:02x}{octets}'

    def crosses(self, there):
        ue = self['ue']
        here = ue.get('at', 'gnb')
        if there == 'moves':
            return self.say('ue', 'moves', 'sim_route')
        if self.case('cancel-for-release'):
            if there == 'gnb':
                self.say('gnb', 'ho-required')
            return
        if not ue or here == there or fault('no-handover') or not self['pods'].get('gnb2-ran'):
            return
        if ue['state'] == 'idle':
            ue['at'] = there
            if self.case('non-allowed-area'):
                self.connect()
                self.say('ue', 'registered')
                self.say('smf', 'paging-again')
                if not fault('data-lost') and self.now() - self.get('data-at', 0) < 60:  # the buffer of the UPF
                    self.packet('in 10.45.0.1:4000 10.45.0.2:6001 octets=100 dscp=0 hex=00', 'tap-ue.txt')
            return
        if here == 'gnb' and self.get('forbidden') and not fault('goes-anyway'):
            for _ in range(3):
                if not self.setting('emergency_arp_priority_level', 'gnb.yaml'):
                    self.say('gnb', 'ho-forbidden', 1, 48)
                    if fault('asks-anyway'):
                        self.say('gnb', 'ho-required')
                    continue
                self.say('gnb', 'ho-required')
                self.say('amf', 'ho-not-allowed')
                self.say('gnb', 'ho-failure', 1, 1, 'RadioNetwork(HoTargetNotAllowed)')
                if fault('smf-asked'):
                    self.say('smf', 'ho-preparing')
                if fault('target-asked'):
                    self.say('gnb2', 'ho-request')
            return
        self.say(here, 'ho-required')
        self.say('smf', 'ho-preparing')
        self.say(there, 'ho-request')
        self.ngap('in', 'initiating/13', '' if fault('no-list') else self.restrictions(), 'tap2.txt')
        self.say(there, 'ho-arrival')
        self.say(there, 'ho-notify')
        if fault('ho-discards'):
            self.say('gnb2', 'as-discarded')
        if fault('n2-error'):
            self.ngap('out', 'initiating/9', file='tap2.txt')
        if self.case('forwarding') or self.case('no-forwarding'):
            if not [e for e in self.get('env', []) if e.startswith('SMF_N2_INDIRECT_FORWARDING=')] or fault('forwards-anyway'):
                self.say(here, 'forwarded')
            if fault('no-end-marker'):
                self.say(there, 'no-end-marker')
        ue['at'] = there
        if self.case('location') and self.get('subscribed'):
            for what in ('each change of the serving cell', 'the presence in 1 area(s)')[:1 if fault('target-half-asked') else 2]:
                self.say('amf', 'location-control', 1, what)
            self.notified('OUT_OF_AREA' if not fault('still-in') else 'IN_AREA', '000000030' if not fault('old-cell') else '000000020')

    def notified(self, presence, cell):
        if presence == 'IN_AREA' and cell == '000000020' or self['by-cell']:  # both cells are in one TA
            self.packet(json.dumps({'reportList': [{'type': 'LOCATION_REPORT', 'location': {'nrLocation': {'ncgi': {'nrCellId': cell}}}}]}), 'notified.txt')
        self.packet(json.dumps({'reportList': [{'type': 'PRESENCE_IN_AOI_REPORT', 'areaList': [
            {'presenceInfo': {'presenceState': presence, 'ncgiList': [{'nrCellId': '000000020'}]}}]}]}), 'notified.txt')

    def am_data(self, given):
        """The UDR, the UDM and the AMF take the `am_data` of the record."""
        areas = {key: re.findall(r'"00(\w{4})"', text) for key, text in
                 (part.split(':', 1) for part in re.findall(r'\w+Areas: \[.*?\]\}\]|\w+Restriction: \{.*?\]\}\]', given))}
        self['forbidden'], self['service-area'] = areas.get('forbiddenAreas', []), areas.get('serviceAreaRestriction', [])
        if fault('stays-forbidden') and not areas:
            self['forbidden'] = ['0002']
        self.say('amf', 'sdm-applied', 1, '')
        if self.case('pcf-restart'):
            if fault('am-not-renewed'):
                return
            self['policies'].append('am-2')
            self.say('amf', 'am-renewed', 1, 'am-2', 'am-1')
        if self.case('rfsp-change') or self.case('pcf-restart'):
            if fault('waits') and 'rfspIndex: 5' in given:  # the run is stopped here
                open(STUB + '/waits', 'w').close()
                while not os.path.exists(STUB + '/go'):
                    time.sleep(0.1)
            self['rfsp'] = int(re.search(r'rfspIndex: (\d+)', given)[1])
            if not fault('pcf-not-told'):
                self['rfsp-pcf'] = self['rfsp']
                self.say('pcf', 'am-updated', 'am-1')
            if not self.get('category') or fault('subscribed-wins'):
                self.index(self['rfsp'])
            return
        if not fault('gnb-not-told') and not (fault('change-not-told') and '0003' in self['service-area']):
            self.ngap('in', 'initiating/4', self.restrictions())

    def index(self, n):
        """The gNB gets another RFSP index, in the octets of the codec, and answers."""
        if fault('index-not-told'):
            return
        self.ngap('in', 'initiating/40', f'000a40020001005540020001001f400200{n - 1:02x}')
        if not fault('gnb-silent'):
            self.ngap('out', 'successful/40')

    def count(self):
        return int(open(STUB + '/ues').read()) if os.path.exists(STUB + '/ues') else 1

    def connect(self, later=0):
        """A new RRC connection with AS security and the DRB."""
        ue = self['ue']
        ue['ran-id'] = ue.get('ran-id', 0) + 1
        ue['state'] = 'connected'
        self.say('ue', 'rrc-setup', later=later)
        self.say('gnb', 'initial-message', 1, ue['ran-id'], later=later)
        self.say('gnb', 'as-answer', 1, 1, 'ACTIVE: NIA2, NEA2', later=later)
        if os.path.exists(SCENARIO + '/tap.txt') and self['pods'].get('gnb2-ran'):
            listed = self.get('forbidden') and not fault('setup-without') or fault('list-in-setup')
            self.ngap('in', 'initiating/14', self.restrictions() if listed else '')

    def drb(self):
        ue = self['ue']
        ue['drb'] = ue.get('drb', 0) + 1
        # Without keys an identity that is free again is used again.
        if self.case('drb-setup-again') and not fault('other-drb'):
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
            for _ in range(2):
                self.say('ue', 'auth-failure', 20)
            self.say('ue', 'auth-rejected', 1)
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
        # Without entries the UE asks for a session of its own, unless it is told not to.
        none = self.setting('sessions') == '[]' and self.setting('no_default_session') == 'true'
        asked = 0 if none else 1
        if not self['pods'].get('upf', 1):
            asked = 0
        ue['sessions'], ue['next'] = list(range(1, asked + 1)), asked + 1
        if not asked:
            return
        if self.case('rfsp-change') or self.case('pcf-restart'):
            self.say('pcf', 'am-created', 'ue-1', 'am-1')
            self['policies'] = ['am-1', 'sm-1']
        if self.case('srb2'):
            self.say('gnb', 'srb2')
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
            self.packet(f'in 10.0.0.1:38412 10.0.0.2:38412 octets=100 dscp=0 hex=007e004200{t3502}',
                        'tap.txt' if 't3502:' in self.config('amf.yaml') else 'tap-without.txt')
        if case == 'overload' and n > 3:
            self.say('gnb', 'overloaded')
        # Two entries that are the same are one session.
        two = len(set(re.findall(r'\{type:.*?\}, .*?\}', self.setting('sessions') or ''))) == 2
        if two and case in ('rereg-backoff', 'unknown-dnn-backoff'):
            cause = 26 if case == 'rereg-backoff' else 27
            self.say('ue', 'session-request', 2)
            self.say('ue', 'session-failed', 2, 'Unknown', cause)
            if case == 'unknown-dnn-backoff':
                self.say('ue', 'session-request', 2, later=300 if fault('asks-early') else 600)
        if case == 'sor-upu' and self['restarts'].get('ue-ran'):
            # With slices in its file the UE has a Configured NSSAI of the network by now.
            if self.setting('configured_nssai') == '{slices: []}' and not fault('nssai-lost'):
                self.say('ue', 'slices-rejected', 1)
            self.say('ue', 'steering', 1)
            self.say('udm', 'ack-verified', 'SoR')
        if case == 'fresh-suci':
            key = ('ab' if fault('same-suci') else f'{self["restarts"].get("ue-ran", 0):02x}') * 32
            for way in ('in', 'out'):
                self.packet(f'{way} 10.0.0.2:38412 10.0.0.1:38412 octets=100 dscp=0 hex=000f01000199f907f0ff0101{key}ffee')
        if case == 'storm' and fault('timers'):
            self.say('ue', 't3510-end')
        if case == 'ursp':
            octets = '900101' + ('80' + '6955b900' + '00000000' + '4004' + '99f907000001')
            if fault('ims-only'):
                octets = '900101'
            self.packet(f'in 10.0.0.1:38412 10.0.0.2:38412 octets=100 dscp=0 hex=0004{octets}')
            self.say('ue', 'policy-rules', 1, 1)
            self.say('ue', 'policy-reply')
        if case == 'access-barring':
            for i in range(n):  # one half of the UEs is idle later than the other
                later = 12 if i < n // 2 else 30
                self.say('ue', 'rrc-release', later=later)
                for _ in ('RRC', 'NAS'):
                    self.say('ue', 'rrc-released', later=later)
            self['idle-at'] = self.now() + 30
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
        if self.case('ng-removal') and not by_ue:
            for who in ('gnb2',) + (('gnb',) if fault('paged-at-both') else ()):
                self.say(who, 'page')
            return f'{n} packets transmitted, 0 received, 100% packet loss'
        if by_ue and args[args.index('-I') + 1] == 'second':
            if self.case('access-barring') and fault('identity-1'):
                self.say('second', 'barred', 7, 50, 3000)
            return f'{n} packets transmitted, {n} received, 0% packet loss'
        if ue.get('state') == 'stopped':
            if self.case('inactive-paging'):
                self.say('gnb', 'release-request', 1, 1, 1, 1, 'RanPagingFailure', later=20 if fault('late-paging') else 5)
            return f'{n} packets transmitted, 0 received, 100% packet loss'
        if not ue.get('sessions') or fault('no-ping'):
            return f'{n} packets transmitted, 0 received, 100% packet loss'
        self.sends()
        if self.case('rfsp-change') and n > 100:
            return f'{n} packets transmitted, {n - (4 if fault("loses") else 0)} received, 0% packet loss'
        if self.case('qos-flows'):
            self.packet(f'out 10.0.0.2:2152 10.0.0.3:2152 octets=100 dscp=0 type=255 qfi={2 if fault("ping-on-new") else 1} to=none')
        if self.case('periodic-registration') and n > 100:
            for _ in range(3):
                self.say('ue', 't3512-end' if fault('connected-update') else 't3512-restart')
        trip = 1.2 + (0 if fault('no-delay') or not by_ue else (self.advance() or 0) / 1000)
        if fault('delay-stays') and self.get('was-in-orbit'):
            trip = 240
        return f'{n} packets transmitted, {n} received, 0% packet loss\nrtt min/avg/max/mdev = {trip}/{trip + 1}/{trip + 9}/0.5 ms'

    def advance(self):
        """The timing advance of the UE of the case satellite, in microseconds."""
        orbit = self.get('orbit')
        if fault('stays-near') and orbit:
            orbit = 'leo'
        return {None: None, 'leo': 5328.3 if self.get('far') else 4002.8, 'geo': 238895.0}[orbit]

    def signal(self, name, which):
        ue = self['ue']
        if which == 'KILL':
            self.restart(name)
        elif self.case('old-connection'):
            self.radio(name.removesuffix('-ran'), which)
        elif name == 'gnb2-ran':
            self['gnb2-silent'] = self.now()
        elif name == 'amf' and self.case('release-collision'):
            # The command of the SMF and the request of the UE go on together.
            self['amf-holds'] = which == 'STOP' and not fault('not-held')
            if self.pop('command-held', False):
                self.released_by_smf()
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

    def radio(self, gnb, which):
        """A gNB of the case old-connection is silent, or not any more. The UE goes to the one that it hears."""
        ue, silent = self['ue'], self.setdefault('silent', [])
        if which == 'STOP':
            silent.append(gnb)
            return
        if gnb in silent:
            silent.remove(gnb)
        if not ue.get('sessions') or ue.get('at', 'gnb') not in silent:
            return
        old = ue['ran-id']
        ue['at'], ue['ran-id'] = gnb, old + 1
        self.say('amf', 'old-connection', old + 1, old)
        for psi in ue['sessions'][:1 if fault('one-stays-up') else 2]:
            self.say('amf', 'up-deactivated', old, psi)
        if self.get('deregistered') and not fault('update-served'):
            self.say('amf', 'deregistration-goes-on', old + 1)
            self.say('ue', 'network-dereg')
            ue['sessions'], self['registered'] = [], 0
        else:
            self.say('ue', 'registered')

    def released_by_smf(self):
        """The UE has the command of the SMF, and maybe its own request open."""
        self['ue']['sessions'] = []
        self.say('ue', 'release-command', 1, 'ReactivationRequested', 39)
        if self.pop('request-open', False):
            self.say('ue', 'request-aborted', 'PDU_SESSION_RELEASE_REQUEST', 1, 1, 'the network releases the PDU session')
        self.say('ue', 'session-released', 1)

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
        if words[0] == 'location':
            if len(words) > 1 and not fault('ue-stays'):
                self['far'] = True
            ta = self.advance()
            return 'latitude_deg: 48.140000\n' + (f'timing_advance_us: {ta}\ndoppler_hz: 0.0\n' if ta else '')
        if words[0] == 'deregister':
            self['registered'] = 0
            ue['sessions'], ue['state'] = [], 'idle'
            self['policies'] = ['sm-2'] if fault('association-stays') else []
            if self.case('overload') and node == 'ue3':
                self.say('gnb', 'not-overloaded')
                self.say('second', 'registered')
        if words[0] == 'ps-release' and self.get('amf-holds'):
            self['request-open'] = True
            return ''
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
                self.say('ue', 'type-overridden', 'Ipv6', 'Ipv4')
                kind = 'Ipv4'
            self.say('ue', 'session-request', psi)
            if self.case('session-type') and kind == 'Ipv6':
                ue['sessions'].remove(psi)
                self.say('ue', 'session-refused', 'PduSessionTypeIpv4OnlyAllowed', 50)
                return 'ok'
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
            elsewhere = self.case('old-connection') and ue.get('at') == 'gnb2' and not fault('stays-listed')
            if not ue.get('ran-id') or ue.get('released') or self.get('moved') or elsewhere:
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
                self.say('gnb', 'initial-message', 1, old if fault('same-ran-id') else old + 1)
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
        if words[0] == 'satellite':
            self['orbit'] = words[2] if words[1] == 'on' else None
            self['was-in-orbit'] = words[1] == 'off'
            if words[1] == 'off' and fault('new-session'):
                self.say('ue', 'rrc-released')
                self.say('ue', 'registered')
                ue['sessions'] = [2]
        if words[0] == 'amf-list':
            return 'amfs:\n  - id: 2\n    name: amf'
        if words[0] == 'ng-removal' and words[1] == '2':
            self.say('amf', 'ng-removed')
            self.say('gnb', 'ng-removed', 2)
            self.say('ue', 'rrc-released')
            ue['state'] = 'idle'
        if words[0] == 'xn-path-switch':
            ue['ncc'] = 2
            self.say('gnb', 'path-switched', 1, 1, 2, 1)
        return 'ok'

    def http(self, pod, args, body):
        url = args[-1]
        if url.endswith(':9090/metrics'):
            return f'# HELP x\namf_registered_ue_count {self["registered"] + (0 if self.get("rolls") else 2)}\n'  # two of earlier cases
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
        if url.endswith('namf-evts/v1/subscriptions/sub-1') and 'DELETE' in args:
            self.say('amf', 'location-control', 1, 'no more reports')
            return ''
        held = re.search(r'/npcf-(?:am-policy-control/v1/|smpolicycontrol/v1/sm-)policies/([\w-]+)$', url)
        if held and '%{http_code}' in args:
            return '200' if held[1] in self.get('policies', []) else '404'
        if held and held[1] in ('am-1', 'am-2'):
            return json.dumps({'supi': 'imsi-1', **({'rfsp': 7 if self.get('category') else self['rfsp-pcf']} if 'rfsp-pcf' in self else {})})
        data = json.loads(args[args.index('--data') + 1])
        if re.search(r'/policy-data/ues/imsi-9997000000010(01|30)/am-data$', url) and args[-2:-1] == ['PUT']:
            if fault('no-udr'):
                return '500'
            if data['subscCats'] and 'am_categories: [{category: verify-rfsp, rfsp: 7}]' not in self.config('pcf.yaml'):
                raise SystemExit('the PCF does not have the category')
            if not fault('category-ignored') and not (fault('category-stays') and not data['subscCats']):
                self['category'] = bool(data['subscCats'])
                self.index(7 if self['category'] else self.get('rfsp-pcf', 0))
            return '204'
        if url.endswith('/provide-loc-info'):
            return json.dumps({'currentLoc': not fault('last-known')})
        if url.endswith('namf-evts/v1/subscriptions'):
            sub = data['subscription']
            if sub['eventNotifyUri'] != 'http://10.0.0.9:8080/verify-ran':
                raise SystemExit(f'consumer: {sub}')
            self['subscribed'] = True
            self['by-cell'] = '"locationFilterList": ["CELL_ID"]' in ' '.join(args)
            self.say('amf', 'location-control', 1, 'each change of the serving cell')
            self.say('amf', 'location-control', 1, 'the presence in 1 area(s)')
            self.notified('IN_AREA', '000000020')
            return json.dumps({'subscriptionId': 'sub-1'})
        if url == 'http://smf:7777/dereg' and self.case('cancel-for-release'):
            # The AMF has given up the association of a gNB that is silent for long: no preparation is open.
            lost = self.now() - self['gnb2-silent'] > 20
            told = ['session-released'] if lost else ['ho-interrupted', 'ho-cancel', 'ho-cancelled', 'session-released']
            for name in told[::-1] if fault('released-first') else told:
                self.say('gnb', name, 1)
            self['ue']['sessions'] = [] if fault('both-released') else [2]
            self.say('ue', 'session-released', 1)
            return '204'
        if url == 'http://smf:7777/dereg' and self.case('release-collision'):
            if self.get('amf-holds'):
                self['command-held'] = True
            else:
                self.released_by_smf()
            return '404' if fault('smf-refuses') else '204'
        if url == 'http://smf:7777/dereg':
            self['ue']['sessions'] = []
            self.say('ue', 'session-released', 1)
            return '404' if fault('smf-refuses') else '204'
        if url == 'http://amf:7777/dereg':
            self.deregister(data['deregReason'])
            return '204'
        if 'app-sessions' in url:
            described = data['ascReqData']['medComponents']['1']['medSubComps']['1']['fDescs']
            self['ue']['new-flow'] = not fault('one-flow')
            self.say('gnb', 'flows-remapped', 1, 'new DRB 2 <- QFIs [2]' if fault('a-new-drb') else 'DRB 1 <- QFIs [1, 2]', '')
            return '201' if 'permit in 17 from 10.45.0.2 to 10.45.0.1 5001' in described else '400'
        if 'ue-policy-set' in url:
            rules = data['urspRules']
            return '204' if {'startTime', 'stopTime'} == set(rules[0]['routeSelectionDescriptors'][0]['timeWindow']) else '400'
        raise SystemExit(f'no answer for {url}')

    def deregister(self, reason):
        if self.case('old-connection'):  # the UE is away
            self['deregistered'] = True
            return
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
        if '$unset' in script:
            self['unset'] = self.get('unset', 0) + 1
            if fault('record-kept-once') and self['unset'] == 1:
                return 'MongoServerError'
            return 'MongoServerError' if fault('record-kept') else 'unset'
        if 'am_data' in script and not fault('not-taken'):
            self.am_data(script[script.index('am_data: ') + 9:])
        if 'slice.0.session.0.ambr' in script and not fault('sm-not-renewed'):
            self['policies'].append('sm-2')
            self.say('smf', 'sm-renewed', 'r', 'sm-2', 'sm-1', 20000000, 20000000, 9, 0)
            self.say('ue', 'ambr-changed')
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
                return f'tapping\nout 10.0.0.2:2152 10.0.0.3:2152 octets=100 dscp={dscp} type=255 qfi=1 to=5001'
            return 'tapping'
        if mode == 'sink':
            wrong = 'up-unlimited' if pod == 'upf' else 'down-unlimited'
            return f'listening\nmbits={"19.8" if fault(wrong) else "9.8"}'
        if mode == 'notified':
            return 'cannot listen on 8080: Address in use' if fault('no-consumer') else 'listening'
        if mode == 'numbers':
            # The packets come while it listens; here its answer is there first.
            lost = 0 if self.case('forwarding') else 40
            lost = {'gap': 3, 'long-gap': 900}.get(FAULT, lost)
            return f'listening\nreceived=90000 lost={lost} reordered={7 if fault("out-of-order") else 0}'
        if mode == 'send' and self.case('qos-flows'):
            port = int(args[-1])
            qfi = 2 if port == 6001 and not fault('switch-loses-flow') else 1
            self.packet(f'in 10.0.0.3:2152 10.0.0.2:2152 octets=100 dscp=0 type=255 qfi={qfi} to={port}')
            if (port == 6001) != args[3].endswith(':5001'):
                raise SystemExit(f'send: {args}')
        if mode == 'send' and self.case('non-allowed-area'):
            self['data-at'] = self.now()
            if not self['ue'].get('refused') or fault('asks-each-time'):
                self['ue']['refused'] = True
                self.say('amf', 'transfer-refused')
                self.say('smf', 'unreachable')
            if fault('paged-there'):
                self.say('gnb', 'page')
        if mode == 'send' and (self.case('forwarding') or self.case('no-forwarding')):
            for _ in range(int(args[1])):
                open(STUB + '/clock', 'r+').write(str(self.now() + 1))
                self.catch_up()
        if mode == 'send' and self.case('qos-rules'):
            for port, qfi in ((5001, 2 if fault('a-new-qfi') else 1), (5002, 2 if fault('all-to-new') else 1)):
                self.packet(f'out 10.0.0.2:2152 10.0.0.3:2152 octets=100 dscp=0 type=255 qfi={qfi} to={port}')
        if mode == 'gtp':
            if args[1:] != ['gnb-ran', '0x2a', '10.45.0.1', '10.45.0.2']:
                raise SystemExit(f'gtp: {args}')
            for port in (4001, 4003) + ((4002,) if fault('second-passes') else ()):
                if not (fault('third-dropped') and port == 4003):
                    self.packet(f'in 10.45.0.1:4000 10.45.0.2:{port} octets=100 dscp=0 hex=00', 'tap-ue.txt')
            if not fault('no-notification'):
                self.packet('out 10.0.0.2:2152 10.0.0.3:2152 octets=100 dscp=0 type=31 qfi=none to=none', 'tap-n3.txt')
            self.say('gnb', 'unknown-header', '0x83')
        return 'sent=3'

    def shell(self, pod, args, body):
        """sh -c SCRIPT ARGUMENT..."""
        script, rest = args[2], args[3:]
        if 'sleep "$0"' in script:
            ue = self['ue']
            if not ue['sessions']:
                self.say('ue', 'registered')
                if fault('tries-without-session'):
                    self.say('ue', 're-establishing')
            else:
                ue['lost'] = ue.get('lost', 0) + 1
                # The first try is too short, as it can be. With another gNB in reach the UE goes to that one.
                if ue['lost'] > 1 and not self['pods'].get('gnb2-ran'):
                    self.say('ue', 're-established')
            return ''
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
        if 'curve25519' in script:  # the file has the key in hex, which openssl does not read
            return ' '.join(str(i) for i in range(32)) if '-inform DER' in script else ''
        if 'cpu.stat' in script:
            return ('usage_usec 9\nnr_periods 80\nnr_throttled 7\nUdp: InDatagrams NoPorts InErrors RcvbufErrors SndbufErrors\n'
                    'Udp: 5000 1 2 3 4')
        if 'ping -c 1' in script:
            if self.case('access-barring'):
                # A UE that is still connected asks for no access.
                for _ in range(9 if self.now() >= self['idle-at'] else 4):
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
        if args[0] == 'sh' and args[3:4] == ['own-sbi']:  # lib/own-sbi.sh
            args = ['curl', *args[5:], f'http://10.0.0.9:7777/{args[4]}']
        if args[0] == 'curl':
            return self.http(pod, args, body)
        if args[0] == 'ping':
            return self.ping(args, pod == 'ue-ran')
        if args[0] in ('sh', 'bash'):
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
            return self.get('previous', '') + '\nINFO a task has stopped' * 9  # after the error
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
        if app and 'podIP' in joined:
            return '10.0.0.9'
        if app and app[1] == 'upf' and fault('upf-stays') and self.case('upf-loss'):
            return 'pod/upf-0'
        if app and joined.endswith('-o name'):
            return f'pod/{app[1]}-0' if self['pods'].get(app[1], 1) else ''
        if app and 'exitCode' in joined:
            return str(self.get('exit', ''))
        if app:
            return str(self['restarts'].get(app[1], 0))
        return ' '.join(f'{nf}={1 if fault("restart") and nf == "smf" else 0}' for nf in ('amf', 'smf', 'udm', 'pcf') if self['pods'].get(nf, 1)) + ' '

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
            return self.rolled(rest[1].split('/')[1])
        if verb == 'rollout':
            return self.rolled(rest[1].split('/')[1]) if rest[0] == 'restart' else ''
        raise SystemExit(f'kubectl {joined}')


NEW = {'pods': {'gnb-ran': 0, 'gnb2-ran': 0, 'ue-ran': 0}, 'due': [], 'logs': {}, 'ue': {}, 'restarts': {}, 'registered': 0, 'warnings': [],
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
            cluster = Cluster(json.loads(json.dumps(NEW)), case=case, logs={nf: logs.get(nf, '') for nf in ('amf', 'smf', 'udm', 'pcf')},
                              pods=cluster['pods'])
        cluster.catch_up()
        answer = cluster.call(args)
        json.dump(cluster, open(path, 'w'))
    if answer:
        print(answer, end='' if str(answer).endswith('\n') else '\n')


main()
