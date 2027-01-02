"""The kubectl of test-scenario.sh: a small model of the cluster, of the AMFs, the gNBs and the UE.

It knows the calls that scenario.sh makes and answers as the cluster would. What the programs log
is made from lines.txt. The state is in $STUB between two calls; $STUB/clock is the time, and what
is planned for a time happens at the first call after it.

$FAULT is one deviation: `-WHO.LINE`, this line is never logged; `WHO.LINE=N=VALUE`, its Nth `{...}`
has this value; or a name that the model below asks for."""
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
FIRST, SECOND = 'amf', 'amf-2'
ID = {FIRST: '6b1d7e3c-0000-4000-8000-000000000af0', SECOND: '6b1d7e3c-0000-4000-8000-000000000af2'}
PRIMARY, NORTH, SOUTH = 'nsacf', 'nsacf-north', 'nsacf-south'
LINES = {}
for text in open(HERE + '/lines.txt'):
    if not text.startswith('#') and text.strip():
        who, name, line = text.rstrip('\n').split(None, 2)
        LINES[who, name] = line


def fault(name):
    return FAULT == name


class Cluster(dict):
    """The state: the pods that run, their logs, and the UE."""

    def now(self):
        return int(open(STUB + '/clock').read())

    def log(self, who, text):
        self['logs'][who] = self['logs'].get(who, '') + text + '\n'

    def say(self, who, name, *values):
        """The line NAME of WHO, with VALUES for its {...}; 1 where none is given."""
        source = 'gnb' if who.startswith('gnb-') else 'amf' if who == SECOND else who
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
        self.log(who, re.sub(r'\{[^}]*\}', value, text))

    def plan(self, secs, what, *args):
        self['plans'].append([self.now() + secs, what, args])

    def due(self):
        for item in sorted(self['plans'], key=lambda p: p[0]):
            if item[0] <= self.now():
                self['plans'].remove(item)
                getattr(self, item[1])(*item[2])

    def case(self, name):
        return self['case'] == name

    # --- what runs ---------------------------------------------------------------------------
    def config(self, name):
        path = f'{STUB}/{name}'
        return open(path if os.path.exists(path) else f'{os.environ["FILES"]}/{name}').read()

    def of(self, amf):
        return self.config('amf.yaml' if amf == FIRST else 'two-amf.yaml')

    def ue_has(self, text):
        return text in self.config('two-ue.yaml')

    def scale(self, name, n):
        was, self['pods'][name] = self['pods'].get(name, 1), n
        if n == was:
            return
        if name in (FIRST, SECOND):
            self['logs'][name] = ''
            self['at'][name] = 0
            if n and self['pods'].get('gnb-two'):
                self.say('gnb-0', 'ng-setup')
        elif name == 'gnb-two':
            for i in range(n):
                self['logs'][f'gnb-{i}'] = ''
                conf = self.config(f'two-gnb-{i}.yaml')
                if '# off' not in conf.splitlines():
                    for _ in range(1 if fault('one-amf') else conf.count('port: 38412')):
                        self.say(f'gnb-{i}', 'ng-setup')
        elif name in (PRIMARY, NORTH, SOUTH):
            self['taken'] = [t for t in self['taken'] if t[0] != name]
        elif name == 'ue-two':
            self['restarts'] = 0
            self['ue'] = {}
            self['logs']['ue'] = ''
            if n:
                self.started()

    def ues(self):
        return int(open(STUB + '/two-ues').read())

    # --- the NSACFs --------------------------------------------------------------------------
    # `taken` has [NSACF, `ue` or `session`, who]. North and south have a place each.
    def leave(self, *what):
        self['taken'] = [t for t in self['taken'] if t[1:] != list(what)]

    def count(self, amf, moves=False):
        """The UE in at the NSACF of its AMF. False: refused."""
        if not self['pods'].get(PRIMARY):
            return True
        area = NORTH if amf == FIRST else SOUTH
        if moves and amf == SECOND and (fault('source-first') or fault('place-in-both')):
            self['taken'].append([SOUTH, 'ue', 'own'])
            return True
        if f'nsac_service_area: {area[6:]}' not in self.of(amf):
            raise SystemExit(f'{amf} has not its area')
        if not self['pods'][area]:
            for _ in range(2 if fault('told-twice') else 1):
                self.say(amf, 'nsacf-of-plmn', '"north"')
            self['taken'] += [] if fault('no-fallback') else [[PRIMARY, 'ue', 'own']]
            return True
        if not self['pods'][SOUTH] and (fault('source-first') or fault('place-in-none')):
            area = PRIMARY
        if [t for t in self['taken'] if t[:2] == [area, 'ue']] and not fault('never-full'):
            if not moves:
                self.say(amf, 'nsac-refused')
                return False
            area = PRIMARY
        self['taken'].append([area, 'ue', 'own'])
        return True

    def count_session(self):
        if not self['pods'].get(PRIMARY):
            return
        if 'nsac_service_area: south' not in self.config('smf.yaml'):
            raise SystemExit('the SMF has not its area')
        if self['pods'][SOUTH]:
            self['taken'].append([NORTH if fault('session-with-ue') else SOUTH, 'session', 'own'])
        elif not self['silent']:
            self['silent'] = True
        else:
            for _ in range(2 if fault('told-twice') else 1):
                self.say('smf', 'nsacf-of-plmn', '"south"')
            self['taken'] += [] if fault('no-fallback') else [[PRIMARY, 'session', 'own']]

    def other_ue(self, nsacf, body):
        info = json.loads(body)['ueACRequestInfo'][0]
        flag = info['acuOperationList'][0]['updateFlag']
        self.leave('ue', info['supi'])
        if flag == 'INCREASE':
            self['taken'].append([nsacf, 'ue', info['supi']])
        return '403' if fault('other-refused') else '204'

    # --- the UE ------------------------------------------------------------------------------
    def register(self, amf, sessions=1):
        """An initial registration, with a challenge."""
        self.leave('ue', 'own')
        self.leave('session', 'own')
        if not self.count(amf):
            self['ue'] = {'amf': amf, 'state': 'idle', 'sessions': 0, 'address': 2, 'guti': amf}
            return
        self.count_session()
        self['ue'] = {'amf': amf, 'state': 'connected', 'sessions': sessions, 'address': 2, 'guti': amf}
        self['at'][amf] += 1
        self['udm'] = amf
        self.say(amf, 'challenged')
        self.say('ue', 'registering')
        self.say('ue', 'registered')
        for _ in range(sessions):
            self.say('ue', 'session-active')
        if 'AMF_UE_CONTEXT_DB_URI' in ' '.join(self['env']):
            self['stored'] = amf
        if self['pods']['smsf'] and self['subscribed'] and self.ue_has('sms: {enabled: true') and not fault('no-sms'):
            self.activates(amf)

    # --- SMS ---------------------------------------------------------------------------------
    def activates(self, amf):
        """The SMSF gets to know the AMF of the UE: a line more in its state file."""
        ue = {'t': 'ue', 'k': 'imsi-999700000001001', 'v': {'amf_id': ID[amf]}}
        self['smsf'] = self.get('smsf', '') + f'{1:016x} {json.dumps([{"t": "message", "k": "1"}, ue])}\n'

    def sends(self, command):
        """The UE sends a text, to its own number."""
        to, text = re.fullmatch(r'sms-send --to \+(\d+) --report --text (.*)', command).groups()
        if to != '821000001001':
            raise SystemExit('this is not the number of the UE')
        if fault('cannot-send'):
            return 'the network does not allow SMS now'
        sent = {'id': 1, 'parts': 1, 'state': 'accepted', 'reason': None, 'report': 'delivered'}
        got = {'from': '+' + to, 'text': text, 'parts': 1, 'times': 2 if fault('text-repeated') else 1}
        n = {'text-lost': 0, 'text-refused': 0, 'text-twice': 2}.get(FAULT, 1)
        if fault('text-lost'):
            sent['report'] = 'waiting'
        elif fault('text-refused'):
            sent.update(state='failed', reason='5gmm-cause 90', report='waiting')
        else:
            # Whatever the SMSF had before: a text from another AMF makes that one activate SMS anew.
            self.activates(self['ue']['amf'])
        self['texts'] = {'sent': [sent], 'received': [got] * n}
        return json.dumps({'id': 1, 'parts': 1})

    def with_slices(self):
        """The UE registers with SST 1, 2 and 3, in amf-of-slices."""
        if self['env'] or 'amf_set_id: "999-70-02-002"' not in self['nssf'] \
                or '- sst: 2' in self.of(FIRST) or '- sst: 2' not in self.of(SECOND) or 'sst: 3' not in self.config('two-ue.yaml'):
            raise SystemExit('the settings are not those of amf-of-slices')
        to = FIRST
        if self['pods'][SECOND] and not fault('not-moved'):
            self.say(FIRST, 'passed-on', 1, ID[SECOND], '1, 2')
            if self['amf-2-stopped']:
                self.say(FIRST, 'left-open', ID[SECOND], 'it does not answer', 60)
                if fault('no-new-try'):
                    self['ue'] = {'amf': FIRST, 'state': 'idle', 'sessions': 0}
                    return
            elif not fault('refused'):
                to = SECOND
                self.say(SECOND, 'passed-to-it')
        self['at'] = {FIRST: 0, SECOND: 0}
        self.register(to)
        if to == SECOND:
            self.say(SECOND, 'allowed', 1, '1' if fault('one-slice') else '1, 2', '3', '')
        else:
            self.say(FIRST, 'allowed', 1, '1', '3', '2')

    def started(self):
        n = self.ues()
        if fault('interrupted-elsewhere') and self['env']:
            os.kill(int(open(STUB + '/pid').read()), 15)
        if self.case('amf-of-slices'):
            self.with_slices()
            return
        if n > 1:
            two = {'even-share': 15, 'all-at-first': 0}.get(FAULT, 10)
            self['at'] = {FIRST: n - two, SECOND: two}
            for _ in range(n):
                self.say('ue', 'registering')
                self.say('ue', 'session-active')
                self.say('ue', 'rrc-released')
            self['ue'] = {'sessions': 0}
            return
        self.register(FIRST, self.config('two-ue.yaml').count('type: Ipv4,') or 1)
        if 'handover_neighbours' not in self.config('two-gnb-0.yaml'):
            return
        if self.case('handover-fails'):
            self.plan(60, 'fail')
            self.plan(200, 'handover', SECOND)
        else:
            self.plan(60, 'handover', SECOND)
            if self.case('there-and-back'):
                self.plan(200, 'handover', FIRST)

    def moves(self, to, sessions):
        ue = self['ue']
        if self['pods'].get(PRIMARY):
            if not fault('counted-twice'):
                self.leave('ue', 'own')
            self.count(to, not fault('as-new-ue'))
        if not fault('still-there'):
            self['at'][ue['amf']] = 0
        ue['amf'], ue['sessions'] = to, sessions
        self['at'][to] = 1
        self['udm'] = ue['amf'] if not fault('udm-late') else FIRST if to == SECOND else SECOND
        ue['guti'] = to if not fault('old-guti') else ue['guti']

    def handover(self, to):
        ue, config = self['ue'], self.of(to)
        if 'inter_amf_handover: false' in config and not fault('taken-anyway'):
            self.say(to, 'handovers-off')
            self.say('gnb-0', 'preparation-failed')
            return
        if 'NEXTGCORE_SBI_ADVERTISE=amf' in self['env'] and not fault('any-server'):
            why = 'it names another one' if not fault('other-reason') else 'x'
            self.say(FIRST, 'handover-failed', 1, f'AMF {ID[SECOND]} was not given the UE: {why}' if why != 'x' else why)
            self.say('gnb-0', 'preparation-failed')
            return
        lost = ue['sessions'] > 1 and '- sst: 2' not in config and not fault('slice-kept')
        self.say(to, 'not-taken', 1, 'x', '[2]' if lost else '[]')
        self.say('ue', 'handed-over')
        algorithm = re.search(r'integrity_order: \[NIA(\d)', config)[1] if not fault('old-algorithm') else 2
        derives = 'horizontal_derivation_at_handover: true'
        derived = derives in self.of(FIRST) and derives in self.of(SECOND) and not fault('same-kamf')
        self.say('ue', 'container', 0, algorithm, str(derived).lower())
        if lost:
            self.say('smf', 'release')
        self.say(ue['amf'], 'gone-to', 1, ID[to])
        self.moves(to, 1 if lost else ue['sessions'])
        self.say('smf', 'serving', 1, ID[to] if not fault('smf-late') else ID[FIRST if to == SECOND else SECOND])
        if fault('challenged'):
            self.say(to, 'challenged')
        self.say('ue', 'registered')

    def fail(self):
        self.say('ue', 't304-end')
        self.say('ue', 'old-keys')
        self.say('gnb-0', 'returned')
        self.say('gnb-0', 'cancel')
        self.say(SECOND, 'arrival-ended')
        if fault('context-left'):
            self['at'][SECOND] = 1

    def moves_idle(self):
        """The idle UE registers at gNB 1."""
        ue = self['ue']
        self.say('ue', 'registering')
        self.say(FIRST, 'transfer', 'MOBI_REG')
        if self.case('cut-transfer'):
            open(STUB + '/cut', 'w').write('nothing\n' if fault('not-cut') else 'cut\n')
            return
        self.moves(SECOND, 1)
        self.say('ue', 'registered')
        self.say(FIRST, 'transfer-status', 'TRANSFERRED')
        self.say(FIRST, 'served-elsewhere')
        self.say('smf', 'serving', 1, ID[SECOND])
        if fault('other-address'):
            ue['address'] = 3
        if fault('session-released'):
            self.say('smf', 'release')

    def killed(self):
        """The UE starts again: near the second gNB if the first one is stopped."""
        self['restarts'] += 1
        self['logs']['ue'] = ''
        was = self['ue']['amf']
        if self.case('amf-of-slices'):
            self.with_slices()
            return
        if self['gnb-stopped']:
            self.say(FIRST, 'transfer', 'INIT_REG')
            self.say(FIRST, 'served-elsewhere')
            if fault('ended-by-the-smf'):
                self.say('smf', 'status-notify', 'RELEASED')
            elif not fault('session-stays'):
                self.say('smf', 'release')
            if not fault('still-there'):
                self['at'][FIRST] = 0
            self.register(SECOND)
        else:
            if was == SECOND and not fault('second-keeps'):
                self.say(was, 'dereg-notify', 'UeInitialRegistration', 'ThreeGppAccess')
                self['at'][was] = 0
            stored = self.get('stored')
            self.register(FIRST)
            if fault('store-late'):
                self['stored'] = stored

    def not_there(self):
        """The UE has not answered, and is deregistered. In no-answer."""
        if not fault('stays-counted'):
            self.leave('ue', 'own')
            self.leave('session', 'own')
        if not fault('still-there'):
            self['at'][FIRST] = 0
        for line in ('purged', 'unsubscribed', 'policy-ended'):
            self.say(FIRST, line)

    def runs_out(self):
        self.say(FIRST, 'implicit')
        self.not_there()

    # --- the calls ---------------------------------------------------------------------------
    def ping(self):
        ue = self['ue']
        answer = '3 packets transmitted, {} received, 0% packet loss'
        if not ue.get('sessions') or fault('no-ping'):
            return answer.format(0)
        if ue['state'] == 'idle':
            if self['pods'].get(ue['amf']) == 0:
                if fault('no-takeover'):
                    return answer.format(0)
                self.say(SECOND, 'taken-over')
                ue['amf'] = SECOND
                self['at'][SECOND] = 1
                self['stored'] = SECOND
                if self.get('smsf') and not fault('smsf-not-told'):
                    self.activates(SECOND)
                for kind in ('AM',) if fault('one-policy') else ('AM', 'UE'):
                    self.say('pcf', 'moved', f'Npcf_{kind}PolicyControl_Update', ID[SECOND])
            self.say(ue['amf'], 'accept-in-setup')
            ue['state'] = 'connected'
        return answer.format(3)

    def signal(self, pod, process, which):
        if pod == 'ue-two' and which == 'KILL':
            self.killed()
        elif pod == 'ue-two' and self.case('no-answer'):
            if self['ue']['state'] == 'idle' and not fault('never-expires'):
                if sorted(self['env']) != ['AMF_IMPLICIT_DEREG_SECS=20', 'AMF_MOBILE_REACHABLE_SECS=20']:
                    raise SystemExit('the timers are not those of no-answer')
                self.plan(40, 'runs_out')
        elif pod == 'ue-two' and self['ue']['state'] == 'cut' and which == 'CONT' and not fault('not-back'):
            self.register(FIRST)
        elif pod == SECOND:
            self['amf-2-stopped'] = which == 'STOP'
            if fault('interrupted') and which == 'STOP':
                os.kill(int(open(STUB + '/pid').read()), 15)
            if fault('no-stop'):
                return ''
        elif pod == 'gnb-0':
            self['gnb-stopped'] = which == 'STOP'
        elif pod == 'smf':
            stopped, self['smf-stopped'] = self['smf-stopped'], which == 'STOP'
            if fault('no-stop') and which == 'STOP':
                return ''
            if stopped and which == 'CONT':
                self.say('smf', 'serving', 1, ID[SECOND])
                self.say(FIRST, 'transfer-status', 'TRANSFERRED' if fault('moved-anyway') else 'NOT_TRANSFERRED')
                if not fault('session-stays'):
                    self.say('upf', 'session-deleted')
                self.say(SECOND, 'purged')
                if not fault('still-there'):
                    self['at'][FIRST] = 0
                self['ue'].update(sessions=0, state='cut')
        return 'sent'

    def http(self, pod, args):
        url = args[-1]
        if url == 'http://127.0.0.1:7790/nnsacf-nsac/v1/slice-quotas/quota-1':
            if not self['pods'][pod]:
                return ''
            n = [len([t for t in self['taken'] if t[:2] == [pod, what]]) for what in ('ue', 'session')]
            return json.dumps({'currentUes': n[0], 'currentPduSessions': n[1], 'maxUes': 1})
        if url.endswith('/nnsacf-nsac/v1/slices/ues'):
            if json.loads(args[args.index('-d') + 1])['nfId'] != ID[FIRST]:
                raise SystemExit('the NSACF is asked in the name of another NF')
            return self.other_ue(pod, args[args.index('-d') + 1])
        if url.endswith(':9090/metrics'):
            return f'# HELP x\namf_registered_ue_count {self["at"].get(pod, 0)}\nnextgcore_nrf_registered {0 if fault("not-registered") or fault("smsf-not-there") and pod == "smsf" else 1}\n'
        if url.endswith('/imsi-999700000001001/context-data/amf-3gpp-access'):
            return json.dumps({'amfInstanceId': ID.get(self.get('udm'), '')})
        if url.endswith('/mbs-sessions/mbs-sess-1'):
            self.peers('0043', 1)
            if fault('released-twice'):
                self.peers('0043', 1)
            open(STUB + '/peers-end', 'w').close()
            return '204'
        if 'mbs-sessions' in ' '.join(args):
            if args[args.index('-d') + 1].count('"tac"') != 2:
                raise SystemExit('the area is not that of both gNBs')
            self.peers('0044', 2 if fault('created-twice') else 1)
            for amf in ID:
                self.say(amf, 'mbs-set-up', 1, 77, 'failed the setup' if fault('setup-fails') else 'set up the session')
            return 'HTTP/2 201\r\nLocation: http://mbsmf:7777/nmbsmf-mbssession/v1/mbs-sessions/mbs-sess-1\r\n\r\n{}\n201'
        # Without a Location the scenario asks for `none`.
        open(STUB + '/peers-end', 'w').close()
        return '404'

    def peers(self, code, times):
        for amf in ID:
            if fault('one-amf-only') and amf == SECOND:
                continue
            open(f'{STUB}/peer-{amf}', 'a').write(f'ngap={code}00 x\n' * times)

    def shell(self, pod, args):
        """sh -c SCRIPT ARGUMENT..."""
        script, rest = args[2], args[3:]
        if '/comm' in script:
            return self.signal(pod, *rest)
        if 'ping -c 1' in script:
            n = {FIRST: self['at'][FIRST], SECOND: self['at'][SECOND]}
            if fault('any-amf'):
                n = {FIRST: 15, SECOND: 15}
            for amf in ID:
                for _ in range(n[amf]):
                    self.say(amf, 'accept-in-setup')
            if fault('registers-again'):
                self.say('ue', 'registering')
            return 'good\n' * (29 if fault('one-silent') else 30)
        raise SystemExit(f'sh: {script}')

    def exec(self, args):
        if args[0] == 'mongodb-0':
            script = args[args.index('--eval') + 1]
            if 'bulkWrite' in script:
                self['subscribed'] = 's.sms = {mo: true, mt: true}' in script
                return 'seeded 12' if fault('not-seeded') else 'seeded 30'
            return ID.get(self.get('stored'), 'undefined')
        pod, args = args[0].split('/')[-1].replace('gnb-two-', 'gnb-'), args[args.index('--') + 1:]
        ue = self['ue']
        if args[0] == 'sh' and args[3:4] == ['ask-as']:  # of scenario.sh, by the NF that may ask
            nf, own, kind, peer, peer_kind, path, *more = args[4:]
            asked = {'udr': ('udm', 'UDM', 'UDR'), 'mbsmf': (FIRST, 'AMF', 'MB_SMF')}.get(peer, (FIRST, 'AMF', 'NSACF'))
            if (nf, kind, peer_kind) != asked or nf != pod or own != {**ID, 'udm': '6b1d7e3c-0000-4000-8000-000000000d10'}[nf]:
                raise SystemExit(f'{peer} does not answer {nf}')
            return self.http(peer, [*more, f'https://{peer}:7777/{path}'])
        if args[0] == 'curl':
            return self.http(pod, args)
        if args[0] == 'ping':
            return self.ping()
        if args[0] == 'sh':
            return self.shell(pod, args)
        if args == ['rm', '/two/off']:
            if ue['state'] != 'idle' or not self['smf-stopped']:
                raise SystemExit('the UE or the SMF is not ready')
            return self.moves_idle()
        if args[0] == 'ip':
            return ''.join(f'{i}: uesimtun{i} inet 10.45.0.{ue["address"] + i}/32 scope global\n' for i in range(ue.get('sessions', 0)))
        if args[0] == 'cat' and pod == 'smsf':
            return self.get('smsf', '')
        if args[0] == 'cat':
            n = (1 if ue['guti'] == FIRST else 2) << 6
            return json.dumps({'guti': [242, 153, 249, 7, 2, n >> 8, n & 255, 0, 0, 0, 1]})
        if args[0] == '/two/nr-cli':
            if args[1] == '--dump':
                return 'gnb-1'
            if args[3] == 'ue-list':
                return 'ues:\n  - ue_id: 1\n    ran_ngap_id: 1'
            if args[3] == 'ue-release 1' and not fault('not-idle'):
                self.say('ue', 'rrc-released')
                ue['state'] = 'idle'
                if self.case('mobility-registration') or self.case('slice-areas'):
                    self.moves_idle()
            return 'ok'
        if args[-1] == 'deregister normal':
            if not fault('stays-counted'):
                self.leave('ue', 'own')
                self.leave('session', 'own')
            return 'ok'
        if args[-1] == 'status':
            return f'rm-state: RM-REGISTERED\nsms: {"allowed" if self.get("smsf") else "not allowed"}'
        if args[-1].startswith('sms-send '):
            return self.sends(args[-1])
        if args[-1] == 'sms-list':
            return json.dumps(self['texts'])
        if args[0] == 'nr-cli':
            return 'pdu-sessions:' + ''.join(f'\n- {i + 1}' for i in range(ue['sessions'])) + '\nqos-flows:\n- psi: 1'
        raise SystemExit(f'exec: {args}')

    def get_(self, args, joined):
        if args[0] == 'configmap':
            return self.config(re.search(r'\{\.data\.(\w+)\\\.yaml\}', joined)[1] + '.yaml')
        app = re.search(r'app\.kubernetes\.io/name=([\w-]+)', joined)
        if app and app[1] == 'mongodb':
            return 'mongodb-0'
        if app and joined.endswith('-o name'):
            return f'pod/{app[1]}-0' if self['pods'].get(app[1], 1) else ''
        if app:
            return str(self['restarts'])
        # Of `restarts`: an app without a pod is not in the answer.
        apps = re.search(r'app\.kubernetes\.io/name in \(([^)]*)\)', joined)[1].split(',')
        return ''.join(f'{nf}={1 if fault("restart") and nf == "smf" or fault("smsf-restarts") and nf == "smsf" else 0} ' for nf in apps if self['pods'].get(nf, 1))

    def call(self, args):
        joined = ' '.join(args)
        verb, rest = args[0], args[1:]
        if verb == 'exec':
            return self.exec(rest)
        if verb == 'logs':
            who = rest[0].split('/')[-1].replace('gnb-two-', 'gnb-')
            return self['logs'].get('ue' if who == 'ue-two' else who, '')
        if verb == 'get':
            return self.get_(rest, joined)
        if verb == 'scale':
            return self.scale(rest[0].split('/')[1], int(rest[1].split('=')[1]))
        if verb == 'patch':
            prefix = 'two-' if rest[1] == 'verify-two-amfs' else ''
            for key, text in json.loads(args[-1])['data'].items():
                open(f'{STUB}/{prefix}{key}', 'w').write(text)
            return ''
        if verb == 'set':
            names = [r.split('/')[1] for r in rest if r.startswith('deployment/')]
            if names == [SECOND] and rest[-1] == 'NEXTGCORE_SBI_ADVERTISE=amf-2':
                self['env'].remove('NEXTGCORE_SBI_ADVERTISE=amf')
                return ''
            if names != [FIRST, SECOND]:
                raise SystemExit(f'set env: {names}')
            self['env'] = [e for e in rest[3:] if not e.endswith('-')]
            return ''
        if verb == 'rollout' and rest[0] == 'status':
            return ''
        if args == ['rollout', 'restart', 'deployment/smf']:
            self['logs']['smf'] = ''
            return ''
        if args == ['rollout', 'restart', 'deployment/nssf']:
            self['nssf'] = self.config('nssf.yaml')
            return ''
        raise SystemExit(f'kubectl {joined}')


NEW = {'pods': {FIRST: 1, SECOND: 0, 'gnb-two': 0, 'ue-two': 0, 'mbsmf': 0, 'smsf': 0, PRIMARY: 0, NORTH: 0, SOUTH: 0}, 'logs': {}, 'ue': {}, 'restarts': 0, 'env': [],
       'at': {FIRST: 0, SECOND: 0}, 'plans': [], 'taken': [], 'silent': False,
       'smf-stopped': False, 'gnb-stopped': False, 'amf-2-stopped': False, 'nssf': '', 'subscribed': False}


def model(args):
    with open(STUB + '/lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = STUB + '/state.json'
        cluster = Cluster(json.load(open(path)) if os.path.exists(path) else NEW)
        case = open(SCENARIO + '/case').read().strip() if os.path.exists(SCENARIO + '/case') else ''
        if case != cluster.get('case'):  # each begins anew, but for the log of the SMF
            smf = cluster['logs'].get('smf', 'an old line\n')
            stays = {k: cluster[k] for k in ('pods', 'nssf', 'subscribed')}
            cluster = Cluster(json.loads(json.dumps(NEW)), case=case, logs={'smf': smf}, **stays)
        cluster.due()
        answer = cluster.call(args)
        json.dump(cluster, open(path, 'w'))
    return answer


def beside(name, end):
    """A program that goes on beside the case: what comes into the file NAME, until there is END."""
    done = 0
    for _ in range(600):
        over = os.path.exists(f'{STUB}/{end}')
        text = open(f'{STUB}/{name}').read() if os.path.exists(f'{STUB}/{name}') else ''
        sys.stdout.write(text[done:])
        sys.stdout.flush()
        done = len(text)
        if over:
            return
        time.sleep(0.05)


def main():
    if sys.argv[1:3] != ['-n', 'nextg-demo']:
        raise SystemExit(f'namespace: {sys.argv}')
    args = sys.argv[3:]
    if 'perl' in args:
        pod, script = args[2], args[args.index('perl') + 2:]
        sys.stdin.buffer.read()
        if script[0] == '90':
            if fault('no-socket'):
                raise SystemExit('no packet socket: Operation not permitted')
            print('watching', flush=True)
            return beside('cut', 'cut')
        setup = {'deployment/amf': ('4d', '01'), 'deployment/amf-2': ('4e', '02')}[pod]
        if script[2:4] != ['gnb', '120'] or script[4][36:38] != setup[0] or script[4][54:56] != setup[1]:
            raise SystemExit(f'peer: {script}')
        if not (fault('no-ng') and pod == 'deployment/amf-2'):
            print('ngap=2015 x', flush=True)
        return beside('peer-' + pod.split('/')[1], 'peers-end')
    answer = model(args)
    if answer:
        print(answer, end='' if str(answer).endswith('\n') else '\n')


main()
