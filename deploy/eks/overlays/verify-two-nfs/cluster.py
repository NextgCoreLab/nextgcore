"""The kubectl of test-scenario.sh: a small model of the cluster, of the NFs and of the UEs.

It knows the calls that scenario.sh makes and answers as the cluster would. Which NF is asked
follows from the files, the environment and the priorities that the scenario has set, so a case
that forgets one of them does not pass. The requests are named as in the metrics of the NFs.
The state is in $STUB between two calls, $STUB/clock is the time.

$FAULT is one deviation, a name that the model below asks for."""
import fcntl
import json
import os
import re
import sys

STUB, FILES, FAULT = os.environ['STUB'], os.environ['FILES'], os.environ.get('FAULT', '')
IDS = {line.split()[0]: line.split()[2] for line in open(os.environ['IDS']) if line.strip() and line[0] != '#'}
IDS['smf'] = '6b1d7e3c-de00-4000-8000-0000000005f0'  # that of the profile, not that of the file
BASE = ['nrf', 'udr', 'udm', 'ausf', 'nssf', 'pcf', 'bsf', 'smf', 'amf', 'gnb', 'ue']
FIRST_DB, SECOND_DB = 'nextgcore', 'verify_two_nfs'


def fault(name):
    return FAULT == name


def kind(nf):
    return re.sub(r'-\d$', '', nf)


class Cluster(dict):
    def now(self):
        return int(open(STUB + '/clock').read())

    def config(self, nf):
        path = f'{STUB}/{nf}.yaml'
        return open(path if os.path.exists(path) else f'{FILES}/{nf}.yaml').read()

    def env(self, nf, name):
        return self['env'].get(nf, {}).get(name)

    def log(self, who, text):
        self['logs'][who] = self['logs'].get(who, '') + text + '\n'

    def ask(self, nf, what):
        counts = self['asked'].setdefault(nf, {})
        counts[what] = counts.get(what, 0) + 1

    def runs(self, nf):
        return self['pods'].get(nf, 0) and nf not in self['off']

    # --- pods --------------------------------------------------------------------------------
    def begin(self, nf, state=False):
        self['asked'][nf] = {}
        self['starts'] += 1
        self['start'][nf] = self['starts']
        self['logs'][nf] = ''
        if not state:
            self['has'][nf] = {}
        if nf == 'amf' and 'smf' in self['asked'] and not self['asked']['smf']:
            self['smf_of'] = {}
        if nf == 'gnb':
            self.log(nf, 'Received NG Setup Response from AMF')
        elif nf in ('dccf', 'lmf'):
            self.log(nf, f'{nf.upper()} registered with NRF successfully (id=x)')
        elif nf in ('ue-1', 'ue-2'):
            self.register(nf)
        elif kind(nf) not in ('ue', 'nrf') and nf not in self['known']:
            self['known'].append(nf)
        if kind(nf) == 'udr' and self.env('pcf', 'PCF_POLICY_DATA_AUDIT_SECS'):
            self.new_udr(nf)

    def new_udr(self, nf):  # one of a group of its own
        if not fault('no-new-subscription'):
            self.ask(nf, 'nudr-dr POST policy-data/subs-to-notify 201')

    def scale(self, nf, n):
        was, self['pods'][nf] = self['pods'].get(nf, 0), n
        if n and not was:
            if nf in self['off']:  # that mark is in the pod
                self['off'].remove(nf)
            self.begin(nf)
        if was and not n:
            if nf in self['known']:
                self['known'].remove(nf)
            self['priority'].pop(nf, None)
            if nf == 'udr-3' and fault('all-subscribe-again'):
                self.ask('udr', 'nudr-dr POST policy-data/subs-to-notify 201')

    def kill(self, nf):
        self['off'].append(nf)

    def revive(self, nf):
        self['off'].remove(nf)
        self.begin(nf, state=nf == 'pcf-2')
        for what in self['owed'].pop(nf, []):
            self.delete(nf, what)

    # --- which NF ----------------------------------------------------------------------------
    def served(self, nf, imsi, indicator=None):
        config = self.config(nf)
        ranges = re.findall(r"start: '(\d+)', end: '(\d+)'", config)
        if ranges and not any(a <= imsi <= b for a, b in ranges):
            return False
        listed = re.search(r'routing_indicators: \[(.*?)\]', config)
        return not (listed and indicator and f"'{indicator}'" not in listed[1])

    def choose(self, type_, serves=lambda nf: True):
        """The first of those that serve, by priority; one that is down is passed over."""
        order = sorted((nf for nf in self['known'] if kind(nf) == type_ and serves(nf)),
                       key=lambda nf: self['priority'].get(nf, 5))
        return next((nf for nf in order if self.runs(nf)), None)

    # --- the UEs -----------------------------------------------------------------------------
    def register(self, ue):
        config = self.config(ue)
        imsi = re.search(r'value: "(\d+)"', config)[1]
        indicator = re.search(r"^routing_indicator: '(\d+)'", config, re.M)
        indicator = indicator[1] if indicator else None
        udr = self.choose('udr', lambda nf: self.served(nf, imsi))
        if not udr:
            if fault('wrong-udr'):
                self.ask('udr', 'nudr-dr GET subscription-data/{id}/authentication-data/authentication-subscription 404')
            self.log(ue, 'nothing' if fault('not-refused') else 'Registration Reject received: cause 90')
            return
        where = SECOND_DB if SECOND_DB in self.config(udr) else FIRST_DB
        assert [where, imsi] in self['subscribers'], f'{imsi} is not in {where}'
        ausf = self.choose('ausf', lambda nf: self.served(nf, imsi, indicator))
        udm = self.choose('udm', lambda nf: self.served(nf, imsi, indicator))
        pcf = self.choose('pcf')
        if fault('other-ausf') and ausf == 'ausf-2':
            self.ask('ausf', 'nausf-auth POST ue-authentications 404')
        if fault('refused-first') and 'udm-2' in self['off']:
            self.log(ue, 'Registration Reject received: cause 90')
        self.ask(ausf, 'nausf-auth POST ue-authentications 201')
        self.ask(udm, 'nudm-ueau POST {id}/security-information/generate-auth-data 200')
        self.ask(udm, 'nudm-uecm PUT {id}/registrations/amf-3gpp-access 201')
        self.ask(udm, 'nudm-sdm POST {id}/sdm-subscriptions 201')
        self['has'][udm]['sdm'] = self['has'][udm].get('sdm', 0) + 1
        self.ask(udr, 'nudr-dr GET subscription-data/{id}/provisioned-data/am-data 200')
        self.ask(udr, 'nudr-dr GET policy-data/ues/{id}/sm-data 200')
        if fault('both-udrs'):
            for nf in ('udr', 'udr-2'):
                self.ask(nf, 'nudr-dr GET subscription-data/{id}/provisioned-data/am-data 404')
        for what in ('am', 'ue'):
            self.has(pcf, what, 1)
        self['ue'][ue] = {'imsi': imsi, 'udm': udm, 'pcf': pcf, 'sm': []}
        listed = re.search(r'^sessions: \[(.*)\]$', config, re.M)
        wanted = re.findall(r's_nssai: \{sst: (\d), .*?apn: (\w+)', listed[1]) if listed else [('1', 'internet')]
        for sst, dnn in wanted:
            self.session(ue, sst, dnn)

    def has(self, nf, what, n):
        self['has'][nf][what] = self['has'][nf].get(what, 0) + n

    def session(self, ue, sst, dnn):
        def serves(nf):
            slices = re.search(r'served_slices: \[\{s_nssai: \{sst: (\d)\}, dnn: \[(\w+)\]', self.config(nf))
            return not slices or slices.groups() == (sst, dnn)
        me = self['ue'][ue]
        smf = self.choose('smf', serves)
        assert f'sst: {sst}' in self.config('amf') and f'sst: {sst}' in self.config('gnb'), 'the slice is not there'
        if not smf:
            if fault('any-smf'):
                self.ask('smf', 'nsmf-pdusession POST sm-contexts 404')
            for _ in range(1 if fault('not-again') else 2):
                self.log(ue, 'DL NAS Transport with 5GMM cause #91: payload not forwarded')
            if not fault('no-back-off'):
                self.log(ue, f'Back-off timer started for BackoffKey {{ dnn: Is(Some("{dnn}")) }}: 46s')
            return
        if smf == 'smf-2':
            assert '10.46.' in self.config(smf), 'both SMFs have the same addresses'
        self.ask(smf, 'nsmf-pdusession POST sm-contexts 201')
        self.log(ue, 'PDU Session 1 is now ACTIVE (IPv4: Some([10, 45, 0, 2]))')
        self.has(me['pcf'], 'sm', 1)
        me['sm'].append(me['pcf'])
        before = self['smf_of'].get(me['imsi'])
        if before and before != smf and self.env('smf', 'SMF_UDM') and self.env('smf-2', 'SMF_UDM'):
            if not fault('first-keeps'):
                self.log(before, 'PFCP Session Deletion successful')
                self.ask(me['pcf'], 'npcf-smpolicycontrol POST sm-policies/{id}/delete 204')
                self.has(me['pcf'], 'sm', -1)
            if fault('second-released'):
                self.ask(smf, 'nsmf-pdusession POST sm-contexts/{id}/release 204')
        self['smf_of'][me['imsi']] = smf
        if self.env('smf', 'SMF_EASDF'):
            at = self.choose('easdf', lambda nf: f'dnn: {dnn},' in self.config(nf))
            at = 'easdf-2' if fault('any-easdf') else at
            if at:
                self.ask(at, 'neasdf-dnscontext POST dns-contexts 201')

    def delete(self, pcf, what):
        path = {'am': 'npcf-am-policy-control DELETE policies/{id} 204', 'ue': 'npcf-ue-policy-control DELETE policies/{id} 204',
                'sm': 'npcf-smpolicycontrol POST sm-policies/{id}/delete 204'}[what]
        self.ask(pcf, path)
        self.has(pcf, what, -1)

    def leave(self, ue):
        me = self['ue'].pop(ue)
        for what in ('am', 'ue', 'sm'):
            if not self.runs(me['pcf']):
                if fault('to-the-other') and what != 'sm':
                    self.ask('pcf', f'npcf-{what}-policy-control DELETE policies/{{id}} 404')
                elif not (fault('given-up') and what == 'am'):
                    self['owed'].setdefault(me['pcf'], []).append(what)
                self.log('amf', 'the delete of Am policy association 1 failed (attempt 1 of 5): refused; retrying in 1s')
            elif not (fault('one-left') and what == 'ue'):
                self.delete(me['pcf'], what)
        self.ask(me['udm'], 'nudm-uecm PATCH {id}/registrations/amf-3gpp-access 204')
        self.ask('udm' if fault('other-udm') else me['udm'], 'nudm-sdm DELETE {id}/sdm-subscriptions/{id} 204')
        self['has'][me['udm']]['sdm'] -= 1

    # --- what the pods answer ----------------------------------------------------------------
    def metrics(self, nf):
        if not self.runs(nf) or nf in ('dccf', 'lmf'):
            sys.exit(7)
        print(f'process_start_time_seconds {self["start"][nf]}')
        print(f'nextgcore_nrf_registered {0 if fault("not-registered") and nf == "udm-2" else 1}')
        for what, n in self['asked'][nf].items():
            service, operation, status = re.fullmatch(r'(\S+) (.*) (\S+)', what).groups()
            print(f'nextgcore_sbi_request_total{{service="{service}",operation="{operation}",status="{status}"}} {n}')
        has = self['has'][nf]
        if kind(nf) == 'pcf':
            for what in ('am', 'ue', 'sm', 'app_session'):
                print(f'pcf_policy_associations{{policy="{what}"}} {has.get(what, 0)}')
        if kind(nf) == 'udm':
            print(f'udm_sdm_subscriptions {has.get("sdm", 0)}')

    def group_of(self, supi):
        udr = next((nf for nf in self['known'] if kind(nf) == 'udr' and 'group_id_map' in self.config(nf)), None)
        if not udr or fault('no-groups'):
            return None
        if not self.runs(udr):
            if not self['warned'] or fault('warns-twice'):
                self['warned'] = 1
                self.log('nrf', 'no UDR told the NF group of a subscriber: UDR x: connection refused'
                         + (f' for {supi}' if fault('names-the-subscriber') else ''))
            return None
        for nf in ('nrf', udr):
            assert re.search(r'\n( +)sbi:\n\1  oauth2: \{require: true\}\n', self.config(nf)), f'{nf}: no token'
        for prefix, group in re.findall(r'supi_prefix: (\S+), nf_group_ids: \{UDM: (\w+)\}', self.config(udr)):
            if supi.startswith(prefix):
                return group

    def curl(self, nf, args):
        url = args[-1]
        body = args[args.index('-d') + 1] if '-d' in args else ''
        method = args[args.index('-X') + 1] if '-X' in args else 'GET'
        path = re.sub(r'^https?://[^/]+/', '', url)
        if path == 'metrics':
            return self.metrics(nf)
        if path.startswith('nnrf-nfm/'):
            assert path.endswith(IDS[nf]) and method == 'PATCH' and args[args.index('--cert') + 1].endswith(f'/{nf}.crt')
            self['priority'][nf] = json.loads(body)[0]['value']
            print('403' if fault('no-priority') else '200', end='')
        elif path.startswith('nnrf-disc/'):
            group = self.group_of(re.search(r'supi=([^&]+)', path)[1])
            found = [n for n in self['known'] if kind(n) == 'udm' and (not group or f'group_id: {group}' in self.config(n))]
            print(json.dumps({'nfInstances': [{'nfInstanceId': IDS[n]} for n in found]}))
            print('5.1' if fault('waits-long') and not group else '0.01', end='')
        elif path.startswith('nudr-dr/') and method == 'PATCH':
            assert self.served(nf, re.search(r'imsi-(\d+)', path)[1])
            if not (fault('one-udr-only') and nf == 'udr-2'):
                self.ask('pcf', 'npcf-callback POST policy-data-change-notify/{id} 204')
                if not fault('not-applied'):
                    self.ask('smf', 'nsmf-callback POST {id}/sm-policy-notify/{id}/update 204')
        elif path.startswith('nudr-dr/'):
            print('200' if fault('no-token-needed') else '401', end='')
        elif path.startswith('3gpp-monitoring-event/'):
            self.t8(method, path, body)
        else:
            sys.exit(f'unexpected request: {args}')

    def t8(self, method, path, body):
        def udm_of(msisdn):
            return next((n for n in ('udm', 'udm-2') if re.search(rf"\^msisdn-{msisdn[:9]}\[", self.config(n))), None)
        if method == 'DELETE':
            nf = udm_of(path.rsplit('/', 1)[1])
            nf = 'udm' if fault('deleted-at-first') else nf
            self.ask(nf, 'nudm-ee DELETE {id}/ee-subscriptions/{id} 204')
            print('204', end='')
            return
        msisdn = json.loads(body)['msisdn']
        nf = udm_of(msisdn)
        if not nf:
            print('{}\n\n' + ('404' if fault('as-unknown') else '503'), end='')
            return
        for at in ('udm', 'udm-2') if fault('asks-both') else (nf,):
            self.ask(at, 'nudm-sdm GET {id}/id-translation-result 200')
        self.ask(nf, 'nudm-ee POST {id}/ee-subscriptions 201')
        if not fault('no-report'):
            self.log('af', f'got {{"monitoringEventReports":[{{"locationInfo":{{"trackingAreaId":"99970000001"}},"msisdn":"{msisdn}"}}]}}')
        print(f'{{}}\n/3gpp-monitoring-event/v1/verify/subscriptions/{msisdn}\n201', end='')

    def mongosh(self, js):
        if 'dropDatabase' in js:
            self['subscribers'] = [s for s in self['subscribers'] if s[0] != SECOND_DB]
            print(1)
            return
        imsi = re.search(r"s\.imsi = '(\d+)'", js)[1]
        where = SECOND_DB if SECOND_DB in js else FIRST_DB
        self['subscribers'] = [s for s in self['subscribers'] if s[1] != imsi] + [[where, imsi]]
        print('no such database' if fault('no-second-db') and where == SECOND_DB else f'seeded {imsi}')

    def ue_command(self, ue, command):
        if command == 'deregister normal':
            self.leave(ue)
        elif command == 'ps-establish IPv4 --sst 1 --dnn internet':
            self.session(ue, '1', 'internet')
        else:
            sys.exit(f'unexpected command of a UE: {command}')

    def in_pod(self, nf, command):
        sys.exit(f'unexpected command: {command}')

    # --- kubectl -----------------------------------------------------------------------------
    def call(self, args):
        line = ' '.join(args)
        name = args[1].split('/')[-1] if len(args) > 1 else ''
        if line.startswith('get configmap '):
            key = args[-1].split('.data.')[1].rstrip('}').replace('\\', '')
            sys.stdout.write(self.config(key.removesuffix('.yaml')))
        elif line.startswith('patch configmap '):
            for key, text in json.loads(args[-1])['data'].items():
                open(f'{STUB}/{key}', 'w').write(text)
        elif args[0] == 'scale':
            self.scale(name, int(args[2].split('=')[1]))
        elif line.startswith('rollout restart '):
            nf = args[2].split('/')[1]
            if self['pods'].get(nf):
                self.begin(nf)
        elif line.startswith('rollout status '):
            nf = args[2].split('/')[1]
            sys.exit(0 if self['pods'].get(nf) and not (fault('no-start') and nf == 'smf-2') else 1)
        elif line.startswith('set env '):
            nf = args[2].split('/')[1]
            env = self['env'].setdefault(nf, {})
            for item in args[3:]:
                if item.endswith('-'):
                    env.pop(item[:-1], None)
                else:
                    env.update([item.split('=', 1)])
        elif line.startswith('get deployment smf ') and 'NEXTGCORE_SMF_INSTANCE_ID' in line:
            print(IDS['smf'], end='')
        elif line.startswith('get pods '):
            nf = re.search(r'name=(\S+)', line)[1]
            if self['pods'].get(nf) or (fault('stays') and nf == 'ue'):
                print(f'pod/{nf}')
        elif line.startswith('get pod '):
            print('mongodb-0')
        elif args[0] == 'logs':
            sys.stdout.write(self['logs'].get('af' if args[-1] == 'af' else name, ''))
        elif args[0] == 'exec':
            command = args[args.index('--') + 1:]
            if command[0] == 'sh' and command[3:4] == ['own-sbi']:  # lib/own-sbi.sh
                command = ['curl', *command[5:], f'http://10.0.0.9:7777/{command[4]}']
            assert '//127.0.0.1:7777/' not in command[-1], f'{name} does not listen there: {command}'
            if command[0] == 'curl' and command[-1].endswith(':9090/metrics') and not self['pods'].get(name):
                sys.exit(1)  # the captures at the end of a case
            assert self['pods'].get(name) or name == 'mongodb-0', f'{name} does not run'
            if command[0] == 'mongosh':
                self.mongosh(command[-1])
            elif command[0] == 'curl':
                self.curl(name, command)
            elif command[:2] == ['nr-cli', '--dump']:
                print('ue0')
            elif command[0] == 'nr-cli':
                self.ue_command(name, command[-1])
            elif command[:2] == ['sh', '-c'] and 'kill -s KILL' in command[2]:
                self.kill(name)
            elif command == ['rm', '/state/off']:
                self.revive(name)
            else:
                self.in_pod(name, command)
        else:
            sys.exit(f'unexpected call: {line}')


def main(model, pods):
    """One call of kubectl, for a `model` that begins with these `pods`."""
    with open(STUB + '/lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = STUB + '/state.json'
        if os.path.exists(path):
            cluster = model(json.load(open(path)))
        else:
            cluster = model(pods={nf: 1 for nf in pods}, off=[], env={}, logs={}, asked={}, has={}, start={}, starts=0,
                            known=[], priority={}, owed={}, ue={}, smf_of={}, warned=0,
                            subscribers=[[FIRST_DB, '999700000000001']])
            for nf in pods:
                cluster.begin(nf)
        try:
            cluster.call(sys.argv[1:])
        except (AssertionError, KeyError, TypeError, IndexError) as e:
            open(STUB + '/unexpected', 'a').write(f'{type(e).__name__} {e}: {" ".join(sys.argv[1:])[:300]}\n')
            sys.exit(1)
        finally:
            json.dump(cluster, open(path, 'w'))


if __name__ == '__main__':
    main(Cluster, BASE)
