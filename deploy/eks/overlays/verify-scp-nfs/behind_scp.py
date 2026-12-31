"""The kubectl of test-scenario.sh: the model cluster of verify-two-nfs, behind an SCP.

Each request of an NF goes through the SCP. The SCP's log has those for which it chose the
producer, and the notifications; it says nothing of a request that names its producer. Who
chooses follows from the environment that the scenario sets. The state and FAULT are as in
cluster.py."""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '../verify-two-nfs'))
from cluster import BASE, IDS, Cluster, fault, kind, main  # noqa: E402

SUBSCRIBE = 'nudr-dr POST policy-data/subs-to-notify 201'


class BehindScp(Cluster):
    # --- requests ----------------------------------------------------------------------------
    def relayed(self, what, line):
        service, method, path, _ = re.fullmatch(r'(\S+) (\S+) (\S+) (\S+)', what).groups()
        path = path.replace('{id}', '<redacted>')
        assert self.runs('scp'), 'the SCP does not run'
        self.log('scp', '[2026-01-01T00:00:00Z DEBUG nextgcore_scpd::proxy] ' + line.format(method, f'/{service}/v1/{path}'))

    def chose(self, nf, what):
        self.relayed(what, f'SCP: {{}} {{}} -> http://10.0.0.8:7777 (producer {IDS[nf]}, attempt 1)')

    def send(self, sender, nf, what, named=False):
        """A request; `named` is one about a resource, which goes to the NF that has it."""
        self.ask(nf, f'{what.split()[0]} unmatched 404' if what.endswith(' 404') else what)
        delegates = self.env(sender, 'NEXTGCORE_SBI_SCP_DISCOVERY') == 'scp'
        if delegates and not named and not fault(f'{sender}-finds-itself') or fault('chooses-always'):
            self.chose(nf, what)

    def tell(self, nf, what):
        """A notification."""
        name = re.search(r'([a-z-]+)/\{id\}(/update)? 204$', what)[1]
        if not fault(f'past-the-scp-{name}'):
            self.relayed(what, 'SCP callback: {} {} -> http://10.0.0.9:7777 (no discovery, no token)')
        self.ask(nf, what.split()[0] + ' unmatched 404' if fault(f'refused-{name}') else what)

    def udm_of(self, imsi):
        return self.choose('udm', lambda nf: self.served(nf, imsi))

    def records(self):
        return self.setdefault('records', {})

    # --- pods --------------------------------------------------------------------------------
    def begin(self, nf, state=False):
        super().begin(nf, state)
        if nf == 'pcf':
            self['subscribed_at'] = 'udr'

    def new_udr(self, nf):
        pass  # all are of one group, and the PCF has its subscription there

    def scale(self, nf, n):
        was = self['pods'].get(nf, 0)
        super().scale(nf, n)
        if nf == 'ausf' and was and not n and not fault('nobody-told'):
            self.ask('amf', 'namf-callback POST nf-status-notify/{id} 204')
        if nf == 'udr' and was and not n and self.runs('udr-2') and self.env('pcf', 'PCF_POLICY_DATA_AUDIT_SECS'):
            if not fault('not-subscribed-again'):
                self['subscribed_at'] = 'udr-2'
                self.send('pcf', 'udr-2', SUBSCRIBE)
        if nf == 'udr' and n and self.pop('lost', None):
            for imsi, record in self.records().items():
                here = self.udm_of(imsi) and not fault('one-holds-up-all')
                record.update(amf=here, smf=here, waits=not here)

    def revive(self, nf):
        super().revive(nf)
        for record in self.records().values():
            if record.get('waits') and not fault('waits-for-ever'):
                record.update(amf=True, smf=True, waits=False)

    def metrics(self, nf):
        if nf == 'scp':
            sys.exit(7)
        super().metrics(nf)
        waiting = sum(bool(r.get('waits')) for r in self.records().values())
        if nf == 'amf':
            print(f'amf_udm_restoration_waiting_ues {waiting}')
            print(f'amf_sbi_producer_not_named {1 if fault("not-named") else 0}')
        if nf == 'smf':
            print(f'smf_udm_restoration_waiting_sessions {waiting}')

    # --- the UEs -----------------------------------------------------------------------------
    def register(self, ue):
        config = self.config(ue)
        imsi = re.search(r'value: "(\d+)"', config)[1]
        assert ['nextgcore', imsi] in self['subscribers'], f'{imsi} is not there'
        udm, udr, ausf, pcf = self.udm_of(imsi), self.choose('udr'), self.choose('ausf'), self.choose('pcf')
        if fault('refused-after-loss') and 'udm-2' in self['off']:
            self.log(ue, 'Registration Reject received: cause 90')
            return
        self.send('amf', ausf, 'nausf-auth POST ue-authentications 201')
        self.send(ausf, udm, 'nudm-ueau POST {id}/security-information/generate-auth-data 200')
        self.send(udm, udr, 'nudr-dr GET subscription-data/{id}/authentication-data/authentication-subscription 200')
        self.send('amf', 'ausf' if fault('confirms-elsewhere') else ausf,
                  'nausf-auth PUT ue-authentications/{id}/5g-aka-confirmation 200', named=True)
        self.send('amf', udm, 'nudm-uecm PUT {id}/registrations/amf-3gpp-access 201')
        self.send('amf', udm, 'nudm-sdm POST {id}/sdm-subscriptions 201')
        self.send(udm, udr, 'nudr-dr PUT subscription-data/{id}/context-data/amf-3gpp-access 201')
        given = imsi in self.get('consents', [])
        self.send(udm, udr, f'nudr-dr GET subscription-data/{{id}}/uc-data {200 if given else 404}')
        asked = re.search(r'^configured_nssai: (.*)', config, re.M)
        if asked and 'sst: 2' in asked[1] and 'sst: 2' not in self.config('amf') and not fault('no-nssf'):
            assert 'sst: 2' in self.config('gnb'), 'the cell has not the slice'
            self.send('amf', 'nssf', 'nnssf-nsselection GET network-slice-information 200')
        self.send('amf', pcf, 'npcf-am-policy-control POST policies 201')
        of_ue = 'pcf' if fault('two-pcfs') else pcf
        self.send('amf', of_ue, 'npcf-ue-policy-control POST policies 201', named=True)
        self.has(pcf, 'am', 1)
        self.has(of_ue, 'ue', 1)
        self['ue'][ue] = {'imsi': imsi, 'udm': udm, 'pcf': pcf, 'ue_pcf': of_ue, 'sm': []}
        self.records()[imsi] = {'amf': True}
        listed = re.search(r'^sessions: \[(.*?)\]$', config, re.M | re.S)
        for wanted in re.findall(r'\{type: .*?is_emergency: \w+\}', listed[1], re.S) if listed else ['apn: internet']:
            self.session(ue, '1', re.search(r'apn: (\w+)', wanted)[1], 'is_emergency: true' in wanted)

    def session(self, ue, sst, dnn, emergency=False):
        def serves(nf):
            dnns = re.search(r'served_slices: \[\{s_nssai: \{sst: 1\}, dnn: \[(\w+)\]', self.config(nf))
            return emergency or not dnns or dnns[1] == dnn
        me = self['ue'][ue]
        smf = self.choose('smf', serves)
        if emergency and fault('no-emergency'):
            return
        if not smf:
            self.log(ue, 'DL NAS Transport with 5GMM cause #90: payload not forwarded')
            if fault('a-timer'):
                self.log(ue, f'Back-off timer started for {dnn}: 46s')
            return
        if smf == 'smf-2':
            assert '10.46.' in self.config(smf), 'both SMFs have the same addresses'
        self.send('amf', smf, 'nsmf-pdusession POST sm-contexts 201')
        self.send('amf', smf, 'nsmf-pdusession POST sm-contexts/{id}/modify 200', named=True)
        self.log(ue, 'PDU Session 1 is now ACTIVE (IPv4: Some([10, 45, 0, 2]))')
        self.has(me['pcf'], 'sm', 1)
        self.send(me['pcf'], self.choose('udr'), 'nudr-dr GET policy-data/ues/{id}/sm-data 200')
        me['sm'].append(smf)
        if self.env(smf, 'SMF_UDM'):
            udm = self.udm_of(me['imsi'])
            self.log(smf, 'subscribed SM data for DNN internet: SubscribedSmData { sess_ambr_ul_bps: '
                     + ('None' if fault('no-ambr') else 'Some(200000000)') + ', }')
            self.send(smf, udm, 'nudm-sdm POST {id}/sdm-subscriptions 201')
            self.send(smf, udm, 'nudm-uecm PUT {id}/registrations/smf-registrations/{id} 201')
            self.records()[me['imsi']]['smf'] = True

    def ue_command(self, ue, command):
        if command != 'ps-release 1':
            super().ue_command(ue, command)
            return
        me = self['ue'][ue]
        self.tell('amf', 'namf-callback POST {id}/{id}/sm-context-status/{id} 204')
        self.has(me['pcf'], 'sm', -1)
        if not fault('record-stays'):
            self.records()[me['imsi']]['smf'] = False
        self.log(me['sm'].pop(), 'no UDM nudm-sdm endpoint: SDM subscription 1 is left behind and will notify a callback'
                 if fault('left-behind') else 'SDM subscription 1 deleted')

    def leave(self, ue):
        me = self['ue'].pop(ue)
        for smf in me['sm']:
            if not fault('not-released'):
                self.send('amf', self.choose('smf') if fault('released-elsewhere') else smf,
                          'nsmf-pdusession POST sm-contexts/{id}/release 204', named=True)
            self.delete(me['pcf'], 'sm')
        at = 'pcf' if fault('deleted-elsewhere') else me['pcf']
        self.delete(at, 'am')
        self.delete(me['ue_pcf'], 'ue')
        self.send('amf', 'udm' if fault('unsubscribes-elsewhere') else me['udm'], 'nudm-sdm DELETE {id}/sdm-subscriptions/{id} 204', named=True)
        self.send('amf', self.udm_of(me['imsi']), 'nudm-uecm PATCH {id}/registrations/amf-3gpp-access 204')

    # --- what the pods answer ----------------------------------------------------------------
    def curl(self, nf, args):
        path = re.sub(r'^https?://[^/]+/', '', args[-1])
        body = args[args.index('-d') + 1] if '-d' in args else ''
        method = args[args.index('-X') + 1] if '-X' in args else 'GET'
        imsi = (re.search(r'imsi-(\d+)', path + body) or [None, None])[1]
        if '/context-data/' in path:
            of = 'amf' if path.endswith('amf-3gpp-access') else 'smf'
            print('200' if self.records().get(imsi, {}).get(of) else '404', end='')
        elif path.startswith('nudr-dr/') and path.endswith('/sm-data'):
            self.sm_data(nf, method, body)
        elif path.endswith('/ueid-mappings/verify'):
            assert method == 'PUT' and nf == 'udr'
            self['mapping'] = json.loads(body)['rsUeIdMappingInfo']
            print('201', end='')
        elif nf == 'dccf':
            self.dccf(method, path, imsi)
        elif nf == 'lmf':
            self.lmf(path, json.loads(body))
        else:
            super().curl(nf, args)

    def sm_data(self, udr, method, body):
        if method == 'GET':  # by the scenario, and it counts at the UDR as any other
            self.ask(udr, 'nudr-dr GET policy-data/ues/{id}/sm-data 200')
            print('{"smPolicySnssaiData": {"1": {"snssai": {"sst": 1}, "smPolicyDnnData": {"internet": {"dnn": "internet"}}}}}')
            return
        print('204', end='')
        new = json.loads(body)['smPolicySnssaiData']['1']['smPolicyDnnData']['internet']['allowedServices']
        same, self['services'] = self.get('services') == new, new
        if udr != self['subscribed_at'] or same:
            return
        self.tell('pcf', 'npcf-callback POST policy-data-change-notify/{id} 204')
        self.send('pcf', udr, 'nudr-dr GET policy-data/ues/{id}/sm-data 200')
        if not fault('no-update'):
            self.tell('smf', 'nsmf-callback POST {id}/sm-policy-notify/{id}/update 204')

    def dccf(self, method, path, imsi):
        assert 'user_consent: {required: true}' in self.config('dccf')
        if method == 'DELETE':
            assert path == 'ndccf-datamanagement/v1/data-subscriptions/1', path
            print('404' if self.get('ended') else '204', end='')
            return
        self.send('dccf', 'udm', 'nudm-sdm GET {id}/uc-data 200')
        if imsi not in self.get('consents', []) and not fault('without-consent'):
            print('403 ', end='')
            return
        self.log('dccf', '[DCCF] created producer subscription on http://10.0.0.7:7777')
        print('201 http://10.0.0.9:7777/ndccf-datamanagement/v1/data-subscriptions/1', end='')

    def lmf(self, path, body):
        assert path == 'nlmf-loc/v1/determine-location' and body['requestedRangingSlResult'] == ['RANGING']
        assert f"nrCgi: 999-70-{body['ncgi']['nrCellId']}," in self.config('lmf'), 'the LMF does not know the cell'
        ue = f"imsi-{body['supi'][-4:]}"
        print('200', end='')
        self.send('lmf', 'nef', 'nnef-ueid POST get-ueid-mapping 200')
        if self.get('mapping', {}).get('gpsi') != body['gpsi'] or fault('mapping-not-read'):
            self.log('lmf', f'SLPP ranging for {ue}: the NEF maps no Application Layer ID to it')
            return
        self.send('lmf', 'nef', 'nnef-ueid POST get-ueid-mapping 200')
        if not fault('ue-not-asked'):
            self.log('lmf', f'SLPP ranging for {ue}: its report names an applicationLayerID '
                     'the network does not map to it; no range')

    def t8(self, method, path, body):
        before = {nf: dict(self['asked'][nf]) for nf in ('udm', 'udm-2')}
        super().t8(method, path, body)
        if self.env('nef', 'NEXTGCORE_SBI_SCP_DISCOVERY') != 'scp' or fault('nef-finds-itself'):
            return
        for nf, had in before.items():
            for what in self['asked'][nf]:
                if self['asked'][nf][what] > had.get(what, 0) and (' DELETE ' not in what or fault('deletes-anywhere')):
                    self.chose(nf, what)

    def mongosh(self, js):
        if 'updateOne' not in js:
            super().mongosh(js)
            imsi = re.search(r"s\.imsi = '(\d+)'", js)
            if imsi:
                given = "s.user_consent = {ANALYTICS: 'CONSENT_GIVEN'}" in js
                self['consents'] = [i for i in self.get('consents', []) if i != imsi[1]] + [imsi[1]] * given
                self['ended'] = False
            return
        print('changed 0' if fault('no-record') else 'changed 1')
        if 'CONSENT_NOT_GIVEN' in js:
            if not fault('goes-on'):
                self['ended'] = True
                self.log('dccf', '[DCCF] deleted producer subscription http://10.0.0.7:7777/namf-evts/v1/subscriptions/1 -> status=204')
            return
        assert '{ambr: ' in js and '"slice.0.session.0.ambr": ' in js
        self.tell('udm', 'nudm-callback POST {id}/udr-data-change/{id} 204')
        self.tell('amf', 'namf-callback POST {id}/sdmsubscription-notify/{id} 204')
        if self.env('smf', 'SMF_UDM'):
            self.tell('smf', 'nsmf-callback POST {id}/sdm-notify/{id} 204')

    def in_pod(self, nf, command):
        assert nf == 'udr' and command == ['sh', '-c', 'rm "${NEXTGCORE_UDR_STATE_FILE:?}"'], command
        self['lost'] = True


main(BehindScp, BASE + ['scp'])
