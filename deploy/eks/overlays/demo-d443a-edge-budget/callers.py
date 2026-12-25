#!/usr/bin/env python3
"""The `callers` arm of demo d443a-edge-budget: eesd's checks of who may register
what, and who may act for a UE or an EAS (docs-book: ees.md).

    callers.py config               ees-config (ConfigMap JSON on stdin) for the arm
    callers.py run NAMESPACE KEYS OUT
                                    the requests of STEPS in order, by kubectl exec of
                                    curl in deploy/ees-callers; OUT/callers.txt
    callers.py ids                  the two consumers' nfInstanceIds
    callers.py --self-test          no cluster

Two consumers, each with its own certificate, CCA key and NRF tokens:
  provider  registers the EAS eas-probe at two addresses (S-EAS and T-EAS)
  client    registers the EEC eec-probe of the UE UE, whose AC profile names it
`config` adds them to ees.eas_policy and ees.eec_policy, and the services they use to
the stand-in EES profile, without which the NRF gives no token for them.

A refusal counts only as eesd's own 403, not as one of the OAuth2 gate, and every
service also has a request that is admitted. A refused request must change nothing:
the registration is read back, and the ACR steps after it still find their state.
Tokens and assertions are never written to OUT, and reach curl on stdin only.
KEYS holds the consumers' CCA keys (cca.py keygen).
"""
import json
import os
import subprocess
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))

IDS = {'provider': '6b1d7e3c-0000-4000-8000-0000000480af',
       'client': '6b1d7e3c-0000-4000-8000-0000000471ed'}
EES_ID = '6b1d7e3c-0000-4000-8000-00000000471e'   # the stand-in's (ees.yaml)
EAS, EEC, UE = 'eas-probe', 'eec-probe', 'msisdn-821000000471'
S_EAS, T_EAS = '10.60.0.99', '10.60.0.98'
OTHER_EAS, OTHER_AT = 'eas-local', '10.60.0.11'   # an EAS of the demo, not theirs
CALLBACK = 'http://127.0.0.1:9/callers'
MORE_SERVICES = ['eees-eel-acr', 'eees-appclientinformation', 'eees-acrevents',
                 'eees-ueidentifier', 'eees-acr-param', 'eees-acrmgntevent']


def at(ip):
    return {'ipv4Addrs': [ip]}


def eas(eas_id, ip):
    return {'easProf': {'easId': eas_id, 'endPt': at(ip)}}


def eec(eec_id, ue=None):
    body = {'eecId': eec_id, 'acProfs': [{'acId': 'ac-probe', 'eass': [{'easId': EAS}]}]}
    return dict(body, ueId=ue) if ue else body


def determine(requestor, ue=UE):
    return {'requestorId': requestor, 'easId': EAS, 'ueId': ue, 'sEasEndpoint': at(S_EAS)}


def initiate(requestor):
    return dict(determine(requestor), easNotifInd=True, tEasEndpoint=at(T_EAS))


def declare():
    return {'requestorId': EAS, 'ueId': UE, 'tEasId': EAS, 'tEasEndpoint': at(T_EAS)}


def events(eec_id, ue=UE):
    return {'eecId': eec_id, 'ueId': ue, 'easIds': [EAS], 'eventIds': 'ACR_COMPLETE',
            'notificationDestination': CALLBACK}


def management(*names):
    return {'easId': EAS, 'eventSubscs': [{'event': e} for e in names], 'notificationDestination': CALLBACK}


def params(eec_id):
    return {'requestorId': EAS, 'eecId': eec_id, 'acId': 'ac-probe', 'sAsEndPoint': at(S_EAS),
            'tAsEndPoint': at(T_EAS), 'acrParams': {}}


def info(eas_id):
    return {'easId': eas_id, 'notificationDestination': CALLBACK}


EASREG, EECREG = ('eees-easregistration', 'registrations'), ('eees-eecregistration', 'registrations')
RELOC, EVENTS = 'eees-appctxtreloc', ('eees-acrevents', 'subscriptions')
MANAGEMENT = ('eees-acrmgntevent', 'subscriptions')
INFO, UEID = ('eees-appclientinformation', 'subscriptions'), ('eees-ueidentifier', 'fetch')
# (what, who, method, (service, resource), body, status, text the answer has).
# {eas} in a resource: the provider's first registration. The refusals come first,
# so that none passes for want of what a later step creates.
STEPS = [
    # ees.eas_policy: identity, easId and address, on create and on change.
    ('an EAS under an easId that is not listed for the consumer', 'provider', 'POST', EASREG, eas(OTHER_EAS, S_EAS), 403, ''),
    ('an EAS at an address that is not listed for the consumer', 'provider', 'POST', EASREG, eas(EAS, OTHER_AT), 403, ''),
    ('an EAS by a consumer without an entry', 'client', 'POST', EASREG, eas(EAS, S_EAS), 403, ''),
    ('the listed EAS at its address', 'provider', 'POST', EASREG, eas(EAS, S_EAS), 201, ''),
    ('its second instance', 'provider', 'POST', EASREG, eas(EAS, T_EAS), 201, ''),
    ('a PATCH to an address that is not listed', 'provider', 'PATCH', ('eees-easregistration', 'registrations/{eas}'),
     {'easProf': {'endPt': at(OTHER_AT)}}, 403, ''),
    ('the registration after the refused PATCH', 'provider', 'GET', ('eees-easregistration', 'registrations/{eas}'),
     None, 200, f'"{S_EAS}"'),
    # ees.eec_policy: the ueId; without one there is nothing to check.
    ('an EEC for a UE that is not listed for the consumer', 'client', 'POST', EECREG, eec(EEC, 'msisdn-821000000999'), 403, ''),
    ('an EEC with a ueId, by a consumer without an entry', 'provider', 'POST', EECREG, eec('eec-other', UE), 403, ''),
    ('an EEC without a ueId, by a consumer without an entry', 'provider', 'POST', EECREG, eec('eec-other'), 201, ''),
    # Nobody has a client yet: the EAS serves no UE.
    ('UE identifier of a UE that is no client of the EAS', 'provider', 'POST', UEID, {'ueId': UE, 'easIds': [EAS]}, 404, ''),
    ('the EEC of the listed UE', 'client', 'POST', EECREG, eec(EEC, UE), 201, 'eecCntxId'),
    ('an eecId that another consumer holds', 'provider', 'POST', EECREG, eec(EEC), 403, ''),
    # The ACR operations.
    ('Determine, naming the EEC of another consumer', 'provider', 'POST', (RELOC, 'determine'), determine(EEC), 403, ''),
    ('Determine, naming the EAS of another consumer', 'client', 'POST', (RELOC, 'determine'), determine(EAS), 403, ''),
    ('Initiate, naming the EEC of another consumer', 'provider', 'POST', (RELOC, 'initiate'), initiate(EEC), 403, ''),
    ('Declare, naming the EAS of another consumer', 'client', 'POST', (RELOC, 'declare'), declare(), 403, ''),
    ('ACR parameters by a consumer without the S-EAS', 'client', 'POST', ('eees-acr-param', 'send-acrparamsinfo'), params(EEC), 403, ''),
    ('an EEL-managed ACR by a consumer without an EAS', 'client', 'POST', ('eees-eel-acr', 'request-eelacr'),
     {'ueId': UE, 'easCharacs': [{'easId': EAS}]}, 403, ''),
    ('Determine by the EEC of the UE', 'client', 'POST', (RELOC, 'determine'), determine(EEC), 204, ''),
    ('Initiate by the EEC of the UE', 'client', 'POST', (RELOC, 'initiate'), initiate(EEC), 204, ''),
    ('Declare by the S-EAS of the UE', 'provider', 'POST', (RELOC, 'declare'), declare(), 204, ''),
    ('Determine by the S-EAS of the UE', 'provider', 'POST', (RELOC, 'determine'), determine(EAS), 204, ''),
    ('ACR parameters by the S-EAS of the UE', 'provider', 'POST', ('eees-acr-param', 'send-acrparamsinfo'), params(EEC), 204, ''),
    # No store and no transfer of the application context (nextgcore#3037).
    ('an EEL-managed ACR by an EAS that serves the UE', 'provider', 'POST', ('eees-eel-acr', 'request-eelacr'),
     {'ueId': UE, 'easCharacs': [{'easId': EAS}]}, 501, ''),
    # Only the ACR management events that the EES observes (nextgcore#3034).
    ('ACR management event that needs the core network', 'provider', 'POST', MANAGEMENT, management('UP_PATH_CHG'), 501, ''),
    ('ACR management events, one of them observed', 'provider', 'POST', MANAGEMENT,
     management('ACT_START_STOP', 'UP_PATH_CHG'), 201, '3GPP_UP_PATH_CHANGE_MON_NOT_AVAILABLE'),
    # The client subscriptions.
    ('AC information for the EAS of another consumer', 'client', 'POST', INFO, info(EAS), 403, 'REGISTRATION_REQUIRED'),
    ('AC information for an EAS of the demo', 'provider', 'POST', INFO, info(OTHER_EAS), 403, 'REGISTRATION_REQUIRED'),
    ('AC information for the own EAS', 'provider', 'POST', INFO, info(EAS), 201, ''),
    ('ACR events of the EEC of another consumer', 'provider', 'POST', EVENTS, events(EEC), 403, ''),
    ('ACR events of another UE than the registration names', 'client', 'POST', EVENTS, events(EEC, 'msisdn-821000000999'), 403, ''),
    ('ACR events of the own EEC and its UE', 'client', 'POST', EVENTS, events(EEC), 201, ''),
    # The UE identifier.
    ('UE identifier for the EAS of another consumer', 'client', 'POST', UEID, {'ueId': UE, 'easIds': [EAS]}, 403, ''),
    ('UE identifier for an EAS of the demo', 'provider', 'POST', UEID, {'ueId': UE, 'easIds': [OTHER_EAS]}, 403, ''),
    ('UE identifier of a client of the own EAS', 'provider', 'POST', UEID, {'ueId': UE, 'easIds': [EAS]}, 200, 'edgeUeId'),
]


def config(cm):
    """ees-config with the two consumers listed and their services in the stand-in."""
    import yaml
    root = yaml.safe_load(cm['data']['ees.yaml'])
    root['ees']['eas_policy'].append(
        {'nf_instance_id': IDS['provider'], 'eas_ids': [EAS], 'addresses': [S_EAS, T_EAS]})
    root['ees']['eec_policy'] = [{'nf_instance_id': IDS['client'], 'ue_ids': [UE]}]
    cm['data']['ees.yaml'] = yaml.safe_dump(root, sort_keys=False)
    script, last = cm['data']['nrf-standin.sh'], '$(svc eees-acrstatus-update)]'
    if script.count(last) != 1:
        sys.exit('callers: the stand-in profile of nrf-standin.sh has changed')
    more = ''.join(f',$(svc {s})' for s in MORE_SERVICES)
    cm['data']['nrf-standin.sh'] = script.replace(last, last[:-1] + more + ']')
    for k in ('resourceVersion', 'uid', 'creationTimestamp', 'managedFields'):
        cm['metadata'].pop(k, None)
    return cm


def judge(step, raw):
    """(passed, what the answer was) for curl -i's output."""
    _, _, _, _, _, want, text = step
    head, _, body = raw.replace('\r', '').partition('\n\n')
    words = head.split('\n')[0].split()
    status = words[1] if len(words) > 1 and words[0].startswith('HTTP/') else 'no answer'
    if status == '403' and 'insufficient_scope' in raw:
        return False, "403 of the OAuth2 gate, not eesd's check"
    if text and text not in body:
        return False, f'{status}, without {text} in the body'
    return status == str(want), status


def location_id(raw):
    for line in raw.replace('\r', '').split('\n\n')[0].split('\n'):
        if line.lower().startswith('location:'):
            return line.rsplit('/', 1)[-1].strip()
    return None


class Cluster:
    """The requests, through curl in the consumers' containers."""

    def __init__(self, namespace, keys):
        self.namespace, self.keys, self.tokens = namespace, keys, {}

    def curl(self, who, args, settings=()):
        """curl in `who`'s container; the settings go to its stdin."""
        text = ''.join(f'{k} = {json.dumps(v)}\n' for k, v in settings)
        cmd = ['kubectl', '-n', self.namespace, '--request-timeout=60s', 'exec', '-i', 'deploy/ees-callers',
               '-c', who, '--', 'sh', '-c', 'exec curl -s --max-time 10 -K - ' + args]
        return subprocess.run(cmd, input=text, capture_output=True, text=True, timeout=90).stdout

    def register(self, who):
        """Who registers at the NRF, by its certificate: the HTTP status."""
        nf = IDS[who]
        body = json.dumps({'nfInstanceId': nf, 'nfType': 'AF', 'nfStatus': 'REGISTERED', 'heartBeatTimer': 600})
        return self.curl(who, '-o /dev/null -w "%{http_code}" --http2 --cacert "$NEXTGCORE_NRF_TLS_CA" '
                         '--cert "$NEXTGCORE_NRF_TLS_CLIENT_CERT" --key "$NEXTGCORE_NRF_TLS_CLIENT_KEY" -X PUT',
                         [('url', f'https://nrf:7777/nnrf-nfm/v1/nf-instances/{nf}'),
                          ('header', 'Content-Type: application/json'), ('data', body)])

    def token(self, who, service):
        if (who, service) not in self.tokens:
            import cca
            form = urllib.parse.urlencode({
                'grant_type': 'client_credentials', 'nfInstanceId': IDS[who], 'nfType': 'AF',
                'targetNfInstanceId': EES_ID, 'scope': service, 'cca': cca.cca(self.keys, IDS[who])})
            raw = self.curl(who, '--http2 --cacert "$NEXTGCORE_NRF_TLS_CA"',
                            [('url', 'https://nrf:7777/nnrf-oauth2/v1/access-token'), ('data', form)])
            try:
                self.tokens[who, service] = json.loads(raw)['access_token']
            except (ValueError, KeyError, TypeError):
                return None
        return self.tokens[who, service]

    def send(self, who, method, service, resource, body):
        """curl -i's output, or None without a token."""
        token = self.token(who, service)
        if not token:
            return None
        settings = [('url', f'http://ees:7777/{service}/v1/{resource}'), ('request', method),
                    ('header', f'Authorization: Bearer {token}')]
        if body is not None:
            kind = 'merge-patch+json' if method == 'PATCH' else 'json'
            settings += [('header', f'Content-Type: application/{kind}'), ('data', json.dumps(body))]
        return self.curl(who, '-i --http2-prior-knowledge', settings)


def run(cluster, say):
    """Every step, in order; whether all passed."""
    failed, first_eas = 0, None
    for who in IDS:
        status = cluster.register(who)
        ok = status in ('200', '201')
        failed += not ok
        say(f'{"PASS" if ok else "FAIL"} {who} registers at the NRF: {status or "no answer"}')
    for step in STEPS:
        what, who, method, (service, resource), body, want, _ = step
        if '{eas}' in resource and first_eas is None:
            ok, got = False, 'no registration to use'
        else:
            raw = cluster.send(who, method, service, resource.replace('{eas}', first_eas or ''), body)
            ok, got = (False, 'the NRF gave no token') if raw is None else judge(step, raw)
            if ok and want == 201 and (service, resource) == EASREG and first_eas is None:
                first_eas = location_id(raw)
        failed += not ok
        say(f'{"PASS" if ok else "FAIL"} {what} ({who}): {got}, want {want}')
    say(f'{"PASS" if not failed else "FAIL"} callers: {len(STEPS) + len(IDS) - failed} of {len(STEPS) + len(IDS)}')
    return not failed


class Stand:
    """Answers each step as it wants it, but for `wrong`: {step number: answer}."""

    def __init__(self, wrong=None, nrf='201'):
        self.wrong, self.nrf, self.n, self.sent = wrong or {}, nrf, -1, []

    def register(self, _who):
        return self.nrf

    def send(self, who, method, service, resource, body):
        self.n += 1
        self.sent.append((who, method, f'{service}/v1/{resource}'))
        if self.n in self.wrong:
            return self.wrong[self.n]
        _, _, _, _, _, want, text = STEPS[self.n]
        return f'HTTP/2 {want} \r\nlocation: http://ees:7777/x/reg-{self.n}\r\n\r\n{{"x": {text or 0}}}'


def self_test():
    import yaml
    quiet = lambda _line: None
    stand, lines = Stand(), []
    assert run(stand, lines.append) and lines[-1] == f'PASS callers: {len(STEPS) + 2} of {len(STEPS) + 2}', lines[-1]
    first = next(i for i, s in enumerate(STEPS) if s[3] == EASREG and s[5] == 201)
    used = [r for _, _, r in stand.sent if r.startswith('eees-easregistration/v1/registrations/')]
    assert used == [f'eees-easregistration/v1/registrations/reg-{first}'] * 2, used
    for i, step in enumerate(STEPS):
        want, text = step[5], step[6]
        wrong = ['', None, 'HTTP/2 500 \r\n\r\n']
        wrong.append(f'HTTP/2 {201 if want == 403 else 403} \r\n\r\n{text}')
        if want == 403:
            wrong.append('HTTP/2 403 \r\nwww-authenticate: Bearer error="insufficient_scope"\r\n\r\n' + text)
        if text:
            wrong.append(f'HTTP/2 {want} \r\n\r\n{{}}')
        for answer in wrong:
            assert not run(Stand({i: answer}), quiet), (step[0], answer)
    assert not run(Stand(nrf='403'), quiet)
    # Every service refuses something and admits something, and has a token to ask for.
    # 501 comes after the check of the caller; the management events have no such check.
    services = {s[3][0] for s in STEPS}
    for service in services:
        got = {s[5] for s in STEPS if s[3][0] == service}
        assert (403 in got or service == MANAGEMENT[0]) and got & {200, 201, 204, 501}, service
    docs = [d for d in yaml.safe_load_all(open(os.path.join(HERE, 'ees.yaml'))) if d]
    cm = next(d for d in docs if d['metadata']['name'] == 'ees-config')
    before = yaml.safe_load(cm['data']['ees.yaml'])
    script = config(cm)['data']['nrf-standin.sh']
    after = yaml.safe_load(cm['data']['ees.yaml'])
    assert after['ees'].pop('eec_policy') == [{'nf_instance_id': IDS['client'], 'ue_ids': [UE]}]
    assert after['ees']['eas_policy'].pop()['nf_instance_id'] == IDS['provider']
    assert before == after, 'config changes more than the two lists'
    listed = {i for e in before['ees']['eas_policy'] for i in e['eas_ids'] + e['addresses']}
    assert {OTHER_EAS, OTHER_AT} <= listed and not {EAS, S_EAS, T_EAS} & listed, listed
    body = next(line for line in script.split('\n') if line.strip().startswith('body='))
    for service in services:
        assert body.count(f'$(svc {service})') == 1, service
    assert body.endswith(')]}"') and f'id={EES_ID}' in script, body
    # The pod runs the two consumers with the IDs of their certificates, in this arm only.
    pod = yaml.safe_load(open(os.path.join(HERE, 'callers.yaml')))
    pins = {c['name']: next(e['value'] for e in c['env'] if e['name'] == 'NEXTGCORE_NF_INSTANCE_ID')
            for c in pod['spec']['template']['spec']['containers']}
    assert pins == IDS and pod['spec']['replicas'] == 0, pins
    # curl gets what is secret on stdin, never as an argument.
    real, calls = subprocess.run, []

    def fake(cmd, **kw):
        calls.append((cmd, kw['input']))
        return subprocess.CompletedProcess(cmd, 0, stdout='HTTP/2 201 \r\n\r\n')
    subprocess.run = fake
    try:
        c = Cluster('ns', '/none')
        c.tokens['client', 'eees-x'] = 'sec"ret'
        c.send('client', 'PATCH', 'eees-x', 'y', {'a': 'b'})
    finally:
        subprocess.run = real
    (cmd, text), = calls
    assert 'sec' not in ' '.join(cmd) and 'header = "Authorization: Bearer sec\\"ret"\n' in text, (cmd, text)
    assert 'data = "{\\"a\\": \\"b\\"}"\n' in text and 'merge-patch+json' in text, text
    print(f'ok - callers.py: {len(STEPS)} steps, each fails on a wrong answer; the arm\'s config, pod and curl call')


def main(a):
    if a == ['--self-test']:
        return self_test()
    if a == ['ids']:
        return print(*IDS.values())
    if a == ['config']:
        return print(json.dumps(config(json.load(sys.stdin))))
    if len(a) == 4 and a[0] == 'run':
        with open(os.path.join(a[3], 'callers.txt'), 'w') as f:
            def say(line):
                print(line, flush=True)
                f.write(line + '\n')
            return sys.exit(0 if run(Cluster(a[1], a[2]), say) else 1)
    sys.exit(__doc__)


if __name__ == '__main__':
    sys.path.insert(0, HERE)
    sys.dont_write_bytecode = True
    main(sys.argv[1:])
