#!/usr/bin/env python3
"""The checks of demo d446c-agent-oauth (nextgsim#485).

It reads DIR/{gnb,nwdaf,nrf}.log as `kubectl logs --timestamps` prints them, and,
where the arm has an NWDAF, DIR/discovery.json and DIR/profile.json (the NRF's
answers about it) and DIR/nwdaf-metrics.prom. Each decision is checked on both
sides: what the agent was told, and what the NF that decided logged.

  granted           A: registered, given a token by the NRF, answered by the NWDAF.
                    B: registered and authenticated, refused unauthorized_client.
                    C: its own token refused 401 invalid_token. The NWDAF answers
                    nobody but A, and the NRF has never heard of C.
  deny-default      as granted, but A is refused as B is: only the mode differs, so
                    the grant is what admits A.
  no-producer       no NWDAF at the NRF: no agent asks for a token.
  off               no demo: no agent runs, and the NWDAF registers no grant map.
  no-instance-map   revert arms: `granted` on an NWDAF built with a patch of
  af-in-type-map    reverts/. The arm holds only when the check that patch must
  no-verification   break fails, and for that reason.

An NF_LOAD answer of 204 is an authorised answer with no data yet. It is reported as
`data=INCONCLUSIVE` and does not fail the arm, which is about who is admitted.

    chain.py --arm ARM --dir DIR [--facts FILE]
    chain.py --settled --dir DIR     exit 0 once every agent has its outcome
    chain.py --self-test
"""
import argparse
import json
import os
import re
import sys
import tempfile

A, B, C = (f'd446c000-0485-4000-8000-00000000000{x}' for x in 'abc')
NWDAF = '6b1d7e3c-0000-4000-8000-00000000fdaf'
INFO, EVENTS = 'nnwdaf-analyticsinfo', 'nnwdaf-eventssubscription'
DEMO = r'\[demo:d446c-agent-oauth\] '
AUDIT = re.compile(DEMO + r'audit #(\d+): (\w+) \((\S+)\) (.*)$')
# revert arm -> how the failure it must cause starts.
MUST_FAIL = {
    'no-instance-map': 'agent A: expected TokenGranted',
    'af-in-type-map': 'agent B: expected TokenRefused',
    'no-verification': 'agent C: expected ForgedBearerRefused',
}
ARMS = ('granted', 'deny-default', 'no-producer', 'off') + tuple(MUST_FAIL)
OUTCOMES = {'TokenRefused', 'RegistrationFailed', 'AnalyticsAnswered', 'AnalyticsRefused',
            'ForgedBearerRefused', 'ForgedBearerNotRefused', 'Failed'}


class Fail(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Fail(why)


def read(d, name):
    try:
        with open(os.path.join(d, name), encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError as e:
        raise Fail(f'cannot read {name}: {e}') from e


def audit(gnb):
    """{agent: [(event, detail)]} in order; `-` is the run's own records."""
    out, last = {}, 0
    for line in gnb.splitlines():
        m = AUDIT.search(line)
        if m:
            need(int(m[1]) == last + 1, f'gNB audit: #{m[1]} follows #{last}, so records are missing')
            last = int(m[1])
            out.setdefault(m[3], []).append((m[2], m[4]))
    return out


def settled(d):
    seen = audit(read(d, 'gnb.log'))
    if any(e == 'DiscoveryFailed' for e, _ in seen.get('-', [])):
        return True
    return all(any(e in OUTCOMES for e, _ in seen.get(f'agent-{x}', [])) for x in 'abc')


def follows(who, records, want):
    """records, without the waits, are exactly want: (event, detail regex) each."""
    got = [r for r in records if r[0] not in ('TokenWait', 'RegistrationWait')]
    for i, (event, detail) in enumerate(want):
        have = f'{got[i][0]} {got[i][1]}' if i < len(got) else 'nothing'
        need(i < len(got) and got[i][0] == event and re.fullmatch(detail, got[i][1]),
             f'agent {who}: expected {event} /{detail}/, got {have}')
    need(len(got) == len(want), f'agent {who}: unexpected {got[len(want):]}')
    waits = [t for e, t in records if e == 'TokenWait']
    need(len(waits) <= 1 and all('invalid_client' in t for t in waits),
         f'agent {who}: waited for something else than the NRF to trust its key: {waits}')


def maps(d, granted):
    """The NRF holds one NWDAF, whose AF services register the grant maps."""
    found = json.loads(read(d, 'discovery.json')).get('nfInstances') or []
    ids = [i.get('nfInstanceId') for i in found]
    need(ids == [NWDAF], f'the NRF must hold exactly the demo NWDAF (another would grant every AF), it holds {ids}')
    services = {s['serviceName']: s for s in json.loads(read(d, 'profile.json')).get('nfServices') or []}
    for name in (INFO, EVENTS):
        s = services.get(name) or {}
        types = s.get('allowedOperationsPerNfType')
        need(isinstance(types, dict) and 'AF' not in types, f'{name}: allowedOperationsPerNfType is {types}')
        want = {A: [INFO]} if granted and name == INFO else None
        got = s.get('allowedOperationsPerNfInstance')
        need(got == want, f'{name}: allowedOperationsPerNfInstance is {got}, expected {want}')


def demo_arm(d, mode):
    gnb, nwdaf, nrf = (read(d, f'{n}.log') for n in ('gnb', 'nwdaf', 'nrf'))
    granted = mode == 'granted'
    for name, log in (('gnb', gnb), ('nwdaf', nwdaf)):
        need(re.search(rf'DEMO MODE ACTIVE: .*\bd446c-agent-oauth={mode}\b', log), f'{name}: no banner for mode {mode}')
    seen = audit(gnb)
    need([e for e, _ in seen.get('-', []) if e != 'DiscoveryWait'] == ['NwdafDiscovered'],
         f'gNB: the NWDAF was not discovered once: {seen.get("-")}')

    # What the agents were told.
    refused = ('TokenRefused', rf'unauthorized_client \(400\); {INFO} not called')
    admitted = [('TokenGranted', f'scope={INFO}'), ('AnalyticsAnswered', r'NF_LOAD (200|204 \(no data\))')]
    registered = lambda i: ('Registered', f'nfType AF, nfInstanceId {i}')
    follows('A', seen.get('agent-a', []), [registered(A)] + (admitted if granted else [refused]))
    follows('B', seen.get('agent-b', []), [registered(B), refused])
    follows('C', seen.get('agent-c', []), [('ForgedBearerRefused', '401 invalid_token')])

    # What the NRF decided. Its log starts at the deploy, before it trusted anyone.
    issued = set(re.findall(r'Issued access token for (\S+) \((\S+)\) -> (\S+) scope=(.*)$', nrf, re.M))
    ours = {i for i in issued if i[0] in (A, B, C)}
    want = {(A, 'AF', 'NWDAF', INFO)} if granted else set()
    need(ours == want, f'NRF: issued {sorted(ours)} to the agents, expected {sorted(want)}')
    for who, i in (('A', A), ('B', B)):
        line = rf'Access token refused \(unauthorized_client\): nfInstanceId "{i}" \((.*?)\);'
        proof = set(re.findall(line, nrf))
        expected = set() if who == 'A' and granted else {'verified by its client credentials assertion'}
        need(proof == expected, f'NRF: refusals of agent {who} as unauthorized: {proof}, expected {expected}')
    need(C not in nrf, 'NRF: agent C asked the NRF for something')
    maps(d, granted)

    # What the NWDAF decided.
    answers = re.findall(rf'{DEMO}AnalyticsInfo NF_LOAD answered (\d+) to (.*)$', nwdaf, re.M)
    status = dict((e, t) for e, t in seen['agent-a']).get('AnalyticsAnswered', '')[8:11]
    want = [(status, A)] if granted else []
    need(answers == want, f'NWDAF: answered {answers}, expected {want}')
    counts = [int(m[2]) for m in re.finditer(r'^nextgcore_sbi_requests_refused_total\{(.*)\} (\d+)$', read(d, 'nwdaf-metrics.prom'), re.M)
              if f'service="{INFO}"' in m[1] and 'reason="invalid_token"' in m[1]]
    need(counts == [1], f'NWDAF: refused {counts} invalid tokens on {INFO}, expected [1]: agent C\'s')
    if not granted:
        return {'data': 'none (nobody is granted)'}
    return {'data': 'NF_LOAD 200' if status == '200' else 'INCONCLUSIVE (204: authorised, no data yet)'}


def no_producer(d):
    seen = audit(read(d, 'gnb.log'))
    events = [e for e, _ in seen.pop('-', []) if e != 'DiscoveryWait']
    need(events == ['DiscoveryFailed'], f'gNB: expected DiscoveryFailed, got {events}')
    need(not seen, f'gNB: an agent went on without an NWDAF: {seen}')
    issued = [i for i in (A, B, C) if f'Issued access token for {i}' in read(d, 'nrf.log')]
    need(not issued, f'NRF: issued a token to {issued}')
    return {'data': 'none (no NWDAF)'}


def off(d):
    for n in ('gnb', 'nwdaf', 'nrf'):
        log = read(d, f'{n}.log')
        need(log.strip(), f'{n}: the log is empty')
        m = re.search(r'DEMO MODE ACTIVE|\[demo:', log)
        need(not m, f'{n}: the demo is off, yet it logged {m and m[0]}')
        need(not any(i in log for i in (A, B, C)), f'{n}: names an agent')
    profile = read(d, 'profile.json')
    need(INFO in profile and 'allowedOperationsPerNf' not in profile, 'the NWDAF registered a grant map, or no service')
    return {'data': 'none (off)'}


def check(arm, d):
    for n in ('gnb.log', 'nwdaf.log', 'nrf.log'):
        # base64url of `{"`: every JWT starts with it.
        need(arm == 'no-producer' and n == 'nwdaf.log' or 'eyJ' not in read(d, n), f'{n}: holds part of a token')
    if arm == 'off':
        return off(d)
    if arm == 'no-producer':
        return no_producer(d)
    if arm not in MUST_FAIL:
        return demo_arm(d, arm)
    try:
        demo_arm(d, 'granted')
    except Fail as e:
        need(str(e).startswith(MUST_FAIL[arm]), f'{arm}: failed for another reason: {e}')
        return {'broke': str(e)}
    raise Fail(f'{arm}: every check of granted passed without what the patch removes')


# --- self-test -------------------------------------------------------------------------
def sample(arm):
    """The files a run of `arm` leaves, written from the lines the NFs log."""
    t = '2026-12-23T10:00:00.000000000Z  INFO x: '
    demo = '[demo:d446c-agent-oauth] '
    granted = arm in ('granted',) + tuple(MUST_FAIL)
    mode = 'granted' if granted or arm == 'no-producer' else arm
    a_in, b_in = granted and arm != 'no-instance-map', arm == 'af-in-type-map'
    banner = f'{t}DEMO MODE ACTIVE: d446c-agent-oauth={mode} (enabled in the config)'
    if arm == 'off':
        profile = {'nfServices': [{'serviceName': INFO, 'allowedNfTypes': ['AF']}]}
        return {'gnb.log': t + 'gNB started\n', 'nwdaf.log': t + 'NWDAF registered\n', 'nrf.log': t + 'up\n',
                'profile.json': json.dumps(profile), 'discovery.json': '{}', 'nwdaf-metrics.prom': ''}
    gnb, nrf, nwdaf, n = [banner], [t + 'up'], [banner], 0

    def note(event, who, detail):
        nonlocal n
        n += 1
        gnb.append(f'{t}{demo}audit #{n}: {event} ({who}) {detail}')
    if arm == 'no-producer':
        note('DiscoveryWait', '-', f'no NWDAF offers {INFO} at the NRF; asking again for up to 120s')
        note('DiscoveryFailed', '-', f'no NWDAF offers {INFO} at the NRF; no agent asks for a token')
        return {'gnb.log': '\n'.join(gnb), 'nrf.log': '\n'.join(nrf), 'nwdaf.log': ''}
    note('NwdafDiscovered', '-', f'{INFO} at http://10.0.0.9:7777')
    open_to_all = arm == 'no-verification'
    note(*(('ForgedBearerNotRefused', 'agent-c', 'NF_LOAD 200') if open_to_all else ('ForgedBearerRefused', 'agent-c', '401 invalid_token')))
    if open_to_all:
        nwdaf.append(f'{t}{demo}AnalyticsInfo NF_LOAD answered 200 to <no subject>')
    for who, i, admitted in (('agent-a', A, a_in), ('agent-b', B, b_in)):
        note('Registered', who, f'nfType AF, nfInstanceId {i}')
        note('TokenWait', who, 'the NRF refused the access token request: status 400, error Some("invalid_client"); asking again for up to 420s')
        nrf.append(f'{t}Access token refused (invalid_client): nfInstanceId "{i}" (claimed, not verified); the request claims nfType "AF", target "NWDAF", scope "{INFO}"')
        if admitted:
            nrf.append(f'{t}Issued access token for {i} (AF) -> NWDAF scope={INFO}')
            nwdaf.append(f'{t}{demo}AnalyticsInfo NF_LOAD answered 200 to {"<no subject>" if open_to_all else i}')
            note('TokenGranted', who, f'scope={INFO}')
            note('AnalyticsAnswered', who, 'NF_LOAD 200')
        else:
            nrf.append(f'{t}Access token refused (unauthorized_client): nfInstanceId "{i}" (verified by its client credentials assertion); the request claims nfType "AF", target "NWDAF", scope "{INFO}"')
            note('TokenRefused', who, f'unauthorized_client (400); {INFO} not called')
    types = {'PCF': [INFO], **({'AF': [INFO]} if arm == 'af-in-type-map' else {})}
    info = {'serviceName': INFO, 'allowedOperationsPerNfType': types}
    if a_in:
        info['allowedOperationsPerNfInstance'] = {A: [INFO]}
    events = {'serviceName': EVENTS, 'allowedOperationsPerNfType': {'PCF': [EVENTS]}}
    count = '' if open_to_all else f'nextgcore_sbi_requests_refused_total{{service="{INFO}",reason="invalid_token"}} 1\n'
    return {'gnb.log': '\n'.join(gnb), 'nrf.log': '\n'.join(nrf), 'nwdaf.log': '\n'.join(nwdaf),
            'discovery.json': json.dumps({'nfInstances': [{'nfInstanceId': NWDAF}]}),
            'profile.json': json.dumps({'nfServices': [info, events]}), 'nwdaf-metrics.prom': count}


def write(d, files):
    for n, text in files.items():
        with open(os.path.join(d, n), 'w', encoding='utf-8') as f:
            f.write(text)


def run(arm, files):
    with tempfile.TemporaryDirectory() as d:
        write(d, files)
        try:
            return check(arm, d), None
        except Fail as e:
            return None, str(e)


def self_test():
    bad = []

    def want(what, ok, got=''):
        if not ok:
            bad.append(f'{what}: {got}')
    for arm in ARMS:
        for other in ARMS:
            facts, why = run(other, {'discovery.json': '{}', 'profile.json': '{}', 'nwdaf-metrics.prom': '', **sample(arm)})
            want(f'{arm} files as {other}', (why is None) == (arm == other), why or facts)

    def broken(what, arm, name, old, new, reason):
        files = sample(arm)
        want(f'{what}: the line is in the sample', old in files[name])
        files[name] = files[name].replace(old, new)
        _, why = run(arm, files)
        want(what, why is not None and re.search(reason, why), why)
    refusal = f'(unauthorized_client): nfInstanceId "{B}" (verified by its client credentials assertion)'
    broken('B is refused before it is authenticated', 'granted', 'nrf.log', refusal, refusal.replace('verified by its client credentials assertion', 'claimed, not verified'), 'refusals of agent B')
    broken('the NRF does not log its refusal of B', 'granted', 'nrf.log', refusal, '', 'refusals of agent B')
    broken('the NRF does not log A\'s token', 'granted', 'nrf.log', f'Issued access token for {A}', 'x', 'NRF: issued')
    broken('the NRF issues B a token', 'granted', 'nrf.log', '  INFO x: up', f'  INFO x: Issued access token for {B} (AF) -> NWDAF scope={INFO}', 'NRF: issued')
    broken('the NRF issues A a token in deny-default', 'deny-default', 'nrf.log', '  INFO x: up', f'  INFO x: Issued access token for {A} (AF) -> NWDAF scope={INFO}', 'NRF: issued')
    broken('C asks the NRF', 'granted', 'nrf.log', '  INFO x: up', f'  INFO x: nfInstanceId "{C}"', 'agent C asked')
    broken('the NWDAF does not log its answer', 'granted', 'nwdaf.log', 'AnalyticsInfo NF_LOAD', 'x', 'NWDAF: answered')
    broken('the NWDAF answers B', 'granted', 'nwdaf.log', f'answered 200 to {A}', f'answered 200 to {B}', 'NWDAF: answered')
    broken('the NWDAF does not count C\'s token', 'granted', 'nwdaf-metrics.prom', '} 1', '} 0', 'invalid tokens')
    broken('C is refused for another reason', 'granted', 'gnb.log', '401 invalid_token', '401 (no error code)', 'agent C')
    broken('B fails for another reason', 'granted', 'gnb.log', 'TokenRefused (agent-b) unauthorized_client', 'TokenRefused (agent-b) invalid_client', 'agent B')
    broken('an audit record is missing', 'granted', 'gnb.log', 'audit #3:', 'x', 'records are missing')
    broken('another mode is active', 'granted', 'nwdaf.log', '=granted', '=deny-default', 'no banner')
    broken('a second NWDAF', 'granted', 'discovery.json', f'{{"nfInstanceId": "{NWDAF}"}}', f'{{"nfInstanceId": "{NWDAF}"}}, {{"nfInstanceId": "x"}}', 'exactly the demo NWDAF')
    broken('the other service admits AFs', 'granted', 'profile.json', f'"PCF": ["{EVENTS}"]', f'"AF": ["{EVENTS}"]', EVENTS)
    broken('a grant in deny-default', 'deny-default', 'profile.json', f'"serviceName": "{INFO}"', f'"serviceName": "{INFO}", "allowedOperationsPerNfInstance": {{"{A}": ["{INFO}"]}}', 'allowedOperationsPerNfInstance')
    broken('a map while off', 'off', 'profile.json', '"allowedNfTypes"', '"allowedOperationsPerNfType"', 'grant map')
    broken('an agent goes on without an NWDAF', 'no-producer', 'gnb.log', 'audit #1: DiscoveryWait (-)', 'audit #1: Registered (agent-a)', 'went on')
    for n in ('gnb.log', 'nwdaf.log', 'nrf.log'):
        broken(f'a token in {n}', 'granted', n, 'INFO x: ', 'INFO x: eyJhbGci ', 'part of a token')
    # 204 is an authorised answer; the data are the part it leaves open.
    files = sample('granted')
    files['gnb.log'] = files['gnb.log'].replace('NF_LOAD 200', 'NF_LOAD 204 (no data)')
    files['nwdaf.log'] = files['nwdaf.log'].replace('answered 200', 'answered 204')
    facts, why = run('granted', files)
    want('a 204', facts and facts['data'].startswith('INCONCLUSIVE'), why or facts)
    # A run is settled only once all three agents have an outcome.
    for arm, cut, expected in (('granted', '', True), ('no-producer', '', True), ('granted', 'AnalyticsAnswered', False),
                               ('granted', 'TokenRefused', False), ('granted', 'ForgedBearerRefused', False)):
        files = sample(arm)
        if cut:
            files['gnb.log'] = files['gnb.log'].replace(cut, 'Pending')
        with tempfile.TemporaryDirectory() as d:
            write(d, files)
            want(f'settled {arm} without {cut or "nothing"}', settled(d) == expected)
    print('\n'.join(bad) if bad else 'chain.py: self-test ok')
    return bool(bad)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--arm', choices=ARMS)
    p.add_argument('--dir')
    p.add_argument('--facts')
    p.add_argument('--settled', action='store_true')
    p.add_argument('--self-test', action='store_true')
    a = p.parse_args()
    if a.self_test:
        return self_test()
    if not a.dir or not (a.settled or a.arm):
        p.error('--dir with --arm or --settled')
    try:
        if a.settled:
            return 0 if settled(a.dir) else 1
        facts = check(a.arm, a.dir)
    except (Fail, ValueError, KeyError) as e:
        print(f'DEMO CHECK FAILED: {e}')
        return 1
    if a.facts:
        with open(a.facts, 'w', encoding='utf-8') as f:
            f.writelines(f'{k}={v}\n' for k, v in facts.items())
    print(f'{a.arm}: holds; ' + '; '.join(f'{k}={v}' for k, v in facts.items()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
