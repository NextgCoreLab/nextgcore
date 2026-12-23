#!/usr/bin/env python3
"""The log-chain check of demo d445e-nwdaf-hfl (nextgsim#482).

It reads the four nwdafd logs with a runtime timestamp per line, as
`kubectl logs --timestamps` or `docker compose logs --timestamps` prints them,
from DIR/{nwdaf-fl-server,nwdaf-fl-c1,nwdaf-fl-c2,nwdaf-hfl-consumer}.log, and
asserts per arm:

  federated       S1 the consumer finds the FL server and is subscribed (201)
                  S2 the server starts a run and finds both clients
                  S3 it subscribes each client once for round 1; each is trained
                  S4 every round 1..K: one Notify per client (600 and 200
                     samples), then the average of both; the consumer's
                     provision is held meanwhile
                  S5 it stops on the target accuracy and unsubscribes both
                     clients with FL_FINISHED
                  S6 one new model: the server's sha256 is the one the consumer
                     is notified of and verifies, and both score it alike to the
                     bit
                  S7 K and the weights' digest are golden-digest's
                  S8 the federated model beats each client's own model on the
                     hold-out, and each client's own model beats the federated
                     one on that client's data
  delay-notified  as federated, with round 3 waiting for client 2, which asks for
                  more time (a Delay Event Notification)
  delay-silent    as federated but for S7: client 2 says nothing in round 3 and
                  the server averages client 1 alone, then both again
  c2-no-fl        client 2 has no FL capability: the server finds one client,
                  trains nothing and publishes nothing
  local-only      the mode without federation: no run, the provision stays held,
                  the consumer is notified of nothing
  off             no FL line at all

    chain.py --arm ARM --dir DIR [--profiles FILE] [--facts FILE]
    chain.py --self-test

--profiles FILE is the NRF's discovery answer for target-nf-type=NWDAF: the FL
capabilities it shows must be the arm's. Exit 0 when the arm holds, 1 with
`DEMO CHECK FAILED: ...` when it does not.
"""
import argparse
import json
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
SRV, C1, C2, CONS = NFS = ('nwdaf-fl-server', 'nwdaf-fl-c1', 'nwdaf-fl-c2', 'nwdaf-hfl-consumer')
IDS = {SRV: 'd445e000-0482-4000-8000-00000000f001', C1: 'd445e000-0482-4000-8000-00000000c001',
       C2: 'd445e000-0482-4000-8000-00000000c002', CONS: 'd445e000-0482-4000-8000-00000000a001'}
SAMPLES = {C1: 600, C2: 200}
FEDERATED = ('federated', 'delay-notified', 'delay-silent')
ARMS = FEDERATED + ('c2-no-fl', 'local-only', 'off')
DELAY_ROUND = 3
# Two pods can sit on two nodes. Every step that crosses pods is tied by content
# (a sha256, a round) first; this is the slack for the clocks.
SKEW = timedelta(seconds=2)
TS = re.compile(r'^(?:\S+\s+\|\s+)?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z\s(.*)$')
FL_LINE = re.compile(r'\[demo:|DEMO MODE ACTIVE|\] hfl ')
# Lines no arm but the named ones may show.
UNEXPECTED = {
    SRV: r'hfl (update_refused|discovery failed|notify refused)|hfl .*panicked',
    C1: r'hfl training refused|hfl delay',
    C2: r'hfl training refused',
    CONS: r'hfl consumer (gave up|no model after|model refused)',
}


class Fail(Exception):
    pass


def load(path):
    """(time, line) per timestamped line of PATH, in file order."""
    out = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            for raw in f:
                m = TS.match(raw.rstrip('\n'))
                if m:
                    frac = (m.group(2) or '0')[:6].ljust(6, '0')
                    out.append((datetime.strptime(f'{m.group(1)}.{frac}', '%Y-%m-%dT%H:%M:%S.%f'), m.group(3)))
    except OSError as e:
        raise Fail(f'cannot read {path}: {e}') from e
    if not out:
        raise Fail(f'{path} has no timestamped line (wrong container or empty capture?)')
    return out


class Log:
    """One NF's log; every search returns (index, time, match)."""

    def __init__(self, nf, lines):
        self.nf, self.lines = nf, lines

    def all(self, rx):
        c = re.compile(rx)
        return [(i, t, m) for i, (t, msg) in enumerate(self.lines) for m in [c.search(msg)] if m]

    def one(self, rx, step, after=-1):
        """The only match in the whole log, which must come after line AFTER."""
        hits = self.all(rx)
        if not hits:
            raise Fail(f'{step}: {self.nf} never logged /{rx}/')
        if len(hits) > 1:
            raise Fail(f'{step}: {self.nf} logged /{rx}/ {len(hits)} times, expected once')
        if hits[0][0] <= after:
            raise Fail(f'{step}: {self.nf} logged /{rx}/ too early')
        return hits[0]

    def none(self, rx, step):
        hits = self.all(rx)
        if hits:
            raise Fail(f'{step}: {self.nf} logged: {hits[0][2].string}')


def golden():
    out = {}
    with open(os.path.join(HERE, 'golden-digest'), encoding='utf-8') as f:
        for line in f:
            if '=' in line and not line.startswith('#'):
                k, v = line.strip().split('=', 1)
                out[k] = v
    return out


def baselines(logs, facts):
    """Each client's own model on the hold-out, logged at its start."""
    for n, nf in ((1, C1), (2, C2)):
        _, _, m = logs[nf].one(rf'hfl local_only mse=(\d\.\d+) own_mse=(\d\.\d+) shard={n} samples={SAMPLES[nf]}\b',
                               'S0 (the local-only model)')
        facts[f'local_only_mse_{n}'], facts[f'own_mse_{n}'] = m.group(1), m.group(2)


def subscribed(logs):
    """S1: the consumer's subscription."""
    c = logs[CONS]
    # Not `one`: a try before the NRF trusts the consumer's key is repeated.
    if not any(m.group(1) == IDS[SRV] for _, _, m in c.all(r'hfl consumer discovery FL_SERVER found=(\S+)')):
        raise Fail(f'S1: {CONS} never found the FL server {IDS[SRV]}')
    c.one(r'hfl consumer subscribed status=201\b', 'S1 (the consumer subscribed)')


def federated(arm, logs, facts):
    s, gold = logs[SRV], golden()
    subscribed(logs)
    i0, _, _ = s.one(rf'hfl run start sub=\S+ event=NF_LOAD target_accuracy={gold["target_accuracy"]} suppFeats=\S+',
                      'S2 (the run started)')
    found = s.all(r'hfl discovery flCapabilityType=FL_CLIENT found=(\d+) \[(.*)\]')
    if not found or sorted(found[-1][2].group(2).split(',')) != sorted((IDS[C1], IDS[C2])):
        raise Fail('S2: the server never found exactly the two FL clients')

    for nf in (C1, C2):
        s.one(rf'hfl training subscribe client={IDS[nf]} round=1 maxResTime=\d+', 'S3 (round 1 subscription)', i0)
        logs[nf].one(r'hfl training subscribed sub=\S+ event=NF_LOAD round=1\b', 'S3 (the client accepted)')

    rounds = s.all(r'hfl round=(\d+) clients=(\d) aggregated weights=(\S+) acc=(\d+\.\d+)')
    last = len(rounds)
    if [int(m.group(1)) for _, _, m in rounds] != list(range(1, last + 1)) or last < 2:
        raise Fail(f'S4: rounds {[m.group(1) for _, _, m in rounds]}, expected 1..K')
    prev = i0
    for i, _, m in rounds:
        k = int(m.group(1))
        members = (C1,) if arm == 'delay-silent' and k == DELAY_ROUND else (C1, C2)
        if (int(m.group(2)), m.group(3)) != (len(members), ','.join(str(SAMPLES[nf]) for nf in members)):
            raise Fail(f'S4: round {k} averaged {m.group(2)} clients with weights {m.group(3)}, expected {len(members)}')
        for nf in (C1, C2):
            rx = rf'hfl notify client={IDS[nf]} round={k} samples={SAMPLES[nf]}\b'
            if nf not in members:
                s.none(rx, f'S4: round {k}')
                continue
            j = s.one(rx, f'S4 (round {k})', prev)[0]
            if j > i:
                raise Fail(f'S4: round {k} was averaged before {nf} reported')
            logs[nf].one(rf'hfl local trained sub=\S+ round={k} samples={SAMPLES[nf]} ', f'S4 (round {k})')
        prev = i

    if arm == 'delay-notified':
        s.one(rf'hfl delay_notify client={IDS[C2]} round={DELAY_ROUND} failed=false', 'S4 (the delay event)')
        s.one(rf'hfl delay client={IDS[C2]} round={DELAY_ROUND} new_max_res_s=\d+', 'S4 (the longer response time)')
        logs[C2].one(rf'hfl delay sub=\S+ round={DELAY_ROUND} cause=NEED_MORE_TIME', 'S4 (the client asked)')
        s.none(r'hfl timeout', 'S4')
    elif arm == 'delay-silent':
        s.one(rf'hfl timeout client={IDS[C2]} round={DELAY_ROUND}\b', 'S4 (the timeout)')
        s.none(r'hfl delay', 'S4')
    else:
        s.none(r'hfl (delay|timeout)', 'S4')
        logs[C2].none(r'hfl delay', 'S4')

    i_stop, t_stop, m = s.one(r'hfl stop reason=target-accuracy round=(\d+) acc=(\d+\.\d+)>=(\d+)', 'S5 (the stop)', prev)
    if int(m.group(1)) != last or float(m.group(2)) < float(gold['target_accuracy']):
        raise Fail(f'S5: stopped at round {m.group(1)} of {last} with accuracy {m.group(2)}')
    if not any(i0 < i < i_stop for i, _, _ in s.all(r'MLModelProvision: provision held sub=\S+ \(fl run in progress\)')):
        raise Fail('S4: the server never held the consumer\'s provision while the rounds ran')
    s.none(r'hfl run ended|hold released', 'S5')
    for nf in (C1, C2):
        s.one(rf'hfl unsubscribe client={IDS[nf]} termCause=FL_FINISHED status=204', 'S5 (the unsubscription)', i_stop)
        logs[nf].one(r'hfl training ended sub=\S+ cause=FL_FINISHED', 'S5 (the client\'s end)')

    i_pub, _, m = s.one(r'MLModelProvision: model v2 published sha256=([0-9a-f]{64})', 'S6 (the model)', i_stop)
    sha = m.group(1)
    s.none(r'model v([3-9]|\d\d+) published', 'S6')
    _, t_not, m = logs[CONS].one(r'hfl consumer notify received sha256=([0-9a-f]{64})', 'S6 (the consumer\'s Notify)')
    if m.group(1) != sha:
        raise Fail(f'S6: the consumer was notified of {m.group(1)}, the server published {sha}')
    if t_not < t_stop - SKEW:
        raise Fail('S6: the consumer was notified before the run stopped')
    _, _, m = logs[CONS].one(r'hfl consumer verified sha256=([0-9a-f]{64}) mse=(\d\.\d+) mse_bits=(0x[0-9a-f]{16})',
                             'S6 (the consumer\'s check)')
    if m.group(1) != sha:
        raise Fail(f'S6: the consumer verified {m.group(1)}, the server published {sha}')
    mse, bits = m.group(2), m.group(3)
    _, _, m = s.one(r'hfl scorecard fed_mse=(\d\.\d+) fed_mse_bits=(0x[0-9a-f]{16}) pooled=(\d\.\d+) digest=([0-9a-f]{16})',
                    'S6 (the scorecard)', i_pub)
    if m.group(2) != bits:
        raise Fail(f'S6: the consumer scored {bits}, the server {m.group(2)}')
    digest = m.group(4)
    facts.update(rounds=last, sha256=sha, digest=digest, fed_mse=mse, pooled_mse=m.group(3))

    if arm != 'delay-silent' and (str(last), digest) != (gold['rounds'], gold['digest']):
        raise Fail(f'S7: {last} rounds, digest {digest}; golden-digest has {gold["rounds"]}, {gold["digest"]}')
    if arm == 'delay-silent' and digest == gold['digest']:
        raise Fail('S7: a round without client 2 gave the digest of a run with it')

    for n, nf in ((1, C1), (2, C2)):
        if not float(mse) < float(facts[f'local_only_mse_{n}']):
            raise Fail(f'S8: fed_mse {mse} is not below client {n}\'s local-only {facts[f"local_only_mse_{n}"]}')
        _, _, m = logs[nf].one(rf'hfl own_regime local_only_mse=(\d\.\d+) fed_mse=(\d\.\d+) shard={n}\b', 'S8 (own data)')
        if not float(m.group(1)) < float(m.group(2)):
            raise Fail(f'S8: on its own data client {n}\'s model ({m.group(1)}) no longer beats the federated one '
                       f'({m.group(2)}), which the demo page states')
        facts[f'own_fed_mse_{n}'] = m.group(2)


def untrained(logs, step):
    """Nothing was trained, averaged or published."""
    s = logs[SRV]
    s.none(r'hfl (round=|training|notify|stop|scorecard)|model v([2-9]|\d\d+) published', step)
    for nf in (C1, C2):
        logs[nf].none(r'hfl (training|local trained|own_regime)', step)


def no_fl_client(logs, facts):
    subscribed(logs)
    s = logs[SRV]
    i0 = s.one(r'hfl run start ', 'S2 (the run started)')[0]
    found = s.all(r'hfl discovery flCapabilityType=FL_CLIENT found=(\d+) \[(.*)\]')
    if not found or any(m.group(2) != IDS[C1] for _, _, m in found):
        raise Fail('S2: the server did not find exactly client 1 every time')
    s.one(r'hfl run ended event=NF_LOAD termCause=OTHER: fewer than 2 FL clients', 'S5 (the run gave up)', i0)
    untrained(logs, 'S4')
    logs[C2].none(FL_LINE.pattern.replace('|DEMO MODE ACTIVE', ''), 'S0')
    facts['discoveries'] = len(found)


def local_only(logs, _facts):
    subscribed(logs)
    s = logs[SRV]
    i0 = s.one(r'hfl no run sub=\S+ event=NF_LOAD mode=local-only', 'S2 (no run)')[0]
    if not any(i > i0 for i, _, _ in s.all(r'provision held sub=\S+ \(mode local-only')):
        raise Fail('S4: the server never held the consumer\'s provision')
    s.none(r'hfl (run|discovery)|hold released|provisioned sha256=', 'S2')
    untrained(logs, 'S4')
    logs[CONS].none(r'hfl consumer (notify|verified)', 'S6')


def off(logs):
    for nf in NFS:
        logs[nf].none(FL_LINE.pattern, 'off')
    for nf in (SRV, C1, C2):
        logs[nf].one(r'nwdaf\.fl ignored: demo d445e-nwdaf-hfl is not enabled', 'off')


def check(arm, dirname):
    logs = {nf: Log(nf, load(os.path.join(dirname, f'{nf}.log'))) for nf in NFS}
    facts = {'arm': arm}
    if arm == 'off':
        off(logs)
        return facts
    mode = 'local-only' if arm == 'local-only' else 'federated'
    for nf in NFS:
        logs[nf].one(rf'DEMO MODE ACTIVE: .*\bd445e-nwdaf-hfl={mode}\b', 'S0 (the demo banner)')
        logs[nf].none(UNEXPECTED[nf], 'an unexpected refusal')
    if arm == 'c2-no-fl':
        no_fl_client(logs, facts)
        return facts
    baselines(logs, facts)
    if arm == 'local-only':
        local_only(logs, facts)
    else:
        federated(arm, logs, facts)
    return facts


def capabilities(node):
    """Every flCapabilityType value anywhere in NODE."""
    if isinstance(node, dict):
        out = [node['flCapabilityType']] if 'flCapabilityType' in node else []
        return out + [c for v in node.values() for c in capabilities(v)]
    if isinstance(node, list):
        return [c for v in node for c in capabilities(v)]
    return []


def check_profiles(arm, path):
    try:
        with open(path, encoding='utf-8') as f:
            profiles = {p['nfInstanceId']: p for p in json.load(f)['nfInstances']}
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Fail(f'the NRF discovery answer {path} is not a SearchResult: {e!r}') from e
    want = {nf: set() for nf in NFS}
    if arm != 'off':
        want.update({SRV: {'FL_SERVER'}, C1: {'FL_CLIENT'}, C2: {'FL_CLIENT'}})
    if arm == 'c2-no-fl':
        want[C2] = set()
    for nf in NFS:
        if IDS[nf] not in profiles:
            raise Fail(f'the NRF does not list {nf} ({IDS[nf]})')
        got = set(capabilities(profiles[IDS[nf]]))
        if got != want[nf]:
            raise Fail(f'the NRF lists {nf} with FL capability {sorted(got)}, expected {sorted(want[nf])}')


# --- self-test -------------------------------------------------------------------

def self_test():
    """The arms' logs in fixtures/ (from real nwdafd runs) pass as their own arm
    and as no other, and each arm fails once a line it needs is taken out, moved
    or changed."""
    fixtures = os.path.join(HERE, 'fixtures')
    bad = []

    def fails(arm, dirname):
        try:
            check(arm, dirname)
        except Fail:
            return True
        return False

    def mutant(arm, nf, edit, what):
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, 'd')
            shutil.copytree(os.path.join(fixtures, arm), d)
            p = os.path.join(d, f'{nf}.log')
            with open(p, encoding='utf-8') as f:
                before = f.read().splitlines()
            after = edit(list(before))
            if after == before:
                bad.append(f'{arm}: "{what}" changed nothing')
                return
            with open(p, 'w', encoding='utf-8') as f:
                f.write('\n'.join(after) + '\n')
            if not fails(arm, d):
                bad.append(f'{arm}: passes with {what}')

    def drop(rx):
        return lambda ls: [x for x in ls if not re.search(rx, x)]

    def sub(rx, to):
        return lambda ls: [re.sub(rx, to, x) for x in ls]

    def add(line):
        return lambda ls: ls + [f'{ls[-1].split(" ", 1)[0]} [x INFO  x] [demo:d445e-nwdaf-hfl] {line}']

    def swap(rx_a, rx_b):
        def go(ls):
            a = next(i for i, x in enumerate(ls) if re.search(rx_a, x))
            b = next(i for i, x in enumerate(ls) if re.search(rx_b, x))
            ls[a], ls[b] = ls[b], ls[a]
            return ls
        return go

    for arm in ARMS:
        d = os.path.join(fixtures, arm)
        try:
            check(arm, d)
            check_profiles(arm, os.path.join(d, 'profiles.json'))
        except Fail as e:
            bad.append(f'{arm}: its own logs fail: {e}')
        for other in ARMS:
            if other != arm and not fails(other, d):
                bad.append(f'the {arm} logs pass as {other}')
        for nf in NFS:
            mutant(arm, nf, lambda ls: [], f'an empty {nf} log')

    for arm in FEDERATED:
        for nf, lines in {
            CONS: ['DEMO MODE ACTIVE', 'consumer discovery', 'consumer subscribed', 'notify received', 'verified'],
            SRV: ['run start', 'hfl discovery', 'provision held', r'hfl round=2 ', 'hfl stop', 'v2 published', 'scorecard']
            + [rf'{w} client={IDS[c]}{r}' for c in (C1, C2) for w, r in
               (('training subscribe', ''), ('notify', ' round=2 '), ('unsubscribe', ''))],
            C1: ['local_only mse', 'training subscribed', r'local trained .* round=2 ', 'training ended', 'own_regime'],
            C2: ['local_only mse', 'training subscribed', r'local trained .* round=2 ', 'training ended', 'own_regime'],
        }.items():
            for rx in lines:
                mutant(arm, nf, drop(rx), f'no /{rx}/ at {nf}')
        for nf, edit, what in (
            (SRV, swap(r'hfl round=2 ', rf'hfl notify client={IDS[C2]} round=2 '), 'round 2 averaged before a Notify'),
            (SRV, swap('hfl stop', 'v2 published'), 'the model published before the stop'),
            (SRV, sub('weights=600,200', 'weights=200,600'), 'swapped weights'),
            (SRV, sub(r'(round=2 )samples=200', r'\1samples=100'), 'a wrong sample count'),
            (SRV, sub(r'(hfl stop .*acc=)73', r'\g<1>72'), 'a stop below the target'),
            (SRV, sub('termCause=FL_FINISHED', 'termCause=OTHER'), 'another termination cause'),
            (SRV, add('hfl update_refused x'), 'a refused update'),
            (SRV, add('hfl run ended event=NF_LOAD termCause=OTHER: x'), 'a run that also failed'),
            (C1, add('hfl training refused: x'), 'a refused training request'),
            (CONS, sub(r'(received sha256=)....', r'\g<1>0000'), 'a Notify of another model'),
            (CONS, sub(r'(verified sha256=)....', r'\g<1>0000'), 'another model verified'),
            (CONS, sub(r'(mse_bits=0x)....', r'\g<1>0000'), 'another score'),
            (CONS, sub(r' mse=0\.00', ' mse=0.01'), 'a federated model worse than the local ones'),
            (CONS, add('hfl consumer model refused (x)'), 'a refused model'),
            (CONS, lambda ls: [re.sub(r'^\S+', '2020-01-01T00:00:00.0Z', x) if 'notify received' in x else x for x in ls],
             'a Notify before the stop'),
            (C2, sub(r'(own_regime local_only_mse=)0\.0', r'\g<1>0.1'), 'a client that gains on its own data'),
        ):
            mutant(arm, nf, edit, what)
    for arm in ('federated', 'delay-notified'):
        mutant(arm, SRV, sub(r'digest=....', 'digest=0000'), 'another digest')
    mutant('delay-silent', SRV, sub(r'digest=\S+', f'digest={golden()["digest"]}'), 'the full run\'s digest')
    for rx in ('hfl delay_notify', 'hfl delay client'):
        mutant('delay-notified', SRV, drop(rx), f'no /{rx}/')
    mutant('delay-notified', C2, drop('hfl delay sub'), 'no delay event at the client')
    mutant('delay-silent', SRV, drop('hfl timeout'), 'no timeout')
    mutant('delay-silent', SRV, add(f'hfl notify client={IDS[C2]} round=3 samples=200'), 'a Notify in the silent round')
    mutant('c2-no-fl', SRV, drop('hfl run ended'), 'no end of the run')
    mutant('c2-no-fl', SRV, sub(r'found=1 \[', f'found=2 [{IDS[C2]},'), 'both clients found')
    mutant('c2-no-fl', SRV, add('hfl round=1 clients=1 aggregated weights=600 acc=1.0'), 'a round')
    mutant('c2-no-fl', C2, add('hfl training subscribed sub=x'), 'a trained client 2')
    for rx in ('hfl no run', 'provision held'):
        mutant('local-only', SRV, drop(rx), f'no /{rx}/')
    mutant('local-only', C1, drop('local_only mse'), 'no baseline')
    mutant('local-only', SRV, add('hfl run start sub=x'), 'a run')
    mutant('local-only', SRV, add('MLModelProvision: model v1 provisioned sha256=x'), 'a provision')
    mutant('local-only', C2, add('hfl training subscribed sub=x'), 'a training request')
    mutant('local-only', CONS, add('hfl consumer notify received sha256=x'), 'a Notify')
    for nf in NFS:
        mutant('off', nf, add('hfl x'), f'an FL line at {nf}')
    mutant('off', C1, drop('nwdaf.fl ignored'), 'no "ignored" line')

    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, 'p.json')
        for arm in ARMS:
            for other in ARMS:
                same = [a in FEDERATED + ('local-only',) for a in (arm, other)]
                if arm == other or all(same):
                    continue
                try:
                    check_profiles(other, os.path.join(fixtures, arm, 'profiles.json'))
                    bad.append(f'the {arm} NRF answer passes as {other}')
                except Fail:
                    pass
        for text in ('', '{}', '[]', '{"nfInstances": []}'):
            with open(p, 'w', encoding='utf-8') as f:
                f.write(text)
            try:
                check_profiles('off', p)
                bad.append(f'the NRF answer {text!r} passes')
            except Fail:
                pass

    for b in bad:
        print(f'SELF-TEST FAILED: {b}')
    if not bad:
        print('chain.py self-test: ok')
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--arm', choices=ARMS)
    ap.add_argument('--dir')
    ap.add_argument('--profiles')
    ap.add_argument('--facts')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not a.arm or not a.dir:
        ap.error('--arm and --dir are needed')
    try:
        facts = check(a.arm, a.dir)
        if a.profiles:
            check_profiles(a.arm, a.profiles)
    except Fail as e:
        print(f'DEMO CHECK FAILED: {e}')
        return 1
    text = ''.join(f'{k}={v}\n' for k, v in facts.items())
    if a.facts:
        with open(a.facts, 'w', encoding='utf-8') as f:
            f.write(text)
    print(f'the {a.arm} chain holds\n{text}', end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
