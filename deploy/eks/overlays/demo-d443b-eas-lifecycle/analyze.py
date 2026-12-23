#!/usr/bin/env python3
"""The checks of demo d443b-eas-lifecycle, Act 1 (nextgsim#472).

    analyze.py <arm> <scenario dir>   what scenario.sh captured; exit 0 only when
                                      every check of the arm passes
    analyze.py --self-test            every check passes on a complete fixture and
                                      fails on each of its negative controls

Events of two pods are tied by eesd's trigger sequence number and by what was
there before the act and what is there after it, never by comparing clocks of
different nodes.
"""
import copy
import json
import os
import re
import sys
import tempfile

A = r'\[demo:d443a-edge-budget\] '
B = r'\[demo:d443b-eas-lifecycle\] '
MODE = {'lifecycle': 'lifecycle', 'lifecycle-sub': 'lifecycle-sub',
        'no-standin': 'lifecycle', 'control': 'control', 'off': 'off'}
# eas -> distance_ms / 2, each way (eas-config.yaml's rows).
RELAYS = {'eas-local': '2', 'eas-regional': '3', 'eas-cloud': '20', 'eas-ar': '2'}
AR_REG = A + r'EAS-REG eas=eas-ar registrationId='


def read(d, name):
    try:
        with open(os.path.join(d, name), encoding='utf-8', errors='replace') as f:
            return f.read()
    except FileNotFoundError:
        return ''


def found(d, name, rx):
    """The matches of `rx`, line by line."""
    return [m for m in (re.search(rx, x) for x in read(d, name).splitlines()) if m]


def meta(d, key):
    m = re.search(rf'(?m)^{key}=(.*)$', read(d, 'meta.txt'))
    return m.group(1) if m else ''


def c_run(d, arm):
    if (meta(d, 'arm'), meta(d, 'mode')) != (arm, MODE[arm]):
        return False, f"the capture is of arm {meta(d, 'arm')!r}, mode {meta(d, 'mode')!r}"
    rows = [x.split() for x in read(d, 'after/restarts.txt').splitlines()]
    if {'ees', 'ue', 'she-eas'} - {r[0] for r in rows if len(r) == 2}:
        return False, 'no restart counts for ees, ue and she-eas'
    again = [r for r in rows if len(r) == 2 and r[1] != '0']
    return not again, f'restarted containers: {again}' if again else 'no container restarted'


def c_delay(d, arm):
    if read(d, 'netem.txt').strip() != 'relay':
        return False, f"the sidecar's delay mode is {read(d, 'netem.txt').strip()!r}, not relay"
    for eas, half in RELAYS.items():
        for leg in ('stamp', 'job'):
            got = {m.group(1) for m in found(
                d, 'after/eas.log', rf'relay route name={eas}-{leg} .*?\bdelay_ms=([0-9.]+) ')}
            if {float(x) for x in got} != {float(half)}:
                return False, f'{eas}-{leg}: relay delay {sorted(got)}, expected {half} ms each way'
    return True, 'delay=relay (emulated in userspace relay): every EAS has both routes at half its distance'


def c_armed(d, arm):
    got = found(d, 'after/ees.log', B + r'EES-INST armed mode=(\S+) instantiable=\["eas-ar"\] wait_ms=15000 ')
    ok = [m.group(1) for m in got] == [MODE[arm]]
    return ok, f'eesd armed: {[m.group(1) for m in got]}'


def c_before(d, arm):
    regs = {m.group(1) for m in found(d, 'before/eas.log', A + r'EAS-REG eas=(\S+) registrationId=')}
    if regs != {'eas-local', 'eas-regional', 'eas-cloud'}:
        return False, f'registered before the act: {sorted(regs)}, expected D443A\'s three and not eas-ar'
    if not found(d, 'before/eas.log', r'eas-ar: stopped \(pid '):
        return False, 'eas-ar was not stopped after its key was made'
    if found(d, 'before/ees.log', r'EES-INST trigger') or found(d, 'before/ue.log', r'SHE: discovery req='):
        return False, 'a discovery or a trigger before the act'
    return True, 'eas-ar was provisioned, not running and never registered; no trigger yet'


def c_request(d, arm):
    want = {'control': 'easIntTrigSup=absent suppFeat=8',
            'lifecycle-sub': 'easIntTrigSup=true suppFeat=8 via=subscription'}.get(arm, 'easIntTrigSup=true suppFeat=8')
    got = [m.group(1) for m in found(d, 'after/ue.log', B + r'SHE: discovery req=\d+ ac=ac-ar (.*?)\s*$')]
    return got == [want], f'the UE asked: {got}'


def triggers(d):
    return [(m.group(1), m.group(2)) for m in found(
        d, 'after/ees.log', B + r'EES-INST trigger easId="eas-ar" reason=(\S+) seq=(\d+)')]


def c_trigger(d, arm):
    reason = 'subscription' if arm == 'lifecycle-sub' else 'discovery-miss'
    t = triggers(d)
    if [x[0] for x in t] != [reason]:
        return False, f'triggers: {t}, expected one with reason={reason}'
    rows = read(d, 'spool.txt').splitlines()
    if len(rows) != 2 or rows[1] != 'files=1' or not re.fullmatch(
            rf'seq={t[0][1]} easId=eas-ar reqComp=100 ts=\d+', rows[0]):
        return False, f'the spool holds {rows}, expected the one trigger of seq={t[0][1]}'
    return True, f'one trigger, reason={reason} seq={t[0][1]}, one spool file'


def c_standin(d, arm):
    seqs = [m.group(1) for m in found(d, 'standin.log', r'ecsp-standin: start eas-ar seq=(\d+)$')]
    if len(triggers(d)) != 1 or seqs != [triggers(d)[0][1]]:
        return False, f'the stand-in started eas-ar for seq {seqs}, eesd triggered {triggers(d)}'
    return True, f'the stand-in started eas-ar once, for seq={seqs[0]}'


def c_instantiated(d, arm):
    if not found(d, 'after/eas.log', AR_REG):
        return False, 'eas-ar did not register at eesd'
    if len(triggers(d)) != 1:
        return False, f'triggers: {triggers(d)}'
    seq = triggers(d)[0][1]
    if len(found(d, 'after/ees.log', B + rf'EES-INST ready easId="eas-ar" seq={seq}\s*$')) != 1:
        return False, f'no single EES-INST ready for seq={seq}'
    out = found(d, 'after/ees.log', B + r'EES-INST outcome=(\S+) easId="eas-ar" seq=(\d+) (?:subId=\S+ )?waited_ms=(\d+)')
    if [(m.group(1), m.group(2)) for m in out] != [('ready', seq)] or not 0 < int(out[0].group(3)) < 15000:
        return False, f'outcomes: {[m.group(0)[-90:] for m in out]}'
    return True, f'eas-ar registered; eesd answered ready after {out[0].group(3)} ms'


def results(d):
    return [m.group(1) for m in found(d, 'after/ue.log', B + r'SHE: discovery req=1 (result=.*?)\s*$')]


def body(d):
    try:
        return json.loads(read(d, 'req-1.json'))
    except ValueError:
        return None


def c_answer_ready(d, arm):
    how = 'notify' if arm == 'lifecycle-sub' else '200'
    want = f'result={how} discoveredEas=[eas-ar] easInstInfos={{eas-ar:INSTANTIATED}}'
    if results(d) != [want]:
        return False, f'the UE got {results(d)}, expected {want}'
    b = body(d)
    if not isinstance(b, dict):
        return False, 'no answer body'
    ids = [((x.get('eas') or {}).get('easId')) for x in b.get('discoveredEas') or []]
    if ids != ['eas-ar'] or 'INSTANTIATED' not in json.dumps((b.get('easInstInfos') or {}).get('eas-ar')):
        return False, f'the body names {ids}, easInstInfos {b.get("easInstInfos")}'
    return True, f'the UE got eas-ar, INSTANTIATED (result={how})'


def c_job(d, arm):
    jobs = found(d, 'after/ue.log', A + r'JOB job=(\d+) (.*?)\s*$')
    if len(jobs) != 1 or not re.match(r'eas=eas-ar rtt=\d+ ', jobs[0].group(2)):
        return False, f'jobs: {[m.group(2) for m in jobs]}, expected one, answered by eas-ar'
    if not found(d, 'after/eas.log', rf'EAS-EXEC job={jobs[0].group(1)} .*\beas=eas-ar '):
        return False, 'eas-ar logged no execution of it'
    return True, 'the job ran on eas-ar: ' + jobs[0].group(2)


def c_unsubscribed(d, arm):
    sub = [m.group(1) for m in found(d, 'after/ue.log', B + r'SHE: discovery req=1 subscribed subId=(\S+) dest=<redacted>')]
    un = [m.group(1) for m in found(d, 'after/ue.log', B + r'SHE: discovery req=1 unsubscribed subId=(\S+)')]
    return len(sub) == 1 and sub == un, f'subscribed {sub}, unsubscribed {un}'


def c_timeout(d, arm):
    want = 'result=200 discoveredEas=[] easInstInfos={eas-ar:INSTANTIABLE}'
    if results(d) != [want]:
        return False, f'the UE got {results(d)}, expected {want}'
    out = found(d, 'after/ees.log', B + r'EES-INST outcome=(\S+) easId="eas-ar" seq=\d+ waited_ms=(\d+)')
    if [m.group(1) for m in out] != ['timeout'] or not 15000 <= int(out[0].group(2)) < 20000:
        return False, f'outcomes: {[m.group(0)[-80:] for m in out]}'
    return True, f'eesd waited {out[0].group(2)} ms, then answered INSTANTIABLE'


def c_control(d, arm):
    if results(d) != ['result=204']:
        return False, f'the UE got {results(d)}, expected result=204'
    if found(d, 'after/ees.log', r'EES-INST trigger') or read(d, 'spool.txt').strip() != 'spool absent':
        return False, 'eesd triggered, or made a spool, in mode control'
    beats = found(d, 'standin.log', r'ecsp-standin: heartbeat spool=(\d+)$')
    if len(beats) < 2 or {m.group(1) for m in beats} != {'0'}:
        return False, f'heartbeats {[m.group(1) for m in beats]}: the stand-in was not watching an empty spool'
    if found(d, 'standin.log', r'ecsp-standin: start '):
        return False, 'the stand-in started an EAS'
    return True, 'a plain miss (204), with the stand-in watching an empty spool'


def c_no_eas(d, arm):
    if found(d, 'after/eas.log', AR_REG):
        return False, 'eas-ar registered'
    if found(d, 'after/ue.log', A + r'JOB job='):
        return False, 'a job ran'
    return True, 'eas-ar never registered, and no job ran'


def c_off(d, arm):
    for name in ('ees', 'smf', 'ue', 'eas'):
        text = read(d, f'after/{name}.log')
        if not text.strip():
            return False, f'{name}.log is empty'
        hit = re.search(r'.*(\[demo:|DEMO MODE ACTIVE|EES-INST).*', text)
        if hit:
            return False, f'{name}.log: a demo line with the demo off: {hit.group(0)[-120:]}'
    if 'Unknown command: she-lifecycle' not in read(d, 'off-cli.txt'):
        return False, f"she-lifecycle is not an unknown command: {read(d, 'off-cli.txt')[:160]}"
    eas = read(d, 'off-eas.txt')
    if 'runs only with demo d443a-edge-budget enabled' not in eas or 'rc=1' not in eas:
        return False, f'nr-she-eas started without the demo: {eas[:160]}'
    return True, 'demo off: no demo line, no she-lifecycle command, no EAS'


FOUND = [c_run, c_delay, c_armed, c_before, c_request, c_trigger, c_standin, c_instantiated,
         c_answer_ready, c_job]
ARMS = {
    'lifecycle': FOUND,
    'lifecycle-sub': FOUND + [c_unsubscribed],
    'no-standin': [c_run, c_delay, c_armed, c_before, c_request, c_trigger, c_timeout, c_no_eas],
    'control': [c_run, c_delay, c_armed, c_before, c_request, c_control, c_no_eas],
    'off': [c_run, c_off],
}


def verdict(arm, d):
    out = []
    for c in ARMS[arm]:
        ok, why = c(d, arm)
        out.append((c.__name__, ok, why))
    return out


# --- self-test -----------------------------------------------------------------
TS = '2026-12-23T08:00:00.000000000Z 2026-12-23T08:00:00.000000Z  INFO x: '
TA, TB = TS + '[demo:d443a-edge-budget] ', TS + '[demo:d443b-eas-lifecycle] '


def fixture(arm):
    """What scenario.sh captures on a correct run of `arm`: {file: [lines]}."""
    f = {'meta.txt': [f'arm={arm}', f'mode={MODE[arm]}', 'wait_ms=15000'],
         'after/restarts.txt': ['ees 0', 'nrf-standin 0', 'ue 0', 'upf 0', 'she-eas 0'],
         'after/smf.log': [TS + 'up']}
    if arm == 'off':
        f.update({'after/ees.log': [TS + 'up'], 'after/ue.log': [TS + 'up'], 'after/eas.log': [TS + 'dn ready'],
                  'off-cli.txt': ['ERROR: Unknown command: she-lifecycle'],
                  'off-eas.txt': ['nr-she-eas: nr-she-eas runs only with demo d443a-edge-budget enabled (x)', 'rc=1']})
        return f
    sub, instantiated = arm == 'lifecycle-sub', arm in ('lifecycle', 'lifecycle-sub')
    eas = [f'{TS}[{e}-relay] relay route name={e}-{leg} proto=udp listen=x target=y delay_ms={h} jitter_ms=0 '
           'src_map=loopback24 (delay emulated in userspace relay)' for e, h in RELAYS.items() for leg in ('stamp', 'job')]
    eas += [TS + '[d443a-sidecar] eas-ar: stopped (pid 77)']
    eas += [f'{TA}EAS-REG eas={e} registrationId=r-{e} endPt=x' for e in ('eas-local', 'eas-regional', 'eas-cloud')]
    ees = [f'{TB}EES-INST armed mode={MODE[arm]} instantiable=["eas-ar"] wait_ms=15000 spool_dir=/run/d443b/spool']
    f.update({'netem.txt': ['relay'], 'before/eas.log': eas, 'before/ees.log': ees, 'before/ue.log': [TS + 'up']})
    ue = [TS + 'up', f"{TB}SHE: discovery req=1 ac=ac-ar easIntTrigSup={'absent' if arm == 'control' else 'true'} "
                     f"suppFeat=8{' via=subscription' if sub else ''}"]
    ees, eas = list(ees), list(eas)
    beat = '2026-12-23T08:00:00Z ecsp-standin: heartbeat spool='
    f['standin.log'] = [beat + '0', beat + '0']
    f['spool.txt'] = ['spool absent']
    if arm == 'control':
        ue.append(TB + 'SHE: discovery req=1 result=204')
    else:
        ees.append(f"{TB}EES-INST trigger easId=\"eas-ar\" reason={'subscription' if sub else 'discovery-miss'} seq=4")
        f['spool.txt'] = ['seq=4 easId=eas-ar reqComp=100 ts=1798012800', 'files=1']
    if arm == 'no-standin':
        del f['standin.log']
        ees.append(TB + 'EES-INST outcome=timeout easId="eas-ar" seq=4 waited_ms=15001')
        ue.append(TB + 'SHE: discovery req=1 result=200 discoveredEas=[] easInstInfos={eas-ar:INSTANTIABLE}')
    if instantiated:
        f['standin.log'] = [beat + '0', '2026-12-23T08:00:01Z ecsp-standin: start eas-ar seq=4', beat + '1']
        eas += [TA + 'EAS-REG eas=eas-ar registrationId=r-ar endPt=x', TA + 'EAS-EXEC job=1 src=127.45.0.2 eas=eas-ar reqComp=100']
        ees += [TB + 'EES-INST ready easId="eas-ar" seq=4',
                f"{TB}EES-INST outcome=ready easId=\"eas-ar\" seq=4 {'subId=s-1 ' if sub else ''}waited_ms=4100"]
        if sub:
            ue.append(TB + 'SHE: discovery req=1 subscribed subId=s-1 dest=<redacted>')
        ue.append(f"{TB}SHE: discovery req=1 result={'notify' if sub else '200'} discoveredEas=[eas-ar] "
                  'easInstInfos={eas-ar:INSTANTIATED}')
        if sub:
            ue.append(TB + 'SHE: discovery req=1 unsubscribed subId=s-1')
        ue.append(TA + 'JOB job=1 eas=eas-ar rtt=7 predicted=? src=? deadline=15 mode=measured-budget result=ok')
        f['req-1.json'] = [json.dumps({'discoveredEas': [{'eas': {'easId': 'eas-ar'}}],
                                       'easInstInfos': {'eas-ar': {'status': 'INSTANTIATED'}}})]
    f.update({'after/eas.log': eas, 'after/ees.log': ees, 'after/ue.log': ue})
    return f


def edit(name, rx, new):
    """A control: `rx` replaced in `name` (None drops the line). It must change something."""
    def go(f):
        out = []
        for x in f.get(name, []):
            if re.search(rx, x):
                if new is not None:
                    out.append(re.sub(rx, lambda _: new, x))
            else:
                out.append(x)
        assert out != f.get(name), (name, rx)
        f[name] = out
    return go


def add(name, line):
    return lambda f: f.__setitem__(name, f.get(name, []) + [line])


def again(name, rx):
    return lambda f: f.__setitem__(name, f[name] + [x for x in f[name] if re.search(rx, x)][:1])


AR = TA + 'EAS-REG eas=eas-ar registrationId=r-ar endPt=x'
JOB = TA + 'JOB job=1 eas=eas-ar rtt=7 predicted=? src=? deadline=15 mode=measured-budget result=ok'
TRIG = TB + 'EES-INST trigger easId="eas-ar" reason=discovery-miss seq=5'
NEG = {
    'c_run': [edit('meta.txt', '^arm=.*', 'arm=x'), edit('after/restarts.txt', '^ees 0', 'ees 1'),
              edit('after/restarts.txt', '^ue 0', None), edit('meta.txt', '^mode=.*', 'mode=x')],
    'c_delay': [edit('netem.txt', 'relay', 'relay-failed eas-ar'), edit('netem.txt', 'relay', None),
                edit('after/eas.log', 'route name=eas-ar-job ', None),
                edit('after/eas.log', r'(?<=eas-cloud-stamp proto=udp listen=x target=y )delay_ms=20', 'delay_ms=0')],
    'c_armed': [edit('after/ees.log', 'armed mode=[a-z-]+', 'armed mode=other'), edit('after/ees.log', 'armed', None),
                again('after/ees.log', 'armed'), edit('after/ees.log', 'wait_ms=15000 spool', 'wait_ms=5000 spool')],
    'c_before': [add('before/eas.log', AR), edit('before/eas.log', 'eas=eas-cloud', None),
                 edit('before/eas.log', 'eas-ar: stopped', None), add('before/ees.log', TRIG),
                 add('before/ue.log', TB + 'SHE: discovery req=1 ac=ac-ar')],
    'c_request': [edit('after/ue.log', 'easIntTrigSup=[a-z]+', 'easIntTrigSup=other'),
                  edit('after/ue.log', 'ac=ac-ar', None), edit('after/ue.log', 'suppFeat=8', 'suppFeat=0'),
                  again('after/ue.log', 'ac=ac-ar')],
    'c_trigger': [edit('after/ees.log', 'EES-INST trigger', None), add('after/ees.log', TRIG),
                  edit('after/ees.log', r'reason=\S+', 'reason=other'), edit('spool.txt', 'files=1', 'files=2'),
                  edit('spool.txt', 'seq=4', 'seq=3'), edit('spool.txt', 'reqComp=100', 'reqComp=?'),
                  add('spool.txt', 'x')],
    'c_standin': [edit('standin.log', 'start eas-ar', None), edit('standin.log', 'start eas-ar seq=4', 'start eas-ar seq=5'),
                  again('standin.log', 'start eas-ar'), edit('after/ees.log', 'EES-INST trigger', None)],
    'c_instantiated': [edit('after/eas.log', 'EAS-REG eas=eas-ar', None), edit('after/ees.log', 'EES-INST ready', None),
                       edit('after/ees.log', 'ready easId="eas-ar" seq=4', 'ready easId="eas-ar" seq=3'),
                       edit('after/ees.log', 'outcome=ready', 'outcome=timeout'), edit('after/ees.log', 'outcome=', None),
                       edit('after/ees.log', r'waited_ms=\d+', 'waited_ms=15002'),
                       edit('after/ees.log', r'waited_ms=\d+', 'waited_ms=0'), add('after/ees.log', TRIG)],
    'c_answer_ready': [edit('after/ue.log', 'result=(notify|200)', 'result=other'),
                       edit('after/ue.log', 'INSTANTIATED', 'INSTANTIABLE'), again('after/ue.log', 'req=1 result='),
                       edit('req-1.json', 'eas-ar', 'eas-local'), edit('req-1.json', '.*', None),
                       edit('req-1.json', 'INSTANTIATED', 'INSTANTIABLE')],
    'c_job': [edit('after/ue.log', 'JOB job=1', None), edit('after/ue.log', 'rtt=7', 'rtt=?'),
              edit('after/ue.log', 'JOB job=1 eas=eas-ar', 'JOB job=1 eas=eas-local'), add('after/ue.log', JOB),
              edit('after/eas.log', 'EAS-EXEC', None), edit('after/eas.log', 'EAS-EXEC job=1', 'EAS-EXEC job=2')],
    'c_unsubscribed': [edit('after/ue.log', ' unsubscribed', None), edit('after/ue.log', r'unsubscribed subId=\S+', 'unsubscribed subId=s-2'),
                       edit('after/ue.log', ' subscribed', None)],
    'c_timeout': [edit('after/ue.log', 'INSTANTIABLE', 'INSTANTIATED'), edit('after/ees.log', 'outcome=timeout', 'outcome=ready'),
                  edit('after/ees.log', 'waited_ms=15001', 'waited_ms=9'), edit('after/ees.log', 'waited_ms=15001', 'waited_ms=60000'),
                  edit('after/ees.log', 'outcome=', None)],
    'c_control': [edit('after/ue.log', 'result=204', 'result=200'), add('after/ees.log', TRIG),
                  edit('spool.txt', 'spool absent', 'files=0'), edit('standin.log', 'heartbeat', None),
                  edit('standin.log', 'spool=0', 'spool=1'),
                  add('standin.log', '2026-12-23T08:00:01Z ecsp-standin: start eas-ar seq=4')],
    'c_no_eas': [add('after/eas.log', AR), add('after/ue.log', JOB)],
    'c_off': [add('after/ees.log', TRIG), add('after/ue.log', TS + 'DEMO MODE ACTIVE: x'), edit('after/smf.log', '.*', None),
              edit('off-cli.txt', 'Unknown command: ', ''), edit('off-eas.txt', 'rc=1', 'rc=0'),
              edit('off-eas.txt', 'runs only', 'runs')],
}


def write(f, d):
    for name, rows in f.items():
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w', encoding='utf-8') as h:
            h.write(''.join(x + '\n' for x in rows))


def self_test():
    n = 0
    used = set()
    for arm, checks in ARMS.items():
        with tempfile.TemporaryDirectory() as d:
            write(fixture(arm), d)
            wrong = [x for x in verdict(arm, d) if not x[1]]
            assert not wrong, f'{arm}: the complete fixture fails: {wrong}'
        for c in checks:
            used.add(c.__name__)
            for i, change in enumerate(NEG[c.__name__]):
                f = copy.deepcopy(fixture(arm))
                change(f)
                with tempfile.TemporaryDirectory() as d:
                    write(f, d)
                    ok, why = c(d, arm)
                    assert not ok, f'{arm} {c.__name__}: control {i} passes: {why}'
                n += 1
    assert used == set(NEG), used ^ set(NEG)
    print(f'ok - analyze.py: {len(ARMS)} arms pass their fixture; {n} negative controls each fail their check')
    return 0


def main():
    if sys.argv[1:] == ['--self-test']:
        return self_test()
    if len(sys.argv) != 3 or sys.argv[1] not in ARMS:
        print(__doc__, file=sys.stderr)
        return 2
    rows = verdict(sys.argv[1], sys.argv[2])
    for name, ok, why in rows:
        print(f"{'PASS' if ok else 'FAIL'} {name[2:]}: {why}")
    good = all(ok for _, ok, _ in rows)
    print(f"{'HOLDS' if good else 'DOES NOT HOLD'}: arm {sys.argv[1]}")
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
