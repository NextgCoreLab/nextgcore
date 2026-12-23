#!/usr/bin/env python3
"""The checks of demo d443b-eas-lifecycle (nextgsim#472).

    analyze.py <arm> <scenario dir>   what scenario.sh captured; exit 0 only when
                                      every check of the arm passes
    analyze.py --self-test            every check passes on a complete fixture and
                                      fails on each of its negative controls

Events of two pods are tied by eesd's trigger sequence number and by what was
there before the act and what is there after it, never by comparing clocks of
different nodes. Act 2's steps are the lines a snapshot has beyond the one before it.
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
        'no-standin': 'lifecycle', 'no-scaler': 'lifecycle', 'patch-out-notify': 'lifecycle',
        'no-removal-notify': 'lifecycle', 'bind-loopback': 'lifecycle', 'forged-notify': 'lifecycle',
        'switch-control': 'lifecycle', 'control': 'control', 'off': 'off'}
# eas -> distance_ms / 2, each way (eas-config.yaml's rows).
RELAYS = {'eas-local': '2', 'eas-regional': '3', 'eas-cloud': '20', 'eas-local-2': '2', 'eas-ar': '2'}
STEPS = ['before', 'after', 'load', 'out', 'in']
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
    for name in STEPS[1:]:
        if not os.path.isdir(os.path.join(d, name)):
            continue
        rows = [x.split() for x in read(d, name + '/restarts.txt').splitlines()]
        if {'ees', 'ue', 'she-eas'} - {r[0] for r in rows if len(r) == 2}:
            return False, f'{name}: no restart counts for ees, ue and she-eas'
        again = [r for r in rows if len(r) == 2 and r[1] != '0']
        if again:
            return False, f'{name}: restarted containers: {again}'
    return True, 'no container restarted'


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
    if len(found(d, 'before/eas.log', r'eas-(?:ar|local-2): stopped \(pid ')) != 2:
        return False, 'the two deferred EASes were not each stopped after their keys were made'
    if found(d, 'before/ees.log', r'EES-INST trigger') or found(d, 'before/ue.log', r'SHE: discovery req='):
        return False, 'a discovery or a trigger before the act'
    return True, 'the deferred EASes were provisioned, not running and never registered; no trigger yet'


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


def c_metrics(d, arm):
    fam = 'eees_d443b_subscription_total' if arm == 'lifecycle-sub' else 'eees_d443b_instantiation_total'
    want = {'control': 'control', 'no-standin': 'timeout'}.get(arm, 'ready')
    got = {m.group(1): float(m.group(2)) for m in found(d, 'after/ees.prom', rf'^{fam}\{{outcome="([a-z-]+)"\}} (\S+)$')}
    got = {k: v for k, v in got.items() if v}
    return got == {want: 1}, f'{fam}: {got}, expected one {want}'


def step(d, name, log):
    """The lines of `log` that snapshot `name` has beyond the one before it; None
    when the earlier one is not its beginning (a rotated or restarted log)."""
    old = read(d, f'{STEPS[STEPS.index(name) - 1]}/{log}').splitlines()
    new = read(d, f'{name}/{log}').splitlines()
    return new[len(old):] if old and new[:len(old)] == old else None


def hits(rows, rx):
    return [m for m in (re.search(rx, x) for x in rows) if m]


def moved(d, name):
    """One act 2 step: (ue, ees, eas) lines, or a reason why it cannot be read."""
    got = [step(d, name, x) for x in ('ue.log', 'ees.log', 'eas.log')]
    return got if None not in got else f'step {name}: a log does not continue the one before it'


JOBS = 10   # per step of act 2


def jobs_on(ue, eas_log, eas):
    """JOBS jobs, all on `eas`, each executed there. Returns the fault or None.
    Whether they are on time is c_on_time's."""
    rows = [(m.group(1), m.group(2)) for m in hits(ue, A + r'JOB job=(\d+) (.*?)\s*$')]
    if len(rows) != JOBS or not all(re.match(rf'eas={eas} rtt=\d+ ', x) for _, x in rows):
        return f'jobs {[x for _, x in rows]}, expected {JOBS} answered by {eas}'
    for n, _ in rows:
        if not hits(eas_log, rf'EAS-EXEC job={n} .*\beas={eas} '):
            return f'{eas} logged no execution of job {n}'
    return None


def asked(ees):
    """How often the UE went to eesd: discoveries, new and deleted registrations, selections."""
    return tuple(len(hits(ees, rx)) for rx in (
        r'EAS Discovery\s*$', r'EEC Register\s*$', r'EEC Deregister: ', A + r'EES-SEL ac='))


def rtts(ue):
    return ', '.join(f'{m.group(1)} ms {m.group(2)}' for m in hits(ue, A + r'JOB job=\d+ eas=\S+ rtt=(\d+) .*result=(\S+)'))


def notified(ue, ees, status):
    """eesd's notification of eas-local-2, its delivery and the UE's line, by subId and seq.
    eesd reports a registered EAS without statusVal (logged `-`); the UE takes that as ENABLED."""
    sent = '-' if status == 'ENABLED' else status
    n = hits(ees, rf'EAS discovery notification subId=(\S+) seq=(\d+) event=EAS_AVAILABILITY_CHANGE easId="eas-local-2" statusVal={sent} ')
    if len(n) != 1:
        return None, f'{len(n)} notifications of eas-local-2 {status} at eesd'
    link = rf'subId={re.escape(n[0].group(1))} seq={n[0].group(2)}'
    if not hits(ees, rf'EES notifier delivered EasDiscoveryNotification {link} status=204 '):
        return None, f'eesd did not deliver {link}'
    at = [i for i, x in enumerate(ue) if re.search(B + rf'SHE: discovery notify {link} eas=eas-local-2 status={status}\s*$', x)]
    return (at[0], link) if len(at) == 1 else (None, f'the UE logged {link} {len(at)} times')


def c2_load(d, arm):
    got = moved(d, 'load')
    if isinstance(got, str):
        return False, got
    ue, ees, eas = got
    if not hits(eas, A + r'LOAD eas=eas-local avlComp 50 -> 1\s*$') or not hits(eas, A + r'EAS-KPI-PATCH eas=eas-local svcKpi\.avlComp=1 \(20[04]\)'):
        return False, 'eas-local did not take the load and tell eesd'
    bad = jobs_on(ue, eas, 'eas-regional')
    if bad:
        return False, bad
    subs, kept = hits(ue, B + r'SHE: subscribed subId=\S+ ac=ac-d443a '), hits(ue, B + r'SHE: selected eas=eas-regional .*reg=kept')
    want = (0, JOBS, JOBS, JOBS, 0, 0) if arm == 'control' else (0, 1, 0, 1, 1, 1)
    if asked(ees) + (len(subs), len(kept)) != want:
        return False, f'discoveries, registers, deregisters, selections, subscribed, kept: {asked(ees) + (len(subs), len(kept))}, expected {want}'
    return True, f'eas-local without compute: {JOBS} jobs on eas-regional ({rtts(ue)}), {want[3]} selection(s)'


def c2_out(d, arm):
    got = moved(d, 'out')
    if isinstance(got, str):
        return False, got
    ue, ees, eas = got
    switch = [i for i, x in enumerate(ue) if re.search(B + r'SHE: switch ', x)]
    if arm in ('control', 'no-scaler'):
        reg = len(hits(eas, A + r'EAS-REG eas=eas-local-2 registrationId='))
        if reg != (arm == 'control'):
            return False, f'eas-local-2 registered {reg} times'
        if switch or hits(ue, B + r'SHE: discovery notify '):
            return False, 'the UE was notified or switched'
        bad = jobs_on(ue, eas, 'eas-regional')
        return bad is None, bad or f'{"a replica nobody told the UE of" if reg else "no replica"}: {JOBS} jobs still on eas-regional ({rtts(ue)})'
    out = found(d, 'scaler.log', r'scaler: scale-(out|in) eas-local-2 seq=(\d+) avlComp=(\d+)$')
    if not out or out[0].groups() != ('out', '1', '1') or len(hits(eas, A + r'EAS-REG eas=eas-local-2 registrationId=')) != 1:
        return False, f'scaler: {[m.group(0) for m in out]}, or eas-local-2 did not register once'
    at, link = notified(ue, ees, 'ENABLED')
    if at is None:
        return False, link
    if len(switch) != 1 or switch[0] < at or 'SHE: switch eas-regional -> eas-local-2 reason=notify' not in ue[switch[0]]:
        return False, 'no single switch from eas-regional to eas-local-2 after the notification'
    bad = jobs_on(ue[switch[0]:], eas, 'eas-local-2')
    if bad:
        return False, bad
    if any(asked(ees)):
        return False, f'the UE asked eesd again: {asked(ees)}'
    return True, f'notified ({link}), switched, {JOBS} jobs on eas-local-2 ({rtts(ue)}) with no further request to eesd'


def c2_in(d, arm):
    got = moved(d, 'in')
    if isinstance(got, str):
        return False, got
    ue, ees, eas = got
    out = [m.groups() for m in found(d, 'scaler.log', r'scaler: scale-(out|in) eas-local-2 seq=(\d+) avlComp=(\d+)$')]
    if out != [('out', '1', '1'), ('in', '2', '50')] or len(hits(eas, A + r'EAS-DEREG eas=eas-local-2 \S+ 204')) != 1:
        return False, f'scaler: {out}, or eas-local-2 did not deregister once'
    if arm != 'control':
        at, link = notified(ue, ees, 'DISABLED')
        if at is None:
            return False, link
        sw = [i for i, x in enumerate(ue) if re.search(B + r'SHE: switch ', x)]
        if len(sw) != 1 or sw[0] < at or 'SHE: switch eas-local-2 -> eas-local reason=disabled' not in ue[sw[0]]:
            return False, 'no single switch from eas-local-2 to eas-local after the notification'
        if asked(ees) != (0, 0, 0, 1):
            return False, f'discoveries, registers, deregisters, selections: {asked(ees)}, expected one selection on the kept registration'
        ue = ue[sw[0]:]
    bad = jobs_on(ue, eas, 'eas-local')
    return bad is None, bad or f'the replica is gone: {JOBS} jobs on eas-local ({rtts(ue)})'


# The arms that take something away: the check of the story that must fail there,
# and how. Any other fault, or none, and the arm does not hold.
MUST_FAIL = {
    'patch-out-notify': (c2_out, r'0 notifications of eas-local-2 ENABLED at eesd'),
    'no-removal-notify': (c2_in, r'0 notifications of eas-local-2 DISABLED at eesd'),
    'bind-loopback': (c2_out, r'eesd did not deliver subId=\S+ seq=\d+'),
}


def c_must_fail(d, arm):
    check, how = MUST_FAIL[arm]
    ok, why = check(d, arm)
    name = check.__name__[3:]
    if ok:
        return False, f'step {name} holds, but this arm must break it: {why}'
    if not re.fullmatch(how, why):
        return False, f'step {name} fails, but not as it must: {why}'
    return True, f'step {name} fails as it must: {why}'


def c_untold(d, arm):
    """A replica is there, nobody told the UE, and its jobs stay where they were."""
    return c2_out(d, 'control')


def c_unreached(d, arm):
    """The UE listens on 127.0.0.1 only: eesd sent the notification and gave up."""
    opened = [m.group(1) for m in found(d, 'out/ue.log', B + r'SHE: receiver open on (\S+) ')]
    if opened != ['127.0.0.1:9472']:
        return False, f'the receiver opened on {opened}, expected 127.0.0.1:9472 once'
    up = found(d, 'out/ees.log', r'EES notifier giving up on EasDiscoveryNotification subId=\S+ seq=\d+ status=(\S+) attempt=(\d+)/(\d+) ')
    if len(up) != 1 or up[0].group(1) != 'error' or up[0].group(2) != up[0].group(3):
        return False, f'eesd gave up: {[m.group(0)[-90:] for m in up]}, expected once, on no connection'
    return True, f'the receiver is on 127.0.0.1 only; eesd gave up after {up[0].group(2)} attempts'


def c_fell_back(d, arm):
    """Nobody said the replica is gone: the UE's next two jobs go to it and are not
    answered, then the UE selects again at eesd."""
    got = moved(d, 'in')
    if isinstance(got, str):
        return False, got
    ue, ees, eas = got
    if hits(ue, B + r'SHE: discovery notify '):
        return False, 'the UE was notified'
    rows = [m.groups() for m in hits(ue, A + r'JOB job=(\d+) (.*?)\s*$')]
    lost = [bool(re.match(r'eas=eas-local-2 rtt=\? .*result=deadline-miss \(', x)) for _, x in rows]
    if len(rows) != JOBS or lost != [True] * 2 + [False] * (JOBS - 2):
        return False, f'jobs {[x for _, x in rows]}, expected the first two unanswered by eas-local-2'
    for n, x in rows[2:]:
        if not re.match(r'eas=eas-local rtt=\d+ ', x) or not hits(eas, rf'EAS-EXEC job={n} .*\beas=eas-local '):
            return False, f'job {n} did not run on eas-local: {x}'
    sw = [m.group(1) for m in hits(ue, B + r'SHE: switch (.*?)\s*$')]
    if sw != ['eas-local-2 -> eas-local reason=no-answer'] or asked(ees) != (0, 0, 0, 1):
        return False, f'switches {sw}, requests to eesd {asked(ees)}: expected one re-selection for no answer'
    return True, f'two jobs unanswered by the gone replica, then {JOBS - 2} on eas-local'


# sender, token, body -> status. The source is checked before the path, so an
# unlisted host learns nothing of a token; an unknown token is an unknown
# resource (TS 29.500 clause 5.2.7.2).
FORGED = ['smf live notify 403', 'smf unknown notify 403', 'ees unknown notify 404',
          'ees live malformed 400', 'ees live oversize 413']


def c_forged(d, arm):
    got = read(d, 'forged.txt').splitlines()
    if got != FORGED:
        return False, f'sender, token, body, answer: {got}, expected {FORGED}'
    st = read(d, 'forged-status.txt')
    if not re.search(r' receiver=open:\S+ current=eas-regional .* notifications=0 ', st):
        return False, f'the UE after them: {st.strip()[:300]}'
    return True, '403 to another pod whatever the token, 404 to an unknown token, 400 and 413 to bad bodies; the UE took none'


def c_switched(d, arm):
    """`set mode=bogus` is refused and changes nothing; `set mode=control` ends the subscription."""
    got = moved(d, 'out')
    if isinstance(got, str):
        return False, got
    ue, ees, _ = got
    if 'unknown mode "bogus"' not in read(d, 'switch-bogus.txt') or not hits(
            ue, B + r'audit: rejected set mode="bogus" from nr-cli: .*mode unchanged \(lifecycle\)\s*$'):
        return False, f"mode bogus was not refused and audited: {read(d, 'switch-bogus.txt').strip()[:200]}"
    if 'mode=control (was lifecycle;' not in read(d, 'switch.txt') or not hits(
            ue, B + r'audit: mode lifecycle -> control from nr-cli'):
        return False, f"the switch was not made and audited: {read(d, 'switch.txt').strip()[:200]}"
    subs = [m.group(1) for m in found(d, 'load/ue.log', B + r'SHE: subscribed subId=(\S+) ')]
    shut = [m.group(1) for m in hits(ue, B + r'SHE: receiver closed reason=mode-control subId=(\S+)')]
    if len(subs) != 1 or shut != subs:
        return False, f'subscribed {subs}, closed on the switch {shut}'
    if hits(ees, r'EAS discovery notification subId='):
        return False, 'eesd still had a subscription to notify'
    if asked(ees) != (0, JOBS, JOBS + 1, JOBS):   # + the registration that was kept
        return False, f'discoveries, registers, deregisters, selections: {asked(ees)}: the jobs did not each ask eesd'
    return True, 'bogus refused; control: subscription and receiver gone, eesd notified nobody, each job asked eesd'


def c_on_time(d, arm):
    """The deadline over the arm (nextgcore#2589): a node shared with other work
    delays a job now and then whatever the EES chose. At least 95 % of the jobs
    are on time, out of at least 20; every late one is printed."""
    ue = read(d, 'in/ue.log') or read(d, 'out/ue.log')
    jobs = hits(ue.splitlines(), A + r'JOB job=(\d+) eas=(\S+) rtt=(\S+) .*result=(\S+)')
    slow = [f'job {m.group(1)} {m.group(2)} {m.group(3)} ms' for m in jobs if m.group(4) != 'ok']
    if len(jobs) < 20:
        return False, f'{len(jobs)} jobs, expected 20 or more'
    return len(slow) * 20 <= len(jobs), f'{len(jobs) - len(slow)} of {len(jobs)} jobs within the deadline (want >= 95 %)' + (
        f'; late: {slow}' if slow else '')


FOUND = [c_run, c_delay, c_armed, c_before, c_request, c_trigger, c_standin, c_instantiated,
         c_answer_ready, c_job, c_metrics]
ACT2 = [c2_load, c2_out, c2_in]
ARMS = {
    'lifecycle': FOUND + ACT2 + [c_on_time],
    'lifecycle-sub': FOUND + [c_unsubscribed] + ACT2 + [c_on_time],
    'no-scaler': FOUND + ACT2[:2] + [c_on_time],
    'patch-out-notify': FOUND + [c2_load, c_must_fail, c_untold, c_on_time],
    'no-removal-notify': FOUND + [c2_load, c2_out, c_must_fail, c_fell_back],
    'bind-loopback': FOUND + [c2_load, c_must_fail, c_unreached, c_untold, c_on_time],
    'forged-notify': FOUND + [c2_load, c_forged, c2_out, c2_in, c_on_time],
    'switch-control': FOUND + [c2_load, c_switched, c_untold, c_on_time],
    'no-standin': [c_run, c_delay, c_armed, c_before, c_request, c_trigger, c_timeout, c_no_eas, c_metrics],
    'control': [c_run, c_delay, c_armed, c_before, c_request, c_control, c_no_eas, c_metrics] + ACT2 + [c_on_time],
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


# The arms whose act 2 ends after `out`.
ONE_STEP = ('no-scaler', 'patch-out-notify', 'bind-loopback', 'switch-control')
# The arms whose UE hears of the replica.
TOLD = ('lifecycle', 'lifecycle-sub', 'forged-notify', 'no-removal-notify')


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
    sub, instantiated = arm == 'lifecycle-sub', arm not in ('control', 'no-standin')
    eas = [f'{TS}[{e}-relay] relay route name={e}-{leg} proto=udp listen=x target=y delay_ms={h} jitter_ms=0 '
           'src_map=loopback24 (delay emulated in userspace relay)' for e, h in RELAYS.items() for leg in ('stamp', 'job')]
    eas += [f'{TS}[d443a-sidecar] {e}: stopped (pid 77)' for e in ('eas-ar', 'eas-local-2')]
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
    out = {'control': 'control', 'no-standin': 'timeout'}.get(arm, 'ready')
    fam = f'eees_d443b_{"subscription" if sub else "instantiation"}_total'
    f['after/ees.prom'] = [f'{fam}{{outcome="{out}"}} 1', f'{fam}{{outcome="busy"}} 0']
    f.update({'after/eas.log': list(eas), 'after/ees.log': list(ees), 'after/ue.log': list(ue)})
    if arm != 'no-standin':
        act2(f, arm, eas, ees, ue)
    return f


def act2(f, arm, eas, ees, ue):
    n = [1]
    told = arm in TOLD

    def take(name, on, ue_first, ees_first, eas_first, selections, lost=0):
        asks = arm == 'control' or (arm, name) == ('switch-control', 'out')
        ue.extend(ue_first)
        ees.extend(ees_first)
        eas.extend(eas_first)
        for i in range(JOBS):
            n[0] += 1
            if i < lost:
                ue.append(f'{TA}JOB job={n[0]} eas=eas-local-2 rtt=? deadline=15 mode=measured-budget '
                          'result=deadline-miss (no answer from 10.60.0.14:7471 in 1s)')
                continue
            if asks:
                ees.extend([TS + 'EEC Register', TS + 'EEC Deregister: r-1'])
            eas.append(f'{TA}EAS-EXEC job={n[0]} src=127.45.0.2 eas={on} reqComp=100')
            ue.append(f'{TA}JOB job={n[0]} eas={on} rtt=9 predicted=9 src=x deadline=15 mode=measured-budget result=ok')
        ees.extend([f'{TA}EES-SEL ac=ac-d443a src=qos-mon selected=[{on}] result=201'] * (JOBS if asks else selections))
        f.update({f'{name}/ue.log': list(ue), f'{name}/ees.log': list(ees), f'{name}/eas.log': list(eas),
                  f'{name}/restarts.txt': list(f['after/restarts.txt'])})

    def note(status, seq):
        return ([f'{TB}SHE: discovery notify subId=s-2 seq={seq} eas=eas-local-2 status={status}'],
                [f'{TS}EAS discovery notification subId=s-2 seq={seq} event=EAS_AVAILABILITY_CHANGE easId="eas-local-2" statusVal={"-" if status == "ENABLED" else status} dest=x',
                 f'{TS}EES notifier delivered EasDiscoveryNotification subId=s-2 seq={seq} status=204 attempt=1/3 dest=x'])

    kept = arm != 'control'
    take('load', 'eas-regional',
         [TB + 'SHE: subscribed subId=s-2 ac=ac-d443a event=EAS_AVAILABILITY_CHANGE dest=<redacted>',
          TB + 'SHE: selected eas=eas-regional predicted=13 src=qos-mon reg=kept'] if kept else [],
         [TS + 'EEC Register'] if kept else [],
         [TA + 'LOAD eas=eas-local avlComp 50 -> 1', TA + 'EAS-KPI-PATCH eas=eas-local svcKpi.avlComp=1 (200)'], 1)
    s = '2026-12-23T08:01:00Z scaler: scale-'
    reg = [TA + 'EAS-REG eas=eas-local-2 registrationId=r-2 endPt=x']
    if arm == 'no-scaler':
        take('out', 'eas-regional', [], [], [], 0)
        return
    if arm in ONE_STEP:
        f['scaler.log'] = [s + 'out eas-local-2 seq=1 avlComp=1']
        u, e = [], []
        if arm == 'bind-loopback':
            open_ = TB + 'SHE: receiver open on 127.0.0.1:9472 (sources ["ees-pods.x"], body cap 1048576 B)'
            ue.append(open_)
            f['load/ue.log'].append(open_)
            e = [note('ENABLED', 7)[1][0],
                 f'{TS}EES notifier giving up on EasDiscoveryNotification subId=s-2 seq=7 status=error attempt=3/3 dest=x (transport error: x)']
        if arm == 'switch-control':
            f['switch-bogus.txt'] = ['ERROR: demo config: unknown mode "bogus" for demo "d443b-eas-lifecycle" (known modes [])']
            f['switch.txt'] = ['demo=d443b-eas-lifecycle mode=control (was lifecycle; applies to the next decision)']
            u = [TB + 'audit: rejected set mode="bogus" from nr-cli: demo config: x; mode unchanged (lifecycle)',
                 TB + 'audit: mode lifecycle -> control from nr-cli; applies to the next decision',
                 TB + 'SHE: receiver closed reason=mode-control subId=s-2']
            e = [TS + 'EEC Deregister: r-0']
        take('out', 'eas-regional', u, e, reg, 0)
        return
    if arm == 'forged-notify':
        f['forged.txt'] = list(FORGED)
        f['forged-status.txt'] = ['[demo:d443b-eas-lifecycle] mode=lifecycle subscription=s-2 state=up receiver=open:10.1.2.3:9472 '
                                  'current=eas-regional predicted=13 src=x notifications=0 enabled=0 disabled=0']
    f['scaler.log'] = [s + 'out eas-local-2 seq=1 avlComp=1', s + 'in eas-local-2 seq=2 avlComp=50']
    u, e = note('ENABLED', 7) if told else ([], [])
    take('out', 'eas-local-2' if told else 'eas-regional',
         u + [TB + 'SHE: switch eas-regional -> eas-local-2 reason=notify'] if told else [], e, reg, 0)
    if arm == 'no-removal-notify':
        take('in', 'eas-local', [], [], [TA + 'EAS-DEREG eas=eas-local-2 http://x/r-2: 204'], 1, lost=2)
        at = [i for i, x in enumerate(ue) if 'rtt=?' in x][-1]
        ue.insert(at, TB + 'SHE: switch eas-local-2 -> eas-local reason=no-answer')
        f['in/ue.log'] = list(ue)
        return
    u, e = note('DISABLED', 8) if told else ([], [])
    take('in', 'eas-local', u + [TB + 'SHE: switch eas-local-2 -> eas-local reason=disabled'] if told else [], e,
         [TA + 'EAS-DEREG eas=eas-local-2 http://x/r-2: 204'], 1)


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


def only(arms, change):   # a control for some arms only
    change.arms = arms
    return change


def slow_jobs(name, n):
    """The last `n` jobs of `name` answered late."""
    def go(f):
        at = [i for i, x in enumerate(f[name]) if 'JOB job=' in x][-n:]
        f[name] = [x.replace('result=ok', 'result=deadline-miss') if i in at else x for i, x in enumerate(f[name])]
    return go


def story(f):
    """The same capture with nothing taken away."""
    m = f['meta.txt']
    f.clear()
    f.update(fixture('lifecycle'))
    f['meta.txt'] = m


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
                 edit('before/eas.log', 'eas-ar: stopped', None), edit('before/eas.log', 'eas-local-2: stopped', None), add('before/ees.log', TRIG),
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
    'c_metrics': [edit('after/ees.prom', ' 1$', ' 2'), edit('after/ees.prom', ' 1$', ' 0'), edit('after/ees.prom', '"busy"} 0', '"busy"} 1'),
                  edit('after/ees.prom', '_total', '_x')],
    'c2_load': [edit('load/eas.log', 'LOAD eas=', None), edit('load/eas.log', 'EAS-KPI-PATCH', None),
                edit('load/ue.log', 'JOB job=3 eas=eas-regional', 'JOB job=3 eas=eas-local'), edit('load/ue.log', 'JOB job=4 ', None),
                edit('load/eas.log', 'EAS-EXEC job=4 ', None), edit('load/ees.log', 'EES-SEL', None),
                add('load/ees.log', TS + 'EEC Register'), add('load/ees.log', TS + 'EEC Deregister: r-1'),
                add('load/ue.log', TB + 'SHE: subscribed subId=s-9 ac=ac-d443a x'), edit('load/ue.log', '^.*', 'rotated'),
                only(TOLD, edit('load/ue.log', 'reg=kept', 'reg=x'))],
    'c2_out': [edit('out/ue.log', 'JOB job=13 eas=[a-z0-9-]+', 'JOB job=13 eas=eas-cloud'), edit('out/ue.log', 'JOB job=14 ', None),
               edit('out/eas.log', 'EAS-EXEC job=14 ', None), edit('out/ue.log', '^.*', 'rotated'),
               add('out/ue.log', TB + 'SHE: switch eas-regional -> eas-cloud reason=notify'),
               add('out/eas.log', TA + 'EAS-REG eas=eas-local-2 registrationId=r-3 endPt=x'),
               only(TOLD, edit('out/ue.log', 'SHE: switch', None)), only(TOLD, edit('out/ue.log', 'discovery notify', None)),
               only(TOLD, edit('out/ue.log', 'notify subId=s-2 seq=7', 'notify subId=s-2 seq=6')),
               only(TOLD, edit('out/ees.log', 'statusVal=-', None)), only(TOLD, edit('out/ees.log', 'statusVal=-', 'statusVal=DISABLED')), only(TOLD, edit('out/ees.log', 'delivered', None)),
               only(TOLD, edit('out/ees.log', 'status=204', 'status=500')), only(TOLD, edit('scaler.log', 'scale-out', None)),
               only(TOLD, add('out/ees.log', TS + 'EEC Register')), only(TOLD, add('out/ees.log', TS + 'EAS Discovery')),
               only(TOLD, add('out/ees.log', TA + 'EES-SEL ac=ac-d443a')),
               only(('control',), edit('out/eas.log', 'EAS-REG eas=eas-local-2', None)),
               only(('control',), add('out/ue.log', TB + 'SHE: discovery notify subId=s-2 seq=7 eas=eas-local-2 status=ENABLED'))],
    'c2_in': [edit('scaler.log', 'scale-in', None), edit('in/eas.log', 'EAS-DEREG', None), edit('in/ue.log', 'JOB job=25 ', None),
              edit('in/ue.log', 'JOB job=24 eas=eas-local ', 'JOB job=24 eas=eas-local-2 '), edit('in/eas.log', 'EAS-EXEC job=23 ', None),
              edit('in/ue.log', '^.*', 'rotated'), again('scaler.log', 'scale-in'),
              only(TOLD, edit('in/ue.log', 'reason=disabled', None)), only(TOLD, edit('in/ue.log', 'status=DISABLED', None)),
              only(TOLD, edit('in/ees.log', 'seq=8 status=204', 'seq=8 status=error')), only(TOLD, edit('in/ees.log', 'statusVal=DISABLED', None)),
              only(TOLD, add('in/ees.log', TS + 'EEC Register')), only(TOLD, add('in/ees.log', TA + 'EES-SEL ac=ac-d443a'))],
    # nothing taken away; a fault, but another one
    'c_must_fail': [story, only(('patch-out-notify', 'bind-loopback'), edit('out/eas.log', 'EAS-REG eas=eas-local-2', None)),
                    only(('patch-out-notify', 'bind-loopback'), edit('scaler.log', 'scale-out', None)),
                    only(('no-removal-notify',), edit('in/eas.log', 'EAS-DEREG', None)),
                    only(('no-removal-notify',), edit('scaler.log', 'scale-in', None)),
                    only(('bind-loopback',), edit('out/ees.log', 'statusVal=-', None)),
                    only(('patch-out-notify', 'bind-loopback'), edit('load/ue.log', '^.*', 'rotated')), only(('no-removal-notify',), edit('out/ue.log', '^.*', 'rotated'))],
    'c_untold': [edit('out/ue.log', 'JOB job=13 eas=[a-z0-9-]+', 'JOB job=13 eas=eas-local-2'),
                 edit('out/eas.log', 'EAS-REG eas=eas-local-2', None), edit('out/ue.log', 'JOB job=14 ', None),
                 add('out/ue.log', TB + 'SHE: discovery notify subId=s-2 seq=7 eas=eas-local-2 status=ENABLED'),
                 add('out/ue.log', TB + 'SHE: switch eas-regional -> eas-local-2 reason=notify')],
    'c_unreached': [edit('out/ue.log', r'open on 127\.0\.0\.1:', 'open on 10.1.2.3:'), edit('out/ue.log', 'receiver open', None),
                    edit('out/ees.log', 'giving up', None), edit('out/ees.log', 'status=error attempt', 'status=403 attempt'),
                    edit('out/ees.log', 'attempt=3/3', 'attempt=1/3'), again('out/ees.log', 'giving up')],
    'c_fell_back': [edit('in/ue.log', 'reason=no-answer', None), edit('in/ue.log', 'JOB job=22 eas=eas-local-2 rtt=[?]', 'JOB job=22 eas=eas-local-2 rtt=8'),
                    edit('in/ue.log', 'JOB job=24 eas=eas-local rtt=9', 'JOB job=24 eas=eas-local-2 rtt=?'),
                    edit('in/ue.log', 'JOB job=25 ', None), edit('in/eas.log', 'EAS-EXEC job=26 ', None),
                    add('in/ue.log', TB + 'SHE: discovery notify subId=s-2 seq=8 eas=eas-local-2 status=DISABLED'),
                    edit('in/ue.log', '-> eas-local reason', '-> eas-local-2 reason'), again('in/ue.log', 'reason=no-answer'),
                    add('in/ees.log', TS + 'EEC Register'), edit('in/ue.log', '^.*', 'rotated')],
    'c_forged': [edit('forged.txt', 'smf live notify 403', 'smf live notify 204'), edit('forged.txt', 'ees unknown notify 404', 'ees unknown notify 204'),
                 edit('forged.txt', 'smf unknown notify 403', 'smf unknown notify 404'),
                 edit('forged.txt', 'malformed 400', 'malformed 404'), edit('forged.txt', 'oversize 413', 'oversize 000'),
                 edit('forged.txt', 'oversize', None), edit('forged-status.txt', 'notifications=0', 'notifications=1'),
                 edit('forged-status.txt', 'current=eas-regional', 'current=eas-local-2'),
                 edit('forged-status.txt', r'receiver=open:\S+', 'receiver=closed')],
    'c_switched': [edit('switch-bogus.txt', 'unknown mode', 'x'), edit('switch.txt', 'was lifecycle', 'was control'),
                   edit('out/ue.log', 'audit: rejected', None), edit('out/ue.log', r'unchanged \(lifecycle\)', 'unchanged (bogus)'),
                   edit('out/ue.log', 'audit: mode', None), edit('out/ue.log', 'receiver closed', None),
                   edit('out/ue.log', 'mode-control subId=s-2', 'mode-control subId=-'),
                   add('out/ees.log', TS + 'EAS discovery notification subId=s-2 seq=7 event=EAS_AVAILABILITY_CHANGE'),
                   edit('out/ees.log', 'EES-SEL', None), edit('out/ees.log', 'Deregister: r-0', None),
                   edit('out/ue.log', '^.*', 'rotated')],
    'c_on_time': [only(ONE_STEP, slow_jobs('out/ue.log', 2)), only(('control', 'lifecycle', 'lifecycle-sub', 'forged-notify'), slow_jobs('in/ue.log', 2)),
                  only(ONE_STEP, edit('out/ue.log', r'JOB job=[2-9] ', None))],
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
        if c_on_time in checks:   # one late job is within 95 %
            f = copy.deepcopy(fixture(arm))
            slow_jobs('out/ue.log' if arm in ONE_STEP else 'in/ue.log', 1)(f)
            with tempfile.TemporaryDirectory() as d:
                write(f, d)
                wrong = [x for x in verdict(arm, d) if not x[1]]
                assert not wrong, f'{arm}: one late job fails: {wrong}'
        for c in checks:
            used.add(c.__name__)
            for i, change in enumerate(NEG[c.__name__]):
                if arm not in getattr(change, 'arms', ARMS):
                    continue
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
