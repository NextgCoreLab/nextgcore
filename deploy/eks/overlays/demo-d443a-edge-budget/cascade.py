#!/usr/bin/env python3
"""Assertions of the cascade arms of demo d443a-edge-budget (nextgsim#474).

    cascade.py <arm> DIR     one PASS/FAIL line per check, exit 0 iff the arm's
                             verdict holds (a revert arm holds when every check in
                             REVERT_TARGET fails and every other one passes)
    cascade.py --self-test   every check passes on a complete fixture and fails on
                             each of its negative controls, alone: with it forced
                             to pass, the verdict holds. A control with a budget
                             past the deadline names c_margins as failing with it.
                             No cluster, no network

DIR is what scenario.sh and cascade.sh captured: analyze.py's layout, one act per
batch (BATCH), plus <act>/upf-{before,after}.prom and <act>/cli.txt. The capture
readers and the checks of D443A's own measurements are analyze.py's.

Nothing is taken from the UE's word alone. The accuracies are counted here from
the CASCADE lines against cascade-truth.txt (nextgsim's committed list, pinned by
hash), and each escalation is matched to eesd's selection and to the EAS's own
EAS-INFER line. The k-th sample that asked is the k-th EES-SEL of the act: the UE
sends one at a time, so no clock is compared.
"""
import copy
import hashlib
import os
import re
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze as A  # noqa: E402

P = A.P
SMALL = 'f891bbbe25b4a76a9db0309df5aa4bcbfd6175cbb2a30ce7d55c3e6e04848eb1'
LARGE = '91c720c5d5d1bc958db8863e8e50a496dc699eaf14f21772a9d32fe8638dd5d3'
HELDOUT = '7880beb7e8cb7520204121983886eeb3bded48650160badc2c69568a372d41fd'
TRUTH_SHA = '1b989e2736edabd6e17c2149221cc98cb605637c2e3c9de41ea628176220bf98'
N = 200
UE_DEADLINE_MS, EES_DEADLINE_MS = 25, 60
# The held-out samples' results, fixed with the models (nextgsim's manifest.json).
ESCALATED, CORRECT_CASCADE, CORRECT_UE, CORRECT_ALL = 77, 193, 172, 197

BATCH = {'a': 1, 'a-ue': 2, 'a-all': 3, 'a-switch': 4, 'a2': 5, 'b': 6}
POLICY = {'a': 'cascade', 'a-ue': 'ue-only', 'a-all': 'always-offload', 'a2': 'cascade', 'b': 'cascade'}
ACTS = {
    'cascade': ('warm',) + tuple(BATCH),
    'cascade-tau0': ('warm', 'a'),
    'cascade-small-sha': ('warm', 'a'),
    'cascade-large-sha': ('warm', 'a'),
    'cascade-static-eas': ('warm', 'a', 'a2'),
    'cascade-no-deadline-gate': ('warm', 'a', 'b'),
}
A.ACTS_OF.update(ACTS)

UE_OK = re.compile(P + r'cascade weights verified id=small k=\d+ sha256=(\w+) tau=(\d+)% deadline=(\d+) ms; '
                   r'held-out first_seq=\d+ n=(\d+) sha256=(\w+)')
UE_REFUSED = re.compile(P + r'cascade refused: small weights: .*; fallback=none')
EAS_OK = re.compile(r'\[(eas-[a-z]+)\] .*' + P + r'cascade weights verified id=large k=\d+ sha256=(\w+); '
                    r'EAS (\S+) serves inference on \S+:(\d+)')
EAS_REFUSED = re.compile(r'\[(eas-[a-z]+)\] .*' + P + r'cascade weights refused: id=large .*; no infer listener')
SAMPLE = re.compile(P + r'CASCADE (batch=\d+ n=\d+ .*)$')
SUMMARY = re.compile(P + r'CASCADE-SUMMARY (batch=\d+ .*)$')
ABORT = re.compile(P + r'CASCADE-ABORT ')
SWITCH = re.compile(P + r'CASCADE-POLICY batch=(\d+) from=(\S+) to=(\S+)$')
SEL = re.compile(P + r'EES-SEL ac=\S* src=(\S+) selected=\[([^\]]*)\] budget=\[([^\]]*)\] '
                 r'deadline=(\d+)(?: n3_rt=\d+)? result=(\d+)')
DEREG = re.compile(r'EEC Deregister: ')
INFER = re.compile(r'\[(eas-[a-z]+)\] .*' + P + r'EAS-INFER (batch=\d+ .*)$')
DROP = re.compile(P + r'EAS-INFER-DROP ')
UL = re.compile(r'^upf_dataplane_ul_bytes_total (\d+)$', re.M)


def fields(text):
    return dict(w.partition('=')[::2] for w in text.split())


def truth():
    here = os.path.dirname(os.path.abspath(__file__))
    raw = open(os.path.join(here, 'cascade-truth.txt'), 'rb').read()
    if hashlib.sha256(raw).hexdigest() != TRUTH_SHA:
        sys.exit('cascade.py: cascade-truth.txt is not the pinned list')
    rows = [line.split() for line in raw.decode().splitlines()]
    assert [int(r[0]) for r in rows] == list(range(N))
    return [r[1] for r in rows]


TRUTH = truth()


def tau_of(d):
    return 0 if A.meta(d).get('arm') == 'cascade-tau0' else 88


def samples(d, act):
    """The CASCADE lines of `act`'s batch, each a dict of its fields."""
    out = [fields(m.group(1)) for m in A.grep(SAMPLE, A.delta(d, A.acts_of(d), act, 'ue.log'))]
    return [s for s in out if s['batch'] == str(BATCH[act])]


def escalated(ss):
    return [s for s in ss if s['decision'] == 'escalate']


def answered(ss):
    return [s for s in ss if s.get('result') == 'answered']


def declined(ss):
    return [s for s in ss if s.get('reason') == 'deadline']


def ns(ss):
    return [int(s['n']) for s in ss]


def label(value):
    return value.split('/')[0]


def correct(ss, key='final'):
    return sum(label(s[key]) == TRUTH[int(s['n'])] for s in ss)


# ---- checks: each returns (ok, why) -------------------------------------------

def c_infer_routes(d):
    """Each EAS's relay has the infer route too, at the EAS's own distance."""
    txt = A.read(d, 'relays.txt')
    for e, ms in A.RELAY_MS.items():
        m = re.search(rf'relay route name={e}-infer .*?\bdelay_ms=([0-9.]+) .*src_map=loopback24', txt)
        if not m or float(m.group(1)) != ms:
            return False, f'{e}-infer: no route with {ms} ms each way ({m.group(1) if m else "none"})'
    return True, 'every EAS\'s infer port is behind its relay, at its distance'


def c_ue_weights(d):
    got = [m.groups() for m in A.grep(UE_OK, A.lines(d, 'warm', 'ue.log'))]
    want = (SMALL, str(tau_of(d)), str(UE_DEADLINE_MS), str(N), HELDOUT)
    if got != [want]:
        return False, f'the UE verified {got or "nothing"}, want one {want}'
    return True, f'the UE verified its small model and the held-out set; tau {want[1]} %, deadline {UE_DEADLINE_MS} ms'


def c_eas_weights(d):
    got = sorted(m.groups() for m in A.grep(EAS_OK, A.lines(d, 'warm', 'eas.log')))
    want = sorted((e, LARGE, e, '9474') for e in A.EAS)
    if got != want:
        return False, f'verified large models: {got}'
    return True, 'all three EASes verified the large model and serve on port 9474'


def c_batches(d):
    """Every batch is whole, follows the policy and the threshold, and its summary
    is what its lines add up to."""
    tau = tau_of(d) / 100
    seen = []
    for act in A.acts_of(d)[1:]:
        new = A.delta(d, A.acts_of(d), act, 'ue.log')
        if A.grep(ABORT, new):
            return False, f'{act}: CASCADE-ABORT'
        ss = samples(d, act)
        if ns(ss) != list(range(N)):
            return False, f'{act}: {len(ss)} sample line(s), want n=0..{N - 1} in order'
        for s in ss:
            at = f'{act} n={s["n"]}'
            if s['truth'] != TRUTH[int(s['n'])]:
                return False, f'{at}: truth={s["truth"]} is not the committed label'
            if act in POLICY and s['policy'] != POLICY[act]:
                return False, f'{at}: policy={s["policy"]}'
            sure = float(s['local'].split('/')[1]) >= tau
            want = {'ue-only': 'policy', 'cascade': 'confident' if sure else None}.get(s['policy'])
            if s.get('reason') in ('policy', 'confident') and s['reason'] != want or want and s.get('reason') != want:
                return False, f'{at}: local={s["local"]} policy={s["policy"]} gave {s.get("reason", s["decision"])}'
            if s['final'] != label(s['remote'] if s.get('result') == 'answered' else s['local']):
                return False, f'{at}: final={s["final"]} is neither side\'s answer'
        sums = [fields(m.group(1)) for m in A.grep(SUMMARY, new)]
        want = {'batch': str(BATCH[act]), 'n': str(N), 'escalated': str(len(escalated(ss))),
                'answered': str(len(answered(ss))),
                'no_answer': str(sum(s.get('result') == 'no-answer' for s in ss)),
                'bad_answer': str(sum(s.get('result') == 'bad-answer' for s in ss)),
                'declined_deadline': str(len(declined(ss))),
                'declined_other': str(sum(s['decision'] == 'keep' and s['reason'] not in
                                          ('policy', 'confident', 'deadline') for s in ss)),
                'correct': str(correct(ss)), 'correct_ue_only': str(correct(ss, 'local'))}
        if sums != [want]:
            return False, f'{act}: the summary is {sums}, its lines add up to {want}'
        seen.append(f'{act} {want["correct"]}/{N}')
    return True, 'every batch whole and its summary recomputed: ' + ', '.join(seen)


def follows(d, act):
    """Each sample that asked got eesd's own selection: the k-th to ask took the
    k-th EES-SEL's first EAS and budget, deregistered, and was classified by that
    EAS alone, for the UE's address. None if so, else why not."""
    acts = A.acts_of(d)
    ss, ees = samples(d, act), A.delta(d, acts, act, 'ees.log')
    asked = [s for s in ss if s['decision'] == 'escalate' or s.get('reason') not in ('policy', 'confident')]
    sel = A.grep(SEL, ees)
    if len(sel) != len(asked):
        return f'{len(sel)} EES-SEL line(s) for {len(asked)} sample(s) that asked'
    if len(A.grep(DEREG, ees)) != len(asked):
        return f'{len(A.grep(DEREG, ees))} EEC deregistration(s) for {len(asked)} selection(s)'
    for s, m in zip(asked, sel):
        src, chosen, budgets, deadline, result = m.groups()
        first = chosen.split(',')[0]
        if (src, deadline, result) != (A.MEASURED, str(EES_DEADLINE_MS), '201'):
            return f'n={s["n"]}: the selection is src={src} deadline={deadline} result={result}'
        if s.get('budget') != fields(budgets.replace(',', ' ')).get(first):
            return f'n={s["n"]}: budget={s.get("budget")}, eesd said {budgets} for {first}'
        if s['decision'] == 'escalate' and s['eas'] != first:
            return f'n={s["n"]} went to {s["eas"]}, eesd selected {first}'
    ran = {}
    for m in A.grep(INFER, A.delta(d, acts, act, 'eas.log')):
        f = fields(m.group(2))
        if f['batch'] != str(BATCH[act]) or f['eas'] != m.group(1) or f['src'] != A.eas_src(d):
            return f'an EAS-INFER line of {m.group(1)} is not this batch, that EAS and the UE: {m.group(2)}'
        ran.setdefault(int(f['n']), []).append((f['eas'], f['label']))
    want = {int(s['n']): [(s['eas'], label(s['remote']))] for s in answered(ss)}
    if ran != want:
        odd = sorted(n for n in set(ran) | set(want) if ran.get(n) != want.get(n))
        return f'EAS-INFER and the answers differ for n={odd[:5]}: {[(ran.get(n), want.get(n)) for n in odd[:2]]}'
    return None


def selected_only(d, act, eas):
    got = {m.group(2).split(',')[0] for m in A.grep(SEL, A.delta(d, A.acts_of(d), act, 'ees.log'))}
    return None if got == {eas} else f'eesd selected {sorted(got) or "nothing"}, want {eas}'


def outcome(d, act, eas):
    """The cascade's result with every unsure sample answered by `eas`."""
    ss = samples(d, act)
    esc, ans, ok = len(escalated(ss)), len(answered(ss)), correct(ss)
    if (esc, ans) != (ESCALATED, ESCALATED):
        return False, f'{esc} escalated, {ans} answered, want {ESCALATED} each'
    why = selected_only(d, act, eas) or follows(d, act)
    if why:
        return False, why
    over = [s['n'] for s in escalated(ss) if int(s['budget']) > int(s['deadline'])]
    if over:
        return False, f'n={over[:5]} escalated above the deadline'
    if (ok, correct(ss, 'local')) != (CORRECT_CASCADE, CORRECT_UE):
        return False, f'{ok} correct ({correct(ss, "local")} for the UE alone), want {CORRECT_CASCADE} ({CORRECT_UE})'
    budgets = sorted({int(s['budget']) for s in escalated(ss)})
    return True, (f'{esc} of {N} samples answered by {eas}, budgets {budgets[0]}..{budgets[-1]} ms; '
                  f'{ok} correct, {CORRECT_UE} for the UE alone')


def c_act_a(d):
    return outcome(d, 'a', 'eas-local')


def c_act_a2(d):
    return outcome(d, 'a2', 'eas-regional')


def c_act_b(d):
    ss = samples(d, 'b')
    dec = declined(ss)
    if escalated(ss) or len(dec) != ESCALATED:
        return False, f'{len(escalated(ss))} escalated, {len(dec)} declined for the deadline, want 0 and {ESCALATED}'
    if ns(dec) != ns(escalated(samples(d, 'a'))):
        return False, 'the declined samples are not the ones act a escalated'
    under = [s['n'] for s in dec if int(s['budget']) <= int(s['deadline'])]
    if under:
        return False, f'n={under[:5]} declined within the deadline'
    why = follows(d, 'b')
    if why:
        return False, why
    if correct(ss) != CORRECT_UE:
        return False, f'{correct(ss)} correct, want the UE\'s own {CORRECT_UE}'
    budgets = sorted({int(s['budget']) for s in dec})
    return True, (f'the {len(dec)} samples of act a declined, budgets {budgets[0]}..{budgets[-1]} ms > '
                  f'{UE_DEADLINE_MS}; {CORRECT_UE} correct, as the UE alone')


def c_margins(d):
    """eesd's budget for its first choice, per batch, against the UE's deadline.
    Below it (above it in act b) by 1 ms or more: at 0 the next millisecond turns
    the act's result over. The deadline was fixed before any budget was known."""
    out, gone = [], []
    for act in A.acts_of(d)[1:]:
        got = []
        for m in A.grep(SEL, A.delta(d, A.acts_of(d), act, 'ees.log')):
            v = fields(m.group(3).replace(',', ' ')).get(m.group(2).split(',')[0])
            if v is not None:
                got.append(int(v))
        if not got:
            out.append(f'{act} none')
            continue
        margin = min(got) - UE_DEADLINE_MS if act == 'b' else UE_DEADLINE_MS - max(got)
        out.append(f'{act} {min(got)}..{max(got)} (margin {margin})')
        if margin <= 0:
            gone.append(act)
    table = f'budgets in ms against the UE\'s {UE_DEADLINE_MS}: ' + ', '.join(out)
    return not gone, (f'no margin left in {", ".join(gone)}; ' if gone else '') + table


def c_baselines(d):
    for act, esc, ok in (('a-ue', 0, CORRECT_UE), ('a-all', N, CORRECT_ALL)):
        ss = samples(d, act)
        got = (len(escalated(ss)), len(answered(ss)), correct(ss))
        if got != (esc, esc, ok):
            return False, f'{act}: escalated, answered, correct = {got}, want {(esc, esc, ok)}'
        why = follows(d, act)
        if why:
            return False, f'{act}: {why}'
    return True, f'ue-only {CORRECT_UE} correct with nothing asked; always-offload {CORRECT_ALL} with all {N} answered'


def ul_bytes(d, act):
    v = [UL.findall(A.read(d, act, f'upf-{w}.prom')) for w in ('before', 'after')]
    return int(v[1][0]) - int(v[0][0]) if all(len(x) == 1 for x in v) else None


def c_ul_bytes(d):
    got = {a: ul_bytes(d, a) for a in ('a-ue', 'a', 'a-all')}
    if None in got.values():
        return False, f'no upf_dataplane_ul_bytes_total around a batch: {got}'
    ue, casc, every = got.values()
    if not ue < casc < every:
        return False, f'uplink bytes ue-only {ue}, cascade {casc}, always-offload {every}: not increasing'
    return True, f'uplink bytes at the UPF: ue-only {ue} < cascade {casc} < always-offload {every}'


def c_switch(d):
    """The policy changed inside batch 4: from the next sample on, none leaves."""
    ue = A.delta(d, A.acts_of(d), 'a-switch', 'ue.log')
    at = [i for i, x in enumerate(ue) if SWITCH.search(x)]
    if len(at) != 1 or SWITCH.search(ue[at[0]]).groups() != ('4', 'always-offload', 'ue-only'):
        return False, f'{len(at)} CASCADE-POLICY line(s), want one, batch=4 always-offload -> ue-only'
    ss = samples(d, 'a-switch')
    pol = [s['policy'] for s in ss]
    k = pol.count('always-offload')
    if not 0 < k < N or pol != ['always-offload'] * k + ['ue-only'] * (N - k):
        return False, f'the policies are not always-offload, then ue-only ({k} of {N})'
    before = len(A.grep(SAMPLE, ue[:at[0]]))
    # A sample already under way when the command came still ends as it began.
    if k - before not in (0, 1):
        return False, f'{k} samples under always-offload, {before} of them before the change'
    if len(answered(ss)) != k:
        return False, f'{len(answered(ss))} answered of the {k} before the change'
    why = follows(d, 'a-switch')
    if why:
        return False, why
    return True, f'n=0..{k - 1} offloaded, n={k}..{N - 1} kept after she-offload policy ue-only'


def c_no_drops(d):
    got = A.grep(DROP, A.lines(d, A.acts_of(d)[-1], 'eas.log'))
    return not got, f'{len(got)} EAS-INFER-DROP line(s)'


# Causes, one per revert arm (cascade-tau0's is in c_ue_weights, which wants tau=0%,
# and in c_batches, which then wants every sample kept as confident).

def c_small_pre(d):
    ue = A.lines(d, 'a', 'ue.log')
    if not A.grep(UE_REFUSED, ue) or A.grep(UE_OK, ue):
        return False, 'the UE did not refuse its small weights'
    if 'cascade refused: small weights' not in A.read(d, 'a', 'cli.txt'):
        return False, f'the batch command was not refused: {A.read(d, "a", "cli.txt").strip()[:120]}'
    if A.grep(SAMPLE, ue) or A.grep(SUMMARY, ue):
        return False, 'a sample was classified all the same'
    return True, 'the UE refused the weights and the batch; it classified nothing'


def c_large_pre(d):
    eas = A.lines(d, 'a', 'eas.log')
    got = sorted(m.group(1) for m in A.grep(EAS_REFUSED, eas))
    if got != sorted(A.EAS) or A.grep(EAS_OK, eas):
        return False, f'refused the large weights: {got}'
    ss = samples(d, 'a')
    silent = sum(s.get('result') == 'no-answer' for s in ss)
    if silent != ESCALATED or A.grep(INFER, eas):
        return False, f'{silent} escalated sample(s) without an answer, want {ESCALATED}'
    if correct(ss) != CORRECT_UE:
        return False, f'{correct(ss)} correct, want the UE\'s own {CORRECT_UE}'
    return True, f'no EAS opened its infer port; {silent} samples got no answer and kept the UE\'s'


def c_static_pre(d):
    why = selected_only(d, 'a2', 'eas-regional')
    if why:
        return False, why
    esc = escalated(samples(d, 'a2'))
    ran = [m.group(1) for m in A.grep(INFER, A.delta(d, A.acts_of(d), 'a2', 'eas.log'))]
    if len(esc) != ESCALATED or {s['eas'] for s in esc} != {'eas-local'} or ran != ['eas-local'] * ESCALATED:
        return False, f'{len(esc)} escalated to {sorted({s["eas"] for s in esc})}, run by {sorted(set(ran))}'
    return True, f'eesd selected eas-regional, the UE sent all {len(esc)} samples to eas-local'


def c_no_gate_pre(d):
    esc = escalated(samples(d, 'b'))
    over = [s for s in esc if int(s['budget']) > int(s['deadline'])]
    if len(over) != ESCALATED or len(esc) != ESCALATED:
        return False, f'{len(over)} of {len(esc)} escalations above the deadline, want {ESCALATED}'
    return True, f'{len(over)} samples escalated with a budget above the deadline'


BASE = [A.c_caps, A.c_relay, c_infer_routes, A.c_acts_ordered, A.c_registrations, A.c_standin, A.c_eas_isolation,
        *A.MEASURES]
RUN = BASE + [c_ue_weights, c_eas_weights, c_no_drops, c_batches, c_margins, c_act_a]
ARMS = {
    'cascade': RUN + [c_baselines, c_ul_bytes, c_switch, c_act_a2, c_act_b, A.c_n3_relay],
    'cascade-tau0': RUN,
    'cascade-small-sha': BASE + [c_eas_weights, c_no_drops, c_small_pre, c_act_a],
    'cascade-large-sha': BASE + [c_ue_weights, c_no_drops, c_batches, c_margins, c_large_pre, c_act_a],
    'cascade-static-eas': RUN + [c_static_pre, c_act_a2],
    'cascade-no-deadline-gate': RUN + [c_no_gate_pre, c_act_b, A.c_n3_relay],
}
REVERT_TARGET = {
    'cascade-tau0': 'c_act_a',
    'cascade-small-sha': 'c_act_a',
    'cascade-large-sha': 'c_act_a',
    'cascade-static-eas': 'c_act_a2',
    'cascade-no-deadline-gate': 'c_act_b',
}


def verdict(arm, d, forced=None):
    results = [(c.__name__,) + ((True, 'forced') if c.__name__ == forced else c(d)) for c in ARMS[arm]]
    return all(ok != (n == REVERT_TARGET.get(arm)) for n, ok, _ in results), results


def main(arm, d):
    if A.meta(d).get('arm') != arm:
        print(f'FAIL the capture is of arm {A.meta(d).get("arm")}, not {arm}')
        return 1
    holds, results = verdict(arm, d)
    for name, ok, why in results:
        tag = ('PASS' if ok else 'FAIL') + (' (revert target: must FAIL)' if name == REVERT_TARGET.get(arm) else '')
        print(f'{tag} {name[2:]}: {why}')
    print(f'VERDICT {arm}: {"HOLDS" if holds else "DOES NOT HOLD"} (delay=relay)')
    return 0 if holds else 1


# ---- self-test ------------------------------------------------------------------
# A run is built from per-sample records, so that a control can change one thing
# and the lines that follow from it still agree. The lines are nextgsim's formats
# (nextgsim-she/src/d443a/{cascade,infer}.rs, nr_she_eas.rs, she_client/cascade.rs).

TS = A.TS


def ue_line(text, level='INFO'):
    return f'{TS} {level} [demo:{A.KEY}] {text}'


def eas_line(eas, text, level='INFO'):
    return f'{TS} [{eas}] {TS} {level} [demo:{A.KEY}] {text}'


def other(lab):
    return str((int(lab) + 1) % 10)


def model():
    """Per sample (truth, local label, local confidence, remote label), with the
    pinned totals: 77 unsure, 172 / 193 / 197 correct."""
    out = []
    for n, t in enumerate(TRUTH):
        unsure = n % 13 in (1, 4, 7, 9, 11) and sum(r[2] < .88 for r in out) < ESCALATED
        k = sum((r[2] < .88) == unsure for r in out)
        wrong_local = k < 24 if unsure else k < 4
        out.append((t, other(t) if wrong_local else t, .5 if unsure else .95,
                    other(t) if unsure and k < 3 else t))
    return out


MODEL = model()


def sample(act, n, eas, budget, kind, policy=None):
    """One sample's record. kind: how it ended."""
    t, loc, conf, rem = MODEL[n]
    return {'act': act, 'n': n, 'policy': policy or POLICY[act], 'truth': t, 'local': loc, 'conf': conf,
            'remote': rem, 'eas': eas, 'sel': eas, 'budget': budget, 'sel_budget': budget, 'kind': kind,
            'final': rem if kind == 'answered' else loc, 'by': [eas], 'by_label': rem}


def records(arm):
    out = {}
    for act in ACTS[arm][1:]:
        eas, budget = {'a2': ('eas-regional', 14), 'b': ('eas-local', 32)}.get(act, ('eas-local', 12))
        rs = []
        for n in range(N):
            policy = POLICY.get(act) or ('always-offload' if n < 40 else 'ue-only')
            unsure = MODEL[n][2] < tau_of_arm(arm)
            if policy == 'ue-only':
                kind = 'policy'
            elif policy == 'cascade' and not unsure:
                kind = 'confident'
            elif arm == 'cascade-large-sha':
                kind = 'no-answer'
            elif act == 'b' and arm != 'cascade-no-deadline-gate':
                kind = 'deadline'
            else:
                kind = 'answered'
            r = sample(act, n, eas, budget, kind, policy)
            if act == 'a2' and arm == 'cascade-static-eas' and kind == 'answered':
                r.update(eas='eas-local', by=['eas-local'])
            rs.append(r)
        out[act] = rs
    return {} if arm == 'cascade-small-sha' else out


def tau_of_arm(arm):
    return 0 if arm == 'cascade-tau0' else .88


def render_sample(r):
    k = r['kind']
    if k in ('policy', 'confident'):
        mid = f'decision=keep reason={k}'
    elif k == 'deadline':
        mid = f'decision=keep reason=deadline budget={r["budget"]} deadline=25'
    else:
        mid = f'decision=escalate eas={r["eas"]} budget={r["budget"]} deadline=25 result={k} ' + (
            f'rtt=9 remote={r["remote"]}/0.990000' if k == 'answered' else 'why=no_answer_in_1s')
    return ue_line(f'CASCADE batch={BATCH[r["act"]]} n={r["n"]} policy={r["policy"]} truth={r["truth"]} '
                   f'local={r["local"]}/{r["conf"]:.6f} {mid} final={r["final"]}')


def render_summary(act, rs):
    c = lambda *k: sum(r['kind'] in k for r in rs)  # noqa: E731
    right = lambda key: sum(r[key] == TRUTH[r['n']] for r in rs)  # noqa: E731
    return ue_line(f'CASCADE-SUMMARY batch={BATCH[act]} n={len(rs)} escalated={c("answered", "no-answer")} '
                   f'answered={c("answered")} no_answer={c("no-answer")} bad_answer=0 '
                   f'declined_deadline={c("deadline")} declined_other=0 correct={right("final")} '
                   f'correct_ue_only={right("local")}')


def sel_line(eas, budget):
    ids, budgets = f'{eas},eas-cloud', f'{eas}={budget},eas-cloud=46'
    if eas == 'eas-cloud':
        ids, budgets = eas, f'{eas}={budget}'
    return (f'{TS} INFO [demo:{A.KEY}] EES-SEL ac=ac-d443a src={A.MEASURED} selected=[{ids}] '
            f'budget=[{budgets}] deadline=60 n3_rt=6 result=201')


def fixture(arm, recs=None):
    """The capture of a run of `arm` with these per-sample records."""
    recs = records(arm) if recs is None else recs
    warm = A.fixture('main')['warm']
    cur = {c: list(warm[c]) for c in A.COMPONENTS}
    small_ok, large_ok = arm != 'cascade-small-sha', arm != 'cascade-large-sha'
    cur['ue.log'].append(
        ue_line(f'cascade weights verified id=small k=3 sha256={SMALL} tau={round(tau_of_arm(arm) * 100)}% deadline=25 ms; '
                f'held-out first_seq=4398046511104 n=200 sha256={HELDOUT}') if small_ok else
        ue_line(f'cascade refused: small weights: sha256 {SMALL}, expected "{LARGE}"; fallback=none', 'ERROR'))
    for e in A.EAS:
        cur['eas.log'].append(
            eas_line(e, f'cascade weights verified id=large k=64 sha256={LARGE}; EAS {e} serves inference on 127.0.0.1:9474')
            if large_ok else
            eas_line(e, f'cascade weights refused: id=large sha256 {LARGE}, expected "{SMALL}"; no infer listener', 'ERROR'))
    fx, ul = {}, 1000

    def snap(act, **files):
        fx[act] = {c: list(v) for c, v in cur.items()}
        fx[act].update({'smf.prom': [A.metric(2)], 'ue-pod.txt': ['ue-6fcb95496b-new01'], **files})
    snap('warm')
    for act in ACTS[arm][1:]:
        rs, before = recs.get(act, []), ul
        for i, r in enumerate(rs):
            if act == 'a-switch' and r['policy'] == 'ue-only' and rs[i - 1]['policy'] != 'ue-only':
                cur['ue.log'].append(ue_line('CASCADE-POLICY batch=4 from=always-offload to=ue-only'))
            if r['kind'] not in ('policy', 'confident'):
                cur['ees.log'] += [
                    sel_line(r['sel'], r['sel_budget']),
                    f'{TS} [INFO  nextgcore_eesd] EEC Deregister: r-{r["n"]}']
                ul += 2000
            if r['kind'] == 'answered':
                cur['eas.log'] += [eas_line(e, f'EAS-INFER batch={BATCH[act]} n={r["n"]} src=127.45.0.2 eas={e} '
                                            f'label={r["by_label"]} conf=0.990000 infer_us=9') for e in r['by']]
            cur['ue.log'].append(render_sample(r))
        if rs:
            cur['ue.log'].append(render_summary(act, rs))
        snap(act, **{'upf-before.prom': [f'upf_dataplane_ul_bytes_total {before}\n'],
                     'upf-after.prom': [f'upf_dataplane_ul_bytes_total {ul}\n'],
                     'cli.txt': [f'cascade batch={BATCH[act]} started' if small_ok else
                                 'ERROR: cascade refused: small weights: sha256']})
    fx['_meta'] = f'arm={arm}\nmode=measured-budget\nrt_baseline=6\nue_pod_record=1\n'
    legs = ''.join(f'{TS}  INFO relay route name={e}-infer proto=udp listen=x target=y delay_ms={ms} jitter_ms=0 '
                   f'src_map=loopback24 (delay emulated in userspace relay)\n' for e, ms in A.RELAY_MS.items())
    fx['_files'] = {'eas-keys.txt': A.EAS_KEYS_OK, 'relays.txt': A.relays_txt() + legs}
    return fx


def changed(arm, act, n, **kw):
    """The fixture with sample `n` (one, or several) of `act` recorded otherwise."""
    recs = copy.deepcopy(records(arm))
    for i in n if hasattr(n, '__iter__') else [n]:
        recs[act][i].update(kw)
    return fixture(arm, recs)


def negatives(arm):
    fx = fixture(arm)
    edit, only, drop, sub, append = A.edit, A.edit_only, A.drop, A.sub, A.append
    files = lambda **kw: A.with_files(fx, **kw)  # noqa: E731
    # Samples the UE is unsure of; one of them that the EAS puts right; one it is
    # sure of and gets wrong; one it is sure of and gets right.
    unsure = [n for n in range(N) if MODEL[n][2] < .88]
    fixed = next(n for n in unsure if MODEL[n][1] != TRUTH[n] and MODEL[n][3] == TRUTH[n])
    sure = next(n for n in range(N) if n not in unsure and MODEL[n][1] != TRUTH[n])
    right = next(n for n in range(N) if n not in unsure and MODEL[n][1] == TRUTH[n])
    relays = fx['_files']['relays.txt']
    n = A.common_negatives(fx)
    n['c_relay'] = [files(**{'relays.txt': t}) for t in (
        relays.replace('netem=relay', 'netem=relay-failed eas-local'), relays.replace('exited=', 'exited=eas-cloud'),
        re.sub(r'(name=eas-local-job .*delay_ms=)2 ', r'\g<1>4 ', relays))]
    n['c_infer_routes'] = [files(**{'relays.txt': t}) for t in (
        re.sub(r'.*name=eas-regional-infer .*\n', '', relays),
        re.sub(r'(name=eas-local-infer .*delay_ms=)2 ', r'\g<1>0 ', relays),
        re.sub(r'(name=eas-cloud-infer .*src_map=)loopback24', r'\1off', relays))]
    n['c_acts_ordered'] = [only(fx, 'warm', 'nrf-standin.log', lambda ls: ls + ls),
                           only(fx, 'a', 'ue-pod.txt', lambda ls: ['ue-6fcb95496b-new02'])]
    n['c_registrations'] = [edit(fx, 'warm', 'eas.log', drop(r'EAS-REG eas=eas-cloud'))]
    n['c_standin'] = [edit(fx, 'warm', 'nrf-standin.log', sub(r'PUT -> 201', 'PUT -> 401'))]
    n['c_n6_provisioned'] = [edit(fx, 'warm', 'smf.log', drop(r'accepted N6'))]
    n['c_n6_measured'] = [only(fx, 'warm', 'smf.prom', lambda ls: [ls[0].replace('10.60.0.13', '10.60.0.99')])]
    n['c_assoc_order'] = [edit(fx, 'warm', 'smf.log', lambda ls: ls[::-1]),
                          edit(fx, 'warm', 'smf.log', drop(r'SRR 1'))]
    n['c_qos_mon'] = [edit(fx, 'warm', 'ees.log', drop(r'Nsmf_EventExposure_Subscribe')),
                      edit(fx, 'warm', 'ees.log', sub(r',10\.60\.0\.13=20ms', ''))]
    n['c_ue_weights'] = [edit(fx, 'warm', 'ue.log', f) for f in (
        drop(r'cascade weights'), sub(SMALL, LARGE), sub(r'tau=\d+%', 'tau=50%'), sub(r'deadline=25 ms;', 'deadline=99 ms;'),
        sub(HELDOUT, SMALL))]
    n['c_eas_weights'] = [edit(fx, 'warm', 'eas.log', f) for f in (
        drop(r'\[eas-cloud\].*weights'), sub(LARGE, SMALL), sub(r'127\.0\.0\.1:9474', '127.0.0.1:9471'))]
    n['c_no_drops'] = [edit(fx, 'a', 'eas.log', append(
        eas_line('eas-local', 'EAS-INFER-DROP eas=eas-local reason=rate total=1', 'WARN')))]
    if arm != 'cascade-small-sha':
        ue = lambda f: edit(fx, 'a', 'ue.log', f)  # noqa: E731
        n['c_batches'] = [
            ue(sub(r'(SUMMARY.*) correct=\d+', r'\1 correct=200')), ue(drop(r'CASCADE-SUMMARY')),
            ue(append(ue_line('CASCADE-ABORT batch=1 eec-client: x', 'ERROR'))),
            ue(sub(rf'( n={sure} .*) truth=\d', rf'\1 truth={other(TRUTH[sure])}')),
            ue(sub(rf' n={sure} policy=cascade', f' n={sure} policy=other')),
            # Wrong either way, but not what the UE answered.
            changed(arm, 'a', sure, final=other(MODEL[sure][1])),
            # Two samples in the wrong order, both kept by the UE.
            ue(lambda ls: swapped(ls, f' n={sure} ', f' n={right} ')),
        ]
        if arm != 'cascade-tau0':   # kept as confident below the threshold
            n['c_batches'].append(ue(sub(rf'( n={sure} .*local=\d)/0\.95', r'\1/0.50')))
        # At the deadline the UE still escalates, so no other check says it.
        n['c_margins'] = [changed(arm, act, unsure[0], budget=25, sel_budget=25)
                          for act in ACTS[arm][1:] if act != 'b' and records(arm)[act][unsure[0]]['kind'] == 'answered']
        if arm == 'cascade-tau0':   # it asks for nothing, unless eesd logged it
            n['c_margins'] = [edit(fx, 'a', 'ees.log', append(sel_line('eas-local', 25)))]
        if arm == 'cascade-large-sha':
            n['c_margins'] = [changed(arm, 'a', unsure[0], budget=25, sel_budget=25)]
    n['c_act_a'] = [] if REVERT_TARGET.get(arm) == 'c_act_a' else act_controls(arm, 'a', fixed, sure, unsure)
    n['c_act_a2'] = [] if arm != 'cascade' else act_controls(arm, 'a2', fixed, sure, unsure) + [
        # The static-eas revert itself.
        changed(arm, 'a2', unsure, eas='eas-local', by=['eas-local'])]
    if arm == 'cascade':
        ees = lambda act, f: edit(fx, act, 'ees.log', f)  # noqa: E731
        n['c_act_b'] = [
            # The no-deadline-gate revert itself; one sample let through; one budget
            # within the deadline; other samples; a selection eesd did not make.
            no_gate(arm, unsure),
            no_gate(arm, unsure[:1]),
            no_margin(changed(arm, 'b', unsure[0], budget=25, sel_budget=25)),
            changed(arm, 'b', unsure[0], budget=33),
            ees('b', A.drop_nth(r'EES-SEL')), ees('b', A.drop_nth(r'EEC Deregister')),
            edit(fx, 'b', 'eas.log', append(eas_line('eas-local', f'EAS-INFER batch=6 n={unsure[0]} src=127.45.0.2 '
                                                     'eas=eas-local label=1 conf=0.9 infer_us=9'))),
        ]
        n['c_baselines'] = [
            ees('a-ue', append(f'{TS} INFO [demo:{A.KEY}] EES-SEL ac=ac-d443a src={A.MEASURED} selected=[eas-local] '
                               'budget=[eas-local=12] deadline=60 n3_rt=6 result=201')),
            changed(arm, 'a-all', sure, kind='no-answer', final=MODEL[sure][1]),
            changed(arm, 'a-all', unsure[-1], remote=other(TRUTH[unsure[-1]]), by_label=other(TRUTH[unsure[-1]]),
                    final=other(TRUTH[unsure[-1]])),
            changed(arm, 'a-all', sure, by=['eas-cloud']),
        ]
        prom = lambda act, w, v: only(fx, act, f'upf-{w}.prom',  # noqa: E731
                                      lambda ls: [f'upf_dataplane_ul_bytes_total {v}\n'] if v else [''])
        n['c_ul_bytes'] = [prom('a', 'after', 99999999), prom('a-ue', 'after', 99999999), prom('a-all', 'before', None)]
        n['c_switch'] = [
            edit(fx, 'a-switch', 'ue.log', drop(r'CASCADE-POLICY')),
            edit(fx, 'a-switch', 'ue.log', sub(r'(CASCADE-POLICY batch=4 from=always-offload to=)ue-only', r'\1cascade')),
            # The change took effect samples later than it was made.
            edit(fx, 'a-switch', 'ue.log', lambda ls: [ls[40]] + ls[:40] + ls[41:]),
            changed(arm, 'a-switch', 3, kind='no-answer', final=MODEL[3][1]),
            changed(arm, 'a-switch', 3, by=['eas-cloud']),
        ]
    if arm == 'cascade-small-sha':
        n['c_small_pre'] = [
            edit(fx, 'warm', 'ue.log', drop(r'cascade refused')),
            only(fx, 'a', 'cli.txt', lambda ls: ['ERROR: no such command']),
            edit(fx, 'a', 'ue.log', append(render_sample(sample('a', 0, 'eas-local', 12, 'confident'))))]
    if arm == 'cascade-large-sha':
        n['c_large_pre'] = [
            edit(fx, 'warm', 'eas.log', drop(r'\[eas-cloud\].*refused')),
            no_margin(changed(arm, 'a', unsure[0], kind='deadline', budget=26, sel_budget=26)),
            changed(arm, 'a', right, local=other(TRUTH[right]), final=other(TRUTH[right]))]
    if arm == 'cascade-static-eas':
        # The fault not there: the samples followed eesd, or eesd never moved.
        n['c_static_pre'] = [changed(arm, 'a2', unsure[0], eas='eas-regional', by=['eas-regional'])]
    if arm == 'cascade-no-deadline-gate':
        n['c_no_gate_pre'] = [no_margin(changed(arm, 'b', unsure[0], budget=25, sel_budget=25))]
    names = {c.__name__ for c in ARMS[arm]}
    return {k: v for k, v in n.items() if k in names}


def no_margin(fx):
    """A control whose budget is also past the deadline: c_margins fails with it."""
    return {**fx, '_linked': {'c_margins'}}


def swapped(ls, a, b):
    i, j = (next(k for k, x in enumerate(ls) if 'CASCADE batch' in x and w in x) for w in (a, b))
    out = list(ls)
    out[i], out[j] = ls[j], ls[i]
    return out


def no_gate(arm, which):
    """Act b with these samples escalated whatever the budget."""
    recs = copy.deepcopy(records(arm))
    for i in which:
        recs['b'][i].update(kind='answered', final=recs['b'][i]['remote'])
    return fixture(arm, recs)


def act_controls(arm, act, fixed, sure, unsure):
    """What must fail act a (or a2): one per condition of outcome() and follows()."""
    fx = fixture(arm)
    ees = lambda f: A.edit(fx, act, 'ees.log', f)  # noqa: E731
    eas = lambda f: A.edit(fx, act, 'eas.log', f)  # noqa: E731
    here = records(arm)[act][unsure[0]]['eas']
    wrong = other(TRUTH[fixed])
    return [
        changed(arm, act, fixed, kind='no-answer', final=MODEL[fixed][1]),        # an answer missing
        changed(arm, act, fixed, remote=wrong, by_label=wrong, final=wrong),      # one wrong answer more
        changed(arm, act, unsure, eas='eas-cloud', sel='eas-cloud', by=['eas-cloud']),   # eesd chose another EAS
        no_margin(changed(arm, act, unsure[0], budget=26, sel_budget=26)),        # above the UE's deadline
        changed(arm, act, unsure[0], budget=13),                                  # not eesd's budget
        changed(arm, act, unsure[0], by=[]),                                      # an answer no EAS gave
        changed(arm, act, unsure[0], by=[here, 'eas-cloud']),                     # two EASes ran it
        changed(arm, act, unsure[0], by_label=other(MODEL[unsure[0]][3])),        # another label at the EAS
        ees(A.drop_nth(r'EES-SEL')), ees(A.drop_nth(r'EEC Deregister')),
        ees(A.nth(r'src=upf-n3\+upf-n6', 'src=static-fallback', 4)),
        ees(A.nth(r'deadline=60', 'deadline=15', 4)),
        eas(A.nth(r'(EAS-INFER .*)src=127\.45\.0\.2', r'\1src=127.0.0.1', 4)),
        eas(A.nth(r'EAS-INFER batch=\d', 'EAS-INFER batch=9', 4)),
    ]


def self_test():
    A.DELAY = 'relay'
    fails, count = [], 0
    for arm in ARMS:
        target = REVERT_TARGET.get(arm)
        with tempfile.TemporaryDirectory() as d:
            A.write(fixture(arm), d)
            holds, results = verdict(arm, d)
            if not holds:
                fails.append(f'{arm}: the complete fixture does not hold: '
                             f'{[r for r in results if r[1] == (r[0] == target)]}')
        negs = negatives(arm)
        for c in ARMS[arm]:
            name = c.__name__
            if name == target:
                with tempfile.TemporaryDirectory() as d:
                    A.write(fixture('cascade'), d)
                    if not c(d)[0]:
                        fails.append(f'{arm}: its target {name} fails on the cascade arm\'s fixture')
                continue
            if not negs.get(name):
                fails.append(f'{arm}: {name} has no negative control')
            for i, neg in enumerate(negs.get(name, [])):
                count += 1
                neg = dict(neg)
                linked = neg.pop('_linked', set())
                with tempfile.TemporaryDirectory() as d:
                    A.write(neg, d)
                    if c(d)[0]:
                        fails.append(f'{arm}: {name} does not react to its negative control #{i}')
                    others = {n for n, ok, _ in verdict(arm, d)[1] if ok == (n == target) and n != name}
                    if others != linked:
                        fails.append(f'{arm}: {name}\'s control #{i} also changes {sorted(others)}, want {sorted(linked)}')
    for f in fails:
        print('not ok -', f)
    print(f'ok - {len(ARMS)} cascade arms, {count} negative controls' if not fails else f'{len(fails)} failure(s)')
    return 1 if fails else 0


if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        sys.exit(self_test())
    if len(sys.argv) != 3 or sys.argv[1] not in ARMS:
        sys.exit(f'usage: cascade.py {{{"|".join(ARMS)}}} DIR | --self-test')
    sys.exit(main(sys.argv[1], sys.argv[2]))
