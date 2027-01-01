"""The core and the UEs for the self-test of verify-sms, behind a stub kubectl. The state is in
$STUB/core.json. $FAULT has the deviations; test-scenario.sh lists which cases each one fails.

  core.py subscriber MONGOSH-TEXT | scale DEPLOYMENT N | restart | cli UE COMMAND | release
          | route add|del | user-data | metrics | udm | address UE

The log of each NF and UE is in $STUB/NAME.log, for the stub: it is asked very often.
"""
import json
import os
import re
import sys

sys.dont_write_bytecode = True
import sms  # noqa: E402

STUB = os.environ['STUB']
PATH = f'{STUB}/core.json'


def fault(name):
    return name in os.environ.get('FAULT', '').split()


def new_ue():
    return {'registered': False, 'idle': False, 'mute': False, 'allowed': False, 'sent': [], 'received': [], 'incomplete': []}


def load():
    try:
        return json.load(open(PATH))
    except FileNotFoundError:
        return {'smsf': True, 'records': {}, 'ues': {u: new_ue() for u in ('ue-a', 'ue-b', 'ue-c')},
                'waiting': [], 'asked': 0, 'known': [], 'moved': False,
                'failed': 0, 'orders': {'POST': 0, 'DELETE': 0}}


C = load()


def log(nf, line):
    with open(f'{STUB}/{nf}.log', 'a') as f:
        f.write(line + '\n')


def new_pod(name):
    open(f'{STUB}/{name}.log', 'w').close()


def config(ue):
    text = open(f'{STUB}/{ue}.yaml').read()
    return re.search(r'99970000000021\d', text).group(), 'sms: {enabled: true' in text


def record(ue):
    return C['records'][config(ue)[0]]


def knows(ue, is_active):
    if C['smsf']:
        C['known'] = [k for k in C['known'] if k != ue] + [ue] * is_active


def subscription(imsi, has):
    C['records'][imsi]['sms'] = has
    for ue, u in C['ues'].items():
        if u['registered'] and config(ue) == (imsi, True):
            if not has:
                u['allowed'] = fault('keeps-sms')
            elif not fault('not-told'):
                u['allowed'] = True
            if has or not fault('keeps-context'):
                knows(ue, u['allowed'])


def register(ue):
    u = C['ues'][ue]
    has, asks = record(ue)['sms'], config(ue)[1]
    u.update(registered=True, idle=False, allowed=False, late=2)
    if fault('no-sms-no-service') and asks and not C['smsf']:
        u['registered'] = False
        return
    if asks or fault('asks-for-all'):
        C['asked'] += C['smsf']
        u['allowed'] = asks and (has or fault('allows-all')) and (C['smsf'] or fault('no-smsf-seen'))
    knows(ue, u['allowed'])
    if u['allowed'] and not fault('no-new-attempt'):
        waiting, C['waiting'] = C['waiting'], []
        for m in waiting:
            deliver(m) if m['to'] == ue else C['waiting'].append(m)


def deliver(m):
    to = C['ues'][m['to']]
    if to['idle'] and not fault('not-paged'):
        for _ in range(2 if fault('pages-twice') else 1):
            log('amf', 'Paging sent to 1 gNB(s)')
    to['idle'] = False
    text = m['text']
    if fault('cuts-characters'):
        text = re.sub('[\U00010000-\U0010ffff]', '\ufffd', text)
    if fault('latin-only'):
        text = ''.join(c if ord(c) < 128 else '?' for c in text)
    if fault('loses-a-part') and m['parts'] > 1:
        to['incomplete'].append({'from': '+' + m['from'], 'parts': m['parts'], 'missing': [2]})
        return
    got = {'id': 1, 'from': '+' + m['from'], 'text': text, 'time': 't', 'parts': m['parts'], 'times': 1}
    if fault('other-number'):
        got['from'] = m['service']
    if fault('repeats'):
        got['times'] = 2
    to['received'] += [got] * (2 if fault('two-copies') else 1)
    for s in C['ues'][m['by']]['sent']:
        if s['id'] == m['id'] and s['report']:
            s['report'] = {'no-report': 'waiting', 'report-failed': 'failed 46'}.get(
                next((f for f in ('no-report', 'report-failed') if fault(f)), ''), 'delivered')


def send(ue, command):
    to, options, text = re.fullmatch(r'sms-send --to \+(\d+) (.*?)--text (.*)', command, re.S).groups()
    u = C['ues'][ue]
    if not u['allowed'] and '--force' not in options:
        print('SMS is not allowed')
        sys.exit(1)
    u['idle'] = False
    codes = sms.septets(text)
    size = len(codes) if codes else len(text.encode('utf-16-be')) // 2
    one, part = (160, 153) if codes else (70, 67)
    parts = 1 if size <= one else -(-size // part)
    m = {'id': len(u['sent']) + 1, 'to': to, 'text': text, 'parts': parts, 'state': 'accepted',
         'reason': None, 'report': 'waiting' if '--report' in options else None}
    u['sent'].append(m)
    print(json.dumps({'id': m['id'], 'parts': parts}))
    for name, nf, line in (
            ('text-in-log', 'smsf', text), ('ucs2-in-log', 'amf', text.encode('utf-16-be').hex()),
            ('bytes-in-log', 'ue-b', str(list(text.encode()))),
            ('packed-in-log', 'gnb', next(iter(list(sms.packed(text))[3:4]), b'').hex(' ')),
            ('number-in-log', 'udm', f'msisdn-{to}'), ('address-in-log', 'smsf', sms.swapped(to).hex())):
        if fault(name):
            log(nf, f'got {line}')

    def fails(reason):
        m.update(state='failed', reason=reason)
    if not u['allowed'] or not C['smsf'] or C['moved'] and fault('old-address'):
        return fails('5gmm-cause 97' if fault('other-cause') else '5gmm-cause 90')
    knows(ue, True)
    receiver = next((i for i, r in C['records'].items() if r['number'] == to), None)
    if receiver is None or not C['records'][receiver]['sms']:
        if fault('takes-all'):
            C['waiting'].append({'to': 'nobody'})
            return None
        return fails('rp-cause 1' if receiver is None else 'rp-cause 21')
    b = next(x for x in C['ues'] if os.path.exists(f'{STUB}/{x}.yaml') and config(x)[0] == receiver)
    message = {'to': b, 'by': ue, 'id': m['id'], 'from': record(ue)['number'], 'text': text,
               'parts': parts, 'service': '15550100000'}
    if C['ues'][b]['mute']:
        C['waiting'].append(message)
        C['failed'] += 20 if fault('pages-on') else 3
        C['orders']['POST'] += not fault('no-order')
        return None
    if b in C['known'] and C['ues'][b]['registered']:
        return deliver(message)
    if fault('needs-the-receiver'):
        return fails('rp-cause 27')
    C['waiting'].append(message)
    return None


def cli(ue, command):
    u = C['ues'][ue]
    if command == 'status':
        print(f'rm-state: "RM-{"" if u["registered"] else "DE"}REGISTERED"')
        print(f'cm-state: "CM-{"IDLE" if u["idle"] or not u["registered"] else "CONNECTED"}"')
        if config(ue)[1] or fault('asks-for-all'):
            # It follows the state RM-REGISTERED a moment later.
            u['late'] = max(u.get('late', 0) - 1, 0)
            print(f'sms: {"allowed" if u["allowed"] and not u["late"] else "not allowed"}')
    elif command == 'sms-list':
        print(json.dumps({'allowed': u['allowed'], 'sent': u['sent'], 'received': u['received'],
                          'incomplete': u['incomplete'], 'omitted': 0}))
    elif command.startswith('sms-send'):
        send(ue, command)
    elif command == 'deregister disable-5g':
        u['registered'] = u['allowed'] = False
        knows(ue, False)
    elif command == 'enable-5gs':
        print('Enabling 5GS services')
        register(ue)
    else:
        sys.exit(f'not known: {command}')


def user_data(ue):
    u = C['ues'][ue]
    if u['mute'] or fault('no-user-data'):
        return print('3 packets transmitted, 0 received')
    u['idle'] = False
    print('3 packets transmitted, 3 received')
    if fault('registers-again'):
        register(ue)
    if C['orders']['POST'] > C['orders']['DELETE'] and not fault('not-reported'):
        waiting, C['waiting'] = C['waiting'], []
        for m in waiting:
            deliver(m) if m['to'] == ue else C['waiting'].append(m)
        C['orders']['DELETE'] += not fault('order-stays')
    return None


def new_smsf():
    C['asked'] = C['failed'] = 0
    new_pod('smsf')
    if fault('forgets-messages'):
        C['waiting'] = []


def scale(name, n):
    if name == 'smsf':
        if n and not C['smsf']:
            new_smsf()
            C['moved'] = True
            if fault('emptydir'):
                C['waiting'], C['known'] = [], []
        C['smsf'] = bool(n)
        for u in C['ues'].values():
            u['allowed'] = u['allowed'] and not (n == 0 and fault('takes-sms-away'))
    elif name in C['ues']:
        C['ues'][name] = new_ue()
        if n:
            new_pod(name)
            if not fault('never-registers'):
                register(name)


def main(mode, *args):
    if mode == 'subscriber' and 'updateOne' in args[0]:
        subscription(re.search(r"imsi: '(\d+)'", args[0]).group(1), '$set: {sms: {mo: true, mt: true}}' in args[0])
        print('changed 1')
    elif mode == 'subscriber':
        imsi = re.search(r"s\.imsi = '(\d+)'", args[0]).group(1)
        C['records'][imsi] = {'number': re.search(r"s\.msisdn = \['(\d+)'\]", args[0]).group(1),
                              'sms': 's.sms = {mo: true, mt: true}' in args[0]}
        print(f'seeded {imsi}')
    elif mode == 'scale':
        scale(args[0], int(args[1]))
    elif mode == 'restart':
        new_smsf()
    elif mode == 'cli':
        cli(*args)
    elif mode == 'release':
        for u in C['ues'].values():
            u['idle'] = u['registered'] and not fault('stays-connected')
    elif mode == 'route':
        C['ues']['ue-b']['mute'] = args[0] == 'add'
    elif mode == 'user-data':
        user_data('ue-b')
    elif mode == 'udm':
        for method, n in C['orders'].items():
            print(f'nextgcore_sbi_request_total{{service="nudm-ee",operation="{method} {{id}}/ee-subscriptions",status="200"}} {n}')
    elif mode == 'metrics':
        if C['smsf']:
            print(f'smsf_deliveries_total{{result="failed"}} {C["failed"]}')
            if C['asked']:
                print(f'smsf_activations_total{{result="ok"}} {C["asked"]}')
            print(f'smsf_ue_contexts {len(C["known"])}\nnextgcore_nrf_registered 1')
            if not fault('no-metric'):
                print(f'smsf_messages_waiting {len(C["waiting"])}')
    elif mode == 'address':
        if C['ues'][args[0]]['registered']:
            print('3: uesimtun0    inet 10.45.0.7/16 scope global uesimtun0')
    json.dump(C, open(PATH, 'w'))


if __name__ == '__main__':
    main(*sys.argv[1:])
