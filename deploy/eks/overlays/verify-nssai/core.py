"""The core and the UE of test-scenario.sh: what they say about the slices, with the configurations that
scenario.sh wrote. The state is in $STUB.

  core.py start    ue-nssai starts, or has 5GS enabled again: it registers
  core.py moves    ue-nssai is on another cell: it updates its registration
  core.py counts N the UEs of the quota N of the NSACF
  core.py subscriber JAVASCRIPT
                   the subscriber gets its slices

$FAULT is one deviation, by its name below."""
import glob
import json
import os
import re
import subprocess
import sys
import time
from urllib.parse import unquote_plus, urlencode

import yaml

STUB, FILES, FAULT = os.environ['STUB'], os.environ['FILES'], os.environ.get('FAULT', '')
HERE = os.path.dirname(os.path.abspath(__file__))
INITIAL, UPDATE = 1, 2


def fault(name):
    return name == FAULT


def config(name):
    path = f'{STUB}/{name}.yaml'
    return yaml.safe_load(open(path if os.path.exists(path) else f'{FILES}/{name}.yaml'))


def plmn_of(d):
    return f"{int(d['mcc']):03}-{int(d['mnc']):02}"


# --- the messages --------------------------------------------------------------------------------
def ie(ident, value):
    n = len(value)
    size = bytes([n]) if n < 128 else (0x8000 | n).to_bytes(2, 'big')
    return ident.to_bytes(2, 'big') + b'\0' + size + value


def n2(way, code, nas):
    body = b'\0\0\1' + ie(38, bytes([len(nas)]) + nas)
    pdu = bytes([0, code, 0]) + (0x8000 | len(body)).to_bytes(2, 'big') + body
    if code == 14 and fault('not-split'):
        return f'{way} 10.0.0.2:38412 10.0.0.1:38412 octets=256 dscp=0 unread=120'
    return f'{way} 10.0.0.2:38412 10.0.0.1:38412 octets=136 dscp=0 ngap=initiating/{code} hex={pdu.hex()}'


def protected(message):
    return b'\x7e\x02\1\2\3\4\0' + message


def nssai(iei, slices):
    if not slices:
        return b''
    value = b''.join(bytes([1, s]) if home is None else bytes([2, s, home]) for s, home in slices)
    return bytes([iei, len(value)]) + value


def said(nf, line):
    """In the capture at this NF, and read there when this returns."""
    path = f"{STUB}/capture-{nf}-{open(f'{STUB}/{nf}.pod').read().strip()}"
    with open(path, 'a') as f:
        f.write(line + '\n')
    facts = subprocess.run([sys.executable, HERE + '/slices.py'], input=line + '\n', stdout=subprocess.PIPE,
                           universal_newlines=True, check=True).stdout.count('\n')
    with open(STUB + '/facts', 'a') as f:
        f.write('.' * facts)
    wanted, end = os.path.getsize(STUB + '/facts'), time.time() + 60
    while time.time() < end:
        read = sum(not s.startswith('tapping') for w in glob.glob(os.environ['OUT'] + '/scenario/*.wire') for s in open(w))
        if read >= wanted:
            return
        time.sleep(0.02)
    raise SystemExit(f'nobody has read: {line}')


# --- the AMF, with the NSSF ----------------------------------------------------------------------
def select(state, kind, home_plmn, requested, by_default):
    """The slices of the UE here: allowed, configured, rejected, each S-NSSAI with that at home."""
    here = plmn_of(config('gnb')['plmn'])
    roams = home_plmn != here
    served = next([s['sst'] for s in p['s_nssai']] for p in config('amf')['amf']['plmn_support']
                  if plmn_of(p['plmn_id']) == here)
    subscribed = json.load(open(STUB + '/subscribed'))
    names = [s for s, _ in requested]
    if kind == UPDATE and not by_default and state.get('names') == names and not fault('asks-again'):
        return state['allowed'], [], []
    mapping = {m['serving']['sst']: m['home']['sst'] for m in config('nssf')['nssf'].get('nssai_mapping', [])
               if plmn_of(m['home_plmn']) == home_plmn} if roams else {}

    def at_home(s):
        return mapping.get(s, s)
    allowed = [s for s in names if s in served and at_home(s) in subscribed]
    rejected = [s for s in names if s not in allowed]
    # What the AMF did before #4041: it asked only when it did not know a slice itself.
    knows = fault('knows-itself') and all(s in subscribed and s in served for s in names)
    if knows:
        allowed, mapping = names, {}
    if rejected or (roams and not knows) or (not roams and fault('asks-at-home')):
        info = {'subscribedNssai': [{'subscribedSnssai': {'sst': s}} for s in subscribed],
                'requestedNssai': [{'sst': s} for s in names]}
        if by_default and not fault('nssf-not-told'):
            info['defaultConfiguredSnssaiInd'] = True
        query = {'nf-type': 'AMF', 'slice-info-request-for-registration': json.dumps(info)}
        if roams and not fault('no-home-plmn'):
            mcc, mnc = home_plmn.split('-')
            query['home-plmn-id'] = json.dumps({'mcc': mcc, 'mnc': mnc})
        said('nssf', 'select ' + unquote_plus(urlencode(query)))
    configured = []
    if (by_default and not fault('not-configured')) or fault('always-configured'):
        taken = [h for s, h in mapping.items() if s in served and h in subscribed]
        configured = [s for s in served if at_home(s) in subscribed and (s in mapping or s not in taken)] if roams \
            else subscribed

    def named(slices):
        return [(s, None if not roams or knows or fault('no-mapping') else at_home(s)) for s in slices]
    state['names'] = names
    return named(allowed), named(configured), rejected


# --- the UE --------------------------------------------------------------------------------------
def register(kind):
    ue, here = config('ue'), plmn_of(config('gnb')['plmn'])
    path = STUB + '/state.json'
    state = json.load(open(path)) if os.path.exists(path) else {'configured': {}}
    home_plmn = plmn_of(ue['hplmn'])
    known = state['configured'].get('any' if fault('one-for-all') else here)
    requested = known or [(s['sst'], None) for s in ue['configured_nssai']['slices']]
    by_default = not known
    ies = nssai(0x2F, requested) + (b'\x92' if by_default and not fault('not-indicated') else b'')
    whole = b'\x7e\0\x41' + bytes([0x78 | kind]) + b'\0\x0d' + bytes(13) + b'\x2e\2\xf0\xf0' + ies
    if kind == INITIAL:  # the slices come in the second message, as the first one is not protected
        said('gnb', n2('out', 15, whole[:23]))
        said('gnb', n2('out', 46, protected(b'\x7e\0\x5e\x71' + len(whole).to_bytes(2, 'big') + whole)))
    else:
        said('gnb', n2('out', 15, protected(whole)))
    if fault('refused'):
        said('gnb', n2('in', 4, protected(b'\x7e\0\x44\x3e')))
        return
    allowed, configured, rejected = select(state, kind, home_plmn, requested, by_default and not fault('not-indicated'))
    accept = b'\x7e\0\x42\1\1' + nssai(0x15, allowed) + nssai(0x31, configured)
    if rejected:
        accept += bytes([0x11, 2 * len(rejected)]) + b''.join(bytes([0x11, s]) for s in rejected)
    said('gnb', n2('in', 14, protected(accept)))
    state['allowed'] = allowed
    if configured:
        state['configured']['any' if fault('one-for-all') else here] = configured
    json.dump(state, open(path, 'w'))
    if kind == INITIAL or fault('new-session'):
        s, home = next(a for a in allowed if a[0] == ue['sessions'][0]['s_nssai']['sst'])
        home = None if fault('smf-not-told') else home
        said('smf', f'create {json.dumps(dict(sst=s))} ' + ('none' if home is None else json.dumps(dict(sst=home))))
        json.dump({'plmn': home_plmn, 'here': s, 'home': home}, open(STUB + '/session', 'w'))
    open(STUB + '/rm-state', 'w').write('RM-REGISTERED')


def counts(n):
    quota = config('nsacf')['nsacf']['slice_quotas'][int(n) - 1]
    session = json.load(open(STUB + '/session'))
    whose = plmn_of(quota['plmn']) if 'plmn' in quota else None
    value = session['here'] if whose is None else session['home'] if whose == session['plmn'] else None
    counted = value == quota['sst'] and config('amf')['amf'].get('nsac_home_plmns') and not fault('not-counted')
    print(json.dumps({'currentUes': int(bool(counted))}))


def subscriber(script):
    """The slices of a copy of the first UE's record after the JavaScript of the scenario."""
    first = re.search(r's\.slice\[0\]\.sst = (\d+);', script)
    more = re.findall(r's\.slice\.push\(\{\.\.\.s\.slice\[0\], sst: (\d+), default_indicator: false\}\);', script)
    json.dump([int(first[1]) if first else 1, *map(int, more)], open(STUB + '/subscribed', 'w'))


{'start': lambda: register(INITIAL), 'moves': lambda: register(UPDATE),
 'counts': lambda: counts(sys.argv[2]), 'subscriber': lambda: subscriber(sys.argv[2])}[sys.argv[1]]()
