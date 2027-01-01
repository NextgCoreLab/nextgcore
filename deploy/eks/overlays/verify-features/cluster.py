"""The cluster of test-scenario.sh: what the AMF, the gNB and the UE of verify-features do with the
configurations that scenario.sh wrote, as log lines and as N2 messages. The state is in $STUB.

  cluster.py setup    the gNB sets NG up at a new AMF
  cluster.py ue       ue-features starts
  cluster.py emergency
                      ue-features is asked to register for emergency services
  cluster.py ambr     the subscribed Session-AMBR of ue-features is that of $STUB/ambr
  cluster.py wait     until n2.py has read what the capture has

$FAULT is one deviation, by its name below."""
import glob
import os
import subprocess
import sys
import time

import yaml

STUB, FAULT = os.environ['STUB'], os.environ.get('FAULT', '')
CAPTURE, HERE = STUB + '/capture', os.path.dirname(os.path.abspath(__file__))


def fault(name):
    return name == FAULT


def read(name, default=''):
    try:
        return open(f'{STUB}/{name}').read()
    except FileNotFoundError:
        return default


def log(nf, *lines):
    open(f'{STUB}/{nf}.log', 'a').writelines(line + '\n' for line in lines)


def ie(ident, value):
    n = len(value)
    size = bytes([n]) if n < 128 else (0x8000 | n).to_bytes(2, 'big')
    return ident.to_bytes(2, 'big') + b'\0' + size + value


def ngap(code, *ies):
    body = b'\0' + len(ies).to_bytes(2, 'big') + b''.join(ies)
    return bytes([0, code, 0]) + (0x8000 | len(body)).to_bytes(2, 'big') + body


def nid44(nid):
    return bytes.fromhex(nid + '0')


def location(nid):
    head = bytes.fromhex(('48' if nid else '40') + '99f907' + '0000002000' + '99f907' + '000001')
    return ie(121, head + (b'\0\0\x01\x07\0\x06' + nid44(nid) if nid else b''))


def nas(message):
    return ie(38, bytes([len(message)]) + message)


def protected(message):
    return b'\x7e\x02\1\2\3\4\0' + message


def send(way, code, *ies):
    said = f'octets=136 dscp=0 ngap=initiating/{code} hex={ngap(code, *ies).hex()}'
    if fault('not-split') and code == 15 and 'redcap: true' in read('ue.yaml'):
        said = 'octets=256 dscp=0 unread=120'
    with open(CAPTURE, 'a') as f:
        f.write(f'{way} 10.0.0.2:38412 10.0.0.1:38412 {said}\n')


def cell():
    gnb = yaml.safe_load(read('gnb.yaml'))
    return gnb, (gnb.get('snpn_config') or {}).get('nid')


def setup():
    _, nid = cell()
    if fault('no-setup-nid'):
        nid = None
    support = b'\0\0\x01\x02\0\x07\0' + nid44(nid) if nid else b''
    send('out', 21, ie(27, bytes.fromhex('0099f90700000020')), ie(102, bytes.fromhex('000000010099f907') + support))


def register(nid, ue, second=False, emergency=False):
    """One subscription registers at the cell with `nid`."""
    foreign = str(ue['hplmn']['mcc']) == '1'
    kind = 4 if emergency or (foreign and fault('emergency-at-once')) else 7 if second and not fault('type-1') else 1
    if ue.get('snpn_config') and fault('no-nid-in-sib1'):
        kind = 4  # the UE finds no cell of its SNPN
    redcap = (ue.get('redcap') and not fault('no-indication')) or fault('all-redcap')
    ies = [b'\x2e\x02\xf0\xf0']
    if second and not fault('no-plmn'):
        ies.append(b'\x16\x03\x00\xf1\x10')
    if fault('private-ie'):
        ies.append(b'\xa6\x06' + nid44('7AB01234567'))
    if fault('nid-ie'):
        ies.append(b'\x32\x06' + nid44('7AB01234567'))
    request = b'\x7e\0\x41' + bytes([0x70 | kind]) + b'\0\x0d' + bytes(13) + b''.join(ies)
    send('out', 15, ie(85, b'\0\x01'), nas(request), location(None if fault('no-initial-nid') else nid),
         *([ie(333, b'\0')] if redcap else []))
    nids = read('nids').strip()
    refused = nids and nid not in nids.split(',') and kind != 4 and not fault('admits')
    name = '5G:mnc070.mcc999.3gppnetwork.org' + (f':{nid}' if nid and not fault('plain-name') else '')
    if fault('name-with-nid'):
        name += ':7AB01234567'
    if (refused and fault('asks-first')) or (not refused and not foreign):
        log('udm', f'[INFO nextgcore_udmd::app] Generate Auth Data: SNN={name}')
    if refused or (kind == 4 and fault('no-emergency')):
        cause = 62 if fault('other-cause') else 75 if nid else 15
        send('in', 4, nas(b'\x7e\0\x44' + bytes([cause])))
        log('ue', f'WARN orchestrator: Registration Reject: cause Refused (#{cause})')
        return
    send('out', 46, nas(protected(b'\x7e\0\x5e')), location(nid))
    if fault('one-uplink'):
        send('out', 46, nas(protected(b'\x7e\0\x43')), location(None))
    if fault('not-registered'):
        return
    normal = (second and not fault('no-bit')) or (fault('all-bits') and not foreign)
    # Messages of the AMF have keys. They must not be in what is kept.
    send('in', 14, ie(94, b'\x5e' * 32), nas(protected(b'\x7e\0\x42\x01' + (b'\x41' if normal else b'\x01'))))
    if kind == 4 and fault('no-null-algorithms'):
        return  # the gNB refuses the context
    log('ue', 'INFO orchestrator: Received Registration Accept: UE is now MM-REGISTERED')
    if second:
        log('amf', '[INFO nextgcore_amfd::ngap_path] MINT disaster-roaming indication present (amf_ue_ngap_id=2), '
            'PLMN with the disaster condition: ' + ('not known' if fault('plmn-unread') else '001-01'))
        if kind == 7:
            open(STUB + '/counted', 'w').write('1')
        open(STUB + '/second', 'w').write(ue['mint_config']['secondary_supis'][0])
    if ue['sessions']:
        open(STUB + '/session', 'w').write('10.45.0.7/16')
        if (ue.get('redcap') and not fault('not-lowered')) or fault('all-lowered'):
            log('smf', '[INFO nextgcore_smfd] RedCap UE: session-AMBR reduced from UL/DL 1/1 to 1/1 bps')
        down = 150 if ue.get('redcap') else 1000
        unit, value = (11, down // 1000) if down >= 1000 else (6, down)
        log('ue', 'INFO orchestrator: PDU Session Establishment Accept: PDU session 1 established: type Ipv4, SSC mode Mode1, '
            f'IPv4 Some(10.45.0.7), AMBR DL unit {unit} value {value}')
        open(STUB + '/enforced', 'w').write(f'{min(down, 50) if ue.get("redcap") else down}/{down}')
        if os.path.exists(STUB + '/smf-again'):
            os.remove(STUB + '/smf-again')


def ue_starts():
    ue = yaml.safe_load(read('ue.yaml'))
    assert ue['gnb_search_list'] == ['gnb-features.nextg-system.svc.cluster.local'], ue['gnb_search_list']
    _, nid = cell()
    register(nid, ue)
    if (ue.get('mint_config') or {}).get('enabled') and not fault('one-subscription'):
        register(nid, ue, second=True)


def ue_is_asked():
    register(cell()[1], yaml.safe_load(read('ue.yaml')), emergency=True)


def ambr():
    """The SMF asks the PCF, and tells the UE what is new for it."""
    if fault('no-decision'):
        return
    rate, ue = int(read('ambr')), yaml.safe_load(read('ue.yaml'))
    capped = ue.get('redcap') and not fault('only-at-first') and not (
        fault('forgotten') and os.path.exists(STUB + '/smf-again'))
    capped = capped or fault('lowered-once-more')
    up, down = (min(rate, 50), min(rate, 150)) if capped else (rate, rate)
    was = read('enforced')
    a, b = was.split('/')
    log('smf', f'[INFO nextgcore_smfd] [ue-0a0b0c0d] PCF re-authorised ref=1: AMBR UL/DL {a}000000/{b}000000 -> '
        f'{up}000000/{down}000000 bps, 5QI 9 -> 9, ARP 8 -> 8')
    open(STUB + '/enforced', 'w').write(f'{up}/{down}')
    if was != f'{up}/{down}' and not fault('not-told'):
        log('ue', f'INFO task: PDU session 1: network set Session-AMBR DL {down} (unit 6) / UL {up} (unit 6)')


def wait():
    """The facts of n2.py so far, which it writes beside the case."""
    lines = read('capture').splitlines(True)[int(read('read', '0')):]
    facts = subprocess.run([sys.executable, HERE + '/n2.py'], input=''.join(lines), stdout=subprocess.PIPE,
                           universal_newlines=True, check=True).stdout
    files = glob.glob(os.environ['OUT'] + '/scenario/*.n2')
    end = time.time() + 60
    while facts and time.time() < end and not (files and facts in open(max(files, key=os.path.getmtime)).read()):
        time.sleep(0.02)
    open(STUB + '/read', 'w').write(str(len(read('capture').splitlines())))


{'setup': setup, 'ue': ue_starts, 'emergency': ue_is_asked, 'ambr': ambr, 'wait': lambda: None}[sys.argv[1]]()
wait()
