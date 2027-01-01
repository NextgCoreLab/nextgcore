"""The slices of a UE in NAS and in the requests of the AMF: reads the lines of `wire.pl tap`
(verify-ran) at the gNB, or those of sbi.pl, and prints one line for each message that counts. NAS has
to go with NEA0. Nothing else of a message is printed.

  request TYPE slices=L default-configured=B   REGISTRATION REQUEST: its 5GS registration type, the
                                               Requested NSSAI, and whether the Network slicing
                                               indication says that this is the default configured one
  accept allowed=L configured=L rejected=R     REGISTRATION ACCEPT
  reject cause=C                               REGISTRATION REJECT: the 5GMM cause
  query requested=L default-configured=B home=P
                                               Nnssf_NSSelection_Get: `requestedNssai`,
                                               `defaultConfiguredSnssaiInd` and the home PLMN
  session L                                    Nsmf_PDUSession_CreateSMContext: the slice

L is `none`, or S-NSSAIs like `1`, `2/00000a` and `5:3`, where 3 is the mapped one of the home
PLMN. In R each has `/plmn`, `/area` or its cause.
"""
import json
import os
import re
import sys
from urllib.parse import parse_qsl

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'verify-features'))
from n2 import ies, nas_of  # noqa: E402

TYPES = {1: 'initial', 2: 'update', 3: 'periodic', 4: 'emergency'}
CONTAINER, REQUESTED, ALLOWED, CONFIGURED, REJECTED = 0x71, 0x2F, 0x15, 0x31, 0x11


def plain(nas):
    """A NAS message without its security header."""
    if nas[:1] == b'\x7e' and nas[1] & 15 in (1, 2, 3, 4):
        nas = nas[7:]
    return nas if nas[:2] == b'\x7e\x00' else b'\x7e\x00\x00'


def elements(b):
    """The optional elements of a 5GMM message: IEI -> value, and for one octet `9-` -> 4 bits."""
    found = {}
    while b:
        iei = b[0]
        if iei & 0x80:
            found[iei >> 4] = iei & 15
            b = b[1:]
        elif iei == 0x52:  # the last visited registered TAI, without a length
            b = b[7:]
        elif iei >> 4 == 7:  # two octets of length
            n = int.from_bytes(b[1:3], 'big')
            found[iei], b = b[3:3 + n], b[3 + n:]
        else:
            found[iei], b = b[2:2 + b[1]], b[2 + b[1]:]
    return found


def nssai(value):
    out = []
    while value:
        n, s, value = value[0], value[1:1 + value[0]], value[1 + value[0]:]
        with_sd = n >= 4
        text = f'{s[0]}/{s[1:4].hex()}' if with_sd else str(s[0])
        home = s[4:] if with_sd else s[1:]
        out.append(text + (f':{home[0]}' if home else '') + (f'/{home[1:].hex()}' if len(home) > 1 else ''))
    return ','.join(out) or 'none'


def rejected(value):
    out = []
    while value:
        n, cause = value[0] >> 4, value[0] & 15
        s, value = value[1:1 + n], value[1 + n:]
        out.append(f"{s[0]}{'/' + s[1:].hex() if n > 1 else ''}/{ {0: 'plmn', 1: 'area'}.get(cause, cause)}")
    return ','.join(out) or 'none'


def request(nas):
    n = int.from_bytes(nas[4:6], 'big')
    found = elements(nas[6 + n:])
    if CONTAINER in found:  # the whole request, in one that is not ciphered
        return request(plain(found[CONTAINER]))
    by_default = 'yes' if found.get(9, 0) & 2 else 'no'
    kind = TYPES.get(nas[3] & 7, nas[3] & 7)
    return f'request {kind} slices={nssai(found.get(REQUESTED, b""))} default-configured={by_default}'


def fact(way, nas):
    nas = plain(nas)
    if way == 'out' and nas[2] == 0x41:
        return request(nas)
    if way == 'out' and nas[2] == 0x5E:  # SECURITY MODE COMPLETE, with the request
        inner = plain(elements(nas[3:]).get(CONTAINER, b''))
        return request(inner) if inner[2] == 0x41 else None
    if way == 'in' and nas[2] == 0x42:
        found = elements(nas[4 + nas[3]:])
        return (f'accept allowed={nssai(found.get(ALLOWED, b""))} configured={nssai(found.get(CONFIGURED, b""))}'
                f' rejected={rejected(found.get(REJECTED, b""))}')
    if way == 'in' and nas[2] == 0x44:
        return f'reject cause={nas[3]}'
    return None


def one(s):
    return str(s['sst']) + (f"/{s['sd'].lower()}" if s.get('sd') else '')


def asked(line):
    """A line of sbi.pl."""
    kind, _, rest = line.rstrip('\n').partition(' ')
    if kind == 'select':
        query = dict(parse_qsl(rest))
        info = json.loads(query.get('slice-info-request-for-registration', '{}'))
        home = json.loads(query.get('home-plmn-id', 'null'))
        wanted = ','.join(map(one, info.get('requestedNssai', []))) or 'none'
        by_default = 'yes' if info.get('defaultConfiguredSnssaiInd') else 'no'
        return (f'query requested={wanted} default-configured={by_default}'
                f" home={home['mcc'] + '-' + home['mnc'] if home else 'none'}")
    slices = re.fullmatch(r'(\{.*?\}|none) (\{.*?\}|none)', rest).groups()
    here, home = ('' if s == 'none' else one(json.loads(s)) for s in slices)
    return f"session {here or 'none'}{':' + home if home else ''}"


def main():
    for line in sys.stdin:
        if line.startswith('tapping') or line.startswith('no '):
            print(line, end='', flush=True)
        left = re.search(r' octets=(\d+) dscp=\d+ unread=(\d+)$', line)
        if left:
            print(f'unread octets={left[2]} of {left[1]}', flush=True)
        if re.match('select |create ', line):
            try:
                print(asked(line), flush=True)
            except (AttributeError, KeyError, TypeError, ValueError) as e:
                print(f'unreadable request {type(e).__name__}', flush=True)
        at = re.match(r'(in|out) .* ngap=initiating/(\d+) hex=([0-9a-f]+)$', line)
        if not at or int(at[2]) not in (4, 14, 15, 46):
            continue
        try:
            said = fact(at[1], nas_of(ies(bytes.fromhex(at[3]))))
        except (IndexError, KeyError, ValueError) as e:
            said = f'unreadable procedure={at[2]} {type(e).__name__}'
        if said:
            print(said, flush=True)


if __name__ == '__main__':
    main()
