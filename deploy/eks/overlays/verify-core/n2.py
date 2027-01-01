"""What N2 says of a UE's bit rates, priority and restrictions: reads the lines of `wire.pl tap`
(verify-ran) at the gNB, and prints one line for each message of the AMF that counts. Only these
facts are printed: a message can have keys, so its octets go nowhere.

  context ambr=A rfsp=R sessions=B LIST    INITIAL CONTEXT SETUP REQUEST
  sessions ambr=A                          PDU SESSION RESOURCE SETUP REQUEST
  modify ambr=A rfsp=R                     UE CONTEXT MODIFICATION REQUEST
  downlink LIST                            DOWNLINK NAS TRANSPORT with a Mobility Restriction List

  accept area=S                            REGISTRATION ACCEPT, readable with NEA0 only as all NAS
  command area=S                           CONFIGURATION UPDATE COMMAND
  end cause=C                              DEREGISTRATION REQUEST: the 5GMM cause
  reject cause=C                           REGISTRATION REJECT: the 5GMM cause

A is the UE-AMBR, downlink/uplink in bit/s, and R the index to RFSP. LIST is the Mobility
Restriction List: `plmns=P,P` the equivalent PLMNs, `forbidden=T,T` the tracking areas that the UE
may not be in, and `area=S` the service area; `list=none` if there is none. S is `not:T,T` or
`only:T,T`, and for the UE `all` too. What is not there is `none`.
"""
import os
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'verify-features'))
from n2 import ies, nas_of  # noqa: E402

AMBR, RFSP, RESTRICTIONS, SESSIONS = 110, 31, 36, 71


class Bits:
    """Aligned PER, read from its beginning."""

    def __init__(self, octets):
        self.octets, self.at = octets, 0

    def bits(self, n):
        value = 0
        for _ in range(n):
            value = value << 1 | self.octets[self.at >> 3] >> (7 - self.at % 8) & 1
            self.at += 1
        return value

    def take(self, n):
        self.at = (self.at + 7) // 8 * 8
        start = self.at // 8
        self.at += 8 * n
        if len(self.octets) < start + n:
            raise IndexError(n)
        return self.octets[start:start + n]


def ambr(found):
    if AMBR not in found:
        return 'none'
    b = Bits(found[AMBR])
    b.bits(2)  # the extension mark, and that of the extensions

    def rate():
        b.bits(1)
        return int.from_bytes(b.take(b.bits(3) + 1), 'big')
    return f'{rate()}/{rate()}'


def rfsp(found):
    return found[RFSP][1] + 1 if RFSP in found else 'none'


def plmn(b):
    d = b.take(3).hex()  # the digits 2 1 F 3 2 1, or 2 1 3 3 2 1
    return f"{d[1]}{d[0]}{d[3]}-{d[5]}{d[4]}{d[2].replace('f', '')}"


def tacs(b, n):
    return ','.join(b.take(3).hex() for _ in range(n))


def restrictions(value):
    """A Mobility Restriction List (TS 38.413 §9.3.1.85)."""
    b = Bits(value)
    b.bits(1)
    equivalent, rats, forbidden, area, _ = (b.bits(1) for _ in range(5))
    plmn(b)
    plmns, closed, served = 'none', [], []
    if equivalent:
        plmns = ','.join(plmn(b) for _ in range(b.bits(4) + 1))
    if rats:
        for _ in range(b.bits(4) + 1):
            b.bits(2)
            plmn(b)
            b.bits(9)
    if forbidden:
        for _ in range(b.bits(4) + 1):
            b.bits(2)
            plmn(b)
            closed.append(tacs(b, int.from_bytes(b.take(2), 'big') + 1))
    if area:
        for _ in range(b.bits(4) + 1):
            b.bits(1)
            only, without, _ = (b.bits(1) for _ in range(3))
            plmn(b)
            served += ['only:' + tacs(b, b.bits(4) + 1)] if only else []
            served += ['not:' + tacs(b, b.bits(4) + 1)] if without else []
    return f"plmns={plmns} forbidden={','.join(closed) or 'none'} area={'+'.join(served) or 'none'}"


def service_area(elements):
    """The Service area list (TS 24.501 §9.11.3.49) among the optional elements of a NAS message."""
    at = 0
    while at < len(elements):
        iei = elements[at]
        if iei & 0x80:  # one octet
            at += 1
        elif iei >> 4 == 7:  # two octets of length
            at += 3 + int.from_bytes(elements[at + 1:at + 3], 'big')
        elif iei != 0x27:
            at += 2 + elements[at + 1]
        else:
            value = elements[at + 2:at + 2 + elements[at + 1]]
            kind, n = value[0] >> 5 & 3, (value[0] & 31) + 1
            if kind == 3:
                return 'all'
            listed = [value[4 + 3 * i:7 + 3 * i].hex() for i in range(n)] if kind == 0 else [f'type-{kind}']
            return ('not:' if value[0] & 0x80 else 'only:') + ','.join(listed)
    return 'none'


def nas_fact(nas):
    if nas[:2] in (b'\x7e\x01', b'\x7e\x02', b'\x7e\x03', b'\x7e\x04'):
        nas = nas[7:]
    if nas[:2] != b'\x7e\x00':
        return None
    if nas[2] == 0x42:
        return f'accept area={service_area(nas[4 + nas[3]:])}'
    if nas[2] == 0x54:
        return f'command area={service_area(nas[3:])}'
    if nas[2] == 0x47:
        return f'end cause={nas[5] if nas[4:5] == bytes([0x58]) else "none"}'
    if nas[2] == 0x44:
        return f'reject cause={nas[3]}'
    return None


def facts(code, pdu):
    if code not in (4, 14, 29, 40):
        return
    found = ies(pdu)
    listed = restrictions(found[RESTRICTIONS]) if RESTRICTIONS in found else None
    if code == 14:
        yield (f"context ambr={ambr(found)} rfsp={rfsp(found)} sessions={'yes' if SESSIONS in found else 'no'}"
               f" {listed or 'list=none'}")
    elif code == 29:
        yield f'sessions ambr={ambr(found)}'
    elif code == 40:
        yield f'modify ambr={ambr(found)} rfsp={rfsp(found)}'
    elif listed:
        yield f'downlink {listed}'
    if code in (4, 14):
        said = nas_fact(nas_of(found))
        if said:
            yield said


def main():
    for line in sys.stdin:
        if line.startswith('tapping') or line.startswith('no '):
            print(line, end='', flush=True)
        left = re.search(r' octets=(\d+) dscp=\d+ unread=(\d+)$', line)
        if left:
            print(f'unread octets={left[2]} of {left[1]}', flush=True)
        at = re.match(r'in .* ngap=initiating/(\d+) hex=([0-9a-f]+)$', line)
        if not at:
            continue
        try:
            for said in facts(int(at[1]), bytes.fromhex(at[2])):
                print(said, flush=True)
        except (IndexError, KeyError, ValueError) as e:
            print(f'unreadable procedure={at[1]} {type(e).__name__}', flush=True)


if __name__ == '__main__':
    main()
