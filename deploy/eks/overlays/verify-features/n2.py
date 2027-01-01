"""What N2 says of SNPN, RedCap and disaster roaming: reads the lines of `wire.pl tap` (verify-ran)
at a gNB, and prints one line for each message that counts. Only these facts are printed: a message
of the AMF can have keys, so its octets go nowhere.

  setup nid=N                              NG SETUP REQUEST: the NID of the NPN Support IE
  initial nid=N redcap=B type=T ies=A,B    INITIAL UE MESSAGE: the NID of the user location, the
                                           RedCap Indication IE, and of the REGISTRATION REQUEST in
                                           it the 5GS registration type and the IEIs
  uplink nid=N                             UPLINK NAS TRANSPORT: the NID of the user location
  accept disaster=B                        REGISTRATION ACCEPT, readable with NEA0 only: "UE is
                                           registered for disaster roaming as normal" (bit 7)
  reject cause=C                           REGISTRATION REJECT: the 5GMM cause
"""
import re
import sys

LOCATION, NAS, TA_LIST, REDCAP = 121, 38, 102, 333


def length(b, at):
    """The length determinant of aligned PER at `at`, and where its content begins."""
    if b[at] < 0x80:
        return b[at], at + 1
    return (b[at] & 0x3F) << 8 | b[at + 1], at + 2


def ies(pdu):
    """The information elements of an NGAP message: id -> value."""
    _, at = length(pdu, 3)
    count, at, found = int.from_bytes(pdu[at + 1:at + 3], 'big'), at + 3, {}
    for _ in range(count):
        ident = int.from_bytes(pdu[at:at + 2], 'big')
        n, at = length(pdu, at + 3)
        found[ident] = pdu[at:at + n]
        at += n
    return found


def nas_of(found):
    """The NAS message of a NAS-PDU IE, an octet string with a length of its own."""
    if NAS not in found:
        return b''
    return found[NAS][length(found[NAS], 0)[1]:]


def nid(value):
    """The NID, 44 bits: the extension 263 (NID) of a user location, or the extension 258 (NPN
    Support, whose first choice is an SNPN) of a broadcast PLMN."""
    at = re.search(rb'\x01\x07\x00\x06(.{6})|\x01\x02\x00\x07\x00(.{6})', value, re.S)
    return (at[1] or at[2]).hex()[:11].upper() if at else 'none'


def registration(nas):
    """Type and IEIs of a REGISTRATION REQUEST (TS 24.501 table 8.2.6.1.1), else None."""
    if nas[:3] != b'\x7e\x00\x41':
        return None
    at, ieis = 6 + int.from_bytes(nas[4:6], 'big'), []
    while at < len(nas):
        iei = nas[at]
        ieis.append(f'{iei:02X}')
        if iei & 0x80:  # one octet
            at += 1
        elif iei == 0x52:  # last visited registered TAI, without a length
            at += 7
        elif iei >> 4 == 7:  # two octets of length
            at += 3 + int.from_bytes(nas[at + 1:at + 3], 'big')
        else:
            at += 2 + (nas[at + 1] if at + 1 < len(nas) else 0)
    return f"type={nas[3] & 7} ies={','.join(ieis)}"


def fact(way, code, pdu):
    if way == 'out' and code == 21:
        return f'setup nid={nid(ies(pdu)[TA_LIST])}'
    if way == 'out' and code == 15:
        found = ies(pdu)
        request = registration(nas_of(found))
        redcap = 'yes' if REDCAP in found else 'no'
        return request and f'initial nid={nid(found[LOCATION])} redcap={redcap} {request}'
    if way == 'out' and code == 46:
        return f'uplink nid={nid(ies(pdu)[LOCATION])}'
    if way == 'in' and code in (4, 14):
        nas = nas_of(ies(pdu))
        if nas[:2] in (b'\x7e\x01', b'\x7e\x02', b'\x7e\x03', b'\x7e\x04'):
            nas = nas[7:]
        if nas[:3] == b'\x7e\x00\x42':
            return f"accept disaster={'yes' if nas[4] & 0x40 else 'no'}"
        if nas[:3] == b'\x7e\x00\x44':
            return f'reject cause={nas[3]}'
    return None


def main():
    for line in sys.stdin:
        if line.startswith('tapping') or line.startswith('no '):
            print(line, end='', flush=True)
        left = re.search(r' octets=(\d+) dscp=\d+ unread=(\d+)$', line)
        if left:
            print(f'unread octets={left[2]} of {left[1]}', flush=True)
        at = re.match(r'(in|out) .* ngap=initiating/(\d+) hex=([0-9a-f]+)$', line)
        if not at:
            continue
        try:
            said = fact(at[1], int(at[2]), bytes.fromhex(at[3]))
        except (IndexError, KeyError) as e:
            said = f'unreadable procedure={at[2]} {type(e).__name__}'
        if said:
            print(said, flush=True)


if __name__ == '__main__':
    main()
