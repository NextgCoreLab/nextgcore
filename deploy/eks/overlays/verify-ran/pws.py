"""A public warning for the AMF's non-ue-n2-messages/transfer (TS 29.518 5.2.2.4.1.3), as the
multipart body of the request on stdout, with the boundary `ran`.

usage: pws.py write|cancel MESSAGE-ID SERIAL-NUMBER TAC [TEXT]

The NGAP message is made here (TS 38.413 9.2.8.1, 9.2.8.3), for one TAI of PLMN 999-70: a CBCF
gives the AMF the encoded message."""
import json
import sys

kind, mid, serial, tac = sys.argv[1], *(int(a, 0) for a in sys.argv[2:5])


def ie(number, criticality, value):
    return number.to_bytes(2, 'big') + bytes([criticality]) + length(value)


def length(value):
    n = len(value)
    return (bytes([n]) if n < 128 else (0x8000 | n).to_bytes(2, 'big')) + value


REJECT, IGNORE = 0x00, 0x40
# WarningAreaList: the choice tAIListforWarning, one TAI.
area = bytes([0x40, 0, 0, 0]) + bytes.fromhex('99f907') + tac.to_bytes(3, 'big')
ies = [ie(35, REJECT, mid.to_bytes(2, 'big')), ie(95, REJECT, serial.to_bytes(2, 'big')), ie(122, IGNORE, area)]
if kind == 'write':
    # One CB data page: the number of pages, 82 octets of UCS-2 text and its length (TS 23.041 9.4.2.2.5).
    text = sys.argv[5].encode('utf-16-be')
    page = bytes([1]) + text.ljust(82, b'\0') + bytes([len(text)])
    ies += [ie(87, REJECT, (10).to_bytes(2, 'big')), ie(47, REJECT, (100).to_bytes(2, 'big')),
            ie(20, IGNORE, bytes([0x48])), ie(123, IGNORE, (len(page) - 1).to_bytes(2, 'big') + page)]
procedure = {'write': 51, 'cancel': 32}[kind]
pdu = bytes([0, procedure, 0]) + length(bytes([0]) + len(ies).to_bytes(2, 'big') + b''.join(ies))

body = {'n2Information': {'n2InformationClass': 'PWS', 'pwsInfo': {
    'messageIdentifier': mid, 'serialNumber': serial,
    'pwsContainer': {'ngapMessageType': procedure, 'ngapData': {'contentId': 'n2'}}}},
    'taiList': [{'plmnId': {'mcc': '999', 'mnc': '70'}, 'tac': f'{tac:06x}'}]}
part = '--ran\r\nContent-Type: {}\r\n{}\r\n'
sys.stdout.buffer.write(part.format('application/json', '').encode() + json.dumps(body).encode() + b'\r\n'
                        + part.format('application/vnd.3gpp.ngap', 'Content-Id: n2\r\n').encode() + pdu + b'\r\n--ran--\r\n')
