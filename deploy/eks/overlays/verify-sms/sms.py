"""What verify-sms knows of short messages.

  sms.py text NAME                    a text of a case
  sms.py id  <ANSWER                  the ID in the answer to sms-send, or `none`
  sms.py sent ID  <LIST               what became of this message: `STATE parts=N report=REPORT`
  sms.py got NUMBER TEXT  <LIST       this text from this number, as it was received:
                                      `copies=N parts=N times=N`, or what there is in place of it
  sms.py leaks WORDS FILE...          the FILEs that have a line of WORDS, which are `text TEXT` or
                                      `number DIGITS`, and in which form. `none` if none has

LIST is the answer to sms-list: one JSON object, in a line of its own.
"""
import json
import os
import re
import sys

# The 7 bit alphabet of TS 23.038 6.2.1, for the texts of the cases: these have no other characters.
BASIC = {c: ord(c) for c in ' !"#%&\'()*+,-./0123456789:;<=>?'
         'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'}
EXTENDED = {'{': 0x28, '}': 0x29, '[': 0x3C, ']': 0x3E, '\u20ac': 0x65}


def texts():
    """Each word has its number, so that a part that is missing, doubled or misplaced shows."""
    latin, cyrillic = '', ''
    n = 0
    while len(latin) < 360:  # with the 7 bit alphabet, where a bracket counts twice: 3 parts
        n += 1
        latin += f'[w{n:02}] lorem{n * 7:03} '
    n = 0
    while len(cyrillic) < 66:
        n += 1
        cyrillic += f'\u0441\u043b\u043e\u0432\u043e{n} '
    # A character of two units of UTF-16, over the end of the first part (67 units): it may not be
    # cut in two.
    cyrillic = cyrillic[:66] + '\U0001F680' * 3
    while len(cyrillic) < 140:
        n += 1
        cyrillic += f' \u0451\u043b\u043a\u0430{n}'
    return {'latin': latin.strip() + ' 5\u20ac', 'cyrillic': cyrillic,
            'short': '\u041f\u0440\u0438\u0432\u0435\u0442, \u6771\u4eac \u0395\u03bb\u03bb\u03ac\u03b4\u03b1'}


def answer():
    for line in sys.stdin:
        if line.startswith('{'):
            return json.loads(line)
    return {}


def septets(text):
    out = []
    for c in text:
        if c in BASIC:
            out.append(BASIC[c])
        elif c in EXTENDED:
            out += [0x1B, EXTENDED[c]]
        else:
            return None
    return out


def packed(text):
    """The text in the 7 bit alphabet, as it lies in a message at each of the 8 bit positions,
    without the octets at its ends, which have bits of others."""
    codes = septets(text)
    if codes is None:
        return
    value = sum(c << 7 * i for i, c in enumerate(codes))
    for shift in range(8):
        size = (7 * len(codes) + shift + 7) // 8
        yield (value << shift).to_bytes(size, 'little')[1:-1]


def swapped(digits):
    """TS 23.040 9.1.2.3: two digits in an octet, the second one first."""
    digits += 'F' * (len(digits) % 2)
    return bytes.fromhex(''.join(digits[i + 1] + digits[i] for i in range(0, len(digits), 2)))


def octets(kind, word):
    """(name, octets) for each way in which a message or a request could have the word."""
    yield 'UTF-8', word.encode()
    if kind == 'text':
        yield 'UCS2', word.encode('utf-16-be')
        for p in packed(word):
            yield '7 bit', p
    else:
        yield 'semi-octets', swapped(word)


HEX = re.compile(r'(?:(?:0x)?[0-9a-f]{2}[ :,]{0,2}){5,}', re.I)
DECIMAL = re.compile(r'\d{1,3}(?:, ?\d{1,3}){4,}')


def dumps(log):
    """The octets that the log has in hex and in decimal, both as hex digits, a line for each dump."""
    in_hex = '\n'.join(re.sub('0x|[^0-9a-f]', '', m.lower()) for m in HEX.findall(log))
    in_decimal = '\n'.join(''.join(f'{int(n):02x}' for n in re.findall(r'\d+', m)) for m in DECIMAL.findall(log))
    return in_hex, in_decimal


def leaks(words, files):
    looked = []
    for line in open(words, encoding='utf-8'):
        kind, _, word = line.rstrip('\n').partition(' ')
        # A log may cut a text, or have one part only: 12 characters of it are enough.
        pieces = {word} if kind == 'number' or len(word) <= 12 else \
            {word[i:i + 12] for i in [*range(0, len(word) - 12, 6), len(word) - 12]}
        looked += [(kind, p, [(name, o.hex()) for name, o in octets(kind, p)]) for p in sorted(pieces)]
    found = []
    for path in files:
        with open(path, encoding='utf-8', errors='replace') as f:
            log = f.read()
        in_hex, in_decimal = dumps(log)
        nf = os.path.basename(path).split('.')[0]
        for kind, piece, coded in looked:
            hits = ['plain'] if piece in log else []
            hits += [f'{name} in hex' for name, h in coded if h in in_hex]
            hits += [f'{name} in decimal' for name, h in coded if h in in_decimal]
            found += [f'{nf} has a {kind} ({hit})' for hit in hits]
    return ', '.join(dict.fromkeys(found)) or 'none'


def sent(number):
    for m in answer().get('sent', []):
        if m['id'] == int(number):
            reason = f' {m["reason"]}' if m.get('reason') else ''
            return f'{m["state"]}{reason} parts={m["parts"]} report={m.get("report") or "none"}'
    return 'not there'


def got(number, text):
    a = answer()
    received, lost = a.get('received', []), a.get('incomplete', [])
    same = [m for m in received if m['text'] == text]
    if not same:
        # A message that came and is another one, without its text.
        other = f'not there, {len(received)} other(s)' if received else 'nothing'
        return other + ''.join(f', without part {m["missing"]} of {m["parts"]}' for m in lost)
    others = {m['from'] for m in same if m['from'].lstrip('+') != number}
    return f'copies={len(same)} parts={same[0]["parts"]} times={max(m["times"] for m in same)}' \
        + (' from another number' if others else '')


def main(mode, *args):
    if mode == 'text':
        return texts()[args[0]]
    if mode == 'id':
        return answer().get('id', 'none')
    if mode == 'sent':
        return sent(*args)
    if mode == 'got':
        return got(*args)
    if mode == 'leaks':
        return leaks(args[0], args[1:])
    raise SystemExit(__doc__)


if __name__ == '__main__':
    print(main(*sys.argv[1:]))
