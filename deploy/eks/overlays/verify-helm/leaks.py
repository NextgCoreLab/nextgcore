"""Looks for the password of the database: leaks.py <directory with the files of the Secret> <file>...

Prints `<file name without its suffix>=<how often>` for each file. The password has two random
halves with characters between them that a URI must encode, so each half is looked for, in clear and
in base64."""
import base64
import os
import re
import sys

halves = re.findall(rb'[0-9A-Za-z]{12,}', open(os.path.join(sys.argv[1], 'password'), 'rb').read())
if len(halves) != 2:
    sys.exit('the password has not two halves')
wanted = set(halves)
for half in halves:
    for shift in range(3):  # the place of the half in the groups of three octets
        whole = base64.b64encode(b'\0' * shift + half)
        wanted.add(whole[4 if shift else 0:len(whole) - 4])
print(' '.join('%s=%d' % (os.path.splitext(os.path.basename(f))[0], sum(open(f, 'rb').read().count(w) for w in wanted))
               for f in sys.argv[2:]))
