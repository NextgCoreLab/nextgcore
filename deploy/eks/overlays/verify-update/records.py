"""Compares two lists of records.js.

    records.py <before> <after> <imsi>

Prints how many subscribers there were, how many of their values are gone or another one now, and
whether the SQN went on: for <imsi> it has to be higher, for the others not lower."""
import sys

before, after = ({tuple(line.split()[:2]): line.split()[2] for line in open(f) if len(line.split()) == 3} for f in sys.argv[1:3])
SQN = 'security.sqn'
values = {k: v for k, v in before.items() if k[1] != SQN}
lost = {k: v for k, v in values.items() if k not in after}
changed = {k for k, v in values.items() if k in after and after[k] != v}
sqn = {imsi: int(v) for (imsi, path), v in before.items() if path == SQN}
now = {imsi: int(after.get((imsi, SQN), -1)) for imsi in sqn}
on = sys.argv[3] in sqn and now[sys.argv[3]] > sqn[sys.argv[3]] and all(now[i] >= sqn[i] for i in sqn)
print(f"subscribers={len({k[0] for k in before})} lost={len(lost)} changed={len(changed)} sqn={'on' if on else 'back'}")
for k in sorted(lost) + sorted(changed):
    print(*k, file=sys.stderr)
