"""What an NF was asked since an earlier look, from two answers of its /metrics.

  counts.py BEFORE AFTER REGEX   how many requests `<service> <METHOD> <path> <status>` match REGEX
  counts.py BEFORE AFTER         all of them, a line each: <count> <service> <METHOD> <path> <status>

A file that is missing or empty counts as an NF that was asked nothing. An NF that has started
anew in between begins at 0, so then only what it was asked since counts."""
import re
import sys

LINE = re.compile(r'nextgcore_sbi_request_total\{(.*)\} (\d+)$')


def read(path):
    try:
        text = open(path).read()
    except OSError:
        return {}, None
    start = re.search(r'^process_start_time_seconds (\S+)$', text, re.M)
    counts = {}
    for line in text.splitlines():
        found = LINE.match(line)
        if found:
            label = dict(re.findall(r'(\w+)="([^"]*)"', found[1]))
            counts[f"{label['service']} {label['operation']} {label['status']}"] = int(found[2])
    return counts, start and start[1]


(before, first), (after, second) = read(sys.argv[1]), read(sys.argv[2])
if first != second:
    before = {}
new = {what: n - before.get(what, 0) for what, n in after.items() if n > before.get(what, 0)}
if len(sys.argv) > 3:
    print(sum(n for what, n in new.items() if re.search(sys.argv[3], what)))
else:
    for what, n in sorted(new.items()):
        print(n, what)
