#!/usr/bin/env python3
"""The NF profiles on stdin, one JSON text per line, as one line: how often each nfStatus was
seen, with the heart-beat time the NRF set, sorted. `none` for a line that is no profile."""
import collections
import json
import sys

seen = collections.Counter()
for line in filter(str.strip, sys.stdin):
    try:
        profile = json.loads(line)
        seen[f"{profile['nfStatus']}/{profile['heartBeatTimer']}s"] += 1
    except (ValueError, KeyError, TypeError):
        seen['none'] += 1
print(' '.join(f'{count}x{what}' for what, count in sorted(seen.items())) or 'nothing')
