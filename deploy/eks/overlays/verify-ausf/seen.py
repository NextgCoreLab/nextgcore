#!/usr/bin/env python3
"""The answer on stdin, its status on the last line, in the last column of cases.txt.

With the argument `id`, the authCtxId of the authentication that the answer started.
An answer that is none of those is told as its status and its beginning.
"""
import json
import sys


def tell(v):
    if 'cause' in v:
        return v['cause']
    if 'authResult' in v:
        return v['authResult']
    if '5gAuthData' in v:
        return 'challenge'
    return f"success={json.dumps(v['success'])} {v['authType']}"


body, _, status = sys.stdin.read().rstrip('\n').rpartition('\n')
try:
    v = json.loads(body) if body.strip() else None
    if sys.argv[1:] == ['id']:
        print(v['_links']['5g-aka']['href'].split('/ue-authentications/')[1].split('/')[0])
    else:
        print(status if v is None and status == '204' else f'{status} {tell(v)}')
except (ValueError, KeyError, TypeError, AttributeError, IndexError):
    print('-' if sys.argv[1:] else f"{status or '-'} none: {' '.join(body.split())[:200]}")
