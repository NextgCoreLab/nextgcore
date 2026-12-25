#!/usr/bin/env python3
"""The answers of one request on stdin, in the last column of cases.txt.

Usage: seen.py PROFILES < curl -i output of each time it was sent
"""
import json
import re
import sys

names = {p['nfInstanceId']: p['nfInstanceName'] for p in json.load(open(sys.argv[1]))['profiles']}


def port(uri, path=''):
    """The port of a producer in a URI, or the URI if it is not one at `path`."""
    match = re.fullmatch(r'http://127\.0\.0\.1:(\d+)' + path, uri)
    return match[1] if match else uri


def tell(text):
    head, _, body = text.partition('\n\n')
    status, *lines = head.split('\n')
    headers = {k.strip().lower(): v.strip() for k, _, v in (line.partition(':') for line in lines)}
    try:
        body = json.loads(body)
    except ValueError:
        body = {}
    body = body if isinstance(body, dict) else {}
    producer = headers.get('3gpp-sbi-producer-id', '-')
    instance = re.match(r'nfinst=([^;\s]+)', producer)
    producer = names.get(instance and instance[1], producer)
    resource = '/nnrf-nfm/v1/subscriptions/' + re.escape(str(body.get('subscriptionId')))
    return ' '.join([status.split()[1], str(body.get('cause', '-')), producer,
                     port(headers.get('location', '-'), resource),
                     port(headers.get('3gpp-sbi-target-apiroot', '-'))])


answers = re.split(r'(?m)^(?=HTTP/2 \d)', sys.stdin.read().replace('\r', ''))
print(' + '.join(sorted({tell(a) for a in answers[1:]})) or 'no answer')
