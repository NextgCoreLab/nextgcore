#!/usr/bin/env python3
"""The answer of the NRF on stdin, in the last column of cases.txt.

An answer that is no SearchResult and no NFProfile is told as `none:` and its beginning.
"""
import json
import sys


def slices(profile):
    held = list(profile.get('sNssais', []))
    for entry in profile.get('perPlmnSnssaiList', []):
        held += entry['sNssaiList']
    return ','.join(str(s['sst']) + ('-' + s['sd'] if 'sd' in s else '') for s in held)


def tell(profile):
    text = profile['nfInstanceName']
    for form, services in (('array', profile.get('nfServices')),
                           ('map', profile.get('nfServiceList'))):
        if services is not None:
            entries = services.values() if form == 'map' else services
            text += f' {form}=' + ','.join(sorted(s['serviceName'] for s in entries))
    return text + (f' slices={slices(profile)}' if slices(profile) else '')


body = sys.stdin.read()
try:
    answer = json.loads(body)
    found = answer['nfInstances'] if 'nfInstances' in answer else [answer]
    told = ' + '.join(sorted(map(tell, found))) or '-'
    print(told + (f" of {answer['numNfInstComplete']}" if 'numNfInstComplete' in answer else ''))
except (ValueError, KeyError, TypeError, AttributeError):
    print('none:', ' '.join(body.split())[:200])
