#!/usr/bin/env python3
"""The answer of the NRF on stdin, in the last column of cases.txt.

An answer that is no SearchResult, no NFProfile and no answer to a token request is told as `none:` and its beginning.
"""
import base64
import json
import os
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


def token_for(answer):
    """The audience of an access token: an NF type, or NFs by their names."""
    claims = answer['access_token'].split('.')[1]
    audience = json.loads(base64.urlsafe_b64decode(claims + '=' * (-len(claims) % 4)))['aud']
    if isinstance(audience, str):
        return 'token for all ' + audience
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'profiles.json')) as f:
        names = {p['nfInstanceId']: p['nfInstanceName'] for p in json.load(f)['profiles']}
    return 'token for ' + ' + '.join(sorted(names[i] for i in audience))


body = sys.stdin.read()
try:
    answer = json.loads(body)
    if 'access_token' in answer or 'error' in answer:
        print(token_for(answer) if 'access_token' in answer else f"refused {answer['error']}")
        sys.exit()
    found = answer['nfInstances'] if 'nfInstances' in answer else [answer]
    told = ' + '.join(sorted(map(tell, found))) or '-'
    print(told + (f" of {answer['numNfInstComplete']}" if 'numNfInstComplete' in answer else ''))
except (ValueError, KeyError, TypeError, AttributeError):
    print('none:', ' '.join(body.split())[:200])
