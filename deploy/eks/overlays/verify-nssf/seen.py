#!/usr/bin/env python3
"""The answer of the NSSF on stdin, its status on the last line, in the last column of cases.txt.

An answer that is none of those is told as its status and its beginning.
"""
import json
import sys

SERVING = 'http://127.0.0.1:7777'  # the NRF of the slices of the serving PLMN, not told


def ssts(items, key=None):
    return ','.join(str((i[key] if key else i)['sst']) for i in items)


def area(entry):
    tacs = [t['tac'] for t in [entry['tai'], *entry.get('taiList', [])]]
    for network in entry.get('taiRangeList', []):
        tacs += [r.get('pattern') or f"{r['start']}-{r['end']}" for r in network['tacRangeList']]
    text = '+'.join(tacs) + '=' + ssts(entry['supportedSnssaiList'])
    for home in entry.get('restrictedSnssaiList', []):
        plmn = home['homePlmnId']
        text += f" closed={plmn['mcc']}-{plmn['mnc']}:{ssts(home['sNssaiList'])}"
    return text


def tell(v):
    if 'cause' in v:
        return v['cause']
    if 'authorizedNssaiAvailabilityData' in v:
        return ' + '.join(map(area, v['authorizedNssaiAvailabilityData']))
    parts = ['allowed=' + ssts(v['allowedNssaiList'][0]['allowedSnssaiList'], 'allowedSnssai')]
    rejected = v.get('rejectedNssaiInPlmn', []) + v.get('rejectedNssaiInTa', [])
    if rejected:
        parts.append('rejected=' + ssts(rejected))
    nrf = v.get('nsiInformation', {}).get('nrfId')
    if nrf not in (None, SERVING):
        parts.append('nrf=' + nrf)
    if 'configuredNssai' in v:
        parts.append('configured=' + ssts(v['configuredNssai'], 'configuredSnssai'))
    for info in v.get('nsagInfos', []):
        parts.append(f"nsag={','.join(map(str, info['nsagIds']))}:{ssts(info['snssaiList'])}")
    return ' '.join(parts)


body, _, status = sys.stdin.read().rstrip('\n').rpartition('\n')
try:
    print(status, tell(json.loads(body)))
except (ValueError, KeyError, TypeError, AttributeError, IndexError):
    print(status or '-', 'none:', ' '.join(body.split())[:200])
