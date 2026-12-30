#!/usr/bin/env python3
"""What one request of verify-n32 gave, in the columns of cases.txt.

Usage: seen.py DIR NAME WHY
       seen.py DIR NAME        only "status cause via", of NAME.txt alone

DIR has, of the request NAME and the subscription sent after it (NAME.after):

  NAME.txt, NAME.after.txt   the answer with its headers and curl's own line
  NAME.sent                  what identifies the body that was sent: the callback URI of
                             a subscription, or sha256=<hash> or parts=<hash>; or
                             path=<the last segment of the path>
  NAME.nrf, NAME.target      what the two home NFs logged in the meantime
  NAME.sepp                  what the home SEPP logged in the meantime

Prints "status cause via location arrived target", then WHY if the answer's detail or the
home SEPP's log has it, else the detail that there was. Exit 3 if the logs do not have
the subscription NAME.after yet.
"""
import json
import os
import re
import sys

SEPP = '2.0 SEPP-sepp.5gc.mnc{}.mcc{}.3gppnetwork.org'
HOME, VISITED = SEPP.format('070', '999'), SEPP.format('001', '001')
VIA = {f'{HOME}, {VISITED}': 'both', f'{VISITED}, {HOME}': 'back', HOME: 'home', VISITED: 'visited', None: '-'}
SUBSCRIPTIONS = '/nnrf-nfm/v1/subscriptions'
REDIRECT = 'https://udm2.5gc.mnc070.mcc999.3gppnetwork.org:7444' + SUBSCRIPTIONS
# curl's exit codes for a connection that the server ends in the TLS handshake. With
# TLS 1.3 the client sees that at its first read or write, not in the handshake. A
# server that is not there is 7, a timeout 28.
TLS_REFUSED = (16, 35, 52, 55, 56, 92)
TRAILER = re.compile(r'\n?\[curl\] status=(\d+) exit=(\d+)\s*\Z')


def read(directory, name):
    try:
        with open(os.path.join(directory, name), newline='', errors='replace') as f:
            return f.read()
    except OSError:
        return ''


def answer(text):
    """status, headers, body (a dict) of an answer; the status is a word without one."""
    end = TRAILER.search(text)
    if not end:
        return 'no-curl', {}, {}
    status, code = end[1], int(end[2])
    if status == '000':
        return 'tls' if code in TLS_REFUSED else f'curl-{code}', {}, {}
    head, _, body = text[:end.start()].replace('\r\n', '\n').partition('\n\n')
    fields = (line.partition(':') for line in head.split('\n')[1:])
    headers = {name.strip().lower(): value.strip() for name, _, value in fields}
    try:
        body = json.loads(body)
    except ValueError:
        body = {}
    return status, headers, body if isinstance(body, dict) else {}


def seen(directory, name, why):
    """The line to print, or None if the logs are not complete."""
    status, headers, body = answer(read(directory, f'{name}.txt'))
    after, _, created = answer(read(directory, f'{name}.after.txt'))
    if after != '201':
        return f'the subscription after it was answered {after}, not 201'
    nrf, target = read(directory, f'{name}.nrf'), read(directory, f'{name}.target')
    if f'Created subscription: {created.get("subscriptionId")} ' not in nrf:
        return None
    # The one after it is not counted.
    requests = nrf.count('] Subscription Create\n') + nrf.count('] NF Discovery: ') + target.count('[target] request: ') - 1

    via = headers.get('via')
    location, ident = headers.get('location'), body.get('subscriptionId')
    if location is None:
        location = '-'
    elif ident and location.endswith(f'{SUBSCRIPTIONS}/{ident}') and f'Created subscription: {ident} ' in nrf:
        location = 'nrf'
    elif location == REDIRECT:
        location = 'redirect'
    sent, arrived = read(directory, f'{name}.sent').strip(), '-'
    if isinstance(body.get('nfInstances'), list) and 'NF Discovery: target=AMF, requester=SMF' in nrf:
        arrived = 'query'
    elif sent and (body.get('nfStatusNotificationUri') == sent or sent in target.split()):
        arrived = 'body'
    elif sent.startswith('path=') and body.get('detail') == f'NF instance {sent[5:]} not found':
        # Only the NRF writes this; it logs such a request at debug level.
        arrived, requests = 'path', requests + 1
    detail = str(body.get('detail', '-'))
    if why != '-' and why in detail + '\n' + read(directory, f'{name}.sepp'):
        detail = why
    elif status[0] == '2' or status[0] == '3':
        detail = '-'
    cause = str(body.get('cause', '-'))
    return ' '.join([status, cause, VIA.get(via, repr(via)), location, arrived, str(requests), detail])


def main(argv):
    if len(argv) == 3:
        status, headers, body = answer(read(*argv[1:2], f'{argv[2]}.txt'))
        print(status, body.get('cause', '-'), VIA.get(headers.get('via'), repr(headers.get('via'))))
        return 0
    if len(argv) != 4:
        sys.exit(__doc__)
    line = seen(*argv[1:])
    if line is None:
        return 3
    print(line)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
