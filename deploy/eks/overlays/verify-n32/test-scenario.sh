#!/usr/bin/env bash
# Self-tests of verify-n32, no cluster (CI runs every overlay's):
#   1. pki.sh: each certificate is of the CA it should be of, each SEPP has the revocation
#      lists for its peers, and no CA key is left;
#   2. target.sh: against a stub openssl, it takes a request apart and answers it;
#   3. scenario.sh against a stub kubectl that answers like the SEPPs and the home NFs:
#      it passes, each request has what cases.txt says, one case can be run alone, and it
#      fails on each request that is answered otherwise, on a refused request that reaches
#      a home NF, on a followed redirect, on an altered body, and on a bad start;
#   4. the render: ClusterIP, no NF started before its certificates, the production
#      profile, no privilege, and each peer with its own CA and PLMN ID.
# Needs kubectl (kustomize only), openssl and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stubs expand later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

# --- 1. pki.sh -----------------------------------------------------------------------
"${here}/pki.sh" "${T}/pki" && ok "pki.sh runs" || nok "pki.sh runs"
issuer() { openssl x509 -in "${T}/pki/$1.crt" -noout -issuer | sed 's/.*CN *= *//'; }
names() { openssl x509 -in "${T}/pki/$1.crt" -noout -text | grep -o 'DNS:[^,]*'; }
while read -r cert ca name; do
  [[ "$(issuer "${cert}")" == "verify-n32 ${ca} CA" && "$(names "${cert}")" == "DNS:${name}.3gppnetwork.org" ]] \
    && ok "${cert} is ${name}, of the ${ca} CA" || nok "${cert}: $(issuer "${cert}"), $(names "${cert}")"
done <<'CERTS'
sepp-home/sepp home sepp.5gc.mnc070.mcc999
sepp-home/nrf home nrf.5gc.mnc070.mcc999
sepp-home/udm home udm.5gc.mnc070.mcc999
sepp-visited/sepp visited sepp.5gc.mnc001.mcc001
sepp-visited/nrf visited nrf.5gc.mnc001.mcc001
n32-peer/visited visited sepp.5gc.mnc001.mcc001
n32-peer/other other sepp.5gc.mnc002.mcc002
n32-peer/wrong-ca other sepp.5gc.mnc001.mcc001
n32-peer/nf visited amf.5gc.mnc001.mcc001
n32-peer/revoked other sepp.5gc.mnc002.mcc002
CERTS
# lists SEPP CA...: whether the SEPP has a revocation list of each CA, in that order, with a
# good signature. (LibreSSL cannot verify certificates that name a URN.)
lists() {
  local at="${T}/pki/$1" ca i=0 one; shift
  [[ "$(grep -c 'BEGIN X509 CRL' "${at}/peer-crls.pem")" == "$#" ]] || return 1
  for ca in "$@"; do
    i=$((i + 1))
    one="$(awk -v n="${i}" '/BEGIN X509 CRL/ {k++} k == n' "${at}/peer-crls.pem")"
    openssl crl -noout -CAfile "${at}/${ca}-ca.crt" 2>&1 <<<"${one}" | grep -q 'verify OK' || return 1
  done
}
lists sepp-home visited other && ok "the home SEPP has the lists of the CAs of its peers" || nok "the lists of the home SEPP"
lists sepp-visited home && ok "the visited SEPP has the list of the home CA" || nok "the list of the visited SEPP"
revoked="$(awk '/BEGIN X509 CRL/ {k++} k == 2' "${T}/pki/sepp-home/peer-crls.pem" | openssl crl -noout -text | sed -n 's/.*Serial Number: *//p')"
[[ "serial=${revoked}" == "$(openssl x509 -in "${T}/pki/n32-peer/revoked.crt" -noout -serial)" ]] \
  && ok "only n32-peer/revoked is revoked" || nok "revoked: ${revoked}"
# The lists for --n32-crl-host.
L="${T}/pki/lists"
serials() { openssl crl -inform DER -in "${L}/$1.crl" -noout -text | sed -n 's/.*Serial Number: *//p' | sort | xargs; }
serial_of() { openssl x509 -in "${T}/pki/n32-peer/$1.crt" -noout -serial | cut -d= -f2; }
for c in home:sepp-visited/home visited:sepp-home/visited other:sepp-home/other other-next:sepp-home/other; do
  openssl crl -inform DER -in "${L}/${c%%:*}.crl" -noout -CAfile "${T}/pki/${c#*:}-ca.crt" 2>&1 | grep -q 'verify OK' \
    && ok "the list ${c%%:*} is signed by its CA" || nok "the list ${c%%:*}"
done
[[ "$(serials other)" == "$(serial_of revoked)" && "$(serials other-next)" == "$(printf '%s\n' "$(serial_of revoked)" "$(serial_of other)" | sort | xargs)" ]] \
  && ok "the next list also names n32-peer/other" || nok "lists: $(serials other), $(serials other-next)"
python3 - "$(openssl crl -inform DER -in "${L}/other.crl" -noout -nextupdate | cut -d= -f2)" <<'PY' && ok "the first list of 002-02 ends within 10 minutes" || nok "the end of the first list"
import calendar, sys, time
left = calendar.timegm(time.strptime(sys.argv[1], '%b %d %H:%M:%S %Y GMT')) - time.time()
assert 400 < left <= 600, left
PY
openssl x509 -in "${T}/pki/n32-peer/other.crt" -noout -text | grep -q 'URI:http://n32-crl:8080/other.crl' \
  && ok "a certificate names the list of its CA" || nok "no distribution point"
[[ -z "$(find "${T}/pki" -name '*ca*.key' ! -name wrong-ca.key)" && ! -e "${T}/pki/ca" ]] \
  && ok "no CA key is left" || nok "a CA key is left"

# --- 2. target.sh ----------------------------------------------------------------------
# The stub writes the request, in two parts, and keeps what target.sh answers.
mkdir -p "${T}/tls" "${T}/work"
REAL_OPENSSL="$(command -v openssl)"; export REAL_OPENSSL
cat >"${T}/tls/openssl" <<'STUB'
#!/usr/bin/env bash
[[ "$1" == s_server ]] || exec "${REAL_OPENSSL}" "$@"
[[ ! -e "${STUB_DIR}/served" ]] || exec sleep 60
touch "${STUB_DIR}/served"
printf '%s\n' "$@" >"${STUB_DIR}/args"
head -c 60 "${STUB_DIR}/request"; sleep 0.3; tail -c +61 "${STUB_DIR}/request"
head -c "$(cat "${STUB_DIR}/length")" >"${STUB_DIR}/answer"
STUB
chmod +x "${T}/tls/openssl"
target() { # STATUS BODY [PARTS] [URIS]
  local d="${T}/work/$1" pid
  rm -rf "${d}"
  mkdir -p "${d}"
  python3 - "${d}" "$1" "$2" <<'PY'
import sys
d, status, body = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode()
f = lambda kind, flags, stream, data=b'': len(data).to_bytes(3, 'big') + bytes([kind, flags]) + stream.to_bytes(4, 'big') + data
# SETTINGS, WINDOW_UPDATE, HEADERS, and the body in two DATA frames.
open(f'{d}/request', 'wb').write(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + f(4, 0, 0, b'\0\2\0\0\0\0') + f(8, 0, 0, b'\0\1\0\0')
                                 + f(1, 4, 1, b'\x83\x87') + f(0, 0, 1, body[:5]) + f(0, 1, 1, body[5:]))
head = b'\x08\x03' + status + (b'' if status == b'204' else b'\x0f\x1f\x09https://x')
want = f(4, 0, 0) + f(4, 1, 0) + f(1, 5, 1, head) + f(7, 0, 0, b'\0\0\0\1\0\0\0\0')
open(f'{d}/want', 'wb').write(want)
open(f'{d}/length', 'w').write(str(len(want)))
PY
  STUB_DIR="${d}" WORK="${d}" PKI=/pki PATH="${T}/tls:${PATH}" bash "${here}/target.sh" 7444 https://x >"${d}/log" 2>&1 &
  pid=$!
  for _ in $(seq 50); do [[ -s "${d}/answer" ]] && break; sleep 0.1; done
  kill "${pid}"; wait "${pid}" 2>/dev/null
  if cmp -s "${d}/answer" "${d}/want" && grep -qxF "[target] request: ${#2} bytes${3:-} sha256=$(printf '%s' "$2" | openssl dgst -sha256 -r | cut -d' ' -f1)" "${d}/log" \
    && [[ "$(sed -n 's/^\[target\] uris: //p' "${d}/log")" == "${4:-}" ]]; then
    ok "target.sh answers $1 and logs the hash of the body"
  else nok "target.sh, $1: $(cat "${d}/log")"; fi
}
# A multipart body also has the hash of what is between its delimiters.
target 204 $'--b1\r\nA: b\r\n\r\nx\ny\r\n--b1\r\n\r\nz\r\n--b1--\r\n' " parts=$(printf '\r\nA: b\r\n\r\nx\ny\r\n\r\n\r\nz\r\n--\r\n' | openssl dgst -sha256 -r | cut -d' ' -f1)"
target 307 'body with redirect-307 in it'
target 308 'body with redirect-308 in it'
target 204 '{"a":"https://x.y:1/b","c":["http://[::1]:2"]}' '' 'https://x.y:1 http://[::1]:2'
target 204 'another body'
grep -qx -- -Verify "${T}/work/204/args" && ok "target.sh requires a client certificate" || nok "target.sh takes any client"

# --- 3. scenario.sh ----------------------------------------------------------------------
mkdir "${T}/bin"
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env python3
"""Answers as cases.txt says, and keeps its calls and the logs in STUB_DIR/<case that
runs>. STUB_BREAK: secret | patch | target | nrf | handshake | leak | restart | stays | first |
second (no failed first or no second handshake of the visited SEPP), or
<request>:<fault>, where a request is answered otherwise. check() has the faults of the checks
that are no request of cases.txt."""
import base64, hashlib, json, os, re, sys
args = sys.argv[3:]  # -n NAMESPACE
D, BREAK, CASE = (os.environ.get(k, '') for k in ('STUB_DIR', 'STUB_BREAK', 'VERIFY_CASE'))
D = os.path.join(D, CASE)
os.makedirs(D, exist_ok=True)
path = lambda name: os.path.join(D, name)
def text(name):
    return open(path(name)).read() if os.path.exists(path(name)) else ''
def add(name, line):
    with open(path(name), 'a') as f:
        f.write(line + '\n')
add('calls', ' '.join(args))
SEPP = 'sepp.5gc.mnc{}.mcc{}.3gppnetwork.org'
HOME, VISITED = SEPP.format('070', '999'), SEPP.format('001', '001')
if args[0] == 'create':
    sys.exit(BREAK == 'secret' or not os.path.isdir(args[4].split('=')[1]))
elif args[0] == 'label':
    sys.exit(args[3:] != ['nextg.io/scenario=verify-n32'])
elif args[0] == 'patch':
    sys.exit(BREAK == 'patch')
elif args[0] == 'get' and args[1].startswith('deployment/'):
    print('' if BREAK == 'args' else '["-c", "x", "--n32-crl", "%s", "--n32f-target-port", "7443"]' % args[1][11:], end='')
    sys.exit(0)
elif args[0] in ('scale', 'rollout'):
    if args[1:] == ['deployment/sepp-visited', '--replicas=1'] and CASE == 'prins' and BREAK != 'silent':
        add('sepp', f'[t WARN  nextgcore_seppd::n32c_handler] [{VISITED}] the modification policy of the peer SEPP is not the peerModifiable of --peer-intermediary: x')
    if args[1:] == ['deployment/sepp-visited', '--replicas=' + '10'[BREAK != 'early']] and BREAK != 'untold':
        add('sepp', '[t INFO  nextgcore_seppd::n32_server] N32-f context 1 terminated: context and keys deleted')
    if args[1:] == ['deployment/sepp-home', '--replicas=0']:
        for log in ('nrf', 'sepp', 'target'):  # a new pod has new logs
            open(path(log), 'w').close()
    sys.exit(0)
elif args[0] == 'logs':
    if args[1] == 'deploy/sepp-visited':
        if BREAK != 'handshake':
            if (CASE.startswith('recovery') or CASE == 'crl') and BREAK != 'first':
                print(f'[t ERROR nextgcore_seppd::peer_link] Peer SEPP [{HOME}] handshake failed, trying again: x')
            mode = 'PRINS (keys established)' if CASE.endswith('prins') else 'TLS'
            pods = 1 + (BREAK != 'second' and text('calls').count('scale deployment/sepp-home --replicas=0'))
            print(f'[t INFO  nextgcore_seppd::n32_server] [{HOME}] N32-c handshake complete: {mode}\n' * pods, end='')
        if BREAK == 'leak':
            print('GET /x?supi=imsi-001010000000001')
    else:
        if args[3] == 'target' and BREAK != 'target':
            print('[target] listening on 7444')
        if args[3] == 'nrf' and BREAK != 'nrf':
            print('[t INFO  nextgcore_nrfd] SBI HTTP/2 HTTPS server listening on 127.0.0.1:7443')
        sys.stdout.write(text(args[3]))
    sys.exit(0)
elif args[0] == 'delete':
    sys.exit(0)
elif args[0] == 'get' and args[-1] == 'name':
    print('pod/x' if BREAK == 'stays' else '', end='')
    sys.exit(0)
elif args[0] == 'get':
    print(f'sepp=0 nrf={int(BREAK == "restart")} target=0 sepp=0 nrf=0 peer=0 crl=0 ', end='')
    sys.exit(0)
def reply(status, head={}, answer=None):
    if status == 'tls':
        print('\n[curl] status=000 exit=56')
        sys.exit(56)
    print(f'HTTP/2 {status} \r\n' + ''.join(f'{k}: {v}\r\n' for k, v in head.items()) + '\r\n'
          + (json.dumps(answer) if answer else '') + f'\n[curl] status={status} exit=0')
    sys.exit(0)
def check():
    """The requests of the checks: by what they are, as the programs would answer."""
    url, given = args[-1], [a for i, a in enumerate(args) if args[i - 1] in ('-H', '--data-urlencode')]
    of = lambda name, sep: next((a.split(sep, 1)[1] for a in given if a.split(sep)[0] == name), '')
    crt, body = os.path.basename(args[args.index('--cert') + 1]), sys.stdin.read()
    add('checks', ' '.join([args[2], crt, url]))
    root, both = of('3gpp-Sbi-Target-apiRoot', ': '), {'via': f'2.0 SEPP-{HOME}, 2.0 SEPP-{VISITED}'}
    name = lambda n, host, port, fault: f'https://{host}:{port}' if BREAK == fault else f'https://{n * 63}.{n * 9}.hidden.{host.split(".", 1)[1]}:{port}'
    nrf, home, visited = f'nrf.{VISITED[5:]}', HOME[5:], VISITED[5:]
    if '/nf-instances/' in url:
        nf = json.loads(body)
        assert (nf['nfType'], crt, args[2]) in (('UDM', 'udm.crt', 'deploy/sepp-home'), ('AMF', 'nf.crt', 'deploy/n32-peer')), nf
        assert (nf['nfType'] == 'UDM') == bool(of('Authorization', ': '))
        reply(201 if BREAK != 'unregistered' or nf['nfType'] == 'AMF' else 401, {}, nf)
    if url.endswith('/oauth2/token'):
        assert json.loads(of('targetPlmn', '=')) == {'mcc': '999', 'mnc': '70'} and of('targetNfType', '=') == 'UDM'
        if of('scope', '=') != 'nudm-sdm' and BREAK != 'any-scope':
            reply(400, {}, {'error': 'invalid_scope'})
        claims = {'iss': 'x09' if BREAK == 'own-token' else 'x02', 'sub': 'x06', 'aud': 'UDM', 'scope': of('scope', '='),
                  'consumerPlmnId': {'mcc': '001', 'mnc': '01'}, 'producerPlmnId': {'mcc': '999', 'mnc': '70'}}
        if BREAK == 'no-plmn':
            del claims['consumerPlmnId']
        reply(200, {}, {'access_token': 'eyJ4Ijox.' + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=') + '.c2ln'})
    if 'redirect-307' in body:
        assert nrf in body and '//198.51.100.7:8080' in body
        # The home NF gets the members in another order.
        amf = 'https://198.51.100.7:8080' if BREAK == 'bare-address' else name('b', 'x.' + visited, 8080, None)
        add('target', '[target] uris: ' + amf + ' ' + name('a', nrf, 7443, 'bare-name'))
        reply(307, dict(both, location=name('c', f'udm2.{home}', 7444, 'bare-location') + '/nnrf-nfm/v1/subscriptions'))
    if url.endswith('/bootstrapping'):
        assert args[2] == 'deploy/sepp-home' and crt == 'udm.crt'
        if root != name('a', nrf, 7443, 'bare-name') and BREAK != 'forged-taken':
            reply(400)
        if BREAK == 'lost':
            reply(404, {'via': f'2.0 SEPP-{HOME}'})
        reply(200, {'via': f'2.0 SEPP-{VISITED}, 2.0 SEPP-{HOME}'}, {'self': name('a', nrf, 7443, 'bare-link') + '/bootstrapping'})
    if 'n32c-handshake' in url:
        assert crt in ('other.crt', 'revoked.crt') and json.loads(body)['sender'] == SEPP.format('002', '002')
        renewed = len(text('lists').splitlines()) == 4 and BREAK != 'not-renewed'
        if BREAK == 'not-fetched' or crt == 'revoked.crt' and BREAK != 'revoked-taken' or crt == 'other.crt' and renewed:
            why = 'UnknownRevocationStatus' if BREAK in ('not-fetched', 'ended') else 'Revoked'
            if crt == 'other.crt': # one line in a minute, and that is it
                add('sepp', f'[t WARN  nextgcore_sbi::tls] client certificate refused: ["{SEPP.format("002", "002")}"]: against the CA of that name: invalid peer certificate: {why} (0 more')
            reply('tls')
        reply(200, {}, {'selectedSecCapability': 'TLS'})
    assert url.endswith('/nnrf-nfm/v1/subscriptions') and crt == 'nf.crt', args
    reply(403 if BREAK == 'cut-off' else 201, both, {'subscriptionId': 'x'})
if args[4] == 'crl':
    assert args[:6] == ['exec', '-i', 'deploy/n32-peer', '-c', 'crl', '--'] and sys.stdin.buffer.read(1) == b'0'
    add('lists', re.search(r'/www/(\w+)\.crl$', args[-1])[1])
    sys.exit(BREAK == 'publish')
rows = [r.split(None, 10) for r in open(os.environ['STUB_CASES']) if r.strip() and r[0] != '#']
rows = [r for r in rows if r[1] == CASE or CASE == 'tls' and r[1] != 'prins' and r[1][:8] != 'recovery']
i = len(text('sent').splitlines())
if i == 2 * len(rows):
    check()
assert args[:6] == ['exec', '-i', 'deploy/n32-peer', '-c', 'peer', '--'], args
name, _, to, cert, status, cause, via, location, arrived, _, why = rows[i // 2]
why, after = why.strip(), i % 2 == 1
fault = BREAK.partition(':')[2] if BREAK.partition(':')[0] == name else ''
if after:
    name, status, cause, via, location, arrived, why = f'{name}.after', '201', '-', 'home', 'nrf', 'body', '-'
    if fault == 'after':
        status, cause = '403', 'CONTEXT_NOT_FOUND'
    fault = ''
body = sys.stdin.buffer.read()
add('sent', name)
with open(path(f'{name}.args'), 'w') as f:
    f.write('\n'.join(args[6:]) + '\n')
with open(path(f'{name}.body'), 'wb') as f:
    f.write(body)
URI = 'https://udm2.5gc.mnc070.mcc999.3gppnetwork.org:7444/nnrf-nfm/v1/subscriptions'
if fault == 'refused':
    status, cause, via, location, arrived = '403', 'CONTEXT_NOT_FOUND', '-', '-', '-'
elif fault in ('forwarded', 'followed'):
    status, cause, why, location, arrived = '201', '-', '-', 'nrf', 'body'
    if fault == 'followed':
        add('target', '[target] request: 1 bytes sha256=' + hashlib.sha256(body).hexdigest())
head, answer = {}, {}
subscribed = fault == 'reached' or status == '201'
if subscribed:
    ident = f'{i:08x}-0000-4000-8000-000000000000'
    add('nrf', '[t INFO  nextgcore_nrfd] Subscription Create')
    add('nrf', f'[t INFO  nextgcore_nrfd] Created subscription: {ident} (validity=86400s)')
if status == '201':
    uri = 'https://x/verify' if fault == 'altered' else json.loads(body)['nfStatusNotificationUri']
    answer = {'nfStatusNotificationUri': uri, 'subscriptionId': ident}
    head['location'] = f'/nnrf-nfm/v1/subscriptions/{ident}'
elif status == '200':
    add('nrf', '[t INFO  nextgcore_nrfd] NF Discovery: target=AMF, requester=' + ('' if fault == 'altered' else 'SMF'))
    answer = {'nfInstances': []}
elif arrived == 'body':
    got = body + b'x' * (fault == 'altered')
    parts = ' parts=' + hashlib.sha256(got.replace(b'--n32', b'')).hexdigest() if name == 'prins-multipart' else ''
    add('target', f'[target] request: {len(body)} bytes{parts} sha256=' + ('-' if parts else hashlib.sha256(got).hexdigest()))
    if location == 'redirect':
        head['location'] = URI
elif arrived == 'path':
    answer = {'status': 404, 'cause': cause, 'detail': 'NF instance ' + ('%69' if fault == 'altered' else 'i') + 'msi-001010000000001 not found'}
    if fault != 'reason':
        add('sepp', f'[t INFO  nextgcore_seppd::n32_server] {why} (peer')
elif status[0] == '4':
    answer = {'status': int(status), 'detail': 'another reason' if fault == 'reason' else f'x {why} x'}
    if cause != '-':
        answer['cause'] = 'X' if fault == 'cause' else cause
elif fault != 'reason':
    add('sepp', f'[t WARN  nextgcore_sbi::tls] client certificate refused: {why}: UnknownIssuer')
if status[0] in '23' and why != '-' and fault != 'reason':
    add('sepp', f'[t INFO  nextgcore_seppd::n32_server] {why} (peer')
if via != '-':
    head['via'] = {'home': f'2.0 SEPP-{HOME}', 'visited': f'2.0 SEPP-{VISITED}', 'both': f'2.0 SEPP-{HOME}, 2.0 SEPP-{VISITED}'}[via]
if fault in head:
    del head[fault]
if name == 'rate':
    print('HTTP/2 200 \r\n\r\n{}\n[curl] status=200 exit=0')
if status == 'tls':
    print('\n[curl] status=000 exit=' + ('7' if fault == 'absent' else '56'))
    sys.exit(56)
print(f'HTTP/2 {status} \r\n' + ''.join(f'{k}: {v}\r\n' for k, v in head.items()) + '\r\n' + (json.dumps(answer) if answer else ''), end='')
print(f'\n[curl] status={status} exit=0')
if name == 'rate':
    print('HTTP/2 200 \r\n\r\n{}\n[curl] status=200 exit=0')
STUB
# Time passes only in `sleep`, so a timeout is quick to reach.
printf '#!/usr/bin/env bash\necho $(($(cat "${STUB_DIR}/now") + $1)) >"${STUB_DIR}/now"\n' >"${T}/bin/sleep"
printf '#!/usr/bin/env bash\ncat "${STUB_DIR}/now"\n' >"${T}/bin/date"
chmod +x "${T}"/bin/*
run() { # NAME CASE [BREAK]: scenario.sh with the stub; its output in $T/NAME/log
  local d="${T}/$1"
  mkdir -p "${d}/stub" "${d}/out"; echo 0 >"${d}/stub/now"
  PATH="${T}/bin:${PATH}" STUB_DIR="${d}/stub" STUB_CASES="${here}/cases.txt" STUB_BREAK="${3:-}" \
    NAMESPACE=t VERIFY_POLL=10 VERIFY_CASE="$2" OUT="${d}/out" "${here}/scenario.sh" >"${d}/log" 2>&1
  echo $? >"${d}/rc"
  return "$(cat "${d}/rc")"
}
# A run that must fail and say TEXT: planned with fails, all run by judge, eight at a time.
planned=()
fails() { planned+=("$2|${3:-}|$1"); } # TEXT CASE [BREAK]
judge() {
  local plan c b text d i=0
  for plan in "${planned[@]}"; do
    IFS='|' read -r c b _ <<<"${plan}"
    run "${c}-${b//:/-}" "${c}" "${b}" &
    ((++i % 8)) || wait
  done
  wait
  for plan in "${planned[@]}"; do
    IFS='|' read -r c b text <<<"${plan}"
    d="${T}/${c}-${b//:/-}"
    if [[ "$(cat "${d}/rc")" != 0 ]] && grep -qF -- "${text}" "${d}/log" \
      && { [[ "${text}" != "FAIL "* ]] || [[ "$(grep -c '^FAIL' "${d}/out/scenario/results.txt")" == 1 ]]; }; then
      ok "fails: ${c} ${b}"
    else nok "fails: ${c} ${b}"; cat "${d}/log"; fi
  done
}
total="$(grep -vE '^(#|$)' "${here}/cases.txt" | awk '$2 !~ /^(prins|recovery-.*)$/' | wc -l | tr -d ' ')"
total=$((total + 4)) # token-other-plmn
run good all && grep -qxF "[scenario] PASS: ${total} checks" "${T}/good/log" \
  && grep -qxF '[scenario] PASS: 13 checks' "${T}/good/log" && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
[[ "$(grep -cE '^\[scenario\] case [a-z-]+: PASS$' "${T}/good/log")" == 18 ]] && ok "18 cases" || nok "18 cases"
grep -qxF '[scenario] PASS: tls recovery-tls hiding-tls crl prins recovery-prins hiding-prins' "${T}/good/log" && ok "seven runs" || nok "seven runs"
stopped="$(sed -nE 's/^(scale|delete|get) (deployment.|secret )?(sepp-home|pods).*/\1/p' "${T}/good/stub/all/calls" | xargs)"
[[ "${stopped}" == "get scale delete get scale delete get scale delete get scale delete get scale delete get scale delete get" ]] && ok "new pods for each run" || nok "between the runs: ${stopped}"
# added DIR: the arguments that each patch adds to those of the render, "NAME: ARGUMENT..."; and
# "- ARGUMENT..." for what it leaves out.
added() {
  sed -n '/^patch/{s/^patch deployment.\([^ ]*\) --type=json -p /\1 /;p;}' "$1/calls" | python3 -c '
import json, sys
for line in sys.stdin:
    name, _, ops = line.partition(" ")
    (op,) = json.loads(ops)
    assert (op["op"], op["path"]) == ("replace", "/spec/template/spec/containers/0/args")
    base, value = ["-c", "x", "--n32-crl", name, "--n32f-target-port", "7443"], op["value"]
    out = [] if "--n32-crl" in value else base[2:4]
    kept = [a for a in base if a not in out]
    assert value[:len(kept)] == kept, value
    print(name + ":", *value[len(kept):], *["-", *out] if out else [])' | sed 's/5gc.mnc070.mcc999.3gppnetwork.org/HOME/g; s/5gc.mnc001.mcc001.3gppnetwork.org/VISITED/g'
}
K=/etc/nextgcore/pki/hiding.key
hide_home="--hide-domain HOME --hide-network 192.0.2.0/24 --topology-hiding-key ${K} --peer-sepp sepp.VISITED=https://sepp-visited:7778"
hide_visited="--hide-domain VISITED --hide-network 198.51.100.0/24 --topology-hiding-key ${K}"
prins_home="--prins --peer-security sepp.VISITED=prins" prins_visited="--prins --peer-security sepp.HOME=prins"
while IFS='|' read -r c home visited; do
  got="$(added "${T}/good/stub/${c}")"
  [[ "${got}" == "sepp-home:${home:+ ${home}}
sepp-visited:${visited:+ ${visited}}" ]] && ok "the arguments of ${c}" || nok "the arguments of ${c}: ${got}"
done <<ARGS
recovery-tls||
hiding-tls|${hide_home}|${hide_visited}
crl|--n32-crl-host n32-crl:8080 - --n32-crl sepp-home|--n32-crl-host n32-crl:8080 - --n32-crl sepp-visited
prins|${prins_home} --peer-intermediary sepp.VISITED=/etc/nextgcore/intermediary.json|${prins_visited}
recovery-prins|${prins_home}|${prins_visited}
hiding-prins|${prins_home} ${hide_home}|${prins_visited} ${hide_visited}
ARGS
[[ "$(xargs <"${T}/good/stub/crl/lists")" == "home visited other other" ]] && ok "the lists are published" || nok "the lists"
[[ "$(sed -nE 's/^(scale deployment.([^ ]*)|exec.*(crl|peer) -- (sh|curl)) .*/\2\3/p' "${T}/good/stub/crl/calls" | uniq | head -4 | xargs)" == "n32-peer crl sepp-home sepp-visited" ]] \
  && ok "the lists are there before the SEPPs" || nok "the order of crl"
A="${T}/good/stub/tls"
order="$(sed -n 's/^scale deployment\/\([^ ]*\) .*/\1/p' "${A}/calls" | xargs)"
grep -q '^patch' "${A}/calls" && nok "TLS mode has no patch" || ok "TLS mode has no patch"
[[ "${order}" == "sepp-home sepp-visited n32-peer" ]] && ok "the home SEPP starts first" || nok "started: ${order}"
grep -rqE 'eyJ|PRIVATE KEY' "${T}/good/out" "${T}/good/log" && nok "a key or a token is in the captures" || ok "no key and no token in the captures"

# What is sent. has NAME LINE...: the request has every line; lacks NAME TEXT...: none.
has() { local c="$1" t; shift; for t in "$@"; do grep -qxF -- "${t}" "${A}/${c}.args" || { nok "${c} has ${t}"; return; }; done; ok "the request ${c}"; }
lacks() { local c="$1" t; shift; for t in "$@"; do ! grep -qi -- "${t}" "${A}/${c}.args" || { nok "${c} has ${t}"; return; }; done; ok "${c} has no $*"; }
P=/etc/nextgcore/pki
VIA='Via: 2.0 SEPP-sepp.5gc.mnc001.mcc001.3gppnetwork.org'
NRF='3gpp-Sbi-Target-apiRoot: https://nrf.5gc.mnc070.mcc999.3gppnetwork.org:7443'
UDM='3gpp-Sbi-Target-apiRoot: https://udm.5gc.mnc070.mcc999.3gppnetwork.org:7444'
ORIGIN='3gpp-Sbi-Originating-Network-Id'
while read -r name _ to cert _; do
  [[ "${to}" == sepps ]] && at=::sepp-visited:7777 || at=::sepp-home:7778
  has "${name}" "${P}/${cert}.crt" "${P}/${cert}.key" "${at}"
done < <(grep -vE '^(#|$)' "${here}/cases.txt" | awk '$2 !~ /^(prins|recovery-.*)$/')
for c in get post direct other-cert wrong-ca revoked token-plmn origin-plmn; do has "${c}" "${NRF}"; done
for c in redirect-307 redirect-308 multipart; do has "${c}" "${UDM}"; done
for c in direct other-cert wrong-ca token-plmn origin-plmn multipart.after; do has "${c}" "${VIA}"; done
for c in direct other-cert wrong-ca multipart.after; do lacks "${c}" "${ORIGIN}"; done
# The consumer's token: the same one, and signed with the key that the NRF gets.
own="$(sed -n 's/^Authorization: Bearer //p' "${A}/get.args")"
[[ "${own}" == eyJ*.*.* ]] && ok "a token" || nok "the token of get"
for c in post direct register origin-plmn telescopic multipart.after; do has "${c}" "Authorization: Bearer ${own}"; done
[[ "$(grep -c '^Authorization' "${A}/token-plmn.args")" == 1 ]] && ok "one token in token-plmn" || nok "tokens in token-plmn"
python3 - "$(cat "${T}/pki/token")" "$(cat "${T}/pki/sepp-home/nrf-token.key")" <<'PY' && ok "the token of pki.sh" || nok "the token of pki.sh"
import base64, hashlib, json, subprocess, sys
token, key = sys.argv[1:]
dec = lambda s: base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
head, claims, signature = map(dec, token.split('.'))
assert len(key) == 64 and int(key, 16) and len(signature) == 64
assert json.loads(claims)['sub'].endswith('06') and json.loads(claims)['iss'].endswith('02')
# The key ID is the thumbprint of the public key that belongs to the NRF's file.
der = bytes.fromhex('303102010104 20' + key + 'a00a06082a8648ce3d030107')
public = subprocess.run(['openssl', 'ec', '-inform', 'DER', '-pubout', '-outform', 'DER'], input=der,
                        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
jwk = {'crv': 'P-256', 'kty': 'EC', 'x': enc(public[-64:-32]), 'y': enc(public[-32:])}
thumbprint = hashlib.sha256(json.dumps(jwk, separators=(',', ':')).encode()).digest()
assert json.loads(head)['kid'] == enc(thumbprint)
PY
has register PUT
lacks post "${VIA}"
lacks token-plmn "${ORIGIN}"
has origin-plmn "${ORIGIN}: 002-02"
for c in scp-named scp-plmn; do lacks "${c}" 3gpp-Sbi-Target-apiRoot; done
has scp-named '3gpp-Sbi-Scp-apiRoot: https://udm.5gc.mnc070.mcc999.3gppnetwork.org:7444'
has scp-plmn '3gpp-Sbi-Discovery-target-plmn-list: [{"mcc":"999","mnc":"70"}]'
has telescopic '3gpp-Sbi-Target-apiRoot: https://nrf--5gc--mnc070--mcc999--3gppnetwork--org--p7443.sepp.5gc.mnc001.mcc001.3gppnetwork.org'
claims="$(sed -n 's/^Authorization: Bearer [^.]*\.\([^.]*\)\..*/\1/p' "${A}/token-plmn.args" \
  | python3 -c 'import base64, json, sys; t = sys.stdin.read().strip(); print(json.loads(base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)))["consumerPlmnId"])')"
[[ "${claims}" == "{'mcc': '002', 'mnc': '02'}" ]] && ok "the token is of 002-02" || nok "the token: ${claims}"
sends() { [[ "$(cat "${A}/$1.body")" == "$2" ]] && ok "the body of $1" || nok "the body of $1: $(cat "${A}/$1.body")"; }
sends handshake-name '{"sender": "sepp.5gc.mnc001.mcc001.3gppnetwork.org", "supportedSecCapabilityList": ["TLS"], "plmnIdList": [{"mcc": "002", "mnc": "02"}]}'
sends handshake-plmn '{"sender": "sepp.5gc.mnc002.mcc002.3gppnetwork.org", "supportedSecCapabilityList": ["TLS"], "plmnIdList": [{"mcc": "001", "mnc": "01"}]}'
sends rate '{"sender": "sepp.5gc.mnc002.mcc002.3gppnetwork.org", "supportedSecCapabilityList": ["TLS"], "plmnIdList": [{"mcc": "002", "mnc": "02"}]}'
sends enc-block '{"verify": {"nested": [{"encBlockIndex": 0}]}}'
sends enc-block-escaped '{"verify": {"nested": [{"encBlock\u0049ndex": 0}]}}'
has rate 'https://sepp.5gc.mnc070.mcc999.3gppnetwork.org:7778/n32c-handshake/v1/exchange-capability?n=[1-300]'
sends redirect-308 '{"nfStatusNotificationUri": "https://amf.5gc.mnc001.mcc001.3gppnetwork.org/verify/redirect-308"}'
has multipart 'Content-Type: multipart/related; boundary=n32'
multipart() { python3 - "${A}/$1.body" "$2" <<'PY' && ok "the body of $1" || nok "the body of $1"; }
import sys
parts = open(sys.argv[1], 'rb').read().split(b'--n32')
assert len(parts) == 4 and parts[3] == b'--\r\n' and parts[1].endswith(b'\r\n\r\n' + sys.argv[2].encode() + b'\r\n')
head, data = parts[2].split(b'\r\n\r\n', 1)
assert b'Content-Id: n1' in head and data == bytes(range(256)) * 8 + b'\r\n'
PY
multipart multipart '{"empty": {}, "n1SmMsg": {"contentId": "n1"}}'

# PRINS mode: both SEPPs are set to it before they start, and the requests.
run prins prins && grep -qxF '[scenario] PASS: 13 checks' "${T}/prins/log" && ok "PRINS mode" || { nok "PRINS mode"; cat "${T}/prins/log"; }
A="${T}/prins/stub/prins"
[[ "$(sed -nE 's/^(patch|scale) .*/\1/p' "${A}/calls" | xargs)" == "patch patch scale scale scale scale scale" ]] && ok "set before they start" || nok "set before they start"
for c in prins-get prins-path prins-post prins-multipart prins-direct.after; do has "${c}" "${P}/nf.crt" ::sepp-visited:7777; lacks "${c}" "${VIA}"; done
for c in prins-direct prins-tls-offer; do has "${c}" "${P}/visited.crt" ::sepp-home:7778; done
has prins-direct "${NRF}" "${VIA}"
sends prins-tls-offer '{"sender": "sepp.5gc.mnc001.mcc001.3gppnetwork.org", "supportedSecCapabilityList": ["TLS"], "plmnIdList": [{"mcc": "001", "mnc": "01"}]}'
has prins-path 'https://sepp.5gc.mnc001.mcc001.3gppnetwork.org:7777/nnrf-nfm/v1/nf-instances/imsi-001010000000001?requester-features=1'
sends prins-redirect-307 '{"nfStatusNotificationUri":"https://amf.5gc.mnc001.mcc001.3gppnetwork.org/verify/prins-redirect-307"}'
multipart prins-multipart '{"empty":{},"n1SmMsg":{"contentId":"n1"}}'

# Recovery: the visited SEPP starts first and is not touched again; the home SEPP is stopped
# and started once more, after the first request.
run recovery recovery && grep -qxF '[scenario] PASS: recovery-tls recovery-prins' "${T}/recovery/log" && ok "recovery" || { nok "recovery"; cat "${T}/recovery/log"; }
for c in tls:3 prins:2; do
  A="${T}/recovery/stub/recovery-${c%:*}"
  order="$(sed -nE 's/^scale deployment.([^ ]*) --replicas=(.)/\1=\2/p; s/^exec .*/send/p' "${A}/calls" | uniq | xargs)"
  [[ "${order}" == "sepp-visited=1 sepp-home=1 n32-peer=1 send sepp-home=0 sepp-home=1 send" ]] && ok "the order of recovery-${c%:*}" || nok "the order of recovery-${c%:*}: ${order}"
  [[ "$(grep -cv after "${A}/sent")" == "${c#*:}" ]] && ok "the requests of recovery-${c%:*}" || nok "the requests of recovery-${c%:*}"
  for f in "${A}"/recovery-*[a-z].args; do grep -qxF ::sepp-visited:7777 "${f}" || [[ "${f}" == *.after.args ]] || nok "${f} goes through both SEPPs"; done
done

# One case alone, and each request answered otherwise: that one fails, and no other.
run alone redirect && grep -qxF '[scenario] PASS: 2 checks' "${T}/alone/log" && ok "one case alone" || { nok "one case alone"; cat "${T}/alone/log"; }
while read -r name case _ _ status _ _ _ _ _ why; do
  case "${status}" in
    201) faults="refused altered via location" ;;
    200) faults="refused altered via" ;;
    204) faults="refused altered via" ;;
    30*) faults="refused altered via location followed" ;;
    404) faults="refused altered via forwarded reached reason" ;;
    tls) faults="forwarded reached reason absent" ;;
    *) faults="forwarded reached reason" ;;
  esac
  [[ "${status}" != 2* && "${status}" != 3* || "${why}" == - ]] || faults+=" reason"
  for f in ${faults} after; do
    fails "FAIL ${case}/${name}: " "${case}" "${name}:${f}"
  done
done < <(grep -vE '^(#|$)' "${here}/cases.txt")
fails "FAIL token/token-plmn: " token token-plmn:cause
while read -r name case fault; do fails "FAIL ${case}/${name}: " "${case}" "${fault}"; done <<'FAULTS'
udm token-other-plmn unregistered
token token-other-plmn own-token
token token-other-plmn no-plmn
scope token-other-plmn any-scope
name hiding-tls bare-name
address hiding-tls bare-address
location hiding-tls bare-location
links hiding-tls bare-link
forged hiding-tls forged-taken
name hiding-prins bare-name
first crl first
revoked crl revoked-taken
reason crl ended
served crl cut-off
prins-policy/warnings prins silent
prins-stop/after prins untold
prins-stop/again prins cut-off
FAULTS
fails "hiding-tls/back: seen 404" hiding-tls lost
fails "crl/other: seen tls" crl not-fetched
fails "crl/renewed: seen 200" crl not-renewed
fails "prins-stop/before: seen ended" prins early
fails "cannot publish the revocation list home" crl publish
fails "cannot read the arguments of sepp-home" origin args
fails "cannot create Secret" origin secret
fails "cannot set the arguments of sepp-home" prins patch
fails "did not complete in PRINS mode" prins handshake
fails "the target NF does not listen" origin target
fails "the home NRF does not listen" origin nrf
fails "the N32-c handshake did not complete" origin handshake
fails "a subscriber identifier or a token is in sepp-visited.log" origin leak
fails "containers restarted" origin restart
fails "no case 'nothing'" nothing
fails "did not end" all stays
fails "hiding-prins: tls" all post:refused
fails "hiding-prins: prins" all prins-post:refused
fails "recovery-prins: recovery-tls" recovery recovery-tls-again:refused
fails "did not log a failed handshake" recovery-tls first
fails "no second handshake" recovery-tls second
fails "the home pod did not end" recovery-prins stays
judge

# --- 4. the render -----------------------------------------------------------------------
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/target.sh" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
for name in ('sepp-home', 'sepp-visited'):
    assert get('Service', name)['spec'].get('type', 'ClusterIP') == 'ClusterIP', name
for name in ('sepp-home', 'sepp-visited', 'n32-peer'):
    d = get('Deployment', name)
    assert d['spec']['replicas'] == 0, f'{name} starts before its certificates exist'
    pod = d['spec']['template']['spec']
    # scenario.sh adds the arguments of PRINS mode to the first container.
    assert pod['containers'][0]['name'] == ('peer' if name == 'n32-peer' else 'sepp')
    assert not pod.get('hostNetwork')
    for c in pod['containers']:
        assert 'securityContext' not in c, (name, c['name'])
        assert not any('hostPort' in p for p in c.get('ports', [])), (name, c['name'])
(port,) = get('Service', 'n32-crl')['spec']['ports']
(crl,) = [c for c in get('Deployment', 'n32-peer')['spec']['template']['spec']['containers'] if c['name'] == 'crl']
assert port['port'] == crl['ports'][0]['containerPort'] == 8080 and '8080' in crl['command'] # as in the certificates
script = get('ConfigMap', 'verify-n32-target')['data']['target.sh']
assert script == open(sys.argv[2]).read()
target = next(c for c in get('Deployment', 'sepp-home')['spec']['template']['spec']['containers'] if c['name'] == 'target')
assert target['command'][:2] == ['bash', '/verify/target.sh'] and target['command'][2] == '7444', target
assert not any((d.get('metadata') or {}).get('name') == 'nextg-demo-toggles' for d in docs)
def sepp(name):
    c = next(c for c in get('Deployment', name)['spec']['template']['spec']['containers'] if c['name'] == 'sepp')
    env = {e['name']: e.get('value') for e in c['env']}
    assert env['NEXTGCORE_SBI_PROFILE'] == 'production', name
    assert not any('insecure' in a for a in c['args']), name
    pairs = list(zip(c['args'], c['args'][1:]))
    assert ('--n32-crl', '/etc/nextgcore/pki/peer-crls.pem') in pairs, name
    values = lambda flag: dict(v.split('=', 1) for f, v in pairs if f == flag)
    return values('--peer-plmn'), values('--peer-ca')
H, V, O = (f'sepp.5gc.mnc{n}.mcc{c}.3gppnetwork.org' for n, c in (('070', '999'), ('001', '001'), ('002', '002')))
P = '/etc/nextgcore/pki'
assert sepp('sepp-home') == ({V: '001:01', O: '002:02'}, {V: f'{P}/visited-ca.crt', O: f'{P}/other-ca.crt'})
assert sepp('sepp-visited') == ({H: '999:70'}, {H: f'{P}/home-ca.crt'})
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
