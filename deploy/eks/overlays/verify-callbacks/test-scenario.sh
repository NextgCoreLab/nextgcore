#!/usr/bin/env bash
# Self-tests of verify-callbacks, no cluster (CI runs every overlay's):
#   1. the render: each NF that is checked gets the files for a callback URI, and the consumer a
#      certificate whose name is that of its Service;
#   2. consumer.pl takes requests of curl over TLS and in clear, and no client without a
#      certificate, and its log has whole lines;
#   3. scenario.sh against a stub kubectl that plays the NFs. It passes, one case can be run
#      alone, and each fault fails its case. The log lines of the stub are those of consumer.pl.
# Needs kubectl (kustomize only), perl, openssl, curl with HTTP/2 and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}/render.yaml" "${here}" <<'PY' && ok "the render" || nok "the render"
import re, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
here = sys.argv[2]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
rows = [l.split() for l in open(here + '/../../../../docker/rust/certs/nf-identities.txt') if l.strip() and l[0] != '#']
ids = {r[0]: r[2] for r in rows}
scenario = open(here + '/scenario.sh').read()
senders = re.search(r'^SENDERS=\((.*?)\)', scenario, re.M)[1].split()
assert sorted(senders) == ['amf', 'bsf', 'nssf', 'smf', 'udm', 'udr']
for nf in senders:
    c = get('Deployment', nf)['spec']['template']['spec']['containers'][0]
    assert c['name'] == nf
    env = {}
    for e in c['env']: # as Kubernetes does it: only what stands before
        env[e['name']] = re.sub(r'\$\((\w+)\)', lambda m: env.get(m[1], m[0]), e.get('value', ''))
    got = [env['NEXTGCORE_SBI_TLS_' + k] for k in ('CA', 'CLIENT_CERT', 'CLIENT_KEY')]
    assert got == [f'/etc/nextgcore/certs/{f}' for f in ('ca.crt', nf + '.crt', nf + '.key')], got
    assert env['NEXTGCORE_SBI_PROFILE'] == 'dev'
    # Without it there is no registration of a session that the UDM and the UDR could tell of.
    assert env.get('SMF_UDM') == ('1' if nf == 'smf' else None), nf
d = get('Deployment', 'consumer')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 1
assert not any(pod.get(k) for k in ('hostNetwork', 'hostPID', 'nodeSelector', 'nodeName'))
assert not any('hostPath' in v for v in pod['volumes'])
(c,) = pod['containers']
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert [v['secret']['secretName'] for v in pod['volumes'] if 'secret' in v] == ['nf-tls-probe-af']
env = {e['name']: e['value'] for e in c['env']}
assert env['NEXTGCORE_NRF_TLS_CLIENT_CERT'] == '/etc/nextgcore/certs/probe-af.crt'
assert env['PROBE_AF_ID'] == ids['probe-af'] and f"CONSUMER={ids['probe-af']} " in scenario
service = get('Service', 'probe-af')['spec']
assert service == {'clusterIP': 'None', 'selector': {'app.kubernetes.io/name': 'consumer'}}
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

# --- the consumer ------------------------------------------------------------------------------
mkdir "${T}/pki"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=ca -keyout "${T}/pki/ca.key" -out "${T}/pki/ca.crt" 2>/dev/null
for name in probe-af amf; do
  openssl req -newkey rsa:2048 -nodes -subj "/O=verify/CN=${name}" -keyout "${T}/pki/${name}.key" -out "${T}/pki/req" 2>/dev/null \
    && openssl x509 -req -days 2 -in "${T}/pki/req" -CA "${T}/pki/ca.crt" -CAkey "${T}/pki/ca.key" -CAcreateserial \
      -out "${T}/pki/${name}.crt" 2>/dev/null
done
base=$((20000 + $$ % 20000))
VERIFY_BASE="${base}" NEXTGCORE_NRF_TLS_CA="${T}/pki/ca.crt" NEXTGCORE_NRF_TLS_CLIENT_CERT="${T}/pki/probe-af.crt" \
  NEXTGCORE_NRF_TLS_CLIENT_KEY="${T}/pki/probe-af.key" perl "${here}/consumer.pl" >"${T}/consumer.log" 2>&1 &
consumer=$!
trap 'kill "${consumer}" 2>/dev/null; rm -rf "${T}"' EXIT
sends() { # BODY CURL ARGS: the status of a request, asked again while nothing listens
  curl -sk --http2 --retry 20 --retry-delay 1 --retry-connrefused --max-time 40 -o /dev/null -w '%{http_code}' -d "$1" "${@:2}"
}
own=(--cert "${T}/pki/amf.crt" --key "${T}/pki/amf.key")
status="$(sends '{"tls": 1}' "${own[@]}" "https://127.0.0.1:$((base + 1))/a")"
status+=" $(sends '{"tls": 2}' "${own[@]}" "https://127.0.0.1:$((base + 1))/a")"
status+=" $(sends '{"nobody": 1}' "https://127.0.0.1:$((base + 2))/a")"
status+=" $(sends '{"clear": 1}' --http2-prior-knowledge "http://127.0.0.1:$((base + 16))/a")"
status+=" $(sends '{"wrong": 1}' --http2-prior-knowledge "http://127.0.0.1:$((base + 3))/a")"
want="got $((base + 1)) {\"tls\": 1};got $((base + 1)) {\"tls\": 2};got $((base + 16)) {\"clear\": 1};"
[[ "${status}" == "204 204 000 204 000" && "$(grep '^got ' "${T}/consumer.log" | tr '\n' ';')" == "${want}" ]] \
  && [[ "$(grep -cE '^depth=0 .*CN ?= ?amf$' "${T}/consumer.log")" == 2 ]] \
  && ok "consumer.pl takes TLS with a certificate, and clear" || { nok "consumer.pl: ${status}"; cat "${T}/consumer.log"; }
kill "${consumer}"
wait "${consumer}" 2>/dev/null
# Each openssl writes its line in two pieces, and a request comes between them.
mkdir "${T}/slow"
printf '#!/bin/sh\nprintf "depth=0 O = 5" >&2\nsleep 3\nprintf "gc, CN = smf\\n" >&2\nexec sleep 60\n' >"${T}/slow/openssl"
chmod +x "${T}/slow/openssl"
base=$((base + 20))
PATH="${T}/slow:${PATH}" VERIFY_BASE="${base}" NEXTGCORE_NRF_TLS_CA=ca NEXTGCORE_NRF_TLS_CLIENT_CERT=crt \
  NEXTGCORE_NRF_TLS_CLIENT_KEY=key perl "${here}/consumer.pl" >"${T}/slow.log" 2>&1 &
consumer=$!
sleep 1
status="$(sends '{"clear": 1}' --http2-prior-knowledge "http://127.0.0.1:$((base + 11))/a")"
early="$(grep -c '^depth' "${T}/slow.log")"
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [[ "$(grep -cx 'depth=0 O = 5gc, CN = smf' "${T}/slow.log")" != 6 ]] || break
  sleep 1
done
[[ "${status} ${early}" == "204 0" && "$(sort "${T}/slow.log" | uniq -c | awk '{$1 = $1; print}' | tr '\n' ';')" \
  == "6 depth=0 O = 5gc, CN = smf;1 got $((base + 11)) {\"clear\": 1};1 the consumer listens;" ]] \
  && ok "the log has whole lines" || { nok "the log: ${status} ${early}"; cat "${T}/slow.log"; }
kill "${consumer}"
wait "${consumer}" 2>/dev/null

# --- the scenario ------------------------------------------------------------------------------
# $STUB/consumer.log is what the consumer has logged, $STUB/subs has `NF URI` for each
# subscription, and its line number is the ID.
stub_kubectl <<'STUB'
notify() { # NF CN: what it sends to its subscriptions
  local nf uri port
  while read -r nf uri; do
    [[ "${nf}" == "$1" ]] || continue
    port="${uri##*:}" port="${port%%/*}"
    if [[ "${uri}" == https:* ]]; then
      { fault "clear-only-${nf}" || fault "silent-${nf}"; } && continue
      printf 'depth=0 C=US, O=5gc, CN = %s\nverify return:1\n' "$2"
    else
      { fault "tls-only-${nf}" || fault "silent-${nf}"; } && continue
    fi
    echo "got ${port} {\"for\": \"${nf}\"}"
  done <"${STUB}/subs" >>"${STUB}/consumer.log"
}
case "$*" in
  "rollout restart deployment/ue")
    for nf in amf smf udm bsf udr; do
      if [[ "${nf}" == smf ]] && fault other-certificate; then notify smf amf-2; else notify "${nf}" "${nf}"; fi
    done ;;
  "rollout status "*) ! { fault no-rollout && [[ "$3" == deployment/consumer ]]; } ;;
  "logs deploy/consumer -c consumer")
    [[ -e "${STUB}/consumer.log" ]] || {
      # What an earlier run has left does not count.
      printf 'the consumer listens\ngot 7781 {}\ngot 7791 {}\ngot 7786 {}\ngot 7796 {}\n' >"${STUB}/consumer.log"; : >"${STUB}/subs"; }
    cat "${STUB}/consumer.log" ;;
  "logs deploy/"*) echo log ;;
  "exec deploy/ue -c ue -- ip "*) fault no-session || echo '2: uesimtun0 inet 10.45.0.2/24 scope global' ;;
  "get pods "*) for nf in amf bsf consumer nssf smf udm udr; do
      if fault restarted && [[ "${nf}" == udm ]]; then printf 'udm=1 '; else printf '%s=0 ' "${nf}"; fi; done ;;
  "exec deploy/consumer -c consumer -- curl "*)
    answer="$(python3 - "${STUB}/subs" "$@" <<'PY'
import json, sys
subs, args = sys.argv[1], sys.argv[2:]
method, url = args[args.index('-X') + 1], args[-1]
nf, path = url.removeprefix('http://').split(':7777/', 1)
body = json.loads(args[args.index('-d') + 1]) if '-d' in args else None
ue, slices = 'imsi-999700000000001', 'nnssf-nssaiavailability/v1/nssai-availability'
lists = {'amf': 'namf-evts/v1/subscriptions', 'smf': 'nsmf-event-exposure/v1/subscriptions',
         'udm': f'nudm-ee/v1/{ue}/ee-subscriptions', 'bsf': 'nbsf-management/v1/subscriptions',
         'udr': 'nudr-dr/v2/subscription-data/subs-to-notify', 'nssf': f'{slices}/subscriptions'}
if method == 'POST':
    assert path == lists[nf], path
    member, of_the_ue = {
        'amf': ('eventNotifyUri', lambda b: b['supi'] == ue and b['eventList'] == [{'type': 'REGISTRATION_STATE_REPORT'}]),
        'smf': ('notifUri', lambda b: b['supi'] == ue and b['notifId'] and b['eventSubs'] == [{'event': 'PDU_SES_EST'}]),
        'udm': ('callbackReference', lambda b: b['monitoringConfigurations']['1'] == {'eventType': 'PDN_CONNECTIVITY_STATUS'}),
        'bsf': ('notifUri', lambda b: b['supi'] == ue and b['notifCorreId'] and b['snssaiDnnPairs'] == {'dnn': 'internet', 'snssai': {'sst': 1}}
                and b['events'] == ['PCF_PDU_SESSION_BINDING_REGISTRATION']),
        'udr': ('callbackReference', lambda b: b['ueId'] == ue
                and b['monitoredResourceUris'] == [f'/nudr-dr/v2/subscription-data/{ue}/context-data/smf-registrations']),
        'nssf': ('nfNssaiAvailabilityUri', lambda b: b['event'] == 'SNSSAI_STATUS_CHANGE_REPORT' and b['taiList'][0]['tac'] == '00abcd'),
    }[nf]
    body = body['subscription'] if nf == 'amf' else body
    assert of_the_ue(body), body
    with open(subs, 'a') as f:
        f.write(f'{nf} {body[member]}\n')
    print(f'http://10.0.0.9:7777/{path}/{len(open(subs).readlines())} 201')
elif method == 'DELETE' and path.startswith(lists[nf] + '/'):
    lines = open(subs).read().splitlines()
    n = int(path.removeprefix(lists[nf] + '/')) - 1
    print(' 204' if lines[n].startswith(nf + ' ') else ' 404')
    lines[n] = 'ended -'
    open(subs, 'w').write(''.join(l + '\n' for l in lines))
elif method == 'PUT':
    (data,) = body['supportedNssaiAvailabilityData']
    assert nf == 'nssf' and path.startswith(slices + '/') and data['tai']['tac'] == '00abcd' and data['supportedSnssaiList'] == [{'sst': 1}]
    print(' 200 changed')
else:
    assert (nf, method) == ('nssf', 'DELETE') and path.startswith(slices + '/'), (nf, method, path)
    print(' 204')
PY
)"
    case "${answer}" in
      *" 201") if fault refused && [[ "$*" == *"https://probe-af:7784/"* ]]; then answer=" 400"; fi ;;
      " 200 changed") if fault no-slices; then answer=" 403"; else answer=" 200"; notify nssf nssf; fi ;;
      " 204") if fault kept && [[ "$*" == *"http://udr:7777/"* ]]; then answer=" 404"; fi ;;
    esac
    printf '%s' "${answer}" ;;
  *) echo "not known: $*" >&2; exit 1 ;;
esac
STUB

passes ue slices
all="amf=tls+clear smf=tls+clear udm=tls+clear bsf=tls+clear udr=tls+clear"
grep -qxF "PASS ue: ${all}" "${T}/good/log" && ok "what is seen" || nok "what is seen"
fails_all <<FAULTS
clear-only-amf|ue|${all/amf=tls+clear/amf=clear}
clear-only-smf|ue|${all/smf=tls+clear/smf=clear}
clear-only-udm|ue|${all/udm=tls+clear/udm=clear}
clear-only-bsf|ue|${all/bsf=tls+clear/bsf=clear}
clear-only-udr|ue|${all/udr=tls+clear/udr=clear}
clear-only-nssf|slices|nssf=clear
tls-only-smf|ue|${all/smf=tls+clear/smf=tls}
tls-only-nssf|slices|nssf=tls
silent-udm|ue|${all/udm=tls+clear/udm=nothing}
silent-nssf|slices|nssf=nothing
other-certificate|ue|${all/smf=tls+clear/smf=tls of another+clear}
refused|ue|bsf answered '400' to a subscription with https
kept|ue|udr answered 404 to the end of a subscription
no-session|ue|the UE has no session
no-slices|slices|the NSSF answered 403 to the slices
FAULTS
stops_all <<'STOPS'
restarted|containers restarted, or are not there: amf=0 bsf=0 consumer=0 nssf=0 smf=0 udm=1 udr=0
no-rollout|consumer did not become ready
STOPS
finish
