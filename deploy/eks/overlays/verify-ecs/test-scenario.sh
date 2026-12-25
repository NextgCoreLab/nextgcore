#!/usr/bin/env bash
# Self-tests of verify-ecs, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that runs in-pod.sh here, with a stub curl that
#      answers as eesd does. It passes, each case can be run alone, and each fault fails
#      its case;
#   2. the render: the pod has no Service and no privilege, and the two certificates.
# Needs kubectl (kustomize only) and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

mkdir -p "${T}/bin"
cat >"${T}/bin/kubectl" <<'STUB'
#!/bin/sh
# kubectl of the self-test: `exec` runs the command here. STUB_BREAK=rollout: no start.
[ "$1 $2" = "-n t" ] || exit 64
shift 2
case "$1" in
  rollout) [ "${STUB_BREAK}" != rollout ] ;;
  logs) ;;
  exec)
    [ "$2 $3 $4 $5 $6" = "-i deploy/ecs -c ees --" ] || exit 64
    shift 6
    exec "$@"
    ;;
  *) exit 64 ;;
esac
STUB
cat >"${T}/bin/curl" <<'STUB'
#!/usr/bin/env python3
"""curl of the self-test, with a small ECS. STUB_BREAK is a fault: no-ees (the EES never
registered), no-reg-conf, any-ac (AC profiles do not count), empty-200 (200 without an EES),
source-too (the source is its own target), immortal (expTime does not count)."""
import calendar, json, os, sys, time
from urllib.parse import parse_qs, urlsplit
BREAK, STATE = os.environ['STUB_BREAK'], os.environ['STUB_STATE']
args = sys.argv[1:]
if args[-1] == 'http://127.0.0.1:7833/metrics':
    print('ees_ecs_registered', 0 if BREAK == 'no-ees' else 1)
    sys.exit()
own = {} if BREAK == 'no-ees' else {'ees-verify': [2e10, []]}
s = json.load(open(STATE)) if os.path.exists(STATE) else own
def answer(status, eess=None):
    json.dump(s, open(STATE, 'w'))
    body = '' if eess is None else json.dumps({'ednCnfgInfo': [{
        'ednConInfo': {'dnn': 'edge'},
        'eess': [{'eesId': e} | ({} if BREAK == 'no-reg-conf' else {'eecRegConf': True})
                 for e in eess]}]}, separators=(',', ':'))
    open(args[args.index('-o') + 1], 'w').write(body)
    print(status, end='')
    sys.exit()
assert args[args.index('--cert') + 1].endswith('/ees-standin.crt')
url = urlsplit(args[-1])
assert url.netloc == 'ees:7831', url
body = json.loads(args[args.index('--data-raw') + 1]) if '--data-raw' in args else None
live = {e: ids for e, (end, ids) in s.items() if end > time.time() or BREAK == 'immortal'}
none = (200, []) if BREAK == 'empty-200' else (204,)
if url.path == '/eecs-eesregistration/v1/registrations':
    p, end = body['eesProf'], time.strptime(body['expTime'], '%Y-%m-%dT%H:%M:%SZ')
    assert p['eecRegConf'] is True and p['endPt']['uri']
    s[p['eesId']] = [calendar.timegm(end), p['easIds']]
    answer(201)
if url.path == '/eecs-serviceprovisioning/v1/request':
    if 'eecId' not in body:
        answer(400)
    want = {e['easId'] for ac in body.get('acProfs', []) for e in ac['eass']}
    eess = [e for e, ids in live.items() if not want or want & set(ids) or BREAK == 'any-ac']
    answer(200, eess) if eess else answer(*none)
assert url.path == '/eecs-targeteesdiscovery/v1/ees-profiles', url.path
q = {k: v[0] for k, v in parse_qs(url.query).items()}
if set(q) != {'ees-id', 'eas-id'}:
    answer(400)
eess = [e for e, ids in live.items()
        if q['eas-id'] in ids and (e != q['ees-id'] or BREAK == 'source-too')]
answer(200, eess) if eess else answer(404)
STUB
cat >"${T}/bin/sleep" <<'STUB'
#!/bin/sh
# Only the wait for the expTime takes its time.
[ "$1" = 1 ] || exec /bin/sleep "$1"
STUB
chmod +x "${T}/bin/"*
run() { # DIR CASE [BREAK]: scenario.sh with the stubs; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_STATE="${T}/$1/state" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_CASE="$2" \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 4 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log" "${T}/good/scenario/"*; }
for c in register provision target expiry; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout all rollout && nok "an ECS that does not start" || ok "an ECS that does not start fails the run"
while read -r fault cases; do
  run "bad-${fault}" all "${fault}" && { nok "${fault} fails the run"; continue; }
  [[ "$(sed -n 's/^FAIL \([a-z]*\):.*/\1/p' "${T}/bad-${fault}/log" | xargs)" == "${cases}" ]] \
    && ok "${fault} fails ${cases}" || { nok "${fault} fails ${cases}"; cat "${T}/bad-${fault}/log"; }
done <<'FAULTS'
no-ees register
no-reg-conf register
any-ac provision
empty-200 provision
source-too target
immortal expiry
FAULTS

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'ecs')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
certs = {}
for c in pod['containers']:
    assert c['image'].startswith('nextgcore-rust/ees')
    assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
    assert c['args'][c['args'].index('--sbi-addr') + 1] == '127.0.0.1'
    certs[c['name']] = next(m['name'] for m in c['volumeMounts'] if m['mountPath'].endswith('/certs'))
secrets = {v['name']: v['secret']['secretName'] for v in pod['volumes'] if 'secret' in v}
assert {c: secrets[v] for c, v in certs.items()} == {'ecs': 'nf-tls-ees', 'ees': 'nf-tls-ees-standin'}
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
