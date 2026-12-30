#!/usr/bin/env bash
# Self-tests of verify-senf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that runs in-pod.sh here, with a stub curl that
#      answers as senfd does. It passes, each case can be run alone, and each fault fails
#      its case;
#   2. the render: the SenF has no Service and no privilege, and its own certificate.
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
    [ "$2 $3 $4 $5 $6" = "-i deploy/senf -c senf --" ] || exit 64
    shift 6
    exec "$@"
    ;;
  *) exit 64 ;;
esac
STUB
cat >"${T}/bin/curl" <<'STUB'
#!/usr/bin/env python3
"""curl of the self-test, with a small SenF. STUB_BREAK is a fault: takes-altitude (the range
is accepted), tracked-only (a tracked object idles the SenEs without one), all-active (every
SenE is active), no-track (nothing is confirmed),
takes-notch (the opening of the U is accepted), refuses-arm (so is its arm not)."""
import json, os, sys
BREAK, STATE = os.environ['STUB_BREAK'], os.environ['STUB_STATE']
s = json.load(open(STATE)) if os.path.exists(STATE) else {'subs': 0, 'senes': {}, 'seen': 0}
args = sys.argv[1:]
url = args[-1]
def answer(body='', head=''):
    json.dump(s, open(STATE, 'w'))
    print(head + body, end='')  # as curl gives it: a body has no newline at its end
    sys.exit()
if url.endswith(':9090/metrics'):
    answer(f"senf_tracker_tracks 1\nsenf_tracker_tracks_confirmed_total {int(s['seen'] >= 4)}")
path = url.removeprefix('http://127.0.0.1:7820')
method, data = args[args.index('-X') + 1], args[args.index('--data-raw') + 1]
if method == 'DELETE':
    assert path == '/nsenf-sensing/v1/subscriptions/1', path
    s['subs'] = 0
    answer()
body = json.loads(data)
if path == '/nsenf-sensing/v1/subscriptions':
    assert body['sensingTimeWindow']['start'].endswith('Z')
    if 'altitudeRange' in body and BREAK != 'takes-altitude':
        answer(json.dumps({'status': 400, 'cause': 'OPTIONAL_IE_INCORRECT'}, separators=(',', ':')),
               'HTTP/2 400 \r\n\r\n')
    if body['afId'] == 'notch-af':
        west = min(p['lon'] for p in body['targetSensingArea']['pointList'])
        if BREAK != 'takes-notch' if west == 126.974 else BREAK == 'refuses-arm':
            answer(json.dumps({'status': 403, 'cause': 'AREA_NOT_ALLOWED'}, separators=(',', ':')),
                   'HTTP/2 403 \r\n\r\n')
    s['subs'] = 1
    answer(json.dumps(body), 'HTTP/2 201 \r\nlocation: /nsenf-sensing/v1/subscriptions/1\r\n\r\n')
if path == '/sen2/v0/setup':
    s['senes'][body['seneId']] = body['positionEnuM']['e']
    answer('{}')
assert path == '/sen2/v0/reports', path
e = s['senes'][body['seneId']]
s['seen'] += bool(body['detections']) and BREAK != 'no-track'
near = e <= 350 + 90
if BREAK == 'tracked-only' and s['seen'] >= 4:
    near = e == 0
active = s['subs'] and (near or BREAK == 'all-active')
answer(json.dumps({'state': 'ACTIVE' if active else 'IDLE', 'commands': []}, separators=(',', ':')))
STUB
# GNU date's forms that in-pod.sh uses, wherever this runs.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env python3
import sys, time
a = sys.argv[1:]
if a[0] == '-u':
    print(time.strftime(a[3][1:], time.gmtime(int(a[2][1:]))))
else:
    print({'+%s': int(time.time()), '+%s%3N': int(time.time() * 1000)}[a[0]])
STUB
printf '#!/bin/sh\n' >"${T}/bin/sleep"
chmod +x "${T}/bin/"*
run() { # DIR CASE [BREAK]: scenario.sh with the stubs; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_STATE="${T}/$1/state" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_CASE="$2" \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 3 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log" "${T}/good/scenario/"*; }
for c in altitude areas notch; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout all rollout && nok "a SenF that does not start" || ok "a SenF that does not start fails the run"
while read -r fault cases; do
  run "bad-${fault}" all "${fault}" && { nok "${fault} fails the run"; continue; }
  [[ "$(sed -n 's/^FAIL \([a-z]*\):.*/\1/p' "${T}/bad-${fault}/log" | xargs)" == "${cases}" ]] \
    && ok "${fault} fails ${cases}" || { nok "${fault} fails ${cases}"; cat "${T}/bad-${fault}/log"; }
done <<'FAULTS'
takes-altitude altitude
tracked-only areas
all-active areas
no-track areas
takes-notch notch
refuses-arm notch
FAULTS

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'senf')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
(c,) = pod['containers']
assert c['image'].startswith('nextgcore-rust/senf')
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert [v['secret']['secretName'] for v in pod['volumes'] if 'secret' in v] == ['nf-tls-senf']
senf = yaml.safe_load(get('ConfigMap', 'senf-config')['data']['senf.yaml'])['senf']
assert 'geoid_height' not in senf['tracking']['origin'], 'the case altitude needs none'
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
