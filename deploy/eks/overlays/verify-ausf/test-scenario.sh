#!/usr/bin/env bash
# Self-tests of verify-ausf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that gives the recorded answers of recorded.tsv, each
#      only to the request that it was recorded for. It passes, each case can be run alone, and
#      each request, alone, fails its case with another answer: the one of the AUSF before the
#      fix where that was another, else an error;
#   2. the render: the pod has no Service, no port and no privilege.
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
#!/usr/bin/env python3
"""kubectl of the self-test. STUB_BREAK: rollout, or <request>:<fault> with the fault old (the
answer before the fix), error (a 503), gone (curl fails) or late (the answer comes with the
second try). STUB_STATE keeps the name of the last request."""
import json, os, sys
HERE, BREAK, STATE = os.environ['STUB_HERE'], os.environ['STUB_BREAK'], os.environ['STUB_STATE']
rows = lambda name: [r.rstrip('\n') for r in open(os.path.join(HERE, name)) if r.strip() and r[0] != '#']
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
broken, _, fault = BREAK.partition(':')
answers = {r[0]: r[1:] for r in (row.split('\t') for row in rows('recorded.tsv'))}
cases = [c for c in (row.split(None, 5) for row in rows('cases.txt')) if os.environ['VERIFY_CASE'] in ('all', c[1])]
if args[0] == 'rollout':
    sys.exit(BREAK == 'rollout')
if args[0] == 'logs':
    sys.exit(0)
head = 'exec deploy/ausf-verify -c ausf -- curl -sS --http2-prior-knowledge --max-time 10 -w'.split()
assert args[:len(head)] == head, args
assert args[len(head)] == r'\n%{http_code}\n', args
args = args[len(head) + 1:]
AUTHS = 'http://127.0.0.1:7777/nausf-auth/v1/ue-authentications'
CTX = AUTHS + '/6b1d7e3c-0000-4000-8000-000000264500'
SUPI = 'imsi-001010123456789'
JSON = ['-H', 'Content-Type: application/json']
def sent(method, network, snn):  # the arguments that the row of cases.txt must become
    snn = f'5G:{snn}.3gppnetwork.org'
    if method == 'POST':
        header = [] if network == '-' else ['-H', f'3gpp-Sbi-Originating-Network-Id: {network}']
        body = json.dumps({'supiOrSuci': SUPI, 'servingNetworkName': snn}, separators=(',', ':'))
        return ['-X', 'POST', *JSON, *header, '--data', body, AUTHS]
    if method == 'PUT':
        body = json.dumps({'resStar': '0' * 32}, separators=(',', ':'))
        return ['-X', 'PUT', *JSON, '--data', body, CTX + '/5g-aka-confirmation']
    if method == 'DELETE':
        return ['-X', 'DELETE', CTX]
    data = 'http://127.0.0.1:7779/nudr-dr/v2/subscription-data/' + SUPI
    return [f'{data}/authentication-data/authentication-status/{snn}']
# Two rows may send the same: the first one after the last request, or a new try of that one.
names = [c[0] for c in cases]
last = open(STATE).read() if os.path.exists(STATE) else ''
start = names.index(last) if last else 0
again = bool(last) and cases[start][2] == 'HELD' and sent(*cases[start][2:5]) == args
name = last if again else next(c[0] for c in cases[start + bool(last):] if sent(*c[2:5]) == args)
open(STATE, 'w').write(name)
fault = fault if broken == name else ''
if fault == 'gone':
    sys.exit(7)
if fault == 'error' or fault == 'late' and not again:
    print('\n503')
else:
    status, _, body = answers[name][fault == 'old'].partition(' ')
    print(f'{body}\n{status}')
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_HERE="${here}" STUB_BREAK="${3:-}" STUB_STATE="${T}/$1/state" VERIFY_WAIT=2 \
    NAMESPACE=t VERIFY_CASE="$2" OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 3 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
[[ "$(sed 's/:.*//' "${T}/good/scenario/seen.txt")" == "$(awk '!/^(#|$)/ {print $1}' "${here}/cases.txt")" ]] \
  && ok "every request is sent" || nok "every request is sent"
for c in network result removal; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout result rollout && nok "a pod that does not start" || ok "a pod that does not start fails the run"
run late result result-held:late && ok "a result that comes a little later passes" || nok "a result that comes a little later passes"

fails() { # REQUEST CASE FAULT: the case fails at that request
  run "$1-$3" "$2" "$1:$3" && { nok "$1 with the answer '$3'"; return; }
  grep -qE "^FAIL $2: $1 gave '" "${T}/$1-$3/log" && ok "$1 with the answer '$3' fails" \
    || { nok "$1 with the answer '$3'"; cat "${T}/$1-$3/log"; }
}
told() { # RECORDED: as scenario.sh sees it
  local body=""
  [[ "$1" != *" "* ]] || body="${1#* }"
  printf '%s\n%s\n' "${body}" "${1%% *}" | python3 "${here}/seen.py"
}
while IFS=$'\t' read -r name now before; do
  [[ "${name}" != "#"* ]] || continue
  c="$(awk -v n="${name}" '$1 == n {print $2}' "${here}/cases.txt")"
  if [[ "$(told "${now}")" != "$(told "${before}")" ]]; then
    fails "${name}" "${c}" old
    printf '%s\n' "${c}" >>"${T}/olds"
  elif [[ "${name}" == *-start ]]; then
    # Without an authentication the requests after it are others.
    run "${name}-error" "${c}" "${name}:error" && nok "${name} with an error" || ok "${name} with an error fails"
  else
    fails "${name}" "${c}" error
  fi
done <"${here}/recorded.tsv"
[[ "$(sort -u "${T}/olds" | grep -c .)" == 3 ]] && ok "each case fails on the AUSF before its fix" || nok "each case fails on the AUSF before its fix"
fails removal-again removal gone

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
PORTS = {'ausf': 7777, 'udm': 7778, 'udr': 7779}
d = get('Deployment', 'ausf-verify')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork') and 'securityContext' not in pod
assert [c['name'] for c in pod['containers']] == list(PORTS)
metrics = set()
for c in pod['containers']:
    nf = c['name']
    text = open(f'{sys.argv[2]}/{nf}.yaml').read()
    assert get('ConfigMap', 'verify-ausf-config')['data'][f'{nf}.yaml'] == text
    assert yaml.safe_load(text)[nf]['sbi']['server'] == [{'address': '127.0.0.1', 'port': PORTS[nf]}]
    base = get('Deployment', nf)['spec']['template']['spec']['containers'][0]
    assert c['image'] == base['image'] and 'ports' not in c and c['args'] == ['-c', f'/verify/{nf}.yaml']
    assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
    env = {e['name']: e['value'] for e in c['env']}
    assert env['NF_HEALTH_PORT'] == str(PORTS[nf])
    metrics.add(env[f'{nf.upper()}_METRICS_PORT'])
    for peer in ('udm', 'udr'):
        assert env.get(f'{peer.upper()}_SBI_PORT', str(PORTS[peer])) == str(PORTS[peer])
assert len(metrics) == 3
assert any(s['kind'] == 'Service' and s['metadata']['name'] == 'mongodb' for s in docs)
assert not any('hostPath' in v for v in pod['volumes'])
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
