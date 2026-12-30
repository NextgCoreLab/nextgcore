#!/usr/bin/env bash
# Self-tests of verify-nrf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that gives the recorded answers of recorded.tsv, each
#      only to the request that it was recorded for. It passes, each case can be run alone, and
#      each request, alone, fails its case with another answer: the one of the NRF before the
#      fix where that was another, else an empty or a filled one;
#   2. the render: the second NRF has no Service, no port and no privilege.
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
answer before the fix), empty (no NF), filled (an NF more), error (a ProblemDetails) or gone
(curl fails)."""
import json, os, sys
HERE, BREAK = os.environ['STUB_HERE'], os.environ['STUB_BREAK']
rows = lambda name: [r.rstrip('\n') for r in open(os.path.join(HERE, name)) if r.strip() and r[0] != '#']
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
if args[0] == 'rollout':
    sys.exit(BREAK == 'rollout')
if args[0] == 'logs':
    sys.exit(0)
head = ('exec deploy/nrf-verify -c nrf -- curl -sS --http2-prior-knowledge --max-time 10').split()
assert args[:len(head)] == head, args
args = args[len(head):]
get = args[0] == '-G'
args = args[get:]
ids = {p['nfInstanceName']: p['nfInstanceId'] for p in json.load(open(os.path.join(HERE, 'profiles.json')))['profiles']}
def sent(row):  # the arguments that the row of cases.txt must become
    name, _, resource, query, _ = row.split(None, 4)
    out = []
    for part in [] if query == '-' else query.split('&'):
        key, value = part.split('=', 1)
        out += ['--data-urlencode', f'{key}={ids[value] if key.endswith("-nf-instance-id") or key == "nfInstanceId" else value}']
    if resource == 'token':
        path = 'oauth2/token'
    elif resource.startswith('rest:'):  # by the searchId that the first answer had
        search = json.loads(answers[resource[5:]][0])['searchId']
        path = f'nnrf-disc/v1/searches/{search}/complete'
    else:
        path = 'nnrf-disc/v1/nf-instances' if resource == 'disc' else f'nnrf-nfm/v1/nf-instances/{ids[resource]}'
    return name, out + [f'http://127.0.0.1:7777/{path}']
answers = {r[0]: r[1:] for r in (row.split('\t') for row in rows('recorded.tsv'))}
if args[-1].endswith('/searches/none/complete'):  # no searchId came before
    print('{"status":404}')
    sys.exit(0)
(name,) = [name for name, want in map(sent, rows('cases.txt')) if want == args]
assert get != args[-1].endswith('/oauth2/token'), args
fault = BREAK.partition(':')[2] if BREAK.partition(':')[0] == name else ''
if fault == 'gone':
    sys.exit(7)
elif fault == 'error':
    print('{"status":404,"cause":"NF_NOT_FOUND"}')
elif fault == 'empty':
    print('{"nfInstances":[]}')
elif fault == 'filled':
    print('{"nfInstances":[{"nfInstanceName":"policy"}]}')
else:
    print(answers[name][fault == 'old'])
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_HERE="${here}" STUB_BREAK="${3:-}" NAMESPACE=t VERIFY_CASE="$2" OUT="${T}/$1" \
    "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 11 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
[[ "$(sed 's/:.*//' "${T}/good/scenario/seen.txt")" == "$(awk '!/^(#|$)/ {print $1}' "${here}/cases.txt")" ]] \
  && ok "every request is sent" || nok "every request is sent"
for c in service-map allowed-types slices dnn subscribers area mbs access cut nsac-areas token; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout dnn rollout && nok "an NRF that does not start" || ok "an NRF that does not start fails the run"

fails() { # REQUEST CASE FAULT: the case fails for that request and no other, but one by its searchId
  run "$1-$3" "$2" "$1:$3" && { nok "$1 with the answer '$3'"; return; }
  local by_id more=""
  by_id="$(awk -v r="rest:$1" '$3 == r {print $1}' "${here}/cases.txt")"
  [[ -z "${by_id}" ]] || more="(; ${by_id} gave '[^;]*)?"
  grep -qE "^FAIL $2: $1 gave '[^;]*${more}$" "${T}/$1-$3/log" && ok "$1 with the answer '$3' fails" \
    || { nok "$1 with the answer '$3'"; cat "${T}/$1-$3/log"; }
}
while IFS=$'\t' read -r name now before; do
  [[ "${name}" != "#"* ]] || continue
  read -r c answer < <(awk -v n="${name}" '$1 == n {c = $2; $1 = $2 = $3 = $4 = ""; print c, $0}' "${here}/cases.txt")
  told() { python3 "${here}/seen.py" <<<"$1"; }
  if [[ "$(told "${now}")" != "$(told "${before}")" ]]; then
    fails "${name}" "${c}" old
    printf '%s\n' "${c}" >>"${T}/olds"
  fi
  if [[ "${answer}" == - ]]; then fails "${name}" "${c}" filled; else fails "${name}" "${c}" empty; fi
done <"${here}/recorded.tsv"
[[ "$(sort -u "${T}/olds" | grep -c .)" == 11 ]] && ok "each case fails on the NRF before its fix" || nok "each case fails on the NRF before its fix"
fails allowed-named allowed-types error
fails allowed-named allowed-types gone

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/profiles.json" <<'PY' && ok "the render" || nok "the render"
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
text = open(sys.argv[2]).read()
assert get('ConfigMap', 'verify-nrf-profiles')['data']['profiles.json'] == text
profiles = json.loads(text)['profiles']
for key in ('nfInstanceId', 'nfInstanceName'):
    assert len({p[key] for p in profiles}) == len(profiles), key
d = get('Deployment', 'nrf-verify')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork') and 'securityContext' not in pod
(c,) = pod['containers']
base = get('Deployment', 'nrf')['spec']['template']['spec']['containers'][0]
assert c['image'] == base['image'] and 'ports' not in c and '--sbi-addr 127.0.0.1' in c['args'][0]
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert not any('hostPath' in v for v in pod['volumes'])
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
