#!/usr/bin/env bash
# Self-tests of verify-nssf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that gives the recorded answers of recorded.tsv, each
#      only to the request that it was recorded for. It passes, each case can be run alone, and
#      each request, alone, fails its case with another answer: the one of the NSSF before the
#      fix where that was another, else an error;
#   2. the render: the second NSSF has no Service, no port and no privilege.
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
answer before the fix), error (a 503) or gone (curl fails). STUB_STATE keeps the run's identifier
and the number of logs that were read for each TOLD row."""
import os, re, sys
HERE, BREAK, STATE = os.environ['STUB_HERE'], os.environ['STUB_BREAK'], os.environ['STUB_STATE']
rows = lambda name: [r.rstrip('\n') for r in open(os.path.join(HERE, name)) if r.strip() and r[0] != '#']
assert sys.argv[1:3] == ['-n', 't'], sys.argv
args = sys.argv[3:]
broken, _, fault = BREAK.partition(':')
answers = {r[0]: r[1:] for r in (row.split('\t') for row in rows('recorded.tsv'))}
cases = [row.split(None, 5) for row in rows('cases.txt')]
if args[0] == 'rollout':
    sys.exit(BREAK == 'rollout')
if args[0] == 'logs':
    if not os.path.exists(STATE):
        sys.exit(0)
    run, last = open(STATE).read().split()
    # The TOLD rows right before the next request: each has its count.
    names = [c[0] for c in cases]
    for name, _, method, of, _, _ in cases[names.index(last) + 1:]:
        if method != 'TOLD':
            break
        count = answers[name][fault == 'old' and broken == name]
        if fault in ('error', 'gone') and broken == name:
            count = 7
        line = f'WARN Availability notification to http://127.0.0.1:9/{run}-{of}/*** failed: refused'
        print('\n'.join([line] * int(count)))
    sys.exit(0)
if args[0] == 'exec' and args[-1] == '/verify/replacement.pl':
    assert args == 'exec deploy/nssf-verify -c nssf -- perl /verify/replacement.pl'.split(), args
    for name, _, method, _, _, _ in cases:
        if method == 'STEP':
            wrong = fault if broken == name else ''
            print('other' if wrong in ('error', 'gone') else answers[name][wrong == 'old'])
    sys.exit(0)
head = 'exec deploy/nssf-verify -c nssf -- curl -sS --http2-prior-knowledge --max-time 10 -w'.split()
assert args[:len(head)] == head, args
assert args[len(head)] == r'\n%{http_code}\n', args
args = args[len(head) + 1:]
BASE = 'http://127.0.0.1:7777/nnssf-'
def sent(method, of, body):  # the arguments that the row of cases.txt must become
    if method == 'GET':
        out = ['-G']
        for part in ['nf-type=AMF', 'nf-id=amf-verify', *body.split('&')]:
            out += ['--data-urlencode', part]
        return out + [BASE + 'nsselection/v2/network-slice-information']
    path = 'nssaiavailability/v1/nssai-availability/' + ('subscriptions' if method == 'POST' else of)
    return ['-X', method, '-H', 'Content-Type: application/json', '--data', body, BASE + path]
run = next(iter(re.findall(r'127\.0\.0\.1:9/(run\d+)-', ' '.join(args))), None)
plain = [a.replace(run, '@RUN@') if run else a for a in args]
last = open(STATE).read().split() if os.path.exists(STATE) else ['-', '-']
# Two rows may send the same: the first one after the last request.
names = [c[0] for c in cases]
start = names.index(last[1]) + 1 if last[1] in names else 0
name = next(c[0] for c in cases[start:] if c[2] != 'TOLD' and sent(*c[2:5]) == plain)
open(STATE, 'w').write(f'{run or last[0]} {name}')
fault = fault if broken == name else ''
if fault == 'gone':
    sys.exit(7)
if fault == 'error':
    print('\n503')
else:
    status, body = answers[name][fault == 'old'].split(' ', 1)
    print(f'{body}\n{status}')
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [BREAK]: scenario.sh with the stub; its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" STUB_HERE="${here}" STUB_BREAK="${3:-}" STUB_STATE="${T}/$1/state" VERIFY_WAIT=2 \
    NAMESPACE=t VERIFY_CASE="$2" OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
run good all && [[ "$(grep -c '^PASS' "${T}/good/log")" == 8 ]] && ok "a good run passes" || { nok "a good run passes"; cat "${T}/good/log"; }
[[ "$(sed 's/:.*//' "${T}/good/scenario/seen.txt")" == "$(awk '!/^(#|$)/ {print $1}' "${here}/cases.txt")" ]] \
  && ok "every request is sent" || nok "every request is sent"
for c in ranges changes merged home-plmn groups home-nssf nsag replacement; do
  run "only-${c}" "${c}" && [[ "$(grep -c '^PASS' "${T}/only-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
done
run unknown nothing && nok "an unknown case" || ok "an unknown case is refused"
run rollout groups rollout && nok "an NSSF that does not start" || ok "an NSSF that does not start fails the run"

fails() { # REQUEST CASE FAULT: the case fails for that request and no other
  run "$1-$3" "$2" "$1:$3" && { nok "$1 with the answer '$3'"; return; }
  grep -qE "^FAIL $2: $1 gave '[^;]*$" "${T}/$1-$3/log" && ok "$1 with the answer '$3' fails" \
    || { nok "$1 with the answer '$3'"; cat "${T}/$1-$3/log"; }
}
told() { # RECORDED: as scenario.sh sees it
  case "$1" in
    *" "*) printf '%s\n%s\n' "${1#* }" "${1%% *}" | python3 "${here}/seen.py" ;;
    *) printf '%s\n' "$1" ;;
  esac
}
while IFS=$'\t' read -r name now before; do
  [[ "${name}" != "#"* ]] || continue
  c="$(awk -v n="${name}" '$1 == n {print $2}' "${here}/cases.txt")"
  if [[ "$(told "${now}")" != "$(told "${before}")" ]]; then
    fails "${name}" "${c}" old
    printf '%s\n' "${c}" >>"${T}/olds"
  else
    fails "${name}" "${c}" error
  fi
done <"${here}/recorded.tsv"
[[ "$(sort -u "${T}/olds" | grep -c .)" == 8 ]] && ok "each case fails on the NSSF before its fix" || nok "each case fails on the NSSF before its fix"
fails group-absent groups gone

perl "${here}/replacement.pl" nssf=/nonexistent dir="${T}/nssf" port=17833 >"${T}/none" 2>&1 && nok "an NSSF that ends" \
  || { [[ "$(cat "${T}/none")" == error=* ]] && ok "an NSSF that ends is an error of replacement.pl" || nok "an NSSF that ends"; }

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/nssf.yaml" "${here}/replacement.pl" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
text = open(sys.argv[2]).read()
assert get('ConfigMap', 'verify-nssf-config')['data']['nssf.yaml'] == text
assert get('ConfigMap', 'verify-nssf-config')['data']['replacement.pl'] == open(sys.argv[3]).read()
assert yaml.safe_load(text)['nssf']['sbi']['server'] == [{'address': '127.0.0.1', 'port': 7777}]
d = get('Deployment', 'nssf-verify')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork') and 'securityContext' not in pod
(c,) = pod['containers']
base = get('Deployment', 'nssf')['spec']['template']['spec']['containers'][0]
assert c['image'] == base['image'] and 'ports' not in c and c['args'] == ['-c', '/verify/nssf.yaml']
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
