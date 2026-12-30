#!/usr/bin/env bash
# Self-tests of verify-bsf, no cluster (CI runs every overlay's):
#   1. peer.pl: its HTTP/2 and JSON against known bytes and against each other;
#   2. scenario.sh against a stub kubectl that gives the answers of recorded.txt. It passes, one
#      case can be run alone, and each case fails, alone, on the answers of the BSF before the
#      fixes and on every line that is missing, more, or not the one it needs;
#   3. the render: no Service, no port, no privilege, and the script in the pod.
# Needs kubectl (kustomize only), perl and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }
CASES="$(sed -nE 's/^    *CASES\+?=//; s/^CASES\+?="(.*)"$/\1/p' "${here}/scenario.sh" | xargs)"

# --- 1. peer.pl ------------------------------------------------------------------------------
cat >"${T}/want" <<'WANT'
huffman=www.example.com table=www.example.com,no-cache
json=x-y"z,1,null text={"a":true,"b":[1,"x"],"c":"0010"}
status=201 body=40000 n2=00f110 header=200 path=/self
WANT
perl "${here}/peer.pl" self-test dir="${T}/peer" >"${T}/got" 2>&1
diff "${T}/want" "${T}/got" && ok "peer.pl reads and writes HTTP/2 and JSON" || nok "peer.pl"
missing=""
for c in ${CASES}; do grep -q "^sub case_${c//-/_} {" "${here}/peer.pl" || missing+=" ${c}"; done
[[ -z "${missing}" ]] && ok "peer.pl has every case" || nok "peer.pl has not:${missing}"
perl "${here}/peer.pl" same-pcf bsf=/nonexistent dir="${T}/peer" >"${T}/got" 2>&1 && nok "a BSF that does not start" \
  || { grep -q '^error=' "${T}/got" && ok "a BSF that does not start is an error" || { nok "a BSF that does not start"; cat "${T}/got"; }; }

# --- 2. scenario.sh --------------------------------------------------------------------------
mkdir "${T}/bin"
# ${FAULT} is what goes otherwise: old=CASE, rc=CASE, more=CASE, line=CASE:N (another line N),
# cut=CASE:N (no line N), restarted or gone.
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "-n t rollout status deployment/verify-bsf "*) [[ "${FAULT}" != gone ]]; exit ;;
  "-n t get pods -l app.kubernetes.io/name=verify-bsf -o jsonpath="*)
    [[ "${FAULT}" == restarted ]] && printf 'bsf=1 ees=0 ' || printf 'bsf=0 ees=0 '; exit ;;
  "-n t exec deploy/verify-bsf -c "???" -- cat /tmp/verify-bsf/bsf.log") echo log; exit ;;
  "-n t exec deploy/verify-bsf -c ees -- perl /verify/peer.pl stop-ees dir=/tmp/verify-bsf") ;;
  *" stop-ees "*) echo "not in the image of the BSF: $*" >&2; exit 64 ;;
  "-n t exec deploy/verify-bsf -c bsf -- perl /verify/peer.pl "*" dir=/tmp/verify-bsf") ;;
  *) echo "unexpected: $*" >&2; exit 64 ;;
esac
c="${10}" what="${FAULT%%=*}" of="${FAULT#*=}"
at="${of#*:}" of="${of%%:*}"
[[ "${of}" == "${c}" ]] || what=""
when=now; [[ "${what}" != old ]] || when=before
sed -n "s/^${c} ${when} //p" "${RECORDED}" | case "${what}" in
  line) sed "${at}s/=[^ ]*/=other/" ;;
  cut) sed "${at}d" ;;
  *) cat ;;
esac
[[ "${what}" != more ]] || echo 'one=more'
[[ "${what}" != rc ]]
STUB
chmod +x "${T}/bin/kubectl"
run() { # DIR CASE [FAULT]: its output in $T/DIR/log
  mkdir -p "${T}/$1"
  PATH="${T}/bin:${PATH}" RECORDED="${here}/recorded.txt" FAULT="${3:-}" NAMESPACE=t VERIFY_CASE="$2" OUT="${T}/$1" \
    "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
fails() { # NAME CASE FAULT: the case fails and no other
  if ! run "$1" "$2" "$3" && [[ "$(grep -c '^FAIL ' "${T}/$1/log")" == 1 ]] && grep -q "^FAIL $2: " "${T}/$1/log"; then
    ok "$1 fails $2"
  else
    nok "$1 of $2"; cat "${T}/$1/log"
  fi
}
want="$(wc -w <<<"${CASES}" | xargs)"
run good all && [[ "$(grep -c '^PASS ' "${T}/good/log")" == "${want}" ]] && ok "a good run passes" || { nok "a good run"; cat "${T}/good/log"; }
[[ "$(sed 's/ .*//' "${here}/cases.txt" | grep -v '^#' | uniq | xargs)" == "${CASES}" ]] && ok "cases.txt has each case" || nok "cases.txt has each case"
for c in ${CASES}; do
  run "alone-${c}" "${c}" && [[ "$(grep -c '^PASS ' "${T}/alone-${c}/log")" == 1 ]] && ok "${c} alone" || nok "${c} alone"
  fails "before-${c}" "${c}" "old=${c}"
  lines="$(grep -c "^${c} " "${here}/cases.txt")"
  for ((i = 1; i <= lines; i++)); do fails "line-${i}-${c}" "${c}" "line=${c}:${i}"; done
  fails "cut-${c}" "${c}" "cut=${c}:${lines}"
done
fails more same-pcf more=same-pcf
fails rc same-pcf rc=same-pcf
run others all old=same-pcf && nok "one case fails: the run passed" || {
  [[ "$(grep -c '^PASS ' "${T}/others/log")" == "$((want - 1))" ]] && ok "the others go on" || nok "the others go on"
}
run restarted same-pcf restarted && nok "a restarted container" || {
  grep -q 'containers restarted' "${T}/restarted/log" && ok "a restarted container fails the run" || nok "a restarted container"
}
run gone same-pcf gone && nok "no pod" || ok "a pod that does not start fails the run"
run nothing nothing && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

# --- 3. the render -----------------------------------------------------------------------------
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/peer.pl" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
assert get('ConfigMap', 'verify-bsf-peer')['data']['peer.pl'] == open(sys.argv[2]).read()
d = get('Deployment', 'verify-bsf')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
assert [c['name'] for c in pod['containers']] == ['bsf', 'ees']
image = get('Deployment', 'bsf')['spec']['template']['spec']['containers'][0]['image']
assert [c['image'] for c in pod['containers']] == [image, image.replace('/bsf', '/ees')]
profile = open(sys.argv[2].replace('overlays/verify-bsf/peer.pl', 'profiles/demo/profile.env')).read()
assert 'ees:nextgcore-eesd' in profile.split('  verify-bsf | verify-ecs)')[1].split(';;')[0]
for c in pod['containers']:
    assert 'ports' not in c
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
