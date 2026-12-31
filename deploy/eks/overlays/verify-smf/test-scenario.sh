#!/usr/bin/env bash
# Self-tests of verify-smf, no cluster (CI runs every overlay's):
#   1. peer.pl: its HTTP/2, JSON and PFCP against known bytes and against each other;
#   2. scenario.sh against a stub kubectl that gives the answers of recorded.txt. It passes, one
#      case can be run alone, and each case fails, alone, on the answers of the SMF before the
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
json=x-y"z,1,null text={"a":true,"b":[1,"x"]}
status=201 body=40000 n1=2e0501c1ffff91 header=200 path=/nsmf-pdusession/v1/sm-contexts
type=6 cause=1
type=51 fteid=9 ue=10.45.0.9 mbr=50/100 cp=77
WANT
echo '{}' >"${T}/state.json"
perl "${here}/peer.pl" self-test dir="${T}/peer" state="${T}/state.json" >"${T}/got" 2>&1
[[ ! -e "${T}/state.json" ]] && ok "a case starts without the sessions of another one" || nok "the state file of another case is still there"
diff "${T}/want" "${T}/got" && ok "peer.pl reads and writes HTTP/2, JSON and PFCP" || nok "peer.pl"
missing=""
for c in ${CASES}; do grep -q "^sub case_${c//-/_} {" "${here}/peer.pl" || missing+=" ${c}"; done
[[ -z "${missing}" ]] && ok "peer.pl has every case" || nok "peer.pl has not:${missing}"
perl "${here}/peer.pl" upf-away smf=/nonexistent dir="${T}/peer" >"${T}/got" 2>&1 && nok "an SMF that does not start" \
  || { grep -q '^error=' "${T}/got" && ok "an SMF that does not start is an error" || { nok "an SMF that does not start"; cat "${T}/got"; }; }

# --- 2. scenario.sh --------------------------------------------------------------------------
mkdir "${T}/bin"
# ${FAULT} is what goes otherwise: old=CASE, rc=CASE, more=CASE, line=CASE:N (another line N),
# cut=CASE:N (no line N), restarted or gone. For the pod that state-volume deletes, whose name is in
# ${OUT}/pod: kept (it is there afterwards), ended (the creates are over before), none (there are
# none) or restarted-before (the restart is of the pod that goes).
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
pod="$(cat "${OUT}/pod" 2>/dev/null || echo verify-smf-a)"
case "$*" in
  "-n t rollout status deployment/verify-smf "*) [[ "${FAULT}" != gone ]]; exit ;;
  "-n t get pods -l app.kubernetes.io/name=verify-smf -o jsonpath="*metadata.name*) printf '%s ' "${pod}"; exit ;;
  "-n t delete pod ${pod} --wait=true --timeout=120s") [[ "${FAULT}" == kept ]] || echo verify-smf-b >"${OUT}/pod"; exit ;;
  "-n t get pods -l app.kubernetes.io/name=verify-smf -o jsonpath="*)
    [[ "${FAULT} ${pod}" == "restarted-before verify-smf-a" ]] && { printf 'smf=1 '; exit; }
    [[ "${FAULT}" == restarted ]] && printf 'smf=1 ' || printf 'smf=0 '; exit ;;
  "-n t exec deploy/verify-smf -c smf -- sh -c "*) echo log; exit ;;
  "-n t exec deploy/verify-smf -c smf -- perl /verify/peer.pl "*" dir=/tmp/verify-smf state=/state/smf-state.json") ;;
  *) echo "unexpected: $*" >&2; exit 64 ;;
esac
c="${10}" what="${FAULT%%=*}" of="${FAULT#*=}"
at="${of#*:}" of="${of%%:*}"
[[ "${of}" == "${c}" ]] || what=""
if [[ "${c}" == state-volume-load ]]; then # until the pod is deleted
  [[ "${FAULT}" != none ]] || exit 1
  echo answered=300
  [[ "${FAULT}" != ended ]] || { echo load=ended; exit 0; }
  for ((i = 0; i < 100; i++)); do [[ -e "${OUT}/pod" || "${FAULT}" == kept ]] && exit 137; sleep 0.1; done
  exit 0
fi
when=now; [[ "${what}" != old ]] || when=before
sed -n "s/^${c} ${when} //p" "${RECORDED:-${HERE}/recorded.txt}" | case "${what}" in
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
  rm -f "${T}/$1/pod"
  PATH="${T}/bin:${PATH}" VERIFY_POLL=0.05 HERE="${here}" FAULT="${3:-}" NAMESPACE=t VERIFY_CASE="$2" OUT="${T}/$1" \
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
  lines="$(grep -c "^${c} now " "${here}/recorded.txt")" # without what comes from the next pod
  for ((i = 1; i <= lines; i++)); do fails "line-${i}-${c}" "${c}" "line=${c}:${i}"; done
  fails "cut-${c}" "${c}" "cut=${c}:${lines}"
done
fails after state-volume line=state-volume-after:1
fails after-old state-volume old=state-volume-after
fails after-cut state-volume cut=state-volume-after:1
fails after-rc state-volume rc=state-volume-after
while IFS='|' read -r fault text; do
  fails "pod-${fault}" state-volume "${fault}"
  grep -qF -- "${text}" "${T}/pod-${fault}/log" && ok "${fault}: ${text}" || nok "${fault}: not '${text}'"
done <<'FAULTS'
kept|got 'load=cut pod=verify-smf-a'
ended|got 'load=ended pod=new'
none|got 'error=no_creates'
restarted-before|got 'error=restarts_before:smf=1'
FAULTS
fails more events more=events
fails rc events rc=events
sed 's/ control=valid / control=too-slow /; s/ p95=0\.[0-9]*/ p95=0.900/' "${here}/recorded.txt" >"${T}/recorded.txt"
! RECORDED="${T}/recorded.txt" run slow state-file && grep -q '^INVALID state-file: ' "${T}/slow/log" && ! grep -q '^FAIL ' "${T}/slow/log" \
  && ok "a control that is too slow is no result" || { nok "a control that is too slow"; cat "${T}/slow/log"; }
! RECORDED="${T}/recorded.txt" run slow-cut state-file cut=state-file:3 && grep -q '^FAIL state-file: ' "${T}/slow-cut/log" \
  && ok "the rest of that case counts" || nok "the rest of that case counts"
run others all old=events && nok "one case fails: the run passed" || {
  [[ "$(grep -c '^PASS ' "${T}/others/log")" == "$((want - 1))" ]] && ok "the others go on" || nok "the others go on"
}
run restarted events restarted && nok "a restarted container" || {
  grep -q 'the container restarted' "${T}/restarted/log" && ok "a restarted container fails the run" || nok "a restarted container"
}
run gone events gone && nok "no pod" || ok "a pod that does not start fails the run"
run nothing nothing && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

# --- 3. the render -----------------------------------------------------------------------------
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/peer.pl" <<'PY' && ok "the render" || nok "the render"
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
files = get('ConfigMap', 'verify-smf-peer')['data']
assert files['peer.pl'] == open(sys.argv[2]).read()
old = json.loads(files['old-state.json'])
assert old['version'] == 2 and len(old['pfcpSessions']) == 2
assert {'127.0.0.1:@UPF@'} == set(old['sessionUpfs'].values())
d = get('Deployment', 'verify-smf')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
assert pod['securityContext'] == {'fsGroup': 999}
(c,) = pod['containers']
assert c['resources']['limits'] == {'cpu': '4', 'memory': '2Gi'}
assert c['image'] == get('Deployment', 'smf')['spec']['template']['spec']['containers'][0]['image'] and 'ports' not in c
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert not any('hostPath' in v for v in pod['volumes'])
assert get('PersistentVolumeClaim', 'verify-smf-state')['metadata']['namespace'] == 'nextg-demo'
labels = d['spec']['template']['metadata']['labels'].items()
for s in docs:
    selector = s['spec'].get('selector') if s['kind'] == 'Service' else None
    assert not selector or not selector.items() <= labels, s['metadata']['name']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY
# On OpenShift the project's own IDs are used, fsGroup included, and the limits fit its quota.
# deploy-eks.sh puts the project's name in first.
sed 's/nextg-system/verify/g; s/nextg-demo/verify/g' "${T}/render.yaml" >"${T}/project.yaml"
if python3 "${here}/../../lib/openshift_postrender.py" "${T}/project.yaml" --namespace verify --phase p1 >"${T}/openshift.yaml" 2>"${T}/openshift.err" \
  && python3 - "${T}/openshift.yaml" <<'PY'
import sys, yaml
pod = next(d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d['kind'] == 'Deployment' and d['metadata']['name'] == 'verify-smf')['spec']['template']['spec']
assert not {'fsGroup', 'runAsUser', 'runAsGroup'} & set(pod.get('securityContext', {}))
assert pod['containers'][0]['securityContext']['runAsNonRoot'] is True
assert any(v.get('persistentVolumeClaim') for v in pod['volumes'])
PY
then ok "the render on OpenShift"; else nok "the render on OpenShift"; cat "${T}/openshift.err"; fi

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
