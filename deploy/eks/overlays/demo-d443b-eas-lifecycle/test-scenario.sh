#!/usr/bin/env bash
# Self-test of demo d443b-eas-lifecycle's harness (nextgsim#472). No cluster.
#
# 1. analyze.py --self-test: every check on a complete fixture and on its
#    negative controls.
# 2. ecsp-standin.sh against a fake spool: starts eas-ar once per trigger file,
#    with its seq; ignores a bad name, a malformed line and another easId;
#    retries a failed start and a half-written file; refuses a cut listing; beats;
#    never logs a file name; stops on SIGTERM.
# 3. kube.sh with a stub kubectl: the container is always named, an EAS id and
#    flags are data, and a wrong namespace or no KUBECONFIG stops it.
# 4. The render: D443A's files but for this demo's additions, the spool in eesd's
#    container only, the relay mode, no netem sidecar, the UPF first, both
#    wait_ms equal, ClusterIP only.
# 5. The UE's init script: what it writes parses, and it refuses a file that does
#    not end in eec:.
# 6. scenario.sh's arms: a mode and variant that name no arm are refused.
# SC2015: every `A && B || fail` here means "fail unless both hold".
# shellcheck disable=SC2015
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
t="$(mktemp -d)"; SP=""
trap '[[ -z "${SP}" ]] || kill "${SP}" 2>/dev/null || true; rm -rf "${t:?}"' EXIT
fail() { echo "not ok - $*"; [[ ! -e "${t}/standin.log" ]] || cat "${t}/standin.log"; exit 1; }
wait_for() { local n=$(( $1 * 5 )); shift; while (( n-- > 0 )); do "$@" && return 0; sleep 0.2; done; return 1; }
has() { grep -qE -- "$2" "$1" 2>/dev/null; }
count_is() { [[ "$(grep -cE -- "$2" "$1" 2>/dev/null || true)" == "$3" ]]; }

# 1.
bash -n "${here}/scenario.sh"
python3 "${here}/analyze.py" --self-test

# 2.
cat >"${t}/target.sh" <<E2
d443b_exec_ees() {
  [ ! -e "${t}/cut" ] || { echo "abc"; return 0; }
  [ ! -e "${t}/down" ] || return 1
  "\$1" "\$2" "\${3//\/run\/d443b\/spool/${t}/spool}"
}
d443b_start_eas() { [ ! -e "${t}/start-fails" ] || return 1; echo "\$1" >>"${t}/started"; }
E2
N1=0123456789abcdef0123456789abcdef N2=ffffffffffffffffffffffffffffffff N3=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee N4=dddddddddddddddddddddddddddddddd
L="${t}/standin.log"
"${BASH}" "${here}/ecsp-standin.sh" "${t}/target.sh" >"${L}" 2>&1 & SP=$!
wait_for 10 has "${L}" 'ecsp-standin: heartbeat spool=0$' || fail "no heartbeat without a spool"
mkdir "${t}/spool"
trigger() { printf '%s\n' "$2" >"${t}/spool/.w" && mv "${t}/spool/.w" "${t}/spool/$1"; }
trigger "${N1}.trigger" 'seq=1 easId=eas-ar reqComp=100 ts=1798012800'
wait_for 10 has "${L}" 'ecsp-standin: start eas-ar seq=1$' || fail "eas-ar was not started"
wait_for 10 has "${L}" 'heartbeat spool=1$' || fail "no heartbeat with the file counted"
[[ -e "${t}/spool/${N1}.trigger" ]] || fail "the trigger file was removed"
echo "ok - the stand-in starts eas-ar for a trigger, with its seq, and leaves the file"
# shellcheck disable=SC2016  # the literal text is the point
trigger 'x$(touch pwned).trigger' 'seq=2 easId=eas-ar reqComp=1 ts=1'
trigger "${N2}.trigger" "seq=3 easId=eas-ar;touch\${IFS}${t}/pwned reqComp=1 ts=1"
trigger "${N3}.trigger" 'seq=4 easId=eas-local reqComp=1 ts=1'
wait_for 10 has "${L}" 'WARN a spool file whose name is not' && wait_for 10 has "${L}" 'WARN a trigger file with a malformed line' \
  && wait_for 10 has "${L}" 'WARN seq=4: easId eas-local is not instantiable here' || fail "a bad file was not named"
sleep 3
count_is "${L}" 'WARN' 3 || fail "a bad file is warned about more than once"
[[ "$(cat "${t}/started")" == eas-ar && ! -e "${t}/pwned" ]] || fail "started: $(tr '\n' ' ' <"${t}/started")"
echo "ok - a bad name, a malformed line and another easId are ignored, each with one warning"
trigger "${N2}.trigger" 'seq=5 easId=eas-ar reqComp=? ts=1'
wait_for 10 has "${L}" 'start eas-ar seq=5$' || fail "a file completed later was not read again"
touch "${t}/start-fails"
trigger "${N4}.trigger" 'seq=6 easId=eas-ar reqComp=100 ts=1'
wait_for 10 has "${L}" 'WARN start eas-ar seq=6 failed; trying again' || fail "a failed start was not named"
rm "${t:?}/start-fails"
wait_for 10 has "${L}" 'start eas-ar seq=6$' || fail "a failed start was not tried again"
echo "ok - a half-written file and a failed start are tried again"
for how in cut down; do
  n="$(grep -c 'could not be read' "${L}" || true)"
  touch "${t}/${how}"
  wait_for 10 sh -c "[ \"\$(grep -c 'could not be read' '${L}')\" -gt ${n} ]" || fail "a spool that is ${how} was not named"
  rm "${t:?}/${how:?}"
done
sleep 2
[[ "$(wc -l <"${t}/started" | tr -d ' ')" == 3 ]] || fail "eas-ar was started $(wc -l <"${t}/started") times for 3 triggers"
! grep -qE '[0-9a-f]{32}' "${L}" || fail "a trigger file's name was logged"
kill -TERM "${SP}"; wait "${SP}" || fail "SIGTERM: exit $?"
SP=""; has "${L}" 'ecsp-standin: stopped$' || fail "no stopped line"
echo "ok - an unreadable or cut listing is not used, each trigger starts once, no nonce is logged, SIGTERM ends it"

# 3.
mkdir -p "${t}/bin"
printf '#!/bin/sh\nprintf "[%%s]" "$@" >>"%s/kubectl.log"; echo >>"%s/kubectl.log"\n' "${t}" "${t}" >"${t}/bin/kubectl"
chmod +x "${t}/bin/kubectl"
kube() {   # env... -- commands: sources kube.sh in a fresh shell
  local -a e=(); while [[ "$1" != -- ]]; do e+=("$1"); shift; done; shift
  : >"${t}/kubectl.log"
  # shellcheck disable=SC2016
  env -u NAMESPACE -u PLATFORM -u PROFILE -u OPENSHIFT_PROJECT -u KUBECONFIG PATH="${t}/bin:${PATH}" ${e[@]+"${e[@]}"} \
    "${BASH}" -c 'source "$1"; d443b_kube || exit 7; eval "$2"' _ "${here}/kube.sh" "$1" >"${t}/kube.out" 2>&1
}
kube KUBECONFIG=/x PLATFORM=kind NAMESPACE=nextg-demo -- 'd443b_exec_ees sh -c "ls /run"; d443b_start_eas eas-ar "--load 5; id"; d443b_stop_eas eas-ar' \
  || fail "kube.sh: $(cat "${t}/kube.out")"
[[ "$(head -n 1 "${t}/kubectl.log")" == '[-n][nextg-demo][exec][deploy/ees][-c][ees][--][sh][-c][ls /run]' ]] || fail "exec: $(head -n 1 "${t}/kubectl.log")"
line="$(sed -n 2p "${t}/kubectl.log")"
[[ "${line}" == '[-n][nextg-demo][exec][deploy/upf][-c][she-eas][--][sh][-c]'*'[_][start-eas-ar][--load 5; id]' ]] || fail "start: ${line}"
line="$(sed -n 3p "${t}/kubectl.log")"
[[ "${line}" == *'[_][stop-eas-ar][]' ]] || fail "stop: ${line}"
kube KUBECONFIG=/x PLATFORM=openshift OPENSHIFT_PROJECT=proj-a NAMESPACE=proj-a -- 'd443b_exec_ees id' && has "${t}/kubectl.log" '^\[-n\]\[proj-a\]' \
  || fail "openshift: $(cat "${t}/kube.out" "${t}/kubectl.log")"
rc=0; kube KUBECONFIG=/x NAMESPACE=proj-a -- 'd443b_exec_ees id' || rc=$?
[[ "${rc}" == 7 && ! -s "${t}/kubectl.log" ]] && has "${t}/kube.out" 'NAMESPACE=proj-a, but PLATFORM=eks deploys into nextg-demo' || fail "a wrong namespace was not refused"
rc=0; kube PLATFORM=kind -- 'd443b_exec_ees id' || rc=$?
[[ "${rc}" == 7 && ! -s "${t}/kubectl.log" ]] && has "${t}/kube.out" 'set KUBECONFIG' || fail "no KUBECONFIG was not refused"
rc=0; kube KUBECONFIG=/x PLATFORM=kind -- 'd443b_start_eas "../x"' || rc=$?
[[ "${rc}" != 0 && ! -s "${t}/kubectl.log" ]] || fail "a bad EAS id reached the cluster"
echo "ok - kube.sh names the container, passes ids and flags as data, and stops on a wrong namespace or no KUBECONFIG"

# 4 and 5.
kubectl kustomize "${here}" >"${t}/b.yaml"
kubectl kustomize "${here}/../demo-d443a-edge-budget" >"${t}/a.yaml"
python3 - "${t}" <<'PY'
import subprocess, sys, yaml
t = sys.argv[1]
def load(p):
    return {(d['kind'], d['metadata']['name']): d for d in yaml.safe_load_all(open(p)) if d}
a, b = load(t + '/a.yaml'), load(t + '/b.yaml')
def pod(r, n): return r['Deployment', n]['spec']['template']['spec']
def cm(r, n): return r['ConfigMap', n]['data']
def ctr(p, n): return next(c for c in p['containers'] if c['name'] == n)

ees_a, ees_b = (yaml.safe_load(cm(r, 'ees-config')['ees.yaml']) for r in (a, b))
inst = ees_b['ees'].pop('eas_instantiation')
assert ees_a == ees_b, "ees.yaml differs from D443A's beyond eas_instantiation"
assert cm(a, 'ees-config')['nrf-standin.sh'] == cm(b, 'ees-config')['nrf-standin.sh']
ea, eb = cm(a, 'd443a-eas'), dict(cm(b, 'd443a-eas'))
rows_a, rows_b = ea['eases'].splitlines(), eb.pop('eases').splitlines()
assert rows_b[:-1] == rows_a and rows_b[-1].split()[0] == 'eas-ar' and rows_b[-1].split()[-1] == 'deferred', rows_b
acs = dict(x.split() for x in eb.pop('ac-ids').splitlines())
assert acs == {'eas-local': 'ac-d443a', 'eas-regional': 'ac-d443a', 'eas-cloud': 'ac-d443a', 'eas-ar': 'ac-ar'}, acs
assert eb == {k: v for k, v in ea.items() if k != 'eases'}, "the EAS sidecar's other files differ from D443A's"

p = pod(b, 'ees')
assert [c['name'] for c in p['containers'] if any(m['name'] == 'd443b-spool' for m in c.get('volumeMounts', []))] == ['ees']
assert next(v for v in p['volumes'] if v['name'] == 'd443b-spool').get('emptyDir', {}).get('medium') == 'Memory'
mount = next(m for m in ctr(p, 'ees')['volumeMounts'] if m['name'] == 'd443b-spool')['mountPath']
assert inst['spool_dir'] == mount + '/spool', (inst, mount)

p = pod(b, 'upf')
assert [c['name'] for c in p['containers']] == ['upf', 'she-eas']
assert ctr(p, 'upf') == ctr(pod(a, 'upf'), 'upf')
env = {e['name']: e.get('value') for e in ctr(p, 'she-eas')['env']}
assert env['D443_NETEM'] == 'relay'
assert ctr(p, 'she-eas')['securityContext'] == ctr(pod(a, 'upf'), 'she-eas')['securityContext']
assert [c['name'] for c in pod(b, 'gnb')['containers']] == ['gnb']
for (k, n), d in b.items():
    if k == 'Service':
        assert d['spec'].get('type', 'ClusterIP') == 'ClusterIP', n
assert b['Service', 'ees-pods']['spec']['clusterIP'] == 'None'
print("ok - the render is D443A's plus eas-ar, the spool in eesd's container only, relay mode, no netem sidecar, ClusterIP only")

# The UE's init script, on a file as D443A's init container leaves it.
sh = cm(b, 'd443b-ue-eec')['eec-lifecycle.sh'].replace('/etc/nextgsim/ue.yaml', t + '/ue.yaml').replace('mkdir -p /run/', f'mkdir -p {t}/run/')
def run(text):
    open(t + '/ue.yaml', 'w').write(text)
    r = subprocess.run(['sh', '-c', sh], env={'PATH': '/usr/bin:/bin', 'POD_IP': '10.1.2.3', 'NAMESPACE': 'ns1'}, capture_output=True, text=True)
    return r.returncode, r.stderr, open(t + '/ue.yaml').read()
good = 'supi: x\ndemo:\n  enabled: true\nshe_enabled: true\neec:\n  ees: "http://1.2.3.4:7777"\n  oauth2:\n    register: true\n'
rc, err, text = run(good)
assert rc == 0, err
eec = yaml.safe_load(text)['eec']
port = b['Service', 'ue-eec-notify']['spec']['ports'][0]
assert eec.pop('ees') and eec.pop('oauth2') == {'register': True}
assert eec == {
    'notify': {'listen': f"10.1.2.3:{port['targetPort']}", 'advertise': f"ue-eec-notify.ns1.svc.cluster.local:{port['port']}",
               'ees_sources': ['ees-pods.ns1.svc.cluster.local'], 'token_file': '/run/d443b/callback-tokens'},
    'act1': {'ac_id': 'ac-ar', 'eas_id': 'eas-ar', 'req_comp': 100, 'wait_ms': inst['wait_ms'], 'bodies_dir': '/run/d443b/bodies'}}, eec
assert inst['instantiable'] == [{'eas_id': eec['act1']['eas_id'], 'ac_ids': [eec['act1']['ac_id']]}]
for bad in ('supi: x\n', good + 'other: 1\n', text):
    rc, err, after = run(bad)
    assert rc != 0 and 'FATAL' in err and after == bad, bad
print("ok - the UE's init script adds notify and act1 to eec:, matching eesd and the Services, or refuses")
PY

# 6.
# shellcheck source=/dev/null
source "${here}/scenario.sh"
[[ "$(d443b_arm lifecycle '') $(d443b_arm lifecycle no-standin) $(d443b_arm off '')" == "lifecycle no-standin off" ]] || fail "arms"
for bad in 'control no-standin' 'lifecycle x' 'static '; do
  ! d443b_arm "${bad% *}" "${bad#* }" >/dev/null || fail "arm '${bad}' accepted"
done
echo "ok - a mode and variant that name no arm are refused"
