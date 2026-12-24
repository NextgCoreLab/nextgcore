#!/usr/bin/env bash
# Self-test of demo d443b-eas-lifecycle's harness (nextgsim#472). No cluster.
#
# 1. analyze.py --self-test: every check on a complete fixture and on its
#    negative controls.
# 2. ecsp-standin.sh against a fake spool: starts eas-ar once per trigger file,
#    with its seq; ignores a bad name, a malformed line and another easId;
#    retries a failed start and a half-written file; refuses a cut listing; beats;
#    never logs a file name; stops on SIGTERM.
#    scaler.sh against a fake EAS log: two samples per decision, one start, one
#    stop, old samples not counted, another EAS's ignored, a failure tried again.
# 3. kube.sh with a stub kubectl: the container is always named, an EAS id and
#    flags are data, and a wrong namespace or no KUBECONFIG stops it.
# 4. The render: D443A's files but for this demo's additions, the spool in eesd's
#    container only, the relay mode, no netem sidecar, the UPF first, both
#    wait_ms equal, ClusterIP only.
# 5. The UE's init script: what it writes parses, and it refuses a file that does
#    not end in eec:.
# 6. scenario.sh's arms: a mode and variant that name no arm are refused; a
#    revert arm runs only on an ees image tagged with its patch, no other arm
#    does; each patch still applies; the forged POST keeps the token off every
#    command line.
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

# 2b.
cat >"${t}/scale-target.sh" <<E2
d443b_eas_log() { cat "${t}/eas.log"; }
d443b_start_eas() { [ ! -e "${t}/start-fails" ] || return 1; echo "start \$1" >>"${t}/scaled"; }
d443b_stop_eas() { echo "stop \$1" >>"${t}/scaled"; }
E2
: >"${t}/eas.log"; : >"${t}/scaled"; k=0
kpi() {   # eas avlComp: one more line, as kubectl logs --timestamps prints it
  k=$((k + 1))
  printf '2026-12-23T08:00:%02d.000000000Z [%s] INFO x: [demo:d443b-eas-lifecycle] EAS-KPI eas=%s avlComp=%s reqRate=0.0\n' "${k}" "$1" "$1" "$2" >>"${t}/eas.log"
}
Z="${t}/scaler.log"
seen() { wait_for 10 count_is "${Z}" 'scaler: sample ' "$1" || { cat "${Z}"; fail "scaler: $1 samples"; }; }
kpi eas-local 1; kpi eas-local 1; kpi eas-local 1
"${BASH}" "${here}/scaler.sh" "${t}/scale-target.sh" >"${Z}" 2>&1 & SP=$!
seen 1; [[ ! -s "${t}/scaled" ]] || fail "the scaler counted samples from before it watched"
kpi eas-local-2 1; kpi eas-local 20; seen 2
# twice in a row, 5 is the limit, and there is no replica to stop
for n in 5 40 40 5 6 6; do kpi eas-local "${n}"; done; seen 8
[[ ! -s "${t}/scaled" ]] || fail "5, 40, 40, 5, 6, 6 scaled: $(cat "${t}/scaled")"
touch "${t}/start-fails"
kpi eas-local 5; seen 9; [[ ! -s "${t}/scaled" ]] || fail "one low sample scaled out"
kpi eas-local 5; seen 10; wait_for 5 has "${Z}" 'WARN scale-out eas-local-2 failed' || fail "a failed start was not named"
rm "${t:?}/start-fails"
kpi eas-local 0; seen 11; wait_for 5 has "${Z}" 'scale-out eas-local-2 seq=1 avlComp=0$' || fail "no scale-out"
kpi eas-local 1; kpi eas-local 1; kpi eas-local 40; seen 14
kpi eas-local 39; kpi eas-local 40; seen 16; [[ "$(cat "${t}/scaled")" == "start eas-local-2" ]] || fail "scaled: $(tr '\n' ' ' <"${t}/scaled")"
kpi eas-local 50; seen 17; wait_for 5 has "${Z}" 'scale-in eas-local-2 seq=2 avlComp=50$' || fail "no scale-in"
kill -TERM "${SP}"; wait "${SP}" || fail "the scaler on SIGTERM: exit $?"
SP=""
[[ "$(tr '\n' ' ' <"${t}/scaled")" == "start eas-local-2 stop eas-local-2 " ]] || fail "scaled: $(tr '\n' ' ' <"${t}/scaled")"
echo "ok - the scaler needs two new samples of eas-local for each action, takes each once, and retries a failed one"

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
kube KUBECONFIG=/x PLATFORM=kind -- 'd443b_set_load 50; d443b_eas_log' || fail "load: $(cat "${t}/kube.out")"
grep -qF '[_][50]' "${t}/kubectl.log" || fail "load: $(cat "${t}/kubectl.log")"
[[ "$(tail -n 1 "${t}/kubectl.log")" == '[-n][nextg-demo][--request-timeout=30s][logs][deploy/upf][-c][she-eas][--timestamps][--tail=400]' ]] || fail "log: $(tail -n 1 "${t}/kubectl.log")"
# The remote half, run here on a copy of its paths: the file, then USR1 as eas-local's uid.
mkdir -p "${t}/load/bin"
cat >"${t}/load/bin/kubectl" <<E3
#!/bin/sh
while [ "\$1" != -- ]; do shift; done; shift 3
s="\$(printf '%s' "\$1" | sed "s#/tmp/d443a#${t}/load#g")"; shift
D443A_EASES="\$(printf 'eas-local 10.0.0.1 5 2001\neas-regional 10.0.0.2 5 2002')" exec sh -c "\$s" "\$@"
E3
# shellcheck disable=SC2016  # the stub's own arguments
printf '#!/bin/sh\necho "$1 $2 $3 $4" >"%s/load/as"\nshift 4; exec "$@"\n' "${t}" >"${t}/load/bin/setpriv"
chmod +x "${t}/load/bin/kubectl" "${t}/load/bin/setpriv"
sh -c "trap 'cat ${t}/load/load-eas-local >${t}/load/got; exit 0' USR1; : >${t}/load/up; while :; do sleep 0.1; done" & SP=$!
wait_for 5 test -e "${t}/load/up"; echo "${SP}" >"${t}/load/eas-local.pid"
kube KUBECONFIG=/x PLATFORM=kind PATH="${t}/load/bin:${PATH}" -- 'd443b_set_load 50' || fail "load, run: $(cat "${t}/kube.out")"
wait "${SP}"; SP=""
[[ "$(cat "${t}/load/got") $(cat "${t}/load/as")" == "avl_comp=50 --reuid=2001 --regid=2001 --clear-groups --no-new-privs" ]] || fail "load, run: $(cat "${t}/load/got" "${t}/load/as")"
rc=0; kube KUBECONFIG=/x PLATFORM=kind -- 'd443b_set_load "5; id"' || rc=$?
[[ "${rc}" != 0 && ! -s "${t}/kubectl.log" ]] || fail "a bad load reached the cluster"
rc=0; kube KUBECONFIG=/x PLATFORM=kind -- 'd443b_start_eas "../x"' || rc=$?
[[ "${rc}" != 0 && ! -s "${t}/kubectl.log" ]] || fail "a bad EAS id reached the cluster"
echo "ok - kube.sh names the container, passes ids and flags as data, and stops on a wrong namespace or no KUBECONFIG"

# 4 and 5.
kubectl kustomize "${here}" >"${t}/b.yaml"
kubectl kustomize "${here}/../demo-d443a-edge-budget" >"${t}/a.yaml"
python3 - "${t}" "${here}/../../../../docker/rust/certs/nf-identities.txt" <<'PY'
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
pol_a, pol_b = (e['ees'].pop('eas_policy') for e in (ees_a, ees_b))
assert ees_a == ees_b, "ees.yaml differs from D443A's beyond eas_instantiation and eas_policy"
assert cm(a, 'ees-config')['nrf-standin.sh'] == cm(b, 'ees-config')['nrf-standin.sh']
ea, eb = cm(a, 'd443a-eas'), dict(cm(b, 'd443a-eas'))
rows_a, rows_b = ea['eases'].splitlines(), eb.pop('eases').splitlines()
assert rows_b[:3] == rows_a, rows_b
# ees.eas_policy lets each EAS register as itself, at its address, and nothing else.
for pol, rows in ((pol_a, rows_a), (pol_b, rows_b)):
    want = [{'nf_instance_id': x[4], 'eas_ids': [x[0]], 'addresses': [x[1]]} for x in map(str.split, rows)]
    assert pol == want, (pol, want)
extra = [x.split() for x in rows_b[3:]]
assert [(x[0], x[-1]) for x in extra] == [('eas-local-2', 'deferred'), ('eas-ar', 'deferred')], extra
for i in (1, 4, 6):   # address, nfInstanceId, uid
    col = [x.split()[i] for x in rows_b]
    assert len(set(col)) == len(col), col
# The re-rank needs eas-local-2's estimate (maxRespTime + reqComp 100 / avlComp) under
# eas-regional's (maxRespTime 14 less the EES's margin at best), so 9 against 13.
assert int(extra[0][2]) + 100 // int(extra[0][3]) == 9, extra[0]
acs = dict(x.split() for x in eb.pop('ac-ids').splitlines())
assert acs == {'eas-local': 'ac-d443a', 'eas-regional': 'ac-d443a', 'eas-cloud': 'ac-d443a', 'eas-local-2': 'ac-d443a', 'eas-ar': 'ac-ar'}, acs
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
certs = {m['mountPath'].rsplit('/', 1)[1] for m in ctr(p, 'she-eas')['volumeMounts'] if m['mountPath'].startswith('/etc/nextgcore/certs/')}
assert certs == {x.split()[0] for x in rows_b}, certs
ids = {x.split()[0]: x.split()[2] for x in open(sys.argv[2]) if x.strip() and not x.startswith('#')}
assert all(ids[x.split()[0]] == x.split()[4] for x in rows_b), 'an EAS id is not the one of the NF identity table'
assert [c['name'] for c in pod(b, 'gnb')['containers']] == ['gnb']
for (k, n), d in b.items():
    if k == 'Service':
        assert d['spec'].get('type', 'ClusterIP') == 'ClusterIP', n
assert b['Service', 'ees-pods']['spec']['clusterIP'] == 'None'
print("ok - the render is D443A's plus eas-local-2 and eas-ar, the spool in eesd's container only, relay mode, no netem sidecar, ClusterIP only")

# The UE's init script, on a file as D443A's init container leaves it.
sh = cm(b, 'd443b-ue-eec')['eec-lifecycle.sh'].replace('/etc/nextgsim/ue.yaml', t + '/ue.yaml').replace('mkdir -p /run/', f'mkdir -p {t}/run/')
def run(text, **env):
    open(t + '/ue.yaml', 'w').write(text)
    r = subprocess.run(['sh', '-c', sh], env={'PATH': '/usr/bin:/bin', 'POD_IP': '10.1.2.3', 'NAMESPACE': 'ns1', **env}, capture_output=True, text=True)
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
rc, err, moved = run(good, NOTIFY_LISTEN_IP='127.0.0.1')   # arm bind-loopback
assert rc == 0, err
assert moved == text.replace('listen: "10.1.2.3:', 'listen: "127.0.0.1:') != text, moved
for bad in ('supi: x\n', good + 'other: 1\n', text):
    rc, err, after = run(bad)
    assert rc != 0 and 'FATAL' in err and after == bad, bad
print("ok - the UE's init script adds notify and act1 to eec:, matching eesd and the Services, or refuses")
PY

# 6.
# shellcheck source=/dev/null
source "${here}/scenario.sh"
for i in 0 1 2 3 4; do
  grep -qE "^    ${D443B_EAS_NAMES[$i]} .* ${D443B_EAS_IDS[$i]} " "${here}/eas-config.yaml" || fail "scenario.sh: ${D443B_EAS_NAMES[$i]}'s id is not its row's"
done
got=""
for v in '' no-standin no-scaler patch-out-notify no-removal-notify bind-loopback forged-notify switch-control; do got+="$(d443b_arm lifecycle "${v}") "; done
for m in lifecycle-sub control off; do got+="$(d443b_arm "${m}" '') "; done
want="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); sys.dont_write_bytecode = True
import analyze; print(" ".join(sorted(analyze.ARMS)))' "${here}")"
[[ "$(tr ' ' '\n' <<<"${got% }" | sort | tr '\n' ' ')" == "${want} " ]] || fail "arms: ${got}, analyze.py has ${want}"
for bad in 'control no-scaler' 'lifecycle x' 'static ' 'control switch-control' 'off forged-notify'; do
  ! d443b_arm "${bad% *}" "${bad#* }" >/dev/null || fail "arm '${bad}' accepted"
done
echo "ok - every arm of analyze.py has a mode and variant, and one that names no arm is refused"

root="$(git -C "${here}" rev-parse --show-toplevel)"
patches=0
for a in patch-out-notify no-removal-notify; do
  r="$(d443b_revert "${a}")"
  git -C "${root}" apply --check "${here}/reverts/${r}.patch" || fail "reverts/${r}.patch no longer applies"
  patches=$((patches + 1))
  d443b_image_ok "${a}" "reg:5000/ns/ees:demo-x-revert-${r}" >/dev/null || fail "${a}: its own image refused"
  for img in "" reg:5000/ns/ees ees:demo-x "ees:${r}" ees:demo-x-revert-other "ees-revert-${r}:latest"; do
    ! d443b_image_ok "${a}" "${img}" >/dev/null || fail "${a} accepted ees image '${img}'"
  done
  ! d443b_image_ok lifecycle "ees:demo-x-revert-${r}" >/dev/null || fail "lifecycle accepted a revert image"
done
set -- "${here}"/reverts/*.patch
[[ $# == "${patches}" ]] || fail "$# patches in reverts/, ${patches} arms"
d443b_image_ok lifecycle reg:5000/ns/ees:demo-x >/dev/null && ! d443b_image_ok lifecycle "" >/dev/null || fail "lifecycle's image"
echo "ok - each revert patch applies, and its arm runs only on an ees image tagged with it"

mkdir "${t}/post"
cat >"${t}/post/curl" <<E4
#!/bin/sh
echo "\$*" >"${t}/post/argv"; cat <&3 >"${t}/post/config"; wc -c | tr -d ' ' >"${t}/post/len"; printf 403
E4
chmod +x "${t}/post/curl"
for b in oversize '{"a":"%s"}'; do
  n="${#b}"; [[ "${b}" != oversize ]] || n=1048577
  [[ "$(echo "${N1}" | PATH="${t}/post:${PATH}" sh -c "${D443B_POST}" sh http://x/n/ "${b}")" == 403 ]] || fail "the forged POST printed no status"
  [[ "$(cat "${t}/post/config")" == "url = \"http://x/n/${N1}\"" && "$(cat "${t}/post/len")" == "${n}" ]] \
    || fail "the forged POST: $(cat "${t}/post/config" "${t}/post/len")"
  ! grep -qF "${N1}" "${t}/post/argv" || fail "the token is on curl's command line"
done
echo "ok - a forged POST sends its body and keeps the token off the command line"
