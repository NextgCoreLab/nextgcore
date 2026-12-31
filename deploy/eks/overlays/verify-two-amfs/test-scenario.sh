#!/usr/bin/env bash
# Self-tests of verify-two-amfs, no cluster (CI runs every overlay's):
#   1. the render: what scenario.sh starts and changes is there, nothing is published;
#   2. each line of lines.txt is in the source of its program. Those of nextgsim are looked up
#      only with NEXTGSIM_SRC, a checkout of it;
#   3. scenario.sh against cluster.py, a kubectl with a small model of the AMFs, the gNBs and the UE
#      behind it: every case passes, and each deviation fails its case with what was seen.
# Needs kubectl (kustomize only), perl, and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" "${here}" <<'PY' && ok "the render" || nok "the render"
import json, re, sys, yaml
T, here = sys.argv[1:]
docs = [d for d in yaml.safe_load_all(open(T + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
pod = lambda name, kind='Deployment': get(kind, name)['spec']['template']['spec']
env = lambda name: {e['name']: e.get('value') for e in pod(name)['containers'][0]['env']}
data = lambda name: get('ConfigMap', name)['data']
for kind, name, base in (('Deployment', 'amf-2', 'amf'), ('StatefulSet', 'gnb-two', 'gnb'), ('Deployment', 'ue-two', 'ue')):
    d, p = get(kind, name), pod(name, kind)
    (c,), (b,) = p['containers'], pod(base)['containers']
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0 and c['image'] == b['image'], name
    assert not p.get('hostNetwork') and c['name'] == {'gnb-two': 'gnb', 'ue-two': 'ue'}.get(name, name), name
assert get('Deployment', 'mbsmf')['spec']['replicas'] == 0
rows = {line.split()[0]: line.split()[1:3] for line in open(here + '/../../../../docker/rust/certs/nf-identities.txt') if line.startswith('nsacf')}
slices = {}
for name in ('nsacf', 'nsacf-north', 'nsacf-south'):
    d, (c,) = get('Deployment', name), pod(name)['containers']
    assert d['spec']['replicas'] == 0 and c['name'] == name and c['image'] == pod('amf')['containers'][0]['image'].replace('/amf:', '/nsacf:'), name
    assert rows[name] == ['NSACF', env(name)['NEXTGCORE_NSACF_INSTANCE_ID']], name
    assert {v['secret']['secretName'] for v in pod(name)['volumes'] if 'secret' in v} == {'nf-tls-' + name}
    conf = yaml.safe_load(data('verify-two-amfs-nsacf')[name + '.yaml'])['nsacf']
    slices[name] = (conf.get('nsac_service_areas'), conf['slice_quotas'][0]['role'])
assert slices == {'nsacf': (None, 'primary'), 'nsacf-north': (['north'], 'distributed'), 'nsacf-south': (['south'], 'distributed')}, slices
assert pod('gnb-two', 'StatefulSet')['shareProcessNamespace'] and pod('ue-two')['shareProcessNamespace'] and pod('smf')['shareProcessNamespace'] and pod('amf-2')['shareProcessNamespace']
# The two AMFs differ in who they are only.
first, second = env('amf'), env('amf-2')
own = {'NEXTGCORE_AMF_INSTANCE_ID', 'NEXTGCORE_NRF_TLS_CLIENT_CERT', 'NEXTGCORE_NRF_TLS_CLIENT_KEY'}
assert {k for k in first if first[k] != second.get(k)} - {'RUST_BACKTRACE'} == own and not set(second) - set(first), (first, second)
assert pod('amf-2')['containers'][0]['args'] == pod('amf')['containers'][0]['args']
row = next(line.split() for line in open(here + '/../../../../docker/rust/certs/nf-identities.txt') if line.startswith('amf-2 '))
assert row[1:3] == ['AMF', second['NEXTGCORE_AMF_INSTANCE_ID']], row
assert {v['secret']['secretName'] for v in pod('amf-2')['volumes'] if 'secret' in v} == {'nf-tls-amf-2'}
for name in ('amf', 'amf-2', 'ausf', 'nssf', 'pcf', 'smf', 'udm'):
    assert env(name)['NEXTGCORE_SBI_OAUTH2_REQUIRE'] == '1', name
sets = {s['nf_set_id'][:6]: s['nf_instance_ids'] for s in yaml.safe_load(data('nextgcore-configs')['nrf.yaml'])['nrf']['nf_set_allowlist']}
ids = [e['NEXTGCORE_AMF_INSTANCE_ID'] for e in (first, second)]
assert sets == {'set001': ids, 'set002': ids[1:]}, sets
for name in ('amf-2', 'gnb-two'):
    assert get('Service', name)['spec']['clusterIP'] == 'None'
assert get('Service', 'gnb-two')['spec']['publishNotReadyAddresses'] and get('StatefulSet', 'gnb-two')['spec']['serviceName'] == 'gnb-two'
assert data('verify-two-amfs') == {'amf.yaml': '', 'gnb-0.yaml': '', 'gnb-1.yaml': '', 'gnb-2.yaml': '', 'ue.yaml': '', 'ues': '1'}
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
# cluster.py gives scenario.sh what the cluster has.
nfs = ('nrf', 'udr', 'udm', 'ausf', 'nssf', 'pcf', 'bsf', 'smf', 'amf', 'amf-2')
json.dump({nf: pod(nf)['containers'][0]['env'] for nf in nfs}, open(T + '/environments.json', 'w'))
for nf in nfs:  # production.sh takes these files for the profile
    assert [v['secret']['secretName'] for v in pod(nf)['volumes'] if v['name'] == 'nf-tls'] == ['nf-tls-' + nf], nf
    assert {m['mountPath'] for m in pod(nf)['containers'][0]['volumeMounts'] if m['name'] == 'nf-tls'} == {'/etc/nextgcore/certs'}, nf
for file, cm in ('amf.yaml', 'nextgcore-configs'), ('nssf.yaml', 'nextgcore-configs'), ('smf.yaml', 'nextgcore-configs'), ('gnb.yaml', 'nextgsim-configs'), ('ue.yaml', 'nextgsim-configs'):
    open(f'{T}/{file}', 'w').write(data(cm)[file])
PY

python3 - "${here}" "${NEXTGSIM_SRC:-}" <<'PY' && ok "the lines are in the sources" || nok "the lines are in the sources"
import glob, re, sys
here, sim = sys.argv[1:]
core, text, missing = here + '/../../../../src/bins/nextgcore-', {}, []
def source(who):
    if who not in text:
        roots = [f'{core}{who}d'] if who not in ('ue', 'gnb') else [f'{sim}/nextgsim-{who}', f'{sim}/nextgsim-common']
        files = [f for r in roots for f in glob.glob(r + '/src/**/*.rs', recursive=True)]
        if who in ('amf', 'smf'):  # they choose their NSACF with this
            files.append(here + '/../../../../src/libs/nextgcore-sbi/src/nsacf_selection.rs')
        assert files, f'no source of {who}'
        text[who] = re.sub(r'\\\n\s*', '', '\n'.join(open(f).read() for f in files))
    return text[who]
for line in open(here + '/lines.txt'):
    if line.startswith('#') or (line.split()[0] in ('ue', 'gnb') and not sim):
        continue
    who, name, words = line.rstrip('\n').split(None, 2)
    if words not in source(who):
        missing.append(f'{who} {name}')
print('# not in the source:', ', '.join(missing) or 'none', '' if sim else '(those of nextgsim not looked up)')
sys.exit(bool(missing))
PY
perl -c "${here}/cut.pl" 2>/dev/null && ok "cut.pl" || nok "cut.pl"

export OVERLAY="${here}"
# A wait of whole seconds passes at once, on the clock of the runs.
cat >"${T}/bin/sleep" <<'STUB'
#!/usr/bin/env bash
[[ "$1" == *.* ]] && exec /bin/sleep "$1"
echo "$(($(cat "${STUB}/clock") + $1))" >"${STUB}/clock"
STUB
chmod +x "${T}/bin/sleep"
printf '#!/usr/bin/env bash\nexec python3 -S "%s/cluster.py" "$@"\n' "${here}" >"${T}/bin/kubectl"
chmod +x "${T}/bin/kubectl"
all="$(awk '!/^#/ && NF {print $1}' "${here}/cases.txt" | xargs)"
run good all && [[ "$(sed -nE 's/^PASS ([a-z0-9-]+): .*/\1/p' "${T}/good/log" | xargs)" == "${all}" ]] \
  && ok "every case passes" || nok "every case passes"
sed 's/^/# /' "${T}/good/log"
run nothing nothing && nok "an unknown case passed" \
  || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }
cmp "${T}/good/stub/amf.yaml" "${T}/amf.yaml" && ok "the AMF has its configuration back" || nok "the AMF has its configuration back"
cmp "${T}/good/stub/smf.yaml" "${T}/smf.yaml" && ok "the SMF has its configuration back" || nok "the SMF has its configuration back"
cmp "${T}/good/stub/nssf.yaml" "${T}/nssf.yaml" && grep -q '"tokens": "1"' "${T}/good/stub/state.json" \
  && ok "the NSSF and the tokens are as before" || nok "the NSSF and the tokens are as before"
# What the programs read is YAML, and says what the case is about.
run handover handover
python3 - "${T}/handover" <<'PY' && ok "the settings of the case handover" || nok "the settings of the case handover"
import sys, yaml
read = lambda name: yaml.safe_load(open(f'{sys.argv[1]}/scenario/{name}'))
first, second = read('amf-first.yaml')['amf'], read('amf-second.yaml')['amf']
where = lambda amf: (amf['guami'][0]['amf_id'], amf['tai'][0]['tac'], amf['amf_name'])
assert where(first) == ({'region': 2, 'set': 1}, 1, 'nextgcore-amf0'), where(first)
assert where(second) == ({'region': 2, 'set': 2}, 2, 'nextgcore-amf2'), where(second)
gnbs = [read(f'gnb-{n}.yaml') for n in (0, 1)]
assert [(g['nci'], g['tac'], g['sim_position']['x']) for g in gnbs] == [(256, 1, 0), (512, 2, 100)]
hosts = [g['amf_configs'][0]['address'].split('.')[0] for g in gnbs]
assert hosts == ['amf', 'amf-2'], hosts
assert [g['handover_neighbours'][0]['nci'] for g in gnbs] == [512, 256]
ue = read('ue-two.yaml')
assert [n.split('.')[0] for n in ue['gnb_search_list']] == ['gnb-two-0', 'gnb-two-1'] and ue['sim_route']['waypoints'][-1]['x'] == 100
PY

# FAULT CASE TEXT: with FAULT (see cluster.py), CASE fails, and TEXT is what was seen.
cat >"${T}/faults" <<'FAULTS'
even-share amf-choice first=15 second=15
all-at-first amf-choice second=0
any-amf amf-choice accepted-as-registered=no
registers-again amf-choice registrations=31
one-silent amf-choice ping=29
one-amf amf-choice the gNB has not both AMFs
no-takeover amf-set taken-over=0 accepted=0 ping=0
-amf-2.taken-over amf-set taken-over=0
-amf-2.accept-in-setup amf-set accepted=0
second-keeps amf-set second=1
store-late amf-set stored=second first=1 second=0 stored=second
not-moved amf-of-slices passed-on=0 taken=0 allowed=none
refused amf-of-slices passed-on=1 taken=0
-amf-2.passed-to-it amf-of-slices taken=0
one-slice amf-of-slices taken=1 allowed=1 rejected
no-ping amf-of-slices ping=0
-amf.left-open amf-of-slices the UE has no session
no-new-try amf-of-slices the UE has no session
no-stop amf-of-slices the second AMF does not stop
amf.transfer=1=INIT_REG mobility-registration context=INIT_REG
amf.transfer-status=1=NOT_TRANSFERRED mobility-registration told=NOT_TRANSFERRED
-amf.dereg-notify mobility-registration notified=none
other-address mobility-registration address=other
session-released mobility-registration released=1
udm-late mobility-registration at=first
still-there mobility-registration first=1 second=1
no-ping mobility-registration ping=0
not-idle mobility-registration the UE is not idle
amf.transfer=1=MOBI_REG initial-registration context=MOBI_REG
amf.dereg-notify=1=UeRegistrationAreaChange initial-registration notified=UeRegistrationAreaChange
session-stays initial-registration released=0
still-there initial-registration first=1 second=1
no-ping initial-registration ping=0
moved-anyway cut-transfer told=TRANSFERRED
no-correction cut-transfer smf-has=second
not-paged cut-transfer paged=no
not-cut cut-transfer the gNB was not cut off: nothing
no-stop cut-transfer the SMF does not stop
no-socket cut-transfer the gNB was not cut off: no packet socket
-ue.handed-over handover handed-over=0
no-ping handover ping=0
udm-late handover at=first
smf-late handover smf-has=first
old-guti handover guti-set=1
challenged handover challenges=2
still-there handover first=1 second=1
slice-kept handover-slice sessions=2 handed-over=1 not-taken=0 sessions=2 released=0
-smf.release handover-slice released=0
taken-anyway handover-refused refused=0 handed-over=1
-gnb-0.preparation-failed handover-refused refused=0
-ue.t304-end handover-fails expired=0
-ue.old-keys handover-fails old-keys=no
-gnb-0.returned handover-fails returned=no
-gnb-0.cancel handover-fails cancelled=no
-amf-2.arrival-ended handover-fails ended=no
context-left handover-fails at=first second=1
same-kamf there-and-back new-kamf=0
challenged there-and-back challenges=3
-ue.registered there-and-back registered=0
still-there there-and-back second=1
old-algorithm other-integrity nia=2
challenged other-integrity challenges=2
-amf.nsac-refused slice-areas refused=0
never-full slice-areas moved=0+2+0
session-with-ue slice-areas north=1+1+0/1+0+0
as-new-ue slice-areas moved=0+1+0
counted-twice slice-areas moved=1+1+1
no-ping slice-areas ping=0
stays-counted slice-areas left=0+0+1/0+1+0
no-fallback slice-areas without-north=-+0+0
told-twice slice-areas told=2
other-refused slice-areas nsacf-north answers 403
-ue.handed-over slice-areas-handover handed-over=0
as-new-ue slice-areas-handover moved=0+1+0
counted-twice slice-areas-handover moved=1+1+1
stays-counted slice-areas-handover left=0+0+1/0+1+0
no-fallback slice-areas-handover without-south=1+-+0/0+-+0
told-twice slice-areas-handover told=2
-smf.nsacf-of-plmn slice-areas-handover told=0
never-expires no-answer implicit=0
-amf.purged no-answer purged=0
-amf.unsubscribed no-answer unsubscribed=0
-amf.policy-ended no-answer policy-ended=0
stays-counted no-answer left=1+0+0/0+1+0
still-there no-answer first=1 second=0
not-idle no-answer the UE is not idle
created-twice broadcast first=2015,0044,0044
one-amf-only broadcast second=2015 set-up
setup-fails broadcast set-up=0+0
released-twice broadcast first=2015,0044,0043,0043
no-ng broadcast a gNB has no AMF: 2015
-ue.handed-over production-handover handed-over=0
smf-late production-handover smf-has=first
still-there production-handover first=1 second=1
not-registered production-handover udr is not at the NRF
any-server production-other-amf refused=0
other-reason production-other-amf not-given=no
no-ping production-other-amf ping=0
not-moved production-slices passed-on=0
refused production-slices taken=0
one-slice production-slices allowed=1 rejected
restart handover containers restarted
not-seeded handover the subscribers: seeded 12
FAULTS
fault_runs() { # each in a directory of its own, a few at a time
  local i=0 fault case _
  while read -r fault case _; do
    i=$((i + 1))
    run "fault-${i}" "${case}" "${fault}" </dev/null &
    ((i % ${JOBS:-4})) || wait
  done <"${T}/faults"
  wait
}
fault_runs
# The settings come back after a case that fails, and when the scenario is stopped in the middle.
given_back() { # RUN
  cmp "${T}/$1/stub/nssf.yaml" "${T}/nssf.yaml" && cmp "${T}/$1/stub/amf.yaml" "${T}/amf.yaml" && python3 - "${T}/$1/stub/state.json" <<'PY'
import json, sys
state = json.load(open(sys.argv[1]))
got = {k: state[k] for k in ('tokens', 'env', 'amf-2-stopped', 'environments')}
assert got == {'tokens': '1', 'env': [], 'amf-2-stopped': False, 'environments': {}}, got
assert 'amf_set_id' not in state['nssf'], 'the NSSF was not started again'
PY
}
while read -r c cut; do
  row="$(grep -n "^refused ${c} " "${T}/faults" | cut -d: -f1)"
  given_back "fault-${row}" && ok "${c} gives its settings back when it fails" || nok "${c} gives its settings back when it fails"
  d="${T}/cut-${c}"
  mkdir -p "${d}/stub"
  echo 1000 >"${d}/stub/clock"
  PATH="${T}/bin:${PATH}" STUB="${d}/stub" FILES="${T}" FAULT="${cut}" NAMESPACE=nextg-demo VERIFY_CASE="${c}" \
    VERIFY_POLL=0 OUT="${d}" bash -c 'echo $$ >"${STUB}/pid"; exec "$0"' "${here}/scenario.sh" >"${d}/log" 2>&1 </dev/null
  [[ $? == 143 ]] && ! grep -q '^\(PASS\|FAIL\) ' "${d}/log" && given_back "cut-${c}" \
    && ok "${c} gives its settings back when it is stopped" || { nok "${c} gives its settings back when it is stopped"; cat "${d}/log"; }
done <<'CUT'
amf-of-slices interrupted
production-slices interrupted-in-production
CUT

i=0
while read -r fault case text; do
  i=$((i + 1)) log="${T}/fault-${i}/log"
  if ! grep -q '^\[scenario\] PASS' "${log}" && grep -q '^\[scenario\] FAIL: ' "${log}" && grep -qF -- "${text}" "${log}"; then
    ok "${fault}: ${case} fails"
  else
    nok "${fault}: ${case} fails, ${text}"; cat "${log}"
  fi
done <"${T}/faults"
for c in ${all}; do
  grep -q " ${c} " "${T}/faults" || nok "no deviation for ${c}"
done
finish
