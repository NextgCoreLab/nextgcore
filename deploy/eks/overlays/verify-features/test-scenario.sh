#!/usr/bin/env bash
# Self-tests of verify-features, no cluster (CI runs every overlay's):
#   1. the render: what scenario.sh starts and changes is there, nothing is published, no node is
#      changed;
#   2. n2.py: the octets of a gNB, and of each message that it reads;
#   3. the log lines that scenario.sh looks for are in the sources of this repository;
#   4. scenario.sh against a stub kubectl with cluster.py behind it: every case passes, and each
#      deviation fails its case with what was seen.
# Needs kubectl (kustomize only), perl, and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
for name in ('gnb', 'ue'):
    d, base = get('Deployment', name + '-features'), get('Deployment', name)
    pod, (c,) = d['spec']['template']['spec'], d['spec']['template']['spec']['containers']
    base = base['spec']['template']['spec']['containers'][0]
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0
    assert c['image'] == base['image'] and c['name'] == name
    assert not (pod.get('hostNetwork') or pod.get('nodeSelector') or pod.get('hostPID'))
    paths = [v['hostPath']['path'] for v in pod['volumes'] if 'hostPath' in v]
    assert paths == (['/dev/net/tun'] if name == 'ue' else [])
gnb = get('Deployment', 'gnb-features')['spec']['template']
assert gnb['spec']['containers'][0]['securityContext'] == {'capabilities': {'add': ['NET_RAW']}}
s = get('Service', 'gnb-features')['spec']
assert s['clusterIP'] == 'None' and s['selector'].items() <= gnb['metadata']['labels'].items()
assert get('ConfigMap', 'verify-features')['data'] == {'gnb.yaml': '', 'ue.yaml': ''}
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
smf = get('Deployment', 'smf')['spec']
assert smf['strategy'] == {'type': 'Recreate'} # one writer of the state file
pod, (c,) = smf['template']['spec'], smf['template']['spec']['containers']
env = {e['name']: e.get('value') for e in c['env']}
assert env['SMF_UDM'] == '1' and env['NEXTGCORE_SMF_STATE_FILE'] == '/var/lib/nextgcore-smf/state.json'
assert {'name': 'smf-state', 'mountPath': '/var/lib/nextgcore-smf'} in c['volumeMounts']
claim = get('PersistentVolumeClaim', 'verify-features-smf')['metadata']['name']
assert {'name': 'smf-state', 'persistentVolumeClaim': {'claimName': claim}} in pod['volumes']
env = [e['name'] for e in get('Deployment', 'amf')['spec']['template']['spec']['containers'][0]['env']]
assert 'AMF_SNPN_ALLOWED_NIDS' not in env
for f in 'gnb', 'ue':
    open(f'{sys.argv[1]}/{f}.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data'][f + '.yaml'])
PY
[[ -s "${here}/../verify-ran/wire.pl" ]] && grep -q 'ngap=%s/%d hex=%s' "${here}/../verify-ran/wire.pl" \
  && ok "wire.pl of verify-ran" || nok "wire.pl of verify-ran"

# reads OCTETS-LINE EXPECTED
reads() { [[ "$(python3 "${here}/n2.py" <<<"$1")" == "$2" ]] && ok "n2.py: $2" || { nok "n2.py: $2"; python3 "${here}/n2.py" <<<"$1"; }; }
# What nr-gnb sent for a RedCap UE in the SNPN 7AB01234567.
reads 'out 10.0.0.2:38412 10.0.0.1:38412 dscp=0 ngap=initiating/21 hex=00150045000004001b00090099f90750000000010052400e05806e6578746773696d2d676e620066001a00000000010499f90700000008000001020007007ab0123456700015400140' 'setup nid=7AB01234567'
reads 'out 10.0.0.2:38412 10.0.0.1:38412 dscp=0 ngap=initiating/15 hex=000f405300000600550002000100260018177e004171000d0199f9070000000000000000102e02f0700079001b4899f907000000010099f9070000010000010700067ab012345670005a4001180070400100014d400100' 'initial nid=7AB01234567 redcap=yes type=1 ies=2E'
at='in 10.0.0.1:38412 10.0.0.2:38412 dscp=0 ngap=initiating'
reads "${at}/4 hex=0004000d00000100260007067e0044160102" 'reject cause=22'
reads "${at}/4 hex=000400110000010026000b0a7e02aabbccdd007e00" ''
reads "${at}/14 hex=000e001300000100260 is not hexadecimal" ''
reads "${at}/14 hex=000e00150000010026000f0e7e02aabbccdd017e004201410102" 'accept disaster=yes'
reads "${at}/14 hex=000e00150000010026000f0e7e02aabbccdd017e004201010102" 'accept disaster=no'
reads 'out 10.0.0.2:38412 10.0.0.1:38412 dscp=0 ngap=initiating/46 hex=002e40040000' 'unreadable procedure=46 KeyError'
reads 'in 10.0.0.1:38412 10.0.0.2:38412 octets=256 dscp=0 unread=120' 'unread octets=120 of 256'

src="${here}/../../../../src/bins"
while read -r nf line; do
  grep -rqF -- "${line}" "${src}/nextgcore-${nf}/src" && ok "${nf}: ${line}" || nok "${nf}: ${line}"
done <<'LINES'
udmd Generate Auth Data: SNN=
smfd RedCap UE: session-AMBR reduced from UL/DL
smfd PCF re-authorised ref={sm_context_ref}: AMBR UL/DL {}/{} -> {}/{} bps,
smfd PFCP association established with
amfd PLMN with the disaster condition: 
amfd amf_registration_requests_total{{type=
amfd "disaster_roaming_initial"
amfd AMF_SNPN_ALLOWED_NIDS
LINES

stub_kubectl <<'STUB'
model() { python3 "${CLUSTER}/cluster.py" "$1" || echo "cluster.py $1" >>"${STUB}/broken"; }
up() { [[ "$(cat "${STUB}/$1.replicas" 2>/dev/null || echo "${2:-1}")" != 0 ]]; }
new_amf() { : >"${STUB}/amf.log"; rm -f "${STUB}/counted"; ! up gnb-features 0 || fault no-setup || model setup; }
case "$*" in
  "get configmap nextgsim-configs "*) f="$*" f="${f##*.data.}"; cat "${FILES}/${f%%\\*}.yaml" ;;
  "patch configmap verify-features "*) patched "$@" ;;
  "get pod -l app.kubernetes.io/name=mongodb "*) echo mongodb-0 ;;
  *" mongosh "*"db.subscribers.updateOne({imsi: '999700000000111'}"*)
    if fault no-record; then echo 'changed 0'; exit; fi
    echo 'changed 1'
    r="$*" r="${r##*downlink: \{value: }"; echo "${r%%,*}" >"${STUB}/ambr"
    [[ ! -e "${STUB}/session" ]] || ! up ue-features 0 || model ambr ;;
  *" mongosh "*) fault not-seeded || sed -nE "s/.*s\.imsi = '([0-9]+)'.*/seeded \1/p" <<<"$*" ;;
  "get pods -l app.kubernetes.io/name in "*)
    for a in ausf smf udm udr; do echo "${a}=0 "; done
    fault restart && echo "amf=1 " || echo "amf=0 "
    if up gnb-features 0; then echo "gnb=0 "; fi
    if up ue-features 0; then echo "ue=0 "; fi ;;
  "get pods -l app.kubernetes.io/name="*) a="$*" a="${a#*name=}" a="${a%% *}"
    case "${a}" in *-features) d=0 ;; *) d=1 ;; esac
    if up "${a}" "${d}"; then echo "pod/${a}-1"; fi ;;
  "scale deployment/"*) d="${2#deployment/}"; echo "${3#--replicas=}" >"${STUB}/${d}.replicas"
    if [[ "$2 $3" == "deployment/ue-features --replicas=1" ]]; then
      : >"${STUB}/ue.log"; rm -f "${STUB}/session"; model ue
    elif [[ "$2 $3" == "deployment/gnb-features --replicas=1" ]]; then
      echo x >>"${STUB}/gnb-features.pods"; : >"${STUB}/capture"; rm -f "${STUB}/read"; fault no-capture || touch "${STUB}/tap-due"
    fi ;;
  "set env deployment/amf "*)
    fault amf-stays && exit 1
    case "$4" in
      AMF_SNPN_ALLOWED_NIDS=?*) echo "${4#*=}" >"${STUB}/nids" ;;
      AMF_SNPN_ALLOWED_NIDS-) fault env-stays && exit 1; rm -f "${STUB}/nids" ;;
      *) echo "set env: $*" >&2; exit 1 ;;
    esac
    new_amf ;;
  "rollout restart deployment/amf") new_amf ;;
  "rollout restart deployment/smf") : >"${STUB}/smf.log"; touch "${STUB}/smf-again"
    fault no-upf || echo '[INFO nextgcore_smfd::pfcp_path] PFCP association established with 10.0.0.8:8805 (UP features=None)' >"${STUB}/smf.log" ;;
  "rollout status "*) ;;
  "logs deploy/ue-features -c ue") cat "${STUB}/ue.log" 2>/dev/null ;;
  "logs deploy/"*) cat "${STUB}/$4.log" 2>/dev/null; true ;;
  "exec -i deploy/gnb-features -c gnb -- perl - tap "*)
    cat >/dev/null
    fault no-capture && { echo "no packet socket: Operation not permitted"; exit 1; }
    echo tapping
    # It ends with its pod, also when the next one is there before it looks.
    n=0 pod="$(cat "${STUB}/gnb-features.pods")"
    while up gnb-features 0 && [[ "$(cat "${STUB}/gnb-features.pods")" == "${pod}" ]]; do
      new="$(tail -n "+$((n + 1))" "${STUB}/capture")"
      if [[ -n "${new}" ]]; then echo "${new}"; n=$((n + $(wc -l <<<"${new}"))); fi
      /bin/sleep 0.05
    done ;;
  "exec deploy/ue-features -c ue -- nr-cli --dump") echo ue0 ;;
  "exec deploy/ue-features -c ue -- nr-cli ue0 --exec emergency-register") model emergency ;;
  *" ip -4 -o addr show "*) [[ ! -e "${STUB}/session" ]] || echo "3: uesimtun0 inet $(cat "${STUB}/session") scope global" ;;
  *"/metrics") fault uncounted || [[ ! -e "${STUB}/counted" ]] \
    || echo "amf_registration_requests_total{type=\"disaster_roaming_initial\"} $(cat "${STUB}/counted")" ;;
  *"/nudm-uecm/v1/imsi-"*"/registrations/amf-3gpp-access")
    if ! fault not-at-the-udm && [[ "$*" == *"imsi-$(cat "${STUB}/second" 2>/dev/null)/"* ]]; then
      echo '{"amfInstanceId":"6b1d7e3c-0000-4000-8000-000000000af0"}'
    fi ;;
  *) echo "not known: $*" >&2; exit 1 ;;
esac
STUB
# The time stands still until the capture, which goes on beside the case, has begun.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
if [[ -e "${STUB}/tap-due" ]]; then
  for _ in {1..1200}; do grep -qs '^tapping' "${OUT}"/scenario/*.n2 && [[ -n "$(find "${OUT}/scenario" -name '*.n2' -newer "${STUB}/tap-due" -size +0)" ]] && break; /bin/sleep 0.05; done
  rm -f "${STUB}/tap-due"
fi
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
export CLUSTER="${here}"

settled() { # DIR: the base is as before, and nothing of the overlay runs
  local d="$1/stub"
  [[ ! -e "${d}/nids" && ! -e "${d}/broken" && "$(cat "${d}/gnb.replicas" "${d}/ue.replicas" "${d}/gnb-features.replicas" "${d}/ue-features.replicas" | xargs)" == "1 1 0 0" ]]
}
after_fault() { settled "$1"; }
passes snpn snpn-refused plmn-cell redcap mint plmn redcap-change
settled "${T}/good" && ok "the AMF, the gNB and the UE of the base are back" || nok "the AMF, the gNB and the UE of the base are back"
! grep -rqE '(5e){16}' "${T}/good/scenario" && ok "no key is kept" || nok "no key is kept"

# FAULT|CASES|TEXT: with FAULT (see cluster.py and the stub), these cases fail and no other, and TEXT
# is what was seen. Without CASES the run as a whole fails. A few runs at a time.
cat >"${T}/faults" <<'FAULTS'
no-setup-nid|snpn|setup=none initial=7AB01234567
no-initial-nid|snpn snpn-refused|setup=7AB01234567 initial=none
one-uplink|snpn|uplink=7AB01234567 none
private-ie|snpn mint|private=yes
nid-ie|snpn|nid-ie=yes
plain-name|snpn|name=5G:mnc070.mcc999.3gppnetwork.org registered=yes
not-registered|snpn plmn-cell redcap mint plmn redcap-change|registered=no
admits|snpn-refused plmn-cell|cause= names=5G:mnc070.mcc999.3gppnetwork.org:00000000000 registered=yes
other-cause|snpn-refused plmn-cell|cause=62
asks-first|snpn-refused plmn-cell|cause=15 names=5G:mnc070.mcc999.3gppnetwork.org registered=no
emergency-at-once|plmn-cell|visitor: initial=none types=4 cause= accepted=yes registered=yes
no-emergency|plmn-cell|types=1 4 cause=15 accepted=no registered=no
no-null-algorithms|plmn-cell|types=1 4 cause=15 accepted=yes registered=no
no-nid-in-sib1|snpn snpn-refused|type=4
not-split|redcap|redcap: 1 line(s) of its capture were not read, see redcap.n2
no-indication|redcap|redcap true: indication=no
all-redcap|redcap|redcap false: indication=yes
not-lowered|redcap|redcap true: indication=yes lowered=no
all-lowered|redcap|redcap false: indication=no lowered=yes
one-subscription|mint|types=1 with-plmn=
type-1|mint|types=1 with-plmn=1
no-plmn|mint|with-plmn= 
plmn-unread|mint|read=not
no-bit|mint|accepts=no counted
all-bits|mint|accepts=yes counted
uncounted|mint|counted=0
not-at-the-udm|mint|udm=0
name-with-nid|snpn plmn|uplink=none name=5G:mnc070.mcc999.3gppnetwork.org:7AB01234567
no-capture|snpn snpn-refused plmn-cell redcap mint plmn redcap-change|no capture: no packet socket
no-setup|snpn snpn-refused plmn-cell redcap mint plmn redcap-change|the gNB has not set NG up
amf-stays|snpn snpn-refused plmn-cell|the AMF did not start
only-at-first|redcap-change|redcap true: made=150 then 800/800 20/20 SMF anew 900/900
lowered-once-more|redcap-change|redcap false: made=1000 then 50/150 20/20
forgotten|redcap-change|redcap true: made=150 then 50/150 20/20 SMF anew 900/900
no-decision|redcap-change|then no decision
not-told|redcap-change|SMF anew 50/150 told=;
no-record|redcap-change|ue-features did not start
no-upf|redcap-change|the SMF did not start
restart||containers restarted, or are not there: amf=1
not-seeded||the subscribers are not there
env-stays||is not back
FAULTS
eval "run_now() $(declare -f run | sed 1d)"
run() { if [[ -e "${T}/$1/rc" ]]; then return "$(cat "${T}/$1/rc")"; else run_now "$@"; fi; }
i=0
while IFS='|' read -r fault cases _; do
  dir="${cases:+fault-}${fault}"
  { run_now "${dir}" all "${fault}" </dev/null; echo $? >"${T}/${dir}/rc"; } &
  ((++i % ${JOBS:-4})) || wait
done <"${T}/faults"
wait
while IFS='|' read -r fault cases text; do
  if [[ -n "${cases}" ]]; then fails "${fault}" "${cases}" "${text}"; else stops "${fault}" "${text}"; fi
done <"${T}/faults"
finish
