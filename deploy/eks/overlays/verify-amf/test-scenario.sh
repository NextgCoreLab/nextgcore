#!/usr/bin/env bash
# Self-tests of verify-amf, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl. The AMF's lines are written after amfd's source. It
#      passes, one case can be run alone, and each case fails, alone, on every answer that is
#      not the one it needs;
#   2. the render: what scenario.sh changes is there, no published port and no toggles.
# Needs kubectl (kustomize only) and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stubs expand later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'ue-slice')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0 and not pod.get('hostNetwork')
(c,), (base,) = pod['containers'], get('Deployment', 'ue')['spec']['template']['spec']['containers']
assert c['image'] == base['image'] and c['securityContext'] == base['securityContext'] and 'ports' not in c
assert get('ConfigMap', 'verify-amf-ue')['data'] == {'ue.yaml': ''}
assert not any(d['kind'] == 'Service' and d['metadata']['name'] == 'ue-slice' for d in docs)
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
# What the stub gives scenario.sh is what the cluster has.
open(sys.argv[1] + '/amf.yaml', 'w').write(get('ConfigMap', 'nextgcore-configs')['data']['amf.yaml'])
open(sys.argv[1] + '/ue.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data']['ue.yaml'])
PY

mkdir "${T}/bin"
# Each call is 10 s later than the one before, so that a wait that fails ends at once.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" == "-n nextg-demo" ]] || { echo "namespace: $*" >&2; exit 1; }
shift 2
log() { echo "[2026-12-24T16:21:08.366Z INFO  nextgcore_amfd::ngap_path] $*" >>"${STUB}/amf.log"; }
fault() { [[ " ${FAULT} " == *" $1 "* ]]; }
session() { log "UE $([[ -e "${STUB}/emergency-session" ]] && echo 3 || echo 2): CreateSMContext for PDU session establishment PSI=$1 on S-NSSAI $2, off the NGAP task (#796, #922)"; }
register() { log "UE $1: Allowed NSSAI [$2], rejected for the PLMN [$3], for the registration area [$4]"; }
case "$*" in
  "rollout status deployment/"*) ;;
  "rollout restart deployment/amf") : >"${STUB}/amf.log" ;;
  "rollout restart deployment/ue") fault first-ue && register 1 "1, 2/00000a" "" "" || register 1 1 "" "" ;;
  "logs deploy/amf -c amf") cat "${STUB}/amf.log" ;;
  "exec deploy/amf -c amf -- curl "*"http://nssf:9090/metrics")
    if [[ -e "${STUB}/started" ]] && ! fault not-asked; then echo 'nssf_selections_total{result="success"} 1'
    elif fault asked-early; then echo 'nssf_selections_total{result="success"} 1'; fi ;;
  "exec deploy/ue -c ue -- sh -c cat "*) echo nr-cli ;;
  "exec -i deploy/gnb -c gnb -- sh -c "*) grep -q nr-cli ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli --dump") echo gnb-1 ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb-1 --exec ue-list")
    printf 'ues:\n  - ue_id: 4\n    amf_ngap_id: 2\n  - ue_id: 7\n    amf_ngap_id: 1\n' ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb-1 --exec ue-release 7") fault stays-connected || touch "${STUB}/idle" ;;
  "exec deploy/amf -c amf -- curl "*"/namf-mt/v1/ue-contexts/imsi-999700000000001/ue-reachind")
    if fault not-paged; then echo '{"status":504,"cause":"UE_NOT_REACHABLE"}'
    else rm -f "${STUB}/idle"; echo '{"reachability":"REACHABLE"}'; fi ;;
  "exec deploy/amf -c amf -- curl "*"/namf-loc/v1/imsi-999700000000001/provide-loc-info")
    current=false; rat=',"ratType":"NR"'
    if [[ "$*" == *'{"reqCurrentLoc": true}'* ]] && ! fault last-known; then rm -f "${STUB}/idle"; current=true; fi
    [[ ! -e "${STUB}/idle" ]] || rat=
    echo "{\"currentLoc\":${current}${rat}}" ;;
  "exec deploy/amf -c amf -- curl -s --http2-prior-knowledge "*"/ue-contexts/imsi-999700000000001/transfer")
    if [[ -e "${STUB}/moved" ]] && ! fault stays; then echo '{"cause": "CONTEXT_NOT_FOUND"}'; exit; fi
    touch "${STUB}/given"
    cap=LgTw8AAA; fault no-iei && cap=8PAAAA==
    fault hex && cap=F0F00000
    ambr='"subUeAmbr": {"uplink": "1000000 bps", "downlink": "1000000 bps"}'; fault no-ambr && ambr='"ueAmbr": {}'
    list='{"pduSessionId": 1, "smContextRef": "http://smf:7777/nsmf-pdusession/v1/sm-contexts/1", "sNssai": {"sst": 1}, "dnn": "internet", "accessType": "3GPP_ACCESS"}'
    fault no-session && list=
    echo "{\"ueContext\": {\"mmContextList\": [{\"ueSecurityCapability\": \"${cap}\"}], ${ambr}, \"sessionContextList\": [${list}]}}" ;;
  "exec deploy/amf -c amf -- curl -s --http2-prior-knowledge "*"/ue-contexts/imsi-999700000000001/transfer-update")
    if [[ "$*" == *NOT_TRANSFERRED* ]]; then rm -f "${STUB}/given"; echo '{"regStatusTransferComplete": true}'
    elif [[ -e "${STUB}/given" ]]; then
      touch "${STUB}/moved"; echo '{"regStatusTransferComplete": true}'
      if fault kept; then left=; else left=1; fi
      log "UE 1: another AMF serves it: its context is removed, PDU sessions released at their SMFs: [${left}] (TS 29.518 §5.2.2.2.2.1)"
    else fault any-time && echo '{"regStatusTransferComplete": true}' || echo '{"regStatusTransferComplete": false}'; fi ;;
  "get configmap nextgcore-configs -o jsonpath={.data.amf\\.yaml}") cat "${FILES}/amf.yaml"; fault two-slices && echo '- sst: 1' || true ;;
  "get configmap nextgsim-configs -o jsonpath={.data.ue\\.yaml}") cat "${FILES}/ue.yaml" ;;
  "patch configmap "*) python3 -c 'import json, sys
for k, v in json.loads(sys.argv[2])["data"].items(): open(sys.argv[1] + "/" + k, "w").write(v)' "${STUB}" "${*: -1}" ;;
  "get pod -l app.kubernetes.io/name=mongodb -o jsonpath="*) echo mongodb-0 ;;
  "exec mongodb-0 -- mongosh "*) fault no-seed && echo 'MongoServerError' || echo 'seeded 3 slices' ;;
  "scale deployment/ue-slice --replicas=1")
    touch "${STUB}/started"
    if fault echoed; then register 2 "2/00000a, 3, 9" "" ""
    elif fault default; then register 2 1 "3, 9" ""
    elif fault not-told; then register 2 2/00000a 9 ""
    elif fault other-cause; then register 2 2/00000a "" "3, 9"
    elif fault in-plmn; then register 2 2/00000a "9, 3" ""
    else register 2 2/00000a 9 3; fi
    fault no-answer && log "No slice selection from the NSSF (Timeout): the requested S-NSSAIs"
    fault first-slice && session 1 1 || session 1 2/00000a
    if fault forwarded; then session 2 3; elif ! fault dropped; then
      log "UE 2: 5GSM message for PSI=2 not forwarded : its S-NSSAI is not in the Allowed NSSAI; 5GMM #90 (TS 24.501 §5.4.5.3.1 e))"
    fi ;;
  "rollout restart deployment/ue-slice") touch "${STUB}/emergency-session" ;;
  "exec deploy/ue-slice -c ue -- nr-cli --dump") echo ue-999700000000003 ;;
  "exec deploy/ue-slice -c ue -- nr-cli ue-999700000000003 --exec deregister remove-sim") fault usim-stays || touch "${STUB}/no-usim" ;;
  "exec deploy/ue-slice -c ue -- nr-cli ue-999700000000003 --exec emergency-register")
    echo 'Initiating emergency registration'
    fault no-pei && exit
    log "EMERGENCY registration from UE 3 continuing UNAUTHENTICATED: it has no SUPI"
    fault no-create || session 5 1
    fault no-emergency-address || rm "${STUB}/no-usim" ;;
  "exec deploy/ue-slice -c ue -- ip -4 -o addr show uesimtun0")
    fault no-address || [[ -e "${STUB}/no-usim" ]] || echo '5: uesimtun0    inet 10.45.0.3/32 scope global uesimtun0' ;;
  "get pods -l app.kubernetes.io/name in (amf,nssf,ue-slice) -o jsonpath="*)
    fault restarted && printf 'amf=0 nssf=0 ue=1 ' || printf 'amf=0 amf=0 nssf=0 ue=0 ' ;;
  *) echo "unexpected: kubectl $*" >&2; exit 1 ;;
esac
STUB
chmod +x "${T}/bin/date" "${T}/bin/kubectl"

run() { # NAME CASE [FAULT]
  mkdir -p "${T}/$1/stub"
  echo 1000 >"${T}/$1/stub/clock"
  PATH="${T}/bin:${PATH}" STUB="${T}/$1/stub" FILES="${T}" FAULT="${3:-}" NAMESPACE=nextg-demo VERIFY_CASE="$2" \
    VERIFY_POLL=0 OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
fails() { # FAULT CASES TEXT: with FAULT, CASES fail and no other, and TEXT is what was seen
  local d="fault-$1"
  if run "${d}" all "$1"; then nok "$1: the run passed"; cat "${T}/${d}/log"; return; fi
  if [[ "$(sed -nE 's/^FAIL ([a-z]+): .*/\1/p' "${T}/${d}/log" | xargs)" == "$2" ]] && grep -qF -- "$3" "${T}/${d}/log" \
    && cmp -s "${T}/amf.yaml" "${T}/${d}/stub/amf.yaml"; then ok "$1: only $2 fails"; else nok "$1"; cat "${T}/${d}/log"; fi
}
run good all && [[ "$(grep -c '^PASS ' "${T}/good/log")" == 8 ]] && grep -qxF '[scenario] PASS: 8 case(s)' "${T}/good/log" \
  && ok "every case passes" || { nok "every case passes"; cat "${T}/good/log"; }
sed 's/^/# /' "${T}/good/log"
cmp "${T}/amf.yaml" "${T}/good/stub/amf.yaml" && ok "the AMF gets its configuration back" || nok "the AMF's configuration"
python3 - "${T}" <<'PY' && ok "what the AMF and ue-slice are given" || nok "what the AMF and ue-slice are given"
import sys, yaml
load = lambda f: yaml.safe_load(open(sys.argv[1] + '/' + f))
was, amf = load('amf.yaml'), load('good/scenario/amf-two-slices.yaml')
assert amf['amf']['plmn_support'][0]['s_nssai'] == [{'sst': 1}, {'sst': 2, 'sd': 10}]
amf['amf']['plmn_support'] = was['amf']['plmn_support']
assert amf == was
was, ue = load('ue.yaml'), load('good/scenario/ue-slice.yaml')
assert ue['supi']['value'] == '999700000000003'
assert [s['s_nssai'] for s in ue['sessions']] == [{'sst': 2, 'sd': [0, 0, 10]}, {'sst': 3, 'sd': None}]
assert [s['sst'] for s in ue['configured_nssai']['slices']] == [2, 3, 9]
assert all(set(s) == set(was['sessions'][0]) for s in ue['sessions'])
assert set(ue) == set(was) and all(ue[k] == was[k] for k in was if k not in ('supi', 'sessions', 'configured_nssai'))
sos = load('good/stub/ue.yaml')
assert sos.pop('sessions') == [{'type': 'Ipv4', 's_nssai': None, 'apn': None, 'is_emergency': True}]
assert sos == {k: v for k, v in ue.items() if k != 'sessions'}
PY
run in-plmn all in-plmn && ok "SST 3 may be rejected for the PLMN" || { nok "SST 3 for the PLMN"; cat "${T}/in-plmn/log"; }
for c in allowed nssf session refused reach transfer moved emergency; do
  run "alone-${c}" "${c}" && [[ "$(grep '^PASS ' "${T}/alone-${c}/log" | cut -d: -f1)" == "PASS ${c}" ]] \
    && ok "${c} alone" || { nok "${c} alone"; cat "${T}/alone-${c}/log"; }
done
while IFS='|' read -r f c text; do fails "${f}" "${c}" "${text}"; done <<'FAULTS'
first-ue|allowed|first UE on SST 1: 0
default|allowed|allowed=[1] plmn=[3, 9]
not-told|allowed|plmn=[9] area=[]
other-cause|allowed|plmn=[] area=[3, 9]
asked-early|nssf|selections=1->1
not-asked|nssf|selections=none->none
no-answer|nssf|unanswered=1
first-slice|session|slices=1 address=
no-address|session emergency|address=none
dropped|refused|sent back=0
forwarded|session refused|slices=2/00000a 3
echoed|allowed|allowed=[2/00000a, 3, 9] plmn=[]
stays-connected|reach|the first UE is not idle
not-paged|reach|reachability=UE_NOT_REACHABLE currentLoc=true
last-known|reach|reachability=REACHABLE currentLoc=false
no-iei|transfer|capability=f0f0
hex|transfer|capability=1741
no-ambr|transfer|KeyError: 'subUeAmbr'
no-session|transfer moved|not enough values to unpack
any-time|moved|before a transfer=True after it=True
kept|moved|session 1 released=no
stays|moved|released=yes
usim-stays|emergency|the session outlived the USIM: 10.45.0.3/32
no-pei|emergency|registered by PEI:  session at the SMF: no
no-create|emergency|registered by PEI: yes session at the SMF: no
no-emergency-address|emergency|session at the SMF: yes address=none
FAULTS
for f in 'two-slices|has not the one slice SST 1' 'no-seed|the subscriber of ue-slice: MongoServerError' \
  'restarted|containers restarted, or are not there: amf=0 nssf=0 ue=1'; do
  run "${f%%|*}" all "${f%%|*}" && nok "${f%%|*}: the run passed" || {
    grep -qF "${f#*|}" "${T}/${f%%|*}/log" && ok "${f%%|*} fails the run" || { nok "${f%%|*}"; cat "${T}/${f%%|*}/log"; }
  }
done
run nothing nothing && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
