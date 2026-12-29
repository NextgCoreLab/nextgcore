#!/usr/bin/env bash
# Self-tests of verify-core, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that plays the core and ue-core. Its lines are written
#      after the source of amfd, nr-ue and nr-gnb. The scenario passes, one case can be run
#      alone, and each case fails on every answer that is not the one it needs;
#   2. the render: what scenario.sh changes is there, no published port and no toggles.
# Needs kubectl (kustomize only) and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stub expands later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'ue-core')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0 and not pod.get('hostNetwork')
(c,), (base,) = pod['containers'], get('Deployment', 'ue')['spec']['template']['spec']['containers']
assert c['image'] == base['image'] and c['securityContext'] == base['securityContext'] and 'ports' not in c
assert get('ConfigMap', 'verify-core-ue')['data'] == {'ue.yaml': ''}
assert not any(d['kind'] == 'Service' and d['metadata']['name'] == 'ue-core' for d in docs)
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
# What the stub gives scenario.sh is what the cluster has.
for nf in ('amf', 'pcf'):
    open(f'{sys.argv[1]}/{nf}.yaml', 'w').write(get('ConfigMap', 'nextgcore-configs')['data'][f'{nf}.yaml'])
open(sys.argv[1] + '/ue.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data']['ue.yaml'])
PY

stub_kubectl <<'STUB'
# The state of the core: a file for each thing that is so.
has() { [[ -e "${STUB}/$1" ]]; }
set_() { local f; for f in "$@"; do : >"${STUB}/${f}"; done; }
clear_() { local f; for f in "$@"; do rm -f "${STUB:?}/${f:?}"; done; }
amf() { echo "[2026-12-29T16:21:08.366Z INFO  nextgcore_amfd::ngap_path] $*" >>"${STUB}/amf.log"; }
ue() { echo "2026-12-29T16:21:08.366Z  INFO nr_ue: $*" >>"${STUB}/ue-core.log"; }
gnb() { echo "2026-12-29T16:21:08.366Z  INFO nr_gnb: $*" >>"${STUB}/gnb.log"; }
now() { cat "${STUB}/clock"; }
new_tmsi() { # the next one, into $STUB/tmsi
  local n=$(($(cat "${STUB}/n" 2>/dev/null || echo 0) + 1))
  echo "${n}" >"${STUB}/n"; printf '0x%08x' "$((0xa0000000 + n))" >"${STUB}/tmsi"
}
tmsi() { cat "${STUB}/tmsi"; }
ambr() { # what the gNB has for the UE with a session
  if fault no-ambr; then return; fi
  if has fast && ! { fault ambr-once && has registered-again; }; then gnb 'UE[1]: UE-AMBR in use, bit/s: DL Some(50000000), UL Some(40000000)'
  elif has slow; then gnb 'UE[1]: UE-AMBR in use, bit/s: DL Some(500000000), UL Some(400000000)'
  else gnb 'UE[1]: UE-AMBR in use, bit/s: DL Some(1000000000), UL Some(1000000000)'; fi
}
session() { # DNN
  amf "Calling SMF SM Context Create: smf:7777, PSI=1, SST=1, DNN=$1, redcap=false"
  if ! fault no-session; then set_ address; ambr; fi
}
resync() {
  ue 'Sending Authentication Failure (cause #21)'
  amf 'Calling AUSF authenticate: ausf:7777, SUCI=ue-1, SNN=5G:x, resync=true'
}
register() {
  new_tmsi
  if has barred && ! fault bar-forgotten; then ue "Registration Reject: cause PlmnNotAllowed (#$(fault other-bar && echo 11 || echo 15))"; return; fi
  if has no-slice; then
    if fault unprotected; then ue '#62 without integrity protection: the TA is barred until T3247 expires'; fi
    if fault slow-reject; then ue 'T3510 expired: releasing the NAS signalling connection locally'; fi
    ue "Registration Reject: cause NoNetworkSlicesAvailable (#$(fault other-cause && echo 7 || echo 62))"; return
  fi
  if has sqn-zero; then
    clear_ sqn-zero
    fault no-resync || resync
    if fault resync-twice; then resync; fi
    if fault resync-fails; then return; fi
  fi
  amf 'Npcf_AMPolicyControl_Create OK (polAssoId=1)'
  if fault two-associations; then amf 'Npcf_AMPolicyControl_Create OK (polAssoId=2)'; fi
  amf "[ue-1] Registration Complete (5G-TMSI=$(tmsi))"
  set_ registered; clear_ idle emergency
  if grep -q 'sessions: \[\]' "${STUB}/ue.yaml"; then
    if fault early-ambr; then ambr; fi
  elif grep -q 'apn: null' "${STUB}/ue.yaml" && has flipped && ! fault old-default && ! fault fixed-dnn; then session verify
  else session internet; fi
}
start_ue() {
  : >"${STUB}/ue-core.log"
  clear_ registered idle mute address emergency registered-again
  fault no-plmns || ue 'Equivalent-PLMN list updated: 999-71, 999-72'
  register
}
gone() { # the UE is deregistered
  has emergency || fault association-stays || amf 'Npcf_AMPolicyControl_Delete OK (polAssoId=1)'
  fault subscription-stays || amf '[ue-1] Nudm_SDM_Unsubscribe OK (subscriptionId=1)'
  amf '[ue-1] Nudm_UECM amf-3gpp-access purge OK'
  clear_ registered address idle emergency
}
page() { amf "Paging sent to $(fault no-gnb && echo 0 || echo 1)/1 gNB(s) in the registration area: 5G-S-TMSI=(1, 0, $(tmsi)), attempt 1"; }
request() { amf 'Network-initiated Deregistration Request sent to UE 1'; }
network_ends() {
  if has idle; then
    page
    if has mute; then
      if fault request-anyway; then request; fi
      if fault stays-registered; then return; fi
      amf 'UE 1: not reached for its deregistration, deregistered here'; gone; return
    fi
  fi
  if fault no-request; then gone; return; fi
  request
  if ! has mute; then
    if fault not-accepted; then return; fi
    ue 'Network-initiated de-registration: sending Deregistration Accept'
    amf 'Deregistration Accept from UE 1 (network-initiated procedure done)'
  fi
  gone
}
due() { # T3512 of the idle UE
  has registered && has idle && ! has mute && ! fault no-update && (($(now) >= $(cat "${STUB}/due"))) || return
  echo "$(($(now) + 60))" >"${STUB}/due"
  fault not-verified || amf 'Registration Request from CM-IDLE: UE 1 resumes as 2 (integrity verified, TS 24.501 §4.4.6)'
  fault same-tmsi || new_tmsi
  amf "Registration Accept (update) sent to UE 2 (5G-TMSI=$(tmsi), 0 re-activated PDU session(s))"
  amf "[ue-1] Registration Complete (5G-TMSI=$(fault other-confirmed && echo 0xdeadbeef || tmsi))"
}
connected() { clear_ idle; ambr; }
answer() { printf '%s\n%s' "$2" "$1"; } # STATUS BODY
received() { echo "10 packets transmitted, $1 received"; }
case "$*" in
  "rollout status deployment/"*) ;;
  "rollout restart deployment/amf") : >"${STUB}/amf.log"; clear_ registered address idle first ;;
  "rollout restart deployment/pcf") ;;
  "rollout restart deployment/ue-core") start_ue ;;
  "set env deployment/amf AMF_NAS_CONGESTION_THRESHOLD=1") set_ threshold ;;
  "set env deployment/amf AMF_NAS_CONGESTION_THRESHOLD-") clear_ threshold ;;
  "scale deployment/ue --replicas=1") set_ first; clear_ first-idle ;;
  "scale deployment/ue --replicas=0") clear_ first ;;
  "scale deployment/ue-core --replicas=0") clear_ registered address idle ;;
  "scale deployment/ue-core --replicas=1") if fault no-start; then exit 1; fi; start_ue ;;
  "scale deployment/ue-core --replicas=3")
    if ! has threshold || fault not-congested; then exit; fi
    values="46 62 60 50 52 48"
    if fault one-value; then values="60 60 60 60 60 60"; fi
    if fault out-of-range; then values="46 62 60 50 52 90"; fi
    for s in ${values}; do amf "NAS congestion: rejecting registration from UE 9 with 5GMM #22 and a ${s}s T3346 back-off (TS 24.501 §5.3.9)"; done ;;
  "get pods -l app.kubernetes.io/name=ue-core -o name") ;;
  "logs deploy/amf -c amf") due; cat "${STUB}/amf.log" ;;
  "logs deploy/gnb -c gnb") cat "${STUB}/gnb.log" 2>/dev/null ;;
  "logs deploy/ue-core -c ue") cat "${STUB}/ue-core.log" 2>/dev/null ;;
  "get configmap nextgcore-configs -o jsonpath={.data.amf\\.yaml}") cat "${FILES}/amf.yaml" ;;
  "get configmap nextgcore-configs -o jsonpath={.data.pcf\\.yaml}") cat "${FILES}/pcf.yaml"; if fault two-policies; then echo '  policy:'; fi ;;
  "get configmap nextgsim-configs -o jsonpath={.data.ue\\.yaml}") cat "${FILES}/ue.yaml" ;;
  "patch configmap "*) patched "$@" ;;
  "get pod -l app.kubernetes.io/name=mongodb -o jsonpath="*) echo mongodb-0 ;;
  "exec mongodb-0 -- mongosh "*"db.subscribers.replaceOne"*)
    clear_ no-slice barred flipped wrong-key slow sqn-zero
    [[ "$*" != *'s.slice[0].sst = 2;'* ]] || set_ no-slice
    if fault no-seed; then echo MongoServerError; else echo 'seeded 999700000000101'; fi ;;
  "exec mongodb-0 -- mongosh "*"db.subscribers.updateOne({imsi: '999700000000101'}, "*)
    if fault no-record; then echo 'changed 0'; exit; fi
    echo 'changed 1'
    case "$*" in
      *"'security.sqn': NumberLong(0)"*) set_ sqn-zero ;;
      *"'security.k': '0'.repeat(32)"*) set_ wrong-key ;;
      *"'slice.0.session.0.default_dnn_indicator': false, 'slice.0.session.1.default_dnn_indicator': true"*) set_ flipped ;;
      *"ambr: {uplink: {value: 400, unit: 2}, downlink: {value: 500, unit: 2}}"*) set_ slow; fault ambr-kept || ambr ;;
      *"{subscriber_status: 1, operator_determined_barring: 0}"*) set_ barred; fault bar-later || network_ends ;;
      *"{subscriber_status: 0}"*) fault bar-stays || clear_ barred ;;
      *) echo "unexpected record: $*" >&2; exit 1 ;;
    esac ;;
  "exec deploy/ue-core -c ue -- nr-cli --dump") echo ue-101 ;;
  "exec deploy/ue -c ue -- nr-cli --dump") echo ue-1 ;;
  "exec deploy/ue -c ue -- nr-cli ue-1 --exec status") has first-idle && echo 'cm-state: CM-IDLE' || echo 'cm-state: CM-CONNECTED' ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec status")
    due
    has registered && echo 'rm-state: RM-REGISTERED' || echo 'rm-state: RM-DEREGISTERED'
    has registered && ! has idle && echo 'cm-state: CM-CONNECTED' || echo 'cm-state: CM-IDLE' ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec deregister "*) gone; set_ registered-again ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec enable-5gs") echo 'Enabling 5GS services'; register ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec emergency-register")
    echo 'Initiating emergency registration'; set_ emergency
    if has wrong-key; then
      refuses=no
      if grep -q 'allow_unauthenticated: false' "${STUB}/amf.yaml" && ! fault always-allowed; then refuses=yes; fi
      if [[ "${refuses}" == yes ]] || fault never-allowed; then
        amf 'UE 4: its authentication failed, next: Reject'; ue 'Authentication Reject received'; exit
      fi
      amf 'UE 4: its authentication failed, next: Unauthenticated'
      fault real-algorithms || amf 'UE 4: NULL algorithms (NIA0/NEA0): this emergency session has NO NAS integrity'
    elif fault emergency-policy; then amf 'Npcf_AMPolicyControl_Create OK (polAssoId=3)'; fi
    set_ registered ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec ps-establish --type IPv4 --sst 1 --apn "*)
    dnn="${*: -1}"; dnn="${dnn##* }"
    if has fenced && ! fault not-restricted; then ue 'DL NAS Transport with 5GMM cause #28: payload not forwarded'
    elif [[ "${dnn}" == nowhere ]] && ! fault any-dnn; then ue 'DL NAS Transport with 5GMM cause #91: payload not forwarded'
    elif fault fixed-dnn; then session internet
    else session "${dnn}"; fi ;;
  "exec deploy/ue-core -c ue -- ip -4 -o addr show uesimtun0") has address && echo '5: uesimtun0    inet 10.45.0.3/32 scope global uesimtun0' ;;
  "exec deploy/ue -c ue -- ip -4 -o addr show uesimtun0") has first && echo '5: uesimtun0    inet 10.45.0.2/32 scope global uesimtun0' ;;
  "exec deploy/ue-core -c ue -- ping -c 5 -W 2 -I uesimtun0 10.45.0.1") connected ;;
  "exec deploy/ue-core -c ue -- sh -c ip route add blackhole "*) if fault not-mute; then exit 1; fi; set_ mute ;;
  "exec deploy/upf -c upf -- ping "*" 10.45.0.2")
    if has first-idle && ! fault first-not-paged; then page; clear_ first-idle; received 10; else received 0; fi ;;
  "exec deploy/upf -c upf -- ping "*" 10.45.0.3")
    if ! has address || fault no-answer || { fault create-ends && has created; }; then received 0; exit; fi
    if has idle; then
      if has fenced; then
        if fault paged-anyway; then page; else amf 'UE 1: N1N2MessageTransfer for PDU session 1 refused: the UE is in a non-allowed area (TS 23.502 §4.2.3.3 step 3b)'; fi
        received 0; exit
      fi
      if fault old-identity && has paged; then cat "${STUB}/paged" >"${STUB}/tmsi"; fi
      page; tmsi >"${STUB}/paged"
      if ! fault identity-kept; then new_tmsi; amf "[ue-1] Configuration Update Complete: 5G-GUTI reallocated (5G-TMSI=$(tmsi))"; fi
      connected
    fi
    received 10 ;;
  "exec deploy/gnb -c gnb -- test -x /tmp/nr-cli") ! fault no-cli ;;
  "exec deploy/ue -c ue -- sh -c cat "*) echo nr-cli ;;
  "exec -i deploy/gnb -c gnb -- sh -c "*) cat >/dev/null; ! fault no-cli ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli --dump") echo gnb-1 ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb-1 --exec ue-list") printf 'ues:\n  - ue_id: 4\n    amf_ngap_id: 2\n' ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb-1 --exec ue-release 4")
    if fault stays-connected; then exit; fi
    set_ idle first-idle; echo "$(($(now) + 60))" >"${STUB}/due" ;;
  "exec deploy/pcf -c pcf -- curl "*"/policy-data/ues/imsi-999700000000101/am-data")
    if fault no-policy-data; then answer 500 '{}'; exit; fi
    answer 204 ''
    clear_ fast fenced
    case "$*" in
      *'{"subscCats":["verify-fast"]}'*)
        set_ fast
        amf "UE 1: UE Context Modification Request sent with UE-AMBR (DL, UL) Some((50000000, 40000000)) bps, RFSP index Some($(fault other-rfsp && echo 8 || echo 7)) (TS 38.413 §8.3.4)"
        ambr ;;
      *'{"subscCats":["verify-fenced"]}'*)
        set_ fenced
        fault not-told || amf 'Configuration Update Command sent to UE 1 (5G-GUTI, service area, slice groups), T3555 armed' ;;
      *'{"subscCats":["verify-open"]}'*) if fault still-fenced; then set_ fenced; fi ;;
      *'{"subscCats":[]}'*) ;;
      *) echo "unexpected policy: $*" >&2; exit 1 ;;
    esac ;;
  "exec deploy/pcf -c pcf -- curl "*"/registrations/amf-3gpp-access/dereg-amf")
    if fault not-withdrawn; then answer 403 '{}'; exit; fi
    answer 204 ''; network_ends ;;
  "exec deploy/pcf -c pcf -- curl "*"/registrations/amf-3gpp-access")
    if has registered || fault registration-stays; then answer 200 '{}'; else answer 404 '{}'; fi ;;
  "exec deploy/pcf -c pcf -- curl "*"/namf-comm/v1/ue-contexts/imsi-"*)
    set_ created
    if fault create-404; then answer 404 '{"error": {"cause": "CONTEXT_NOT_FOUND"}}'
    elif fault create-plain; then answer 403 '{"cause": "HANDOVER_FAILURE"}'
    else answer 403 '{"error": {"status": 403, "cause": "HANDOVER_FAILURE"}}'; fi ;;
  "get pods -l app.kubernetes.io/name in (amf,gnb,pcf,smf,udm,udr) -o jsonpath="*)
    printf 'amf=0 gnb=0 pcf=0 smf=%s udm=0 udr=0 ' "$(fault restarted && echo 1 || echo 0)" ;;
  *) echo "unexpected: kubectl $*" | tee -a "${FILES}/unexpected" >&2; exit 1 ;;
esac
STUB

restored() { # DIR: the NFs have their configuration back, and the first UE is on
  cmp -s "${T}/amf.yaml" "$1/stub/amf.yaml" && cmp -s "${T}/pcf.yaml" "$1/stub/pcf.yaml" \
    && [[ -e "$1/stub/first" && ! -e "$1/stub/threshold" ]]
}
passes plmns resync guti paged dnn slice sos policy ambr area barred withdrawn silent create congestion
restored "${T}/good" && ok "the NFs get their configuration back" || nok "the NFs' configuration"
python3 - "${T}" <<'PY' && ok "what the AMF, the PCF and ue-core are given" || nok "what the AMF, the PCF and ue-core are given"
import sys, yaml
load = lambda f: yaml.safe_load(open(sys.argv[1] + '/' + f))
was, amf, refuses = load('amf.yaml'), load('good/scenario/amf-core.yaml'), load('good/scenario/amf-refuses.yaml')
assert refuses['amf'].pop('emergency') == {'allow_unauthenticated': False} and refuses == amf
assert amf['amf']['plmn_support'][0].pop('equivalent_plmns') == [{'mcc': '999', 'mnc': m} for m in ('71', '72')]
assert amf['amf']['time']['t3512']['value'] == 60
amf['amf']['time']['t3512']['value'] = was['amf']['time']['t3512']['value']
assert amf == was
was, pcf = load('pcf.yaml'), load('good/scenario/pcf-core.yaml')
fast, fenced, open_ = pcf['pcf']['policy'].pop('am_categories')
assert pcf == was and fast['ue_ambr'] == {'uplink': '40 Mbps', 'downlink': '50 Mbps'} and fast['rfsp'] == 7
assert fenced['service_area'] == {'restrictionType': 'NOT_ALLOWED_AREAS', 'areas': [{'tacs': ['000001']}]}
assert open_ == {'category': 'verify-open', 'service_area': {}}
was, ue = load('ue.yaml'), load('good/scenario/ue-core.yaml')
assert ue.pop('supi')['value'] == '999700000000101' and was.pop('supi') and ue == was
for case, sessions in (('ambr', []), ('dnn', [{'type': 'Ipv4', 's_nssai': {'sst': 1, 'sd': None}, 'apn': None, 'is_emergency': False}])):
    assert load(f'alone-{case}/scenario/ue-core.yaml')['sessions'] == sessions
PY
cat >"${T}/faults" <<'FAULTS'
no-plmns|plmns|FAIL plmns:
no-resync|resync|1: registered after 0/0
resync-twice|resync|1: registered after 2/2
resync-fails|resync|1: not registered after 1/1
no-update|guti|updates=0 different=1
same-tmsi|guti|updates=2 different=1
other-confirmed|guti|confirmed=no
not-verified|guti|verified=0
identity-kept|paged|paged=yes new=no
old-identity|paged|new=yes used=no
no-gnb|paged|answered answered paged=no
no-gnb|withdrawn|answers: 204 paged=no
no-gnb|congestion|ping=yes paged=no
fixed-dnn|dnn|verify: internet
any-dnn|dnn|nowhere: sent back=no SMF=nowhere
old-default|dnn|new default: internet
other-cause|slice|cause=7
unprotected|slice|cause=62 protected=no
slow-reject|slice|T3510=1
never-allowed|sos|allowed: Reject registered=no
always-allowed|sos|refused: Unauthenticated told=no registered=yes
real-algorithms|sos|null algorithms=no
other-rfsp|policy|changed: sent=no gNB=50000000/40000000
ambr-once|policy|again: associations=1 gNB=1000000000/1000000000
two-associations|policy|again: associations=2
emergency-policy|policy|emergency: registered=yes associations=1
association-stays|policy|associations=0 ended=0
association-stays|silent|policy ended=no
early-ambr|ambr|no session: 1000000000/1000000000
no-ambr|policy|changed: sent=yes gNB=;
no-ambr|ambr|first session: ;
ambr-kept|ambr|changed:
not-told|area|told=no sent back=yes
not-restricted|area|told=yes sent back=no
paged-anyway|area|refused=no pages=1
still-fenced|area|allowed again: ping=no
bar-later|barred|ended=no registered=yes
other-bar|barred|back: cause=11
bar-forgotten|barred|back: cause= registered=yes
bar-stays|barred|lifted: registered=no session=no
no-request|barred|ended=no registered=no
no-request|withdrawn|answers: 204 paged=yes request=no accepted=no
no-request|silent|204 request=no
not-accepted|barred|ended=no registered=yes
not-accepted|withdrawn|request=yes accepted=no
request-anyway|withdrawn|mute: 204 paged=yes request=yes
stays-registered|withdrawn|request=no deregistered=no
not-withdrawn|withdrawn|answers: 403
not-withdrawn|silent|mute: 403
not-mute|withdrawn|ue-core is not idle, or not mute
not-mute|silent|ue-core is not mute
subscription-stays|silent|unsubscribed=no
registration-stays|silent|registration: 200
create-404|create|unknown: 404 CONTEXT_NOT_FOUND
create-plain|create|unknown: 403 none
create-ends|create|registered=yes ping=no
not-congested|congestion|refused: six=no
one-value|congestion|different=no
out-of-range|congestion|from 46 to 62 s=no
first-not-paged|congestion|first UE: ping=no paged=no
stays-connected|guti|ue-core is not idle
stays-connected|paged|ue-core is not idle
stays-connected|ambr|ue-core is not idle
stays-connected|area|ue-core is not idle
stays-connected|withdrawn|ue-core is not idle
stays-connected|congestion|the first UE is not idle
no-answer|paged|not answered not answered
no-answer|area|allowed again: ping=no
no-answer|create|registered=yes ping=no
no-policy-data|policy|the policy data is not stored
no-policy-data|area|the policy data is not stored
no-record|resync|the SQN is not changed
no-record|dnn|the default is not changed
no-record|sos|the key is not changed
no-record|ambr|the UE-AMBR is not changed
no-record|barred|the bar is not set
no-session|plmns|has no session
no-start|slice|ue-core did not start
FAULTS
i=0
while IFS='|' read -r fault case text; do # each in a directory of its own, four at a time
  run "${fault}-${case}" "${case}" "${fault}" </dev/null &
  i=$((i + 1)); ((i % 4)) || wait
done <"${T}/faults"
wait
while IFS='|' read -r fault case text; do
  d="${T}/${fault}-${case}"
  grep -q "^FAIL ${case}: " "${d}/log" && grep -qF -- "${text}" "${d}/log" && restored "${d}" \
    && ok "${fault}: ${case} fails" || { nok "${fault}: ${case} fails, ${text}"; cat "${d}/log"; }
done <"${T}/faults"
stops two-policies 'has not the lines to change'
stops no-cli 'the gNB does not get nr-cli'
stops no-seed 'FAIL plmns: ue-core did not start'
stops restarted 'containers restarted, or are not there: amf=0 gnb=0 pcf=0 smf=1'
[[ ! -e "${T}/unexpected" ]] && ok "no other request" || { nok "other requests"; sort "${T}/unexpected" | uniq -c | head; }
finish
