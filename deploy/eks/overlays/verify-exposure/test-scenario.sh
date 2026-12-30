#!/usr/bin/env bash
# Self-tests of verify-exposure, no cluster (CI runs every overlay's):
#   1. af.pl takes notifications of curl, and af.sh keeps the access token to itself;
#   2. scenario.sh against a stub kubectl that plays the core, the AF and ue-exposure. Its lines
#      are written after the source of nefd, amfd and udmd. The scenario passes, one case can be
#      run alone, and each case fails on every answer that is not the one it needs;
#   3. the render: what scenario.sh changes is there, no published port and no toggles.
# Needs kubectl (kustomize only), perl, curl with HTTP/2 and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stub expands later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" "${here}/../../../.." <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
rows = [l.split() for l in open(sys.argv[2] + '/docker/rust/certs/nf-identities.txt') if l.strip() and l[0] != '#']
ids = {r[0]: r[2] for r in rows}
assert len(set(ids.values())) == len(ids)
for name, replicas in (('nef', 1), ('af', 1), ('ue-exposure', 0), ('gnb-2', 0), ('udr-2', 0)):
    d = get('Deployment', name)
    pod = d['spec']['template']['spec']
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == replicas, name
    assert not any(pod.get(k) for k in ('hostNetwork', 'hostPID', 'nodeSelector', 'nodeName')), name
    assert all('hostPort' not in p for c in pod['containers'] for p in c.get('ports', [])), name
    paths = [v['hostPath']['path'] for v in pod['volumes'] if 'hostPath' in v]
    assert paths == (['/dev/net/tun'] if name == 'ue-exposure' else []), name
    for v in pod['volumes']: # each certificate is one that nf-tls-secrets.sh can issue
        assert 'secret' not in v or v['secret']['secretName'].removeprefix('nf-tls-') in ids, name
for name, row in (('nef', 'nef'), ('udr-2', 'udr-2')):
    env = {e['name']: e.get('value') for e in get('Deployment', name)['spec']['template']['spec']['containers'][0]['env']}
    assert ids[row] in env.values() and env['NEXTGCORE_NRF_TLS_CLIENT_CERT'].endswith(f'/{row}.crt')
ours = {d['metadata']['name']: d['spec'] for d in docs if d['kind'] == 'Service' and d['metadata']['name'] in ('nef', 'af', 'gnb-2')}
assert len(ours) == 3 and all(s.get('type', 'ClusterIP') == 'ClusterIP' for s in ours.values())
nef = {k: yaml.safe_load(v)['nef'] for k, v in get('ConfigMap', 'verify-exposure-nef')['data'].items()}
assert nef == {'nef.yaml': {}, 'consent.yaml': {'user_consent': {'required': True}},
               'oauth2.yaml': {'sbi': {'oauth2': {'require': True}}}}
gnb = yaml.safe_load(get('ConfigMap', 'gnb-2-config')['data']['gnb-2.yaml'])
assert gnb['tac'] == 2 and gnb['nci'] == 0x20
udr = yaml.safe_load(get('ConfigMap', 'verify-exposure-udr-2')['data']['udr.yaml'])
assert udr['udr']['served_subscribers']['any_ue'] is True
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
text = open(sys.argv[2] + '/deploy/eks/overlays/verify-exposure/scenario.sh').read()
assert f"AF={ids['probe-af']} " in text
(af,) = get('Deployment', 'af')['spec']['template']['spec']['containers']
env = {e['name']: e['value'] for e in af['env']}
assert env == {'NEXTGCORE_NRF_TLS_SERVER_NAME': 'nrf', 'PROBE_AF_ID': ids['probe-af'], 'SBI_RT_AF_ID': ids['sbi-rt-af']}
open(sys.argv[1] + '/af.env', 'w').writelines(f'export {k}={v}\n' for k, v in env.items())
env = open(sys.argv[2] + '/deploy/eks/profiles/demo/profile.env').read()
assert 'nef:nextgcore-nefd' in env.split('  verify-exposure)')[1].split(';;')[0]
# What the stub gives scenario.sh is what the cluster has.
for nf in ('amf', 'udr'):
    open(f'{sys.argv[1]}/{nf}.yaml', 'w').write(get('ConfigMap', 'nextgcore-configs')['data'][f'{nf}.yaml'])
open(sys.argv[1] + '/ue.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data']['ue.yaml'])
PY

# --- the AF ------------------------------------------------------------------------------------
perl "${here}/af.pl" 0 >"${T}/af.log" 2>&1 &
af=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q listens "${T}/af.log" && break; sleep 0.5; done
url="http://127.0.0.1:$(sed -nE 's/^the AF listens on ([0-9]+)$/\1/p' "${T}/af.log")/any"
python3 -c 'import json; print(json.dumps({"long": "x" * 200000}))' >"${T}/long.json"
status="$(curl -s --http2-prior-knowledge --max-time 10 -w '%{http_code} ' -d '{"a": 1}' "${url}" \
  --next -s --http2-prior-knowledge --max-time 10 -w '%{http_code} ' -d "@${T}/long.json" "${url}" \
  --next -s --http2-prior-knowledge --max-time 10 -w '%{http_code}' "${url}")"
kill "${af}"; wait "${af}" 2>/dev/null
[[ "${status}" == "204 204 204" ]] && python3 - "${T}/af.log" <<'PY' && ok "af.pl logs each notification" || { nok "af.pl: ${status}"; cut -c1-200 "${T}/af.log"; }
import json, sys
got = [json.loads(l[4:]) for l in open(sys.argv[1]) if l.startswith('got ')]
assert got == [{'a': 1}, {'long': 'x' * 200000}, None]
PY
mkdir "${T}/pod"
cat >"${T}/pod/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${AF_DIR}/calls"
case "$*" in *oauth2/token*) printf '{"access_token":"abc.def-_","token_type":"Bearer"}' ;; esac
STUB
chmod +x "${T}/pod/curl"
in_pod() { (source "${T}/af.env"; PATH="${T}/pod:${PATH}" AF_DIR="${T}/pod" sh "${here}/af.sh" "$@"); }
[[ "$(in_pod token probe-af)" == token && "$(cat "${T}/pod/probe-af.header")" == "Authorization: Bearer abc.def-_" ]] \
  && [[ -z "$(find "${T}/pod/probe-af.header" -perm +077 2>/dev/null || find "${T}/pod/probe-af.header" -perm /077)" ]] \
  && in_pod ask probe-af POST /x '{"b": 2}' && ! grep -q 'abc.def' "${T}/pod/calls" \
  && grep -qF -- '-X POST -H Content-Type: application/json -H @'"${T}"'/pod/probe-af.header -d {"b": 2} http://nef:7777/x' "${T}/pod/calls" \
  && ok "af.sh keeps the token to itself" || { nok "af.sh"; cat "${T}/pod/calls"; }
in_pod token sbi-rt-af >/dev/null
[[ "$(sed -nE 's/.*--cacert ([^ ]+) --cert ([^ ]+) --key ([^ ]+) .*nfInstanceId=([^ ]+) .* (http[^ ]+)$/\1 \2 \3 \4 \5/p' "${T}/pod/calls")" == "$(
  source "${T}/af.env"; c=/etc/nextgcore/certs
  for row in "probe-af ${PROBE_AF_ID}" "sbi-rt-af ${SBI_RT_AF_ID}"; do
    af="${row% *}"; echo "${c}/${af}/ca.crt ${c}/${af}/${af}.crt ${c}/${af}/${af}.key ${row#* } https://nrf:7777/oauth2/token"
  done)" ]] && ok "each AF has its own certificate and ID" || { nok "each AF has its own certificate and ID"; cat "${T}/pod/calls"; }

# --- the scenario ------------------------------------------------------------------------------
stub_kubectl <<'STUB'
has() { [[ -e "${STUB}/$1" ]]; }
set_() { local f; for f in "$@"; do : >"${STUB}/${f}"; done; }
clear_() { local f; for f in "$@"; do rm -f "${STUB:?}/${f:?}"; done; }
log() { local nf="$1"; shift; echo "[2026-12-29T16:21:08.366Z INFO  nextgcore_${nf}d] $*" >>"${STUB}/${nf}.log"; }
got() { echo "got $*" >>"${STUB}/af.log"; }
config() { cat "${STUB}/config" 2>/dev/null || echo nef; }
reply() { printf '%s\n%s\n%s' "${3:-}" "${2:-}" "$1"; } # STATUS [LOCATION BODY]
problem() { reply "$1" '' "{\"status\":$1,\"detail\":\"$2\",\"cause\":\"$3\"}"; } # STATUS DETAIL CAUSE
report() { got "{\"subscription\":\"/s/1\",\"monitoringEventReports\":[$1]}"; }
subscribed() { log udm "EE Subscribe: ue-0a0b0c0d"; }
unsubscribed() { log udm "EE Unsubscribe: ue-0a0b0c0d, subscriptionId=$1"; }
deliver_loss() {
  log amf 'Event notification delivered: sub=1, status=204'
  report '{"monitoringType":"LOSS_OF_CONNECTIVITY","lossOfConnectReason":6,"msisdn":"821000000111"}'
}
left() { # ue-exposure has deregistered
  clear_ registered
  has loss || return
  if fault other-reason; then report '{"monitoringType":"LOSS_OF_CONNECTIVITY","lossOfConnectReason":7}'; return; fi
  if fault no-loss; then return; fi
  if has off; then
    fault not-tried || log amf 'Event notification delivery failed (sub=1): notify POST to http://10.0.0.9:7777/... failed: connection'
    set_ pending
  else deliver_loss; if fault loss-twice; then deliver_loss; fi; fi
}
location() {
  if fault no-report; then return; fi
  if fault short-tac; then report '{"locationInfo":{"plmnId":"99970","trackingAreaId":"999700001"}}'; return; fi
  if fault with-cell; then report '{"locationInfo":{"trackingAreaId":"99970000001","cellId":"99970000000010"}}'; return; fi
  report '{"monitoringType":"LOCATION_REPORTING","locationInfo":{"plmnId":"99970","trackingAreaId":"99970000001"}}'
}
moved() { # SUPI TAC CELL
  got "{\"notifId\":\"verify\",\"eventNotifs\":[{\"event\":\"UE_MOBILITY\",\"ueMobilityInfos\":[{\"supi\":\"imsi-$1\",\"ueTrajs\":[{\"location\":{\"nrLocation\":{\"tai\":{\"tac\":\"$2\"},\"ncgi\":{\"nrCellId\":\"$3\"},\"ignoreNcgi\":true}}}]}]}]}"
}
revoke() {
  fault not-ended || unsubscribed 3
  if fault not-told; then return; fi
  got '{"subscriptionId":"3","consentsRevoked":[{"ucPurpose":"EDGEAPP_UE_LOCATION","msisdn":"821000000111"}]}'
  if fault told-twice; then got '{"subscriptionId":"3","consentsRevoked":[{"ucPurpose":"EDGEAPP_UE_LOCATION","msisdn":"821000000111"}]}'; fi
  if fault still-reports; then location; fi
}
lost_data() { # the UDR starts with nothing
  clear_ map-udr-821000000111 map-udr-821000000112 status
  if fault no-restoration; then return; fi
  fault one-mapping || set_ map-udr-821000000112
  set_ map-udr-821000000111 status
  if fault no-status; then clear_ status; fi
  if fault names-msisdn; then log nef 'the mapping of msisdn-821000000111 is stored'; fi
  if fault too-early; then subscribed; fi
  log udm 'AMF Registration (amf-3gpp-access): ue-0a0b0c0d'
  subscribed
}
provision() { # BODY
  local m="${1##*msisdn-}" at=udr; m="${m%%\"*}"
  [[ "$(config)" == oauth2 ]] || { problem 403 'requires a verified AF identity' ''; return; }
  if has no-udr; then
    if fault leaks-udr; then problem 503 'connect http://10.0.0.7:7777 failed' ''; return; fi
    fault not-logged || log nef 'UE ID mapping authorisation: UDM answered 504'
    problem 503 'the network function in charge cannot be reached' ''; return
  fi
  if has udr-2 && grep -q 'group_id: verify-1' "${STUB}/udr.yaml" && ! fault at-first; then at=udr-2; fi
  set_ "map-${at}-${m}"
  if fault at-both; then set_ "map-udr-${m}"; fi
  reply 201 "/3gpp-ueid/v1/x/pp/m-${m}" "$1"
}
t8() { # BODY
  if [[ "$1" == *LOSS_OF_CONNECTIVITY* ]]; then
    subscribed; set_ loss
    fault no-leg || log udm 'EE subscription 7 (["LOSS_OF_CONNECTIVITY"]) forwarded to AMF a: http://amf/namf-evts/v1/subscriptions/1'
    reply 201 /3gpp-monitoring-event/v1/x/subscriptions/7 '{}'; return
  fi
  if has no-udm; then
    if fault as-unknown; then problem 404 'msisdn could not be resolved to a subscriber of this network' UE_NOT_FOUND; return; fi
    if fault leaks-udm; then problem 503 'no --udm-uri' ''; return; fi
    log nef 'UDM id-translation-result for a GPSI failed: connection'
    problem 503 'the network function in charge cannot be reached' ''; return
  fi
  if [[ "$(config)" == consent ]]; then
    if [[ "$1" != *'"supportedFeatures":"4000000","revocationNotifUri":'* ]] && ! fault any-feature; then
      problem 403 'User consent is required' CONSENT_REVOCATION_NOT_SUPPORTED; return
    fi
    if ! has consent && ! fault no-question; then problem 403 'The user has not agreed to this' USER_CONSENT_NOT_GRANTED; return; fi
  fi
  location
  reply 201 /3gpp-monitoring-event/v1/x/subscriptions/3 '{}'
}
ask() { # ROW METHOD PATH [BODY]
  case "$2 $3" in
    "POST /3gpp-monitoring-event/v1/6b1d7e3c-0000-4000-8000-0000000480af/subscriptions") t8 "$4" ;;
    "GET /3gpp-monitoring-event/"*/7) if fault own-gone; then reply 404; else reply 200 '' '{}'; fi ;;
    "DELETE /3gpp-monitoring-event/"*/3) if fault own-ended; then reply 404; else reply 204; fi ;;
    "DELETE /3gpp-monitoring-event/"*/7) clear_ loss; reply 204 ;;
    "POST /nnef-eventexposure/v1/subscriptions")
      if [[ "$4" == *UE_COMM* ]]; then
        if fault half-made; then subscribed; fi
        if fault any-event; then reply 201 /x/9 '{}'
        else reply 400 '' "{\"status\":400,\"invalidParams\":[{\"param\":\"$(fault other-entry && echo eventsSubs || echo /eventsSubs/1/event)\"}]}"; fi
      else subscribed; subscribed; reply 201 /nnef-eventexposure/v1/subscriptions/5 "$4"; fi ;;
    "GET /nnef-eventexposure/v1/subscriptions/5")
      if [[ "$1" == probe-af ]] || fault for-anyone; then reply 200 '' '{}'; else reply 404 '' '{}'; fi ;;
    "PUT /nnef-eventexposure/v1/subscriptions/5")
      if [[ "$1" != probe-af ]] && ! fault put-by-other; then reply 404; return; fi
      [[ "$4" == *'"event":"UE_REACHABILITY"'*'["imsi-999700000000111"]'* ]] || exit 1
      if fault put-refused; then reply 400; return; fi
      subscribed; fault one-kept || unsubscribed 1; unsubscribed 2; reply 200 '' '{}' ;;
    "DELETE /nnef-eventexposure/v1/subscriptions/5")
      if [[ "$1" != probe-af ]] && ! fault deleted-by-other; then reply 404; return; fi
      fault last-kept || unsubscribed 4; reply 204 ;;
    "POST /3gpp-ueid/"*/pp) provision "$4" ;;
    "GET /3gpp-ueid/"*/pp/m-821000000113) if fault not-read; then reply 503; else reply 200 '' '{}'; fi ;;
    "DELETE /3gpp-ueid/"*/pp/m-821000000113) reply 204 ;;
    "POST /nnef-ueid/v1/get-ueid-mapping")
      m="${4##*msisdn-}"; m="${m%%\"*}"
      if has "map-udr-${m}"; then reply 200 '' "{\"appLayerId\":\"verify-${m}\"}"; else reply 204; fi ;;
    *) echo "unexpected request: $*" | tee -a "${FILES}/unexpected" >&2; exit 1 ;;
  esac
}
mappings() { if has "map-$1-$2"; then echo '[{}]'; else echo '[]'; fi; }
all="$*"
case "$*" in
  "rollout status deployment/"*) if [[ "$3" == deployment/af ]] && fault no-af; then exit 1; fi
    if [[ "$3" == deployment/nef ]] && ! has started; then set_ started; log nef 'NextGCore NEF ready (instance: x)'; fi ;;
  "rollout restart deployment/amf") : >"${STUB}/amf.log" ;;
  "rollout restart deployment/udr") if has empty; then clear_ empty; lost_data; fi ;;
  "scale deployment/ue-exposure --replicas=0" | "scale deployment/gnb-2 --replicas=0") ;;
  "scale deployment/ue-exposure --replicas=1") fault no-start || set_ registered ;;
  "scale deployment/gnb-2 --replicas=1") set_ gnb-2 ;;
  "scale deployment/udr-2 --replicas=0") clear_ udr-2 ;;
  "scale deployment/udr-2 --replicas=1") set_ udr-2 ;;
  "scale deployment/udm --replicas=0") set_ no-udm ;;
  "scale deployment/udm --replicas=1") clear_ no-udm ;;
  "scale deployment/udr --replicas=0") set_ no-udr ;;
  "scale deployment/udr --replicas=1") clear_ no-udr ;;
  "get pods -l app.kubernetes.io/name=udm -o name") if fault udm-stays; then echo pod/udm; fi ;;
  "get pods -l app.kubernetes.io/name="*" -o name") ;;
  "logs deploy/af -c af" | "logs deploy/amf -c amf" | "logs deploy/nef -c nef" | "logs deploy/udm -c udm")
    cat "${STUB}/$4.log" 2>/dev/null ;;
  "get configmap nextgcore-configs -o jsonpath={.data.amf\\.yaml}") cat "${FILES}/amf.yaml"; if fault two-areas; then echo '      tac: 1'; fi ;;
  "get configmap nextgcore-configs -o jsonpath={.data.udr\\.yaml}") cat "${FILES}/udr.yaml" ;;
  "get configmap nextgsim-configs -o jsonpath={.data.ue\\.yaml}") cat "${FILES}/ue.yaml" ;;
  "patch configmap "*) patched "$@" ;;
  "get pod -l app.kubernetes.io/name=mongodb -o jsonpath="*) echo mongodb-0 ;;
  "exec mongodb-0 -- mongosh "*"db.subscribers.replaceOne"*)
    [[ "$*" != *'delete s.user_consent;'* ]] || clear_ consent
    imsi="${all#*s.imsi = \'}"; imsi="${imsi%%\'*}"
    if fault no-seed; then echo MongoServerError; else echo "seeded ${imsi}"; fi ;;
  "exec mongodb-0 -- mongosh "*"db.subscribers.updateOne({imsi: '999700000000111'}, "*)
    if fault no-record; then echo 'changed 0'; exit; fi
    echo 'changed 1'
    if [[ "$*" == *"'user_consent.EDGEAPP_UE_LOCATION': 'CONSENT_GIVEN'"* ]]; then set_ consent; else clear_ consent; revoke; fi ;;
  "exec deploy/nef -c nef -- sh -c touch /tmp/off; "*)
    set_ off
    if fault stays-on; then clear_ off; exit; fi
    echo 'the NEF has ended' >>"${STUB}/nef.log" ;;
  "exec deploy/nef -c nef -- sh -c "*"rm -f /tmp/off")
    [[ "$*" != *"echo "* ]] || { c="${all#*echo }"; echo "${c%% *}" >"${STUB}/config"; }
    if fault "no-$(config)"; then exit; fi
    clear_ off
    log nef 'NextGCore NEF ready (instance: x)'
    if fault crashes; then echo 'the NEF has ended' >>"${STUB}/nef.log"; fi
    if has pending; then
      clear_ pending
      if fault given-up; then exit; fi
      deliver_loss; if fault late-twice; then deliver_loss; fi
    fi ;;
  "exec deploy/af -c af -- sh /af/af.sh token probe-af" | \
  "exec deploy/af -c af -- sh /af/af.sh token sbi-rt-af")
    if fault no-token || { fault no-other-token && [[ "$*" == *sbi-rt-af* ]]; }; then echo 'no token'; else echo token; fi ;;
  "exec deploy/af -c af -- sh /af/af.sh ask "*) shift 8; ask "$@" ;;
  "exec deploy/udr -c udr -- curl "*"/nudr-dr/v2/application-data/ueid-mappings?gpsis=msisdn-"*) mappings udr "${all##*msisdn-}" ;;
  "exec deploy/udr-2 -c udr-2 -- curl "*"/nudr-dr/v2/application-data/ueid-mappings?gpsis=msisdn-"*) mappings udr-2 "${all##*msisdn-}" ;;
  "exec deploy/udr -c udr -- curl "*"/subscription-data/imsi-999700000000111/authentication-data/authentication-status")
    if has status; then printf 200; else printf 404; fi ;;
  "exec deploy/udr -c udr -- sh -c rm -f /var/lib/nextgcore/udr-state.json*") set_ empty ;;
  "exec deploy/ue-exposure -c ue -- nr-cli --dump") echo ue-111 ;;
  "exec deploy/ue-exposure -c ue -- nr-cli ue-111 --exec status")
    has registered && echo 'rm-state: RM-REGISTERED' || echo 'rm-state: RM-DEREGISTERED'
    has idle && echo 'cm-state: CM-IDLE' || echo 'cm-state: CM-CONNECTED' ;;
  "exec deploy/ue-exposure -c ue -- nr-cli ue-111 --exec deregister disable-5g") if fault stays; then exit; fi; left ;;
  "exec deploy/ue-exposure -c ue -- sh -c ip route add blackhole "*)
    if fault not-muted || ! has gnb-2; then exit 1; fi
    if fault not-moved; then exit; fi
    if fault other-ue; then moved 999700000000001 000002 000000000; exit; fi
    moved 999700000000001 000001 000000000
    if fault cell-shown; then moved 999700000000111 000002 000000020; else moved 999700000000111 000002 000000000; fi ;;
  "exec deploy/gnb -c gnb -- test -x /tmp/nr-cli") ! fault no-cli ;;
  "exec deploy/ue -c ue -- sh -c cat "*) echo nr-cli ;;
  "exec -i deploy/gnb -c gnb -- sh -c "*) cat >/dev/null; ! fault no-cli ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli --dump") echo gnb-1 ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb-1 --exec ue-list") printf 'ues:\n  - ue_id: 4\n    amf_ngap_id: 2\n' ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb-1 --exec ue-release 4") fault stays-connected || set_ idle ;;
  "get pods -l app.kubernetes.io/name in (af,amf,gnb,nef,smf,udm,udr) -o jsonpath="*)
    printf 'af=0 amf=0 gnb=0 nef=0 smf=0 udm=0 udr=%s ' "$(fault restarted && echo 1 || echo 0)" ;;
  *) echo "unexpected: kubectl $*" | tee -a "${FILES}/unexpected" >&2; exit 1 ;;
esac
STUB

restored() { # DIR: the NFs have their configuration back, and no UDM or UDR is off
  cmp -s "${T}/amf.yaml" "$1/stub/amf.yaml" && [[ ! -e "$1/stub/no-udm" && ! -e "$1/stub/no-udr" && ! -e "$1/stub/udr-2" ]] \
    && { [[ ! -e "$1/stub/udr.yaml" ]] || cmp -s "${T}/udr.yaml" "$1/stub/udr.yaml"; }
}
passes location events consent refused late loss groups
restored "${T}/good" && ok "the NFs get their configuration back" || nok "the NFs' configuration"
python3 - "${T}" <<'PY' && ok "what the AMF, the UDR and ue-exposure are given" || nok "what the AMF, the UDR and ue-exposure are given"
import sys, yaml
load = lambda f: yaml.safe_load(open(sys.argv[1] + '/' + f))
was, amf = load('amf.yaml'), load('good/scenario/amf-two-areas.yaml')
assert [t['tac'] for t in amf['amf']['tai']] == [1, 2] and amf['amf']['tai'][0]['plmn_id'] == amf['amf']['tai'][1]['plmn_id']
amf['amf']['tai'].pop()
assert amf == was
was, udr = load('udr.yaml'), load('good/scenario/udr-1.yaml')
assert udr['udr'].pop('served_subscribers') == {'group_id': 'verify-1',
    'supi_ranges': [{'pattern': '^imsi-99970[0-9]+$'}], 'gpsi_ranges': [{'pattern': '^msisdn-[2-9][0-9]+$'}]}
assert udr == was
was, ue = load('ue.yaml'), load('good/scenario/ue-exposure.yaml')
assert ue.pop('supi')['value'] == '999700000000111' and ue.pop('gnb_search_list') == ['gnb', 'gnb-2']
assert was.pop('supi') and was.pop('gnb_search_list') and ue == was
PY
! grep -rq Bearer "${T}/good" && ok "no token in the captures" || nok "a token in the captures"

cat >"${T}/faults" <<'FAULTS'
no-report|location|201 area=none
short-tac|location|area=999700001 cell=False
with-cell|location|cell=True
any-event|events|not served: 201 none
half-made|events|not served: 400 /eventsSubs/1/event made=1
other-entry|events|not served: 400 eventsSubs made=0
for-anyone|events|own=200 other=200/404/404
put-by-other|events|own=200 other=404/200/404
deleted-by-other|events|own=200 other=404/404/204
stays-connected|events|ue-exposure is not idle
not-muted|events|ue-exposure cannot move
not-moved|events|moved: [];
other-ue|events|moved: [('imsi-999700000000001'
cell-shown|events|'000000020', True)]
put-refused|events|PUT: 400 made=0 ended=0
one-kept|events|PUT: 200 made=1 ended=1
last-kept|events|DELETE: 204 ended=2
no-other-token|events|the other AF has no token
any-feature|consent|cannot be told: 403 USER_CONSENT_NOT_GRANTED
no-question|consent|not asked: 201 none
no-report|consent|running: 201 report=no
not-told|consent|told=[] reports=0 ended=yes
told-twice|consent|told=[('EDGEAPP_UE_LOCATION', '821000000111'), (
not-ended|consent|reports=0 ended=no
still-reports|consent|reports=1
own-ended|consent|DELETE=404
no-record|consent|the record is not changed
no-consent|consent|the NEF did not start with consent.yaml
as-unknown|refused|no UDM: 404 discreet=True logged=no
leaks-udm|refused|no UDM: 503 discreet=False
leaks-udr|refused|no UDR: 503 discreet=False
not-logged|refused|no UDR: 503 discreet=True logged=no
udm-stays|refused|the UDM is still there
no-leg|late|the AMF has no subscription
stays-on|late|the NEF is not off
stays|late|ue-exposure is still registered
not-tried|late|failed=no delivered=1
given-up|late|failed=yes delivered=0 reasons=
late-twice|late|delivered=2 reasons=6 6
no-loss|late|failed=no delivered=0
no-restoration|loss|restored: mappings=00 204 none 204 none event= authentication=404
one-mapping|loss|restored: mappings=10
too-early|loss|event=before
no-status|loss|authentication=404
names-msisdn|loss|logged=1
own-gone|loss|own=404
loss-twice|loss|lost: reasons=6 6
other-reason|loss|lost: reasons=7
no-loss|loss|lost: reasons=
stays|loss|ue-exposure is still registered
no-oauth2|loss|the NEF did not start with oauth2.yaml
at-first|groups|udr=1 udr-2=0
at-both|groups|udr=1 udr-2=1
not-read|groups|201 read=503
no-token|location|the AF has no token
no-start|location|ue-exposure has not registered
no-seed|refused|no subscriber
no-seed|groups|no subscriber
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
stops two-areas 'has not the lines to change'
stops no-cli 'the gNB does not get nr-cli'
stops no-af 'the AF or the NEF did not start'
stops crashes 'and was stopped'
stops restarted 'containers restarted, or are not there: af=0 amf=0 gnb=0 nef=0 smf=0 udm=0 udr=1'
[[ ! -e "${T}/unexpected" ]] && ok "no other request" || { nok "other requests"; sort "${T}/unexpected" | uniq -c | head; }
finish
