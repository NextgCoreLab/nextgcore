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
for name, replicas in (('nef', 1), ('af', 1), ('ees', 1), ('ue-exposure', 0), ('gnb-2', 0), ('udr-2', 0)):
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
smf = {e['name']: e.get('value') for e in get('Deployment', 'smf')['spec']['template']['spec']['containers'][0]['env']}
assert smf['SMF_UDM'] == '1' # or it knows no framed routes
(smf,) = get('Deployment', 'smf')['spec']['template']['spec']['containers']
assert smf['command'] == ['sh', '-c'] and len(smf['args']) == 1
open(sys.argv[1] + '/smf.sh', 'w').write(smf['args'][0])
udm = get('Deployment', 'udm')['spec']['template']['spec']['containers'][0]['env']
udm = next(e['value'] for e in udm if e['name'] == 'NEXTGCORE_UDM_INSTANCE_ID')
assert f'UDM_ID={udm} ' in open(sys.argv[2] + '/deploy/eks/overlays/verify-exposure/cases-udm-lost.sh').read()
ours = {d['metadata']['name']: d['spec'] for d in docs if d['kind'] == 'Service' and d['metadata']['name'] in ('nef', 'af', 'gnb-2')}
assert len(ours) == 3 and all(s.get('type', 'ClusterIP') == 'ClusterIP' for s in ours.values())
nef = {k: yaml.safe_load(v)['nef'] for k, v in get('ConfigMap', 'verify-exposure-nef')['data'].items()}
assert nef == {'nef.yaml': {}, 'consent.yaml': {'user_consent': {'required': True}},
               'oauth2.yaml': {'sbi': {'oauth2': {'require': True}}},
               'qos.yaml': {'af_qos': [{'af': ids['probe-af'], 'scs_as_ids': ['verify'],
                                        'qos_references': {'verify': {'pcf_reference': '7'}}}]}}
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
udm = get('Deployment', 'udm')['spec']
assert udm['strategy'] == {'type': 'Recreate'} # one writer of the state file
pod, (c,) = udm['template']['spec'], udm['template']['spec']['containers']
assert c['args'][-2:] == ['--state-file', '/var/lib/nextgcore/udm-state.json'] and {'name': 'state', 'mountPath': '/var/lib/nextgcore'} in c['volumeMounts']
assert {'name': 'state', 'persistentVolumeClaim': {'claimName': get('PersistentVolumeClaim', 'verify-exposure-udm')['metadata']['name']}} in pod['volumes']
ees = get('Deployment', 'ees')['spec']['template']['spec']
assert ees['initContainers'][0]['command'] == ['sh', '/ees/ees.sh', 'keys', '/keys']
assert [v['name'] for v in ees['volumes'] if 'emptyDir' in v] == ['keys']
config = yaml.safe_load(get('ConfigMap', 'verify-exposure-ees-config')['data']['ees.yaml'])['ees']
assert config['ue_location'] == {'nef_uri': 'http://nef:7777'}
text = open(sys.argv[2] + '/deploy/eks/overlays/verify-exposure/ees.sh').read()
assert '"iss":"%s"' % config['eec_tokens']['issuers'][0]['issuer'] in text and '"aud":"%s"' % config['eec_tokens']['audience'] in text
env = open(sys.argv[2] + '/deploy/eks/profiles/demo/profile.env').read()
assert all(nf in env.split('  verify-exposure)')[1].split(';;')[0] for nf in ('nef:nextgcore-nefd', 'ees:nextgcore-eesd'))
# What the stub gives scenario.sh is what the cluster has.
for nf in ('amf', 'udr'):
    open(f'{sys.argv[1]}/{nf}.yaml', 'w').write(get('ConfigMap', 'nextgcore-configs')['data'][f'{nf}.yaml'])
open(sys.argv[1] + '/ue.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data']['ue.yaml'])
PY

# --- the SMF in its shell ------------------------------------------------------------------------
mkdir "${T}/smf"
cat >"${T}/smf/nf-binary" <<'STUB'
#!/usr/bin/env bash
echo "the SMF starts: $*"
trap 'echo "the SMF is stopped"; exit' TERM
while :; do /bin/sleep 0.1; done
STUB
chmod +x "${T}/smf/nf-binary"
sed "s|/tmp/nf.pid|${T}/smf/pid|" "${T}/smf.sh" >"${T}/smf/run.sh"
PATH="${T}/smf:${PATH}" sh "${T}/smf/run.sh" >"${T}/smf/log" 2>/dev/null &
smf=$!
smf_lines() { for _ in {1..100}; do [[ "$(grep -c "$1" "${T}/smf/log")" == "$2" ]] && return; sleep 0.1; done; return 1; } # TEXT N
smf_lines starts 1 && kill -9 "$(cat "${T}/smf/pid")" && smf_lines starts 2 && kill "${smf}" && smf_lines stopped 1
wait "${smf}"
[[ "$(xargs <"${T}/smf/log")" == "the SMF starts: -c /etc/nextgcore/smf.yaml the SMF has ended the SMF starts: -c /etc/nextgcore/smf.yaml the SMF is stopped" ]] \
  && ok "the SMF starts again when it is killed, and ends with its pod" || { nok "the SMF in its shell"; cat "${T}/smf/log"; }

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

# --- the EES -----------------------------------------------------------------------------------
mkdir "${T}/keys" "${T}/ees"
cat >"${T}/ees/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${TMPDIR}/calls"
STUB
chmod +x "${T}/ees/curl"
in_ees() { PATH="${T}/ees:${PATH}" KEYS="${T}/keys" TMPDIR="${T}/ees" sh "${here}/ees.sh" "$@"; }
in_ees keys "${T}/keys" && in_ees ask eec POST /x '{"b": 2}' && in_ees ask eas DELETE /y && ! in_ees ask other GET /z \
  && ! grep -q 'eyJ' "${T}/ees/calls" && [[ "$(wc -l <"${T}/ees/calls" | tr -d ' ')" == 2 ]] \
  && python3 - "${T}" <<'PY' && ok "ees.sh signs a token for each caller, and keeps it to itself" || nok "ees.sh"
import base64, json, subprocess, sys
T = sys.argv[1]
raw = lambda part: base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))
number = lambda b: b'\x02' + bytes([len(b) + (b[0] > 127)]) + b'\0' * (b[0] > 127) + b
for who, key, service in (('eec', 'ecs', 'eees-easdiscovery'), ('eas', 'nrf', 'eees-easregistration')):
    signed, _, signature = open(f'{T}/ees/{who}.header').read().removeprefix('Authorization: Bearer ').rpartition('.')
    assert service in json.loads(raw(signed.split('.')[1]))['scope'].split() and len(raw(signature)) == 64
    der = b''.join(number(n.lstrip(b'\0')) for n in (raw(signature)[:32], raw(signature)[32:]))
    (jwk,) = json.load(open(f'{T}/keys/{key}.jwks'))['keys']
    spki = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200') + b'\4' + raw(jwk['x']) + raw(jwk['y'])
    for name, data in (('pub', spki), ('sig', b'\x30' + bytes([len(der)]) + der), ('text', signed.encode())):
        open(f'{T}/ees/{name}', 'wb').write(data)
    subprocess.run(['openssl', 'dgst', '-sha256', '-verify', f'{T}/ees/pub', '-keyform', 'DER', '-signature',
                    f'{T}/ees/sig', f'{T}/ees/text'], check=True, capture_output=True)
PY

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
  has leg || return
  if fault other-reason; then report '{"monitoringType":"LOSS_OF_CONNECTIVITY","lossOfConnectReason":7}'; return; fi
  if fault no-loss; then return; fi
  if has off; then
    fault not-tried || log amf 'Event notification delivery failed (sub=1): notify POST to http://10.0.0.9:7777/... failed: connection'
    set_ pending
  else deliver_loss; if fault loss-twice; then deliver_loss; fi; fi
}
leg() { # the UDM asks the AMF for the loss of connectivity
  set_ leg
  fault no-leg || log udm 'EE subscription 7 (["LOSS_OF_CONNECTIVITY"]) forwarded to AMF a: http://amf/namf-evts/v1/subscriptions/1'
}
lost_state() { # the UDM has no state file any more: its consumers subscribe again
  log udm 'This UDM started without a state: its consumers are told'
  fault amf-forgets || set_ amf-again
  fault smf-forgets || set_ smf-again
  if fault nef-forgets; then set_ forgotten; return; fi
  if has loss; then subscribed; fi
  if has leg && ! fault nef-there-forgets; then leg; fi
}
changed_ambr() { # what the AMF and the SMF do, if the UDM tells them
  if has amf-again; then
    log amf 'UE 2: Nudm_SDM data change notification applied, and queued for the UE and the NG-RAN'
    if fault amf-told-twice; then log amf 'UE 2: Nudm_SDM data change notification applied'; fi
  fi
  if has smf-again; then
    echo '[2026-12-29T16:21:08.366Z INFO  nextgsim_ue::app::task] PDU session 1: network set Session-AMBR DL 500 (unit 6) / UL 500 (unit 6)' >>"${STUB}/ue.log"
  fi
}
restoration() { # NF WHAT: its metrics
  printf '# TYPE %s_udm_restoration_waiting_%s gauge\n%s_udm_restoration_waiting_%s 0\n' "$1" "$2" "$1" "$2"
  printf '%s_udm_restoration_%s_total{result="%s"} %s\n' "$1" "$2" restored "$(has "$1-again" && echo 5 || echo 3)" "$1" "$2" given_up 0
}
second_ue() { # the SMF gives the address of the first session to the UE 999700000000112
  set_ second
  if fault two-bindings; then return; fi # as a PCF that keeps the policy of the first one
  log pcf "SM Policy 1 ended: its SMF gave the address of the UE to the session of SM Policy 2$(fault names-ue && echo ' of imsi-999700000000112')"
  if has af-session && ! fault af-not-told; then got '{"transaction":"/x/6","eventReports":[{"event":"SESSION_TERMINATION"}]}'; fi
}
new_udm() { # another pod, with the state file
  : >"${STUB}/udm.log"
  if has stateless && ! fault keeps-state; then clear_ stateless; lost_state; return; fi
  if fault ee-lost; then set_ forgotten; fi
  log udm "UDM state restored: 1 SDM subscriptions, $(has loss && ! has forgotten && echo 1 || echo 0) EE subscriptions, 1 UDR legs"
  if fault asked-again && has leg; then leg; fi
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
    subscribed; set_ loss; clear_ forgotten
    if has registered; then leg; fi
    reply 201 /3gpp-monitoring-event/v1/x/subscriptions/7 '{}'; return
  fi
  if has no-udm; then
    if fault as-unknown; then problem 404 'msisdn could not be resolved to a subscriber of this network' UE_NOT_FOUND; return; fi
    if fault leaks-udm; then problem 503 'no --udm-uri' ''; return; fi
    log nef 'UDM id-translation-result for a GPSI failed: connection'
    problem 503 'the network function in charge cannot be reached' ''; return
  fi
  if [[ "$(config)" == consent ]]; then
    local features=0
    if [[ "$1" =~ \"supportedFeatures\":\"([0-9A-Fa-f]+)\" ]]; then features=$((16#${BASH_REMATCH[1]})); fi
    if [[ "$1" != *'"revocationNotifUri":'* ]] || ! ((features & 0x4000000)) && ! fault any-feature; then
      problem 403 'User consent is required' CONSENT_REVOCATION_NOT_SUPPORTED; return
    fi
    if ! ((features & 0x20004)) && ! fault any-feature; then problem 400 'the event needs its feature' EVENT_FEATURE_MISMATCH; return; fi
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
    "DELETE /3gpp-monitoring-event/"*/7)
      if has leg && ! has forgotten && ! fault leg-stays; then log udm 'Namf_EventExposure_Unsubscribe http://amf/namf-evts/v1/subscriptions/1: status=204'; fi
      clear_ loss leg; reply 204 ;;
    "POST /nnef-eventexposure/v1/subscriptions")
      if [[ "$4" == *UE_COMM* ]]; then
        if fault half-made; then subscribed; fi
        if fault any-event; then reply 201 /x/9 '{}'
        else reply 400 '' "{\"status\":400,\"invalidParams\":[{\"param\":\"$(fault other-entry && echo eventsSubs || echo /eventsSubs/1/event)\"}]}"; fi
      else subscribed; subscribed; reply 201 /nnef-eventexposure/v1/subscriptions/5 "$4"; fi ;;
    "POST /3gpp-as-session-with-qos/v1/verify/subscriptions") qos "$4" ;;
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
    "DELETE /3gpp-as-session-with-qos/v1/verify/subscriptions/6") reply 204 ;;
    "DELETE /3gpp-as-session-with-qos/v1/verify/subscriptions/none") reply 404 ;;
    "POST /nnef-ueid/v1/get-ueid-mapping")
      m="${4##*msisdn-}"; m="${m%%\"*}"
      if has "map-udr-${m}"; then reply 200 '' "{\"appLayerId\":\"verify-${m}\"}"; else reply 204; fi ;;
    *) echo "unexpected request: $*" | tee -a "${FILES}/unexpected" >&2; exit 1 ;;
  esac
}
told_eas() { # FQDN [gone]
  if fault not-told-eas; then return; fi
  got "{\"subId\":\"8\",\"eventType\":\"EAS_AVAILABILITY_CHANGE\",\"discoveredEas\":[{\"eas\":{\"easId\":\"verify-eas\",\"endPt\":{\"fqdn\":\"$1\"}${2:+,\"statusVal\":\"DISABLED\"}}}]}"
}
ees() { # WHO METHOD PATH [BODY]
  local eas
  case "$1 $2 $3" in
    "eec POST /eees-eecregistration/v1/registrations") reply 201 /eees-eecregistration/v1/registrations/1 '{}' ;;
    "eec POST /eees-easdiscovery/v1/subscriptions") if fault not-subscribed; then reply 401; else reply 201 /eees-easdiscovery/v1/subscriptions/8 '{}'; fi ;;
    "eec DELETE /eees-easdiscovery/v1/subscriptions/8") reply 204 ;;
    "eec DELETE /eees-easdiscovery/v1/subscriptions/none") reply 404 ;;
    "eas POST /eees-easregistration/v1/registrations")
      eas="${4#*\"fqdn\":\"}"; eas="${eas%%\"*}"
      if has off && fault waits-for-nef; then reply 000; return; fi
      if has off; then if fault any-place; then told_eas "${eas}"; fi
      elif [[ "$4" == *'"tac":"000001"'* ]] || fault any-area; then told_eas "${eas}"; fi
      reply 201 "/eees-easregistration/v1/registrations/${eas}" "$4" ;;
    "eas PATCH /eees-easregistration/v1/registrations/first")
      [[ "$4" == *'"fqdn":"first"'*'"tac":"000002"'* ]] || exit 1
      fault not-moved-away || told_eas first gone
      reply 200 '' '{}' ;;
    "eas DELETE /eees-easregistration/v1/registrations/third") fault third-kept || told_eas third gone; reply 204 ;;
    "eas DELETE /eees-easregistration/v1/registrations/"*) reply 204 ;;
    *) echo "unexpected request: $*" | tee -a "${FILES}/unexpected" >&2; exit 1 ;;
  esac
}
qos() { # BODY: of an AF session with QoS
  local host="${1#*\"ueIpv4Addr\":\"}"; host="${host%%\"*}"
  [[ "$(config)" == qos && "$1" == *'"qosReference":"verify"'*"\"permit out 17 from 10.45.0.1 7480 to ${host}\""* ]] || exit 1
  if [[ "${host}" == 10.45.0.7 ]]; then
    set_ af-session
    if has second && fault two-bindings; then problem 500 'no PDU session' PDU_SESSION_NOT_AVAILABLE; return; fi
  elif [[ "${host}" != "$(cat "${STUB}/net").9" ]] || fault not-bound; then problem 500 'no PDU session' PDU_SESSION_NOT_AVAILABLE; return; fi
  if ! fault no-resources; then got '{"transaction":"/x/6","eventReports":[{"event":"SUCCESSFUL_RESOURCES_ALLOCATION"}]}'; fi
  set_ qos
  reply 201 /3gpp-as-session-with-qos/v1/x/subscriptions/6 '{}'
}
routes() { # the subscriber has another network behind the UE
  if fault route-stays; then return; fi
  echo "[2026-12-29T16:21:08.366Z INFO  nextgsim_ue::nas::sm::orchestrator] PDU Session Release Command: PSI=1, cause $(fault other-cause && echo 'RegularDeactivation (#36)' || echo 'ReactivationRequested (#39)')" >>"${STUB}/ue.log"
  if has qos && ! fault not-ended-qos; then got '{"transaction":"/x/6","eventReports":[{"event":"SESSION_TERMINATION"}]}'; fi
  clear_ host
  if fault not-back; then echo none >"${STUB}/net"; else echo "$1" >"${STUB}/net"; fi
}
mappings() { if has "map-$1-$2"; then echo '[{}]'; else echo '[]'; fi; }
all="$*"
case "$*" in
  "rollout status deployment/"*) if [[ "$3" == deployment/af ]] && fault no-af; then exit 1; fi
    if [[ "$3" == deployment/nef ]] && ! has started; then set_ started; log nef 'NextGCore NEF ready (instance: x)'; fi ;;
  "rollout restart deployment/amf") : >"${STUB}/amf.log" ;;
  "rollout restart deployment/udr") if has empty; then clear_ empty; lost_data; fi ;;
  "scale deployment/ue-exposure --replicas=0" | "scale deployment/gnb-2 --replicas=0") ;;
  "rollout restart deployment/udm") new_udm ;;
  "scale deployment/ue-exposure --replicas=1")
    clear_ registered
    if fault no-start || has no-udm || has no-udr; then exit; fi
    set_ registered; clear_ second
    if has static && has smf-killed && grep -q 999700000000112 "${STUB}/ue.yaml"; then second_ue; fi
    if has loss && ! has leg && ! has forgotten && ! fault not-asked; then leg; fi ;;
  "scale deployment/ue --replicas=0") ;;
  "scale deployment/ue --replicas=1") fault no-base-ue || clear_ ue-lost ;;
  "exec deploy/ue -c ue -- ip -4 -o addr show uesimtun0") if ! has ue-lost; then echo '3: uesimtun0 inet 10.45.0.2/32 scope global uesimtun0'; fi ;;
  "exec deploy/smf -c smf -- sh -c kill -9 "*)
    set_ smf-killed ue-lost
    echo 'the SMF has ended' >>"${STUB}/smf.log"
    if fault smf-stays-off; then exit; fi
    if fault smf-crashes; then echo 'the SMF has ended' >>"${STUB}/smf.log"; fi
    log smf 'NextGCore SMF ready'
    fault no-upf || log smf 'PFCP association established with 10.0.0.8:8805 (UP features=None)' ;;
  "exec deploy/udm -c udm -- sh -c rm -f /var/lib/nextgcore/udm-state.json*") set_ stateless ;;
  "exec deploy/amf -c amf -- curl "*" http://127.0.0.1:9090/metrics") restoration amf ues ;;
  "exec deploy/smf -c smf -- curl "*" http://127.0.0.1:9090/metrics") restoration smf sessions ;;
  "exec deploy/nrf -c nrf -- curl "*" https://nrf:7777/nnrf-nfm/v1/nf-instances/6b1d7e3c-0000-4000-8000-000000000d10")
    if fault no-recovery-time; then echo '{"nfType":"UDM"}'; else echo '{"nfType":"UDM","recoveryTime":"2026-12-29T16:21:08Z"}'; fi ;;
  "scale deployment/gnb-2 --replicas=1") set_ gnb-2 ;;
  "scale deployment/udr-2 --replicas=0") clear_ udr-2 ;;
  "scale deployment/udr-2 --replicas=1") set_ udr-2 ;;
  "scale deployment/udm --replicas=0") set_ no-udm ;;
  "scale deployment/udm --replicas=1") clear_ no-udm ;;
  "scale deployment/udr --replicas=0") set_ no-udr ;;
  "scale deployment/udr --replicas=1") clear_ no-udr ;;
  "get pods -l app.kubernetes.io/name=udm -o name") if fault udm-stays; then echo pod/udm; fi ;;
  "get pods -l app.kubernetes.io/name="*" -o name") ;;
  "logs deploy/af -c af" | "logs deploy/amf -c amf" | "logs deploy/nef -c nef" | "logs deploy/udm -c udm" | "logs deploy/pcf -c pcf" | "logs deploy/smf -c smf")
    cat "${STUB}/$4.log" 2>/dev/null ;;
  "get configmap nextgcore-configs -o jsonpath={.data.amf\\.yaml}") cat "${FILES}/amf.yaml"; if fault two-areas; then echo '      tac: 1'; fi ;;
  "get configmap nextgcore-configs -o jsonpath={.data.udr\\.yaml}") cat "${FILES}/udr.yaml" ;;
  "get configmap nextgsim-configs -o jsonpath={.data.ue\\.yaml}") cat "${FILES}/ue.yaml" ;;
  "patch configmap "*) patched "$@" ;;
  "get pod -l app.kubernetes.io/name=mongodb -o jsonpath="*) echo mongodb-0 ;;
  "exec mongodb-0 -- mongosh "*"db.subscribers.replaceOne"*)
    [[ "$*" != *'delete s.user_consent;'* ]] || clear_ consent
    imsi="${all#*s.imsi = \'}"; imsi="${imsi%%\'*}"
    clear_ net host qos ue.log static
    [[ "$*" != *"s.slice[0].session[0].ue = {ipv4: '10.45.0.7'};"* ]] || set_ static
    [[ "$*" != *"s.slice[0].session[0].ipv4_framed_routes = ['203.0.113.0/24'];"* ]] || echo 203.0.113 >"${STUB}/net"
    if fault no-seed; then echo MongoServerError; else echo "seeded ${imsi}"; fi ;;
  "exec mongodb-0 -- mongosh "*"db.subscribers.updateOne({imsi: '999700000000111'}, "*)
    if fault no-record; then echo 'changed 0'; exit; fi
    echo 'changed 1'
    if [[ "$*" == *"{\$set: {ambr: "*"'slice.0.session.0.ambr': "* ]]; then changed_ambr; exit; fi
    if [[ "$*" == *"{\$set: {'slice.0.session.0.ipv4_framed_routes': ['198.51.100.0/24']}}"* ]]; then routes 198.51.100; exit; fi
    if [[ "$*" == *"'user_consent.EDGEAPP_UE_LOCATION': 'CONSENT_GIVEN'"* ]]; then set_ consent; else clear_ consent; revoke; fi ;;
  "exec deploy/nef -c nef -- sh -c touch /tmp/off; "*)
    if has off; then exit 1; fi # the process of the file is not there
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
  "exec deploy/ees -c ees -- sh /ees/ees.sh ask "*) shift 8; ees "$@" ;;
  "exec deploy/nef -c nef -- curl "*" http://127.0.0.1:9090/metrics")
    fault not-counted || printf 'nef_udr_restoration_mappings_total{result="%s"} %s\n' restored "$(fault no-restoration && echo 0 || echo 2)" given_up 0 ;;
  "exec deploy/udr -c udr -- curl "*"/nudr-dr/v2/application-data/ueid-mappings?gpsis=msisdn-"*) mappings udr "${all##*msisdn-}" ;;
  "exec deploy/udr-2 -c udr-2 -- curl "*"/nudr-dr/v2/application-data/ueid-mappings?gpsis=msisdn-"*) mappings udr-2 "${all##*msisdn-}" ;;
  "exec deploy/udr -c udr -- curl "*"/subscription-data/imsi-999700000000111/authentication-data/authentication-status")
    if has status; then printf 200; else printf 404; fi ;;
  "exec deploy/udr -c udr -- sh -c rm -f /var/lib/nextgcore/udr-state.json*") set_ empty ;;
  "exec deploy/bsf -c bsf -- curl "*"/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.0.7")
    if has second && fault two-bindings; then echo '{"status":400,"cause":"MULTIPLE_BINDING_INFO_FOUND"}'
    elif has second; then echo '{"supi":"imsi-999700000000112"}'
    elif ! has smf-killed || ! fault not-kept; then echo '{"supi":"imsi-999700000000111"}'; fi ;;
  "exec deploy/bsf -c bsf -- curl "*"/nbsf-management/v1/pcfBindings?ipv4Addr="*)
    net="${all##*=}"; net="${net%.9}"
    if [[ "$(cat "${STUB}/net")" != "${net}" ]] && ! fault both-bound; then exit; fi
    printf '{"supi":"imsi-%s"%s}' "$(fault other-session && echo 999700000000001 || echo 999700000000111)" \
      "$(fault no-list || echo ",\"ipv4FrameRouteList\":[\"${net}.0/24\"]")" ;;
  "exec deploy/ue-exposure -c ue -- ip -4 -o addr show uesimtun0") if fault no-session; then exit; fi
    echo "3: uesimtun0 inet 10.45.0.$(has second && fault other-address && echo 8 || echo 7)/32 scope global uesimtun0" ;;
  "exec deploy/ue-exposure -c ue -- sh -c ip addr replace "*"/32 dev lo && ip route replace 10.45.0.1/32 dev uesimtun0")
    if fault no-host; then exit 1; fi; net="${all#*replace }"; echo "${net%%/*}" >"${STUB}/host" ;;
  "exec deploy/upf -c upf -- ping -c 5 -W 2 "*)
    if [[ "${all##* }" == "$(cat "${STUB}/host")" ]] && ! fault no-downlink; then echo '5 packets transmitted, 5 received, 0% packet loss'
    else echo '5 packets transmitted, 0 received, 100% packet loss'; exit 1; fi ;;
  "exec deploy/ue-exposure -c ue -- ping -c 5 -W 2 -I "*" 10.45.0.1")
    if [[ "$*" == *"-I $(cat "${STUB}/host") "* ]] && ! fault spoofed; then echo '5 packets transmitted, 4 received, 20% packet loss'
    else echo '5 packets transmitted, 0 received, 100% packet loss'; exit 1; fi ;;
  "logs deploy/ue-exposure -c ue") cat "${STUB}/ue.log" 2>/dev/null ;;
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
  "get pods -l app.kubernetes.io/name in ("*") -o jsonpath="*) # of the pods that are there
    list="${all#*(}"; list="${list%%)*}"
    for nf in ${list//,/ }; do
      if has "no-${nf}"; then continue; fi
      printf '%s=%s ' "${nf}" "$(fault restarted && [[ "${nf}" == udr ]] && echo 1 || echo 0)"
    done
    printf 'e2e-tools=0 ' ;; # beside the UPF on OpenShift
  *) echo "unexpected: kubectl $*" | tee -a "${FILES}/unexpected" >&2; exit 1 ;;
esac
STUB

restored() { # DIR: the NFs have their configuration back, and no UDM or UDR is off
  cmp -s "${T}/amf.yaml" "$1/stub/amf.yaml" && [[ ! -e "$1/stub/no-udm" && ! -e "$1/stub/no-udr" && ! -e "$1/stub/udr-2" && ! -e "$1/stub/ue-lost" ]] \
    && { [[ ! -e "$1/stub/udr.yaml" ]] || cmp -s "${T}/udr.yaml" "$1/stub/udr.yaml"; }
}
passes location events consent refused late loss groups framed nearby udm-restart udm-lost address-again
restored "${T}/good" && ok "the NFs get their configuration back" || nok "the NFs' configuration"
# `refused` ends with the UDM off, and `late` with the NEF off.
run left-off all 'udm-stays stays'
[[ "$(sed -nE 's/^(PASS|FAIL) ([a-z0-9-]+): .*/\1 \2/p' "${T}/left-off/log" | xargs)" == "$(xargs <<'RESULTS'
PASS location PASS events PASS consent FAIL refused FAIL late FAIL loss PASS groups PASS framed PASS nearby
FAIL udm-restart FAIL udm-lost PASS address-again
RESULTS
)" ]] && grep -q '^FAIL late: .*ue-exposure is still registered' "${T}/left-off/log" && restored "${T}/left-off" \
  && ok "an NF that a case leaves off is there for the next one" || { nok "an NF that a case leaves off"; cat "${T}/left-off/log"; }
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
# The last case is address-again, with its second subscriber.
assert ue.pop('supi')['value'] == '999700000000112' and ue.pop('gnb_search_list') == ['gnb', 'gnb-2']
assert was.pop('supi') and was.pop('gnb_search_list') and ue == was
PY
! grep -rq Bearer "${T}/good" && ok "no token in the captures" || nok "a token in the captures"

# LINE of an NF that the stub writes: it is in the source.
src="${here}/../../../../src"
while IFS='|' read -r nf line; do
  tr -d '\n' <<<"$(cat "${src}/bins/nextgcore-${nf}/src/"*.rs)" | sed -E 's/\\ +//g' | grep -qF -- "${line}" && ok "${nf}: ${line}" || nok "${nf}: ${line}"
done <<'LINES'
udmd|This UDM started without a state: its consumers are told
udmd|["recoveryTime"]
amfd|: Nudm_SDM data change notification applied
amfd|"amf_udm_restoration_waiting_ues"
amfd|"amf_udm_restoration_ues_total"
smfd|"smf_udm_restoration_waiting_sessions"
smfd|"smf_udm_restoration_sessions_total"
smfd|NextGCore SMF ready
smfd|PFCP association established with
pcfd| ended: its SMF gave the address of the UE to the session of SM Policy 
bsfd|MULTIPLE_BINDING_INFO_FOUND
LINES
after_fault() { restored "$1"; }
fails_alone <<'FAULTS'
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
no-restoration|loss|restored: mappings=00 204 none 204 none counted=0 event= authentication=404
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
not-counted|loss|counted= event=after
no-qos|framed|the NEF did not start with qos.yaml
no-list|framed|binding=none
other-session|framed|binding=imsi-999700000000001 203.0.113.0/24
no-session|framed|203.0.113.0/24 no host; AF: 201
no-host|framed|203.0.113.0/24 no host; AF: 201
no-downlink|framed|to the host=no from it=yes; AF
spoofed|framed|to the host=yes from it=no; AF
not-bound|framed|AF: 500 told= released=0
no-resources|framed|AF: 201 told= released=0
no-record|framed|the record is not changed
route-stays|framed|changed: released=0 told=SUCCESSFUL_RESOURCES_ALLOCATION old=imsi-
other-cause|framed|changed: released=0 told=SUCCESSFUL_RESOURCES_ALLOCATION SESSION_TERMINATION old=none
not-ended-qos|framed|changed: released=1 told=SUCCESSFUL_RESOURCES_ALLOCATION old=none
both-bound|framed|SESSION_TERMINATION old=imsi-
not-back|framed|old=none binding=none
not-subscribed|nearby|EEC: 201 401
not-told-eas|nearby|EAS: 201 201 200 told=;
any-area|nearby|told=first second -first;
not-moved-away|nearby|EAS: 201 201 200 told=first;
any-place|nearby|told=first -first third -third
third-kept|nearby|no NEF: 201 204 told=first -first
waits-for-nef|nearby|no NEF: 000
stays-on|nearby|the NEF is not off
ee-lost|udm-restart|first: 201 restored=no reasons=6 again=0 DELETE=204 ended=0; second: 201 restored=no asked=no reasons= DELETE=204 ended=0
asked-again|udm-restart|restored=yes reasons=6 again=1
leg-stays|udm-restart|DELETE=204 ended=0
not-asked|udm-restart|restored=yes asked=no reasons=
loss-twice|udm-restart|reasons=6 6
no-leg|udm-restart|the AMF has no subscription
stays|udm-restart|ue-exposure is still registered
keeps-state|udm-lost|the UDM has not started without its state
no-recovery-time|udm-lost|recoveryTime=False amf=yes
amf-forgets|udm-lost|recoveryTime=True amf=no smf=yes nef=yes; changed: amf=0 ue=1
smf-forgets|udm-lost|recoveryTime=True amf=yes smf=no nef=yes; changed: amf=1 ue=0
nef-there-forgets|udm-lost|amf=yes smf=yes nef=no
nef-forgets|udm-lost|smf=yes nef=no; changed: amf=1 ue=1 reasons=6 DELETE=204 ended=0; off: 201 nef=no asked=no reasons= DELETE=204 ended=0
amf-told-twice|udm-lost|changed: amf=2 ue=1
loss-twice|udm-lost|reasons=6 6
leg-stays|udm-lost|DELETE=204 ended=0
no-leg|udm-lost|the AMF has no subscription
no-session|udm-lost|ue-exposure has no session
stays|udm-lost|ue-exposure is still registered
no-record|udm-lost|the record is not changed
two-bindings|address-again|same=yes MULTIPLE_BINDING_INFO_FOUND told= ended=0 named=0 AF=500 told=
not-kept|address-again|SMF killed: none
af-not-told|address-again|second: same=yes imsi-999700000000112 told= ended=1
names-ue|address-again|ended=1 named=1
other-address|address-again|second: same=no
no-session|address-again|ue-exposure has no session
no-resources|address-again|AF=201 told=; SMF killed
no-token|location|the AF has no token
no-start|location|ue-exposure has not registered
no-seed|refused|no subscriber
no-seed|groups|no subscriber
FAULTS
stops_all <<'STOPS'
smf-crashes|the SMF has ended 2 times, and was stopped 1 times
two-areas|has not the lines to change
no-cli|the gNB does not get nr-cli
no-af|the AF, the EES or the NEF did not start
crashes|and was stopped
restarted|containers restarted, or are not there: af=0 amf=0 bsf=0 ees=0 gnb=0 nef=0 pcf=0 smf=0 udm=0 udr=1 upf=0
STOPS
[[ ! -e "${T}/unexpected" ]] && ok "no other request" || { nok "other requests"; sort "${T}/unexpected" | uniq -c | head; }
finish
