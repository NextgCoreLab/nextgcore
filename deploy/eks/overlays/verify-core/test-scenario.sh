#!/usr/bin/env bash
# Self-tests of verify-core, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl that plays the core and ue-core. Its lines are written
#      after the source of amfd, smfd, pcfd, nssfd, nrfd, udmd, udrd, ausfd, nr-ue and nr-gnb. The scenario
#      passes, one case can be run alone, and each case fails on every answer that is not the one it needs;
#   2. n2.py: the messages of the AMF, as its encoder writes them;
#   3. the render: what scenario.sh changes is there, no published port and no toggles.
# Needs kubectl (kustomize only) and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stub expands later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" "${here}" <<'PY' && ok "the render" || nok "the render"
import glob, re, sys, yaml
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
for nf in ('amf', 'nssf', 'pcf', 'udm'):
    open(f'{sys.argv[1]}/{nf}.yaml', 'w').write(get('ConfigMap', 'nextgcore-configs')['data'][f'{nf}.yaml'])
env = {e['name']: e.get('value') for e in get('Deployment', 'udr')['spec']['template']['spec']['containers'][0]['env']}
assert env['NEXTGCORE_UDR_STATE_FILE'].startswith('/var/lib/nextgcore/')
env = {e['name']: e.get('value') for e in get('Deployment', 'udm')['spec']['template']['spec']['containers'][0]['env']}
assert env['RUST_LOG'] == 'info' # what udm_is sets it back to
env = {e['name']: e.get('value') for e in get('Deployment', 'smf')['spec']['template']['spec']['containers'][0]['env']}
assert env['SMF_UDM'] == '1' # else no session is registered at the UDM
for name in ('ue.yaml', 'gnb.yaml'):
    open(sys.argv[1] + '/' + name, 'w').write(get('ConfigMap', 'nextgsim-configs')['data'][name])
# The SMFs of the network slice instances and the second NRF.
files, ids, nets = get('ConfigMap', 'verify-core-slices')['data'], set(), set()
only = lambda nf: next(iter(get('Deployment', nf)['spec']['template']['spec']['containers']))
envs = lambda nf: {e['name']: e.get('value') for e in only(nf)['env']}
for nf, base, nrf, lists in (('smf-nsi-1', 'smf', 'nrf', ['nsi-1']), ('smf-nsi-2', 'smf', 'nrf', ['Slice A, 1']),
                             ('smf-nsi-3', 'smf', 'nrf-2', ['nsi-3']), ('nrf-2', 'nrf', None, None)):
    d = get('Deployment', nf)
    pod, c = d['spec']['template']['spec'], only(nf)
    assert d['spec']['replicas'] == 0 and not pod.get('hostNetwork') and c['name'] == nf and c['image'] == only(base)['image'], nf
    assert not any('hostPath' in v for v in pod['volumes']) and {'secret': f'nf-tls-{nf}'} in [
        {'secret': v['secret']['secretName']} for v in pod['volumes'] if 'secret' in v], nf
    ids.add(envs(nf).get('NEXTGCORE_SMF_INSTANCE_ID') or envs(nf)['NEXTGCORE_NRF_INSTANCE_ID'])
    if base == 'smf':
        conf = yaml.safe_load(files[f'{nf}.yaml'])['smf']
        assert conf['nsi_list'] == lists and conf['sbi']['client']['nrf'][0]['uri'].startswith(f'https://{nrf}.'), nf
        assert envs(nf)['NEXTGCORE_NRF_TLS_SERVER_NAME'] == nrf, nf
        assert envs(nf)['SMF_PFCP_NODE_ID'] in envs('upf')['UPF_PFCP_ALLOWED_PEERS'].split(','), nf
        assert get('Service', nf)['spec']['clusterIP'] == 'None', nf
        nets.add(conf['session'][0]['subnet'])
    # A setting that the base gets later on is missed here.
    assert not set(envs(base)) - set(envs(nf)) - {'RUST_BACKTRACE'}, (nf, set(envs(base)) - set(envs(nf)))
assert len(ids) == 4 and len(nets) == 3
# The IDs in a cluster: the one of the SMF is the profile's (lib/smf_instance_id.py).
(smf_id,) = re.findall(r'^PROFILE_SMF_INSTANCE_ID="([0-9a-f-]+)"$', open(sys.argv[2] + '/../../profiles/demo/profile.env').read(), re.M)
deployed = {d['metadata']['name']: [e['value'] for e in c.get('env', []) if re.fullmatch('NEXTGCORE_[A-Z]+_INSTANCE_ID', e['name'])]
            for d in docs if d['kind'] == 'Deployment' for c in d['spec']['template']['spec']['containers']}
deployed = {nf: smf_id if nf == 'smf' else found[0] for nf, found in deployed.items() if found}
open(sys.argv[1] + '/ids', 'w').write(''.join(f'{i} {nf}\n' for nf, i in deployed.items()))
for name in glob.glob(sys.argv[2] + '/scenario.sh') + glob.glob(sys.argv[2] + '/cases-*.sh'):
    for i in re.findall('6b1d7e3c-[0-9a-f$-]+', open(name).read()):
        assert i in deployed.values(), f'{name}: {i} is the ID of no NF'
# A filter would hide lines that the cases read.
assert {e['name']: e.get('value') for e in only('ue-core')['env']}['RUST_LOG'] == 'info'
assert envs('upf')['UPF_PFCP_ALLOWED_PEERS'].split(',')[0].startswith('smf-pfcp.')
PY

[[ "$(python3 - "${T}" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d]
(c,) = next(d for d in docs if d['kind'] == 'Deployment' and d['metadata']['name'] == 'gnb')['spec']['template']['spec']['containers']
print(c['name'], c.get('securityContext'))
PY
)" == "gnb {'capabilities': {'add': ['NET_RAW']}}" ]] && ok "the gNB can capture N2" || nok "the gNB can capture N2"

reads() { # HEX LINE...: of a message to the gNB
  local hex="$1" want got; shift
  want="$(printf '%s\n' "$@")"
  got="$(python3 "${here}/n2.py" <<<"in 10.0.0.1:38412 10.0.0.2:38412 dscp=0 ngap=initiating/$((16#${hex:2:2})) hex=${hex}")"
  [[ "${got}" == "${want}" ]] && ok "n2.py: ${want//$'\n'/, }" || { nok "n2.py: ${want}"; echo "${got}"; }
}
# Octets of the AMF's own encoder, with a key of zeros.
reads 000e0051000006000a00020001005500020002001c00070099f907020040000000020001007700091c000e000700038000005e00200000000000000000000000000000000000000000000000000000000000000000 'context ambr=none rfsp=none sessions=no list=none'
reads 000e00808b000009000a00020001005500020002001c00070099f907020040000000020001007700091c000e000700038000005e002000000000000000000000000000000000000000000000000000000000000000000024400b4099f9071099f91799f927001f4002000600264021207e0042010177000bf299f907020040000000011502010127078099f907000001 \
  'context ambr=none rfsp=7 sessions=no plmns=999-71,999-72 forbidden=none area=none' 'accept area=not:000001'
reads 000e00808900000a000a00020001005500020002006e000a0c02faf0803002625a00001c00070099f90702004000470009000001002003010203000000020001007700091c000e000700038000005e00200000000000000000000000000000000000000000000000000000000000000000002440134899f9071099f91799f9270299f90700000001001f40020006 \
  'context ambr=50000000/40000000 rfsp=7 sessions=yes plmns=999-71,999-72 forbidden=none area=not:000001'
reads 001d002a000004000a00020001005500020002004a0009000001002003010203006e400a0c3b9aca00303b9aca00 'sessions ambr=1000000000/1000000000'
reads 001d001c000003000a00020001005500020002004a0009000002002003010203 'sessions ambr=none'
reads 00044038000004000a000200010055000200020026000e0d7e0054d127078099f907000001002440134899f9071099f91799f9270299f90700000001 \
  'downlink plmns=999-71,999-72 forbidden=none area=not:000001' 'command area=not:000001'
reads 0004402d000004000a000200010055000200020026000b0a7e0054d127046099f9070024400b4099f9071099f91799f927 \
  'downlink plmns=999-71,999-72 forbidden=none area=none' 'command area=all'
reads 00044040000004000a000200010055000200020026000e0d7e0201020304057e004701580f0024401b1899f9070099f90700010000010000020499f90710000003000004 \
  'downlink plmns=none forbidden=000001,000002 area=only:000003,000004' 'end cause=15'
reads 00044037000004000a0002000100550002000200260005047e00440f0024401b7099f9070099f9171099f907400099f917400099f9070000000001 \
  'downlink plmns=999-71 forbidden=000001 area=none' 'reject cause=15'
reads 00044018000003000a0002000100550002000200260005047e005c00 ''
reads 00280023000004000a00020001005500020002001f40020006006e400a0c02faf0803002625a00 'modify ambr=50000000/40000000 rfsp=7'
reads 00044038000004000a000200010055000200020026000e0d7e0054d127078099f907000001002440134899f9071099f91799f9270299 'unreadable procedure=4 IndexError'
[[ "$(python3 "${here}/n2.py" <<<'in 10.0.0.1:38412 10.0.0.2:38412 octets=256 dscp=0 unread=120')" == 'unread octets=120 of 256' ]] \
  && ok "n2.py: unread" || nok "n2.py: unread"
[[ -s "${here}/../verify-ran/wire.pl" ]] && grep -q 'ngap=%s/%d hex=%s' "${here}/../verify-ran/wire.pl" \
  && ok "the line of wire.pl" || nok "the line of wire.pl"

stub_kubectl <<'STUB'
# The state of the core: a file for each thing that is so.
has() { [[ -e "${STUB}/$1" ]]; }
set_() { local f; for f in "$@"; do : >"${STUB}/${f}"; done; }
clear_() { local f; for f in "$@"; do rm -f "${STUB:?}/${f:?}"; done; }
amf() { echo "[2026-12-29T16:21:08.366Z INFO  nextgcore_amfd::ngap_path] $*" >>"${STUB}/amf.log"; }
ue() { echo "2026-12-29T16:21:08.366Z  INFO nr_ue: $*" >>"${STUB}/ue-core.log"; }
udm() { echo "[2026-12-29T16:21:08.366Z INFO  nextgcore_udmd::app] $*" >>"${STUB}/udm.log"; }
smf() { # of the base: nothing, when the session is at another one
  [[ "$(cat "${STUB}/smf" 2>/dev/null || echo smf)" == smf ]] || return 0
  echo "[2026-12-29T16:21:08.366Z INFO  nextgcore_smfd] $*" >>"${STUB}/smf.log"
}
fenced() { has fenced || has fenced-by-policy; } # by the subscription, or by the PCF
pcf() { echo "[2026-12-29T16:21:08.366Z WARN  nextgcore_pcfd::nudr_handler] $*" >>"${STUB}/pcf.log"; }
ausf() { echo "[2026-12-29T16:21:08.366Z INFO  nextgcore_ausfd::app] $*" >>"${STUB}/ausf.log"; }
gnb() { echo "2026-12-29T16:21:08.366Z  INFO nr_gnb: $*" >>"${STUB}/gnb.log"; }
now() { cat "${STUB}/clock"; }
# N2, for a case that captures it. A message is written as the tap of the gNB does, and is through
# n2.py when the line behind it is, which n2.py passes on.
pdu() { # CODE IE...: an initiating message
  local code="$1" body IFS=; shift
  body="00$(printf %04x "$#")$*"
  printf '%02x00%s%s\n' "${code}" "$(size "$((${#body} / 2))")" "${body}"
}
size() { if (($1 < 128)); then printf %02x "$1"; else printf %04x "$(($1 | 0x8000))"; fi; }
ie() { printf '%04x40%s%s' "$1" "$(size "$((${#2} / 2))")" "$2"; } # ID HEX
nas() { # HEX: ciphered, if the UE can do that
  local message="$1"
  grep -q 'nea2: false' "${STUB}/ue.yaml" || message=7e020000000001ffffffff
  ie 38 "$(size "$((${#message} / 2))")${message}"
}
n2() { # CODE IE...
  local n
  if ! kill -0 "$(cat "${STUB}/tap" 2>/dev/null || echo x)" 2>/dev/null; then return; fi
  n="$(wc -l <"${STUB}/n2" | xargs)"
  if [[ "$1" == 29 ]] && fault not-split; then printf 'in 10.0.0.1:38412 10.0.0.2:38412 octets=256 dscp=0 unread=120\ntapping %s\n' "${n}" >>"${STUB}/n2"
  else printf 'in 10.0.0.1:38412 10.0.0.2:38412 octets=136 dscp=0 ngap=initiating/%d hex=00%s\ntapping %s\n' "$1" "$(pdu "$@")" "${n}" >>"${STUB}/n2"; fi
  for _ in {1..500}; do grep -qsx "tapping ${n}" "${OUT}"/scenario/*.n2 && return; /bin/sleep 0.02; done
  echo "n2.py has not read a message" | tee -a "${FILES}/unexpected" >&2
}
restrictions() { # the Mobility Restriction List of the equivalent PLMNs, and of the non-allowed area
  if fault no-list; then return; fi
  if fenced && ! fault gnb-not-told; then ie 36 4899f9071099f91799f9270299f90700000001; else ie 36 4099f9071099f91799f927; fi
}
priority() { if fault no-priority; then return; elif has fast; then ie 31 0006; elif has rfsp-5; then ie 31 0004; fi; }
rates() { if has fast; then ie 110 0c02faf0803002625a00; else ie 110 0c3b9aca00303b9aca00; fi; }
area() { # the Service area list
  if fenced; then echo 27078099f907000001; elif [[ "$1" == command ]]; then fault list-stays || echo 27046099f907; fi
}
context() { # [IE...]: of a UE that registers, or of one that comes back for its session
  local ies=("$@")
  if [[ $# == 0 ]]; then
    ies=("$(rates)" "$(ie 71 00)")
    has listed && ies+=("$(nas "7e0054d1$(area command)")")
  elif fault early-ambr; then ies+=("$(rates)"); fi
  [[ -z "$(restrictions)" ]] || ies+=("$(restrictions)")
  [[ -z "$(priority)" ]] || ies+=("$(priority)")
  clear_ listed ambr-at-gnb; [[ $# != 0 ]] || set_ ambr-at-gnb
  n2 14 "${ies[@]}"
}
listed() { # the list of the UE changes
  if fault not-told; then return; fi
  if has idle; then set_ listed; else n2 4 "$(restrictions)" "$(nas "7e0054d1$(area command)")"; fi
}
new_tmsi() { # the next one, into $STUB/tmsi
  local n=$(($(cat "${STUB}/n" 2>/dev/null || echo 0) + 1))
  echo "${n}" >"${STUB}/n"; printf '0x%08x' "$((0xa0000000 + n))" >"${STUB}/tmsi"
}
tmsi() { cat "${STUB}/tmsi"; }
ambr() { # what the gNB has for the UE with a session
  if fault no-ambr; then return; fi
  if has fast && ! { fault ambr-once && has registered-again; }; then gnb 'UE[1]: UE-AMBR in use, bit/s: DL Some(50000000), UL Some(40000000)'
  elif has slow; then gnb 'UE[1]: UE-AMBR in use, bit/s: DL Some(500000000), UL Some(400000000)'
    if { has long || has double; } && ! fault session-ignored; then gnb 'UE[1]: UE-AMBR in use, bit/s: DL Some(50000000), UL Some(40000000)'; fi
  else gnb 'UE[1]: UE-AMBR in use, bit/s: DL Some(1000000000), UL Some(1000000000)'; fi
}
zero() { { has long && fault long-is-zero; } || { has double && fault double-is-zero; }; }
session_rates() { if zero; then echo 0/0; elif has long || has double; then echo 40000000/50000000; else echo 1000000000/1000000000; fi; }
bit_rates() { # UPLINK DOWNLINK: of the record, as the UDM gives them
  if zero; then set -- 0 0; fi
  echo "{\"uplink\": \"$1 Mbps\", \"downlink\": \"$2 Mbps\"}"
}
session() { # DNN
  local rat=NR rules=0
  choose_smf
  amf "Calling SMF SM Context Create: $(ip_of "$(cat "${STUB}/smf")"):7777, PSI=1, SST=1, DNN=$1, redcap=false"
  if fault no-session; then return; fi
  if has static && has psi-1 && ! fault shared-address || has address-held; then
    ue 'PDU Session Establishment Reject: cause InsufficientResources (#26)'
    fault no-timer || ue "Back-off timer started for BackoffKey: $(fault long-timer && echo 600 || echo 44)s (T3396)"
    return
  fi
  if grep -q '^redcap: true' "${STUB}/ue.yaml" && ! fault no-rat; then rat=NR_REDCAP; fi
  if fault no-access-type; then smf 'SmContextCreateData without anType — assuming 3GPP_ACCESS'; fi
  smf "SM Context Create: UE=ue-00000001, PSI=1, SST=1, DNN=$1, anType=3GPP_ACCESS, ratType=${rat}, servingNfId=6b, guami={}, servingNetwork={}"
  if has rules; then
    rules=1
    fault not-named || pcf 'provisioned PCC rule internet-n2: 1 flow(s) have no valid description, the rule is not used'
    if fault both-rules; then rules=2; fi
  fi
  smf "SM policy created: id=policy-7, 5QI=9, AMBR UL/DL=$(session_rates) bps, ${rules} PCC rule(s)"
  if has psi-1; then set_ psi-2; fi
  set_ address psi-1 smf-registered; ambr
  if has ambr-at-gnb && ! fault ambr-twice || fault no-ambr; then n2 29 "$(ie 74 00)"; else set_ ambr-at-gnb; n2 29 "$(rates)"; fi
  heard EST
}
on() { [[ ! -e "${STUB}/off-$1" ]] && { [[ "$1" != smf-nsi-* && "$1" != nrf-2 ]] || has "on-$1"; }; } # NF
conf() { cat "${STUB}/$1.yaml" 2>/dev/null || cat "${FILES}/$1.yaml"; } # NF
ip_of() { case "$1" in smf) echo 10.0.0.1 ;; smf-nsi-*) echo "10.0.0.1${1: -1}" ;; esac; }
choose_smf() { # for a session on SST 1: into $STUB/smf, and what the AMF says
  local id nrf smf=smf
  id="$(conf nssf | sed -nE 's/^ *nsi_id: "(.*)"$/\1/p')" nrf="$(conf nssf | grep -A2 '^      nsi:' | sed -nE 's/.*uri: (.*)/\1/p')"
  echo smf >"${STUB}/smf"
  if ! grep -q '^  ask_nssf: always$' <(conf amf) || [[ -z "${id}" ]]; then
    if on smf-nsi-1; then echo smf-nsi-1 >"${STUB}/smf"; fi # no instance is asked for, so any SMF will do
    return
  fi
  if [[ "${nrf}" == https://nrf-2:7777 ]]; then
    if [[ "$(cat "${STUB}/others" 2>/dev/null)" == "${nrf}" ]] || fault any-nrf; then
      if ! fault nrf-not-asked; then
        echo '[2026-12-30T09:02:38.285Z INFO  nextgcore_nrfd] NF Discovery: target=SMF, requester=AMF' >>"${STUB}/nrf-2.log"
        smf=smf-nsi-3
      fi
    else fault not-named || amf "The NRF ${nrf} of a network slice instance is not asked: it is not in NEXTGCORE_NRF_OTHER_INSTANCES"; fi
  elif [[ "${id}" == nsi-1 ]] && on smf-nsi-1; then smf=smf-nsi-1
  elif [[ "${id}" == 'Slice A, 1' ]] && on smf-nsi-2 && ! fault comma; then smf=smf-nsi-2
  elif ! on smf || fault other-first; then smf=smf-nsi-1; fi
  if fault any-smf; then smf=smf; fi
  echo "${smf}" >"${STUB}/smf"
  if fault not-logged; then return; fi
  case "${smf}:${id}" in
    smf:*) amf "PDU session on 1: the SMF lists no network slice instance, so it serves [\"${id}\"] too" ;;
    "smf-nsi-1:nsi-1" | "smf-nsi-2:Slice A, 1" | "smf-nsi-3:nsi-3") amf "PDU session on 1: the SMF is one of network slice instance [\"${id}\"]" ;;
    *) amf "PDU session on 1: no SMF of network slice instance [\"${id}\"] is known or can be reached, so it goes to one of another instance" ;;
  esac
}
slices() { # what the UE gets when it registers
  local wants=1
  if grep -q 'sst: 2' "${STUB}/ue.yaml"; then wants=2; fi
  if [[ "${wants}" == 2 ]] && has groups-2 && grep -q '^        - sst: 2$' <(conf amf) && ! fault groups-ignored; then
    amf "UE 1: Allowed NSSAI [1], rejected for the PLMN [$(fault groups-reject && echo 2)], for the registration area []"
    fault not-configured || ue 'The network configured 1 S-NSSAI(s): they replace the configured NSSAI'
    return
  fi
  if [[ "${wants}" == 1 ]] || grep -q '^        - sst: 2$' <(conf amf); then
    amf "UE 1: Allowed NSSAI [$([[ "${wants}" == 1 ]] && echo 1 || { fault one-of-two && echo 1 || echo '1, 2'; })], rejected for the PLMN [], for the registration area []"
    # The UE asks for its default configured slices, so it is told its Configured NSSAI in any case.
    fault only-when-rejected || ue "The network configured ${wants} S-NSSAI(s): they replace the configured NSSAI"
    return
  fi
  amf "UE 1: Allowed NSSAI [1], rejected for the PLMN [$(fault rejected-in-plmn && echo 2)], for the registration area [$(fault rejected-in-plmn || echo 2)]"
  fault not-configured || ue "The network configured $(has groups-2 && ! fault groups-unknown && echo 1 || echo 2) S-NSSAI(s): they replace the configured NSSAI"
}
reports() { grep -q '^  report_slices: true$' <(conf amf) && on amf && ! fault no-report; }
gnb_group() { conf gnb | sed -nE 's/^slice_groups: \[\{id: ([0-9]+),.*/\1/p'; }
settle() { # what the time brings: the AMF takes out what the gNB no longer has, or reports again
  local t
  t="$(now)"
  if has out-at && ((t >= $(cat "${STUB}/out-at"))) && ! fault group-stays; then
    clear_ out-at
    if on gnb; then echo "$(gnb_group)" >"${STUB}/doc-amf"; else fault report-stays || clear_ doc-amf; fi
    tell
  fi
  if has again-at && ((t >= $(cat "${STUB}/again-at"))); then
    clear_ again-at; if reports && on gnb && ! fault not-again; then gnb_group >"${STUB}/doc-amf"; tell; fi
  fi
}
gnb_reports() { # the gNB is there: its group goes to the NSSF, with the one of a minute ago
  if ! reports; then return; fi
  local before
  before="$(cat "${STUB}/doc-amf" 2>/dev/null)"
  if [[ -n "${before}" && "${before}" != "$(gnb_group)" ]]; then
    echo "${before} $(gnb_group)" >"${STUB}/doc-amf"; echo "$(($(now) + 60))" >"${STUB}/out-at"
  else gnb_group >"${STUB}/doc-amf"; clear_ out-at; fi
}
tell() { # the UE gets the slice groups of the area, when they are other ones than it has
  local now_ held
  now_="$(cat "${STUB}/doc-other" "${STUB}/doc-amf" 2>/dev/null | xargs)" held="$(cat "${STUB}/groups" 2>/dev/null)"
  if ! has registered || ! grep -q '^slice_groups: true$' "${STUB}/ue.yaml" || ! grep -q '^  ask_nssf: always$' <(conf amf); then return; fi
  if [[ "${now_}" == "${held}" ]] && ! { fault told-again && has connected-before; }; then set_ connected-before; return; fi
  if has idle; then if fault idle-paged; then page; fi; fault idle-told || return; fi
  if fault not-told-groups; then return; fi
  echo "${now_}" >"${STUB}/groups"
  if [[ -z "${now_}" ]]; then fault groups-stay && return; fault no-new-nssai || ue 'The network configured 1 S-NSSAI(s): they replace the configured NSSAI'; fi
  ue "Slice groups (NSAG): [$(for g in ${now_}; do echo "${g} with priority 255 for 1"; done | paste -sd, - | sed 's/,/, /g')]"
}
heard() { # EVENT: the consumer of the group's events
  if has subscribed && ! fault deaf && { has member || fault any-group; } && ! { fault not-back && has regrouped; }; then
    smf "Event subscription 5: the consumer answered 404 to PDU_SES_$1; it is not sent again"
  fi
}
deregister_smf() { # the session has ended
  if has udm-off && ! fault not-kept; then set_ smf-owed; else clear_ smf-registered; fi
}
changed() { # the UDM tells the SMF of a change of the session data
  if fault not-notified; then return; fi
  smf 'Nudm_SDM_Notification for ref=1'
  if fault two-subscriptions; then smf 'Nudm_SDM_Notification for ref=1'; fi
}
modified() { # the SMF modifies the session of the UE; $STUB/qos and $STUB/rates are what it holds then
  changed
  if fault not-modified; then return; fi
  smf 'ref=1: network-requested PDU Session Modification (AMBR UL/DL 1/1 -> 2/2 bps, 5QI 9 -> 7, ARP PL 8 -> 8, QFIs besides the default [])'
  if has idle && ! has mute; then page; connected; fi
  if ! has mute; then smf 'N1N2MessageTransfer (policy modification, UE ue-00000001, PSI 1) → amf:7777: status=202'; confirm; fi
  if fault sent-twice; then smf 'N1N2MessageTransfer (policy modification, UE ue-00000001, PSI 1) → amf:7777: status=200'; confirm; fi
}
confirm() {
  ue 'Sending PDU Session Modification Complete: PSI=1, PTI=0'
  if has rates; then ue 'PDU session 1: Session-AMBR now DL 50000 (unit 1) / UL 10000 (unit 2)'; fi
}
qos() { if has mute && fault five-qi-lost; then return; fi; echo "$1" >"${STUB}/qos"; }
asked() { # METHOD PATH: a request that the UDM gets
  if [[ "$(cat "${STUB}/level" 2>/dev/null)" != *debug* ]] || fault no-debug; then return; fi
  udm "Request for $([[ "$2" == *suci-* ]] && echo ue-00000001 || echo ue-00000002): $1 $2"
}
parameters() { # the UE parameters go to the UE
  if fault no-parameters; then return; fi
  ue 'The home network sent a new default configured NSSAI'
  udm '[ue-00000002] UPU-MAC-I_UE verified — ack recorded'
}
steering() {
  if fault no-steering; then return; fi
  ue 'Steering of roaming: 1 preferred PLMN(s)'
  if fault wrong-mac; then udm '[ue-00000002] SoR-MAC-I_UE mismatch — ack rejected, state unchanged'; return; fi
  udm '[ue-00000002] SoR-MAC-I_UE verified — ack recorded'
}
lose() { # the UDR has started without its state
  if fault udm-not-told; then return; fi
  if has udm-off; then set_ lost; return; fi
  udm 'A UDR may have lost data: the subscriptions at the UDR are checked now'
  fault amf-not-told || amf 'A data loss at the UDR: 1 UEs of this AMF are to be restored at the UDM'
  fault smf-not-told || smf "A data loss at the UDR: $(fault none-affected && echo 0 || echo 2) PDU sessions of this SMF are to be restored at the UDM"
}
start_udr() { # with the state file as it is
  : >"${STUB}/udr.log"
  if has file-damaged && ! fault other-line; then echo '[2026-12-29T16:21:08.366Z ERROR nextgcore_udrd::data_store] UDR state load failed, starting EMPTY and refusing to overwrite the file: x' >>"${STUB}/udr.log"; fi
  if has file-damaged || has file-missing || fault always-told; then lose; fi
  clear_ file-missing
}
resync() {
  ue 'Sending Authentication Failure (cause #21)'
  amf 'Calling AUSF authenticate: ausf:7777, SUCI=ue-1, SNN=5G:x, resync=true'
}
register() {
  new_tmsi
  if has udr-off; then set_ waiting; ue 'Registration Reject: cause ProtocolErrorUnspecified (#111)'; return; fi
  clear_ waiting
  if { has barred || has forbidden; } && ! fault bar-forgotten; then
    ue "Registration Reject: cause PlmnNotAllowed (#$(fault other-bar && echo 11 || echo 15))"; n2 4 "$(nas "7e0044$(fault other-bar && echo 0b || echo 0f)")"; return
  fi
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
  asks
  amf 'Npcf_AMPolicyControl_Create OK (polAssoId=1)'
  if fault two-associations; then amf 'Npcf_AMPolicyControl_Create OK (polAssoId=2)'; fi
  amf "[ue-1] Registration Complete (5G-TMSI=$(tmsi))"
  set_ registered; clear_ idle emergency; fault no-result || set_ result
  context "$(nas "7e00420101$(fault accept-without-area || area accept)")"
  slices; tell
  fault mark-stays || clear_ marked
  echo first >"${STUB}/holder"
  clear_ withdrawn
  asked POST /nudm-ueau/v1/suci-0-999-70-0000-0-0-0000000101/security-information/generate-auth-data
  asked PUT /nudm-uecm/v1/imsi-999700000000101/registrations/amf-3gpp-access
  asked GET /nudm-sdm/v2/imsi-999700000000101/am-data
  if fault both-logged; then udm 'suci-0-999-70-0000-0-0-0000000101 is imsi-999700000000101'; fi
  if fault identity-logged; then udm 'AMF Registration: imsi-999700000000101'; else udm 'AMF Registration: ue-00000002'; fi
  if fault amf-names-it; then amf 'Registration of imsi-999700000000101'; else amf 'Registration of ue-00000002'; fi
  if fault always-loud; then udm 'Request for ue-00000002: GET /nudm-sdm/v2/x'; fi
  if grep -q '^  sor: ' "${STUB}/udm.yaml" 2>/dev/null; then steering; parameters; fi
  if fault parameters-again && has parameters; then parameters; fi
  if fenced && ! fault not-restricted; then ue 'DL NAS Transport with 5GMM cause #28: payload not forwarded'
  elif grep -q '^sessions: \[\]' "${STUB}/ue.yaml" && grep -q '^no_default_session: true' "${STUB}/ue.yaml"; then
    if fault early-ambr; then ambr; fi
  elif grep -q 'apn: null' "${STUB}/ue.yaml" && has flipped && ! fault old-default && ! fault fixed-dnn; then session verify
  else
    session internet
    if grep -q 'is_emergency: true' "${STUB}/ue.yaml" && ! fault one-session; then set_ psi-2; fi
  fi
}
refuse() { for s in "$@"; do amf "NAS congestion: rejecting registration from UE 9 with 5GMM #22 and a ${s}s T3346 back-off (TS 24.501 §5.3.9)"; done; } # SECS...: each one UE
start_ue() {
  : >"${STUB}/ue-core.log"
  clear_ registered idle mute address emergency registered-again psi-1 psi-2 groups connected-before smf-registered smf-owed subscribed regrouped qos rates address-held
  ue "Registration Accept signalled $(fault no-plmns && echo 0 || echo 2) equivalent PLMN(s)"
  register
}
replaced() { # the UE starts again, and the AMF has not heard that it left
  has registered && has mute || return 0
  fault left-before || amf '[ue-1] Initial registration of a genuine UE (now UE 2): deleting its earlier context UE 1 (CM-IDLE, 1 PDU session(s)) and releasing its sessions at the SMF (TS 24.501 §5.5.1.2.8 f), TS 23.502 §4.2.2.2.2 step 14d)'
  fault subscription-left || amf '[ue-1] Nudm_SDM_Unsubscribe OK (subscriptionId=1)'
}
gone() { # the UE is deregistered
  has emergency || fault association-stays || amf 'Npcf_AMPolicyControl_Delete OK (polAssoId=1)'
  if has udm-off && ! fault not-tried; then
    amf '[ue-1] the purge of the registration at the UDM failed (attempt 1): Request failed'
    set_ owed
  else ends; fi
  fault ausf-keeps || ausf 'Authentication 7 deleted'
  fault result-stays || clear_ result
  if has psi-1; then
    smf 'SM Context Release request for ref=1'; deregister_smf
    if fault told-anyway; then
      smf 'SmContextStatusNotification (RELEASED) → http://amf:7777/x: status=404'
      amf 'UE 1: SM context status notification on a callback token the UE does not hold; refused'
    fi
  fi
  clear_ registered address idle emergency psi-1 psi-2
}
ends() { # what the UDM gets of a deregistration
  fault subscription-stays || amf '[ue-1] Nudm_SDM_Unsubscribe OK (subscriptionId=1)'
  fault purge-lost || amf '[ue-1] Nudm_UECM amf-3gpp-access purge OK'
}
page() { amf "Paging sent to $(fault no-gnb && echo 0 || echo 1)/1 gNB(s) in the registration area: 5G-S-TMSI=(1, 0, $(tmsi)), attempt 1"; }
request() {
  amf 'Network-initiated Deregistration Request sent to UE 1'
  if has forbidden; then n2 4 "$(nas "7e00470158$(fault other-bar && echo 0b || echo 0f)")"; fi
}
network_ends() {
  if has psi-2 && ! fault not-held; then
    amf 'UE 1: not deregistered as long as it uses emergency services; its other PDU sessions are released'
    fault normal-stays || clear_ psi-1
    return
  fi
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
connected() { clear_ idle; ambr; tell; context; }
# A UE that saves power (cases-power.sh). The times are those of the clock above.
saves() { grep -q "^power_saving: {$1" "${STUB}/ue.yaml" 2>/dev/null; }
long_cycle() { grep -q '^  extended_drx: {max_cycle_ms: 40960}$' "${STUB}/amf.yaml" 2>/dev/null || fault long-default; }
asks() { # with its registration
  saves edrx || return
  if fault no-edrx; then return; fi
  if long_cycle; then ue 'Extended DRX: cycle 40960 ms, Paging Time Window 20480 ms'; else ue 'Extended DRX: cycle 10240 ms'; fi
}
sleeps() { # what the time brings for a UE in MICO mode that is idle since $STUB/since
  saves mico && has idle && has registered || return
  local t=$(($(now) - $(cat "${STUB}/since")))
  if ((t >= 20)) && ! has asleep && ! fault no-sleep; then
    set_ asleep; amf 'UE 1: asleep in MICO mode, not paged until it is back'
  fi
  if ((t >= 40)) && has mute && ! has late; then
    set_ late; fault not-late || amf 'UE 1: in MICO mode, late with its registration'
    if fault early-gone; then gone; fi
  elif ((t >= 100)) && has late && ! fault never-gone; then gone; fi
}
unreachable() { # the packet waits at the UPF
  if fault not-refused; then return; fi
  smf 'N1N2MessageTransfer (paging, UE ue-00000001, PSI 1, QFI Some(1)) → amf:7777: status=504'
  fault not-extended || smf 'ref=1: the UPF buffers downlink data for 90s'
}
packet() { # one, to the idle UE; the time until its answer
  if saves mico && has asleep; then
    unreachable
    if fault paged-asleep; then page; fi
    fault stays-away || amf 'Registration Request from CM-IDLE: UE 1 resumes as 2 (integrity verified, TS 24.501 §4.4.6)'
    if fault paged-twice; then page; page; fi
    clear_ asleep; fault short-wait && echo 41000 || echo 95000
  elif saves edrx && { long_cycle || fault refused-default; }; then
    echo x >>"${STUB}/packets"
    if { (($(wc -l <"${STUB}/packets") % 3 == 0)) && ! fault always-paged; } || fault never-paged; then unreachable; echo 14000
    else page; fault gnb-ignores || gnb 'PCCH Paging in extended DRX: cycle 40960 ms, Paging Time Window 20480 ms, waiting 900 ms'; echo 950; fi
  else page; echo 700; fi
  connected
}
answer() { printf '%s\n%s' "$2" "$1"; } # STATUS BODY
received() { echo "10 packets transmitted, $1 received"; }
settle
case "$*" in
  "rollout status deployment/"*) ;;
  "rollout restart deployment/nrf") ! fault no-nrf-again ;;
  "rollout restart deployment/gnb") clear_ no-cli-there; if fault no-gnb-again; then exit 1; fi; : >"${STUB}/gnb.log"; set_ no-cli-there; gnb_reports ;;
  "scale deployment/gnb --replicas=0") set_ off-gnb; echo "$(($(now) + 60))" >"${STUB}/out-at" ;;
  "scale deployment/gnb --replicas=1") if has off-gnb; then clear_ off-gnb; set_ no-cli-there; gnb_reports; fi ;;
  "scale deployment/nssf --replicas=0") set_ off-nssf; clear_ doc-other doc-amf ;;
  "scale deployment/nssf --replicas=1") clear_ off-nssf; echo "$(($(now) + 30))" >"${STUB}/again-at" ;;
  "scale deployment/amf --replicas=0")
    set_ off-amf; clear_ registered address idle out-at
    fault report-stays || clear_ doc-amf ;;
  "scale deployment/amf --replicas=1") if has off-amf; then clear_ off-amf; : >"${STUB}/amf.log"; gnb_reports; fi ;;
  "scale deployment/smf --replicas=0") set_ off-smf ;;
  "scale deployment/smf --replicas=1") clear_ off-smf ;;
  "scale deployment/smf-nsi-"[123]" --replicas=0" | "scale deployment/nrf-2 --replicas=0") nf="${2#*/}"; clear_ "on-${nf}" ;;
  "scale deployment/smf-nsi-"[123]" --replicas=1" | "scale deployment/nrf-2 --replicas=1")
    nf="${2#*/}"; if fault no-smfs; then exit 1; fi; set_ "on-${nf}"; if [[ "${nf}" == nrf-2 ]]; then : >"${STUB}/nrf-2.log"; fi ;;
  "set env deployment/amf NEXTGCORE_NRF_OTHER_INSTANCES="*) echo "${4#*=}" >"${STUB}/others" ;;
  "set env deployment/amf NEXTGCORE_NRF_OTHER_INSTANCES-") clear_ others ;;
  "get pods -l app.kubernetes.io/part-of=nextgcore -o jsonpath="*)
    echo '10.0.0.9 amf'; for nf in smf smf-nsi-1 smf-nsi-2 smf-nsi-3; do if on "${nf}"; then echo "$(ip_of "${nf}") ${nf}"; fi; done ;;
  "get deployment "*" -o jsonpath={.spec.template.spec.containers[0].env[?(@.name=='NEXTGCORE_"*"_INSTANCE_ID')].value}")
    [[ "$5" == *"'NEXTGCORE_$(tr '[:lower:]' '[:upper:]' <<<"${3%%-*}")_INSTANCE_ID'"* ]] || exit 1
    awk -v nf="$3" '$2 == nf {printf "%s", $1}' "${FILES}/ids" ;;
  "logs deploy/nrf-2 -c nrf-2") cat "${STUB}/nrf-2.log" 2>/dev/null ;;
  "exec deploy/nssf -c nssf -- curl "*" http://127.0.0.1:9090/metrics")
    if ! on nssf; then exit 1; fi
    printf 'nssf_subscriptions %s\nnssf_nssai_availability_nfs %s\n' "$({ on amf || fault subscription-kept; } && echo 1 || echo 0)" \
      "$(cat "${STUB}/doc-amf" "${STUB}/doc-other" 2>/dev/null | wc -l | xargs)" ;;
  "exec deploy/pcf -c pcf -- curl "*" -X DELETE http://nssf:7777/nnssf-nssaiavailability/v1/nssai-availability/7c0f3a52-0000-4000-8000-000000000002") clear_ doc-other; tell ;;
  "exec deploy/pcf -c pcf -- curl "*" -X PUT "*" http://nssf:7777/nnssf-nssaiavailability/v1/nssai-availability/7c0f3a52-0000-4000-8000-000000000002")
    if fault report-refused; then answer 403 '{}'; exit; fi
    python3 -c 'import json, sys
(d,) = json.loads(sys.argv[1])["supportedNssaiAvailabilityData"]
assert d["tai"] == {"plmnId": {"mcc": "999", "mnc": "70"}, "tac": "000001"} and d["supportedSnssaiList"] == [{"sst": 1}]
print(*[g for i in d.get("nsagInfos", []) for g in i["nsagIds"]])' "$(for ((i = 1; i < $#; i++)); do if [[ "${!i}" == -d ]]; then i=$((i + 1)); echo "${!i}"; fi; done)" >"${STUB}/doc-other" || exit 1
    answer 200 '{}'; tell ;;
  "exec deploy/pcf -c pcf -- curl "*" --cacert /etc/nextgcore/certs/ca.crt --cert /etc/nextgcore/certs/pcf.crt --key /etc/nextgcore/certs/pcf.key https://nrf"*":7777/nnrf-nfm/v1/nf-instances/"*)
    all="$*" list=""
    nf="$(awk -v id="${all##*/}" '$1 == id {print $2}' "${FILES}/ids")"
    case "${nf}" in smf-nsi-1) list='"nsi-1"' ;; smf-nsi-2) list='"Slice A, 1"' ;; smf-nsi-3) list='"nsi-3"' ;; esac
    if [[ -z "${nf}" ]]; then answer 404 '{}'; exit; fi
    if [[ "${nf}" == smf-nsi-3 && "${all}" != *https://nrf-2:* ]] && ! fault at-both || { [[ -n "${nf}" ]] && ! on "${nf}"; }; then answer 404 '{}'; exit; fi
    if fault no-lists; then list=""; fi
    answer 200 "{\"nfInstanceId\": \"x\", \"nfStatus\": \"$([[ "${nf}" == smf-nsi-* ]] && fault no-upf && echo UNDISCOVERABLE || echo REGISTERED)\"${list:+, \"nsiList\": [${list}]}}" ;;
  "rollout restart deployment/amf") : >"${STUB}/amf.log"; clear_ registered address idle first; if ! reports; then clear_ doc-amf out-at; else gnb_reports; fi ;;
  "rollout restart deployment/pcf") ;;
  "rollout restart deployment/ue-core") replaced; start_ue ;;
  "scale deployment/udm --replicas=0") set_ udm-off ;;
  "scale deployment/udm --replicas=1")
    if has udm-off; then : >"${STUB}/udm.log"; clear_ udm-off; fi
    if has owed; then clear_ owed; ends; fi
    if has lost && ! fault told-once; then lose; fi; clear_ lost
    if has smf-owed && ! fault registration-kept; then clear_ smf-owed smf-registered; fi ;;
  # The state file is on an emptyDir, as on kind and OpenShift: it ends with the pod.
  "scale deployment/udr --replicas=0") set_ udr-off file-missing; clear_ file-damaged; rm -f "${STUB}/udr-restarts" ;;
  "scale deployment/udr --replicas=1")
    if ! has udr-off; then exit; fi
    clear_ udr-off; start_udr
    if has waiting && ! fault no-retry; then register; fi ;;
  "set env deployment/udm RUST_LOG="*) echo "${4#RUST_LOG=}" >"${STUB}/level" ;;
  "set env deployment/amf AMF_NAS_CONGESTION_THRESHOLD=1") set_ threshold ;;
  "set env deployment/amf AMF_NAS_CONGESTION_THRESHOLD-") clear_ threshold ;;
  "scale deployment/ue --replicas=1") set_ first; clear_ first-idle ;;
  "scale deployment/ue --replicas=0") clear_ first ;;
  "scale deployment/ue-core --replicas=0") clear_ registered address idle ;;
  "scale deployment/ue-core --replicas=1")
    if fault no-start; then exit 1; fi
    if ! has threshold; then start_ue; elif ! fault not-congested; then refuse 60; fi ;;
  "exec deploy/ue-core -c ue -- timeout 60 nr-ue -c /etc/nextgsim/ue.yaml -n 8")
    if ! has threshold || fault not-congested || fault one-ue; then exit; fi
    values="46 62 60 50 52 48 60 54"
    if fault one-value; then values="60 60 60 60 60 60 60 60"; fi
    if fault out-of-range; then values="46 62 60 50 52 90 60 54"; fi
    refuse ${values} ;;
  "get pods -l app.kubernetes.io/name=udm -o name") if fault udm-stays; then echo pod/udm-1; fi ;;
  "get pods -l app.kubernetes.io/name=smf-nsi-2 -o name") if fault smf-stays; then echo pod/smf-1; fi ;;
  "get pods -l app.kubernetes.io/name=gnb -o name") if fault gnb-stays; then echo pod/gnb-1; fi ;;
  "get pods -l app.kubernetes.io/name="*" -o name") ;;
  "logs deploy/amf -c amf") due; sleeps; cat "${STUB}/amf.log" ;;
  "logs deploy/udm -c udm" | "logs deploy/udr -c udr" | "logs deploy/smf -c smf" | "logs deploy/ausf -c ausf" | "logs deploy/pcf -c pcf")
    cat "${STUB}/${*: -1}.log" 2>/dev/null ;;
  "logs deploy/gnb -c gnb") cat "${STUB}/gnb.log" 2>/dev/null ;;
  "logs deploy/ue-core -c ue") sleeps; cat "${STUB}/ue-core.log" 2>/dev/null ;;
  "get configmap nextgcore-configs -o jsonpath={.data.amf\\.yaml}") cat "${FILES}/amf.yaml" ;;
  "get configmap nextgcore-configs -o jsonpath={.data.pcf\\.yaml}") cat "${FILES}/pcf.yaml"; if fault two-policies; then echo '  policy:'; fi ;;
  "get configmap nextgcore-configs -o jsonpath={.data.udm\\.yaml}") cat "${FILES}/udm.yaml"; if fault two-udms; then echo 'udm:'; fi ;;
  "get configmap nextgsim-configs -o jsonpath={.data.ue\\.yaml}") cat "${FILES}/ue.yaml" ;;
  "get configmap nextgsim-configs -o jsonpath={.data.gnb\\.yaml}") cat "${FILES}/gnb.yaml" ;;
  "get configmap nextgcore-configs -o jsonpath={.data.nssf\\.yaml}") cat "${FILES}/nssf.yaml"; if fault two-nssfs; then echo '      nsi:'; fi ;;
  "patch configmap "*) patched "$@" ;;
  "get pod -l app.kubernetes.io/name=mongodb -o jsonpath="*) echo mongodb-0 ;;
  "exec mongodb-0 -- mongosh "*"db.subscribers.replaceOne"*)
    clear_ rfsp-5 no-slice barred forbidden fenced long double flipped wrong-key slow sqn-zero parameters framed groups-2 groups-12 rules member static
    [[ "$*" != *"s.slice[0].nssrg = ['1'];"*"nssrg: ['2']});"* ]] || set_ groups-2
    [[ "$*" != *"s.slice[0].nssrg = ['1'];"*"nssrg: ['1', '2']});"* ]] || set_ groups-12
    if [[ "$*" == *".pcc_rule = ["*"{flow: [{direction: 1, description: 'permit out ip from 192.0.2.10 to assigned'}], qos: {index: 9, "*"{flow: [{direction: 1}], qos: {index: 9, "* ]]; then set_ rules; fi
    if [[ "$*" == *"s.internal_group_ids = ['0000000a-001-01-0A'];"* ]]; then set_ member; fi
    if [[ "$*" == *"s.slice[0].session[0].ue = {ipv4: '10.45.200.7'};"* ]]; then set_ static; fi
    if [[ "$*" == *'.ipv4_framed_routes = ["192.0.2.0/24"];'*'.lbo_roaming_allowed = true;'* ]]; then set_ framed; fi
    [[ "$*" != *'s.slice[0].sst = 2;'* ]] || set_ no-slice
    [[ "$*" != *"s.am_data = {rfspIndex: 5};"* ]] || set_ rfsp-5
    [[ "$*" != *"s.am_data = {forbiddenAreas: [{tacs: ['000001']}]};"* ]] || set_ forbidden
    [[ "$*" != *"s.am_data = {serviceAreaRestriction: {restrictionType: 'NOT_ALLOWED_AREAS', areas: [{tacs: ['000001']}]}};"* ]] || set_ fenced
    for kind in NumberLong Double; do # both rates of the UE, and both of its session
      [[ "$*" != *"({uplink: {value: ${kind}(up), unit: 2}, downlink: {value: ${kind}(down), unit: 2}});"*'s.ambr = rates(400, 500);'*'.ambr = rates(40, 50);'* ]] \
        || { set_ slow; [[ "${kind}" == Double ]] && set_ double || set_ long; }
    done
    if fault no-seed; then echo MongoServerError; else echo 'seeded 999700000000101'; fi ;;
  "exec mongodb-0 -- mongosh "*"db.subscribers.updateOne({imsi: '999700000000101'}, "*)
    if fault no-record; then echo 'changed 0'; exit; fi
    echo 'changed 1'
    case "$*" in
      *"'security.sqn': NumberLong(0)"*) set_ sqn-zero ;;
      *"{\$set: {'am_data.forbiddenAreas': [{tacs: ['000001']}]}}"*) set_ forbidden; if has registered && ! fault bar-later; then network_ends; fi ;;
      *"{\$set: {'am_data.serviceAreaRestriction': {restrictionType: 'NOT_ALLOWED_AREAS', areas: [{tacs: ['000001']}]}}}"*) set_ fenced; listed ;;
      *"{\$unset: {'am_data.serviceAreaRestriction': 1}}"*) if ! fault still-fenced; then clear_ fenced; listed; fi ;;
      *"{\$set: {'ambr.uplink': {value: "[34]"00, unit: 2}}}"*)
        for ((i = $(fault two-subscriptions && echo 2 || echo 1); i > 0; i--)); do
          fault subscriptions-gone || amf 'UE 1: Nudm_SDM data change notification applied, and queued for the UE and the NG-RAN'
        done ;;
      *"'security.k': '0'.repeat(32)"*) set_ wrong-key ;;
      *"'slice.0.session.0.default_dnn_indicator': false, 'slice.0.session.1.default_dnn_indicator': true"*) set_ flipped ;;
      *"{\$unset: {internal_group_ids: 1}}"*) clear_ member; fault not-read || smf '[ue-00000001] SM data notification for ref=1 changes nothing this session depends on' ;;
      *"{\$set: {internal_group_ids: ['0000000a-001-01-0A']}}"*) set_ member regrouped; smf '[ue-00000001] SM data notification for ref=1 changes nothing this session depends on' ;;
      *"{'slice.0.session.0.qos.index': "[78]"}"*) all="$*"; all="${all#*qos.index\': }"; qos "${all%%\}*}"; modified ;;
      *"{'slice.0.session.0.ambr': {uplink: {value: 40, unit: 2}, downlink: {value: 50, unit: 2}}}"*) fault rates-lost || set_ rates; modified ;;
      *"{'slice.0.session.0.ambr.uplink': {value: 40, unit: 2}}"*) modified ;;
      *"ambr: {uplink: {value: 400, unit: 2}, downlink: {value: 500, unit: 2}}"*) 
        set_ slow; fault ambr-kept || ambr
        fault subscriptions-gone || amf 'UE 1: Nudm_SDM data change notification applied, and queued for the UE and the NG-RAN' ;;
      *"{subscriber_status: 1, operator_determined_barring: 0}"*) set_ barred; fault bar-later || network_ends ;;
      *"{subscriber_status: 0}"*)
        fault bar-stays || clear_ barred
        amf 'UE 1: Nudm_SDM data change notification applied, and queued for the UE and the NG-RAN' ;;
      *'{$set: {sor_info: {steeringContainer: [{plmnId: {mcc: "001", mnc: "01"}, accessTechList: ["NR"]}], ackInd: true}}}'*)
        if fault with-registration; then amf "[ue-1] Registration Complete (5G-TMSI=$(tmsi))"; fi
        steering ;;
      *"upu_info: {upuDataList: [{defaultConfNssai: [{sst: 1}]}], upuAckInd: true}"*) set_ parameters; parameters ;;
      *) echo "unexpected record: $*" >&2; exit 1 ;;
    esac ;;
  "exec deploy/ue-core -c ue -- nr-cli --dump") echo ue-101 ;;
  "exec deploy/ue -c ue -- nr-cli --dump") echo ue-1 ;;
  "exec deploy/ue -c ue -- nr-cli ue-1 --exec status") has first-idle && echo 'cm-state: CM-IDLE' || echo 'cm-state: CM-CONNECTED' ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec status")
    due
    has registered && echo 'rm-state: RM-REGISTERED' || echo 'rm-state: RM-DEREGISTERED'
    has registered && ! has idle && echo 'cm-state: CM-CONNECTED' || echo 'cm-state: CM-IDLE'
    if has psi-1 || has psi-2; then echo 'pdu-sessions:'; else echo 'pdu-sessions: []'; fi
    for i in 1 2; do if has "psi-${i}"; then echo "- ${i}"; fi; done
    printf 'qos-flows:\n- psi: 1\n  qfi: 1\n  five-qi: %s\n' "$(cat "${STUB}/qos" 2>/dev/null || echo 9)" ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec ps-release 1")
    if fault not-released; then exit; fi
    heard REL
    fault not-told-of-end || smf 'SmContextStatusNotification (RELEASED) → http://amf:7777/x: status=204'
    clear_ psi-1 address; deregister_smf
    if fault address-kept; then set_ address-held; fi ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec ps-release 2")
    clear_ psi-2
    if fault not-ended; then exit; fi
    if has barred; then amf 'UE 1: its emergency session has ended, and it is deregistered now'; network_ends
    else amf 'UE 1: its emergency session has ended, and it may stay'; fi ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec deregister "*) gone; set_ registered-again ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec enable-5gs") echo 'Enabling 5GS services'; register ;;
  "exec deploy/ue-core -c ue -- nr-cli ue-101 --exec emergency-register")
    echo 'Initiating emergency registration'
    if fault no-emergency && has forbidden; then exit; fi
    set_ emergency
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
    if fenced && ! fault not-restricted; then ue 'DL NAS Transport with 5GMM cause #28: payload not forwarded'
    elif [[ "${dnn}" == nowhere ]] && ! fault any-dnn; then ue 'DL NAS Transport with 5GMM cause #91: payload not forwarded'
    elif fault fixed-dnn; then session internet
    else session "${dnn}"; fi ;;
  "exec deploy/ue-core -c ue -- ip -4 -o addr show"*)
    has address && echo "5: uesimtun0    inet $(has static && ! fault from-pool && echo 10.45.200.7 || echo 10.45.0.3)/32 scope global uesimtun0" ;;
  "exec deploy/ue -c ue -- ip -4 -o addr show uesimtun0") has first && echo '5: uesimtun0    inet 10.45.0.2/32 scope global uesimtun0' ;;
  "exec deploy/ue-core -c ue -- ping -c 5 -W 2 -I uesimtun0 10.45.0.1") connected ;;
  "exec deploy/ue-core -c ue -- sh -c ip route add blackhole "*) if fault not-mute; then exit 1; fi; set_ mute ;;
  "exec deploy/ue-core -c ue -- sh -c ip route del blackhole "*) if fault stays-mute; then exit 1; fi; clear_ mute; page; connected; confirm ;;
  "exec deploy/upf -c upf -- ping -c 1 -W "*" 10.45.0.3")
    time=0.4
    if has idle; then time="$(packet)"; fi
    if fault no-answer || { fault packet-lost && [[ "${time}" == 95000 || "${time}" == 14000 ]]; }; then echo '1 packets transmitted, 0 received, 100% packet loss'; exit 1; fi
    echo "64 bytes from 10.45.0.3: icmp_seq=1 ttl=64 time=${time} ms"; echo '1 packets transmitted, 1 received, 0% packet loss' ;;
  "exec deploy/upf -c upf -- ping "*" 10.45.0.2")
    if has first-idle && ! fault first-not-paged; then page; clear_ first-idle; received 10; else received 0; fi ;;
  "exec deploy/upf -c upf -- ping "*" 10.45.0.3" | "exec deploy/upf -c upf -- ping "*" 10.45.200.7")
    if ! has address || fault no-answer || { fault create-ends && has created; }; then received 0; exit; fi
    if has idle; then
      if fenced; then
        if fault paged-anyway; then page; else amf 'UE 1: N1N2MessageTransfer for PDU session 1 refused: the UE is in a non-allowed area (TS 23.502 §4.2.3.3 step 3b)'; fi
        received 0; exit
      fi
      if fault old-identity && has paged; then cat "${STUB}/paged" >"${STUB}/tmsi"; fi
      page; tmsi >"${STUB}/paged"
      if ! fault identity-kept; then new_tmsi; amf "[ue-1] Configuration Update Complete: 5G-GUTI reallocated (5G-TMSI=$(tmsi))"; fi
      connected
    fi
    received 10 ;;
  "exec -i deploy/gnb -c gnb -- perl - tap 900 38412")
    grep -q 'ngap=%s/%d hex=%s' || exit 1 # its script
    if fault no-capture; then echo 'no packet socket: Operation not permitted'; exit; fi
    : >"${STUB}/n2"; echo $$ >"${STUB}/tap"; echo tapping
    exec tail -n +1 -f "${STUB}/n2" ;;
  "exec deploy/gnb -c gnb -- test -x /tmp/nr-cli") ! fault no-cli && ! has no-cli-there ;;
  "exec deploy/ue -c ue -- sh -c cat "*) echo nr-cli ;;
  "exec -i deploy/gnb -c gnb -- sh -c "*) # the first UE has to be there to give it
    cat >/dev/null; if fault no-cli || { has no-cli-there && ! has first; }; then exit 1; fi; clear_ no-cli-there ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli --dump") echo gnb-1 ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb-1 --exec ue-list") printf 'ues:\n  - ue_id: 4\n    amf_ngap_id: 2\n' ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb-1 --exec ue-release 4")
    if fault stays-connected; then exit; fi
    set_ idle first-idle; clear_ asleep late; now >"${STUB}/since"
    echo "$(($(now) + $(saves mico && echo 9999 || echo 60)))" >"${STUB}/due" ;;
  "exec deploy/pcf -c pcf -- curl "*"/policy-data/ues/imsi-999700000000101/am-data")
    if fault no-policy-data; then answer 500 '{}'; exit; fi
    if [[ "$*" != *" -X PUT "* ]]; then answer 200 "$(cat "${STUB}/nested")"; exit; fi
    if [[ "$*" == *'"verify":'* ]]; then
      all="$*" # a pattern on $* itself would be for each argument
      brackets="${all//[^[]/}" # as many as the document has levels
      if ((${#brackets} > $(fault any-depth && echo 99 || echo 64) || ${#brackets} > $(fault half-depth && echo 32 || echo 99))); then
        answer 400 '{"cause": "INVALID_MSG_FORMAT"}'; exit
      fi
      body="${all#* -d }"; echo "${body% http://*}" >"${STUB}/nested"
      answer 204 ''; exit
    fi
    answer 204 ''
    clear_ fast fenced-by-policy
    case "$*" in
      *'{"subscCats":["verify-fast"]}'*)
        set_ fast
        n2 40 "$(rates)" "$(ie 31 "00$(fault other-rfsp && echo 07 || echo 06)")"
        amf "UE 1: UE Context Modification Request sent with UE-AMBR (DL, UL) Some((50000000, 40000000)) bps, RFSP index Some($(fault other-rfsp && echo 8 || echo 7)) (TS 38.413 §8.3.4)"
        ambr ;;
      *'{"subscCats":["verify-fenced"]}'*)
        set_ fenced-by-policy
        fault not-told || amf 'Configuration Update Command sent to UE 1 (5G-GUTI, service area, slice groups), T3555 armed' ;;
      *'{"subscCats":["verify-open"]}'*) if fault still-fenced; then set_ fenced-by-policy; fi ;;
      *'{"subscCats":[]}'*) ;;
      *) echo "unexpected policy: $*" >&2; exit 1 ;;
    esac ;;
  "exec deploy/pcf -c pcf -- curl "*"/registrations/amf-3gpp-access/dereg-amf")
    if fault not-withdrawn; then answer 403 '{}'; exit; fi
    if [[ "$*" == *'{"deregReason":"5GS_TO_EPS_MOBILITY"}'* ]]; then
      answer 204 ''
      fault not-marked || set_ marked
      fault eps-not-told || amf '[ue-1] Deregistration notify: reason=FiveGsToEpsMobility, access=ThreeGppAccess'; exit
    fi
    answer 204 ''; set_ withdrawn; network_ends ;;
  "exec deploy/pcf -c pcf -- curl "*" -X PUT "*"/registrations/amf-3gpp-access")
    id="$(sed -nE 's/.*"amfInstanceId": "([^"]*)".*/\1/p' <<<"$*")"
    if [[ "$*" == *'"udrRestartInd": true, "lastSynchronizationTime": "2020-01-01T00:00:00Z"'* ]] && ! fault old-accepted \
      && ! { fault forgets && [[ "$(cat "${STUB}/holder")" != first ]]; }; then answer 403 '{"cause": "INVALID_GUAMI"}'; exit; fi
    if fault new-refused; then answer 403 '{"cause": "INVALID_GUAMI"}'; exit; fi
    echo "${id}" >"${STUB}/holder"; answer 200 '{}' ;;
  "exec deploy/pcf -c pcf -- curl "*"/subscription-data/imsi-999700000000101/context-data/amf-3gpp-access")
    if fault not-restored; then answer 404 '{}'; exit; fi
    answer 200 "{\"amfInstanceId\": \"$(cat "${STUB}/holder")\", \"ratType\": \"$(grep -q '^redcap: true' "${STUB}/ue.yaml" && ! fault udr-without-rat && echo NR_REDCAP || echo NR)\", \"registrationTime\": \"2026-12-29T16:21:08Z\"$(has marked && echo ', "purgeFlag": true')$(fault members-kept && echo ', "udrRestartInd": true')}" ;;
  "exec deploy/pcf -c pcf -- curl "*"/subscription-data/imsi-999700000000101/context-data/smf-registrations/1")
    if has smf-registered && ! fault smf-not-restored; then answer 200 '{}'; else answer 404 '{}'; fi ;;
  "exec deploy/pcf -c pcf -- curl "*'"pduSessionId": 257, '*" http://pcf:7777/npcf-smpolicycontrol/v1/sm-policies")
    if fault any-session-id; then answer 201 '{}'; else answer 400 '{"cause": "MANDATORY_IE_INCORRECT"}'; fi ;;
  "exec deploy/pcf -c pcf -- curl "*" http://pcf:7777/npcf-smpolicycontrol/v1/sm-policies/policy-7")
    if fault policy-gone; then answer 404 '{}'; else answer 200 '{}'; fi ;;
  "exec deploy/pcf -c pcf -- curl "*'"groupId": "0000000a-001-01-0A", "eventSubs": [{"event": "PDU_SES_EST"}, {"event": "PDU_SES_REL"}]}'*" http://smf:7777/nsmf-event-exposure/v1/subscriptions")
    if fault no-groups; then answer 400 '{}'; else set_ subscribed; answer 201 '{"subId": "5"}'; fi ;;
  "exec deploy/pcf -c pcf -- curl "*" -X DELETE http://smf:7777/nsmf-event-exposure/v1/subscriptions/5")
    if fault not-removed; then answer 404 '{}'; else clear_ subscribed; answer 204 ''; fi ;;
  "exec deploy/pcf -c pcf -- curl "*"/subscription-data/imsi-999700000000101/authentication-data/authentication-status")
    if has result; then answer 200 '{"success": true}'
    elif fault removal-noted; then answer 200 '{"success": true, "authRemovalInd": true}'
    else answer 404 '{}'; fi ;;
  "exec deploy/pcf -c pcf -- curl "*"/nudm-sdm/v2/imsi-999700000000101/am-data?supported-features=400")
    if fault no-groups; then echo '{"nssai":{"defaultSingleNssais":[{"sst":1}]}}'
    else echo '{"nssai":{"additionalSnssaiData":{"1":{"subscribedNsSrgList":["1"]},"2":{"subscribedNsSrgList":['"$(has groups-12 && echo '"1","2"' || echo '"2"')"']}}}}'; fi
    echo 200 ;;
  "exec deploy/pcf -c pcf -- curl "*"/nudm-sdm/v2/imsi-999700000000101/ue-context-in-smf-data")
    answer 200 "$(fault no-smf-data && echo '{}' || echo '{"pduSessions": {"1": {"dnn": "internet", "smfInstanceId": "6b1d7e3c-0000-4000-8000-000000000001", "plmnId": {"mcc": "999", "mnc": "70"}, "singleNssai": {"sst": 1}}}}')" ;;
  "exec deploy/pcf -c pcf -- curl "*"/nudm-sdm/v2/imsi-999700000000101/ue-context-in-amf-data")
    if has marked && ! fault still-named; then answer 404 '{}'; else answer 200 '{}'; fi ;;
  "exec deploy/pcf -c pcf -- curl "*"/nudm-sdm/v2/imsi-999700000000101/am-data")
    answer 200 "{\"subscribedUeAmbr\": $(bit_rates 400 500)}" ;;
  "exec deploy/pcf -c pcf -- curl "*"/nudm-sdm/v2/imsi-999700000000101/sm-data")
    if has long || has double; then answer 200 "[{\"dnnConfigurations\": {\"internet\": {\"sessionAmbr\": $(bit_rates 40 50)}}}]"; exit; fi
    answer 200 "[{\"dnnConfigurations\": {\"internet\": {$(has framed && ! fault no-route && echo '"ipv4FrameRouteList": [{"ipv4Mask": "192.0.2.0/24"}]')}}}]" ;;
  "exec deploy/pcf -c pcf -- curl "*"/nudm-sdm/v2/imsi-999700000000101/smf-select-data")
    answer 200 "{\"subscribedSnssaiInfos\": {\"1\": {\"dnnInfos\": [{\"dnn\": \"internet\"$(has framed && ! fault no-breakout && echo ', "lboRoamingAllowed": true')}]}}}" ;;
  "exec deploy/pcf -c pcf -- curl "*'"supiOrSuci":"imsi-999700000000101"'*" http://ausf:7777/nausf-auth/v1/ue-authentications")
    if ! has udr-off; then answer 201 '{}'; elif fault unknown-user; then answer 404 '{"cause": "USER_NOT_FOUND"}'
    else answer 500 '{"cause": "AV_GENERATION_PROBLEM"}'; fi ;;
  "exec deploy/udr -c udr -- sh -c echo damaged >\"\${NEXTGCORE_UDR_STATE_FILE:?}\"") fault no-shell && exit 1; set_ file-damaged ;;
  "exec deploy/udr -c udr -- sh -c rm \"\${NEXTGCORE_UDR_STATE_FILE:?}\"") fault no-shell && exit 1; clear_ file-damaged; set_ file-missing ;;
  "exec deploy/udr -c udr -- sh -c true") ;;
  "exec deploy/udr -c udr -- sh -c kill 1")
    if fault udr-runs-on; then exit; fi
    if fault state-ends; then clear_ file-damaged; set_ file-missing; fi
    echo $(($(cat "${STUB}/udr-restarts" 2>/dev/null || echo 0) + $(fault udr-crashes && echo 2 || echo 1))) >"${STUB}/udr-restarts"
    start_udr; exit 137 ;; # the shell ends with the container
  "get pods -l app.kubernetes.io/name in (udr) -o jsonpath="*) printf 'udr=%s ' "$(cat "${STUB}/udr-restarts" 2>/dev/null || echo 0)" ;;
  "exec deploy/amf -c amf -- curl "*" http://127.0.0.1:9090/metrics")
    printf '# TYPE x gauge\namf_udm_restoration_waiting_ues %s\n' "$(fault still-waits && echo 1 || echo 0)" ;;
  "exec deploy/smf -c smf -- curl "*" http://127.0.0.1:9090/metrics") echo 'smf_udm_restoration_waiting_sessions 0' ;;
  "exec deploy/pcf -c pcf -- curl "*"/registrations/amf-3gpp-access")
    if has registered || fault registration-stays; then answer 200 '{}'
    elif has withdrawn; then answer 200 '{"purgeFlag": true}'; else answer 404 '{}'; fi ;;
  "exec deploy/pcf -c pcf -- curl "*"/namf-comm/v1/ue-contexts/imsi-"*)
    set_ created
    if fault create-404; then answer 404 '{"error": {"cause": "CONTEXT_NOT_FOUND"}}'
    elif fault create-plain; then answer 403 '{"cause": "HANDOVER_FAILURE"}'
    else answer 403 '{"error": {"status": 403, "cause": "HANDOVER_FAILURE"}}'; fi ;;
  "get pods -l app.kubernetes.io/name in (amf,ausf,gnb,nssf,pcf,smf,udm,udr) -o jsonpath="*)
    for nf in amf ausf gnb nssf pcf smf udm udr; do # one without a pod is not in the answer
      if ! has "off-${nf}" && ! has "${nf}-off"; then printf '%s=%s ' "${nf}" "$(if [[ "${nf}" == smf ]] && fault restarted; then echo 1; else cat "${STUB}/${nf}-restarts" 2>/dev/null || echo 0; fi)"; fi
    done ;;
  *) echo "unexpected: kubectl $*" | tee -a "${FILES}/unexpected" >&2; exit 1 ;;
esac
STUB

restored() { # DIR: the NFs have their configuration back, and the first UE is on
  cmp -s "${T}/amf.yaml" "$1/stub/amf.yaml" && cmp -s "${T}/pcf.yaml" "$1/stub/pcf.yaml" \
    && [[ -e "$1/stub/first" && ! -e "$1/stub/threshold" && ! -e "$1/stub/udm-off" && ! -e "$1/stub/udr-off" ]] || return 1
  # These are changed by some of the cases only.
  local f
  for f in nssf gnb; do [[ ! -e "$1/stub/${f}.yaml" ]] || cmp -s "${T}/${f}.yaml" "$1/stub/${f}.yaml" || return 1; done
  for f in off-amf off-gnb off-nssf off-smf on-smf-nsi-1 on-smf-nsi-2 on-smf-nsi-3 on-nrf-2 others no-cli-there fast fenced-by-policy; do [[ ! -e "$1/stub/${f}" ]] || return 1; done
  [[ ! -e "$1/stub/udm.yaml" ]] || { cmp -s "${T}/udm.yaml" "$1/stub/udm.yaml" && [[ "$(cat "$1/stub/level")" == info ]]; }
}
passes plmns resync guti paged dnn slice sos policy ambr area barred withdrawn silent create congestion \
  steering update replaced result purge outage emergency loss takeover framed nested quiet configured slice-groups instances other-nrf nsag report \
  rules group static qos ended idle rat setup forbidden limited restricted restore ambr-number-kinds mico edrx
restored "${T}/good" && ok "the NFs get their configuration back" || nok "the NFs' configuration"
# `idle` ends with the UDM off, and `rat` comes after it.
run left-off all not-released
grep -q '^FAIL idle: .*ue-core has not released its session' "${T}/left-off/log" && grep -q '^PASS rat: ' "${T}/left-off/log" \
  && ok "an NF that a case leaves off is there for the next one" || nok "an NF that a case leaves off"
left() { # FAULT CASE SEEN CASE...: CASE ends in the middle, and each CASE after it finds all as it was
  local fault="$1" case="$2" seen="$3" c d="${T}/left-$1" missing=""; shift 3
  grep -q "^FAIL ${case}: .*${seen}\$" "${d}/log" || missing="${case}"
  for c; do grep -q "^PASS ${c}: " "${d}/log" || missing+=" ${c}"; done
  [[ -z "${missing}" ]] && restored "${d}" && ok "${fault}: what ${case} leaves is not there for $*" \
    || { nok "${fault}: what ${case} leaves:${missing}"; cat "${d}/log"; }
}
ahead < <(for f in stays-connected no-nrf-again gnb-stays; do echo "left-${f}|all|${f}"; done)
left stays-connected area 'ue-core is not idle' barred result          # the category
left stays-connected nsag 'ue-core is not idle' report              # the report of another AMF
left no-nrf-again instances 'the NRF did not start again' rules ended  # two SMFs
left gnb-stays report 'the gNB is not off' qos idle                    # a gNB without nr-cli, and its slice group
python3 - "${T}" <<'PY' && ok "what the NFs and ue-core are given" || nok "what the NFs and ue-core are given"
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
was, udm = load('udm.yaml'), load('good/scenario/udm-steer.yaml')
assert udm['udm'].pop('sor') == {'ack_ind': True, 'steering': [{'plmnId': {'mcc': '001', 'mnc': '01'}, 'accessTechList': ['NR']}]}
assert udm['udm'].pop('upu') == {'ack_ind': True, 'data': [{'defaultConfNssai': [{'sst': 1}]}]} and udm == was
was = load('good/scenario/amf-core.yaml')
asks, reports, two = (load(f'good/scenario/amf-{n}.yaml') for n in ('asks', 'reports', 'two'))
assert asks['amf'].pop('ask_nssf') == 'always' and asks == was
assert reports['amf'].pop('ask_nssf') == 'always' and reports['amf'].pop('report_slices') is True and reports == was
assert two['amf']['plmn_support'][0]['s_nssai'].pop() == {'sst': 2} and two == was
was = load('nssf.yaml')
for name, nsi, nrf in (('1', 'nsi-1', None), ('comma', 'Slice A, 1', None), ('far', 'nsi-3', 'https://nrf-2:7777')):
    nssf = load(f'good/scenario/nssf-{name}.yaml')
    (one,), (base,) = nssf['nssf']['sbi']['client']['nsi'], was['nssf']['sbi']['client']['nsi']
    assert one == {'uri': nrf or base['uri'], 'nsi_id': nsi, 's_nssai': {'sst': 1}}, one
    nssf['nssf']['sbi']['client']['nsi'] = [base]
    assert nssf == was
was = load('gnb.yaml')
for n in (7, 8):
    gnb = load(f'good/scenario/gnb-{n}.yaml')
    assert gnb.pop('slice_groups') == [{'id': n, 'slices': [{'sst': 1, 'sd': None}]}] and gnb == was
was, ue = load('ue.yaml'), load('good/scenario/ue-core.yaml')
assert ue.pop('supi')['value'] == '999700000000101' and was.pop('supi')
assert ue.pop('power_saving') == {'edrx_cycle_ms': 40960} and ue == was # of `edrx`, the last case
for case, sessions in (('ambr', []), ('dnn', [{'type': 'Ipv4', 's_nssai': {'sst': 1, 'sd': None}, 'apn': None, 'is_emergency': False}])):
    assert load(f'alone-{case}/scenario/ue-core.yaml')['sessions'] == sessions
PY
after_fault() { restored "$1"; }
fails_alone <<'FAULTS'
no-plmns|plmns|PLMNs: 0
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
registration-stays|silent|registration: 200 purgeFlag=None
create-404|create|unknown: 404 CONTEXT_NOT_FOUND
create-plain|create|unknown: 403 none
create-ends|create|registered=yes ping=no
not-congested|congestion|refused: six=no
one-ue|congestion|refused: six=no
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
no-steering|steering|steering=0/0 parameters=1/1
wrong-mac|steering|steering=1/0 parameters=1/1 refused=1
no-parameters|steering|steering=1/1 parameters=0/0
not-mute|replaced|ue-core is not mute
left-before|replaced|anew: replaced=no
subscription-left|replaced|replaced=yes subscription ended=no
no-steering|replaced|changed: steering=0/0
wrong-mac|replaced|changed: steering=1/0
with-registration|replaced|steering=1/1 registrations=1
no-parameters|update|changed: parameters=0/0
parameters-again|update|again: parameters=1/1
no-record|update|the UE parameters are not set
no-result|result|registered: 404 success=none
ausf-keeps|result|AUSF=no UDR=yes
result-stays|result|AUSF=yes UDR=no
no-smf-data|purge|session: none SMF=no
not-withdrawn|purge|ended: 403
eps-not-told|purge|AMF told=no
not-marked|purge|purgeFlag=none
still-named|purge|purgeFlag=True AMF data: 200
mark-stays|purge|again: purgeFlag=True
udm-stays|outage|the UDM is not off
not-tried|outage|failed=no
purge-lost|outage|failed=yes arrived=no
subscription-stays|outage|arrived=yes/no
registration-stays|outage|registration: 200
unknown-user|outage|AUSF 404 USER_NOT_FOUND
no-retry|outage|UDR back: registered=no
one-session|emergency|ue-core has not both sessions
no-record|emergency|the bar is not set
not-held|emergency|held=no
normal-stays|emergency|held=yes sessions=2
not-ended|emergency|ended=no registered=yes
bar-stays|emergency|stays=no registered=no
no-start|loss|ue-core did not start
no-shell|loss|the UDR did not start again
udm-not-told|loss|told=no/no/no
amf-not-told|loss|told=yes/no/yes
smf-not-told|loss|told=yes/yes/no
none-affected|loss|told=yes/yes/no
not-restored|loss|the UDR has not both registrations
still-waits|loss|waiting=some
subscriptions-gone|loss|change=no
other-line|loss|unreadable=no
always-told|loss|normal: told=yes
state-ends|loss|damaged: told=yes/yes/yes restored=yes waiting=none unreadable=no; missing: told=yes/yes/yes restored=yes waiting=none change=yes; normal: told=yes restored=yes; ue-core: registered=yes ping=yes
udr-runs-on|loss|the UDR did not start again
udr-crashes|loss|the UDR did not start again
no-answer|loss|registered=yes ping=no
old-accepted|takeover|older: 200 None second
new-refused|takeover|new: 403 INVALID_GUAMI first
forgets|takeover|UDM anew: 200 None third
members-kept|takeover|members=1
no-route|framed|sm-data: 200 none
no-breakout|framed|selection: 200 none
no-answer|framed|ping=no
no-policy-data|nested|the policy data is not stored
any-depth|nested|65: 204
half-depth|nested|64: 400
identity-logged|quiet|identities=2
always-loud|quiet|requests=2
amf-names-it|quiet|identities=2; info
no-gnb|quiet|pages=no
no-debug|quiet|ueau=no uecm=no sdm=no names=0
both-logged|quiet|SUCI with SUPI=1
not-configured|configured|one is served: allowed 1, rejected /2, configured ;
rejected-in-plmn|configured|rejected 2/
one-of-two|configured|both: allowed 1, rejected
only-when-rejected|configured|both: allowed 1, 2, rejected /, configured
no-groups|slice-groups|none in common: 200 none,
groups-ignored|slice-groups|none in common: 200 1:1 2:2, allowed 1, 2, rejected /, configured 2;
groups-reject|slice-groups|rejected 2/
not-configured|slice-groups|allowed 1, rejected /, configured ;
one-of-two|slice-groups|one in common: 200 1:1 2:1+2, allowed 1, rejected
only-when-rejected|slice-groups|one in common: 200 1:1 2:1+2, allowed 1, 2, rejected /, configured ;
groups-unknown|slice-groups|one is served: allowed 1, rejected /2, configured 2
no-smfs|instances|the SMFs did not start
no-lists|instances|at the NRF: 200 None
no-upf|instances|at the NRF: UNDISCOVERABLE
any-smf|instances|nsi-1: smf no
comma|instances|Slice A, 1: smf no
smf-stays|instances|without it: no session
no-nrf-again|instances|the NRF did not start again
other-first|instances|without it: smf-nsi-1 no
not-logged|instances|nsi-1: smf-nsi-1 no
no-session|instances|nsi-1: no session
no-smfs|other-nrf|smf-nsi-3 is not at nrf-2
no-upf|other-nrf|smf-nsi-3 is not at nrf-2
at-both|other-nrf|own NRF: 200
nrf-not-asked|other-nrf|may ask: smf asked=no
any-nrf|other-nrf|may not: smf-nsi-3 asked=yes said=no
not-named|other-nrf|asked=no said=no
no-answer|other-nrf|ping=no
report-refused|nsag|connected: 403
not-told-groups|nsag|connected: 200 , again 0
told-again|nsag|again 1
groups-stay|nsag|gone  with 0
no-new-nssai|nsag|gone none with 0
idle-paged|nsag|idle: pages=2 told=0
idle-told|nsag|told=2
stays-connected|nsag|ue-core is not idle
subscription-kept|nsag|AMF off: subscriptions=1
no-report|report|the AMF has not reported
not-told-groups|report|group ;
group-stays|report|gNB anew: reported=yes group 7 on 1, 8 on 1
not-again|report|NSSF anew: no
report-stays|report|then yes
gnb-stays|report|the gNB is not off
no-gnb-again|report|the AMF has not reported
both-rules|rules|rules=2 named=yes
not-named|rules|rules=1 named=no
any-session-id|rules|257: 201 none
policy-gone|rules|policy: 404 ping=yes
no-answer|rules|policy: 200 ping=no
no-groups|group|subscribed: 400
deaf|group|member: 0/0
any-group|group|left: 1/1
not-back|group|back: 0/0
not-read|group|the SMF has not read the groups
not-removed|group|removed: 404
not-released|group|ue-core has no other session
no-record|group|the groups are not changed
from-pool|static|first: 10.45.0.3
shared-address|static|second: refused=no from 30 to 62 s=no sessions=2
no-timer|static|refused=yes from 30 to 62 s=no
long-timer|static|refused=yes from 30 to 62 s=no
not-released|static|ue-core has not released its session
address-kept|static|after the release:  ping=
no-answer|static|first: 10.45.200.7 ping=no
not-modified|qos|commands=0 sent=0 confirmed=0
sent-twice|qos|commands=1 sent=2 confirmed=2
no-gnb|qos|idle: paged=no
no-answer|qos|5QI=7 ping=no
stays-connected|qos|ue-core is not idle
not-mute|qos|ue-core is not idle, or not mute
stays-mute|qos|ue-core is still mute
five-qi-lost|qos|back: 5QI=7 Session-AMBR=50/40
rates-lost|qos|back: 5QI=8 Session-AMBR=
no-record|qos|the 5QI is not changed
not-released|ended|ue-core has not released its session
not-told-of-end|ended|by the UE: told=0
told-anyway|ended|asked=1 told=1 refused=1
stays-connected|idle|ue-core is not idle
no-shell|idle|the UDR did not start again
smf-not-told|idle|told=no restored=yes
none-affected|idle|told=no restored=yes
smf-not-restored|idle|told=yes restored=no
two-subscriptions|idle|notifications=2
not-notified|idle|notifications=0
no-record|idle|the Session-AMBR is not changed
udm-stays|idle|the UDM is not off
not-released|idle|ue-core has not released its session
registration-kept|idle|back: registration=200
no-rat|rat|redcap: true: NR NR_REDCAP
udr-without-rat|rat|redcap: true: NR_REDCAP NR no
no-access-type|rat|NR_REDCAP NR_REDCAP no access type=1
no-gnb|mico|active: paged=no
no-answer|mico|active: paged=yes ping=no
stays-connected|mico|ue-core is not idle
no-sleep|mico|ue-core does not sleep
not-refused|mico|asleep: refused=no
not-extended|mico|refused=yes buffers=no
paged-asleep|mico|buffers=yes pages=1
stays-away|mico|pages=0 back=no
packet-lost|mico|back=yes ping=no
short-wait|mico|after more than 60 s=no
paged-twice|mico|paged twice=yes
not-mute|mico|ue-core is not idle, or not mute
not-late|mico|gone: late=no
early-gone|mico|late=yes registration=404
never-gone|mico|4 minutes later=200
no-edrx|edrx|40.96 s: given=no
never-paged|edrx|in a window: never paged at once
always-paged|edrx|between two: never refused
gnb-ignores|edrx|in a window: gNB=no
not-extended|edrx|between two: buffers=no
packet-lost|edrx|buffers=yes ping=no
no-answer|edrx|in a window: gNB=yes ping=no
long-default|edrx|10.24 s: given=no
refused-default|edrx|paged at once=2/3
stays-connected|edrx|ue-core is not idle
no-capture|setup|no capture: no packet socket
early-ambr|setup|registered: ambr=1000000000/1000000000
no-list|setup|registered: nothing
no-ambr|setup|first session: none
not-split|setup|setup: 3 line(s) of its capture were not read, see setup.n2
ambr-twice|setup|second: 1000000000/1000000000
other-rfsp|setup|policy: ambr=50000000/40000000 rfsp=8
no-priority|setup|registered: ambr=none rfsp=none
no-policy-data|setup|the policy data is not stored
stays-connected|setup|ue-core is not idle
no-emergency|forbidden|emergency: registered=no
bar-later|forbidden|connected: nothing registered=yes
other-bar|forbidden|connected: cause=11 registered=no
bar-forgotten|forbidden|back: nothing registered=yes
no-record|forbidden|the area is not forbidden
no-emergency|limited|refused: cause=15; emergency: registered=no
other-bar|limited|refused: cause=11
not-told|restricted|connected: UE=nothing gNB=nothing
gnb-not-told|restricted|connected: UE=not:000001 gNB=none
stays-connected|restricted|ue-core is not idle
paged-anyway|restricted|refused=no pages=1
still-fenced|restricted|ended: ping=no
list-stays|restricted|ended: ping=yes UE=none
accept-without-area|restricted|anew: UE=none gNB=not:000001
not-restricted|restricted|session sent back=no
stays-connected|restore|ue-core is not idle
no-shell|restore|the UDR did not start again
amf-not-told|restore|idle: told=no
still-waits|restore|has no registration at the UDR
subscriptions-gone|restore|idle: told=yes restored=yes notifications=0
two-subscriptions|restore|idle: told=yes restored=yes notifications=2
udm-stays|restore|the UDM is not off
told-once|restore|UDM back: told=no
no-answer|restore|registered=yes ping=no
long-is-zero|ambr-number-kinds|NumberLong: UE 200 {'uplink': '0 Mbps', 'downlink': '0 Mbps'}
double-is-zero|ambr-number-kinds|Double: UE 200 {'uplink': '0 Mbps', 'downlink': '0 Mbps'}
no-ambr|ambr-number-kinds|gNB= session
session-ignored|ambr-number-kinds|gNB=500000000/400000000 session
FAULTS
grep -q '^PASS result: ' <(run removal-noted result removal-noted; cat "${T}/removal-noted/log") && ok "a result that is marked as removed" || nok "a result that is marked as removed"
stops_all <<'STOPS'
two-policies|has not the lines to change
two-udms|udm.yaml has not the line to change
two-nssfs|nssf.yaml or gnb.yaml has not the lines to change
no-cli|the gNB does not get nr-cli
no-seed|FAIL plmns: ue-core did not start
restarted|containers restarted, or are not there: amf=0 ausf=0 gnb=0 nssf=0 pcf=0 smf=1
STOPS
[[ ! -e "${T}/unexpected" ]] && ok "no other request" || { nok "other requests"; sort "${T}/unexpected" | uniq -c | head; }
finish
