#!/usr/bin/env bash
# Self-tests of DTLS on N2 in the deployments, no cluster (CI runs every overlay's):
#   1. docker/rust/certs/generate-n2-certs.sh and what compose-n2-init.sh makes of it;
#   2. deploy/eks/lib/n2_dtls.py: what it puts into a render, and what it refuses;
#   3. k8s/n2-tls-secrets.sh against a stub kubectl: made, kept, made anew, stamped;
#   4. scenario.sh against a stub kubectl: it passes, one case can be run alone, and each case
#      fails, alone, on every answer that is not the one it needs. What the AMF says is written
#      after amfd's source;
#   5. the render of this overlay, as deploy-eks.sh makes it.
# Needs kubectl (kustomize only), openssl and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stubs expand later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../../../.." && pwd)"
certs="${root}/docker/rust/certs"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T:?}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else nok "$1: '$2', not '$3'"; fi; }

# --- 1. the certificates ----------------------------------------------------------------------
"${certs}/generate-n2-certs.sh" --out "${T}/pki" amf gnb n2-gnb >"${T}/log" 2>&1 && ok "certificates" || { nok "certificates"; cat "${T}/log"; }
is "certificates: the files" "$(cd "${T}/pki" && echo *)" "amf.crt amf.key ca.crt ca.key gnb.crt gnb.key n2-gnb.crt n2-gnb.key"
is "certificates: the keys are the owner's alone" "$(find "${T}/pki" -name '*.key' -perm 600 | grep -c .)" 4
is "certificates: and so is the directory" "$(find "${T}/pki" -maxdepth 0 -perm 700 | grep -c .)" 1
is "certificates: PKCS#8" "$(cat "${T}"/pki/*.key | grep -c '^-----BEGIN PRIVATE KEY-----$')" 4
text() { openssl x509 -in "${T}/pki/$1.crt" -noout -text; }
fits() { openssl verify -purpose "$2" -CAfile "${T}/pki/ca.crt" "${T}/pki/$1.crt" >/dev/null 2>&1; }
fits amf sslserver && ! fits amf sslclient && ok "certificates: amf is a server only" || nok "certificates: amf is a server only"
fits gnb sslclient && ! fits gnb sslserver && ok "certificates: a gNB is a client only" || nok "certificates: a gNB is a client only"
is "certificates: the name" "$(text n2-gnb | grep -o 'DNS:.*')" DNS:n2-gnb.n2.example
text ca | grep -q 'CA:TRUE, pathlen:0' && text gnb | grep -q 'CA:FALSE' && ok "certificates: no CA below the CA" || nok "certificates: no CA below the CA"
gen_refuses() { # WHAT TEXT ARGUMENT...
  local what="$1" text="$2"; shift 2
  if "${certs}/generate-n2-certs.sh" "$@" >"${T}/log" 2>&1; then nok "${what}: accepted"; else
    grep -qF -- "${text}" "${T}/log" && ok "certificates: ${what}" || { nok "certificates: ${what}"; cat "${T}/log"; }
  fi
}
gen_refuses "a directory in use" "is not empty" --out "${T}/pki" amf
gen_refuses "a name twice" "given twice" --out "${T}/p2" gnb gnb
gen_refuses "the name ca" "taken by a file" --out "${T}/p2" ca
gen_refuses "no DNS label" "is no DNS label" --out "${T}/p2" ../amf
gen_refuses "no name" "usage" --out "${T}/p2"

# compose-n2-init.sh, as this user: it may give a file only to itself.
init() {
  N2_SRC="${certs}" N2_AMF_CONFIG="${T}/amf-in.yaml" N2_GNB_CONFIG="${T}/gnb-in.yaml" N2_OUT="${T}/n2" \
    N2_AMF_OWNER="$(id -u):$(id -g)" N2_GNB_OWNER="$(id -u):$(id -g)" bash "${certs}/compose-n2-init.sh" >"${T}/log" 2>&1
}
issued() { cat "${T}"/n2/amf/tls.crt "${T}"/n2/gnb/tls.crt | cksum; }
mkdir -p "${T}/n2/pki" "${T}/n2/amf" "${T}/n2/gnb"
cp "${root}/docker/rust/configs/5gc/amf.yaml" "${T}/amf-in.yaml"
cp "${here}/dtls-gnb.yaml" "${T}/gnb-in.yaml"
init && ok "compose: the first start" || { nok "compose: the first start"; cat "${T}/log"; }
python3 - "${T}" <<'PY' && ok "compose: the two configurations" || nok "compose: the two configurations"
import os, sys, yaml
load = lambda *p: yaml.safe_load(open(os.path.join(sys.argv[1], *p)))
amf, was = load('n2', 'amf', 'amf.yaml'), load('amf-in.yaml')
s = amf['amf']['ngap'].pop('security')
assert amf == was
assert s == {'mode': 'required', 'certificate': '/etc/nextgcore/n2/tls.crt', 'private_key': '/etc/nextgcore/n2/tls.key',
             'ca': '/etc/nextgcore/n2/ca.crt', 'gnbs': [{'name': 'gnb.n2.example', 'gnb_id': 1}]}
gnb, was = load('n2', 'gnb', 'gnb.yaml'), load('gnb-in.yaml')
s = gnb.pop('n2_security')
assert gnb.pop('sctp_backend') == 'kernel' and gnb == was
assert s == {'mode': 'required', 'certificate': '/etc/nextgsim-n2/tls.crt', 'private_key': '/etc/nextgsim-n2/tls.key',
             'ca': '/etc/nextgsim-n2/ca.crt', 'amf_name': 'amf.n2.example'}
for d in ('amf', 'gnb'):
    assert sorted(os.listdir(os.path.join(sys.argv[1], 'n2', d))) == ['%s' % f for f in sorted(['ca.crt', d + '.yaml', 'tls.crt', 'tls.key'])]
    assert os.stat(os.path.join(sys.argv[1], 'n2', d, 'tls.key')).st_mode & 0o777 == 0o400
PY
is "compose: the CA's key is gone" "$(find "${T}/n2" -name ca.key | grep -c .)" 0
sum="$(issued)"
init && is "compose: the next start keeps the certificates" "$(issued)" "${sum}" || { nok "compose: the next start"; cat "${T}/log"; }
echo broken >"${T}/n2/pki/000001/gnb.crt"
init && [[ "$(issued)" != "${sum}" ]] && openssl verify -CAfile "${T}/n2/amf/ca.crt" "${T}/n2/gnb/tls.crt" >/dev/null 2>&1 \
  && ok "compose: a certificate that cannot be used is replaced, with the CA" || { nok "compose: replaced"; cat "${T}/log"; }
sum="$(issued)"
init && is "compose: and the new ones are kept" "$(issued)" "${sum}" || { nok "compose: the new ones"; cat "${T}/log"; }
sed -i.bak '/^  ngap:$/d' "${T}/amf-in.yaml"
init && nok "compose: an amf.yaml without ngap: accepted" || { grep -qF 'has not the one line' "${T}/log" && ok "compose: an amf.yaml without ngap" || nok "compose: an amf.yaml without ngap"; }

# --- 2. n2_dtls.py ----------------------------------------------------------------------------
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 "${root}/deploy/eks/lib/n2_dtls.py" "${T}/render.yaml" >"${T}/dtls.yaml" 2>"${T}/log" && ok "n2_dtls.py" || { nok "n2_dtls.py"; cat "${T}/log"; }
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="${root}/deploy/eks/lib" python3 - "${T}/render.yaml" "${T}/dtls.yaml" <<'PY' \
  && ok "the render under DTLS, and what is refused" || nok "the render under DTLS, and what is refused"
import copy, sys, yaml
import n2_dtls
was, now = ([d for d in yaml.safe_load_all(open(f)) if d] for f in sys.argv[1:])
get = lambda docs, kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
FILES = {'certificate': '/etc/nextgcore/n2/tls.crt', 'private_key': '/etc/nextgcore/n2/tls.key', 'ca': '/etc/nextgcore/n2/ca.crt'}

amf = yaml.safe_load(get(now, 'ConfigMap', 'nextgcore-configs')['data']['amf.yaml'])
assert amf['amf']['ngap'].pop('security') == {'mode': 'required', **FILES, 'gnbs': [
    {'name': 'gnb.n2.example', 'gnb_id': 1}, {'name': 'n2-gnb.n2.example', 'gnb_id': 2}]}
assert amf == yaml.safe_load(get(was, 'ConfigMap', 'nextgcore-configs')['data']['amf.yaml'])
for cm, key in (('nextgsim-configs', 'gnb.yaml'), ('verify-n2-dtls-gnb', 'dtls-gnb.yaml')):
    gnb = yaml.safe_load(get(now, 'ConfigMap', cm)['data'][key])
    assert gnb.pop('sctp_backend') == 'kernel'
    assert gnb.pop('n2_security') == {'mode': 'required', **FILES, 'amf_name': 'amf.n2.example'}
    assert gnb == yaml.safe_load(get(was, 'ConfigMap', cm)['data'][key])
# plain-gnb: not mounted, so left alone; gNB ID 3, which the AMF does not list, and else the same.
own = get(was, 'ConfigMap', 'verify-n2-dtls-gnb')['data']
assert get(now, 'ConfigMap', 'verify-n2-dtls-gnb')['data']['plain-gnb.yaml'] == own['plain-gnb.yaml']
assert yaml.safe_load(own['plain-gnb.yaml']) == {**yaml.safe_load(own['dtls-gnb.yaml']), 'nci': 3 << 4, 'sctp_backend': 'kernel'}
for name in ('amf', 'gnb', 'n2-gnb'):
    pod = get(now, 'Deployment', name)['spec']['template']['spec']
    assert [v['secret'] for v in pod['volumes'] if v['name'] == 'n2-tls'] == [{'secretName': 'n2-tls-' + name, 'defaultMode': 0o440}]
    assert {'name': 'n2-tls', 'mountPath': '/etc/nextgcore/n2', 'readOnly': True} in pod['containers'][0]['volumeMounts']
    assert pod['securityContext']['fsGroup'] == 999 and not pod.get('hostNetwork')
first = lambda docs, name: get(docs, 'Deployment', name)['spec']['template']['spec']['containers'][0]
args = first(was, 'amf')['args']
assert args[-2:] == ['--sctp-backend', 'userspace'] and first(now, 'amf')['args'] == args[:-1] + ['kernel']
ports = lambda docs: [p['protocol'] for d in docs if d['kind'] == 'Service' for p in d['spec']['ports'] if p['port'] == 38412] \
    + [p['protocol'] for p in first(docs, 'amf')['ports'] if p['containerPort'] == 38412]
assert set(ports(was)) == {'UDP'} and set(ports(now)) == {'SCTP'} and len(ports(now)) == len(ports(was)) >= 2
# Nothing else is touched.
touched = {('ConfigMap', 'nextgcore-configs'), ('ConfigMap', 'nextgsim-configs'), ('ConfigMap', 'verify-n2-dtls-gnb'),
           ('Deployment', 'amf'), ('Deployment', 'gnb'), ('Deployment', 'n2-gnb'), ('Service', 'amf')}
assert len(was) == len(now) and {(a['kind'], a['metadata']['name']) for a, b in zip(was, now) if a != b} == touched

def edited(change):
    docs = copy.deepcopy(was)
    change(docs)
    return docs
def gnb_config(old, new):
    def change(docs):
        data = get(docs, 'ConfigMap', 'verify-n2-dtls-gnb')['data']
        assert old in data['dtls-gnb.yaml'], old
        data['dtls-gnb.yaml'] = data['dtls-gnb.yaml'].replace(old, new)
    return change
def refused(change, text):
    try:
        n2_dtls.apply(edited(change))
    except SystemExit as e:
        assert text in str(e), e
    else:
        raise AssertionError('not refused: ' + text)
AMF = '- address: amf\n    port: 38412\n'
refused(gnb_config(AMF, AMF + '  - address: 192.0.2.7\n    port: 38412\n'), 'n2-gnb has more than one AMF')
refused(gnb_config('tac: 1', 'tac: 1\nn2_security: {mode: "off", external_protection: true}'), 'has n2_security already')
refused(lambda docs: docs.append({**copy.deepcopy(get(docs, 'Deployment', 'amf')), 'metadata': {'name': 'amf-b'}}), 'one AMF')
refused(lambda docs: docs.remove(get(docs, 'Deployment', 'amf')), 'one AMF')
refused(lambda docs: get(docs, 'ConfigMap', 'verify-n2-dtls-gnb')['data'].clear(), 'n2-gnb has 0 config files')
def secured(docs):
    data = get(docs, 'ConfigMap', 'nextgcore-configs')['data']
    data['amf.yaml'] = data['amf.yaml'].replace('  ngap:\n', '  ngap:\n    security: {external_protection: true}\n')
refused(secured, 'has amf.ngap.security already')
refused(lambda docs: [docs.remove(get(docs, 'Deployment', d)) for d in ('gnb', 'n2-gnb')], 'no gNB of its AMF')
# A gNB with another AMF stays as it is, and `userspace` is replaced.
docs = edited(gnb_config('address: amf', 'address: 127.0.0.1'))
before = copy.deepcopy(get(docs, 'ConfigMap', 'verify-n2-dtls-gnb'))
assert [g['gnb_id'] for g in n2_dtls.apply(docs)] == [1] and get(docs, 'ConfigMap', 'verify-n2-dtls-gnb') == before
assert not any(v['name'] == 'n2-tls' for v in get(docs, 'Deployment', 'n2-gnb')['spec']['template']['spec']['volumes'])
docs = edited(gnb_config('tac: 1', 'sctp_backend: userspace\ntac: 1'))
n2_dtls.apply(docs)
text = get(docs, 'ConfigMap', 'verify-n2-dtls-gnb')['data']['dtls-gnb.yaml']
assert 'userspace' not in text and yaml.safe_load(text)['sctp_backend'] == 'kernel'
# The mode of a live install, for a later run without N2_DTLS.
from live_modes import n2_dtls_mode
assert [n2_dtls_mode(d) for d in (None, get(was, 'Deployment', 'amf'), get(now, 'Deployment', 'amf'))] == ['absent', 'false', 'true']
PY

# --- 3. n2-tls-secrets.sh -----------------------------------------------------------------------
mkdir "${T}/sbin" "${T}/secrets"
cat >"${T}/sbin/kubectl" <<'STUB'
#!/usr/bin/env bash
# Keeps each Secret as a file. The real kubectl makes the manifests.
case "$*" in
  "get secrets -n ns -l nextg.io/n2-tls-ca -o json") python3 -c 'import glob, json, sys
print(json.dumps({"items": [json.load(open(f)) for f in glob.glob(sys.argv[1] + "/*")]}))' "${SECRETS}" ;;
  "create secret generic "*"--dry-run=client -o yaml" | "label --local "*) exec "${REAL_KUBECTL}" "$@" ;;
  "create -f -") python3 -c 'import json, os, sys, yaml
s = yaml.safe_load(sys.stdin); assert s["metadata"]["namespace"] == "ns" and "annotations" not in s["metadata"]
s["metadata"]["creationTimestamp"] = "2026-12-26T10:00:%02dZ" % len(os.listdir(sys.argv[1]))
json.dump(s, open(os.path.join(sys.argv[1], s["metadata"]["name"]), "x"))' "${SECRETS}" ;;
  *) echo "unexpected: kubectl $*" >&2; exit 1 ;;
esac
STUB
chmod +x "${T}/sbin/kubectl"
secrets() { PATH="${T}/sbin:${PATH}" SECRETS="${T}/secrets" REAL_KUBECTL="${REAL_KUBECTL}" "${root}/k8s/n2-tls-secrets.sh" "$@" 2>"${T}/log"; }
kept() { find "${T}/secrets" -type f | grep -c .; }
v1="$(secrets ns "${T}/dtls.yaml")"
[[ "${v1}" =~ ^[0-9a-f]{16}$ ]] && ok "secrets: a version" || { nok "secrets: a version"; cat "${T}/log"; }
is "secrets: one for each pod that mounts one" "$(cd "${T}/secrets" && echo *)" "n2-tls-amf-${v1} n2-tls-gnb-${v1} n2-tls-n2-gnb-${v1}"
python3 - "${T}/secrets" <<'PY' && ok "secrets: no key of the CA" || nok "secrets: no key of the CA"
import glob, json, sys
for f in glob.glob(sys.argv[1] + '/*'):
    assert sorted(json.load(open(f))['data']) == ['ca.crt', 'tls.crt', 'tls.key']
PY
is "secrets: kept" "$(secrets ns "${T}/dtls.yaml")" "${v1}"
is "secrets: kept, and none is made" "$(kept)" 3
mv "${T}/secrets/n2-tls-gnb-${v1}" "${T}/gone"
v2="$(secrets ns "${T}/dtls.yaml")"
[[ "${v2}" =~ ^[0-9a-f]{16}$ && "${v2}" != "${v1}" ]] && ok "secrets: one is missing: a new version of all" || { nok "secrets: one is missing"; cat "${T}/log"; }
is "secrets: the old ones stay for the pods that run" "$(kept)" 5
is "secrets: the newest is kept" "$(secrets ns "${T}/dtls.yaml")" "${v2}"
v3="$(N2_DOMAIN=ran.example secrets ns "${T}/dtls.yaml")"
[[ "${v3}" =~ ^[0-9a-f]{16}$ && "${v3}" != "${v2}" ]] && ok "secrets: another domain needs new ones" || nok "secrets: another domain"
secrets ns "${T}/render.yaml" >/dev/null && nok "secrets: a render without DTLS" || ok "secrets: a render without DTLS is refused"
secrets --stamp "${v2}" "${T}/dtls.yaml" >"${T}/stamped.yaml"
python3 - "${T}/dtls.yaml" "${T}/stamped.yaml" "${v2}" <<'PY' && ok "secrets: stamped" || nok "secrets: stamped"
import sys, yaml
was, now = ([d for d in yaml.safe_load_all(open(f)) if d] for f in sys.argv[1:3])
seen = []
for a, b in zip(was, now):
    if a != b:
        t = b['spec']['template']
        assert t['metadata']['annotations']['nextg.io/n2-tls-ca'] == sys.argv[3]
        (v,) = [v for v in t['spec']['volumes'] if v['name'] == 'n2-tls']
        seen.append(v['secret']['secretName'])
assert sorted(seen) == ['n2-tls-%s-%s' % (x, sys.argv[3]) for x in ('amf', 'gnb', 'n2-gnb')], seen
PY

# --- 4. scenario.sh ------------------------------------------------------------------------------
mkdir "${T}/bin"
# Each call is 10 s later than the one before, so that a wait that fails ends at once.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
# The AMF is a log, its mode and its counters; ${FAULT} is what goes otherwise.
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" == "-n nextg-demo" ]] || { echo "namespace: $*" >&2; exit 1; }
shift 2
log() { echo "[2026-12-26T10:21:08.366Z INFO  nextgcore_amfd::ngap_path] $*" >>"${STUB}/amf.log"; }
fault() { [[ " ${FAULT} " == *" $1 "* ]]; }
get() { cat "${STUB}/$1" 2>/dev/null || echo 0; }
count() { echo $(($(get "$1") + 1)) >"${STUB}/$1"; }
set_up() { log "NG Setup successful for gNB $1 (association $2)"; count gnbs; }
n2_gnb() { # what the AMF makes of the n2-gnb that runs
  local config secret
  config="$(get config)" secret="$(get secret)"
  case "${config} ${secret}" in
    "dtls-gnb.yaml n2-tls-n2-gnb-v") fault no-second && return; count "$(fault downgraded && echo without_dtls || echo dtls)"; set_up 2 9 ;;
    "dtls-gnb.yaml n2-gnb-other-ca")
      if fault any-ca; then count dtls; set_up 2 9; else fault not-counted || count failed; fi
      ! fault served-later || set_up 2 9 ;;
    "dtls-gnb.yaml n2-tls-gnb-v")
      count dtls
      if fault any-gnb; then set_up 2 9; else count identity; log "NG Setup on association 9 refused: no entry"; fi ;;
    "plain-gnb.yaml n2-tls-n2-gnb-v")
      if [[ "$(get mode)" == required ]]; then
        if fault plain-served; then count without_dtls; set_up 3 9; else count failed; fi
      elif ! fault plain-refused; then
        count without_dtls; fault not-warned || log "gNB 3 on association 9 does not use DTLS: its N2 is not protected"; set_up 3 9
      fi ;;
    *) echo "n2-gnb: ${config} ${secret}" >&2; exit 1 ;;
  esac
}
start_amf() {
  : >"${STUB}/amf.log"
  for c in gnbs dtls failed without_dtls identity registered; do echo 0 >"${STUB}/${c}"; done
  if grep -q 'mode.*allowed' "${STUB}/patch" 2>/dev/null; then echo allowed >"${STUB}/mode"; else
    [[ "$(get mode)" == allowed ]] && fault not-back && return
    echo required >"${STUB}/mode"
  fi
  count dtls; set_up 1 1
  [[ "$(get running)" == 0 ]] || fault gnb-lost || n2_gnb
}
[[ -e "${STUB}/amf.log" ]] || start_amf
case "$*" in
  "rollout status deployment/"*) ;;
  "rollout restart deployment/amf") start_amf ;;
  "rollout restart deployment/ue") fault no-ue || count registered ;;
  "logs deploy/amf -c amf") cat "${STUB}/amf.log" ;;
  "logs deploy/n2-gnb -c gnb") echo 'gNB log' ;;
  "exec deploy/amf -c amf -- curl "*/metrics)
    echo '# TYPE amf_gnb_count gauge'
    echo "amf_gnb_count $(get gnbs)"
    for r in dtls without_dtls limit failed; do echo "amf_n2_dtls_associations_total{result=\"${r}\"} $(get "${r}")"; done
    echo "amf_n2_identity_refused_total $(get identity)"
    echo "fivegs_amffunction_rm_reginitsucc $(get registered)" ;;
  "exec deploy/amf -c amf -- cat /proc/net/sctp/assocs")
    echo ' ASSOC     SOCK   STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS'
    fault not-kernel || for i in $(seq "$(get gnbs)"); do echo " 0 0 2 1 3 0 ${i} 0 0 999 1 38412 40000 10.0.0.5 <-> *10.0.0.${i}"; done ;;
  "get deployment gnb -o jsonpath="*n2-tls*) echo n2-tls-gnb-v ;;
  "get deployment n2-gnb -o jsonpath="*n2-tls*) fault no-dtls || echo n2-tls-n2-gnb-v ;;
  "get secret n2-tls-n2-gnb-v -o jsonpath={.data.ca\\.crt}") openssl base64 -A <"${CA}" ;;
  "create secret generic n2-gnb-other-ca "*)
    for a in "$@"; do
      case "${a}" in --from-file=*) f="${a#--from-file=}"; cp "${f#*=}" "${STUB}/other-${f%%=*}" || exit 1 ;; esac
    done ;;
  "label secret n2-gnb-other-ca nextg.io/scenario=verify-n2-dtls") : >"${STUB}/labelled" ;;
  "delete secret n2-gnb-other-ca --ignore-not-found") count deleted ;;
  "patch deployment n2-gnb --type strategic -p "*)
    python3 -c 'import json, sys
p = json.loads(sys.argv[1])["spec"]; v = {v["name"]: v for v in p["template"]["spec"]["volumes"]}
assert p["replicas"] == 1 and v["config"]["configMap"]["items"][0]["path"] == "gnb.yaml"
open(sys.argv[2] + "/config", "w").write(v["config"]["configMap"]["items"][0]["key"])
open(sys.argv[2] + "/secret", "w").write(v["n2-tls"]["secret"]["secretName"])' "${*: -1}" "${STUB}" || exit 1
    echo 1 >"${STUB}/running"; n2_gnb ;;
  "scale deployment/n2-gnb --replicas=0") echo 0 >"${STUB}/running"; echo 1 >"${STUB}/gnbs" ;;
  "get configmap nextgcore-configs -o jsonpath={.data.amf\\.yaml}")
    fault no-mode && echo 'amf: {}' || echo '    security: {"mode": "required", "gnbs": []}' ;;
  "patch configmap nextgcore-configs --type merge -p "*) echo "${*: -1}" >"${STUB}/patch" ;;
  "get pods -l app.kubernetes.io/name in (amf,gnb) -o jsonpath="*)
    fault restarted && printf 'amf=0 amf=1 gnb=0 ' || printf 'amf=0 amf=0 gnb=0 ' ;;
  *) echo "unexpected: kubectl $*" >&2; exit 1 ;;
esac
STUB
chmod +x "${T}/bin/date" "${T}/bin/kubectl"

run() { # NAME CASE [FAULT]
  mkdir -p "${T}/$1/stub"
  echo 1000 >"${T}/$1/stub/clock"
  PATH="${T}/bin:${PATH}" STUB="${T}/$1/stub" CA="${T}/pki/ca.crt" FAULT="${3:-}" NAMESPACE=nextg-demo VERIFY_CASE="$2" VERIFY_POLL=0 \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
fails() { # FAULT CASES TEXT: with FAULT, these cases fail and no other, and TEXT is what was seen
  local d="fault-$1"
  if run "${d}" all "$1"; then nok "$1: the run passed"; cat "${T}/${d}/log"; return; fi
  if [[ "$(grep '^FAIL ' "${T}/${d}/log" | sed 's/^FAIL //;s/:.*//' | xargs)" == "$2" ]] \
    && [[ "$(grep -c '^PASS ' "${T}/${d}/log")" == $((5 - $(wc -w <<<"$2"))) ]] \
    && grep -qF -- "$3" "${T}/${d}/log"; then ok "$1: $2 fails, and no other"; else nok "$1"; cat "${T}/${d}/log"; fi
}
run good all && grep -qxF '[scenario] PASS: 5 case(s)' "${T}/good/log" && ok "every case passes" || { nok "every case passes"; cat "${T}/good/log"; }
sed 's/^/# /' "${T}/good/log"
g="${T}/good/stub"
grep -q 'mode.*required' "${g}/patch" && ok "the AMF gets its configuration back" || nok "the AMF's configuration"
cmp -s "${g}/other-ca.crt" "${T}/pki/ca.crt" && ! openssl verify -CAfile "${g}/other-ca.crt" "${g}/other-tls.crt" >/dev/null 2>&1 \
  && openssl x509 -in "${g}/other-tls.crt" -noout -text | grep -q 'DNS:n2-gnb.n2.example' \
  && ok "wrong-ca: the right name, and trust in the right CA" || nok "wrong-ca: its certificate"
[[ -z "$(find "${T}/good/scenario" -name '*.key')" && -e "${g}/deleted" ]] && ok "wrong-ca: no key is left" || nok "wrong-ca: a key is left"
[[ -e "${g}/labelled" ]] && ok "wrong-ca: the teardown finds the Secret by its label" || nok "wrong-ca: the Secret has no label"
for c in required wrong-ca other-gnb plain-gnb amf-restart; do
  run "alone-${c}" "${c}" && [[ "$(grep '^PASS ' "${T}/alone-${c}/log" | cut -d: -f1)" == "PASS ${c}" ]] \
    && ok "${c} alone" || { nok "${c} alone"; cat "${T}/alone-${c}/log"; }
done
while IFS='|' read -r f c text; do fails "${f}" "${c}" "${text}"; done <<'FAULTS'
no-second|required amf-restart|gnbs=1 gNB-2=0
downgraded|required amf-restart|gnbs=2 gNB-2=1 without=1
not-kernel|required|kernel=0
any-ca|wrong-ca|refused=0->0 gnbs=2
not-counted|wrong-ca|refused=0->0 gnbs=1
served-later|wrong-ca|refused=0->1 gnbs=2 set-up=2
any-gnb|other-gnb|refused=0->0 gnbs=2
plain-served|plain-gnb|gnbs=2 set-up=1; allowed: gnbs=2
plain-refused|plain-gnb|allowed: gnbs=1 without=0 warned=0
not-warned|plain-gnb|gnbs=2 without=1 warned=0
no-mode|plain-gnb|has not the one mode required
gnb-lost|amf-restart|gnbs=1 without=0
no-ue|amf-restart|registered=0
FAULTS
run not-back plain-gnb not-back && nok "the AMF does not come back: passed" || {
  grep -qF 'required again: no' "${T}/not-back/log" && ok "an AMF that does not come back fails the case" || { nok "not-back"; cat "${T}/not-back/log"; }
}
run no-dtls all no-dtls && nok "without N2_DTLS: passed" || { grep -qF 'N2_DTLS=true' "${T}/no-dtls/log" && ok "a deployment without DTLS" || nok "a deployment without DTLS"; }
run restarted required restarted && nok "a restarted container: passed" || {
  grep -qF 'containers restarted, or are not there: amf=0 amf=1' "${T}/restarted/log" && ok "a restarted container fails the run" || nok "a restarted container"
}
run nothing nothing && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

# --- 5. the render of deploy-eks.sh -----------------------------------------------------------------
# shellcheck source=/dev/null
is "profile.env turns DTLS on for this overlay alone" \
  "$(for o in verify-n2-dtls verify-n2; do (N2_DTLS=auto DEMO_OVERLAY="${o}"; source "${root}/deploy/eks/profiles/demo/profile.env"; echo "${N2_DTLS}"); done | xargs)" "true auto"
python3 - "${T}/dtls.yaml" "${T}" <<'PY' && ok "the render" || nok "the render"
import os, subprocess, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'n2-gnb')
(c,) = d['spec']['template']['spec']['containers']
assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0
assert 'securityContext' not in c and 'ports' not in c
assert c['image'] == get('Deployment', 'gnb')['spec']['template']['spec']['containers'][0]['image']
assert not any(d['kind'] == 'Service' and d['spec'].get('selector', {}).get('app.kubernetes.io/name') == 'n2-gnb' for d in docs)
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
# What the init container makes of both configurations: the pod's address, which nr-gnb needs.
(i,) = d['spec']['template']['spec']['initContainers']
assert {m['name']: m['mountPath'] for m in i['volumeMounts']} == {'config': '/template', 'config-resolved': '/etc/nextgsim'}
for key in ('dtls-gnb.yaml', 'plain-gnb.yaml'):
    text = get('ConfigMap', 'verify-n2-dtls-gnb')['data'][key]
    os.makedirs(sys.argv[2] + '/template', exist_ok=True)
    open(sys.argv[2] + '/template/gnb.yaml', 'w').write(text)
    script = i['command'][2].replace('/template/', sys.argv[2] + '/template/').replace('/etc/nextgsim/', sys.argv[2] + '/')
    subprocess.run(['sh', '-c', script], check=True, env={**os.environ, 'POD_IP': '10.0.0.9'})
    now = yaml.safe_load(open(sys.argv[2] + '/gnb.yaml'))
    assert now == {**yaml.safe_load(text), 'ngap_ip': '10.0.0.9'}
    assert '0.0.0.0' not in [now[k] for k in ('link_ip', 'ngap_ip', 'gtp_ip')]
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
