#!/usr/bin/env bash
# Self-tests of verify-tls, no cluster (CI runs every overlay's):
#   1. tls.sh with a stub curl: the certificates are of the CA they should be of, and
#      after the run the files are what the last step wants;
#   2. scenario.sh against a stub kubectl: it passes when every step gives what cases.txt
#      says, one case can be run alone, and it fails on each step that gives something
#      else or nothing, on a run that breaks off, and on a restarted container;
#   3. the render: not started by the base, no Service, no privilege.
# Needs kubectl (kustomize only), openssl and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

# --- 1. tls.sh -----------------------------------------------------------------------
mkdir -p "${T}/pki" "${T}/curl" "${T}/kubectl"
printf '#!/bin/sh\necho 200\n' >"${T}/curl/curl"
chmod +x "${T}/curl/curl"
tls() { PATH="${T}/curl:${PATH}" VERIFY_PKI="${T}/pki" VERIFY_SETTLE=0 bash "${here}/tls.sh" "$1"; }
of() { openssl verify -CAfile "${T}/pki/$1.crt" "${T}/pki/$2.crt" >/dev/null 2>&1; }
revoked() { openssl crl -in "${T}/pki/nf/crl/$1.crl" -noout -text | grep -c 'Serial Number:'; }
tls init && ok "tls.sh init" || nok "tls.sh init"
of servers server1 && of servers server2 && of clients1 good && of clients1 other && of clients2 new \
  && ! of clients1 new && ok "each certificate is of its CA" || nok "each certificate is of its CA"
[[ "$(revoked clients1) $(revoked clients2)" == "0 0" ]] && ok "nothing is revoked at first" || nok "nothing is revoked at first"
tls run >"${T}/steps" && ok "tls.sh run" || nok "tls.sh run"
[[ "$(cut -d' ' -f1 "${T}/steps" | xargs)" == "$(grep -vE '^(#|$)' "${here}/cases.txt" | cut -d' ' -f1 | xargs)" ]] \
  && ok "the steps are those of cases.txt" || nok "the steps are those of cases.txt"
cmp -s "${T}/pki/server2.crt" "${T}/pki/nf/server.crt" && cmp -s "${T}/pki/server2.key" "${T}/pki/nf/server.key" \
  && cmp -s "${T}/pki/clients2.crt" "${T}/pki/nf/client-ca.crt" && ok "the files are changed" || nok "the files are changed"
openssl crl -in "${T}/pki/nf/crl/clients1.crl" -noout -text | grep -q 'Serial Number: 0C' && [[ "$(revoked clients1)" == 1 ]] \
  && ok "the client \`other\` is revoked" || nok "the client \`other\` is revoked"

# --- 2. scenario.sh ----------------------------------------------------------------------
cat >"${T}/kubectl/kubectl" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *" scale "* | *" rollout "*) ;;
  *" logs "*) echo 'SBI HTTP/2 HTTPS server listening' ;;
  *" exec "*) cat "${STUB_DIR}/seen"; exit "$(cat "${STUB_DIR}/exit")" ;;
  *" get pods "*) cat "${STUB_DIR}/restarts" ;;
  *) echo "stub kubectl: $*" >&2; exit 1 ;;
esac
STUB
chmod +x "${T}/kubectl/kubectl"
export STUB_DIR="${T}"
reset() {
  grep -vE '^(#|$)' "${here}/cases.txt" | tr -s ' ' >"${T}/seen"
  echo 0 >"${T}/exit"
  echo 'nrf=0 peer=0 ' >"${T}/restarts"
}
run() { PATH="${T}/kubectl:${PATH}" NAMESPACE=test OUT="${T}/out" VERIFY_POLL=0 VERIFY_CASE="$1" bash "${here}/scenario.sh" >"${T}/log" 2>&1; }
reset
run all && ok "every step as expected passes" || nok "every step as expected passes"
run nothing && nok "an unknown case fails" || ok "an unknown case fails"
steps="$(cut -d' ' -f1 "${T}/seen" | xargs)"
for step in ${steps}; do
  reset
  sed "s/^\(${step} .*\) [0-9]*$/\1 500/" "${T}/seen" >"${T}/other" && mv "${T}/other" "${T}/seen"
  run all && nok "${step}: another answer fails" || ok "${step}: another answer fails"
  run "${step}" && nok "${step} alone fails too" || ok "${step} alone fails too"
  other=start; [[ "${step}" != start ]] || other=half
  run "${other}" && ok "${other} alone passes then" || nok "${other} alone passes then"
  grep -v "^${step} " "${T}/seen" >"${T}/other" && mv "${T}/other" "${T}/seen"
  run all && nok "${step}: nothing seen fails" || ok "${step}: nothing seen fails"
done
reset; echo 1 >"${T}/exit"
run all && nok "a run that breaks off fails" || ok "a run that breaks off fails"
reset; echo 'nrf=1 peer=0 ' >"${T}/restarts"
run all && nok "a restarted NF fails" || ok "a restarted NF fails"

# --- 3. the render -----------------------------------------------------------------------
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/tls.sh" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
assert not any(d['kind'] == 'Service' and d['metadata']['name'] == 'tls-verify' for d in docs)
assert get('ConfigMap', 'verify-tls-script')['data']['tls.sh'] == open(sys.argv[2]).read()
d = get('Deployment', 'tls-verify')
assert d['spec']['replicas'] == 0
pod = d['spec']['template']['spec']
assert not pod.get('hostNetwork') and all('emptyDir' in v or 'configMap' in v for v in pod['volumes'])
for c in pod['initContainers'] + pod['containers']:
    assert 'securityContext' not in c and c['resources']['limits'], c['name']
nrf = next(c for c in pod['containers'] if c['name'] == 'nrf')
assert '--mtls' in nrf['args'] and '127.0.0.1' in nrf['args'], nrf['args']
env = {e['name']: e['value'] for e in nrf['env']}
assert env['NEXTGCORE_SBI_TLS_CRL'] == '/pki/nf/crl' and 'NEXTGCORE_SBI_TLS_CRL_POLICY' not in env
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
