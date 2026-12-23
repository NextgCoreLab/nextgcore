#!/usr/bin/env bash
# Acceptance run of demo d445e-nwdaf-hfl (nextgsim#482), called by
# k8s/demo-check.sh with NAMESPACE, DEMO_KEY, DEMO_MODE, DEMO_VARIANT and OUT set.
#
#   DEMO_MODE    federated | local-only | off
#   DEMO_VARIANT (federated only) delay-notified | delay-silent: client 2 is late
#                in round 3 and says so, or says nothing;
#                c2-no-fl: client 2 has no FL capability (the negative control)
#
# The run:
#   1. stops the four NWDAFs, writes the variant into client 2's config and
#      starts the server and the clients again, so every run starts from fresh
#      logs and round 1;
#   2. copies the public JWK each publishes into the NRF's trust store
#      (d445e-cca-trusted) and waits for the kubelet to sync it into the NRF pod.
#      The private keys stay in their pods;
#   3. starts the consumer, which sets the run off, and trusts its JWK too;
#   4. polls the four logs until docker/rust/configs/demo-d445e/chain.py's chain
#      for the arm holds, or D445E_TIMEOUT s (default 420) pass. An arm whose
#      point is that nothing happens is watched D445E_HOLD s (default 60) more;
#   5. checks the NRF's discovery answer, and that the model and the training
#      service each refuse a request with no access token;
#   6. asserts the chain on the final logs.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing
# published. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHAIN="$(cd "${here}/../../../.." && pwd)/docker/rust/configs/demo-d445e/chain.py"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${D445E_POLL:-5}"
VARIANT="${DEMO_VARIANT:-}"
SRV=nwdaf-fl-server C1=nwdaf-fl-c1 C2=nwdaf-fl-c2 CONS=nwdaf-hfl-consumer
ALL=("${SRV}" "${C1}" "${C2}" "${CONS}")
SELECTOR="app.kubernetes.io/name in (${SRV},${C1},${C2},${CONS})"
TRUSTED=/etc/nextgcore/cca-trusted
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }

case "${DEMO_MODE}:${VARIANT}" in
  federated: | local-only: | off:) ARM="${DEMO_MODE}" ;;
  federated:delay-notified | federated:delay-silent | federated:c2-no-fl) ARM="${VARIANT}" ;;
  *) die "no arm for mode '${DEMO_MODE}' with variant '${VARIANT}'" ;;
esac
mkdir -p "${S}/jwk" || die "cannot write ${S}"

id_of() {
  case "$1" in
    "${SRV}") echo d445e000-0482-4000-8000-00000000f001 ;;
    "${C1}") echo d445e000-0482-4000-8000-00000000c001 ;;
    "${C2}") echo d445e000-0482-4000-8000-00000000c002 ;;
    "${CONS}") echo d445e000-0482-4000-8000-00000000a001 ;;
  esac
}
# wait_for SECS CMD...: until CMD succeeds.
wait_for() {
  local end=$(($(date +%s) + $1)); shift
  until "$@" >/dev/null 2>&1; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}
start() {
  local d
  "${K[@]}" scale "${@/#/deployment/}" --replicas=1 >/dev/null || die "cannot start $*"
  for d in "$@"; do
    "${K[@]}" rollout status "deployment/${d}" --timeout=180s >/dev/null || die "${d} did not become ready"
  done
}
# take_jwk NF: its published JWK into $S/jwk, public part only.
take_jwk() {
  local id f
  id="$(id_of "$1")"; f="${S}/jwk/${id}.jwk"
  wait_for 120 "${K[@]}" exec "deploy/$1" -c nwdaf -- test -s "/run/cca/public/${id}.jwk" \
    || die "$1 published no JWK within 120 s"
  "${K[@]}" exec "deploy/$1" -c nwdaf -- cat "/run/cca/public/${id}.jwk" >"${f}" 2>/dev/null
  python3 - "${f}" "${id}" <<'PY' || { rm -f "${f}"; die "what $1 published is not its public EC JWK"; }
import json, sys
try:
    jwk = json.load(open(sys.argv[1]))
except ValueError:
    sys.exit(1)
ok = isinstance(jwk, dict) and jwk.get('kty') == 'EC' and jwk.get('kid') == sys.argv[2]
sys.exit(0 if ok and jwk.get('x') and jwk.get('y') and 'd' not in jwk else 1)
PY
}
synced() {
  local f
  for f in "${S}"/jwk/*.jwk; do
    "${K[@]}" exec deploy/nrf -c nrf -- cat "${TRUSTED}/${f##*/}" 2>/dev/null | cmp -s - "${f}" || return 1
  done
}
# trust: every JWK taken so far into the NRF's trust store.
trust() {
  "${K[@]}" create configmap d445e-cca-trusted --from-file="${S}/jwk" --dry-run=client -o yaml \
    | "${K[@]}" replace -f - >/dev/null || die "cannot write d445e-cca-trusted"
  wait_for 180 synced || die "the NRF pod does not see the JWKs after 180 s"
}
capture() {
  local d
  for d in "${ALL[@]}"; do
    "${K[@]}" logs "deploy/${d}" -c nwdaf --timestamps >"${S}/${d}.log" 2>/dev/null || : >"${S}/${d}.log"
  done
}
chain() { python3 "${CHAIN}" --arm "${ARM}" --dir "${S}" "$@"; }

# --- 1. a fresh start ----------------------------------------------------------------
"${K[@]}" scale "${ALL[@]/#/deployment/}" --replicas=0 >/dev/null || die "cannot stop the NWDAFs"
gone() { [[ -z "$("${K[@]}" get pods -l "${SELECTOR}" -o name)" ]]; }
wait_for 120 gone || die "the old NWDAF pods did not go away"
if [[ -n "${VARIANT}" ]]; then
  "${K[@]}" get configmap "${C2}-config" -o json >"${S}/c2-config.json" || die "cannot read ${C2}-config"
  python3 - "${VARIANT}" "${S}/c2-config.json" >"${S}/c2-config.new.json" <<'PY' || die "cannot write the variant into ${C2}-config"
import json, sys
import yaml
variant, path = sys.argv[1:]
cm = json.load(open(path))
key, = cm['data']
cfg = yaml.safe_load(cm['data'][key])
nwdaf = cfg['nwdaf']
if variant == 'c2-no-fl':
    # The seeded shard belongs to the FL client, and nwdafd refuses it alone.
    del nwdaf['fl'], nwdaf['hfl_data']
else:
    # Over the server's max_response_time_s (10): 13 s fit the one extension the
    # client asks for, and 20 s of silence do not.
    kind = variant[len('delay-'):]
    nwdaf['hfl_data']['delay'] = {'round': 3, 'kind': kind, 'secs': {'notified': 13, 'silent': 20}[kind]}
cm['data'][key] = yaml.safe_dump(cfg, sort_keys=False)
json.dump(cm, sys.stdout)
PY
  "${K[@]}" replace -f "${S}/c2-config.new.json" >/dev/null || die "cannot apply the variant"
  say "variant ${VARIANT}: written into ${C2}-config"
fi
start "${SRV}" "${C1}" "${C2}"

# --- 2. the NRF trusts the server and the clients --------------------------------------
for d in "${SRV}" "${C1}" "${C2}"; do take_jwk "${d}"; done
trust
say "the NRF sees the JWKs of the server and both clients"

# --- 3. the consumer ----------------------------------------------------------------------
start "${CONS}"
take_jwk "${CONS}"
trust
say "the consumer is up and trusted"

# --- 4. wait for the chain -------------------------------------------------------------
# off has nothing to wait for but the capture; the hold below is its observation.
holds() { capture; chain; }
if wait_for "${D445E_TIMEOUT:-420}" holds; then
  case "${ARM}" in
    local-only | off)
      say "the ${ARM} chain holds; watching ${D445E_HOLD:-60} s more"
      sleep "${D445E_HOLD:-60}"
      ;;
  esac
fi
capture

# --- 5. the NRF's view, and the bearer check ----------------------------------------------
"${K[@]}" exec "deploy/${SRV}" -c nwdaf -- sh -c \
  "curl -s --http2 --cacert /etc/nextgcore/certs/ca.crt --max-time 10 'https://nrf:7777/nnrf-disc/v1/nf-instances?target-nf-type=NWDAF&requester-nf-type=NWDAF'" \
  >"${S}/profiles.json" 2>/dev/null || die "the NRF discovery request failed"
no_token() { # DEPLOYMENT SERVICE
  "${K[@]}" exec "deploy/$1" -c nwdaf -- sh -c \
    "curl -s --http2-prior-knowledge --max-time 10 -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' --data '{}' http://127.0.0.1:7777/$2/v1/subscriptions" 2>/dev/null
}
for t in "${SRV} nnwdaf-mlmodelprovision" "${C1} nnwdaf-mlmodeltraining"; do
  read -r d svc <<<"${t}"
  code="$(no_token "${d}" "${svc}")"
  echo "${d} ${svc} ${code}" >>"${S}/no-token.txt"
  [[ "${code}" == 401 ]] || die "${svc} at ${d} answered ${code} to a request with no access token, expected 401"
done

# --- 6. assertions -------------------------------------------------------------------------
"${K[@]}" get pods -l "${SELECTOR}" \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.containerStatuses[0].restartCount}{"\n"}{end}' >"${S}/restarts.txt"
[[ "$(awk '$2 == 0' "${S}/restarts.txt" | wc -l | tr -d ' ')" == 4 ]] \
  || die "expected four NWDAF pods that never restarted: $(tr '\n' ' ' <"${S}/restarts.txt")"
chain --profiles "${S}/profiles.json" --facts "${S}/facts.txt" 2>&1 | tee "${S}/chain.txt"
[[ ${PIPESTATUS[0]} == 0 ]] || die "the ${ARM} chain does not hold (above)"
say "PASS (${ARM}): $(tr '\n' ' ' <"${S}/facts.txt")"
