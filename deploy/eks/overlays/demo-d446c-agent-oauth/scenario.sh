#!/usr/bin/env bash
# Acceptance run of demo d446c-agent-oauth (nextgsim#485), called by
# k8s/demo-check.sh with NAMESPACE, DEMO_KEY, DEMO_MODE, DEMO_VARIANT and OUT set.
#
#   DEMO_MODE    granted | deny-default | off
#   DEMO_VARIANT (granted only)
#                no-producer      the NWDAF is stopped: no agent asks for a token
#                no-instance-map  the revert arms: an nwdaf image built with
#                af-in-type-map   reverts/485-{instance-map,type-map,verify-off}
#                no-verification  .patch, whose tag ends in revert-<patch>. Each must
#                                 make its check fail
#
# The run, once per deploy (the NRF's log is read from the deploy on):
#   1. stops the gNB and the NWDAF, so that both start with fresh logs and keys;
#   2. starts the NWDAF, puts its public JWK into the NRF's trust store
#      (d446c-cca-trusted), waits for the kubelet to sync it into the NRF pod, and
#      for the NRF to list this NWDAF and no other;
#   3. starts the gNB, whose agents ask at once, and has the NRF trust A's and B's
#      public JWKs. Until it does, it answers them invalid_client and they retry. C
#      publishes no key. The private keys never leave their pods;
#   4. waits until every agent has its outcome (D446C_TIMEOUT s, default 480), or in
#      `off` watches D446C_HOLD s (default 60);
#   5. captures the logs, the NRF's profile of the NWDAF and the NWDAF's counters, and
#      asserts chain.py's checks for the arm.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing
# published. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${D446C_POLL:-5}"
# How long a published key and its sync into the NRF pod may take. The agents ask for
# trust_timeout_s (sim-configs.yaml), which must be longer than both together.
JWK_S=120
SYNC_S=180
OUTCOME_S="${D446C_TIMEOUT:-480}"
VARIANT="${DEMO_VARIANT:-}"
TRUSTED=/etc/nextgcore/cca-trusted
NWDAF_ID=6b1d7e3c-0000-4000-8000-00000000fdaf
A_ID=d446c000-0485-4000-8000-00000000000a
B_ID=d446c000-0485-4000-8000-00000000000b
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }

REVERT=""
case "${DEMO_MODE}:${VARIANT}" in
  granted: | deny-default: | off:) ARM="${DEMO_MODE}" ;;
  granted:no-producer) ARM="${VARIANT}" ;;
  granted:no-instance-map) ARM="${VARIANT}" REVERT=485-instance-map ;;
  granted:af-in-type-map) ARM="${VARIANT}" REVERT=485-type-map ;;
  granted:no-verification) ARM="${VARIANT}" REVERT=485-verify-off ;;
  *) die "no arm for mode '${DEMO_MODE}' with variant '${VARIANT}'" ;;
esac
mkdir -p "${S}/jwk" || die "cannot write ${S}"

# A revert arm runs only on the image built with its patch, any other arm on none.
image="$("${K[@]}" get deployment nwdaf -o 'jsonpath={.spec.template.spec.containers[0].image}')" \
  || die "cannot read the nwdaf image"
tag="${image##*/}"; tag="${tag%%@*}"
if [[ "${tag}" == *:* ]]; then tag="${tag#*:}"; else tag=""; fi
if [[ -n "${REVERT}" ]]; then
  [[ "${tag}" == *"revert-${REVERT}" ]] || die "arm ${ARM} needs an nwdaf image tagged *revert-${REVERT}, got ${image}"
else
  [[ "${tag}" != *revert* ]] || die "arm ${ARM} must not run on the revert image ${image}"
fi

# wait_for SECS CMD...: until CMD succeeds.
wait_for() {
  local end=$(($(date +%s) + $1)); shift
  until "$@" >/dev/null 2>&1; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}
start() {
  "${K[@]}" scale "deployment/$1" --replicas=1 >/dev/null || die "cannot start $1"
  "${K[@]}" rollout status "deployment/$1" --timeout=180s >/dev/null || die "$1 did not become ready"
}
# take_jwks DEPLOYMENT DIRECTORY ID...: the published JWKs into $S/jwk.
take_jwks() {
  local nf="$1" dir="$2" id; shift 2
  published() { for id in "$@"; do "${K[@]}" exec "deploy/${nf}" -c "${nf}" -- test -s "${dir}/${id}.jwk" || return 1; done; }
  wait_for "${JWK_S}" published "$@" || die "${nf} did not publish the JWK of each of $* within ${JWK_S} s"
  for id in "$@"; do take_jwk "${nf}" "${dir}" "${id}"; done
}
# take_jwk DEPLOYMENT DIRECTORY ID: one of them, public part only.
take_jwk() {
  local from="$2/$3.jwk" f="${S}/jwk/$3.jwk"
  "${K[@]}" exec "deploy/$1" -c "$1" -- cat "${from}" >"${f}" 2>/dev/null
  python3 - "${f}" "$3" <<'PY' || { rm -f "${f}"; die "what $1 published for $3 is not its public EC JWK"; }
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
  "${K[@]}" create configmap d446c-cca-trusted --from-file="${S}/jwk" --dry-run=client -o yaml \
    | "${K[@]}" replace -f - >/dev/null || die "cannot write d446c-cca-trusted"
  wait_for "${SYNC_S}" synced || die "the NRF pod does not see the JWKs after ${SYNC_S} s"
}
# nrf_get PATH FILE: the NRF's answer, asked from its own pod.
nrf_get() {
  "${K[@]}" exec deploy/nrf -c nrf -- curl -sf --http2 --max-time 10 --cacert /etc/nextgcore/certs/ca.crt \
    --resolve nrf:7777:127.0.0.1 "https://nrf:7777$1" >"$2" 2>/dev/null
}
# nwdafs [ID]: the NRF lists exactly the NWDAFs named, none when none is.
nwdafs() {
  nrf_get "/nnrf-disc/v1/nf-instances?target-nf-type=NWDAF&requester-nf-type=AF" "${S}/discovery.json" || return 1
  python3 - "${S}/discovery.json" "$@" <<'PY'
import json, sys
found = [i.get('nfInstanceId') for i in json.load(open(sys.argv[1])).get('nfInstances') or []]
sys.exit(found != sys.argv[2:])
PY
}
capture() {
  local d
  for d in gnb nwdaf nrf; do
    "${K[@]}" logs "deploy/${d}" -c "${d}" --timestamps >"${S}/${d}.log" 2>/dev/null || : >"${S}/${d}.log"
  done
}

# --- 1. a fresh start ----------------------------------------------------------------
"${K[@]}" scale deployment/gnb deployment/nwdaf --replicas=0 >/dev/null || die "cannot stop the gNB and the NWDAF"
gone() { [[ -z "$("${K[@]}" get pods -l 'app.kubernetes.io/name in (nwdaf,gnb)' -o name)" ]]; }
wait_for 120 gone || die "the old gNB and NWDAF pods did not go away"

# --- 2. the NWDAF, trusted and alone -----------------------------------------------------
if [[ "${ARM}" == no-producer ]]; then
  wait_for 300 nwdafs || die "the NRF still lists an NWDAF: $(cat "${S}/discovery.json" 2>/dev/null)"
  say "the NRF lists no NWDAF"
else
  start nwdaf
  take_jwks nwdaf /run/cca/public "${NWDAF_ID}"
  trust
  wait_for 120 nwdafs "${NWDAF_ID}" || die "the NRF does not list exactly the demo NWDAF (another would grant every AF)"
  say "the NRF trusts the NWDAF and lists no other"
fi

# --- 3. the agents ---------------------------------------------------------------------
start gnb
if [[ "${ARM}" == off ]]; then
  if "${K[@]}" exec deploy/gnb -c gnb -- test -e /run/agents/public >/dev/null 2>&1; then die "the demo is off, yet an agent published a key"; fi
elif [[ "${ARM}" != no-producer ]]; then
  take_jwks gnb /run/agents/public "${A_ID}" "${B_ID}"
  keys="$("${K[@]}" exec deploy/gnb -c gnb -- ls /run/agents/public)" || die "cannot list the published keys"
  [[ "$(wc -w <<<"${keys}" | tr -d ' ')" == 2 ]] || die "expected the public keys of A and B only, got: ${keys}"
  trust
  say "the NRF trusts agents A and B"
fi

# --- 4. the outcomes ---------------------------------------------------------------------
if [[ "${ARM}" == off ]]; then
  say "watching ${D446C_HOLD:-60} s"
  sleep "${D446C_HOLD:-60}"
else
  settled() { capture; python3 -B "${here}/chain.py" --settled --dir "${S}"; }
  wait_for "${OUTCOME_S}" settled || say "not every agent has an outcome after ${OUTCOME_S} s"
fi

# --- 5. capture and assert ---------------------------------------------------------------
running=(gnb)
if [[ "${ARM}" != no-producer ]]; then
  running+=(nwdaf)
  # Before the request below, which the NWDAF counts too.
  "${K[@]}" exec deploy/nwdaf -c nwdaf -- curl -sf --max-time 10 http://127.0.0.1:9090/metrics \
    >"${S}/nwdaf-metrics.prom" 2>/dev/null || [[ "${ARM}" == off ]] || die "cannot read the NWDAF's metrics"
  nwdafs "${NWDAF_ID}" || die "the NRF no longer lists exactly the demo NWDAF"
  nrf_get "/nnrf-nfm/v1/nf-instances/${NWDAF_ID}" "${S}/profile.json" || die "cannot read the NWDAF's profile at the NRF"
  if [[ -z "${REVERT}" ]]; then
    code="$("${K[@]}" exec deploy/nwdaf -c nwdaf -- curl -s --http2-prior-knowledge --max-time 10 -o /dev/null -w '%{http_code}' \
      'http://127.0.0.1:7777/nnwdaf-analyticsinfo/v1/analytics?event-id=NF_LOAD' 2>/dev/null)"
    [[ "${code}" == 401 ]] || die "the NWDAF answered ${code} to a request with no access token, expected 401"
  fi
fi
capture
"${K[@]}" get pods -l 'app.kubernetes.io/name in (nwdaf,gnb)' \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.containerStatuses[0].restartCount}{"\n"}{end}' >"${S}/restarts.txt"
[[ "$(awk '$2 == 0' "${S}/restarts.txt" | wc -l | tr -d ' ')" == "${#running[@]}" ]] \
  || die "expected ${running[*]} never restarted: $(tr '\n' ' ' <"${S}/restarts.txt")"
python3 -B "${here}/chain.py" --arm "${ARM}" --dir "${S}" --facts "${S}/facts.txt" 2>&1 | tee "${S}/chain.txt"
[[ ${PIPESTATUS[0]} == 0 ]] || die "the checks of ${ARM} do not hold (above)"
say "PASS (${ARM}): $(tr '\n' ' ' <"${S}/facts.txt")"
