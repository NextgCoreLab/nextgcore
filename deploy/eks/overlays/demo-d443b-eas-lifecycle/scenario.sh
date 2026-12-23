#!/usr/bin/env bash
# Acceptance run of demo d443b-eas-lifecycle, Act 1 (nextgsim#472), on a deployed
# overlay: called by k8s/demo-check.sh with NAMESPACE, DEMO_KEY, DEMO_MODE,
# DEMO_VARIANT and OUT set, and PLATFORM (OPENSHIFT_PROJECT) as for the deploy.
# It drives the cluster and captures into $OUT/scenario; every assertion is in
# analyze.py (self-test: test-scenario.sh). Everything goes through kubectl
# exec/logs: no port-forward, nothing published.
#
# Arms (DEMO_MODE, DEMO_VARIANT):
#   lifecycle              the UE asks for eas-ar, which is not running; eesd
#                          triggers it, holds the answer, and answers with the
#                          EAS once it has registered; one job runs on it.
#   lifecycle-sub          the same through a discovery subscription: the answer
#                          is the notification.
#   lifecycle no-standin   nobody reads the spool: eesd waits wait_ms and answers
#                          INSTANTIABLE, with no EAS. No job runs.
#   control                the UE does not offer the trigger: a plain miss (204),
#                          no trigger file, though the stand-in is watching.
#   off                    no demo: block anywhere: no demo line, no EAS sidecar,
#                          no she-lifecycle command.
#
# eas-ar's identity is provisioned before Act 1, its workload is not: it is
# started once and stopped before the NRF trusts any EAS key, so it cannot have
# registered at eesd, and it keeps its CCA key (../demo-d443a-edge-budget/
# eas.yaml). Its JWK then reaches the NRF with the others. A ConfigMap can take
# longer to reach a pod than eesd waits, so a key made at the trigger could not
# be trusted in time.
set -uo pipefail

D443B_EAS_NAMES=(eas-local eas-regional eas-cloud eas-ar)
D443B_EAS_IDS=(6b1d7e3c-0000-4000-8000-0000000471a1 6b1d7e3c-0000-4000-8000-0000000471a2
  6b1d7e3c-0000-4000-8000-0000000471a3 6b1d7e3c-0000-4000-8000-0000000471a5)
D443B_EEC_ID=6b1d7e3c-0000-4000-8000-0000000471ec

d443b_arm() {   # mode variant -> the arm, or fails
  case "$1:$2" in
    lifecycle:|lifecycle-sub:|control:|off:) echo "$1" ;;
    lifecycle:no-standin) echo no-standin ;;
    *) return 1 ;;
  esac
}

d443b_main() {
  : "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
  local HERE ARM FAILS=0 S="${OUT}/scenario" STANDIN="" keys i e id jw f
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  local A443="${HERE}/../demo-d443a-edge-budget"
  local K=(kubectl -n "${NAMESPACE}" --request-timeout=120s)
  ARM="$(d443b_arm "${DEMO_MODE}" "${DEMO_VARIANT:-}")" \
    || { echo "[scenario] FAIL: no arm for mode ${DEMO_MODE}, variant ${DEMO_VARIANT:-none}"; return 1; }
  mkdir -p "${S}"
  # shellcheck source=/dev/null
  source "${HERE}/kube.sh"
  d443b_kube || { echo "[scenario] FAIL: the platform did not load"; return 1; }

  say() { printf '[scenario] %s\n' "$*"; }
  bad() { printf '[scenario] FAIL: %s\n' "$*"; FAILS=$((FAILS+1)); }
  wait_for() {
    local end=$(( $(date +%s) + $1 )); shift
    until "$@" >/dev/null 2>&1; do
      [[ $(date +%s) -ge ${end} ]] && return 1
      sleep 2
    done
  }
  # Captured, then matched: never `kubectl logs | grep -q` under pipefail.
  logs_of() { "${K[@]}" logs "deploy/$1" -c "$2" --timestamps 2>/dev/null; }
  has_in() { local t; t="$(logs_of "$1" "$2")"; [[ "$(grep -cE "$3" <<<"${t}")" -ge "${4:-1}" ]]; }
  eas_sh() { platform_exec upf she-eas -- "$@"; }
  ue_cli() {
    # shellcheck disable=SC2016  # expanded by the remote shell
    platform_exec ue ue -- sh -c 'n=$(nr-cli --dump | grep -m1 -E "^ue[0-9]+"); nr-cli "$n" -e "$1"' sh "$1" 2>&1
  }
  snapshot() {   # before|after
    mkdir -p "${S}/$1"
    logs_of ees ees >"${S}/$1/ees.log"
    logs_of ees nrf-standin >"${S}/$1/nrf-standin.log"
    logs_of smf smf >"${S}/$1/smf.log"
    logs_of upf she-eas >"${S}/$1/eas.log"
    logs_of ue ue >"${S}/$1/ue.log"
    # Restarts would make a log start late: analyze.py requires none.
    "${K[@]}" get pods -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}{" "}{.restartCount}{"\n"}{end}{end}' \
      >"${S}/$1/restarts.txt" 2>/dev/null
  }
  stop_standin() {
    [[ -n "${STANDIN}" ]] || return 0
    kill -TERM "${STANDIN}" 2>/dev/null; wait "${STANDIN}" 2>/dev/null; STANDIN=""
  }

  say "arm=${ARM} mode=${DEMO_MODE}"
  printf 'arm=%s\nmode=%s\nwait_ms=15000\n' "${ARM}" "${DEMO_MODE}" >"${S}/meta.txt"
  keys="$(mktemp -d -t d443b-keys-XXXXXX)"
  # shellcheck disable=SC2064  # expand now: the directory is this run's
  trap "rm -rf '${keys}'; [[ -z \"\${STANDIN:-}\" ]] || kill \"\${STANDIN}\" 2>/dev/null" EXIT

  # --- 1. dn and the relays -------------------------------------------------------
  wait_for 240 eas_sh test -e /tmp/d443a/ready || bad "the she-eas sidecar never got ready"
  eas_sh cat /tmp/d443a/netem >"${S}/netem.txt" 2>/dev/null || bad "no delay mode from the sidecar"
  say "EAS distances: $(cat "${S}/netem.txt") (delay emulated in userspace relay)"

  # --- 2. eesd, with the NRF's JWKS (../demo-d443a-edge-budget/ees.yaml) ------------
  jw="$(platform_exec nrf nrf -- curl -s --http2 --cacert /etc/nextgcore/certs/ca.crt \
    --resolve nrf:7777:127.0.0.1 --max-time 5 https://nrf:7777/nnrf-oauth2/v1/jwks 2>/dev/null)"
  python3 -c 'import json,sys; assert json.loads(sys.argv[1])["keys"]' "${jw}" 2>/dev/null || bad "no JWKS from the NRF"
  printf '%s' "${jw}" >"${keys}/nrf-jwks.json"
  "${K[@]}" create configmap d443a-ees-jwks --from-file=jwks.json="${keys}/nrf-jwks.json" \
    --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null || bad "eesd JWKS ConfigMap"
  "${K[@]}" scale deploy/ees --replicas=1 >/dev/null || bad "scale ees"
  "${K[@]}" rollout status deploy/ees --timeout=180s >/dev/null || bad "ees rollout"
  if [[ "${ARM}" == off ]]; then
    "${K[@]}" rollout status deploy/ue --timeout=300s >/dev/null || bad "ue rollout"
    ue_cli "she-lifecycle status" >"${S}/off-cli.txt" 2>&1
    # shellcheck disable=SC2016
    eas_sh sh -c 'printf "eas_id: x\naddress: 10.60.0.15\nmax_resp_time_ms: 1\navl_comp: 1\nees: {api_root: \"http://127.0.0.1:1\"}\n" >/tmp/d443a/off.yaml; nr-she-eas -c /tmp/d443a/off.yaml; echo "rc=$?"' \
      >"${S}/off-eas.txt" 2>&1
    snapshot after
    python3 "${HERE}/analyze.py" off "${S}" | tee "${S}/analyze.txt"
    (( PIPESTATUS[0] == 0 )) || FAILS=$((FAILS+1))
    return $(( FAILS > 0 ))
  fi
  wait_for 60 has_in ees nrf-standin 'PUT -> 20[01]' || bad "the stand-in EES profile was not registered"

  # --- 3. the EASes: D443A's three run; eas-ar only makes its key -------------------
  # shellcheck disable=SC2016
  eas_sh sh -c 'printf "eas-local:\neas-regional:\neas-cloud:\n" >/tmp/d443a/start.tmp && mv /tmp/d443a/start.tmp /tmp/d443a/start' \
    || bad "EAS start"
  d443b_start_eas eas-ar || bad "eas-ar's first start"
  for i in 0 1 2 3; do
    e="${D443B_EAS_NAMES[$i]}"; id="${D443B_EAS_IDS[$i]}"
    wait_for 60 eas_sh test -s "/tmp/d443a-jwk-${e}/${id}.jwk" || bad "no public JWK from EAS ${e}"
    eas_sh cat "/tmp/d443a-jwk-${e}/${id}.jwk" >"${keys}/${id}.jwk" 2>/dev/null || bad "${e}'s JWK copy"
  done
  d443b_stop_eas eas-ar || bad "eas-ar's stop"
  wait_for 60 has_in upf she-eas 'eas-ar: stopped \(pid ' || bad "eas-ar did not stop after its key was made"

  # --- 4. the NRF trusts them, and the UE's EEC -------------------------------------
  python3 "${A443}/cca.py" keygen "${keys}" "${D443B_EEC_ID}" >/dev/null || bad "CCA key generation"
  local -a jwks=()
  for f in "${keys}"/*.jwk; do jwks+=(--from-file="$(basename "${f}")=${f}"); done
  "${K[@]}" create configmap d443a-cca-trusted ${jwks[@]+"${jwks[@]}"} --dry-run=client -o yaml \
    | "${K[@]}" apply -f - >/dev/null || bad "trusted-key ConfigMap"
  wait_for 180 platform_exec nrf nrf -- test -s "/etc/nextgcore/cca-trusted/${D443B_EAS_IDS[3]}.jwk" \
    || bad "the NRF does not see eas-ar's JWK within 180 s"
  wait_for 240 has_in upf she-eas '\[demo:d443a-edge-budget\] EAS-REG eas=[a-z-]+ registrationId=' 3 \
    || bad "D443A's three EASes did not register at eesd within 240 s"
  "${K[@]}" rollout status deploy/ue --timeout=300s >/dev/null || bad "ue rollout"
  wait_for 240 platform_exec ue ue -- sh -c 'ip -4 -o addr show uesimtun0 | grep -q inet' \
    || bad "the UE has no PDU session (uesimtun0) within 240 s"
  "${K[@]}" exec -i deploy/ue -c ue -- sh -c 'mkdir -p /tmp/d443a-cca && umask 077 && cat >/tmp/d443a-cca/eec.key' \
    <"${keys}/${D443B_EEC_ID}.key" || bad "EEC key handover"

  # --- 5. Act 1 ----------------------------------------------------------------------
  if [[ "${ARM}" != no-standin ]]; then
    "${HERE}/ecsp-standin.sh" "${HERE}/kube.sh" d443b_kube >"${S}/standin.log" 2>&1 &
    STANDIN=$!
    wait_for 60 grep -q 'ecsp-standin: heartbeat spool=' "${S}/standin.log" || bad "the stand-in is not watching"
  fi
  snapshot before
  ue_cli "she-lifecycle act1" >"${S}/cli.txt" 2>&1
  say "act1: $(tail -1 "${S}/cli.txt")"
  wait_for 60 has_in ue ue 'SHE: discovery req=1 result=' || bad "Act 1 had no result within 60 s"
  case "${ARM}" in
    lifecycle|lifecycle-sub)
      wait_for 30 has_in ue ue '\[demo:d443a-edge-budget\] JOB job=' || bad "no job after Act 1" ;;
    *) sleep 8 ;;   # room for a job or a trigger that must not come
  esac
  # The spool: how many files, and their lines. Never a name (eesd's nonce).
  # shellcheck disable=SC2016
  d443b_exec_ees sh -c 'cd /run/d443b/spool 2>/dev/null || { echo "spool absent"; exit 0; }
    n=0; for f in *; do [ -e "$f" ] || continue; n=$((n+1)); head -n 1 "$f"; done; echo "files=$n"' \
    >"${S}/spool.txt" 2>/dev/null || bad "the spool could not be listed"
  platform_exec ue ue -- cat /run/d443b/bodies/req-1.json >"${S}/req-1.json" 2>/dev/null || true
  [[ -z "${STANDIN}" ]] || sleep 6   # a heartbeat after the act
  stop_standin
  snapshot after

  python3 "${HERE}/analyze.py" "${ARM}" "${S}" | tee "${S}/analyze.txt"
  (( PIPESTATUS[0] == 0 )) || FAILS=$((FAILS+1))
  say "arm ${ARM}: ${FAILS} failure(s)"
  return $(( FAILS > 0 ))
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  d443b_main
fi
