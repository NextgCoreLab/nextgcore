#!/usr/bin/env bash
# Acceptance run of demo d443b-eas-lifecycle (nextgsim#472) on a deployed overlay: called by k8s/demo-check.sh with NAMESPACE, DEMO_KEY, DEMO_MODE,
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
#                          INSTANTIABLE, with no EAS. No job runs. Act 1 only.
#   lifecycle no-scaler    Act 2 without the scaler: no replica, no switch.
#   lifecycle patch-out-notify    eesd built with reverts/472-notify.patch: it
#                          notifies nobody. Step out must fail for want of the
#                          notification; the jobs stay on eas-regional.
#   lifecycle no-removal-notify   eesd built with reverts/472-removal.patch: only a
#                          registration notifies, as before nextgcore#2317. Step in
#                          must fail for want of the DISABLED notification: the next
#                          two jobs go to the gone eas-local-2 unanswered, then the
#                          UE selects again.
#   lifecycle bind-loopback       the UE's receiver on 127.0.0.1: eesd cannot
#                          reach it. Step out must fail on the delivery.
#   lifecycle forged-notify       after step load, forged notifications: from the
#                          smf pod 403, with an unknown token 404, a bad body 400,
#                          one over the cap 413. The rest is lifecycle's.
#   lifecycle switch-control      after step load, `set mode=bogus` (refused), then
#                          `set mode=control` on the UE: no notification of the
#                          scale-out, the jobs stay on eas-regional.
#   control                the UE does not offer the trigger: a plain miss (204),
#                          no trigger file, though the stand-in is watching.
#   off                    no demo: block anywhere: no demo line, no EAS sidecar,
#                          no she-lifecycle command.
#
# An arm that must break a step holds only when that step fails, and for the
# named reason (analyze.py's MUST_FAIL). patch-out-notify, bind-loopback,
# switch-control and no-scaler end after step out. The two reverts/ arms need an
# ees image built with their patch, whose tag names it (d443b_image_ok); no other
# arm runs on such an image. On OpenShift: OPENSHIFT_IMAGE_TAGS="ees=<tag>".
#
# Act 2, ten jobs in each step, a snapshot after each; at least 95 % of the arm's
# jobs are within the deadline (analyze.py's c_on_time):
#   load   eas-local says it has no compute left (avlComp 1); the UE selects
#          eas-regional, and in the lifecycle modes keeps that selection and
#          subscribes to EAS availability.
#   out    scaler.sh starts eas-local-2; eesd notifies the UE, which moves its
#          next job there without asking again. In control nobody tells the UE.
#   in     eas-local has compute again; scaler.sh stops eas-local-2, eesd
#          notifies, and the UE selects again.
#
# The two deferred EASes' identities are provisioned before Act 1, their workloads
# are not: each is started once and stopped before the NRF trusts any EAS key, so
# it cannot have registered at eesd, and it keeps its CCA key
# (../demo-d443a-edge-budget/eas.yaml). Their JWKs then reach the NRF with the
# others. A ConfigMap can take longer to reach a pod than eesd waits, so a key made
# at the trigger could not be trusted in time.
set -uo pipefail

D443B_EAS_NAMES=(eas-local eas-regional eas-cloud eas-local-2 eas-ar)
D443B_EAS_IDS=(6b1d7e3c-0000-4000-8000-0000000471a1 6b1d7e3c-0000-4000-8000-0000000471a2
  6b1d7e3c-0000-4000-8000-0000000471a3 6b1d7e3c-0000-4000-8000-0000000471a4
  6b1d7e3c-0000-4000-8000-0000000471a5)
D443B_EEC_ID=6b1d7e3c-0000-4000-8000-0000000471ec

d443b_arm() {   # mode variant -> the arm, or fails
  case "$1:$2" in
    lifecycle:|lifecycle-sub:|control:|off:) echo "$1" ;;
    lifecycle:no-standin|lifecycle:no-scaler|lifecycle:patch-out-notify|lifecycle:no-removal-notify) echo "$2" ;;
    lifecycle:bind-loopback|lifecycle:forged-notify|lifecycle:switch-control) echo "$2" ;;
    *) return 1 ;;
  esac
}

d443b_revert() {   # arm -> the patch in reverts/ its eesd is built with, or nothing
  case "$1" in
    patch-out-notify) echo 472-notify ;;
    no-removal-notify) echo 472-removal ;;
  esac
}

# A revert arm runs only on an ees image whose tag names its patch, and every
# other arm only on one whose tag names none.
d443b_image_ok() {   # arm image
  local want tag="${2##*/}"
  want="$(d443b_revert "$1")"
  tag="${tag%%@*}"; if [[ "${tag}" == *:* ]]; then tag="${tag##*:}"; else tag=""; fi
  if [[ -n "${want}" ]]; then
    [[ "${tag}" == *"revert-${want}" ]] || { echo "arm $1 needs an ees image tagged *revert-${want}, got ${2:-none}"; return 1; }
  else
    [[ -n "$2" && "${tag}" != *revert* ]] || { echo "arm $1 must not run on ees image ${2:-none}"; return 1; }
  fi
}

# Run in a pod: POST body $2 (`oversize`: one octet over the receiver's cap) to
# $1<token>, the token from stdin, and print the status. curl reads the URL from
# descriptor 3 and the body from its stdin, so the token is on no command line
# and in no file.
# shellcheck disable=SC2016  # expanded by the remote shell
D443B_POST='IFS= read -r t || exit 1
body() { if [ "$1" = oversize ]; then head -c 1048577 /dev/zero; else printf %s "$1"; fi; }
printf "url = \"%s%s\"\n" "$1" "$t" | {
  body "$2" | curl -s -o /dev/null -w "%{http_code}" --max-time 20 --http2-prior-knowledge \
    -X POST -H "content-type: application/json" --data-binary @- -K /dev/fd/3 2>/dev/null
} 3<&0'

d443b_main() {
  : "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
  local HERE ARM FAILS=0 S="${OUT}/scenario" STANDIN="" SCALER="" keys i e id jw f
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
  scrape() {   # deployment container -> its /metrics
    platform_exec "$1" "$2" -- sh -c 'curl -s --max-time 5 http://127.0.0.1:9090/metrics' 2>/dev/null
  }
  eas_sh() { platform_exec upf she-eas -- "$@"; }
  ue_cli() {
    # shellcheck disable=SC2016  # expanded by the remote shell
    platform_exec ue ue -- sh -c 'n=$(nr-cli --dump | grep -m1 -E "^ue[0-9]+"); nr-cli "$n" -e "$1"' sh "$1" 2>&1
  }
  snapshot() {   # step
    mkdir -p "${S}/$1"
    logs_of ees ees >"${S}/$1/ees.log"
    logs_of ees nrf-standin >"${S}/$1/nrf-standin.log"
    logs_of smf smf >"${S}/$1/smf.log"
    logs_of upf she-eas >"${S}/$1/eas.log"
    logs_of ue ue >"${S}/$1/ue.log"
    scrape ees ees >"${S}/$1/ees.prom"
    # Restarts would make a log start late: analyze.py requires none.
    "${K[@]}" get pods -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}{" "}{.restartCount}{"\n"}{end}{end}' \
      >"${S}/$1/restarts.txt" 2>/dev/null
  }
  one_ue_pod() {
    local p; p="$("${K[@]}" get pods -l app.kubernetes.io/name=ue -o name)" && [[ "$(grep -c . <<<"${p}")" == 1 ]]
  }
  stop_bg() {   # a background script's pid, if any
    [[ -n "$1" ]] || return 0
    kill -TERM "$1" 2>/dev/null; wait "$1" 2>/dev/null
  }
  n6_measured() {   # smfd has an N6 average for each of D443A's three endpoints
    local m ip; m="$(scrape smf smf)"
    for ip in 10.60.0.11 10.60.0.12 10.60.0.13; do
      [[ "$(grep -cE "^smf_n6_delay_ms\{[^}]*endpoint=\"${ip}\"[^}]*stat=\"avg\"\} [0-9]" <<<"${m}")" -ge 1 ]] || return 1
    done
  }
  forge() {   # sender(pod and container) live|unknown notify|malformed|oversize: one forged.txt line
    local t body="$3" code
    if [[ "$2" == live ]]; then
      t="$(platform_exec ue ue -- head -n 1 /run/d443b/callback-tokens 2>/dev/null)"
    else
      t="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
    fi
    [[ "${t}" =~ ^[0-9a-f]{32}$ ]] || { bad "no $2 token for a forged notification"; return; }
    case "$3" in
      # What would move the UE if it were taken: a fast replica, this subscription's id.
      notify) body="{\"subId\":\"$(ue_sub_id)\",\"eventType\":\"EAS_AVAILABILITY_CHANGE\",\"discoveredEas\":[{\"eas\":{\"easId\":\"eas-local-2\",\"endPt\":{\"ipv4Addrs\":[\"10.60.0.14\"]},\"svcKpi\":{\"maxRespTime\":1,\"avlComp\":100}}}]}" ;;
      malformed) body='{' ;;
    esac
    code="$(printf '%s\n' "${t}" | "${K[@]}" exec -i "deploy/$1" -c "$1" -- sh -c "${D443B_POST}" sh \
      "http://ue-eec-notify.${NAMESPACE}.svc.cluster.local:9472/d443b/notify/" "${body}" 2>/dev/null)"
    echo "$1 $2 $3 ${code:-none}" >>"${S}/forged.txt"
  }
  ue_sub_id() { logs_of ue ue | sed -nE 's/.*SHE: subscribed subId=([A-Za-z0-9._:-]+) .*/\1/p' | tail -n 1; }
  jobs_total() { local t; t="$(logs_of ue ue)"; grep -cE '\[demo:d443a-edge-budget\] JOB job=' <<<"${t}" || true; }
  jobs_act() {   # ten jobs, one after the other
    local n; n="$(jobs_total)"
    ue_cli "she-offload job count=10 interval-ms=1000" >>"${S}/cli.txt"
    wait_for 60 has_in ue ue '\[demo:d443a-edge-budget\] JOB job=' $((n + 10)) || bad "the UE did not finish ten jobs ($1)"
    snapshot "$1"
  }

  say "arm=${ARM} mode=${DEMO_MODE}"
  local image why
  image="$("${K[@]}" get deploy ees -o jsonpath='{.spec.template.spec.containers[?(@.name=="ees")].image}' 2>/dev/null)"
  why="$(d443b_image_ok "${ARM}" "${image}")" || { echo "[scenario] FAIL: ${why}"; return 1; }
  printf 'arm=%s\nmode=%s\nwait_ms=15000\n' "${ARM}" "${DEMO_MODE}" >"${S}/meta.txt"
  keys="$(mktemp -d -t d443b-keys-XXXXXX)"
  # shellcheck disable=SC2064  # expand now: the directory is this run's
  trap "rm -rf '${keys}'; kill \${STANDIN:-} \${SCALER:-} 2>/dev/null" EXIT

  # --- 1. dn and the relays -------------------------------------------------------
  wait_for 240 eas_sh test -e /tmp/d443a/ready || bad "the she-eas sidecar never got ready"
  eas_sh cat /tmp/d443a/netem >"${S}/netem.txt" 2>/dev/null || bad "no delay mode from the sidecar"
  say "EAS distances: $(cat "${S}/netem.txt") (delay emulated in userspace relay)"

  if [[ "${ARM}" == bind-loopback ]]; then
    # The receiver's address, through the init container that writes it (the UE restarts).
    "${K[@]}" set env deploy/ue -c d443b-eec-config NOTIFY_LISTEN_IP=127.0.0.1 >/dev/null || bad "the UE's NOTIFY_LISTEN_IP"
    "${K[@]}" rollout status deploy/ue --timeout=300s >/dev/null || bad "ue rollout"
    # Until the old pod is gone, `exec deploy/ue` may pick it.
    wait_for 180 one_ue_pod || bad "the old ue pod did not go within 180 s"
  fi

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

  # --- 3. the EASes: D443A's three run; the deferred two only make their keys -------
  # shellcheck disable=SC2016
  eas_sh sh -c 'printf "eas-local: --load-in /tmp/d443a/load-eas-local\neas-regional:\neas-cloud:\n" >/tmp/d443a/start.tmp && mv /tmp/d443a/start.tmp /tmp/d443a/start' \
    || bad "EAS start"
  for e in eas-local-2 eas-ar; do d443b_start_eas "${e}" || bad "${e}'s first start"; done
  for i in 0 1 2 3 4; do
    e="${D443B_EAS_NAMES[$i]}"; id="${D443B_EAS_IDS[$i]}"
    wait_for 60 eas_sh test -s "/tmp/d443a-jwk-${e}/${id}.jwk" || bad "no public JWK from EAS ${e}"
    eas_sh cat "/tmp/d443a-jwk-${e}/${id}.jwk" >"${keys}/${id}.jwk" 2>/dev/null || bad "${e}'s JWK copy"
  done
  for e in eas-local-2 eas-ar; do d443b_stop_eas "${e}" || bad "${e}'s stop"; done
  for e in eas-local-2 eas-ar; do
    wait_for 60 has_in upf she-eas "${e}: stopped \(pid " || bad "${e} did not stop after its key was made"
  done

  # --- 4. the NRF trusts them, and the UE's EEC -------------------------------------
  python3 "${A443}/cca.py" keygen "${keys}" "${D443B_EEC_ID}" >/dev/null || bad "CCA key generation"
  local -a jwks=()
  for f in "${keys}"/*.jwk; do jwks+=(--from-file="$(basename "${f}")=${f}"); done
  "${K[@]}" create configmap d443a-cca-trusted ${jwks[@]+"${jwks[@]}"} --dry-run=client -o yaml \
    | "${K[@]}" apply -f - >/dev/null || bad "trusted-key ConfigMap"
  wait_for 180 platform_exec nrf nrf -- test -s "/etc/nextgcore/cca-trusted/${D443B_EAS_IDS[4]}.jwk" \
    || bad "the NRF does not see the EASes' JWKs within 180 s"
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
    no-standin|control) sleep 8 ;;   # room for a job or a trigger that must not come
    *) wait_for 30 has_in ue ue '\[demo:d443a-edge-budget\] JOB job=' || bad "no job after Act 1" ;;
  esac
  # The spool: how many files, and their lines. Never a name (eesd's nonce).
  # shellcheck disable=SC2016
  d443b_exec_ees sh -c 'cd /run/d443b/spool 2>/dev/null || { echo "spool absent"; exit 0; }
    n=0; for f in *; do [ -e "$f" ] || continue; n=$((n+1)); head -n 1 "$f"; done; echo "files=$n"' \
    >"${S}/spool.txt" 2>/dev/null || bad "the spool could not be listed"
  platform_exec ue ue -- cat /run/d443b/bodies/req-1.json >"${S}/req-1.json" 2>/dev/null || true
  [[ -z "${STANDIN}" ]] || sleep 6   # a heartbeat after the act
  stop_bg "${STANDIN}"; STANDIN=""
  snapshot after

  # --- 6. Act 2 ----------------------------------------------------------------------
  if [[ "${ARM}" != no-standin ]]; then
    # eesd budgets on smfd's N6 averages and on a QOS_MON report of the UE's path.
    wait_for 120 n6_measured || bad "smfd has no N6 delay result for every EAS within 120 s"
    wait_for 120 has_in ees ees '\[demo:d443a-edge-budget\] QOS_MON rt=' || bad "eesd got no QOS_MON report"
    d443b_set_load 1 || bad "eas-local's load"
    wait_for 30 has_in upf she-eas 'EAS-KPI-PATCH eas=eas-local svcKpi\.avlComp=1 ' || bad "eas-local did not tell eesd its load"
    jobs_act load
    if [[ "${ARM}" == forged-notify ]]; then
      : >"${S}/forged.txt"
      forge smf live notify
      forge smf unknown notify
      forge ees unknown notify
      forge ees live malformed
      forge ees live oversize
      ue_cli "she-lifecycle status" >"${S}/forged-status.txt"
    elif [[ "${ARM}" == switch-control ]]; then
      ue_cli "demo d443b-eas-lifecycle set mode=bogus" >"${S}/switch-bogus.txt"
      ue_cli "demo d443b-eas-lifecycle set mode=control" >"${S}/switch.txt"
      wait_for 30 has_in ue ue 'SHE: receiver closed reason=mode-control ' || bad "the UE kept its receiver in mode control"
    fi
    if [[ "${ARM}" != no-scaler ]]; then
      "${HERE}/scaler.sh" "${HERE}/kube.sh" d443b_kube >"${S}/scaler.log" 2>&1 &
      SCALER=$!
      wait_for 60 has_in upf she-eas '\[demo:d443a-edge-budget\] EAS-REG eas=eas-local-2 registrationId=' \
        || bad "eas-local-2 did not register within 60 s"
    fi
    case "${ARM}" in
      lifecycle|lifecycle-sub|no-removal-notify|forged-notify)
        wait_for 30 has_in ue ue 'SHE: switch eas-regional -> eas-local-2 reason=notify' || bad "the UE did not switch to eas-local-2" ;;
      bind-loopback)
        wait_for 60 has_in ees ees 'EES notifier giving up on EasDiscoveryNotification ' || bad "eesd did not give up on the UE's receiver" ;;
      *) sleep 15 ;;   # room for a switch that must not come
    esac
    jobs_act out
    case "${ARM}" in
    no-scaler|patch-out-notify|bind-loopback|switch-control) stop_bg "${SCALER}"; SCALER="" ;;
    *)
      d443b_set_load 50 || bad "eas-local's unload"
      wait_for 60 has_in upf she-eas '\[demo:d443a-edge-budget\] EAS-DEREG eas=eas-local-2 ' || bad "eas-local-2 did not deregister within 60 s"
      # no-removal-notify: the jobs find out that the replica is gone.
      [[ "${ARM}" == control || "${ARM}" == no-removal-notify ]] \
        || wait_for 30 has_in ue ue 'SHE: switch eas-local-2 -> [a-z0-9-]+ reason=disabled' || bad "the UE did not select again"
      jobs_act in
      stop_bg "${SCALER}"; SCALER=""
      ;;
    esac
  fi

  python3 "${HERE}/analyze.py" "${ARM}" "${S}" | tee "${S}/analyze.txt"
  (( PIPESTATUS[0] == 0 )) || FAILS=$((FAILS+1))
  say "arm ${ARM}: ${FAILS} failure(s)"
  return $(( FAILS > 0 ))
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  d443b_main
fi
