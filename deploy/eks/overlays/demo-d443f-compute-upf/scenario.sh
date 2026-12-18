#!/usr/bin/env bash
# Seeded acceptance run of demo d443f-compute-upf on Kubernetes (nextgsim#476,
# nextgcore#2466), called by k8s/demo-check.sh with NAMESPACE, DEMO_KEY,
# DEMO_MODE, DEMO_VARIANT and OUT set. It drives the cluster as nextgsim's
# scripts/demo/d443f-check.sh drives the compose stack, and judges each phase
# with verdict.sh, the port of that check's verdict (B1-B4 and the evidence
# chain C1-C7, the same messages). Everything goes through kubectl
# exec/logs/scale inside the namespace: no port-forward, nothing published.
# Captures in $OUT/scenario/.
#
# The arm is DEMO_VARIANT if set, else the mode's:
#   colocated-eas    main: eas-a busy (SIGUSR1, avlComp 50 -> 5), the tenant on
#                    upf-b, then the demo UE: B1 upf-b, B3 eas-b, B4 >= 8/10 ok.
#   sessions         sessions: the same acts; upf-a's load stays 0 (sessions
#                    only), so the demo UE goes to upf-a and its jobs to eas-a,
#                    which is busy: >= 8/10 deadline-miss with compute=20ms.
#   off              off: no demo: block anywhere (the overlay's toggles add
#                    D443A's static block only when the mode is not off, so
#                    unlike compose's off arm D443A is off too). demo-check
#                    asserts no DEMO MODE line, no [demo: line and no
#                    nextg_demo_enabled series; the scenario adds: both UEs get
#                    a session, an EAS sidecar cannot start without the demo
#                    (nr-she-eas is demo-only), smf/upf-a/upf-b/ees log no
#                    d443f line and export no d443f series, eas-a writes no
#                    load file, and the UE runs no EEC.
#   colocated-eas +  upf-pod-restart: main's phase, then upf-b's pod is
#   upf-pod-restart  deleted. Its new pod IP must be re-resolved by eesd within
#                    one 10 s re-resolve (compute_upf.rs RESOLVE_INTERVAL) of
#                    the pod's Ready, and by smfd (re-associated); then the
#                    phase is run again on the new pod (B1-B4 and C1-C7, with
#                    the new address) and nothing falls back: eesd's
#                    eees_d443f_edn_total{edn="unmapped"} and upf-a's
#                    upf_d443f_lci_fallback_total do not grow, nor does the new
#                    upf-b's once its EAS has written its load file.
#
# Order of a phase (the compose check's): the deploy-time UE deregistered and
# scaled to 0, so its session (placed at deploy, before any load) is gone; the
# NRF's JWKS to eesd; the EAS sidecars started (eas-a `--load 5`); the EASes'
# and the EEC's public JWKs trusted at the NRF; both EASes registered at eesd;
# the load act; the tenant UE; the demo UE (its EEC key handed over); 10 jobs;
# the phase's logs and scrapes; the verdict.
#
# Shell traps avoided, as D443A's scenario: no `cmd | grep -q` under pipefail
# (capture, then grep); no expansion of a possibly empty array on bash 4.2;
# every kubectl call has a request timeout.
set -uo pipefail

D443F_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=deploy/eks/overlays/demo-d443f-compute-upf/verdict.sh
. "${D443F_HERE}/verdict.sh"

D443F_EAS_IDS=(6b1d7e3c-0000-4000-8000-0000000476a1 6b1d7e3c-0000-4000-8000-0000000476a2)
D443F_EAS_NAMES=(eas-a eas-b)
D443F_EAS_DEPLOYS=(upf upf-b)
D443F_EEC_ID=6b1d7e3c-0000-4000-8000-0000000471ec
# smfd's pool order (patches/smf-upf-pool.yaml): B then A.
D443F_ORDER=upf-b,upf-a

d443f_main() {
  : "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
  local K=(kubectl -n "${NAMESPACE}" --request-timeout=120s)
  local S="${OUT}/scenario" ARM FAILS=0 keys
  mkdir -p "${S}"
  case "${DEMO_MODE}" in
    colocated-eas) ARM="${DEMO_VARIANT:-main}" ;;
    sessions) ARM="${DEMO_VARIANT:-sessions}" ;;
    off) ARM="${DEMO_VARIANT:-off}" ;;
    *) echo "[scenario] FAIL: mode ${DEMO_MODE}"; return 1 ;;
  esac
  case "${ARM}:${DEMO_MODE}" in
    main:colocated-eas|upf-pod-restart:colocated-eas|sessions:sessions|off:off) ;;
    *) echo "[scenario] FAIL: arm ${ARM} does not run in mode ${DEMO_MODE}"; return 1 ;;
  esac
  local KIND=compute
  [[ "${DEMO_MODE}" == sessions ]] && KIND=sessions
  say() { printf '[scenario] %s\n' "$*"; }
  sbad() { printf '[scenario] FAIL: %s\n' "$*"; FAILS=$((FAILS+1)); }
  sok() { printf '[scenario] ok: %s\n' "$*"; }
  now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
  wait_for() {
    local t="$1"; shift
    local end=$(( $(date +%s) + t ))
    until "$@" >/dev/null 2>&1; do
      [[ $(date +%s) -ge ${end} ]] && return 1
      sleep 2
    done
  }
  # deploy container [since]: the current pod's log, captured (never piped into
  # grep -q under pipefail).
  logs_of() {
    if [[ -n "${3:-}" ]]; then
      "${K[@]}" logs "deploy/$1" -c "$2" --since-time="$3" 2>/dev/null
    else
      "${K[@]}" logs "deploy/$1" -c "$2" 2>/dev/null
    fi
  }
  count_in() { local t; t="$(logs_of "$1" "$2" "${4:-}")"; grep -cE -- "$3" <<<"${t}" || true; }
  # deploy container ERE [since]
  has_in() { [[ "$(count_in "$1" "$2" "$3" "${4:-}")" -ge 1 ]]; }
  # SINCE deploy container ERE SECS WHAT: wait for a line, or fail naming it.
  gate() {
    local t="$1" d="$2" c="$3" re="$4" secs="$5" what="$6"
    if wait_for "${secs}" has_in "${d}" "${c}" "${re}" "${t}"; then
      sok "${what}"
    else
      sbad "${d}/${c} logged no /${re}/ within ${secs}s after ${t:-the pod start} (${what})"
    fi
  }
  scrape() {   # deploy container -> /metrics text
    "${K[@]}" exec "deploy/$1" -c "$2" -- sh -c 'curl -s --max-time 5 http://127.0.0.1:9090/metrics' 2>/dev/null
  }
  pod_of() { "${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null; }
  pod_ip() { "${K[@]}" get pod "$1" -o jsonpath='{.status.podIP}' 2>/dev/null; }
  ue_cli() {   # deploy command: one nr-cli command at that UE
    "${K[@]}" exec "deploy/$1" -c ue -- sh -c \
      'nr-cli "$(nr-cli --dump | head -1)" -e "$1"' sh "$2" 2>&1
  }
  # FILE PREFIX: the sum of the samples whose line starts with PREFIX, literally
  # (a family name, or a name and its exact label set).
  sample_sum() { awk -v p="$2" 'index($0, p) == 1 { s += $NF } END { print s + 0 }' "$1" 2>/dev/null || echo 0; }
  # SELECTOR N: exactly N pods (any phase) match; 0 means all gone.
  pods_are() {
    local out
    out="$("${K[@]}" get pods -l "$1" -o name 2>/dev/null)" || return 1
    [[ "$(grep -c . <<<"${out}")" -eq "$2" ]]
  }
  # ID: the NRF's mounted trusted-key directory holds this run's JWK for ID.
  nrf_trusts() {
    local got
    got="$("${K[@]}" exec deploy/nrf -c nrf -- cat "/etc/nextgcore/cca-trusted/$1.jwk" 2>/dev/null)" || return 1
    [[ "${got}" == "$(cat "${keys}/$1.jwk")" ]]
  }
  peer() { printf 'upf-%s-pods.%s.svc.cluster.local' "$1" "${NAMESPACE}"; }
  write_map() {  # DIR: upf-map.txt from the live pods
    local a b
    a="$(pod_ip "$(pod_of upf)")"; b="$(pod_ip "$(pod_of upf-b)")"
    printf 'upf-a %s %s\nupf-b %s %s\n' "${a}" "$(peer a)" "${b}" "$(peer b)" >"$1/upf-map.txt"
  }

  say "arm=${ARM} mode=${DEMO_MODE} kind=${KIND} pool=${D443F_ORDER}"
  printf 'arm=%s\nmode=%s\nkind=%s\npool=%s\n' "${ARM}" "${DEMO_MODE}" "${KIND}" "${D443F_ORDER}" >"${S}/meta.txt"

  # --- 1. the deploy-time UE's session goes ---------------------------------------
  # The base UE attached at deploy, before any load, and smfd placed its session
  # (on upf-b, by tie-break at load 0). That session is occupancy on a UPF and
  # its address would be the demo UE's again: deregistered (the AMF releases the
  # PDU session, smfd deletes it at the UPF), then the pod scaled to 0.
  # (The off arm keeps it: there is no load to skew.)
  local t
  if [[ "${ARM}" != off ]]; then
    t="$(now)"
    ue_cli ue "deregister normal" >"${S}/deregister.txt"
    gate "${t}" smf smf "LCI peer=$(d443f_ere "$(peer b)") metric=0 seq=" 60 "upf-b's occupancy back to 0 after the deploy-time UE's deregistration"
    "${K[@]}" scale deploy/ue --replicas=0 >/dev/null || sbad "scale ue 0"
    wait_for 120 pods_are app.kubernetes.io/name=ue 0 || sbad "the deploy-time UE pod did not go within 120 s"
  fi

  # --- 2. the EEC's CCA key ---------------------------------------------------------
  # Generated here, outside $OUT (D443A's cca.py): its public JWK goes to the
  # NRF's trust store with the EASes' own, its private key into the demo UE.
  keys="$(mktemp -d -t d443f-keys-XXXXXX)"
  # shellcheck disable=SC2064  # expand now: the directory is this run's
  trap "rm -rf '${keys}'" EXIT
  python3 "${D443F_HERE}/../demo-d443a-edge-budget/cca.py" keygen "${keys}" "${D443F_EEC_ID}" >/dev/null || sbad "CCA key generation"

  # --- 3. eesd, with the NRF's JWKS ----------------------------------------------------
  local jw
  jw="$("${K[@]}" exec deploy/nrf -c nrf -- curl -s --http2 --cacert /etc/nextgcore/certs/ca.crt \
    --resolve nrf:7777:127.0.0.1 --max-time 5 https://nrf:7777/nnrf-oauth2/v1/jwks 2>/dev/null)"
  python3 -c 'import json,sys; k=json.loads(sys.argv[1])["keys"]; assert k' "${jw}" 2>/dev/null || sbad "no JWKS from the NRF"
  printf '%s' "${jw}" >"${S}/nrf-jwks.json"
  "${K[@]}" create configmap d443f-ees-jwks --from-file=jwks.json="${S}/nrf-jwks.json" \
    --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null || sbad "eesd JWKS ConfigMap"
  "${K[@]}" scale deploy/ees --replicas=1 >/dev/null || sbad "scale ees"
  "${K[@]}" rollout status deploy/ees --timeout=180s >/dev/null || sbad "ees rollout"

  # --- 4. the EAS sidecars, their keys trusted, registered ------------------------------
  # eas_start DEPLOY EAS ARGS: hand the sidecar its start file once its dn is up.
  eas_start() {
    wait_for 240 "${K[@]}" exec "deploy/$1" -c she-eas -- test -e /tmp/d443f/ready \
      || { sbad "the $2 sidecar never got ready"; return; }
    printf '%s: %s\n' "$2" "$3" \
      | "${K[@]}" exec -i "deploy/$1" -c she-eas -- sh -c 'cat >/tmp/d443f/start.tmp && mv /tmp/d443f/start.tmp /tmp/d443f/start' || sbad "$2 start"
  }
  if [[ "${ARM}" == off ]]; then
    off_arm
    say "${FAILS} failure(s)"
    return $(( FAILS > 0 ))
  fi
  wait_for 60 has_in ees nrf-standin 'PUT -> 20[01]' || sbad "the stand-in EES profile was not registered"
  # trust: every public JWK in $keys into the NRF's trusted-key ConfigMap; wait
  # until the NRF's mounted directory shows ID.
  trust() {
    local f
    local -a jwks=()
    for f in "${keys}"/*.jwk; do jwks+=(--from-file="$(basename "${f}")=${f}"); done
    "${K[@]}" create configmap d443f-cca-trusted ${jwks[@]+"${jwks[@]}"} --dry-run=client -o yaml \
      | "${K[@]}" apply -f - >/dev/null || sbad "trusted-key ConfigMap"
    wait_for 180 nrf_trusts "$1" || sbad "the NRF does not see $1's current JWK within 180 s"
  }
  # jwk_of DEPLOY EAS ID: the EAS's own public JWK, from its own directory.
  jwk_of() {
    wait_for 60 "${K[@]}" exec "deploy/$1" -c she-eas -- test -s "/tmp/d443f-jwk-$2/$3.jwk" \
      || { sbad "no public JWK from EAS $2"; return; }
    "${K[@]}" exec "deploy/$1" -c she-eas -- cat "/tmp/d443f-jwk-$2/$3.jwk" >"${keys}/$3.jwk" 2>/dev/null
  }
  local i
  t="$(now)"
  eas_start upf eas-a "--load 5"
  eas_start upf-b eas-b ""
  for i in 0 1; do jwk_of "${D443F_EAS_DEPLOYS[$i]}" "${D443F_EAS_NAMES[$i]}" "${D443F_EAS_IDS[$i]}"; done
  trust "${D443F_EAS_IDS[1]}"
  for i in 0 1; do
    gate "${t}" "${D443F_EAS_DEPLOYS[$i]}" she-eas "EAS-REG eas=${D443F_EAS_NAMES[$i]} registrationId=" 240 \
      "${D443F_EAS_NAMES[$i]} registered at eesd"
  done
  for i in a b; do
    # Logged on a change only: the first one may predate t.
    gate "" smf smf "LCI peer=$(d443f_ere "$(peer "${i}")") metric=[0-9]+ seq=" 30 "smfd has upf-${i}'s LCI"
  done
  "${K[@]}" get deploy/upf deploy/upf-b deploy/ees deploy/ue deploy/ue-tenant deploy/smf -o json \
    >"${S}/pod-specs.json" 2>/dev/null || sbad "pod specs"

  local tp
  tp="$(now)"
  phase "${S}/phase1" "${tp}" p1
  verdict "${S}/phase1"
  [[ "${ARM}" == upf-pod-restart ]] && upf_pod_restart
  say "${FAILS} failure(s)"
  return $(( FAILS > 0 ))
}

# The rest of d443f_main's helpers read its locals (bash's dynamic scope): they
# run only from inside it.

# DIR SINCE TAG [ACT]: one phase, the compose check's load_act + ues_and_jobs,
# then its logs and scrapes in DIR. ACT=carried (upf-pod-restart's phase 2): no
# load act, since eas-a's load persists from phase 1 (a second SIGUSR1 is "no
# --load pending"): the phase checks it still holds, and carries phase 1's
# load-act lines into its logs (C1, C2) as it carries the DEMO MODE banners.
phase() {
  local dir="$1" t0="$2" tag="$3" act="${4:-act}" t
  mkdir -p "${dir}"
  if [[ "${act}" == carried ]]; then
    scrape upf upf >"${dir}/metrics-upf-a.before.txt"
    scrape ees ees >"${dir}/metrics-ees.before.txt"
    "${K[@]}" exec deploy/upf -c she-eas -- cat /run/d443f/eas/eas-load >"${dir}/load-eas-a.txt" 2>&1 || true
    # The load file's one line: "avl_comp=<n> capacity=<n> ts=<unix s>".
    if grep -qE '^avl_comp=5 capacity=50 ts=[0-9]+$' "${dir}/load-eas-a.txt"; then
      sok "${tag} load: eas-a's load file still holds avlComp 5 ($(tr '\n' ' ' <"${dir}/load-eas-a.txt" | cut -c1-120))"
    else
      sbad "${tag} load: eas-a's load file no longer holds avlComp 5: $(tr '\n' ' ' <"${dir}/load-eas-a.txt" | cut -c1-200)"
    fi
    local g
    g="$(scrape smf smf)"
    if grep -qF "smf_d443f_upf_load{peer=\"$(peer a)\"} 90" <<<"${g}"; then
      sok "${tag} load: smfd still holds upf-a's load at 90"
    else
      sbad "${tag} load: smfd's upf-a load is not 90: $(grep -F 'smf_d443f_upf_load' <<<"${g}" | tr '\n' ' ')"
    fi
  else
    # The load act. eas-a's pid file names nr-she-eas itself (sidecar.sh execs).
    # It runs as eas-a's own uid (65531, eas.yaml) and the sidecar's root holds
    # no CAP_KILL, so the signal is sent as that uid (setpriv, SETUID held), by
    # sh's builtin kill (the image has no kill binary).
    scrape upf upf >"${dir}/metrics-upf-a.before.txt"
    scrape ees ees >"${dir}/metrics-ees.before.txt"
    say "${tag} load: SIGUSR1 to eas-a (--load 5)"
    t="$(now)"
    "${K[@]}" exec deploy/upf -c she-eas -- sh -c 'p=$(cat /tmp/d443f/eas-a.pid); exec setpriv --reuid=65531 --regid=65531 --clear-groups sh -c "kill -USR1 $p"' || sbad "SIGUSR1 to eas-a"
    gate "${t}" upf she-eas 'LOAD eas=eas-a avlComp 50 -> 5' 30 "eas-a avlComp 50 -> 5"
    if [[ "${KIND}" == sessions ]]; then
      # No LCI change to wait for: one heartbeat (10 s) and a margin.
      sleep 12
    else
      gate "${t}" upf upf 'LCI metric=90 lci_seq=[0-9]+ \(eas busy 90%' 30 "upfd-a LCI metric=90 (eas busy 90%)"
      gate "${t}" smf smf "LCI peer=$(d443f_ere "$(peer a)") metric=90 seq=[0-9]+" 30 "smfd LCI peer=upf-a metric=90"
    fi
    "${K[@]}" exec deploy/upf -c she-eas -- cat /run/d443f/eas/eas-load >"${dir}/load-eas-a.txt" 2>&1 || true
  fi
  # The tenant, then the demo UE, then 10 jobs.
  say "${tag} tenant UE"
  t="$(now)"
  "${K[@]}" scale deploy/ue-tenant --replicas=1 >/dev/null || sbad "scale ue-tenant 1"
  gate "${t}" ue-tenant ue 'PDU Session [0-9]+ established with IP' 120 "the tenant has a PDU session"
  gate "${t}" smf smf "LCI peer=$(d443f_ere "$(peer b)") metric=10 seq=[0-9]+" 30 "smfd LCI peer=upf-b metric=10 (the tenant's session)"
  say "${tag} demo UE"
  t="$(now)"
  "${K[@]}" scale deploy/ue --replicas=1 >/dev/null || sbad "scale ue 1"
  "${K[@]}" rollout status deploy/ue --timeout=300s >/dev/null || sbad "ue rollout"
  gate "${t}" ue ue 'PDU Session [0-9]+ established with IP' 120 "the demo UE has a PDU session"
  "${K[@]}" exec -i deploy/ue -c ue -- sh -c 'mkdir -p /tmp/d443f-cca && umask 077 && cat >/tmp/d443f-cca/eec.key' \
    <"${keys}/${D443F_EEC_ID}.key" || sbad "EEC key handover"
  gate "${t}" ue ue 'EEC eec-d443f-ue1 -> EES' 60 "the demo UE's EEC is up"
  "${K[@]}" exec deploy/ue -c ue -- sh -c 'ip -4 -o addr show uesimtun0' >"${dir}/ue-tun.txt" 2>&1 || true
  say "${tag} 10 jobs"
  t="$(now)"
  ue_cli ue "she-offload job count=10" >>"${dir}/cli.txt"
  gate "${t}" ue ue 'JOB job=10 ' 90 "the 10th job ended"
  # The phase's logs since t0, and the scrapes. The DEMO MODE banners were
  # logged at pod start, before t0: carried in (C7), as the compose check
  # carries an earlier phase's.
  local pair d c f carry
  for pair in smf:smf:smf upf:upf:upf-a upf-b:upf:upf-b ees:ees:ees upf:she-eas:eas-a upf-b:she-eas:eas-b \
    ue:ue:ue ue-tenant:ue:ue-tenant; do
    IFS=: read -r d c f <<<"${pair}"
    carry='DEMO MODE ACTIVE'
    if [[ "${act}" == carried ]]; then
      case "${f}" in
        eas-a) carry="${carry}|LOAD eas=eas-a avlComp 50 -> 5" ;;
        upf-a) carry="${carry}|LCI metric=90 lci_seq=[0-9]+ \\(eas busy 90%" ;;
        smf) carry="${carry}|LCI peer=$(d443f_ere "$(peer a)") metric=90 seq=" ;;
      esac
    fi
    { logs_of "${d}" "${c}" | grep -hE -- "${carry}" || true
      logs_of "${d}" "${c}" "${t0}"; } >"${dir}/${f}.log"
  done
  scrape smf smf >"${dir}/metrics-smf.txt"
  scrape upf upf >"${dir}/metrics-upf-a.txt"
  scrape upf-b upf >"${dir}/metrics-upf-b.txt"
  scrape ees ees >"${dir}/metrics-ees.txt"
  write_map "${dir}"
  "${K[@]}" get pods -o wide >"${dir}/pods.txt" 2>&1
}

verdict() {
  local dir="$1"
  if d443f_verdict "${dir}" "${KIND}" "${D443F_ORDER}" >"${dir}/verdict.log" 2>&1; then
    sok "verdict ${KIND}: PASS (${dir##*/})"
  else
    sbad "verdict ${KIND}: FAIL (${dir##*/}): $(grep -h '^FAIL' "${dir}/behaviour.txt" "${dir}/chain.txt" | tr '\n' ';')"
  fi
  cat "${dir}/verdict.log"
}

# The off arm (D443A's d443a_off on this overlay): no demo: block anywhere.
off_arm() {
  local dir="${S}/off" t s n m ip out pair d c f
  mkdir -p "${dir}"
  # Both UEs get a session: the deploy-time UE, and the tenant scaled up.
  t="$(now)"
  "${K[@]}" scale deploy/ue-tenant --replicas=1 >/dev/null || sbad "scale ue-tenant 1"
  gate "${t}" ue-tenant ue 'PDU Session [0-9]+ established with IP' 120 "off: the tenant has a PDU session"
  gate "" ue ue 'PDU Session [0-9]+ established with IP' 120 "off: the UE has a PDU session"
  # An EAS sidecar cannot start without the demo: nr-she-eas is demo-only.
  t="$(now)"
  eas_start upf eas-a "--load 5"
  gate "${t}" upf she-eas 'nr-she-eas runs only with demo d443a-edge-budget enabled' 60 \
    "off: eas-a's nr-she-eas refuses to run without the demo"
  sleep 12   # one heartbeat and a margin
  for pair in smf:smf:smf upf:upf:upf-a upf-b:upf:upf-b ees:ees:ees upf:she-eas:eas-a \
    ue:ue:ue ue-tenant:ue:ue-tenant; do
    IFS=: read -r d c f <<<"${pair}"
    logs_of "${d}" "${c}" >"${dir}/${f}.log"
  done
  scrape smf smf >"${dir}/metrics-smf.txt"
  scrape upf upf >"${dir}/metrics-upf-a.txt"
  scrape upf-b upf >"${dir}/metrics-upf-b.txt"
  scrape ees ees >"${dir}/metrics-ees.txt"
  "${K[@]}" get pods -o wide >"${dir}/pods.txt" 2>&1
  for s in smf upf-a upf-b ees; do
    n="$(d443f_count 'd443f-compute-upf' "${dir}/${s}.log")"
    if [[ "${n}" -eq 0 ]]; then sok "off: ${s} logged 0 d443f-compute-upf lines"; else sbad "off: ${s} logged ${n} d443f-compute-upf line(s)"; fi
    n="$(d443f_count 'd443f' "${dir}/metrics-${s}.txt")"
    m="$(d443f_count '' "${dir}/metrics-${s}.txt")"
    if [[ "${s}" == ees ]]; then
      # eesd serves /metrics only while a demo is on (X3, main.rs): no listener.
      if [[ "${m}" -eq 0 ]]; then sok "off: eesd serves no /metrics with every demo off"
      else sbad "off: eesd serves /metrics (${m} lines, ${n} d443f) with every demo off"; fi
    elif [[ "${n}" -eq 0 && "${m}" -gt 0 ]]; then sok "off: ${s}'s /metrics (${m} lines) has 0 d443f series"
    else sbad "off: ${s}'s /metrics (${m} lines) has ${n} d443f series"; fi
  done
  out="$("${K[@]}" exec deploy/upf -c she-eas -- sh -c 'test -e /run/d443f/eas/eas-load && echo present || echo absent' 2>&1)"
  if [[ "${out}" == absent ]]; then sok "off: eas-a writes no load file"; else sbad "off: eas-a writes a load file (${out})"; fi
  n="$(d443f_count 'EEC ' "${dir}/ue.log")"
  if [[ "${n}" -eq 0 ]]; then sok "off: the UE runs no EEC"; else sbad "off: the UE logged ${n} EEC line(s)"; fi
  for s in ue ue-tenant; do
    ip="$(d443f_ue_ip "${dir}/${s}.log")"
    if [[ -n "${ip}" ]]; then sok "off: ${s} has a PDU session (${ip})"; else sbad "off: ${s} has no PDU session"; fi
  done
}

# The upf-pod-restart variant: upf-b's pod deleted after phase 1, its new
# address re-resolved, the phase run again on it, and nothing falls back.
upf_pod_restart() {
  local dir="${S}/phase2" old new old_ip new_ip ready_at line t td
  mkdir -p "${dir}"
  old="$(pod_of upf-b)"; old_ip="$(pod_ip "${old}")"
  local unm_before fb_a_before
  scrape ees ees >"${dir}/metrics-ees.restart-before.txt"
  unm_before="$(sample_sum "${dir}/metrics-ees.restart-before.txt" 'eees_d443f_edn_total{edn="unmapped"}')"
  # The UEs go first: their sessions are on the pod about to go.
  "${K[@]}" scale deploy/ue deploy/ue-tenant --replicas=0 >/dev/null || sbad "scale the UEs to 0"
  wait_for 120 pods_are 'app.kubernetes.io/name in (ue,ue-tenant)' 0 || sbad "the UE pods did not go within 120 s"
  td="$(now)"
  say "upf-pod-restart: deleting ${old} (${old_ip})"
  "${K[@]}" delete pod "${old}" --wait=true --timeout=180s >/dev/null || sbad "delete ${old}"
  "${K[@]}" rollout status deploy/upf-b --timeout=300s >/dev/null || sbad "upf-b rollout"
  wait_for 180 pods_are app.kubernetes.io/name=upf-b 1 || sbad "more than one upf-b pod 180 s after the delete"
  new="$(pod_of upf-b)"; new_ip="$(pod_ip "${new}")"
  ready_at="$("${K[@]}" get pod "${new}" -o jsonpath='{.status.conditions[?(@.type=="Ready")].lastTransitionTime}')"
  printf 'old=%s %s\nnew=%s %s\nready_at=%s\ndeleted_at=%s\n' "${old}" "${old_ip}" "${new}" "${new_ip}" "${ready_at}" "${td}" \
    >"${dir}/restart.txt"
  if [[ -z "${new_ip}" || "${new_ip}" == "${old_ip}" ]]; then
    sbad "upf-pod-restart: the new upf-b pod's IP '${new_ip}' is not new (was ${old_ip})"
  fi
  # eesd: its 10 s re-resolve names the new address. Measured from the pod's
  # Ready (a headless Service lists only Ready pods): within one interval, plus
  # 5 s for the lookup and the endpoints' propagation.
  local re
  re="edn_policy source $(d443f_ere "$(peer b)") -> \\{$(d443f_ere "${new_ip}")\\}"
  wait_for 40 has_in ees ees "${re}" "${td}" || true
  line="$(logs_of ees ees "${td}" | grep -m1 -E -- "${re}" || true)"
  echo "ees: ${line}" >>"${dir}/restart.txt"
  local lat
  lat="$(python3 - "${ready_at}" "${line}" <<'PY'
import re, sys
from datetime import datetime, timezone
def t(s):
    m = re.search(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)Z', s)
    if not m: return None
    v = m.group(1)
    fmt = '%Y-%m-%dT%H:%M:%S.%f' if '.' in v else '%Y-%m-%dT%H:%M:%S'
    return datetime.strptime(v, fmt).replace(tzinfo=timezone.utc)
a, b = t(sys.argv[1]), t(sys.argv[2])
print('' if a is None or b is None else round((b - a).total_seconds(), 1))
PY
)"
  echo "ees_reresolve_s_after_ready=${lat:-none}" >>"${dir}/restart.txt"
  if [[ -z "${line}" ]]; then
    sbad "upf-pod-restart: eesd did not re-resolve $(peer b) to ${new_ip} within 40 s of the delete"
  elif awk -v l="${lat}" 'BEGIN { exit !(l <= 15) }'; then
    sok "upf-pod-restart: eesd re-resolved $(peer b) to ${new_ip} ${lat} s after the pod was Ready (one 10 s re-resolve)"
  else
    sbad "upf-pod-restart: eesd re-resolved $(peer b) to ${new_ip} ${lat} s after the pod was Ready, more than one 10 s re-resolve"
  fi
  # smfd: the new address, then a fresh association with it.
  gate "${td}" smf smf "PFCP: UPF hostname $(d443f_ere "$(peer b)") now resolves to $(d443f_ere "${new_ip}"):8805" 120 \
    "smfd re-resolved upf-b to ${new_ip}"
  gate "${td}" smf smf "PFCP association established with $(d443f_ere "${new_ip}"):8805" 120 \
    "smfd re-associated with the new upf-b"
  # The new pod's EAS: started, its new key trusted, registered.
  t="$(now)"
  eas_start upf-b eas-b ""
  jwk_of upf-b eas-b "${D443F_EAS_IDS[1]}"
  trust "${D443F_EAS_IDS[1]}"
  gate "${t}" upf-b she-eas "EAS-REG eas=eas-b registrationId=" 240 "the new eas-b registered at eesd"
  # Its first usable load: from here on the new upf-b must not fall back.
  gate "${t}" upf-b upf 'LCI metric=[0-9]+ lci_seq=[0-9]+ \(eas busy' 60 "the new upfd-b reads its EAS's load file"
  gate "${t}" smf smf "LCI peer=$(d443f_ere "$(peer b)") metric=0 seq=" 60 "smfd has the new upf-b's LCI (0)"
  local fb_b_before
  scrape upf-b upf >"${dir}/metrics-upf-b.restart-before.txt"
  scrape upf upf >"${dir}/metrics-upf-a.restart-before.txt"
  fb_b_before="$(sample_sum "${dir}/metrics-upf-b.restart-before.txt" upf_d443f_lci_fallback_total)"
  fb_a_before="$(sample_sum "${dir}/metrics-upf-a.restart-before.txt" upf_d443f_lci_fallback_total)"
  t="$(now)"
  phase "${dir}" "${t}" p2 carried
  verdict "${dir}"
  # Nothing fell back.
  local unm_after fb_a_after fb_b_after
  unm_after="$(sample_sum "${dir}/metrics-ees.txt" 'eees_d443f_edn_total{edn="unmapped"}')"
  fb_a_after="$(sample_sum "${dir}/metrics-upf-a.txt" upf_d443f_lci_fallback_total)"
  fb_b_after="$(sample_sum "${dir}/metrics-upf-b.txt" upf_d443f_lci_fallback_total)"
  printf 'unmapped %s -> %s\nfallback upf-a %s -> %s\nfallback upf-b(new) %s -> %s\n' "${unm_before}" "${unm_after}" \
    "${fb_a_before}" "${fb_a_after}" "${fb_b_before}" "${fb_b_after}" >>"${dir}/restart.txt"
  if [[ "${unm_after}" -eq "${unm_before}" ]]; then sok "upf-pod-restart: eesd left no source unmapped (eees_d443f_edn_total{edn=\"unmapped\"} ${unm_after})"; else sbad "upf-pod-restart: eesd left a source unmapped: eees_d443f_edn_total{edn=\"unmapped\"} ${unm_before} -> ${unm_after}"; fi
  if [[ "${fb_a_after}" -eq "${fb_a_before}" ]]; then sok "upf-pod-restart: upf-a did not fall back (upf_d443f_lci_fallback_total ${fb_a_after})"; else sbad "upf-pod-restart: upf-a fell back: upf_d443f_lci_fallback_total ${fb_a_before} -> ${fb_a_after}"; fi
  if [[ "${fb_b_after}" -eq "${fb_b_before}" ]]; then sok "upf-pod-restart: the new upf-b did not fall back once its EAS wrote its load (upf_d443f_lci_fallback_total ${fb_b_after})"; else sbad "upf-pod-restart: the new upf-b fell back: upf_d443f_lci_fallback_total ${fb_b_before} -> ${fb_b_after}"; fi
  if [[ "$(grep -c -E "edn_policy source .* did not resolve" "${dir}/ees.log" || true)" -eq 0 ]]; then
    sok "upf-pod-restart: eesd logged no failed re-resolve in phase 2"
  else
    sbad "upf-pod-restart: eesd logged a failed re-resolve in phase 2"
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  d443f_main
fi
