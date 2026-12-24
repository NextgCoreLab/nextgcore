#!/usr/bin/env bash
# The run of demo d445d-fl-handover (nextgsim#481), called by k8s/demo-check.sh
# with NAMESPACE, DEMO_MODE, DEMO_VARIANT and OUT set. This script drives the
# cluster and collects; every assertion is in checks.py. Everything goes through
# kubectl exec/logs inside the namespace: no port-forward, nothing published.
# Captures in $OUT/scenario/.
#
# DEMO_MODE and DEMO_VARIANT pick checks.py's arm:
#   handover             ue3 holds its update of round 4 while it walks to gnb-east;
#                        the update is released once the SMF has moved the downlink.
#   no-handover          the same hold for the same time, ue3 parked.
#   rolling              no hold: 160 rounds, 0.5 s apart, across the walk.
#   handover no-hold     (must fail at round4_via_east) all ten rounds end before
#                        the walk starts.
#   handover dl-blocked  (must fail at round5) from before the release, a rule in the
#                        UPF's FORWARD chain drops what the AF sends to ue3, still
#                        as plain IP. GTP-U echo and the other UEs are not touched.
#
# Exit 0: the arm holds. 1: it does not, or a step failed. 3: inconclusive, the
# dl-blocked rule cannot be set here. Container fl-af of the upf pod sets it, with
# the NET_ADMIN it has for D445A's own rules; nothing is changed on the node.
set -uo pipefail

D445D_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# D445A's: the AF's ID, and the check for its udm-fallback policy (a run left behind
# keeps udm off the amf, so ue3 would get no loss-of-connectivity report).
# shellcheck source=../demo-d445a-fl-t8/scenario.sh
source "${D445D_DIR}/../demo-d445a-fl-t8/scenario.sh"

D445D_ROUND=4             # held (ue-3-fl.yaml), and the one before the switch
D445D_DEADLINE_MS=90000   # longer than the hold's 75 s: a lost release is not a straggler
# Seconds after ue3's start. The hold of 75 s begins later than that start, so a
# release at D445D_DUE_S is always inside it.
D445D_WALK_S=45           # ue-3.yaml's start_after_secs
D445D_DUE_S=63            # the handover: A3 is met at 55.8
D445D_GIVE_UP_S=95        # no handover any more
# What d445d_cleanup has to undo. Empty until the run sets them, in either order.
D445D_KEYS=""
D445D_RULE_UE=""

d445d_af() { kubectl -n "${NAMESPACE}" exec deploy/upf -c fl-af -- "$@"; }

# The rule of arm dl-blocked, for one UE.                         -I|-C|-D UE_IP
d445d_rule() {
  local at=()
  [[ "$1" != -I ]] || at=(1)
  d445d_af iptables -w 5 "$1" FORWARD ${at[@]+"${at[@]}"} -i fl-up -o ogstun -d "$2/32" -j DROP
}

# Deletes the rule until it is gone.
d445d_unblock() {
  local try
  [[ -n "${D445D_RULE_UE}" ]] || return 0
  for try in 1 2 3; do
    if d445d_rule -D "${D445D_RULE_UE}" 2>/dev/null || d445d_rule_gone; then
      D445D_RULE_UE=""; return 0
    fi
    echo "[scenario] the rule on ${D445D_RULE_UE} was not deleted (attempt ${try} of 3)"
    sleep 2
  done
  return 1
}
# Gone is what iptables says, not a failed exec.
d445d_rule_gone() {
  local rules
  rules="$(d445d_af iptables -w 5 -S FORWARD 2>/dev/null)" && [[ -n "${rules}" ]] \
    && ! grep -qF -- "-d ${D445D_RULE_UE}/32 -i fl-up -o ogstun -j DROP" <<<"${rules}"
}

# The one EXIT trap. Exits with the run's status, or 1 if that was 0 and the rule is
# still there. A second signal does not stop it.
# shellcheck disable=SC2329  # reached through the trap
d445d_cleanup() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM HUP
  [[ -z "${D445D_KEYS}" ]] || rm -rf "${D445D_KEYS}"
  if ! d445d_unblock; then
    echo "[scenario] FAIL: the rule on ${D445D_RULE_UE} is still in the upf pod's FORWARD chain; it goes with the pod"
    [[ "${rc}" -ne 0 ]] || rc=1
  fi
  exit "${rc}"
}

# The AF's config for a run: D445A's without its holds.             ROUNDS INTERVAL_MS
d445d_af_config() {
  python3 -c '
import sys, yaml
c = yaml.safe_load(sys.stdin)
demo = (c.get("demo") or {}).get("d445a-fl-t8") or {}
if demo.get("mode") != "t8-exclusion":
    sys.exit("the rendered af.yaml is not in mode t8-exclusion")
c.pop("holds", None)
c.update(rounds=int(sys.argv[1]), round_interval_ms=int(sys.argv[2]),
         round_deadline_ms=int(sys.argv[3]), join_timeout_s=900)
yaml.safe_dump(c, sys.stdout, default_flow_style=False, sort_keys=False)
' "$1" "$2" "${D445D_DEADLINE_MS}"
}

d445d_main() {
  : "${NAMESPACE:?}" "${DEMO_MODE:?}" "${OUT:?}"
  local K=(kubectl -n "${NAMESPACE}") S="${OUT}/scenario" ARM FAILS=0 rounds=10 interval=0 hold="${D445D_ROUND}"
  local why ip s0 rc n ue3 east pkts
  mkdir -p "${S}" "${OUT}/metrics"
  case "${DEMO_MODE}:${DEMO_VARIANT:-}" in
    handover:|no-handover:|rolling:) ARM="${DEMO_MODE}" ;;
    handover:no-hold|handover:dl-blocked) ARM="${DEMO_VARIANT}" ;;
    *) echo "[scenario] FAIL: no arm for mode ${DEMO_MODE}, variant ${DEMO_VARIANT:-none}"; return 1 ;;
  esac
  case "${ARM}" in
    rolling) rounds=160 interval=500 hold="" ;;
    no-hold) hold="" ;;
  esac
  say() { printf '[scenario] %s\n' "$*"; }
  bad() { printf '[scenario] FAIL: %s\n' "$*"; FAILS=$((FAILS + 1)); }
  # Until END (epoch s) or for T s; a look every 2 s.
  wait_until() {
    local end="$1"; shift
    until "$@" >/dev/null 2>&1; do
      [[ $(date +%s) -ge ${end} ]] && return 1
      sleep 2
    done
  }
  wait_for() { local t="$1"; shift; wait_until $(($(date +%s) + t)) "$@"; }
  # Not grep -q: it ends kubectl with SIGPIPE, and pipefail makes that a miss.
  logged() { "${K[@]}" logs "deploy/$1" -c "$2" 2>/dev/null | grep -E "$3" >/dev/null; }   # DEPLOY CONTAINER RE
  # shellcheck disable=SC2329  # wait_for calls it
  af_has() { logged upf fl-af "$1"; }
  ue3_has() { logged ue-3 ue "\[demo:d445d-fl-handover\] $1"; }
  # shellcheck disable=SC2329  # wait_for calls it
  legs() { [[ "$("${K[@]}" logs deploy/udm -c udm 2>/dev/null | grep -c 'forwarded to AMF')" -ge "$1" ]]; }
  tun_ip() { "${K[@]}" exec "deploy/$1" -c ue -- sh -c "ip -4 -o addr show uesimtun0 2>/dev/null | awk '{print \$4}' | cut -d/ -f1" 2>/dev/null; }
  # shellcheck disable=SC2329  # wait_for calls it
  has_tun() { [[ -n "$(tun_ip "$1")" ]]; }
  pod_ip() { "${K[@]}" get pod -l "app.kubernetes.io/name=$1" -o jsonpath='{.items[0].status.podIP}' 2>/dev/null; }
  ue3_cli() {
    # shellcheck disable=SC2016  # expanded by the container's sh
    "${K[@]}" exec deploy/ue-3 -c ue -- sh -c 'n=$(nr-cli --dump | grep -m1 -E "^ue[0-9]+") && nr-cli "$n" -e "$1"' _ "$1" 2>&1
  }
  # Seconds since ue3's container started. The node's kubelet stamps the start, and
  # the container reads the same node's clock.
  ue3_age() {
    local started now
    started="$("${K[@]}" get pod -l app.kubernetes.io/name=ue-3 \
      -o jsonpath='{.items[0].status.containerStatuses[0].state.running.startedAt}' 2>/dev/null)" || return 1
    now="$("${K[@]}" exec deploy/ue-3 -c ue -- date +%s 2>/dev/null)" || return 1
    python3 -c 'import calendar, sys, time
print(int(sys.argv[2]) - calendar.timegm(time.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ")))' "${started}" "${now}" 2>/dev/null
  }
  # shellcheck disable=SC2329  # wait_for calls it
  tcpdump_ended() { d445d_af grep -q 'dropped by kernel' /tmp/d445a/n3.log; }

  say "arm=${ARM} mode=${DEMO_MODE}"
  why="$(d445a_no_policy)" || { bad "${why}"; return 1; }
  trap d445d_cleanup EXIT
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  printf 'arm=%s\nmode=%s\nrounds=%s\nhold_round=%s\ndeadline_ms=%s\n' "${ARM}" "${DEMO_MODE}" "${rounds}" \
    "${D445D_ROUND}" "${D445D_DEADLINE_MS}" >"${S}/meta.txt"

  # --- 1. can the rule be set here? -------------------------------------------------
  wait_for 240 d445d_af test -e /tmp/d445a/ready || bad "the fl-af sidecar never got ready"
  if [[ "${ARM}" == dl-blocked ]]; then
    # The same rule for an address nobody has (RFC 5737).
    D445D_RULE_UE=192.0.2.1
    if ! why="$(d445d_rule -I "${D445D_RULE_UE}" 2>&1)"; then
      why="$(tr '\n' ' ' <<<"${why}")"
      printf 'state=cannot-set\nreason=%s\n' "${why}" >"${S}/dl-block.txt"
      say "ARM dl-blocked: INCONCLUSIVE, cannot set the rule: ${why}"
      return 3
    fi
    d445d_unblock || bad "the probe rule could not be deleted"
  fi

  # --- 2. the network, the AF and ue1 -------------------------------------------------
  "${K[@]}" wait --for=condition=complete job/d445a-subscribers --timeout=300s >/dev/null \
    || bad "the d445a-subscribers Job did not complete"
  "${K[@]}" rollout status deploy/gnb-east --timeout=300s >/dev/null || bad "gnb-east rollout"
  east="$(pod_ip gnb-east)"
  [[ -n "${east}" && -n "$(pod_ip gnb)" ]] || bad "a gNB has no pod address"
  printf 'west %s\neast %s\n' "$(pod_ip gnb)" "${east}" >"${S}/gnb-ips.txt"
  [[ "${ARM}" != no-hold ]] || "${K[@]}" set env deploy/ue-3 -c d445a-fl-config FL_HOLD=off >/dev/null \
    || bad "ue-3 env FL_HOLD"
  : >"${S}/ue-ips.txt"
  ue_up() {   # N DEPLOYMENT
    [[ "$1" == 1 ]] || "${K[@]}" scale "deploy/$2" --replicas=1 >/dev/null
    "${K[@]}" rollout status "deploy/$2" --timeout=300s >/dev/null || bad "$2 rollout"
    wait_for 240 has_tun "$2" || bad "$2 has no PDU session within 240 s"
    ip="$(tun_ip "$2")"
    echo "ue$1 ${ip}" >>"${S}/ue-ips.txt"
  }
  ue_up 1 ue
  # The AF's CCA key, as in D445A: made here, outside $OUT; only its public JWK goes
  # to the NRF's trust store.
  D445D_KEYS="$(mktemp -d -t d445d-keys-XXXXXX)"
  python3 "${D445D_DIR}/../demo-d445a-fl-t8/cca.py" keygen "${D445D_KEYS}" "${D445A_AF_ID}" >/dev/null \
    || bad "CCA key generation"
  "${K[@]}" create configmap d445a-cca-trusted --from-file="${D445A_AF_ID}.jwk=${D445D_KEYS}/${D445A_AF_ID}.jwk" \
    --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null || bad "trusted-key ConfigMap"
  wait_for 180 "${K[@]}" exec deploy/nrf -c nrf -- test -s "/etc/nextgcore/cca-trusted/${D445A_AF_ID}.jwk" \
    || bad "the NRF does not see the AF's JWK within 180 s"
  "${K[@]}" exec -i deploy/upf -c fl-af -- sh -c 'umask 077; cat >/tmp/d445a/cca/af.key' \
    <"${D445D_KEYS}/${D445A_AF_ID}.key" || bad "AF key handover"
  d445d_af cat /tmp/d445a/af.yaml >"${S}/af-base.yaml" 2>/dev/null
  d445d_af_config "${rounds}" "${interval}" <"${S}/af-base.yaml" >"${S}/af.yaml" || bad "AF config"
  "${K[@]}" exec -i deploy/upf -c fl-af -- sh -c 'cat >/tmp/d445a/af.yaml' <"${S}/af.yaml" || bad "AF config handover"

  # --- 3. the N3 capture, from before ue3's first packet ----------------------------------
  # The device N3 uses, by the route to gnb-east; whole packets; Ethernet, not `any`
  # (checks.py reads no other link type).
  # shellcheck disable=SC2016  # expanded by the container's sh
  d445d_af sh -c '
    dev="$(ip -4 route get "$1" | sed -n "s/.* dev \([^ ]*\).*/\1/p")"
    [ -n "$dev" ] || { echo "no route to $1"; exit 1; }
    nohup tcpdump -Z root -i "$dev" -nn -U -B 8192 -s 0 -w /tmp/d445a/n3.pcap "udp port 2152" >/tmp/d445a/n3.log 2>&1 &
    echo $! >/tmp/d445a/n3.pid
    i=0
    until grep -q "listening on" /tmp/d445a/n3.log; do
      i=$((i + 1)); [ "$i" -lt 20 ] || { cat /tmp/d445a/n3.log; exit 1; }
      sleep 0.5
    done
    cat /tmp/d445a/n3.log' _ "${east}" >"${S}/n3-start.txt" 2>&1 \
    || bad "the N3 capture did not start: $(tr '\n' ' ' <"${S}/n3-start.txt")"
  echo nr-fl-server | "${K[@]}" exec -i deploy/upf -c fl-af -- sh -c \
    'cat >/tmp/d445a/start.tmp && mv /tmp/d445a/start.tmp /tmp/d445a/start' || bad "AF start"

  # --- 4. ue1 and ue2 join, then ue3 starts -------------------------------------------------
  # One at a time, each member's loss-of-connectivity subscription at the amf before
  # the next (as in D445A), so that nothing waits once ue3 is there.
  for n in 1 2; do
    [[ "${n}" == 1 ]] || ue_up 2 ue-2
    wait_for 240 af_has "member_joined member=ue${n} " || bad "ue${n} did not join within 240 s"
    wait_for 180 legs "${n}" || bad "udmd forwarded fewer than ${n} subscriptions to the amf"
  done
  ue_up 3 ue-3
  ue3="${ip}"
  # ue3's start, by this host's clock: its age is taken inside the cluster.
  if s0="$(ue3_age)"; then s0=$(($(date +%s) - s0)); else bad "no start time of ue3"; s0="$(date +%s)"; fi
  say "ue3 at ${ue3}"
  wait_for 60 af_has "joined 3/3 members" || bad "the AF did not log joined 3/3 members"

  # --- 5. the hold, the walk, the release --------------------------------------------------
  if [[ -n "${hold}" ]]; then
    wait_until $((s0 + D445D_WALK_S)) ue3_has "round=${hold} update held" \
      || bad "ue3 does not hold its update of round ${hold} by the time its walk is due"
  fi
  if [[ "${ARM}" == no-handover ]]; then
    # As long as the handover takes to come, at most.
    while [[ $(date +%s) -lt $((s0 + D445D_DUE_S)) ]]; do sleep 2; done
  else
    if wait_until $((s0 + D445D_GIVE_UP_S)) logged amf amf 'PSI 1 handover COMPLETED at the SMF'; then
      say "the handover is complete"
    else
      bad "no completed handover ${D445D_GIVE_UP_S} s after ue3's start"
    fi
  fi
  if [[ "${ARM}" == dl-blocked ]]; then
    D445D_RULE_UE="${ue3}"
    if why="$(d445d_rule -I "${ue3}" 2>&1)" && d445d_rule -C "${ue3}"; then
      # Before the release, unless the hold has ended by itself.
      if ue3_has "round=${hold} hold "; then n=no; else n=yes; fi
      printf 'state=set\nbefore_release=%s\n' "${n}" >"${S}/dl-block.txt"
    else
      # The probe worked, so this is a fault of the run and not of the platform.
      bad "the rule on ue3 could not be set: ${why}"
    fi
  fi
  if [[ -n "${hold}" ]]; then
    ue3_cli "fl-release ${hold}" >"${S}/release.txt" || bad "fl-release: $(tr '\n' ' ' <"${S}/release.txt")"
  fi

  # --- 6. the end -----------------------------------------------------------------------------
  if [[ "${ARM}" == dl-blocked ]]; then
    wait_for $((D445D_DEADLINE_MS / 1000 + 30)) af_has "round=$((hold + 1)) done " || bad "round $((hold + 1)) did not end"
    pkts="$(d445d_af iptables -w 5 -nvxL FORWARD 2>/dev/null \
      | awk -v ue="${ue3}" '$3 == "DROP" && $6 == "fl-up" && $7 == "ogstun" && $9 == ue {print $1; exit}')"
    echo "packets=${pkts:-0}" >>"${S}/dl-block.txt"   # the rule itself goes with d445d_cleanup
  else
    wait_for 240 af_has 'all arms done' || bad "the AF did not finish within 240 s"
  fi
  # demo-check.sh wants the demo's series; the UE serves no /metrics.
  ue3_cli "demo metrics" >"${S}/ue-3-metrics.txt" || bad "ue3 gives no demo metrics"
  grep '^nextg_demo_enabled{' "${S}/ue-3-metrics.txt" >"${OUT}/metrics/ue-3.prom" || bad "no nextg_demo_enabled from ue3"
  case "${ARM}" in
    handover|no-handover|rolling)
      # The control of "no loss-of-connectivity report": this one must come.
      wait_for 60 legs 3 || bad "udmd forwarded fewer than 3 subscriptions to the amf"
      "${K[@]}" exec deploy/ue-3 -c ue -- nr-ue-deregister >"${S}/ue3-deregister.txt" 2>&1 || bad "ue3 deregistration"
      wait_for 60 logged nef nef 'T8 delivery sub=.*monitoringType=LOSS_OF_CONNECTIVITY' \
        || bad "no loss-of-connectivity report within 60 s of ue3's deregistration" ;;
  esac

  # --- 7. captures -----------------------------------------------------------------------------
  # SIGINT, and the end awaited: tcpdump then writes its last record and its counts.
  # shellcheck disable=SC2016  # expanded by the container's sh
  d445d_af sh -c 'kill -INT "$(cat /tmp/d445a/n3.pid)"' || bad "tcpdump was not running any more"
  wait_for 20 tcpdump_ended || bad "tcpdump did not end within 20 s"
  d445d_af cat /tmp/d445a/n3.log >"${S}/n3-tcpdump.log" 2>/dev/null
  # A dropped packet is a hole in the stream for checks.py: say it here.
  say "N3 capture: $(grep -E ' packets? ' "${S}/n3-tcpdump.log" | tr '\n' ';')"
  d445d_af cat /tmp/d445a/n3.pcap >"${S}/n3.pcap" 2>/dev/null || bad "pcap copy"
  "${K[@]}" logs deploy/upf -c fl-af --timestamps >"${S}/af.log" 2>/dev/null
  for n in upf amf nef udm; do "${K[@]}" logs "deploy/${n}" -c "${n}" --timestamps >"${S}/${n}.log" 2>/dev/null; done
  "${K[@]}" logs deploy/gnb -c gnb --timestamps >"${S}/gnb-west.log" 2>/dev/null
  "${K[@]}" logs deploy/gnb-east -c gnb --timestamps >"${S}/gnb-east.log" 2>/dev/null
  "${K[@]}" logs deploy/ue-3 -c ue --timestamps >"${S}/ue-3.log" 2>/dev/null

  python3 "${D445D_DIR}/checks.py" "${ARM}" "${S}" >"${S}/checks.txt" 2>&1; rc=$?
  cat "${S}/checks.txt"
  [[ "${rc}" -eq 0 ]] || bad "checks.py ${ARM}: exit ${rc}"
  [[ "${FAILS}" -eq 0 ]]
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  d445d_main
  exit $?
fi
