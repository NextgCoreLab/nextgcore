# shellcheck shell=bash
# The e2e's ping steps (nextgcore#2477), sourced by e2e-internet.sh and by
# test-e2e-ping.sh. The caller defines pass() and fail(), which print one
# "PASS  ..." / "FAIL  ..." line each.
#
# Step 1a, in-cluster, 0% loss: ping -I <tun> -c 10 each in-cluster target
# (e2e-internet.sh: the node of every UPF pod, or E2E_INCLUSTER_TARGET). The
# echoes cross every hop the core owns, both ways: the UE, the gNB, N3, the
# UPF, its N6 NAT and the pod network. Nothing outside the cluster is on the
# path, so any loss is ours. A target that answers no echo at all FAILs with
# what to check, never a silent skip.
#
# Step 1, internet, 0% loss per burst: ping -I <tun> -c 10 <internet target>.
# A burst that loses echoes is run once more, and only when step 1a passed:
# the loss is then beyond the cluster. On kind under Docker Desktop on a Mac
# the host's Wi-Fi drops 0.5-1.7% of echoes, so 5-16% of 10-echo bursts lose
# one (#2477). PASS needs the retry to lose nothing. Both bursts' loss is
# printed on the one line, tagged #2477, so a pass after a retry shows in the
# e2e log and in demo-check's verdict.txt. Two lossy bursts in a row FAIL, as
# does a lossy burst when step 1a failed (no retry: the fault may be ours).

# The loss percentage in ping's summary line ("10% packet loss"), or nothing.
e2e_ping_loss() {
  sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' <<<"$1" | head -n 1
}

# e2e_ping_steps PINGER TUN INTERNET_TARGET [INCLUSTER_TARGET...]
# PINGER TARGET runs `ping -I <TUN> -c 10 -W 2 TARGET` and prints its output.
# Returns 0 when every step passed. E2E_PING_LOSS1/E2E_PING_LOSS2 keep the two
# internet bursts' loss (LOSS2 empty when there was no retry).
e2e_ping_steps() {
  local pinger="$1" tun="$2" inet="$3" t out loss incl_ok=1 rc=0
  shift 3
  if [[ $# -eq 0 ]]; then
    fail "ping -I ${tun} -c 10 (in-cluster): no in-cluster target (no UPF pod's node IP); set E2E_INCLUSTER_TARGET"
    incl_ok=0; rc=1
  fi
  for t in "$@"; do
    out="$("${pinger}" "${t}" 2>&1)"
    loss="$(e2e_ping_loss "${out}")"
    if [[ "${loss}" == 0 ]]; then
      pass "ping -I ${tun} -c 10 ${t} (in-cluster): 0% loss"
    elif [[ "${loss}" == 100 ]]; then
      fail "ping -I ${tun} -c 10 ${t} (in-cluster): unreachable, 100% loss. The UE's echoes leave the UPF's N6 with the UPF pod's address: a node security group (EKS) or network policy must allow ICMP from it to ${t}, or set E2E_INCLUSTER_TARGET to an in-cluster address that answers"
      incl_ok=0; rc=1
    else
      fail "ping -I ${tun} -c 10 ${t} (in-cluster): ${loss:-?}% loss on the core's own hops (UE, gNB, N3, UPF, N6)"
      incl_ok=0; rc=1
    fi
    [[ "${loss}" == 0 ]] || sed 's/^/      /' <<<"$(tail -n 4 <<<"${out}")"
  done

  E2E_PING_LOSS2=""
  out="$("${pinger}" "${inet}" 2>&1)"
  E2E_PING_LOSS1="$(e2e_ping_loss "${out}")"
  if [[ "${E2E_PING_LOSS1}" == 0 ]]; then
    pass "ping -I ${tun} -c 10 ${inet}: 0% loss"
    return "${rc}"
  fi
  if [[ "${incl_ok}" != 1 || -z "${E2E_PING_LOSS1}" ]]; then
    fail "ping -I ${tun} -c 10 ${inet}: ${E2E_PING_LOSS1:-?}% loss"
    sed 's/^/      /' <<<"$(tail -n 4 <<<"${out}")"
    return 1
  fi
  out="$("${pinger}" "${inet}" 2>&1)"
  E2E_PING_LOSS2="$(e2e_ping_loss "${out}")"
  if [[ "${E2E_PING_LOSS2}" == 0 ]]; then
    pass "ping -I ${tun} -c 10 ${inet}: 0% loss on the retry; the first burst lost ${E2E_PING_LOSS1}% beyond the cluster, the in-cluster ping lost none (#2477)"
    return "${rc}"
  fi
  fail "ping -I ${tun} -c 10 ${inet}: ${E2E_PING_LOSS1}% loss, then ${E2E_PING_LOSS2:-?}% on the retry (#2477)"
  sed 's/^/      /' <<<"$(tail -n 4 <<<"${out}")"
  return 1
}
