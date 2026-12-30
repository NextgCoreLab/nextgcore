#!/usr/bin/env bash
# Self-test of the e2e's ping steps (lib/e2e-ping.sh, nextgcore#2477) against a
# scripted pinger: each call prints the next canned ping summary, and the calls
# are counted, so a retry that should not happen (or a second one) shows.
#
#   1a fails (loss)         FAIL on the core's hops; internet loss: no retry
#   1a unreachable          FAIL naming the security group and E2E_INCLUSTER_TARGET
#   loss then clean retry   PASS, both bursts' loss on one line tagged #2477
#   loss on both bursts     FAIL, both losses on one line tagged #2477, one retry only
#   1a passes, no loss      PASS, no retry, no #2477 line
#   no in-cluster target    FAIL saying so; internet loss: no retry
#   two in-cluster targets  each pinged once, both PASS
#   no summary line         FAIL "?% loss", no retry
#   e2e-internet.sh         sources the lib and runs no ping of its own
#   E2E_TOOLS_CONTAINER     no `kubectl debug`; the tools and the capture run in it
# shellcheck disable=SC2034  # RC, CALLS and E2E are read inside check()'s eval strings
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/e2e-ping.sh
source "${HERE}/e2e-ping.sh"
T="$(mktemp -d)"; trap 'rm -rf "${T}"' EXIT

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; }

# A ping summary with <received> of 10 echoes back.
summary() {
  local r="$1" loss=$(( (10 - $1) * 10 ))
  printf 'PING x\n\n--- x ping statistics ---\n10 packets transmitted, %s received, %s%% packet loss, time 9010ms\n' "${r}" "${loss}"
}
# The pinger: the Nth call prints ${T}/reply.N (the scripted answers) and logs
# its target; it runs in $(...), so the count lives in a file.
fake_ping() {
  local n; n=$(( $(wc -l <"${T}/calls") + 1 ))
  echo "$1" >>"${T}/calls"
  cat "${T}/reply.${n}" 2>/dev/null || echo "ping: no scripted reply ${n}"
}
# script R1 R2 ...: the replies, in call order ("bad" = no summary line).
script() {
  local i=1 r
  rm -f "${T}"/reply.* ; : >"${T}/calls"
  for r in "$@"; do
    if [[ "${r}" == bad ]]; then echo "ping: sendmsg: Operation not permitted" >"${T}/reply.${i}"
    else summary "${r}" >"${T}/reply.${i}"; fi
    i=$((i + 1))
  done
}
run() { OUT="$(e2e_ping_steps fake_ping uesimtun0 8.8.8.8 "$@")"; RC=$?; CALLS="$(wc -l <"${T}/calls" | tr -d ' ')"; }

bad=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; echo "${OUT}" | sed 's/^/     | /'; bad=1; fi; }
has() { grep -qF -- "$1" <<<"${OUT}"; }
line() { grep -c -- "$1" <<<"${OUT}" | tr -d ' '; }

# 1a fails with loss on our hops; the internet burst loses too: no retry.
script 9 9; run 10.0.0.1
check "1a loss: FAIL on the core's hops" 'has "FAIL  ping -I uesimtun0 -c 10 10.0.0.1 (in-cluster): 10% loss on the core'"'"'s own hops"'
check "1a loss: internet loss FAILs without a retry" 'has "FAIL  ping -I uesimtun0 -c 10 8.8.8.8: 10% loss" && [[ ${CALLS} == 2 ]] && ! has "#2477"'
check "1a loss: rc 1" '[[ ${RC} == 1 ]]'

# 1a answers no echo: FAIL, with what to check; the internet ping still runs.
script 0 10; run 10.0.0.1
check "1a unreachable: FAIL naming the security group and E2E_INCLUSTER_TARGET" \
  'has "(in-cluster): unreachable, 100% loss" && has "security group" && has "E2E_INCLUSTER_TARGET"'
check "1a unreachable: the internet ping runs, PASS, rc 1" 'has "PASS  ping -I uesimtun0 -c 10 8.8.8.8: 0% loss" && [[ ${CALLS} == 2 && ${RC} == 1 ]]'

# 1a passes; the internet burst loses one echo, the retry none: PASS.
script 10 9 10; run 10.0.0.1
check "retry: PASS after a clean retry, both losses on one line tagged #2477" \
  'has "PASS  ping -I uesimtun0 -c 10 8.8.8.8: 0% loss on the retry; the first burst lost 10% beyond the cluster, the in-cluster ping lost none (#2477)" && [[ $(line "#2477") == 1 ]]'
check "retry: three pings (1a, burst, retry), rc 0" '[[ ${CALLS} == 3 && ${RC} == 0 ]]'

# 1a passes; both internet bursts lose: FAIL, one retry only.
script 10 9 8 10; run 10.0.0.1
check "both lossy: FAIL with both losses on one line tagged #2477" \
  'has "FAIL  ping -I uesimtun0 -c 10 8.8.8.8: 10% loss, then 20% on the retry (#2477)" && [[ $(line "#2477") == 1 ]]'
check "both lossy: one retry only (three pings), rc 1" '[[ ${CALLS} == 3 && ${RC} == 1 ]]'

# 1a passes, the internet burst loses nothing: no retry.
script 10 10 10; run 10.0.0.1
check "clean: 1a PASS and internet PASS" 'has "PASS  ping -I uesimtun0 -c 10 10.0.0.1 (in-cluster): 0% loss" && has "PASS  ping -I uesimtun0 -c 10 8.8.8.8: 0% loss"'
check "clean: no retry (two pings), no #2477 line, rc 0" '[[ ${CALLS} == 2 && ${RC} == 0 ]] && ! has "#2477"'

# No in-cluster target: FAIL saying so; a lossy internet burst is not retried.
script 9 10; run
check "no target: FAIL naming E2E_INCLUSTER_TARGET" 'has "FAIL  ping -I uesimtun0 -c 10 (in-cluster): no in-cluster target" && has "E2E_INCLUSTER_TARGET"'
check "no target: internet loss FAILs without a retry, rc 1" '[[ ${CALLS} == 1 && ${RC} == 1 ]] && has "FAIL  ping -I uesimtun0 -c 10 8.8.8.8: 10% loss" && ! has "#2477"'

# Two in-cluster targets (a UPF pool on two nodes): each pinged once.
script 10 10 10; run 10.0.0.1 10.0.0.2
check "two targets: both PASS, each pinged once, then the internet" \
  'has "10.0.0.1 (in-cluster): 0% loss" && has "10.0.0.2 (in-cluster): 0% loss" && [[ "$(tr "\n" " " <"${T}/calls")" == "10.0.0.1 10.0.0.2 8.8.8.8 " && ${RC} == 0 ]]'
script 10 9 10 10; run 10.0.0.1 10.0.0.2
check "two targets, the second lossy: FAIL, no internet retry" '[[ ${CALLS} == 3 && ${RC} == 1 ]] && ! has "#2477"'

# A ping that prints no summary (an error): FAIL "?% loss", not retried.
script 10 bad; run 10.0.0.1
check "no summary: FAIL ?% loss, no retry" 'has "FAIL  ping -I uesimtun0 -c 10 8.8.8.8: ?% loss" && [[ ${CALLS} == 2 && ${RC} == 1 ]]'
script bad 10; run 10.0.0.1
check "no summary on 1a: FAIL ?% loss on the core's hops" 'has "10.0.0.1 (in-cluster): ?% loss on the core" && [[ ${RC} == 1 ]]'

# E2E_PING_LOSS1/2 after a retry (run in this shell, not in $(...)).
script 10 9 10; e2e_ping_steps fake_ping uesimtun0 8.8.8.8 10.0.0.1 >/dev/null
check "loss variables: 10 then 0" '[[ ${E2E_PING_LOSS1} == 10 && ${E2E_PING_LOSS2} == 0 ]]'
script 10 10; e2e_ping_steps fake_ping uesimtun0 8.8.8.8 10.0.0.1 >/dev/null
check "loss variables: 0, no retry" '[[ ${E2E_PING_LOSS1} == 0 && -z ${E2E_PING_LOSS2} ]]'

# e2e-internet.sh: sources the lib, runs its ping steps, and pings nothing else.
E2E="${HERE}/../e2e-internet.sh"
check "e2e-internet.sh sources lib/e2e-ping.sh and calls e2e_ping_steps with the in-cluster targets" \
  'grep -q "source \"\${SCRIPT_DIR}/lib/e2e-ping.sh\"" "${E2E}" && grep -qxF "e2e_ping_steps ue_ping \"\${TUN}\" \"\${PING_TARGET}\" \${INCLUSTER_TARGETS[@]+\"\${INCLUSTER_TARGETS[@]}\"}" "${E2E}"'
check "e2e-internet.sh has no other ping of its own (one ping -I outside comments: ue_ping)" \
  '[[ $(grep -v "^ *#" "${E2E}" | grep -c "ping -I" | tr -d " ") == 1 ]] && grep -q "^ue_ping() { dbg ping -I " "${E2E}"'

# E2E_TOOLS_CONTAINER: the whole script against a stub cluster, up to its verdict (a FAIL:
# the stub has no NF logs). Nothing is added to a pod, and the tools run in that container,
# the PFCP capture at the UPF. Without it, the control, `kubectl debug` is called.
mkdir "${T}/bin"
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"${STUB_LOG}"
case "$*" in
  *" debug "*) exit 1 ;;
  *"get pods -l app.kubernetes.io/name=ue "*) echo ue-1 ;;
  *"get pods -l app.kubernetes.io/name=smf "*) echo smf-1 ;;
  *"get pods -l app.kubernetes.io/name"*upf*) echo upf-1 ;;
  *hostIP*) echo 10.0.0.1 ;;
  *".status.containerStatuses[?(@.name=='e2e-tools')]"*) echo 2026-01-01T00:00:00Z ;;
  *"ip -4 -o addr show |"*) echo uesimtun0 ;;
  *"ip -4 -o addr show dev"*) echo 10.45.0.2 ;;
  *tshark*) echo "Heartbeat Request, Load Control Information" ;;
esac
exit 0
STUB
chmod +x "${T}/bin/kubectl"
# whole [VAR=value]...: the calls are in ${T}/log, the output in OUT.
whole() {
  : >"${T}/log"
  OUT="$(env PATH="${T}/bin:${PATH}" STUB_LOG="${T}/log" PROFILE=demo NAMESPACE=proj STATS_WAIT=0 "$@" "${BASH}" "${E2E}" 2>&1)"
}
whole E2E_TOOLS_CONTAINER=e2e-tools
check "the tools container: no container is added to a pod" '! grep -q " debug " "${T}/log" && has "UE IP on uesimtun0: 10.45.0.2"'
check "the tools container: the UE's tools run in it" \
  'grep -q "exec ue-1 -c e2e-tools -- dig " "${T}/log" && ! grep "exec ue-1 " "${T}/log" | grep -vq "exec ue-1 -c e2e-tools -- "'
check "the tools container: the PFCP capture runs in the UPF pod's" \
  'grep -q "exec upf-1 -c e2e-tools -- tshark " "${T}/log" && has "PASS  UPF compute-aware-upf: PFCP Heartbeat Request carries Load Control Information"'
whole FAKE=1
check "no tools container: kubectl debug, and its refusal ends the run" 'grep -q " debug ue-1 " "${T}/log" && has "ERROR kubectl debug failed"'

if [[ ${bad} == 0 ]]; then echo "test-e2e-ping: all checks passed"; else echo "test-e2e-ping: FAILED"; fi
exit "${bad}"
