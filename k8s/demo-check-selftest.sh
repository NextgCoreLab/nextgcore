#!/usr/bin/env bash
# Self-test of k8s/demo-check.sh against a fake cluster (nextgcore#1395).
#
# Copies demo-check.sh into a throwaway tree whose deploy-eks.sh, e2e-internet.sh
# and kubectl are stubs (and python3, for the host-sleep check), then checks
# the paths a real cluster run cannot easily force:
#   1. aborted at the prompt          -> exit 2, private kubeconfig removed
#   2. namespace already exists       -> exit 2, kubeconfig removed, namespace kept
#   3. a run whose deploy/e2e logs and pod log carry a Bearer token and a JWT
#                                     -> every artefact scrubbed, VERDICT: PASS,
#                                        teardown=ok, artefacts mode 600
#                                        and sim=/core_image=/sim_image= taken
#                                        from SIM_SHA and the deployed pods
#   4. <key> off on a demo overlay   -> the demo-off assertions (PASS with no
#                                        banner), DEMO_MODE=off and DEMO_VARIANT
#                                        reach scenario.sh, artefacts under
#                                        <key>/off+<variant>/, variant= recorded;
#                                        off off with a DEMO_VARIANT -> exit 2
#   5. the same run with scrubbing disabled -> VERDICT: FAIL naming the leak
#   6. ue_image=: recorded when the ue pod's image differs from the gnb's
#      (UE_IMAGE_TAG), absent when it is the gnb's tag or there is no ue pod
#   7. <key> <mode> (demo on): PASS with the banner in a pod log and the
#      nextg_demo_enabled series inside >64 KiB of /metrics (a `cat | grep -q`
#      SIGPIPE under pipefail would miss it); FAIL naming both without them
#   8. KIND_SKIP_INTERNET_TCP (#2325), the e2e stub printing e2e-internet.sh's
#      step lines (FAKE_E2E names the failing steps, the other FAKE_E2E_* and
#      FAKE_CURL_* knobs break one part of the rule at a time):
#      - unset, empty or false, with the curl https the only failure: FAIL as
#        today, and no environment line;
#      - true on a kind node, the curl https the only failure with no HTTP
#        response (curl: (28) with a 000 line after it, or 000curl: (28)):
#        VERDICT: PASS, one environment line, the SKIPPED (environment) one with
#        its reason (Docker Desktop named only when every kernel is linuxkit),
#        the raw curl line in verdict.txt and in e2e-internet.log, e2e_rc=1
#        kept;
#      - true on kind, each condition of the rule broken alone (e2e rc 2;
#        a second FAIL line the summary did not count; the FAIL not the curl;
#        an HTTP 403 on the curl line or on the line after it, bare or with
#        kubectl's "command terminated" text glued on as live; no ping line; no
#        dig line; no summary; only an unanchored one): FAIL, and
#        "internet TCP: NOT SKIPPED (rule not met: <that condition>)";
#      - true on kind, ping, dig, the UPF counters or the NRF TLS gate failing
#        too, the e2e exiting 2: FAIL, NOT SKIPPED; the scenario failing or the
#        demo banner missing: FAIL;
#      - true on kind with every step passing: PASS, "internet TCP: PASS", the
#        raw PASS line kept;
#      - #2477, the stub's ping step printing the in-cluster ping and a retry
#        line: a PASS after a retry is VERDICT: PASS with the line as
#        e2e_ping_retry=; loss on both bursts FAILs with it; a failing
#        in-cluster ping is never the skipped curl fault; e2e_ping_retry=none
#        with no retry;
#      - true against an EKS node, a mixed kind and EKS node list or no node:
#        exit 2, "is not a kind cluster"; an unreadable node list: exit 2
#        naming kubectl's error, scrubbed, or saying the retry printed none;
#        each before any deploy, kubeconfig removed,
#        someone else's namespace kept;
#      - any other value: exit 2
#   9. teardown (#2326): the namespace present then gone -> teardown=ok;
#      KEEP=true -> teardown=kept, the namespace left up and no delete (#2345);
#      absent -> teardown=ok, no delete; the API unreachable before the delete or
#      after it -> teardown=unknown and VERDICT: FAIL, never "gone"; the
#      namespace still there after the delete -> teardown=incomplete and
#      VERDICT: FAIL; verdict.txt has one VERDICT line, matching the exit code,
#      after a PASS, a FAIL and each teardown failure (#2348); the API
#      unreachable at the pre-check -> exit 2 before any deploy; /version
#      failing while namespaces are readable -> exit 2 with someone else's
#      namespace kept; cluster-info is Forbidden throughout, as for a user of
#      one namespace (#2524), so a pre-check that used it fails every case
#  10. the 128-bit hex scrub, checked on its result with whatever sed the host
#      has (no dialect-specific syntax, #2327): a 32-hex token, two adjacent
#      ones and one at the start of a line (#2346) become [REDACTED-HEX128],
#      and the run still passes; a 40-hex SHA and 33 hex digits are left
#      alone (and are not a leak); 64-hex keys, at the start of a line, two
#      adjacent and at the end, become [REDACTED-HEX256], 65 hex digits and
#      sha256:/sha256= SHA-256 values are kept (and are not a leak), a short
#      sha256: value and a Bearer token that looks like a digest are not,
#      and no hold marker is left (#2347); a labelled hash's copy at the end
#      of a URL path on its line is kept (the D441E AnLF's model URL), another
#      64-hex value there and an unlabelled copy are not (#2415); scrapes= is
#      digits only (BSD wc pads)
#  11. bytes, not characters (#2327), in C.UTF-8: a line with an invalid byte
#      before a token and a key -> both redacted in deploy.log and the pod log,
#      the lines after it and log-chain.txt kept, VERDICT: PASS; an artefact
#      the scrub cannot rewrite, holding only a hex key after an invalid byte
#      (32 hex, or 64, #2347) -> VERDICT: FAIL naming it; kubectl's error
#      text carrying a token (the namespace probe at the pre-check and in
#      teardown, the delete) -> scrubbed in run.log, which teardown writes
#      after the artefact scrub
#  12. host sleep (#2336), the python3 stub giving demo-check.sh the seconds
#      asleep since boot: unchanged -> host_sleep_s=0, PASS; up 482.4 s at
#      the end -> exit 3, host_sleep_s=482 and one VERDICT: VOID line, after
#      a PASS and after a FAIL (its FAIL: line kept); up 0.4 s -> 0, PASS;
#      a teardown that did not finish -> still VERDICT: FAIL (teardown ...),
#      exit 1; a credential pattern left in an artefact -> VERDICT: FAIL
#      (credential pattern ...), exit 1, not VOID (#2415); python3 failing, or printing no number at the start or the
#      end -> host_sleep_s=unknown (...), PASS. Then demo-check.sh's own
#      reading, with the host's python3 if it has one: a number, the same a
#      second later
#  13. verify-<component>: its own overlay under the demo-off assertions, with
#      VERIFY_CASE (default all) and no DEMO_* in scenario.sh's environment, and
#      the deploy given no key and no mode; a failing scenario, or none, -> FAIL;
#      a demo banner -> FAIL; a mode, a DEMO_VARIANT, a malformed VERIFY_CASE or
#      an unknown component -> exit 2 before any deploy
#  14. PLATFORM=openshift, a project that stays: the deploy gets the platform, the
#      project and p2, the e2e the project and the tools container; the waits and
#      the pod lists select our labels; the teardown gets this run's render, never
#      a namespace delete; a core that is there already, no project or no
#      KUBECONFIG -> exit 2 before any deploy and nothing torn down; an object left
#      by the run -> teardown=incomplete naming it, what was there before and what
#      another object owns are not; a project that cannot be listed ->
#      teardown=unknown; a teardown that works the second time -> ok
# Needs bash (3.2 or later), python3 and coreutils or BSD userland only.
# Exit 0 when all hold.
# shellcheck disable=SC2016,SC2034,SC2317,SC2329  # check() evals its single-quoted conditions
set -uo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/demo-check.sh"
T="$(mktemp -d -t demo-check-selftest-XXXXXX)"
trap 'rm -rf -- "${T}"' EXIT
mkdir -p "${T}/k8s" "${T}/deploy/eks/overlays/demo" "${T}/bin" "${T}/out" "${T}/tmp"
cp "${SRC}" "${T}/k8s/demo-check.sh"
: > "${T}/deploy/eks/overlays/demo/kustomization.yaml"
cat > "${T}/deploy/eks/deploy-eks.sh" <<'EOF'
#!/bin/bash
echo "deploying; Authorization: Bearer abcdefghijklmnop123456"
echo "deploy overlay=${DEMO_OVERLAY} key=${DEMO_KEY} mode=${DEMO_MODE}"
# 128-bit hex values the scrub must catch, two of them adjacent, and a 40-hex
# SHA and 33 hex digits it must leave alone (#2327). deploy.log is scrubbed
# once (pod logs twice: at capture, then with every artefact).
echo "sm context ref 0123456789abcdef0123456789ABCDEF, udr subscription 00112233445566778899aabbccddeeff/ffeeddccbbaa99887766554433221100, image sha 0123456789abcdef0123456789abcdef01234567, odd 0123456789abcdef0123456789abcdef0"
# One at the start of a line: the boundary's ^ branch (#2346).
echo "0123456789abcdef0123456789abcdef is the first field"
# 256-bit keys (64 hex) the scrub must catch, at the start of a line, two
# adjacent and one at the end; 65 hex digits it must leave alone; labelled
# SHA-256 values it keeps, but not a short one, nor a Bearer token that looks
# like one (#2347).
echo "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff is a kausf"
echo "kamf=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100/00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff, odd 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0, kgnb 0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF"
echo "image reg/nextg/amf@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef, model sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 golden=ok, short sha256:0123456789abcdef0123456789abcdef, Bearer sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
# The D441E AnLF's line: a model URL ending in the labelled hash keeps it, so
# chain.py's S3 passes on the saved log; another 64-hex value at the end of a
# URL, and the hash without its label on the line, are keys (#2415).
echo "anlf model v1 verified sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 from http://nwdaf-mtlf:8080/models/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
echo "anlf url http://nwdaf-mtlf:8080/models/00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
echo "anlf unlabelled http://nwdaf-mtlf:8080/models/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
# FAKE_DEPLOY_NS: the deploy creates the namespace. FAKE_API_DOWN=teardown:
# the API stops answering namespace calls once the deploy is done.
if [[ -n "${FAKE_DEPLOY_NS:-}" ]]; then touch "${FAKE_NS}"; fi
# FAKE_BADBYTE: an invalid UTF-8 byte before a token and a key, then one more
# line (#2327).
if [[ -n "${FAKE_BADBYTE:-}" ]]; then
  printf 'deploy \377 Authorization: Bearer badbytetoken0123456789 key 0123456789abcdef0123456789abcdef\n'
  echo "deploy after-bad-byte"
fi
if [[ "${FAKE_API_DOWN:-}" == teardown ]]; then touch "${FAKE_NS}.down"; fi
if [[ "${PLATFORM:-}" == openshift ]]; then
  echo "deploy project=${OPENSHIFT_PROJECT} phase=${OPENSHIFT_PHASE} mirror=${OPENSHIFT_IMAGE_MIRROR} tools=${OPENSHIFT_E2E_TOOLS}"
  if grep -qxF "${FAKE_TAKEN:-none}" "${OPENSHIFT_PRESENT}"; then echo "refused: ${FAKE_TAKEN}"; exit 1; fi
  echo "kind: Deployment" >"${OPENSHIFT_APPLIED}"
  printf 'Deployment amf <none>\nPod amf-1 ReplicaSet\n' >>"${FAKE_PROJECT}"
  if [[ -n "${FAKE_LEFT:-}" ]]; then echo "${FAKE_LEFT}" >>"${FAKE_PROJECT}"; fi
  exit "${FAKE_DEPLOY_RC:-0}"
fi
EOF
cat > "${T}/deploy/eks/e2e-internet.sh" <<'EOF'
#!/bin/bash
echo "token eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"
echo "e2e ns=${NAMESPACE-unset} tools=${E2E_TOOLS_CONTAINER-unset}"
# FAKE_E2E unset: a passing e2e. "die": an environment error (rc 2). Else the
# comma-separated steps that FAIL, in e2e-internet.sh's line format. To break
# one part of the KIND_SKIP_INTERNET_TCP rule at a time: FAKE_E2E_OMIT (steps
# not printed at all), FAKE_E2E_STOP (die after that step: no summary, then
# FAKE_E2E_TAIL as a last line), FAKE_E2E_COUNT (the summary's count),
# FAKE_E2E_RC (the exit code), FAKE_CURL_CODE (the curl FAIL's result) and
# FAKE_CURL_NEXT (the line after it; "none" for no line). FAKE_PING_LINES
# ("|"-separated) replaces the ping step's output, its FAIL lines counted
# (#2477: the in-cluster ping and the internet ping's retry line).
case "${FAKE_E2E:-}" in
  "") echo "e2e PASS"; exit 0 ;;
  die) echo "ERROR no Running UE pod (app.kubernetes.io/name=ue) in nextg-demo" >&2; exit 2 ;;
esac
n=0
step() {
  if [[ "$1" == ping && -n "${FAKE_PING_LINES:-}" ]]; then
    local l
    while IFS= read -r l; do
      echo "${l}"; if [[ "${l}" == FAIL* ]]; then n=$((n + 1)); fi
    done < <(tr '|' '\n' <<<"${FAKE_PING_LINES}")
  elif [[ ",${FAKE_E2E_OMIT:-}," != *",$1,"* ]]; then
    if [[ ",${FAKE_E2E}," == *",$1,"* ]]; then
      echo "FAIL  $3"; n=$((n + 1))
      # The curl FAIL as on Docker Desktop kind (#1346): kubectl exec's own line follows.
      if [[ "$1" == curl && "${FAKE_CURL_NEXT:-}" != none ]]; then echo "${FAKE_CURL_NEXT:-000command terminated with exit code 28}"; fi
    else
      echo "PASS  $2"
    fi
  fi
  if [[ "$1" == "${FAKE_E2E_STOP:-}" ]]; then
    if [[ -n "${FAKE_E2E_TAIL:-}" ]]; then echo "${FAKE_E2E_TAIL}"; fi
    exit "${FAKE_E2E_RC:-1}"
  fi
}
step ping "ping -I uesimtun0 -c 10 8.8.8.8: 0% loss" "ping -I uesimtun0 -c 10 8.8.8.8: 100% loss"
step dig "dig @8.8.8.8 -b 10.45.0.2 example.com: 93.184.215.14" "dig @8.8.8.8 -b 10.45.0.2 example.com: no A record (;; connection timed out)"
step curl "curl --interface uesimtun0 https://example.com (93.184.215.14): 200" \
  "curl --interface uesimtun0 https://example.com (93.184.215.14): ${FAKE_CURL_CODE:-curl: (28) Connection timed out after 20002 milliseconds}"
step upf "UPF data plane stats: UL 10->40 pkts, DL 8->38 pkts" "UPF data plane stats did not increase within 45s: UL 10->10, DL 8->8"
step nrf-tls "8 NFs REGISTERED at the NRF over TLS" "NF -> NRF over TLS: amf not REGISTERED"
echo
if (( n == 0 )); then echo "e2e-internet PROFILE=demo: PASS"; exit "${FAKE_E2E_RC:-0}"; fi
echo "e2e-internet PROFILE=demo: FAIL (${FAKE_E2E_COUNT:-${n}} step(s))"; exit "${FAKE_E2E_RC:-1}"
EOF
cat > "${T}/bin/kubectl" <<'EOF'
#!/bin/bash
# FAKE_ERR_TOKEN: kubectl's error lines carry a bearer token (#2327).
tok=""; if [[ -n "${FAKE_ERR_TOKEN:-}" ]]; then tok=" (Authorization: Bearer errtoken0123456789)"; fi
case "$*" in
  "config view"*) echo "apiVersion: v1"; echo "# ${FAKE_MARK}" ;;
  "get --raw /version") [[ -z "${FAKE_VERSION_FAIL:-}" ]] || { echo 'Unable to connect to the server' >&2; exit 1; }
    echo '{"major":"1"}' ;;
  "cluster-info"*) echo 'Error from server (Forbidden): services is forbidden' >&2; exit 1 ;;
  "get namespace nextg-demo"*)
    # An unreachable API: from the start (FAKE_API_DOWN=always), or once the
    # deploy or the delete wrote ${FAKE_NS}.down.
    if [[ "${FAKE_API_DOWN:-}" == always || -f "${FAKE_NS}.down" ]]; then
      echo "Unable to connect to the server: dial tcp 127.0.0.1:6443: i/o timeout${tok}" >&2; exit 1
    fi
    if [[ "$*" == *--ignore-not-found* ]]; then
      if [[ -f "${FAKE_NS}" ]]; then echo "namespace/nextg-demo"; fi
    else
      [[ -f "${FAKE_NS}" ]] || { echo 'Error from server (NotFound): namespaces "nextg-demo" not found' >&2; exit 1; }
    fi ;;
  "delete namespace"*)
    # FAKE_API_DOWN=after-delete: the delete times out with the namespace still
    # there, and the API stops answering. FAKE_NS_STUCK: it times out and the
    # API still answers, with the namespace there (#2348).
    if [[ "${FAKE_API_DOWN:-}" == after-delete ]]; then
      touch "${FAKE_NS}.down"; echo "error: timed out waiting for the condition on namespaces/nextg-demo${tok}" >&2; exit 1
    fi
    if [[ -n "${FAKE_NS_STUCK:-}" ]]; then
      echo "error: timed out waiting for the condition on namespaces/nextg-demo" >&2; exit 1
    fi
    rm -f "${FAKE_NS}" ;;
  *"get nodes"*)
    # FAKE_JSONPATH_FAILS: the list fails once, silently, and the retry reads.
    if [[ -n "${FAKE_JSONPATH_FAILS:-}" && "$*" == *jsonpath* ]]; then exit 1; fi
    [[ -z "${FAKE_NODES_DENIED:-}" ]] \
      || { echo "Error from server (Forbidden): nodes is forbidden: User \"demo\" cannot list resource \"nodes\" in API group \"\" at the cluster scope${tok}" >&2; exit 1; }
    printf '%b' "${FAKE_NODES:-}" ;;
  *"{.image}"*)
    printf 'amf-1\treg/nextg/amf:core-tag \ngnb-1\treg/nextg/gnb:sim-tag \n'
    if [[ -n "${FAKE_UE_TAG:-}" ]]; then printf 'ue-1\treg/nextg/ue:%s \n' "${FAKE_UE_TAG}"; fi ;;
  *"get pods -o jsonpath={.items[*].metadata.name}"*) echo "amf-1" ;;
  *"{.spec.initContainers[*].name} {.spec.containers[*].name}"*) echo "amf" ;;
  *"logs amf-1 -c amf"*)
    echo "2026-11-11T00:00:00Z amf up, Bearer zzzzzzzzzzzzzzzzzz"
    echo "2026-11-11T00:00:00Z udr subscription 00112233445566778899aabbccddeeff/ffeeddccbbaa99887766554433221100"
    if [[ -n "${FAKE_BADBYTE:-}" ]]; then
      printf '2026-11-11T00:00:02Z amf \377 Authorization: Bearer badbytetoken0123456789 key 0123456789abcdef0123456789abcdef\n'
      echo "2026-11-11T00:00:03Z amf after-bad-byte"
    fi
    if [[ -n "${FAKE_DEMO:-}" ]]; then
      echo "2026-11-11T00:00:01Z [2026-11-11T00:00:01.000Z WARN  nextgcore_demo] DEMO MODE ACTIVE: ${FAKE_DEMO}"
    fi ;;
  *"containers[0].ports"*) echo "9090" ;;
  *"podIP"*) echo "10.0.0.1" ;;
  *"containers[0].name"*) echo "amf" ;;
  *"exec amf-1"*)
    echo 'nextgcore_build_info{nf="amf"} 1'
    if [[ -n "${FAKE_DEMO:-}" ]]; then
      # >64 KiB on both sides of the series: a reader that stops at the match
      # leaves a producer writing into a closed pipe.
      pad() { for i in $(seq 1 1500); do echo "nextgcore_pad_series{i=\"${i}\",pad=\"xxxxxxxxxxxxxxxxxxxxxxxx\"} 0"; done; }
      pad
      echo "nextg_demo_enabled{demo=\"${FAKE_DEMO%%=*}\",mode=\"${FAKE_DEMO#*=}\"} 1"
      pad
    fi ;;
esac
EOF
# python3, as demo-check.sh asks it for the seconds the host has spent asleep
# since boot (#2336): FAKE_ASLEEP "<at the start> <at the end>", one value per
# call, the last again after that; unset, 4313.120 every time; "fail", it fails.
cat > "${T}/bin/python3" <<'EOF'
#!/bin/bash
[[ "$*" == *CLOCK_MONOTONIC* && "${FAKE_ASLEEP:-}" != fail ]] || exit 1
read -r -a v <<< "${FAKE_ASLEEP:-4313.120}"
n=0; if [[ -f "${FAKE_NS}.clock" ]]; then n="$(cat "${FAKE_NS}.clock")"; fi
echo $((n + 1)) > "${FAKE_NS}.clock"
if [[ ${n} -ge ${#v[@]} ]]; then n=$((${#v[@]} - 1)); fi
echo "${v[n]}"
EOF
chmod +x "${T}/bin/kubectl" "${T}/bin/python3" "${T}"/deploy/eks/*.sh "${T}/k8s/demo-check.sh"

# demo-check.sh's private kubeconfig comes from `mktemp -t`: under TMPDIR with
# GNU mktemp, in the per-user temp dir on macOS (which ignores TMPDIR). The
# stub writes this run's marker into it, so only this self-test's files count.
probe="$(TMPDIR="${T}/tmp" mktemp -t nextg-demo-probe-XXXXXX)"; KDIR="$(dirname "${probe}")"; rm -f "${probe}"
MARK="demo-check-selftest ${T}"
cleanup() {   # also any kubeconfig a broken demo-check.sh left behind
  local f
  for f in "${KDIR}"/nextg-demo-kcfg-*; do
    if [[ -e "${f}" ]] && grep -qF "${MARK}" "${f}"; then rm -f -- "${f}"; fi
  done
  rm -rf -- "${T}"
}
trap cleanup EXIT
run() { rm -f "${T}/ns.down" "${T}/ns.clock"; PATH="${T}/bin:${PATH}" FAKE_NS="${T}/ns" FAKE_MARK="${MARK}" OUT_ROOT="${T}/out" TMPDIR="${T}/tmp" "$@"; }
kcfgs() { grep -lF "${MARK}" "${KDIR}"/nextg-demo-kcfg-* 2>/dev/null | wc -l | tr -d ' '; }
bad=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
# verdict.txt's VERDICT lines: exactly one, <its text> (#2348).
one_verdict() { [[ "$(grep '^VERDICT:' "${L}/verdict.txt")" == "$1" ]]; }

echo n | run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "aborted: exit 2" '[[ ${rc} == 2 ]]'
check "aborted: kubeconfig removed" '[[ $(kcfgs) == 0 ]]'

touch "${T}/ns"
YES=true run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "namespace exists: exit 2" '[[ ${rc} == 2 ]]'
check "namespace exists: kubeconfig removed" '[[ $(kcfgs) == 0 ]]'
check "namespace exists: namespace not deleted" '[[ -f ${T}/ns ]]'
rm -f "${T}/ns"

YES=true SIM_SHA=feedc0de1234 run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
L="${T}/out/off/off/latest"
check "scrubbed run: exit 0" '[[ ${rc} == 0 ]]'
check "scrubbed run: sim= is the passed SIM_SHA, not a checkout's HEAD" \
  'grep -q " sim=feedc0de1234$" "${L}/verdict.txt"'
check "scrubbed run: the deployed images are recorded" \
  'grep -qx "core_image=reg/nextg/amf:core-tag sim_image=reg/nextg/gnb:sim-tag" "${L}/verdict.txt"'
check "scrubbed run: no ue_image= without a ue pod" '! grep -q "^ue_image=" "${L}/verdict.txt"'
check "scrubbed run: e2e_ping_retry=none with no #2477 retry line" 'grep -qx "e2e_ping_retry=none" "${L}/verdict.txt"'
check "scrubbed run: VERDICT: PASS, teardown=ok" 'grep -q "VERDICT: PASS" "${L}/verdict.txt" && grep -q "teardown=ok" "${L}/verdict.txt"'
check "scrubbed run: one VERDICT line, PASS, the last line, after teardown=" \
  'one_verdict "VERDICT: PASS" && [[ "$(tail -n 1 "${L}/verdict.txt")" == "VERDICT: PASS" && "$(tail -n 2 "${L}/verdict.txt" | head -n 1)" == teardown=ok ]]'
check "scrubbed run: no token or JWT in any artefact" \
  '! grep -rqE "Bearer [A-Za-z0-9]{8,}|eyJ[A-Za-z0-9_-]+\." "${L}/"'
perm() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }   # GNU, then BSD
check "scrubbed run: artefacts mode 600" '[[ $(perm "${L}/deploy.log") == 600 ]]'

mkdir -p "${T}/deploy/eks/overlays/demo-k1"
: > "${T}/deploy/eks/overlays/demo-k1/kustomization.yaml"
cat > "${T}/deploy/eks/overlays/demo-k1/scenario.sh" <<'EOF'
#!/bin/bash
echo "scenario mode=${DEMO_MODE} variant=${DEMO_VARIANT}" > "${OUT}/scenario-env.txt"
# FAKE_UNSCRUBBABLE: an artefact the scrub cannot rewrite (a 254-byte name
# leaves no room for the .scrub suffix under NAME_MAX 255, for root too),
# holding only a 128-bit hex key after an invalid UTF-8 byte (#2327), or with
# FAKE_UNSCRUBBABLE=hex256 a 256-bit one and then >64 KiB of other lines: a
# leak check that stopped reading at the match would SIGPIPE the producer
# and, under pipefail, miss the key (#2347).
# FAKE_UNSCRUBBABLE=nul: the same file holding only a 256-bit key after a NUL
# on its line (BSD awk ends a line at a NUL).
if [[ -n "${FAKE_UNSCRUBBABLE:-}" ]]; then
  f="${OUT}/$(printf '%250s' '' | tr ' ' k).txt"
  key=0123456789abcdef0123456789abcdef
  if [[ "${FAKE_UNSCRUBBABLE}" == hex256 || "${FAKE_UNSCRUBBABLE}" == nul ]]; then key="${key}${key}"; fi
  if [[ "${FAKE_UNSCRUBBABLE}" == nul ]]; then
    printf 'x\000 tail %s\n' "${key}" > "${f}"
  else
    printf 'key \377 %s\n' "${key}" > "${f}"
  fi
  if [[ "${FAKE_UNSCRUBBABLE}" == hex256 ]]; then
    for i in $(seq 1 4000); do echo "line ${i} of the rest of the artefact, no key in it"; done >> "${f}"
  fi
fi
# FAKE_BINARY=<dir>: a binary artefact (a pcap header, then every byte value
# 20 times: NULs, \001 to \004, no final newline) and a text one with a model
# hash and its URL copy and no final newline, each also copied to <dir>: the
# scrub leaves both byte for byte (#2415).
if [[ -n "${FAKE_BINARY:-}" ]]; then
  mkdir -p "${OUT}/scenario"
  { printf '\324\303\262\241\002\000\004\000'
    for _ in $(seq 1 20); do for i in $(seq 0 255); do printf "\\$(printf %03o "${i}")"; done; done
  } > "${OUT}/scenario/fl-dn.pcap"
  S=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
  printf 'model sha256=%s from http://models/%s' "${S}" "${S}" > "${OUT}/scenario/no-newline.txt"
  cp "${OUT}/scenario/fl-dn.pcap" "${OUT}/scenario/no-newline.txt" "${FAKE_BINARY}/"
fi
exit "${FAKE_SCEN_RC:-0}"
EOF
chmod +x "${T}/deploy/eks/overlays/demo-k1/scenario.sh"
YES=true DEMO_VARIANT=fault-x run "${T}/k8s/demo-check.sh" k1 off >/dev/null 2>&1; rc=$?
L="${T}/out/k1/off+fault-x/latest"
check "<key> off: exit 0 under the demo-off assertions" '[[ ${rc} == 0 ]] && grep -q "VERDICT: PASS" "${L}/verdict.txt"'
check "<key> off: DEMO_MODE=off and DEMO_VARIANT reach the scenario" \
  'grep -qx "scenario mode=off variant=fault-x" "${L}/scenario-env.txt"'
check "<key> off: variant= recorded" 'grep -q "^key=k1 mode=off variant=fault-x " "${L}/verdict.txt"'
YES=true DEMO_VARIANT=x run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "off off refuses a DEMO_VARIANT: exit 2" '[[ ${rc} == 2 ]]'
YES=true DEMO_VARIANT='Bad/x' run "${T}/k8s/demo-check.sh" k1 off >/dev/null 2>&1; rc=$?
check "a malformed DEMO_VARIANT: exit 2" '[[ ${rc} == 2 ]]'

# verify-<component>: no demo key, no mode; VERIFY_CASE chooses the check.
mkdir -p "${T}/deploy/eks/overlays/verify-v1" "${T}/deploy/eks/overlays/verify-bare"
: > "${T}/deploy/eks/overlays/verify-v1/kustomization.yaml"
: > "${T}/deploy/eks/overlays/verify-bare/kustomization.yaml"
cat > "${T}/deploy/eks/overlays/verify-v1/scenario.sh" <<'EOF'
#!/bin/bash
echo "case=${VERIFY_CASE} ns=${NAMESPACE} key=${DEMO_KEY-unset} mode=${DEMO_MODE-unset} variant=${DEMO_VARIANT-unset}" > "${OUT}/scenario-env.txt"
exit "${FAKE_SCEN_RC:-0}"
EOF
chmod +x "${T}/deploy/eks/overlays/verify-v1/scenario.sh"
YES=true run "${T}/k8s/demo-check.sh" verify-v1 >/dev/null 2>&1; rc=$?
L="${T}/out/verify-v1/all/latest"
check "verify-<component>: PASS under the demo-off assertions, every check by default" \
  '[[ ${rc} == 0 ]] && one_verdict "VERDICT: PASS" && grep -qx "case=all ns=nextg-demo key=unset mode=unset variant=unset" "${L}/scenario-env.txt"'
check "verify-<component>: its own overlay, deployed without a key or a mode" \
  'grep -q "^key=verify-v1 mode=all variant=none overlay=verify-v1 " "${L}/verdict.txt" && grep -qx "deploy overlay=verify-v1 key= mode=" "${L}/deploy.log"'
YES=true VERIFY_CASE=one-case run "${T}/k8s/demo-check.sh" verify-v1 >/dev/null 2>&1; rc=$?
L="${T}/out/verify-v1/one-case/latest"
check "VERIFY_CASE reaches the scenario" '[[ ${rc} == 0 ]] && grep -q "^case=one-case " "${L}/scenario-env.txt"'
YES=true FAKE_SCEN_RC=1 VERIFY_CASE=fails run "${T}/k8s/demo-check.sh" verify-v1 >/dev/null 2>&1; rc=$?
L="${T}/out/verify-v1/fails/latest"
check "verify-<component>, the scenario fails: FAIL naming it" '[[ ${rc} == 1 ]] && grep -qx "FAIL: scenario (rc 1)" "${L}/verdict.txt"'
YES=true FAKE_DEMO=k1=on VERIFY_CASE=demo-on run "${T}/k8s/demo-check.sh" verify-v1 >/dev/null 2>&1; rc=$?
L="${T}/out/verify-v1/demo-on/latest"
check "verify-<component> with a demo active: FAIL" '[[ ${rc} == 1 ]] && grep -q "^FAIL: demo-off: 1 DEMO MODE ACTIVE" "${L}/verdict.txt"'
YES=true run "${T}/k8s/demo-check.sh" verify-bare >/dev/null 2>&1; rc=$?
L="${T}/out/verify-bare/all/latest"
check "verify-<component> without a scenario: FAIL" '[[ ${rc} == 1 ]] && grep -qx "FAIL: scenario (rc missing)" "${L}/verdict.txt"'
deploys() { find "${T}/out" -name deploy.log | wc -l | tr -d ' '; }
verify_refused() { # WHAT ARGS...
  local what="$1" before; shift
  before="$(deploys)"
  YES=true run "${T}/k8s/demo-check.sh" "$@" >/dev/null 2>&1; rc=$?
  check "verify: ${what}: exit 2, nothing deployed" '[[ ${rc} == 2 && "$(deploys)" == "${before}" ]]'
}
verify_refused "a mode" verify-v1 off
DEMO_VARIANT=x verify_refused "a DEMO_VARIANT" verify-v1
VERIFY_CASE=Bad/x verify_refused "a malformed VERIFY_CASE" verify-v1
verify_refused "an unknown component" verify-none

YES=true FAKE_UE_TAG=ue-tag run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
L="${T}/out/off/off/latest"
check "ue at its own tag: ue_image= recorded" \
  '[[ ${rc} == 0 ]] && grep -qx "ue_image=reg/nextg/ue:ue-tag" "${L}/verdict.txt"'
YES=true FAKE_UE_TAG=sim-tag run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "ue at the gnb's tag: no ue_image=" \
  '[[ ${rc} == 0 ]] && ! grep -q "^ue_image=" "${L}/verdict.txt"'

YES=true FAKE_DEMO=k1=on run "${T}/k8s/demo-check.sh" k1 on >/dev/null 2>&1; rc=$?
L="${T}/out/k1/on/latest"
check "demo on: PASS with the banner and the series (behind >64 KiB of /metrics)" \
  '[[ ${rc} == 0 ]] && grep -q "VERDICT: PASS" "${L}/verdict.txt" && grep -q "nextg_demo_enabled_series=1$" "${L}/verdict.txt"'
YES=true run "${T}/k8s/demo-check.sh" k1 on >/dev/null 2>&1; rc=$?
check "demo on without a banner: FAIL naming it" \
  '[[ ${rc} == 1 ]] && grep -qx "FAIL: no DEMO MODE ACTIVE banner for k1=on" "${L}/verdict.txt"'
check "demo on without the series: FAIL naming it" \
  '[[ ${rc} == 1 ]] && grep -qx "FAIL: no nextg_demo_enabled{demo=k1,mode=on} series" "${L}/verdict.txt"'
check "demo on without a banner or the series: one VERDICT line, FAIL" 'one_verdict "VERDICT: FAIL"'
YES=true FAKE_DEMO=k1=other run "${T}/k8s/demo-check.sh" k1 on >/dev/null 2>&1; rc=$?
check "demo on with another mode's banner and series: FAIL" \
  '[[ ${rc} == 1 ]] && grep -q "FAIL: no DEMO MODE ACTIVE banner for k1=on" "${L}/verdict.txt" && grep -q "FAIL: no nextg_demo_enabled{demo=k1,mode=on} series" "${L}/verdict.txt"'

# KIND_SKIP_INTERNET_TCP (#2325): the base e2e's curl https on Docker Desktop kind.
KIND_NODE='kind-control-plane\tkind://docker/kind/kind-control-plane\t7.0.12-linuxkit\n'
KIND_HOST_NODE='kind-worker\tkind://docker/kind/kind-worker\t6.8.0-49-generic\n'
EKS_NODE='ip-10-0-1-23.ec2.internal\taws:///us-west-2a/i-0abc1234def567890\t6.1.115-126.197.amzn2023.aarch64\n'
CURL_FAIL='FAIL  curl --interface uesimtun0 https://example.com (93.184.215.14): curl: (28) Connection timed out after 20002 milliseconds'
SKIP_HEAD="SKIPPED (environment): internet TCP, the base e2e's curl https, not counted in VERDICT. Why: KIND_SKIP_INTERNET_TCP=true on kind cluster devtest1 (kind-control-plane kind://docker/kind/kind-control-plane kernel 7.0.12-linuxkit), where Docker Desktop delivers inbound internet TCP with bad checksums"
NOT_LINUXKIT="where the curl https got no HTTP response; the node kernel is not Docker Desktop's linuxkit, so the bad-checksum fault seen there is not established for this host"
NOT_CURL="the FAIL line is not a curl https with no HTTP response (000 or a curl error)"
NO_SUMMARY='no "e2e-internet PROFILE=<p>: FAIL (1 step(s))" summary, e2e incomplete'
L="${T}/out/off/off/latest"
skipline() { grep '^SKIPPED (environment): ' "${L}/verdict.txt"; }
inetline() { grep -E '^(SKIPPED \(environment\)|internet TCP): ' "${L}/verdict.txt"; }

for v in unset "" false; do
  if [[ "${v}" == unset ]]; then
    YES=true FAKE_E2E=curl FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
  else
    YES=true KIND_SKIP_INTERNET_TCP="${v}" FAKE_E2E=curl FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
  fi
  check "flag ${v:-empty}, curl https the only e2e failure: FAIL as today" \
    '[[ ${rc} == 1 ]] && grep -qx "FAIL: base e2e (rc 1)" "${L}/verdict.txt" && grep -qx "VERDICT: FAIL" "${L}/verdict.txt"'
  check "flag ${v:-empty}: no environment line in verdict.txt" '! grep -qE "SKIPPED|internet_tcp|internet TCP" "${L}/verdict.txt"'
done

YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "flag on, kind, curl https the only e2e failure: exit 0, VERDICT: PASS, no FAIL line" \
  '[[ ${rc} == 0 ]] && grep -qx "VERDICT: PASS" "${L}/verdict.txt" && ! grep -q "^FAIL" "${L}/verdict.txt"'
check "flag on: the item is SKIPPED (environment), with why, and it is the only environment line" \
  '[[ "$(inetline)" == "${SKIP_HEAD} (nextgcore#2325, nextgsim#458 C1)" ]]'
check "flag on: the raw curl line in verdict.txt and in e2e-internet.log" \
  'grep -qxF "internet_tcp_raw=${CURL_FAIL}" "${L}/verdict.txt" && grep -qxF "${CURL_FAIL}" "${L}/e2e-internet.log"'
check "flag on: e2e_rc=1 kept, the rule result recorded" \
  'grep -q " e2e_rc=1 " "${L}/verdict.txt" && grep -qx "e2e_internet_tcp_only=yes e2e_other_fail_lines=0" "${L}/verdict.txt"'
check "flag on: the run log names the kind node" 'grep -q "KIND_SKIP_INTERNET_TCP=true on kind (kind-control-plane kind://" "${L}/run.log"'
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl FAKE_CURL_CODE='000curl: (28) Connection timed out after 20002 milliseconds' FAKE_CURL_NEXT=none \
  FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "flag on, the curl https as 000curl: (28) on one line (seen live): SKIPPED, PASS" \
  '[[ ${rc} == 0 ]] && grep -qx "VERDICT: PASS" "${L}/verdict.txt" && [[ -n "$(skipline)" ]]'
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl FAKE_NODES="${KIND_NODE}${KIND_HOST_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "flag on, a kind node without a linuxkit kernel: SKIPPED, the reason does not name Docker Desktop as the cause" \
  '[[ ${rc} == 0 ]] && skipline | grep -qF "kernel 6.8.0-49-generic), ${NOT_LINUXKIT} (nextgcore#2325" && ! skipline | grep -q "where Docker Desktop delivers"'

# Every part of the rule alone (R1 M1): each log breaks exactly one
# condition, so it FAILs only through that condition, which the NOT SKIPPED
# line names.
notskipped() {   # <label> <expected e2e rc> <expected condition> <run env...>
  local erc="$2" why="$3"
  YES=true KIND_SKIP_INTERNET_TCP=true FAKE_NODES="${KIND_NODE}" run env "${@:4}" "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
  check "flag on, $1: FAIL, NOT SKIPPED naming it" \
    '[[ ${rc} == 1 ]] && grep -qx "FAIL: base e2e (rc ${erc})" "${L}/verdict.txt" && grep -qx "VERDICT: FAIL" "${L}/verdict.txt" && [[ "$(inetline)" == "internet TCP: NOT SKIPPED (rule not met: ${why})" ]] && grep -q "^e2e_internet_tcp_only=no " "${L}/verdict.txt"'
}
notskipped "a complete curl-only log but e2e rc 2 (rc)" 2 "e2e rc 2" FAKE_E2E=curl FAKE_E2E_RC=2
notskipped "a FAIL line the summary did not count (one FAIL line)" 1 "2 FAIL lines, 1 of them not the curl https" \
  FAKE_E2E=curl,upf FAKE_E2E_COUNT=1
notskipped "curl https passes, only the UPF fails (the curl https line)" 1 "${NOT_CURL}" FAKE_E2E=upf
notskipped "the curl https got HTTP 403 (no HTTP response)" 1 "${NOT_CURL}" FAKE_E2E=curl FAKE_CURL_CODE=403 FAKE_CURL_NEXT=none
notskipped "a curl error, then HTTP 403 on the next line (no HTTP response)" 1 "the curl https got HTTP status 403" \
  FAKE_E2E=curl 'FAKE_CURL_CODE=curl: (56) Recv failure: Connection reset by peer' FAKE_CURL_NEXT=403
notskipped "a curl error, then 403 with kubectl's exit line glued on, as live (no HTTP response)" 1 "the curl https got HTTP status 403" \
  FAKE_E2E=curl 'FAKE_CURL_CODE=curl: (56) Recv failure: Connection reset by peer' 'FAKE_CURL_NEXT=403command terminated with exit code 56'
notskipped "no ping line at all (PASS ping)" 1 "no PASS ping" FAKE_E2E=curl FAKE_E2E_OMIT=ping
notskipped "no dig line at all (PASS dig)" 1 "no PASS dig" FAKE_E2E=curl FAKE_E2E_OMIT=dig
notskipped "the e2e died after the curl https, rc 1, no summary (summary)" 1 "${NO_SUMMARY}" FAKE_E2E=curl FAKE_E2E_STOP=curl
notskipped "no summary, a nested line ending in one (anchored summary)" 1 "${NO_SUMMARY}" \
  FAKE_E2E=curl FAKE_E2E_STOP=curl 'FAKE_E2E_TAIL=  6g-smoke PROFILE=demo: FAIL (1 step(s))'

for other in ping dig upf nrf-tls; do
  YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E="curl,${other}" FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
  check "flag on, curl https and ${other} fail: FAIL, NOT SKIPPED" \
    '[[ ${rc} == 1 ]] && grep -qx "FAIL: base e2e (rc 1)" "${L}/verdict.txt" && grep -qx "VERDICT: FAIL" "${L}/verdict.txt" && grep -qx "e2e_internet_tcp_only=no e2e_other_fail_lines=1" "${L}/verdict.txt" && [[ "$(inetline)" == "internet TCP: NOT SKIPPED (rule not met: 2 FAIL lines, 1 of them not the curl https)" ]]'
done
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=ping FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "flag on, ping fails and curl https passes: FAIL, NOT SKIPPED" \
  '[[ ${rc} == 1 ]] && grep -qx "FAIL: base e2e (rc 1)" "${L}/verdict.txt" && grep -q "^internet_tcp_raw=PASS  curl " "${L}/verdict.txt" && [[ "$(inetline)" == "internet TCP: NOT SKIPPED (rule not met: ${NOT_CURL})" ]]'
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=die FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "flag on, the e2e exits 2: FAIL, no curl line to report, NOT SKIPPED" \
  '[[ ${rc} == 1 ]] && grep -qx "FAIL: base e2e (rc 2)" "${L}/verdict.txt" && grep -qx "internet_tcp_raw=none (no curl line in e2e-internet.log; e2e_rc=2)" "${L}/verdict.txt" && [[ "$(inetline)" == "internet TCP: NOT SKIPPED (rule not met: e2e rc 2)" ]]'
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=all-pass FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "flag on, every e2e step passes: PASS, internet TCP: PASS, the raw PASS line kept" \
  '[[ ${rc} == 0 ]] && grep -qx "VERDICT: PASS" "${L}/verdict.txt" && [[ "$(inetline)" == "internet TCP: PASS (KIND_SKIP_INTERNET_TCP=true, nothing skipped)" ]] && grep -qx "internet_tcp_raw=PASS  curl --interface uesimtun0 https://example.com (93.184.215.14): 200" "${L}/verdict.txt" && grep -qx "e2e_internet_tcp_only=no e2e_other_fail_lines=0" "${L}/verdict.txt"'

# #2477: the in-cluster ping and the internet ping's retry line. A PASS after a
# retry shows in verdict.txt; a failing in-cluster ping is not the known
# curl fault, so KIND_SKIP_INTERNET_TCP never hides it.
P1A="PASS  ping -I uesimtun0 -c 10 172.19.0.2 (in-cluster): 0% loss"
RETRY_OK="PASS  ping -I uesimtun0 -c 10 8.8.8.8: 0% loss on the retry; the first burst lost 10% beyond the cluster, the in-cluster ping lost none (#2477)"
RETRY_BAD="FAIL  ping -I uesimtun0 -c 10 8.8.8.8: 10% loss, then 10% on the retry (#2477)"
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl FAKE_PING_LINES="${P1A}|${RETRY_OK}" FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "#2477: a PASS after a retry, curl skipped on kind: VERDICT: PASS, the retry line in verdict.txt" \
  '[[ ${rc} == 0 ]] && grep -qx "VERDICT: PASS" "${L}/verdict.txt" && grep -qxF "e2e_ping_retry=${RETRY_OK}" "${L}/verdict.txt" && grep -qx "e2e_internet_tcp_only=yes e2e_other_fail_lines=0" "${L}/verdict.txt"'
YES=true FAKE_E2E=all-pass FAKE_PING_LINES="${P1A}|${RETRY_BAD}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "#2477: loss on both bursts: VERDICT: FAIL, both losses in verdict.txt" \
  '[[ ${rc} == 1 ]] && grep -qx "FAIL: base e2e (rc 1)" "${L}/verdict.txt" && grep -qxF "e2e_ping_retry=${RETRY_BAD}" "${L}/verdict.txt"'
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl FAKE_PING_LINES="FAIL  ping -I uesimtun0 -c 10 172.19.0.2 (in-cluster): 10% loss on the core's own hops (UE, gNB, N3, UPF, N6)|PASS  ping -I uesimtun0 -c 10 8.8.8.8: 0% loss" \
  FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "#2477: the in-cluster ping fails with the curl on kind: FAIL, NOT SKIPPED" \
  '[[ ${rc} == 1 ]] && grep -qx "VERDICT: FAIL" "${L}/verdict.txt" && [[ "$(inetline)" == "internet TCP: NOT SKIPPED (rule not met: 2 FAIL lines, 1 of them not the curl https)" ]] && grep -qx "e2e_ping_retry=none" "${L}/verdict.txt"'

L="${T}/out/k1/on/latest"
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl FAKE_NODES="${KIND_NODE}" FAKE_DEMO=k1=on run "${T}/k8s/demo-check.sh" k1 on >/dev/null 2>&1; rc=$?
check "flag on, demo on with banner and series: PASS" '[[ ${rc} == 0 ]] && grep -qx "VERDICT: PASS" "${L}/verdict.txt" && [[ -n "$(skipline)" ]]'
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl FAKE_NODES="${KIND_NODE}" FAKE_DEMO=k1=on FAKE_SCEN_RC=3 run "${T}/k8s/demo-check.sh" k1 on >/dev/null 2>&1; rc=$?
check "flag on, the scenario fails: FAIL naming it" '[[ ${rc} == 1 ]] && grep -qx "FAIL: scenario (rc 3)" "${L}/verdict.txt"'
YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl FAKE_NODES="${KIND_NODE}" run "${T}/k8s/demo-check.sh" k1 on >/dev/null 2>&1; rc=$?
check "flag on, demo on without a banner: FAIL naming it" \
  '[[ ${rc} == 1 ]] && grep -qx "FAIL: no DEMO MODE ACTIVE banner for k1=on" "${L}/verdict.txt"'

L="${T}/out/off/off/latest"
NOT_KIND="KIND_SKIP_INTERNET_TCP refused: devtest1 is not a kind cluster ("
refused() {   # <label> <refusal text> <run env...>: refused before deploying, nothing left behind
  local refusal="$2"
  rm -rf "${T}/out/off/off"
  YES=true KIND_SKIP_INTERNET_TCP=true FAKE_E2E=curl run env "${@:3}" "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
  check "flag on, $1: exit 2 with the named refusal" '[[ ${rc} == 2 ]] && grep -qF "${refusal}" "${L}/run.log"'
  check "flag on, $1: nothing deployed, no verdict, kubeconfig removed" \
    '[[ ! -e "${L}/deploy.log" && ! -e "${L}/verdict.txt" && $(kcfgs) == 0 ]]'
}
refused "an EKS node" "${NOT_KIND}" FAKE_NODES="${EKS_NODE}"
check "flag on, an EKS node: the refusal names its providerID" \
  'grep -q "(ip-10-0-1-23.ec2.internal providerID=aws:///us-west-2a/i-0abc1234def567890)" "${L}/run.log"'
refused "a kind node and an EKS node" "${NOT_KIND}" FAKE_NODES="${KIND_NODE}${EKS_NODE}"
refused "no node listed" "${NOT_KIND}" FAKE_NODES=
check "flag on, no node listed: says so" 'grep -q "(no node listed)" "${L}/run.log"'
refused "an unreadable node list" "KIND_SKIP_INTERNET_TCP refused: cannot list the nodes of devtest1 to check it is kind (kubectl get nodes failed: " \
  FAKE_NODES="${KIND_NODE}" FAKE_NODES_DENIED=1
check "flag on, an unreadable node list: names kubectl's error, not \"no node listed\"" \
  'grep -qF "(kubectl get nodes failed: Error from server (Forbidden): nodes is forbidden: User " "${L}/run.log" && ! grep -q "no node listed" "${L}/run.log"'
refused "a node list that fails once, then reads" "(kubectl get nodes failed: no error text on retry)" \
  FAKE_NODES="${KIND_NODE}" FAKE_JSONPATH_FAILS=1
refused "an unreadable node list, kubectl's error carrying a token" "(kubectl get nodes failed: Error from server (Forbidden): " \
  FAKE_NODES="${KIND_NODE}" FAKE_NODES_DENIED=1 FAKE_ERR_TOKEN=1
check "flag on, that refusal: kubectl's error scrubbed in run.log" \
  'grep -qF "Bearer [REDACTED])" "${L}/run.log" && ! grep -q errtoken "${L}/run.log"'
touch "${T}/ns"
refused "an EKS node, with someone else's namespace up" "${NOT_KIND}" FAKE_NODES="${EKS_NODE}"
check "flag on, refused: someone else's namespace not deleted" '[[ -f ${T}/ns ]]'
refused "an unreadable node list, with someone else's namespace up" "cannot list the nodes of devtest1" \
  FAKE_NODES="${KIND_NODE}" FAKE_NODES_DENIED=1
check "flag on, refused as unreadable: someone else's namespace not deleted" '[[ -f ${T}/ns ]]'
rm -f "${T}/ns"
YES=true KIND_SKIP_INTERNET_TCP=yes run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "KIND_SKIP_INTERNET_TCP=yes: exit 2" '[[ ${rc} == 2 ]]'

# Teardown (#2326): "not found" told apart from "could not ask", and nothing
# deleted that this run did not create.
L="${T}/out/off/off/latest"
# Each run in its own artefact directory: two runs within one second share it
# (the stamp is to the second), and run.log is appended to.
rm -rf "${T}/out/off/off"
YES=true FAKE_DEPLOY_NS=1 run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "teardown, namespace present then gone: deleted, teardown=ok" \
  '[[ ${rc} == 0 && ! -e ${T}/ns ]] && grep -qx "teardown=ok" "${L}/verdict.txt" && grep -q "teardown: namespace nextg-demo gone" "${L}/run.log"'
# KEEP=true: teardown's early return is all that keeps the namespace (#2345).
rm -rf "${T}/out/off/off"
KEEP=true YES=true FAKE_DEPLOY_NS=1 run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "teardown, KEEP=true: exit 0, teardown=kept, the namespace left up and not deleted" \
  '[[ ${rc} == 0 && -e ${T}/ns ]] && grep -qx "teardown=kept" "${L}/verdict.txt" && grep -q "KEEP=true: namespace nextg-demo left up" "${L}/run.log" && ! grep -q "teardown: deleting" "${L}/run.log"'
rm -f "${T}/ns"
rm -rf "${T}/out/off/off"
YES=true run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "teardown, namespace absent: nothing to delete, teardown=ok" \
  '[[ ${rc} == 0 ]] && grep -qx "teardown=ok" "${L}/verdict.txt" && grep -qx "VERDICT: PASS" "${L}/verdict.txt" && ! grep -q "teardown: deleting" "${L}/run.log"'
rm -rf "${T}/out/off/off"
YES=true FAKE_DEPLOY_NS=1 FAKE_API_DOWN=teardown run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "teardown, API unreachable before the delete: teardown=unknown, FAIL, kubectl's error logged" \
  '[[ ${rc} == 1 ]] && grep -qx "teardown=unknown" "${L}/verdict.txt" && grep -qx "VERDICT: FAIL (teardown unknown)" "${L}/verdict.txt" && grep -q "teardown: cannot tell whether namespace nextg-demo exists, nothing deleted (Unable to connect to the server: " "${L}/run.log"'
check "teardown, API unreachable before the delete: no delete sent" '[[ -f ${T}/ns ]] && ! grep -q "teardown: deleting" "${L}/run.log"'
check "teardown, API unreachable before the delete: one VERDICT line, the teardown FAIL, no PASS above it" \
  'one_verdict "VERDICT: FAIL (teardown unknown)"'
rm -f "${T}/ns"
rm -rf "${T}/out/off/off"
YES=true FAKE_DEPLOY_NS=1 FAKE_API_DOWN=after-delete run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "teardown, API unreachable after the delete: teardown=unknown, FAIL, not \"gone\"" \
  '[[ ${rc} == 1 ]] && grep -qx "teardown=unknown" "${L}/verdict.txt" && grep -qx "VERDICT: FAIL (teardown unknown)" "${L}/verdict.txt" && grep -q "teardown: delete sent, but the API did not answer afterwards (Unable to connect to the server: " "${L}/run.log" && ! grep -q "namespace nextg-demo gone" "${L}/run.log"'
check "teardown, API unreachable after the delete: one VERDICT line, the teardown FAIL" 'one_verdict "VERDICT: FAIL (teardown unknown)"'
rm -f "${T}/ns"
rm -rf "${T}/out/off/off"
YES=true FAKE_DEPLOY_NS=1 FAKE_NS_STUCK=1 run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "teardown, the namespace still there after the delete: teardown=incomplete, exit 1, one VERDICT line, the teardown FAIL" \
  '[[ ${rc} == 1 && -f ${T}/ns ]] && grep -qx "teardown=incomplete" "${L}/verdict.txt" && one_verdict "VERDICT: FAIL (teardown incomplete)" && grep -q "teardown: namespace nextg-demo still present after 600 s" "${L}/run.log"'
rm -f "${T}/ns"
rm -rf "${T}/out/off/off"
YES=true FAKE_DEPLOY_NS=1 FAKE_API_DOWN=after-delete FAKE_ERR_TOKEN=1 run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "teardown, the delete's and the probe's errors carrying a token: scrubbed in run.log (written after the artefact scrub)" \
  '[[ ${rc} == 1 ]] && grep -qF "error: timed out waiting for the condition on namespaces/nextg-demo (Authorization: Bearer [REDACTED])" "${L}/run.log" && grep -q "teardown: delete sent, but the API did not answer afterwards (Unable to connect to the server: .*Bearer \[REDACTED\])" "${L}/run.log" && ! grep -rq errtoken "${L}/"'
rm -f "${T}/ns"
rm -rf "${T}/out/off/off"
YES=true FAKE_API_DOWN=always run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "API unreachable at the namespace pre-check: exit 2, nothing deployed, kubeconfig removed" \
  '[[ ${rc} == 2 && ! -e "${L}/deploy.log" && $(kcfgs) == 0 ]] && grep -q "cannot tell whether namespace nextg-demo exists (Unable to connect to the server: .*); not deploying" "${L}/run.log"'
rm -rf "${T}/out/off/off"
YES=true FAKE_API_DOWN=always FAKE_ERR_TOKEN=1 run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "API unreachable at the pre-check, its error carrying a token: scrubbed in run.log" \
  '[[ ${rc} == 2 ]] && grep -q "cannot tell whether namespace nextg-demo exists (Unable to connect to the server: .*Bearer \[REDACTED\])); not deploying" "${L}/run.log" && ! grep -q errtoken "${L}/run.log"'
touch "${T}/ns"
rm -rf "${T}/out/off/off"
YES=true FAKE_VERSION_FAIL=1 run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "cannot reach cluster (namespaces still readable): exit 2, someone else's namespace not deleted" \
  '[[ ${rc} == 2 && -f ${T}/ns && $(kcfgs) == 0 ]] && grep -q "cannot reach cluster devtest1" "${L}/run.log" && ! grep -q "teardown: deleting" "${L}/run.log"'
rm -f "${T}/ns"

# The 128-bit hex scrub and scrapes= with this host's tools (#2327).
rm -rf "${T}/out/off/off"
YES=true run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "scrub: each 32-hex token redacted, two adjacent ones included" \
  '[[ ${rc} == 0 ]] && grep -qF "sm context ref [REDACTED-HEX128], udr subscription [REDACTED-HEX128]/[REDACTED-HEX128], " "${L}/deploy.log" && grep -qF "udr subscription [REDACTED-HEX128]/[REDACTED-HEX128]" "${L}/logs/amf-1_amf.log" && ! grep -rqE "(^|[^0-9A-Za-z_])[0-9a-fA-F]{32}([^0-9A-Za-z_]|$)" "${L}/"'
check "scrub: a 32-hex token at the start of a line redacted, and the run passes" \
  '[[ ${rc} == 0 ]] && grep -qxF "[REDACTED-HEX128] is the first field" "${L}/deploy.log"'
check "scrub: a 40-hex SHA and 33 hex digits are left as they are" \
  'grep -qF "image sha 0123456789abcdef0123456789abcdef01234567, odd 0123456789abcdef0123456789abcdef0" "${L}/deploy.log"'
check "scrub: 64-hex keys redacted, at the start of a line, two adjacent and at the end; 65 hex digits kept" \
  '[[ ${rc} == 0 ]] && grep -qxF "[REDACTED-HEX256] is a kausf" "${L}/deploy.log" && grep -qxF "kamf=[REDACTED-HEX256]/[REDACTED-HEX256], odd 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0, kgnb [REDACTED-HEX256]" "${L}/deploy.log"'
check "scrub: sha256: and sha256= SHA-256 values kept and not a leak; a short one and a Bearer token redacted; no hold marker left" \
  '[[ ${rc} == 0 ]] && grep -qxF "image reg/nextg/amf@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef, model sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 golden=ok, short sha256:[REDACTED-HEX128], Bearer [REDACTED]:[REDACTED-HEX256]" "${L}/deploy.log" && ! LC_ALL=C grep -rq "$(printf "\001")" "${L}/"'
check "scrub: a labelled hash at the end of a URL path on its line kept, so chain.py S3 holds (#2415)" \
  '[[ ${rc} == 0 ]] && grep -qxF "anlf model v1 verified sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 from http://nwdaf-mtlf:8080/models/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210" "${L}/deploy.log" && ! grep -q "credential pattern" "${L}/verdict.txt"'
check "scrub: another 64-hex value at the end of a URL, and the hash with no label on its line, redacted (#2415)" \
  'grep -qxF "anlf url http://nwdaf-mtlf:8080/models/[REDACTED-HEX256] sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210" "${L}/deploy.log" && grep -qxF "anlf unlabelled http://nwdaf-mtlf:8080/models/[REDACTED-HEX256]" "${L}/deploy.log"'
check "scrapes=: digits only, no padding" 'grep -qE " scrapes=1$" "${L}/verdict.txt"'
check "leak check: a 40-hex SHA and 33 hex digits are not a leak" \
  '[[ ${rc} == 0 ]] && ! grep -q "credential pattern" "${L}/verdict.txt"'

# An invalid UTF-8 byte before a token and a key, in a UTF-8 locale (C.UTF-8:
# macOS and glibc both have it). BSD sed stopped at the byte, so the pod log
# was cut short there and deploy.log kept unscrubbed (#2327).
rm -rf "${T}/out/off/off"
YES=true FAKE_BADBYTE=1 LC_ALL=C.UTF-8 run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
L="${T}/out/off/off/latest"
check "invalid byte: the token and the key on its line are redacted" \
  'LC_ALL=C grep -qF "Bearer [REDACTED] key [REDACTED-HEX128]" "${L}/deploy.log" && LC_ALL=C grep -qF "Bearer [REDACTED] key [REDACTED-HEX128]" "${L}/logs/amf-1_amf.log" && ! LC_ALL=C grep -rqF badbytetoken "${L}/"'
check "invalid byte: the lines after it are kept" \
  'grep -qx "deploy after-bad-byte" "${L}/deploy.log" && grep -qx "2026-11-11T00:00:03Z amf after-bad-byte" "${L}/logs/amf-1_amf.log"'
check "invalid byte: log-chain.txt holds every pod-log line, that one included" \
  '[[ $(wc -l <"${L}/log-chain.txt") -eq 4 ]] && grep -q "\[amf-1_amf\] amf after-bad-byte$" "${L}/log-chain.txt"'
check "invalid byte: VERDICT: PASS, no .scrub file left" \
  '[[ ${rc} == 0 ]] && grep -q "VERDICT: PASS" "${L}/verdict.txt" && [[ -z $(find "${L}/" -name "*.scrub") ]]'

# An artefact the scrub cannot rewrite, holding only a 128-bit hex key after an
# invalid byte: the leak check counts hex keys and reads bytes, so the run
# FAILs naming that file and no other (#2327).
rm -rf "${T}/out/k1/off"
YES=true FAKE_UNSCRUBBABLE=1 LC_ALL=C.UTF-8 run "${T}/k8s/demo-check.sh" k1 off >/dev/null 2>&1; rc=$?
L="${T}/out/k1/off/latest"
check "leak check: a hex key the scrub could not reach FAILs the run, naming its file" \
  '[[ ${rc} == 1 ]] && grep -qE "credential pattern left in: [^ ]*/k{250}\.txt$" "${L}/verdict.txt"'
rm -rf "${T}/out/k1/off"
YES=true FAKE_UNSCRUBBABLE=hex256 LC_ALL=C.UTF-8 run "${T}/k8s/demo-check.sh" k1 off >/dev/null 2>&1; rc=$?
check "leak check: a 64-hex key the scrub could not reach FAILs the run, naming its file (#2347)" \
  '[[ ${rc} == 1 ]] && grep -qE "credential pattern left in: [^ ]*/k{250}\.txt$" "${L}/verdict.txt"'

# A key after a NUL is a key: the leak check reads the whole line on every awk.
rm -rf "${T}/out/k1/off"
YES=true FAKE_UNSCRUBBABLE=nul LC_ALL=C.UTF-8 run "${T}/k8s/demo-check.sh" k1 off >/dev/null 2>&1; rc=$?
check "leak check: a 64-hex key after a NUL FAILs the run, naming its file" \
  '[[ ${rc} == 1 ]] && grep -qE "credential pattern left in: [^ ]*/k{250}\.txt$" "${L}/verdict.txt"'
# Binary artefacts and ones with no final newline come out of the scrub byte for
# byte (a saved pcap, #2415).
rm -rf "${T}/out/k1/off" "${T}/bin-copy"; mkdir -p "${T}/bin-copy"
YES=true FAKE_BINARY="${T}/bin-copy" LC_ALL=C.UTF-8 run "${T}/k8s/demo-check.sh" k1 off >/dev/null 2>&1; rc=$?
check "a binary artefact (NULs, every byte value, no final newline): byte for byte, PASS" \
  '[[ ${rc} == 0 && -s "${T}/bin-copy/fl-dn.pcap" ]] && cmp -s "${T}/bin-copy/fl-dn.pcap" "${L}/scenario/fl-dn.pcap" && one_verdict "VERDICT: PASS"'
check "a text artefact with no final newline: byte for byte, its model hash and URL copy kept" \
  '[[ -s "${T}/bin-copy/no-newline.txt" ]] && cmp -s "${T}/bin-copy/no-newline.txt" "${L}/scenario/no-newline.txt"'

# Host sleep (#2336). Every run so far read 4313.120 s asleep at the start and
# the end.
L="${T}/out/off/off/latest"
rm -rf "${T}/out/off/off"
YES=true run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "host sleep: asleep time unchanged: host_sleep_s=0, PASS" \
  '[[ ${rc} == 0 ]] && grep -qx "host_sleep_s=0" "${L}/verdict.txt" && one_verdict "VERDICT: PASS"'
rm -rf "${T}/out/off/off"
YES=true FAKE_ASLEEP='4313.120 4795.500' run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "host sleep: asleep 482.4 s more at the end: exit 3, host_sleep_s=482, one VERDICT: VOID line, after teardown=ok" \
  '[[ ${rc} == 3 ]] && grep -qx "host_sleep_s=482" "${L}/verdict.txt" && one_verdict "VERDICT: VOID (environment: host slept 482 s during the run)" && grep -qx "teardown=ok" "${L}/verdict.txt"'
check "host sleep: run.log says so, with the two readings" \
  'grep -qF "the host slept 482 s during the run (asleep since boot: 4313.120 s at the start, 4795.500 s at the end): the result is VOID" "${L}/run.log"'
rm -rf "${T}/out/off/off"
YES=true FAKE_E2E=curl FAKE_ASLEEP='100.000 700.000' run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "host sleep in a run whose e2e failed: exit 3, VOID, the FAIL: line kept" \
  '[[ ${rc} == 3 ]] && grep -qx "FAIL: base e2e (rc 1)" "${L}/verdict.txt" && one_verdict "VERDICT: VOID (environment: host slept 600 s during the run)"'
rm -rf "${T}/out/off/off"
YES=true FAKE_ASLEEP='100.000 100.400' run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "host sleep: 0.4 s rounds to 0: host_sleep_s=0, PASS" \
  '[[ ${rc} == 0 ]] && grep -qx "host_sleep_s=0" "${L}/verdict.txt" && one_verdict "VERDICT: PASS"'
rm -rf "${T}/out/off/off"
YES=true FAKE_DEPLOY_NS=1 FAKE_API_DOWN=teardown FAKE_ASLEEP='0.000 60.000' run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
check "host sleep and a teardown that did not finish: exit 1, the teardown FAIL is the one VERDICT line" \
  '[[ ${rc} == 1 ]] && grep -qx "host_sleep_s=60" "${L}/verdict.txt" && one_verdict "VERDICT: FAIL (teardown unknown)"'
rm -f "${T}/ns"
# A key left in an artefact is not the environment's doing: the run FAILs,
# exit 1, though the host slept, and does not say VOID (#2415).
rm -rf "${T}/out/k1/off"
YES=true FAKE_UNSCRUBBABLE=1 FAKE_ASLEEP='0.000 60.000' LC_ALL=C.UTF-8 run "${T}/k8s/demo-check.sh" k1 off >/dev/null 2>&1; rc=$?
L="${T}/out/k1/off/latest"
check "host sleep and a credential pattern left in an artefact: exit 1, one VERDICT line, the leak FAIL, not VOID" \
  '[[ ${rc} == 1 ]] && grep -qx "host_sleep_s=60" "${L}/verdict.txt" && grep -qE "^FAIL: credential pattern left in: [^ ]*/k{250}\.txt$" "${L}/verdict.txt" && one_verdict "VERDICT: FAIL (credential pattern left in an artefact)"'
L="${T}/out/off/off/latest"
for a in fail 'nan 60.000' '0.000 -' '0.000 -1.000'; do
  rm -rf "${T}/out/off/off"
  YES=true FAKE_ASLEEP="${a}" run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
  check "host sleep: python3 giving \"${a}\": host_sleep_s=unknown (...), PASS" \
    '[[ ${rc} == 0 ]] && grep -qx "host_sleep_s=unknown (python3 could not read the kernel clocks)" "${L}/verdict.txt" && one_verdict "VERDICT: PASS"'
done
# demo-check.sh's own reading, on this host's clocks: macOS CLOCK_MONOTONIC_RAW
# and CLOCK_UPTIME_RAW, Linux CLOCK_BOOTTIME and CLOCK_MONOTONIC.
if command -v python3 >/dev/null 2>&1; then
  eval "$(awk '/^asleep_s\(\) \{/ { p = 1 } p { print } p && /^}/ { exit }' "${T}/k8s/demo-check.sh")"
  a1="$(asleep_s)"; sleep 1; a2="$(asleep_s)"
  check "host sleep: this host's python3 reads the clocks: ${a1:-nothing}, then ${a2:-nothing} a second later" \
    '[[ "${a1}" =~ ^[0-9]+[.][0-9]{3}$ && "${a2}" =~ ^[0-9]+[.][0-9]{3}$ ]] && awk -v a="${a1}" -v b="${a2}" "BEGIN { exit !(b - a < 0.5 && a - b < 0.5) }"'
else
  echo "skip host sleep: no python3 on this host to read the clocks with"
fi

# PLATFORM=openshift. The project is a file, "<Kind> <name> <owner's kind>" a line.
mkdir -p "${T}/osbin" "${T}/deploy/eks/platforms/openshift"
cat > "${T}/osbin/kubectl" <<'EOF'
#!/bin/bash
echo "$*" >>"${FAKE_PROJECT}.calls"
down() { [[ "${FAKE_API_DOWN:-}" == always || -f "${FAKE_NS}.down" ]]; }
case "$*" in
  "config current-context") echo "${FAKE_CONTEXT-the-project/user}"; exit 0 ;;
  *" custom-columns="*) down && exit 1; cat "${FAKE_PROJECT}"; exit 0 ;;
  *"get deployments,statefulsets,jobs,pods,"*"-o name")
    down && { echo "Unable to connect to the server" >&2; exit 1; }
    if grep -q '^Deployment amf ' "${FAKE_PROJECT}"; then echo "deployment.apps/amf"; fi; exit 0 ;;
esac
a=()
while [[ $# -gt 0 ]]; do if [[ "$1" == -l ]]; then shift; else a+=("$1"); fi; shift; done
exec "${FAKE_BASE}/kubectl" "${a[@]}"
EOF
cat > "${T}/deploy/eks/platforms/openshift/teardown.sh" <<'EOF'
#!/bin/bash
n=$(($(wc -l <"${FAKE_PROJECT}.torn") + 1))
echo "project=${OPENSHIFT_PROJECT} platform=${PLATFORM} render=$(cat "$1")" >>"${FAKE_PROJECT}.torn"
[[ "${n}" -gt "${FAKE_TEARDOWN_FAILS:-0}" ]] || { echo "still there, Bearer teardowntoken0123456789"; exit 1; }
grep -vE '^(Deployment amf|Pod amf-1) ' "${FAKE_PROJECT}" >"${FAKE_PROJECT}.new"; mv "${FAKE_PROJECT}.new" "${FAKE_PROJECT}"
EOF
chmod +x "${T}/osbin/kubectl" "${T}/deploy/eks/platforms/openshift/teardown.sh"
# os VAR=value ...: one run of verify-v1 in a project that holds a build cache.
os() {
  rm -rf "${T}/out/verify-v1/os" "${T}/ns.down" "${T}/ns.clock"
  : >"${T}/project.calls"; : >"${T}/project.torn"
  printf 'Deployment nextg-builder <none>\nPersistentVolumeClaim cache <none>\n' >"${T}/project"
  if [[ "$1" == HELD=1 ]]; then echo 'Deployment amf <none>' >>"${T}/project"; shift; fi
  env PATH="${T}/osbin:${T}/bin:${PATH}" FAKE_BASE="${T}/bin" FAKE_PROJECT="${T}/project" FAKE_NS="${T}/ns" FAKE_MARK="${MARK}" \
    OUT_ROOT="${T}/out" TMPDIR="${T}/tmp" YES=true PLATFORM=openshift OPENSHIFT_PROJECT=proj-a KUBECONFIG=/dev/null VERIFY_CASE=os \
    "$@" "${T}/k8s/demo-check.sh" verify-v1 >"${T}/os.log" 2>&1; rc=$?
  L="${T}/out/verify-v1/os/latest"
}
torn() { wc -l <"${T}/project.torn" | tr -d ' '; }
renders() { find "${T}/out/verify-v1/os/" -maxdepth 1 -name '*.applied.yaml*' | wc -l | tr -d ' '; }
os FAKE=1
check "openshift: PASS, teardown=ok, cluster=openshift and not the context's name" \
  '[[ ${rc} == 0 ]] && one_verdict "VERDICT: PASS" && grep -qx "teardown=ok" "${L}/verdict.txt" && grep -q " cluster=openshift namespace=proj-a " "${L}/verdict.txt" && ! grep -rq "the-project/user" "${L}/"'
check "openshift: the deploy gets the project, p2, the mirror and the tools" \
  'grep -qx "deploy project=proj-a phase=p2 mirror=true tools=true" "${L}/deploy.log"'
check "openshift: the e2e gets the project and the tools container, the scenario the project" \
  'grep -qx "e2e ns=proj-a tools=e2e-tools" "${L}/e2e-internet.log" && grep -q " ns=proj-a " "${L}/scenario-env.txt"'
check "openshift: torn down once, with this run's render, which is gone" \
  '[[ "$(cat "${T}/project.torn")" == "project=proj-a platform=openshift render=kind: Deployment" && $(renders) == 0 ]]'
check "openshift: no namespace is read, made or deleted" '! grep -qE "(get|create|delete) (namespace|project)" "${T}/project.calls"'
OURS_L='-l app.kubernetes.io/part-of in (nextg,nextgcore,nextgsim,nextg-epc)'
check "openshift: the wait and every list of pods select our labels" \
  'grep -qF "wait --for=condition=Available deployment ${OURS_L} " "${T}/project.calls" && [[ "$(grep -c "get pods" "${T}/project.calls")" == "$(grep -cF "get pods ${OURS_L} " "${T}/project.calls")" ]]'
check "openshift: what was there before is there still" '[[ "$(cat "${T}/project")" == "$(printf "Deployment nextg-builder <none>\nPersistentVolumeClaim cache <none>")" ]]'
os HELD=1 FAKE=1
check "openshift: a core is there already: exit 2 naming it, no deploy, no teardown" \
  '[[ ${rc} == 2 && $(torn) == 0 && ! -e "${L}/deploy.log" ]] && grep -q "project proj-a holds a core already (deployment.apps/amf" "${T}/os.log"'
os FAKE_TAKEN=PersistentVolumeClaim/cache
check "openshift: the render has an object of the project: exit 2, nothing applied or torn down" \
  '[[ ${rc} == 2 && $(torn) == 0 && $(renders) == 0 ]] && grep -q "refused before anything was applied to project proj-a" "${T}/os.log" && grep -q "^PersistentVolumeClaim cache " "${T}/project"'
os FAKE_API_DOWN=always
check "openshift: a project that cannot be listed: exit 2, no deploy" '[[ ${rc} == 2 && $(torn) == 0 && ! -e "${L}/deploy.log" ]]'
os OPENSHIFT_PROJECT=
check "openshift: no OPENSHIFT_PROJECT: exit 2" '[[ ${rc} == 2 ]] && grep -q "set OPENSHIFT_PROJECT" "${T}/os.log"'
os KUBECONFIG=
check "openshift: no KUBECONFIG: exit 2" '[[ ${rc} == 2 ]] && grep -q "set KUBECONFIG" "${T}/os.log"'
os FAKE_CONTEXT=
check "openshift: no current context: exit 2, not the default context" '[[ ${rc} == 2 ]] && grep -q "no current context" "${T}/os.log"'
os FAKE_DEPLOY_RC=1
check "openshift: a failed deploy is torn down with its render" '[[ ${rc} == 1 && $(torn) == 1 ]] && grep -qx "FAIL: deploy" "${L}/verdict.txt" && grep -qx "teardown=ok" "${L}/verdict.txt"'
os FAKE_TEARDOWN_FAILS=1
check "openshift: the teardown works the second time: ok, its output scrubbed" \
  '[[ ${rc} == 0 && $(torn) == 2 ]] && grep -qx "teardown=ok" "${L}/verdict.txt" && ! grep -rq teardowntoken "${L}/"'
os FAKE_TEARDOWN_FAILS=9
check "openshift: a teardown that fails twice: incomplete, FAIL, the render kept" \
  '[[ ${rc} == 1 && $(torn) == 2 && $(renders) == 2 ]] && one_verdict "VERDICT: FAIL (teardown incomplete)" && grep -q "platforms/openshift/teardown.sh .*[.]applied[.]yaml" "${L}/run.log"'
os FAKE_LEFT='Secret of-a-scenario <none>'
check "openshift: an object that the run leaves: incomplete, naming it alone" \
  '[[ ${rc} == 1 ]] && one_verdict "VERDICT: FAIL (teardown incomplete)" && grep -qE "since the start of the run: Secret/of-a-scenario $" "${L}/run.log"'
os FAKE_LEFT='Pod nextgcore-7-build Build'
check "openshift: a pod that another object owns is not counted" '[[ ${rc} == 0 ]] && grep -qx "teardown=ok" "${L}/verdict.txt"'
os FAKE_API_DOWN=teardown
check "openshift: the project cannot be listed at the end: teardown=unknown, FAIL" '[[ ${rc} == 1 ]] && one_verdict "VERDICT: FAIL (teardown unknown)"'
os KEEP=true
check "openshift: KEEP=true: nothing torn down, the render kept" '[[ ${rc} == 0 && $(torn) == 0 ]] && grep -q "remove it with: OPENSHIFT_PROJECT=proj-a" "${L}/run.log"'

# GNU and BSD sed both take -i with an attached suffix.
sed -i.orig 's|  scrub <"${f}" >"${f}.scrub" \&\& mv "${f}.scrub" "${f}"|  :|' "${T}/k8s/demo-check.sh" \
  && rm -f "${T}/k8s/demo-check.sh.orig"
YES=true run "${T}/k8s/demo-check.sh" off off >/dev/null 2>&1; rc=$?
L="${T}/out/off/off/latest"
check "unscrubbed run: FAIL naming the leak" \
  '[[ ${rc} == 1 ]] && grep -q "credential pattern left in" "${L}/verdict.txt"'

[[ ${bad} == 0 ]] && echo "demo-check self-test ok"
exit "${bad}"
