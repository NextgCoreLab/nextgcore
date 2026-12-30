#!/usr/bin/env bash
# Run one demo arm on a Kubernetes cluster (local kind; EKS was retired on
# 2026-12-06) and capture its evidence (nextgcore#1395, nextgsim#458).
#
#   k8s/demo-check.sh <key> <mode>      deploy/eks/overlays/demo-<key>, mode <mode>
#   k8s/demo-check.sh off off           the demo-OFF control: deploy/eks/overlays/demo
#   k8s/demo-check.sh <key> off         a demo's own demo-off arm: its overlay
#                                       (topology, images, scenario) with no
#                                       demo: block anywhere
#   k8s/demo-check.sh verify-<component>
#                                       deploy/eks/overlays/verify-<component>:
#                                       the checks of one component of the base
#                                       core. Not a demo: no mode, no demo: block,
#                                       and VERIFY_CASE chooses the check
#
# Steps:
#   1. deploy the overlay with PROFILE=demo deploy/eks/deploy-eks.sh into its own
#      namespace (nextg-demo) and wait until every Deployment is Available;
#   2. run the base e2e (PROFILE=demo deploy/eks/e2e-internet.sh) and the demo's
#      seeded scenario, deploy/eks/overlays/demo-<key>/scenario.sh, if it has one;
#   3. capture the ordered log chain, a /metrics scrape of every NF, the pod
#      events and the pod/image list into /tmp/eks-val/demos/<key>/<mode>/<UTC>/
#      (and the `latest` link beside it);
#   4. print PASS or FAIL from the assertions below, or VOID if the host slept
#      during the run (see "Host sleep" below);
#   5. delete the namespace, on success AND on failure (KEEP=true keeps it).
#      verdict.txt records teardown=ok, incomplete (still there after 600 s)
#      or unknown (the API did not answer, so it may still be there); the
#      last two FAIL the run. Only a namespace this run went on to create is
#      ever deleted. verdict.txt ends with teardown= and then its one
#      VERDICT: line, written once the teardown is known.
#
# Assertions every run makes, on top of the e2e and the scenario:
#   off      no process logged "DEMO MODE ACTIVE", no "[demo:" line, and no scrape
#            has a nextg_demo_enabled series: the demo-off arm is the base core.
#            The same for <key> off and verify-<component>.
#   <key>    some process logged "DEMO MODE ACTIVE: ...<key>=<mode>..." and some
#            scrape has nextg_demo_enabled{demo="<key>",mode="<mode>"} 1.
#
# Environment:
#   KUBE_CONTEXT       kubeconfig context to deploy into (default devtest1). The
#                      run uses a private copy of that context; your current
#                      context is neither used nor changed.
#   PLATFORM=openshift run in a project of an OpenShift cluster, as a user of
#                      that project (see "OpenShift" below). Unset, eks or kind:
#                      as described above, in the namespace nextg-demo.
#   OPENSHIFT_PROJECT  the project, required with PLATFORM=openshift
#   YES=true           do not ask for confirmation
#   KEEP=true          leave the namespace up afterwards
#   OUT_ROOT           artefact root (default /tmp/eks-val/demos)
#   ENABLE_DATAPLANE   default true (the e2e needs the data-plane UPF)
#   EPHEMERAL_STORAGE  default true (devtest1 has no EBS CSI StorageClass)
#   CORE_IMAGE_TAG / SIM_IMAGE_TAG / UE_IMAGE_TAG / IMAGE_TAG   passed to deploy-eks.sh
#   REGISTRY / REPO_PREFIX   passed to deploy-eks.sh. On kind, the registry the
#                      nodes pull from (localhost:5002, say): a REGISTRY that is
#                      not ECR needs no aws CLI or AWS credentials (#2343,
#                      deploy/eks/overlays/README.md)
#   DEMO_VARIANT       optional [a-z0-9-]+: a scenario arm that is not a mode
#                      (for example a fault injected by the scenario). Passed to
#                      scenario.sh, recorded in verdict.txt, and the artefacts go
#                      to <key>/<mode>+<variant>/ so arms never share a directory.
#   VERIFY_CASE        verify-<component> only, [a-z0-9-]+: the check to run
#                      (default all). Passed to scenario.sh, recorded as mode= in
#                      verdict.txt, and the artefacts go to
#                      verify-<component>/<case>/.
#   SIM_SHA            the nextgsim commit the gnb/ue images were built from,
#                      recorded as sim= in verdict.txt (default: unrecorded).
#                      The images' own references are recorded as core_image=
#                      and sim_image= (the gnb), plus ue_image= when it differs,
#                      read from the deployed pods.
#   KIND_SKIP_INTERNET_TCP=true
#                      kind only (nextgcore#2325, nextgsim#458 C1). Docker Desktop
#                      delivers inbound internet TCP to a kind node with bad
#                      checksums, so the base e2e's curl https cannot pass there.
#                      With this set, that one check is reported as
#                      "SKIPPED (environment)" and does not fail the run, but
#                      only when it is the e2e's only failure and it got no
#                      HTTP response. The rule, every part required: e2e rc 1;
#                      exactly one FAIL line; that line is the curl https, its
#                      result 000 or a curl error (an HTTP status, there or on
#                      the next line, means TCP worked: not this fault); PASS
#                      for ping and for dig; and the e2e's own
#                      "e2e-internet PROFILE=<p>: FAIL (1 step(s))" summary, so
#                      an e2e that died part-way never passes. Any other e2e
#                      failure still FAILs the run, including DNS, the UPF
#                      counters, the 6G smoke and the NRF TLS gate (in-cluster
#                      TCP).
#                      Refused (exit 2, before anything is deployed) unless
#                      every node of the cluster has a kind:// providerID, so a
#                      run on EKS or any other real cluster can never skip it;
#                      a node list kubectl cannot read refuses too, naming
#                      kubectl's error.
#                      Nothing is hidden: e2e_rc= and e2e-internet.log stay raw.
#                      verdict.txt adds three lines. The first is one of:
#                        SKIPPED (environment): ... Why: ...   the rule held
#                        internet TCP: PASS (...)               e2e rc 0
#                        internet TCP: NOT SKIPPED (rule not met: <condition>)
#                      then internet_tcp_raw= (the curl line as the e2e printed
#                      it) and e2e_internet_tcp_only=yes|no with the count of
#                      the other FAIL lines. VERDICT: is then the scenario
#                      verdict: every check except a SKIPPED one.
#                      Unset, empty or false: off, exactly as without it.
#
# verdict.txt's e2e_ping_retry= (nextgcore#2477): the e2e's internet ping lost
# echoes and was run once more (lib/e2e-ping.sh), so the PASS or FAIL line with
# both bursts' loss; "none" when no retry ran. A PASS after a retry needs the
# in-cluster ping (every hop of the core) to have lost nothing.
#
# OpenShift. The project is given: it holds other things too (image builds, a
# cache), so it is never created, labelled or deleted, and nothing in it is
# touched that this run did not make.
#   - KUBECONFIG must name the project's own file; its current context is used
#     unless KUBE_CONTEXT names another. verdict.txt says cluster=openshift.
#   - The deploy is PLATFORM=openshift's, OPENSHIFT_PHASE=p2, with the images of
#     the project (OPENSHIFT_IMAGE_MIRROR, default true) and with the tools of
#     the e2e in the ue and upf pods (OPENSHIFT_E2E_TOOLS): a project user may
#     not add ephemeral containers. The OPENSHIFT_* knobs of
#     deploy/eks/platforms/openshift/platform.env pass through.
#   - The run is refused (exit 2) when the project holds anything of a core
#     already: objects labelled part-of nextg, nextgcore, nextgsim or nextg-epc;
#     and, before anything is applied, when the render has an object that the
#     project holds.
#   - The waits, the pod list, the logs and the scrapes are of those objects only.
#   - The teardown is platforms/openshift/teardown.sh with the render that this
#     run applied, tried twice. Then the project's objects are compared with
#     those before the deploy: a new one that no other object owns is named in
#     run.log and gives teardown=incomplete. It is not deleted. The render is
#     beside the artefacts, not in them, as <UTC>.applied.yaml, and goes away
#     with the deployment: while it is there, there is something to tear down.
#
# Private by default: nothing here publishes a port or opens a port-forward.
# Metrics are read with `kubectl exec` inside each pod; the artefacts hold no
# Secret, and log lines are scrubbed of bearer tokens, JWTs and 128-bit and
# 256-bit hex keys (byte by byte, whatever the locale); one left in any artefact
# FAILs the run, even one whose host slept (a key on disk is not the
# environment's doing, #2415). A 64-hex value labelled sha256: or sha256= (an
# image digest, a model's hash) is a hash, not a key, and is kept, and so is
# the same value at the end of a URL path on its line (/<hash>, the D441E
# AnLF's "model v1 verified sha256=<h> from <url>/<h>", which
# docker/rust/configs/demo-d441e/chain.py re-checks from a saved log, #2415).
#
# Host sleep (nextgcore#2336). A host that sleeps freezes the cluster for that
# long (kind's nodes, in Docker Desktop's VM on macOS), and the run then fails,
# or passes, for reasons that are not the demo's. So once the checks are done,
# before the teardown, the script reads how long the host has been asleep since
# the deploy started: the growth of the difference between a kernel clock that
# runs during sleep and one that does not (Linux CLOCK_BOOTTIME and
# CLOCK_MONOTONIC, macOS CLOCK_MONOTONIC_RAW and CLOCK_UPTIME_RAW), read with
# python3. Not `pmset -g log`: its "<n> secs" is missing on some macOS Sleep
# entries, and its Sleep type also logs "Entering DarkWake state", in which
# the host runs. verdict.txt records host_sleep_s=<seconds>, or
# host_sleep_s=unknown (<why>) when python3 cannot read the clocks, which
# changes nothing. If the host slept (host_sleep_s, rounded to whole seconds,
# is 1 or more), the verdict is VERDICT: VOID (environment: host slept <n> s
# during the run), the checks' FAIL: lines are kept, and the run exits 3; a
# teardown that did not finish, or a credential pattern left in an artefact,
# still FAILs it (exit 1, #2415). The window starts after the
# confirmation prompt, so a host left asleep at the prompt does not count.
#
# Exit: 0 PASS, 1 FAIL, 2 usage or environment error, 3 VOID (the host slept).
set -uo pipefail
# Artefacts hold subscriber identities (IMSIs in NF logs): owner-only.
umask 077

usage() { sed -n '2,/^# Exit:/p' "$0"; exit 2; }
if [[ "${1:-}" == verify-* ]]; then
  [[ $# -eq 1 ]] || { echo "a verify key takes no mode: VERIFY_CASE=<case> $0 $1" >&2; exit 2; }
  KEY="$1"; MODE="${VERIFY_CASE:-all}"
else
  [[ $# -eq 2 ]] || usage
  KEY="$1"; MODE="$2"
fi
NAME_RE='^[a-z0-9][a-z0-9-]*$'
[[ "${KEY}" =~ ${NAME_RE} && "${MODE}" =~ ${NAME_RE} ]] \
  || { echo "key and mode (or VERIFY_CASE) must be [a-z0-9-]+" >&2; exit 2; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
EKS_DIR="${CORE_DIR}/deploy/eks"
NS="nextg-demo"
OPENSHIFT=no
if [[ "${PLATFORM:-}" == openshift ]]; then
  OPENSHIFT=yes
  NS="${OPENSHIFT_PROJECT:-}"
  [[ "${NS}" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] \
    || { echo "PLATFORM=openshift: set OPENSHIFT_PROJECT to the project to run in" >&2; exit 2; }
  [[ -n "${KUBECONFIG:-}" ]] \
    || { echo "PLATFORM=openshift: set KUBECONFIG to the project's own kubeconfig" >&2; exit 2; }
fi

VARIANT="${DEMO_VARIANT:-}"
[[ -z "${VARIANT}" || "${VARIANT}" =~ ${NAME_RE} ]] \
  || { echo "DEMO_VARIANT must be [a-z0-9-]+" >&2; exit 2; }
SKIP_INET="${KIND_SKIP_INTERNET_TCP:-false}"
[[ "${SKIP_INET}" == true || "${SKIP_INET}" == false ]] \
  || { echo "KIND_SKIP_INTERNET_TCP must be true or false" >&2; exit 2; }
if [[ "${KEY}" == off ]]; then
  [[ "${MODE}" == off ]] || { echo "the demo-off control is: $0 off off" >&2; exit 2; }
  [[ -z "${VARIANT}" ]] || { echo "the demo-off control takes no DEMO_VARIANT" >&2; exit 2; }
  OVERLAY="demo"; DEMO_KEY=""; DEMO_MODE=""
elif [[ "${KEY}" == verify-* ]]; then
  [[ -z "${VARIANT}" ]] || { echo "a verify key takes no DEMO_VARIANT, only VERIFY_CASE" >&2; exit 2; }
  OVERLAY="${KEY}"; DEMO_KEY=""; DEMO_MODE=""
else
  OVERLAY="demo-${KEY}"; DEMO_KEY="${KEY}"; DEMO_MODE="${MODE}"
fi
[[ -f "${EKS_DIR}/overlays/${OVERLAY}/kustomization.yaml" ]] \
  || { echo "no overlay deploy/eks/overlays/${OVERLAY}/" >&2; exit 2; }

CLUSTER="" # what the artefacts call it: a context of OpenShift has the user's name in it
if [[ "${OPENSHIFT}" == yes ]]; then
  CLUSTER=openshift
  KUBE_CONTEXT="${KUBE_CONTEXT:-$(kubectl config current-context 2>/dev/null)}"
  [[ -n "${KUBE_CONTEXT}" ]] || { echo "PLATFORM=openshift: the KUBECONFIG has no current context" >&2; exit 2; }
fi
KUBE_CONTEXT="${KUBE_CONTEXT:-devtest1}"
CLUSTER="${CLUSTER:-${KUBE_CONTEXT}}"
OUT_ROOT="${OUT_ROOT:-/tmp/eks-val/demos}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARM="${MODE}${VARIANT:++${VARIANT}}"
OUT="${OUT_ROOT}/${KEY}/${ARM}/${STAMP}"
mkdir -p "${OUT}/logs" "${OUT}/metrics" || exit 2
ln -sfn "${STAMP}" "${OUT_ROOT}/${KEY}/${ARM}/latest"

log()  { printf '\033[0;32m[demo-check]\033[0m %s\n' "$*" | tee -a "${OUT}/run.log"; }
fail_env() { printf '\033[0;31m[demo-check]\033[0m %s\n' "$*" | tee -a "${OUT}/run.log" >&2; exit 2; }
# Bearer tokens, JWTs and 128-bit and 256-bit hex keys out of a text stream:
# every log and artefact, and kubectl's error text before it goes into run.log.
scrub() {
  # Hex keys: explicit non-word boundaries, since BSD sed has no \b (#2327).
  # [^0-9A-Za-z_] is GNU's \W, so this matches where \b...\b did. Twice: one
  # pass consumes the boundary between two adjacent keys and skips the second.
  # 128-bit keys are 32 hex; 256-bit ones (KAUSF, KSEAF, KAMF, KgNB) are 64,
  # and a run of 64 has no boundary at 32, so each length has its own arm
  # (#2347).
  # A labelled SHA-256, sha256:<64 hex> (an image digest) or sha256=<64 hex>
  # (a model's, as nwdafd and the gNB log it), is a hash and the record of
  # what ran: kept. BSD sed has no lookbehind, so after the token arms the
  # label gets \001_ after it, which no hex arm crosses (_ is a word
  # character), and loses it again at the end. Not before the token arms: a
  # "Bearer sha256:<hex>" token is redacted like any other.
  # The same hash at the end of a URL path on its line, /<hash>, is kept too
  # (#2415): hash_copies marks it with the hold, after the token arms, and the
  # hold is taken off again before a 64-hex value. Only after a /: a
  # "Bearer sha256:<hex>" whose hex is also a labelled hash stays redacted.
  # LC_ALL=C: in a UTF-8 locale BSD sed stops at the first invalid byte
  # ("illegal byte sequence"), so a pod log was cut short there and an
  # artefact kept unscrubbed (#2327).
  local hex32='s/(^|[^0-9A-Za-z_])[0-9a-fA-F]{32}([^0-9A-Za-z_]|$)/\1[REDACTED-HEX128]\2/g'
  local hex64='s/(^|[^0-9A-Za-z_])[0-9a-fA-F]{64}([^0-9A-Za-z_]|$)/\1[REDACTED-HEX256]\2/g'
  local hold=$'\001_'
  LC_ALL=C sed -E -e 's/(Bearer )[A-Za-z0-9._~+\/=-]+/\1[REDACTED]/g' \
                  -e 's/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/[REDACTED-JWT]/g' \
    | hash_copies mark "${hold}" \
    | LC_ALL=C sed -E -e 's/(sha256[:=])([0-9a-fA-F]{64}([^0-9A-Za-z_]|$))/\1'"${hold}"'\2/g' \
                      -e "${hex32}" -e "${hex32}" -e "${hex64}" -e "${hex64}" \
                      -e 's/(sha256[:=])'"${hold}"'/\1/g' \
                      -e 's/'"${hold}"'([0-9a-fA-F]{64})/\1/g'
}
# hash_copies mark <hold> | hash_copies drop: on each line, a bounded 64-hex
# value right after a / that equals (any case) a value labelled sha256: or
# sha256= on the same line is a copy of that hash, a URL ending in it (#2415).
# mark puts <hold> before each copy, so no hex arm of scrub() matches it; drop
# deletes it, for the leak check. Bounded as the hex arms: no [0-9A-Za-z_] on
# either side. POSIX awk, bytes (LC_ALL=C), no interval expressions (older
# mawk has none).
# Byte for byte otherwise, binary artefacts too (a saved pcap): BSD awk ends a
# line at its first NUL, so NUL goes through awk as \003# (and \003 as \003!,
# \004 as \003%), two non-word bytes, so a key after it is still bounded and
# still seen; and awk ends its last line with a newline, so a sentinel line
# appended before it tells whether the input had one.
hash_copies() {
  local e=$'\003' f=$'\004'
  { LC_ALL=C sed -e "s/${e}/${e}!/g" -e "s/${f}/${e}%/g" | LC_ALL=C tr '\000' '\004' \
      | LC_ALL=C sed "s/${f}/${e}#/g"
    printf '\n\003END'; } \
  | LC_ALL=C awk -v mode="$1" -v hold="${2:-}" '
    function word(c) { return c != "" && c ~ /[0-9A-Za-z_]/ }
    function hex64(v) { return length(v) == 64 && v !~ /[^0-9a-fA-F]/ }
    function copies(line,    rest, i, c, v, nh, h, out, s, pre, run) {
      rest = line; nh = 0; split("", h)
      while ((i = index(rest, "sha256")) > 0) {
        c = substr(rest, i + 6, 1); v = substr(rest, i + 7, 64)
        if ((c == ":" || c == "=") && hex64(v) && !word(substr(rest, i + 71, 1))) { h[tolower(v)] = 1; nh++ }
        rest = substr(rest, i + 6)
      }
      if (nh == 0) return line
      out = ""; s = line
      while (match(s, /[0-9a-fA-F]+/)) {
        pre = substr(s, 1, RSTART - 1); run = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
        out = out pre
        if (substr(out, length(out), 1) == "/" && hex64(run) && !word(substr(s, 1, 1)) && (tolower(run) in h))
          run = (mode == "mark") ? hold run : ""
        out = out run
      }
      return out s
    }
    # Each line but the sentinel, the last, newline-separated: the line before
    # the sentinel is empty exactly when the input ended in a newline.
    NR > 1 { printf "%s%s", (NR > 2 ? "\n" : ""), copies(prev) }
    { prev = $0 }
    END { if (prev != "\003END") printf "%s", prev }' \
  | LC_ALL=C sed "s/${e}#/${f}/g" | LC_ALL=C tr '\004' '\000' \
  | LC_ALL=C sed -e "s/${e}%/${f}/g" -e "s/${e}!/${e}/g"
}

# Host sleep (#2336; the header says why). Seconds this host has spent asleep
# since boot, from two kernel clocks that differ by exactly that: Linux
# CLOCK_BOOTTIME - CLOCK_MONOTONIC, macOS CLOCK_MONOTONIC_RAW - CLOCK_UPTIME_RAW.
# The clock that stops in sleep is read first, so a host that never slept
# prints 0.000, not -0.000. Empty when python3 cannot read them.
asleep_s() {
  python3 -I -c 'import time
c = time.clock_gettime
if hasattr(time, "CLOCK_BOOTTIME"):
    a = c(time.CLOCK_MONOTONIC); s = c(time.CLOCK_BOOTTIME) - a
else:
    a = c(time.CLOCK_UPTIME_RAW); s = c(time.CLOCK_MONOTONIC_RAW) - a
print("%.3f" % max(s, 0.0))' 2>/dev/null
}
# Sets HOST_SLEEP_S (whole seconds asleep since ASLEEP0, read before the
# deploy; or "unknown (<why>)"), HOST_SLEPT (yes|no) and HOST_SLEEP_HOW.
host_sleep() {
  local s1 num_re='^[0-9]+([.][0-9]+)?$'
  HOST_SLEPT=no
  s1="$(asleep_s)"
  if [[ "${ASLEEP0}" =~ ${num_re} && "${s1}" =~ ${num_re} ]]; then
    HOST_SLEEP_S="$(awk -v a="${ASLEEP0}" -v b="${s1}" 'BEGIN { printf "%d\n", b - a + 0.5 }')"
    HOST_SLEEP_HOW="asleep since boot: ${ASLEEP0} s at the start, ${s1} s at the end"
    if [[ "${HOST_SLEEP_S}" != 0 ]]; then HOST_SLEPT=yes; fi
  else
    HOST_SLEEP_S="unknown (python3 could not read the kernel clocks)"
    HOST_SLEEP_HOW="python3 could not read the kernel clocks"
  fi
}

# A private kubeconfig holding only KUBE_CONTEXT, so deploy-eks.sh (which uses
# the current context) cannot land on whatever context the shell had.
KCFG="$(mktemp -t nextg-demo-kcfg-XXXXXX)"
chmod 600 "${KCFG}"
trap 'rm -f "${KCFG}"' EXIT   # replaced by on_exit below, which also removes it
kubectl config view --minify --flatten --context "${KUBE_CONTEXT}" > "${KCFG}" 2>/dev/null \
  || fail_env "kubeconfig has no context ${CLUSTER}"
export KUBECONFIG="${KCFG}"
K=(kubectl -n "${NS}")
# The pods and Deployments of the run: in a project there are others.
OURS=() EVERY=(--all)
if [[ "${OPENSHIFT}" == yes ]]; then
  OURS=(-l 'app.kubernetes.io/part-of in (nextg,nextgcore,nextgsim,nextg-epc)')
  EVERY=("${OURS[@]}")
fi
APPLIED="${OUT}.applied.yaml"

# Nothing is ours until deploy-eks.sh is about to create the namespace
# (TORN_DOWN=false there), so no early exit can tear down a namespace this run
# did not create (#2326).
TORN_DOWN=true
TEARDOWN=kept
# The flattened kubeconfig can hold client keys or tokens: removed on every
# exit path, whether or not teardown has anything to do.
on_exit() { teardown; rm -f "${KCFG}"; }
# NS_STATE=present|absent|unknown. A failed get is "unknown", never "absent":
# with the API unreachable, "not found" cannot be told apart from "could not
# ask" (#2326). NS_ERR is kubectl's last line then, scrubbed: it goes into
# run.log, in teardown after the artefacts were scrubbed.
# On OpenShift the project is always there: present is a core in it, OURS_NAMES.
ns_probe() {
  local out rc
  if [[ "${OPENSHIFT}" == yes ]]; then
    out="$("${K[@]}" get deployments,statefulsets,jobs,pods,services,configmaps,persistentvolumeclaims \
      "${OURS[@]}" -o name 2>&1)"; rc=$?
    OURS_NAMES="$(grep -E '^[a-z.]+/[^ ]+$' <<<"${out}" | tr '\n' ' ')"
    if [[ ${rc} -ne 0 ]]; then
      NS_STATE=unknown; NS_ERR="$(tail -n 1 <<<"${out}" | scrub)"; NS_ERR="${NS_ERR:0:200}"
    elif [[ -n "${OURS_NAMES}" ]]; then NS_STATE=present; else NS_STATE=absent; fi
    return
  fi
  out="$(kubectl get namespace "${NS}" --ignore-not-found -o name 2>&1)"; rc=$?
  if [[ ${rc} -ne 0 ]]; then
    NS_STATE=unknown; NS_ERR="$(printf '%s\n' "${out}" | tail -n 1 | scrub)"; NS_ERR="${NS_ERR:0:200}"
  elif grep -qxF "namespace/${NS}" <<<"${out}"; then
    NS_STATE=present
  else
    NS_STATE=absent
  fi
}
# project_objects <file>: Kind/name of what the project holds and no other object
# owns (a pod of a Deployment and a ConfigMap of a build have an owner), and in
# <file>.all of everything.
project_objects() {
  "${K[@]}" get deployments,statefulsets,daemonsets,jobs,cronjobs,services,configmaps,secrets,persistentvolumeclaims,networkpolicies,serviceaccounts,roles,rolebindings,pods \
    --no-headers -o custom-columns='K:.kind,N:.metadata.name,O:.metadata.ownerReferences[0].kind' \
    >"$1.list" 2>>"${OUT}/run.log" || { rm -f "$1.list"; return 1; }
  awk '$3 == "<none>" { print $1 "/" $2 }' "$1.list" | LC_ALL=C sort >"$1"
  awk '{ print $1 "/" $2 }' "$1.list" >"$1.all"
  rm -f "$1.list"
}
# OpenShift: what this run applied, and only that; then nothing new may be left.
teardown_project() {
  local try new
  TEARDOWN=ok
  # deploy-eks.sh saves the render before it creates anything.
  if [[ -s "${APPLIED}" ]]; then
    for try in 1 2; do
      log "teardown: deleting what this run applied to project ${NS} (try ${try})"
      TEARDOWN=ok
      env -u PROFILE PLATFORM=openshift OPENSHIFT_PROJECT="${NS}" \
        "${EKS_DIR}/platforms/openshift/teardown.sh" "${APPLIED}" 2>&1 | scrub >>"${OUT}/run.log"
      [[ "${PIPESTATUS[0]}" == 0 ]] && break
      TEARDOWN=incomplete
    done
  fi
  if ! project_objects "${APPLIED}.after"; then
    TEARDOWN=unknown
    log "teardown: cannot list what project ${NS} holds"
  else
    new="$(LC_ALL=C comm -13 "${APPLIED}.before" "${APPLIED}.after" | tr '\n' ' ')"
    if [[ -n "${new}" ]]; then
      TEARDOWN=incomplete
      log "teardown: new in project ${NS} since the start of the run: ${new}"
    fi
  fi
  rm -f "${APPLIED}.after" "${APPLIED}.after.all" "${APPLIED}.before.all"
  if [[ "${TEARDOWN}" == ok ]]; then
    rm -f "${APPLIED}" "${APPLIED}.before"
    log "teardown: project ${NS} holds nothing of this run"
  else
    log "teardown: the render is kept: OPENSHIFT_PROJECT=${NS} deploy/eks/platforms/openshift/teardown.sh ${APPLIED}"
  fi
}
teardown() {
  [[ "${TORN_DOWN}" == true ]] && return
  TORN_DOWN=true
  if [[ "${KEEP:-false}" == true ]]; then
    log "KEEP=true: namespace ${NS} left up"
    [[ "${OPENSHIFT}" == no ]] || log "remove it with: OPENSHIFT_PROJECT=${NS} deploy/eks/platforms/openshift/teardown.sh ${APPLIED}"
    return
  fi
  if [[ "${OPENSHIFT}" == yes ]]; then teardown_project; return; fi
  ns_probe
  if [[ "${NS_STATE}" == unknown ]]; then
    TEARDOWN=unknown
    log "teardown: cannot tell whether namespace ${NS} exists, nothing deleted (${NS_ERR}); check it and delete it by hand"
  elif [[ "${NS_STATE}" == present ]]; then
    log "teardown: deleting namespace ${NS}"
    kubectl delete namespace "${NS}" --wait=true --timeout=600s 2>&1 | scrub >>"${OUT}/run.log"
    ns_probe
    if [[ "${NS_STATE}" == present ]]; then
      TEARDOWN=incomplete
      log "teardown: namespace ${NS} still present after 600 s"
    elif [[ "${NS_STATE}" == unknown ]]; then
      TEARDOWN=unknown
      log "teardown: delete sent, but the API did not answer afterwards (${NS_ERR}); namespace ${NS} may still be there"
    else
      TEARDOWN=ok
      log "teardown: namespace ${NS} gone"
    fi
  else
    TEARDOWN=ok   # nothing of ours left to delete
  fi
}
trap on_exit EXIT

# #2524: /version, readable by any authenticated user; `kubectl cluster-info`
# lists kube-system's Services, which a user of one namespace cannot.
kubectl get --raw /version >/dev/null 2>&1 || fail_env "cannot reach cluster ${CLUSTER}"
# KIND_SKIP_INTERNET_TCP=true: kind only. kind starts every node's kubelet
# with a kind://<provider>/<cluster>/<node> providerID. EKS nodes carry
# aws:///..., and the providerID is immutable once set. Every node must
# match, and an empty or unreadable node list refuses too.
KIND_NODES=""
KIND_LINUXKIT=no
if [[ "${SKIP_INET}" == true ]]; then
  if ! nodes="$(kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.providerID}{"\t"}{.status.nodeInfo.kernelVersion}{"\n"}{end}' 2>/dev/null)"; then
    # Unreadable is not "no node": ask once more for kubectl's own error.
    nodes_err="$(kubectl get nodes -o name 2>&1 >/dev/null | tail -n 1 | scrub)"; nodes_err="${nodes_err:0:200}"
    fail_env "KIND_SKIP_INTERNET_TCP refused: cannot list the nodes of ${KUBE_CONTEXT} to check it is kind (kubectl get nodes failed: ${nodes_err:-no error text on retry}); the internet-TCP check is skipped only on kind"
  fi
  not_kind="$(awk -F'\t' 'NF && $2 !~ /^kind:\/\// { printf "%s%s providerID=%s", (n++ ? ", " : ""), $1, ($2 == "" ? "none" : $2) }' <<<"${nodes}")"
  if [[ -z "${nodes}" || -n "${not_kind}" ]]; then
    fail_env "KIND_SKIP_INTERNET_TCP refused: ${KUBE_CONTEXT} is not a kind cluster (${not_kind:-no node listed}); the internet-TCP check is skipped only on kind"
  fi
  KIND_NODES="$(awk -F'\t' 'NF { printf "%s%s %s kernel %s", (n++ ? ", " : ""), $1, $2, $3 }' <<<"${nodes}")"
  # Docker Desktop's VM kernel ends in -linuxkit: only there is the checksum
  # fault established, so only then does the reason name it.
  awk -F'\t' 'NF && $3 !~ /-linuxkit$/ { bad = 1 } END { exit bad }' <<<"${nodes}" && KIND_LINUXKIT=yes
fi
ns_probe
if [[ "${NS_STATE}" == present ]]; then
  TORN_DOWN=true   # not ours: never delete a namespace this run did not create
  [[ "${OPENSHIFT}" == no ]] \
    || fail_env "project ${NS} holds a core already (${OURS_NAMES:0:200}): tear that one down first"
  fail_env "namespace ${NS} already exists (another demo run?). Delete it or wait."
elif [[ "${NS_STATE}" == unknown ]]; then
  # Deploying now could land in another run's namespace, and teardown would then delete it.
  fail_env "cannot tell whether namespace ${NS} exists (${NS_ERR}); not deploying"
fi

if [[ "${OPENSHIFT}" == yes ]]; then
  project_objects "${APPLIED}.before" || fail_env "cannot list what project ${NS} holds; not deploying"
fi

log "cluster=${CLUSTER} namespace=${NS} overlay=${OVERLAY} key=${KEY} mode=${MODE}${VARIANT:+ variant=${VARIANT}}"
log "artefacts: ${OUT}"
if [[ "${SKIP_INET}" == true ]]; then
  log "KIND_SKIP_INTERNET_TCP=true on kind (${KIND_NODES}): the base e2e's curl https is reported SKIPPED (environment) if it is the e2e's only failure"
fi
if [[ "${YES:-false}" != true ]]; then
  read -r -p "Deploy ${OVERLAY} into ${CLUSTER}/${NS}? [y/N] " reply
  [[ "${reply}" =~ ^[Yy]$ ]] || { TORN_DOWN=true; rm -f "${APPLIED}.before" "${APPLIED}.before.all"; log "aborted"; exit 2; }
fi

# --- 1. deploy ---------------------------------------------------------------
TORN_DOWN=false   # deploy-eks.sh creates the namespace: from here on it is ours
ASLEEP0="$(asleep_s)"   # and host sleep from here on voids the run (#2336)
PLATFORM_ENV=() E2E_ENV=()
if [[ "${OPENSHIFT}" == yes ]]; then
  PLATFORM_ENV=(PLATFORM=openshift OPENSHIFT_PROJECT="${NS}" OPENSHIFT_PHASE=p2 OPENSHIFT_APPLIED="${APPLIED}"
    OPENSHIFT_IMAGE_MIRROR="${OPENSHIFT_IMAGE_MIRROR:-true}" OPENSHIFT_E2E_TOOLS=true
    OPENSHIFT_PRESENT="${APPLIED}.before.all")
  E2E_ENV=(NAMESPACE="${NS}" E2E_TOOLS_CONTAINER=e2e-tools)
fi
log "deploying (deploy-eks.sh PROFILE=demo, log: deploy.log)"
if ! echo y | env PROFILE=demo DEMO_OVERLAY="${OVERLAY}" DEMO_KEY="${DEMO_KEY}" DEMO_MODE="${DEMO_MODE}" \
    ENABLE_DATAPLANE="${ENABLE_DATAPLANE:-true}" EPHEMERAL_STORAGE="${EPHEMERAL_STORAGE:-true}" \
    ${PLATFORM_ENV[@]+"${PLATFORM_ENV[@]}"} "${EKS_DIR}/deploy-eks.sh" >"${OUT}/deploy.log" 2>&1; then
  DEPLOY_OK=false
  log "deploy-eks.sh FAILED (tail of deploy.log follows)"; tail -20 "${OUT}/deploy.log" | tee -a "${OUT}/run.log"
  # No saved render: deploy-eks.sh stopped before it made anything.
  [[ "${OPENSHIFT}" == no || -e "${APPLIED}" ]] || fail_env "refused before anything was applied to project ${NS}"
else
  DEPLOY_OK=true
fi
if [[ "${DEPLOY_OK}" == true ]]; then
  "${K[@]}" wait --for=condition=Available deployment "${EVERY[@]}" --timeout=600s >>"${OUT}/run.log" 2>&1 \
    || { DEPLOY_OK=false; log "not every Deployment became Available within 600 s"; }
fi

# --- 2. e2e and scenario -------------------------------------------------------
E2E_RC=skipped; SCEN_RC=none
if [[ "${DEPLOY_OK}" == true ]]; then
  log "base e2e (PROFILE=demo e2e-internet.sh, log: e2e-internet.log)"
  env PROFILE=demo ${E2E_ENV[@]+"${E2E_ENV[@]}"} "${EKS_DIR}/e2e-internet.sh" >"${OUT}/e2e-internet.log" 2>&1; E2E_RC=$?
  SCEN="${EKS_DIR}/overlays/${OVERLAY}/scenario.sh"
  if [[ -x "${SCEN}" ]]; then
    log "scenario ${OVERLAY}/scenario.sh (log: scenario.log)"
    if [[ "${KEY}" == verify-* ]]; then
      env -u DEMO_KEY -u DEMO_MODE -u DEMO_VARIANT NAMESPACE="${NS}" VERIFY_CASE="${MODE}" OUT="${OUT}" \
        "${SCEN}" >"${OUT}/scenario.log" 2>&1; SCEN_RC=$?
    else
      NAMESPACE="${NS}" DEMO_KEY="${DEMO_KEY}" DEMO_MODE="${DEMO_MODE}" DEMO_VARIANT="${VARIANT}" OUT="${OUT}" \
        "${SCEN}" >"${OUT}/scenario.log" 2>&1; SCEN_RC=$?
    fi
  elif [[ "${KEY}" == verify-* ]]; then
    SCEN_RC=missing   # a verify overlay is nothing without its checks
  fi
fi

# --- 3. capture ----------------------------------------------------------------
# From here on every tool reads the artefacts as bytes (scrub() sets its own
# LC_ALL=C, since it runs earlier too). In a UTF-8 locale BSD sort refuses a
# whole input holding an invalid byte and BSD grep skips the line, so
# log-chain.txt came out empty and a leak was not seen (#2327).
export LC_ALL=C
log "capturing pods, events, logs and /metrics"
"${K[@]}" get pods ${OURS[@]+"${OURS[@]}"} -o wide >"${OUT}/pods.txt" 2>&1
"${K[@]}" get pods ${OURS[@]+"${OURS[@]}"} -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{range .spec.containers[*]}{.image}{" "}{end}{"\n"}{end}' \
  >"${OUT}/images.txt" 2>&1
"${K[@]}" get events --sort-by=.lastTimestamp -o wide 2>&1 | scrub >"${OUT}/events.txt"
for pod in $("${K[@]}" get pods ${OURS[@]+"${OURS[@]}"} -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
  for c in $("${K[@]}" get pod "${pod}" -o jsonpath='{.spec.initContainers[*].name} {.spec.containers[*].name}' 2>/dev/null); do
    "${K[@]}" logs "${pod}" -c "${c}" --timestamps 2>/dev/null | scrub >"${OUT}/logs/${pod}_${c}.log"
    [[ -s "${OUT}/logs/${pod}_${c}.log" ]] || rm -f "${OUT}/logs/${pod}_${c}.log"
  done
  # Captured, not piped into grep -q: under pipefail a producer that exits
  # non-zero (or takes SIGPIPE) would turn a match into a miss.
  ports="$("${K[@]}" get pod "${pod}" -o jsonpath='{.spec.containers[0].ports[*].containerPort}' 2>/dev/null || true)"
  if grep -qx 9090 <<<"${ports// /$'\n'}"; then
    ip="$("${K[@]}" get pod "${pod}" -o jsonpath='{.status.podIP}')"
    c0="$("${K[@]}" get pod "${pod}" -o jsonpath='{.spec.containers[0].name}')"
    "${K[@]}" exec "${pod}" -c "${c0}" -- sh -c \
      "curl -s --max-time 5 http://${ip}:9090/metrics || curl -s --max-time 5 http://127.0.0.1:9090/metrics" \
      >"${OUT}/metrics/${pod}.prom" 2>/dev/null
    [[ -s "${OUT}/metrics/${pod}.prom" ]] || rm -f "${OUT}/metrics/${pod}.prom"
  fi
done
# One ordered chain: every line of every container, by its kubelet timestamp.
for f in "${OUT}"/logs/*.log; do
  [[ -e "${f}" ]] || continue
  b="$(basename "${f}" .log)"
  sed "s/^\([^ ]*\) /\1 [${b}] /" "${f}"
done | sort -s -k1,1 >"${OUT}/log-chain.txt"
if [[ -n "${DEMO_KEY}" && "${DEMO_MODE}" != off ]]; then
  grep -E "DEMO MODE ACTIVE|\[demo:${DEMO_KEY}\]" "${OUT}/log-chain.txt" >"${OUT}/demo-chain.txt"
fi

# Every text artefact, not only the pod logs and events: deploy.log,
# e2e-internet.log, scenario.log (which a demo scenario writes) and anything a
# scenario put under OUT. Then FAIL the run if a credential pattern survived.
while IFS= read -r -d '' f; do
  scrub <"${f}" >"${f}.scrub" && mv "${f}.scrub" "${f}"
done < <(find "${OUT}" -type f -print0)

# --- 4. verdict ----------------------------------------------------------------
FAILS=()
# A 128-bit or 256-bit hex key, with the scrub's own boundaries, is a leak too
# (#2327, #2347). A labelled SHA-256, which the scrub keeps, and its copy at
# the end of a URL path on the same line (#2415) are taken out of each file
# first, since grep has no lookbehind either. grep -c reads to the end, so it
# never stops sed early (a SIGPIPE pipefail would report).
LEAK_RE='Bearer [A-Za-z0-9._~+/=-]{8,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|(^|[^0-9A-Za-z_])[0-9a-fA-F]{32}([^0-9A-Za-z_]|$)|(^|[^0-9A-Za-z_])[0-9a-fA-F]{64}([^0-9A-Za-z_]|$)'
leaks=""
while IFS= read -r -d '' f; do
  n="$(hash_copies drop 2>/dev/null <"${f}" | sed -E 's/(sha256[:=])[0-9a-fA-F]{64}([^0-9A-Za-z_]|$)/\1\2/g' | grep -cE "${LEAK_RE}")"
  [[ "${n:-0}" == 0 ]] || leaks+="${leaks:+ }${f}"
done < <(find "${OUT}" -type f -print0)
[[ -z "${leaks}" ]] || FAILS+=("credential pattern left in: ${leaks}")
[[ "${DEPLOY_OK}" == true ]] || FAILS+=("deploy")
# KIND_SKIP_INTERNET_TCP=true: is the curl https the e2e's only failure, with
# no HTTP response? The rule is mechanical (the #467 plan's §8), so no ping,
# DNS, counter, smoke or TLS-gate regression, and no e2e that died part-way,
# can pass as the known fault. Each condition is checked in turn and the first
# one not met is named. Sets INET_RAW (the curl line as printed), INET_OTHER
# (the other FAIL lines), INET_ONLY (yes|no) and INET_WHY (that condition).
inet_skip_eval() {
  local elog="$1" fails next http_re='^[1-9][0-9]{2}([^0-9]|$)'
  INET_RAW="$(grep -E '^(PASS|FAIL)  curl --interface ' "${elog}" 2>/dev/null | head -n 1)"
  INET_OTHER="$(grep '^FAIL ' "${elog}" 2>/dev/null | grep -cvE '^FAIL  curl --interface ')"
  fails="$(grep -c '^FAIL ' "${elog}" 2>/dev/null)"
  # curl's stderr and its -w '%{http_code}' arrive in either order: the line
  # after the curl FAIL line can carry the status.
  next="$(awk 'f { print; exit } /^FAIL  curl --interface / { f = 1 }' "${elog}" 2>/dev/null)"
  INET_ONLY=no
  if [[ "${E2E_RC}" != 1 ]]; then
    INET_WHY="e2e rc ${E2E_RC}"
  elif [[ "${fails:-0}" != 1 ]]; then
    INET_WHY="${fails:-0} FAIL lines, ${INET_OTHER} of them not the curl https"
  elif ! grep -qE '^FAIL  curl --interface [^ ]+ https://[^ ]+ \([^)]*\): (000|curl: \()' "${elog}"; then
    INET_WHY="the FAIL line is not a curl https with no HTTP response (000 or a curl error)"
  elif [[ "${next}" =~ ${http_re} ]]; then
    INET_WHY="the curl https got HTTP status ${next:0:3}"
  elif ! grep -q '^PASS  ping ' "${elog}"; then
    INET_WHY="no PASS ping"
  elif ! grep -q '^PASS  dig ' "${elog}"; then
    INET_WHY="no PASS dig"
  elif ! grep -qE '^e2e-internet PROFILE=[a-z0-9]+: FAIL \(1 step\(s\)\)$' "${elog}"; then
    INET_WHY='no "e2e-internet PROFILE=<p>: FAIL (1 step(s))" summary, e2e incomplete'
  else
    INET_ONLY=yes; INET_WHY=""
  fi
}
if [[ "${SKIP_INET}" == true ]]; then
  inet_skip_eval "${OUT}/e2e-internet.log"
  [[ "${E2E_RC}" == 0 || "${INET_ONLY}" == yes ]] || FAILS+=("base e2e (rc ${E2E_RC})")
else
  [[ "${E2E_RC}" == 0 ]] || FAILS+=("base e2e (rc ${E2E_RC})")
fi
[[ "${SCEN_RC}" == none || "${SCEN_RC}" == 0 ]] || FAILS+=("scenario (rc ${SCEN_RC})")
metric_hits="$(cat "${OUT}"/metrics/*.prom 2>/dev/null | grep -c '^nextg_demo_enabled{' || true)"
banner_hits="$(grep -c 'DEMO MODE ACTIVE' "${OUT}/log-chain.txt" || true)"
prefix_hits="$(grep -c '\[demo:' "${OUT}/log-chain.txt" || true)"
scrapes="$(find "${OUT}/metrics" -name '*.prom' | wc -l | tr -d ' ')"   # BSD wc pads (#2327)
[[ "${scrapes}" -gt 0 ]] || FAILS+=("no /metrics scrape captured")
if [[ -z "${DEMO_KEY}" || "${DEMO_MODE}" == off ]]; then
  [[ "${banner_hits}" == 0 ]] || FAILS+=("demo-off: ${banner_hits} DEMO MODE ACTIVE line(s)")
  [[ "${prefix_hits}" == 0 ]] || FAILS+=("demo-off: ${prefix_hits} [demo: line(s)")
  [[ "${metric_hits}" == 0 ]] || FAILS+=("demo-off: ${metric_hits} nextg_demo_enabled series")
else
  grep -q "DEMO MODE ACTIVE:.*\b${DEMO_KEY}=${DEMO_MODE}\b" "${OUT}/log-chain.txt" \
    || FAILS+=("no DEMO MODE ACTIVE banner for ${DEMO_KEY}=${DEMO_MODE}")
  # No cat | grep -q: an early match SIGPIPEs cat, which pipefail reports as a miss.
  grep -qF "nextg_demo_enabled{demo=\"${DEMO_KEY}\",mode=\"${DEMO_MODE}\"} 1" "${OUT}"/metrics/*.prom 2>/dev/null \
    || FAILS+=("no nextg_demo_enabled{demo=${DEMO_KEY},mode=${DEMO_MODE}} series")
fi

# The checks are done: did the host sleep since the run started (#2336)?
host_sleep
if [[ "${HOST_SLEPT}" == yes ]]; then
  log "the host slept ${HOST_SLEEP_S} s during the run (${HOST_SLEEP_HOW}): the result is VOID"
fi

# The image of the first pod of a Deployment, from images.txt ("<pod>\t<image> ").
image_of() { awk -F'\t' -v d="$1" 'index($1, d "-") == 1 { split($2, i, " "); print i[1]; exit }' "${OUT}/images.txt"; }
{
  echo "key=${KEY} mode=${MODE} variant=${VARIANT:-none} overlay=${OVERLAY} cluster=${CLUSTER} namespace=${NS} at=${STAMP}"
  # sim= is never read from a checkout: ../nextgsim need not be the tree the
  # images were built from (git -C resolves it from CORE_DIR's physical path),
  # so the deployed image references are the record, plus SIM_SHA if passed.
  echo "core=$(git -C "${CORE_DIR}" rev-parse --short=12 HEAD) sim=${SIM_SHA:-unrecorded}"
  echo "core_image=$(image_of amf) sim_image=$(image_of gnb)"
  ue_image="$(image_of ue)"
  [[ -z "${ue_image}" || "${ue_image}" == "$(image_of gnb | sed 's#/gnb:#/ue:#')" ]] \
    || echo "ue_image=${ue_image}"
  echo "deploy=${DEPLOY_OK} e2e_rc=${E2E_RC} scenario_rc=${SCEN_RC} scrapes=${scrapes}"
  # nextgcore#2477: the e2e's internet ping retried a lossy burst (PASS or
  # FAIL, both bursts' loss on the line), or none.
  echo "e2e_ping_retry=$(grep -m1 -E '^(PASS|FAIL)  ping .*\(#2477\)$' "${OUT}/e2e-internet.log" 2>/dev/null || echo none)"
  echo "demo_banner_lines=${banner_hits} demo_prefix_lines=${prefix_hits} nextg_demo_enabled_series=${metric_hits}"
  if [[ "${SKIP_INET}" == true ]]; then
    # One line, chosen by the rule's result: SKIPPED only when it held.
    if [[ "${INET_ONLY}" == yes ]]; then
      if [[ "${KIND_LINUXKIT}" == yes ]]; then
        cause="where Docker Desktop delivers inbound internet TCP with bad checksums"
      else
        cause="where the curl https got no HTTP response; the node kernel is not Docker Desktop's linuxkit, so the bad-checksum fault seen there is not established for this host"
      fi
      echo "SKIPPED (environment): internet TCP, the base e2e's curl https, not counted in VERDICT. Why: KIND_SKIP_INTERNET_TCP=true on kind cluster ${KUBE_CONTEXT} (${KIND_NODES}), ${cause} (nextgcore#2325, nextgsim#458 C1)"
    elif [[ "${E2E_RC}" == 0 ]]; then
      echo "internet TCP: PASS (KIND_SKIP_INTERNET_TCP=true, nothing skipped)"
    else
      echo "internet TCP: NOT SKIPPED (rule not met: ${INET_WHY})"
    fi
    echo "internet_tcp_raw=${INET_RAW:-none (no curl line in e2e-internet.log; e2e_rc=${E2E_RC})}"
    echo "e2e_internet_tcp_only=${INET_ONLY} e2e_other_fail_lines=${INET_OTHER}"
  fi
  echo "host_sleep_s=${HOST_SLEEP_S}"
  if [[ ${#FAILS[@]} -gt 0 ]]; then printf 'FAIL: %s\n' "${FAILS[@]}"; fi
} >"${OUT}/verdict.txt"
# Teardown runs after the artefact scrub and the leak check, so its kubectl
# output reaches run.log scrubbed at the source. The VERDICT line waits for it:
# one line, matching the exit code. A teardown that did not finish FAILs the
# run even when every check passed; before, a second VERDICT line said so
# under the first (#2348). A host that slept makes the checks' result VOID,
# PASS or FAIL alike (#2336), but not a teardown failure: that namespace may
# still be up, and it needs a person either way. Nor a credential pattern left
# in an artefact (#2415): the artefacts are on disk and may be shared whatever
# the host did, and a wrapper that reruns on exit 3 would discard the run
# without anyone seeing the leak.
teardown
if [[ "${TEARDOWN}" == incomplete || "${TEARDOWN}" == unknown ]]; then
  FAILS+=("teardown ${TEARDOWN}")
  verdict="VERDICT: FAIL (teardown ${TEARDOWN})"; rc=1
elif [[ -n "${leaks}" ]]; then
  verdict="VERDICT: FAIL (credential pattern left in an artefact)"; rc=1
elif [[ "${HOST_SLEPT}" == yes ]]; then
  verdict="VERDICT: VOID (environment: host slept ${HOST_SLEEP_S} s during the run)"; rc=3
elif [[ ${#FAILS[@]} -eq 0 ]]; then
  verdict="VERDICT: PASS"; rc=0
else
  verdict="VERDICT: FAIL"; rc=1
fi
printf 'teardown=%s\n%s\n' "${TEARDOWN}" "${verdict}" >>"${OUT}/verdict.txt"
tee -a "${OUT}/run.log" <"${OUT}/verdict.txt"
# Not a bare `exit "${rc}"`: shellcheck would then take on_exit, the EXIT trap,
# for code that never runs (SC2317, SC2329).
[[ "${rc}" == 0 ]] || exit "${rc}"
