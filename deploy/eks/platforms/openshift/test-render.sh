#!/usr/bin/env bash
# Self-test of PLATFORM=openshift, with no cluster. Needs kubectl (kustomize),
# python3 with PyYAML and the nextgsim checkout next to nextgcore, as the
# DRY_RUN CI step does. Every check runs twice (#2561): as PROFILE=demo
# PLATFORM=openshift, and as PROFILE=openshift, its alias for one release.
# TEST_RENDER_FORMS="platform" (or "alias") runs one form.
#
#   renders     deploy-eks.sh DRY_RUN of demo-d442a in p1, p1b and p2: the
#               phase's exact workload set, every object in the project, no
#               fixed IDs and restricted-v2's settings on every pod but p2's
#               privileged ue and upf (on the default ServiceAccount), resources
#               on every container, the limits within the budget, the per-image
#               tags and the mirror, no EKS namespace name, check_no_exposure
#   refusals    an unknown phase, the data plane outside p2, an image tag for an
#               image the render does not have, a budget the render exceeds
#   apply path  deploy-eks.sh against a stub kubectl, up to its first Secret:
#               the project is checked, never created or labelled (PROFILE=5g,
#               the control, still creates and labels its namespace); the
#               render is saved for teardown before the apply; p2 stops before
#               anything, before the prompt, when the privileged SCC is not
#               granted; the live ResourceQuota check (fits, exceeded,
#               unreadable); the data-plane UPF's nodeSelector kept only for
#               OPENSHIFT_DATAPLANE_NODE_LABELLED=true; the alias warns and
#               refuses another PLATFORM
#   teardown    deletes exactly the saved render's objects and the deploy's
#               Secrets, fails when one is left, refuses a render that names
#               another namespace
# shellcheck disable=SC2016,SC2034  # is() evals its single-quoted conditions
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EKS="$(cd "${HERE}/../.." && pwd)"
CORE="$(cd "${EKS}/../.." && pwd)"

if [[ -z "${TEST_RENDER_FORM:-}" ]]; then
  rc_all=0
  for form in ${TEST_RENDER_FORMS:-platform alias}; do
    echo "# --- form: ${form}"
    TEST_RENDER_FORM="${form}" "${BASH}" "${BASH_SOURCE[0]}" || rc_all=1
  done
  exit "${rc_all}"
fi
case "${TEST_RENDER_FORM}" in
  platform) OS_PROFILE=demo; OS_EXTRA=(PLATFORM=openshift); TEARDOWN="${HERE}/teardown.sh" ;;
  alias)    OS_PROFILE=openshift; OS_EXTRA=(); TEARDOWN="${EKS}/profiles/openshift/teardown.sh" ;;
  *) echo "not ok - TEST_RENDER_FORM=${TEST_RENDER_FORM} is not platform or alias"; exit 1 ;;
esac

REAL_KUBECTL="$(command -v kubectl)" || { echo "not ok - kubectl is needed to render"; exit 1; }
T="$(mktemp -d)"
# Both forms write the DRY_RUN file of PROFILE=demo on PLATFORM=openshift.
OUT="${EKS}/rendered.dryrun.demo.openshift.yaml"
[[ -e "${OUT}" ]] && mv "${OUT}" "${T}/kept-dryrun.yaml"
cleanup() {
  rm -f "${OUT}"
  [[ -e "${T}/kept-dryrun.yaml" ]] && mv "${T}/kept-dryrun.yaml" "${OUT}"
  rm -rf "${T}"
}
trap cleanup EXIT
mkdir -p "${T}/bin"

n=0 bad=0
ok()  { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; sed 's/^/     | /' "${T}/out" | tail -15; }
is()  { if eval "$2"; then ok "$1"; else nok "$1"; fi; }

PROJ=proj-test
REG=image-registry.openshift-image-registry.svc:5000
D442A=(DEMO_OVERLAY=demo-d442a-senf-tracking DEMO_KEY=d442a-senf-tracking DEMO_MODE=honest)
TAGS="senf=d442a-c1 gnb=d442a-s1"

# render PHASE [VAR=value ...] -> rc, the render in ${T}/PHASE.yaml
render() {
  local phase="$1"; shift
  rm -f "${OUT}"
  env -u REGISTRY -u REPO_PREFIX -u ENABLE_DATAPLANE -u EPHEMERAL_STORAGE -u PLATFORM -u N2_DTLS \
    -u OPENSHIFT_DATAPLANE_NODE_LABELLED \
    DRY_RUN=true PROFILE="${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} \
    OPENSHIFT_PROJECT="${PROJ}" OPENSHIFT_PHASE="${phase}" \
    IMAGE_TAG=c1 SIM_IMAGE_TAG=s1 "$@" "${BASH}" "${EKS}/deploy-eks.sh" >"${T}/out" 2>&1
  rc=$?
  [[ -f "${OUT}" ]] && mv "${OUT}" "${T}/${phase}.yaml"
}

# The whole-render rules; prints its findings and exits 1 on any.
cat >"${T}/check.py" <<'PY'
import re, sys, yaml
path, phase, proj, reg = sys.argv[1:5]
docs = [d for d in yaml.safe_load_all(open(path)) if d]
bad = []
work = {d["metadata"]["name"]: d for d in docs if d["kind"] in ("Deployment", "StatefulSet", "Job")}
control = {"amf", "ausf", "bsf", "nrf", "nssf", "pcf", "smf", "udm", "udr", "senf", "mongodb", "mongodb-init"}
want = {"p1": control, "p1b": control | {"gnb", "gnb-east", "upf"},
        "p2": control | {"gnb", "gnb-east", "upf", "ue", "af"}}[phase]
if set(work) != want:
    bad.append(f"workloads {sorted(set(work) ^ want)} differ from the {phase} set")
privileged = {"ue", "upf"} if phase == "p2" else set()
if any(d["kind"] == "Namespace" for d in docs):
    bad.append("a Namespace object is left")
for d in docs:
    if d["metadata"].get("namespace") != proj:
        bad.append(f"{d['kind']}/{d['metadata']['name']} in {d['metadata'].get('namespace')}")
text = open(path).read()
if re.search(r"nextg-(system|demo|6g)(?![\w/-])", text):
    bad.append("an EKS namespace name is left")
for name, d in work.items():
    pod = d["spec"]["template"]["spec"]
    cs = pod.get("initContainers", []) + pod["containers"]
    if name in privileged:
        if pod.get("serviceAccountName") != "default":
            bad.append(f"{name}: privileged but not on the default ServiceAccount")
        if not any((c.get("securityContext") or {}).get("privileged") for c in cs):
            bad.append(f"{name}: expected privileged in p2")
    else:
        if "serviceAccountName" in pod:
            bad.append(f"{name}: serviceAccountName set")
        for k in ("runAsUser", "runAsGroup", "fsGroup", "supplementalGroups"):
            if k in (pod.get("securityContext") or {}):
                bad.append(f"{name}: pod {k}")
        for c in cs:
            sc = c.get("securityContext") or {}
            if any(k in sc for k in ("runAsUser", "runAsGroup")) or sc.get("privileged") \
               or sc.get("runAsNonRoot") is not True or sc.get("allowPrivilegeEscalation") is not False \
               or sc.get("capabilities", {}).get("drop") != ["ALL"] or sc.get("capabilities", {}).get("add") \
               or sc.get("seccompProfile") != {"type": "RuntimeDefault"}:
                bad.append(f"{name}/{c['name']}: not restricted-v2: {sc}")
        for v in pod.get("volumes", []):
            if "hostPath" in v:
                bad.append(f"{name}: hostPath {v['name']}")
    for c in cs:
        r = c.get("resources") or {}
        for part in ("requests", "limits"):
            if set((r.get(part) or {})) < {"cpu", "memory"}:
                bad.append(f"{name}/{c['name']}: {part} {r.get(part)}")
        img = c["image"]
        if not img.startswith(f"{reg}/{proj}/"):
            bad.append(f"{name}/{c['name']}: image {img} outside the project")
        tags = {"senf": "d442a-c1", "gnb": "d442a-s1", "busybox": "1.36", "mongo": "6.0", "ue": "s1"}
        n = img.rsplit("/", 1)[-1].split(":")[0]
        if img.rsplit(":", 1)[-1] != tags.get(n, "c1"):
            bad.append(f"{name}/{c['name']}: image {img} has the wrong tag")
for b in bad:
    print(b)
sys.exit(1 if bad else 0)
PY

for phase in p1 p1b p2; do
  render "${phase}" "${D442A[@]}" OPENSHIFT_IMAGE_MIRROR=true OPENSHIFT_IMAGE_TAGS="${TAGS}"
  is "${phase}: the d442a render passes" '[[ ${rc} == 0 && -s ${T}/${phase}.yaml ]]'
  python3 "${T}/check.py" "${T}/${phase}.yaml" "${phase}" "${PROJ}" "${REG}" >"${T}/out" 2>&1
  is "${phase}: the workload set, the project, restricted-v2, resources and images hold" '[[ $? == 0 ]]'
  python3 "${CORE}/deploy/check_no_exposure.py" --dir /nonexistent --render "${T}/${phase}.yaml" >"${T}/out" 2>&1
  is "${phase}: check_no_exposure passes the render" '[[ $? == 0 ]]'
done
render p1b
is "p1b without a demo overlay or the mirror (the CI DRY_RUN loop's form) renders" \
  '[[ ${rc} == 0 ]] && grep -q "openshift p1b in ${PROJ}" "${T}/out"'

# The checker is not vacuous: each defect, put back in the p1 render, fails it.
mutate() {   # <label> <python statement on docs>
  python3 - "${T}/p1.yaml" "${T}/mut.yaml" "$2" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
work = {d["metadata"]["name"]: d for d in docs if d["kind"] in ("Deployment", "StatefulSet", "Job")}
pod = lambda n: work[n]["spec"]["template"]["spec"]
exec(sys.argv[3])
yaml.safe_dump_all(docs, open(sys.argv[2], "w"))
PY
  [[ ${PIPESTATUS[0]} == 0 ]] || { nok "checker control: ${1}: the mutation itself failed"; return; }
  python3 "${T}/check.py" "${T}/mut.yaml" p1 "${PROJ}" "${REG}" >"${T}/out" 2>&1
  is "checker control: ${1} fails it" '[[ $? == 1 ]]'
}
mutate "a fixed fsGroup" 'pod("nrf").setdefault("securityContext", {})["fsGroup"] = 999'
mutate "a container without drop ALL" 'pod("amf")["containers"][0]["securityContext"]["capabilities"]["drop"] = []'
mutate "an init container without limits" 'del pod("amf")["initContainers"][0]["resources"]["limits"]'
mutate "an object in nextg-demo" 'docs[0]["metadata"]["namespace"] = "nextg-demo"'
mutate "the ue left in p1" 'docs.append(dict(work["nrf"], metadata={"name": "ue", "namespace": "proj-test"}))'
mutate "an image off the mirror" 'pod("nrf")["initContainers"][0]["image"] = "busybox:1.36"'
mutate "senf on its group tag" 'pod("senf")["containers"][0]["image"] = pod("senf")["containers"][0]["image"].replace("d442a-c1", "c1")'

render p3
is "an unknown phase is refused" '[[ ${rc} != 0 ]] && grep -q "OPENSHIFT_PHASE=p3 is not" "${T}/out"'
render p1 ENABLE_DATAPLANE=true
is "the data plane outside p2 is refused" '[[ ${rc} != 0 ]] && grep -q "needs OPENSHIFT_PHASE=p2" "${T}/out"'
render p2 ENABLE_DATAPLANE=true "${D442A[@]}"
is "the data plane in p2 renders (control)" '[[ ${rc} == 0 ]]'
render p1 "${D442A[@]}" OPENSHIFT_IMAGE_TAGS="senff=x"
is "an image tag for an image the render lacks is refused" '[[ ${rc} != 0 ]] && grep -q "no container of the render" "${T}/out"'
render p1 "${D442A[@]}" OPENSHIFT_QUOTA_CPU=1
is "a render over the budget is refused" '[[ ${rc} != 0 ]] && grep -q "exceed the budget" "${T}/out"'

# The data-plane UPF's node pin: a tenant cannot label nodes (§6 of specs/platform-pr-b.md).
upf_selector() {
  python3 -c '
import sys, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if d and d.get("kind") == "Deployment" and d["metadata"]["name"] == "upf":
        print(d["spec"]["template"]["spec"].get("nodeSelector"))
' "$1"
}
render p2 "${D442A[@]}"
is "p2: the data-plane UPF has no nodeSelector by default, and the run says so" \
  '[[ ${rc} == 0 && "$(upf_selector "${T}/p2.yaml")" == None ]] && grep -q "the data-plane UPF has no nodeSelector" "${T}/out"'
render p2 "${D442A[@]}" OPENSHIFT_DATAPLANE_NODE_LABELLED=true
is "p2: OPENSHIFT_DATAPLANE_NODE_LABELLED=true keeps the nextg.io/dataplane pin" \
  '[[ ${rc} == 0 && "$(upf_selector "${T}/p2.yaml")" == "{'"'"'nextg.io/dataplane'"'"': '"'"'true'"'"'}" ]] && ! grep -q "has no nodeSelector" "${T}/out"'
render p2 "${D442A[@]}"

# The form itself.
if [[ "${TEST_RENDER_FORM}" == alias ]]; then
  render p1
  is "alias: PROFILE=openshift warns that it is PROFILE=demo PLATFORM=openshift" \
    '[[ ${rc} == 0 ]] && grep -q "^PROFILE=openshift is deprecated: use PROFILE=demo PLATFORM=openshift" "${T}/out"'
  for other in eks kind; do
    render p1 PLATFORM="${other}"
    is "alias: PROFILE=openshift on PLATFORM=${other} is refused" \
      '[[ ${rc} == 1 ]] && grep -qx "PROFILE=openshift is PROFILE=demo PLATFORM=openshift; it does not run on PLATFORM=${other}" "${T}/out"'
  done
  render p1 PLATFORM=openshift
  is "alias: PROFILE=openshift PLATFORM=openshift renders" '[[ ${rc} == 0 ]]'
else
  render p1
  is "platform: PROFILE=demo PLATFORM=openshift renders with no deprecation warning" \
    '[[ ${rc} == 0 ]] && ! grep -q "deprecated" "${T}/out"'
  grep -h "nfInstanceId\|6b1d7e3c-" "${T}/p1.yaml" >"${T}/out" 2>&1
  is "platform: the SMF runs as the demo profile's nfInstanceId, not the alias's" \
    'grep -q 6b1d7e3c-de00-4000-8000-0000000005f0 "${T}/out" && ! grep -q 6b1d7e3c-0c00 "${T}/out"'
  render p1
fi

# --- DTLS on N2 (#2688) --------------------------------------------------------
render p1b N2_DTLS=true
is "N2_DTLS: renders and validates, the port is SCTP, each side has its Secret" \
  '[[ ${rc} == 0 ]] && grep -q " 0 errors" "${T}/out" && [[ "$(grep -c "protocol: SCTP" "${T}/p1b.yaml")" == 2 ]] \
    && grep -q "secretName: n2-tls-amf$" "${T}/p1b.yaml" && grep -q "secretName: n2-tls-gnb$" "${T}/p1b.yaml"'
render p1b N2_DTLS=yes
is "N2_DTLS: another value is refused" '[[ ${rc} != 0 ]] && grep -q "N2_DTLS must be auto, false or true" "${T}/out"'

# --- the apply path, against a stub kubectl ----------------------------------
# Records every call. kustomize goes to the real kubectl; `get namespace` answers
# from STUB_NS_EXISTS; `auth can-i` answers STUB_CAN_I; `cluster-info` is
# Forbidden, as for a project user (#2524); `create secret` fails, which stops
# deploy-eks.sh at its first Secret, after the namespace step; any other call
# succeeds with no output (no live objects).
cat >"${T}/bin/kubectl" <<STUB
#!/usr/bin/env bash
echo "\$*" >>"\${STUB_LOG}"
case "\$1" in
  kustomize) exec "${REAL_KUBECTL}" "\$@" ;;
  config) echo stub-context; exit 0 ;;
  auth) echo "\${STUB_CAN_I:-no}"; exit 0 ;;
  cluster-info) echo 'Error from server (Forbidden): services is forbidden' >&2; exit 1 ;;
esac
case "\$*" in
  "get --raw /version") echo '{"major":"1"}'; exit 0 ;;
  "get namespace "*) [[ -n "\${STUB_NS_EXISTS:-}" ]] && { echo "namespace/\$3"; exit 0; }
                     echo 'Error from server (NotFound)' >&2; exit 1 ;;
  "get resourcequota -n "*" -o json") [[ -n "\${STUB_QUOTA:-}" ]] && { cat "\${STUB_QUOTA}"; exit 0; }
                     echo 'Error from server (Forbidden)' >&2; exit 1 ;;
  "get pods -n "*" -l app.kubernetes.io/part-of in (nextg,nextgcore,nextgsim,nextg-epc) -o json")
                     [[ -n "\${STUB_PODS:-}" ]] && { cat "\${STUB_PODS}"; exit 0; }
                     echo 'Error from server (Forbidden)' >&2; exit 1 ;;
  "get deployment amf -n "*" --ignore-not-found -o json")
                     [[ "\${STUB_AMF:-}" != unreadable ]] || { echo 'Error from server (Forbidden)' >&2; exit 1; }
                     [[ -z "\${STUB_AMF:-}" ]] || cat "\${STUB_AMF}"; exit 0 ;;
  "get deployment smsf -n "*" --ignore-not-found -o json")
                     [[ "\${STUB_SMSF:-}" != unreadable ]] || { echo 'Error from server (Forbidden)' >&2; exit 1; }
                     [[ -z "\${STUB_SMSF:-}" ]] || cat "\${STUB_SMSF}"; exit 0 ;;
  "get "*) echo 'Error from server (NotFound)' >&2; exit 1 ;;
  "create secret"*) exit 1 ;;
esac
exit 0
STUB
chmod +x "${T}/bin/kubectl"

apply() {   # PROFILE [VAR=value ...] -> rc, the calls in ${T}/log
  local p="$1"; shift
  : >"${T}/log"; rm -f "${T}/applied.yaml"
  echo y | env -u REGISTRY -u REPO_PREFIX -u ENABLE_DATAPLANE -u EPHEMERAL_STORAGE -u DRY_RUN -u PLATFORM -u N2_DTLS -u SMSF \
    -u OPENSHIFT_DATAPLANE_NODE_LABELLED \
    PATH="${T}/bin:${PATH}" STUB_LOG="${T}/log" PROFILE="${p}" OPENSHIFT_PROJECT="${PROJ}" \
    OPENSHIFT_APPLIED="${T}/applied.yaml" IMAGE_TAG=c1 EPHEMERAL_STORAGE=true ENABLE_DATAPLANE=false \
    UDM_DURABLE_STATE=false "$@" "${BASH}" "${EKS}/deploy-eks.sh" >"${T}/out" 2>&1
  rc=$?
}
called() { grep -q "$1" "${T}/log"; }

apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1
is "p1 apply: the API is reached through /version, never cluster-info (#2524)" \
  'called "^get --raw /version$" && ! called "^cluster-info"'
is "p1 apply: the project is checked" 'called "^get namespace ${PROJ} -o name$"'
is "p1 apply: it is never created, labelled or applied as a Namespace" \
  '! called "create namespace" && ! called "label namespace" && ! grep -q "^kind: Namespace" "${T}/applied.yaml"'
is "p1 apply: the render is saved for teardown before the apply" \
  '[[ -s ${T}/applied.yaml ]] && ! called "^apply -f /" && grep -q "namespace: ${PROJ}" "${T}/applied.yaml"'
echo ConfigMap/nextgcore-configs >"${T}/present"
rm -f "${T}/applied.yaml"
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 OPENSHIFT_PRESENT="${T}/present"
is "p1 apply: OPENSHIFT_PRESENT names an object of the render: refused, nothing saved or created" \
  '[[ ${rc} != 0 && ! -e ${T}/applied.yaml ]] && grep -q "holds ConfigMap/nextgcore-configs already" "${T}/out" && ! called "^create" && ! called "^apply"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1
is "p1 apply: it went on to the Secrets (the stub stops it there)" \
  '[[ ${rc} != 0 ]] && called "^create secret generic udm-hnet-keys"'
# #2688: DTLS on N2 is kept on a run without N2_DTLS, and never lost because a read failed.
is "p1 apply: no live amf, no DTLS on N2" 'grep -q "DTLS on N2     : false (auto: fresh install)" "${T}/out" && ! grep -q "n2-tls" "${T}/applied.yaml"'
echo '{"spec": {"template": {"spec": {"volumes": [{"name": "n2-tls"}]}}}}' >"${T}/amf-dtls.json"
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_AMF="${T}/amf-dtls.json"
is "p1 apply: the live amf has DTLS on N2: kept" \
  'grep -q "DTLS on N2     : true (auto: kept from the live amf)" "${T}/out" && grep -q "secretName: n2-tls-amf" "${T}/applied.yaml"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_AMF="${T}/amf-dtls.json" N2_DTLS=false
is "p1 apply: N2_DTLS=false takes it away" 'grep -q "DTLS on N2     : false$" "${T}/out" && ! grep -q "n2-tls" "${T}/applied.yaml"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_AMF=unreadable
is "p1 apply: the live amf cannot be read: stopped, nothing created" \
  '[[ ${rc} != 0 ]] && grep -q "cannot read the live amf" "${T}/out" && ! called "^create"'
# The SMSF, which no profile has: with SMSF=true or emptydir only.
OS_SMSF='grep -q "secretName: nf-tls-smsf" "${T}/applied.yaml"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1
is "p1 apply: nothing said, no SMSF" 'grep -q "SMSF           : false$" "${T}/out" && ! grep -q "name: smsf" "${T}/applied.yaml"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 SMSF=true
is "p1 apply: SMSF=true: a claim of the default class" \
  "${OS_SMSF}"' && python3 -c "import sys, yaml; c = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d[\"kind\"] == \"PersistentVolumeClaim\" and d[\"metadata\"][\"name\"] == \"smsf-state\"]; sys.exit(len(c) != 1 or \"storageClassName\" in c[0][\"spec\"])" "${T}/applied.yaml"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 SMSF=emptydir
is "p1 apply: SMSF=emptydir: in the project, without a claim" \
  "${OS_SMSF}"' && ! grep -q "claimName: smsf-state" "${T}/applied.yaml"'
echo '{"kind": "Deployment"}' >"${T}/smsf.json"
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_SMSF="${T}/smsf.json"
is "p1 apply: nothing said, one runs: not rendered, and the summary says that it stays" \
  'grep -q "SMSF           : false (one RUNS, and this deploy neither" "${T}/out" && ! grep -q "name: smsf" "${T}/applied.yaml"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_SMSF=unreadable
is "p1 apply: the live smsf cannot be read: stopped, nothing created" \
  '[[ ${rc} != 0 ]] && grep -q "cannot read the live smsf" "${T}/out" && ! called "^create"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 OPENSHIFT_PROJECT=
is "p1 apply: no OPENSHIFT_PROJECT, stopped before the project check and the save" \
  '[[ ${rc} != 0 ]] && grep -q "set OPENSHIFT_PROJECT" "${T}/out" && ! called "^get namespace" && [[ ! -e ${T}/applied.yaml ]]'
is "p1 apply: no OPENSHIFT_PROJECT, refused before the prompt (no live mode read)" '! called "^get statefulset"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"}
is "p1 apply: a missing project stops it, nothing created" \
  '[[ ${rc} != 0 ]] && grep -q "does not exist or is not readable" "${T}/out" && ! called "create "'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 OPENSHIFT_PHASE=p2 ENABLE_DATAPLANE=true STUB_CAN_I=no
is "p2 apply: no privileged SCC, stopped before the project check and the save" \
  '[[ ${rc} != 0 ]] && grep -q "may not use the privileged SCC" "${T}/out" && ! called "^get namespace" && [[ ! -e ${T}/applied.yaml ]]'
is "p2 apply: it asked for the default ServiceAccount in the project" \
  'called "^auth can-i use securitycontextconstraints.security.openshift.io/privileged -n ${PROJ} --as=system:serviceaccount:${PROJ}:default$"'
is "p2 apply: no privileged SCC, refused before the prompt (no live mode read)" '! called "^get statefulset"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 OPENSHIFT_PHASE=p2 ENABLE_DATAPLANE=true STUB_CAN_I=yes
is "p2 apply: granted, it goes on (control)" '[[ -s ${T}/applied.yaml ]] && called "^get namespace ${PROJ}"'

# The live ResourceQuota (lib/openshift_quota.py), after the project check and
# before anything is created in it.
quota() {   # FILE CPU_USED -> a ResourceQuota list of 16 CPU / 64Gi, CPU_USED used
  printf '{"items":[{"metadata":{"name":"compute"},"spec":{"hard":{"limits.cpu":"16","limits.memory":"64Gi"}},"status":{"hard":{"limits.cpu":"16","limits.memory":"64Gi"},"used":{"limits.cpu":"%s","limits.memory":"8Gi"}}}]}\n' "$2" >"$1"
}
quota "${T}/q-room.json" 1
quota "${T}/q-full.json" 15
echo '{"items":[]}' >"${T}/pods-none.json"
printf '{"items":[{"spec":{"containers":[{"name":"c","resources":{"limits":{"cpu":"12","memory":"8Gi"}}}]},"status":{"phase":"Running"}}]}\n' >"${T}/pods-ours.json"
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_QUOTA="${T}/q-room.json" STUB_PODS="${T}/pods-none.json"
is "quota: room left, it goes on to the Secrets, the numbers printed" \
  'called "^create secret generic udm-hnet-keys" && grep -q "^ResourceQuota/compute limits.cpu: used 1 - ours 0 + render .* of 16$" "${T}/out"'
is "quota: read after the project check" \
  '[[ "$(grep -n "^get namespace ${PROJ}" "${T}/log" | cut -d: -f1)" -lt "$(grep -n "^get resourcequota" "${T}/log" | cut -d: -f1)" ]]'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_QUOTA="${T}/q-full.json" STUB_PODS="${T}/pods-none.json"
is "quota: another tenant holds 15 of 16 CPU, refused before any Secret, naming the quota" \
  '[[ ${rc} != 0 ]] && grep -q "EXCEEDED" "${T}/out" && grep -q "does not fit the ResourceQuotas of ${PROJ}" "${T}/out" && ! called "^create secret"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_QUOTA="${T}/q-full.json" STUB_PODS="${T}/pods-ours.json"
is "quota: the 15 used are mostly our own earlier deploy, which this one replaces: it goes on" \
  'called "^create secret generic udm-hnet-keys" && grep -q "used 15 - ours 12 + render" "${T}/out"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1
is "quota: not readable, a warning and it goes on (the static budget applied)" \
  'grep -q "cannot read the ResourceQuotas of ${PROJ}" "${T}/out" && called "^create secret generic udm-hnet-keys"'
apply "${OS_PROFILE}" ${OS_EXTRA[@]+"${OS_EXTRA[@]}"} STUB_NS_EXISTS=1 STUB_QUOTA="${T}/q-full.json"
is "quota: our pods not listable, a warning and no live verdict" \
  'grep -q "cannot list the pods of ${PROJ}" "${T}/out" && ! grep -q EXCEEDED "${T}/out" && called "^create secret generic udm-hnet-keys"'

apply 5g STUB_NS_EXISTS=1 REGISTRY=localhost:5002
is "PROFILE=5g control: its namespace is still created (from its manifest) and labelled" \
  'called "^apply -f .*/k8s/base/namespace.yaml$" && called "^label namespace nextg-system pod-security.kubernetes.io/enforce=baseline" && ! called "^get namespace"'

# --- teardown, against a stub kubectl -----------------------------------------
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"${STUB_LOG}"
case "$*" in
  "get namespace "*) echo "namespace/$3"; exit 0 ;;
  "get "*"-o name"*) [[ -n "${STUB_LEFT:-}" && "$*" == *pods* ]] && echo "${STUB_LEFT}"; exit 0 ;;
esac
exit 0
STUB
teardown() {   # RENDER [VAR=value ...]
  local r="$1"; shift
  : >"${T}/log"
  env PATH="${T}/bin:${PATH}" STUB_LOG="${T}/log" OPENSHIFT_PROJECT="${PROJ}" "$@" \
    "${BASH}" "${TEARDOWN}" "${r}" >"${T}/out" 2>&1
  rc=$?
}
teardown "${T}/p2.yaml"
want="$(python3 -c 'import sys, yaml
print(" ".join(d["kind"].lower() + "/" + d["metadata"]["name"] for d in yaml.safe_load_all(open(sys.argv[1])) if d))' "${T}/p2.yaml")"
is "teardown: deletes exactly the render's objects, in the project" \
  '[[ ${rc} == 0 ]] && called "^delete -n ${PROJ} --ignore-not-found --cascade=foreground --wait=true --timeout=180s ${want}$"'
is "teardown: and the deploy's Secrets" \
  'called "^delete secret -n ${PROJ} --ignore-not-found -l nextg.io/nf-tls-ca$" && called "^delete secret -n ${PROJ} --ignore-not-found -l nextg.io/n2-tls-ca$" && called "^delete secret -n ${PROJ} --ignore-not-found -l nextg.io/scenario$" && called "^delete secret -n ${PROJ} --ignore-not-found udm-hnet-keys grafana-admin mongodb-exporter$"'
is "teardown: never the project itself" '! called "delete namespace" && ! called "delete project" && ! called "^patch"'
teardown "${T}/p2.yaml" STUB_LEFT=pod/nrf-1
is "teardown: a pod left fails it, naming the pod" '[[ ${rc} != 0 ]] && grep -q "pod/nrf-1" "${T}/out"'
sed 's/namespace: proj-test/namespace: other-ns/' "${T}/p1.yaml" >"${T}/foreign.yaml"
teardown "${T}/foreign.yaml"
is "teardown: a render naming another namespace is refused, nothing deleted" \
  '[[ ${rc} != 0 ]] && grep -q "refusing" "${T}/out" && ! called "^delete"'
teardown "${T}/p2.yaml" OPENSHIFT_PROJECT=
is "teardown: no OPENSHIFT_PROJECT, nothing deleted" '[[ ${rc} != 0 ]] && grep -q "set OPENSHIFT_PROJECT" "${T}/out" && ! called "^delete"'
teardown "${T}/missing.yaml"
is "teardown: no saved render, said so, nothing deleted" \
  '[[ ${rc} != 0 ]] && grep -q "no saved render at ${T}/missing.yaml" "${T}/out" && ! called "^delete"'

echo "${n} checks, ${bad} failed"
[[ ${bad} == 0 ]]
