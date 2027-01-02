#!/usr/bin/env bash
# Self-tests of verify-udr, no cluster (CI runs every overlay's):
#   1. scenario.sh against a stub kubectl with a UDR that keeps its state as its volume does. It
#      passes on a claim and on an emptyDir, each case can be run alone, and each fails on what
#      is not the answer it needs;
#   2. the render: the volume that scenario.sh looks at, and no toggles.
# Needs kubectl (kustomize only) and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${T}/udr.json" <<'PY' && ok "the render" || nok "the render"
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
d = get('Deployment', 'udr')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['strategy']['type'] == 'Recreate'
assert [c['name'] for c in pod['containers']] == ['udr'] and get('Deployment', 'pcf')
assert next(v for v in pod['volumes'] if v['name'] == 'udr-state')['persistentVolumeClaim'] == {'claimName': 'udr-state'}
json.dump(d, open(sys.argv[2], 'w'))
PY

mkdir "${T}/bin"
# Each call is 10 s later than the one before, so that a wait that fails ends at once.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" == "-n nextg-demo" ]] || { echo "namespace: $*" >&2; exit 1; }
shift 2
fault() { [[ " ${FAULT} " == *" $1 "* ]]; }
forget() { rm -f "${STUB}/policy"; fault registers-again && echo '{"amfInstanceId":"amf-2"}' >"${STUB}/amf" || rm -f "${STUB}/amf"; }
curl="exec deploy/pcf -c pcf -- curl -s --http2-prior-knowledge --max-time 10"
udr=http://udr:7777/nudr-dr/v2
policy="${udr}/policy-data/ues/imsi-999700000002965/am-data"
case "$*" in
  "rollout status deployment/udr --timeout="*) ! fault not-ready ;;
  "${curl} ${udr}/subscription-data/imsi-999700000000001/context-data/amf-3gpp-access")
    cat "${STUB}/amf" 2>/dev/null || echo '{"status":404,"cause":"CONTEXT_NOT_FOUND"}' ;;
  "${curl} -o /dev/null -w %{http_code} ${udr}/subscription-data/imsi-999700000000001/context-data/amf-3gpp-access") printf 200 ;;
  "${curl} -o /dev/null -w %{http_code} ${udr}/subscription-data/suci-0-999-70-0000-0-0-0000000001/"*)
    if fault converts; then printf 404; elif fault identity && [[ "$*" == */identity-data ]]; then printf 404; else printf 400; fi ;;
  "${curl} ${policy}") cat "${STUB}/policy" 2>/dev/null || echo '{}' ;;
  "${curl} -o /dev/null ${policy}") ;;
  "${curl} -o /dev/null -w %{http_code} -X PUT -H content-type: application/json -d "*" ${policy}")
    fault refused && printf 403 || { while [[ "$1" != -d ]]; do shift; done; echo "$2" >"${STUB}/policy"; printf 201; } ;;
  "${curl} -o /dev/null -w %{http_code} -X PATCH -H content-type: application/json-patch+json -d "*" ${policy}")
    while [[ "$1" != -d ]]; do shift; done
    python3 - "${STUB}/policy" "$2" "${FAULT}" <<'PY'
import copy, fcntl, json, sys
path, items, fault = sys.argv[1], json.loads(sys.argv[2]), sys.argv[3].split()
with open(path, 'r+') as f:
    fcntl.flock(f, fcntl.LOCK_EX)
    old = json.load(f)
    doc, status = copy.deepcopy(old), 204
    for item in items:
        keys = item['path'][1:].split('/')
        at = doc
        for k in keys[:-1]:
            at = at[k]
        if len(keys) > 1 and 'top-level' in fault:
            status = 400
        elif item['op'] == 'remove' and keys[-1] not in at:
            status = 204 if 'silent' in fault else 400
        elif not (keys[-1] == 'm7' and 'loses' in fault):
            at[keys[-1]] = item['value']
    f.seek(0)
    f.truncate()
    json.dump(doc if status == 204 or 'in-part' in fault else old, f)
print(status, end='')
PY
    ;;
  "${curl} -D - -w \\n%{http_code} -X "*" ${udr}/application-data/"*)
    while [[ "$1" != -X ]]; do shift; done
    method="$2"; body=""; path="${*: -1}"; path="${path#"${udr}"/application-data/}"
    [[ " $* " == *" -d "* ]] && { while [[ "$1" != -d ]]; do shift; done; body="$2"; }
    ue="$(grep -oE 'imsi-[0-9]+' <<<"${body}${path}" | head -1)"
    case "${method} ${path}" in
      "PUT serviceParamData/imsi-999700000004149")
        at=http://10.0.0.7:7777; fault v6 && at='http://[fd00::7]:7777'
        fault path-only && at=""; fault wildcard && at=http://0.0.0.0:7777
        : >"${STUB}/new"
        fault no-location || printf 'location: %s/nudr-dr/v2/application-data/%s\r\n' "${at}" "${path}"
        fault replaced && printf '\n200' || printf '\n201' ;;
      "DELETE serviceParamData/imsi-999700000004149") [[ -e "${STUB}/new" ]] && printf '\n204' || printf '\n{}\n404'; rm -f "${STUB}/new" ;;
      "PUT serviceParamData/"*) if [[ "${body}" == *'"appId":"2"'* ]] && ! fault untold; then
          echo "${ue}" >"${STUB}/gone"; fault all-told && echo all >>"${STUB}/gone"; fi
        printf '\n201' ;;
      "GET serviceParamData?supis=${ue}") printf '\n[{"supi":"%s"}%s]\n200' "${ue}" "$(fault unfiltered && echo ',{"supi":"imsi-999700000002970"}')" ;;
      "GET serviceParamData?supis="*) fault ignores && printf '\n[]\n200' || printf '\n{}\n400' ;;
      "POST subs-to-notify") if [[ "${body}" == *expiry* ]] && ! fault late; then printf '\n{}\n400'
        elif fault unsubscribed && [[ "${body}" != *expiry* ]]; then printf '\n{}\n403'
        else printf 'HTTP/2 201\r\nlocation: /nudr-dr/v2/application-data/subs-to-notify/of-%s\r\n\r\n%s\n201' "${ue}" "${body}"; fi ;;
      "PUT subs-to-notify/"*) grep -qxE "${ue}|all" "${STUB}/gone" 2>/dev/null && printf '\n{}\n404' || printf '\n{}\n200' ;;
      "DELETE "*) printf '\n204' ;;
      *) echo "unexpected: ${method} ${path}" >&2; exit 1 ;;
    esac ;;
  "${curl} -o /dev/null -w %{http_code} -X DELETE http://10.0.0.7:7777/nudr-dr/v2/application-data/serviceParamData/imsi-999700000004149" \
    | "${curl} -o /dev/null -w %{http_code} -X DELETE http://[fd00::7]:7777/nudr-dr/v2/application-data/serviceParamData/imsi-999700000004149")
    fault elsewhere && printf 404 || { rm "${STUB}/new"; printf 204; } ;;
  "get deployment udr -o json")
    [[ "${VOLUME}" == claim ]] && cat "${UDR_JSON}" \
      || sed 's/"persistentVolumeClaim": {[^}]*}/"emptyDir": {}/' "${UDR_JSON}" ;;
  "exec deploy/udr -c udr -- sh -c kill 1") fault still-runs || echo 1 >"${STUB}/restarts"; fault memory && forget; true ;;
  "rollout restart deployment/udr")
    fault same-pod || { echo uid-2 >"${STUB}/uid"; echo 0 >"${STUB}/restarts"; }
    if fault memory || fault pod-only; then forget; fi ;;
  "get pod -l app.kubernetes.io/name=udr -o jsonpath={.items[0].status.containerStatuses[0].restartCount}") cat "${STUB}/restarts" ;;
  "get pod -l app.kubernetes.io/name=udr -o jsonpath={.items[0].metadata.uid}") cat "${STUB}/uid" ;;
  "get pod -l app.kubernetes.io/name=udr -o jsonpath={.items[0].status.podIP}")
    if fault no-pod; then :; elif fault v6; then printf fd00::7; else printf 10.0.0.7; fi ;;
  "logs deploy/udr -c udr") ;;
  *) echo "unexpected: kubectl $*" >&2; exit 1 ;;
esac
STUB
chmod +x "${T}/bin/date" "${T}/bin/kubectl"

run() { # NAME CASE VOLUME [FAULT]
  local s="${T}/$1/stub"
  mkdir -p "${s}"
  echo 1000 >"${s}/clock"; echo 0 >"${s}/restarts"; echo uid-1 >"${s}/uid"
  [[ "${4:-}" == no-ue ]] || echo '{"amfInstanceId":"amf-1"}' >"${s}/amf"
  PATH="${T}/bin:${PATH}" STUB="${s}" UDR_JSON="${T}/udr.json" VOLUME="$3" FAULT="${4:-}" NAMESPACE=nextg-demo \
    VERIFY_CASE="$2" VERIFY_POLL=0 OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
passes() { # NAME CASE VOLUME SUMMARY
  run "$1" "$2" "$3" && grep -qxF "[scenario] PASS: $4" "${T}/$1/log" && ok "$1" || { nok "$1"; cat "${T}/$1/log"; }
}
fails() { # FAULT CASES TEXT: with FAULT, on a claim, CASES fail and no other; TEXT is what was seen
  if run "fault-$1" all claim "$1"; then nok "$1: the run passed"; cat "${T}/fault-$1/log"; return; fi
  if [[ "$(sed -nE 's/^FAIL ([a-z]+): .*/\1/p' "${T}/fault-$1/log" | xargs)" == "$2" ]] \
    && grep -qF -- "$3" "${T}/fault-$1/log"; then ok "$1: fails${2:+ $2}"; else nok "$1"; cat "${T}/fault-$1/log"; fi
}
passes claim all claim '6 case(s), 0 skipped'
sed 's/^/# /' "${T}/claim/log"
passes emptydir all emptyDir '5 case(s), 1 skipped'
passes suci-alone suci claim '1 case(s), 0 skipped'
passes patch-alone patch claim '1 case(s), 0 skipped'
passes subs-alone subs claim '1 case(s), 0 skipped'
passes location-alone location claim '1 case(s), 0 skipped'
run location-v6 location claim v6 && grep -qF 'location=http://[fd00::7]:7777/' "${T}/location-v6/log" \
  && ok "the URI at an IPv6 address" || { nok "the URI at an IPv6 address"; cat "${T}/location-v6/log"; }
passes container-alone container claim '1 case(s), 0 skipped'
passes pod-alone pod claim '1 case(s), 0 skipped'
run memory-emptydir all emptyDir memory && nok "an emptyDir that keeps nothing" || ok "an emptyDir that keeps nothing fails"
while IFS='|' read -r f c text; do fails "${f}" "${c}" "${text}"; done <<'FAULTS'
memory|container pod|registration=lost policy=lost
memory registers-again|container pod|registration=amf-2 policy=lost
pod-only|pod|registration=lost policy=lost
converts|suci|supi=200 suci=404,404,404,
identity|suci|supi=200 suci=400,400,404,
loses|patch|nested=204 refused=400 lost=7 m1=100 m2=2
top-level|patch|nested=400 refused=400 lost=none m1=1 m2=2
silent|patch|refused=204 lost=none m1=100 m2=200
in-part|patch|refused=400 lost=none m1=100 m2=200
unfiltered|subs|found=imsi-999700000002967 imsi-999700000002970 unknown=400
ignores|subs|unknown=200 expired=400
late|subs|unknown=400 expired=201
unsubscribed|subs|subscribed=403
untold|subs|told=no other=200
all-told|subs|told=yes other=404
path-only|location|created=201 location=/nudr-dr/v2/application-data/serviceParamData/imsi-999700000004149 wanted=http://10.0.0.7:7777/
wildcard|location|created=201 location=http://0.0.0.0:7777/
no-location|location|created=201 location=none
replaced|location|created=200 location=http://10.0.0.7:7777/
elsewhere|location|removed=404 again=204
no-pod|location|wanted=http://:7777/
still-runs|container|restarts=0->0
same-pod|pod|replaced=no
refused||the policy data was not stored: 403
no-ue||the UDR has no AMF registration of the first UE
not-ready||the UDR is not ready
FAULTS
run nothing nothing claim && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
