#!/usr/bin/env bash
# The run of verify-udr, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
#
# The UDR holds the AMF registration of the first UE, and policy data that this run stores.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   patch      #2971 #2972  Twelve PATCH requests at the same time, each adding a member to
#                     one document, are all there afterwards; a member inside another one is
#                     changed; a PATCH whose last instruction cannot be applied is refused
#                     and nothing of it is stored.
#   container  #2965  Both are there after the container of the UDR was stopped and started
#                     again.
#   pod        #2965  Both are there after the pod was replaced, when the state is on a
#                     PersistentVolumeClaim. On an emptyDir, as on kind and OpenShift, the case
#                     is SKIP: that state ends with the pod.
#
# A case that fails does not stop the others. Each prints PASS, SKIP or FAIL with what was
# seen; exit 0 only if none fails.
#
# The requests are sent in the pod of the PCF: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="patch container pod"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}"
UDR=http://udr:7777/nudr-dr/v2
REGISTRATION=subscription-data/imsi-999700000000001/context-data/amf-3gpp-access
POLICY=policy-data/ues/imsi-999700000002965/am-data
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

wait_for() { # SECS CMD...: until CMD succeeds
  local end=$(($(date +%s) + $1)); shift
  until "$@"; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}
curl_udr() { "${K[@]}" exec deploy/pcf -c pcf -- curl -s --http2-prior-knowledge --max-time 10 "$@" </dev/null; }
read_registration() { # the AMF the UDR has for the first UE
  curl_udr "${UDR}/${REGISTRATION}" | tee "${S}/$1-registration.json" \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["amfInstanceId"])' 2>/dev/null
}
read_policy() {
  curl_udr "${UDR}/${POLICY}" | tee "${S}/$1-policy.json" \
    | python3 -c 'import json, sys; print(" ".join(json.load(sys.stdin)["subscCats"]))' 2>/dev/null
}
registered() { AMF="$(read_registration before)"; [[ -n "${AMF}" ]]; }
udr_pod() { # FIELD of the one pod of the UDR
  "${K[@]}" get pod -l app.kubernetes.io/name=udr -o jsonpath="{.items[0]$1}"
}
restarts() { udr_pod '.status.containerStatuses[0].restartCount'; }
kept() { # NAME: sets `seen`; both are what they were
  local amf cats
  amf="$(read_registration "$1")" cats="$(read_policy "$1")"
  seen+=" registration=$([[ "${amf}" == "${AMF}" ]] && echo kept || echo "${amf:-lost}") policy=${cats:-lost}"
  [[ "${amf}" == "${AMF}" && "${cats}" == "${MARK}" ]]
}

# --- set-up ----------------------------------------------------------------------------------
"${K[@]}" rollout status deployment/udr --timeout=180s >/dev/null || die "the UDR is not ready"
wait_for 180 registered || die "the UDR has no AMF registration of the first UE"
MARK="verify-$(date +%s)"
curl_udr -o /dev/null -w '%{http_code}' -X PUT -H 'content-type: application/json' \
  -d "{\"subscCats\":[\"${MARK}\"]}" "${UDR}/${POLICY}" >"${S}/put.txt"
grep -qE '^20[14]$' "${S}/put.txt" || die "the policy data was not stored: $(cat "${S}/put.txt")"
VOLUME="$("${K[@]}" get deployment udr -o json | python3 -c '
import json, sys
vols = json.load(sys.stdin)["spec"]["template"]["spec"]["volumes"]
v = next((v for v in vols if v["name"] == "udr-state"), {})
print("claim" if "persistentVolumeClaim" in v else "emptyDir" if "emptyDir" in v else "none")')"

# --- the cases -------------------------------------------------------------------------------
# Each case_* sets `seen`, and returns 0 if that is what must be seen, 2 if it cannot be asked.
patch_policy() { # PATCH-ITEMS: prints the status
  curl_udr -o /dev/null -w '%{http_code}' -X PATCH -H 'content-type: application/json-patch+json' -d "$1" "${UDR}/${POLICY}"
}
case_patch() {
  local i nested refused
  for i in {1..12}; do
    patch_policy "[{\"op\":\"add\",\"path\":\"/m${i}\",\"value\":{\"n\":${i}}}]" >"${S}/patch-${i}.txt" &
  done
  wait
  nested="$(patch_policy '[{"op":"replace","path":"/m1/n","value":100}]')"
  refused="$(patch_policy '[{"op":"replace","path":"/m2/n","value":200},{"op":"remove","path":"/absent"}]')"
  read_policy patch >/dev/null
  seen="answers=$(for i in {1..12}; do cat "${S}/patch-${i}.txt"; echo; done | sort | uniq -c | awk '{printf "%s%sx%s", s, $1, $2; s=","}')"
  seen+=" nested=${nested} refused=${refused} $(python3 - "${S}/patch-policy.json" <<'PY'
import json, sys
try:
    held = json.load(open(sys.argv[1]))
except ValueError:
    held = {}
n = {i: (held.get(f'm{i}') or {}).get('n') for i in range(1, 13)}
print('lost=' + (','.join(str(i) for i in n if n[i] is None) or 'none'), f'm1={n[1]} m2={n[2]}')
PY
)"
  [[ "${seen}" == "answers=12x204 nested=204 refused=400 lost=none m1=100 m2=2" ]]
}
case_container() {
  local was now
  was="$(restarts)"
  # udrd is process 1 and ends on SIGTERM; the kubelet starts the container again.
  "${K[@]}" exec deploy/udr -c udr -- sh -c 'kill 1' >/dev/null 2>&1
  started_again() { now="$(restarts)"; [[ "${now}" =~ ^[0-9]+$ ]] && ((now > was)); }
  wait_for 120 started_again
  seen="volume=${VOLUME} restarts=${was}->${now}"
  "${K[@]}" rollout status deployment/udr --timeout=180s >/dev/null || { seen+=" not ready"; return 1; }
  wait_for 60 answers
  kept container && ((now > was))
}
case_pod() {
  local was now
  seen="volume=${VOLUME}"
  [[ "${VOLUME}" != emptyDir ]] || return 2
  was="$(udr_pod .metadata.uid)"
  "${K[@]}" rollout restart deployment/udr >/dev/null && "${K[@]}" rollout status deployment/udr --timeout=300s >/dev/null \
    || { seen+=" not ready"; return 1; }
  now="$(udr_pod .metadata.uid)"
  seen+=" replaced=$([[ -n "${now}" && "${now}" != "${was}" ]] && echo yes || echo no)"
  wait_for 60 answers
  kept pod && [[ "${seen}" == *" replaced=yes "* ]]
}
answers() { curl_udr -o /dev/null "${UDR}/${POLICY}"; }

: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  seen=""
  "case_${c}"
  case $? in
    0) v=PASS ;;
    2) v=SKIP ;;
    *) v=FAIL failed+=" ${c}" ;;
  esac
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
done
"${K[@]}" logs deploy/udr -c udr >"${S}/udr.log" 2>/dev/null
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c '^PASS' "${S}/results.txt") case(s), $(grep -c '^SKIP' "${S}/results.txt") skipped"
