#!/usr/bin/env bash
# Self-test of the D445A checks (nextgsim#480). No cluster, no network.
#
#   deploy/eks/overlays/demo-d445a-fl-t8/test-scenario.sh
#
# checks.py --self-test: every check passes on a complete fixture and FAILS (and
# only that check) on the same fixture with a line removed, out of order or a
# value wrong; each revert arm holds only when its target check fails.
# cca.py --self-test: the per-arm AF configs, and (with `cryptography`) that a
# generated CCA verifies against its JWK.
# test-sidecar.sh: the AF sidecar against stubs.
# Then what the scenario leaves behind (#2639): d445a_main against a stand-in
# kubectl and python3, ended by a signal, by a failure or at its end.
# Last, d445a_location against a stand-in nefd: every row passes on right answers,
# and one wrong answer fails its row and no other.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash -n "${here}/scenario.sh"
python3 "${here}/checks.py" --self-test
python3 "${here}/cca.py" --self-test
"${here}/test-sidecar.sh"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
n=0
ok() { n=$((n + 1)); echo "ok ${n} - $1"; }
not_ok() { echo "not ok - $1" >&2; exit 1; }
# The stand-in cluster keeps the policy as the file ${FAKE}/policy and writes each
# command to calls.log. ${FAKE}/signal-at-{policy,keys} hold a signal to send to
# the scenario, right after the policy's apply or once the keys exist.
mkdir "${work}/bin"
cat >"${work}/bin/kubectl" <<'SH'
#!/usr/bin/env bash
line="$*"
echo "${line}" >>"${FAKE}/calls.log"
[[ "${line}" == "-n nextg-demo "* ]] || { echo "stand-in kubectl: ${line}" >&2; exit 1; }
case "${line#-n nextg-demo }" in
  "get networkpolicy d445a-udm-not-to-amf "*)
    [[ ! -e "${FAKE}/no-read" ]] || { echo "forbidden" >&2; exit 1; }
    [[ ! -e "${FAKE}/policy" ]] || echo networkpolicy.networking.k8s.io/d445a-udm-not-to-amf ;;
  "delete networkpolicy d445a-udm-not-to-amf "*)
    if [[ -e "${FAKE}/no-delete" ]]; then echo "forbidden" >&2; exit 1; fi
    if [[ -e "${FAKE}/slow-delete" ]]; then rm "${FAKE}/slow-delete"; echo "timed out" >&2; exit 1; fi
    rm -f "${FAKE}/policy" ;;
  "apply -f -")
    body="$(cat)"
    [[ "${body}" == *"kind: NetworkPolicy"* ]] || exit 0
    grep -qx '  name: d445a-udm-not-to-amf' <<<"${body}" || { echo "another policy" >&2; exit 1; }
    : >"${FAKE}/policy"
    if [[ -e "${FAKE}/signal-at-policy" ]]; then kill -s "$(cat "${FAKE}/signal-at-policy")" "${PPID}"; fi
    [[ ! -e "${FAKE}/apply-fails" ]] || { echo "timeout" >&2; exit 1; } ;;
  "create configmap d445a-cca-trusted "*)
    if [[ -e "${FAKE}/signal-at-keys" ]]; then kill -s "$(cat "${FAKE}/signal-at-keys")" "${PPID}"; fi ;;
  *"addr show uesimtun0"*) echo 10.45.0.2 ;;
esac
SH
# Stands for cca.py and checks.py: `keygen` writes a key and notes where.
cat >"${work}/bin/python3" <<'SH'
#!/usr/bin/env bash
case "$2" in
  keygen) echo "$3" >"${FAKE}/keys-dir"; echo secret >"$3/$4.key"; echo '{}' >"$3/$4.jwk" ;;
  *) exit 1 ;;
esac
SH
chmod +x "${work}/bin/kubectl" "${work}/bin/python3"
# play NAME ARM [FILE...]: one run of the arm with these files in the stand-in's
# directory; its status in RC, its output in OUTPUT. The clock jumps 100 s at each
# look, so that a wait for something the stand-in never says ends at once.
play() {
  local fake="${work}/$1.fake" f
  mkdir -p "${fake}"
  for f in "${@:3}"; do printf '%s\n' "${f#*=}" >"${fake}/${f%%=*}"; done
  OUTPUT="${work}/$1.out" RC=0
  # shellcheck disable=SC2016  # expanded by the inner bash
  PATH="${work}/bin:${PATH}" FAKE="${fake}" NAMESPACE=nextg-demo DEMO_MODE=t8-exclusion D445A_ARM="$2" OUT="${work}/$1" \
    bash -c 'sleep() { :; }
      date() { if [[ "$*" == +%s ]]; then echo x >>"${FAKE}/clock"; echo $(($(wc -l <"${FAKE}/clock") * 100)); else command date "$@"; fi; }
      . "$1"; d445a_main; exit $?' _ "${here}/scenario.sh" >"${OUTPUT}" 2>&1 || RC=$?
  POLICY="${fake}/policy" CALLS="${fake}/calls.log" KEYS="$(cat "${fake}/keys-dir" 2>/dev/null || true)"
}
policy_gone() { [[ ! -e "${POLICY}" ]] && grep -q 'delete networkpolicy' "${CALLS}"; }
keys_gone() { [[ -n "${KEYS}" && ! -e "${KEYS}" ]]; }
for sig in HUP:129 INT:130 TERM:143; do
  play "policy-${sig%:*}" udm-fallback "signal-at-policy=${sig%:*}"
  { policy_gone && [[ "${RC}" == "${sig#*:}" && -z "${KEYS}" ]]; } \
    && ok "SIG${sig%:*} right after the apply: the policy is deleted" || not_ok "SIG${sig%:*} after the apply: rc ${RC}, $(cat "${OUTPUT}")"
  play "keys-${sig%:*}" udm-fallback "signal-at-keys=${sig%:*}"
  { policy_gone && [[ "${RC}" == "${sig#*:}" ]]; } \
    && ok "SIG${sig%:*} with policy and keys: the policy is deleted" || not_ok "SIG${sig%:*} with both, policy: rc ${RC}, $(cat "${OUTPUT}")"
  keys_gone && ok "SIG${sig%:*} with policy and keys: the keys are removed" || not_ok "SIG${sig%:*} with both, keys: ${KEYS}"
done
play whole udm-fallback
{ policy_gone && keys_gone && [[ "${RC}" == 1 ]] && grep -q 'checks.py udm-fallback' "${OUTPUT}"; } \
  && ok "a run to the end leaves neither" || not_ok "a run to the end: rc ${RC}, $(cat "${OUTPUT}")"
play other main signal-at-keys=TERM
{ keys_gone && [[ "${RC}" == 143 ]] && ! grep -q 'delete networkpolicy' "${CALLS}"; } \
  && ok "another arm removes its keys and deletes no policy" || not_ok "arm main: rc ${RC}, $(cat "${OUTPUT}")"
play cut udm-fallback apply-fails signal-at-keys=TERM
policy_gone && ok "an apply that failed half-way is cleaned up" || not_ok "a failed apply"
play slow udm-fallback slow-delete signal-at-keys=TERM
{ policy_gone && ! grep -q 'is still in' "${OUTPUT}"; } && ok "a delete that fails once is tried again" || not_ok "a slow delete"
play kept udm-fallback no-delete signal-at-keys=TERM
{ [[ -e "${POLICY}" && "${RC}" == 143 ]] && keys_gone \
  && grep -q 'FAIL: NetworkPolicy d445a-udm-not-to-amf is still in nextg-demo' "${OUTPUT}"; } \
  && ok "a failed delete names the policy, and the keys still go" || not_ok "a failed delete: rc ${RC}, $(cat "${OUTPUT}")"
# The handler alone, on a run that would have passed; the halves set in the other
# order too.
handler() {   # RC, after SETUP in a shell that then exits 0
  local rc=0
  # shellcheck disable=SC2016  # expanded by the inner bash
  PATH="${work}/bin:${PATH}" FAKE="${work}/$1.fake" NAMESPACE=nextg-demo \
    bash -c 'sleep() { :; }; . "$1"; trap d445a_cleanup EXIT; eval "$2"; exit 0' _ "${here}/scenario.sh" "$2" >/dev/null 2>&1 || rc=$?
  echo "${rc}"
}
[[ "$(handler kept 'D445A_POLICY_SET=1')" == 1 ]] \
  && ok "a failed delete fails a run that passed" || not_ok "a failed delete passes"
mkdir "${work}/order.fake" "${work}/order.keys"; : >"${work}/order.fake/policy"
{ [[ "$(handler order "D445A_KEYS='${work}/order.keys'; D445A_POLICY_SET=1")" == 0 ]] \
  && [[ ! -e "${work}/order.keys" && ! -e "${work}/order.fake/policy" ]]; } \
  && ok "keys set before the policy: both go, and the run still passes" || not_ok "keys first"
for arm in main probe gates no-t8 freeze-global leak-raw nat-on nefd-down udm-fallback eth0; do
  play "left-${arm}" "${arm}" policy
  { [[ -e "${POLICY}" && "${RC}" == 1 ]] && grep -q 'of an earlier run is still in nextg-demo' "${OUTPUT}" \
    && [[ "$(wc -l <"${CALLS}" | tr -d ' ')" == 1 ]]; } \
    && ok "arm ${arm}: a policy left behind ends the run at once, untouched" || not_ok "arm ${arm}, a leftover: rc ${RC}, $(cat "${OUTPUT}")"
done
play unread main no-read
{ [[ "${RC}" == 1 ]] && grep -q 'cannot read whether NetworkPolicy' "${OUTPUT}"; } \
  && ok "a policy that cannot be read ends the run" || not_ok "unreadable: rc ${RC}"
# d445a_location with nefd's answers and reports from here; WRONG names the one
# that is not what the row wants.
cat >"${work}/nef-has.py" <<'PY'
# FILE LIST AF: whether the nef: block's list names the AF, and the demo's own AF still has its entry.
import sys, yaml
nef = yaml.safe_load(open(sys.argv[1]))['nef']
afs = [e['af'] for e in nef['af_policy']]
names = afs if sys.argv[2] == 'af_policy' else nef.get(sys.argv[2], [])
sys.exit(not (sys.argv[3] in names and '6b1d7e3c-0000-4000-8000-00000000480a' in afs))
PY
python3 -c 'import sys, yaml
print([d for d in yaml.safe_load_all(open(sys.argv[1])) if d["kind"] == "ConfigMap"][0]["data"]["nef.yaml"])' \
  "${here}/nef.yaml" >"${work}/nef-overlay.yaml"
location() {   # -> the gate rows; nefd's config is the overlay's own
  # shellcheck disable=SC2030,SC2034  # d445a_location reads them
  ( S="${work}/location"; mkdir -p "${S}"; cp "${work}/nef-overlay.yaml" "${S}/nef-on.yaml"; : >"${S}/nef.log"
    # shellcheck source=/dev/null
    . "${here}/scenario.sh"; set +e
    K=(kc) AF2=probe-af
    sleep() { :; }
    gate() { echo "$1 $2"; }
    status() { awk 'NR==1{print $2}' <<<"$1" | tr -d '\r'; }
    access() { cat; }
    token() { echo "token-$4"; }
    nef_with() { cp "$1" "${S}/nef-now.yaml"; }
    kc() {
      local text name code=500 more="" id=s1
      case "$*" in
        *podIP*) echo 10.1.1.1 ;;
        logs*) cat "${S}/nef.log" ;;
        *"-c sink"*"sleep 30"*) [[ "${WRONG}" != leak ]] || echo '{"monitoringEventReports":[]}' ;;
        *"-c sink"*"sleep 20"*) [[ "${WRONG}" =~ ^(silent|lost)$ ]] || echo '{"monitoringEventReports":[{"locationInfo":{"cellId":"1"}}]}' ;;
        *"-c sink"*)
          name="$(cat "${S}/n" 2>/dev/null)"; echo $((${name:-0} + 1)) >"${S}/n"
          case "${name:-0}" in
            0) text='"cellId":"1","trackingAreaId":"2"'; [[ "${WRONG}" != cell ]] || text+=',"nrLocation":{}' ;;
            1) text='"userLocation":{"nrLocation":{}}'; [[ "${WRONG}" != ennb1 ]] || text='"cellId":"1"' ;;
            *) text='"trackingAreaId":"2"'; [[ "${WRONG}" != ta ]] || text+=',"cellId":"1"' ;;
          esac
          [[ "${WRONG}" == silent ]] || printf 'PRI * HTTP/2.0\001{"monitoringEventReports":[{"locationInfo":{%s}}]}' "${text}" ;;
        *curl*)
          text="$(cat)"
          if python3 -c 'import sys, yaml
sys.exit(not yaml.safe_load(open(sys.argv[1]))["nef"].get("sbi", {}).get("oauth2", {}).get("require"))' "${S}/nef-now.yaml"; then
            case "$* ${text}" in   # nefd requires OAuth2
              *token-nnef-eventexposure*) code=200
                [[ "$*" != */subscriptions/none* ]] || code=404
                [[ "$*" != */d445a-fl-af/* || "${WRONG}" == foreign ]] || code=403
                [[ "${WRONG}" != refused ]] || code=403 ;;
              *Bearer*) code=403; [[ "${WRONG}" != anyscope ]] || code=200 ;;
              *) code=401; [[ "${WRONG}" != open ]] || code=200 ;;
            esac
          else case "$* ${text}" in
            *"-X GET"*/subscriptions/s1*Bearer*) code=200 more='{"accuracy":"CGI_ECGI"}'; [[ "${WRONG}" != unread ]] || code=405 ;;
            *"-X GET"*/subscriptions/s1*) code=404; [[ "${WRONG}" != anyread ]] || code=200 ;;
            *"-X GET"*Bearer*) code=200 more='[{"self":"/subscriptions/s1"}]'; [[ "${WRONG}" != unlisted ]] || more='[]' ;;
            *"-X GET"*) code=200 more='[]'; [[ "${WRONG}" != anylist ]] || more='[{"self":"/subscriptions/s1"}]' ;;
            *"-X DELETE"*/s-once*) code=404; [[ "${WRONG}" != once ]] || code=204 ;;
            *"-X DELETE"*Bearer*) code=204 ;;
            *"-X DELETE"*) code=404; [[ "${WRONG}" != delete ]] || code=204 ;;
            *garbage*) code=401; [[ "${WRONG}" != verify ]] || code=201 ;;
            *token-nnef-ueid*) code=403; [[ "${WRONG}" != scope ]] || code=201 ;;
            *ROAMING_STATUS*) code=500 more='{"cause":"EVENT_UNSUPPORTED"}'; [[ "${WRONG}" != unserved ]] || code=400 ;;
            *'supportedFeatures\":\"1\"'*) code=400 more='{"cause":"EVENT_FEATURE_MISMATCH"}'; [[ "${WRONG}" != mismatch ]] || code=201 ;;
            *token-nnef-eventexposure*) name=""
              if ! python3 "${work}/nef-has.py" "${S}/nef-now.yaml" af_policy "${AF2}"; then name=AF
              elif [[ "$*" != */d445a-gates/* ]]; then name=scsAsId
              elif [[ "${text}" == *LOSS_OF_CONNECTIVITY* ]]; then name=event
              elif [[ "${text}" != *@fl.nextg* || "${text}" == *supi* ]]; then name=subscriber; fi
              if [[ -n "${name}" && "${WRONG}" != "${name}" ]]; then
                code=403; [[ "${WRONG}" == unnamed ]] || echo "create refused: ${name} not covered by nef.af_policy" >>"${S}/nef.log"
              else code=201 more="$(sed -nE 's/^data = "(.*)"$/\1/p' <<<"${text}" | sed 's/\\"/"/g')"
              python3 "${work}/nef-has.py" "${S}/nef-now.yaml" cell_location_afs "${AF2}" || more="${more//CGI_ECGI/TA_RA}"
              [[ "${WRONG}" == features ]] || more="${more/C0000804/40000004}"
              [[ "${WRONG}" != accuracy ]] || more="${more//CGI_ECGI/TA_RA}"
              [[ "${more}" != *'"maximumNumberOfReports":1}'* ]] || id=s-once
              [[ "${more}" == *'"maximumNumberOfReports"'* || "${WRONG}" == endless ]] || code=400; fi ;;
          esac; fi
          printf 'HTTP/2 %s \r\nlocation: http://nef:7777/3gpp-monitoring-event/v1/x/subscriptions/%s\r\n\r\n%s' "${code}" "${id}" "${more}" ;;
      esac
    }
    rm -f "${S}/n"; cp "${S}/nef-on.yaml" "${S}/nef-now.yaml"
    d445a_location "${S}"; cmp "${S}/nef-now.yaml" "${S}/nef-on.yaml" || gate FAIL "the config is not put back" )
}
WRONG=none; location >"${work}/rows"
[[ "$(grep -c '^PASS' "${work}/rows")" == 22 && "$(wc -l <"${work}/rows" | tr -d ' ')" == 22 ]] \
  && ok "the monitoring checks pass on right answers" || not_ok "the monitoring checks: $(cat "${work}/rows")"
for WRONG in verify:1 scope:1 cell:1 ennb1:1 ta:2 delete:1 accuracy:1 silent:5 lost:1 once:1 endless:1 \
    unread:1 anyread:1 unlisted:1 anylist:1 features:1 unserved:1 mismatch:1 \
    AF:1 scsAsId:1 event:1 subscriber:2 unnamed:5 leak:1 \
    open:3 anyscope:3 refused:3 foreign:1; do
  fails="${WRONG#*:}" WRONG="${WRONG%:*}"; location >"${work}/rows"
  [[ "$(grep -c '^FAIL' "${work}/rows")" == "${fails}" && "$(wc -l <"${work}/rows" | tr -d ' ')" == 22 ]] \
    && ok "a wrong answer (${WRONG}) fails its row" || not_ok "${WRONG}: $(cat "${work}/rows")"
done
# d445a_qos with nefd's answers from here; WRONG names one that is not right.
qos_rows() {
  # shellcheck disable=SC2030,SC2034  # d445a_qos reads them
  ( S="${work}/qos-rows"; rm -rf "${S}"; mkdir -p "${S}"; cp "${work}/nef-overlay.yaml" "${S}/nef-on.yaml"
    # shellcheck source=/dev/null
    . "${here}/scenario.sh"; set +e
    K=(kc) AF2=probe-af ip1=10.45.0.2
    sleep() { :; }
    gate() { echo "$1 $2"; }
    status() { awk 'NR==1{print $2}' <<<"$1" | tr -d '\r'; }
    access() { cat; }
    token() { echo "token-$4"; }
    nef_with() { cp "$1" "${S}/nef-now.yaml"; }
    kc() {
      local text code=500 more=""
      case "$*" in
        *podIP*) echo 10.1.1.1 ;;
        *"-c sink"*) [[ "${WRONG}" == silent ]] || printf 'PRI\001{"eventReports":[{"event":"SUCCESSFUL_RESOURCES_ALLOCATION"}]}' ;;
        *curl*)
          text="$(cat)"
          case "$* ${text}" in
            *"-X POST"*fl-gold*) code=403; [[ "${WRONG}" != anyref ]] || code=201 ;;
            *"-X POST"*Bearer*) code=201; [[ "${WRONG}" != refused ]] || code=500 ;;
            *"-X POST"*) code=403; [[ "${WRONG}" != anyone ]] || code=201 ;;
            *"-X PATCH"*/subscriptions/q1*) code=200 more='{"qosReference":"fl-other"}'; [[ "${WRONG}" != same ]] || more='{"qosReference":"fl-model"}' ;;
            *"-X DELETE"*/subscriptions/q1*) code=204; [[ "${WRONG}" != kept ]] || code=503 ;;
            *"-X GET"*) code=404; [[ "${WRONG}" != there ]] || code=200 ;;
          esac
          printf 'HTTP/2 %s \r\nlocation: /3gpp-as-session-with-qos/v1/d445a-gates/subscriptions/q1\r\n\r\n%s' "${code}" "${more}" ;;
      esac
    }
    d445a_qos "${S}"; cmp "${S}/nef-now.yaml" "${S}/nef-on.yaml" || gate FAIL "the config is not put back" )
}
for WRONG in none:0 anyref:1 anyone:1 refused:1 silent:1 same:1 kept:1 there:1; do
  fails="${WRONG#*:}" WRONG="${WRONG%:*}"; qos_rows >"${work}/rows"
  [[ "$(grep -c '^FAIL' "${work}/rows")" == "${fails}" && "$(wc -l <"${work}/rows" | tr -d ' ')" == 4 ]] \
    && ok "the QoS checks, wrong answer: ${WRONG}" || not_ok "QoS checks, ${WRONG}: $(cat "${work}/rows")"
done
# d445a_nrf with the NRF's answers from here; WRONG names one that is not right.
nrf_rows() {
  # shellcheck disable=SC2030,SC2034  # d445a_nrf reads them
  ( S="${work}/nrf-rows"; rm -rf "${S}"; mkdir -p "${S}"
    # shellcheck source=/dev/null
    . "${here}/scenario.sh"; set +e
    K=(kc) AF2=probe-af nrf=https://nrf:7777
    sleep() { :; }
    d445a_now_epoch() { echo 1000.5; }
    gate() { echo "$1 $(tr '\n' ' ' <<<"$2")"; }
    access() { python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("access_token",""))' 2>/dev/null; }
    token() {   # the header and the claims are {"alg":"ES256","kid":"k"} and {"iss":"nrf"}
      case "${WRONG}:${5:-300}:${6:-/oauth2/token}" in
        new-uri:300:/oauth2/token|old-uri:300:/nnrf*) return ;;
        no-exp:none:*|long:660:*) ;;
        short:600:*|*:none:*|*:660:*) echo '{"error":"invalid_client"}'; return ;;
      esac
      echo '{"access_token":"eyJhbGciOiJFUzI1NiIsImtpZCI6ImsifQ.eyJpc3MiOiJucmYifQ.c2ln"}'
    }
    kc() {
      local text code=500 out=""
      text="$(cat)"
      case "$*" in
        *"-X POST"*/oauth2/retrieve-key) code=200 out='{"rawPubKey":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEabc"}'
          [[ "${text}" == '{"issuer": "nrf", "headerParameters": {"alg": "ES256", "kid": "k"}}' ]] || code=400
          [[ "${WRONG}" != key ]] || out='{"rawPubKey":"abc"}' ;;
        *"-X PATCH"*/nf-instances/probe-af)
          case "$(python3 -c 'import json,sys; p = json.load(sys.stdin); print(len(p), p[-1]["op"])' <<<"${text}")" in
            "257 replace") code=400; [[ "${WRONG}" != many ]] || code=200 ;;
            "21 copy") code=413; [[ "${WRONG}" != grows ]] || code=200 ;;
            "1 replace") code=200; [[ "${WRONG}" != gone ]] || code=000 ;;
          esac ;;
        *"-X GET"*/nf-instances/probe-af) code=200 out='{"nfStatus":"REGISTERED"}'
          [[ "${WRONG}" != changed ]] || out='{"nfStatus":"SUSPENDED"}' ;;
        *"-X POST"*/subscriptions) echo x >>"${S}/n"; code=201
          [[ "${text}" == *'"1970-01-01T00:16:50Z"'* ]] || code=400
          out="{\"subscriptionId\":\"s$(wc -l <"${S}/n" | tr -d ' ')\"}" ;;
        *"-X PATCH"*/subscriptions/s1) [[ "${text}" == *T00:17:40Z* ]] && code=200 ;;
        *"-X PATCH"*/subscriptions/s2) [[ "${text}" == *T00:17:00Z* ]] && code=200 ;;
        *"-X DELETE"*/subscriptions/s1) code=204; [[ "${WRONG}" != ended ]] || code=404 ;;
        *"-X DELETE"*/subscriptions/s2) code=404; [[ "${WRONG}" != kept ]] || code=204 ;;
      esac
      printf '%s\n%s' "${out}" "${code}"
    }
    d445a_nrf )
}
WRONG=none; nrf_rows >"${work}/rows"
[[ "$(grep -c '^PASS' "${work}/rows")" == 5 && "$(wc -l <"${work}/rows" | tr -d ' ')" == 5 ]] \
  && ok "the checks of the NRF pass on right answers" || not_ok "the checks of the NRF: $(cat "${work}/rows")"
for WRONG in new-uri:2 old-uri:1 key:1 no-exp:1 long:1 short:1 many:1 grows:1 gone:1 changed:1 ended:1 kept:1; do
  fails="${WRONG#*:}" WRONG="${WRONG%:*}"; nrf_rows >"${work}/rows"
  [[ "$(grep -c '^FAIL' "${work}/rows")" == "${fails}" && "$(wc -l <"${work}/rows" | tr -d ' ')" == 5 ]] \
    && ok "a wrong answer of the NRF (${WRONG}) fails its row" || not_ok "${WRONG}: $(cat "${work}/rows")"
done

# d445a_nrf_status with the NRF's answers and its notifications from here. The sink of the
# stub prints what the last PATCH brought, so it is written after that.
status_rows() {
  # shellcheck disable=SC2030,SC2031,SC2034  # d445a_nrf_status reads them
  ( S="${work}/status-rows"; rm -rf "${S}"; mkdir -p "${S}"
    # shellcheck source=/dev/null
    . "${here}/scenario.sh"; set +e
    K=(kc) AF2=probe-af
    sleep() { :; }
    gate() { echo "$1 $(tr '\n' ' ' <<<"$2")"; }
    code() { tail -1 <<<"$1"; }
    kc() {   # the sink; `command sleep` would end it here in bash 3.2
      local i
      for ((i = 0; i < 100; i++)); do [[ ! -s "${S}/sent" ]] || break; env sleep 0.05; done
      printf 'PRI * HTTP/2.0\0'; cat "${S}/sent"; rm -f "${S}/sent"
    }
    patch() {
      local more="" lists=""
      case "$1" in
        *'"NEF"'*) more=',"conditionEvent":"NF_REMOVED"' ;;
        *allowedNfTypes*add*|*add*allowedNfTypes*) more=',"conditionEvent":"NF_ADDED"' ;;
        *remove*) printf '{}\n200'; return ;;
      esac
      case "${WRONG}" in
        lists) lists=',"allowedNfTypes":["AF"]' ;;
        both) more+=',"profileChanges":[]' ;;
        silent) [[ "$1" == *load* ]] && more=nothing ;;
        no-condition) more="" ;;
      esac
      [[ ! -e "${S}/first" ]] || [[ "${more}" == nothing ]] \
        || printf '{"event":"NF_PROFILE_CHANGED","nfInstanceUri":"https://nrf/nnrf-nfm/v1/nf-instances/probe-af","nfProfile":{"load":7%s}%s}' "${lists}" "${more}" >"${S}/sent"
      : >"${S}/first"
      printf '{}\n200'
    }
    ask() {
      local text code=500 out='{}'
      text="$(cat)"
      case "$1 $2 ${text}" in
        "POST "*'"reqNfType":"PCF"'*) code=403 out='{"cause":"SUBSCRIPTION_NOT_ALLOWED"}'
          [[ "${WRONG}" != hidden ]] || code=201 out='{"subscriptionId":"s0"}' ;;
        "POST "*'"reqNfType":"AF"'*) code=201 out='{"subscriptionId":"s1"}' ;;
        "GET /nnrf-disc/"*requester-nf-type=AF*) code=200 out='{"nfInstances":[{"nfInstanceId":"probe-af"}]}'
          [[ "${WRONG}" != shown ]] || out='{"nfInstances":[{"nfInstanceId":"probe-af","allowedNfTypes":["AF"]}]}' ;;
        "DELETE "*/subscriptions/s1*) code=204; [[ "${WRONG}" != kept ]] || code=404 ;;
      esac
      printf '%s\n%s' "${out}" "${code}"
    }
    d445a_nrf_status "${S}" )
}
WRONG=none; status_rows >"${work}/rows"
[[ "$(grep -c '^PASS' "${work}/rows")" == 5 && "$(wc -l <"${work}/rows" | tr -d ' ')" == 5 ]] \
  && ok "the checks of the NRF's notifications pass on right ones" || not_ok "the NRF's notifications: $(cat "${work}/rows")"
for WRONG in hidden:1 shown:1 lists:3 both:3 silent:1 no-condition:2 kept:1; do
  fails="${WRONG#*:}" WRONG="${WRONG%:*}"; status_rows >"${work}/rows"
  [[ "$(grep -c '^FAIL' "${work}/rows")" == "${fails}" ]] \
    && ok "a wrong notification or answer (${WRONG}) fails its row" || not_ok "${WRONG}: $(cat "${work}/rows")"
done
echo "1..${n} all passed"
