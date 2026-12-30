#!/usr/bin/env bash
# The run of verify-n32, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT
# set. VERIFY_CASE is a case of cases.txt; `tls`, every case but prins and the recovery-*;
# `recovery`, a run of recovery-tls and one of recovery-prins; or `all`, a run of tls, of
# recovery-tls, of prins and of recovery-prins. Each run has new pods.
#
#   1. makes the certificates (pki.sh, on this host, in a directory that is removed at
#      the end), one Secret per pod;
#   2. starts the home SEPP with the home NFs, then the visited SEPP, whose N32-c
#      handshake must end in the mode of the case, then the pod n32-peer. In the
#      recovery-* cases the visited SEPP starts first, and its first handshake fails; it
#      is not touched again;
#   3. sends the requests of the case from n32-peer. After each one it sends a
#      subscription, which must be accepted, and compares what was seen
#      (seen.py) with cases.txt. What the home NFs got is counted between the two, so a
#      refused request that reached one of them shows. A request that does not give what
#      it must does not stop the others. In the recovery-* cases the home SEPP is
#      replaced by a new pod before the second request;
#   4. checks that no log has a subscriber identifier or a token in it, and that no
#      container restarted.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing
# published. Captures under $OUT/scenario/, of several runs under $OUT/<run>/scenario/; no
# key and no token is among them.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}"
HOME_NET=5gc.mnc070.mcc999.3gppnetwork.org
VISITED_NET=5gc.mnc001.mcc001.3gppnetwork.org
OTHER_NET=5gc.mnc002.mcc002.3gppnetwork.org
PKI=/etc/nextgcore/pki
SUBSCRIPTIONS=/nnrf-nfm/v1/subscriptions
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }

rows() { grep -vE '^(#|$)' "${here}/cases.txt"; }
cases="$(rows | awk '!seen[$2]++ {print $2}' | xargs)"
[[ " all tls recovery ${cases} " == *" ${CASE} "* ]] || die "no case '${CASE}': all tls recovery ${cases}"
# The mode, and what is sent after each request: TO and CERT of cases.txt.
mode=TLS after=(home visited)
[[ "${CASE}" != *prins ]] || mode=PRINS after=(sepps nf)
runs() { [[ "${CASE}" == "$1" || "${CASE}" == tls && "$1" != prins && "$1" != recovery-* ]]; } # CASE

wait_for() { # SECS CMD...: until CMD succeeds
  local end=$(($(date +%s) + $1)); shift
  until "$@" >/dev/null 2>&1; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}
start() {
  "${K[@]}" scale "deployment/$1" --replicas=1 >/dev/null || die "cannot start $1"
  "${K[@]}" rollout status "deployment/$1" --timeout=180s >/dev/null || die "$1 did not become ready"
}
log_of() { "${K[@]}" logs "deploy/$1" -c "$2"; } # DEPLOYMENT CONTAINER
logged() { log_of "$1" "$2" 2>/dev/null | grep -qF -- "$3"; }

gone() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name in ($1)" -o name || echo unknown)" ]]; } # NAME[,NAME]...
stop() { "${K[@]}" scale "deployment/$1" --replicas=0 >/dev/null || die "cannot stop $1"; }

if [[ "${CASE}" == all || "${CASE}" == recovery ]]; then
  # PRINS mode last: it is set in the Deployments, once.
  list=(recovery-tls recovery-prins) failed="" previous=""
  [[ "${CASE}" == recovery ]] || list=(tls recovery-tls prins recovery-prins)
  for run in "${list[@]}"; do
    if [[ -n "${previous}" ]]; then
      for d in sepp-home sepp-visited n32-peer; do
        stop "${d}"
        "${K[@]}" delete secret "${d}-pki" --ignore-not-found >/dev/null || die "cannot delete Secret ${d}-pki"
      done
      wait_for 120 gone sepp-home,sepp-visited,n32-peer || die "the pods of the run before ${run} did not end"
    fi
    VERIFY_CASE="${run}" VERIFY_PREVIOUS="${previous}" OUT="${OUT}/${run}" "${here}/scenario.sh" || failed+=" ${run}"
    previous="${run}"
  done
  [[ -z "${failed}" ]] || die "of ${list[*]}:${failed}"
  say "PASS: ${list[*]}"
  exit 0
fi
mkdir -p "${S}" || die "cannot write ${S}"

# --- 1. the certificates -----------------------------------------------------------------
P="$(mktemp -d)" || die "no temporary directory"
trap 'rm -rf "${P}"' EXIT
"${here}/pki.sh" "${P}/pki" || die "cannot make the certificates"
for d in sepp-home sepp-visited n32-peer; do
  # create, not apply, which would copy the keys into an annotation.
  "${K[@]}" create secret generic "${d}-pki" --from-file="${P}/pki/${d}" >/dev/null || die "cannot create Secret ${d}-pki"
  # For the teardown in a project that stays.
  "${K[@]}" label secret "${d}-pki" nextg.io/scenario=verify-n32 >/dev/null || die "cannot label Secret ${d}-pki"
done
own="$(cat "${P}/pki/token")" || die "no access token"
rm -rf "${P}/pki"

# --- 2. the SEPPs -------------------------------------------------------------------------
# prins DEPLOYMENT PEER: PRINS, and nothing else, with that peer (--peer-security).
prins() {
  local at='{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value":'
  "${K[@]}" patch "deployment/$1" --type=json -p "[${at} \"--prins\"}, ${at} \"--peer-security\"}, ${at} \"$2=prins\"}]" \
    >/dev/null || die "cannot set $1 to PRINS mode"
}
if [[ "${mode}" == PRINS && "${VERIFY_PREVIOUS:-}" != *prins ]]; then
  prins sepp-home "sepp.${VISITED_NET}"
  prins sepp-visited "sepp.${HOME_NET}"
fi
home() {
  start sepp-home
  wait_for 60 logged sepp-home target '[target] listening' || die "the target NF does not listen"
  wait_for 60 logged sepp-home nrf 'SBI HTTP/2 HTTPS server listening' || die "the home NRF does not listen"
}
# handshakes COUNT: whether the visited SEPP has completed so many.
handshakes() { (($(log_of sepp-visited sepp 2>/dev/null | grep -cF -- "[sepp.${HOME_NET}] N32-c handshake complete: ${mode}") >= $1)); }
if [[ "${CASE}" == recovery-* ]]; then
  start sepp-visited
  wait_for 60 logged sepp-visited sepp "Peer SEPP [sepp.${HOME_NET}] handshake failed" || die "the visited SEPP did not log a failed handshake"
  home
else
  home
  start sepp-visited
fi
# Up to a minute between two handshakes.
wait_for 90 handshakes 1 || {
  log_of sepp-visited sepp >"${S}/sepp-visited.log" 2>&1
  die "the N32-c handshake did not complete in ${mode} mode (scenario/sepp-visited.log)"
}
start n32-peer
say "the SEPPs have a context in ${mode} mode"

# --- 3. the requests ------------------------------------------------------------------------
# send NAME TO CERT PATH [CURL ARGUMENT]...: the answer with its headers, then curl's own
# line, into $S/NAME.txt. The body of the request is stdin.
send() {
  local name="$1" to="$2" cert="$3" path="$4" at sepp ca; shift 4
  case "${to}" in
    sepps) at=sepp-visited:7777 sepp="sepp.${VISITED_NET}" ca=visited ;;
    home) at=sepp-home:7778 sepp="sepp.${HOME_NET}" ca=home ;;
    *) die "cases.txt: ${name} goes to '${to}'" ;;
  esac
  "${K[@]}" exec -i deploy/n32-peer -c peer -- curl -s -i --http2 --max-time 20 \
    --cacert "${PKI}/${ca}-ca.crt" --cert "${PKI}/${cert}.crt" --key "${PKI}/${cert}.key" \
    --connect-to "::${at}" -w '\n[curl] status=%{http_code} exit=%{exitcode}\n' "$@" \
    "https://${sepp}:${at##*:}${path}" >"${S}/${name}.txt" 2>"${S}/${name}.err"
}
JSON=(-H 'Content-Type: application/json' --data-binary @-)
# What shows the home NRF the consumer behind the SEPPs.
TOKEN=(-H "Authorization: Bearer ${own}")
# subscribe NAME TO CERT NF [CURL ARGUMENT]...: a subscription with its own callback URI.
subscribe() {
  local name="$1" to="$2" cert="$3" nf="$4" uri="https://amf.${VISITED_NET}/verify/$1"; shift 4
  # What the visited SEPP adds, if the request does not go through it.
  [[ "${to}" != home ]] || set -- -H "Via: 2.0 SEPP-sepp.${VISITED_NET}" "$@"
  [[ "$*" == *Authorization:* ]] || set -- "${TOKEN[@]}" "$@"
  echo "${uri}" >"${S}/${name}.sent"
  printf '{"nfStatusNotificationUri":%s"%s"}' "${space}" "${uri}" \
    | send "${name}" "${to}" "${cert}" "${SUBSCRIPTIONS}" -H "3gpp-Sbi-Target-apiRoot: https://${nf}" "${JSON[@]}" "$@"
}
# handshake NAME TO CERT SENDER MCC MNC [QUERY]: an N32-c capability exchange.
handshake() {
  printf '{"sender": "%s", "supportedSecCapabilityList": ["TLS"], "plmnIdList": [{"mcc": "%s", "mnc": "%s"}]}' "$4" "$5" "$6" \
    | send "$1" "$2" "$3" "/n32c-handshake/v1/exchange-capability${7:-}" "${JSON[@]}"
}
# first STATUS NAME: of many answers in $S/NAME.txt keep the first with STATUS, else the last.
first() {
  python3 - "$1" "${S}/$2.txt" <<'PY' || die "cannot read the answers to $2"
import re, sys
text = open(sys.argv[2], newline='').read()
answers = re.findall(r'(?s)(.*?\[curl\] status=(\d+) exit=\d+\n)', text)
keep = next((a for a, status in answers if status == sys.argv[1]), answers[-1][0] if answers else text)
open(sys.argv[2], 'w', newline='').write(keep)
PY
}
hash_of() { echo "sha256=$(openssl dgst -sha256 -r "$1" | cut -d' ' -f1)"; }
# A SEPP in PRINS mode writes the JSON of a body anew, without spaces, and a new boundary.
[[ "${mode}" == PRINS ]] && space="" || space=" "
NRF="nrf.${HOME_NET}:7443" UDM="udm.${HOME_NET}:7444"
label="nrf.${HOME_NET}" label="${label//./--}"
# to_scp NAME TO CERT CURL-ARGUMENT...: a request without a target NF.
to_scp() {
  local name="$1" to="$2" cert="$3"; shift 3
  printf '{"verify": "%s"}' "${name}" >"${P}/body"
  hash_of "${P}/body" >"${S}/${name}.sent"
  send "${name}" "${to}" "${cert}" /nudm-uecm/v1/verify "${JSON[@]}" "$@" <"${P}/body"
}
request() { # NAME TO CERT
  local kind="${1#prins-}"
  [[ "${CASE}" != recovery-* ]] || kind=post
  case "${kind}" in
    get)
      send "$@" '/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=SMF&supi=imsi-001010000000001' \
        "${TOKEN[@]}" -H "3gpp-Sbi-Target-apiRoot: https://${NRF}" </dev/null ;;
    register)
      # The NF of the certificate and of the token, at the home NRF.
      local nf=5e990000-0032-4000-8000-000000000006
      printf '{"nfInstanceId": "%s", "nfType": "AMF", "nfStatus": "REGISTERED", "ipv4Addresses": ["192.0.2.1"]}' "${nf}" \
        | send "$@" "/nnrf-nfm/v1/nf-instances/${nf}" -X PUT "${TOKEN[@]}" \
          -H "3gpp-Sbi-Target-apiRoot: https://${NRF}" "${JSON[@]}" ;;
    path)
      # The answer of the NRF has the last segment in it.
      echo path=imsi-001010000000001 >"${S}/$1.sent"
      send "$@" '/nnrf-nfm/v1/nf-instances/imsi-001010000000001?requester-features=1' \
        "${TOKEN[@]}" -H "3gpp-Sbi-Target-apiRoot: https://${NRF}" </dev/null ;;
    post | direct | other-cert | wrong-ca | revoked) subscribe "$@" "${NRF}" ;;
    token-plmn) subscribe "$@" "${NRF}" -H "Authorization: Bearer ${token}" ;;
    telescopic) subscribe "$@" "${label}--p7443.sepp.${VISITED_NET}" ;;
    scp-named) to_scp "$@" -H "3gpp-Sbi-Scp-apiRoot: https://${UDM}" ;;
    scp-plmn) to_scp "$@" -H '3gpp-Sbi-Discovery-target-plmn-list: [{"mcc":"999","mnc":"70"}]' ;;
    origin-plmn) subscribe "$@" "${NRF}" -H '3gpp-Sbi-Originating-Network-Id: 002-02' ;;
    handshake-name) handshake "$@" "sepp.${VISITED_NET}" 002 02 ;;
    handshake-plmn) handshake "$@" "sepp.${OTHER_NET}" 001 01 ;;
    rate)
      handshake "$1" "$2" "$3" "sepp.${OTHER_NET}" 002 02 '?n=[1-300]'
      first 429 "$1" ;;
    tls-offer) handshake "$@" "sepp.${VISITED_NET}" 001 01 ;;
    redirect-*)
      subscribe "$@" "${UDM}"
      printf '{"nfStatusNotificationUri":%s"%s"}' "${space}" "$(cat "${S}/$1.sent")" >"${P}/body"
      hash_of "${P}/body" >"${S}/$1.sent" ;;
    multipart)
      # A JSON part, with an object without attributes, and an N1 part with every byte
      # value, line ends among them.
      python3 -c '
import sys
space = sys.argv[1].encode()
part = b"--n32\r\n%sContent-Type: %s\r\n\r\n%s\r\n"
json = b"{\"empty\":%s{},%s\"n1SmMsg\":%s{\"contentId\":%s\"n1\"}}" % ((space,) * 4)
sys.stdout.buffer.write(part % (b"", b"application/json", json)
                        + part % (b"Content-Id: n1\r\n", b"application/vnd.3gpp.5gnas", bytes(range(256)) * 8) + b"--n32--\r\n")
' "${space}" >"${P}/body" || die "cannot make the multipart body"
      if [[ "${mode}" == TLS ]]; then hash_of "${P}/body"; else
        python3 -c 'import hashlib, sys; print("parts=" + hashlib.sha256(sys.stdin.buffer.read().replace(b"--n32", b"")).hexdigest())' <"${P}/body"
      fi >"${S}/$1.sent"
      send "$@" /nudm-uecm/v1/verify -H "3gpp-Sbi-Target-apiRoot: https://${UDM}" \
        -H 'Content-Type: multipart/related; boundary=n32' --data-binary @- <"${P}/body" ;;
    *) die "cases.txt: no request '$1'" ;;
  esac
}
# An access token with the consumer PLMN 002-02. No NRF issued it: the SEPP compares the
# claim, the signature is for the target NF.
token="$(python3 - <<'PY'
import base64, json
enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
part = lambda o: enc(json.dumps(o).encode())
claims = {'iss': 'verify', 'sub': 'verify', 'aud': 'NRF', 'scope': 'nnrf-nfm', 'exp': 4102444800,
          'consumerPlmnId': {'mcc': '002', 'mnc': '02'}}
print('.'.join([part({'alg': 'ES256', 'typ': 'JWT'}), part(claims), enc(b'not a signature')]))
PY
)" || die "cannot make the access token"

# read_logs: the logs of the home pod into $S. since NAME: what is new in them.
LOGS="sepp nrf target"
read_logs() { local c; for c in ${LOGS}; do log_of sepp-home "${c}" >"${S}/home-${c}.log" 2>/dev/null || return 1; done; }
lines=(0 0 0)
since() {
  local c i=0
  read_logs || return 1
  for c in ${LOGS}; do tail -n +$((lines[i] + 1)) "${S}/home-${c}.log" >"${S}/$1.${c}"; i=$((i + 1)); done
}
mark() {
  local c i=0
  for c in ${LOGS}; do lines[i]=$(wc -l <"${S}/home-${c}.log"); i=$((i + 1)); done
}
# look NAME WHY: what was seen, once the logs have the subscription after the request.
look() { since "$1" && python3 -B "${here}/seen.py" "${S}" "$1" "$2" >"${S}/$1.seen"; }

read_logs || die "cannot read the logs of the home pod"
mark
# The home SEPP loses its contexts: a new pod. The visited SEPP is not touched. It starts
# a handshake at once if the last one was good for a minute.
replace_home() {
  sleep 61
  read_logs || die "cannot read the logs of the home pod"
  cp "${S}/home-sepp.log" "${S}/home-sepp-first.log" || die "cannot keep the log of the home SEPP"
  stop sepp-home
  wait_for 120 gone sepp-home || die "the home pod did not end"
  home
  lines=(0 0 0)
  say "the home SEPP is a new pod"
}
: >"${S}/results.txt"
failed="" total=0
while read -r -u 3 name case to cert want; do
  runs "${case}" || continue
  want="$(tr -s ' ' <<<"${want}")"
  why="$(cut -d' ' -f7- <<<"${want}")"
  case "${name}" in recovery-tls-gone | recovery-prins-again) replace_home ;; esac
  request "${name}" "${to}" "${cert}"
  # In TLS mode that request got the refusal, and the visited SEPP negotiates again.
  [[ "${name}" != recovery-tls-gone ]] || wait_for 60 handshakes 2 || die "no second handshake"
  subscribe "${name}.after" "${after[@]}" "${NRF}"
  wait_for 30 look "${name}" "${why}" && got="$(cat "${S}/${name}.seen")" || got="the home NRF did not log the subscription after it"
  mark
  total=$((total + 1)) verdict=PASS
  [[ "${got}" == "${want}" ]] || { verdict=FAIL; [[ " ${failed} " == *" ${case} "* ]] || failed+=" ${case}"; }
  printf '%s %s/%s: seen %s, expected %s\n' "${verdict}" "${case}" "${name}" "${got}" "${want}" | tee -a "${S}/results.txt"
done 3< <(rows)
((total > 0)) || die "cases.txt has no request"
for c in ${cases}; do
  runs "${c}" || continue
  if [[ " ${failed} " == *" ${c} "* ]]; then say "case ${c}: FAIL"; else say "case ${c}: PASS"; fi
done

# --- 4. the logs -------------------------------------------------------------------------------
log_of sepp-visited sepp >"${S}/sepp-visited.log" 2>/dev/null || die "cannot read the visited SEPP's log"
# Every JWT starts so: base64url of `{"`.
leaks="$(grep -lE 'imsi-|eyJ[A-Za-z0-9_-]{10,}' "${S}"/home-sepp*.log "${S}/sepp-visited.log" | sed 's/.*\///' | xargs)"
[[ -z "${leaks}" ]] || die "a subscriber identifier or a token is in ${leaks}"
# A restarted container has a new log, and the counts above would be of a part of the run.
"${K[@]}" get pods -l 'app.kubernetes.io/name in (sepp-home,sepp-visited,n32-peer)' \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' >"${S}/restarts.txt"
restarts="$(tr ' ' '\n' <"${S}/restarts.txt" | sort | xargs)"
[[ "${restarts}" == "nrf=0 peer=0 sepp=0 sepp=0 target=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every request gave what it must:${failed}"
say "PASS: ${total} requests"
