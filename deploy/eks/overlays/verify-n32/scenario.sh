#!/usr/bin/env bash
# The run of verify-n32, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT
# set. VERIFY_CASE is a case of cases.txt, or `all`.
#
#   1. makes the certificates (pki.sh, on this host, in a directory that is removed at
#      the end), one Secret per pod;
#   2. starts the home SEPP with the home NFs, then the visited SEPP, whose N32-c
#      handshake must end in TLS mode, then the pod n32-peer;
#   3. sends the requests of the case from n32-peer. After each one it sends the visited
#      SEPP's own subscription, which must be accepted, and compares what was seen
#      (seen.py) with cases.txt. What the home NFs got is counted between the two, so a
#      refused request that reached one of them shows. A request that does not give what
#      it must does not stop the others;
#   4. checks that no log has a subscriber identifier or a token in it, and that no
#      container restarted.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing
# published. Captures under $OUT/scenario/; no key and no token is among them.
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
[[ "${CASE}" == all || " ${cases} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${cases}"
mkdir -p "${S}" || die "cannot write ${S}"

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

# --- 1. the certificates -----------------------------------------------------------------
P="$(mktemp -d)" || die "no temporary directory"
trap 'rm -rf "${P}"' EXIT
"${here}/pki.sh" "${P}/pki" || die "cannot make the certificates"
for d in sepp-home sepp-visited n32-peer; do
  # create, not apply, which would copy the keys into an annotation.
  "${K[@]}" create secret generic "${d}-pki" --from-file="${P}/pki/${d}" >/dev/null || die "cannot create Secret ${d}-pki"
done
rm -rf "${P}/pki"

# --- 2. the SEPPs -------------------------------------------------------------------------
start sepp-home
wait_for 60 logged sepp-home target '[target] listening' || die "the target NF does not listen"
# After the home SEPP: seppd dials a --peer-sepp once, at its start.
start sepp-visited
wait_for 60 logged sepp-visited sepp "[sepp.${HOME_NET}] N32-c handshake complete: TLS" || {
  log_of sepp-visited sepp >"${S}/sepp-visited.log" 2>&1
  die "the N32-c handshake did not complete in TLS mode (scenario/sepp-visited.log)"
}
start n32-peer
say "the SEPPs have a context in TLS mode"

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
# subscribe NAME TO CERT NF [CURL ARGUMENT]...: a subscription with its own callback URI.
subscribe() {
  local name="$1" to="$2" cert="$3" nf="$4" uri="https://amf.${VISITED_NET}/verify/$1"; shift 4
  # What the visited SEPP adds, if the request does not go through it.
  [[ "${to}" != home ]] || set -- -H "Via: 2.0 SEPP-sepp.${VISITED_NET}" "$@"
  echo "${uri}" >"${S}/${name}.sent"
  printf '{"nfStatusNotificationUri": "%s"}' "${uri}" \
    | send "${name}" "${to}" "${cert}" "${SUBSCRIPTIONS}" -H "3gpp-Sbi-Target-apiRoot: https://${nf}" "${JSON[@]}" "$@"
}
# handshake NAME TO CERT SENDER MCC MNC: an N32-c capability exchange.
handshake() {
  printf '{"sender": "%s", "supportedSecCapabilityList": ["TLS"], "plmnIdList": [{"mcc": "%s", "mnc": "%s"}]}' "$4" "$5" "$6" \
    | send "$1" "$2" "$3" /n32c-handshake/v1/exchange-capability "${JSON[@]}"
}
hash_of() { echo "sha256=$(openssl dgst -sha256 -r "$1" | cut -d' ' -f1)"; }
NRF="nrf.${HOME_NET}:7443" UDM="udm.${HOME_NET}:7444"
request() { # NAME TO CERT
  case "$1" in
    get)
      send "$@" '/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=SMF&supi=imsi-001010000000001' \
        -H "3gpp-Sbi-Target-apiRoot: https://${NRF}" </dev/null ;;
    post | direct | other-cert | wrong-ca) subscribe "$@" "${NRF}" ;;
    token-plmn) subscribe "$@" "${NRF}" -H "Authorization: Bearer ${token}" ;;
    origin-plmn) subscribe "$@" "${NRF}" -H '3gpp-Sbi-Originating-Network-Id: 002-02' ;;
    handshake-name) handshake "$@" "sepp.${VISITED_NET}" 002 02 ;;
    handshake-plmn) handshake "$@" "sepp.${OTHER_NET}" 001 01 ;;
    redirect-*)
      subscribe "$@" "${UDM}"
      printf '{"nfStatusNotificationUri": "%s"}' "$(cat "${S}/$1.sent")" >"${P}/body"
      hash_of "${P}/body" >"${S}/$1.sent" ;;
    multipart)
      # A JSON part and an N1 part with every byte value, line ends among them.
      python3 -c '
import sys
part = b"--n32\r\nContent-Type: %s\r\n%s\r\n%s\r\n"
sys.stdout.buffer.write(part % (b"application/json", b"", b"{\"n1SmMsg\": {\"contentId\": \"n1\"}}")
                        + part % (b"application/vnd.3gpp.5gnas", b"Content-Id: n1\r\n", bytes(range(256)) * 8) + b"--n32--\r\n")
' >"${P}/body" || die "cannot make the multipart body"
      hash_of "${P}/body" >"${S}/$1.sent"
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
: >"${S}/results.txt"
failed="" total=0
while read -r -u 3 name case to cert want; do
  [[ "${CASE}" == all || "${CASE}" == "${case}" ]] || continue
  want="$(tr -s ' ' <<<"${want}")"
  why="$(cut -d' ' -f7- <<<"${want}")"
  request "${name}" "${to}" "${cert}"
  subscribe "${name}.after" home visited "${NRF}"
  wait_for 30 look "${name}" "${why}" && got="$(cat "${S}/${name}.seen")" || got="the home NRF did not log the subscription after it"
  mark
  total=$((total + 1)) verdict=PASS
  [[ "${got}" == "${want}" ]] || { verdict=FAIL; [[ " ${failed} " == *" ${case} "* ]] || failed+=" ${case}"; }
  printf '%s %s/%s: seen %s, expected %s\n' "${verdict}" "${case}" "${name}" "${got}" "${want}" | tee -a "${S}/results.txt"
done 3< <(rows)
((total > 0)) || die "cases.txt has no request"
for c in ${cases}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  if [[ " ${failed} " == *" ${c} "* ]]; then say "case ${c}: FAIL"; else say "case ${c}: PASS"; fi
done

# --- 4. the logs -------------------------------------------------------------------------------
log_of sepp-visited sepp >"${S}/sepp-visited.log" 2>/dev/null || die "cannot read the visited SEPP's log"
# Every JWT starts so: base64url of `{"`.
leaks="$(grep -lE 'imsi-|eyJ[A-Za-z0-9_-]{10,}' "${S}/home-sepp.log" "${S}/sepp-visited.log" | sed 's/.*\///' | xargs)"
[[ -z "${leaks}" ]] || die "a subscriber identifier or a token is in ${leaks}"
# A restarted container has a new log, and the counts above would be of a part of the run.
"${K[@]}" get pods -l 'app.kubernetes.io/name in (sepp-home,sepp-visited,n32-peer)' \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' >"${S}/restarts.txt"
restarts="$(tr ' ' '\n' <"${S}/restarts.txt" | sort | xargs)"
[[ "${restarts}" == "nrf=0 peer=0 sepp=0 sepp=0 target=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every request gave what it must:${failed}"
say "PASS: ${total} requests"
