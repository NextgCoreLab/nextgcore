#!/usr/bin/env bash
# The requests of the case `store`, in the pod of nrf-verify: a second NRF process of the same
# image, on the pod's loopback with a state file, a key file and an instance ID of its own. It is
# started three times. It takes changes of a profile only from an NF with a certificate, so the
# script makes a CA and two certificates, which are gone with the directory at the end.
#
# It prints what it has seen as `key=value`, one a line, and judges nothing: scenario.sh does.
set -uo pipefail
umask 077
NRF="${VERIFY_NRF:-/usr/local/bin/nf-binary}" LISTENER="${VERIFY_LISTENER:-/verify/listener.pl}"
SBI="${VERIFY_SBI_PORT:-7778}" CALLBACK="${VERIFY_CALLBACK_PORT:-7779}" METRICS="${VERIFY_METRICS_PORT:-9099}"
NRF_ID=6b1d7e3c-0000-4000-8000-0000000270f2
AUSF=6b1d7e3c-0000-4000-8000-0000000270a1 UDM=6b1d7e3c-0000-4000-8000-0000000270a2
P="$(mktemp -d)" && cd "${P}" || exit 1
nrf="" listener=""
trap 'kill ${nrf} ${listener} 2>/dev/null; wait 2>/dev/null; rm -rf "${P:?}"' EXIT

cert() { # NAME SUBJECT-ALT-NAME TYPE: an identity in the form of TS 33.310 §6.1.3c.3 and RFC 9310
  openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"
  printf '%s\n' '[req]' 'distinguished_name=dn' 'prompt=no' '[dn]' "CN=$1" >req.cnf
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth,clientAuth' "subjectAltName=$2" \
    '1.3.6.1.5.5.7.1.34=ASN1:SEQUENCE:types' '[types]' "type=IA5STRING:$3" >ext.cnf
  openssl req -new -sha256 -key "$1.key" -out req.csr -config req.cnf \
    && openssl x509 -req -sha256 -days 2 -in req.csr -CA ca.crt -CAkey ca.key -set_serial "0x$((RANDOM + 1))" \
      -extfile ext.cnf -out "$1.crt" 2>/dev/null
}
pki() {
  printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=v3' 'prompt=no' '[dn]' 'CN=verify-nrf' \
    '[v3]' 'basicConstraints=critical,CA:TRUE' 'keyUsage=critical,keyCertSign' >ca.cnf
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key \
    && openssl req -new -x509 -sha256 -days 2 -key ca.key -out ca.crt -config ca.cnf \
    && cert nrf DNS:localhost NRF && cert ausf "URI:urn:uuid:${AUSF}" AUSF && cert udm "URI:urn:uuid:${UDM}" UDM
}
# ask NAME NF METHOD PATH [CURL ARGS]: the body into NAME.json, the headers into NAME.head; the
# status printed. With the token of that NF once it has one: a token is taken from its owner only.
ask() {
  local name="$1" nf="$2" method="$3" path="$4" token; shift 4
  token="$(cat "${nf}.token" 2>/dev/null)"
  curl -s --http2 --max-time 10 --cacert ca.crt --cert "${nf}.crt" --key "${nf}.key" -X "${method}" -D "${name}.head" \
    -o "${name}.json" -w '%{http_code}' ${token:+-H "Authorization: Bearer ${token}"} "$@" "https://localhost:${SBI}${path}"
}
first() { tr -d '\n' <"$2" | sed -nE 's/.*"'"$1"'": *"([^"]*)".*/\1/p'; } # MEMBER FILE
etag() { tr -d '\r' <"$1.head" | sed -nE 's/^[Ee][Tt][Aa][Gg]: *//p'; }
start() {
  "${NRF}" -c "${P}/nrf.yaml" --sbi-addr 127.0.0.1 --sbi-port "${SBI}" --state-file "${P}/state.json" \
    --signing-key-file "${P}/token.key" --nf-instance-id "${NRF_ID}" >>nrf.log 2>&1 &
  nrf=$!
  for _ in $(seq 50); do
    curl -s -o /dev/null --max-time 2 --cacert ca.crt --cert udm.crt --key udm.key "https://localhost:${SBI}/" && return
    sleep 0.2
  done
  echo "error=the NRF does not start"; tail -5 nrf.log >&2; exit 1
}
stop() { kill "-$1" "${nrf}"; wait "${nrf}" 2>/dev/null; } # SIGNAL
patch() { # NAME JSON-PATCH [CURL ARGS]: of the AUSF's profile, by the AUSF
  local name="$1" patch="$2"; shift 2
  ask "${name}" ausf PATCH "/nnrf-nfm/v1/nf-instances/${AUSF}" -H 'Content-Type: application/json-patch+json' "$@" -d "${patch}"
}
beat() { patch "$1" '[{"op":"replace","path":"/nfStatus","value":"REGISTERED"},{"op":"add","path":"/load","value":'"$2"'}]'; }
subscribe() { # NAME: two of them have one callback URI and differ in nothing
  ask "$1" udm POST /nnrf-nfm/v1/subscriptions -H 'Content-Type: application/json' -d '{"reqNfType":"UDM",
    "nfStatusNotificationUri":"http://127.0.0.1:'"${CALLBACK}"'/nrf","reqNfInstanceId":"'"${UDM}"'",
    "subscrCond":{"nfType":"AUSF"},"reqNotifEvents":["NF_PROFILE_CHANGED"]}'
}
told() { # CAPACITY: whether each subscription, by its own ID, was told once of the profile with that
  local got="" want # value. Heartbeats are told too, where they change the load
  want="$(printf '%s\n' "${one}" "${two}" | sort | xargs)"
  for _ in $(seq 50); do
    got="$(sed -nE 's/.*"capacity": *'"$1"'[,}].*"subscriptionContext":.*"subscriptionId": *"([^"]*)".*/\1/p' listener.log | sort | xargs)"
    [[ "${got}" != *" "* ]] || break
    sleep 0.2
  done
  [[ -n "${one}" && "${one}" != "${two}" && "${got}" == "${want}" ]] && echo each || echo "${got:-none}"
}
stamp() { perl -e 'my @s = stat $ARGV[0]; print "$s[1] $s[9]"' state.json; } # inode, as each write makes a new file, and time
claim() { cut -d. -f2 udm.token | tr '_-' '/+' | awk '{while (length($0) % 4) $0 = $0 "="; print}' | openssl base64 -d -A | sed -nE 's/.*"'"$1"'": *"([^"]*)".*/\1/p'; }
discover() { ask "$1" udm GET '/nnrf-disc/v1/nf-instances?target-nf-type=AUSF&requester-nf-type=UDM' "${@:2}"; }

export NRF_METRICS_PORT="${METRICS}" NEXTGCORE_SBI_PROFILE=dev RUST_LOG=info
unset NEXTGCORE_NRF_INSTANCE_ID NRF_SBI_OAUTH2_ALLOW_UNAUTHENTICATED
pki || { echo "error=no certificates"; exit 1; }
cat >nrf.yaml <<YAML
nrf:
  serving:
    - plmn_id: {mcc: "999", mnc: "70"}
  sbi:
    server:
      - address: 127.0.0.1
        port: ${SBI}
        tls: {enabled: true, cert: ${P}/nrf.crt, key: ${P}/nrf.key, ca: ${P}/ca.crt, client_auth: optional}
    oauth2: {require_server: true}
YAML
perl "${LISTENER}" "${CALLBACK}" >>listener.log 2>&1 &
listener=$!
start

profile() { printf '{"nfInstanceId":"%s","nfType":"%s","nfStatus":"REGISTERED","ipv4Addresses":["192.0.2.1"],"heartBeatTimer":60%s}' "$@"; }
echo "without_token=$(discover bare)"
token() { # NF ID TYPE
  ask token "$1" POST /oauth2/token -H 'Content-Type: application/x-www-form-urlencoded' \
    -d "grant_type=client_credentials&nfInstanceId=$2&nfType=$3&targetNfType=NRF&scope=nnrf-disc%20nnrf-nfm" >/dev/null
  first access_token token.json >"$1.token"
}
token ausf "${AUSF}" AUSF; token udm "${UDM}" UDM
echo "registered=$(ask ausf ausf PUT "/nnrf-nfm/v1/nf-instances/${AUSF}" -H 'Content-Type: application/json' -d "$(profile "${AUSF}" AUSF ',"capacity":10')"),$(
  ask udm udm PUT "/nnrf-nfm/v1/nf-instances/${UDM}" -H 'Content-Type: application/json' -d "$(profile "${UDM}" UDM '')")"
old="$(etag ausf)"
echo "discovery=$(discover disc)"
echo "subscribed=$(subscribe one),$(subscribe two)"
one="$(first subscriptionId one.json)" two="$(first subscriptionId two.json)"

raise() { patch "$1" '[{"op":"replace","path":"/capacity","value":'"$2"'}]' "${@:3}"; }
echo "same_tag=$(raise same 20 -H "If-Match: ${old}")"
new="$(etag same)"
echo "old_tag=$(raise stale 30 -H "If-Match: ${old}")"
echo "tag_changed=$([[ -n "${old}" && -n "${new}" && "${old}" != "${new}" ]] && echo yes || echo no)"
echo "absent=$(patch absent '[{"op":"replace","path":"/priority","value":1}]')"
echo "notified=$(told 20)"

before="$(stamp)"
beats=""
for load in 1 2 3; do sleep 1; beats+="${beats:+,}$(beat beat "${load}")"; done
sleep 1
echo "heartbeats=${beats} tag=$([[ -z "$(etag beat)" ]] && echo no || echo yes) written=$([[ "$(stamp)" == "${before}" ]] && echo no || echo yes)"

# after NAME CAPACITY: what a started NRF still has.
after() {
  local capacity
  discover "$1" >"$1.status"
  capacity="$(tr -d '\n' <"$1.json" | sed -nE 's/.*"capacity": *([0-9]+).*/\1/p')"
  echo "$1_token=$(cat "$1.status") capacity=${capacity:-none} heartbeat=$(beat "$1-beat" 5) change=$(raise "$1-change" "$2")"
  echo "$1_notified=$(told "$2")"
}
stop TERM; start; after restarted 40
# Without a word: what an answer has confirmed is in the file.
stop KILL; start; after killed 50
issuer="$(claim iss)"
echo "issuer=$([[ "${issuer}" == "${NRF_ID}" ]] && echo own || echo "${issuer:-none}") runs_as=$(grep -c "NRF NF Instance ID: ${NRF_ID}" nrf.log)"
