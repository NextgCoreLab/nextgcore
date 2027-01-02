#!/usr/bin/env bash
# The requests of the cases `errors`, `retry`, `hops`, `overload`, `dead` and `requester`, in the
# pod of scp-relay, which has the programs of an SCP and an NRF and runs neither. This script starts them
# on the pod's loopback, with producers that answer what a case needs (upstream.pl):
#
#   7810  an NRF with relay.json       7831  a producer        7833  an NRF that refuses
#   7811  the SCP of most cases        7832  one that is busy  7834  an NRF that fails
#   7812  an SCP behind it                                     7835  an NRF that is in no list
#                                                              7836  a producer that is gone
#   7820  an NRF with TLS, also the producer `secure`          7821  an SCP under `production`
#
# But for 7820 and 7821 they speak plaintext, as upstream.pl has no TLS and nothing outside the pod
# can reach them. The SCP and the NRF of a deployment use TLS.
#
# With an argument, one of the cases, it runs that alone. It prints what it has seen as
# `<case> key=value ...`, one a line, and judges nothing: scenario.sh does.
set -uo pipefail
umask 077
only="${1:-all}"
SCP="${VERIFY_SCP:-/programs/scp}" NRF="${VERIFY_NRF:-/usr/local/bin/nf-binary}" FILES="${VERIFY_FILES:-/verify}"
ID=6b1d7e3c-0000-4000-8000-0000002931 # and two digits: 0x a producer, ax a consumer or an SCP
P="$(mktemp -d)" && cd "${P}" || exit 1
pids=""
trap 'kill ${pids} 2>/dev/null; wait 2>/dev/null; rm -rf "${P:?}"' EXIT
wanted() { [[ "${only}" == all || "${only}" == "$1" ]]; }

run() { # NAME PORT COMMAND...: in the background, until PORT is open
  local name="$1" port="$2"; shift 2
  "$@" >"${name}.log" 2>&1 &
  pids+=" $!"
  for _ in $(seq 75); do
    # shellcheck disable=SC2188
    (: </dev/tcp/127.0.0.1/"${port}") 2>/dev/null && return
    sleep 0.2
  done
  echo "error=${name} does not start"; tail -5 "${name}.log" >&2; exit 1
}
# ask NAME PORT TYPE [CURL ARGS]: a request for nudm-sdm, for which the SCP finds the producer for
# a consumer of this NF type; `path` is another one to ask for. The headers go to NAME.head, the body to NAME.json.
ask() {
  local name="$1" port="$2" type="$3" to="http://127.0.0.1:$2" service; shift 3
  [[ "${port}" != 7821 ]] || to=https://localhost:7821
  service="${path:-nudm-sdm}" service="${service%%/*}"
  curl -s --http2-prior-knowledge --max-time 15 -D "${name}.head" -o "${name}.json" \
    -H '3gpp-Sbi-Discovery-target-nf-type: UDM' -H "3gpp-Sbi-Discovery-service-names: ${service}" \
    ${type:+-H "3gpp-Sbi-Discovery-requester-nf-type: ${type}"} "$@" "${to}/${path:-nudm-sdm/v2/shared-data}" \
    || echo "HTTP/2 none" >"${name}.head"
}
OWN=(-H 'Authorization: Bearer verify-scp')
header() { tr -d '\r' <"$1.head" | sed -n "s/^$2: *//p"; } # NAME HEADER
answer() { # NAME: status, cause, and whether the SCP says that the answer is its own
  local server cause
  server="$(header "$1" server)" cause="$(sed -nE 's/.*"cause": *"([^"]*)".*/\1/p' "$1.json" 2>/dev/null)"
  printf '%s:%s:%s' "$(sed -nE '1s/^HTTP\/2 ([0-9a-z]+).*/\1/p' "$1.head")" "${cause:--}" "${server:--}"
}
got() { grep -c "^$1 " upstream.log; } # PORT: the requests to it so far

scp_file() { # PORT, and the rest of `scp:` on stdin
  printf '%s\n' 'scp:' "  fqdn: scp-$1" '  plmn_ids: [{ mcc: "001", mnc: "01" }]'
  cat
}
if [[ "${only}" != requester ]]; then
  cp "${FILES}/relay.json" nrf.json
  scp_file 7811 <<'YAML' >scp.yaml
  sbi:
    client:
      nrf:
        - uri: http://127.0.0.1:7810
        - uri: http://127.0.0.1:7833
        - uri: http://127.0.0.1:7834
        - uri: http://127.0.0.1:9
YAML
  scp_file 7812 <<'YAML' >front.yaml
  next_hop_scps:
    - uri: http://127.0.0.1:7811
      delegate_discovery: true
YAML
  export NEXTGCORE_SBI_PROFILE=dev RUST_LOG=info
  run upstream 7835 perl "${FILES}/upstream.pl" 7831:200 7832:503:NF_CONGESTION 7833:403:VERIFY_REFUSED 7834:500:VERIFY_FAILED 7835:200 7836:dead
  NRF_METRICS_PORT=9110 run nrf 7810 "${NRF}" -c none.yaml --sbi-addr 127.0.0.1 --sbi-port 7810 --state-file "${P}/nrf.json"
  run scp 7811 "${SCP}" -c scp.yaml --sbi-addr 127.0.0.1 --sbi-port 7811
  run front 7812 "${SCP}" -c front.yaml --sbi-addr 127.0.0.1 --sbi-port 7812
fi

named() { printf '3gpp-Sbi-Nrf-Uri: %s: "http://127.0.0.1:%s%s"' "$1" "$2" "$3"; } # SERVICE PORT PATH
if wanted errors; then
  ask none 7811 UDR "${OWN[@]}"
  ask down 7811 AMF "${OWN[@]}" -H "$(named nnrf-disc 9 /nnrf-disc/v1)"
  ask refused 7811 AMF "${OWN[@]}" -H "$(named nnrf-disc 7833 /nnrf-disc/v1)"
  ask failed 7811 AMF "${OWN[@]}" -H "$(named nnrf-disc 7834 /nnrf-disc/v1)"
  echo "errors none=$(answer none) down=$(answer down) refused=$(answer refused) failed=$(answer failed)"
fi

b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# assertion AUDIENCE: a client credentials assertion of the consumer a1. Its signature is noise, as
# this SCP has no trust anchors and leaves the check to the NRF, and it is long, to be seen.
assertion() {
  local now; now="$(date +%s)"
  printf '%s.%s.%s' "$(printf '{"alg":"ES256","typ":"JWT"}' | b64)" \
    "$(printf '{"sub":"%sa1","iat":%s,"exp":%s,"aud":[%s]}' "${ID}" "${now}" "$((now + 60))" "$1" | b64)" "$(openssl rand 1500 | b64)"
}
if wanted retry; then
  producers=""
  ask gone 7811 LMF "${OWN[@]}"
  info="$(header gone 3gpp-sbi-response-info)"
  for n in 5 6; do [[ "${info}" == *"nfinst=${ID}0${n}"* ]] && producers+="gone-$((n - 4)) "; done
  ask once 7811 LMF "${OWN[@]}" -H '3gpp-Sbi-Retry-Info: no-retries'
  one="$(header once 3gpp-sbi-producer-id)"
  echo "retry all=$(answer gone) again=$([[ "${info}" == *request-retransmitted=true* ]] && echo yes || echo no) tried=$(xargs <<<"${producers}" | tr ' ' ,)"
  echo "retry no-retries=$(answer once) again=$(header once 3gpp-sbi-response-info | grep -c .) producer=$([[ "${one}" == *"nfinst=${ID}0"[56]* ]] && echo one || echo "${one:-none}")"
  # The NRF that the consumer names: for the token, and one that is in no list.
  before="$(got 7833)"
  ask token 7811 AMF -H "3gpp-Sbi-Discovery-requester-nf-instance-id: ${ID}a1" \
    -H "3gpp-Sbi-Client-Credentials: $(assertion '"NRF"')" -H "$(named nnrf-oauth2 7833 /oauth2)"
  echo "retry token=$(answer token) asked=$(($(got 7833) - before))"
  ask unlisted 7811 AMF "${OWN[@]}" -H "$(named nnrf-disc 7835 /nnrf-disc/v1)"
  echo "retry unlisted=$(sed -nE '1s/^HTTP\/2 ([0-9]+).*/\1/p' unlisted.head) asked=$(got 7835)"
fi

if wanted hops; then
  ask producer 7811 AMF "${OWN[@]}" -H '3gpp-Sbi-Max-Forward-Hops: 0; nodetype=scp'
  ask through 7812 AMF "${OWN[@]}" -H '3gpp-Sbi-Max-Forward-Hops: 1; nodetype=scp'
  ask limit 7812 AMF "${OWN[@]}" -H '3gpp-Sbi-Max-Forward-Hops: 0; nodetype=scp'
  echo "hops 0-to-producer=$(answer producer) 1-to-scp=$(answer through) 0-to-scp=$(answer limit)"
  for aud in '"NRF"' '"NRF","UDM"'; do
    ask assertion 7811 AMF "${OWN[@]}" -H "3gpp-Sbi-Discovery-requester-nf-instance-id: ${ID}a1" \
      -H "3gpp-Sbi-Client-Credentials: $(assertion "${aud}")"
    size="$(sed -n 's/^7831 //p' upstream.log | tail -1)"
    echo "hops assertion-for=$(tr -d '"' <<<"${aud}") $(answer assertion) arrived=$([[ "${size:-0}" -gt 1000 ]] && echo yes || echo no)"
  done
fi

if wanted overload; then
  # Each of the two is as likely as the other. The busy one is asked once and says to wait 30 s.
  for _ in $(seq 40); do ask first 7811 SMF "${OWN[@]}"; [[ "$(got 7832)" == 0 ]] || break; done
  echo "overload busy=$(answer first)"
  statuses=""
  for _ in $(seq 10); do ask next 7811 SMF "${OWN[@]}"; statuses+="$(answer next) "; done
  echo "overload with-another=$(tr ' ' '\n' <<<"${statuses}" | grep . | sort | uniq -c | awk '{print $1 "x" $2}' | xargs) busy-got=$(got 7832)"
  ask alone 7811 NEF "${OWN[@]}"
  wait="$(header alone retry-after)"
  echo "overload alone=$(answer alone) retry-after=$([[ "${wait}" =~ ^[0-9]+$ ]] && ((wait >= 1 && wait <= 30)) && echo yes || echo "${wait:-none}") busy-got=$(got 7832)"
fi

if wanted dead; then
  # The consumer waits 1 s, the SCP tries to connect for 2 s. After a request the SCP has the time
  # to find out. Its circuit breaker opens at the fifth failure.
  before="$(got 7831)" given_up=0
  while ask dead 7811 PCF "${OWN[@]}" --max-time 1; [[ "$(answer dead)" == none:* && "${given_up}" -lt 8 ]]; do
    given_up=$((given_up + 1))
    sleep 3
  done
  echo "dead given-up=${given_up} then=$(answer dead) second-got=$(($(got 7831) - before))"
fi

if wanted requester; then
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
  printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=v3' 'prompt=no' '[dn]' 'CN=verify-scp' \
    '[v3]' 'basicConstraints=critical,CA:TRUE' 'keyUsage=critical,keyCertSign' >ca.cnf
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key \
    && openssl req -new -x509 -sha256 -days 2 -key ca.key -out ca.crt -config ca.cnf \
    && cert nrf DNS:localhost,IP:127.0.0.1 NRF && cert scp DNS:localhost,IP:127.0.0.1 SCP \
    && cert amf "URI:urn:uuid:${ID}a1" AMF && cert sepp "URI:urn:uuid:${ID}a2" SEPP || { echo "error=no certificates"; exit 1; }
  cp "${FILES}/relay.json" secure.json
  cat >nrf.yaml <<YAML
nrf:
  sbi:
    server:
      - address: 127.0.0.1
        port: 7820
        tls: {enabled: true, cert: ${P}/nrf.crt, key: ${P}/nrf.key, ca: ${P}/ca.crt, client_auth: optional}
YAML
  NRF_METRICS_PORT=9120 NEXTGCORE_SBI_PROFILE=dev RUST_LOG=info \
    run secure-nrf 7820 "${NRF}" -c nrf.yaml --sbi-addr 127.0.0.1 --sbi-port 7820 --state-file "${P}/secure.json"
  scp_file 7821 </dev/null >secure.yaml
  NEXTGCORE_SBI_PROFILE=production RUST_LOG=info NEXTGCORE_SBI_TLS_CERT="${P}/scp.crt" NEXTGCORE_SBI_TLS_KEY="${P}/scp.key" \
    NEXTGCORE_SBI_TLS_CA="${P}/ca.crt" NEXTGCORE_SBI_TLS_CLIENT_CERT="${P}/scp.crt" NEXTGCORE_SBI_TLS_CLIENT_KEY="${P}/scp.key" \
    NEXTGCORE_NRF_TLS_CA="${P}/ca.crt" NEXTGCORE_NRF_TLS_CLIENT_CERT="${P}/scp.crt" NEXTGCORE_NRF_TLS_CLIENT_KEY="${P}/scp.key" \
    run secure-scp 7821 "${SCP}" -c secure.yaml --sbi-addr 127.0.0.1 --sbi-port 7821 --nrf-uri https://localhost:7820

  queries() { sed -n 's/.*NF Discovery: target=UDM, requester=//p' secure-nrf.log; }
  # from CERTIFICATE TYPE LABEL [CURL ARGS]: the answer, the producer, and for which NF type the NRF
  # was asked
  from() {
    local nf="$1" type="$2" label="$3" path=nnrf-nfm/v1/nf-instances before asked; shift 3
    before="$(queries | wc -l)"
    ask "${label}" 7821 "${type}" --cacert ca.crt --cert "${nf}.crt" --key "${nf}.key" "$@"
    asked="$(queries | tail -n "+$((before + 1))" | xargs)"
    echo "requester ${label}=$(answer "${label}") producer=$(header "${label}" 3gpp-sbi-producer-id | sed -nE "s/^nfinst=${ID}([^;]*).*/\\1/p" | grep . || echo none) asked-for=${asked:-none}"
  }
  H=3gpp-Sbi-Discovery-requester
  plmn() { printf '%s-plmn-list: [{"mcc":"%s","mnc":"%s"}]' "${H}" "$1" "$2"; }
  from amf AMF right "${OWN[@]}" -H "$(plmn 001 01)"
  from amf AMF other-instance "${OWN[@]}" -H "${H}-nf-instance-id: ${ID}a9"
  from amf SMF other-type "${OWN[@]}"
  from amf AMF other-plmn "${OWN[@]}" -H "$(plmn 002 02)"
  from amf AMF no-token -H "${H}-nf-instance-id: ${ID}a9"
  from sepp AMF sepp "${OWN[@]}" -H '3gpp-Sbi-Originating-Network-Id: 002-02'
  from sepp AMF sepp-without "${OWN[@]}"
fi
