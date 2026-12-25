#!/usr/bin/env bash
# tls.sh init: the certificates of verify-tls, in /pki.
# tls.sh run: change them step by step while the NF runs, and print after each step what
# a new connection sees, in the columns of cases.txt.
#
# /pki/nf has what the NF reads: server.crt and server.key, client-ca.crt, and the
# directory crl with one list per client CA. The rest is this script's.
set -euo pipefail
umask 077
P="${VERIFY_PKI:-/pki}"
SETTLE="${VERIFY_SETTLE:-8}" # seconds in which the NF, which looks every 2 s, has looked
METRICS=http://127.0.0.1:9090/metrics
cd "${P}"

key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }

ca() { # NAME
  key "$1.key"
  printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=v3' 'prompt=no' '[dn]' "CN=verify-tls $1" \
    '[v3]' 'basicConstraints=critical,CA:TRUE' 'keyUsage=critical,keyCertSign,cRLSign' 'subjectKeyIdentifier=hash' >req.cnf
  openssl req -new -x509 -sha256 -days 9 -key "$1.key" -out "$1.crt" -config req.cnf
  : >"$1.index"
  echo 01 >"$1.crlnumber"
  printf '%s\n' '[ca]' 'default_ca=ca' "database=${P}/$1.index" "crlnumber=${P}/$1.crlnumber" \
    'default_md=sha256' 'default_crl_days=9' 'crl_extensions=ext' '[ext]' 'authorityKeyIdentifier=keyid' >"$1.cnf"
}
cert() { # FILE CA SERIAL DAYS
  key "$1.key"
  printf '%s\n' '[req]' 'distinguished_name=dn' 'prompt=no' '[dn]' "CN=$1" >req.cnf
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage=serverAuth,clientAuth' \
    'authorityKeyIdentifier=keyid' 'subjectAltName=DNS:localhost' >ext.cnf
  openssl req -new -sha256 -key "$1.key" -out req.csr -config req.cnf
  openssl x509 -req -sha256 -days "$4" -in req.csr -CA "$2.crt" -CAkey "$2.key" -set_serial "$3" -extfile ext.cnf -out "$1.crt" 2>/dev/null
}
# put FILE NAME: FILE becomes nf/NAME at once, as a renewal does it.
put() { cp "$1" "nf/.new" && mv "nf/.new" "nf/$2"; }
list() { # CA
  openssl ca -gencrl -config "$1.cnf" -cert "$1.crt" -keyfile "$1.key" -out list.pem 2>/dev/null
  put list.pem "crl/$1.crl"
}

init() {
  mkdir -p nf/crl
  for n in servers clients1 clients2; do ca "${n}"; done
  cert server1 servers 1 2
  cert server2 servers 2 5
  cert good clients1 11 2
  cert other clients1 12 2
  cert new clients2 13 2
  put server1.crt server.crt
  put server1.key server.key
  put clients1.crt client-ca.crt
  list clients1
  list clients2
}

answer() { # CLIENT
  curl -s -o /dev/null --http2 --max-time 5 -w '%{http_code}' --cacert servers.crt --cert "$1.crt" --key "$1.key" \
    "https://localhost:7443/nnrf-nfm/v1/nf-instances" || true
}
served() {
  { openssl s_client -connect localhost:7443 -alpn h2 -cert good.crt -key good.key </dev/null 2>/dev/null || true; } \
    | openssl x509 -noout -serial 2>/dev/null | sed 's/serial=0*//' || echo none
}
# server1.crt ends in two days, server2.crt in five.
metric() {
  local got
  got="$(curl -s --max-time 5 "${METRICS}" | sed -n 's/^nextgcore_sbi_certificate_not_after_seconds{.*} //p')"
  case "$(((${got:-0} - $(date +%s)) / 86400))" in 1) echo 1 ;; 4) echo 2 ;; *) echo "${got:-none}" ;; esac
}
see() { echo "$1 $(served) $(metric) $(answer good) $(answer other) $(answer new)"; }

run() {
  see start
  put server2.crt server.crt; sleep "${SETTLE}"; see half
  put server2.key server.key; sleep "${SETTLE}"; see renewed
  openssl ca -revoke other.crt -config clients1.cnf -cert clients1.crt -keyfile clients1.key 2>/dev/null
  list clients1; sleep "${SETTLE}"; see revoked
  head -c 200 list.pem >half.pem
  put half.pem crl/clients1.crl; sleep "${SETTLE}"; see half-list
  list clients1
  cat clients1.crt clients2.crt >both.crt
  put both.crt client-ca.crt; sleep "${SETTLE}"; see both-cas
  put clients2.crt client-ca.crt; sleep "${SETTLE}"; see new-ca
}

case "${1:-}" in
  init | run) "$1" ;;
  *) echo "usage: tls.sh init|run" >&2; exit 2 ;;
esac
