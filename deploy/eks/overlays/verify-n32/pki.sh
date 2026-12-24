#!/usr/bin/env bash
# pki.sh DIR: the certificates of verify-n32, one directory per Secret under DIR:
# sepp-home/, sepp-visited/ and n32-peer/. Each PLMN has its own CA (TS 33.501 §13.1.2).
# Nothing is written outside DIR, and the CA keys are not copied into a Secret's
# directory. Valid for 2 days. Runs with OpenSSL and LibreSSL, bash 3.2 and later.
set -euo pipefail
umask 077
D="${1:?usage: pki.sh DIR}"
mkdir -p "${D}/ca" "${D}/sepp-home" "${D}/sepp-visited" "${D}/n32-peer"
cd "${D}"

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$1" 2>/dev/null; }

ca() { # NAME
  key "ca/$1.key"
  printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=v3' 'prompt=no' '[dn]' "CN=verify-n32 $1 CA" \
    '[v3]' 'basicConstraints=critical,CA:TRUE,pathlen:0' 'keyUsage=critical,keyCertSign,cRLSign' \
    'subjectKeyIdentifier=hash' >ca/req.cnf
  openssl req -new -x509 -sha256 -days 2 -key "ca/$1.key" -out "ca/$1.crt" -config ca/req.cnf
}

# cert FILE CA DNS-NAME UUID: FILE.key and FILE.crt, for a TLS client and server.
cert() {
  key "$1.key"
  printf '%s\n' '[req]' 'distinguished_name=dn' 'prompt=no' '[dn]' "CN=$3" >ca/req.cnf
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth,clientAuth' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid' \
    "subjectAltName=DNS:$3,URI:urn:uuid:$4" >ca/ext.cnf
  openssl req -new -sha256 -key "$1.key" -out ca/req.csr -config ca/req.cnf
  serial=$((serial + 1))
  openssl x509 -req -sha256 -days 2 -in ca/req.csr -CA "ca/$2.crt" -CAkey "ca/$2.key" \
    -set_serial "${serial}" -extfile ca/ext.cnf -out "$1.crt" 2>/dev/null
}

serial=1000
id=5e990000-0032-4000-8000-0000000000
home=5gc.mnc070.mcc999.3gppnetwork.org
visited=5gc.mnc001.mcc001.3gppnetwork.org
other=5gc.mnc002.mcc002.3gppnetwork.org
for n in home visited other; do ca "${n}"; done

cert sepp-home/sepp home "sepp.${home}" "${id}01"
cert sepp-home/nrf home "nrf.${home}" "${id}02"
cert sepp-home/udm home "udm.${home}" "${id}07"
cp ca/home.crt sepp-home/home-ca.crt
cp ca/visited.crt sepp-home/visited-ca.crt
cp ca/other.crt sepp-home/other-ca.crt

cert sepp-visited/sepp visited "sepp.${visited}" "${id}03"
cp ca/visited.crt sepp-visited/visited-ca.crt
cp ca/home.crt sepp-visited/home-ca.crt

# What n32-peer sends its requests with: the visited SEPP's own certificate, that of the
# SEPP of 002-02, one that names the visited SEPP and is of the CA of 002-02, and that of
# an NF of the visited PLMN.
cp sepp-visited/sepp.crt n32-peer/visited.crt
cp sepp-visited/sepp.key n32-peer/visited.key
cert n32-peer/other other "sepp.${other}" "${id}04"
cert n32-peer/wrong-ca other "sepp.${visited}" "${id}05"
cert n32-peer/nf visited "amf.${visited}" "${id}06"
cp ca/home.crt n32-peer/home-ca.crt
cp ca/visited.crt n32-peer/visited-ca.crt
rm -rf ca
