#!/usr/bin/env bash
# generate-n2-certs.sh: development certificates for DTLS on N2 (#2688, TS 33.501 §9.2).
#
#   generate-n2-certs.sh --out DIR NAME...
#
# Writes to DIR a new CA for N2 alone (ca.crt, ca.key) and for each NAME <NAME>.crt and
# <NAME>.key. The certificate has the DNS name <NAME>.<N2_DOMAIN> (default n2.example): the gNBs
# check that of the AMF, and amf.ngap.security.gnbs says which gNB ID the others may have. The
# certificate of `amf` is for a server only and the others are for a client only, so that no gNB
# can be the AMF. P-256, 825 days.
#
# DIR must be new or empty. Keys are 0600. Delete ca.key when no more certificates are needed.
# FOR DEVELOPMENT ONLY.
set -euo pipefail
die() { echo "generate-n2-certs: $*" >&2; exit 1; }
[[ "${1:-}" == --out && $# -ge 3 ]] || die "usage: $0 --out DIR NAME..."
OUT="$2"
shift 2
DOMAIN="${N2_DOMAIN:-n2.example}"
label='[a-z0-9]([a-z0-9-]*[a-z0-9])?'
[[ "${DOMAIN}" =~ ^${label}(\.${label})*$ ]] || die "N2_DOMAIN=${DOMAIN} is no DNS name"
seen=" ca req ext "
for name in "$@"; do
  [[ "${name}" =~ ^${label}$ ]] || die "${name} is no DNS label"
  [[ "${seen}" != *" ${name} "* ]] || die "${name} is given twice, or taken by a file of this script"
  seen+="${name} "
done
command -v openssl >/dev/null || die "openssl not found"
umask 077
mkdir -p "${OUT}"
cd "${OUT}"
[[ -z "$(ls -A)" ]] || die "${OUT} is not empty"

# PKCS#8, which both the AMF and nextgsim read.
key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$1" 2>/dev/null; }
key ca.key
printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=v3' 'prompt=no' '[dn]' 'O=NextGCore development' \
  'CN=N2 CA' '[v3]' 'basicConstraints=critical,CA:TRUE,pathlen:0' 'keyUsage=critical,keyCertSign,cRLSign' \
  'subjectKeyIdentifier=hash' >req.cnf
openssl req -new -x509 -sha256 -days 3650 -key ca.key -out ca.crt -config req.cnf
for name in "$@"; do
  usage=clientAuth
  [[ "${name}" != amf ]] || usage=serverAuth
  key "${name}.key"
  printf '%s\n' '[req]' 'distinguished_name=dn' 'prompt=no' '[dn]' 'O=NextGCore development' "CN=${name}" >req.cnf
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' "extendedKeyUsage=${usage}" \
    'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid' "subjectAltName=DNS:${name}.${DOMAIN}" >ext.cnf
  openssl req -new -sha256 -key "${name}.key" -out req.csr -config req.cnf
  openssl x509 -req -sha256 -days 825 -in req.csr -CA ca.crt -CAkey ca.key \
    -set_serial "0x4$(openssl rand -hex 15)" -extfile ext.cnf -out "${name}.crt" 2>/dev/null
done
rm -f req.cnf ext.cnf req.csr
chmod 0644 ./*.crt
