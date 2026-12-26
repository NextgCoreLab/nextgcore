#!/bin/sh
# Makes the RSA certificates and keys of `src/dtls_tests.rs`, which cannot create RSA keys itself.
# TEST MATERIAL: the keys are public, no deployment may use them.
set -eu
cd "$(dirname "$0")"
note="TEST MATERIAL of nextgcore-sctp, made by make.sh. The key is public: never use it elsewhere."
days=36500
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days $days \
  -subj "/CN=nextgcore test CA" -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign
{ echo "$note"; openssl x509 -in ca.crt; } > test-only-ca.pem
for pair in amf:amf.example gnb:gnb-1.example; do
  role=${pair%%:*} name=${pair#*:}
  openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=$name"
  printf 'subjectAltName=DNS:%s\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n' "$name" > leaf.ext
  openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days $days -extfile leaf.ext -out leaf.crt
  { echo "$note"; openssl x509 -in leaf.crt; } > "test-only-$role.pem"
  { echo "$note"; cat leaf.key; } > "test-only-$role-key.pem"
done
# The key of the CA is not kept.
rm -f ca.key ca.crt ca.srl leaf.key leaf.csr leaf.crt leaf.ext
