#!/bin/sh
# Run in the pod of the EES.
#
#   ees.sh keys DIR                     a new P-256 key and its JWK Set in DIR, for the ECS, whose
#                                       tokens the EECs bring, and for the NRF
#   ees.sh ask WHO METHOD PATH [BODY]   a request to the EES: the body of the answer, then its
#                                       Location and its status, a line each. WHO is `eec`, the EEC
#                                       of ue-exposure, or `eas`, an NF. Its token is signed here
#                                       and not printed.
set -eu
umask 077
b64() { openssl base64 -A | tr '+/' '-_' | tr -d =; }
if [ "$1" = keys ]; then
  cd "$2"
  for k in ecs nrf; do
    openssl ecparam -name prime256v1 -genkey -noout -out "$k.key"
    openssl ec -in "$k.key" -pubout -outform DER 2>/dev/null | tail -c 64 >"$k.xy"
    printf '{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","kid":"k","x":"%s","y":"%s"}]}' \
      "$(head -c 32 "$k.xy" | b64)" "$(tail -c 32 "$k.xy" | b64)" >"$k.jwks"
  done
  exit
fi
case "$2" in
  eec) key=ecs claims='"iss":"ecs.verify","client_id":"eec-1","sub":"msisdn-821000000111","aud":"ees.verify","scope":"eees-eecregistration eees-easdiscovery"' ;;
  eas) key=nrf claims='"iss":"nrf","sub":"6b1d7e3c-0000-4000-8000-0000000480af","aud":"AF","scope":"eees-easregistration"' ;;
  *) exit 2 ;;
esac
# ES256: the signature is the two numbers of the DER one, with 32 octets each (RFC 7518 §3.4).
signed="$(printf '{"alg":"ES256","kid":"k"}' | b64).$(printf '{%s,"exp":%s}' "$claims" "$(($(date +%s) + 600))" | b64)"
signature="$(printf %s "$signed" | openssl dgst -sha256 -sign "${KEYS:-/keys}/$key.key" \
  | openssl asn1parse -inform DER | sed -n 's/.*INTEGER *://p' \
  | perl -ne 'chomp; print pack "H*", ("0" x (64 - length)) . $_' | b64)"
header="${TMPDIR:-/tmp}/$2.header"
printf 'Authorization: Bearer %s.%s' "$signed" "$signature" >"$header"
# The answer does not wait for the NEF.
curl -s --http2-prior-knowledge --max-time 2 -w '\n%header{location}\n%{http_code}' -X "$3" \
  -H 'Content-Type: application/json' -H "@$header" ${5:+-d "$5"} "http://127.0.0.1:7777$4"
