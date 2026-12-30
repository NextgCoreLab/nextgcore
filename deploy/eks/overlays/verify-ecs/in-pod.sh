# Run by scenario.sh with `sh -s CASE` in the container `ees`, which has the certificate of
# an EES, or for the cases of an EEC in `ees-eec`, which has the keys for its tokens. Prints lines
# `NAME VALUE` for scenario.sh to compare. No token is among them.
set -u
certs=${CERTS:-/etc/nextgcore/certs}
out=$(mktemp)
call() { # METHOD PATH [BODY]: the status; the answer in $out
  method=$1 path=$2
  shift 2
  [ $# = 0 ] || set -- --data-raw "$1" -H 'content-type: application/json'
  curl -sS --max-time 10 --cacert "$certs/ca.crt" --cert "$certs/ees-standin.crt" \
    --key "$certs/ees-standin.key" -X "$method" "$@" -o "$out" -w '%{http_code}' "https://ees:7831$path"
}
register() { # EESID EASID SECONDS: the status
  end=$(date -u -d "@$(($(date +%s) + $3))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null ||
    date -u -r "$(($(date +%s) + $3))" +%Y-%m-%dT%H:%M:%SZ)
  call POST /eecs-eesregistration/v1/registrations "{\"expTime\":\"$end\",\"eesProf\":{
    \"eesId\":\"$1\",\"endPt\":{\"uri\":\"https://$1:7777\"},\"easIds\":[\"$2\"],\"eecRegConf\":true}}"
}
provision=/eecs-serviceprovisioning/v1/request
target=/eecs-targeteesdiscovery/v1/ees-profiles
found() { grep -o '"eesId":"[^"]*"' "$out" | cut -d'"' -f4 | xargs; }
b64() { openssl base64 -A | tr '+/' '-_' | tr -d =; }
token() { # KEY CLAIMS: a JWT for the services of an EEC, signed with ES256 (RFC 7518 §3.4)
  signed="$(printf '{"alg":"ES256","kid":"k"}' | b64).$(printf '{%s,"scope":"eees-eecregistration eees-easdiscovery","exp":%s}' \
    "$2" "$(($(date +%s) + 600))" | b64)"
  # The signature is the two numbers of the DER one, with 32 octets each.
  printf '%s.%s' "$signed" "$(printf %s "$signed" | openssl dgst -sha256 -sign "${KEYS:-/keys}/$1.key" \
    | openssl asn1parse -inform DER | sed -n 's/.*INTEGER *://p' \
    | perl -ne 'chomp; print pack "H*", ("0" x (64 - length)) . $_' | b64)"
}
eec='"iss":"ecs.verify","client_id":"eec-1","sub":"msisdn-821000003186","aud":"ees.verify"'
ask_ees() { # TOKEN PATH BODY: the status
  (umask 077; printf 'Authorization: Bearer %s' "$1" >"$out.token")
  # The EES may have just been started.
  curl -sS --max-time 10 --retry 20 --retry-delay 1 --retry-connrefused --http2-prior-knowledge -H "@$out.token" -H 'content-type: application/json' \
    --data-raw "$3" -o "$out" -w '%{http_code}' "http://127.0.0.1:7834/$2"
}
case "$1" in
  eec-token)
    path=eees-eecregistration/v1/registrations
    own="$(token ecs "$eec")"
    echo "own $(ask_ees "$own" $path '{"eecId":"eec-1","ueId":"msisdn-821000003186"}')"
    echo "other-ue $(ask_ees "$own" $path '{"eecId":"eec-1","ueId":"msisdn-821000009999"}')"
    echo "other-key $(ask_ees "$(token nrf "$eec")" $path '{"eecId":"eec-1","ueId":"msisdn-821000003186"}')"
    ;;
  requestor)
    path=eees-easdiscovery/v1/eas-profiles/request-discovery
    nf="$(token nrf '"iss":"nrf","sub":"6b1d7e3c-0000-4000-8000-000000003727","aud":"AF"')"
    echo "object $(ask_ees "$nf" $path '{"requestorId":{"eecId":"eec-1"}}')"
    echo "string $(ask_ees "$nf" $path '{"requestorId":"eec-1"}')"
    echo "two $(ask_ees "$nf" $path '{"requestorId":{"eecId":"eec-1","easId":"eas-1"}}')"
    ;;
  register)
    # The ECS starts 20 s after the EES.
    n=0
    until call POST $provision '{"eecId":"verify"}' >/dev/null 2>&1 && grep -q '"ees-verify"' "$out" ||
      [ $n = 60 ]; do
      n=$((n + 1))
      sleep 1
    done
    echo "found $(found | tr ' ' '\n' | grep -x ees-verify)"
    echo "eec-registration $(grep -o '"eecRegConf":[a-z]*' "$out" | cut -d: -f2 | sort -u)"
    echo "metric $(curl -sS --max-time 5 http://127.0.0.1:7833/metrics | sed -n 's/^ees_ecs_registered //p')"
    ;;
  provision)
    register ees-a eas-a 60 >/dev/null
    ac='{"eecId":"verify","acProfs":[{"acId":"ac","eass":[{"easId":"%s"}]}]}'
    # shellcheck disable=SC2059  # the format is above
    echo "match $(call POST $provision "$(printf "$ac" eas-a)") $(found)"
    echo "dnn $(grep -o '"dnn":"[^"]*"' "$out" | cut -d'"' -f4)"
    # shellcheck disable=SC2059
    echo "no-match $(call POST $provision "$(printf "$ac" eas-none)")"
    echo "no-eec $(call POST $provision '{}')"
    ;;
  target)
    register ees-a eas-t 60 >/dev/null
    register ees-b eas-t 60 >/dev/null
    register ees-c eas-other 60 >/dev/null
    echo "other $(call GET "$target?ees-id=ees-a&eas-id=eas-t") $(found)"
    echo "none $(call GET "$target?ees-id=ees-c&eas-id=eas-other")"
    echo "no-source $(call GET "$target?eas-id=eas-t")"
    ;;
  expiry)
    echo "registered $(register ees-short eas-s 3)"
    echo "before $(call GET "$target?ees-id=s&eas-id=eas-s")"
    sleep 4
    echo "after $(call GET "$target?ees-id=s&eas-id=eas-s")"
    ;;
esac
rm -f "$out" "$out.token"
