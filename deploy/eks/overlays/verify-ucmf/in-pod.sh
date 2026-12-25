# Run by scenario.sh with `sh -s CASE` in the pod of the UCMF, as an AF that provisions and
# an AMF that resolves. Prints lines `NAME VALUE` for scenario.sh to compare.
#
# racsParam5Gs is a UE-CapabilityRAT-ContainerList of TS 38.331: 100202, 100204 and 100206
# are lists of one NR container with the octet 01, 02 and 03.
set -u
export LC_ALL=C # the answers of a Resolve hold binary parts
base=http://127.0.0.1:7821
one=000007ed900000000abc two=000007ed900000000abd
send() { # METHOD PATH BODY: the status, then the headers and the body
  curl -sS --max-time 10 --http2-prior-knowledge -X "$1" -H "content-type: ${type:-application/json}" \
    --data-raw "$3" -i "$base$2" | tr -d '\r' >/tmp/verify-ucmf
  sed -n '1s/^[^ ]* \([0-9]*\).*/\1/p' /tmp/verify-ucmf
}
config() { printf '"%s":{"imeiTacs":["35123456"],"racsParam5Gs":"%s"}' "$1" "$2"; }
provision() { # CONFIGS: the status; the path of the resource in $prov
  send POST /nucmf-provisioning/v1/provisionings "{\"racsConfigs\":{$1}}"
}
resource() { sed -n 's/^[Ll]ocation: .*\(\/nucmf-provisioning\/.*\)/\1/p' /tmp/verify-ucmf; }
resolve() { # RACS ID as TS 29.571 Bytes, FORMAT: the status
  curl -sS --max-time 10 --http2-prior-knowledge -G -i "$base/nucmf-uecm/v1/dic-entries" \
    --data-urlencode "ue-radio-capa-id={\"manAssiUeRadioCapId\":\"$1\"}" \
    --data-urlencode "rac-format=$2" --output - | tr -d '\r' >/tmp/verify-ucmf
  sed -n '1s/^[^ ]* \([0-9]*\).*/\1/p' /tmp/verify-ucmf
}
entry() { sed -n 's/.*"dicEntryId":\([0-9]*\).*/\1/p' /tmp/verify-ucmf; }
nas_one=ZwoAAHDeCQAAAKDL nas_two=ZwoAAHDeCQAAAKDb
assign() { # TAC: the status of an Assign for a UE of this type
  type='multipart/related; boundary=part'
  meta="{\"typeAllocationCode\":\"$1\",\"ueRadioCapability5GS\":{\"contentId\":\"nr\"}}"
  send POST /nucmf-uecm/v1/dic-entries "$(printf '%s\r\n' --part 'Content-Type: application/json' '' "$meta" \
    --part 'Content-Type: application/vnd.3gpp.ngap' 'Content-Id: nr' '' capability --part--)"
}
case "$1" in
  switch)
    echo "switched $(assign 35999999)"
    echo "normal $(assign 35123457)"
    ;;
  list)
    echo "wrong $(provision "$(config "$one" 0c)")"
    echo "right $(provision "$(config "$one" 100202)")"
    prov="$(resource)"
    echo "5gs $(resolve "$nas_one" 5GS)"
    echo "eps $(resolve "$nas_one" EPS)"
    send GET "$prov" '' >/dev/null
    echo "read $(sed -n 's/.*"racsParam5Gs":"\([0-9a-f]*\)".*/\1/p' /tmp/verify-ucmf)"
    send DELETE "$prov" '' >/dev/null
    ;;
  patch)
    provision "$(config "$one" 100202),$(config "$two" 100204)" >/dev/null
    prov="$(resource)"
    resolve "$nas_one" 5GS >/dev/null
    first="$(entry)"
    resolve "$nas_two" 5GS >/dev/null
    second="$(entry)"
    type=application/merge-patch+json
    echo "change $(send PATCH "$prov" "{\"racsConfigs\":{\"$two\":{\"racsParam5Gs\":\"100206\"}}}")"
    resolve "$nas_one" 5GS >/dev/null
    [ -n "$first" ] && [ "$(entry)" = "$first" ] && echo "other kept" || echo "other changed"
    resolve "$nas_two" 5GS >/dev/null
    [ -n "$(entry)" ] && [ "$(entry)" != "$second" ] && echo "named new" || echo "named same"
    echo "bad $(send PATCH "$prov" "{\"racsConfigs\":{\"$one\":{\"racsParam5Gs\":\"0c\"}}}")"
    echo "after-bad $(resolve "$nas_one" 5GS)"
    none="{\"racsConfigs\":{\"$one\":null,\"$two\":null}}"
    echo "last $(send PATCH "$prov" "$none")"
    echo "after-last $(resolve "$nas_one" 5GS)"
    echo "delete $(send DELETE "$prov" '')"
    ;;
esac
