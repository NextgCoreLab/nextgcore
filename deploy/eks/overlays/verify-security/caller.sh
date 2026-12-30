#!/bin/sh
# The requests of the pod `callers`, sent by scenario.sh. NF is one whose certificate the pod
# has; its instance ID and its NF type come from nf-identities.txt.
#
#   caller.sh register NF ID TYPE [PLMN...]  its profile at the NRF, which only the UDM, the AUSF and
#                                            the AMF find: they look up who sends a request. Out comes
#                                            the status. A PLMN is MCC-MNC
#   caller.sh leave NF ID                    the end of that profile: the status
#   caller.sh token NF ID TYPE PEER SCOPE [PLMN]
#                                            an access token for the NF type PEER, on behalf of the
#                                            PLMN: `token`, or the status and the error of the NRF
#   caller.sh changed NF PEER                a copy of that token with another signature
#   caller.sh foreign NF ID                  a certificate `foreign` with the names of NF, of
#                                            another CA than the one of the core
#   caller.sh ask CERTIFICATE TOKEN HOST METHOD PATH [BODY]
#                                            the body of the answer, then its Location and its
#                                            status, a line each; `-` is no certificate or no
#                                            token, a token is NF-PEER, 000 is no answer. HOST is
#                                            an NF, or scp/NF for one behind the SCP.
#                                            ID:TYPE:PEER:SERVICE for a token leaves it and the
#                                            discovery to the SCP, for the NF with that ID
#   caller.sh nswo NF NETWORK-NAME IMSI      an EAP-AKA' authentication at the AUSF as an NSWOF
#                                            does it, with the token of NF for the AUSF. `K OPc` of
#                                            the UE is on stdin. Out come the status and the cause
#                                            of the AUSF, or the result, whether the MSK is that of
#                                            the UE, and whether there is a KSEAF
#   caller.sh plain HOST PATH                the status over HTTP/2 without TLS
#
# Tokens and keys stay in this pod. Neither is ever printed.
set -u
umask 077
certs=/etc/nextgcore/certs own=/tmp/callers port=7777
nrf="https://${NEXTGCORE_NRF_TLS_SERVER_NAME:-nrf}:${port}"
mkdir -p "${own}"
plmn() { printf '{"mcc":"%s","mnc":"%s"}' "${1%-*}" "${1#*-}"; } # MCC-MNC
curl_as() { # CERTIFICATE [CURL ARGS]
  as="$1"; shift
  case "${as}" in
    -) ;;
    foreign) set -- --cert "${own}/foreign.crt" --key "${own}/foreign.key" "$@" ;;
    *) set -- --cert "${certs}/${as}/${as}.crt" --key "${certs}/${as}/${as}.key" "$@" ;;
  esac
  curl -s --http2 --max-time 30 --cacert "${certs}/smf-2/ca.crt" "$@"
}
case "$1" in
  register)
    nf="$2" id="$3" type="$4" plmns=""
    shift 4
    for p; do plmns="${plmns}${plmns:+,}$(plmn "${p}")"; done
    curl_as "${nf}" -o /dev/null -w '%{http_code}\n' -X PUT -H 'Content-Type: application/json' \
      -d "{\"nfInstanceId\":\"${id}\",\"nfType\":\"${type}\",${plmns:+\"plmnList\":[${plmns}],}\"nfStatus\":\"REGISTERED\",\"allowedNfTypes\":[\"UDM\",\"AUSF\",\"AMF\"],\"fqdn\":\"${nf}\",\"heartBeatTimer\":3600}" \
      "${nrf}/nnrf-nfm/v1/nf-instances/${id}" ;;
  leave)
    curl_as "$2" -o /dev/null -w '%{http_code}\n' -X DELETE "${nrf}/nnrf-nfm/v1/nf-instances/$3" ;;
  token)
    answer="$(curl_as "$2" -w '\n%{http_code}' -d grant_type=client_credentials -d "nfInstanceId=$3" -d "nfType=$4" \
      -d "targetNfType=$5" -d "scope=$6" ${7:+--data-urlencode "requesterPlmn=$(plmn "$7")"} "${nrf}/oauth2/token")"
    printf '%s' "${answer}" | sed -nE 's/.*"access_token": ?"([^"]+)".*/Authorization: Bearer \1/p' >"${own}/$2-$5"
    if [ -s "${own}/$2-$5" ]; then echo token
    else printf '%s\n' "${answer}" | sed -nE '$h; s/.*"error": ?"([^"]+)".*/\1/p; ${g; p;}' | sort | xargs; fi ;;
  changed) # the first character of the signature
    sed -E 's/\.A([^.]*)$/.B\1/; t
      s/\.[^.]([^.]*)$/.A\1/' "${own}/$2-$3" >"${own}/changed" ;;
  foreign)
    cd "${own}" || exit
    for f in foreign-ca foreign; do openssl ecparam -name prime256v1 -genkey -noout -out "${f}.key" || exit; done
    openssl req -new -x509 -sha256 -days 2 -subj '/CN=another CA' -key foreign-ca.key -out foreign-ca.crt
    printf '%s\n' 'extendedKeyUsage=serverAuth,clientAuth' "subjectAltName=URI:urn:uuid:$3,DNS:$2" >foreign.ext
    openssl req -new -sha256 -subj "/CN=$2" -key foreign.key \
      | openssl x509 -req -sha256 -days 2 -CA foreign-ca.crt -CAkey foreign-ca.key -set_serial 1 -extfile foreign.ext -out foreign.crt 2>/dev/null ;;
  ask)
    found_by=X-No-Discovery:
    case "$3" in
      -) token=X-No-Token: ;;
      *:*)
        token=X-No-Token:
        found_by="@${own}/discovery"
        printf '3gpp-Sbi-Discovery-%s\n' "requester-nf-instance-id: ${3%%:*}" "requester-nf-type: $(echo "$3" | cut -d: -f2)" \
          "target-nf-type: $(echo "$3" | cut -d: -f3)" "service-names: ${3##*:}" >"${own}/discovery" ;;
      *) token="@${own}/$3" ;;
    esac
    behind=
    case "$4" in */*) behind=" https://${4#*/}:${port}" ;; esac
    curl_as "$2" -w '\n%header{location}\n%{http_code}\n' -X "$5" -H 'Content-Type: application/json' -H "${token}" \
      -H "${found_by}" -H "3gpp-Sbi-Target-apiRoot:${behind}" \
      ${7:+-d "$7"} "https://${4%%/*}:${port}/$6" ;;
  nswo)
    read -r keys
    told() { printf '%s\n' "${answer}" | sed -nE "s/.*\"$1\": ?\"([^\"]*)\".*/\1/p"; }
    post() { curl_as "${nf}" -H "@${own}/${nf}-AUSF" -H 'Content-Type: application/json' -w '\n%header{location}\n%{http_code}' -d "@${own}/eap.json" "https://ausf:${port}/$1"; }
    nf="$2"
    printf '{"supiOrSuci":"imsi-%s","servingNetworkName":"%s","nswoInd":true}' "$4" "$3" >"${own}/eap.json"
    answer="$(post nausf-auth/v1/ue-authentications)"
    status="$(printf '%s\n' "${answer}" | tail -1)"
    [ "${status}" = 201 ] || { echo "${status} $(told cause)" | xargs; exit; }
    context="$(printf '%s\n' "${answer}" | tail -2 | head -1)"
    printf '%s\n%s\n' "${keys}" "$(told 5gAuthData)" | perl /verify/nswo.pl "$3" "$4" >"${own}/eap" || { echo '201 the UE refuses the network'; exit; }
    printf '{"eapPayload":"%s"}' "$(head -1 "${own}/eap")" >"${own}/eap.json"
    kind="$(told authType)"
    answer="$(post "nausf-auth/${context#*/nausf-auth/}/eap-session")"
    msk=other
    [ "$(told msk | tr A-F a-f)" != "$(tail -1 "${own}/eap")" ] || msk=same
    [ -n "$(told msk)" ] || msk=none
    kseaf=no
    [ -z "$(told kSeaf)" ] || kseaf=yes
    echo "${kind} $(told authResult) msk=${msk} kSeaf=${kseaf}" ;;
  plain)
    curl -s --http2-prior-knowledge --max-time 10 -o /dev/null -w '%{http_code}\n' "http://$2:${port}/$3" ;;
  *) echo "usage: see the head of this file" >&2; exit 2 ;;
esac
