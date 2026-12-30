#!/bin/sh
# The requests of the AF, run in its pod by scenario.sh. AF is a row of nf-identities.txt.
#
#   af.sh token AF                     registers the AF at the NRF and gets an access token for
#                                      the NEF. The token stays in this pod and is not printed.
#   af.sh ask AF METHOD PATH [BODY]    a request to the NEF with that token: the body of the
#                                      answer, then its Location and its status, a line each
set -u
umask 077
header="${AF_DIR:-/tmp}/$2.header"
if [ "$1" = token ]; then
  nrf() {
    curl -s --http2 --max-time 10 --cacert "${certs}/ca.crt" --cert "${certs}/${af}.crt" \
      --key "${certs}/${af}.key" "$@"
  }
  af="$2" certs="/etc/nextgcore/certs/$2" nrf="https://${NEXTGCORE_NRF_TLS_SERVER_NAME}:7777"
  case "${af}" in
    probe-af) id="${PROBE_AF_ID}" ;;
    sbi-rt-af) id="${SBI_RT_AF_ID}" ;;
    *) exit 2 ;;
  esac
  nrf -o /dev/null -X PUT -H 'Content-Type: application/json' \
    -d "{\"nfInstanceId\":\"${id}\",\"nfType\":\"AF\",\"nfStatus\":\"REGISTERED\",\"heartBeatTimer\":600}" \
    "${nrf}/nnrf-nfm/v1/nf-instances/${id}"
  nrf -d grant_type=client_credentials -d "nfInstanceId=${id}" -d nfType=AF -d targetNfType=NEF \
    -d scope=nnef-eventexposure "${nrf}/oauth2/token" \
    | sed -nE 's/.*"access_token": ?"([^"]+)".*/Authorization: Bearer \1/p' >"${header}"
  if [ -s "${header}" ]; then echo token; else echo 'no token'; fi
else
  curl -s --http2-prior-knowledge --max-time 40 -w '\n%header{location}\n%{http_code}' -X "$3" \
    -H 'Content-Type: application/json' -H "@${header}" ${5:+-d "$5"} "http://nef:7777$4"
fi
