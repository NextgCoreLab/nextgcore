#!/usr/bin/env bash
# compose-n2-init.sh: the one-shot service `n2-tls` of docker-compose.n2-dtls.yml (#2688). It runs
# as root before the AMF and the gNB:
#
#   1. generate-n2-certs.sh issues a development CA and the certificates of amf and gnb into
#      ${N2_OUT}/pki, a volume that only this service mounts. They are kept while they are good.
#   2. ${N2_OUT}/amf and ${N2_OUT}/gnb, the volume of each, get ca.crt, tls.crt, tls.key (0400, of
#      the container's user) and its configuration: the stack's own, with DTLS on N2 required.
set -euo pipefail
SRC="${N2_SRC:-/opt/n2}"
AMF_CONFIG="${N2_AMF_CONFIG:-/opt/n2/amf.yaml}"
GNB_CONFIG="${N2_GNB_CONFIG:-/opt/n2/gnb.yaml}"
OUT="${N2_OUT:-/n2}"
AMF_OWNER="${N2_AMF_OWNER:-$(id -u nextgcore):$(id -g nextgcore)}"
GNB_OWNER="${N2_GNB_OWNER:-0:0}"
umask 077
die() { echo "n2-tls: $*" >&2; exit 1; }

good() { # DIRECTORY NAME PURPOSE
  [[ -s "$1/$2.key" ]] && openssl verify -purpose "$3" -CAfile "$1/ca.crt" "$1/$2.crt" >/dev/null 2>&1 \
    && openssl x509 -in "$1/$2.crt" -noout -checkend 2592000 >/dev/null
}
# The newest directory counts. An old one is left: its CA key is gone, and nobody else mounts it.
PKI=""
for d in "${OUT}"/pki/[0-9]*; do [[ -d "${d}" ]] && PKI="${d}"; done
if [[ -z "${PKI}" ]] || ! good "${PKI}" amf sslserver || ! good "${PKI}" gnb sslclient; then
  last="${PKI##*/}"
  PKI="${OUT}/pki/$(printf '%06d' $((10#${last:-0} + 1)))"
  bash "${SRC}/generate-n2-certs.sh" --out "${PKI}" amf gnb
  rm -f "${PKI:?}/ca.key"
fi

files() { printf '"certificate": "%s/tls.crt", "private_key": "%s/tls.key", "ca": "%s/ca.crt"' "$1" "$1" "$1"; }
[[ "$(grep -cE '^  ngap:[[:space:]]*$' "${AMF_CONFIG}")" == 1 ]] || die "${AMF_CONFIG} has not the one line '  ngap:'"
! grep -qE '^n2_security:' "${GNB_CONFIG}" || die "${GNB_CONFIG} has n2_security already"

put() { # SOURCE DESTINATION OWNER MODE: replaced in one step
  install -m "$4" -o "${3%%:*}" -g "${3#*:}" "$1" "$2.new"
  mv -f "$2.new" "$2"
}
for name in amf gnb; do
  owner="${GNB_OWNER}"
  [[ "${name}" != amf ]] || owner="${AMF_OWNER}"
  put "${PKI}/ca.crt" "${OUT}/${name}/ca.crt" "${owner}" 0444
  put "${PKI}/${name}.crt" "${OUT}/${name}/tls.crt" "${owner}" 0444
  put "${PKI}/${name}.key" "${OUT}/${name}/tls.key" "${owner}" 0400
done
awk -v security="    security: {\"mode\": \"required\", $(files /etc/nextgcore/n2), \"gnbs\": [{\"name\": \"gnb.n2.example\", \"gnb_id\": 1}]}" \
  '{ print } /^  ngap:[[:space:]]*$/ { print security }' "${AMF_CONFIG}" >"${PKI}/amf.yaml"
{
  grep -vE '^sctp_backend:' "${GNB_CONFIG}"
  printf '\nsctp_backend: kernel\nn2_security: {"mode": "required", %s, "amf_name": "amf.n2.example"}\n' "$(files /etc/nextgsim-n2)"
} >"${PKI}/gnb.yaml"
put "${PKI}/amf.yaml" "${OUT}/amf/amf.yaml" "${AMF_OWNER}" 0444
put "${PKI}/gnb.yaml" "${OUT}/gnb/gnb.yaml" "${GNB_OWNER}" 0444
echo "n2-tls: DEVELOPMENT certificates and configurations for DTLS on N2 are ready"
