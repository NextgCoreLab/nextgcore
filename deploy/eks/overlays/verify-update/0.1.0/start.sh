#!/bin/sh
# Starts a program of 0.1.0 with its file: start.sh NF|gnb|ue. Runs in its pod, with POD_IP set.
#
# The files are those of 0.1.0 with short names of the Services. With 0.0.0.0 in them an NF of 0.1.0
# registers that address at the NRF and its peers find themselves, the SMF and the UPF want addresses
# and no names, and so do the simulators. So the addresses are put in here, and the environment is that
# of the manifests of 0.1.0. The TUN device of the UPF is made as its upf-wrapper does.
set -eu
name="$1"
address_of() { # SERVICE
  i=0
  until ip="$(getent ahostsv4 "$1" | awk '{print $1; exit}')" && [ -n "${ip}" ]; do
    i=$((i + 1))
    [ "${i}" -lt 30 ] || { echo "[start] no address of $1" >&2; exit 1; }
    sleep 2
  done
  echo "${ip}"
}
file="/tmp/${name}.yaml"
sed -E "s/^( *(- address|link_ip|ngap_ip|gtp_ip): )0\.0\.0\.0\$/\1${POD_IP}/" "/etc/0.1.0/${name}.yaml" >"${file}"
case "${name}" in
  gnb)
    amf="$(address_of amf)" upf="$(address_of upf)"
    sed -i -e "s/address: amf\$/address: ${amf}/" -e "s/upf_addr: upf\$/upf_addr: ${upf}/" "${file}"
    exec nr-gnb -c "${file}"
    ;;
  ue)
    gnb="$(address_of gnb)"
    sed -i "s/- \"gnb\"\$/- \"${gnb}\"/" "${file}"
    exec nr-ue -c "${file}"
    ;;
  amf) export "AMF_SBI_ADDR=${POD_IP}" SMF_SBI_ADDR=smf SMF_SBI_PORT=7777 AUSF_SBI_ADDR=ausf AUSF_SBI_PORT=7777 ;;
  ausf) export UDM_SBI_ADDR=udm UDM_SBI_PORT=7777 ;;
  udm) export UDR_SBI_ADDR=udr UDR_SBI_PORT=7777 ;;
  smf)
    upf="$(address_of upf)"
    export SMF_PFCP_ADDR=0.0.0.0 "UPF_PFCP_ADDR=${upf}" UPF_PFCP_PORT=8805
    ;;
  upf)
    ip tuntap add name ogstun mode tun
    ip addr add 10.45.0.1/16 dev ogstun
    ip link set ogstun up
    exec nf-binary -c "${file}" --pfcp-addr "${POD_IP}" --gtpu-addr "${POD_IP}"
    ;;
esac
exec nf-binary -c "${file}"
