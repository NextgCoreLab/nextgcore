#!/bin/sh
# Starts the UPF of docker-compose.ims.yml, after the rules that keep the UEs away from what is not
# for them: Cx of the HSS at any address, and here the I-CSCF, the S-CSCF and the callbacks of the
# PCF. Behind a NAT of this container a UE has the address of the CSCFs, so the HSS cannot tell.
# k8s/ and the Helm chart have the same rules.
set -eu
drop() {
  iptables -w -t raw -C PREROUTING -i ogstun "$@" -j DROP 2>/dev/null \
    || iptables -w -t raw -A PREROUTING -i ogstun "$@" -j DROP
}
drop -p tcp --dport 3868
for port in 4060 6060 8443; do drop -d "${VOICE_ADDR}" -p tcp --dport "${port}"; done
for port in 4060 6060; do drop -d "${VOICE_ADDR}" -p udp --dport "${port}"; done
exec /usr/local/bin/nf-binary "$@"
