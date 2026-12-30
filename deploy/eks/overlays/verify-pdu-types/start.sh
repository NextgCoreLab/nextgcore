#!/bin/sh
# What the container of the UPF runs in verify-pdu-types: it makes the data networks in the pod and
# goes on with the wrapper of the base, in which it turns IPv6 on. It can run again in the same
# pod, after a restart of the container.
#
#   tap0     the N6 interface of the UPF in the Ethernet data network `factory`. The host in it is
#            the pod itself, 192.0.2.1 and fe80::1. No bridge: a node may not have the module
#   lo       has 2001:db8:46::1, the host in the IPv6 data network
set -eu
wrapper="${WRAPPER:-/verify/base.sh}" own="${OWN:-/tmp/wrapper.sh}" sys="${PROC_SYS:-/proc/sys}"

fail() { echo "[verify] FATAL: $*" >&2; exit 1; }
sed 's|^\( *set_proc_sys net/ipv6/conf/all/disable_ipv6\) 1$|\1 0|' "${wrapper}" >"${own}"
[ "$(grep -c 'set_proc_sys net/ipv6/conf/all/disable_ipv6 0$' "${own}")" = 1 ] \
  || fail "the wrapper of the base has not the line that turns IPv6 off"
[ -d "${sys}/net/ipv6" ] || fail "this node has a kernel without IPv6"
echo 0 >"${sys}/net/ipv6/conf/all/disable_ipv6"
# Without it the host asks for routers by itself, which would wake an idle UE.
echo 0 >"${sys}/net/ipv6/conf/default/accept_ra"

ip link show tap0 >/dev/null 2>&1 || ip tuntap add dev tap0 mode tap
ip link set tap0 mtu 1400 up # as the UPF does
ip address replace 192.0.2.1/24 dev tap0
ip address replace fe80::1/64 dev tap0 nodad
ip address replace 2001:db8:46::1/128 dev lo nodad
echo "[verify] the data networks are there"
exec /bin/sh "${own}"
