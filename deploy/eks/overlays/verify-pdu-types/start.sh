#!/bin/sh
# What the container of the UPF runs in verify-pdu-types: it makes the data networks in the pod and
# goes on with the wrapper of the base, in which it turns IPv6 on. It can run again in the same
# pod, after a restart of the container.
#
#   br0      the Ethernet data network `factory`: a bridge with tap0, the N6 interface of the UPF.
#            The host in it is the pod itself, 192.0.2.1 and fe80::1, and 198.51.100.1 in VLAN 7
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

there() { ip link show "$1" >/dev/null 2>&1; }
there br0 || ip link add br0 type bridge mcast_snooping 0
there tap0 || ip tuntap add dev tap0 mode tap
# The UPF gives its device this MTU too, and the bridge takes the smallest of its ports.
ip link set tap0 mtu 1400 master br0
ip link set br0 up
ip link set tap0 up
there br0.7 || ip link add link br0 name br0.7 type vlan id 7
ip link set br0.7 up
ip address replace 192.0.2.1/24 dev br0
ip address replace 198.51.100.1/24 dev br0.7
ip address replace fe80::1/64 dev br0 nodad
ip address replace 2001:db8:46::1/128 dev lo nodad
echo "[verify] the data networks are there"
exec /bin/sh "${own}"
