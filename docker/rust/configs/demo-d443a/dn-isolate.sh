#!/bin/sh
# dn-isolate.sh <who> <gateway>: no route off the host from a container on
# the D443A compose stack's dn network (nextgsim#580). dn cannot be `internal`
# (Docker drops routed traffic on an internal bridge, so the UPF could not
# route between the UEs and the EASes), so its isolation is enforced here, in
# each container's own route tables. Every service on dn runs this before its
# process (check-compose-isolation.py asserts it):
#   - the IPv4 and IPv6 default routes are deleted;
#   - the bridge gateway (<gateway>: dn's .1, the host's address on dn; dn's
#     /24 is the compose file's DEMO_D443A_DN_NET, #2337) is prohibited,
#     so the host's own services are unreachable too, and a UE packet the UPF
#     would forward to it is refused;
#   - it exits non-zero if any of that did not hold: a route to the internet
#     (1.1.1.1 or 2606:4700:4700::1111), or to the gateway.
# dn has enable_ipv6: false; the IPv6 checks hold either way.
set -u
who="${1:?usage: dn-isolate.sh <who> <gateway>}"
gw="${2:?usage: dn-isolate.sh <who> <gateway>}"
ip route del default 2>/dev/null || true
ip -6 route del default 2>/dev/null || true
ip route replace prohibit "${gw}/32" || { echo "dn-isolate ${who}: could not prohibit ${gw}" >&2; exit 1; }
fail=""
ip route get 1.1.1.1 >/dev/null 2>&1 && fail="${fail} an IPv4 route off the host;"
ip -6 route get 2606:4700:4700::1111 >/dev/null 2>&1 && fail="${fail} an IPv6 route off the host;"
ip route get "${gw}" >/dev/null 2>&1 && fail="${fail} a route to the gateway ${gw};"
if [ -n "${fail}" ]; then
  echo "dn-isolate ${who}: dn must have no route off the host, but there is${fail} not running" >&2
  exit 1
fi
echo "dn-isolate ${who}: no default route, ${gw} prohibited, no IPv4 or IPv6 route off the host"
