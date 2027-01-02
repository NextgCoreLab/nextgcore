#!/usr/bin/env bash
# Builds the image and tests it in a container without a network: the configuration with
# two settings (IPv4 and IPv6, another realm), registration, calls, N5 over TLS, no CK or
# IK at a UE, nothing in a log that should not be there, and no way for a UE to the
# callback listener, the proxy or the HSS. Needs docker; the build needs the network.
#
#   docker/kamailio/test.sh              # SHOW_LOG=1: also print what the CSCFs logged
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image="${IMAGE:-nextg-kamailio:test}"
docker build -t "$image" --target test "$here"
# NET_ADMIN: for the addresses on the loopback of this container.
docker run --rm --network none --cap-add NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.lo.disable_ipv6=0 -e SHOW_LOG="${SHOW_LOG:-}" "$image"
