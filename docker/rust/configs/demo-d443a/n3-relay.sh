#!/bin/sh
# Act 3's N3 delay (nextgsim#795), as patches/gnb-n3-relay.yaml does it in the
# Kubernetes overlay. In the gnb container's network namespace, with no
# capability: the relay owns the gNB's N3 address, and the gNB (gnb-entry.sh)
# binds loopback behind it.
#
#   upfd --DL--> <gNB address>:2152 [n3-dl] --> 127.0.0.1:2152 gNB
#   upfd <------ [n3-ul] 127.0.0.1:2153 <--UL-- gNB
#
# 0 ms from the start; Act 3 sets 10 ms each way over the control socket (the
# compose file's act commands). With D443_NETEM=required it idles.
set -eu
: "${N3_GNB:?}" "${N3_UPF:?}"
case "${D443_NETEM:-relay}" in
  relay)
    exec nr-delay-relay \
      --route "name=n3-dl,proto=udp,listen=${N3_GNB}:2152,target=127.0.0.1:2152,delay_ms=0" \
      --route "name=n3-ul,proto=udp,listen=127.0.0.1:2153,target=${N3_UPF}:2152,delay_ms=0" \
      --control 127.0.0.1:9478
    ;;
  required)
    echo "D443A n3-relay: D443_NETEM=required, no relay"
    trap 'exit 0' TERM
    while :; do sleep 3600 & wait $!; done
    ;;
  *) echo "D443A n3-relay: D443_NETEM=\"${D443_NETEM}\": relay or required" >&2; exit 1 ;;
esac
