#!/bin/sh
# The D443A gNB (nextgsim#471). With D443_NETEM=relay, the default, its N3 runs
# behind the n3-relay service (n3-relay.sh, nextgsim#795): the demo: and n3_relay
# blocks are added here, so gnb.yaml stays the same for both. With `required`
# (netem) the gNB runs gnb.yaml as it is, with no demo block.
set -eu
f=/tmp/gnb.yaml
cp /etc/d443a/gnb.yaml "$f"
case "${D443_NETEM:-relay}" in
  relay)
    : "${D443A_MODE:?}"
    if grep -qE '^(n3_relay|demo):' "$f"; then echo "gnb.yaml already has n3_relay: or demo:" >&2; exit 1; fi
    cat >>"$f" <<YAML

n3_relay:
  bind_ip: 127.0.0.1
  uplink: 127.0.0.1:2153
demo:
  enabled: true
  d443a-edge-budget:
    enabled: true
    mode: ${D443A_MODE}
YAML
    ;;
  required) ;;
  *) echo "D443A gnb: D443_NETEM=\"${D443_NETEM}\": relay or required" >&2; exit 1 ;;
esac
exec nr-gnb -c "$f"
