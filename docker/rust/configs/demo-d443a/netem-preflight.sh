#!/bin/sh
# D443A netem preflight (nextgsim#580): set a netem qdisc on a throwaway veth
# pair created for the probe, delete the pair, and fail loudly, by name, when
# this container lacks NET_ADMIN or the host kernel lacks the sch_netem module.
# The demo's acts are netem (the EASes' emulated distance, Act 2, Act 3), so
# without either it cannot run: a CI job runs this first (`docker compose run
# --rm --no-deps --entrypoint sh eas-local /etc/d443a/netem-preflight.sh`), and
# eas-entry.sh and gnb-netem run it at start.
#
# Non-destructive: it never touches eth0's qdiscs. gnb-netem shares the gNB's
# network namespace, so a probe on eth0 would remove Act 3's live netem if
# gnb-netem were recreated mid-run (R1 on nextgcore#2307). The veth module is
# the one Docker itself uses for every container, so it is always there.
# Usage: netem-preflight.sh [<who>]
set -u
who="${1:-$(hostname)}"
probe="d4np$$"   # with its peer, within IFNAMSIZ (15) for any PID
cleanup() { ip link del "${probe}" 2>/dev/null || true; }
named() {
  case "$1" in
    *"Operation not permitted"*)
      echo "NET_ADMIN missing: this container may not change links or qdiscs (cap_add: NET_ADMIN)" ;;
    *"qdisc kind is unknown"*|*"No such file or directory"*)
      echo "sch_netem missing: the host kernel has no netem qdisc (modprobe sch_netem on the host)" ;;
    *)
      echo "tc could not set a netem qdisc" ;;
  esac
}
if ! out=$(ip link add "${probe}" type veth peer name "${probe}x" 2>&1); then
  echo "D443A netem preflight FAILED (${who}): $(named "${out}"). ip said: ${out}" >&2
  exit 1
fi
if out=$(tc qdisc add dev "${probe}" root netem delay 1ms 2>&1); then
  cleanup
  echo "D443A netem preflight: ok (${who}: NET_ADMIN and sch_netem, on a throwaway veth)"
  exit 0
fi
cleanup
echo "D443A netem preflight FAILED (${who}): $(named "${out}"). tc said: ${out}" >&2
exit 1
