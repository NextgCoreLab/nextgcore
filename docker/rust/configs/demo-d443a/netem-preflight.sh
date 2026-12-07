#!/bin/sh
# D443A netem preflight (nextgsim#580): set a netem qdisc on eth0 and remove it
# again, and fail loudly, by name, when this container lacks NET_ADMIN or the
# host kernel lacks the sch_netem module. The demo's acts are netem (the EASes'
# emulated distance, Act 2, Act 3), so without either it cannot run: a CI job
# runs this first (`docker compose run --rm --no-deps --entrypoint sh eas-local
# /etc/d443a/netem-preflight.sh`), and eas-entry.sh and gnb-netem run it at
# start. `replace`, not `add`: a qdisc left from an earlier start is no failure.
# Usage: netem-preflight.sh [<who>]
set -u
who="${1:-$(hostname)}"
if out=$(tc qdisc replace dev eth0 root netem delay 1ms 2>&1); then
  tc qdisc del dev eth0 root 2>/dev/null || true
  echo "D443A netem preflight: ok (${who}: NET_ADMIN and sch_netem)"
  exit 0
fi
case "${out}" in
  *"Operation not permitted"*)
    why="NET_ADMIN missing: this container may not change qdiscs (cap_add: NET_ADMIN)" ;;
  *"qdisc kind is unknown"*|*"No such file or directory"*)
    why="sch_netem missing: the host kernel has no netem qdisc (modprobe sch_netem on the host)" ;;
  *)
    why="tc could not set a netem qdisc" ;;
esac
echo "D443A netem preflight FAILED (${who}): ${why}. tc said: ${out}" >&2
exit 1
