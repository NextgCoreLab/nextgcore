#!/bin/sh
# d443f-mode.sh <template>: print a D443F config template (configs/demo-d443f/
# *.yaml.in) for the run's D443F_MODE (nextgsim#476).
#
#   D443F_MODE=colocated-eas | sessions | <any other>   @MODE@ is the mode. An
#       unknown one is passed through, so the NF refuses it at startup
#       (UnknownMode), which the check's `gates` arm asserts.
#   D443F_MODE=off   the lines between `# d443f: begin` and `# d443f: end` are
#       dropped: smfd's and upfd's whole demo: block, and the d443f entry of
#       eesd's and the EASes' (D443A's `static` stays). No demo can register a
#       mode named off, so off can only mean the demo is not there.
#
# Fails on a template without exactly one begin/end pair, so a marker lost in
# an edit cannot leave a d443f block in an `off` run.
set -eu
t="${1:?usage: d443f-mode.sh <template>}"
mode="${D443F_MODE:?D443F_MODE is not set}"
b="$(grep -c '^# d443f: begin' "$t" || true)"
e="$(grep -c '^# d443f: end$' "$t" || true)"
if [ "$b" != 1 ] || [ "$e" != 1 ]; then
  echo "d443f-mode.sh: $t has $b begin and $e end markers, not one each" >&2
  exit 1
fi
case "$mode" in
  off) sed '/^# d443f: begin/,/^# d443f: end$/d' "$t" ;;
  *[!a-z0-9-]* | '') echo "d443f-mode.sh: D443F_MODE='$mode' is not [a-z0-9-]+" >&2; exit 1 ;;
  *) sed "s/@MODE@/$mode/" "$t" ;;
esac
