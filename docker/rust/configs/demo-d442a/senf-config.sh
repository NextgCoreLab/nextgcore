#!/bin/sh
# senf's config for the sensing demos' compose stacks: senf.yaml with the run's
# demo modes, on stdout. docker-compose.demo-d442a.yml's senf entrypoint runs it
# (nextgsim#469 C7), and docker-compose.demo-d442s.yml on top of it
# (nextgsim#451 N3); senfd's tests run it for every mode.
#
#   senf-config.sh <senf.yaml> > /tmp/senf.yaml
#
# senf.yaml's demo: block is last, its d442a mode on the one `    mode: honest`
# line.
#
# D442A_SENF_MODE (default honest)
#   off       the file from `demo:` to the end is cut: no demo block at all
#   <mode>    written on that line; senfd refuses a mode it does not know
# D442S_SENF_MODE (unset on the d442a stack: the output is the d442a one, byte
# for byte)
#   off           no d442s block
#   off-disabled  the d442s block with `enabled: false`
#   off-kill      the d442s block, and the demo kill switch (`demo.enabled:
#                 false`): every demo off, d442a included
#   <mode>        the d442s block with `enabled: true` and that mode (hints,
#                 no-hints; senfd refuses any other)
# With D442A_SENF_MODE=off and d442s on, the demo: block holds d442s alone,
# which senfd refuses (d442s requires d442a).
set -eu

[ $# -eq 1 ] || { echo "usage: $0 <senf.yaml>" >&2; exit 2; }
src=$1
d442a=${D442A_SENF_MODE:-honest}
d442s=${D442S_SENF_MODE:-}

# The kill switch: demo.enabled, the one 2-space `enabled:` line under demo:.
kill=true
[ "$d442s" != off-kill ] || kill=false

if [ "$d442a" = off ]; then
    sed '/^demo:/,$d' "$src"
else
    sed -e "s/^    mode: honest\$/    mode: $d442a/" \
        -e "/^demo:\$/,\$ s/^  enabled: true\$/  enabled: $kill/" "$src"
fi

d442s_block() { # <enabled> <mode>
    printf '  d442s-sense-to-connect:\n    enabled: %s\n    mode: %s\n' "$1" "$2"
}
case "$d442s" in
    "" | off) ;;
    *)
        # d442a off cut the demo: block; d442s still needs one to sit under.
        if [ "$d442a" = off ]; then printf 'demo:\n  enabled: %s\n' "$kill"; fi
        case "$d442s" in
            off-disabled) d442s_block false hints ;;
            off-kill) d442s_block true hints ;;
            *) d442s_block true "$d442s" ;;
        esac
        ;;
esac
