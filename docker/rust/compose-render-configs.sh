#!/usr/bin/env bash
# compose-render-configs.sh: a compose stack's configs, moved to its own /24
# (#2337).
#
# The NF configs under configs/5gc/ and nextgsim's config/ name the base
# stack's addresses, 172.23.0.0/24. A stack that runs on another /24 (so that
# it can run beside the base stack, or a second copy of itself) gets them
# rendered by its one-shot `configs` service (docker-compose.demo-n2ho.yml)
# into its own volumes, which its NFs, gNBs and UE mount instead:
#
#   compose-render-configs.sh NET [FROM=TO ...] DEST [mkdir:DIR ...] SOURCE ... [-- DEST ...]
#
#   NET     the first three octets of the stack's /24 (a.b.c). Every address
#           a.b.c.d that is on 172.23.0.0/24 in a source moves to NET.d; with
#           NET=172.23.0 the copies are byte for byte the sources.
#   FROM=TO another /24 the stack moves, the same way (a.b.c=d.e.f): a demo's
#           data network (docker-compose.demo-d443a.yml's dn, 10.60.0=...).
#           All moves are made at once, so one /24 moved onto another's old
#           one is not moved twice. Two /24s moved onto one are refused.
#   DEST    the directory to fill. What was in it goes first, so a stack
#           re-rendered on another NET keeps no stale file; but each mkdir:DIR
#           directory itself stays (its contents go), see below.
#   mkdir:DIR  an empty DEST/DIR: a mount point another volume is mounted on
#           (certs, hnet, cca-trusted) inside a read-only one. DIR is one path
#           component. A re-render (`docker compose up` without --no-deps
#           re-runs the one-shot under running NFs) keeps the directory, its
#           inode, because removing a mount point detaches the volume mounted
#           on it in every running container: the NRF then saw an empty
#           cca-trusted and the EES stand-in lost its certificate (#2463).
#   SOURCE  a file (copied to DEST/<its name>) or a directory (its contents
#           copied into DEST, recursively).
#
# Only text files are rewritten; a match needs a non-digit, non-dot before
# 172.23.0. (so 1172.23.0.5 or 10.172.23.0.5 stays), and so for each FROM. Files are 0644 and
# directories 0755, owned by whoever runs this (root in the service), so the
# NFs' non-root users read them. Runs under bash 3.2 with BSD tools too
# (test-compose-render-configs.sh).
set -euo pipefail
umask 022

BASE=172.23.0
die() { echo "configs: $*" >&2; exit 1; }

[[ $# -ge 3 ]] || die "usage: compose-render-configs.sh NET [FROM=TO ...] DEST [mkdir:DIR ...] SOURCE ... [-- DEST ...]"
octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
net_re="^$octet\.$octet\.$octet$"
NET="$1"; shift
[[ "$NET" =~ $net_re ]] || die "NET '$NET' is not the first three octets of a /24 (a.b.c)"
# The moves, FROM TO pairs: 172.23.0 -> NET, then each FROM=TO. A move onto
# itself is no move.
froms=("$BASE"); tos=("$NET")
while [[ $# -gt 0 && "$1" == *=* ]]; do
    from="${1%%=*}" to="${1#*=}"
    [[ "$from" =~ $net_re && "$to" =~ $net_re ]] \
        || die "'$1' is not FROM=TO, each the first three octets of a /24 (a.b.c=d.e.f)"
    for f in "${froms[@]}"; do [[ "$f" != "$from" ]] || die "$from is moved twice"; done
    froms+=("$from"); tos+=("$to")
    shift
done
for ((i = 0; i < ${#tos[@]}; i++)); do
    for ((j = i + 1; j < ${#tos[@]}; j++)); do
        [[ "${tos[i]}" != "${tos[j]}" ]] \
            || die "${froms[i]}.0/24 and ${froms[j]}.0/24 would both move to ${tos[i]}.0/24"
    done
done
# One sed program for every move that is one: each FROM first to a marker
# (\001<i>\001, a byte no config holds), then each marker to its TO, so no
# address is moved twice. And a grep pattern for the files to rewrite.
prog=() pat="" moves=""
for ((i = 0; i < ${#froms[@]}; i++)); do
    [[ "${froms[i]}" != "${tos[i]}" ]] || continue
    re="$(printf '%s' "${froms[i]}" | sed 's/\./\\./g')"
    prog+=(-e "s/(^|[^0-9.])$re\\./\\1"$'\001'"$i"$'\001'"/g")
    pat="${pat:+$pat|}$re"
    moves="${moves:+$moves, }${froms[i]}.0/24 -> ${tos[i]}.0/24"
done
for ((i = 0; i < ${#froms[@]}; i++)); do
    [[ "${froms[i]}" != "${tos[i]}" ]] || continue
    prog+=(-e "s/"$'\001'"$i"$'\001'"/${tos[i]}./g")
done

# render DEST ITEM...: fill DEST from the ITEMs (mkdir:DIR or SOURCE).
render() {
    local dest="$1" item n=0 f entry keep="/"; shift
    [[ -d "$dest" ]] || die "$dest is not a directory (the volume to fill)"
    [[ $# -gt 0 ]] || die "$dest: nothing to render into it"
    for item in "$@"; do
        case "$item" in
            mkdir:*)
                f="${item#mkdir:}"
                [[ -n "$f" && "$f" != */* && "$f" != . && "$f" != .. ]] \
                    || die "'$item': DIR is one path component (a mount point directly in DEST)"
                keep="$keep$f/" ;;
            *) [[ -e "$item" ]] || die "$item does not exist" ;;
        esac
    done
    # Everything in DEST goes but the mkdir: directories, which are emptied in
    # place: each is a mount point in the running NFs (#2463).
    while IFS= read -r -d '' entry; do
        if [[ "$keep" == */"${entry##*/}"/* && -d "$entry" && ! -L "$entry" ]]; then
            find "$entry" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
        else
            rm -rf "$entry"
        fi
    done < <(find "$dest" -mindepth 1 -maxdepth 1 -print0)
    for item in "$@"; do
        case "$item" in
            mkdir:*) mkdir -p "$dest/${item#mkdir:}" ;;
            *)
                if [[ -d "$item" ]]; then
                    cp -R "$item/." "$dest/"
                else
                    cp "$item" "$dest/"
                fi ;;
        esac
    done
    find "$dest" -type d -exec chmod 0755 {} +
    find "$dest" -type f -exec chmod 0644 {} +
    if [[ -n "$pat" ]]; then
        # -I: text files only. A file with no match is left as copied.
        while IFS= read -r f; do
            sed -E "${prog[@]}" "$f" >"$f.render"
            chmod 0644 "$f.render"
            mv -f "$f.render" "$f"
            n=$((n + 1))
        done < <(grep -rlIE "(^|[^0-9.])($pat)\\." "$dest" || true)
    fi
    echo "configs: $dest: $(find "$dest" -type f | wc -l | tr -d ' ') files on $NET.0/24${moves:+ ($moves)} ($n rewritten)"
}

group=()
dest=""
for arg in "$@" --; do
    if [[ "$arg" == -- ]]; then
        [[ -n "$dest" ]] || die "an empty group: DEST and its sources are missing"
        render "$dest" ${group[@]+"${group[@]}"}
        dest=""; group=()
    elif [[ -z "$dest" ]]; then
        dest="$arg"
    else
        group+=("$arg")
    fi
done
