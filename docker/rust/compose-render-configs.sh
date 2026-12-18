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
#   DEST    the directory to fill. A stack re-rendered on another NET keeps
#           no stale file: what the sources no longer make goes.
#   mkdir:DIR  an empty DEST/DIR: a mount point another volume is mounted on
#           (certs, hnet, cca-trusted) inside a read-only one.
#   SOURCE  a file (copied to DEST/<its name>) or a directory (its contents
#           copied into DEST, recursively).
#
# compose re-runs this one-shot on every `up` without --no-deps, while the NFs
# run (#2463). Every NF mounts DEST read-only and other volumes on its mkdir:
# directories, and some bind-mount single files over rendered ones: removing
# or renaming such a path in DEST detaches those mounts in every running
# container. So DEST is never emptied. The tree is rendered into a scratch
# directory first, then DEST is brought to it: a mkdir: directory is made if
# it is missing and otherwise left as it is (its contents too); an unchanged
# file is left alone; a changed file is replaced in one rename; what the
# sources no longer make is removed.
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

# is_kept REL: REL is one of the mkdir: directories ($kept) or inside one.
is_kept() {
    local k
    for k in ${kept[@]+"${kept[@]}"}; do
        [[ "$1" == "$k" || "$1" == "$k"/* ]] && return 0
    done
    return 1
}

# sync STAGE DEST: bring DEST to STAGE without touching what is unchanged.
sync_dest() {
    local stage="$1" dest="$2" rel
    # What the sources no longer make (or make as another kind) goes first.
    # A mkdir: directory, and whatever is under it, is never removed.
    while IFS= read -r rel; do
        rel="${rel#./}"
        is_kept "$rel" && continue
        [[ -e "$dest/$rel" || -L "$dest/$rel" ]] || continue
        if [[ -d "$stage/$rel" && ! -L "$stage/$rel" ]]; then
            [[ -d "$dest/$rel" && ! -L "$dest/$rel" ]] && continue
        elif [[ -f "$stage/$rel" && ! -L "$stage/$rel" ]]; then
            [[ -f "$dest/$rel" && ! -L "$dest/$rel" ]] && continue
        fi
        rm -rf "${dest:?}/$rel"
    done < <(cd "$dest" && find . -mindepth 1 | LC_ALL=C sort)
    # Then the directories (parents first), then the files.
    while IFS= read -r rel; do
        rel="${rel#./}"
        if [[ ! -d "$dest/$rel" || -L "$dest/$rel" ]]; then
            rm -rf "${dest:?}/$rel"
            mkdir "$dest/$rel"
        fi
        chmod 0755 "$dest/$rel"
    done < <(cd "$stage" && find . -mindepth 1 -type d | LC_ALL=C sort)
    while IFS= read -r rel; do
        rel="${rel#./}"
        if cmp -s "$stage/$rel" "$dest/$rel"; then
            chmod 0644 "$dest/$rel"
            continue
        fi
        cp "$stage/$rel" "$dest/$rel.render"
        chmod 0644 "$dest/$rel.render"
        mv -f "$dest/$rel.render" "$dest/$rel"
        changed=$((changed + 1))
    done < <(cd "$stage" && find . -type f | LC_ALL=C sort)
    chmod 0755 "$dest"
}

# render DEST ITEM...: fill DEST from the ITEMs (mkdir:DIR or SOURCE).
render() {
    local dest="$1" item n=0 f stage total changed=0; shift
    kept=()
    [[ -d "$dest" ]] || die "$dest is not a directory (the volume to fill)"
    [[ $# -gt 0 ]] || die "$dest: nothing to render into it"
    for item in "$@"; do
        [[ "$item" == mkdir:* || -e "$item" ]] || die "$item does not exist"
    done
    stage="$(mktemp -d "${TMPDIR:-/tmp}/configs.XXXXXX")"
    stage_dir="$stage"
    for item in "$@"; do
        case "$item" in
            mkdir:*)
                kept+=("${item#mkdir:}")
                mkdir -p "$stage/${item#mkdir:}" ;;
            *)
                if [[ -d "$item" ]]; then
                    cp -R "$item/." "$stage/"
                else
                    cp "$item" "$stage/"
                fi ;;
        esac
    done
    find "$stage" -type d -exec chmod 0755 {} +
    find "$stage" -type f -exec chmod 0644 {} +
    if [[ -n "$pat" ]]; then
        # -I: text files only. A file with no match is left as copied.
        while IFS= read -r f; do
            sed -E "${prog[@]}" "$f" >"$f.render"
            mv -f "$f.render" "$f"
            n=$((n + 1))
        done < <(grep -rlIE "(^|[^0-9.])($pat)\\." "$stage" || true)
        find "$stage" -type f -exec chmod 0644 {} +
    fi
    sync_dest "$stage" "$dest"
    total="$(find "$stage" -type f | wc -l | tr -d ' ')"
    rm -rf "$stage"
    stage_dir=""
    echo "configs: $dest: $total files on $NET.0/24${moves:+ ($moves)} ($n rewritten); $changed written, $((total - changed)) unchanged"
}

# A failed render leaves no scratch directory behind.
stage_dir=""
trap '[[ -z "$stage_dir" ]] || rm -rf "$stage_dir"' EXIT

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
