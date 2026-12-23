#!/usr/bin/env bash
# The version bump of a release, #2597: sets the workspace version and what
# records it, in the directory it is run in (the root of a checkout).
#
#   - `[workspace.package] version` in src/Cargo.toml. Every crate with
#     `version.workspace = true` inherits it.
#   - each lock file in LOCKS: the `version` line of those crates' own entries,
#     as cargo would rewrite it. Without this every `--locked` build of the
#     release fails.
#   - `appVersion` in the Helm chart.
#
# A crate with a version of its own, a crate from a registry and a vendored
# crate keep theirs. Nothing is resolved, so no dependency can move: the script
# edits version lines only, checks that, and needs no network and no cargo.
#
# release.yml runs it twice: to make the bump commit, and to recognise one that
# an earlier run left without a tag, by making the same bump again on the
# validated commit and comparing the result with that commit. So the same tree
# and version must always give the same result.
#
# Usage: bump-release-version.sh <X.Y.Z>
#        bump-release-version.sh --files   the files it changes, one per line,
#                                          in git's order
set -euo pipefail
export LC_ALL=C

MANIFEST=src/Cargo.toml
LOCKS=(src/Cargo.lock src/fuzz/Cargo.lock)   # the first is the workspace's own: it lists every member
CHART=deploy/helm/nextgcore/Chart.yaml

if [ "${1:-}" = --files ]; then
  printf '%s\n' "$MANIFEST" "${LOCKS[@]}" "$CHART" | sort
  exit 0
fi
new="${1:-}"
[[ "$new" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
  || { echo "::error::the version to release is not X.Y.Z"; exit 2; }

T="$(mktemp -d -t release-bump-XXXXXX)"
trap 'rm -rf "${T}"' EXIT
die() { echo "::error::version bump: $1"; exit 1; }

# only_these_lines <file> <edited copy> <line out> <line in> <how many>: the
# edit replaced that many lines, each <line out> by <line in>, and did nothing
# else. Read from diff, not from the awk that made the edit.
only_these_lines() {
  local rc=0 want i
  diff "$1" "$2" > "${T}/diff" || rc=$?
  [ "$rc" -le 1 ] || die "cannot compare $1 with its edited copy"
  want="$(for ((i = 0; i < $5; i++)); do printf '< %s\n> %s\n' "$3" "$4"; done | sort)"
  if [ "$(grep '^[<>\\]' "${T}/diff" | sort)" != "$want" ]; then
    cat "${T}/diff"
    die "the edit of $1 is not $5 version lines"
  fi
}

# The [workspace.package] section's own version line.
old="$(awk '
  /^\[/ { p = ($0 == "[workspace.package]") }
  p && /^version = "[^"]*"$/ { print substr($0, 12, length($0) - 12); exit }
' "$MANIFEST")"
[ -n "$old" ] || die "no version line in [workspace.package] of ${MANIFEST}"
[ "$old" != "$new" ] || die "${MANIFEST} already declares ${new}: nothing to bump"

awk -v v="$new" '
  /^\[/ { p = ($0 == "[workspace.package]") }
  p && !done && /^version = "[^"]*"$/ { print "version = \"" v "\""; done = 1; next }
  { print }
' "$MANIFEST" > "${T}/manifest"
only_these_lines "$MANIFEST" "${T}/manifest" "version = \"${old}\"" "version = \"${new}\"" 1

# The crates that inherit the version, by package name.
find "$(dirname "$MANIFEST")" \( -name target -o -name .git \) -prune \
  -o -name Cargo.toml -type f -print | sort > "${T}/manifests"
while IFS= read -r f; do
  awk '
    /^\[/ { p = ($0 == "[package]") }
    p && /^name = "[^"]*"$/ { name = substr($0, 9, length($0) - 9) }
    p && /^version\.workspace = true$/ { inherits = 1 }
    END { if (inherits) print name }
  ' "$f"
done < "${T}/manifests" | sort > "${T}/members"
[ -s "${T}/members" ] || die "no crate inherits the workspace version"
[ -z "$(uniq -d "${T}/members")" ] || die "two crates have one name: $(uniq -d "${T}/members" | tr '\n' ' ')"

# An entry of a lock file runs from [[package]] to the next one. A crate of
# this repository has no `source` line, and its entry must be at the old
# version: anything else is a lock that was stale before the bump, which
# setting a version would hide.
i=0
for lock in "${LOCKS[@]}"; do
  awk -v old="$old" -v new="$new" -v seen="${T}/seen" -v stale="${T}/stale" '
    function flush(  k) {
      if (name in member && !source) {
        print name > seen
        if (version == old) line[at] = "version = \"" new "\""
        else print name " " version > stale
      }
      for (k = 1; k <= n; k++) print line[k]
      n = 0; at = 0; name = ""; version = ""; source = 0
    }
    BEGIN { printf "" > seen; printf "" > stale }
    NR == FNR { member[$0] = 1; next }
    $0 == "[[package]]" { flush() }
    { line[++n] = $0 }
    /^name = "/ { name = substr($0, 9, length($0) - 9) }
    /^version = "/ { version = substr($0, 12, length($0) - 12); at = n }
    /^source = / { source = 1 }
    END { flush() }
  ' "${T}/members" "$lock" > "${T}/lock.${i}"
  [ ! -s "${T}/stale" ] || die "${lock} is stale before the bump: $(tr '\n' ' ' < "${T}/stale")is not at ${old}"
  [ -s "${T}/seen" ] || die "${lock} lists no crate that inherits the workspace version"
  [ -z "$(sort "${T}/seen" | uniq -d)" ] || die "${lock} lists a crate twice"
  if [ "$i" -eq 0 ] && [ "$(sort "${T}/seen")" != "$(cat "${T}/members")" ]; then
    die "${lock} does not list every crate that inherits the workspace version"
  fi
  only_these_lines "$lock" "${T}/lock.${i}" "version = \"${old}\"" "version = \"${new}\"" \
    "$(($(wc -l < "${T}/seen")))"
  echo "${lock}: $(($(wc -l < "${T}/seen"))) crates from ${old} to ${new}"
  i=$((i + 1))
done

# The Helm chart's appVersion is the version of the images a release publishes.
# The chart's own `version` is not the release's, and stays.
app="$(sed -n 's/^appVersion: "\([^"]*\)"$/\1/p' "$CHART")"
[ "$(grep -c '^appVersion:' "$CHART")" = 1 ] && [ -n "$app" ] \
  || die "${CHART} has no single appVersion: \"...\" line"
sed "s/^appVersion: .*/appVersion: \"${new}\"/" "$CHART" > "${T}/chart"
if [ "$app" != "$new" ]; then
  only_these_lines "$CHART" "${T}/chart" "appVersion: \"${app}\"" "appVersion: \"${new}\"" 1
fi
echo "${CHART}: appVersion from ${app} to ${new}"

# Every edit is made and checked: write them, keeping the files' modes.
cat "${T}/manifest" > "$MANIFEST"
i=0
for lock in "${LOCKS[@]}"; do
  cat "${T}/lock.${i}" > "$lock"
  i=$((i + 1))
done
cat "${T}/chart" > "$CHART"
echo "${MANIFEST} now declares ${new}"
