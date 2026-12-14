#!/usr/bin/env bash
# Tests of release.yml's steps after the manifest step, the way
# test-release-validated-commit.sh tests that one: each step's own shell is
# taken out of the workflow file and run in a throwaway git repository. No
# network and no GitHub: it needs git and jq only, and runs on every PR
# (ci.yml `release-images`).
#
# "Determine the previous tag", then "Generate release notes" with what it
# found (#2364). The notes cover the commits since the previous release: the
# highest X.Y.Z tag in the history of the validated commit.
#
#    1. two release tags in the history: the higher one
#    2. a pre-release tag (the rehearsal docs/ci-and-release.md describes) on
#       the validated commit: not taken, the notes list every commit since the
#       release. Taken, it left the notes empty and stopped the run
#    3. a pre-release tag one commit back: not taken. Taken, the notes listed
#       only the commit after it
#    4. a release tag on another line of history, created last: not taken
#    5. a tag that is not a version, on the validated commit: not taken
#    6. 0.9.0 and 0.10.0: 0.10.0, by version and not by text
#    7. a release tag created last, on an old commit: not taken
#    8. no release tag in the history, only a pre-release: refused
#
# "Decide whether to publish, and what", publish-gate's step (#2367). A
# dispatch with publish_only runs it for an existing tag; with dry_run too it
# makes every check and publishes nothing.
#
#    9. a pushed release tag on main: publishing is enabled, with the version,
#       latest, the revision (and in nextgcore the paired nextgsim commit)
#   10. the same tag, publish_only with dry_run: every check passes, nothing
#       is enabled, and the summary says what would be published
#   11. publish_only with dry_run, a tag that is not on main: refused, as it
#       is without dry_run
#   12. publish_only with dry_run, a pre-release tag: nothing enabled, and it
#       would not move latest
#
# Usage: test-release-steps.sh [release.yml]
#        (default: workflows/release.yml beside this script)
#        SHOW_OUTPUT=1 prints what the steps printed in every case.
set -euo pipefail

OWN=nextgcore   # this repository
PEER=nextgsim   # the other half of the pair: only named, never looked up

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WF="${1:-${HERE}/workflows/release.yml}"
[ -r "$WF" ] || { echo "no such workflow file: ${WF}" >&2; exit 2; }
T="$(mktemp -d -t release-steps-test-XXXXXX)"
trap 'rm -rf "${T}"' EXIT

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
R="${T}/repo"
g() { git -C "$R" "$@"; }
# Every commit and tag one minute after the one before, so that an order by
# creation date is the order they are made in below.
now=1765000000
tick() {
  now=$((now + 60))
  export GIT_AUTHOR_DATE="${now} +0000" GIT_COMMITTER_DATE="${now} +0000"
}

PEER_SHA=89abcdef0123456789abcdef0123456789abcdef
RUN_URL="https://github.com/NextgCoreLab/nextgcore/actions/runs/4242"

# step_script <step name> <file>: the step's `run: |` block, without its ten
# columns of indentation, and with the ${{ }} expressions the runner would
# have replaced. ${{ steps.prev.outputs.tag }} is left as @PREV@, for the run
# to fill in with what the previous step exported.
step_script() {
  awk -v name="      - name: $1" '
    $0 == name { found = 1; next }
    found && !inrun && /^      - / { exit }
    found && !inrun && $0 == "        run: |" { inrun = 1; next }
    inrun && /^ *$/ { print ""; next }
    inrun && substr($0, 1, 10) != "          " { exit }
    inrun { print substr($0, 11) }
  ' "$WF" > "$2.raw"
  if [ ! -s "$2.raw" ]; then
    echo "not ok - no step named '$1' with a run block in ${WF}"
    exit 1
  fi
  # shellcheck disable=SC2016  # the ${{ }} are the workflow's, not this shell's
  sed -e 's/\${{ inputs\.validated_run_id }}/4242/g' \
      -e 's/\${{ inputs\.paired_version }}/9.9.8/g' \
      -e "s/\\\${{ steps\\.pair\\.outputs\\.${OWN}_sha }}/${E}/g" \
      -e "s/\\\${{ steps\\.pair\\.outputs\\.${PEER}_sha }}/${PEER_SHA}/g" \
      -e "s|\\\${{ steps\\.pair\\.outputs\\.run_url }}|${RUN_URL}|g" \
      -e 's/\${{ steps\.prev\.outputs\.tag }}/@PREV@/g' "$2.raw" > "$2"
  # shellcheck disable=SC2016
  if grep -n -F '${{' "$2"; then
    echo "not ok - step '$1' uses an expression this test does not substitute"
    exit 1
  fi
}

# A repository as actions/checkout leaves it with fetch-depth 0: every commit
# and every tag is present, and `main` is at the validated commit.
#
#   A --- B --- C --- D --- E      E is the commit the manifest names
#          \
#           F                      a maintenance branch
git -c init.defaultBranch=main init -q "$R"
commit() { tick; g commit -q --allow-empty -m "$1"; }
commit 'feat: the first release'; A="$(g rev-parse HEAD)"
commit 'feat: the previous release'; B="$(g rev-parse HEAD)"
g checkout -q -b maintenance
commit 'fix: a patch on the previous release'; F="$(g rev-parse HEAD)"
g checkout -q main
commit 'feat: merged after the release'; C="$(g rev-parse HEAD)"
commit 'fix: merged after that'; D="$(g rev-parse HEAD)"
commit 'docs: validated by the nightly'; E="$(g rev-parse HEAD)"

step_script 'Determine the previous tag' "${T}/prev.sh"
step_script 'Generate release notes' "${T}/notes.sh"
echo "# ${WF}: how the previous tag is chosen:"
grep -n 'git tag' "${T}/prev.sh" | sed 's/^/#   /' || echo "#   (no git tag)"

# tags <name>=<commit>...: exactly these lightweight tags, made in this order.
tags() {
  local t
  g tag -l | while IFS= read -r t; do g tag -d "$t" > /dev/null; done
  for t in "$@"; do tick; g tag "${t%%=*}" "${t#*=}"; done
}

# run_steps: the previous-tag step, then, if it passed, the notes step with
# the tag it exported, the way the runner chains them. Sets rc (the first
# step's exit), notes_rc (the second's, or "not run") and prev (what the
# first exported); ${T}/out is what both printed, ${R}/notes.md the notes.
run_steps() {
  : > "${T}/exports"
  rm -f "${R}/notes.md"
  rc=0
  notes_rc="not run"
  (cd "$R" && GITHUB_OUTPUT="${T}/exports" \
    "$BASH" --noprofile --norc -eo pipefail "${T}/prev.sh") > "${T}/out" 2>&1 || rc=$?
  prev="$(sed -n 's/^tag=//p' "${T}/exports")"
  [ "$rc" = 0 ] || return 0
  sed "s/@PREV@/${prev}/g" "${T}/notes.sh" > "${T}/notes-run.sh"
  notes_rc=0
  (cd "$R" && GITHUB_OUTPUT=/dev/null \
    "$BASH" --noprofile --norc -eo pipefail "${T}/notes-run.sh") >> "${T}/out" 2>&1 \
    || notes_rc=$?
}

n=0
failed=0
why=""
want_rc() { [ "$rc" = "$1" ] || why="${why} exit ${rc}, not $1;"; }
want_notes_rc() {
  [ "$notes_rc" = "$1" ] || why="${why} notes step exit ${notes_rc}, not $1;"
}
want_no_exports() {
  [ ! -s "${T}/exports" ] || why="${why} exported $(tr '\n' ' ' < "${T}/exports");"
}
want_prev() { [ "$prev" = "$1" ] || why="${why} previous tag '${prev}', not '$1';"; }
want_out() { grep -q -F -- "$1" "${T}/out" || why="${why} no '$1' in the output;"; }
want_notes() {
  grep -q -F -- "$1" "${R}/notes.md" 2> /dev/null || why="${why} no '$1' in notes.md;"
}
result() {  # result <what the case shows>
  n=$((n + 1))
  if [ -z "$why" ]; then
    echo "ok ${n} - $1 (exit ${rc})"
    [ -z "${SHOW_OUTPUT:-}" ] || sed 's/^/    | /' "${T}/out"
  else
    failed=$((failed + 1))
    echo "not ok ${n} - $1:${why}"
    sed 's/^/    | /' "${T}/out"
  fi
  why=""
}

# The notes of a release whose previous release is 0.1.0: C, D and E.
since_release() {
  want_rc 0
  want_notes_rc 0
  want_prev 0.1.0
  want_notes "## Changes since 0.1.0"
  want_notes "3 commits, grouped by type"
  want_notes "* feat: merged after the release"
}

# 1
tags 0.0.1="$A" 0.1.0="$B"
run_steps
since_release
result "two release tags in the history: the higher one, and every commit since it"

# 2
tags 0.0.1="$A" 0.1.0="$B" 0.2.0-rc.1="$E"
run_steps
since_release
result "a pre-release tag on the validated commit: not the previous release"

# 3
tags 0.0.1="$A" 0.1.0="$B" 0.2.0-rc.0="$D"
run_steps
since_release
result "a pre-release tag one commit back: not the previous release"

# 4
tags 0.0.1="$A" 0.1.0="$B" 0.1.1="$F"
run_steps
since_release
result "a release tag on another line of history: not the previous release"

# 5
tags 0.0.1="$A" 0.1.0="$B" nightly-2026-12-01="$E"
run_steps
since_release
result "a tag that is not a version, on the validated commit: ignored"

# 6
tags 0.9.0="$C" 0.10.0="$D"
run_steps
want_rc 0
want_notes_rc 0
want_prev 0.10.0
want_notes "1 commits, grouped by type"
result "0.9.0 and 0.10.0: 0.10.0 is the higher version"

# 7
tags 0.1.0="$B"
tick
g tag -a -m 'tagged late' 0.0.2 "$A"
run_steps
since_release
result "a release tag created last, on an old commit: not the previous release"

# 8
tags 0.2.0-rc.1="$D"
run_steps
want_rc 1
want_out "::error::no release tag"
want_no_exports
result "no release tag in the history, only a pre-release: refused, nothing exported"

# publish-gate's step runs in a checkout of the tag, with main's history
# fetched from origin (actions/checkout, fetch-depth 0). origin is a bare
# repository here, and main is X, then the bump commit Y that release.yml
# makes, tagged 9.9.9. Z is on another branch only, and tagged 9.9.10.
#
#   X --- Y        main (origin); Y is "chore(release): <own> 9.9.9", tag 9.9.9
#    \
#     Z            a branch never merged; tag 9.9.10
O="${T}/origin.git"
P="${T}/publish"
gp() { git -C "$P" "$@"; }
git -c init.defaultBranch=main init -q --bare "$O"
git clone -q "$O" "$P" 2> /dev/null
gp checkout -q -b main
mkdir -p "${P}/docker"
# The image list and its check, as the gate reads them. The real check looks
# at the repository's daemons and Dockerfiles; it has its own CI step.
printf '{"images": [{"image": "%s-a", "base": true}, {"image": "%s-b"}]}\n' "$OWN" "$OWN" \
  > "${P}/docker/release-images.json"
printf '#!/bin/sh\nexit 0\n' > "${P}/docker/check-release-images.sh"
chmod +x "${P}/docker/check-release-images.sh"
gp add docker
tick; gp commit -q -m 'feat: validated by the nightly'
X="$(gp rev-parse HEAD)"
tick; gp commit -q --allow-empty -m "chore(release): ${OWN} 9.9.9" \
  -m "Promotes the commit pair validated by CI run 4242:" \
  -m "${OWN} ${X}, ${PEER} ${PEER_SHA} (${PEER} 9.9.8)."
Y="$(gp rev-parse HEAD)"
tick; gp tag -a -m "${OWN} 9.9.9" 9.9.9 "$Y"
tick; gp tag 9.9.9-rc.1 "$X"
gp checkout -q -b elsewhere "$X"
tick; gp commit -q --allow-empty -m 'feat: never merged'
tick; gp tag 9.9.10 HEAD
gp push -q origin main 9.9.9 9.9.9-rc.1 9.9.10 2> /dev/null

step_script 'Decide whether to publish, and what' "${T}/gate.sh"
echo "# ${WF}: publish-gate's step, what it does with DRY_RUN:"
grep -n 'DRY_RUN' "${T}/gate.sh" | sed 's/^/#   /' || echo "#   (nothing)"

# run_gate <tag> <dry run: true or false>: the step in a checkout of the tag,
# with both Docker Hub secrets set. Sets rc; ${T}/out, ${T}/exports,
# ${T}/summary.
run_gate() {
  gp checkout -q --detach "refs/tags/$1"
  : > "${T}/exports"
  : > "${T}/summary"
  rc=0
  (cd "$P" && GITHUB_OUTPUT="${T}/exports" GITHUB_STEP_SUMMARY="${T}/summary" \
    VERSION="$1" HAS_USERNAME=true HAS_TOKEN=true DRY_RUN="$2" \
    "$BASH" --noprofile --norc -eo pipefail "${T}/gate.sh") > "${T}/out" 2>&1 || rc=$?
}
want_export() { grep -q -x -F -- "$1" "${T}/exports" || why="${why} no export '$1';"; }
want_exports_only() {  # want_exports_only <line>: that line and nothing else
  [ "$(cat "${T}/exports")" = "$1" ] || why="${why} exported $(tr '\n' ' ' < "${T}/exports");"
}
want_summary() { grep -q -F -- "$1" "${T}/summary" || why="${why} no '$1' in the summary;"; }

# 9
run_gate 9.9.9 false
want_rc 0
want_export "enabled=true"
want_export "version=9.9.9"
want_export "latest=true"
want_export "revision=${Y}"
[ "$OWN" != nextgcore ] || want_export "nextgsim_sha=${PEER_SHA}"
result "a pushed release tag on main: publishing enabled"

# 10
run_gate 9.9.9 true
want_rc 0
want_exports_only "enabled=false"
want_out "Would publish 2 images as 9.9.9 (latest: true) from ${Y}"
want_summary "DRY RUN"
result "publish_only with dry_run: every check passes, nothing is enabled"

# 11
run_gate 9.9.10 true
want_rc 1
want_out "is not on main"
want_no_exports
result "publish_only with dry_run, a tag that is not on main: refused"

# 12
run_gate 9.9.9-rc.1 true
want_rc 0
want_exports_only "enabled=false"
want_out "(latest: false)"
result "publish_only with dry_run, a pre-release tag: nothing enabled, latest stays"

echo "1..${n}"
if [ "$failed" -ne 0 ]; then
  echo "${failed} of ${n} failed"
  exit 1
fi
echo "all ${n} passed"
