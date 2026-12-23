#!/usr/bin/env bash
# Tests of release.yml's steps other than the manifest step, the way
# test-release-validated-commit.sh tests that one: each step's own shell is
# taken out of the workflow file and run in a throwaway directory or git
# repository. No network and no GitHub: `gh` and `docker` are stand-ins that
# answer from files the cases write. It needs git, jq, zip and cargo (any
# recent one; it only reads lock files), and runs on every PR (ci.yml
# `release-images`).
#
# The whole file (nextgcore #2400): no `run:` script reads a ${{ }} expression. GitHub
# pastes an expression into the script text before bash reads it, so a
# dispatch input with a quote in it would run as commands. The inputs reach
# the scripts as environment variables instead.
#
# "Check the dispatch and its inputs", the release job's first step. Releases
# are cut from main only (nextgcore #2365); version and paired_version are X.Y.Z with
# no leading zeros, validated_run_id is digits (nextgcore #2400). Refused: a dispatch on
# another branch or on a tag; v0.2.0, 0.2, 0.2.0-rc.1, 0.02.0, a version with
# a trailing newline, one that breaks out of quotes; a run id or a
# paired_version of another form. A refusal runs nothing and does not print
# the value.
#
# "Refuse to re-release an existing tag": an existing tag is refused, a new
# one passes.
#
# "Check the validating run" (nextgcore #2365). The run must be a ci.yml run of
# nextgcore, on main, from the nightly (schedule) or a manual run
# (workflow_dispatch), finished green; its head_sha is exported. Refused: a
# push or pull_request run (a fork's main included), a run on another branch
# or repository, a run of another workflow, a failed or unfinished run, a
# head_sha that is not a full sha, a run GitHub does not know, an empty or
# non-JSON answer.
#
# nextgsim only, "Fetch the validated-pair manifest from nextgcore": only
# validated-pair.json is taken out of the artifact; an artifact without it,
# or no artifact, is refused.
#
# "Determine the previous tag", then "Generate release notes" with what it
# found (nextgcore #2364). The notes cover the commits since the previous release: the
# highest X.Y.Z tag in the history of the validated commit. Not taken: a
# pre-release tag on the validated commit or before it, a release tag on
# another line of history or created late on an old commit, a tag that is not
# a version, v0.2.0. 0.10.0 is above 0.9.0. Refused: no X.Y.Z tag at all.
#
# "Decide whether to publish, and what", publish-gate's step. A pushed
# release tag on its bump commit on main is published, with latest when it is
# the highest release on main (nextgcore #2399): not for an older release, nor when a
# higher one is on main (by version order), and a higher tag that is not on
# main does not count. A dispatch (publish_only) on another branch is refused
# (nextgcore #2365). A release tag on an ordinary commit, or on another version's bump
# commit, is refused (nextgsim #679). With dry_run (nextgcore #2367) every
# check is still made, a failing image-list check and an image list jq
# cannot read included, and nothing is enabled; an empty DRY_RUN is a dry
# run.
#
# "Tag every image latest", publish-latest's step: latest is moved only when
# the version is still the highest release on main at that moment (nextgcore
# #2399; the gate's decision is an hour old, or older on a re-run). Every
# image is moved; when one fails, the error and the summary name the images
# already moved (nextgsim #679). The version's tag deleted meanwhile: not
# moved; no release tag on main at all: not moved. main cannot be fetched:
# fails, nothing moved.
#
# "Bump the workspace version" (#2597), then "Commit, tag and publish" on what it
# left. The bump changes the version of the crates that inherit it in the
# manifest and in every lock file, as cargo would, and the commit carries all
# of it. Refused: a lock file stale before the bump or without one of the
# crates, one cargo does not accept with --locked, any other tracked file
# changed, a version the tree already declares. This repository's own tree is
# bumped too, in a copy, and no lock file may be left at the old version.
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
# shellcheck source=.github/release-test-tree.sh
. "${HERE}/release-test-tree.sh"

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
# Every commit and tag one minute after the one before, so that an order by
# creation date is the order they are made in below.
now=1765000000
tick() {
  now=$((now + 60))
  export GIT_AUTHOR_DATE="${now} +0000" GIT_COMMITTER_DATE="${now} +0000"
}

PEER_SHA=89abcdef0123456789abcdef0123456789abcdef
RUN_URL="https://github.com/NextgCoreLab/nextgcore/actions/runs/4242"
# The environment variables the steps read the pair from.
OWN_SHA_VAR="$(printf '%s' "$OWN" | tr '[:lower:]' '[:upper:]')_SHA"
PEER_SHA_VAR="$(printf '%s' "$PEER" | tr '[:lower:]' '[:upper:]')_SHA"

# step_script <step name> <file>: the step's `run: |` block, without its ten
# columns of indentation. It must read no ${{ }} expression: the values come
# from the environment each case sets.
step_script() {
  awk -v name="      - name: $1" '
    $0 == name { found = 1; next }
    found && !inrun && /^      - / { exit }
    found && !inrun && $0 == "        run: |" { inrun = 1; next }
    inrun && /^ *$/ { print ""; next }
    inrun && substr($0, 1, 10) != "          " { exit }
    inrun { print substr($0, 11) }
  ' "$WF" > "$2"
  if [ ! -s "$2" ]; then
    echo "not ok - no step named '$1' with a run block in ${WF}"
    exit 1
  fi
  # shellcheck disable=SC2016  # the ${{ }} are the workflow's, not this shell's
  if grep -n -F '${{' "$2"; then
    echo "not ok - step '$1' reads a \${{ }} expression in its script"
    exit 1
  fi
}

# run_step <dir> <script> [NAME=value ...]: the script as the runner runs a
# step, in <dir>, with these variables set. Sets rc; ${T}/out is what it
# printed, ${T}/exports what it wrote to GITHUB_OUTPUT, ${T}/summary to
# GITHUB_STEP_SUMMARY. The stand-ins in ${T}/bin come first on PATH.
run_step() {
  local dir="$1" script="$2"
  shift 2
  : > "${T}/exports"
  : > "${T}/summary"
  rc=0
  (cd "$dir" && env PATH="${T}/bin:${PATH}" GITHUB_OUTPUT="${T}/exports" \
    GITHUB_STEP_SUMMARY="${T}/summary" "$@" \
    "$BASH" --noprofile --norc -eo pipefail "$script") > "${T}/out" 2>&1 || rc=$?
}

n=0
failed=0
why=""
want_rc() { [ "$rc" = "$1" ] || why="${why} exit ${rc}, not $1;"; }
want_failure() { [ "$rc" != 0 ] || why="${why} exit 0;"; }
want_no_exports() {
  [ ! -s "${T}/exports" ] || why="${why} exported $(tr '\n' ' ' < "${T}/exports");"
}
want_export() { grep -q -x -F -- "$1" "${T}/exports" || why="${why} no export '$1';"; }
want_exports_only() {  # want_exports_only <line>: that line and nothing else
  [ "$(cat "${T}/exports")" = "$1" ] || why="${why} exported $(tr '\n' ' ' < "${T}/exports");"
}
want_out() { grep -q -F -- "$1" "${T}/out" || why="${why} no '$1' in the output;"; }
want_no_out() { ! grep -q -F -- "$1" "${T}/out" || why="${why} '$1' in the output;"; }
want_summary() { grep -q -F -- "$1" "${T}/summary" || why="${why} no '$1' in the summary;"; }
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

mkdir -p "${T}/bin" "${T}/gh" "${T}/work"
# gh api [--paginate] <path> [--jq <filter>]: the file ${T}/gh/<path, / and :
# as _>, or GitHub's 404 when there is none. Every answer is one page.
cat > "${T}/bin/gh" << 'EOF'
#!/bin/sh
[ "$1 $2" != "release create" ] || exit 0
[ "$1" = api ] || { echo "stand-in gh: only 'gh api' is known" >&2; exit 2; }
shift
[ "$1" != --paginate ] || shift
set -- api "$@"
f="${FAKE_GH}/$(printf '%s' "$2" | tr '/:' '__')"
[ -r "$f" ] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
if [ "${3:-}" = --jq ]; then jq -r "$4" "$f"; else cat "$f"; fi
EOF
chmod +x "${T}/bin/gh"
gh_file() { printf '%s/%s' "${T}/gh" "$(printf '%s' "$1" | tr '/:' '__')"; }

# --- The whole file ----------------------------------------------------------

# expressions_in_run <file>: the lines of every `run:` script that read an
# expression: a one-line run, or a block of any YAML block-scalar style
# (|, >, with a chomping or indentation indicator).
expressions_in_run() {
  awk '
    /^ *(- )?run: *[|>][-+0-9]*$/ { match($0, /^ */); ind = RLENGTH; inrun = 1; next }
    /^ *(- )?run: / && index($0, "${{") { print NR ": " $0; inrun = 0; next }
    inrun && /^ *$/ { next }
    inrun { match($0, /^ */); if (RLENGTH <= ind) inrun = 0; else if (index($0, "${{")) print NR ": " $0 }
  ' "$1"
}

# The check itself, on a file with an expression in each kind of run script.
cat > "${T}/styles.yml" << 'EOF'
jobs:
  j:
    steps:
      - run: |
          a='${{ inputs.a }}'
      - run: |-
          b='${{ inputs.b }}'
      - run: >
          c='${{ inputs.c }}'
      - run: |+
          d='${{ inputs.d }}'
      - run: >2-
          e='${{ inputs.e }}'
      - run: echo '${{ inputs.f }}'
      - name: not a run script
        if: ${{ inputs.g }}
        run: |
          echo "${G}"
EOF
expressions_in_run "${T}/styles.yml" > "${T}/out"
rc=0
for x in a b c d e f; do
  grep -q "inputs\.${x} " "${T}/out" || why="${why} the expression in run script ${x} was missed;"
done
! grep -q "inputs\.g" "${T}/out" || why="${why} an if: was taken for a run script;"
result "the expression check finds an expression in a run script of each YAML style"

expressions_in_run "$WF" > "${T}/out"
rc=0
[ ! -s "${T}/out" ] || why=" a run script reads an expression (lines below);"
result "no run script in release.yml reads a \${{ }} expression"

# Settings no step runs, read from the file: one run per version at a time
# (nextgcore #2365); one move of latest at a time (nextgcore #2399); nothing
# granted by default, and the release job's token may read the Actions API
# (the validating run and its artifact); the publish jobs build the commit
# the gate checked, not whatever the tag names by then.
awk '
  /^permissions:/ { print "workflow " $0 }
  /^concurrency:/ { c = 1; next }
  c && /^[^ ]/ { c = 0 }
  c { print "concurrency" $0 }
  /^  [^ ]/ { job = $1 }
  /^    (permissions|concurrency):/ { p = $1; if ($2 != "") print job " " $0; next }
  p != "" && /^    [^ ]/ { p = "" }
  p != "" { print job " " p $0 }
  /^ *ref: / { print "checkout" $0 }
' "$WF" | tr -s ' ' > "${T}/out"
rc=0
# shellcheck disable=SC2016  # the ${{ }} are the workflow's
{
  want_out 'workflow permissions: {}'
  want_out 'concurrency group: release-${{ inputs.version || github.ref_name }}'
  want_out "concurrency cancel-in-progress: false"
  want_out "release: permissions: actions: read"
  want_out "release: permissions: contents: write"
  want_out "publish-latest: concurrency: group: release-latest"
  want_out "publish-latest: concurrency: cancel-in-progress: false"
  want_out 'checkout ref: ${{ needs.publish-gate.outputs.revision }}'
  want_no_out 'checkout ref: refs/tags/${{ needs.publish-gate.outputs.version }}'
}
result "nothing granted by default; one run per version, one move of latest at a time; the release job may read the Actions API; the publish jobs build the gate's commit"

# --- Check the dispatch and its inputs ----------------------------------------

step_script 'Check the dispatch and its inputs' "${T}/dispatch.sh"
# dispatch <ref> <version> <validated_run_id> <paired_version>
dispatch() {
  run_step "${T}/work" "${T}/dispatch.sh" GITHUB_REF="$1" VERSION="$2" RUN_ID="$3" \
    PAIRED_VERSION="$4"
}
want_ran_nothing() {
  if [ -e "${T}/work/executed" ]; then
    rm -f "${T}/work/executed"
    why="${why} a value ran as a command;"
  fi
}

dispatch refs/heads/main 0.2.0 4242 0.2.0
want_rc 0
result "a dispatch on main with well-formed inputs passes"

dispatch refs/heads/main 10.20.30 49382430773 1.0.0
want_rc 0
result "numbers of several digits pass"

dispatch refs/heads/feature 0.2.0 4242 0.2.0
want_rc 1
want_out "dispatched on refs/heads/feature"
want_out "main only"
result "a dispatch on another branch: refused (nextgcore #2365)"

dispatch refs/heads/maintenance 0.2.0 4242 0.2.0
want_rc 1
want_out "main only"
result "a dispatch on a branch whose name starts with main: refused (nextgcore #2365)"

dispatch refs/tags/0.1.0 0.2.0 4242 0.2.0
want_rc 1
want_out "main only"
result "a dispatch on a tag: refused (nextgcore #2365)"

# shellcheck disable=SC2016  # these are data: nothing here is to be expanded
{
  for v in v0.2.0 0.2 0.2.0-rc.1 0.02.0 '0.2.0 ' "0.2.0"$'\n' '' \
    "0.2.0'; touch executed; '" '0.2.0$(touch executed)'; do
    dispatch refs/heads/main "$v" 4242 0.2.0
    want_rc 1
    want_out "version is not X.Y.Z"
    want_ran_nothing
    want_no_out "touch executed"
    result "version '$(printf '%s' "$v" | tr '\n' '|')': refused, unprinted (nextgcore #2400)"
  done
  for id in '' 12a '4242; touch executed' '$(touch executed)' -1; do
    dispatch refs/heads/main 0.2.0 "$id" 0.2.0
    want_rc 1
    want_out "validated_run_id is not a run id"
    want_ran_nothing
    result "validated_run_id '${id}': refused (nextgcore #2400)"
  done
  for p in 0.2 v0.2.0 "0.2.0\"; touch executed; \""; do
    dispatch refs/heads/main 0.2.0 4242 "$p"
    want_rc 1
    want_out "paired_version is not X.Y.Z"
    want_ran_nothing
    result "paired_version '${p}': refused (nextgcore #2400)"
  done
}

# --- Refuse to re-release an existing tag -------------------------------------

R="${T}/repo"
g() { git -C "$R" "$@"; }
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

# tags <name>=<commit>...: exactly these lightweight tags, made in this order.
tags() {
  local t
  g tag -l | while IFS= read -r t; do g tag -d "$t" > /dev/null; done
  for t in "$@"; do tick; g tag "${t%%=*}" "${t#*=}"; done
}

step_script 'Refuse to re-release an existing tag' "${T}/refuse.sh"
tags 0.0.1="$A" 0.1.0="$B"
run_step "$R" "${T}/refuse.sh" VERSION=0.1.0
want_rc 1
want_out "::error::tag 0.1.0 already exists"
result "a version whose tag exists: refused"

run_step "$R" "${T}/refuse.sh" VERSION=0.2.0
want_rc 0
want_out "tag 0.2.0 is free"
result "a version with no tag yet: passes"

# --- Check the validating run ---------------------------------------------------

step_script 'Check the validating run' "${T}/run.sh"
RUN_API=repos/NextgCoreLab/nextgcore/actions/runs/4242
RUN_SHA=0123456789abcdef0123456789abcdef01234567
# validating_run [<jq filter>]: GitHub's record of run 4242, a green nightly on
# main unless the filter changes it, then the step.
validating_run() {
  jq -n --arg sha "$RUN_SHA" '{
      id: 4242, name: "CI", path: ".github/workflows/ci.yml", event: "schedule",
      head_branch: "main", head_sha: $sha, status: "completed",
      conclusion: "success", head_repository: {full_name: "NextgCoreLab/nextgcore"}
    }' | jq "${1:-.}" > "$(gh_file "$RUN_API")"
  run_step "${T}/work" "${T}/run.sh" FAKE_GH="${T}/gh" RUN_ID=4242
}
run_refused() {  # run_refused <what the run is> <filter> <reason in the error>
  validating_run "$2"
  want_rc 1
  want_out "::error::nextgcore run 4242 cannot authorise a release"
  want_out "$3"
  want_no_exports
  result "the validating run is $1: refused (nextgcore #2365)"
}

validating_run
want_rc 0
want_exports_only "head_sha=${RUN_SHA}"
result "a green nightly on main: passes, and hands on its commit"

validating_run '.event = "workflow_dispatch"'
want_rc 0
want_exports_only "head_sha=${RUN_SHA}"
result "a green manual run on main: passes"

run_refused 'a push run' '.event = "push"' "neither the nightly"
run_refused "a pull request run from a fork's main" \
  '.event = "pull_request" | .head_repository.full_name = "someone/nextgcore"' "neither the nightly"
run_refused 'a manual run on another branch' \
  '.event = "workflow_dispatch" | .head_branch = "feature"' "did not run on nextgcore's main"
run_refused "a run on main of another repository" \
  '.head_repository.full_name = "someone/nextgcore"' "did not run on nextgcore's main"
run_refused 'a run of another workflow' '.path = ".github/workflows/release.yml"' "not a run of ci.yml"
run_refused 'a failed run' '.conclusion = "failure"' "has not finished green"
run_refused 'a run still in progress' '.status = "in_progress" | .conclusion = null' \
  "has not finished green"
run_refused 'a manual run on a branch whose name starts with main' \
  '.event = "workflow_dispatch" | .head_branch = "main-old"' "did not run on nextgcore's main"
run_refused 'a run whose head_sha is in upper case' \
  '.head_sha = "0123456789ABCDEF0123456789ABCDEF01234567"' "not a full commit sha"
run_refused 'a run whose head_sha is 41 hex characters' \
  '.head_sha = "0123456789abcdef0123456789abcdef012345678"' "not a full commit sha"
run_refused 'a run with an abbreviated head_sha' '.head_sha = "0123456789ab"' \
  "not a full commit sha"
run_refused 'a run whose head_sha is a sha, a newline and a sha' \
  '.head_sha = "\(.head_sha)\n\(.head_sha)"' "not a full commit sha"
run_refused 'an empty answer ({}) from GitHub' '{}' "it is not a run of ci.yml;"

rm -f "$(gh_file "$RUN_API")"
run_step "${T}/work" "${T}/run.sh" FAKE_GH="${T}/gh" RUN_ID=4242
want_failure
want_no_exports
result "a run GitHub does not know: refused"

printf '<html>rate limited</html>\n' > "$(gh_file "$RUN_API")"
run_step "${T}/work" "${T}/run.sh" FAKE_GH="${T}/gh" RUN_ID=4242
want_failure
want_no_exports
result "an answer from GitHub that is not JSON: refused"

# --- nextgsim: Fetch the validated-pair manifest from nextgcore -----------------

if [ "$OWN" = nextgsim ]; then
  command -v zip > /dev/null || { echo "not ok - zip is not installed"; exit 1; }
  step_script 'Fetch the validated-pair manifest from nextgcore' "${T}/fetch.sh"
  ZIP_URL=https://api.github.com/repos/NextgCoreLab/nextgcore/actions/artifacts/7/zip
  # artifact <file>...: run 4242's validated-pair artifact holds these files.
  artifact() {
    local d="${T}/artifact" f
    rm -rf "$d" "${T}/work/manifest"
    mkdir -p "$d"
    for f in "$@"; do printf '{"file": "%s"}\n' "$f" > "${d}/${f}"; done
    (cd "$d" && zip -q -r "${T}/artifact.zip" .)
    mv "${T}/artifact.zip" "$(gh_file "$ZIP_URL")"
    jq -n --arg url "$ZIP_URL" \
      '{artifacts: [{name: "validated-pair", archive_download_url: $url}]}' \
      > "$(gh_file "${RUN_API}/artifacts")"
  }
  fetch() { run_step "${T}/work" "${T}/fetch.sh" FAKE_GH="${T}/gh" RUN_ID=4242; }

  artifact validated-pair.json run.sh
  fetch
  want_rc 0
  [ -s "${T}/work/manifest/validated-pair.json" ] || why="${why} no manifest/validated-pair.json;"
  [ ! -e "${T}/work/manifest/run.sh" ] || why="${why} manifest/run.sh was extracted too;"
  result "an artifact with another file in it: validated-pair.json alone is extracted (nextgcore #2365)"

  artifact run.sh
  fetch
  want_rc 1
  want_out "holds no validated-pair.json"
  [ ! -e "${T}/work/manifest/run.sh" ] || why="${why} manifest/run.sh was extracted;"
  result "an artifact without validated-pair.json: refused, nothing extracted"

  jq -n '{artifacts: [{name: "something-else", archive_download_url: "x"}]}' \
    > "$(gh_file "${RUN_API}/artifacts")"
  fetch
  want_rc 1
  want_out "carries no validated-pair artifact"
  result "a run without a validated-pair artifact: refused"
fi

# --- Determine the previous tag, Generate release notes -----------------------

step_script 'Determine the previous tag' "${T}/prev.sh"
step_script 'Generate release notes' "${T}/notes.sh"
echo "# ${WF}: how the previous tag is chosen:"
grep -n 'git tag' "${T}/prev.sh" | sed 's/^/#   /' || echo "#   (no git tag)"

# run_steps: the previous-tag step, then, if it passed, the notes step with
# the tag it exported, the way the runner chains them. Sets rc (the first
# step's exit), notes_rc (the second's, or "not run") and prev (what the
# first exported); ${T}/out is what both printed, ${R}/notes.md the notes.
run_steps() {
  local out
  rm -f "${R}/notes.md"
  notes_rc="not run"
  run_step "$R" "${T}/prev.sh" "${OWN_SHA_VAR}=${E}"
  prev="$(sed -n 's/^tag=//p' "${T}/exports")"
  [ "$rc" = 0 ] || return 0
  out="$(cat "${T}/out")"
  local first_rc="$rc"
  run_step "$R" "${T}/notes.sh" PREV_TAG="$prev" "${OWN_SHA_VAR}=${E}" \
    "${PEER_SHA_VAR}=${PEER_SHA}" VALIDATED_RUN_URL="$RUN_URL" RUN_ID=4242 \
    PAIRED_VERSION=9.9.8
  notes_rc="$rc"
  rc="$first_rc"
  { printf '%s\n' "$out"; cat "${T}/out"; } > "${T}/out.both"
  mv "${T}/out.both" "${T}/out"
}
want_notes_rc() {
  [ "$notes_rc" = "$1" ] || why="${why} notes step exit ${notes_rc}, not $1;"
}
want_prev() { [ "$prev" = "$1" ] || why="${why} previous tag '${prev}', not '$1';"; }
want_notes() {
  grep -q -F -- "$1" "${R}/notes.md" 2> /dev/null || why="${why} no '$1' in notes.md;"
}

# The notes of a release whose previous release is 0.1.0: C, D and E.
since_release() {
  want_rc 0
  want_notes_rc 0
  want_prev 0.1.0
  want_notes "## Changes since 0.1.0"
  want_notes "3 commits, grouped by type"
  want_notes "* feat: merged after the release"
  want_notes "CI run 4242](${RUN_URL}) |"
  want_notes "| ${PEER} version | \`9.9.8\` |"
}

tags 0.0.1="$A" 0.1.0="$B"
run_steps
since_release
result "two release tags in the history: the higher one, and every commit since it"

tags 0.0.1="$A" 0.1.0="$B" 0.2.0-rc.1="$E"
run_steps
since_release
result "a pre-release tag on the validated commit: not the previous release"

tags 0.0.1="$A" 0.1.0="$B" 0.2.0-rc.0="$D"
run_steps
since_release
result "a pre-release tag one commit back: not the previous release"

tags 0.0.1="$A" 0.1.0="$B" 0.1.1="$F"
run_steps
since_release
result "a release tag on another line of history: not the previous release"

tags 0.0.1="$A" 0.1.0="$B" nightly-2026-12-01="$E"
run_steps
since_release
result "a tag that is not a version, on the validated commit: ignored"

tags 0.0.1="$A" 0.1.0="$B" v0.2.0="$E"
run_steps
since_release
result "a tag v0.2.0 on the validated commit: not a release tag"

tags 0.9.0="$C" 0.10.0="$D"
run_steps
want_rc 0
want_notes_rc 0
want_prev 0.10.0
want_notes "1 commits, grouped by type"
result "0.9.0 and 0.10.0: 0.10.0 is the higher version"

tags 0.1.0="$B"
tick
g tag -a -m 'tagged late' 0.0.2 "$A"
run_steps
since_release
result "a release tag created last, on an old commit: not the previous release"

tags 0.2.0-rc.1="$D"
run_steps
want_rc 1
want_out "::error::no release tag"
want_no_exports
result "no release tag in the history, only a pre-release: refused, nothing exported"

# --- Decide whether to publish, and what -------------------------------------

# publish-gate's step runs in a checkout of the tag, with main's history
# fetched from origin (actions/checkout, fetch-depth 0). origin is a bare
# repository here:
#
#   V --- W --- X --- Y        main (origin)
#          \
#           Z                  a branch never merged; tag 9.9.10
#
#   V  adds the image list                        tags 9.9.7 (on an ordinary commit)
#   W  "chore(release): <own> 9.9.8", the bump    tag 9.9.8
#   X  validated by the nightly                   tag 9.9.9-rc.1
#   Y  "chore(release): <own> 9.9.9", the bump    tags 9.9.9; 9.9.6 (on another
#                                                 version's bump)
O="${T}/origin.git"
P="${T}/publish"
gp() { git -C "$P" "$@"; }
git -c init.defaultBranch=main init -q --bare "$O"
git clone -q "$O" "$P" 2> /dev/null
gp checkout -q -b main
mkdir -p "${P}/docker"
# The image list and its check, as the gate reads them. The real check looks
# at the repository's daemons and Dockerfiles; it has its own CI step. Here it
# fails when a case asks it to.
printf '{"images": [{"image": "%s-a", "base": true}, {"image": "%s-b"}]}\n' "$OWN" "$OWN" \
  > "${P}/docker/release-images.json"
# shellcheck disable=SC2016  # expanded by the stand-in, not here
printf '#!/bin/sh\nexit "${FAIL_IMAGE_CHECK:-0}"\n' > "${P}/docker/check-release-images.sh"
chmod +x "${P}/docker/check-release-images.sh"
gp add docker
tick; gp commit -q -m 'feat: the image list'
V="$(gp rev-parse HEAD)"
bump_commit() {  # bump_commit <version>: the commit release.yml's last step makes
  tick; gp commit -q --allow-empty -m "chore(release): ${OWN} $1" \
    -m "Promotes the commit pair validated by CI run 4242:" \
    -m "${OWN} $(gp rev-parse HEAD), ${PEER} ${PEER_SHA} (${PEER} 9.9.8)."
}
bump_commit 9.9.8
W="$(gp rev-parse HEAD)"
tick; gp commit -q --allow-empty -m 'feat: validated by the nightly'
X="$(gp rev-parse HEAD)"
bump_commit 9.9.9
Y="$(gp rev-parse HEAD)"
tick; gp tag 9.9.7 "$V"
tick; gp tag -a -m "${OWN} 9.9.8" 9.9.8 "$W"
tick; gp tag 9.9.9-rc.1 "$X"
tick; gp tag -a -m "${OWN} 9.9.9" 9.9.9 "$Y"
tick; gp tag 9.9.6 "$Y"
gp checkout -q -b elsewhere "$W"
tick; gp commit -q --allow-empty -m 'feat: never merged'
tick; gp tag 9.9.10 HEAD
gp push -q origin main 9.9.6 9.9.7 9.9.8 9.9.9 9.9.9-rc.1 9.9.10 2> /dev/null

step_script 'Decide whether to publish, and what' "${T}/gate.sh"
echo "# ${WF}: publish-gate's step, what it does with DRY_RUN:"
grep -n 'DRY_RUN' "${T}/gate.sh" | sed 's/^/#   /' || echo "#   (nothing)"

# gate <tag> <dry run> [<event> [<ref>] [NAME=value ...]]: the step in a
# checkout of the tag, with both Docker Hub secrets set. The event is a push
# of the tag unless given; a dispatch is on main unless a ref is given.
gate() {
  local tag="$1" dry="$2" event=push ref
  shift 2
  case "${1:-}" in push | workflow_dispatch) event="$1"; shift ;; esac
  case "$event" in
    push) ref="refs/tags/${tag}" ;;
    *) ref=refs/heads/main ;;
  esac
  case "${1:-}" in refs/*) ref="$1"; shift ;; esac
  gp checkout -q --detach "refs/tags/${tag}"
  run_step "$P" "${T}/gate.sh" GITHUB_EVENT_NAME="$event" GITHUB_REF="$ref" \
    VERSION="$tag" HAS_USERNAME=true HAS_TOKEN=true DRY_RUN="$dry" "$@"
  gp checkout -q -- .
}
want_published() {  # want_published <version> <latest> <revision>
  want_rc 0
  want_export "enabled=true"
  want_export "version=$1"
  want_export "latest=$2"
  want_export "revision=$3"
  [ "$OWN" != nextgcore ] || want_export "nextgsim_sha=${PEER_SHA}"
}

gate 9.9.9 false
want_published 9.9.9 true "$Y"
result "a pushed release tag on its bump commit on main: published, latest moves (a higher tag that is not on main does not count)"

gate 9.9.9 false workflow_dispatch
want_published 9.9.9 true "$Y"
result "publish_only on main: published, latest moves"

gate 9.9.9 true workflow_dispatch
want_rc 0
want_exports_only "enabled=false"
want_out "Would publish 2 images as 9.9.9 (latest: true) from ${Y}"
want_summary "DRY RUN"
result "publish_only with dry_run: every check passes, nothing is enabled"

gate 9.9.9 true workflow_dispatch refs/heads/feature
want_rc 1
want_out "main only"
want_no_exports
result "publish_only with dry_run, dispatched on another branch: refused (nextgcore #2365)"

gate 9.9.9 false workflow_dispatch refs/heads/main-old
want_rc 1
want_out "main only"
want_no_exports
result "publish_only dispatched on a branch whose name starts with main: refused (nextgcore #2365)"

gate 9.9.9 false workflow_dispatch refs/heads/feature
want_rc 1
want_out "main only"
want_no_exports
result "publish_only dispatched on another branch: refused (nextgcore #2365)"

gate 9.9.8 false
want_published 9.9.8 false "$W"
want_out "9.9.8 is not the highest release on main (9.9.9)"
result "an older release published again: its versioned images only, latest stays (nextgcore #2399)"

gate 9.9.8 true workflow_dispatch
want_rc 0
want_exports_only "enabled=false"
want_out "(latest: false)"
result "an older release, publish_only with dry_run: would not move latest (nextgcore #2399)"

tick; gp tag 9.10.0 "$Y"
gp push -q origin 9.10.0 2> /dev/null
gate 9.9.9 false
gp tag -d 9.10.0 > /dev/null
gp push -q origin :refs/tags/9.10.0 2> /dev/null
want_published 9.9.9 false "$Y"
result "9.10.0 on main as well: 9.9.9 does not move latest, by version order (nextgcore #2399)"

gate 9.9.10 true workflow_dispatch
want_rc 1
want_out "is not on main"
want_no_exports
result "publish_only with dry_run, a tag that is not on main: refused"

gate 9.9.7 false
want_rc 1
want_out "is not on the bump commit release.yml makes for it"
want_no_exports
result "a release tag on an ordinary commit on main: refused"

gate 9.9.7 true workflow_dispatch
want_rc 1
want_out "is not on the bump commit release.yml makes for it"
want_no_exports
result "the same with dry_run: refused, as without it"

gate 9.9.6 false
want_rc 1
want_out "is not on the bump commit release.yml makes for it"
want_no_exports
result "a release tag on another version's bump commit: refused"

gate 9.9.9-rc.1 true workflow_dispatch
want_rc 0
want_exports_only "enabled=false"
want_out "(latest: false)"
result "publish_only with dry_run, a pre-release tag: nothing enabled, latest stays"

gate 9.9.9 true workflow_dispatch FAIL_IMAGE_CHECK=1
want_rc 1
want_no_exports
want_no_out "Would publish"
result "publish_only with dry_run, the image-list check fails: refused, as without it"

gate 9.9.9 '' workflow_dispatch
want_rc 0
want_exports_only "enabled=false"
result "an empty DRY_RUN: a dry run, nothing enabled"

# The image list in the tag's tree, made unreadable for one run.
unreadable_list() {
  gp checkout -q --detach refs/tags/9.9.9
  echo 'not json' > "${P}/docker/release-images.json"
  run_step "$P" "${T}/gate.sh" GITHUB_EVENT_NAME=workflow_dispatch \
    GITHUB_REF=refs/heads/main VERSION=9.9.9 HAS_USERNAME=true HAS_TOKEN=true DRY_RUN="$1"
  gp checkout -q -- .
}
unreadable_list true
want_failure
want_no_exports
want_no_out "Would publish  images"
result "publish_only with dry_run, an image list jq cannot read: refused"

unreadable_list false
want_failure
want_no_exports
result "the same without dry_run: refused, nothing enabled"

# --- Tag every image latest ----------------------------------------------------

step_script 'Tag every image latest' "${T}/latest.sh"
# docker buildx imagetools create -t <new tag> <source>: logged, and failed
# for the image FAIL_IMAGE names.
cat > "${T}/bin/docker" << 'EOF'
#!/bin/sh
echo "docker $*" >> "${DOCKER_LOG}"
case "$*" in *"/${FAIL_IMAGE:-none}:"*) echo "ERROR: push failed" >&2; exit 1 ;; esac
EOF
chmod +x "${T}/bin/docker"
# move_latest <image that fails, or none> [<version>]: the step, in the
# publish fixture's clone (main and every tag), for 9.9.9 unless given.
move_latest() {
  : > "${T}/docker.log"
  gp checkout -q --detach "refs/tags/${2:-9.9.9}"
  run_step "$P" "${T}/latest.sh" NAMESPACE=ns VERSION="${2:-9.9.9}" \
    IMAGES="${OWN}-a ${OWN}-b ${OWN}-c" DOCKER_LOG="${T}/docker.log" FAIL_IMAGE="$1"
}
want_no_retag() {
  [ ! -s "${T}/docker.log" ] || why="${why} retagged: $(tr '\n' ' ' < "${T}/docker.log");"
}

move_latest none
want_rc 0
[ "$(grep -c 'imagetools create' "${T}/docker.log")" = 3 ] || why="${why} not 3 retags;"
want_summary "Published to Docker Hub as 9.9.9 and latest"
result "every image's latest moved"

move_latest "${OWN}-b"
want_rc 1
want_out "::error title=latest is PARTIAL::${OWN}-b:latest failed. Moved to 9.9.9: ${OWN}-a."
want_summary "Moved to 9.9.9: ${OWN}-a"
want_summary "Failed at: ${OWN}-b"
result "the second image fails: the error and the summary name the image already moved"

move_latest "${OWN}-a"
want_rc 1
want_out "Moved to 9.9.9: none."
result "the first image fails: none moved, it says so"

# nextgcore #2399 review: the gate's latest=true is an hour old when this job
# runs, and a re-run reuses it. The step decides again.
move_latest none 9.9.8
want_rc 0
want_no_retag
want_out "9.9.8 is no longer the highest release on main (9.9.9)"
want_summary "latest not moved"
result "latest for a version that is not the highest on main: not moved, it says why"

tick; gp tag 9.10.0 "$Y"
gp push -q origin 9.10.0 2> /dev/null
move_latest none
gp tag -d 9.10.0 > /dev/null
gp push -q origin :refs/tags/9.10.0 2> /dev/null
want_rc 0
want_no_retag
want_out "9.9.9 is no longer the highest release on main (9.10.0)"
result "9.10.0 released since the gate ran (or a re-run after it): 9.9.9 does not move latest back"

# The version's own tag deleted since the gate ran: no release on main is
# this version, so latest is not moved.
gp tag -d 9.9.9 > /dev/null
gp push -q origin :refs/tags/9.9.9 2> /dev/null
: > "${T}/docker.log"
run_step "$P" "${T}/latest.sh" NAMESPACE=ns VERSION=9.9.9 \
  IMAGES="${OWN}-a" DOCKER_LOG="${T}/docker.log" FAIL_IMAGE=none
tick; gp tag -a -m "${OWN} 9.9.9" 9.9.9 "$Y"
gp push -q origin 9.9.9 2> /dev/null
want_rc 0
want_no_retag
want_out "9.9.9 is no longer the highest release on main (9.9.8)"
result "the version's tag deleted since the gate ran: latest not moved"

# No release tag on main at all (only a pre-release): not moved.
Q="${T}/no-release"
git -c init.defaultBranch=main init -q --bare "${Q}.git"
git clone -q "${Q}.git" "$Q" 2> /dev/null
git -C "$Q" checkout -q -b main
tick; git -C "$Q" commit -q --allow-empty -m 'feat: the first commit'
git -C "$Q" tag 9.9.9-rc.1
git -C "$Q" push -q origin main 9.9.9-rc.1 2> /dev/null
: > "${T}/docker.log"
run_step "$Q" "${T}/latest.sh" NAMESPACE=ns VERSION=9.9.9 \
  IMAGES="${OWN}-a" DOCKER_LOG="${T}/docker.log" FAIL_IMAGE=none
want_rc 0
want_no_retag
want_out "9.9.9 is no longer the highest release on main (no release tag on main)"
result "no release tag on main at all: latest not moved"

# main cannot be fetched: the step fails before any retag.
git -C "$P" remote set-url origin "${T}/no-such-remote"
: > "${T}/docker.log"
run_step "$P" "${T}/latest.sh" NAMESPACE=ns VERSION=9.9.9 \
  IMAGES="${OWN}-a" DOCKER_LOG="${T}/docker.log" FAIL_IMAGE=none
git -C "$P" remote set-url origin "$O"
want_failure
want_no_retag
result "main cannot be fetched: fails, nothing retagged"

# --- Bump the workspace version -----------------------------------------------

# #2597. The step, on the workspace of release-test-tree.sh, with the real cargo:
# it is the step's judge of the lock files.
export CARGO_NET_OFFLINE=true
command -v cargo > /dev/null || { echo "not ok - these cases need cargo"; exit 1; }
step_script 'Bump the workspace version' "${T}/bump.sh"
BR="${T}/bump"
gb() { git -C "$BR" "$@"; }
LOCK=src/Cargo.lock
LOCK_DIRS=(src src/fuzz)
# bump_repo: a fresh repository with that workspace, committed.
bump_repo() {
  rm -rf "$BR"
  mkdir -p "$BR"
  release_tree "$BR"
  echo code > "${BR}/other.txt"
  bump_repo_commit
}
bump_repo_commit() {
  git -c init.defaultBranch=main init -q "$BR"
  # No gc in the background: it would still be writing when a case, or the end
  # of this script, removes the repository.
  gb config gc.auto 0
  gb config maintenance.auto false
  gb add .
  tick; gb commit -q -m 'feat: validated by the nightly'
}
# versions <lock file>: "<crate> <version>" of every entry.
versions() {
  awk '/^name = /{ gsub(/"/, "", $3); n = $3 } n != "" && /^version = /{ gsub(/"/, "", $3); print n, $3; n = "" }' "$1"
}
want_untouched() {
  [ -z "$(gb status --porcelain)" ] || why="${why} it changed $(gb status --porcelain | tr '\n' ' ');"
}

bump_repo
# What cargo itself makes of the locks after the version line alone is changed:
# the fault of #2597, and the lock files the bump must equal.
cp -R "$BR" "${T}/by-cargo"
sed 's/^version = "0\.1\.0"$/version = "0.2.0"/' "${BR}/src/Cargo.toml" > "${T}/by-cargo/src/Cargo.toml"
rc=0
: > "${T}/out"
for d in "${LOCK_DIRS[@]}"; do
  ! (cd "${T}/by-cargo/${d}" && cargo metadata --locked --format-version 1) > /dev/null 2>> "${T}/out" \
    || why="${why} cargo accepts the stale lock file in ${d};"
  (cd "${T}/by-cargo/${d}" && cargo update --workspace) >> "${T}/out" 2>&1 || why="${why} cargo update failed;"
done
want_out "--locked was passed to prevent this"
result "with the workspace version alone changed, cargo refuses the lock files with --locked"

run_step "$BR" "${T}/bump.sh" VERSION=0.2.0
want_rc 0
[ "$(gb diff --name-only)" = "$(cd "$BR" && .github/bump-release-version.sh --files)" ] \
  || why="${why} it changed $(gb diff --name-only | tr '\n' ' ');"
for d in "${LOCK_DIRS[@]}"; do
  cmp -s "${BR}/${d}/Cargo.lock" "${T}/by-cargo/${d}/Cargo.lock" || why="${why} ${d}/Cargo.lock is not what cargo writes;"
done
[ "$(versions "${BR}/${LOCK}" | tr '\n' ' ')" = "${OWN}-a 0.2.0 ${OWN}-b 0.2.0 ${OWN}-tests 0.1.0 vendored 0.1.0 " ] \
  || why="${why} the lock file has $(versions "${BR}/${LOCK}" | tr '\n' ' ');"
[ "$(versions "${BR}/src/fuzz/Cargo.lock" | tr '\n' ' ')" = "${OWN}-a 0.2.0 ${OWN}-fuzz 0.0.0 " ] \
  || why="${why} the fuzz lock file has $(versions "${BR}/src/fuzz/Cargo.lock" | tr '\n' ' ');"
[ "$(sed -n '3,$p' "${BR}/deploy/helm/nextgcore/Chart.yaml")" = $'version: 0.2.0\nappVersion: "0.2.0"' ] \
  || why="${why} the chart is not at appVersion 0.2.0;"
result "the bump changes the version of the crates that inherit it, in every lock file, exactly as cargo would"

# The commit step, on what the bump step left: the commit carries the locks.
step_script 'Commit, tag and publish' "${T}/commit.sh"
git -c init.defaultBranch=main init -q --bare "${T}/bump-origin.git"
gb remote add origin "${T}/bump-origin.git"
echo notes > "${BR}/notes.md"
run_step "$BR" "${T}/commit.sh" VERSION=0.2.0 RUN_ID=4242 PAIRED_VERSION=0.2.0 \
  "${OWN_SHA_VAR}=$(gb rev-parse HEAD)" "${PEER_SHA_VAR}=${PEER_SHA}"
want_rc 0
[ "$(gb diff --name-only HEAD~1 HEAD)" = "$(cd "$BR" && .github/bump-release-version.sh --files)" ] \
  || why="${why} the commit has $(gb diff --name-only HEAD~1 HEAD | tr '\n' ' ');"
[ -z "$(gb diff --name-only HEAD)" ] || why="${why} changes are left out of the commit;"
[ "$(git -C "${T}/bump-origin.git" rev-parse '0.2.0^{commit}' main)" = "$(gb rev-parse HEAD HEAD)" ] \
  || why="${why} main and the tag are not at the bump commit;"
result "the bump commit, and the tag on it, carry every file the bump changed"

run_step "$BR" "${T}/bump.sh" VERSION=0.2.0
want_failure
want_out "already declares 0.2.0"
result "a bump to the version the tree already declares: refused"

bump_repo
crate "${BR}/src/crates/a" "${OWN}-a" 'version.workspace = true' 'vendored = { path = "../../vendor/vendored" }'
gb commit -q -a -m 'feat: a dependency the lock file lacks'
run_step "$BR" "${T}/bump.sh" VERSION=0.2.0
want_rc 1
want_out "::error::cargo does not accept"
result "a lock file that lacks a dependency: cargo's refusal stops the release, and nothing is updated"

# A cargo that writes to another tracked file.
bump_repo
mkdir -p "${T}/meddling"
printf '#!/bin/sh\necho more >> "%s/other.txt"\n' "$BR" > "${T}/meddling/cargo"
chmod +x "${T}/meddling/cargo"
run_step "$BR" "${T}/bump.sh" VERSION=0.2.0 PATH="${T}/meddling:${PATH}"
want_rc 1
want_out "changed files it must not touch"
want_out "other.txt"
result "another tracked file changed during the step: refused"

# The script alone, on lock files cargo would need a registry to read.
# shellcheck disable=SC2016  # expanded when the script runs
printf 'set -euo pipefail\n.github/bump-release-version.sh "$VERSION"\n' > "${T}/script.sh"
bump_repo
{ registry_entry "${OWN}-a" 0.1.0; registry_entry zerocopy 0.1.0; } >> "${BR}/${LOCK}"
gb commit -q -a -m 'feat: crates from a registry'
run_step "$BR" "${T}/script.sh" VERSION=0.2.0
want_rc 0
[ "$(versions "${BR}/${LOCK}" | tail -n 2 | tr '\n' ' ')" = "${OWN}-a 0.1.0 zerocopy 0.1.0 " ] \
  || why="${why} a crate from a registry was changed;"
result "a registry crate at the old version, even one with a workspace crate's name: left alone"

# refused <what is wrong> <what the output says>: the tree in ${BR} as it is
# now, committed. The script must refuse it and change nothing.
refused() {
  gb commit -q -a -m 'a tree the script must refuse'
  run_step "$BR" "${T}/script.sh" VERSION=0.2.0
  want_rc 1
  want_out "::error::version bump: "
  want_out "$2"
  want_untouched
  result "$1: refused, and no file changed"
}
rewrite() {  # rewrite <file> <sed script>
  sed "$2" "${BR}/$1" > "${T}/rewritten"
  cat "${T}/rewritten" > "${BR}/$1"
}
bump_repo
rewrite "$LOCK" "/^name = \"${OWN}-b\"/,/^version/s/0\.1\.0/0.0.9/"
refused "a lock file that is stale before the bump" "is stale before the bump: ${OWN}-b 0.0.9"
bump_repo
rewrite "$LOCK" "s/^name = \"${OWN}-b\"/name = \"${OWN}-c\"/"
refused "a lock file without one of the crates" "does not list every crate"
bump_repo
rewrite src/Cargo.toml 's/^version = "0\.1\.0"/version = "0.1.0" # soon 0.2.0/'
refused "a version line with more than the version on it" "no version line in [workspace.package]"
bump_repo
rewrite src/fuzz/Cargo.lock 's/^version = "0\.1\.0"/version = "0.0.9"/'
refused "a fuzz lock file that is stale before the bump" "src/fuzz/Cargo.lock is stale before the bump"
bump_repo
rewrite deploy/helm/nextgcore/Chart.yaml '/^appVersion/d'
refused "a chart without an appVersion" "has no single appVersion"

bump_repo
for v in v0.2.0 0.2 '0.2.0"' "0.2.0"$'\n''x' ''; do
  run_step "$BR" "${T}/script.sh" VERSION="$v"
  want_rc 2
  want_untouched
done
result "a version that is not X.Y.Z: refused, and no file changed"

# This repository as it is committed: the script bumps it, and no lock file is
# left behind. A lock file it does not know of (a new workspace that depends on
# these crates) is found here, not by the first --locked build after a release.
rm -rf "$BR"
mkdir -p "$BR"
git -C "${HERE}/.." archive HEAD | tar -x -C "$BR"
cp "${HERE}/bump-release-version.sh" "${BR}/.github/"
bump_repo_commit
versions "${BR}/${LOCK}" | sort > "${T}/before"
run_step "$BR" "${T}/script.sh" VERSION=9999.0.0
want_rc 0
versions "${BR}/${LOCK}" | sed -n 's/ 9999\.0\.0$//p' | sort > "${T}/bumped"
[ -s "${T}/bumped" ] || why="${why} no crate was bumped;"
# "<crate> <old version>" of each bumped crate, as another lock would have it.
awk 'NR == FNR { b[$0] = 1; next } $1 in b' "${T}/bumped" "${T}/before" > "${T}/stale"
while IFS= read -r l; do
  versions "${BR}/${l}" | grep -x -F -f "${T}/stale" > "${T}/left" || continue
  why="${why} ${l} is left with $(tr '\n' ' ' < "${T}/left");"
done < <(gb ls-files -- 'Cargo.lock' '*/Cargo.lock')
result "this repository's own tree: bumped, with no lock file left at the old version"

echo "1..${n}"
if [ "$failed" -ne 0 ]; then
  echo "${failed} of ${n} failed"
  exit 1
fi
echo "all ${n} passed"
