#!/usr/bin/env bash
# Tests of release.yml's "Validate the manifest and resolve the pair" step
# (#2350). The step's own shell is taken out of the workflow file and run in a
# throwaway git repository, the way the runner runs it. No network and no
# GitHub: it needs git and jq only, and runs on every PR (ci.yml
# `release-images`).
#
# release.yml releases HEAD, the commit the dispatched branch was at: the
# version bump is committed on it and tagged. So the step must refuse unless
# HEAD is exactly the nextgcore commit the manifest names.
#
#    1. HEAD is the validated commit: passes and exports the pair
#    2. HEAD is one commit past it: refused, naming the commit the E2E never
#       ran and what to do. An ancestry check lets this one through (#2350)
#    3. HEAD is behind it: refused
#    4. it is on another line of history: refused
#    5. it is not in the repository: refused
#    6-7. no manifest, or an empty file: refused
#    8-12. a manifest that is not JSON (refused unprinted), lacks a sha or has
#       an empty one: refused
#   13. HEAD is the version bump an earlier run of the workflow pushed on the
#       validated commit, with no tag: refused, without the advice to run CI
#       again, which cannot finish that release
#   14-16. a commit that only looks like that bump (it has a tag, is not on the
#       validated commit, or changes another file too): the ordinary refusal
#   17. the manifest names a tag object that points at HEAD: refused, the
#       manifest must name the commit itself
#   18-52. a field of the manifest is not of the form ci.yml writes (a full
#       lowercase sha, the URL of a nextgcore run): refused, whichever field
#   53. run_url is the run id alone: refused (#2372)
#   54-57. a commit with the bump's subject, on the validated commit, untagged,
#       with more in the workspace manifest than the version line (or text
#       after the version on its line): a person's commit, so the ordinary
#       refusal, not the unfinished-release one (#2372)
#   58-65. the same, with a foreign change in a lock file (a dependency's
#       version or checksum, a new crate, a crate with a version of its own,
#       another version for one of ours), in the Helm chart, or with the lock
#       file left stale: the ordinary refusal (#2597)
#   66-69. the manifest's ref for this repository is missing or not main:
#       refused; the other repository's is not this step's to check (#2365)
#   70. this repository's sha in the manifest is not the commit the validating
#       run ran on, as the step before reports it: refused (#2365)
#
# The fixture's src/Cargo.toml has a `version = ` line above
# [workspace.package] too, so the bump is known by the line in that section.
#
# Every refusal must also export nothing, so that no later step has a pair.
# The later steps get the exports through ${{ steps.pair.outputs.* }}, which
# the runner pastes into their scripts; `inert` below does the same with
# whatever a case exported and fails the case if anything ran.
#
# Usage: test-release-validated-commit.sh [release.yml]
#        (default: workflows/release.yml beside this script)
#        SHOW_OUTPUT=1 prints what the step printed in every case.
set -euo pipefail

OWN=nextgcore   # this repository: HEAD must be the manifest's ${OWN}_sha
PEER=nextgsim   # the other half of the pair: recorded, never looked up here
BUMP_FILE=src/Cargo.toml   # the workspace manifest release.yml's version bump changes
LOCK_FILE=src/Cargo.lock   # the workspace's lock file, which it changes too (#2597)
STEP='Validate the manifest and resolve the pair'

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WF="${1:-${HERE}/workflows/release.yml}"
[ -r "$WF" ] || { echo "no such workflow file: ${WF}" >&2; exit 2; }
T="$(mktemp -d -t release-pair-test-XXXXXX)"
trap 'rm -rf "${T}"' EXIT
# shellcheck source=.github/release-test-tree.sh
. "${HERE}/release-test-tree.sh"

# The step's `run: |` block, without its ten columns of indentation. It reads
# its inputs from the environment (#2400), which run_step sets below.
awk -v name="      - name: ${STEP}" '
  $0 == name { found = 1; next }
  found && !inrun && /^      - / { exit }
  found && !inrun && $0 == "        run: |" { inrun = 1; next }
  inrun && /^ *$/ { print ""; next }
  inrun && substr($0, 1, 10) != "          " { exit }
  inrun { print substr($0, 11) }
' "$WF" > "${T}/step.sh"
grep -q 'validated-pair\.json' "${T}/step.sh" \
  || { echo "not ok - no step named '${STEP}' with a run block in ${WF}"; exit 1; }
# shellcheck disable=SC2016  # the ${{ }} are the workflow's, not this shell's
if grep -n -F '${{' "${T}/step.sh"; then
  echo "not ok - the step reads a \${{ }} expression in its script"
  exit 1
fi
echo "# ${WF}: the step's lines that read HEAD:"
grep -n 'HEAD' "${T}/step.sh" | sed 's/^/#   /' || echo "#   (none)"

# A repository as actions/checkout leaves it with fetch-depth 0: every commit
# is present, and `main` is at the commit the run was dispatched on.
#
#   A --- B --- C          B is the commit the manifest names; C changes only
#    \    |                the version in ${BUMP_FILE}
#     D   +-- E            release.yml's bump on B
#         +-- G H I K L    each with the bump's subject, on B: G changes another
#                          file too; H adds a dependency with the version; I
#                          adds one and keeps the version; K changes another
#                          `version = ` line; L puts a comment after the
#                          version (#2372); LOCK_* change a lock
#                          file too, NO_LOCK leaves it as it was; CHART
#                          changes more of the Helm chart
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
R="${T}/repo"
g() { git -C "$R" "$@"; }
git -c init.defaultBranch=main init -q "$R"
release_tree "$R"
registry_entry zerocopy 0.1.0 >> "${R}/${LOCK_FILE}"
# bump <version>: the edit release.yml's bump step makes, by the script it runs.
bump() { (cd "$R" && .github/bump-release-version.sh "$1" > /dev/null); }
# in_lock <crate> <version>: sets that crate's version in the lock file.
in_lock() {
  awk -v n="name = \"$1\"" -v v="version = \"$2\"" '
    hit { $0 = v; hit = 0 }
    $0 == n { hit = 1 }
    { print }' "${R}/${LOCK_FILE}" > "${T}/lock"
  cat "${T}/lock" > "${R}/${LOCK_FILE}"
}
# cargo_toml <version> [<tokio's version> [<a dependency to add> [<text after
# the version>]]]: the workspace manifest as release.yml's bump step finds it,
# the version in [workspace.package], and other `version = ` lines above and
# below it.
cargo_toml() {
  {
    printf '[workspace]\nmembers = ["crates/*"]\n\n'
    printf '[workspace.metadata.docs]\nversion = "1"\n\n'
    printf '[workspace.package]\nversion = "%s"%s\nedition = "2021"\n\n' "$1" "${4:-}"
    printf '[workspace.dependencies]\nserde = "1"\n'
    [ -z "${3:-}" ] || printf '%s\n' "$3"
    printf '\n[workspace.dependencies.tokio]\nversion = "%s"\n' "${2:-1}"
  } > "${R}/${BUMP_FILE}"
}
cargo_toml 0.1.0
echo 'code' > "${R}/other.txt"
g add .
g commit -q -m 'feat: the previous release'
A="$(g rev-parse HEAD)"
g commit -q --allow-empty -m 'feat: validated by the nightly'
B="$(g rev-parse HEAD)"
cargo_toml 0.1.1
g commit -q -a -m 'fix: merged after the nightly'
C="$(g rev-parse HEAD)"
g checkout -q -b side "$A"
g commit -q --allow-empty -m 'feat: on another branch'
D="$(g rev-parse HEAD)"
g checkout -q -b bump "$B"
bump 9.9.9
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
E="$(g rev-parse HEAD)"
g checkout -q -b not-the-bump "$B"
bump 9.9.9
echo 'more code' > "${R}/other.txt"
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
G="$(g rev-parse HEAD)"
g checkout -q -b with-a-dependency "$B"
bump 9.9.9
cargo_toml 9.9.9 1 'left-pad = "1"'
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
H="$(g rev-parse HEAD)"
g checkout -q -b only-a-dependency "$B"
cargo_toml 0.1.0 1 'left-pad = "1"'
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
I="$(g rev-parse HEAD)"
g checkout -q -b another-version-line "$B"
cargo_toml 0.1.0 2
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
K="$(g rev-parse HEAD)"
g checkout -q -b version-and-a-comment "$B"
bump 9.9.9
cargo_toml 9.9.9 1 '' ' # released'
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
L="$(g rev-parse HEAD)"
# #2597: the lock files are part of the bump, and a foreign change in one is not.
g checkout -q -b in-the-lock-a-dependency "$B"
bump 9.9.9
in_lock zerocopy 0.1.1
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
LOCK_DEP="$(g rev-parse HEAD)"
g checkout -q -b in-the-lock-a-new-crate "$B"
bump 9.9.9
registry_entry zzz 1.3.0 >> "${R}/${LOCK_FILE}"
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
LOCK_NEW="$(g rev-parse HEAD)"
g checkout -q -b in-the-lock-a-checksum "$B"
bump 9.9.9
sed 's/^checksum = "0/checksum = "1/' "${R}/${LOCK_FILE}" > "${T}/lock"
cat "${T}/lock" > "${R}/${LOCK_FILE}"
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
LOCK_SUM="$(g rev-parse HEAD)"
g checkout -q -b in-the-lock-a-crate-with-its-own-version "$B"
bump 9.9.9
in_lock "${OWN}-tests" 9.9.9
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
LOCK_OWN="$(g rev-parse HEAD)"
g checkout -q -b in-the-lock-another-version "$B"
bump 9.9.9
in_lock "${OWN}-b" 9.9.8
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
LOCK_OTHER="$(g rev-parse HEAD)"
g checkout -q -b no-lock "$B"
cargo_toml 9.9.9
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
NO_LOCK="$(g rev-parse HEAD)"
g checkout -q -b in-the-fuzz-lock "$B"
bump 9.9.9
registry_entry left-pad 1.3.0 >> "${R}/src/fuzz/Cargo.lock"
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
LOCK_FUZZ="$(g rev-parse HEAD)"
g checkout -q -b in-the-chart "$B"
bump 9.9.9
printf 'dependencies: []\n' >> "${R}/deploy/helm/nextgcore/Chart.yaml"
g commit -q -a -m "chore(release): ${OWN} 9.9.9"
CHART="$(g rev-parse HEAD)"
ABSENT=0123456789abcdef0123456789abcdef01234567
PEER_SHA=89abcdef0123456789abcdef0123456789abcdef
# ci.yml writes the manifest in nextgcore, so its run_url is a nextgcore run.
SERVER=https://github.com
RUN_URL="${SERVER}/NextgCoreLab/nextgcore/actions/runs/4242"

# manifest <this repo's sha> <the peer's sha> [<run_url>]: the manifest as
# ci.yml writes it, both refs main (#2365).
manifest() {
  mkdir -p "${R}/manifest"
  jq -n --arg o "${OWN}_sha" --arg own "$1" --arg p "${PEER}_sha" --arg peer "$2" \
    --arg url "${3-$RUN_URL}" \
    '{($o): $own, ($p): $peer, run_url: $url, nextgcore_ref: "main", nextgsim_ref: "main"}' \
    > "${R}/manifest/validated-pair.json"
}
# with_manifest <jq filter>: the manifest, changed by the filter.
with_manifest() {
  jq "$1" "${R}/manifest/validated-pair.json" > "${T}/changed.json"
  mv "${T}/changed.json" "${R}/manifest/validated-pair.json"
}
# run_step <the commit main is at> [<the validating run's commit>]: sets rc;
# ${T}/out, ${T}/exports. The run's commit, which the step before hands on,
# is the manifest's nextgcore_sha unless given: the commit ci.yml checked out
# is the one it records.
run_step() {
  local run_sha="${2-}"
  [ "$#" -ge 2 ] || run_sha="$(jq -r '.nextgcore_sha // empty' \
    "${R}/manifest/validated-pair.json" 2> /dev/null || true)"
  g checkout -q -B main "$1"
  : > "${T}/exports"
  rc=0
  (cd "$R" && GITHUB_OUTPUT="${T}/exports" GITHUB_SERVER_URL="$SERVER" \
    GITHUB_REPOSITORY="NextgCoreLab/${OWN}" RUN_ID=4242 RUN_HEAD_SHA="$run_sha" \
    "$BASH" --noprofile --norc -eo pipefail "${T}/step.sh") > "${T}/out" 2>&1 || rc=$?
}

n=0
failed=0
why=""
want_rc() { [ "$rc" = "$1" ] || why="${why} exit ${rc}, not $1;"; }
want_failure() { [ "$rc" != 0 ] || why="${why} exit 0;"; }
want_out() { grep -q -F -- "$1" "${T}/out" || why="${why} no '$1' in the output;"; }
want_no_out() { ! grep -q -F -- "$1" "${T}/out" || why="${why} '$1' in the output;"; }
want_export() { grep -q -x -F -- "$1" "${T}/exports" || why="${why} no export '$1';"; }
want_no_exports() {
  [ ! -s "${T}/exports" ] || why="${why} exported $(tr '\n' ' ' < "${T}/exports");"
}
# What the later steps do with the exports: the runner pastes each value into
# their scripts, inside single or double quotes. The values in the cases below
# that are commands would create the file `executed`.
inert() {
  local line q
  while IFS= read -r line; do
    for q in "'" '"'; do
      printf ': %s%s%s\n' "$q" "${line#*=}" "$q" > "${T}/later.sh"
      (cd "$R" && "$BASH" --noprofile --norc "${T}/later.sh") > /dev/null 2>&1 || true
    done
  done < "${T}/exports"
  if [ -e "${R}/executed" ]; then
    rm -f "${R}/executed"
    why="${why} a value from the manifest ran as a command;"
  fi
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

# 1
manifest "$B" "$PEER_SHA"
run_step "$B"
want_rc 0
want_export "${OWN}_sha=${B}"
want_export "${PEER}_sha=${PEER_SHA}"
want_export "run_url=${RUN_URL}"
inert
result "HEAD is the validated commit: the pair is exported"

# 2
run_step "$C"
want_rc 1
want_out "::error::main is at ${C}, not at ${B}"
want_out "fix: merged after the nightly"
want_out "What to do: dispatch"
want_no_exports
result "HEAD is one commit past the validated one: refused, naming that commit and what to do"

# 3
run_step "$A"
want_rc 1
want_out "::error::"
want_no_exports
result "HEAD is behind the validated commit: refused"

# 4
run_step "$D"
want_rc 1
want_out "::error::"
want_no_exports
result "the validated commit is on another line of history: refused"

# 5
manifest "$ABSENT" "$PEER_SHA"
run_step "$B"
want_rc 1
want_out "::error::"
want_no_exports
result "the validated commit is not in the repository: refused"

# 6
rm -f "${R}/manifest/validated-pair.json"
run_step "$B"
want_rc 1
want_out "no validated-pair.json"
want_no_exports
result "no manifest: refused"

# 7
: > "${R}/manifest/validated-pair.json"
run_step "$B"
want_rc 1
want_out "no validated-pair.json"
want_no_exports
result "an empty manifest file: refused"

# 8
printf 'not json\n::notice::printed as it is\n' > "${R}/manifest/validated-pair.json"
run_step "$B"
want_failure
want_no_out "::notice::"
want_no_exports
result "a manifest that is not JSON: refused, and not printed"

# 9
jq -n --arg p "${PEER}_sha" --arg peer "$PEER_SHA" --arg url "$RUN_URL" \
  '{($p): $peer, run_url: $url}' > "${R}/manifest/validated-pair.json"
run_step "$B"
want_failure
want_no_exports
result "a manifest without this repository's sha: refused"

# 10
jq -n --arg o "${OWN}_sha" --arg own "$B" --arg url "$RUN_URL" \
  '{($o): $own, run_url: $url}' > "${R}/manifest/validated-pair.json"
run_step "$B"
want_failure
want_no_exports
result "a manifest without the peer's sha: refused"

# 11
manifest "" "$PEER_SHA"
run_step "$B"
want_rc 1
want_out "empty sha"
want_no_exports
result "an empty sha for this repository: refused"

# 12
manifest "$B" ""
run_step "$B"
want_rc 1
want_out "empty sha"
want_no_exports
result "an empty sha for the peer: refused"

# 13
manifest "$B" "$PEER_SHA"
run_step "$E"
want_rc 1
want_out "::error::main is at ${E}, the version-bump commit"
want_out "chore(release): ${OWN} 9.9.9"
want_out "a run for 9.9.9 would have nothing to commit"
want_out "docs/ci-and-release.md"
want_no_out "What to do: dispatch"
want_no_exports
result "HEAD is the workflow's own bump on the validated commit, untagged: refused as an unfinished release, not sent back to CI"

# 14
g tag -a -m 'an earlier release' 9.9.9 "$E"
run_step "$E"
g tag -d 9.9.9 > /dev/null
want_rc 1
want_out "::error::main is at ${E}, not at ${B}"
want_out "What to do: dispatch"
want_no_exports
result "that bump commit carries a tag, so its release was finished: the ordinary refusal"

# 15
manifest "$A" "$PEER_SHA"
run_step "$E"
want_rc 1
want_out "::error::main is at ${E}, not at ${A}"
want_out "What to do: dispatch"
want_no_exports
result "a bump commit that is not on the validated commit: the ordinary refusal"

# 16
manifest "$B" "$PEER_SHA"
run_step "$G"
want_rc 1
want_out "::error::main is at ${G}, not at ${B}"
want_out "What to do: dispatch"
want_no_exports
result "a commit with the bump's subject that changes another file too: the ordinary refusal"

# 17
g tag -a -m 'a tag on the validated commit' pin "$B"
manifest "$(g rev-parse refs/tags/pin)" "$PEER_SHA"
run_step "$B"
g tag -d pin > /dev/null
want_rc 1
want_out "::error::"
want_no_exports
result "the manifest names a tag object that points at HEAD, not the commit: refused"

# 18 on. Values ci.yml never writes, in each field in turn.
not_a_sha() {  # not_a_sha <what the value is> <the value>
  manifest "$2" "$PEER_SHA"
  run_step "$B"
  want_rc 1
  want_out "not 40 lowercase hex"
  want_no_exports
  inert
  result "this repository's sha is $1: refused before it is used"
  manifest "$B" "$2"
  run_step "$B"
  want_rc 1
  want_out "not 40 lowercase hex"
  want_no_exports
  inert
  result "the peer's sha is $1: refused, nothing exported"
}
not_a_run_url() {  # not_a_run_url <what the value is> <the value>
  manifest "$B" "$PEER_SHA" "$2"
  run_step "$B"
  want_rc 1
  want_out "run_url is not"
  want_no_exports
  inert
  result "run_url is $1: refused, nothing exported"
}
# shellcheck disable=SC2016  # these are data: nothing here is to be expanded
{
  not_a_sha 'a command substitution' '$(touch executed)'
  not_a_sha 'a command in backticks' '`touch executed`'
  not_a_sha 'a way out of single quotes' "'; touch executed; '"
  not_a_sha 'a way out of double quotes' '"; touch executed; "'
  not_a_sha 'a sha, a newline and a command' "${B}"$'\n''touch executed'
  not_a_sha 'a branch name' main
  not_a_sha 'HEAD' HEAD
  not_a_sha 'a revision expression' 'HEAD~1'
  not_a_sha 'an abbreviated sha' "$(printf '%.12s' "$B")"
  not_a_sha 'a sha in upper case' ABCDEF0123456789ABCDEF0123456789ABCDEF01
  not_a_sha '41 hex characters' "${B}0"
  not_a_sha 'an option' '--output=executed'
  not_a_run_url 'empty' ''
  not_a_run_url 'a command substitution' '$(touch executed)'
  not_a_run_url 'a run URL and a command substitution' "${RUN_URL}"'$(touch executed)'
  not_a_run_url 'a run URL and a command in backticks' "${RUN_URL}"'`touch executed`'
  not_a_run_url 'a run URL and a way out of single quotes' "${RUN_URL}'; touch executed; '"
  not_a_run_url 'a run URL and a way out of double quotes' "${RUN_URL}"'"; touch executed; "'
  not_a_run_url 'a run URL, a newline and a command' "${RUN_URL}"$'\n''touch executed'
  not_a_run_url 'a run of another repository' "${SERVER}/someone/else/actions/runs/4242"
  not_a_run_url 'on another host' "https://example.invalid/NextgCoreLab/nextgcore/actions/runs/4242"
  not_a_run_url 'a run URL without the id' "${RUN_URL%4242}"
  not_a_run_url 'a run URL with a path after the id' "${RUN_URL}/attempts/2"
  not_a_run_url 'the run id alone' 4242
}

# 54 on. The bump's subject, parent, file and no tag, but more than the
# version changed: a person's commit, which no CI run validated.
not_only_the_version() {  # not_only_the_version <commit> <what it changes>
  manifest "$B" "$PEER_SHA"
  run_step "$1"
  want_rc 1
  want_out "::error::main is at $1, not at ${B}"
  want_out "What to do: dispatch"
  want_no_out "the version-bump commit"
  want_no_exports
  result "a commit with the bump's subject that $2: the ordinary refusal"
}
not_only_the_version "$H" "adds a dependency as well as the version"
not_only_the_version "$I" "adds a dependency and keeps the version"
not_only_the_version "$K" "changes another version line"
not_only_the_version "$L" "puts a comment after the version"
# #2597: the same for the lock files.
not_only_the_version "$LOCK_DEP" "updates a dependency in the lock file"
not_only_the_version "$LOCK_NEW" "adds a crate to the lock file"
not_only_the_version "$LOCK_SUM" "changes a checksum in the lock file"
not_only_the_version "$LOCK_OWN" "bumps a crate with a version of its own in the lock file"
not_only_the_version "$LOCK_OTHER" "sets another version for a crate in the lock file"
not_only_the_version "$NO_LOCK" "bumps the version and leaves the lock file stale"
not_only_the_version "$LOCK_FUZZ" "adds a crate to the fuzz workspace's lock file"
not_only_the_version "$CHART" "changes more of the Helm chart than its appVersion"

# 66 on. #2365: the manifest records the ref each repository's commit came
# from, and this repository's must be main.
manifest "$B" "$PEER_SHA"
with_manifest "del(.${OWN}_ref)"
run_step "$B"
want_rc 1
want_out "${OWN}_ref is not main"
want_no_exports
result "a manifest without ${OWN}_ref (written before #2365): refused"

manifest "$B" "$PEER_SHA"
with_manifest ".${OWN}_ref = \"feature\""
run_step "$B"
want_rc 1
want_out "${OWN}_ref is not main"
want_no_exports
result "${OWN}_ref is another branch: refused"

manifest "$B" "$PEER_SHA"
with_manifest ".${OWN}_ref = \"refs/heads/main\""
run_step "$B"
want_rc 1
want_out "${OWN}_ref is not main"
want_no_exports
result "${OWN}_ref is refs/heads/main, not the branch name ci.yml writes: refused"

manifest "$B" "$PEER_SHA"
with_manifest ".${PEER}_ref = \"feature\""
run_step "$B"
want_rc 0
want_export "${OWN}_sha=${B}"
result "${PEER}_ref is another branch: not this repository's half, its release.yml checks it"

# 70
manifest "$B" "$PEER_SHA"
run_step "$B" "$ABSENT"
want_rc 1
want_out "nextgcore_sha is not the commit run 4242 ran on (${ABSENT})"
want_no_exports
result "the manifest's nextgcore_sha is not the commit the validating run ran on: refused"

echo "1..${n}"
if [ "$failed" -ne 0 ]; then
  echo "${failed} of ${n} failed"
  exit 1
fi
echo "all ${n} passed"
