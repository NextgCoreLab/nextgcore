# CI/CD and Release Process

## GitHub Actions workflows

Three workflows live in `.github/workflows/`: `ci.yml`, `release.yml` and `pages.yml`.

### `ci.yml` — build, lint, test, fuzz-target build, cross-repo E2E

Triggers: push and pull request to `main` (and the legacy `initial_commit` branch),
a nightly `schedule` (`cron: "0 4 * * *"`, 04:00 UTC), and manual `workflow_dispatch`.
A dispatch can set `nextgsim_ref` (a nextgsim branch, tag or sha; default `main`) to run
the Docker jobs against a nextgsim change before it merges (#2446). The schedule always
uses `main`. A run with any other `nextgsim_ref` writes no validated-pair manifest, so it
cannot authorise a release.

| Job | What it runs | When |
|-----|--------------|------|
| **Check** | `cargo check --workspace`, then `cargo check --workspace --all-features --all-targets` (every cargo feature of every crate must compile) | every push/PR |
| **Format** | `cargo fmt --all -- --check` | every push/PR |
| **Clippy** | `cargo clippy --workspace`, plus `-p nextgcore-easdfd --features dns-udp --all-targets` | every push/PR (errors gate; warnings are shown) |
| **Rustdoc** | `cargo doc --workspace --no-deps`, then the same with `--all-features`, both with `RUSTDOCFLAGS=-D warnings`: a broken or private intra-doc link, or a stray HTML tag, fails (#2448) | every push/PR |
| **Test** | three jobs at the same time, and `Test`, which passes only when all three do. *workspace*: `cargo test --workspace` without the unit tests of smfd. *smfd*: those tests, once in parallel and once with one thread. *feature builds*: the OAuth2 test of eesd, the kernel SCTP builds, the vendored sctp-proto, and `cargo test -p nextgcore-easdfd --features dns-udp`. No retry: a red run is a real failure. The jobs add swap and disable test debuginfo because the generated RRC codec crates need a lot of rustc memory | every push/PR |
| **Fuzz targets build** | `src/fuzz` is its own workspace: `cargo fmt -- --check` and `cargo clippy --locked --bins -- -D warnings` there | every push/PR |
| **Release image list** | `docker/check-release-images.sh`: every daemon, Dockerfile and deployed image is in the Docker Hub publish list, `docker/release-images.json` (#420). Then `.github/test-release-validated-commit.sh`: `release.yml`'s manifest step, run against throwaway repositories, refuses a branch that is not at the validated commit (#2350). Then `.github/test-release-steps.sh`: the other steps, the same way: the dispatch and input checks and the validating-run check (#2365, #2400), the release notes (#2364), the version bump and its commit (#2597), the publish gate and `latest` (#2367, #2399) | every push/PR |
| **Docker Build** | checks out the sibling `nextgsim`, records the (nextgcore, nextgsim) commit pair, builds `Dockerfile.builder` → binaries → `Dockerfile.core` + per-NF `Dockerfile.nf` images, and fails if any expected image is missing | nightly + dispatch |
| **Docker E2E** | brings up the 5GC (mongodb, nrf, ausf/udm/udr/pcf/nssf/bsf, amf/smf/upf), registers a real nextgsim UE over N2, asserts the Namf event notifications, suspends the UE to RRC_INACTIVE and resumes it with uplink data, drives a Service Request from CM-CONNECTED for a PDU session whose user plane is down (set up with nextgsim's `up-setup-fail` test fault, #2446) and a gNB-initiated UE Context Release, then runs the **0.2.0 UE-flow gate** (`docker/rust/ue-flow-check.sh`): downlink paging of an idle UE, uplink from CM-IDLE, a page after a Service Request, UE-initiated de-registration + re-registration, and UDM `REREGISTRATION_REQUIRED` re-registration, each ending in a 0%-loss ping. A second stage brings up the OAuth2 overlay and asserts authenticated token exchange | nightly + dispatch |
| **Docker E2E (EPC)** | brings up `docker-compose-epc.yml` (hss, pcrf, sgwc, sgwu, pgwc, pgwu, mme), waits for the Sxa and Sxb PFCP associations, then attaches a real LTE UE through nextgsim's eNB (`docker/rust/epc-attach-check.sh`) and pings through the default bearer with 0% loss. Dedicated bearers, handover, idle mode/paging and IPv6 PDN are not asserted | nightly + dispatch |
| **Record the validated commit pair** | runs only if Docker Build and both E2E jobs passed; uploads `validated-pair.json` naming the nextgcore and nextgsim commits that passed together, and the ref each was taken from (`nextgcore_ref`, `nextgsim_ref`). Skipped for a dispatch whose `nextgsim_ref` is not `main` (#2446) | nightly + dispatch |

`Test`/`Clippy`/`Rustdoc` depend on `Check`; the Docker E2E jobs depend on `Docker Build`.

Tests that touch process-global NF state (a `<nf>_context_init` or `std::env::set_var`) must
serialize on the lock declared beside that global, or they race under the default parallelism.

The local one-command matched-sim E2E, `docker/rust/e2e.sh`, is documented in
[`docker/rust/CI.md`](../docker/rust/CI.md).

### `release.yml` — paired release

nextgcore and nextgsim are one system under test, so a release is the **promotion of a commit
pair that passed the nightly E2E together**, not "tag main". `release.yml` is
`workflow_dispatch` only, with inputs:

| Input | Meaning |
|-------|---------|
| `version` | the version to release this repo as: `X.Y.Z`, such as `0.2.0` (no `v`, no pre-release suffix, no leading zeros) |
| `validated_run_id` | the id of a green `ci.yml` run on `main` whose `validated-pair.json` authorises the release: the nightly, or a run dispatched on `main` |
| `paired_version` | the nextgsim version released alongside, `X.Y.Z` |
| `dry_run` | default `true`: validate and print the notes without writing anything |
| `publish_only` | default `false`: release nothing, and publish the Docker Hub images of the existing tag `version` (#2367). `validated_run_id` and `paired_version` are not read; the form still asks for them. See [If a release run fails after its push](#if-a-release-run-fails-after-its-push) |

The workflow refuses to re-release an existing tag, validates the manifest, generates release
notes from `git log <previous release>..<validated sha>`, bumps the version (below), commits,
tags the bump commit, and creates the GitHub release. nextgsim has a sibling workflow that tags
itself from the same manifest.

**The version bump (#2597)** is `.github/bump-release-version.sh X.Y.Z`. It sets
`[workspace.package] version` in `src/Cargo.toml`, the version of every crate that inherits it in
`src/Cargo.lock` and `src/fuzz/Cargo.lock`, and `appVersion` in the Helm chart, so that `--locked`
builds of the release work. It edits version lines only: no dependency is updated, and it stops if
a lock was stale before the bump. The step then has cargo read each lock with `--locked`, and stops
if any other tracked file changed. A dry run does all of this and commits nothing.

**Releases are cut from `main` only (#2365).** Dispatch `release.yml` on `main`
(`gh workflow run release.yml --ref main ...`, or "Use workflow from: main" on the Actions page);
on any other branch or tag the release job's first step refuses a release, and the publish
gate refuses a `publish_only` dispatch. Both checks are in the copy of `release.yml` that the
dispatched ref carries, so a branch cut before this rule, or one whose copy was edited, is not
refused: the rule guards against a mistake, it is not access control. What does hold is who may
dispatch workflows and push, and a tag ruleset (see [Docker Hub images](#docker-hub-images)); a
ruleset can also forbid a tag named `main`.
The pair must come from a `ci.yml` run on `main`: the scheduled nightly, or a run dispatched on
`main`. The workflow asks GitHub, not the manifest, about that run, before it downloads the
manifest: it must be a run of `ci.yml`, of event `schedule` or `workflow_dispatch`, on `main` of
this repository, finished with conclusion `success`. A run dispatched on another branch also writes a
manifest, and is refused. The manifest records the branch each repository's commit was taken
from (`nextgcore_ref`, `nextgsim_ref`); each repository's `release.yml` checks its own is
`main`, and each checks that `nextgcore_sha` is the commit the run ran on. A manifest
written before this rule has no `nextgsim_ref`: release from a newer run. A release from a
maintenance branch is not supported.

**The inputs are checked before anything else (#2400)**, dry run or not: `version` and
`paired_version` must be `X.Y.Z` (each number without a leading zero, as Cargo requires of the
version the bump writes), and `validated_run_id` digits. A refusal does not print the value. The
inputs reach the scripts as environment variables, never pasted into the script text, so a
value with a quote or a `$( )` in it is refused rather than run.

One run per version at a time: runs of `release.yml` for the same version (a release, a
`publish_only` dispatch, a tag push) wait for each other rather than overlap. GitHub keeps one
waiting run per version; a later dispatch replaces a waiting one.

The previous release is the highest `X.Y.Z` tag in the history of the validated commit (#2364).
A pre-release tag such as `0.2.0-rc.1` is not one, and neither is a tag on another branch that
the validated commit does not contain. With no `X.Y.Z` tag in its history the run stops.

**It releases the validated commit and nothing after it (#2350).** The bump is committed on the
commit the run checks out: the one `main` was at when the run was triggered. A
re-run from the Actions page keeps that commit; a new dispatch takes `main`'s tip again.
That commit must be exactly the nextgcore commit the manifest names. Otherwise the run fails in
`Validate the manifest and resolve the pair`, dry run or not. When the branch has moved past
the validated commit, the log lists the commits the E2E never ran. The tag is therefore the
validated commit plus the version bump. nextgsim's workflow applies the same rule to its own
commit. To release a `main` that has moved, dispatch `ci.yml` on it again and use the new run's
id. There is one exception: when the only commit past the validated one is the bump an earlier
release run pushed before it failed, the step says so, and a new `ci.yml` run is not the way
out; see [If a release run fails after its push](#if-a-release-run-fails-after-its-push). The
step knows that bump by what it changes (#2372): its subject is `chore(release): nextgcore
...`, its parent is the validated commit, no tag points at it, and the version bump
made again on the validated commit gives exactly its tree. A commit that changes anything more,
whatever its subject, gets the ordinary refusal. A
commit that lands on the branch while the release runs makes its push fail (it is no longer a
fast-forward), before the tag is pushed.

The same step checks the manifest's fields before it uses them: each sha must be 40 lowercase
hex characters, so a branch name, `HEAD` or an abbreviated sha is refused, and `run_url` must be
the URL of a run in this repository, as `ci.yml` writes it.

After a non-dry-run release, on any pushed version tag, and on a dispatch with `publish_only`,
the `publish-*` jobs push the release's images to Docker Hub; see
[Docker Hub images](#docker-hub-images).

### Docker Hub images

`release.yml` publishes every image in `docker/release-images.json` to Docker Hub (#420).

**Trigger: a version tag only.** Publishing runs for:
- a pushed tag `X.Y.Z` or `X.Y.Z-<pre>`;
- the tag a dispatched `release.yml` run with `dry_run=false` has just created. That tag is
  pushed with `GITHUB_TOKEN`, which starts no workflow, so the same run publishes it;
- an existing tag, named as `version` in a dispatch with `publish_only` (#2367), on `main`
  (#2365). With `dry_run=true` as well, `publish-gate` makes all its checks, writes what it
  would publish to the summary, and the publish jobs are skipped. With `dry_run=false` it
  publishes, after the same checks as a push of that tag. The jobs that run are `main`'s copy of
  `release.yml`, where a pushed tag runs its own copy. A tag that does not exist fails the gate's
  checkout.

Nothing is pushed from a PR, a branch, the nightly or a dry run. The tagged commit must also be on
`main` (`publish-gate` checks its ancestry and fails otherwise), so only reviewed code is
published. Recommended: a tag ruleset (Settings, Rules, Rulesets) that restricts who may create
or move `[0-9]*` tags, since any writer can otherwise push one.

**Setup.** Repository settings, Secrets and variables, Actions:

| Name | Kind | Value |
|------|------|-------|
| `DOCKERHUB_USERNAME` | secret | the Docker Hub account that pushes |
| `DOCKERHUB_TOKEN` | secret | a Docker Hub access token with Read & Write scope, not the password |
| `DOCKERHUB_NAMESPACE` | variable (optional) | the Docker Hub organisation. Without it, images go under `DOCKERHUB_USERNAME` |

Credentials live only in these secrets, never in a file. If either secret is missing, the
`publish-gate` job prints a "Docker Hub publish skipped" notice and the publish jobs are
skipped. The release itself still succeeds. To publish a release made before the secrets
existed, add them and re-run that run's `Docker Hub publish gate` job. GitHub re-runs its
dependent jobs with it. When that run can no longer be re-run, dispatch `release.yml` with
`publish_only` instead.

**Which nextgsim tree builds the binaries.** A release tag (`X.Y.Z`) must be on the version-bump
commit `release.yml` creates for that version: its subject is `chore(release): nextgcore X.Y.Z`,
and its message names the paired nextgsim commit, which `Dockerfile.builder` is given. A
hand-pushed release tag on any other commit, another version's bump commit included, fails the
gate. A pre-release tag may be hand-pushed, as a rehearsal, and builds against nextgsim `main`
with a warning. The images hold only nextgcore binaries either way.

If moving `latest` fails part-way, the job names the images already moved, marks `latest` as
PARTIAL in the summary, and fails. Re-running the job completes it; the versioned tags are
already pushed. The job decides again, when it runs, whether the version is still the highest
release on `main` (#2399): a re-run after a higher release, or a run that finishes after a
higher release's, leaves `latest` alone and says so. One move of `latest` runs at a time;
GitHub keeps only the newest one waiting, so when three releases' moves overlap, the middle
one is cancelled: re-run it, and it decides again.

**What is pushed.** Each image is `<namespace>/<image>:<version>`, built from the tagged commit:
the commit the gate checked, by its sha, so a tag moved while the run builds is not followed.
After every versioned push has succeeded, `<namespace>/<image>:latest` is moved to it, when the
version is the highest `X.Y.Z` tag on `main` (#2399, by version order: `0.10.0` is above
`0.9.0`). Publishing an older release again pushes its versioned images and leaves `latest`
where it is; the gate says so in a notice. A pre-release (`X.Y.Z-<pre>`) never moves `latest`. The image names replace the local-only
`nextgcore-rust/<nf>` names that compose and Helm use:

| Image | Built from |
|-------|------------|
| `nextgcore-core` | `docker/rust/Dockerfile.core`, the base every NF image is built FROM |
| `nextgcore-<nf>`, one per daemon under `src/bins/` (`amf`, `ausf`, `bsf`, `dccf`, `easdf`, `ees`, `hss`, `lmf`, `mbsmf`, `mme`, `nef`, `nrf`, `nsacf`, `nssf`, `nwdaf`, `pcf`, `pcrf`, `pin`, `scp`, `sepp`, `sgwc`, `sgwu`, `smf`, `tsctsf`, `ucmf`, `udm`, `udr`, `upf`) | `docker/rust/Dockerfile.nf` with `NF_NAME=nextgcore-<nf>d` (`nextgcore-tsctsf` for TSCTSF). Binaries come from `Dockerfile.builder`, as in `ci.yml`'s Docker Build |
| `nextgcore-webui` | `docker/webui/Dockerfile` (the Node.js WebUI) |

**First publish.** A pushed image name is public and cannot be cleanly withdrawn, so prove the
setup first. Point `DOCKERHUB_NAMESPACE` at a private namespace and push a pre-release tag such
as `0.2.0-rc.1`. Check the images, then set the variable to the public organisation. The
rehearsal tag does not shorten the release notes: they start at the previous `X.Y.Z` tag.

No published image carries a credential:
- The NF images hold only their binary, plus the runtime directories from `Dockerfile.core`.
  Configs, the home-network keys under `docker/rust/configs/` and TLS material are mounted at
  run time.
- The WebUI image (Node 22 LTS, runs as `node`) has no default account, and refuses to start
  without its secrets. To run it, set:
  - `SECRET_KEY` and `JWT_SECRET_KEY`, random values of at least 32 characters each;
  - `DB_URI`, for example `mongodb://mongodb/nextgcore`;
  - `WEBUI_BIND_ADDR=0.0.0.0` if it should be reachable through a published port. The default
    is `127.0.0.1`. Publish to loopback, for example `-p 127.0.0.1:9999:9999`.

  Then create the first admin with `docker exec -it <container> node server/bin/create-admin.js
  <username>`. Start it after MongoDB is healthy, for example with compose `depends_on:
  condition: service_healthy`; the image no longer carries a wait binary.

The base images (`debian:bookworm-slim`, `rust:1.95.0-bookworm`, `node:22-bookworm-slim`) and every action in
`release.yml` are pinned by digest or commit SHA, with the tag in a comment. To bump a base
image, run `docker buildx imagetools inspect <tag>` and replace the digest.

nextgsim publishes `nextgsim-nr-gnb`, `nextgsim-nr-ue`, `nextgsim-lte-enb` and
`nextgsim-lte-ue` from its own `release.yml`, with the same secrets in that repository.

**The list cannot silently go stale.** `ci.yml`'s `Release image list` job runs
`docker/check-release-images.sh` on every push and PR. It fails when any of these is in neither
the manifest's `images` nor its `excluded` list (which gives a reason for each entry):
- a crate under `src/bins/`;
- a tracked `Dockerfile*`;
- a `nextgcore-rust/<nf>` image referenced in `docker/`, `deploy/` or `k8s/`.

A new NF therefore needs a manifest line in the PR that adds it.

### `pages.yml` — documentation site

Deploys `docs/` to GitHub Pages (runs `docs/scripts/update-api-docs.sh`, uploads `docs/`).
Triggers: `release: [published]` and `workflow_dispatch`. It does not redeploy on every
`docs/**` push. A release created by `release.yml` with the default `GITHUB_TOKEN` does not
start other workflows (a GitHub Actions rule), so after a release run `pages.yml` by hand
from the Actions tab.

The mdBook sources live in `docs-book/`. `pages.yml` builds the book with mdBook **0.5.4**
(`cargo install mdbook --version 0.5.4 --locked`, then `mdbook build docs-book`, which
writes `docs/book/`) and publishes it with the rest of `docs/`, served under `/book/`.
`docs/book/` is a build output and is not committed (#2168): the committed copy once drifted
from its sources for 127 commits. The CI `book` job builds it on every PR with the same
pinned version, and fails if `docs/book/` is committed again. To preview locally, install
the same version and run `mdbook build docs-book` (or `mdbook serve docs-book`).

## Local pre-push gate (mirror of CI)

Run from `src/` before pushing:

```bash
cargo fmt --all -- --check                                  # Format
cargo check --workspace --all-features --all-targets        # Check
cargo clippy --workspace                                    # Clippy
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps  # Rustdoc (CI adds --all-features)
cargo test --workspace                                      # Test
(cd fuzz && cargo clippy --locked --bins -- -D warnings)    # Fuzz targets build
```

Optionally the data-plane E2E: `cd docker/rust && ./e2e.sh`.

## Cutting a release

1. Move the `## [Unreleased]` section of `CHANGELOG.md` under a dated `## [X.Y.Z]` heading and
   merge that to `main` (the release notes the workflow publishes come from `git log`, not from
   the CHANGELOG). Do the same in nextgsim. This comes first: `release.yml` releases only the
   commit a CI run validated, so everything the release contains must be on `main` before that
   run.
2. Get a green `ci.yml` run on that `main`, from the nightly or a manual dispatch on `main`
   (`gh workflow run ci.yml --ref main`); note its run id. A run on any other branch cannot
   authorise a release (#2365). Its `validated-pair.json` artifact names the nextgcore and nextgsim commits it validated.
   Each repository's `main` must still be at its commit when that repository's `release.yml`
   runs. Each workflow looks at its own branch only, so the bump commit the first release puts
   on its `main` does not stop the second. Merge nothing to either until both releases are cut:
   if a `main` moves, its `release.yml` refuses and you need a new run.
3. Run `release.yml` on `main` with `version`, `validated_run_id`, `paired_version` and
   `dry_run=true`; read the notes in the job summary:

   ```bash
   gh workflow run release.yml --ref main -f version=X.Y.Z -f validated_run_id=<run id> \
     -f paired_version=<nextgsim X.Y.Z> -f dry_run=true
   ```

   Then dispatch it again with `-f dry_run=false` to tag and publish (a new dispatch, not
   **Re-run** on the dry run, which would repeat the dry run).
   With the Docker Hub secrets set, the same run then pushes the images
   ([Docker Hub images](#docker-hub-images)).
4. Do the same in nextgsim with the same run id.
5. Run `pages.yml` by hand to publish the docs site for the release.

### If a release run fails after its push

A dry run writes nothing, and so does a run that fails before the last step. The last step,
`Commit, tag and publish`, writes in this order: the bump commit to the branch, the tag, the
GitHub release. The image jobs start only after it has succeeded. Where it stopped decides what
to do. Below, `X.Y.Z` is the version; the commands run in a clone of this repository.

| The step failed | What exists | A new dispatch of `release.yml` says |
|-----------------|-------------|--------------------------------------|
| in the branch push (`main` moved during the run) | nothing | what any dispatch says: it releases if `main` is still at the validated commit |
| after the branch push, in the tag push | the bump commit on `main` | `Validate the manifest and resolve the pair` refuses: `main` is at "the version-bump commit an earlier run of this workflow pushed" |
| after the tag push, in `gh release create` | the bump commit and the tag | `Refuse to re-release an existing tag`: "tag X.Y.Z already exists". A dispatch with `publish_only` publishes the tag's images |

In the last two cases no dispatch finishes the release, and neither does **Re-run** on the
failed run: a re-run starts again from the commit the run was dispatched on, so it stops at the
existing tag, or makes a second bump commit that the branch push rejects. A new `ci.yml` run
does not help either: it would validate the bump commit, and a release of the same version
from it has nothing left to commit. A dispatch with `publish_only` publishes the images of an
existing tag, and nothing else.

**The bump commit is on `main` and has no tag.** There are two ways out, and which one to take
is the maintainers' decision:

- *Finish the release by hand.* Check that `main` is still at the bump commit, tag it as the
  workflow would have, and push the tag:

  ```bash
  git fetch origin
  git log -1 --format='%H %s' origin/main      # chore(release): nextgcore X.Y.Z
  git diff origin/main~1 origin/main           # only version lines, in the files below
  git tag -a X.Y.Z -m "nextgcore X.Y.Z (paired with nextgsim <paired_version>)" origin/main
  git push origin refs/tags/X.Y.Z
  ```

  Read the whole diff, not only the file names. The bump changes `src/Cargo.toml`,
  `src/Cargo.lock`, `src/fuzz/Cargo.lock` and `deploy/helm/nextgcore/Chart.yaml`, one version
  line at a time. A commit that changes anything else, a dependency for example, is not the
  workflow's bump: its tag would release a change no CI run validated.

  A tag pushed by a person starts `release.yml` on that tag, and that run publishes the images
  ([Docker Hub images](#docker-hub-images)). Its gate accepts the tag
  because the commit is on `main` and its message names the paired nextgsim commit. Then create the
  GitHub release as below.
- *Undo the bump and start again.* Revert the bump commit on `main` through a pull request, get
  a green `ci.yml` run on the new tip, and release with that run's id. Nothing is tagged by
  hand; the price is one more CI run, and a bump and its revert in the history and in the
  release notes.

If a commit has landed on `main` on top of the untagged bump, the step no longer recognises the
bump and gives the ordinary advice (#2372). Following it does not finish the release: a run for
the same version stops in `Bump the workspace version`: "already declares X.Y.Z". `main` is no
longer at the bump commit, so take the second way out: revert the bump, then a new `ci.yml` run.

**The tag is there, the GitHub release is not.** Create the release with the notes the failed
run generated. Its `Generate release notes` step printed them in its log, after the line
`generated N lines of notes`; save them as `notes.md`, then:

```bash
gh release create X.Y.Z --title "nextgcore X.Y.Z" --notes-file notes.md
```

A release published by a person starts `pages.yml`, unlike one published by the workflow; look
in the Actions tab, and run `pages.yml` by hand if it did not start.

When the workflow itself pushed the tag, the images are still missing: the image jobs of the
failed run were skipped, and a tag pushed with the workflow's token starts no run. Publish them
with a dispatch of `release.yml` that names the tag and sets `publish_only` (#2367). The tag is
not deleted or pushed again. First a dry run: with `dry_run=true`, `publish-gate` makes all its
checks and writes to the job summary what it would publish.

```bash
gh workflow run release.yml --ref main -f version=X.Y.Z -f publish_only=true -f dry_run=true \
  -f validated_run_id=<the failed run's> -f paired_version=<the failed run's>
```

Read the summary, then run the same command again with `-f dry_run=false` in place of
`-f dry_run=true`: that run publishes. Dispatch it on `main` (`--ref main`): on any other branch
the gate refuses (#2365).

The gate checks the tag as it checks a pushed one: its commit must be on `main`, and a release
tag's commit must be its own bump commit, whose message names the paired nextgsim commit. A
`publish_only` run does not read `validated_run_id` or `paired_version`; the form asks for them
all the same, so give the failed run's values. Publishing a version again pushes its images
again, and moves `latest` to it only if it is the highest release on `main` (#2399).

> **Honesty in release notes:** keep the validation caveat: spec text, golden vectors, strict
> peers and the matched-sim E2E, **not** TTCN-certified or third-party-interop tested. 6G/Rel-20
> items are research prototypes (no frozen stage-3 spec).
