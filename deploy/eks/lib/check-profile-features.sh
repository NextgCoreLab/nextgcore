#!/usr/bin/env bash
# check-profile-features.sh -- every nextgcore cargo feature a deploy/eks profile
# names is ON in that profile's build, spelled as the recipes spell it (#2308),
# and no production build turns `test-support` on.
#
#   deploy/eks/lib/check-profile-features.sh
#
# For each profile (and, for PROFILE=demo, each overlay DEMO_OVERLAY can name),
# the build is the profile's core NF packages (PROFILE_CORE_NFS) with one
# `--features <package>/<feature>` per PROFILE_CARGO_FEATURES entry, the spelling
# of deploy/eks/README.md and the build-images.sh recipes. A feature that this
# build does not turn on fails, naming the package and the feature: #2308 was
# `nextgcore-upfd/compute-aware-upf` read as a feature of upfd's self
# dev-dependency, so the 6G profile shipped a default upfd and nothing noticed.
#
# The check fails closed (#2310 review):
# - an entry naming a package that is not in this workspace, or with no
#   `<package>/` at all, fails: profile_build_hint drops such an entry, so its
#   build would ship the package without the feature. Only nextgsim's packages,
#   built from that repository, are skipped;
# - a build that repeats an earlier one gets the earlier one's verdict;
# - a crash of the checker itself is reported as one (exit 2), never as a
#   feature that is off;
# - `test-support` (the test hooks) must be OFF in every unit of every profile
#   build and of the release builder's `cargo build --release`
#   (docker/rust/Dockerfile.builder).
#
# Nothing is compiled. The features come from Cargo's unit graph
# (`cargo build --unit-graph`, the resolution `cargo build` itself uses), unlocked
# on the stable toolchain with RUSTC_BOOTSTRAP. `cargo tree` cannot stand in:
# with dev edges it unifies the dev-dependencies' features (and so hid #2308),
# and without them it panics on a `<package>/<feature>` whose package is another
# selected package's dev-dependency (smfd's in-process upfd).
#
# Exit: 0 when every check passes, 1 when one fails, 2 on a usage or environment
# error or a crash of the checker.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CORE_DIR="$(cd "${EKS_DIR}/../.." && pwd)"
SRC_DIR="${CORE_DIR}/src"

die() { printf 'check-profile-features: %s\n' "$*" >&2; exit 2; }
command -v cargo >/dev/null || die "cargo not found"
command -v python3 >/dev/null || die "python3 not found"

# shellcheck source-path=SCRIPTDIR source=profile.sh
source "${SCRIPT_DIR}/profile.sh"

# The workspace's package names, from the manifests alone (no resolution).
MEMBERS="$(cd "${SRC_DIR}" && cargo metadata --locked --no-deps --format-version 1 \
  | python3 -c 'import json, sys; print(" ".join(p["name"] for p in json.load(sys.stdin)["packages"]))')" \
  || die "cargo metadata failed"

# "<label> US <packages> US <features> US <bad entries>" for one profile load (US:
# the 0x1f unit separator, which unlike a tab never merges empty fields).
# Packages and features are space-separated and limited to workspace members;
# the bad entries (not a workspace package, or no package) are `;`-separated
# reasons. In a subshell: profile.env sets globals, and the demo profile reads
# DEMO_OVERLAY.
profile_build() {  # LABEL PROFILE [DEMO_OVERLAY]
  (
    if [[ -n "${3:-}" ]]; then export DEMO_OVERLAY="$3"; fi
    nextg_load_profile "$2" >/dev/null || exit 3
    local pkgs=() feats=() bad=() entry pf
    for entry in "${PROFILE_CORE_NFS[@]}"; do
      [[ " ${MEMBERS} " == *" ${entry#*:} "* ]] && pkgs+=("${entry#*:}")
    done
    for pf in ${PROFILE_CARGO_FEATURES}; do
      if [[ "${pf}" != */* ]]; then
        bad+=("${pf}: no package (spell it <package>/<feature>)")
        continue
      fi
      case "${pf%%/*}" in
        nextgsim-*) continue ;;  # built from the nextgsim repository
      esac
      if [[ " ${MEMBERS} " != *" ${pf%%/*} "* ]]; then
        bad+=("${pf}: ${pf%%/*} is not a package of this workspace")
        continue
      fi
      feats+=("${pf}")
      [[ " ${pkgs[*]} " == *" ${pf%%/*} "* ]] || pkgs+=("${pf%%/*}")
    done
    local reasons=""
    if (( ${#bad[@]} )); then reasons="$(IFS=';'; printf '%s' "${bad[*]}")"; fi
    printf '%s\x1f%s\x1f%s\x1f%s\n' "$1" "${pkgs[*]}" "${feats[*]}" "${reasons}"
  )
}

BUILDS=()
for dir in "${EKS_DIR}"/profiles/*/; do
  name="$(basename "${dir}")"
  if [[ "${name}" == demo ]]; then
    for overlay in "${EKS_DIR}"/overlays/demo*/ "${EKS_DIR}"/overlays/verify-*/; do
      [[ -d "${overlay}" ]] || continue
      o="$(basename "${overlay}")"
      line="$(profile_build "demo (DEMO_OVERLAY=${o})" demo "${o}")" \
        || die "PROFILE=demo DEMO_OVERLAY=${o} failed to load"
      BUILDS+=("${line}")
    done
  else
    line="$(profile_build "${name}" "${name}")" || die "PROFILE=${name} failed to load"
    BUILDS+=("${line}")
  fi
done
# The release builder's workspace build: no packages named, no features.
BUILDS+=("release builder (cargo build --release)"$'\x1f\x1f\x1f')

# One unit graph's verdict, on stdin: every named feature on in every lib and
# bin unit of its package, and `test-support` off in every unit. Exit 0 when all
# hold, 3 with the reasons when one fails. Any other exit is the checker's own
# failure: 2 from the handler below, 1 from Python itself (a syntax error, or an
# exception outside the handler).
CHECK_GRAPH='
import json, os, sys, traceback
try:
    g = json.load(sys.stdin)
    have = {}
    bad = []
    for u in g["units"]:
        # "path+file:///.../nextgcore-upfd#0.1.0", or "...#name@0.1.0" when the
        # package name is not the directory name.
        path, _, frag = u["pkg_id"].partition("#")
        name = frag.split("@")[0] if "@" in frag else path.rstrip("/").split("/")[-1]
        fs, target, mode = set(u["features"]), u["target"]["name"], u["mode"]
        if "test-support" in fs:
            bad.append(f"test-support: ON in {name} ({target}, {mode})")
        if mode == "build" and set(u["target"]["kind"]) & {"lib", "bin"}:
            have.setdefault(name, []).append((target, fs))
    for pf in os.environ["FEATS"].split():
        pkg, feat = pf.split("/", 1)
        units = have.get(pkg, [])
        if not units:
            bad.append(f"{pf}: no build unit of {pkg}")
        for target, fs in units:
            if feat not in fs:
                on = ", ".join(sorted(fs)) or "none"
                bad.append(f"{pf}: OFF in {pkg} ({target}; on: {on})")
except Exception:
    traceback.print_exc()
    sys.exit(2)
print("\n".join(sorted(set(bad))))
sys.exit(3 if bad else 0)
'

fails=0
SEEN_KEYS=()
SEEN_LABELS=()
SEEN_VERDICTS=()
fail() {  # LABEL REASONS(newline-separated)
  printf 'FAIL  %s:\n' "$1"
  printf '        %s\n' "${2//$'\n'/$'\n'        }"
  fails=$((fails + 1))
}
for line in "${BUILDS[@]}"; do
  IFS=$'\x1f' read -r label pkgs feats badlist <<<"${line}"
  if [[ -n "${badlist}" ]]; then
    fail "${label}" "${badlist//;/$'\n'}"
    continue
  fi
  key="${pkgs}|${feats}"
  same=""
  for i in "${!SEEN_KEYS[@]}"; do
    [[ "${SEEN_KEYS[i]}" == "${key}" ]] && same="${i}"
  done
  if [[ -n "${same}" ]]; then
    if [[ "${SEEN_VERDICTS[same]}" == ok ]]; then
      printf 'ok    %s: the same build as %s\n' "${label}" "${SEEN_LABELS[same]}"
    else
      fail "${label}" "the same build as ${SEEN_LABELS[same]}, which failed"
    fi
    continue
  fi
  args=()
  for p in ${pkgs}; do args+=(-p "${p}"); done
  for f in ${feats}; do args+=(--features "${f}"); done
  graph="$(cd "${SRC_DIR}" && RUSTC_BOOTSTRAP=1 cargo build --locked --release \
    -Z unstable-options --unit-graph ${args[@]+"${args[@]}"})" \
    || die "${label}: cargo build --unit-graph ${args[*]:-} failed"
  rc=0
  verdict="$(FEATS="${feats}" python3 -c "${CHECK_GRAPH}" <<<"${graph}")" || rc=$?
  [[ "${rc}" -eq 0 || "${rc}" -eq 3 ]] \
    || die "${label}: the unit-graph check itself failed (exit ${rc})"
  SEEN_KEYS+=("${key}")
  SEEN_LABELS+=("${label}")
  if [[ "${rc}" -eq 3 ]]; then
    SEEN_VERDICTS+=(fail)
    fail "${label}" "${verdict}"
    continue
  fi
  SEEN_VERDICTS+=(ok)
  printf 'ok    %s: %s\n' "${label}" "${feats:-no nextgcore feature to check}; test-support off"
done

if (( fails )); then
  printf '%d build(s) fail the check (see above)\n' "${fails}" >&2
  exit 1
fi
