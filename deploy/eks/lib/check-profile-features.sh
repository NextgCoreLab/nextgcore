#!/usr/bin/env bash
# check-profile-features.sh -- every nextgcore cargo feature a deploy/eks profile
# names is ON in that profile's build, spelled as the recipes spell it (#2308).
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
# Nothing is compiled. The features come from Cargo's unit graph
# (`cargo build --unit-graph`, the resolution `cargo build` itself uses), unlocked
# on the stable toolchain with RUSTC_BOOTSTRAP. `cargo tree` cannot stand in:
# with dev edges it unifies the dev-dependencies' features (and so hid #2308),
# and without them it panics on a `<package>/<feature>` whose package is another
# selected package's dev-dependency (smfd's in-process upfd).
#
# Features of packages outside this workspace (nextgsim's) are skipped. Profiles
# that name no nextgcore feature are reported and pass. Exit: 0 when every
# feature is on, 1 otherwise, 2 on a usage or environment error.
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

# "<label>\t<packages>\t<features>" for one profile load, packages and features
# space-separated and limited to workspace members. In a subshell: profile.env
# sets globals, and the demo profile reads DEMO_OVERLAY.
profile_build() {  # LABEL PROFILE [DEMO_OVERLAY]
  (
    if [[ -n "${3:-}" ]]; then export DEMO_OVERLAY="$3"; fi
    nextg_load_profile "$2" >/dev/null || exit 3
    local pkgs=() feats=() entry pf
    for entry in "${PROFILE_CORE_NFS[@]}"; do
      [[ " ${MEMBERS} " == *" ${entry#*:} "* ]] && pkgs+=("${entry#*:}")
    done
    for pf in ${PROFILE_CARGO_FEATURES}; do
      [[ " ${MEMBERS} " == *" ${pf%%/*} "* ]] || continue
      feats+=("${pf}")
      [[ " ${pkgs[*]} " == *" ${pf%%/*} "* ]] || pkgs+=("${pf%%/*}")
    done
    printf '%s\t%s\t%s\n' "$1" "${pkgs[*]}" "${feats[*]}"
  )
}

BUILDS=()
for dir in "${EKS_DIR}"/profiles/*/; do
  name="$(basename "${dir}")"
  if [[ "${name}" == demo ]]; then
    for overlay in "${EKS_DIR}"/overlays/demo*/; do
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

fails=0
SEEN_KEYS=()
SEEN_LABELS=()
for line in "${BUILDS[@]}"; do
  IFS=$'\t' read -r label pkgs feats <<<"${line}"
  if [[ -z "${feats}" ]]; then
    printf 'ok    %s: no nextgcore feature to check\n' "${label}"
    continue
  fi
  key="${pkgs}|${feats}"
  same=""
  for i in "${!SEEN_KEYS[@]}"; do
    [[ "${SEEN_KEYS[i]}" == "${key}" ]] && same="${SEEN_LABELS[i]}"
  done
  if [[ -n "${same}" ]]; then
    printf 'ok    %s: the same build as %s\n' "${label}" "${same}"
    continue
  fi
  SEEN_KEYS+=("${key}")
  SEEN_LABELS+=("${label}")
  args=()
  for p in ${pkgs}; do args+=(-p "${p}"); done
  for f in ${feats}; do args+=(--features "${f}"); done
  graph="$(cd "${SRC_DIR}" && RUSTC_BOOTSTRAP=1 cargo build --locked --release \
    -Z unstable-options --unit-graph "${args[@]}")" \
    || die "${label}: cargo build --unit-graph ${args[*]} failed"
  # Every lib and bin unit of the package (the release binary and the library
  # it links) must carry the feature. Exit 1: a feature is off; any other
  # failure is the checker's own.
  rc=0
  verdict="$(FEATS="${feats}" python3 -c '
import json, os, sys
g = json.load(sys.stdin)
have = {}
for u in g["units"]:
    if u["mode"] != "build" or not set(u["target"]["kind"]) & {"lib", "bin"}:
        continue
    # "path+file:///.../nextgcore-upfd#0.1.0", or "...#name@0.1.0" when the
    # package name is not the directory name.
    path, _, frag = u["pkg_id"].partition("#")
    name = frag.split("@")[0] if "@" in frag else path.rstrip("/").split("/")[-1]
    have.setdefault(name, []).append((u["target"]["name"], set(u["features"])))
bad = []
for pf in os.environ["FEATS"].split():
    pkg, feat = pf.split("/", 1)
    units = have.get(pkg, [])
    if not units:
        bad.append(f"{pf}: no build unit of {pkg}")
    for target, fs in units:
        if feat not in fs:
            on = ", ".join(sorted(fs)) or "none"
            bad.append(f"{pf}: OFF in {pkg} ({target}; on: {on})")
print("\n".join(bad))
sys.exit(1 if bad else 0)
' <<<"${graph}")" || rc=$?
  if [[ "${rc}" -eq 1 ]]; then
    printf 'FAIL  %s:\n' "${label}"
    printf '        %s\n' "${verdict//$'\n'/$'\n'        }"
    fails=$((fails + 1))
    continue
  fi
  [[ "${rc}" -eq 0 ]] || die "${label}: the unit-graph check itself failed (exit ${rc})"
  printf 'ok    %s: %s\n' "${label}" "${feats}"
done

if (( fails )); then
  printf '%d profile build(s) leave a named feature off (see above)\n' "${fails}" >&2
  exit 1
fi
