#!/usr/bin/env bash
# Self-test of demo d442s-sense-to-connect's run (nextgsim#451 K), run by CI
# with the other overlays' test-scenario.sh. Needs bash, python3 with PyYAML,
# kubectl (its kustomize) and nextgsim checked out beside nextgcore (CI does,
# for the renders).
#
#   1. The render, through the demo profile's toggles (demo_toggles.py) per
#      mode: senfd gets the run's mode (hints, no-hints), both gNBs the pinned
#      act, all three D442A's honest; off renders no demo block anywhere. The
#      six pods of the run (amf, gnb, gnb-east, ue, senf, the AF) share the
#      one-clock label and a required podAffinity on it per node; the UE logs
#      every line the scorer reads at INFO; the AF reads the truth offset from
#      d442s-af-env, optionally, and keeps D442A's env. Controls: the gNBs not
#      pinned, a pod without the affinity, the UE's measurement lines at WARN,
#      the offset not optional.
#   2. Fixture parity: sim-configs.yaml is nextgsim's config/demo-d442s/
#      (gnb-west, gnb-east, ue for p1, ue-slow for p2) with only the
#      addresses changed, the demo block removed and the route parked.
#      Controls: a moved gNB, the consent default off, p2 at another speed, a
#      start_after_secs scenario.sh does not restore.
#   3. The path and the unpark: d442s_select_path makes ue-p2.yaml the UE's
#      config for p2 and changes nothing for p1, then D442A's d442a_unpark (to
#      30 s, and to 30 + SENF_HOLD_S on senf-restart).
#      Controls: a path p3, a ConfigMap without ue-p2.yaml.
#   4. Timing: per path and per arm kind (the plain arms; senf-restart with its
#      hover held SENF_HOLD_S and its 60 s UE-start budget), the UE's hover and
#      flight end within RUN_S, and the AF's --window-s covers the UE-start
#      budget, RUN_S, the settle, the pings and a margin; RUN_S per path is
#      d442s-arms.sh's (plus the hold on senf-restart), the hold and the run-on
#      nextgsim's d442s-gates.sh's, and the run-on leaves at least 10 s of the
#      hover for senfd's first confirmation. Controls: a shorter window, a
#      slower p2, a RUN_S off the compose one, SENF_HOLD_S 41 (parity), a hold
#      of 49 on both sides (p2 leaves the window), the senf-restart budget at
#      90, a run-on of 21 on both sides, nextgsim's run-on at 16 (parity).
#   5. Geometry: both paths stay outside the AF's no-fly area and end in its
#      target area (C8's areas, through D442A's scorer's geodesy). Control: a
#      waypoint inside the no-fly area.
#   6. The AF's command: C8's with only the offset argument appended, and run
#      under a stub probe: no --truth-offset-m with the offset unset or empty,
#      `--truth-offset-m 15` and `-2.5` as one argument each. Control: the
#      argument without its `:+` guard.
#   7. analyze.py (the k8s-only checks): fixtures.py --self-test, and a sweep
#      that makes each D442S check always-pass in turn: the self-test must then
#      fail.
#   8. The scorer, nextgsim's scripts/demo/d442s_score.py: d442s_scorer_ok
#      takes it and refuses one of another layout or without off-all; its own
#      self-test passes; its RUN_FILES equal D442S_RUN_FILES, each written by
#      scenario.sh (or D442A's steps it calls); d442s_score_args maps the
#      seven runs to K's seven arms and refuses the rest; run.json carries the
#      path, the variant and the k8s facts; d442s_consent_ue takes the first
#      Initial UE, from either line nextgsim-gnb logs (each format string in
#      its source, filled in; controls: the raw-NAS line alone, only the ngap
#      task's line); and each arm's run, built by nextgsim's fixtures in
#      kubectl's log format, scores through d442s_score. Controls: a list
#      without ping.txt, a scenario.sh that collects no ping.txt, and the
#      scorer's own failing runs (two handovers, an A3 before the command, a
#      validation FAIL, consent-off acted, one senf start line, a D442S line
#      in off-all, a run of the other path: exit 3).
#   9. senf-restart's gates on the cluster's logs: scenario.sh's
#      senf_gate1_met and senf_gate2_missing (nextgsim's d442s-gates.sh)
#      against a stub kubectl serving a k8s run's real lines: gate 1 from
#      senfd's log since the UE's start, gate 2 from senfd's previous and
#      current containers, gnb-west's and the AF's logs. Controls: no
#      confirmation since the UE's start, life 2 unconfirmed, restartCount 0,
#      one SEN2 setup, no re-subscription; d442s_gates_ok refuses a gates
#      file without the hold, or none. Then senf_restart_gated, the whole
#      step, on that stub: gate 1 + the run-on <= the one SIGTERM <= gate 2.
#      Controls: no confirmation (rc 1, no SIGTERM), no restart (rc 3), one
#      SEN2 setup (rc 1, named), the drone moving before gate 2 (rc 1).
#  10. The revert arms: each one's patch applies to the tree it patches, and
#      every nextgsim 451 patch has an arm; each arm's run (the base arm's with
#      its rule taken out) scored through d442s_score meets d442s_expected_fail.
#      Controls: the base arm's healthy run, an unscorable one (rc 3), another
#      revert's run, a lead run that is late (the A3's handover, a dead HINT
#      chain), no HINT at all, a variant that is no revert. d442s_images_ok:
#      each arm on its own image; refused are the plain image, another patch's,
#      latest, one gNB of two, the patch on the wrong workload, and a revert
#      image under any other arm. The wiring of steps 0 and 7, with controls.
#  11. The UE's restart, D442A's d442a_restart_ue: its cases
#      (../demo-d442a-senf-tracking/ue-restart-cases.sh) on this scenario.
# Exit 0 when every case holds.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../../../.." && pwd)"
SIM="${NEXTGSIM_DIR:-${ROOT}/../nextgsim}"
TOGGLES="${ROOT}/deploy/eks/profiles/demo/demo_toggles.py"
C8="${HERE}/../demo-d442a-senf-tracking"
T="$(mktemp -d -t d442s-scenario-test-XXXXXX)"
trap 'rm -rf -- "${T}"' EXIT
bad=0
ok()  { echo "ok   $*"; }
nok() { echo "FAIL $*"; bad=1; }
# scenario.sh returns at its top level when sourced, which shellcheck reads
# as the end of this file: its functions are checked with scenario.sh itself.
# shellcheck source=/dev/null
. "${HERE}/scenario.sh"
# scenario.sh points HERE at this directory again after D442A's sets it.
[[ "${HERE}" == "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" ]] || { echo "FAIL scenario.sh left HERE at ${HERE}"; exit 1; }
D442S_SCORE="${SIM}/scripts/demo/d442s_score.py"

# expect <pass|fail> <label> <command...>: the command's outcome, its last line
# reported.
expect() {
  local want="$1" label="$2" out rc; shift 2
  out="$("$@" 2>&1)"; rc=$?
  if { [[ "${want}" == pass ]] && [[ ${rc} == 0 ]]; } || { [[ "${want}" == fail ]] && [[ ${rc} != 0 ]]; }; then
    ok "${label}: ${out##*$'\n'}"
  else
    nok "${label} (want ${want}, rc ${rc}): ${out}"
  fi
}

# edit <file> <python statement over s>: rewrite a copied file in place.
edit() {
  python3 - "$1" "$2" <<'PY'
import sys
p, stmt = sys.argv[1], sys.argv[2]
s = open(p).read()
before = s
exec(stmt)
assert s != before, "the edit changed nothing: " + stmt
open(p, "w").write(s)
PY
}

# --- 1. the render ------------------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
render_check() {   # <toggled render> <mode> [<extra UE line the run reads>]
  python3 - "$1" "$2" "${KEY}" "${SIM}" "${UE_UP_LINE}" "${3:-}" "${ROOT}/deploy/eks/lib" <<'PY'
import pathlib, re, sys, yaml
path, mode, key, sim, ue_up, extra, lib = sys.argv[1:8]
docs = [d for d in yaml.safe_load_all(open(path)) if d]
# Every config the render ships parses without a duplicate key, as the gNB's
# and senfd's loaders require (#2538; ../../lib/config_keys.py).
sys.path.insert(0, lib)
import config_keys
bad = config_keys.duplicates(docs)
assert not bad, f"{bad[0][0]}: {bad[0][1]}"
demo = {}
for d in docs:
    if d.get("kind") != "ConfigMap":
        continue
    for k, v in (d.get("data") or {}).items():
        if not k.endswith(".yaml"):
            continue
        try:
            c = yaml.safe_load(v)
        except yaml.YAMLError:
            continue
        if isinstance(c, dict) and "demo" in c:
            demo[f'{d["metadata"]["name"]}/{k}'] = c["demo"]
if mode == "off":
    assert not demo, f"off renders demo blocks in {sorted(demo)}"
    print("render off: no demo block anywhere")
    raise SystemExit
want = {"senf-config/senf.yaml": mode, "nextgsim-configs/gnb.yaml": "act",
        "nextgsim-configs/gnb-east.yaml": "act"}
got = {f: b.get(key, {}).get("mode") for f, b in demo.items() if key in b}
assert got == want, f"{key} modes {got}, want {want}"
for f in want:
    assert demo[f].get("d442a-senf-tracking") == {"enabled": True, "mode": "honest"}, (
        f"{f}: d442a-senf-tracking {demo[f].get('d442a-senf-tracking')}, want honest")
    assert demo[f][key]["enabled"] is True and demo[f]["enabled"] is True, f"{f}: not enabled"
# the six pods of one clock
work = {d["metadata"]["name"]: d for d in docs if d.get("kind") in ("Deployment", "Job")}
for name in ("amf", "gnb", "gnb-east", "ue", "senf", "af"):
    t = work[name]["spec"]["template"]
    assert t["metadata"]["labels"].get("nextg-demo/one-clock") == "d442s", f"{name}: no one-clock label"
    terms = t["spec"]["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
    assert any(x["topologyKey"] == "kubernetes.io/hostname"
               and x["labelSelector"]["matchLabels"] == {"nextg-demo/one-clock": "d442s"} for x in terms), (
        f"{name}: no required podAffinity on one-clock per node")
others = [n for n, d in work.items() if n not in ("amf", "gnb", "gnb-east", "ue", "senf", "af")
          and "nextg-demo/one-clock" in d["spec"]["template"].get("metadata", {}).get("labels", {})]
assert not others, f"one-clock on {others} too"
# the UE logs every line the scorer reads at INFO
env = {e["name"]: e for e in work["ue"]["spec"]["template"]["spec"]["containers"][0]["env"]}
directives = env["RUST_LOG"]["value"].split(",")
default = next((x for x in directives if "=" not in x), "error")
levels = dict(x.split("=", 1) for x in directives if "=" in x)
RANK = {"trace": 0, "debug": 1, "info": 2, "warn": 3, "error": 4, "off": 5}
def level(target):
    best = None
    for t, lv in levels.items():
        if (target == t or target.startswith(t + "::")) and (best is None or len(t) > len(best[0])):
            best = (t, lv)
    return best[1] if best else default
# Each UE line the run reads, with the tracing target taken from the nextgsim
# file that logs it (src/main.rs is the binary's own target, nr_ue), not from
# a hand-written map: #2535's `is now ACTIVE` was mapped to nextgsim_ue while
# nr_ue logs it, and the overlay keeps nr_ue at warn.
TUN_UP = "Created TUN interface "
assert ue_up.startswith(TUN_UP), f"scenario.sh's UE_UP_LINE {ue_up!r} is not the TUN line"
READ = [TUN_UP, "Simulated motion started", "MEAS: A3 entering", "Measurement report generated",
        "Received handover command"] + ([extra] if extra else [])
src = pathlib.Path(sim) / "nextgsim-ue" / "src"
def target_of(f):
    rel = f.relative_to(src).with_suffix("").parts
    if rel == ("main",):
        return "nr_ue"
    rel = rel[:-1] if rel[-1] in ("mod", "lib") else rel
    return "::".join(("nextgsim_ue",) + rel)
for line in READ:
    files = [f for f in sorted(src.rglob("*.rs")) if "test" not in f.name
             and any(line in l and not l.lstrip().startswith("//") for l in f.read_text().splitlines())]
    assert files, f"no nextgsim-ue source logs {line!r} (nextgsim beside nextgcore?)"
    for f in files:
        t = target_of(f)
        assert RANK[level(t)] <= RANK["info"], f"the UE logs {line!r} as {t} ({f.relative_to(src)}) at {level(t)}"
assert RANK[level("nextgsim_ue::rrc::cell_selection")] > RANK["info"], "the UE's rrc chatter is not held back"
# the AF: the offset from d442s-af-env, optional; D442A's env kept
af = work["af"]["spec"]["template"]["spec"]["containers"][0]
aenv = {e["name"]: e for e in af["env"]}
ref = aenv["D442S_AF_TRUTH_OFFSET_M"]["valueFrom"]["configMapKeyRef"]
assert ref == {"name": "d442s-af-env", "key": "truth_offset_m", "optional": True}, ref
assert {"D442A_AF_HOLD_S", "RUST_LOG"} <= set(aenv), f"the AF lost D442A's env: {sorted(aenv)}"
cm = [d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "d442s-af-env"]
assert len(cm) == 1 and cm[0]["data"] == {"truth_offset_m": ""}, "no d442s-af-env with an empty offset"
assert cm[0]["metadata"]["namespace"] == work["af"]["metadata"]["namespace"], "d442s-af-env not in the AF's namespace"
print(f"render {mode}: senf {mode}, gNBs act (pinned), D442A honest; six pods on one clock; "
      f"the UE's read lines at INFO; the AF's offset optional")
PY
}
# toggle <kustomize render> <mode> <out>: the demo profile's post-render.
toggle() {
  cp "$1" "$3" && python3 "${TOGGLES}" "$3" "demo-${KEY}" "${KEY}" "$2" >/dev/null
}
if command -v kubectl >/dev/null && kubectl kustomize "${HERE}" >"${T}/render.yaml" 2>"${T}/render.err"; then
  for mode in hints no-hints off; do
    if toggle "${T}/render.yaml" "${mode}" "${T}/r-${mode}.yaml"; then
      expect pass "render ${mode}" render_check "${T}/r-${mode}.yaml" "${mode}"
    else
      nok "render ${mode}: the toggles refused it"
    fi
  done
  # #2535: a line the UE logs under nr_ue (src/main.rs), which the overlay keeps at warn.
  expect fail "render control: a read UE line nr_ue logs (is now ACTIVE)" \
    render_check "${T}/r-hints.yaml" hints "is now ACTIVE"
  cp "${T}/render.yaml" "${T}/unpinned.yaml"
  edit "${T}/unpinned.yaml" 's = s.replace("gnb.yaml=act gnb-east.yaml=act", "gnb.yaml gnb-east.yaml", 1)'
  toggle "${T}/unpinned.yaml" hints "${T}/r-unpinned.yaml"
  expect fail "render control: the gNBs not pinned" render_check "${T}/r-unpinned.yaml" hints
  cp "${T}/r-hints.yaml" "${T}/r-alone.yaml"
  python3 - "${T}/r-alone.yaml" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
for d in docs:
    if d.get("kind") == "Job" and d["metadata"]["name"] == "af":
        del d["spec"]["template"]["spec"]["affinity"]
yaml.safe_dump_all(docs, open(sys.argv[1], "w"))
PY
  expect fail "render control: the AF without the affinity" render_check "${T}/r-alone.yaml" hints
  cp "${T}/r-hints.yaml" "${T}/r-quiet.yaml"
  edit "${T}/r-quiet.yaml" 's = s.replace("nextgsim_ue::rrc::measurement=info", "nextgsim_ue::rrc::measurement=warn", 1)'
  expect fail "render control: the UE's measurement lines at WARN" render_check "${T}/r-quiet.yaml" hints
  cp "${T}/r-hints.yaml" "${T}/r-required.yaml"
  edit "${T}/r-required.yaml" 'import re; s = re.sub(r"(key: truth_offset_m\n(\s*)name: d442s-af-env\n\s*)optional: true", r"\g<1>optional: false", s, count=1)'
  expect fail "render control: the offset not optional" render_check "${T}/r-required.yaml" hints
  # #2538: a gNB config with a key twice reaches the gNB as it is when the demo is off.
  cp "${T}/render.yaml" "${T}/doubled.yaml"
  edit "${T}/doubled.yaml" 's = s.replace("    nci: 16\n", "    nci: 16\n    nci: 16\n", 1)'
  toggle "${T}/doubled.yaml" off "${T}/r-doubled.yaml"
  expect fail "render control: a gNB config with a key twice (off)" render_check "${T}/r-doubled.yaml" off
else
  nok "kubectl kustomize ${HERE} failed (kubectl, and nextgsim beside nextgcore): $(tail -3 "${T}/render.err" 2>/dev/null)"
fi

# --- 2. fixture parity with nextgsim's committed configs ------------------------------
# shellcheck disable=SC2329  # called through expect
parity() {   # <overlay dir> <nextgsim config/demo-d442s dir>
  python3 - "$1" "$2" <<'PY'
import re, sys, yaml
here, src = sys.argv[1], sys.argv[2]
ns = "nextg-system"
cm = [d for d in yaml.safe_load_all(open(f"{here}/sim-configs.yaml")) if d][0]["data"]
# nextgsim's gnb-start.sh fills the placeholder; each gNB's nf-identities row
# stands in it here (D442A's ids).
PLACEHOLDER = "@D442A_SEN2_NF_INSTANCE_ID@"
IDS = {"gnb.yaml": "6b1d7e3c-0000-4000-8000-0000000713a1",
       "gnb-east.yaml": "6b1d7e3c-0000-4000-8000-0000000713a2"}
for key, name in (("gnb.yaml", "gnb-west.yaml"), ("gnb-east.yaml", "gnb-east.yaml")):
    ours, theirs = yaml.safe_load(cm[key]), yaml.safe_load(open(f"{src}/{name}"))
    assert theirs["sen2"]["nf_instance_id"] == PLACEHOLDER, f"{name}: no gnb-start.sh placeholder"
    theirs["sen2"]["nf_instance_id"] = IDS[key]
    assert "demo" in theirs and "demo" not in ours, f"{key}: a demo block in the overlay, or none in nextgsim's"
    theirs.pop("demo")
    theirs["amf_configs"] = [{"address": f"amf.{ns}.svc.cluster.local", "port": 38412}]
    theirs["upf_addr"] = f"upf.{ns}.svc.cluster.local"
    for k in ("link_ip", "ngap_ip", "gtp_ip"):
        theirs[k] = "0.0.0.0"
    theirs["sen2"]["nrf_uri"] = f"https://nrf.{ns}.svc.cluster.local:7777"
    theirs["sen2"]["senf_uri"] = f"http://senf.{ns}.svc.cluster.local:7820"
    if ours != theirs:
        diff = sorted(k for k in set(ours) | set(theirs) if ours.get(k) != theirs.get(k))
        raise SystemExit(f"{key} differs from nextgsim's {name} in {diff}")
restored = re.search(r"(?m)^ROUTE_START_SECS=(\d+)$", open(f"{here}/scenario.sh").read())
for key, name in (("ue.yaml", "ue.yaml"), ("ue-p2.yaml", "ue-slow.yaml")):
    ue, theirs = yaml.safe_load(cm[key]), yaml.safe_load(open(f"{src}/{name}"))
    assert ue["sim_route"]["start_after_secs"] == 86400, f"{key}: the route is not parked at 86400"
    committed = theirs["sim_route"]["start_after_secs"]
    assert restored and int(restored.group(1)) == committed, (
        f"scenario.sh restores start_after_secs {restored and restored.group(1)}, nextgsim's {name} {committed}")
    ue["sim_route"]["start_after_secs"] = committed
    assert len(theirs["gnb_search_list"]) == 2, theirs["gnb_search_list"]
    theirs["gnb_search_list"] = [f"gnb.{ns}.svc.cluster.local", f"gnb-east.{ns}.svc.cluster.local"]
    if ue != theirs:
        diff = sorted(k for k in set(ue) | set(theirs) if ue.get(k) != theirs.get(k))
        raise SystemExit(f"{key} differs from nextgsim's {name} in {diff}")
print(f"parity: gnb-west/east, ue (p1) and ue-p2 match nextgsim's config/demo-d442s/ "
      f"(routes parked, scenario.sh restores {restored.group(1)})")
PY
}
if [[ -d "${SIM}/config/demo-d442s" ]]; then
  expect pass "parity" parity "${HERE}" "${SIM}/config/demo-d442s"
  cp -r "${SIM}/config/demo-d442s" "${T}/moved"
  edit "${T}/moved/gnb-east.yaml" 's = s.replace("y: -22", "y: -23", 1)'
  expect fail "parity control: gnb-east moved 1 m" parity "${HERE}" "${T}/moved"
  cp -r "${SIM}/config/demo-d442s" "${T}/noconsent"
  edit "${T}/noconsent/gnb-west.yaml" 'import re; s = re.sub(r"(link_consent:\s*\n\s*default:)\s*true", r"\g<1> false", s, count=1)'
  expect fail "parity control: gnb-west's consent default off" parity "${HERE}" "${T}/noconsent"
  cp -r "${SIM}/config/demo-d442s" "${T}/speed"
  edit "${T}/speed/ue-slow.yaml" 's = s.replace("speed_mps: 1.5", "speed_mps: 1.4", 1)'
  expect fail "parity control: p2 at 1.4 m/s" parity "${HERE}" "${T}/speed"
  cp -r "${SIM}/config/demo-d442s" "${T}/later"
  edit "${T}/later/ue.yaml" 'import re; s = re.sub(r"(?m)^(\s*start_after_secs:)\s*30\b", r"\g<1> 25", s, count=1)'
  expect fail "parity control: a start_after_secs scenario.sh does not restore" parity "${HERE}" "${T}/later"
else
  nok "no nextgsim config/demo-d442s at ${SIM} (set NEXTGSIM_DIR): fixture parity unchecked"
fi

# --- 3. the path and the unpark --------------------------------------------------------------
cm_json() {   # <sim-configs.yaml> -> the ConfigMap as kubectl get -o json gives it
  python3 -c '
import json, sys, yaml
d = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]
d["metadata"].update(resourceVersion="1", uid="u")
json.dump(d, sys.stdout)' "$1"
}
# shellcheck disable=SC2329  # called through expect
path_check() {   # <configmap json> <path> [<variant>]
  local start
  start="$(d442s_route_start_s "${3:-none}")"
  d442s_select_path "$1" "$2" >"${T}/path.json" || return 1
  ROUTE_START_SECS="${start}" d442a_unpark "${T}/path.json" >"${T}/path-unparked.json" || return 1
  python3 - "$1" "${T}/path-unparked.json" "$2" "${start}" <<'PY'
import json, sys, yaml
a, b, path, start = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3], int(sys.argv[4])
src = yaml.safe_load(a["data"]["ue-p2.yaml" if path == "p2" else "ue.yaml"])
got = yaml.safe_load(b["data"]["ue.yaml"])
src["sim_route"]["start_after_secs"] = start
assert got == src, f"{path}: the UE's config is not {'ue-p2' if path == 'p2' else 'ue'}.yaml unparked"
assert {k: v for k, v in a["data"].items() if k != "ue.yaml"} == {
    k: v for k, v in b["data"].items() if k != "ue.yaml"}, "another key changed"
print(f"path {path}: ue.yaml is {'ue-p2' if path == 'p2' else 'ue'}.yaml at {got['sim_route']['speed_mps']} m/s, "
      f"unparked to {start} s; nothing else changed")
PY
}
cm_json "${HERE}/sim-configs.yaml" >"${T}/cm.json"
expect pass "path p1" path_check "${T}/cm.json" p1
expect pass "path p2" path_check "${T}/cm.json" p2
expect pass "path p1, senf-restart" path_check "${T}/cm.json" p1 senf-restart
expect pass "path p2, senf-restart" path_check "${T}/cm.json" p2 senf-restart
if [[ "$(d442s_route_start_s senf-restart)" == 70 && "$(d442s_route_start_s none)" == 30 ]]; then
  ok "the unpark: 70 s (30 + SENF_HOLD_S) on senf-restart, 30 s on every other arm"
else
  nok "the unpark: senf-restart $(d442s_route_start_s senf-restart) s, the others $(d442s_route_start_s none) s (want 70, 30)"
fi
expect fail "path control: p3" d442s_select_path "${T}/cm.json" p3
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); del d["data"]["ue-p2.yaml"]; json.dump(d,open(sys.argv[2],"w"))' "${T}/cm.json" "${T}/cm-nop2.json"
expect fail "path control: no ue-p2.yaml" d442s_select_path "${T}/cm-nop2.json" p2

# --- 4. timing -----------------------------------------------------------------------------------
# shellcheck disable=SC2329  # called from timing, through expect
cm_key_of() {   # <sim-configs.yaml> <key> <out> <start_after_secs>, the route unparked
  python3 -c '
import sys, yaml
d = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]["data"][sys.argv[2]]
open(sys.argv[3], "w").write(d.replace("start_after_secs: 86400", "start_after_secs: " + sys.argv[4]))' "$1" "$2" "$3" "$4"
}
# timing <af.yaml> <sim-configs.yaml> <d442s-arms.sh> <d442s-gates.sh>: per
# path and per arm kind (the plain arms, senf-restart with its held hover),
# the UE's hover and flight end within RUN_S, and the AF's window covers the
# arm's UE-start budget, RUN_S, the settle, the pings and the margin. RUN_S
# per path is d442s-arms.sh's, and it adds the hold for senf-restart; the hold
# and the run-on are d442s-gates.sh's. senf-restart's gates fit in the hover:
# senfd's first confirmation may come up to ROUTE_START_SECS - SENF_RUN_ON_S
# after the UE's start (at least 10 s) for gate 2's bound, the restart plus
# SENF_HOLD_S, to end before the motion.
# shellcheck disable=SC2329  # called through expect
timing() {
  local w p v hover flight run need budget start
  w="$(d442a_af_window_s "$1")" || return 1
  for p in p1 p2; do
    for v in none senf-restart; do
      local key=ue.yaml; [[ "${p}" == p2 ]] && key=ue-p2.yaml
      start="$(d442s_route_start_s "${v}")"
      cm_key_of "$2" "${key}" "${T}/timing-${p}-${v}.yaml" "${start}"
      read -r hover flight < <(d442a_route_s "${T}/timing-${p}-${v}.yaml") || return 1
      run="$(d442s_run_s "${p}" "${v}")" || return 1
      budget="$(d442s_restart_budget_s "${v}")"
      need=$(( budget + run + SETTLE_S + PING_S + WINDOW_MARGIN_S ))
      python3 - "${p}" "${v}" "${hover}" "${flight}" "${run}" "${w}" "${need}" "${budget}" "$3" "$4" \
        "${SENF_HOLD_S}" "${SENF_RUN_ON_S}" "${ROUTE_START_SECS}" "$(run_s_of "${p}")" <<'PY' || return 1
import re, sys
p, v = sys.argv[1], sys.argv[2]
hover, flight, run, w, need, budget = map(float, sys.argv[3:9])
arms, gates = open(sys.argv[9]).read(), open(sys.argv[10]).read()
hold, run_on, route_start, base_run = map(int, sys.argv[11:15])
assert hover + flight <= run, f"{p} {v}: hover {hover:g} + flight {flight:g} s > RUN_S {run:g}"
assert need <= w, (f"{p} {v}: --window-s {w:g} < UE-start budget {budget:g} + RUN_S {run:g} + settle + pings "
                   f"+ margin = {need:g}")
m = re.search(r'if \[ "\$path" = p1 \]; then run_s="\$\{D442S_RUN_S:-(\d+)\}"[^;\n]*; '
              r'else run_s="\$\{D442S_RUN_S:-(\d+)\}"[^;\n]*; fi', arms)
assert m, "d442s-arms.sh: no per-path run_s line"
want = {"p1": int(m.group(1)), "p2": int(m.group(2))}[p]
assert base_run == want, f"{p}: RUN_S {base_run}; the compose run's {want}"
assert 'if [ "$arm" = senf-restart ]; then run_s=$((run_s + hold_s)); fi' in arms, \
    "d442s-arms.sh does not add the hold to senf-restart's RUN_S"
for name, mine in (("D442S_SENF_HOLD_S_DEFAULT", hold), ("D442S_SENF_RUN_ON_S_DEFAULT", run_on)):
    g = re.search(r"(?m)^" + name + r"=(\d+)$", gates)
    assert g, f"d442s-gates.sh: no {name}"
    assert int(g.group(1)) == mine, f"{name} {g.group(1)}, scenario.sh's {mine}"
note = ""
if v == "senf-restart":
    slack = route_start - run_on
    assert slack >= 10, (f"senf-restart: the first confirmation must come within {slack} s of the UE's start "
                         f"for gate 2 to end before the motion (ROUTE_START_SECS {route_start} - run-on {run_on})")
    note = f"; hover {hover:g} s holds gate 2 if senfd confirms within {slack} s (run-on {run_on}, hold {hold})"
print(f"{p} {v}: flight ends at {hover + flight:.1f} s <= RUN_S {run:g}; window {w:g} >= {need:g} s "
      f"(UE-start budget {budget:g}){note}")
PY
    done
  done
}
# The controls move one of scenario.sh's constants for the one call (bash's
# dynamic scope: the functions timing calls see the local).
# shellcheck disable=SC2329,SC2034  # called through expect; read by scenario.sh's functions
with_hold() { local SENF_HOLD_S="$1"; shift; "$@"; }
# shellcheck disable=SC2329,SC2034  # called through expect; read by d442s_restart_budget_s
with_budget() { local SENF_RESTART_BUDGET_S="$1"; shift; "$@"; }
# shellcheck disable=SC2329,SC2034  # called through expect; read by timing
with_run_on() { local SENF_RUN_ON_S="$1"; shift; "$@"; }
ARMS_SH="${SIM}/scripts/demo/d442s-arms.sh"
GATES_SH="${SIM}/scripts/demo/d442s-gates.sh"
if [[ -f "${ARMS_SH}" && -f "${GATES_SH}" ]]; then
  expect pass "timing" timing "${C8}/af.yaml" "${HERE}/sim-configs.yaml" "${ARMS_SH}" "${GATES_SH}"
  sed 's/--window-s 240/--window-s 200/' "${C8}/af.yaml" >"${T}/af-short.yaml"
  expect fail "timing control: --window-s 200" timing "${T}/af-short.yaml" "${HERE}/sim-configs.yaml" "${ARMS_SH}" "${GATES_SH}"
  cp "${HERE}/sim-configs.yaml" "${T}/slow.yaml"
  edit "${T}/slow.yaml" 's = s.replace("speed_mps: 1.5", "speed_mps: 0.9", 1)'
  expect fail "timing control: p2 at 0.9 m/s" timing "${C8}/af.yaml" "${T}/slow.yaml" "${ARMS_SH}" "${GATES_SH}"
  # shellcheck disable=SC2016  # the arms file's own text
  sed 's/run_s="${D442S_RUN_S:-100}"/run_s="${D442S_RUN_S:-90}"/' "${ARMS_SH}" >"${T}/arms.sh"
  expect fail "timing control: the compose run's p2 RUN_S 90" timing "${C8}/af.yaml" "${HERE}/sim-configs.yaml" "${T}/arms.sh" "${GATES_SH}"
  expect fail "timing control: SENF_HOLD_S 41 (parity)" \
    with_hold 41 timing "${C8}/af.yaml" "${HERE}/sim-configs.yaml" "${ARMS_SH}" "${GATES_SH}"
  sed 's/^D442S_SENF_HOLD_S_DEFAULT=40$/D442S_SENF_HOLD_S_DEFAULT=49/' "${GATES_SH}" >"${T}/gates-49.sh"
  expect fail "timing control: hold 49 on both sides (p2 leaves the window)" \
    with_hold 49 timing "${C8}/af.yaml" "${HERE}/sim-configs.yaml" "${ARMS_SH}" "${T}/gates-49.sh"
  expect fail "timing control: senf-restart's UE-start budget back at 90" \
    with_budget 90 timing "${C8}/af.yaml" "${HERE}/sim-configs.yaml" "${ARMS_SH}" "${GATES_SH}"
  sed 's/^D442S_SENF_RUN_ON_S_DEFAULT=15$/D442S_SENF_RUN_ON_S_DEFAULT=21/' "${GATES_SH}" >"${T}/gates-run-on-21.sh"
  expect fail "timing control: run-on 21 on both sides (no room for the confirmation in the hover)" \
    with_run_on 21 timing "${C8}/af.yaml" "${HERE}/sim-configs.yaml" "${ARMS_SH}" "${T}/gates-run-on-21.sh"
  sed 's/^D442S_SENF_RUN_ON_S_DEFAULT=15$/D442S_SENF_RUN_ON_S_DEFAULT=16/' "${GATES_SH}" >"${T}/gates-run-on-16.sh"
  expect fail "timing control: d442s-gates.sh's run-on 16 (parity)" \
    timing "${C8}/af.yaml" "${HERE}/sim-configs.yaml" "${ARMS_SH}" "${T}/gates-run-on-16.sh"
else
  nok "no ${ARMS_SH} or ${GATES_SH} (set NEXTGSIM_DIR): timing unchecked"
fi

# --- 5. geometry ------------------------------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
geometry() {   # <sim-configs.yaml> <D442A scorer> <areas dir>
  python3 - "$1" "$2" "$3" <<'PY'
import importlib.util, json, sys, yaml
spec = importlib.util.spec_from_file_location("d442a_score", sys.argv[2])
score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score)
cm = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]["data"]
def poly(name):
    a = json.load(open(f"{sys.argv[3]}/{name}"))
    return [score.geodetic_to_enu(p["lat"], p["lon"], 0.0)[:2] for p in a["pointList"]]
nofly, target = poly("no-fly-area.json"), poly("target-area.json")
def inside(pt, pg):
    x, y, n, c = pt[0], pt[1], len(pg), False
    for i in range(n):
        (x1, y1), (x2, y2) = pg[i], pg[(i + 1) % n]
        if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
            c = not c
    return c
for key in ("ue.yaml", "ue-p2.yaml"):
    u = yaml.safe_load(cm[key])
    pts = [(u["sim_position"]["x"], u["sim_position"]["y"])] + [(w["x"], w["y"]) for w in u["sim_route"]["waypoints"]]
    for a, b in zip(pts, pts[1:]):
        for i in range(201):   # every 0.5 m or finer along each leg
            q = (a[0] + (b[0] - a[0]) * i / 200, a[1] + (b[1] - a[1]) * i / 200)
            assert not inside(q, nofly), f"{key}: the route enters the no-fly area at {q}"
    assert inside(pts[-1], target), f"{key}: the route ends at {pts[-1]}, outside the target area"
print("geometry: both routes stay outside the no-fly area and end in the target area")
PY
}
if [[ -f "${SIM}/scripts/demo/d442a_score.py" ]]; then
  expect pass "geometry" geometry "${HERE}/sim-configs.yaml" "${SIM}/scripts/demo/d442a_score.py" "${C8}/areas"
  cp "${HERE}/sim-configs.yaml" "${T}/nofly.yaml"
  edit "${T}/nofly.yaml" 's = s.replace("- x: 48\n        y: -14\n", "- x: 35\n        y: 0\n", 1)'
  expect fail "geometry control: a waypoint in the no-fly area" geometry "${T}/nofly.yaml" "${SIM}/scripts/demo/d442a_score.py" "${C8}/areas"
else
  nok "no D442A scorer at ${SIM} (set NEXTGSIM_DIR): geometry unchecked"
fi

# --- 6. the AF's command -------------------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
af_same() {   # <af patch> <C8 af.yaml>
  python3 - "$1" "$2" <<'PY'
import sys, yaml
def script(p):
    d = [d for d in yaml.safe_load_all(open(p)) if d and d.get("kind") == "Job"][0]
    return d["spec"]["template"]["spec"]["containers"][0]["args"][0]
ours, theirs = script(sys.argv[1]).splitlines(), script(sys.argv[2]).splitlines()
i = next(i for i, l in enumerate(theirs) if l.strip().startswith("--truth /truth/truth.jsonl"))
want = theirs[:i] + [theirs[i] + " \\",
                     '  ${D442S_AF_TRUTH_OFFSET_M:+--truth-offset-m "${D442S_AF_TRUTH_OFFSET_M}"}'] + theirs[i + 1:]
assert ours == want, "the AF's command is not C8's with only the offset argument appended"
print("af: C8's command, plus the offset argument")
PY
}
# shellcheck disable=SC2329  # called through expect
af_run() {   # <af patch> <offset or -unset> <want args after --wait-s 60>
  python3 - "$1" "${T}" >"${T}/af.sh" <<'PY' || return 1
import sys, yaml
d = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d.get("kind") == "Job"][0]
s = d["spec"]["template"]["spec"]["containers"][0]["args"][0]
s = s.replace("/usr/local/bin/nf-binary", f"{sys.argv[2]}/stub-probe").replace("/out/", f"{sys.argv[2]}/out/")
print(s)
PY
  mkdir -p "${T}/out"
  # shellcheck disable=SC2016  # the stub's own text
  printf '#!/bin/sh\nfor a in "$@"; do printf "[%%s]" "$a"; done; echo\n' >"${T}/stub-probe"
  chmod +x "${T}/stub-probe"
  local got
  if [[ "$2" == -unset ]]; then
    got="$(env -u D442S_AF_TRUTH_OFFSET_M D442A_AF_HOLD_S=0 sh "${T}/af.sh" 2>&1 | head -1)"
  else
    got="$(D442S_AF_TRUTH_OFFSET_M="$2" D442A_AF_HOLD_S=0 sh "${T}/af.sh" 2>&1 | head -1)"
  fi
  got="${got#*\[--wait-s\]\[60\]}"
  [[ "${got}" == "$3" ]] || { echo "offset '$2': the probe got '${got}' after --wait-s 60, want '$3'"; return 1; }
  echo "offset '$2': the probe got '${got:-nothing}' after --wait-s 60"
}
expect pass "af" af_same "${HERE}/patches/af-d442s.yaml" "${C8}/af.yaml"
expect pass "af: offset unset" af_run "${HERE}/patches/af-d442s.yaml" -unset ""
expect pass "af: offset empty" af_run "${HERE}/patches/af-d442s.yaml" "" ""
expect pass "af: offset 15" af_run "${HERE}/patches/af-d442s.yaml" 15 "[--truth-offset-m][15]"
expect pass "af: offset -2.5" af_run "${HERE}/patches/af-d442s.yaml" -2.5 "[--truth-offset-m][-2.5]"
cp "${HERE}/patches/af-d442s.yaml" "${T}/af-unguarded.yaml"
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/af-unguarded.yaml" 's = s.replace("${D442S_AF_TRUTH_OFFSET_M:+--truth-offset-m \"${D442S_AF_TRUTH_OFFSET_M}\"}", "--truth-offset-m \"${D442S_AF_TRUTH_OFFSET_M}\"", 1)'
expect fail "af control: the argument without its guard, offset empty" af_run "${T}/af-unguarded.yaml" "" ""

# --- 7. analyze.py --------------------------------------------------------------------------------
# scenario.sh's wait for the UE's PDU session matches the live TUN line the
# fixtures carry (#2535); `is now ACTIVE`, which the overlay's UE never logs, does not.
# shellcheck disable=SC2329  # called through expect
ue_up_in_fixture() {   # <line>
  python3 - "${HERE}" "$1" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import fixtures
line = fixtures.traced(fixtures.TUN_UP)
assert sys.argv[2] in line, f"{sys.argv[2]!r} is not in the live UE line {line!r}"
print("the UE's PDU-session wait matches the live TUN line")
PY
}
expect pass "ue up line" ue_up_in_fixture "${UE_UP_LINE}"
expect fail "ue up line control: is now ACTIVE" ue_up_in_fixture "is now ACTIVE"
if out="$(python3 "${HERE}/fixtures.py" --self-test 2>&1)"; then ok "${out##*$'\n'}"
else nok "fixtures self-test:"; echo "${out}" | grep -v '^ok'; fi
# Each D442S check made always-pass in turn: the self-test must catch it.
checks="$(sed -n 's/^def \([a-z0-9_]*\)(r):$/\1/p' "${HERE}/analyze.py")"
nchecks=0
missed=0
for chk in ${checks}; do
  nchecks=$((nchecks + 1))
  rm -rf "${T}/sweep" && mkdir -p "${T}/sweep/d442s" && cp -r "${C8}" "${T}/sweep/demo-d442a-senf-tracking"
  cp "${HERE}/analyze.py" "${HERE}/fixtures.py" "${T}/sweep/d442s/"
  python3 - "${T}/sweep/d442s/analyze.py" "${chk}" <<'PY'
import sys
p, name = sys.argv[1], sys.argv[2]
s = open(p).read()
head = f"def {name}(r):\n"
assert s.count(head) == 1, name
s = s.replace(head, head + "    return True, 'swept'\n")
open(p, "w").write(s)
PY
  if python3 "${T}/sweep/d442s/fixtures.py" --self-test >/dev/null 2>&1; then
    nok "sweep: ${chk} always-pass and the self-test still passes (no control for it)"
    missed=$((missed + 1))
  fi
done
if [[ ${missed} -gt 0 ]]; then :
elif [[ ${nchecks} -ge 6 ]]; then ok "sweep: each of the ${nchecks} D442S checks has a control that catches it always-pass"
else nok "sweep found ${nchecks} checks in analyze.py (want 6)"; fi

# --- 8. the scorer --------------------------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
layout() {   # <scorer> <run files> <scenario.sh> <D442A scenario.sh>
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import importlib.util, re, sys
spec = importlib.util.spec_from_file_location("d442s_score", sys.argv[1])
score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score)
files, scen = sys.argv[2].split(), open(sys.argv[3]).read() + open(sys.argv[4]).read()
assert list(score.RUN_FILES) == files, f"the scorer's RUN_FILES {list(score.RUN_FILES)}, D442S_RUN_FILES {files}"
assert score.LAYOUT == "d442s-run/1", score.LAYOUT
unwritten = [f for f in files if not re.search(r'\$\{S\}/' + re.escape(f) + r'[/"]', scen)]
assert not unwritten, f"scenario.sh writes no {unwritten}"
print(f"layout {score.LAYOUT}: the scorer's {len(files)} RUN_FILES, each written by the run")
PY
}
# shellcheck disable=SC2329  # called through expect
args_map() {
  local m v p want got rc=0
  while read -r m v p want; do
    [[ "${v}" == - ]] && v=""
    got="$(d442s_score_args "${m}" "${v}" "${p}")" || got=refused
    [[ "${got}" == "${want//_/ }" ]] || { echo "mode ${m} variant ${v:-none} path ${p}: '${got}', want '${want//_/ }'"; rc=1; }
  done <<'EOF'
hints - p1 --arm_main_--path_p1
hints - p2 --arm_main_--path_p2
no-hints - p1 --arm_no-hints_--path_p1
hints observe p2 --arm_runtime-switch_--path_p2
hints truth-offset p1 --arm_truth-offset_--path_p1
hints consent-off p1 --arm_consent-off_--path_p1
hints senf-restart p2 --arm_senf-restart_--path_p2
hints revert-hint-arm p1 --arm_main_--path_p1
hints revert-lead p2 --arm_main_--path_p2
hints revert-validation-gate p1 --arm_truth-offset_--path_p1
hints revert-consent p1 --arm_consent-off_--path_p1
hints revert-verdict p1 --arm_truth-offset_--path_p1
hints revert-bogus p1 refused
no-hints revert-lead p1 refused
off revert-verdict p1 refused
off - p1 --arm_off-all_--path_p1
off observe p1 refused
no-hints consent-off p1 refused
hints biased p1 refused
hints - p3 refused
EOF
  [[ ${rc} == 0 ]] && echo "the seven runs map to K's arms, the five reverts to their base arms; a variant off hints, another variant and p3 are refused"
  return "${rc}"
}
# shellcheck disable=SC2329  # called through expect
run_json_check() {   # <west> <east>
  local rf
  read -r -a rf <<<"$(d442s_restart_facts 1797595243000 1797595226000 1797595262000)"
  d442s_run_json "--arm senf-restart --path p2" "$1" "$2" 1797595200000 senf-restart \
    platform=k8s 'nodes={"ue":"n1"}' senf_restart_count=1 "${rf[@]}" >"${T}/run.json" || return 1
  d442s_run_json "--arm main --path p1" "$1" "$2" 1797595200000 "" >"${T}/run-main.json" || return 1
  python3 - "${T}/run.json" "${T}/run-main.json" <<'PY'
import json, sys
r, m = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
assert (r["arm"], r["path"], r["variant"]) == ("senf-restart", "p2", "senf-restart"), r
assert r["platform"] == "k8s" and r["nodes"] == {"ue": "n1"} and r["senf_restart_count"] == 1, r
assert r["restart_ms"] == 1797595243000 and r["ue_up_ms"] == 1797595200000, r
assert (r["hold_s"], r["run_on_s"], r["gate1_ms"], r["gate2_ms"]) == (40, 15, 1797595226000, 1797595262000), r
assert (m["arm"], m["path"], m["variant"]) == ("main", "p1", "none"), m
assert "restart_ms" not in m, m
print(f"run.json: arm {r['arm']} path {r['path']} variant {r['variant']}, k8s facts, restart_ms, the hold, "
      f"the run-on and both gates; "
      f"main: variant none")
PY
}
# scored <want rc> <text or -> <label> <case> <mode> <variant> <path>: nextgsim's
# fixture run <case>, in kubectl's log format, through d442s_score.
scored() {
  local want="$1" text="$2" label="$3" d="${T}/score-$4" out rc
  rm -rf "${d}"
  if ! python3 -I "${HERE}/score_fixtures.py" "${SIM}" "$4" "${d}" >"${T}/fx.err" 2>&1; then
    nok "${label}: no fixture ($(tail -1 "${T}/fx.err"))"; return
  fi
  # kubectl's --timestamps form: no `<service> |`, nanoseconds
  if ! grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{9}Z ' "${d}/senf.log"; then
    nok "${label}: the fixture's senf.log is not in kubectl's log format: $(head -c 80 "${d}/senf.log")"; return
  fi
  out="$(d442s_score "$5" "$6" "$7" "${d}" 2>&1)"; rc=$?
  if [[ ${rc} == "${want}" ]] && { [[ "${text}" == - ]] || grep -qF -- "${text}" <<<"${out}"; }; then
    ok "${label}: rc ${rc}$([[ "${text}" == - ]] || echo " $(grep -F -m1 -- "${text}" <<<"${out}")")"
  else
    nok "${label} (want rc ${want}${text:+ and ${text}}, rc ${rc}): $(grep -E 'FAILED|harness|FAIL' <<<"${out}" | head -5)"
  fi
}
if [[ -f "${D442S_SCORE}" ]]; then
  expect pass "scorer present" d442s_scorer_ok "${D442S_SCORE}"
  sed 's/LAYOUT = "d442s-run\/1"/LAYOUT = "d442s-run\/2"/' "${D442S_SCORE}" >"${T}/other_layout.py"
  expect fail "scorer control: another layout" d442s_scorer_ok "${T}/other_layout.py"
  sed 's/"off-all"/"off-both"/g' "${D442S_SCORE}" >"${T}/no_off_all.py"
  expect fail "scorer control: no off-all arm" d442s_scorer_ok "${T}/no_off_all.py"
  expect fail "scorer control: none there" d442s_scorer_ok "${T}/no_score.py"
  expect pass "scorer self-test (nextgsim's)" python3 -I "${SIM}/scripts/demo/test_d442s_score.py"
  expect pass "layout" layout "${D442S_SCORE}" "${D442S_RUN_FILES}" "${HERE}/scenario.sh" "${C8}/scenario.sh"
  expect fail "layout control: no ping.txt in the list" layout "${D442S_SCORE}" "${D442S_RUN_FILES% ping.txt}" "${HERE}/scenario.sh" "${C8}/scenario.sh"
  cp "${HERE}/scenario.sh" "${T}/scenario.sh"
  # shellcheck disable=SC2016  # the edit's text, not an expansion
  edit "${T}/scenario.sh" 's = s.replace("\"${S}/ping.txt\"", "\"${S}/pings.txt\"")'
  expect fail "layout control: scenario.sh collects no ping.txt" layout "${D442S_SCORE}" "${D442S_RUN_FILES}" "${T}/scenario.sh" "${C8}/scenario.sh"
  expect pass "arms" args_map
  python3 -c 'import sys, yaml; print([d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]["data"][sys.argv[2]], end="")' "${HERE}/sim-configs.yaml" gnb.yaml >"${T}/west.yaml"
  python3 -c 'import sys, yaml; print([d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]["data"][sys.argv[2]], end="")' "${HERE}/sim-configs.yaml" gnb-east.yaml >"${T}/east.yaml"
  expect pass "run.json" run_json_check "${T}/west.yaml" "${T}/east.yaml"
  sed '/^sim_position:/,/^  z:/d' "${T}/east.yaml" >"${T}/east-nopos.yaml"
  expect fail "run.json control: gnb-east without sim_position" run_json_check "${T}/west.yaml" "${T}/east-nopos.yaml"
  # gnb-west's Initial UE lines as a live k8s run logs them (kubectl --timestamps
  # in front of tracing's ANSI layout), the restarted UE's after the first one's,
  # and the ngap task's `Sending Initial UE Message: ue_id=` between them.
  gnb_line() {   # <rfc3339 time> <target> <text>
    printf '%s.000000000Z \033[2m%s.000000Z\033[0m \033[32m INFO\033[0m \033[2m%s\033[0m\033[2m:\033[0m %s\n' "$1" "$1" "$2" "$3"
  }
  {
    gnb_line 2026-12-22T10:33:09 nextgsim_gnb::rls::task 'UE detected: ue_id=3, sti=1770012072533857976'
    gnb_line 2026-12-22T10:33:09 nextgsim_gnb::rrc::task 'Initial UE Message via ASN.1 RRCSetupComplete path (ue_id=3, nas_len=23)'
    gnb_line 2026-12-22T10:33:09 nextgsim_gnb::ngap::task 'Sending Initial UE Message: ue_id=3, ran_ue_ngap_id=1, amf_id=0, stream=1, len=76'
    gnb_line 2026-12-22T10:36:32 nextgsim_gnb::rrc::task 'Initial UE Message via ASN.1 RRCSetupComplete path (ue_id=4, nas_len=23)'
  } >"${T}/gnb-two.log"
  # shellcheck disable=SC2329  # called through expect
  first_ue() { local u; u="$(d442s_consent_ue "$1")" && [[ "${u}" == "$2" ]] && echo "consent UE ${u}, the first Initial UE (${3})"; }
  expect pass "consent UE: the first Initial UE" first_ue "${T}/gnb-two.log" 3 "RRCSetupComplete path, live layout"
  gnb_line 2026-12-22T10:33:09 nextgsim_gnb::rrc::task 'Received raw NAS PDU on UL-DCCH, forwarding to NGAP as Initial UE (ue_id=5)' >"${T}/gnb-raw.log"
  expect pass "consent UE: the raw-NAS path's Initial UE" first_ue "${T}/gnb-raw.log" 5 "raw-NAS path"
  # Each Initial UE line nextgsim-gnb's source can log with a `(ue_id=<n>`,
  # filled in: d442s_consent_ue reads the id from every one, so a reworded line
  # fails here (#2544: the RRCSetupComplete path's line was not read).
  # shellcheck disable=SC2329  # called through expect
  source_lines() {   # <nextgsim-gnb src> <out dir>: one log per format string
    python3 - "$1" "$2" <<'PY' || return 1
import pathlib, re, sys
src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
fmts = sorted({m for f in src.rglob("*.rs") for m in re.findall(r'"([^"]*Initial UE[^"]*\(ue_id=\{\}[^"]*)"', f.read_text())})
assert len(fmts) >= 2, f"want the RRCSetupComplete and raw-NAS Initial UE lines in {src}, found {fmts}"
for i, fmt in enumerate(fmts):
    (out / f"src-{i}.log").write_text(f"2026-12-22T10:33:09.000000000Z INFO nextgsim_gnb::rrc::task: {fmt.replace('{}', '7')}\n")
print(len(fmts))
PY
  }
  # shellcheck disable=SC2329  # called through expect
  every_source_line() {   # <nextgsim-gnb src>
    local d n f bad=""
    d="${T}/src-lines"; rm -rf "${d}"; mkdir -p "${d}"
    n="$(source_lines "$1" "${d}")" || return 1
    for f in "${d}"/src-*.log; do
      [[ "$(d442s_consent_ue "${f}")" == 7 ]] || bad="${bad} $(sed 's/.*task: //' "${f}")"
    done
    [[ -z "${bad}" ]] || { echo "no ue_id read from:${bad}"; return 1; }
    echo "the ue_id read from each of nextgsim-gnb's ${n} Initial UE lines"
  }
  expect pass "consent UE: every Initial UE line in nextgsim-gnb's source" every_source_line "${SIM}/nextgsim-gnb/src"
  # Control: the expression this replaced (the raw-NAS line only).
  (
    # shellcheck disable=SC2034  # read by d442s_consent_ue
    D442S_INITIAL_UE='(forwarding to NGAP as Initial UE) \(ue_id=([0-9]+)\)'
    expect fail "consent UE control: only the raw-NAS line read" every_source_line "${SIM}/nextgsim-gnb/src"
    expect fail "consent UE control: only the raw-NAS line read, live layout" first_ue "${T}/gnb-two.log" 3 "RRCSetupComplete path"
    [[ ${bad} == 0 ]]
  ) || bad=1
  : >"${T}/gnb-none.log"
  expect fail "consent UE control: no Initial UE" d442s_consent_ue "${T}/gnb-none.log"
  grep -v 'Initial UE Message via' "${T}/gnb-two.log" >"${T}/gnb-ngap-only.log"
  expect fail "consent UE control: only the ngap task's Sending Initial UE Message" d442s_consent_ue "${T}/gnb-ngap-only.log"
  scored 0 - "score main (p1)" main-p1 hints "" p1
  scored 0 - "score main (p2)" main-p2 hints "" p2
  scored 0 - "score no-hints" no-hints no-hints "" p1
  scored 0 - "score runtime-switch (hints, observe)" runtime-switch hints observe p1
  scored 0 - "score truth-offset" truth-offset hints truth-offset p1
  scored 0 - "score consent-off" consent-off hints consent-off p1
  scored 0 - "score senf-restart" senf-restart hints senf-restart p1
  scored 0 - "score off-all (off)" off-all off "" p1
  scored 1 "expected exactly one" "score control: main with two handovers" main-two-ho hints "" p1
  scored 1 "before the handover command" "score control: main with an A3 before the command" main-hint-after-a3 hints "" p1
  scored 1 "validation=FAIL, expected PASS" "score control: main with a validation FAIL" main-validation-fail hints "" p1
  scored 1 "without consent" "score control: consent-off acted" consent-off-acted hints consent-off p1
  scored 1 "one per life expected" "score control: senf-restart with one start line" senf-restart-no-start-line hints senf-restart p1
  scored 1 "off-all" "score control: a D442S line in off-all" off-all-d442s-line off "" p1
  scored 1 "the HINT sent, expected not sent" "score control: the main run scored as no-hints" main-p1 no-hints "" p1
  scored 3 "run.json path is p2, --path says p1" "score control: a p2 run scored as p1" main-wrong-path hints "" p1
  scored 2 "no scorer arm" "score control: off with a variant has no arm" off-all off observe p1
else
  nok "no scorer at ${D442S_SCORE} (set NEXTGSIM_DIR): the scorer's arms unchecked"
fi

# --- 9. senf-restart's gates on the cluster's logs ---------------------------------------------
# scenario.sh's senf_gate1_met and senf_gate2_missing against a stub kubectl
# that serves real lines of a k8s run (2026-12-22, kubectl --timestamps, the
# gNB's ANSI colours) for the pods named here: gate 1 reads senfd's log since
# the UE's start, gate 2 senfd's previous container then its current one
# (logs_both_lives), gnb-west's gnb container and the AF's af container.
# Controls take one event away each: it alone is named. Then
# senf_restart_gated, the whole step, on the same stub: senfd's container has
# restarted once the exec sent SIGTERM (KSTUB_RESTARTS=never: it never does),
# its current log is the first life's and gnb-west's has its first SEN2 setup
# only until then; every call is recorded.
# shellcheck disable=SC2329  # the stub kubectl, through K
kstub() {
  echo "$*" >>"${KS}/calls"
  local killed=false; [[ -e "${KS}/killed" ]] && killed=true
  case "$*" in
    "get pod senf-0 -o jsonpath="*)
      if [[ "${KSTUB_RESTARTS:-}" == never ]]; then echo 0
      elif [[ -n "${KSTUB_RESTARTS:-}" ]]; then echo "${KSTUB_RESTARTS}"
      elif ${killed}; then echo 1; else echo 0; fi ;;
    "exec senf-0 -c senf -- sh -c kill -TERM 1") touch "${KS}/killed" ;;
    "logs senf-0 -c senf --previous --timestamps") cat "${KS}/senf-prev.log" ;;
    "logs senf-0 -c senf --timestamps") if ${killed} || [[ -n "${KSTUB_RESTARTS:-}" ]]; then cat "${KS}/senf-cur.log"; else cat "${KS}/senf-prev.log"; fi ;;
    "logs senf-0 -c senf --since-time=2026-12-22T16:06:02Z --timestamps")
      # KSTUB_LATE_CONFIRM: the confirmation shows from the second read on.
      if [[ -n "${KSTUB_LATE_CONFIRM:-}" && ! -e "${KS}/since-read" ]]; then touch "${KS}/since-read"
      else cat "${KS}/senf-since.log"; fi ;;
    "logs gnb-west-0 -c gnb --timestamps") if ${killed} || [[ -n "${KSTUB_RESTARTS:-}" ]]; then cat "${KS}/gnb-west.log"; else head -1 "${KS}/gnb-west.log"; fi ;;
    "logs af-0 -c af --timestamps") cat "${KS}/af.log" ;;
    *) echo "kstub: unexpected kubectl $*" >&2; return 1 ;;
  esac
}
gates_fixture() {   # <dir>
  local e; e="$(printf '\033')"
  mkdir -p "$1"
  printf '%s\n' \
    '2026-12-22T16:02:51.240855562Z [2026-12-22T16:02:51.240Z INFO  nextgcore_senfd] SENF started with no track state mode=Honest origin=set' \
    '2026-12-22T16:05:52.742191378Z [2026-12-22T16:05:52.742Z INFO  nextgcore_senfd::tracking] track obj=1 confirmed (seneId west)' \
    '2026-12-22T16:06:05.642191378Z [2026-12-22T16:06:05.642Z INFO  nextgcore_senfd::tracking] track obj=2 confirmed (seneId west)' >"$1/senf-prev.log"
  printf '%s\n' \
    '2026-12-22T16:06:05.642191378Z [2026-12-22T16:06:05.642Z INFO  nextgcore_senfd::tracking] track obj=2 confirmed (seneId west)' >"$1/senf-since.log"
  printf '%s\n' \
    '2026-12-22T16:06:39.321088979Z [2026-12-22T16:06:39.321Z INFO  nextgcore_senfd] SENF started with no track state mode=Honest origin=set' \
    '2026-12-22T16:06:54.622540114Z [2026-12-22T16:06:54.622Z INFO  nextgcore_senfd::tracking] track obj=1 confirmed (seneId west)' >"$1/senf-cur.log"
  printf '%s\n' \
    "2026-12-22T16:05:46.184880632Z ${e}[2m2026-12-22T16:05:46.184778Z${e}[0m ${e}[32m INFO${e}[0m ${e}[2mnextgsim_gnb::sene${e}[0m${e}[2m:${e}[0m SEN2 setup sene=west state=IDLE period_ms=1000" \
    "2026-12-22T16:06:51.184357918Z ${e}[2m2026-12-22T16:06:51.184329Z${e}[0m ${e}[32m INFO${e}[0m ${e}[2mnextgsim_gnb::sene${e}[0m${e}[2m:${e}[0m SEN2 setup sene=west state=IDLE period_ms=1000" >"$1/gnb-west.log"
  printf '%s\n' \
    '2026-12-22T16:05:51.707471573Z AF: SUBSCRIBED sub=72f5f74f154bde80 mode=periodic' \
    '2026-12-22T16:05:51.714275398Z AF: SUBSCRIBED sub=1d130b1a0310675b mode=event' \
    '2026-12-22T16:06:53.190886071Z AF: RESUBSCRIBING after SUBSCRIPTION_NOT_FOUND sub=72f5f74f154bde80 attempt=1/3' \
    '2026-12-22T16:06:53.197975664Z AF: SUBSCRIBED sub=ff24a531bb265431 mode=periodic' >"$1/af.log"
}
# shellcheck disable=SC2329,SC2034  # called through expect; K, S and the pods are read by scenario.sh's functions
gate_names() {   # <fixture dir> [<restartCount>]: gate 2's missing events, a word each
  local K=(kstub) S="${T}/gate-run" SENF_POD=senf-0 GNB_WEST=gnb-west-0 AF_POD=af-0 KS="$1" KSTUB_RESTARTS="${2:-1}"
  mkdir -p "${S}"
  senf_gate2_missing 1 | sed -E "s/^senfd's second start.*/start2/; s/^senfd's second-life.*/confirm2/; s/^gnb-west's.*/west/; s/^the AF's.*/af/" | tr '\n' ' '
}
# shellcheck disable=SC2329,SC2034  # called through expect
gate1_of() {   # <fixture dir>
  local K=(kstub) S="${T}/gate-run" SENF_POD=senf-0 KS="$1" UE_START_RFC=2026-12-22T16:06:02Z
  mkdir -p "${S}"
  senf_gate1_met
}
# shellcheck disable=SC2329  # called through expect
gates_want() {   # <want words> <fixture dir> [<restartCount>]
  local got; got="$(gate_names "$2" "${3:-1}")" || { echo "senf_gate2_missing failed: ${got}"; return 1; }
  [[ "${got}" == "$1" ]] || { echo "missing '${got}', want '$1'"; return 1; }
  echo "missing '${got:-nothing}'"
}
# restart_run <want rc> <text in its output or ""> <fixture dir> [<KSTUB_RESTARTS>] [moved|late]:
# senf_restart_gated in a subshell on a copy of the fixture, run-on 1 s, every
# bound 2 s; on rc 0, gate1_ms + 1000 <= restart_ms <= gate2_ms, gate 1 read
# before the one SIGTERM, and gate 2 read after it.
# shellcheck disable=SC2329,SC2030,SC2031,SC2034,SC2153  # called through expect; a subshell's globals, set and read by scenario.sh's functions
restart_run() {
  local want="$1" text="$2" d="${T}/rr" rc
  rm -rf "${d}"; cp -R "$3" "${d}"; : >"${d}/calls"
  (
    K=(kstub) S="${d}/s" KS="${d}" SENF_POD=senf-0 GNB_WEST=gnb-west-0 AF_POD=af-0 KSTUB_RESTARTS="${4:-}"
    UE_START_RFC=2026-12-22T16:06:02Z SENF_RUN_ON_S=1 GATE1_S=2 SENF_HOLD_S=2 SENF_RESTART_WAIT_S=2
    capture() { :; }; relay_watch() { :; }
    mkdir -p "${S}"; : >"${S}/ue.log"
    [[ "${5:-}" == moved ]] && echo 'Simulated motion started' >"${S}/ue.log"
    [[ "${5:-}" == late ]] && KSTUB_LATE_CONFIRM=1
    senf_restart_gated
    echo "facts ${GATE1_MS} ${RESTART_MS} ${GATE2_MS}"
  ) >"${d}/out" 2>&1
  rc=$?
  [[ ${rc} == "${want}" ]] || { echo "rc ${rc}, want ${want}: $(tr '\n' ' ' <"${d}/out")"; return 1; }
  if [[ -n "${text}" ]]; then
    grep -qF -- "${text}" "${d}/out" || { echo "no '${text}' in: $(tr '\n' ' ' <"${d}/out")"; return 1; }
  fi
  if [[ ${want} != 0 ]]; then
    if [[ "${text}" == "first-life track confirmation" ]] && grep -q '^exec ' "${d}/calls"; then
      echo "SIGTERM sent without gate 1"; return 1
    fi
    echo "rc ${rc}: $(grep -m1 FAIL "${d}/out")"; return 0
  fi
  python3 - "${d}/out" "${d}/calls" <<'PY'
import sys
facts = [l for l in open(sys.argv[1]) if l.startswith("facts ")]
assert facts, "no facts line"
g1, rs, g2 = map(int, facts[-1].split()[1:])
assert g1 + 1000 <= rs <= g2, f"gate 1 {g1}, restart {rs}, gate 2 {g2}: not gate1 + run-on <= restart <= gate 2"
calls = [l.strip() for l in open(sys.argv[2])]
execs = [i for i, c in enumerate(calls) if c.startswith("exec ")]
assert len(execs) == 1, f"{len(execs)} SIGTERMs"
since = [i for i, c in enumerate(calls) if "--since-time=" in c]
prev = [i for i, c in enumerate(calls) if "--previous" in c]
assert since and since[-1] < execs[0], "gate 1 not read before the SIGTERM"
assert prev and prev[0] > execs[0], "gate 2 not read after the SIGTERM"
print(f"restart {rs - g1} ms after gate 1, gate 2 {g2 - rs} ms after the restart; {len(calls)} kubectl calls")
PY
}
if [[ -f "${GATES_SH}" ]]; then
  # shellcheck source=/dev/null
  . "${GATES_SH}"
  gates_fixture "${T}/g-all"
  expect pass "gates: every event of the k8s run" gates_want "" "${T}/g-all"
  expect pass "gate 1: obj=2 confirmed since the UE's start" gate1_of "${T}/g-all"
  gates_fixture "${T}/g-none"; : >"${T}/g-none/senf-since.log"
  expect fail "gate 1 control: no confirmation since the UE's start" gate1_of "${T}/g-none"
  gates_fixture "${T}/g-confirm2"; sed -i.bak '2d' "${T}/g-confirm2/senf-cur.log"
  expect pass "gates control: life 2 never confirmed" gates_want "confirm2 " "${T}/g-confirm2"
  expect pass "gates control: restartCount 0, no previous container read" gates_want "start2 confirm2 " "${T}/g-all" 0
  gates_fixture "${T}/g-west"; sed -i.bak '2d' "${T}/g-west/gnb-west.log"
  expect pass "gates control: gnb-west set up once" gates_want "west " "${T}/g-west"
  gates_fixture "${T}/g-af"; sed -i.bak '3,4d' "${T}/g-af/af.log"
  expect pass "gates control: the AF never re-subscribed" gates_want "af " "${T}/g-af"
  expect pass "d442s_gates_ok: nextgsim's d442s-gates.sh" d442s_gates_ok "${GATES_SH}"
  grep -v '^D442S_SENF_HOLD_S_DEFAULT=' "${GATES_SH}" >"${T}/gates-nohold.sh"
  expect fail "d442s_gates_ok control: no hold" d442s_gates_ok "${T}/gates-nohold.sh"
  expect fail "d442s_gates_ok control: no file (a nextgsim older than nextgsim#793)" d442s_gates_ok "${T}/none.sh"
  expect pass "senf_restart_gated: gate 1, run-on, SIGTERM, restart, gate 2, still hovering" restart_run 0 "" "${T}/g-all"
  expect pass "senf_restart_gated: the confirmation shows on gate 1's second poll" restart_run 0 "" "${T}/g-all" "" late
  expect pass "senf_restart_gated control: no confirmation, no SIGTERM" restart_run 1 "first-life track confirmation" "${T}/g-none"
  expect pass "senf_restart_gated control: the container never restarts" restart_run 3 "did not restart once" "${T}/g-all" never
  expect pass "senf_restart_gated control: gnb-west set up once" restart_run 1 "gnb-west's" "${T}/g-west"
  expect pass "senf_restart_gated control: the drone moved before gate 2" restart_run 1 "moved before" "${T}/g-all" "" moved
else
  nok "no ${GATES_SH} (set NEXTGSIM_DIR): senf-restart's gates unchecked"
fi

# --- 10. the revert arms -----------------------------------------------------------------------
REVERT_ARMS="revert-hint-arm revert-lead revert-validation-gate revert-consent revert-verdict"
# shellcheck disable=SC2329  # called through expect
revert_patches() {   # <arms>: each applies, and no nextgsim 451 patch is without an arm
  local v r name app tree f n=0 used=" "
  for v in $1; do
    r="$(d442s_revert "${v}")" || { echo "${v} is no revert arm"; return 1; }
    read -r name app _ <<<"${r}"
    tree="${SIM}"; [[ "${app}" == senf ]] && tree="${ROOT}"
    f="$(d442s_revert_patch "${name}" "${app}")"
    git -C "${tree}" apply --check "$(cd "$(dirname "${f}")" && pwd)/${f##*/}" || { echo "${v}: ${f} does not apply to ${tree}"; return 1; }
    used="${used}${name} "; n=$((n + 1))
  done
  for f in "${SIM}"/scripts/demo/reverts/451-*.patch; do
    f="${f##*/}"; [[ "${used}" == *" ${f%.patch} "* ]] || { echo "${f} has no arm"; return 1; }
  done
  echo "${n} revert patches apply, and every nextgsim 451 patch has an arm"
}
# shellcheck disable=SC2329  # called through expect
revert_run() {   # <variant> <fixture case> [<python over the run's files, d>]: scored, then judged
  local d="${T}/revert-$1-$2" rc
  rm -rf "${d}"
  python3 -I "${HERE}/score_fixtures.py" "${SIM}" "$2" "${d}" >"${T}/fx.err" 2>&1 || { echo "no fixture: $(tail -1 "${T}/fx.err")"; return 9; }
  [[ -z "${3:-}" ]] || python3 -c "import pathlib, re, sys; d = pathlib.Path(sys.argv[1]); $3" "${d}" || return 9
  d442s_score hints "$1" p1 "${d}" >"${d}/score.txt" 2>&1; rc=$?
  d442s_expected_fail "$1" "${rc}" "${d}/score.txt"
}
# shellcheck disable=SC2329  # called through expect
revert_refused() {   # <text> <revert_run's arguments>: refused, naming the text
  local text="$1" out rc; shift
  out="$(revert_run "$@" 2>&1)"; rc=$?
  [[ ${rc} == 1 ]] || { echo "rc ${rc}, want 1: ${out}"; return 1; }
  grep -qF -- "${text}" <<<"${out}" || { echo "refused, but not on '${text}': ${out}"; return 1; }
  echo "refused: ${out##*$'\n'}"
}
if [[ -f "${D442S_SCORE}" ]]; then
  expect pass "revert patches" revert_patches "${REVERT_ARMS}"
  expect fail "revert patches control: an arm missing" revert_patches "${REVERT_ARMS/revert-lead /}"
  for v in ${REVERT_ARMS}; do
    expect pass "revert ${v}" revert_run "${v}" "${v}"
    base="$(d442s_base_variant "${v}")"
    expect pass "revert ${v} control: the unpatched run" revert_refused "exited 0, want 1" "${v}" "${base:-main-p1}"
  done
  expect pass "revert control: an unscorable run" revert_refused "exited 3, want 1" revert-lead main-p1 '(d / "run.json").unlink()'
  expect pass "revert control: the hint-arm run judged as lead" revert_refused "main: HandoverRequired at t_c-" revert-lead revert-hint-arm
  expect pass "revert control: the lead run judged as hint-arm" revert_refused "0 sensing-hinted handover(s)" revert-hint-arm revert-lead
  expect pass "revert control: the verdict run judged as validation-gate" revert_refused "HINT validation=FAIL" revert-validation-gate revert-verdict
  expect pass "revert control: the validation-gate run judged as verdict" revert_refused "HINT validation=PASS, expected FAIL" revert-verdict revert-validation-gate
  expect pass "revert control: senfd sent no HINT" revert_refused "main: HINT validation=PASS" revert-hint-arm revert-hint-arm \
    'p = d / "senf.log"; t = p.read_text(); u = re.sub(r"(?m)^.*mobility-hint.*\n", "", t); assert t != u; p.write_text(u)'
  expect fail "revert control: a variant that is no revert" d442s_expected_fail truth-offset 1 "${T}/revert-revert-lead-revert-lead/score.txt"
else
  nok "no scorer at ${D442S_SCORE} (set NEXTGSIM_DIR): the revert arms unchecked"
fi

R=registry/ns SHA=@sha256:0123
PLAIN_GNB="${R}/gnb:demo-d442s-sense-to-connect-1-2" PLAIN_SENF="${R}/senf:demo-d442s-sense-to-connect-1-2"
REV_SENF="${R}/senf:d442s-1-revert-451-verdict-always-pass"
for v in "" observe truth-offset consent-off senf-restart; do
  expect pass "images: ${v:-main} on plain images" d442s_images_ok "${v}" "${PLAIN_GNB}" "${PLAIN_GNB}" "${PLAIN_SENF}"
done
for v in ${REVERT_ARMS}; do
  read -r name app _ <<<"$(d442s_revert "${v}")"
  if [[ "${app}" == senf ]]; then a=("${PLAIN_GNB}" "${PLAIN_GNB}" "${REV_SENF}${SHA}"); else a=("${R}/gnb:d442s-2-revert-${name}" "${R}/gnb:d442s-2-revert-${name}" "${PLAIN_SENF}"); fi
  expect pass "images: ${v}" d442s_images_ok "${v}" "${a[@]}"
  expect fail "images control: ${v} on plain images" d442s_images_ok "${v}" "${PLAIN_GNB}" "${PLAIN_GNB}" "${PLAIN_SENF}"
  expect fail "images control: main on ${v}'s" d442s_images_ok "" "${a[@]}"
done
LEAD="${R}/gnb:d442s-2-revert-451-lead"
expect fail "images control: another patch's image" d442s_images_ok revert-consent "${LEAD}" "${LEAD}" "${PLAIN_SENF}"
expect fail "images control: latest" d442s_images_ok revert-lead "${R}/gnb:latest" "${R}/gnb:latest" "${PLAIN_SENF}"
expect fail "images control: no tag" d442s_images_ok revert-lead "${R}/revert-451-lead" "${R}/revert-451-lead" "${PLAIN_SENF}"
expect fail "images control: gnb-east not patched" d442s_images_ok revert-lead "${LEAD}" "${PLAIN_GNB}" "${PLAIN_SENF}"
expect fail "images control: a second revert on senf" d442s_images_ok revert-lead "${LEAD}" "${LEAD}" "${REV_SENF}"
expect fail "images control: no gnb image read" d442s_images_ok "" "" "${PLAIN_GNB}" "${PLAIN_SENF}"

# shellcheck disable=SC2329  # called through expect
revert_wiring() {   # <scenario.sh>
  python3 - "$1" <<'PY'
import sys
s = open(sys.argv[1]).read()
body = s[s.index('SCORE_ARGS="$(d442s_score_args "${DEMO_MODE}"'):]
order = ['ARM_VARIANT="${VARIANT}"', 'VARIANT="$(d442s_base_variant "${ARM_VARIANT}")"',
         'd442s_images_ok "${ARM_VARIANT}" "${IMG_WEST}" "${IMG_EAST}" "${IMG_SENF}")" || { say "FAIL: ${why}"; exit 1; }',
         "\nd442a_sen2_up\n", '"${UE_UP_MS}" "${ARM_VARIANT}" "${facts[@]}"', 'analyze.py" "${S}" "${DEMO_MODE}" "${VARIANT:-none}"',
         'd442s_expected_fail "${ARM_VARIANT}" "${score_rc}" "${S}/score.txt" | tee "${S}/expect.txt"\n  [[ "${PIPESTATUS[0]}" == 0 ]] || exit 1',
         '[[ "${score_rc}" == 0 ]] || exit "${score_rc}"']
at = -1
for o in order:
    i = body.find(o, at + 1)
    assert i > at, f"missing or out of order: {o.strip()}"
    at = i
print("wiring: the images checked before step 1, the base arm's steps, the revert judged before the scorer's exit")
PY
}
expect pass "revert wiring" revert_wiring "${HERE}/scenario.sh"
cp "${HERE}/scenario.sh" "${T}/wiring.sh"
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/wiring.sh" 's = s.replace("  [[ \"${PIPESTATUS[0]}\" == 0 ]] || exit 1\n  exit \"${analyze_rc}\"", "  exit \"${analyze_rc}\"", 1)'
expect fail "revert wiring control: the judgement unread" revert_wiring "${T}/wiring.sh"
cp "${HERE}/scenario.sh" "${T}/wiring.sh"
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/wiring.sh" 's = s.replace("|| { say \"FAIL: ${why}\"; exit 1; }\nsay \"${why}\"", "|| say \"${why}\"", 1)'
expect fail "revert wiring control: a wrong image only reported" revert_wiring "${T}/wiring.sh"

# --- 11. the UE's restart ---------------------------------------------------------------------------
# shellcheck source=/dev/null
. "${C8}/ue-restart-cases.sh"
ue_restart_cases "${HERE}/scenario.sh" "${C8}/scenario.sh"

exit "${bad}"
