#!/usr/bin/env bash
# Self-test of demo d441d-predictive-ho's overlay and scenario (nextgsim#467).
# No cluster, no network. Needs PyYAML and nextgsim checked out beside nextgcore
# (CI does, for the renders).
#
#   deploy/eks/overlays/demo-d441d-predictive-ho/test-scenario.sh
#
#   1. configs-patch.yaml's gnb.yaml, gnb-east.yaml and ue.yaml are nextgsim's
#      config/demo-predictive-ho/ files except the addresses (Service names),
#      the demo block (the post-render adds it) and the parked route; the
#      start_after_secs scenario.sh restores is nextgsim's.
#   2. d441d_rewrite: the seed on both gNBs, the route unparked, a second seed
#      on an unparked config, the invalid and conflict edits (still YAML, both
#      demos under demo:), and a refusal for an unknown variant or a config
#      that drifted (two seed lines).
#   3. the onnx init container (patches/gnb-d441d-onnx.yaml) adds d440b in
#      verify and the model path in mode onnx only, and refuses a second run.
#   4. d441d_shadowing_agrees and d441d_banner pass and fail as they must.
#   5. the model files are nextgsim's tools/d440b-model ones, byte for byte.
#   6. nextgsim's scorer self-test (scripts/demo/test_d441d_score.py), the one
#      scenario.sh scores with.
#   7. d441d_table: an lsq seed counts only above the lead gate, A3_SLACK_MS
#      (D441D_A3_SLACK_MS), and the failure names it; a3 is not lead-gated. The
#      run path builds the table with it, once, from MIN of the seeds, and calls
#      the scorer's table nowhere else. d441d_scorer_ok refuses a missing scorer
#      and one from before nextgsim#467 PR 1 (no --min-lead-ms), takes
#      nextgsim's, and runs before the first episode.
# `cond && ok ... || not_ok ...` throughout: ok only prints and cannot fail.
# shellcheck disable=SC2015
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
core="$(cd "${here}/../../../.." && pwd)"
sim="${NEXTGSIM_DIR:-${core}/../nextgsim}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
NAMESPACE=test-d441d OUT="${work}/out"
# shellcheck source-path=SCRIPTDIR source=scenario.sh
. "${here}/scenario.sh"
trap 'rm -rf "${work}"' EXIT

n=0
ok() { n=$((n + 1)); printf 'ok %d - %s\n' "${n}" "$*"; }
not_ok() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

# --- 1. parity with nextgsim's committed configs -----------------------------------
python3 -I - "${here}/configs-patch.yaml" "${sim}/config/demo-predictive-ho" "${ROUTE_START_SECS}" <<'PY' \
    && ok "configs-patch.yaml is nextgsim's config/demo-predictive-ho/ but for addresses, demo and the parked route" \
    || not_ok "configs-patch.yaml differs from nextgsim's configs"
import sys, yaml
patch, src, start = sys.argv[1], sys.argv[2], int(sys.argv[3])
data = yaml.safe_load(open(patch))["data"]
ADDR = {"amf_configs", "link_ip", "ngap_ip", "gtp_ip", "upf_addr", "gnb_search_list"}
for ours, theirs in (("gnb.yaml", "gnb-west.yaml"), ("gnb-east.yaml", "gnb-east.yaml"), ("ue.yaml", "ue.yaml")):
    a = yaml.safe_load(data[ours])
    b = yaml.safe_load(open(f"{src}/{theirs}"))
    assert "demo" not in a, f"{ours} carries a demo block"
    if theirs != "ue.yaml":
        assert "demo" in b, f"nextgsim's {theirs} lost its demo block"
    b.pop("demo", None)
    if ours == "ue.yaml":
        assert a["sim_route"]["start_after_secs"] == 86400, "the deployed route is not parked"
        assert b["sim_route"]["start_after_secs"] == start, \
            f"scenario.sh restores {start}, nextgsim commits {b['sim_route']['start_after_secs']}"
        a["sim_route"]["start_after_secs"] = start
        assert a["gnb_search_list"] == ["gnb.nextg-system.svc.cluster.local",
                                        "gnb-east.nextg-system.svc.cluster.local"], a["gnb_search_list"]
    for k in ADDR:
        a.pop(k, None); b.pop(k, None)
    diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    assert not diff, f"{ours} differs from nextgsim's {theirs} in {diff}"
PY

# --- 2. d441d_rewrite ---------------------------------------------------------------
# The deployed ConfigMap: configs-patch's data with the block the post-render merges.
python3 -I - "${here}/configs-patch.yaml" "${work}/cm.json" <<'PY'
import json, sys, yaml
cm = yaml.safe_load(open(sys.argv[1]))
for k in ("gnb.yaml", "gnb-east.yaml"):
    doc = yaml.safe_load(cm["data"][k])
    doc["demo"] = {"enabled": True, "d441d-predictive-ho": {"enabled": True, "mode": "lsq"}}
    cm["data"][k] = yaml.safe_dump(doc, default_flow_style=False, sort_keys=False)
cm["metadata"]["resourceVersion"] = "1"
json.dump(cm, open(sys.argv[2], "w"))
PY
field() {   # JSON KEY: the parsed config
    python3 -I -c 'import json,sys,yaml; print(json.dumps(yaml.safe_load(json.load(open(sys.argv[1]))["data"][sys.argv[2]])))' "$1" "$2"
}
q() { python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); print(eval(sys.argv[2], {"d": d}))' "$1" "$2"; }

d441d_rewrite "${work}/cm.json" "${work}/s7.json" 7 \
    && [[ "$(q "$(field "${work}/s7.json" gnb.yaml)" 'd["shadowing"]["seed"]')" == 7 ]] \
    && [[ "$(q "$(field "${work}/s7.json" gnb-east.yaml)" 'd["shadowing"]["seed"]')" == 7 ]] \
    && [[ "$(q "$(field "${work}/s7.json" ue.yaml)" 'd["sim_route"]["start_after_secs"]')" == 40 ]] \
    && [[ "$(q "$(field "${work}/s7.json" gnb.yaml)" 'd["demo"]["d441d-predictive-ho"]["mode"]')" == lsq ]] \
    && ! grep -q resourceVersion "${work}/s7.json" \
    && ok "d441d_rewrite: the seed on both gNBs, the route unparked, the mode untouched" \
    || not_ok "d441d_rewrite seed 7"
d441d_rewrite "${work}/s7.json" "${work}/s8.json" 8 \
    && [[ "$(q "$(field "${work}/s8.json" gnb-east.yaml)" 'd["shadowing"]["seed"]')" == 8 ]] \
    && ok "d441d_rewrite: a second seed on an unparked config" || not_ok "d441d_rewrite seed 8"
d441d_rewrite "${work}/cm.json" "${work}/inv.json" 1 invalid \
    && [[ "$(q "$(field "${work}/inv.json" gnb.yaml)" 'd["demo"]["d441d-predictive-ho"]["mode"]')" == bogus ]] \
    && [[ "$(q "$(field "${work}/inv.json" gnb-east.yaml)" 'd["demo"]["d441d-predictive-ho"]["mode"]')" == lsq ]] \
    && ok "d441d_rewrite invalid: mode bogus on gnb-west only" || not_ok "d441d_rewrite invalid"
d441d_rewrite "${work}/cm.json" "${work}/con.json" 1 conflict \
    && [[ "$(q "$(field "${work}/con.json" gnb.yaml)" 'sorted(d["demo"])')" == "['d441d-predictive-ho', 'd446a-agent-conflict', 'enabled']" ]] \
    && [[ "$(q "$(field "${work}/con.json" gnb.yaml)" 'd["demo"]["d446a-agent-conflict"]["mode"]')" == load-balancing ]] \
    && [[ "$(q "$(field "${work}/con.json" gnb.yaml)" 'd["demo"]["d441d-predictive-ho"]["mode"]')" == lsq ]] \
    && ok "d441d_rewrite conflict: D446A beside D441D under demo:, still YAML" || not_ok "d441d_rewrite conflict"
if d441d_rewrite "${work}/cm.json" "${work}/x.json" 1 bogus-variant 2>/dev/null; then not_ok "an unknown variant staged"; fi
ok "d441d_rewrite: refuses an unknown variant"
python3 -I -c '
import json, sys
cm = json.load(open(sys.argv[1])); cm["data"]["gnb-east.yaml"] += "  seed: 9\n"
json.dump(cm, open(sys.argv[2], "w"))' "${work}/cm.json" "${work}/drift.json"
if d441d_rewrite "${work}/drift.json" "${work}/x.json" 1 2>"${work}/err"; then not_ok "a drifted config staged"; fi
grep -q 'matched 2 time(s), expected 1' "${work}/err" && ok "d441d_rewrite: a drifted config (two seed lines) fails" \
    || not_ok "drift: $(cat "${work}/err")"

# --- 3. the onnx init container ------------------------------------------------------
python3 -I - "${here}/patches/gnb-d441d-onnx.yaml" "${work}/onnx-init.sh" <<'PY'
import sys, yaml
p = yaml.safe_load(open(sys.argv[1]))
open(sys.argv[2], "w").write(p[0]["value"]["command"][2].replace("f=/etc/nextgsim/gnb.yaml", 'f="$1"'))
PY
# shellcheck disable=SC2016  # a literal $1 in the extracted script
grep -q 'f="$1"' "${work}/onnx-init.sh" || not_ok "the init script's config path was not redirected"
cfg() {   # MODE OUT: a deployed gnb.yaml in MODE
    python3 -I - "${work}/cm.json" "$1" "$2" <<'PY'
import json, sys
t = json.load(open(sys.argv[1]))["data"]["gnb.yaml"].replace("    mode: lsq", "    mode: " + sys.argv[2])
open(sys.argv[3], "w").write(t)
PY
}
cfg onnx "${work}/onnx.yaml"
sh "${work}/onnx-init.sh" "${work}/onnx.yaml" >/dev/null \
    && python3 -I -c '
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
assert d["demo"]["d440b-model-verify"] == {"enabled": True, "mode": "verify"}, d["demo"]
assert d["demo"]["d441d-predictive-ho"]["mode"] == "onnx"
assert d["nwdaf_model_path"] == "/opt/nextgsim/models/nwdaf-trajectory-cv.onnx"' "${work}/onnx.yaml" \
    && ok "onnx init: d440b in verify beside d441d, and the model path" || not_ok "onnx init (onnx)"
if sh "${work}/onnx-init.sh" "${work}/onnx.yaml" >/dev/null 2>&1; then not_ok "the onnx init ran twice"; fi
ok "onnx init: refuses a config that already names d440b or a model path"
cfg a3 "${work}/a3.yaml"; cp "${work}/a3.yaml" "${work}/a3.orig"
sh "${work}/onnx-init.sh" "${work}/a3.yaml" >/dev/null && cmp -s "${work}/a3.yaml" "${work}/a3.orig" \
    && ok "onnx init: any other mode leaves the config as it is" || not_ok "onnx init (a3)"

# --- 4. the per-seed checks -------------------------------------------------------------
line='2026-11-18T10:00:00.1Z  INFO nextgsim_gnb::rls::task: RLS: seeded log-normal shadowing on: sigma=4 dB seed=3 decorrelation=20 m (non-normative simulator model)'
printf '%s\n' "${line}" > "${work}/w.log"; printf '%s\n' "${line}" > "${work}/e.log"
before=${fails}
d441d_shadowing_agrees "${work}/w.log" "${work}/e.log" 3 >/dev/null && (( fails == before )) \
    && ok "shadowing: both gNBs, the same line, this seed" || not_ok "shadowing agrees"
printf '%s\n' "${line/seed=3/seed=4}" > "${work}/e4.log"
d441d_shadowing_agrees "${work}/w.log" "${work}/e4.log" 3 >/dev/null && not_ok "different seeds passed" || true
d441d_shadowing_agrees "${work}/w.log" "${work}/e.log" 5 >/dev/null && not_ok "another seed passed" || true
: > "${work}/none.log"
d441d_shadowing_agrees "${work}/none.log" "${work}/none.log" 3 >/dev/null && not_ok "no shadowing line passed" || true
(( fails == before + 3 )) && ok "shadowing: fails on differing lines, another seed, no line" || not_ok "shadowing negatives (${fails})"
fails=0
printf '%s\n' '2026-11-18T10:00:00Z  WARN nextgsim_demo: DEMO MODE ACTIVE: d440b-model-verify=verify,d441d-predictive-ho=onnx' > "${work}/b.log"
d441d_banner "${work}/b.log" onnx >/dev/null && ! d441d_banner "${work}/b.log" lsq >/dev/null \
    && ! d441d_banner "${work}/b.log" onn >/dev/null \
    && ok "banner: names the mode among the active demos, not another or a prefix" || not_ok "banner"
fails=0

# --- 5. the model is nextgsim's ------------------------------------------------------------
for f in nwdaf-trajectory-cv.onnx nwdaf-trajectory-cv.manifest.json; do
    cmp -s "${here}/model/${f}" "${sim}/tools/d440b-model/${f}" || not_ok "model/${f} differs from nextgsim's"
done
ok "model/ is nextgsim's tools/d440b-model, byte for byte"

# --- 6. the scorer scenario.sh uses ----------------------------------------------------------
[[ "${score_py}" == "${core}/../nextgsim/scripts/demo/d441d_score.py" ]] || not_ok "score_py ${score_py}"
python3 -I "${sim}/scripts/demo/test_d441d_score.py" >"${work}/score.out" 2>&1 \
    && ok "nextgsim's d441d_score.py self-test passes" || { cat "${work}/score.out" >&2; not_ok "scorer self-test"; }

# --- 7. the pass rule: the lead gate ---------------------------------------------------------
# One scored seed per arm, the scorer's columns (compose run 20261209, lsq and a3
# seed 1): the lsq seed's lead lower bound is 2992 ms.
cols='seed\tarm\toutcome\tchain\tpredictor\tlead_lo_ms\tlead_hi_ms\ta3_lo_ms\ta3_hi_ms\ta3_report_ms\tpingpong\treturns\tfailures\tfallbacks\tstranded\texhausted\n'
# shellcheck disable=SC2059  # the format is the fixed rows above
printf "${cols}"'1\tlsq\tpredictive\tok\tlsq\t2992\t5592\t1796832898600\t1796832901200\t-\t0\t0\t0\t0\t0\t0\n' > "${work}/rows-lsq.tsv"
# shellcheck disable=SC2059
printf "${cols}"'1\ta3\ta3\tok\t-\t-\t-\t1796836724600\t1796836727200\t1796836725638\t0\t0\t0\t0\t0\t0\n' > "${work}/rows-a3.tsv"
gate() { A3_SLACK_MS="$1"; shift; d441d_table "$@" > "${work}/table.out" 2>&1; }
gate 250 lsq 1 1 "${work}/rows-lsq.tsv" && grep -qF '| 1/1 |' "${D}/table.md" \
    && ok "d441d_table: lsq passes with its lead (2992 ms) above the 250 ms gate" \
    || { cat "${work}/table.out" >&2; not_ok "lsq at a 250 ms gate"; }
! gate 3000 lsq 1 1 "${work}/rows-lsq.tsv" \
    && grep -qF 'fewer than 1 of 1 seeds passed (chained with lead lower bound > 3000 ms)' "${work}/table.out" \
    && grep -qF 'lead lower bound > 3000 ms on 0/1 seeds' "${D}/table.md" \
    && ok "d441d_table: lsq fails with its lead below a 3000 ms gate, and says so" \
    || { cat "${work}/table.out" >&2; not_ok "lsq at a 3000 ms gate"; }
gate 3000 a3 1 1 "${work}/rows-a3.tsv" \
    && ok "d441d_table: a3 is not lead-gated" || { cat "${work}/table.out" >&2; not_ok "a3 at a 3000 ms gate"; }
! gate 250 a3 "1 2" 2 "${work}/rows-a3.tsv" \
    && grep -qF 'fewer than 2 of 2 seeds passed (chained)' "${work}/table.out" \
    && ok "d441d_table: a3's failure names only the chain" || { cat "${work}/table.out" >&2; not_ok "a3 failure wording"; }
A3_SLACK_MS="${D441D_A3_SLACK_MS:-250}"
# The run path (below the sourced return) tables the scored rows with d441d_table,
# MIN of them, exactly once; the scorer's table is called only inside d441d_table.
ret_line="$(grep -n 'then return 0; fi$' "${here}/scenario.sh" | head -1 | cut -d: -f1)"
# shellcheck disable=SC2016  # the literal call, not an expansion
call='d441d_table "${SCORE_ARM}" "${SEEDS[*]}" "${MIN}" "${rows}"'
calls="$(grep -nxF "${call}" "${here}/scenario.sh" || true)"
# shellcheck disable=SC2016
[[ -n "${ret_line}" && "$(grep -c . <<< "${calls}")" == 1 && "${calls%%:*}" -gt "${ret_line}" ]] \
    && [[ "$(grep -cF '"${score_py}" table --arm' "${here}/scenario.sh")" == 1 ]] \
    && [[ "$(grep -c '^[^#]*d441d_table "' "${here}/scenario.sh")" == 1 ]] \
    && ok "scenario.sh tables the run with d441d_table, MIN of the seeds, once, and the scorer nowhere else" \
    || not_ok "scenario.sh's table call (want exactly one line: ${call}, after line ${ret_line:-?})"
# shellcheck disable=SC2016
printf '%s\n' 'import argparse, sys' 'p = argparse.ArgumentParser(); s = p.add_subparsers()' \
    't = s.add_parser("table"); t.add_argument("--arm"); t.add_argument("rows")' 'p.parse_args()' \
    > "${work}/old_score.py"
scorer_out="$(score_py="${work}/old_score.py" d441d_scorer_ok)" && scorer_old=0 || scorer_old=$?
scorer_none="$(score_py="${work}/none.py" d441d_scorer_ok)" && scorer_missing=0 || scorer_missing=$?
# The run path checks it before the first episode (the first `for seed`).
# shellcheck disable=SC2016
pre="$(grep -nxF 'scorer_err="$(d441d_scorer_ok)" || die "${scorer_err}"' "${here}/scenario.sh" || true)"
first_seed="$(grep -n '^for seed ' "${here}/scenario.sh" | head -1 | cut -d: -f1)"
d441d_scorer_ok > "${work}/scorer.out" \
    && [[ "$(grep -c . <<< "${pre}")" == 1 && "${pre%%:*}" -gt "${ret_line}" && -n "${first_seed}" \
        && "${pre%%:*}" -lt "${first_seed}" ]] \
    && [[ "${scorer_old}" == 1 && "${scorer_out}" == *"predates nextgsim#467 PR 1"* ]] \
    && [[ "${scorer_missing}" == 1 && "${scorer_none}" == "no scorer at ${work}/none.py"* ]] \
    && ok "d441d_scorer_ok: run before the first episode; takes nextgsim's scorer, refuses a missing one and one without --min-lead-ms" \
    || { cat "${work}/scorer.out" >&2; echo "old: ${scorer_out}; missing: ${scorer_none}" >&2; not_ok "d441d_scorer_ok"; }

bash -n "${here}/scenario.sh" && ok "scenario.sh parses" || not_ok "scenario.sh parse"
echo "1..${n}"
