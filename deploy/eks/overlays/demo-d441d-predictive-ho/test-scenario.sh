#!/usr/bin/env bash
# Self-test of demo d441d-predictive-ho's overlay and scenario (nextgsim#467).
# No cluster, no network. Needs kubectl (kustomize only), PyYAML and nextgsim checked
# out beside nextgcore (CI does, for the renders).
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
#   4. d441d_shadowing_agrees, d441d_end_markers and d441d_banner pass and fail as they must. So
#      does the onnx arm's model pin (nextgcore#2366): d441d_model_pin is the
#      manifest's sha256, the digest of model/'s .onnx, and refuses a manifest
#      without one; d441d_model_pinned passes a gNB's log whose every `NWDAF:
#      model verified` line carries the pin and then golden=ok, and fails, naming
#      the gNB and the digests, on another digest, one that only starts with the
#      pin or stops short of it, no sha256, no golden=ok after the pin, a wrong
#      line after a good one or before it, and no line. The run path reads the
#      pin before the first episode and makes the check once a seed for
#      gnb-west and once for gnb-east, in onnx only.
#   5. the model files are nextgsim's tools/d440b-model ones, byte for byte.
#   6. nextgsim's scorer self-test (scripts/demo/test_d441d_score.py), the one
#      scenario.sh scores with.
#   7. d441d_table: an lsq seed counts only above the lead gate, A3_SLACK_MS
#      (D441D_A3_SLACK_MS), and the failure names it; a3 is not lead-gated. The
#      run path builds the table with it, once, from MIN of the seeds, and calls
#      the scorer's table nowhere else. d441d_scorer_ok refuses a missing scorer
#      and one from before nextgsim#467 PR 1 (no --min-lead-ms), takes
#      nextgsim's, and runs before the first episode.
#   8. the UPF logs at info at least, or d441d_end_markers would find no End Marker.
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
ho='2026-12-24T10:00:00Z [INFO nextgcore_amfd::ngap_handler] HandoverNotify from association 2 (amf_ue_ngap_id=1, ran_ue_ngap_id=1)'
em='2026-12-24T10:00:00Z [INFO nextgcore_upfd::data_plane] Sent GTP-U End Marker TEID=0x1 to 10.0.0.9:2152'
printf '%s\n' "${ho}" "${ho/association 2 (*/association 2 rejected: None}" > "${work}/ho.log"
printf '%s\n' "${em}" > "${work}/em1.log"; printf '%s\n' "${em}" "${em}" > "${work}/em2.log"
d441d_end_markers "${work}/ho.log" "${work}/em1.log" >/dev/null && (( fails == 0 )) \
    && ok "End Markers: one for the one handover" || not_ok "End Markers"
for pair in "ho none" "ho em2" "none none" "none em1"; do
    d441d_end_markers "${work}/${pair% *}.log" "${work}/${pair#* }.log" >/dev/null && not_ok "End Markers: ${pair} passed" || true
done
(( fails == 4 )) && ok "End Markers: fails on none, on two, and without a handover" || not_ok "End Marker negatives (${fails})"
# shellcheck disable=SC2016 # the literal text of scenario.sh
[[ "$(grep -c '^    d441d_end_markers "\${S}/amf.log" "\${S}/upf.log"' "${here}/scenario.sh")" == 1 ]] \
    && ok "End Markers: checked once a seed" || not_ok "the run does not check the End Markers"
fails=0
printf '%s\n' '2026-11-18T10:00:00Z  WARN nextgsim_demo: DEMO MODE ACTIVE: d440b-model-verify=verify,d441d-predictive-ho=onnx' > "${work}/b.log"
d441d_banner "${work}/b.log" onnx >/dev/null && ! d441d_banner "${work}/b.log" lsq >/dev/null \
    && ! d441d_banner "${work}/b.log" onn >/dev/null \
    && ok "banner: names the mode among the active demos, not another or a prefix" || not_ok "banner"
fails=0

# The onnx arm's model pin (nextgcore#2366): the digest gnb-west must report.
pin="$(d441d_model_pin)" && model_digest="$(python3 -I -c 'import hashlib, sys
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${here}/model/nwdaf-trajectory-cv.onnx")" \
    && [[ "${#pin}" == 64 && "${pin}" == "${model_digest}" ]] \
    && ok "model pin: the manifest's sha256, the digest of model/nwdaf-trajectory-cv.onnx" \
    || not_ok "d441d_model_pin: '${pin:-}' (the model's digest: '${model_digest:-}')"
other=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855   # another model: the sha256 of no bytes
# A manifest pins only with 64 lowercase hex digits; the refusal names the file.
bad=""
for m in "{\"sha256\": \"${pin:0:60}\"}" "{\"sha256\": \"$(tr a-f A-F <<< "${pin}")\"}" \
    "{\"sha256\": \"sha256:${pin}\"}" '{"sha256": ""}' '{"sha256": null}' "{\"sha256\": [\"${pin}\"]}" \
    '{"id": "nwdaf-trajectory-cv"}' "[\"${pin}\"]" '{"sha256": '; do
    printf '%s\n' "${m}" > "${work}/manifest.json"
    out="$(d441d_model_pin "${work}/manifest.json" 2>&1)" && rc=0 || rc=$?
    [[ "${rc}" == 1 && "${out}" == "${work}/manifest.json: no sha256 "*"to pin the model to ("* ]] \
        || bad+=" ${m} gave rc ${rc}: ${out};"
done
out="$(d441d_model_pin "${work}/no-manifest.json" 2>&1)" && rc=0 || rc=$?
[[ "${rc}" == 1 && "${out}" == "${work}/no-manifest.json: no sha256 to pin the model to (FileNotFoundError"* ]] \
    || bad+=" a missing file gave rc ${rc}: ${out};"
printf '{"id": "nwdaf-trajectory-cv", "sha256": "%s"}\n' "${other}" > "${work}/manifest.json"
[[ "$(d441d_model_pin "${work}/manifest.json" 2>&1)" == "${other}" && -z "${bad}" ]] \
    && ok "model pin: follows the manifest; refuses a sha256 that is short, uppercase, prefixed, empty, null, a list or missing, a manifest that is not an object or not JSON, and no file" \
    || not_ok "d441d_model_pin on a stub manifest:${bad:- it did not follow the manifest}"

# gnb-west's line as nextgsim-nwdaf logs it, behind kubelet's stamp (logs
# --timestamps). verified SHA256 GOLDEN: each a ` key=value` token, or left out.
verified() {
    printf '%s' "2026-12-14T10:00:01.000000000Z 2026-12-14T10:00:01.000000Z  INFO nextgsim_nwdaf: NWDAF: model verified id=nwdaf-trajectory-cv version=1.0.0${1:+ sha256=$1} opset=13 inputs=[positions:float32[1, -1, 3]] outputs=[next_position:float32[1, 1, 3]]${2:+ golden=$2} (3 vectors, tolerance 0.00001) path=/opt/nextgsim/models/nwdaf-trajectory-cv.onnx; trajectory predictions use the model"
}
west_banner='2026-12-14T10:00:00.000000000Z 2026-12-14T10:00:00.000000Z  WARN nextgsim_demo: DEMO MODE ACTIVE: d440b-model-verify=verify,d441d-predictive-ho=onnx'
# pin_check LINE...: d441d_model_pinned for pin_gnb over a log of the LINEs; its
# output to ${work}/pin.out, its status to pin_rc.
pin_gnb=gnb-west
pin_check() {
    printf '%s\n' "$@" > "${work}/pin.log"
    d441d_model_pinned "${pin_gnb}" "${work}/pin.log" "${pin}" > "${work}/pin.out" 2>&1 && pin_rc=0 || pin_rc=$?
}
# pin_holds WHAT N LINE...: the log passes, counts no failure and says N lines held.
pin_holds() {
    local what="$1" want="[d441d] ${pin_gnb} verified the pinned model: sha256=${pin}, golden=ok ($2 line(s))" before="${fails}"
    shift 2
    pin_check "$@"
    [[ "${pin_rc}" == 0 && "${fails}" == "${before}" && "$(cat "${work}/pin.out")" == "${want}" ]] \
        && ok "model pinned: ${what}" \
        || { cat "${work}/pin.out" >&2; not_ok "model pinned: ${what} (rc ${pin_rc}; wanted: ${want})"; }
}
# pin_fails WHAT WANT LINE...: the log fails, counted once, saying exactly WANT.
pin_fails() {
    local what="$1" want="DEMO CHECK FAILED: [${pin_gnb}] $2" before="${fails}"
    shift 2
    pin_check "$@"
    [[ "${pin_rc}" == 1 && "${fails}" == "$((before + 1))" && "$(cat "${work}/pin.out")" == "${want}" ]] \
        && ok "model pinned: ${what}" \
        || { cat "${work}/pin.out" >&2; not_ok "model pinned: ${what} (rc ${pin_rc}; wanted: ${want})"; }
}
good="$(verified "${pin}" ok)"
no_sha="$(verified '' ok)"
no_golden="$(verified "${pin}" skipped)"
not_pinned="the verified model is not the pinned one: expected sha256=${pin}, reported sha256="
pin_holds "the pinned sha256, then golden=ok, passes" 1 "${west_banner}" "${good}" "${west_banner}"
pin_holds "two lines, both pinned, pass" 2 "${good}" "${west_banner}" "${good}"
pin_fails "another digest fails, naming the expected and the reported one" \
    "${not_pinned}${other}" "${west_banner}" "$(verified "${other}" ok)"
pin_fails "a digest that only starts with the pin fails" "${not_pinned}${pin}0" "$(verified "${pin}0" ok)"
pin_fails "a digest that stops short of the pin fails" "${not_pinned}${pin:0:63}" "$(verified "${pin:0:63}" ok)"
pin_fails "a line without a sha256 fails" \
    "'NWDAF: model verified' reports no sha256 (expected sha256=${pin}):${no_sha#*model verified}" "${no_sha}"
pin_fails "the pin without golden=ok fails" \
    "'NWDAF: model verified' with the pinned sha256=${pin} but no golden=ok after it:${no_golden#*model verified}" "${no_golden}"
early="$(verified "${pin}" '')"; early="${early/ id=/ golden=ok id=}"
pin_fails "golden=ok only before the pin fails" \
    "'NWDAF: model verified' with the pinned sha256=${pin} but no golden=ok after it:${early#*model verified}" "${early}"
pin_fails "a second line with another digest fails" \
    "${not_pinned}${other}" "${good}" "${west_banner}" "$(verified "${other}" ok)"
pin_fails "another digest first and the pin second fails: every line counts, not the last" \
    "${not_pinned}${other}" "$(verified "${other}" ok)" "${good}"
pin_fails "a second line without golden=ok fails" \
    "'NWDAF: model verified' with the pinned sha256=${pin} but no golden=ok after it:${no_golden#*model verified}" \
    "${good}" "${no_golden}"
pin_fails "no line fails, naming the pin; a refusal that carries it is not a verify" \
    "onnx without 'NWDAF: model verified' (expected sha256=${pin})" "${west_banner}" \
    "2026-12-14T10:00:01.000000000Z 2026-12-14T10:00:01.000000Z  WARN nextgsim_nwdaf: NWDAF: model refused (sha256 mismatch) id=nwdaf-trajectory-cv version=1.0.0 sha256=${pin} golden=ok"
# gnb-east is held to the same pin, and named.
pin_gnb=gnb-east
pin_holds "gnb-east's pinned line passes, named" 1 "${good}"
pin_fails "gnb-east with another digest fails, naming gnb-east and both digests" \
    "${not_pinned}${other}" "$(verified "${other}" ok)"
pin_fails "gnb-east without a line fails, naming gnb-east and the pin" \
    "onnx without 'NWDAF: model verified' (expected sha256=${pin})" "${west_banner}"
pin_gnb=gnb-west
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
# The model pin (nextgcore#2366): the run path reads it once, in onnx only,
# before the first episode, and holds each seed's gnb-west.log to it once and
# then its gnb-east.log once, in onnx only; no line of its own looks for `model
# verified` (the bare grep that d441d_model_pinned replaced).
# shellcheck disable=SC2016
pin_read="$(grep -nxF '    MODEL_PIN="$(d441d_model_pin)" || die "${MODEL_PIN}"' "${here}/scenario.sh" || true)"
# shellcheck disable=SC2016
pin_call="$(grep -nxF '        d441d_model_pinned gnb-west "${S}/gnb-west.log" "${MODEL_PIN}" || true' "${here}/scenario.sh" || true)"
# shellcheck disable=SC2016
pin_east='        d441d_model_pinned gnb-east "${S}/gnb-east.log" "${MODEL_PIN}" || true'
above() { sed -n "$(( ${1%%:*} - 1 ))p" "${here}/scenario.sh"; }   # the line before a `N:text` hit
# shellcheck disable=SC2016
[[ "$(grep -c . <<< "${pin_read}")" == 1 && "$(grep -c . <<< "${pin_call}")" == 1 ]] \
    && [[ "${pin_read%%:*}" -gt "${ret_line}" && "${pin_read%%:*}" -lt "${first_seed}" \
        && "${pin_call%%:*}" -gt "${first_seed}" ]] \
    && [[ "$(above "${pin_read}")" == 'if [[ "${DEMO_MODE}" == onnx ]]; then' ]] \
    && [[ "$(above "${pin_call}")" == '    if [[ "${DEMO_MODE}" == onnx ]]; then' ]] \
    && [[ "$(sed -n "$(( ${pin_call%%:*} + 1 ))p" "${here}/scenario.sh")" == "${pin_east}" ]] \
    && [[ "$(grep -c '^[^#]*d441d_model_pinned gnb-' "${here}/scenario.sh")" == 2 ]] \
    && [[ "$(awk -v r="${ret_line}" 'NR > r && !/^[[:space:]]*#/ && /model verified/' "${here}/scenario.sh" | grep -c .)" == 0 ]] \
    && ok "scenario.sh reads the model pin before the first episode and holds each seed's gnb-west.log and gnb-east.log to it, once each, in onnx only" \
    || not_ok "scenario.sh's model pin (the read: ${pin_read:-none}; the check: ${pin_call:-none})"

# --- 8. the UPF's log level ---------------------------------------------------------
upf_logs_info() {   # RENDER
    python3 -I - "$1" <<'PY'
import sys, yaml
pods = [d["spec"]["template"]["spec"] for d in yaml.safe_load_all(open(sys.argv[1]))
        if d and d["kind"] in ("Deployment", "StatefulSet", "DaemonSet")]
upfs = [c for p in pods for c in p["containers"] if c["name"] == "upf"]
assert upfs, "no container upf"
for c in upfs:
    level = next((e.get("value", "") for e in c.get("env", []) if e["name"] == "RUST_LOG"), "info")
    words = level.split(",")
    # The level of all modules, and none of upfd's own below it.
    assert words[0] in ("info", "debug", "trace"), level
    assert not [w for w in words if w.startswith("nextgcore") and w.split("=")[-1] in ("off", "error", "warn")], level
    assert "--log-level" not in str(c.get("args", "")) + str(c.get("command", "")), "a log level of its own"
PY
}
kubectl kustomize "${here}" > "${work}/render.yaml"
sed 's/^\( *value: \)info$/\1warn/' "${work}/render.yaml" > "${work}/quiet.yaml"
upf_logs_info "${work}/render.yaml" && ! upf_logs_info "${work}/quiet.yaml" 2> /dev/null \
    && ok "the UPF logs at info, and a level of warn is refused" || not_ok "the UPF's log level"

bash -n "${here}/scenario.sh" && ok "scenario.sh parses" || not_ok "scenario.sh parse"
echo "1..${n}"
