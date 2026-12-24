#!/usr/bin/env bash
# Self-test of demo d442a-senf-tracking's run (nextgsim#469 C8), run by CI with
# the other overlays' test-scenario.sh. Needs bash and python3 with PyYAML, and
# nextgsim checked out beside nextgcore (CI does, for the renders).
#
#   1. Fixture parity: sim-configs.yaml is nextgsim's config/demo-d442a/
#      (gnb-west, gnb-east, ue) with only the addresses changed, the demo block
#      removed and the route parked. Controls: a moved gNB, and a committed
#      start_after_secs that scenario.sh would not restore.
#   2. The unpark: scenario.sh's d442a_unpark turns the deployed ConfigMap's one
#      parked start_after_secs into the committed value and changes nothing
#      else. Controls: none parked, two parked.
#   3. The sensing window: the AF's --window-s covers the UE restart budget,
#      the capture (to 130 s from the UE's start) and a margin, and the capture
#      covers the committed hover and flight with its 20 s tail. Controls: a
#      shorter window, a slower drone.
#   4. Cross-file consistency: the AF's Notify host is senf's allowed
#      notification host and the af Service's port, its afId senf's; senf's
#      sene_ids are the gNBs' sene_ids; the AF's areas are C7's compose files
#      byte for byte; the Job is suspended and runs uid 999 with nothing
#      granted; the capture, truth and JWK paths sit on the mounts the patches
#      add; senf's tracking origin is the compose senf's and the scorer's
#      ORIGIN, and the scorer's geodesy puts the no-fly area's vertices on the
#      corners senfd's own ENU puts them (C7's area test, within 5 mm).
#      Controls: a moved Notify port, an edited area, an unsuspended Job, a
#      moved origin, the scorer's origin moved, its ENU axes swapped, a sphere.
#   5. The relay's restart point: D442A_AF_TRIM keeps complete lines only and
#      prints their count. Controls: a partial last line is cut; a whole file is
#      kept as it is.
#   6. analyze.py (the k8s-only checks): fixtures.py --self-test (each arm's
#      passing fixture, one negative control per check, the 1.5 s gap at its
#      limit), and a sweep that makes each check always-pass in turn: the
#      self-test must then fail.
#   7. The scorer, nextgsim's scripts/demo/d442a_score.py: d442a_scorer_ok
#      takes it and refuses one without C5b2c's prediction line; its own
#      self-test passes; the files it reads are D442A_RUN_FILES, each written
#      by scenario.sh; run.json carries the deployed sim_positions (the
#      scorer's frame check), and its built-in stands equal them (a parity
#      test); and each arm's run, built by nextgsim's fixtures in
#      kubectl's log format, scores through d442a_score as its arm. Controls:
#      a scorer reading another file, a run-file list without metrics.prom,
#      a scenario.sh that collects no metrics, a moved stand, a gNB config
#      without a whole-metre sim_position, and per arm a
#      run without its signature: story with a FAIL phase, no prediction line
#      and a phase line off its epochs; biased and overconfident each scored
#      as the other arm and as story; the story scored as off; and a variant
#      with the demo off, which has no arm. senf-restart scores through its
#      arm; controls: one life only, no track after the restart, the story
#      scored as senf-restart and senf-restart as the story, and senf-restart
#      with the demo off.
#   8. senf-restart's harness: d442a_east_mode sets only biased and
#      overconfident on gnb-east (never senf-restart); run.json carries the
#      restart facts (controls: a fact overwriting the UE's start, a malformed one);
#      against a stub kubectl, d442a_senf_restart signals PID 1 in the senf
#      container and returns once it has restarted once and is Ready, with
#      restart_ms set (controls: a container that never restarts, one that
#      restarts but is not Ready), and logs_both_lives writes the previous
#      life before the current one, and only the current one before any
#      restart.
#   9. nextgsim#469's closing arms: toggles.yaml's gNB pins through the demo
#      profile's demo_toggles.apply (honest renders as unpinned; per-sene
#      reaches senf.yaml only; off renders no block; control: the pins
#      dropped); each arm's scorer arguments, its expected failures and its
#      refusal app; d442a_expected_fail (controls: rc 0, rc 3, a missing
#      text); d442a_set_demo_mode and d442a_set_senf_uri on the deployed
#      configs (controls: no block, two mode lines, two senf_uri lines);
#      d442a_cm_put; d442a_image_ok (controls: rls-revert on a plain image,
#      on `latest`, on a revert tag not naming the patch, untagged; the story
#      on a revert image; no image); d442a_record_image_deleted (controls: an
#      image the run did not use, a run.json not rls-revert's);
#      d442a_listening on /proc/net/tcp text and d442a_port_free against a
#      stub kubectl (controls: a listener on 7899, unreadable tables);
#      newest_pod against a stub kubectl (the old and a terminating pod
#      skipped); d442a_restore against a stub kubectl (controls: the
#      ConfigMap replace refused, a replace that does not take, a pod never
#      Ready); and the run body's wiring of the arms (controls: the
#      withdraw before the capture, no restore after mode-switch or no-senf,
#      the expected failures unread, no port preflight).
#      Section 7 scores mode-switch, the senf-only modes, no-senf and
#      rls-revert through their arms.
#  10. The UE's restart (d442a_restart_ue): the new UE starts only once senfd
#      has dropped the parked drone's track; ue-restart-cases.sh has the cases.
# Exit 0 when every case holds.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../../../.." && pwd)"
SIM="${NEXTGSIM_DIR:-${ROOT}/../nextgsim}"
T="$(mktemp -d -t d442a-scenario-test-XXXXXX)"
trap 'rm -rf -- "${T}"' EXIT
bad=0
ok()  { echo "ok   $*"; }
nok() { echo "FAIL $*"; bad=1; }
# scenario.sh returns at its top level when sourced, which shellcheck reads
# as the end of this file: its functions are checked with scenario.sh itself.
# shellcheck source=/dev/null
. "${HERE}/scenario.sh"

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

# --- 1. fixture parity with nextgsim's committed configs ------------------------------
# shellcheck disable=SC2329  # called through expect
parity() {   # <overlay dir> <nextgsim config/demo-d442a dir>
  python3 - "$1" "$2" <<'PY'
import re, sys, yaml
here, src = sys.argv[1], sys.argv[2]
ns = "nextg-system"
cm = [d for d in yaml.safe_load_all(open(f"{here}/sim-configs.yaml")) if d][0]["data"]
# nextgsim's gnb-start.sh fills the placeholder from D442A_SEN2_NF_INSTANCE_ID;
# here each gNB's own nf-identities row (gnb-west, gnb-east) stands in it.
PLACEHOLDER = "@D442A_SEN2_NF_INSTANCE_ID@"
IDS = {"gnb.yaml": "6b1d7e3c-0000-4000-8000-0000000713a1",
       "gnb-east.yaml": "6b1d7e3c-0000-4000-8000-0000000713a2"}
for key, name in (("gnb.yaml", "gnb-west.yaml"), ("gnb-east.yaml", "gnb-east.yaml")):
    ours, theirs = yaml.safe_load(cm[key]), yaml.safe_load(open(f"{src}/{name}"))
    assert theirs["sen2"]["nf_instance_id"] == PLACEHOLDER, (
        f"{name}: sen2.nf_instance_id is not gnb-start.sh's placeholder")
    theirs["sen2"]["nf_instance_id"] = IDS[key]
    assert "demo" in theirs, f"{name}: the nextgsim file has no demo block"
    theirs.pop("demo")
    assert "demo" not in ours, f"{key}: the overlay copy carries a demo block"
    theirs["amf_configs"] = [{"address": f"amf.{ns}.svc.cluster.local", "port": 38412}]
    theirs["upf_addr"] = f"upf.{ns}.svc.cluster.local"
    for k in ("link_ip", "ngap_ip", "gtp_ip"):
        theirs[k] = "0.0.0.0"
    theirs["sen2"]["nrf_uri"] = f"https://nrf.{ns}.svc.cluster.local:7777"
    theirs["sen2"]["senf_uri"] = f"http://senf.{ns}.svc.cluster.local:7820"
    if ours != theirs:
        diff = sorted(k for k in set(ours) | set(theirs) if ours.get(k) != theirs.get(k))
        raise SystemExit(f"{key} differs from nextgsim's {name} in {diff}")
ue, theirs = yaml.safe_load(cm["ue.yaml"]), yaml.safe_load(open(f"{src}/ue.yaml"))
assert ue["sim_route"]["start_after_secs"] == 86400, "the deployed route is not parked at 86400"
restored = re.search(r"(?m)^ROUTE_START_SECS=(\d+)$", open(f"{here}/scenario.sh").read())
committed = theirs["sim_route"]["start_after_secs"]
assert restored and int(restored.group(1)) == committed, (
    f"scenario.sh restores start_after_secs {restored and restored.group(1)}, nextgsim commits {committed}")
ue["sim_route"]["start_after_secs"] = committed
assert len(theirs["gnb_search_list"]) == 2, theirs["gnb_search_list"]
theirs["gnb_search_list"] = [f"gnb.{ns}.svc.cluster.local", f"gnb-east.{ns}.svc.cluster.local"]
if ue != theirs:
    diff = sorted(k for k in set(ue) | set(theirs) if ue.get(k) != theirs.get(k))
    raise SystemExit(f"ue.yaml differs from nextgsim's in {diff}")
print(f"parity: gnb-west/east and ue match nextgsim's config/demo-d442a/ "
      f"(the route parked, scenario.sh restores {committed})")
PY
}
if [[ -d "${SIM}/config/demo-d442a" ]]; then
  expect pass "parity" parity "${HERE}" "${SIM}/config/demo-d442a"
  cp -r "${SIM}/config/demo-d442a" "${T}/moved"
  edit "${T}/moved/gnb-east.yaml" 's = s.replace("y: -22", "y: -23", 1)'
  expect fail "parity control: gnb-east moved 1 m" parity "${HERE}" "${T}/moved"
  cp -r "${SIM}/config/demo-d442a" "${T}/filled"
  edit "${T}/filled/gnb-west.yaml" 's = s.replace("\"@D442A_SEN2_NF_INSTANCE_ID@\"", "6b1d7e3c-0000-4000-8000-0000000713a1", 1)'
  expect fail "parity control: no gnb-start.sh placeholder in gnb-west" parity "${HERE}" "${T}/filled"
  cp -r "${SIM}/config/demo-d442a" "${T}/idswap"
  edit "${T}/idswap/gnb-west.yaml" 's = s.replace("sene_id: west", "sene_id: east", 1)'
  expect fail "parity control: gnb-west's sene_id east" parity "${HERE}" "${T}/idswap"
  cp -r "${SIM}/config/demo-d442a" "${T}/later"
  edit "${T}/later/ue.yaml" 'import re; s = re.sub(r"(?m)^(\s*start_after_secs:)\s*20\b", r"\g<1> 25", s, count=1)'
  expect fail "parity control: a start_after_secs scenario.sh does not restore" parity "${HERE}" "${T}/later"
else
  nok "no nextgsim config/demo-d442a at ${SIM} (set NEXTGSIM_DIR): fixture parity unchecked"
fi

# --- 2. the unpark -------------------------------------------------------------------------
cm_json() {   # <sim-configs.yaml> -> the ConfigMap as kubectl get -o json gives it
  python3 -c '
import json, sys, yaml
d = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]
d["metadata"].update(resourceVersion="1", uid="u")
json.dump(d, sys.stdout)' "$1"
}
# shellcheck disable=SC2329  # called through expect
unpark_check() {   # <configmap json>
  d442a_unpark "$1" >"${T}/unparked.json" || return 1
  python3 - "$1" "${T}/unparked.json" "${ROUTE_START_SECS}" <<'PY'
import json, sys, yaml
a, b, want = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), int(sys.argv[3])
ua, ub = yaml.safe_load(a["data"]["ue.yaml"]), yaml.safe_load(b["data"]["ue.yaml"])
assert ub["sim_route"]["start_after_secs"] == want, ub["sim_route"]
ua["sim_route"]["start_after_secs"] = want
assert ua == ub, "the unpark changed more than start_after_secs"
assert {k: v for k, v in a["data"].items() if k != "ue.yaml"} == {
    k: v for k, v in b["data"].items() if k != "ue.yaml"}, "the unpark changed another key"
assert "resourceVersion" not in b["metadata"], "resourceVersion kept (kubectl replace would conflict)"
print(f"unpark: start_after_secs 86400 -> {want}, nothing else")
PY
}
cm_json "${HERE}/sim-configs.yaml" >"${T}/cm.json"
expect pass "unpark" unpark_check "${T}/cm.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["data"]["ue.yaml"]=d["data"]["ue.yaml"].replace("start_after_secs: 86400","start_after_secs: 20"); json.dump(d,open(sys.argv[2],"w"))' "${T}/cm.json" "${T}/cm-none.json"
expect fail "unpark control: nothing parked" d442a_unpark "${T}/cm-none.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["data"]["ue.yaml"]+="  start_after_secs: 86400\n"; json.dump(d,open(sys.argv[2],"w"))' "${T}/cm.json" "${T}/cm-two.json"
expect fail "unpark control: two parked lines" d442a_unpark "${T}/cm-two.json"

# --- 3. the sensing window ----------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
window_check() {   # <af.yaml> <ue.yaml with the committed route>
  local w hover flight
  w="$(d442a_af_window_s "$1")"
  read -r hover flight < <(d442a_route_s "$2") || return 1
  python3 - "${w}" "${hover}" "${flight}" "${RESTART_BUDGET_S}" "${CAPTURE_END_S}" "${WINDOW_MARGIN_S}" <<'PY'
import sys
w, hover, flight, restart, capture, margin = map(float, sys.argv[1:])
need = restart + capture + margin
assert hover + flight + 20 <= capture, (
    f"the capture ({capture:g} s) does not cover the hover {hover:g} s + flight {flight:g} s + 20 s")
assert need <= w, (
    f"--window-s {w:g} < restart {restart:g} + capture {capture:g} + margin {margin:g} = {need:g}")
print(f"window {w:g} s >= restart {restart:g} + capture {capture:g} (hover {hover:g} + flight "
      f"{flight:g} + 20) + margin {margin:g} = {need:g} s")
PY
}
if [[ -f "${SIM}/config/demo-d442a/ue.yaml" ]]; then
  UE_ROUTE="${SIM}/config/demo-d442a/ue.yaml"
else
  # Without nextgsim, the deployed route with the committed start (parity is
  # already FAIL above).
  python3 -c 'import sys,yaml; d=[d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]; open(sys.argv[2],"w").write(d["data"]["ue.yaml"].replace("start_after_secs: 86400","start_after_secs: '"${ROUTE_START_SECS}"'"))' "${HERE}/sim-configs.yaml" "${T}/ue-route.yaml"
  UE_ROUTE="${T}/ue-route.yaml"
fi
expect pass "window" window_check "${HERE}/af.yaml" "${UE_ROUTE}"
cp "${HERE}/af.yaml" "${T}/af-short.yaml"
edit "${T}/af-short.yaml" 's = s.replace("--window-s 240", "--window-s 220")'
expect fail "window control: --window-s 220" window_check "${T}/af-short.yaml" "${UE_ROUTE}"
cp "${UE_ROUTE}" "${T}/ue-slow.yaml"
edit "${T}/ue-slow.yaml" 'import re; s = re.sub(r"(?m)^(\s*speed_mps:)\s*1(\.0)?\b", r"\g<1> 0.8", s, count=1)'
expect fail "window control: the drone at 0.8 m/s" window_check "${HERE}/af.yaml" "${T}/ue-slow.yaml"
gap_a="$(sed -n 's/^TRUTH_GAP_MAX_MS = \([0-9]*\)$/\1/p' "${HERE}/analyze.py")"
if [[ "${gap_a}" == "${TRUTH_GAP_MAX_MS}" ]]; then ok "the truth gap: ${gap_a} ms in scenario.sh and analyze.py"
else nok "the truth gap: scenario.sh ${TRUTH_GAP_MAX_MS}, analyze.py ${gap_a:-none}"; fi

# --- 4. cross-file consistency ----------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
consistency() {   # <overlay dir> <compose configs dir> <scorer>
  python3 - "$1" "$2" "$3" <<'PY'
import importlib.util, os, re, sys, yaml
here, compose, scorer = sys.argv[1], sys.argv[2], sys.argv[3]
def docs(f):
    return [d for d in yaml.safe_load_all(open(f"{here}/{f}")) if d]
def one(f, kind, name=None):
    m = [d for d in docs(f) if d["kind"] == kind and (name is None or d["metadata"]["name"] == name)]
    assert len(m) == 1, f"{f}: {len(m)} {kind} {name or ''}"
    return m[0]
senf_cfg = yaml.safe_load(one("senf.yaml", "ConfigMap")["data"]["senf.yaml"])["senf"]
auth = senf_cfg["af_authorization"]
job = one("af.yaml", "Job")
pod = job["spec"]["template"]["spec"]
c = pod["containers"][0]
cmd = " ".join(c["command"] + c.get("args", []))
arg = lambda k: re.search(rf"--{k} (\S+)", cmd).group(1)
svc = one("af.yaml", "Service", "af")
port = svc["spec"]["ports"][0]["port"]
host = f"af.nextg-system.svc.cluster.local:{port}"
assert len(auth) == 1 and auth[0]["notification_hosts"] == [host], (auth, host)
assert arg("af-id") == auth[0]["af_id"], (arg("af-id"), auth[0]["af_id"])
assert arg("notify-base") == f"http://{host}", arg("notify-base")
assert arg("notify-bind") == f"0.0.0.0:{port}", arg("notify-bind")
assert arg("senf") == "http://senf.nextg-system.svc.cluster.local:7820", arg("senf")
sims = [d for d in docs("sim-configs.yaml")][0]["data"]
enes = sorted(yaml.safe_load(sims[k])["sen2"]["sene_id"] for k in ("gnb.yaml", "gnb-east.yaml"))
assert sorted(senf_cfg["sen2"]["sene_ids"]) == enes, (senf_cfg["sen2"]["sene_ids"], enes)
for f in ("target-area.json", "no-fly-area.json"):
    a, b = open(f"{here}/areas/{f}", "rb").read(), open(f"{compose}/{f}", "rb").read()
    assert a == b, f"areas/{f} is not the compose's {f}"
assert job["spec"]["suspend"] is True, "the AF Job is not suspended"
sc, csc = pod["securityContext"], c["securityContext"]
assert (sc.get("runAsUser"), sc.get("runAsNonRoot")) == (999, True), sc
assert csc.get("capabilities", {}).get("drop") == ["ALL"] and not csc["capabilities"].get("add"), csc
assert csc.get("allowPrivilegeEscalation") is False and csc.get("readOnlyRootFilesystem") is True, csc
def mounts(f, name):
    d = one(f, "Deployment", name)
    return [m["mountPath"] for x in d["spec"]["template"]["spec"]["containers"] for m in x.get("volumeMounts", [])]
cap = senf_cfg["sen2"]["capture_path"]
assert os.path.dirname(cap) in mounts("senf.yaml", "senf"), f"no mount for {cap}"
compose_cap = yaml.safe_load(open(f"{compose}/senf.yaml"))["senf"]["sen2"]["capture_path"]
assert cap == compose_cap, (cap, compose_cap)
truth = yaml.safe_load(sims["ue.yaml"])["sim_truth_log"]
assert os.path.dirname(truth) in mounts("patches/ue-d442a.yaml", "ue"), f"no mount for {truth}"
jwk = yaml.safe_load(sims["gnb.yaml"])["sen2"]["cca_public_jwk_dir"]
assert jwk in mounts("patches/gnb-d442a.yaml", "gnb"), f"no mount for {jwk}"
assert arg("truth") == "/truth/truth.jsonl" and "/truth" in [m["mountPath"] for m in c["volumeMounts"]]
spec = importlib.util.spec_from_file_location("d442a_score", scorer)
score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score)
o = senf_cfg["tracking"]["origin"]
compose_o = yaml.safe_load(open(f"{compose}/senf.yaml"))["senf"]["tracking"]["origin"]
assert o == compose_o, (o, compose_o)
assert (o["lat"], o["lon"], o["height"]) == score.ORIGIN, (o, score.ORIGIN)
# senfd's the_d442a_compose_areas_are_the_story_polygons holds these vertices
# to x 25..45, y -15..15 in its own ENU; the scorer must agree within 5 mm
import json  # noqa: E402
area = json.load(open(f"{compose}/no-fly-area.json"))
pts = [score.geodetic_to_enu(p["lat"], p["lon"], 0.0) for p in area["pointList"]]
want = [(25, -15), (45, -15), (45, 15), (25, 15)]
assert all(abs(e - w[0]) < 0.005 and abs(n - w[1]) < 0.005 for (e, n, _), w in zip(pts, want)), pts
print(f"consistency: AF {arg('af-id')} at {host}, SenEs {enes}, areas = compose, Job suspended uid 999, "
      f"capture {cap}, truth {truth}, JWKs {jwk}, origin {o} = compose = the scorer, "
      f"no-fly ENU within 5 mm")
PY
}
COMPOSE="${ROOT}/docker/rust/configs/demo-d442a"
SCORER="${SIM}/scripts/demo/d442a_score.py"
mk_copy() { rm -rf "${T}/ov" && cp -r "${HERE}" "${T}/ov"; }
sc_copy() { rm -rf "${T}/sc" && mkdir "${T}/sc" && cp "${SCORER}" "${T}/sc/d442a_score.py"; }
if [[ -f "${SCORER}" ]]; then
  expect pass "consistency" consistency "${HERE}" "${COMPOSE}" "${SCORER}"
  mk_copy; edit "${T}/ov/af.yaml" 's = s.replace("port: 8090", "port: 8091", 1)'
  expect fail "consistency control: the af Service on 8091" consistency "${T}/ov" "${COMPOSE}" "${SCORER}"
  mk_copy; edit "${T}/ov/areas/no-fly-area.json" 's = s.replace("126.978282975", "126.978282985", 1)'
  expect fail "consistency control: an edited no-fly area" consistency "${T}/ov" "${COMPOSE}" "${SCORER}"
  mk_copy; edit "${T}/ov/af.yaml" 's = s.replace("suspend: true", "suspend: false", 1)'
  expect fail "consistency control: the AF Job unsuspended" consistency "${T}/ov" "${COMPOSE}" "${SCORER}"
  mk_copy; edit "${T}/ov/senf.yaml" 's = s.replace("lat: 37.5665,", "lat: 37.5666,", 1)'
  expect fail "consistency control: senf's origin moved" consistency "${T}/ov" "${COMPOSE}" "${SCORER}"
  sc_copy; edit "${T}/sc/d442a_score.py" 's = s.replace("ORIGIN = (37.5665, 126.9780, 0.0)", "ORIGIN = (37.5665, 126.97801, 0.0)", 1)'
  expect fail "consistency control: the scorer's origin moved" consistency "${HERE}" "${COMPOSE}" "${T}/sc/d442a_score.py"
  sc_copy; edit "${T}/sc/d442a_score.py" 's = s.replace("    return e, n, u\n", "    return n, e, u\n", 1)'
  expect fail "consistency control: the scorer's ENU axes swapped" consistency "${HERE}" "${COMPOSE}" "${T}/sc/d442a_score.py"
  sc_copy; edit "${T}/sc/d442a_score.py" 's = s.replace("_F = 1 / 298.257223563", "_F = 0.0", 1)'
  expect fail "consistency control: the scorer on a sphere" consistency "${HERE}" "${COMPOSE}" "${T}/sc/d442a_score.py"
else
  nok "no scorer at ${SCORER} (set NEXTGSIM_DIR): consistency unchecked"
fi

# --- 5. the relay's restart point -------------------------------------------------------------
trim() {   # <file>: D442A_AF_TRIM on a local file; prints "<count> <lines after>"
  local n
  n="$(sh -c "${D442A_AF_TRIM//\/truth\/truth.jsonl/$1}")" || return 1
  echo "${n} $(wc -l <"$1" | tr -d ' ') $(tail -c 1 "$1" | od -An -c | tr -d ' ')"
}
printf '{"t_ms":1}\n{"t_ms":2}\n{"t_ms":3}\n{"t_ms":4,"x"' >"${T}/partial.jsonl"
printf '{"t_ms":1}\n{"t_ms":2}\n' >"${T}/whole.jsonl"
cp "${T}/whole.jsonl" "${T}/whole.orig"
got="$(trim "${T}/partial.jsonl")"
if [[ "${got}" == '3 3 \n' ]]; then ok "relay restart: a partial last line is cut, restart from line 4"
else nok "relay restart on a partial line: ${got}"; fi
got="$(trim "${T}/whole.jsonl")"
if [[ "${got}" == '2 2 \n' ]] && cmp -s "${T}/whole.jsonl" "${T}/whole.orig"; then
  ok "relay restart: whole lines kept as they are, restart from line 3"
else nok "relay restart on whole lines: ${got}"; fi
rm -f "${T}/none.jsonl"
got="$(trim "${T}/none.jsonl")"
if [[ "${got%% *}" == 0 ]]; then ok "relay restart: no copy yet, restart from line 1"
else nok "relay restart with no copy: ${got}"; fi

# --- 6. analyze.py --------------------------------------------------------------------------------
if out="$(python3 "${HERE}/fixtures.py" --self-test 2>&1)"; then ok "${out##*$'\n'}"
else nok "fixtures self-test:"; echo "${out}" | grep -v '^ok'; fi
# Each check made always-pass in turn: the self-test must catch it.
checks="$(sed -n 's/^def \([a-z0-9_]*\)(r):$/\1/p' "${HERE}/analyze.py")"
nchecks=0
missed=0
for chk in ${checks}; do
  nchecks=$((nchecks + 1))
  rm -rf "${T}/sweep" && mkdir "${T}/sweep"
  cp "${HERE}/analyze.py" "${HERE}/fixtures.py" "${T}/sweep/"
  python3 - "${T}/sweep/analyze.py" "${chk}" <<'PY'
import sys
p, name = sys.argv[1], sys.argv[2]
s = open(p).read()
head = f"def {name}(r):\n"
assert s.count(head) == 1, name
s = s.replace(head, head + "    return True, 'swept'\n")
open(p, "w").write(s)
PY
  if python3 "${T}/sweep/fixtures.py" --self-test >/dev/null 2>&1; then
    nok "sweep: ${chk} always-pass and the self-test still passes (no control for it)"
    missed=$((missed + 1))
  fi
done
if [[ ${missed} -gt 0 ]]; then :
elif [[ ${nchecks} -ge 10 ]]; then ok "sweep: each of the ${nchecks} checks has a control that catches it always-pass"
else nok "sweep found ${nchecks} checks in analyze.py (want 10)"; fi

# --- 7. the scorer --------------------------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
layout() {   # <scorer> <run files> <scenario.sh>
  python3 - "$1" "$2" "$3" <<'PY'
import re, sys
src, files, scen = open(sys.argv[1]).read(), sys.argv[2].split(), open(sys.argv[3]).read()
reads = set(re.findall(r'os\.path\.join\((?:d|run\.dir|self\.dir), "([^"]+)"', src))
reads -= {"score.json", "phases.txt"}  # what it writes
assert reads == set(files), f"the scorer reads {sorted(reads)}, scenario.sh collects {sorted(files)}"
unwritten = [f for f in files if not re.search(r'\$\{S\}/' + re.escape(f) + r'[/"]', scen)]
assert not unwritten, f"scenario.sh writes no {unwritten}"
print(f"layout: the scorer reads the {len(files)} entries scenario.sh collects")
PY
}
# shellcheck disable=SC2329  # called through expect
stands() {   # <scorer> <sim-configs.yaml>
  python3 - "$1" "$2" <<'PY'
import importlib.util, sys, yaml
spec = importlib.util.spec_from_file_location("d442a_score", sys.argv[1])
score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score)
cm = [d for d in yaml.safe_load_all(open(sys.argv[2])) if d][0]["data"]
for key, sene in (("gnb.yaml", "west"), ("gnb-east.yaml", "east")):
    p = yaml.safe_load(cm[key])["sim_position"]
    got = (float(p["x"]), float(p["y"]), float(p["z"]))
    assert got == score.SENES[sene], f"{key} stands at {got}, the scorer's {sene} at {score.SENES[sene]}"
print(f"stands: the deployed gNBs stand where the scorer's SENES put them {score.SENES}")
PY
}
# scored <want rc> <text or -> <label> <case> <mode> <variant>: nextgsim's
# fixture run <case>, in kubectl's log format, through d442a_score.
scored() {
  local want="$1" text="$2" label="$3" d="${T}/score-$4-$5-${6:-none}" out rc
  rm -rf "${d}"
  if ! python3 -I "${HERE}/score_fixtures.py" "${SIM}" "$4" "${d}" >"${T}/fx.err" 2>&1; then
    nok "${label}: no fixture ($(tail -1 "${T}/fx.err"))"; return
  fi
  out="$(d442a_score "$5" "$6" "${d}" 2>&1)"; rc=$?
  if [[ ${rc} == "${want}" ]] && { [[ "${text}" == - ]] || grep -qF -- "${text}" <<<"${out}"; }; then
    ok "${label}: rc ${rc}${text:+ $(grep -F -m1 -- "${text#-}" <<<"${out}")}"
  else
    nok "${label} (want rc ${want}${text:+ and ${text}}, rc ${rc}): $(grep -E 'FAILED|harness' <<<"${out}" | head -5)"
  fi
}
if [[ -f "${SCORER}" ]]; then
  # shellcheck disable=SC2034  # read by scenario.sh's d442a_score
  D442A_SCORE="${SCORER}"
  expect pass "scorer present" d442a_scorer_ok "${SCORER}"
  sed '/SENF validation-prediction/d' "${SCORER}" >"${T}/old_score.py"
  expect fail "scorer control: one without the prediction line" d442a_scorer_ok "${T}/old_score.py"
  sed 's/^TRUTH_GAP_MS/TRUTH_MATCH_MS/' "${SCORER}" >"${T}/old_score.py"
  expect fail "scorer control: one from before nextgcore#2536" d442a_scorer_ok "${T}/old_score.py"
  expect fail "scorer control: none there" d442a_scorer_ok "${T}/no_score.py"
  expect pass "scorer self-test (nextgsim's)" python3 -I "${SIM}/scripts/demo/test_d442a_score.py"
  expect pass "layout" layout "${SCORER}" "${D442A_RUN_FILES}" "${HERE}/scenario.sh"
  sc_copy; edit "${T}/sc/d442a_score.py" 's = s.replace("os.path.join(d, \"amf.log\")", "os.path.join(d, \"amf.log\")); self.north = read_log(os.path.join(d, \"gnb-north.log\")", 1)'
  expect fail "layout control: the scorer reads gnb-north.log" layout "${T}/sc/d442a_score.py" "${D442A_RUN_FILES}" "${HERE}/scenario.sh"
  expect fail "layout control: no metrics.prom in the list" layout "${SCORER}" "${D442A_RUN_FILES/metrics.prom /}" "${HERE}/scenario.sh"
  mk_copy
  # shellcheck disable=SC2016  # the edit's text, not an expansion
  edit "${T}/ov/scenario.sh" 's = s.replace("mv \"${S}/metrics.prom.tmp\" \"${S}/metrics.prom\"", "mv \"${S}/metrics.prom.tmp\" \"${S}/metrics.txt\"", 1)'
  expect fail "layout control: scenario.sh collects no metrics.prom" layout "${SCORER}" "${D442A_RUN_FILES}" "${T}/ov/scenario.sh"
  expect pass "stands" stands "${SCORER}" "${HERE}/sim-configs.yaml"
  mk_copy; edit "${T}/ov/sim-configs.yaml" 'import re; s = re.sub(r"(?m)^(\s*sim_position:\s*\n\s*x:)\s*120\b", r"\g<1> 121", s, count=1)'
  expect fail "stands control: gnb-east moved 1 m" stands "${SCORER}" "${T}/ov/sim-configs.yaml"
  # run.json carries the deployed positions the scorer's frame check uses.
  cm_data() {   # <sim-configs.yaml> <key> -> the key's YAML
    python3 -c 'import sys, yaml; print([d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]["data"][sys.argv[2]], end="")' "$1" "$2"
  }
  cm_data "${HERE}/sim-configs.yaml" gnb.yaml >"${T}/west.yaml"
  cm_data "${HERE}/sim-configs.yaml" gnb-east.yaml >"${T}/east.yaml"
  # shellcheck disable=SC2329  # called through expect
  run_json_check() {   # <scorer args> <want arm> <west> <east>
    d442a_run_json "$1" "$3" "$4" 1797595200000 >"${T}/run.json" || return 1
    python3 - "${T}/run.json" "$2" "${HERE}/sim-configs.yaml" <<'PY'
import json, sys, yaml
r, want = json.load(open(sys.argv[1])), sys.argv[2]
cm = [d for d in yaml.safe_load_all(open(sys.argv[3])) if d][0]["data"]
pos = {s: [yaml.safe_load(cm[k])["sim_position"][a] for a in "xyz"]
       for s, k in (("west", "gnb.yaml"), ("east", "gnb-east.yaml"))}
assert r["arm"] == want and r["ue_up_ms"] == 1797595200000 and isinstance(r["seed"], int), r
assert r["sim_positions"] == pos, (r["sim_positions"], pos)
print(f"run.json: arm {r['arm']}, seed {r['seed']}, sim_positions {r['sim_positions']}")
PY
  }
  expect pass "run.json (story)" run_json_check "--arm story" story "${T}/west.yaml" "${T}/east.yaml"
  expect pass "run.json (off)" run_json_check "--arm off --off-side both" off "${T}/west.yaml" "${T}/east.yaml"
  sed '/^sim_position:/,/^  z:/d' "${T}/east.yaml" >"${T}/east-nopos.yaml"
  expect fail "run.json control: gnb-east without sim_position" run_json_check "--arm story" story "${T}/west.yaml" "${T}/east-nopos.yaml"
  sed 's/^  x: 120$/  x: 120.5/' "${T}/east.yaml" >"${T}/east-frac.yaml"
  expect fail "run.json control: a fractional position" run_json_check "--arm story" story "${T}/west.yaml" "${T}/east-frac.yaml"
  scored 0 - "score story" story honest ""
  scored 0 - "score biased" biased honest biased
  scored 0 - "score overconfident" overconfident honest overconfident
  scored 0 - "score off (both sides)" off off ""
  scored 1 "validation {east}: FAIL" "score control: story with {east} FAIL" story-phase-fail honest ""
  scored 1 "no SENF validation-prediction line" "score control: story without a prediction line" story-no-prediction honest ""
  scored 1 "phase line and epoch lines disagree" "score control: story with a phase line off its epochs" story-sums-off honest ""
  scored 1 "biased control not caught" "score control: the story scored as biased" story honest biased
  scored 1 "validation {east}: FAIL" "score control: biased scored as the story" biased honest ""
  scored 1 "overconfident control not caught" "score control: biased scored as overconfident" biased honest overconfident
  scored 1 "biased control not caught" "score control: overconfident scored as biased" overconfident honest biased
  scored 1 "with its demo off" "score control: the story scored as off" story off ""
  scored 2 "no scorer arm" "score control: off with a variant has no arm" off off biased
  scored 0 - "score senf-restart" senf-restart honest senf-restart
  scored 1 "one per life expected" "score control: senf-restart with one life" senf-restart-one-life honest senf-restart
  scored 1 "confirmed after the second start" "score control: no track after the restart" senf-restart-no-track honest senf-restart
  scored 1 "one per life expected" "score control: the story scored as senf-restart" story honest senf-restart
  scored 1 "S-P notifies with" "score control: senf-restart scored as the story" senf-restart honest ""
  scored 2 "no scorer arm" "score control: off with senf-restart has no arm" off off senf-restart
  # nextgsim#469's closing arms
  scored 0 - "score mode-switch" mode-switch honest mode-switch
  scored 1 "expected ['Honest', 'PerSene']" "score control: mode-switch on an unedited config" mode-switch-no-edit honest mode-switch
  scored 1 "expected ['Honest', 'PerSene']" "score control: senf-restart scored as mode-switch" senf-restart honest mode-switch
  scored 0 - "score per-sene" per-sene per-sene ""
  scored 1 "objectIds associated with truth: 1" "score control: per-sene with one id" per-sene-one-id per-sene ""
  scored 0 - "score static-selection" static-selection static-selection ""
  scored 1 "static-selection: no 'SENF selection mode=static-selection' line" "score control: the story scored as static-selection" story static-selection ""
  scored 0 - "score hold" hold hold ""
  scored 1 "expected a FAIL" "score control: the story scored as hold" story hold ""
  scored 0 - "score one-of-one" one-of-one one-of-one ""
  scored 1 "no Tracking WARN, expected [OneOfOne]" "score control: the story scored as one-of-one" story one-of-one ""
  scored 1 "no SEN2 setup sene=east" "score no-senf (the story must fail)" no-senf honest no-senf
  scored 1 "first echo from RLS: no SEN2 report from sene=west" "score rls-revert (the story must fail)" rls-revert honest rls-revert
  scored 2 "no scorer arm" "score control: a senf-only mode with a variant has no arm" per-sene per-sene senf-restart
  scored 2 "no scorer arm" "score control: a refusal arm has no scorer arm" story honest invalid-senf
else
  nok "no scorer at ${SCORER} (set NEXTGSIM_DIR): the scorer's arms unchecked"
fi

# --- 8. senf-restart's harness -------------------------------------------------------------------
for v in biased overconfident senf-restart ""; do
  want="${v}"; [[ "${v}" == senf-restart ]] && want=""
  got="$(d442a_east_mode "${v}")"
  if [[ "${got}" == "${want}" ]]; then ok "east mode: variant '${v:-none}' sets '${got:-nothing}' on gnb-east"
  else nok "east mode: variant '${v:-none}' sets '${got}' (want '${want}')"; fi
done
if [[ -f "${T}/west.yaml" && -f "${T}/east.yaml" ]]; then
  # shellcheck disable=SC2329  # called through expect
  run_json_facts() {   # <fact>...: run.json with these facts holds them
    d442a_run_json "--arm senf-restart" "${T}/west.yaml" "${T}/east.yaml" 1797595200000 "$@" >"${T}/run-f.json" || return 1
    python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
assert r["arm"] == "senf-restart" and r["senf_restart_count"] == 1 and r["restart_ms"] == 1797595255000, r
print("run.json: arm %s, senf_restart_count %s, restart_ms %s" % (r["arm"], r["senf_restart_count"], r["restart_ms"]))' "${T}/run-f.json"
  }
  expect pass "run.json facts (senf-restart)" run_json_facts senf_restart_count=1 restart_ms=1797595255000
  expect fail "run.json control: a fact overwriting the UE's start" run_json_facts senf_restart_count=1 restart_ms=1797595255000 ue_up_ms=0
  expect fail "run.json control: a malformed fact" run_json_facts senf_restart_count=1 restart_ms=1797595255000 restart_ms
else
  nok "no deployed gNB configs from section 7: run.json facts unchecked"
fi
# A stub kubectl: senf's restartCount in a file, bumped by `exec ... kill -TERM 1`
# when STUB_RESTARTS is yes; Ready when STUB_READY is true.
mkdir -p "${T}/bin" "${T}/stub"
cat >"${T}/bin/kubectl" <<'SH'
#!/usr/bin/env bash
st="${STUB_DIR}"
echo "$*" >>"${st}/calls"
n="$(cat "${st}/count")"
case "$*" in
  *" exec senf-1 -c senf -- sh -c kill -TERM 1") [[ "${STUB_RESTARTS}" == yes ]] && echo $((n + 1)) >"${st}/count" ;;
  *"get pod senf-1 -o jsonpath={range "*) echo "${n} ${STUB_READY}" ;;
  *"get pod senf-1 -o jsonpath="*restartCount*) echo "${n}" ;;
  *"logs senf-1 -c senf --previous --timestamps") echo "2026-12-22T01:00:00Z life 1" ;;
  *"logs senf-1 -c senf --timestamps") echo "2026-12-22T01:05:00Z life 2" ;;
  *) echo "stub kubectl: $*" >&2; exit 1 ;;
esac
SH
chmod +x "${T}/bin/kubectl"
# shellcheck disable=SC2329,SC2030,SC2031,SC2034  # called through expect; the subshell's own state
stub_restart() {   # <restarts: yes|no> <ready: true|false>
  (
    export STUB_DIR="${T}/stub" STUB_RESTARTS="$1" STUB_READY="$2" PATH="${T}/bin:${PATH}"
    echo 0 >"${STUB_DIR}/count"; : >"${STUB_DIR}/calls"
    K=(kubectl -n ns); S="${T}/stub"; SENF_POD=senf-1; SENF_RESTART_WAIT_S=3; RESTART_MS=""
    RELAY_PID=""; RELAY_DROPS=0
    capture() { :; }
    d442a_senf_restart || exit 1
    [[ "${RESTART_MS}" =~ ^[0-9]{13}$ ]] || { echo "restart_ms '${RESTART_MS}'"; exit 1; }
    grep -qx -- "-n ns exec senf-1 -c senf -- sh -c kill -TERM 1" "${STUB_DIR}/calls" || { echo "no SIGTERM to PID 1"; exit 1; }
    echo "senf restarted once and Ready, restart_ms ${RESTART_MS}"
  )
}
expect pass "senf restart (stub kubectl)" stub_restart yes true
expect fail "senf restart control: the container never restarts" stub_restart no true
expect fail "senf restart control: restarted but not Ready" stub_restart yes false
# shellcheck disable=SC2329,SC2030,SC2031,SC2034  # called through expect; the subshell's own state
stub_lives() {   # <restartCount> <want lines>
  (
    export STUB_DIR="${T}/stub" PATH="${T}/bin:${PATH}"
    echo "$1" >"${STUB_DIR}/count"
    K=(kubectl -n ns)
    got="$(logs_both_lives senf-1 senf | sed 's/^[^ ]* //' | paste -sd, -)"
    [[ "${got}" == "$2" ]] || { echo "lives '${got}', want '$2'"; exit 1; }
    echo "restartCount $1: senf.log holds ${got}"
  )
}
# The run body (not run when sourced) wires the arm: senf.log from both lives,
# the restart facts into run.json, the variant into analyze.py.
# shellcheck disable=SC2329  # called through expect
wiring() {   # <scenario.sh>
  python3 - "$1" <<'PY'
import sys
s = open(sys.argv[1]).read()
for want in ('logs_both_lives "${p}" senf; } >"${S}/senf.log"',
             '"${UE_UP_MS}" "${facts[@]}" >"${S}/run.json"',
             'analyze.py" "${S}" "${DEMO_MODE}" "${VARIANT:-none}"',
             '  d442a_senf_restart\n'):
    assert want in s, f"scenario.sh lacks {want!r}"
print("wiring: senf.log from both lives, run.json's facts, analyze.py's variant, the restart")
PY
}
expect pass "run body" wiring "${HERE}/scenario.sh"
mk_copy
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/ov/scenario.sh" 's = s.replace("logs_both_lives \"${p}\" senf;", "logs_of \"${p}\" senf;", 1)'
expect fail "wiring control: senf.log from the current life only" wiring "${T}/ov/scenario.sh"
mk_copy
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/ov/scenario.sh" 's = s.replace(" \"${VARIANT:-none}\" | tee", " | tee", 1)'
expect fail "wiring control: analyze.py without the variant" wiring "${T}/ov/scenario.sh"
expect pass "both lives after a restart" stub_lives 1 "life 1,life 2"
expect pass "one life before any restart" stub_lives 0 "life 2"
expect fail "lives control: the current life first" stub_lives 1 "life 2,life 1"

# --- 9. nextgsim#469's closing arms ----------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
pins() {   # <toggles.yaml>: the pins' renders through the demo profile's apply
  python3 - "$1" "${ROOT}/deploy/eks/profiles/demo" "${HERE}/senf.yaml" "${HERE}/sim-configs.yaml" <<'PY'
import copy, sys, yaml
sys.path.insert(0, sys.argv[2])
import demo_toggles as dt
tog = yaml.safe_load(open(sys.argv[1]))
base = [d for p in sys.argv[3:] for d in yaml.safe_load_all(open(p))
        if d and d.get("kind") == "ConfigMap"]
def render(targets, mode):
    t = copy.deepcopy(tog)
    t["data"]["targets"] = targets
    out = dt.apply(copy.deepcopy(base) + [t], "demo-d442a-senf-tracking", "d442a-senf-tracking", mode)
    return {k: yaml.safe_load(v) for d in out if d.get("kind") == "ConfigMap"
            for k, v in (d.get("data") or {}).items() if k in ("senf.yaml", "gnb.yaml", "gnb-east.yaml")}
def mode_of(cfg):
    return ((cfg or {}).get("demo") or {}).get("d442a-senf-tracking", {}).get("mode")
targets = tog["data"]["targets"]
unpinned = " ".join(t.partition("=")[0] for t in targets.split())
assert render(targets, "honest") == render(unpinned, "honest"), "honest renders differently pinned"
got = {k: mode_of(v) for k, v in render(targets, "per-sene").items()}
assert got == {"senf.yaml": "per-sene", "gnb.yaml": "honest", "gnb-east.yaml": "honest"}, got
off = {k: (v or {}).get("demo") for k, v in render(targets, "off").items()}
assert not any(off.values()), off
print(f"pins: honest renders as unpinned; per-sene reaches senf.yaml only {got}; off renders no block")
PY
}
expect pass "toggles pins" pins "${HERE}/toggles.yaml"
mk_copy; edit "${T}/ov/toggles.yaml" 's = s.replace("gnb.yaml=honest gnb-east.yaml=honest", "gnb.yaml gnb-east.yaml", 1)'
expect fail "pins control: the gNBs unpinned (per-sene reaches them)" pins "${T}/ov/toggles.yaml"

# Each arm: its scorer arguments | the texts it must fail on | its refusal app.
arm_row() { echo "$(d442a_score_args "$1" "$2")|$(d442a_expect "$1" "$2" | paste -sd';' -)|$(d442a_refusal "$1" "$2")"; }
while IFS=, read -r m v want; do
  got="$(arm_row "${m}" "${v}")"
  if [[ "${got}" == "${want}" ]]; then ok "arm ${m}+${v:-none}: ${got}"
  else nok "arm ${m}+${v:-none}: '${got}', want '${want}'"; fi
done <<'ROWS'
honest,,--arm story||
honest,mode-switch,--arm mode-switch||
honest,no-senf,--arm story|no SEN2 setup sene=west;no SEN2 setup sene=east|
honest,rls-revert,--arm story|first echo from RLS: no SEN2 report from sene=west|
honest,invalid-senf,||senf
honest,invalid-gnb,||gnb-east
per-sene,,--arm per-sene||
static-selection,,--arm static-selection||
hold,,--arm hold||
one-of-one,,--arm one-of-one||
off,,--arm off --off-side both||
off,no-senf,||
ROWS

printf 'DEMO CHECK FAILED: no SEN2 setup sene=west\nDEMO CHECK FAILED: no SEN2 setup sene=east\n' >"${T}/fail.txt"
expect pass "expected fail" d442a_expected_fail 1 "${T}/fail.txt" "no SEN2 setup sene=west" "no SEN2 setup sene=east"
expect fail "expected fail control: the scorer passed" d442a_expected_fail 0 "${T}/fail.txt" "no SEN2 setup sene=west"
expect fail "expected fail control: an unscorable run (rc 3)" d442a_expected_fail 3 "${T}/fail.txt" "no SEN2 setup sene=west"
expect fail "expected fail control: failed on something else" d442a_expected_fail 1 "${T}/fail.txt" "first echo from RLS"

# The edits on the configs the ConfigMaps deploy (senf.yaml rendered with its block).
python3 - "${HERE}/senf.yaml" "${HERE}/sim-configs.yaml" "${T}" <<'PY'
import sys, yaml
senf = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d.get("kind") == "ConfigMap"][0]["data"]["senf.yaml"]
sim = [d for d in yaml.safe_load_all(open(sys.argv[2])) if d][0]["data"]
block = "demo:\n  enabled: true\n  d442a-senf-tracking:\n    enabled: true\n    mode: honest\n"
open(sys.argv[3] + "/senf-dep.yaml", "w").write(senf + block)
open(sys.argv[3] + "/senf-two.yaml", "w").write(senf + block.replace("mode: honest\n", "mode: honest\n    mode: hold\n"))
open(sys.argv[3] + "/gnb-dep.yaml", "w").write(sim["gnb.yaml"])
open(sys.argv[3] + "/gnb-two.yaml", "w").write(sim["gnb.yaml"] + "other:\n  senf_uri: http://x:1\n")
PY
# shellcheck disable=SC2329  # called through expect
set_mode_check() {   # <config> <mode>
  d442a_set_demo_mode "$2" "$1" >"${T}/set.yaml" || return 1
  python3 - "$1" "${T}/set.yaml" "$2" <<'PY'
import sys, yaml
a, b, mode = (yaml.safe_load(open(sys.argv[1])), yaml.safe_load(open(sys.argv[2])), sys.argv[3])
assert b["demo"]["d442a-senf-tracking"]["mode"] == mode, b["demo"]
b["demo"]["d442a-senf-tracking"]["mode"] = a["demo"]["d442a-senf-tracking"]["mode"]
assert a == b, "more than the mode changed"
print(f"set_demo_mode: only the d442a mode changed, to {mode}")
PY
}
expect pass "set demo mode (per-sene)" set_mode_check "${T}/senf-dep.yaml" per-sene
expect pass "set demo mode (bogus)" set_mode_check "${T}/senf-dep.yaml" bogus
# The controls call the helper itself: its own guard must refuse.
expect fail "set demo mode control: no d442a block" d442a_set_demo_mode bogus "${T}/gnb-dep.yaml"
expect fail "set demo mode control: two mode lines" d442a_set_demo_mode bogus "${T}/senf-two.yaml"
# shellcheck disable=SC2329  # called through expect
set_uri_check() {   # <gNB config>
  d442a_set_senf_uri "${NO_SENF_URI}" "$1" >"${T}/uri.yaml" || return 1
  python3 - "$1" "${T}/uri.yaml" "${NO_SENF_URI}" <<'PY'
import sys, yaml
a, b = yaml.safe_load(open(sys.argv[1])), yaml.safe_load(open(sys.argv[2]))
assert b["sen2"]["senf_uri"] == sys.argv[3], b["sen2"]
b["sen2"]["senf_uri"] = a["sen2"]["senf_uri"]
assert a == b, "more than sen2.senf_uri changed"
print(f"set_senf_uri: only sen2.senf_uri changed, to {sys.argv[3]}")
PY
}
expect pass "set senf_uri" set_uri_check "${T}/gnb-dep.yaml"
expect fail "set senf_uri control: two senf_uri lines" d442a_set_senf_uri "${NO_SENF_URI}" "${T}/gnb-two.yaml"
# shellcheck disable=SC2329  # called through expect
cm_put_check() {
  printf '%s' '{"kind":"ConfigMap","metadata":{"name":"senf-config","resourceVersion":"7","uid":"u"},"data":{"senf.yaml":"a: 1\n","x":"y"}}' >"${T}/cm-in.json"
  printf 'a: 2\n' >"${T}/val.yaml"
  d442a_cm_put "${T}/cm-in.json" "$1" "${T}/val.yaml" >"${T}/cm-out.json" || return 1
  python3 -c '
import json, sys
cm = json.load(open(sys.argv[1]))
assert cm["data"] == {"senf.yaml": "a: 2\n", "x": "y"} and "resourceVersion" not in cm["metadata"], cm
print("cm_put: the one key replaced, resourceVersion dropped")' "${T}/cm-out.json"
}
expect pass "cm put" cm_put_check senf.yaml
expect fail "cm put control: a key the ConfigMap lacks" cm_put_check gnb.yaml

REV=registry/nextgsim-gnb:442a-rls-handles-revert-65fabbd5
expect pass "image: rls-revert on a revert image" d442a_image_ok rls-revert "${REV}"
expect pass "image: rls-revert by digest, behind a registry port" d442a_image_ok rls-revert "reg:5000/nextgsim-gnb:442a-rls-handles-revert@sha256:0123"
expect pass "image: the story on a plain image" d442a_image_ok "" registry/nextgsim-gnb:0.2.0
expect fail "image control: rls-revert on a plain image" d442a_image_ok rls-revert registry/nextgsim-gnb:0.2.0
expect fail "image control: rls-revert on latest" d442a_image_ok rls-revert reg:5000/nextgsim-gnb-442a-rls-handles-revert:latest
expect fail "image control: rls-revert untagged" d442a_image_ok rls-revert reg:5000/nextgsim-gnb-442a-rls-handles-revert
expect fail "image control: a revert tag not naming the patch" d442a_image_ok rls-revert registry/nextgsim-gnb:d442a-revert
expect fail "image control: the story on a revert image" d442a_image_ok "" "${REV}"
expect fail "image control: no image read" d442a_image_ok mode-switch ""

# shellcheck disable=SC2329  # called through expect
deleted_check() {   # <run.json content> <image>
  printf '%s' "$1" >"${T}/rev-run.json"
  d442a_record_image_deleted "${T}/rev-run.json" "$2" "oc delete istag (test)" || return 1
  python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))["revert_image_deleted"]
assert d["image"] == sys.argv[2] and d["how"] and d["at"].endswith("Z"), d
print("revert image deletion recorded: %s" % d)' "${T}/rev-run.json" "$2"
}
RJ='{"arm": "story", "revert_patch_sha256": "ab12", "revert_image_deleted": null, "gnb_images": ["'"${REV}"'", "'"${REV}"'"]}'
expect pass "revert image deletion recorded" deleted_check "${RJ}" "${REV}"
expect fail "deletion control: an image the run did not use" deleted_check "${RJ}" registry/nextgsim-gnb:0.2.0
expect fail "deletion control: not an rls-revert run.json" deleted_check '{"arm": "story", "gnb_images": ["'"${REV}"'"]}' "${REV}"

# /proc/net/tcp and tcp6 as the gNB pod's cat prints them; 7899 is 1EDB.
cat >"${T}/tcp-listen.txt" <<'TCP'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
   1: 0100007F:1EDB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0
TCP
cat >"${T}/tcp-free.txt" <<'TCP'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
   1: 0A80000B:9C40 0100007F:1EDB 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0 100 0 0 10 0
   2: 0100007F:1EDB 0100007F:9C41 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0 100 0 0 10 0
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1EDC 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0
TCP
sed 's/:1EDC /:1EDB /' "${T}/tcp-free.txt" >"${T}/tcp6-listen.txt"
expect pass "listening: 127.0.0.1:7899 in LISTEN" d442a_listening 7899 "${T}/tcp-listen.txt"
expect pass "listening: [::]:7899 in LISTEN" d442a_listening 7899 "${T}/tcp6-listen.txt"
expect fail "listening control: 7899 as a peer and in TIME_WAIT, 7900 listening" d442a_listening 7899 "${T}/tcp-free.txt"
cat >"${T}/bin/kubectl" <<'SH'
#!/usr/bin/env bash
case "$*" in
  *"exec gnb-1 -c gnb -- sh -c cat /proc/net/tcp /proc/net/tcp6 2>/dev/null") cat "${STUB_TCP}" ;;
  *) echo "stub kubectl: $*" >&2; exit 1 ;;
esac
SH
# shellcheck disable=SC2329,SC2030,SC2031,SC2034  # called through expect; the subshell's own state
stub_port() {   # <tcp file>
  ( export STUB_TCP="$1" PATH="${T}/bin:${PATH}"; K=(kubectl -n ns); S="${T}"; d442a_port_free gnb-1 gnb 7899 )
}
expect pass "port free (stub kubectl)" stub_port "${T}/tcp-free.txt"
expect fail "port control: something listens on 7899" stub_port "${T}/tcp-listen.txt"
: >"${T}/tcp-empty.txt"
expect fail "port control: the tables unreadable" stub_port "${T}/tcp-empty.txt"

cat >"${T}/bin/kubectl" <<'SH'
#!/usr/bin/env bash
case "$*" in
  *"get pods -l app.kubernetes.io/name=senf --sort-by=.metadata.creationTimestamp"*)
    printf 'senf-old 
senf-new 
senf-gone 2026-12-22T01:00:00Z
' ;;
  *) echo "stub kubectl: $*" >&2; exit 1 ;;
esac
SH
# shellcheck disable=SC2329,SC2030,SC2031,SC2034  # called through expect; the subshell's own state
stub_newest() {   # <old> <want>
  (
    export PATH="${T}/bin:${PATH}"
    K=(kubectl -n ns)
    got="$(newest_pod senf "$1")"
    [[ "${got}" == "$2" ]] || { echo "newest pod '${got}', want '$2'"; exit 1; }
    echo "newest pod past $1: ${got}"
  )
}
expect pass "newest pod (a terminating one skipped)" stub_newest senf-old senf-new
expect pass "newest pod (the old one skipped)" stub_newest senf-new senf-old
expect fail "newest pod control: the old pod returned" stub_newest senf-old senf-old

# d442a_restore against a stub kubectl: a ConfigMap in a file, a pod list
# where a delete marks the pod terminating and adds its replacement.
cat >"${T}/bin/kubectl" <<'SH'
#!/usr/bin/env bash
st="${STUB_DIR}"
echo "$*" >>"${st}/calls"
case "$*" in
  *"get configmap senf-config -o json") cat "${st}/cm.json" ;;
  *"replace -f "*)
    f="${!#}"
    case "${STUB_REPLACE}" in ok) cp "${f}" "${st}/cm.json" ;; keep) : ;; *) exit 1 ;; esac ;;
  *"get pods -l app.kubernetes.io/name=senf --sort-by=.metadata.creationTimestamp"*) cat "${st}/pods" ;;
  *"delete pod senf-old --wait=false") printf 'senf-old 2026-12-22T01:00:00Z\nsenf-new \n' >"${st}/pods" ;;
  *"get pod senf-new -o jsonpath="*ready*) echo "${STUB_READY}" ;;
  *"get configmap senf-config -o jsonpath={.data.senf\.yaml}")
    python3 -c 'import json, sys; sys.stdout.write(json.load(open(sys.argv[1]))["data"]["senf.yaml"])' "${st}/cm.json" ;;
  *) echo "stub kubectl: $*" >&2; exit 1 ;;
esac
SH
# shellcheck disable=SC2329,SC2030,SC2031,SC2034  # called through expect; the subshell's own state
stub_restore() {   # <replace: ok|keep|fail> <ready: true|false>
  (
    export STUB_DIR="${T}/rst" STUB_REPLACE="$1" STUB_READY="$2" PATH="${T}/bin:${PATH}"
    rm -rf "${STUB_DIR}" && mkdir -p "${STUB_DIR}"
    printf '%s' '{"kind":"ConfigMap","metadata":{"name":"senf-config","resourceVersion":"9"},"data":{"senf.yaml":"mode: bogus\n"}}' >"${STUB_DIR}/cm.json"
    printf 'senf-old \n' >"${STUB_DIR}/pods"
    printf 'mode: honest\n' >"${STUB_DIR}/t-before.yaml"
    K=(kubectl -n ns); S="${STUB_DIR}"; SENF_REPLACE_WAIT_S=4; RELAY_PID=""; RELAY_DROPS=0
    capture() { :; }
    d442a_restore senf t || exit 1
    python3 -c '
import json, sys
r = [json.loads(l) for l in open(sys.argv[1])]
assert len(r) == 1 and r[0]["app"] == "senf" and r[0]["old_pod"] == "senf-old" and r[0]["new_pod"] == "senf-new", r
assert r[0]["ready"] is True and r[0]["config_restored"] is True, r
print("restore: senf-config back on mode honest, senf-old replaced by senf-new, Ready")' "${STUB_DIR}/restore.jsonl"
  )
}
# shellcheck disable=SC2329  # called through expect
restore_dies() {   # <replace> <ready> <text>: the restore stops, naming why
  local out
  if out="$(stub_restore "$1" "$2" 2>&1)"; then echo "the restore passed: ${out##*$'\n'}"; return 1; fi
  grep -qF -- "$3" <<<"${out}" || { echo "the restore stopped, but not on '$3': ${out}"; return 1; }
  echo "the restore stopped: $3"
}
expect pass "restore (stub kubectl)" stub_restore ok true
expect pass "restore control: the ConfigMap replace refused" restore_dies fail true "cannot put senf-config senf.yaml back"
expect pass "restore control: the replace not taking (read-back differs)" restore_dies keep true "does not read back as it was before the run"
expect pass "restore control: the new pod never Ready" restore_dies ok false "senf was not Ready within 4 s of its restore"

# shellcheck disable=SC2329  # called through expect
arms_wiring() {   # <scenario.sh>
  python3 - "$1" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
body = s[s.index('# --- 1. the gNBs'):]
cap = body.index("\ncapture\n# The story's withdraw")
assert body.index('&& d442a_withdraw\n') > cap, "the withdraw before the scored capture"
assert '[[ "${VARIANT}" == mode-switch ]] && d442a_restore senf mode-switch' in body, "no senf restore after mode-switch"
assert 'd442a_restore "${REFUSAL}" "refuse-${REFUSAL}"' in body, "no restore after a refusal"
assert 'd442a_expected_fail "${score_rc}" "${S}/score.txt" "${EXPECT[@]}"' in body, "the expected failures unread"
assert 'd442a_sen2_up failed' in body and 'd442a_mode_switch\n' in body and 'd442a_image_ok "${VARIANT}"' in s
assert '  d442a_restore gnb no-senf-gnb\n  d442a_restore gnb-east no-senf-gnb-east\n' in body, "no-senf leaves the gNBs on its address"
pre = s.find('d442a_port_free "$(pod_of "${app}")" gnb "${port}"')
assert 0 <= pre < s.index('d442a_sen2_up failed') and 'exit 3; }' in s[pre:pre + 200], "no rc-3 port preflight before no-senf's setups"
print("arms wiring: withdraw after the capture, restores, expected failures, no-senf, mode-switch, image guard")
PY
}
expect pass "arms wiring" arms_wiring "${HERE}/scenario.sh"
mk_copy
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/ov/scenario.sh" 's = s.replace("[[ \"${DEMO_MODE}+${VARIANT}\" == honest+ ]] && d442a_withdraw\n", "", 1).replace("\ncapture\n# The story", "\n[[ \"${DEMO_MODE}+${VARIANT}\" == honest+ ]] && d442a_withdraw\ncapture\n# The story", 1)'
expect fail "arms wiring control: the withdraw before the capture" arms_wiring "${T}/ov/scenario.sh"
mk_copy
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/ov/scenario.sh" 's = s.replace("[[ \"${VARIANT}\" == mode-switch ]] && d442a_restore senf mode-switch\n", "", 1)'
expect fail "arms wiring control: senfd left per-sene" arms_wiring "${T}/ov/scenario.sh"
mk_copy
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/ov/scenario.sh" 's = s.replace("  d442a_restore gnb no-senf-gnb\n", "", 1)'
expect fail "arms wiring control: no-senf leaves gnb on its address" arms_wiring "${T}/ov/scenario.sh"
mk_copy
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/ov/scenario.sh" 's = s.replace("no-senf needs ${NO_SENF_URI} unanswered\"; exit 3; }", "no-senf needs ${NO_SENF_URI} unanswered\"; }", 1)'
expect fail "arms wiring control: the port preflight does not stop the arm" arms_wiring "${T}/ov/scenario.sh"
mk_copy
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/ov/scenario.sh" 's = s.replace("d442a_expected_fail \"${score_rc}\"", "true \"${score_rc}\"", 1)'
expect fail "arms wiring control: the expected failures unread" arms_wiring "${T}/ov/scenario.sh"

# --- 10. the UE's restart ---------------------------------------------------------------------------
# shellcheck source=/dev/null
. "${HERE}/ue-restart-cases.sh"
ue_restart_cases "${HERE}/scenario.sh" "${HERE}/scenario.sh"

exit "${bad}"
