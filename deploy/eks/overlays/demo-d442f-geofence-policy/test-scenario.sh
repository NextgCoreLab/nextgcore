#!/usr/bin/env bash
# Self-test of demo d442f-geofence-policy's overlay and run (nextgsim#798), run by CI
# with the other overlays' test-scenario.sh. Needs bash, python3 with PyYAML, kubectl
# (its kustomize) and nextgsim checked out beside nextgcore.
#
#   1. The render, through the demo profile's toggles per mode: pcfd gets the run's
#      mode, senfd and both gNBs D442A's honest; off renders no demo block anywhere.
#      pcfd has its state file on a volume and answers readiness each second; the nine
#      pods share upf's node; iperf-dn is D446B's sidecar; the AF's flag is optional.
#   2. The AF's command: D442A's with only the geofence flags added, run under a stub
#      probe with the flag unset, empty and on; the origin, the afAppId and the hold
#      agree with senf.yaml, pcf.yaml and the AF's bounds.
#   3. The configs scenario.sh reads or writes: the cap, pcf.yaml without its demo
#      block, and the offered rate against the cap.
#   4. Timing: the steps fit the flight (the traffic, the cap, the restart, the hold).
#   5. analyze.py: fixtures.py --self-test, and a sweep that makes each D442F check
#      always-pass in turn: the self-test must then fail.
#   6. The scorer, nextgsim's scripts/demo/d442f_score.py: taken by d442f_scorer_ok,
#      its self-test passes, its files are D442F_RUN_FILES and each is written; the
#      arm map; each arm's run, in kubectl's formats, through scenario.sh's parsers
#      and d442f_score.
#   7. The revert arms: the patches apply; each run fails its check and shows the
#      chain worked up to it; a dead stack does not; the images.
#   8. The steps under the cap, on a stub kubectl: track-lost, pcf-restart, the UE's
#      address; the drop loop on a stub curl; the order of the run's body.
#   9. build-images.sh: the UE's iperf3 image, on stubs.
#  10. The UE's restart, D442A's d442a_restart_ue, on this scenario.
# Most have controls: an edited copy that must fail. Exit 0 when every case holds.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../../../.." && pwd)"
SIM="$(cd "${NEXTGSIM_DIR:-${ROOT}/../nextgsim}" 2>/dev/null && pwd)" || { echo "FAIL no nextgsim beside nextgcore (NEXTGSIM_DIR)"; exit 1; }
TOGGLES="${ROOT}/deploy/eks/profiles/demo/demo_toggles.py"
C8="${HERE}/../demo-d442a-senf-tracking"
T="$(mktemp -d -t d442f-scenario-test-XXXXXX)"
trap 'rm -rf -- "${T}"' EXIT
bad=0
ok()  { echo "ok   $*"; }
nok() { echo "FAIL $*"; bad=1; }
# scenario.sh returns at its top level when sourced, which shellcheck reads as the
# end of this file: its functions are checked with scenario.sh itself.
# shellcheck source=/dev/null
. "${HERE}/scenario.sh"
[[ "${HERE}" == "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" ]] || { echo "FAIL scenario.sh left HERE at ${HERE}"; exit 1; }
D442F_SCORE="${SIM}/scripts/demo/d442f_score.py"

# expect <pass|fail> <label> <command...>: the command's outcome, its last line reported.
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
render_check() {   # <toggled render> <mode>
  python3 - "$1" "$2" "${KEY}" "${HERE}/../demo-d446b-agent-mbr/patches/upf-iperf.yaml" "${ROOT}/deploy/eks/lib" <<'PY'
import sys, yaml
path, mode, key, iperf, lib = sys.argv[1:6]
docs = [d for d in yaml.safe_load_all(open(path)) if d]
sys.path.insert(0, lib)
import config_keys
bad = config_keys.duplicates(docs)
assert not bad, f"{bad[0][0]}: {bad[0][1]}"
demo, conf = {}, {}
for d in docs:
    if d.get("kind") != "ConfigMap":
        continue
    for k, v in (d.get("data") or {}).items():
        c = yaml.safe_load(v) if k.endswith(".yaml") else None
        if isinstance(c, dict):
            conf[f'{d["metadata"]["name"]}/{k}'] = c
            if "demo" in c:
                demo[f'{d["metadata"]["name"]}/{k}'] = c["demo"]
work = {d["metadata"]["name"]: d for d in docs if d.get("kind") in ("Deployment", "Job")}
def pod(n):
    return work[n]["spec"]["template"]["spec"]
if mode == "off":
    assert not demo, f"off renders demo blocks in {sorted(demo)}"
else:
    honest = {"enabled": True, "mode": "honest"}
    want = {"nextgcore-configs/pcf.yaml": {key: {"enabled": True, "mode": mode}},
            **{f: {"d442a-senf-tracking": honest} for f in ("senf-config/senf.yaml", "nextgsim-configs/gnb.yaml",
                                                            "nextgsim-configs/gnb-east.yaml")}}
    got = {f: {k: v for k, v in b.items() if k != "enabled"} for f, b in demo.items()}
    assert got == want, f"demo blocks {got}, want {want}"
# pcfd: a state file on a volume of the pod, and a readiness look each second
c = pod("pcf")["containers"][0]
state = {e["name"]: e.get("value") for e in c["env"]}.get("NEXTGCORE_PCF_STATE_FILE", "")
vols = {v["name"]: v for v in pod("pcf")["volumes"]}
on = [m for m in c["volumeMounts"] if state.startswith(m["mountPath"] + "/")]
assert on and "emptyDir" in vols[on[0]["name"]], f"pcfd's state file {state!r} is on no emptyDir of the pod"
probe = c["readinessProbe"]
assert (probe["initialDelaySeconds"], probe["periodSeconds"]) == (1, 1), probe
# upf's node: a label on upf, a required term on the others, none on upf
anchor = {"nextg-demo/clock-anchor": "d442f"}
assert anchor.items() <= work["upf"]["spec"]["template"]["metadata"]["labels"].items(), "upf has no anchor label"
assert "affinity" not in pod("upf"), "upf has a scheduling term of its own"
for n in ("amf", "gnb", "gnb-east", "pcf", "senf", "smf", "ue", "af"):
    terms = pod(n).get("affinity", {}).get("podAffinity", {}).get("requiredDuringSchedulingIgnoredDuringExecution", [])
    assert any(t["topologyKey"] == "kubernetes.io/hostname" and t["labelSelector"]["matchLabels"] == anchor
               for t in terms), f"{n} is not held to upf's node"
# iperf-dn: D446B's, appended after upf
names = [x["name"] for x in pod("upf")["containers"]]
assert names == ["upf", "iperf-dn"], names
theirs = [o["value"] for o in yaml.safe_load(open(iperf)) if o["path"].endswith("/containers/-")]
assert [pod("upf")["containers"][1]] == theirs, "iperf-dn is not D446B's sidecar"
assert any(e["name"] == "POD_IP" for e in pod("upf")["containers"][0]["env"]), "upf has no POD_IP: the drop loop reads /metrics there"
ref = {e["name"]: e for e in pod("af")["containers"][0]["env"]}["D442F_AF_GEOFENCE"]["valueFrom"]["configMapKeyRef"]
assert ref == {"name": "d442f-af-env", "key": "geofence", "optional": True}, ref
cm = [d["data"] for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "d442f-af-env"]
assert cm == [{"geofence": ""}], cm
print(f"render {mode}: {'no demo block' if mode == 'off' else 'pcfd ' + mode + ', D442A honest'}; nine pods on upf's node")
PY
}
toggle() {   # <kustomize render> <mode> <out>: the demo profile's post-render
  cp "$1" "$3" && python3 "${TOGGLES}" "$3" "demo-${KEY}" "${KEY}" "$2" >/dev/null
}
# shellcheck disable=SC2329  # called through expect
render_edit() {   # <mode> <python over docs and w(name) = the workload>: a toggled render, edited
  python3 - "${T}/r-$1.yaml" "${T}/r-edited.yaml" "$2" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
w = lambda n: next(d for d in docs if d["kind"] in ("Deployment", "Job") and d["metadata"]["name"] == n)["spec"]["template"]["spec"]
exec(sys.argv[3])
yaml.safe_dump_all(docs, open(sys.argv[2], "w"))
PY
}
if kubectl kustomize "${HERE}" >"${T}/render.yaml" 2>"${T}/render.err"; then
  for mode in restrict observe off; do
    if toggle "${T}/render.yaml" "${mode}" "${T}/r-${mode}.yaml"; then expect pass "render ${mode}" render_check "${T}/r-${mode}.yaml" "${mode}"
    else nok "render ${mode}: the toggles refused it"; fi
  done
  expect fail "render control: restrict read as observe" render_check "${T}/r-restrict.yaml" observe
  for x in "smf not on upf's node|del w('smf')['affinity']" \
           "upf with a term of its own|w('upf')['affinity'] = {}" \
           "pcfd's state off the volumes|[e.update(value='/tmp/x.json') for e in w('pcf')['containers'][0]['env'] if e['name'] == 'NEXTGCORE_PCF_STATE_FILE']" \
           "the base's readiness|w('pcf')['containers'][0]['readinessProbe'].update(periodSeconds=10)" \
           "iperf-dn privileged|w('upf')['containers'][1].update(securityContext={'privileged': True})" \
           "the AF's flag not optional|[e['valueFrom']['configMapKeyRef'].update(optional=False) for e in w('af')['containers'][0]['env'] if e['name'] == 'D442F_AF_GEOFENCE']"; do
    if render_edit restrict "${x#*|}"; then expect fail "render control: ${x%%|*}" render_check "${T}/r-edited.yaml" restrict
    else nok "render control: ${x%%|*}: the edit failed"; fi
  done
else
  nok "kubectl kustomize ${HERE} failed: $(tail -3 "${T}/render.err" 2>/dev/null)"
fi

# --- 2. the AF's command -------------------------------------------------------------------------
AF="${HERE}/patches/af-d442f.yaml"
# shellcheck disable=SC2329  # called through expect
af_same() {   # <af patch>
  python3 - "$1" "${C8}/af.yaml" <<'PY'
import sys, yaml
def script(p):
    d = [d for d in yaml.safe_load_all(open(p)) if d and d.get("kind") == "Job"][0]
    return d["spec"]["template"]["spec"]["containers"][0]["args"][0].splitlines()
ours, theirs = script(sys.argv[1]), script(sys.argv[2])
i = next(i for i, l in enumerate(theirs) if l.strip().startswith("--truth /truth/truth.jsonl"))
assert ours[:i] + [ours[i]] == theirs[:i] + [theirs[i] + " \\"], "the AF's command before the flags is not D442A's"
assert ours[i + 1].strip().startswith("${D442F_AF_GEOFENCE:+--geofence-pcf ") and ours[i + 2:] == theirs[i + 1:], (
    "the AF's command is not D442A's with only the geofence flags added")
print("af: D442A's command, plus the geofence flags")
PY
}
AF_FLAGS="[--geofence-pcf][http://pcf.nextg-system.svc.cluster.local:7777][--geofence-ue-ipv4][@/truth/ue-ipv4][--geofence-origin][37.5665,126.978][--geofence-af-app-id][d442f-no-fly][--geofence-hold-s][10]"
# shellcheck disable=SC2329  # called through expect
af_run() {   # <af patch> <flag or -unset> <want args after --wait-s 60>
  python3 - "$1" "${T}" >"${T}/af.sh" <<'PY' || return 1
import sys, yaml
d = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d.get("kind") == "Job"][0]
s = d["spec"]["template"]["spec"]["containers"][0]["args"][0]
print(s.replace("/usr/local/bin/nf-binary", f"{sys.argv[2]}/stub-probe").replace("/out/", f"{sys.argv[2]}/out/"))
PY
  mkdir -p "${T}/out"
  # shellcheck disable=SC2016  # the stub's own text
  printf '#!/bin/sh\nfor a in "$@"; do printf "[%%s]" "$a"; done; echo\n' >"${T}/stub-probe"
  chmod +x "${T}/stub-probe"
  local got
  if [[ "$2" == -unset ]]; then got="$(env -u D442F_AF_GEOFENCE D442A_AF_HOLD_S=0 sh "${T}/af.sh" 2>&1 | head -1)"
  else got="$(D442F_AF_GEOFENCE="$2" D442A_AF_HOLD_S=0 sh "${T}/af.sh" 2>&1 | head -1)"; fi
  got="${got#*\[--wait-s\]\[60\]}"
  [[ "${got}" == "$3" ]] || { echo "flag '$2': the probe got '${got}', want '$3'"; return 1; }
  echo "flag '$2': the probe got '${got:-nothing}' more"
}
# shellcheck disable=SC2329  # called through expect
af_agrees() {   # <af patch>: with senf.yaml's origin, pcf.yaml's afAppId and the probe's flags
  python3 - "$1" "${C8}/senf.yaml" "${HERE}/core-configs.yaml" "${ROOT}/src/libs/nextgcore-sbi/examples" <<'PY'
import pathlib, re, sys, yaml
af, senf, core, ex = sys.argv[1:5]
flags = dict(re.findall(r"--(geofence-[a-z0-9-]+) ([^ }]+)", next(l for l in open(af) if "AF_GEOFENCE:+" in l)))
s = next(yaml.safe_load(v) for d in yaml.safe_load_all(open(senf)) if d and d["kind"] == "ConfigMap" for v in d["data"].values())
def find(x, k):
    if isinstance(x, dict):
        if k in x:
            return x[k]
        x = list(x.values())
    return next((r for v in x if (r := find(v, k)) is not None), None) if isinstance(x, list) else None
o = find(s, "origin")
assert [float(x) for x in flags["geofence-origin"].split(",")] == [o["lat"], o["lon"]], (flags, o)
p = yaml.safe_load(next(d for d in yaml.safe_load_all(open(core)) if d)["data"]["pcf.yaml"])["pcf"]["geofence_policy"]
assert flags["geofence-af-app-id"] == p["af_app_id"], (flags, p)
assert 3 <= int(flags["geofence-hold-s"]) <= 60, flags
src = "".join(f.read_text() for f in pathlib.Path(ex).rglob("*.rs"))
for f in flags:
    assert f'"--{f}"' in src, f"nsenf_af_probe has no --{f}"
print("af: the origin is senfd's, the afAppId pcfd's, the hold in bounds, every flag the probe's")
PY
}
expect pass "af" af_same "${AF}"
expect pass "af: flag unset" af_run "${AF}" -unset ""
expect pass "af: flag empty" af_run "${AF}" "" ""
expect pass "af: flag on" af_run "${AF}" on "${AF_FLAGS}"
expect pass "af agrees" af_agrees "${AF}"
af_edit() { cp "${AF}" "${T}/af-edited.yaml"; edit "${T}/af-edited.yaml" "$1"; }
af_edit 's = s.replace("--period-ms 1000", "--period-ms 500", 1)'
expect fail "af control: another period" af_same "${T}/af-edited.yaml"
# shellcheck disable=SC2016  # the edit's text, not an expansion
af_edit 's = s.replace("${D442F_AF_GEOFENCE:+--geofence-pcf", "--geofence-pcf", 1).replace("hold-s 10}", "hold-s 10", 1)'
expect fail "af control: the flags without their guard" af_run "${T}/af-edited.yaml" "" ""
af_edit 's = s.replace("37.5665,126.978 ", "37.5665,126.979 ", 1)'
expect fail "af control: another origin" af_agrees "${T}/af-edited.yaml"
af_edit 's = s.replace("app-id d442f-no-fly ", "app-id d442f ", 1)'
expect fail "af control: another afAppId" af_agrees "${T}/af-edited.yaml"
af_edit 's = s.replace("hold-s 10}", "hold-s 61}", 1)'
expect fail "af control: a hold out of bounds" af_agrees "${T}/af-edited.yaml"

# --- 3. the configs -------------------------------------------------------------------------------
python3 - "${T}/r-restrict.yaml" >"${T}/pcf.yaml" <<'PY'
import sys, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if d and d["kind"] == "ConfigMap" and d["metadata"]["name"] == "nextgcore-configs":
        print(d["data"]["pcf.yaml"])
PY
# shellcheck disable=SC2329  # called through expect
is() { local got; got="$("${@:2}" 2>&1)"; [[ "${got}" == "$1" ]] || { echo "got '${got}', want '$1'"; return 1; }; echo "${got}"; }
expect pass "cap" is "[1000000, 1000000]" d442f_cap "${T}/pcf.yaml"
expect fail "cap control: no geofence_policy" d442f_cap "${C8}/senf.yaml"
expect pass "hold" is 10 d442f_hold_s "${AF}"
# shellcheck disable=SC2329  # called through expect
no_demo() {
  d442f_no_demo "${T}/pcf.yaml" >"${T}/pcf-no-demo.yaml" || return 1
  python3 -c '
import sys, yaml
a, b = (yaml.safe_load(open(p)) for p in sys.argv[1:])
assert "demo" in a and "demo" not in b
a.pop("demo"); assert a == b, "more than the demo block changed"
print("pcf.yaml without its demo block, the rest unchanged")' "${T}/pcf.yaml" "${T}/pcf-no-demo.yaml"
}
expect pass "policy-off" no_demo
expect fail "policy-off control: nothing to take out" d442f_no_demo "${T}/pcf-no-demo.yaml"
expect pass "geofence flag: restrict" is on d442f_geofence restrict ""
expect pass "geofence flag: track-lost" is on d442f_geofence restrict track-lost
expect pass "geofence flag: policy-off" is "" d442f_geofence restrict policy-off
expect pass "geofence flag: off" is "" d442f_geofence off ""

# --- 4. timing --------------------------------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
timing() {   # <scenario.sh>
  python3 - "$1" "${C8}/scenario.sh" "${C8}/af.yaml" "${C8}/sim-configs.yaml" "${HERE}/patches/af-d442f.yaml" "${HERE}/analyze.py" <<'PY'
import re, sys, yaml
ours, c8, af, sim, patch, an = (open(p).read() for p in sys.argv[1:])
def const(name, s=ours):
    m = re.search(rf"(?m)^{name}=([\d_]+)", s) or re.search(rf"(?m)^{name}=([\d_]+)", c8)
    return int(m.group(1))
hover, end = const("ROUTE_START_SECS"), const("CAPTURE_END_S")
# the drone is inside from 10 s to 30 s after its motion starts (D442A's flight)
enter, leave = hover + 10, hover + 30
hold = int(re.search(r"--geofence-hold-s (\d+)}", patch).group(1))
session, traffic = const("SESSION_WAIT_S"), const("TRAFFIC_S")
assert enter - session >= 5 + 2, f"the traffic may start {enter - session} s before the drone enters: 5 s are scored"
assert session + traffic >= leave + 2 + 5 and session + traffic >= end, "the traffic ends before the capture"
assert const("CAP_WAIT_S") >= 10 + 5 and const("CAP_WAIT_S") <= 60, "the wait for the cap does not fit the entry"
assert hold + 5 < leave - enter, f"the AF's hold of {hold} s does not end inside the stay"
back = const("PCF_RESTART_WAIT_S")
assert back + 2 < leave - enter, f"pcfd may be back only {back} s after the cap: the drone has left"
assert int(re.search(r"(?m)^PCF_BACK_MAX_MS = ([\d_]+)", an).group(1)) == 1000 * (back + 2), "analyze.py's PCF_BACK_MAX_MS"
window = int(re.search(r"--window-s (\d+)", af).group(1))
assert const("RESTART_BUDGET_S", c8) + end + const("WINDOW_MARGIN_S", c8) <= window, "the AF's window ends in the flight"
print(f"timing: traffic from at most {session} s to {session + traffic} s, inside {enter}-{leave} s, hold {hold} s, pcfd back in {back} s")
PY
}
expect pass "timing" timing "${HERE}/scenario.sh"
for x in "SESSION_WAIT_S=26" "TRAFFIC_S=60" "PCF_RESTART_WAIT_S=20" "CAP_WAIT_S=12"; do
  sed "s/^${x%=*}=.*/${x}/" "${HERE}/scenario.sh" >"${T}/timing.sh"
  expect fail "timing control: ${x}" timing "${T}/timing.sh"
done

# --- 5. analyze.py -----------------------------------------------------------------------------------
if out="$(python3 "${HERE}/fixtures.py" --self-test 2>&1)"; then ok "${out##*$'\n'}"
else nok "fixtures self-test:"; echo "${out}" | grep -v '^ok'; fi
nchecks=0 missed=0
# shellcheck disable=SC2013  # the names are words
for chk in $(sed -n 's/^def \([a-z0-9_]*\)(r):$/\1/p' "${HERE}/analyze.py"); do
  nchecks=$((nchecks + 1))
  rm -rf "${T}/sweep" && mkdir -p "${T}/sweep/d442f" && cp -r "${C8}" "${T}/sweep/demo-d442a-senf-tracking"
  cp -r "${HERE}/analyze.py" "${HERE}/fixtures.py" "${HERE}/reverts" "${T}/sweep/d442f/"
  edit "${T}/sweep/d442f/analyze.py" "s = s.replace('def ${chk}(r):\n', 'def ${chk}(r):\n    return True, \"swept\"\n', 1)"
  if python3 "${T}/sweep/d442f/fixtures.py" --self-test >/dev/null 2>&1; then
    nok "sweep: ${chk} always-pass and the self-test still passes"; missed=1
  fi
done
if [[ ${nchecks} != 8 ]]; then nok "sweep found ${nchecks} checks in analyze.py (want 8)"
elif [[ ${missed} == 0 ]]; then ok "sweep: each of the ${nchecks} D442F checks has a control that catches it always-pass"; fi

# --- 6. the scorer ------------------------------------------------------------------------------------
expect pass "scorer" d442f_scorer_ok "${D442F_SCORE}"
expect fail "scorer control: D442A's" d442f_scorer_ok "${SIM}/scripts/demo/d442a_score.py"
expect fail "scorer control: none" d442f_scorer_ok "${T}/none.py"
sed 's/"off-all"/"other"/' "${D442F_SCORE}" >"${T}/no-off-all.py" 2>/dev/null
expect fail "scorer control: without off-all" d442f_scorer_ok "${T}/no-off-all.py"
expect pass "scorer self-test" python3 -I "${SIM}/scripts/demo/test_d442f_score.py"
# shellcheck disable=SC2329  # called through expect
run_files() {   # <list> <scenario.sh>: the scorer's files, each written by a step
  python3 - "$1" "$2" "${C8}/scenario.sh" "${SIM}/scripts/demo" <<'PY'
import re, sys
listed, ours, c8, demo = sys.argv[1].split(), open(sys.argv[2]).read(), open(sys.argv[3]).read(), sys.argv[4]
own = set(re.findall(r'"([a-z0-9-]+\.(?:log|jsonl))"', open(f"{demo}/d442f_score.py").read()))
missing = sorted(own - set(listed))
assert own and not missing, f"the scorer reads {missing}, not in D442F_RUN_FILES"
body = ours[ours.index("\nCAPTURED=false"):] + c8[c8.index("\nd442a_collect() {"):c8.index("\nd442a_collect() {") + 3000]
lost = [f for f in listed if f"${{S}}/{f}" not in body and f != "config"]
assert not lost, f"no step writes {lost}"
print(f"run files: the scorer's {len(own)} own, all {len(listed)} listed ones written")
PY
}
expect pass "run files" run_files "${D442F_RUN_FILES}" "${HERE}/scenario.sh"
expect fail "run files control: no smf.log listed" run_files "${D442F_RUN_FILES/smf.log /}" "${HERE}/scenario.sh"
sed 's/{S}\/smf\.log/{S}\/smfd.txt/' "${HERE}/scenario.sh" >"${T}/no-smf.sh"
expect fail "run files control: no smf.log written" run_files "${D442F_RUN_FILES}" "${T}/no-smf.sh"
while IFS='|' read -r mode variant want; do
  expect pass "arm ${mode}+${variant}" is "${want}" d442f_score_args "${mode}" "${variant}"
done <<'ARMS'
restrict||--arm restrict
observe||--arm observe
off||--arm off-all
restrict|track-lost|--arm track-lost
restrict|pcf-restart|--arm pcf-restart
restrict|policy-off|--arm off
restrict|invalid|--arm invalid
restrict|revert-cap|--arm restrict --expect-fail cap
restrict|revert-restore|--arm restrict --expect-fail restore
ARMS
for x in "observe track-lost" "off policy-off" "restrict bogus" "restrict revert-other" "honest "; do
  expect fail "arm control: ${x}" d442f_score_args "${x%% *}" "${x#* }"
done
# shellcheck disable=SC2329  # called through expect
scored() {   # <mode> <variant> <fixture case> [<python over d>]: rc of d442f_score on that run
  local d="${T}/run-$1-$2-$3" from
  rm -rf "${d}"
  python3 -I "${HERE}/score_fixtures.py" "${SIM}" "$3" "${d}" >"${T}/fx.out" 2>&1 || { echo "no fixture: $(tail -1 "${T}/fx.out")"; return 9; }
  from="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["from"])' "${T}/fx.out")"
  d442f_traffic "${d}/iperf-dn.log" "${from}" >"${d}/traffic.jsonl"
  d442f_drops "${d}/upf-drops.txt" >"${d}/upf-drops.jsonl"
  python3 -c '
import json, sys
d, w = sys.argv[1], json.load(open(sys.argv[2]))
n = [sum(1 for _ in open(f"{d}/{f}.jsonl")) for f in ("traffic", "upf-drops")]
assert n == [w["traffic"], w["drops"]], f"parsed {n} rows of {w}"' "${d}" "${T}/fx.out" || return 9
  d442f_score "$1" "$2" "${d}" >"${d}/score.txt" 2>&1
  local rc=$?
  tail -3 "${d}/score.txt"
  return "${rc}"
}
# shellcheck disable=SC2329  # called through expect
scored_fails() { scored "$@"; [[ $? == 1 ]]; }
for x in "restrict  restrict" "observe  observe" "off  off-all" "restrict track-lost track-lost" "restrict pcf-restart pcf-restart" \
         "restrict policy-off off" "restrict invalid invalid" "restrict revert-cap revert-cap" "restrict revert-restore revert-restore"; do
  IFS=' ' read -r mode variant kind <<<"${x/  / - }"
  [[ "${variant}" == - ]] && variant=""
  expect pass "score ${mode}+${variant:-none}" scored "${mode}" "${variant}" "${kind}"
done
expect pass "score control: observe's run as restrict" scored_fails restrict "" observe
expect pass "score control: policy-off's run as off" scored_fails off "" off
expect pass "score control: the story as revert-cap" scored_fails restrict revert-cap restrict
expect pass "traffic: an earlier run's seconds left out" is "" d442f_traffic "${T}/run-restrict--restrict/iperf-dn.log" 9999999999999

# --- 7. the revert arms ---------------------------------------------------------------------------------
for v in revert-cap revert-restore; do
  p="$(d442f_revert "${v}")"; p="${p%% *}"
  expect pass "${v}: the patch applies" git -C "${ROOT}" apply --check "${HERE}/reverts/${p}.patch"
  expect pass "${v}: the chain up to the rule" d442f_chain_ok "${v}" "${T}/run-restrict-${v}-${v}/score.txt"
  expect pass "${v}: image" d442f_image_ok "${v}" "reg/ns/pcf:d442f-1-revert-${p}@sha256:01"
  expect fail "${v} control: the plain image" d442f_image_ok "${v}" "reg/ns/pcf:demo-d442f-1"
  expect fail "${v} control: a repository name, no tag" d442f_image_ok "${v}" "reg/ns/revert-${p}"
  expect fail "the story control: ${v}'s image" d442f_image_ok "" "reg/ns/pcf:d442f-1-revert-${p}"
done
expect pass "reverts: every patch has an arm" is "$(printf '%s\n' 798-no-cap-on-create.patch 798-no-restore-on-delete.patch)" ls "${HERE}/reverts"
expect pass "the story's image" d442f_image_ok "" "reg/ns/pcf:demo-d442f-1"
expect fail "image control: another patch's" d442f_image_ok revert-cap "reg/ns/pcf:x-revert-798-no-restore-on-delete"
expect fail "image control: none read" d442f_image_ok "" ""
# A stack whose AF never made an app session fails the scorer's cap check too.
expect pass "a dead stack fails the cap check" scored restrict revert-cap dead
expect fail "revert-cap control: a dead stack" d442f_chain_ok revert-cap "${T}/run-restrict-revert-cap-dead/score.txt"
expect fail "revert-restore control: no cap either" d442f_chain_ok revert-restore "${T}/run-restrict-revert-cap-revert-cap/score.txt"
expect fail "chain control: no revert arm" d442f_chain_ok track-lost "${T}/run-restrict-revert-cap-revert-cap/score.txt"

# --- 8. the steps on a stub kubectl ------------------------------------------------------------------------
mkdir -p "${T}/bin"
cat >"${T}/bin/kubectl" <<'SH'
#!/usr/bin/env bash
echo "$(date +%s) $*" >>"${STUB}/calls"
case "$*" in
  *" logs pcf-1 -c pcf --timestamps"*)
    [[ "${CASE}" == no-cap ]] || echo '2026-12-23T01:00:00Z INFO [demo:d442f-geofence-policy] geofence: confirmed by the SMF sm_policy_id=3 cap=in-force ambr=1000000/1000000 bps' ;;
  *" --dump") echo node-1 ;;
  *"isac-config disable"*) [[ "${CASE}" != refused || "$*" != *gnb-east-1* ]] || { echo "Error: no"; exit 1; } ;;
  *"kill -TERM 1") [[ "${CASE}" == no-restart ]] || echo 1 >"${STUB}/restarts"; exit 137 ;;
  *"range .status.containerStatuses"*) echo -n "$(cat "${STUB}/restarts") $([[ "${CASE}" == not-ready ]] && echo false || echo true)" ;;
  *"get pod pcf-1 "*restartCount*) cat "${STUB}/restarts" ;;
  *"ip -o -4 addr show dev uesimtun0") [[ "${CASE}" == no-session ]] || echo '3: uesimtun0    inet 10.45.0.3/32 scope global uesimtun0' ;;
esac
SH
chmod +x "${T}/bin/kubectl"
# shellcheck disable=SC2329,SC2034,SC2030  # called through expect; read by scenario.sh's steps; PATH is the subshell's
step() {   # <case> <function> <variables to print>
  local case="$1" fn="$2" vars="$3"
  rm -rf "${T}/stub"; mkdir -p "${T}/stub"; echo 0 >"${T}/stub/restarts"
  ( export PATH="${T}/bin:${PATH}" STUB="${T}/stub" CASE="${case}"
    K=(kubectl -n ns) S="${T}/stub" NR_CLI=nr-cli PCF_POD=pcf-1 GNB_WEST=gnb-1 GNB_EAST=gnb-east-1 UE_POD=ue-1
    CAP_WAIT_S=2 PCF_RESTART_WAIT_S=2
    capture() { :; }; relay_watch() { :; }
    "${fn}" || exit 1
    for v in ${vars}; do [[ -n "${!v}" ]] || { echo "${v} not set"; exit 1; }; done )
}
# shellcheck disable=SC2329  # called through expect
step_names() {   # <text> <step's arguments>: the step fails, naming the text
  local text="$1" out; shift
  out="$(step "$@" 2>&1)" && { echo "it passed: ${out}"; return 1; }
  grep -qF -- "${text}" <<<"${out}" || { echo "failed, but not on '${text}': ${out}"; return 1; }
  echo "${out##*$'\n'}"
}
expect pass "track-lost" step fine d442f_stop_sensing SENSING_OFF_MS
expect pass "track-lost: both gNBs asked, after the cap" python3 -c '
import sys
c = [l.split(" ", 1)[1].strip() for l in open(sys.argv[1])]
off = [i for i, l in enumerate(c) if l.endswith("node-1 --exec isac-config disable")]
assert len(off) == 2 and {c[i].split()[3] for i in off} == {"gnb-1", "gnb-east-1"}, c
assert min(off) > max(i for i, l in enumerate(c) if " logs pcf-1 " in l), c
print("one isac-config disable a gNB, after the cap")' "${T}/stub/calls"
expect pass "track-lost control: no cap" step_names "no cap confirmed by the SMF" no-cap d442f_stop_sensing ""
# shellcheck disable=SC2016  # expanded by the inner bash
expect pass "track-lost control: no cap, nothing stopped" bash -c '! grep -q "isac-config" "$1"' _ "${T}/stub/calls"
expect pass "track-lost control: gnb-east refuses" step_names "gnb-east did not take" refused d442f_stop_sensing ""
expect pass "pcf-restart" step fine d442f_restart_pcf "PCF_RESTART_MS PCF_BACK_MS"
expect pass "pcf-restart: one SIGTERM" is 1 grep -c 'kill -TERM 1' "${T}/stub/calls"
expect pass "pcf-restart control: no cap" step_names "no cap confirmed by the SMF" no-cap d442f_restart_pcf ""
# shellcheck disable=SC2016  # expanded by the inner bash
expect pass "pcf-restart control: no cap, no SIGTERM" bash -c '! grep -q "kill" "$1"' _ "${T}/stub/calls"
expect pass "pcf-restart control: it did not restart" step_names "was not back and Ready" no-restart d442f_restart_pcf ""
expect pass "pcf-restart control: never Ready" step_names "was not back and Ready" not-ready d442f_restart_pcf ""
expect pass "the UE's address" step fine ue_address UE_IP
expect fail "the UE's address control: no session" step no-session ue_address UE_IP
# the drop loop, in sh, on a stub curl: one failed scrape gives no row
cat >"${T}/bin/curl" <<'SH'
#!/bin/sh
n=$(( $(cat "$STUB/n" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$STUB/n"
case "$*" in *"http://10.0.0.9:9090/metrics") ;; *) exit 7 ;; esac
[ "$n" != 2 ] || exit 28
echo '# TYPE upf_dataplane_dropped_packets_by_reason_total counter'
echo 'upf_dataplane_dropped_packets_by_reason_total{reason="mbr"} 9'
echo "upf_dataplane_dropped_packets_by_reason_total{reason=\"qer_gate\"} $((n * 5))"
SH
printf '#!/bin/sh\necho 1797600000123\n' >"${T}/bin/date"
printf '#!/bin/sh\n' >"${T}/bin/sleep"
chmod +x "${T}/bin/curl" "${T}/bin/date" "${T}/bin/sleep"
rm -f "${T}/stub/n"
# shellcheck disable=SC2031  # the outer PATH is meant
PATH="${T}/bin:${PATH}" STUB="${T}/stub" POD_IP=10.0.0.9 sh -c "${D442F_DROPS_LOOP}" drops 3 >"${T}/drops.txt" 2>&1
expect pass "the drop loop" is "$(printf '{"t_ms": 1797600000123, "qer_gate": %s}\n' 5 15)" d442f_drops "${T}/drops.txt"
expect pass "the drop counter is upfd's" grep -rqF 'dropped_packets_by_reason_total' "${ROOT}/src/bins/nextgcore-upfd/src"

# the order of the run's body
# shellcheck disable=SC2329  # called through expect
wiring() {   # <scenario.sh>
  python3 - "$1" <<'PY'
import sys
s = open(sys.argv[1]).read()
body = s[s.index('SCORE_ARGS="$(d442f_score_args'):]
order = ['d442f_scorer_ok "${D442F_SCORE}")" || { say "FAIL: ${why}"; exit 1; }',
         'd442f_image_ok "${VARIANT}" "${PCF_IMAGE}")" || { say "FAIL: ${why}"; exit 1; }',
         '\n  d442a_refuse pcf\n', '\n  d442a_restore pcf refuse-pcf\n',
         'pcf.yaml policy-off d442f_no_demo ||', '\nd442a_sen2_up\n', 'patch configmap d442f-af-env', '\nd442a_af_up\n',
         '\nd442a_restart_ue\n', '\nrelay_start 1\n', '\nd442f_traffic_up\n', 'track-lost) d442f_stop_sensing ;;',
         'pcf-restart) d442f_restart_pcf ;;', 'END_AT=$((', '\nd442a_collect\n', '>"${S}/run.json"', '\ncapture\n',
         '>"${S}/traffic.jsonl"', '>"${S}/upf-drops.jsonl"', '== policy-off ]] && d442a_restore pcf policy-off',
         'd442f_score "${DEMO_MODE}" "${VARIANT}" "${S}"', 'analyze.py" "${S}" "${DEMO_MODE}" "${VARIANT:-none}"',
         '[[ "${score_rc}" == 0 ]] || exit "${score_rc}"',
         'd442f_chain_ok "${VARIANT}" "${S}/score.txt" | tee "${S}/expect.txt"\n  [[ "${PIPESTATUS[0]}" == 0 ]] || exit 1',
         '\nexit "${analyze_rc}"']
at = -1
for o in order:
    i = body.find(o, at + 1)
    assert i > at, f"missing or out of order: {o.strip()}"
    at = i
print(f"wiring: {len(order)} steps in order")
PY
}
expect pass "wiring" wiring "${HERE}/scenario.sh"
wiring_control() {   # <label> <python edit>
  cp "${HERE}/scenario.sh" "${T}/wiring.sh"; edit "${T}/wiring.sh" "$2"
  expect fail "wiring control: $1" wiring "${T}/wiring.sh"
}
# shellcheck disable=SC2016  # the edit's text, not an expansion
wiring_control "a wrong image only reported" 's = s.replace("PCF_IMAGE}\")\" || { say \"FAIL: ${why}\"; exit 1; }", "PCF_IMAGE}\")\" || say \"${why}\"", 1)'
# shellcheck disable=SC2016  # the edit's text, not an expansion
wiring_control "the chain's verdict unread" 's = s.replace("  [[ \"${PIPESTATUS[0]}\" == 0 ]] || exit 1\nfi", "fi", 1)'
wiring_control "pcfd restored before its log is read" 's = s.replace("\ncapture\n", "\nd442a_restore pcf policy-off\n", 1) + "\ncapture\n"'
# shellcheck disable=SC2016  # the edit's text, not an expansion
wiring_control "the scorer's failure unread" 's = s.replace("[[ \"${score_rc}\" == 0 ]] || exit \"${score_rc}\"\nif", "if", 1)'

# --- 9. build-images.sh ------------------------------------------------------------------------------------
mkdir -p "${T}/build"
cat >"${T}/build/d442a.sh" <<'SH'
#!/bin/sh
echo "d442a ${D442_OVERLAY} ${REGISTRY}/${REPO_PREFIX}" >>"${CALLS}"
SH
cat >"${T}/build/iperf.sh" <<'SH'
#!/bin/sh
echo "iperf $*" >>"${CALLS}"
[ -z "${IPERF_FAILS}" ] || { echo "iperf layer failed" >&2; exit 1; }
SH
cat >"${T}/bin/docker" <<'SH'
#!/bin/sh
case "$1" in
  push) echo "push $2" >>"${CALLS}" ;;
  *) [ -n "${TAG_THERE}" ] || { echo "manifest unknown" >&2; exit 1; } ;;
esac
SH
chmod +x "${T}/build/"*.sh "${T}/bin/docker"
# shellcheck disable=SC2329,SC2031  # called through expect; the outer PATH is meant
build() {   # <env>...: build-images.sh on the stubs; what it called on stdout
  rm -f "${T}/build/calls"; touch "${T}/build/calls"
  env "$@" PATH="${T}/bin:${PATH}" CALLS="${T}/build/calls" REGISTRY=localhost:5002 REPO_PREFIX=nextg \
    D442A_BUILD="${T}/build/d442a.sh" UE_IPERF_BUILD="${T}/build/iperf.sh" bash "${HERE}/build-images.sh" >"${T}/build/out" 2>&1
  local rc=$?
  [[ ${rc} == 0 ]] || tail -1 "${T}/build/out"
  return "${rc}"
}
# shellcheck disable=SC2329  # called through expect
build_calls() {
  local tag ue
  build A=1 || return 1
  tag="demo-${KEY}-$(git -C "${ROOT}" rev-parse --short=8 HEAD)-$(git -C "${ROOT}/../nextgsim" rev-parse --short=8 HEAD)"
  ue="localhost:5002/nextg/ue:${tag}"
  is "$(printf '%s\n' "d442a demo-${KEY} localhost:5002/nextg" "iperf ${ue} ${ue}-iperf" "push ${ue}-iperf")" cat "${T}/build/calls" || return 1
  grep -q "^CORE_IMAGE_TAG=${tag} SIM_IMAGE_TAG=${tag} UE_IMAGE_TAG=${tag}-iperf SIM_SHA=" "${T}/build/out"
}
expect pass "build: D442A's images, then the UE's iperf3 layer" build_calls
# shellcheck disable=SC2329  # called through expect
build_refused() { local out; out="$(build "$2")" && return 1; echo "${out}"; [[ "${out}" == *"$1" ]]; }
expect pass "build control: the -iperf tag exists" build_refused "already exists; not overwriting" TAG_THERE=1
expect pass "build control: nothing built over an existing tag" is "" cat "${T}/build/calls"
expect pass "build control: the layer fails" build_refused "iperf layer failed" IPERF_FAILS=1
expect fail "build control: a failed layer is not pushed" grep -q push "${T}/build/calls"
expect pass "build: D442A's builder takes this overlay" grep -qF 'demo-d442f-geofence-policy) GNB_FEATURE=demo-d442a-senf-tracking ;;' "${C8}/build-images.sh"
expect pass "build: nextgsim's iperf3 layer" test -x "${SIM}/docker/demo/build-ue-iperf.sh"

# --- 10. the UE's restart ------------------------------------------------------------------------------------
# shellcheck source=/dev/null
. "${C8}/ue-restart-cases.sh"
ue_restart_cases "${HERE}/scenario.sh" "${C8}/scenario.sh"

exit "${bad}"
