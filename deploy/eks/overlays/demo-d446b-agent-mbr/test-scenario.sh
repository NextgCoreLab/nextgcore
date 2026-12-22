#!/usr/bin/env bash
# Self-test of demo d446b-agent-mbr's k8s run (nextgsim#484, C484-k8s), run by
# CI with nextgsim checked out beside nextgcore (CI does, for the renders). No
# cluster. Needs kubectl (kustomize), python3 with PyYAML, jq and shellcheck.
#
#   1. Render: each mode through the demo profile's post-render and the UPF
#      data-plane swap, as deploy-eks.sh renders it: the upf pod's shape, the
#      one-clock label and smf's affinity, iperf-dn's command equal to compose's
#      (nextgsim scripts/demo/d446b.compose.yml), no Service or port on 5201, the
#      log levels, and the toggles' mode (none for off).
#   2. Parity: gnb.yaml is nextgsim's k8s gNB config plus exactly the D446B keys
#      of nextgsim's config/demo-agent-mbr/gnb.yaml (only pcf_uri and notif_uri
#      differ, and are k8s forms); smf.yaml is the base plus smf.policy
#      (deploy/check_overlay_config_copies.py); the iperf3 and ping arguments
#      are d446b-check.sh's; build-images.sh's helper exists in nextgsim.
#   3. Layout: every file the verdict reads (its `$dir/...` names) is written by
#      scenario.sh, but gnb-west.log (one gNB here) and the verdict's own
#      outputs. Controls: a verdict reading one more file, and a scenario that
#      no longer writes ue.log, must fail it.
#   4. The arms: nextgsim's fixtures (d446b-fixtures.sh, kubectl form, gnb) and
#      fixtures.py build each arm from this render; the verdict and analyze.py
#      must pass it. Controls per arm must fail the verdict on the named item.
#   5. analyze.py's sweep: per check, a mutation it must FAIL, and with that
#      check made always-pass the same mutation must pass (no other check
#      catches it, so each check is what tests its case). The image check's tag
#      forms: build-images.sh's <sha12> and OpenShift's alias <core8>-<sim8>
#      pass; another demo's alias, a short, a -dirty and an upper-case tag fail.
#   6. scenario.sh's helpers: the arm table, bit rates, the deployed config
#      read, and the invalid arm's mode rewrite (refused without a demo block).
#   7. shellcheck of the scripts; analyze.py and fixtures.py compile.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../../../.." && pwd)"
SIM="${NEXTGSIM_DIR:-${ROOT}/../nextgsim}"
T="$(mktemp -d -t d446b-scenario-test-XXXXXX)"
trap 'rm -rf -- "${T}"' EXIT
bad=0
# analyze.py is imported below: no __pycache__ in the tree.
export PYTHONDONTWRITEBYTECODE=1
# Every canned run is laid out as scenario.sh's: one gNB named gnb, kubectl logs.
export D446B_DEMO_GNB=gnb D446B_FIXTURE_FORM=kubectl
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

if [[ ! -f "${SIM}/scripts/demo/d446b-fixtures.sh" ]]; then
  nok "no nextgsim scripts/demo/d446b-fixtures.sh at ${SIM} (set NEXTGSIM_DIR; nextgsim needs #484 S484-3b, main e530ba55 or later): nothing checked"
  exit 1
fi

# --- 1. render ---------------------------------------------------------------------
# render <mode> <out>: as deploy-eks.sh renders PROFILE=demo DEMO_OVERLAY=this.
render() {
  ( DEMO_OVERLAY=demo-d446b-agent-mbr DEMO_KEY=d446b-agent-mbr DEMO_MODE="$1"
    # shellcheck source=../../profiles/demo/profile.env
    source "${ROOT}/deploy/eks/profiles/demo/profile.env" || exit 1
    NAMESPACE="${PROFILE_NAMESPACE}"
    kubectl kustomize "${PROFILE_RENDER_DIR}" >"$2" || exit 1
    profile_postrender "$2" >/dev/null || exit 1
    python3 "${ROOT}/deploy/eks/lib/upf_dataplane_swap.py" "${ROOT}/deploy/eks/${PROFILE_DATAPLANE_PATCH}" \
      "$2" "${PROFILE_DATAPLANE_DEPLOYMENT:-upf}" >"$2.swapped" || exit 1
    mv "$2.swapped" "$2" )
}
# shellcheck disable=SC2329  # called through expect
render_check() {   # <render> <mode> <compose file>
  python3 - "$@" <<'PY'
import sys, yaml
path, mode, compose = sys.argv[1:4]
docs = [d for d in yaml.safe_load_all(open(path)) if d]
dep = {d["metadata"]["name"]: d for d in docs if d["kind"] == "Deployment"}
cm = {d["metadata"]["name"]: d for d in docs if d["kind"] == "ConfigMap"}
upf = dep["upf"]["spec"]["template"]
cs = upf["spec"]["containers"]
assert [c["name"] for c in cs] == ["upf", "iperf-dn"], [c["name"] for c in cs]
assert upf["spec"].get("nodeSelector"), "the data-plane swap set no nodeSelector"
assert upf["metadata"]["labels"].get("nextg-demo/one-clock") == "d446b", "upf lost the one-clock label"
assert not upf["spec"].get("affinity"), "upf has an affinity term (one-way by design)"
term = dep["smf"]["spec"]["template"]["spec"]["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
assert term == [{"labelSelector": {"matchLabels": {"nextg-demo/one-clock": "d446b"}},
                 "topologyKey": "kubernetes.io/hostname"}], term
side = cs[1]
sc = side["securityContext"]
assert sc["runAsUser"] == 65534 and sc["runAsNonRoot"] and sc["capabilities"] == {"drop": ["ALL"]}, sc
assert not side.get("ports") and not side.get("volumeMounts"), side
assert side["image"] == "nextgsim-ue:latest", side["image"]
want = yaml.safe_load(open(compose))["services"]["iperf-dn"]["command"][0].replace("$$", "$")
assert side["command"][:2] == ["sh", "-c"] and side["command"][2].strip() == want.strip(), "iperf-dn's command is not compose's"
for s in (d for d in docs if d["kind"] == "Service"):
    assert s["spec"].get("type", "ClusterIP") == "ClusterIP", s["metadata"]["name"]
    for p in s["spec"].get("ports", []):
        assert 5201 not in (p.get("port"), p.get("targetPort")), s["metadata"]["name"]
env = lambda n: {e["name"]: e.get("value") for c in dep[n]["spec"]["template"]["spec"]["containers"] for e in c.get("env", [])}
assert env("gnb")["RUST_LOG"] == "info" and env("ue")["RUST_LOG"] == "info,nextgsim_ue::rrc=warn"
g = yaml.safe_load(cm["nextgsim-configs"]["data"]["gnb.yaml"])
block = (g.get("demo") or {}).get("d446b-agent-mbr")
got = block.get("mode") if block else None
assert got == (None if mode == "off" else mode), f"mode {got!r} in the {mode} render"
assert "nextg-system" not in open(path).read(), "a nextg-system name survived the post-render"
print(f"{mode}: upf [upf, iperf-dn] on the data plane, smf follows its label, iperf-dn as compose's, mode {got}")
PY
}
COMPOSE="${SIM}/scripts/demo/d446b.compose.yml"
for m in arbitrated no-agents off; do
  if render "${m}" "${T}/render-${m}.yaml" >"${T}/render-${m}.log" 2>&1; then
    expect pass "render ${m}" render_check "${T}/render-${m}.yaml" "${m}" "${COMPOSE}"
  else
    nok "render ${m}: $(tail -3 "${T}/render-${m}.log")"
  fi
done
# Control: a sidecar command one character off compose's must fail.
cp "${COMPOSE}" "${T}/compose-off.yml"
edit "${T}/compose-off.yml" 's = s.replace("-p 5201 --forceflush", "-p 5202 --forceflush")'
expect fail "render control: iperf-dn differs from compose's" render_check "${T}/render-arbitrated.yaml" arbitrated "${T}/compose-off.yml"
expect fail "render control: the no-agents render read as arbitrated" render_check "${T}/render-no-agents.yaml" arbitrated "${COMPOSE}"

# --- 2. parity ---------------------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
parity() {   # <sim-configs.yaml> <nextgsim k8s/configmap.yaml> <nextgsim config/demo-agent-mbr/gnb.yaml>
  python3 - "$@" <<'PY'
import sys, yaml
from urllib.parse import urlsplit
ours = yaml.safe_load([d for d in yaml.safe_load_all(open(sys.argv[1])) if d][0]["data"]["gnb.yaml"])
base = yaml.safe_load(yaml.safe_load(open(sys.argv[2]))["data"]["gnb.yaml"])
compose = yaml.safe_load(open(sys.argv[3]))
KEYS = ("agent_enabled", "agents", "policy_authorization")
rest = {k: v for k, v in ours.items() if k not in KEYS}
assert rest == base, f"not the base gnb.yaml: {sorted(k for k in set(rest) | set(base) if rest.get(k) != base.get(k))}"
assert "demo" not in ours, "the demo block comes from toggles.yaml"
assert ours["agent_enabled"] == compose["agent_enabled"] is True
strip = lambda a: {k: v for k, v in a.items() if k != "cell"}
assert [strip(a) for a in ours["agents"]] == [strip(a) for a in compose["agents"]], "agents differ from compose's"
assert {a["cell"] for a in ours["agents"]} == {ours["nci"]}, "the agents are not on the gNB's cell"
pa, cpa = ours["policy_authorization"], compose["policy_authorization"]
assert set(pa) == set(cpa), sorted(set(pa) ^ set(cpa))
for k in ("ue_ipv4", "flow_description"):
    assert pa[k] == cpa[k], k
u = urlsplit(pa["pcf_uri"])
assert (u.scheme, u.hostname, u.port) == ("http", "pcf.nextg-system.svc.cluster.local", 7777), pa["pcf_uri"]
assert pa["notif_uri"] == "http://127.0.0.1:9/af-notify", pa["notif_uri"]
print(f"base gNB + {', '.join(KEYS)}; agents and flow as compose's; pcf_uri {pa['pcf_uri']}")
PY
}
expect pass "parity: gnb.yaml" parity "${HERE}/sim-configs.yaml" "${SIM}/k8s/configmap.yaml" "${SIM}/config/demo-agent-mbr/gnb.yaml"
cp "${HERE}/sim-configs.yaml" "${T}/sim-configs-off.yaml"
edit "${T}/sim-configs-off.yaml" 's = s.replace("mar_bw_dl: \"1 Mbps\"", "mar_bw_dl: \"2 Mbps\"")'
expect fail "parity control: fair-1 at 2 Mbps" parity "${T}/sim-configs-off.yaml" "${SIM}/k8s/configmap.yaml" "${SIM}/config/demo-agent-mbr/gnb.yaml"
cp "${HERE}/sim-configs.yaml" "${T}/sim-configs-off2.yaml"
edit "${T}/sim-configs-off2.yaml" 's = s.replace("    tac: 1\n", "    tac: 2\n")'
expect fail "parity control: a base key changed" parity "${T}/sim-configs-off2.yaml" "${SIM}/k8s/configmap.yaml" "${SIM}/config/demo-agent-mbr/gnb.yaml"
expect pass "parity: smf.yaml (check_overlay_config_copies.py)" python3 "${ROOT}/deploy/check_overlay_config_copies.py"

# args <file> <command word>: the arguments of the first `<word> ...` command in
# a shell script, continuation lines joined, every expansion read as $.
# shellcheck disable=SC2329  # called through expect
args() {
  python3 - "$1" "$2" <<'PY'
import re, shlex, sys
s = open(sys.argv[1]).read().replace("\\\n", " ")
m = re.search(r"(?m)\b" + re.escape(sys.argv[2]) + r" (.*)$", s)
if not m:
    sys.exit(f"no {sys.argv[2]} command in {sys.argv[1]}")
words = shlex.split(m.group(1).split(">")[0])
# The UE's TUN: compose's one UE has uesimtun0; scenario.sh finds it, as the e2e does.
print(" ".join("$" if "$" in w or re.fullmatch(r"uesimtun[0-9]+", w) else w for w in words))
PY
}
# shellcheck disable=SC2329  # called through expect
same_args() {   # <word>
  local a b
  a="$(args "${HERE}/scenario.sh" "$1")" && b="$(args "${SIM}/scripts/demo/d446b-check.sh" "$1")" || return 1
  [[ "${a}" == "${b}" ]] || { echo "scenario.sh: $1 ${a}; d446b-check.sh: $1 ${b}"; return 1; }
  echo "$1 ${a}"
}
expect pass "parity: the iperf3 client" same_args "timeout 60 iperf3"
expect pass "parity: the uplink burst" same_args "ping -I"
cp "${HERE}/scenario.sh" "${T}/scenario-off.sh"
edit "${T}/scenario-off.sh" 's = s.replace("-l 1200 -t 20 -J", "-l 1200 -t 10 -J")'
# shellcheck disable=SC2329  # called through expect
iperf_control() { [[ "$(args "${T}/scenario-off.sh" "timeout 60 iperf3")" == "$(args "${SIM}/scripts/demo/d446b-check.sh" "timeout 60 iperf3")" ]]; }
expect fail "parity control: a 10 s iperf3 run" iperf_control
# shellcheck disable=SC2329  # called through expect
helper_check() {
  [[ -x "${SIM}/docker/demo/build-ue-iperf.sh" ]] || { echo "no ${SIM}/docker/demo/build-ue-iperf.sh"; return 1; }
  grep -qF '[ "$#" -eq 2 ]' "${SIM}/docker/demo/build-ue-iperf.sh" || { echo "build-ue-iperf.sh no longer takes <base> <out>"; return 1; }
  # shellcheck disable=SC2016  # build-images.sh's text, not an expansion
  grep -qF '"${HELPER}" "${UE_BASE}" "${UE}"' "${HERE}/build-images.sh" || { echo "build-images.sh does not call it with <base> <out>"; return 1; }
  echo "build-images.sh calls build-ue-iperf.sh <base> <out>"
}
expect pass "parity: the UE image helper" helper_check

# --- 3. layout ----------------------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
layout() {   # <verdict> <scenario>
  python3 - "$@" <<'PY'
import re, sys
verdict, scenario = (open(p).read() for p in sys.argv[1:3])
norm = lambda n: n.replace("$sfx", "<sfx>").replace("$1", "<sfx>").replace("$gnb", "gnb")
reads = {norm(n) for n in re.findall(r'\$dir/([^" )]+)', verdict)}
OWN = {"verdict.txt", "chain.txt"}     # the verdict writes them
NOT_HERE = {"gnb-west.log"}            # one gNB: a missing file counts as no line
writes = {norm(n) for n in re.findall(r'"\$\{S\}/([^"]+)"', scenario)}
missing = sorted(reads - OWN - NOT_HERE - writes)
if missing:
    sys.exit("the verdict reads, scenario.sh does not write: " + ", ".join(missing))
print(f"{len(reads - OWN - NOT_HERE)} files the verdict reads, all written by scenario.sh")
PY
}
VERDICT="${SIM}/scripts/demo/d446b-verdict.sh"
expect pass "layout" layout "${VERDICT}" "${HERE}/scenario.sh"
cp "${VERDICT}" "${T}/verdict-more.sh"
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/verdict-more.sh" 's = s.replace("\"$dir/ue.log\"", "\"$dir/ue.log\" \"$dir/amf.log\"", 1)'
expect fail "layout control: the verdict reads amf.log" layout "${T}/verdict-more.sh" "${HERE}/scenario.sh"
cp "${HERE}/scenario.sh" "${T}/scenario-noue.sh"
# shellcheck disable=SC2016  # the edit's text, not an expansion
edit "${T}/scenario-noue.sh" 's = s.replace("\"${S}/ue.log\"", "\"${S}/ue.txt\"")'
expect fail "layout control: scenario.sh drops ue.log" layout "${VERDICT}" "${T}/scenario-noue.sh"

# --- 4. the arms -------------------------------------------------------------------------
# The invalid arm's config: the no-agents render's, through scenario.sh's rewrite.
python3 - "${T}/render-no-agents.yaml" >"${T}/cm-no-agents.json" <<'PY'
import json, sys, yaml
print(json.dumps(next(d for d in yaml.safe_load_all(open(sys.argv[1]))
                      if d and d["kind"] == "ConfigMap" and d["metadata"]["name"] == "nextgsim-configs")))
PY
d446b_set_mode "${T}/cm-no-agents.json" bogus | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["gnb.yaml"])' >"${T}/gnb-bogus.yaml"

# arm <kind> <dir>: one good canned arm of kind, as scenario.sh lays it out.
arm() {
  local render="no-agents" extra=()
  case "$1" in arbitrated|off) render="$1" ;; esac
  [[ "$1" == invalid ]] && extra=("${T}/gnb-bogus.yaml")
  ( # shellcheck source=/dev/null
    . "${SIM}/scripts/demo/d446b-fixtures.sh"
    d446b_fx_arm "$2" "$1" ) || return 1
  python3 "${HERE}/fixtures.py" "$2" "$1" "${T}/render-${render}.yaml" ${extra[@]+"${extra[@]}"}
}
# scored <kind> <dir>: the verdict, then analyze.py, as scenario.sh scores.
# shellcheck disable=SC2329  # called through expect
scored() {
  ( # shellcheck source=/dev/null
    . "${SIM}/scripts/demo/lib.sh"
    # shellcheck source=/dev/null
    . "${VERDICT}"
    d446b_verdict "$2" "$1" >/dev/null 2>&1 ) || { grep '^FAIL' "$2/verdict.txt" | head -3; return 1; }
  python3 "${HERE}/analyze.py" "$2" "$1" | tail -1
  return "${PIPESTATUS[0]}"
}
# verdict_fails <item> <kind> <dir>: the verdict fails, on <item>.
# shellcheck disable=SC2329  # called through expect
verdict_fails() {
  ( # shellcheck source=/dev/null
    . "${SIM}/scripts/demo/lib.sh"
    # shellcheck source=/dev/null
    . "${VERDICT}"
    d446b_verdict "$3" "$2" >/dev/null 2>&1 ) && { echo "the verdict passed"; return 1; }
  grep -q "^FAIL $1:" "$3/verdict.txt" || { echo "failed, but not on $1: $(grep '^FAIL' "$3/verdict.txt" | head -2)"; return 1; }
  grep "^FAIL $1:" "$3/verdict.txt" | head -1
}
for k in arbitrated no-agents off runtime-switch invalid; do
  if arm "${k}" "${T}/arm-${k}"; then
    expect pass "arm ${k}" scored "${k}" "${T}/arm-${k}"
  else
    nok "arm ${k}: the fixtures failed"
  fi
done
# Controls: each a copy of a good arm, one thing wrong.
ctl() { rm -rf "${T}/ctl"; cp -R "${T}/arm-$1" "${T}/ctl"; }
ctl arbitrated; edit "${T}/ctl/upf.log" 's = s[::-1].replace("1x0=DIES", "2x0=DIES", 1)[::-1]'
expect pass "verdict control: upfd installs on another SEID fails core-chain" verdict_fails core-chain arbitrated "${T}/ctl"
ctl arbitrated
# shellcheck source=/dev/null
( . "${SIM}/scripts/demo/d446b-fixtures.sh"; d446b_fx_iperf_json "${T}/ctl/iperf.json" 5000000 20 0 10000 )
expect pass "verdict control: the rate over the cap fails rate" verdict_fails rate arbitrated "${T}/ctl"
ctl arbitrated; create="$(head -1 "${T}/ctl/pcf.log")"; printf '%s\n' "${create}" >>"${T}/ctl/pcf.log"
expect pass "verdict control: a second PCF create fails count" verdict_fails count arbitrated "${T}/ctl"
expect pass "verdict control: no-agents scored as off fails banner" verdict_fails banner off "${T}/arm-no-agents"
expect pass "verdict control: off scored as no-agents fails banner" verdict_fails banner no-agents "${T}/arm-off"
ctl runtime-switch; edit "${T}/ctl/gnb.log" 's = "".join(l for l in s.splitlines(True) if "from nr-cli" not in l)'
expect pass "verdict control: runtime-switch without the switch fails switch" verdict_fails switch runtime-switch "${T}/ctl"
ctl invalid; printf '%s\n' '2026-12-19T10:00:02.000000Z  INFO nextgsim_gnb::agent::audit: DEMO MODE ACTIVE: d446b-agent-mbr=bogus' >>"${T}/ctl/gnb.log"
expect pass "verdict control: invalid with a banner fails gate" verdict_fails gate invalid "${T}/ctl"

# --- 5. analyze.py's sweep ---------------------------------------------------------------
# mutate <check> <dir>: the run wrong in the way <check> exists to catch.
mutate() {
  python3 - "$1" "$2" <<'PY'
import json, re, sys
from pathlib import Path
check, d = sys.argv[1], Path(sys.argv[2])
def pods(f):
    p = d / "pods-after.json"
    j = json.loads(p.read_text())
    upf = next(x for x in j["items"] if x["metadata"]["labels"].get("app.kubernetes.io/name") == "upf")
    f(upf)
    p.write_text(json.dumps(j))
if check == "upf_shape":
    pods(lambda u: u["spec"]["containers"].reverse())
elif check == "upf_steady":
    pods(lambda u: u["status"]["containerStatuses"][0].update(restartCount=1))
elif check == "image":
    pods(lambda u: u["status"]["containerStatuses"][1].update(imageID=u["status"]["containerStatuses"][1]["imageID"][:-4] + "beef"))
elif check == "config":
    p = d / "config/smf.yaml"; p.write_text(p.read_text().replace("pcc_sdf_enforcement: true", "pcc_sdf_enforcement: false"))
elif check == "logs_whole":
    p = d / "smf.log"; p.write_text("".join(l for l in p.read_text().splitlines(True) if "smf.policy.pcc_sdf_enforcement=" not in l))
elif check == "one_ue":
    p = d / "ue.log"; p.write_text(p.read_text() * 2)
elif check == "one_clock":
    pods(lambda u: u["spec"].update(nodeName="ip-10-0-9-9.ec2.internal"))
elif check == "cli":
    (d / "nr-cli.status").write_text("failed: nr-cli could not be streamed\n")
else:
    sys.exit(f"no mutation for {check}")
PY
}
# analyzed <check> <dir> <kind> [disable]: analyze.py fails <check> alone, or
# with <check> made always-pass, passes.
# shellcheck disable=SC2329  # called through expect
analyzed() {
  python3 - "${HERE}" "$@" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import analyze
check, d, kind = sys.argv[2:5]
if len(sys.argv) > 5:
    analyze.CHECKS = tuple((lambda r: (True, "disabled")) if f.__name__ == check else f for f in analyze.CHECKS)
res = analyze.analyze(d, kind)
failed = [n for n, ok, _ in res if not ok]
if len(sys.argv) > 5:
    print("failed:", failed); sys.exit(1 if failed else 0)
if failed != [check]:
    sys.exit(f"wanted only {check} to fail, got {failed}: {[x for x in res if not x[1]]}")
print(next(f"{n}: {t}" for n, ok, t in res if n == check))
PY
}
checks="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import analyze; print(" ".join(f.__name__ for f in analyze.CHECKS))' "${HERE}")"
for c in ${checks}; do
  ctl arbitrated
  if mutate "${c}" "${T}/ctl"; then
    expect pass "analyze ${c}: catches its case" analyzed "${c}" "${T}/ctl" arbitrated
    expect pass "analyze ${c}: with it disabled, nothing else does" analyzed "${c}" "${T}/ctl" arbitrated disable
  else
    nok "analyze ${c}: no mutation"
  fi
done
# The invalid arm's gNB runs no nr-cli; any other status there fails cli.
ctl invalid; echo ok >"${T}/ctl/nr-cli.status"
expect pass "analyze cli: invalid with nr-cli ok" analyzed cli "${T}/ctl" invalid
# config holds the deployed mode to the arm's.
expect pass "analyze config: no-agents scored as arbitrated" analyzed config "${T}/arm-no-agents" arbitrated
expect fail "analyze: usage" python3 "${HERE}/analyze.py" "${T}/arm-off" bogus
# The image check's tag forms: build-images.sh's <sha12> and OpenShift's
# ImageStream alias <core8>-<sim8>. retag <dir> <tag>: the gnb, ue and iperf-dn
# images retagged, and build-images.sh's lines dropped (an OpenShift run has none).
retag() {
  python3 - "$1" "$2" <<'PY'
import json, re, sys
from pathlib import Path
d, tag = Path(sys.argv[1]), sys.argv[2]
p = d / "pods-after.json"
j = json.loads(p.read_text())
n = 0
for pod in j["items"]:
    for c in pod["spec"]["containers"] + pod["status"]["containerStatuses"]:
        new = re.sub(r":demo-d446b-agent-mbr-[0-9a-f]{12}$", ":" + tag, c["image"])
        n += new != c["image"]
        c["image"] = new
assert n == 6, f"retagged {n} references, want 6 (gnb, ue, iperf-dn; spec and status)"
p.write_text(json.dumps(j))
t = d / "images.txt"
t.write_text("".join(l for l in t.read_text().splitlines(True) if not l.startswith(("base=", "image="))))
PY
}
# shellcheck disable=SC2329  # called through expect
image_check() {   # <dir>: analyze.py's image line; its status
  python3 - "${HERE}" "$1" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import analyze
ok, detail = analyze.image(analyze.Run(sys.argv[2], "arbitrated"))
print(detail)
sys.exit(0 if ok else 1)
PY
}
expect pass "analyze image: build-images.sh's <sha12> tag" image_check "${T}/arm-arbitrated"
for tag in pass:demo-d446b-agent-mbr-51286edf-e530ba55 \
           fail:demo-d442a-senf-tracking-51286edf-5fd42d2c \
           fail:demo-d446b-agent-mbr-51286edf \
           fail:demo-d446b-agent-mbr-51286edf-e530ba55-dirty \
           fail:demo-d446b-agent-mbr-51286EDF-e530ba55; do
  ctl arbitrated
  if retag "${T}/ctl" "${tag#*:}"; then
    expect "${tag%%:*}" "analyze image: tag ${tag#*:}" image_check "${T}/ctl"
  else
    nok "analyze image: cannot retag to ${tag#*:}"
  fi
done

# --- 6. scenario.sh's helpers ----------------------------------------------------------------
# shellcheck disable=SC2329  # called through expect
kinds() {
  local m v want got
  while read -r m v want; do
    [[ "${v}" == - ]] && v=""
    got="$(d446b_kind "${m}" "${v}")" || got=refused
    [[ "${got}" == "${want}" ]] || { echo "mode ${m} variant '${v}': ${got}, want ${want}"; return 1; }
  done <<'EOF'
arbitrated - arbitrated
no-agents - no-agents
off - off
no-agents runtime-switch runtime-switch
no-agents invalid invalid
arbitrated runtime-switch refused
off invalid refused
bogus - refused
EOF
  echo "8 arms mapped"
}
expect pass "helpers: the arm table" kinds
# shellcheck disable=SC2329  # called through expect
rates() {
  local in want got
  while IFS='|' read -r in want; do
    got="$(d446b_bps "${in}")" || got=refused
    [[ "${got}" == "${want}" ]] || { echo "'${in}': ${got}, want ${want}"; return 1; }
  done <<'EOF'
1 Mbps|1000000
100 Mbps|100000000
500 Kbps|500000
2 Gbps|2000000000
1Mbps|refused
1.5 Mbps|refused
|refused
EOF
  echo "7 rates read"
}
expect pass "helpers: bit rates" rates
# shellcheck disable=SC2329  # called through expect
deployed_cfg() {
  local got
  got="$(python3 -c 'import sys, yaml; print(next(d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d["metadata"]["name"] == "nextgsim-configs")["data"]["gnb.yaml"])' "$1" >"${T}/gnb-deployed.yaml" && d446b_cfg "${T}/gnb-deployed.yaml")" || return 1
  [[ "${got}" == "10.45.0.2 1 Mbps" ]] || { echo "read '${got}'"; return 1; }
  echo "ue_ipv4 and fair-1's MBR: ${got}"
}
expect pass "helpers: the deployed config read" deployed_cfg "${T}/render-arbitrated.yaml"
expect pass "helpers: the invalid arm's rewrite" grep -qx '    mode: bogus' "${T}/gnb-bogus.yaml"
python3 - "${T}/render-off.yaml" >"${T}/cm-off.json" <<'PY'
import json, sys, yaml
print(json.dumps(next(d for d in yaml.safe_load_all(open(sys.argv[1]))
                      if d and d["kind"] == "ConfigMap" and d["metadata"]["name"] == "nextgsim-configs")))
PY
expect fail "helpers: no demo block, no rewrite" d446b_set_mode "${T}/cm-off.json" bogus

# --- 7. lint --------------------------------------------------------------------------------
expect pass "shellcheck" shellcheck -x -P SCRIPTDIR "${HERE}/scenario.sh" "${HERE}/build-images.sh" "${HERE}/test-scenario.sh"
expect pass "python parses" python3 -c 'import ast, sys; [ast.parse(open(f).read(), f) for f in sys.argv[1:]]' "${HERE}/analyze.py" "${HERE}/fixtures.py"

exit "${bad}"
