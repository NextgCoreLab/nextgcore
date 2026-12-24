#!/usr/bin/env bash
# Self-test of the D447F scenario (nextgsim#491). No cluster, no network.
#
#   deploy/eks/overlays/demo-d447f-nkef-knowledge/test-scenario.sh
#
# The helpers of scenario.sh on right and wrong input, the overlay's configs, and
# d447f_main against a stand-in kubectl: every arm must leave every file layout
# d447f-run/1 names, and pass or fail as its scorer says. The scorer has its own
# self-test in nextgsim (scripts/demo/test_d447f_score.py); a stand-in takes its
# place here, unless D447F_TEST_RUN names a directory with a healthy run per arm
# for the real one to judge.
# `cond && ok ... || not_ok ...` throughout: ok only prints and cannot fail.
# shellcheck disable=SC2015
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
# shellcheck source-path=SCRIPTDIR source=scenario.sh
. "${here}/scenario.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

n=0
ok() { n=$((n + 1)); printf 'ok %d - %s\n' "${n}" "$*"; }
not_ok() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
holds() { local name="$1"; shift; "$@" >/dev/null 2>&1 && ok "${name}" || not_ok "${name}"; }
breaks() { local name="$1"; shift; "$@" >/dev/null 2>&1 && not_ok "${name}" || ok "${name}"; }
is() { [[ "$2" == "$3" ]] && ok "$1" || not_ok "$1: '$2', not '$3'"; }
put() { local f="${work}/$1"; shift; printf '%s\n' "$@" >"${f}"; echo "${f}"; }

# --- the scorer and the verdict --------------------------------------------------
holds  "scorer: this layout"        d447f_scorer_ok "$(put s1.py 'LAYOUT = "d447f-run/1"')"
breaks "scorer: another layout"     d447f_scorer_ok "$(put s2.py 'LAYOUT = "d447f-run/2"')"
breaks "scorer: none"               d447f_scorer_ok "${work}/none.py"
is "no variant expects no failure"  "$(d447f_expected "")" ""
is "revert-budget"                  "$(d447f_expected revert-budget)" budget
is "revert-history"                 "$(d447f_expected revert-history)" level-history
is "revert-release-gate"            "$(d447f_expected revert-release-gate)" after-release
breaks "an unknown variant"         d447f_expected revert-meter
score="$(put score.json '{"failed": {"budget": "q01.txt", "metered": "x"}}')"
holds  "verdict: a run that scores 0 passes"            d447f_verdict 0 "" "${score}"
breaks "verdict: a failed run fails"                    d447f_verdict 1 "" "${score}"
breaks "verdict: an inconclusive run fails"             d447f_verdict 4 "" "${score}"
holds  "verdict: a revert that fails its check passes"  d447f_verdict 1 budget "${score}"
breaks "verdict: a revert that fails another check"     d447f_verdict 1 after-release "${score}"
breaks "verdict: a revert the scorer passes"            d447f_verdict 0 budget "${score}"
breaks "verdict: a revert the scorer cannot score"      d447f_verdict 3 budget "${work}/none.json"

# --- the network policy -------------------------------------------------------------
is "policy: cut off"                      "$(d447f_enforced yes no)" true
is "policy: still reached"                "$(d447f_enforced yes yes)" false
is "policy: not reached before either"    "$(d447f_enforced no no)" null

# --- small readers --------------------------------------------------------------------
bsf=3fa85f64-5717-4562-b3fc-2c963f66afa6
bundle="$(put bundle.txt 'NKEF bundle consumer=internal' "fact subject=nf-x nfInstanceId=1-2 nfType=BSFX" "fact subject=nf-${bsf} age=1s nfInstanceId=${bsf} nfType=BSF")"
is "bsf: its id"                          "$(d447f_bsf_id "${bundle}")" "${bsf}"
is "bsf: none"                            "$(d447f_bsf_id "${score}" || true)" ""
level() { echo "change seq=$1 subject=cell-16 kind=level congestion $2->$3 at=2026-12-23T10:00:$4.000Z"; }
levels="$(put levels.txt 'NKEF changes count=3 history=on' "$(level 1 none Low 01)" "$(level 2 Low High 20)" "$(level 3 High Low 28)")"
ues="$(put ues.txt "change seq=4 subject=cell-16 kind=membership ues none->0 at=2026-12-23T09:59:00.000Z" \
  "change seq=9 subject=cell-16 kind=membership ues 1->0 at=2026-12-23T10:01:50.250Z")"
is "levels: counted"                      "$(d447f_levels "${levels}")" 3
is "levels: none"                         "$(d447f_levels "${score}")" 0
is "times: inside the burst, before the UE left" "$(d447f_times "${levels}" "${ues}")" "2026-12-23T10:00:24.000Z 2026-12-23T10:01:45.250Z"
breaks "times: no burst"                  d447f_times "$(put l1.txt "$(level 1 none Low 01)")" "${ues}"
breaks "times: the UE never left"         d447f_times "${levels}" "$(put u1.txt 'NKEF changes count=0')"

# --- the overlay's configs --------------------------------------------------------------
if python3 -c 'import yaml' 2>/dev/null; then
  python3 - "${here}" <<'PY' && ok "configs: the walk is parked, both gNBs carry one nkef_live block and no demo block" || not_ok "configs"
import sys, yaml
here = sys.argv[1]
def data(f, name):
    return next(d for d in yaml.safe_load_all(open(f"{here}/{f}")) if d["kind"] == "ConfigMap" and d["metadata"]["name"] == name)["data"]
sim = {k: yaml.safe_load(v) for k, v in data("sim-configs.yaml", "nextgsim-configs").items()}
east = yaml.safe_load(data("gnb-east.yaml", "gnb-east-config")["gnb-east.yaml"])
west, ue = sim["gnb.yaml"], sim["ue.yaml"]
assert west["nkef_live"] == east["nkef_live"] and west["nkef_enabled"] and east["nkef_enabled"]
assert "demo" not in west and "demo" not in east and "demo" not in ue
assert (west["nci"], east["nci"]) == (0x10, 0x20)
assert (west["sim_position"]["x"], east["sim_position"]["x"]) == (0, 120)
walk = ue["sim_movement"]
assert walk["start_after_secs"] == 86400 and walk["speed_mps"] == 2.5
assert (ue["sim_position"]["x"], walk["target"]["x"]) == (35, 85)
granted = {c["name"]: (c["class"], c["sources"]) for c in west["nkef_live"]["consumers"]}
assert granted == {"agent-a": ("internal", ["nrf-profiles", "ran-load", "network-changes", "handover-boundary"]),
                   "agent-b": ("external", ["ran-load", "network-changes"])}
toggles = yaml.safe_load(open(f"{here}/toggles.yaml"))["data"]
assert toggles["key"] == "d447f-nkef-knowledge" and toggles["targets"].split() == ["gnb.yaml", "gnb-east.yaml"]
assert toggles["requires"].split() == ["d447a-nkef-live=on", "gnb.yaml", "gnb-east.yaml"]
policy = yaml.safe_load(open(f"{here}/bsf-no-egress.yaml"))
assert policy["metadata"]["name"] == "bsf-no-egress" and policy["spec"]["egress"] == []
PY
else
  [[ -z "${CI:-}" ]] || not_ok "configs: PyYAML is not installed"
  echo "# configs: skipped, no PyYAML"
fi

# --- d447f_main against a stand-in kubectl ------------------------------------------------
# It answers from ${FAKE}/<file>, the files of a run directory, and writes down
# each command in calls.log.
mkdir "${work}/bin"
cat >"${work}/bin/kubectl" <<'PY'
#!/usr/bin/env python3
import json, os, re, signal, sys, time
a, fake = sys.argv[1:], os.environ["FAKE"]
line = " ".join(a)
with open(os.path.join(fake, "calls.log"), "a") as f:
    f.write(line + "\n")
def show(name):
    path = os.path.join(fake, name)
    sys.stdout.write(open(path).read() if os.path.exists(path) else "")
assert a[:2] == ["-n", "nextg-demo"], a
a = a[2:]
side = "east" if "gnb-east" in line else "west"
if a[:3] == ["get", "networkpolicy", "bsf-no-egress"]:
    if os.path.exists(os.path.join(fake, "no-read")):
        sys.exit("forbidden")
    if os.path.exists(os.path.join(fake, "policy")):
        print("networkpolicy.networking.k8s.io/bsf-no-egress")
elif a[:3] == ["delete", "networkpolicy", "bsf-no-egress"]:
    once = os.path.join(fake, "slow-delete")
    if os.path.exists(once):
        os.remove(once)
        sys.exit("timed out")
    if os.path.exists(os.path.join(fake, "no-delete")):
        sys.exit("forbidden")
    if os.path.exists(os.path.join(fake, "policy")):
        os.remove(os.path.join(fake, "policy"))
elif a[:2] == ["get", "configmap"]:
    print(json.dumps({"metadata": {"name": "nextgsim-configs", "uid": "1"},
                      "data": {"ue.yaml": "sim_movement:\n  start_after_secs: 86400\n"}}))
elif a[0] == "replace":
    data = json.load(open(a[2]))
    open(os.path.join(fake, "walk"), "w").write(re.search(r"start_after_secs: (\d+)", data["data"]["ue.yaml"])[1])
elif a[0] == "get" and "--no-headers" in a:
    print("pod 1/1 Running")
elif a[0] == "get" and "json" in a:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(json.dumps({"status": {"containerStatuses": [{"name": "ue", "state": {"running": {"startedAt": now}}}]}}))
elif a[0] == "get" and "podIP" in line:
    print("10.0.0.2" if side == "east" else "10.0.0.1", end="")
elif a[0] == "get" and "hostIP" in line:
    print("10.1.0.1", end="")
elif a[0] == "get":
    print(re.search(r"name=(\S+)", line)[1] + "-pod", end="")
elif a[0] == "logs":
    if "deploy/amf" in a:
        print("Event subscription created: id=1")
    show("nrf.log" if "deploy/nrf" in a else f"gnb-{side}.log")
elif a[0] == "exec" and "getent" in a:
    print("10.0.0.2 STREAM x" if side == "east" else "10.0.0.1 STREAM x")
elif a[0] == "exec" and "ping" in a:
    n = os.path.join(fake, "pings")
    if "-D" in a:
        count = int(open(n).read()) + 1 if os.path.exists(n) else 1
        open(n, "w").write(str(count))
        show(f"ping-burst-{count}.txt")
    else:
        show("ping-after.txt")
elif a[0] == "exec" and "deploy/bsf" in a:
    cut = os.path.exists(os.path.join(fake, "policy"))
    print("000" if cut else "200", end="")
    sys.exit(28 if cut else 0)
elif a[0] == "exec" and "curl" in a:
    print('{"nfInstanceId":"x","heartBeatTimer":10}')
elif a[0] == "exec" and "sh" in a:
    print("uesimtun0")
elif a[0] == "exec" and "--dump" in a:
    print("gnb-1")
elif a[0] == "exec":
    command = a[a.index("-e") + 1]
    name = {"nkef-boundary": f"boundary-{side}.txt", "nkef-bins": f"bins-{side}.txt",
            "nkef-status": f"status-{side}.txt", "nkef-query bsf instance": "query.txt",
            "nkef-changes --entity cell-16 --kind level": "changes-level.txt",
            "nkef-changes --entity cell-16 --kind membership": "changes-ues.txt",
            "nkef-changes --as external": "changes-external.txt", "nkef-sources": "sources.txt",
            "nkef-at cell-16 --t -0s": "at-after.txt"}.get(command)
    if command == "nkef-sources" and os.path.exists(os.path.join(fake, "sources-on.txt")):
        name = "sources-on.txt"
    if command == "nkef-at cell-16 --t -0s" and os.path.exists(os.path.join(fake, "at-now.txt")):
        name = "at-now.txt"
    if command.startswith("nkef-changes --entity nf-"):
        name = "changes-nf.txt"
    if command.startswith("nkef-at ") and name is None:
        asked = os.path.join(fake, "asked-at")
        name = "at-before.txt" if os.path.exists(asked) else "at-burst.txt"
        open(asked, "w").close()
    if command == "nkef-usage":
        asked = os.path.join(fake, "asked-usage")
        name = "usage-end.txt" if os.path.exists(asked) else "usage-start.txt"
        open(asked, "w").close()
    if command.startswith("nkef-retrieve"):
        name = "retrieve.txt" if os.path.exists(os.path.join(fake, "retrieve.txt")) else \
            command.replace("nkef-retrieve ", "").replace("--", "").replace(" ", "_") + ".txt"
    if os.path.exists(os.path.join(fake, "off")):
        print("ERROR: demo d447f-nkef-knowledge is not active" if command != "nkef-status" else "NKEF status mode=off")
        if command != "nkef-status":
            print("command terminated with exit code 1", file=sys.stderr)
    else:
        show(name or "none")
elif a[0] == "apply":
    open(os.path.join(fake, "policy"), "w").close()
    sent = os.path.join(fake, "signal")
    if os.path.exists(sent):
        os.kill(os.getppid(), getattr(signal, open(sent).read().strip()))
    if os.path.exists(os.path.join(fake, "apply-fails")):
        sys.exit("timed out")
elif a[0] not in ("scale", "wait", "rollout"):
    sys.exit(f"stand-in kubectl: {line}")
PY
chmod +x "${work}/bin/kubectl"
# A scorer that demands the files of the layout, and fails the checks in FAIL.
cat >"${work}/score.py" <<'PY'
import argparse, json, os, sys
LAYOUT = "d447f-run/1"
p = argparse.ArgumentParser(); p.add_argument("--arm"); p.add_argument("--dir"); o = p.parse_args()
run = json.load(open(f"{o.dir}/run.json"))
want = ["gnb-west.log", "gnb-east.log", "status-west.txt", "status-east.txt", "boundary-west.txt", "boundary-east.txt",
        "bins-west.txt", "bins-east.txt", "changes-level.txt", "ping-after.txt"]
want += {"on": ["nrf.log", "changes-ues.txt", "changes-nf.txt", "changes-external.txt", "at-burst.txt", "at-before.txt",
                "at-after.txt", "ping-burst-1.txt", "ping-burst-2.txt", "sources.txt", "usage-start.txt", "usage-end.txt",
                "queries.tsv"], "legacy": ["at-now.txt", "retrieve.txt", "sources-on.txt"], "off": ["refused.txt"]}[o.arm]
missing = [f for f in want if not os.path.isfile(f"{o.dir}/{f}")]
if missing or run["layout"] != LAYOUT or run["arm"] != o.arm:
    print("harness error", missing, run); sys.exit(3)
failed = {c: "planted" for c in os.environ.get("FAIL", "").split()}
json.dump({"failed": failed}, open(f"{o.dir}/score.json", "w"))
sys.exit(1 if failed else 0)
PY
sleep() { :; }
# play NAME MODE VARIANT: one run; its directory is ${work}/NAME/d447f.
play() {
  local name="$1" mode="$2" variant="$3" fake="${work}/$1.fake"
  mkdir -p "${fake}"
  if [[ -n "${D447F_TEST_RUN:-}" ]]; then
    cp "${D447F_TEST_RUN}/${mode}/"* "${fake}/"
  else
    printf 'Received NG Setup Response\nUE Context Release Command: x\nNKEF amf-location trigger=post-ho x\n' >"${fake}/gnb-west.log"
    printf 'Received NG Setup Response\nNKEF amf-location trigger=arrival x\n' >"${fake}/gnb-east.log"
    cp "${levels}" "${fake}/changes-level.txt"
    { cat "${levels}"; level 4 Low High 40; level 5 High Low 48; } >"${fake}/changes-level.txt"
    cp "${ues}" "${fake}/changes-ues.txt"
    printf 'change seq=1 x\nchange seq=2 x\n' >"${fake}/changes-nf.txt"
  fi
  cp "${bundle}" "${fake}/query.txt"
  case "${mode}" in
  off) : >"${fake}/off" ;;
  legacy) touch "${fake}/at-now.txt" "${fake}/retrieve.txt" "${fake}/sources-on.txt" ;;
  esac
  (
    export PATH="${work}/bin:${PATH}" FAKE="${fake}" NAMESPACE=nextg-demo DEMO_MODE="${mode}" DEMO_VARIANT="${variant}"
    export OUT="${work}/${name}"
    # Read by scenario.sh's functions. The stand-in has all levels from the start.
    # shellcheck disable=SC2034
    D447F_SCORE="${D447F_TEST_SCORE:-${work}/score.py}"
    # shellcheck disable=SC2329  # wait_for calls it
    levels_are() { cli west changes-level.txt "nkef-changes --entity cell-16 --kind level"; }
    d447f_main
  ) >"${work}/${name}.out" 2>&1
}
for mode in on legacy off; do
  play "${mode}" "${mode}" "" && ok "main: mode ${mode} leaves its files and passes" \
    || { cat "${work}/${mode}.out" >&2; not_ok "main: mode ${mode}"; }
done
is "main: on walks after both bursts"  "$(cat "${work}/on.fake/walk")" 150
is "main: legacy walks sooner"         "$(cat "${work}/legacy.fake/walk")" 60
# d447f_unpark strips the server's own fields, so that replace is not refused.
is "main: the policy was seen to cut the BSF off" "$(python3 -I -c '
import json, sys
r = json.load(open(sys.argv[1])); print(r["bsf"], r["policy_enforced"], r["amf_subs_before"], r["amf_subs_after"])' "${work}/on/d447f/run.json")" "${bsf} True 1 1"
is "main: every query was written down" "$(wc -l <"${work}/on/d447f/queries.tsv" | tr -d ' ')" \
  "$(grep -c 'nkef-retrieve' "${work}/on.fake/calls.log")"
is "main: the UE starts after both gNBs" "$(grep -nE 'replicas=1|rollout status deployment/gnb-east' "${work}/on.fake/calls.log" \
  | sed -E 's/.*(replicas=1|gnb-east).*/\1/' | tr '\n' ' ')" "gnb-east replicas=1 "
is "main: kubectl's exit line is not a reply" "$(grep -c 'command terminated' "${work}/off/d447f/refused.txt" || true)" 0
is "main: off asks for five refusals"   "$(grep -c 'is not active' "${work}/off/d447f/refused.txt")" 5
! grep -qE 'port-forward|expose|delete (ns|namespace) ' "${work}"/*.fake/calls.log && ok "main: opens no port, deletes no namespace" \
  || not_ok "main: opens a port or deletes a namespace"
if [[ -z "${D447F_TEST_RUN:-}" ]]; then
  export FAIL="budget metered"
  play failed on "" && not_ok "main: a failed score passes" || ok "main: a failed score fails the run"
  play revert on revert-budget && ok "main: revert-budget passes when its check fails" || not_ok "main: revert-budget"
  play other on revert-history && not_ok "main: revert-history without its failure passes" || ok "main: revert-history without its failure fails"
  export FAIL=""
  play none on revert-budget && not_ok "main: a revert nobody noticed passes" || ok "main: a revert nobody noticed fails"
fi
# The network policy goes on every exit. A file in the stand-in's directory, made
# before the run, says what goes wrong.
wrong() { mkdir -p "${work}/$1.fake"; printf '%s\n' "${3:-}" >"${work}/$1.fake/$2"; }
gone() { [[ ! -e "${work}/$1.fake/policy" ]] && grep -q 'delete networkpolicy' "${work}/$1.fake/calls.log"; }
gone on && ok "policy: a run that passes deletes it" || not_ok "policy: left by a run that passes"
[[ ! -e "${work}/legacy.fake/policy" ]] && ! grep -q 'delete networkpolicy' "${work}/legacy.fake/calls.log" \
  && ok "policy: a mode without it deletes nothing" || not_ok "policy: legacy"
for sig in HUP:129 INT:130 TERM:143; do
  wrong "sig${sig%:*}" signal "SIG${sig%:*}"
  rc=0; play "sig${sig%:*}" on "" || rc=$?
  { gone "sig${sig%:*}" && [[ "${rc}" == "${sig#*:}" ]] && ! grep -q 'nkef-retrieve' "${work}/sig${sig%:*}.fake/calls.log"; } \
    && ok "policy: SIG${sig%:*} right after the apply deletes it" || not_ok "policy: SIG${sig%:*}: rc ${rc}"
done
wrong cut apply-fails
play cut on "" && not_ok "policy: a failed apply passes" || { gone cut && ok "policy: an apply that failed half-way is cleaned up"; } \
  || not_ok "policy: a failed apply leaves it"
wrong slow slow-delete
play slow on "" && gone slow && ok "policy: a delete that fails once is tried again" || not_ok "policy: a slow delete"
wrong kept no-delete
play kept on "" && not_ok "policy: a failed delete passes" || ok "policy: a failed delete fails a run that scores 0"
{ grep -q '\[d447f\] PASS' "${work}/kept.out" && grep -q 'FAIL: NetworkPolicy bsf-no-egress is still in nextg-demo' "${work}/kept.out"; } \
  && ok "policy: a failed delete names it" || not_ok "policy: a failed delete: $(tail -3 "${work}/kept.out")"
for mode in on legacy off; do
  wrong "left-${mode}" policy
  play "left-${mode}" "${mode}" "" && not_ok "policy: a leftover passes in ${mode}" || true
  { [[ -e "${work}/left-${mode}.fake/policy" ]] && grep -q 'of an earlier run is still in nextg-demo' "${work}/left-${mode}.out" \
    && [[ "$(wc -l <"${work}/left-${mode}.fake/calls.log" | tr -d ' ')" == 1 ]]; } \
    && ok "policy: one left behind ends mode ${mode} at once, untouched" || not_ok "policy: a leftover in ${mode}"
done
wrong unread no-read
play unread on "" && not_ok "policy: an unreadable one passes" || true
grep -q 'cannot read whether NetworkPolicy bsf-no-egress' "${work}/unread.out" \
  && ok "policy: one that cannot be read ends the run" || not_ok "policy: unreadable"
play badmode baseline "" && not_ok "main: an unknown mode passes" || ok "main: an unknown mode is refused"
play badvar on revert-meter && not_ok "main: an unknown variant passes" || ok "main: an unknown variant is refused"
play badpair legacy revert-budget && not_ok "main: a revert in legacy passes" || ok "main: a revert runs with mode on only"
echo "1..${n}"
