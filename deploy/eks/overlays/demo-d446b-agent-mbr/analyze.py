#!/usr/bin/env python3
"""The k8s checks of a d446b-agent-mbr run (nextgsim#484, C484-k8s).

    analyze.py <run dir> <arbitrated|no-agents|off|runtime-switch|invalid>

The demo's verdict is nextgsim's scripts/demo/d446b-verdict.sh, which
scenario.sh sources and runs on the same directory: the gNB chain, the one PCF
create, the core chain on one SEID, the rate at the MBR and the qer_gate
cross-check. This file checks only what the k8s run itself adds: the upf pod
that carries iperf-dn, the images, the deployed configs, the logs kubectl
returned, and the node smf and upf share. It prints one PASS or FAIL line per
check and exits 0 when every check passes, 1 when one fails, 2 on a usage
error.

  upf_shape   the upf pod's containers[0] is upf and its last is iperf-dn, which
              runs as 65534 with no port; no Service targets 5201, and none is
              NodePort or LoadBalancer;
  upf_steady  upf and iperf-dn did not restart during the scenario (a restart
              recreates the TUN, so the listener and the rate would be suspect);
  image       ue and iperf-dn run one image (one imageID), the UE's tag is the
              gNB's, the gNB's is a D446B tag (build-images.sh's
              demo-d446b-agent-mbr-<sha12>, or OpenShift's ImageStream alias
              demo-d446b-agent-mbr-<core8>-<sim8>), and, when build-images.sh's
              lines are in images.txt, the UE runs the image it built;
  config      the deployed smf.yaml sets smf.policy.pcc_sdf_enforcement: true,
              once; the deployed gnb.yaml's pcf_uri is http to the pcf Service on
              7777, its flow ends at ue_ipv4, its agents' cell is its nci, and its
              demo mode is the arm's (runtime-switch deploys no-agents; invalid
              has bogus; off has no demo block);
  logs_whole  each log the verdict reads still holds its start-up line, so a log
              kubelet rotated fails here by name, not as a missing chain step;
  one_ue      exactly one PDU session in the UE's log, the one the POST names;
  one_clock   smf and upf ran on one node (the core chain compares their
              timestamps), smf by its affinity to upf's one-clock label;
  cli         nr-cli reached the gNB (demo-metrics.prom and agent-audit.json are
              its output; without it the off arm's "no nextg_demo_enabled" holds
              vacuously); the invalid arm's gNB does not run, so it is skipped.
"""

import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml

KINDS = ("arbitrated", "no-agents", "off", "runtime-switch", "invalid")
LABEL = ("nextg-demo/one-clock", "d446b")
DEMO = "d446b-agent-mbr"
# build-images.sh's tag (<sha12>, nextgsim's commit), or the ImageStream alias
# the OpenShift builds carry (<core8>-<sim8>, as d442a's on the cluster).
TAG_RE = re.compile(r":(demo-d446b-agent-mbr-(?:[0-9a-f]{12}|[0-9a-f]{8}-[0-9a-f]{8}))$")


class Run:
    def __init__(self, d, kind):
        self.d = Path(d)
        self.kind = kind

    def text(self, name):
        p = self.d / name
        return p.read_text(errors="replace") if p.is_file() else ""

    def pods(self, name):
        p = self.d / name
        if not p.is_file():
            return {}
        newest = {}
        for pod in json.loads(p.read_text()).get("items", []):
            app = pod["metadata"].get("labels", {}).get("app.kubernetes.io/name")
            if app and (app not in newest or pod["metadata"].get("creationTimestamp", "")
                        >= newest[app]["metadata"].get("creationTimestamp", "")):
                newest[app] = pod
        return newest

    def yaml(self, name):
        t = self.text(name)
        return yaml.safe_load(t) if t else None


def statuses(pod):
    return {c["name"]: c for c in (pod or {}).get("status", {}).get("containerStatuses") or []}


def upf_shape(r):
    upf = r.pods("pods-after.json").get("upf")
    if not upf:
        return False, "no upf pod in pods-after.json"
    cs = upf["spec"]["containers"]
    names = [c["name"] for c in cs]
    if names[0] != "upf" or names[-1] != "iperf-dn":
        return False, f"upf pod containers {names}: upf must be first, iperf-dn last"
    side = cs[-1]
    if (side.get("securityContext") or {}).get("runAsUser") != 65534 or side.get("ports"):
        return False, f"iperf-dn runs as {(side.get('securityContext') or {}).get('runAsUser')} with ports {side.get('ports')}"
    p = r.d / "services.json"
    if not p.is_file():
        return False, "no services.json"
    for s in json.loads(p.read_text()).get("items", []):
        spec = s.get("spec", {})
        if spec.get("type") in ("NodePort", "LoadBalancer"):
            return False, f"Service {s['metadata']['name']} is {spec['type']}"
        for port in spec.get("ports") or []:
            if 5201 in (port.get("port"), port.get("targetPort")):
                return False, f"Service {s['metadata']['name']} exposes 5201"
    return True, f"containers {names}; iperf-dn as 65534 with no port; no Service on 5201"


def upf_steady(r):
    before = statuses(r.pods("pods-before.json").get("upf"))
    after = statuses(r.pods("pods-after.json").get("upf"))
    out = []
    for c in ("upf", "iperf-dn"):
        if c not in before or c not in after:
            return False, f"no {c} status in pods-before.json and pods-after.json"
        b, a = before[c].get("restartCount", 0), after[c].get("restartCount", 0)
        if a != b:
            return False, f"{c} restarted during the scenario ({b} -> {a})"
        out.append(f"{c} {a}")
    return True, "restart counts unchanged: " + ", ".join(out)


def image(r):
    pods = r.pods("pods-after.json")
    ue = statuses(pods.get("ue")).get("ue")
    side = statuses(pods.get("upf")).get("iperf-dn")
    gnb = (pods.get("gnb") or {}).get("spec", {}).get("containers", [{}])[0].get("image", "")
    if not ue or not side:
        return False, "no ue or iperf-dn container status"
    if not ue.get("imageID") or ue.get("imageID") != side.get("imageID"):
        return False, f"ue runs {ue.get('imageID')!r}, iperf-dn {side.get('imageID')!r}"
    m = TAG_RE.search(gnb)
    if not m:
        return False, f"the gNB runs {gnb!r}, not a demo-d446b-agent-mbr-<sha12> or -<core8>-<sim8> tag"
    if not ue.get("image", "").endswith(":" + m.group(1)):
        return False, f"the UE runs {ue.get('image')!r}, not the gNB's tag {m.group(1)}"
    built = re.findall(r"^image=(\S+) image_id=", r.text("images.txt"), re.M)
    if built and built[-1] != ue.get("image"):
        return False, f"build-images.sh built {built[-1]}, the UE runs {ue.get('image')}"
    return True, f"ue and iperf-dn run {ue['imageID']}; tag {m.group(1)}" + (
        "; the image build-images.sh built" if built else "")


def config(r):
    smf_text = r.text("config/smf.yaml")
    n = len(re.findall(r"^\s*pcc_sdf_enforcement:", smf_text, re.M))
    smf = yaml.safe_load(smf_text) if smf_text else None
    if n != 1 or ((smf or {}).get("smf") or {}).get("policy", {}).get("pcc_sdf_enforcement") is not True:
        return False, f"smf.yaml: pcc_sdf_enforcement appears {n} time(s), smf.policy.pcc_sdf_enforcement is not true"
    g = r.yaml("config/gnb.yaml") or {}
    pa = g.get("policy_authorization") or {}
    u = urlsplit(str(pa.get("pcf_uri", "")))
    if u.scheme != "http" or not (u.hostname or "").startswith("pcf.") \
            or not (u.hostname or "").endswith(".svc.cluster.local") or u.port != 7777:
        return False, f"pcf_uri {pa.get('pcf_uri')!r} is not http://pcf.<ns>.svc.cluster.local:7777"
    if not str(pa.get("flow_description", "")).endswith(f" to {pa.get('ue_ipv4')}"):
        return False, f"flow {pa.get('flow_description')!r} does not end at ue_ipv4 {pa.get('ue_ipv4')}"
    cells = {a.get("cell") for a in g.get("agents") or []}
    if not cells or cells != {g.get("nci")}:
        return False, f"agents' cells {sorted(cells)} are not the nci {g.get('nci')}"
    block = (g.get("demo") or {}).get(DEMO)
    want = {"arbitrated": "arbitrated", "no-agents": "no-agents", "runtime-switch": "no-agents",
            "invalid": "bogus", "off": None}[r.kind]
    got = block.get("mode") if isinstance(block, dict) else None
    if got != want:
        return False, f"deployed demo mode {got!r}, the {r.kind} arm deploys {want!r}"
    return True, f"smf.policy.pcc_sdf_enforcement true once; pcf_uri {pa['pcf_uri']}; mode {want}"


def logs_whole(r):
    starts = {
        "gnb.log": 'unknown mode "bogus" for demo' if r.kind == "invalid" else "Received NG Setup Response",
        "smf.log": "smf.policy.pcc_sdf_enforcement=",
        "upf.log": "Installed ",
        "ue.log": " established with IP ",
    }
    missing = [f"{f} ({s!r})" for f, s in starts.items() if s not in r.text(f)]
    if missing:
        return False, "start-up line gone (rotated or not captured): " + ", ".join(missing)
    return True, "gnb, smf, upf and ue logs hold their start-up lines"


def one_ue(r):
    n = len(re.findall(r"PDU Session [0-9]+ established with IP ", r.text("ue.log")))
    return (n == 1), f"{n} PDU session(s) in ue.log, expected 1"


def one_clock(r):
    pods = r.pods("pods-after.json")
    smf, upf = pods.get("smf"), pods.get("upf")
    if not smf or not upf:
        return False, "no smf or upf pod in pods-after.json"
    if upf["metadata"].get("labels", {}).get(LABEL[0]) != LABEL[1]:
        return False, f"the upf pod lacks {LABEL[0]}={LABEL[1]}"
    terms = (((smf["spec"].get("affinity") or {}).get("podAffinity") or {})
             .get("requiredDuringSchedulingIgnoredDuringExecution") or [])
    if not any(t.get("labelSelector", {}).get("matchLabels", {}).get(LABEL[0]) == LABEL[1]
               and t.get("topologyKey") == "kubernetes.io/hostname" for t in terms):
        return False, "smf has no required podAffinity to the one-clock label on kubernetes.io/hostname"
    a, b = smf["spec"].get("nodeName", ""), upf["spec"].get("nodeName", "")
    if not a or a != b:
        return False, f"smf on {a or '(none)'}, upf on {b or '(none)'}: two clocks"
    return True, f"smf and upf on {a}"


def cli(r):
    st = r.text("nr-cli.status").strip()
    if r.kind == "invalid":
        return st.startswith("skipped"), f"nr-cli: {st or '(no nr-cli.status)'}"
    return st == "ok", f"nr-cli in the gNB: {st or '(no nr-cli.status)'}"


CHECKS = (upf_shape, upf_steady, image, config, logs_whole, one_ue, one_clock, cli)


def analyze(d, kind):
    r = Run(d, kind)
    out = []
    for f in CHECKS:
        try:
            ok, detail = f(r)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, yaml.YAMLError) as e:
            ok, detail = False, f"unreadable input: {type(e).__name__}: {e}"
        out.append((f.__name__, ok, detail))
    return out


def main(argv):
    if len(argv) != 3 or argv[2] not in KINDS or not Path(argv[1]).is_dir():
        print(__doc__.splitlines()[2].strip(), file=sys.stderr)
        return 2
    failed = 0
    for name, ok, detail in analyze(argv[1], argv[2]):
        print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")
        failed += not ok
    print(f"d446b k8s checks ({argv[2]}): {len(CHECKS) - failed}/{len(CHECKS)} pass")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
