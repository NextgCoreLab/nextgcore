#!/usr/bin/env python3
"""The k8s files of a canned d446b-agent-mbr run, for test-scenario.sh.

    fixtures.py <run dir> <kind> <rendered manifests> [<gnb.yaml>]

nextgsim's scripts/demo/d446b-fixtures.sh (d446b_fx_arm, kubectl form, with
D446B_DEMO_GNB=gnb) writes the files the verdict reads. This adds the ones
scenario.sh collects for analyze.py, built from the overlay's own render (after
the demo post-render and the data-plane swap), so a change to the overlay
reaches the canned pods:

  pods-before.json pods-after.json  one Running pod per rendered Deployment, its
                                    spec the pod template's, smf and upf on one
                                    node, every image as deploy-eks.sh rewrites it
  services.json                     the rendered Services
  config/gnb.yaml config/smf.yaml   the rendered ConfigMap values (gnb.yaml:
                                    <gnb.yaml> instead, if given: the invalid arm's)
  images.txt                        build-images.sh's two helper lines, then
                                    scenario.sh's per-container lines
  nr-cli.status                     ok (invalid: skipped)
"""

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

REGISTRY = "123456789012.dkr.ecr.us-west-2.amazonaws.com/nextg"
SIM_TAG = "demo-d446b-agent-mbr-0123456789ab"
CORE_TAG = "0bfe194d8f31-6g"
NODE = "ip-10-0-1-17.ec2.internal"


def rewrite(img):
    m = re.fullmatch(r"nextgsim-([a-z0-9]+):latest", img)
    if m:
        return f"{REGISTRY}/{m.group(1)}:{SIM_TAG}"
    m = re.fullmatch(r"nextgcore-rust/([a-z0-9]+):latest", img)
    if m:
        return f"{REGISTRY}/{m.group(1)}:{CORE_TAG}"
    return img


def image_id(img):
    # One digest per image reference: ue and iperf-dn share theirs.
    return f"{img.rsplit(':', 1)[0]}@sha256:{hashlib.sha256(img.encode()).hexdigest()}"


def pods(docs):
    out = []
    for d in docs:
        if d.get("kind") != "Deployment":
            continue
        t = copy.deepcopy(d["spec"]["template"])
        name = d["metadata"]["name"]
        spec = t["spec"]
        spec["nodeName"] = NODE if name in ("smf", "upf") else f"ip-10-0-2-{len(out) + 20}.ec2.internal"
        st = []
        for c in spec["containers"]:
            c["image"] = rewrite(c["image"])
            st.append({"name": c["name"], "image": c["image"], "imageID": image_id(c["image"]),
                       "ready": True, "restartCount": 0})
        out.append({"metadata": {"name": f"{name}-6d9f7c-x2k4p", "labels": t["metadata"].get("labels", {}),
                                 "creationTimestamp": "2026-12-19T09:58:00Z"},
                    "spec": spec, "status": {"phase": "Running", "containerStatuses": st}})
    return {"kind": "List", "items": out}


def arm(d, kind, render, gnb_yaml=None):
    d = Path(d)
    (d / "config").mkdir(parents=True, exist_ok=True)
    docs = [x for x in yaml.safe_load_all(Path(render).read_text()) if x]
    p = pods(docs)
    for f in ("pods-before.json", "pods-after.json"):
        (d / f).write_text(json.dumps(p, indent=1))
    (d / "services.json").write_text(json.dumps(
        {"kind": "List", "items": [x for x in docs if x.get("kind") == "Service"]}, indent=1))
    cms = {x["metadata"]["name"]: x for x in docs if x.get("kind") == "ConfigMap"}
    (d / "config/gnb.yaml").write_text(Path(gnb_yaml).read_text() if gnb_yaml
                                       else cms["nextgsim-configs"]["data"]["gnb.yaml"])
    (d / "config/smf.yaml").write_text(cms["nextgcore-configs"]["data"]["smf.yaml"])
    ue = f"{REGISTRY}/ue:{SIM_TAG}"
    lines = [f"base=nextgsim-ue:{SIM_TAG}-base base_id=sha256:{'a' * 64}",
             f"image={ue} image_id=sha256:{'b' * 64} iperf3=3.12"]
    for pod in p["items"]:
        for c in pod["status"]["containerStatuses"]:
            lines.append(f"{pod['metadata']['name']} {c['name']} {c['image']} {c['imageID']}")
    (d / "images.txt").write_text("\n".join(lines) + "\n")
    (d / "nr-cli.status").write_text("skipped: the invalid arm's gNB does not run\n" if kind == "invalid" else "ok\n")


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__.splitlines()[2].strip())
    arm(*sys.argv[1:])
