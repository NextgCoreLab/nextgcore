#!/usr/bin/env python3
"""Checks one render of PROFILE=interworking; test-render.sh calls it.

    check_render.py <platform> <n26: true|false> <directory with iwk.yaml, 5g.yaml, epc.yaml>
"""
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "lib"))
from openshift_postrender import WORKLOADS, containers, pod_labels, pod_spec, privileges  # noqa: E402

platform, n26, tmp = sys.argv[1], sys.argv[2] == "true", sys.argv[3]


def load(name):
    with open(os.path.join(tmp, name)) as f:
        return [d for d in yaml.safe_load_all(f) if d]


docs = load("iwk.yaml")
namespace = "some-project" if platform == "openshift" else "nextg-interworking"
deployments = {d["metadata"]["name"]: d for d in docs if d["kind"] == "Deployment"}
services = {d["metadata"]["name"]: d for d in docs if d["kind"] == "Service"}
configs = {d["metadata"]["name"]: d["data"] for d in docs if d["kind"] == "ConfigMap"}


def env(name):
    pod = pod_spec(deployments[name])
    return {e["name"]: e.get("value") for e in pod["containers"][0].get("env") or []}


# One core: the NFs of both, each once, in one namespace.
core = {"nrf", "ausf", "udm", "udr", "pcf", "nssf", "bsf", "amf", "smf", "upf", "gnb", "ue",
        "hss", "mme", "sgwc", "sgwu", "enb", "lte-ue"}
seen = [d["metadata"]["name"] for d in docs if d["kind"] == "Deployment"]
assert len(seen) == len(set(seen)), seen
assert set(seen) - {"grafana", "jaeger", "prometheus", "mongodb-exporter"} == core, seen
assert [d["metadata"]["name"] for d in docs if d["kind"] == "StatefulSet"] == ["mongodb"]
assert {d["metadata"].get("namespace", namespace) for d in docs if d["kind"] != "Namespace"} == {namespace}
names = set(re.findall(r"\.([a-z0-9-]+)\.svc\.cluster\.local", yaml.safe_dump_all(docs)))
assert names == {namespace}, names

# The gateways of the EPC are the SMF and the UPF.
for service, nf in (("pgwc", "smf"), ("pgwu", "upf")):
    assert services[service]["spec"]["selector"] == {"app.kubernetes.io/name": nf}, service
    assert services[service]["spec"]["clusterIP"] == "None", service

# The switch, on every side together.
assert env("mme").get("MME_N26_INTERWORKING") == ("1" if n26 else None)
assert env("amf").get("AMF_N26_INTERWORKING") == ("1" if n26 else None)
assert env("smf").get("SMF_EPS_INTERWORKING") == ("1" if n26 else None)
assert n26 or not [e for e in env("amf") if e.startswith("AMF_N26_")]
# With and without N26.
assert env("smf")["SMF_UDM"] == "1" and env("smf")["SMF_PGW_FQDN"]

# A tenant of OpenShift cannot label a node, so no pod waits for a labelled one there (#3836).
for name in ("epc.yaml", "iwk.yaml"):
    bound = [d["metadata"]["name"] for d in load(name) if d["kind"] == "Deployment"
             and "nextg.io/dataplane" in (pod_spec(d).get("nodeSelector") or {})]
    assert not bound if platform == "openshift" else "sgwu" in bound, (name, bound)

# The HSS is an NF of the 5GC, with a certificate of its own.
assert env("hss")["HSS_NRF_URI"] == f"https://nrf.{namespace}.svc.cluster.local:7777"
tls = [v["secret"] for v in pod_spec(deployments["hss"])["volumes"] if v["name"] == "sbi-tls"]
assert tls[0]["secretName"] == "nf-tls-hss" and not tls[0].get("optional"), tls
mounts = [m["mountPath"] for m in pod_spec(deployments["hss"])["containers"][0]["volumeMounts"] if m["name"] == "sbi-tls"]
assert mounts == [os.path.dirname(env("hss")["NEXTGCORE_NRF_TLS_CLIENT_CERT"])], mounts
assert "envFrom" not in pod_spec(deployments["hss"])["containers"][0]

# Both UEs are the same subscriber, so one of them runs.
assert deployments["lte-ue"]["spec"]["replicas"] == 0 and deployments["ue"]["spec"].get("replicas", 1) == 1
data = {k: v for c in configs.values() for k, v in c.items()}
nr, lte = yaml.safe_load(data["ue.yaml"]), yaml.safe_load(data["lte-ue.yaml"])
assert nr["supi"]["value"] == lte["subscriber"]["imsi"], "the UEs have different subscribers"
assert (nr["key"], nr["op"]) == (lte["subscriber"]["key"], lte["subscriber"]["op"])


def privilege(render):
    return {(d["metadata"]["name"], why) for d in render if d["kind"] in WORKLOADS
            for why in privileges(pod_spec(d))}


# No more privilege than the two profiles that this one is made of.
more = privilege(docs) - privilege(load("5g.yaml")) - privilege(load("epc.yaml"))
assert not more, more

# What epc-run.sh makes of it, where only the Services of the render resolve.
address = {name: f"10.9.0.{i}" for i, name in enumerate(sorted(deployments), 1)}
resolves = {}
for name, s in services.items():
    for nf, d in deployments.items():
        if all(pod_labels(d).get(k) == v for k, v in s["spec"]["selector"].items()):
            resolves[f"{name}.{namespace}.svc.cluster.local"] = address[nf]
stub = os.path.join(tmp, "bin")
os.makedirs(stub, exist_ok=True)


def tool(name, text):
    path = os.path.join(stub, name)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + text)
    os.chmod(path, 0o755)


tool("getent", 'case "$2" in\n' + "".join(f"  {n}) echo '{a} {n}' ;;\n" for n, a in resolves.items())
     + '  *) echo "no Service $2" >&2; kill "$PPID" ;;\nesac\n')
if subprocess.run(["sed", "--version"], capture_output=True).returncode:
    # BSD sed wants a suffix after -i.
    tool("sed", 'if [ "$1" = -i ]; then shift; exec /usr/bin/sed -i "" "$@"; fi\nexec /usr/bin/sed "$@"\n')


def start(name):
    """The environment, the config directory and the recorded peers of this pod."""
    pod = pod_spec(deployments[name])
    c = pod["containers"][0]
    root = os.path.join(tmp, f"pod-{platform}-{n26}-{name}")
    os.makedirs(root)
    volumes = {v["name"]: v for v in pod["volumes"]}
    script = None
    for m in c["volumeMounts"]:
        cm = volumes[m["name"]].get("configMap")
        if not cm or not m["mountPath"].startswith("/epc/"):
            continue
        where = os.path.join(root, os.path.basename(m["mountPath"]))
        os.makedirs(where)
        for i in cm.get("items") or [{"key": k, "path": k} for k in configs[cm["name"]]]:
            with open(os.path.join(where, i["path"]), "w") as f:
                f.write(configs[cm["name"]][i["key"]])
        if m["mountPath"] == "/epc/scripts":
            script = os.path.join(where, "epc-run.sh")
    with open(script) as f:
        text = f.read()
    text = text.replace("/epc/templates", f"{root}/templates").replace("/run/epc", f"{root}/run")
    with open(script, "w") as f:
        f.write(text)
    self_name = (c["command"] + (c.get("args") or []))[2]
    run = subprocess.run(["sh", script, self_name, "env"], capture_output=True, text=True, timeout=60,
                         env={"PATH": stub + os.pathsep + os.environ["PATH"], "POD_IP": address[name],
                              "POD_NAMESPACE": namespace, **{k: v for k, v in env(name).items() if v}})
    assert run.returncode == 0, (name, run.stderr)
    with open(f"{root}/run/peers") as f:
        peers = dict(line.split() for line in f)
    return dict(line.split("=", 1) for line in run.stdout.splitlines() if "=" in line), f"{root}/run/cfg", peers


started = {n: start(n) for n, d in deployments.items()
           if "/epc/scripts/epc-run.sh" in (pod_spec(d)["containers"][0].get("command") or [])}
assert set(started) == {"hss", "mme", "sgwc", "sgwu", "enb", "lte-ue"}, sorted(started)

variables, cfg, peers = started["mme"]
with open(f"{cfg}/mme.yaml") as f:
    mme = yaml.safe_load(f)["mme"]
assert mme["gtpc"]["client"] == {"sgwc": [{"address": address["sgwc"]}], "smf": [{"address": address["smf"]}]}
if n26:
    assert mme["n26"] == {"server": [{"address": address["mme"], "port": 2124}],
                          "client": {"amf": [{"address": f"amf.{namespace}.svc.cluster.local", "port": 2123}]}}, mme["n26"]
    amf = {e["name"]: e for e in pod_spec(deployments["amf"])["containers"][0]["env"]}
    assert amf["AMF_N26_ADDR"]["valueFrom"]["fieldRef"]["fieldPath"] == "status.podIP"
    assert amf["AMF_N26_PORT"]["value"] == "2123"
    host, port = amf["AMF_N26_MME_ADDR"]["value"].split(":")
    assert (resolves[host], port) == (address["mme"], "2124"), (host, port)
    # The names give the pods' own addresses, which N26 messages come from.
    for service in ("amf", "mme"):
        assert services[service]["spec"]["clusterIP"] == "None", service
else:
    assert "n26" not in mme, mme
# No pod of one system restarts for a new address of the other's.
assert "amf" not in peers, peers
probe = pod_spec(deployments["amf"])["containers"][0]["livenessProbe"]
assert "epc-peers-check" not in str(probe), probe
assert started["sgwc"][0]["SGWC_PGW_S5C"] == address["smf"]
