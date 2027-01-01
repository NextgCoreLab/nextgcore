"""Two NFs in one pod must not listen on the same port.

The containers of a pod share its addresses. Every NF has /metrics on 127.0.0.1:9090 and its SBI on
port 7777 if nothing else is set, and under the production profile an NF that cannot bind its
/metrics does not start. Each render has to show other ports for the second NF of a pod.

Kubernetes makes NRF_METRICS_PORT=tcp://<address>:9090 from the Service nrf-metrics. An NF takes
such a value for its default port, and so does this check.

Not seen here: a container whose command is not the NF (`sleep infinity`), where a script starts it.

    cd deploy/eks/lib && python3 -m unittest -v test_pod_ports

CI runs it with test_overlay_netns.
"""

import os
import pathlib
import re
import shutil
import subprocess
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
WILDCARD = ("0.0.0.0", "::", "[::]")


def load(text):
    return [d for d in yaml.load_all(text, getattr(yaml, "CSafeLoader", yaml.SafeLoader)) if d]


def metrics_setting(nf):
    """(variable, default port) of the /metrics of an NF, from its source; None without one."""
    text = "".join(p.read_text() for p in (ROOT / f"src/bins/nextgcore-{nf}d/src").rglob("*.rs"))
    found = set(re.findall(r'"([A-Z]+_METRICS_(?:PORT|ADDR))"', text))
    assert len(found) < 2, (nf, found)
    default = re.search(r"DEFAULT_METRICS_PORT: u16 = (\d+)", text)
    return (found.pop(), int(default[1]) if default else 9090) if found else None


METRICS = {nf: metrics_setting(nf)
           for nf in (p.name[len("nextgcore-"):-1] for p in (ROOT / "src/bins").glob("nextgcore-*d"))}


def nf_of(container):
    """The NF that a container runs, or None."""
    name = container["image"].split("/")[-1].split("@")[0].split(":")[0]
    command = " ".join(map(str, container.get("command") or ["nf-binary"]))
    words = command + " " + " ".join(map(str, container.get("args") or []))
    return name if name in METRICS and "nf-binary" in words else None


def configured(docs, pod, container, nf, path):
    """The first SBI listener of the configuration file of a container: {} if there is none."""
    sources = {v["name"]: (v.get("configMap") or {}).get("name") for v in pod.get("volumes") or []}
    maps = {d["metadata"]["name"]: d.get("data") or {} for d in docs if d["kind"] == "ConfigMap"}
    for mount in container.get("volumeMounts") or []:
        data = maps.get(sources.get(mount["name"]), {})
        key = mount.get("subPath") if mount["mountPath"] == path else os.path.basename(path)
        if path.startswith(mount["mountPath"]) and key in data:
            sbi = ((yaml.safe_load(data[key]) or {}).get(nf) or {}).get("sbi") or {}
            return (sbi.get("server") or [{}])[0]
    return {}


def listeners(docs, pod, container):
    """[(what, address, port)] of an NF container."""
    nf = nf_of(container)
    if not nf:
        return []
    env = {e["name"]: str(e.get("value") or "") for e in container.get("env") or []}
    words = " ".join(map(str, container.get("args") or []))

    def option(name):
        found = re.search(rf"(?:^|\s)(?:{name})[\s=]+(\S+)", words)
        return found and found[1]

    file = configured(docs, pod, container, nf, option("-c|--config") or "/etc/nextgcore/nf.yaml")
    out = [("SBI", option("--sbi-addr") or str(file.get("address") or "0.0.0.0"),
            int(option("--sbi-port") or file.get("port") or 7777))]
    if option("--n32-port"):
        out.append(("N32", option("--n32-addr") or "0.0.0.0", int(option("--n32-port"))))
    if METRICS[nf]:
        name, default = METRICS[nf]
        host, port = env.get("NEXTGCORE_METRICS_BIND") or "127.0.0.1", env.get(name, "")
        if name.endswith("_ADDR") and re.fullmatch(r"\S+:\d+", port):
            host, _, port = port.rpartition(":")
        out.append(("/metrics", host, int(port) if port.isdigit() else default))
    return out


def clashes(docs):
    """One line for each two listeners of a pod that cannot both be there."""
    bad = []
    for d in docs:
        spec = d.get("spec") or {}
        if d["kind"] == "CronJob":
            spec = spec["jobTemplate"]["spec"]
        pod = spec if d["kind"] == "Pod" else (spec.get("template") or {}).get("spec")
        if not pod:
            continue
        sidecars = [c for c in pod.get("initContainers") or [] if c.get("restartPolicy") == "Always"]
        seen = []
        for c in [*sidecars, *(pod.get("containers") or [])]:
            for what, address, port in listeners(docs, pod, c):
                for name, other, where, taken in seen:
                    if port == taken and (address == where or address in WILDCARD or where in WILDCARD):
                        bad.append(f"{d['metadata']['name']}: {other} of {name} and {what} of {c['name']}: port {port}")
                seen.append((c["name"], what, address, port))
    return bad


def pod_of(*containers, data=None):
    volumes = [{"name": "config", "configMap": {"name": "cm"}}]
    return [{"kind": "ConfigMap", "metadata": {"name": "cm"}, "data": data or {}},
            {"kind": "Deployment", "metadata": {"name": "p"},
             "spec": {"template": {"spec": {"volumes": volumes, "containers": list(containers)}}}}]


def nf(image, *args, **env):
    return {"name": image, "image": f"nextgcore-rust/{image}:latest", "args": list(args),
            "volumeMounts": [{"name": "config", "mountPath": "/etc/nextgcore"}],
            "env": [{"name": k, "value": v} for k, v in env.items()]}


class PodPorts(unittest.TestCase):
    def test_the_settings_of_the_programs(self):
        self.assertEqual(METRICS["nrf"], ("NRF_METRICS_PORT", 9090))
        self.assertEqual(METRICS["ucmf"], ("UCMF_METRICS_ADDR", 9096))
        self.assertIsNone(METRICS["scp"])

    def test_metrics(self):
        sepp, other = nf("sepp", "--n32-port", "7778"), ("--sbi-port", "7443")
        both = ["p: /metrics of sepp and /metrics of nrf: port 9090"]
        self.assertEqual(clashes(pod_of(sepp, nf("nrf", *other))), both)
        self.assertEqual(clashes(pod_of(sepp, nf("nrf", *other, NRF_METRICS_PORT="tcp://10.0.0.1:9090"))), both)
        self.assertEqual(clashes(pod_of(sepp, nf("nrf", *other, NEXTGCORE_METRICS_BIND="0.0.0.0"))), both)
        self.assertEqual(clashes(pod_of(sepp, nf("nrf", *other, NRF_METRICS_PORT="9091"))), [])
        self.assertEqual(clashes(pod_of(sepp, nf("scp", *other))), [])
        self.assertEqual(clashes(pod_of(sepp, nf("ucmf", *other))), [])
        self.assertEqual(clashes(pod_of(sepp, nf("ucmf", *other, UCMF_METRICS_ADDR="127.0.0.1:9090"))),
                         ["p: /metrics of sepp and /metrics of ucmf: port 9090"])
        self.assertEqual(clashes(pod_of(sepp, {**nf("nrf", *other), "command": ["sleep", "infinity"]})), [])

    def test_sbi(self):
        sepp, metrics = nf("sepp", "--n32-port", "7778"), {"NRF_METRICS_PORT": "9091"}
        both = ["p: SBI of sepp and SBI of nrf: port 7777"]
        self.assertEqual(clashes(pod_of(sepp, nf("nrf", "--sbi-addr", "127.0.0.1", **metrics))), both)
        self.assertEqual(clashes(pod_of(sepp, nf("nrf", "--sbi-port=7778", **metrics))),
                         ["p: N32 of sepp and SBI of nrf: port 7778"])
        data = {"nrf.yaml": "nrf: {sbi: {server: [{address: 127.0.0.1, port: 7443}]}}"}
        self.assertEqual(clashes(pod_of(sepp, nf("nrf", "-c", "/etc/nextgcore/nrf.yaml", **metrics), data=data)), [])
        two = [nf(n, "--sbi-addr", address) for n, address in (("scp", "127.0.0.1"), ("nrf", "127.0.0.2"))]
        self.assertEqual(clashes(pod_of(*two)), [])

    def test_renders(self):
        files = [p for top in ("k8s", "deploy") for p in (ROOT / top).rglob("kustomization.yaml")
                 if not re.search(r"^kind: Component$", p.read_text(), re.M)]
        names = {p.parent.name for p in files}
        self.assertTrue({"k8s", "verify-n32", "5g", "epc"} <= names, names)
        renders = {str(p.parent.relative_to(ROOT)): ["kubectl", "kustomize", "--load-restrictor",
                                                     "LoadRestrictionsNone", str(p.parent)] for p in sorted(files)}
        if shutil.which("helm"):
            renders["helm"] = ["helm", "template", "ci", str(ROOT / "deploy/helm/nextgcore"),
                               "--set", "global.siteId=ci"]
        for name, command in renders.items():
            with self.subTest(render=name):
                r = subprocess.run(command, capture_output=True, text=True)
                if r.returncode and "nextgsim" in r.stderr and not (ROOT.parent / "nextgsim").exists():
                    continue  # a profile with the simulator, and no checkout of it
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(clashes(load(r.stdout)), [])


if __name__ == "__main__":
    unittest.main()
