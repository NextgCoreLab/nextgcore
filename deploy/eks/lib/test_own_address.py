"""A script asks an NF at 127.0.0.1 only when that NF listens there (#3904).

The AMF, AUSF, BSF, NSSF, PCF, SMF, UDM and UDR of k8s/ listen on the address of their pod, and
`curl http://127.0.0.1:7777` in such a pod is refused. A stub kubectl does not show that. So each
script with such a URL is in ASKS_LOOPBACK, with how many it has and whom it asks, and the render
of its overlay has to show that this NF listens on 127.0.0.1 or on every address. lib/own-sbi.sh
asks an NF at the address of its pod, which is always right.

And a script reads a log to its end: `kubectl logs ... | grep -q` ends grep at the first match, kubectl
fails with a broken pipe when the log is longer than the pipe holds, and with pipefail the line counts
as missing. A stub with a short log does not show that either. The same goes for what curl reads.

    cd deploy/eks/lib && python3 -m unittest -v test_own_address

CI runs it with test_overlay_netns.
"""

import functools
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

import yaml

EKS = pathlib.Path(__file__).resolve().parent.parent
OVERLAYS = EKS / "overlays"
LOOPBACK_SBI = re.compile(r"(?:127\.0\.0\.1|localhost):7777\b")
# A log or an answer of curl into `grep -q`, but not in an `sh -c "..."`, which has no pipefail.
LEAVES_LOG = re.compile(r"^(?!\s*#)(?!.*\bsh -c [\"'][^|\n]*\|).*\b(?:log_of|logs|logs_of|\w+_log|since_\w+|curl)\b"
                        r"[^|\n]*\|\s*grep\s+-\w*q", re.M)
# script: (lines with such a URL, the deployment/container of each NF that they ask)
ASKS_LOOPBACK = {
    "demo-d440c-nwdaf-paging/scenario.sh": (1, ["nwdaf/nwdaf"]),
    "demo-d441a-congestion-loop/scenario.sh": (1, ["nwdaf/nwdaf"]),
    "demo-d441c-amf-mobility/scenario.sh": (2, ["nwdaf/nwdaf"]),
    "demo-d445e-nwdaf-hfl/scenario.sh": (1, ["nwdaf-fl-server/nwdaf", "nwdaf-fl-c1/nwdaf"]),
    "demo-d446c-agent-oauth/scenario.sh": (1, ["nwdaf/nwdaf"]),
    "verify-ausf/scenario.sh": (1, ["ausf-verify/ausf"]),
    "verify-dccf/scenario.sh": (1, ["dccf/dccf"]),
    "verify-exposure/ees.sh": (1, ["ees/ees"]),
    "verify-lmf/scenario.sh": (1, ["lmf/lmf"]),
    "verify-n2/scenario.sh": (1, ["mbsmf/mbsmf"]),
    "verify-n32/scenario.sh": (1, ["sepp-home/sepp"]),
    "verify-nrf/scenario.sh": (1, ["nrf-verify/nrf"]),
    "verify-nssf/scenario.sh": (2, ["nssf-verify/nssf"]),
    "verify-nwdaf/scenario.sh": (1, ["nwdaf/nwdaf"]),
    "verify-pin/scenario.sh": (1, ["pin/pin"]),
}


def leaves_log(text):
    """The commands that do, each on one line: a pipe often stands on a line of its own."""
    return LEAVES_LOG.findall(re.sub(r"[ \t]*\\\n[ \t]*", " ", text))


def uses(text):
    """How many lines ask an SBI at 127.0.0.1, without the comment lines."""
    return sum(1 for line in text.splitlines()
               if not line.lstrip().startswith("#") and LOOPBACK_SBI.search(line))


@functools.lru_cache(maxsize=None)
def render(overlay):
    out = subprocess.run(["kubectl", "kustomize", str(OVERLAYS / overlay)], check=True, capture_output=True)
    return [d for d in yaml.load_all(out.stdout, getattr(yaml, "CSafeLoader", yaml.SafeLoader)) if d]


def words(container):
    return [str(w) for key in ("command", "args") for w in container.get(key) or []]


def listens(docs, where):
    """The SBI address of DEPLOYMENT/CONTAINER: "pod", what is configured, or None if not found."""
    deployment, name = where.split("/")
    pods = [d["spec"]["template"]["spec"] for d in docs
            if d["kind"] == "Deployment" and d["metadata"]["name"] == deployment]
    found = [(p, c) for p in pods for c in p["containers"] if c["name"] == name]
    if not found:
        return None
    pod, container = found[0]
    given = re.search(r"--sbi-addr[\s=]+(\S+)", " ".join(words(container)))
    if given:
        return "pod" if "POD_IP" in given[1] else given[1]
    nf = re.sub(r"-\d+$", "", name).upper()
    for env in container.get("env") or []:
        if env["name"] == f"{nf}_SBI_ADDR":
            return env.get("value") or "pod"
    # An init container that writes the pod's address over the wildcard in the configuration.
    if any("$POD_IP" in w and "address:" in w for c in pod.get("initContainers") or [] for w in words(c)):
        return "pod"
    file = re.search(r"(?:^|\s)-c\s+(\S+)", " ".join(words(container)))
    file = file[1] if file else f"/etc/nextgcore/{name}.yaml"
    volumes = {v["name"]: (v.get("configMap") or {}).get("name") for v in pod.get("volumes") or []}
    maps = {d["metadata"]["name"]: d.get("data") or {} for d in docs if d["kind"] == "ConfigMap"}
    for mount in container.get("volumeMounts") or []:
        path, data = mount["mountPath"], maps.get(volumes.get(mount["name"]), {})
        key = mount.get("subPath") if path == file else os.path.basename(file)
        if file.startswith(path) and key in data:
            server = yaml.safe_load(data[key])[nf.lower()]["sbi"]["server"]
            return server[0]["address"]
    return None


class OwnAddress(unittest.TestCase):
    def test_the_pattern(self):
        self.assertEqual(uses('curl http://127.0.0.1:7777/x\nB=http://localhost:7777\n'), 2)
        self.assertEqual(uses('# at 127.0.0.1:7777\ncurl http://127.0.0.1:7779/x\ncurl http://udm:7777/x\n'
                              'curl --resolve nrf:7777:127.0.0.1 https://nrf:7777/x\n'), 0)

    def test_what_the_nfs_of_k8s_listen_on(self):
        docs = render("verify-lmf")
        seen = {nf: listens(docs, f"{nf}/{nf}")
                for nf in ("amf", "ausf", "bsf", "nssf", "pcf", "smf", "udm", "udr", "nrf", "lmf")}
        self.assertEqual({nf for nf, a in seen.items() if a == "pod"},
                         {"amf", "ausf", "bsf", "nssf", "pcf", "smf", "udm", "udr"}, seen)
        self.assertEqual({seen["nrf"], seen["lmf"]}, {"0.0.0.0"}, seen)
        self.assertEqual(listens(render("verify-ausf"), "ausf-verify/ausf"), "127.0.0.1")
        self.assertEqual(listens(render("demo-d441c-amf-mobility"), "nwdaf/nwdaf"), "0.0.0.0")
        self.assertIsNone(listens(docs, "nothing/nothing"))

    def test_scripts(self):
        files = [p for d in ("overlays", "components", "profiles", "platforms", "lib") for p in (EKS / d).rglob("*")
                 if p.suffix in (".sh", ".pl") and not p.name.startswith("test")]
        name = {p: str(p.relative_to(OVERLAYS if OVERLAYS in p.parents else EKS)) for p in files}
        found = {name[p]: n for p in files if (n := uses(p.read_text()))}
        self.assertEqual(found, {k: n for k, (n, _) in ASKS_LOOPBACK.items()},
                         "ask the NF with own_sbi (lib/own-sbi.sh), or name it in ASKS_LOOPBACK")
        for script, (_, nfs) in ASKS_LOOPBACK.items():
            for nf in nfs:
                with self.subTest(script=script, nf=nf):
                    self.assertIn(listens(render(script.split("/")[0]), nf), ("0.0.0.0", "127.0.0.1"),
                                  f"{nf} does not listen on 127.0.0.1: use own_sbi (lib/own-sbi.sh)")

    def test_a_log_is_read_to_its_end(self):
        self.assertTrue(LEAVES_LOG.search('  log_of smf | grep -qE -- "$2"'))
        self.assertTrue(LEAVES_LOG.search("  on amf curl -sf http://127.0.0.1:9090/metrics 2>/dev/null | grep -qx 'up 1'"))
        self.assertTrue(leaves_log("  on smf curl -sf http://127.0.0.1:9090/metrics 2>/dev/null \\\n    | grep -qx 'up 1'\n"))
        self.assertFalse(leaves_log("curl -sf http://127.0.0.1:9090/metrics \\\n  | grep -x 'up 1' >/dev/null\n"))
        self.assertFalse(LEAVES_LOG.search('# never `logs | grep -q`\nlog_of smf | grep x >/dev/null\n'
                                           'curl -s http://127.0.0.1:9090/metrics | grep -x "up 1" >/dev/null\n'
                                           'wait_for 9 sh -c "kubectl logs deploy/smf | grep -q x"'))
        for p in [*EKS.rglob("*.sh"), *(EKS.parent.parent / "k8s").rglob("*.sh")]:
            if not p.name.startswith("test"):
                self.assertEqual(leaves_log(p.read_text()), [], f"{p}: use `grep ... >/dev/null`")
        line = next(x for x in (EKS / "lib/verify.sh").read_text().splitlines() if x.startswith("in_log()"))
        long = "set -o pipefail\nlog_of() { echo found; seq 200000; }\n" + line + "\n"
        self.assertEqual(subprocess.run(["bash", "-c", long + "in_log smf found"]).returncode, 0)
        self.assertEqual(subprocess.run(["bash", "-c", long + "in_log smf missing"]).returncode, 1)

    def test_metrics(self):
        """The scripts read /metrics at 127.0.0.1:9090, the default address of every NF."""
        for overlay in sorted(p.parent.name for p in OVERLAYS.glob("*/scenario.sh")):
            for d in render(overlay):
                if d["kind"] != "Deployment":
                    continue
                for c in d["spec"]["template"]["spec"]["containers"]:
                    for env in c.get("env") or []:
                        if env["name"] == "NEXTGCORE_METRICS_BIND":
                            self.assertIn(env.get("value"), ("0.0.0.0", "127.0.0.1"), f"{overlay}: {c['name']}")

    def test_own_sbi(self):
        """The request goes to the first address of the pod, and the body only when it is asked for."""
        with tempfile.TemporaryDirectory() as t:
            stubs = {"kubectl": 'echo "kubectl $1 $2 $3" >&2\nwhile [ "$1" != -- ]; do shift; done; shift; exec "$@"',
                     "hostname": '[ "$*" = -i ] && echo "10.0.0.9 fd00::9"',
                     "curl": 'printf "%s\\n" "$@"; case "$*" in *@-*) cat ;; esac'}
            for name, text in stubs.items():
                path = pathlib.Path(t, name)
                path.write_text(f"#!/bin/sh\n{text}\n")
                path.chmod(0o755)

            def ask(call):
                script = f'set -uo pipefail; K=(kubectl); source "{EKS}/lib/own-sbi.sh"; {call}'
                r = subprocess.run(["bash", "-c", script], input="the body", text=True, check=True,
                                   capture_output=True, env={**os.environ, "PATH": f"{t}:{os.environ['PATH']}"})
                return r.stderr.strip(), r.stdout.splitlines()

            self.assertEqual(ask("own_sbi udm 'a/b?c=d e' -d '{\"x\": 1}'"),
                             ("kubectl exec deploy/udm -c",
                              ["-s", "--http2-prior-knowledge", "-d", '{"x": 1}', "http://10.0.0.9:7777/a/b?c=d e"]))
            who, said = ask("own_sbi amf x --data-binary @-")
            self.assertEqual((who, said[-1]), ("kubectl exec -i deploy/amf", "the body"))


if __name__ == "__main__":
    unittest.main()
