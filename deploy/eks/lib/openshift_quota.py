#!/usr/bin/env python3
"""PLATFORM=openshift's live quota check (#2561, specs/deploy-platforms.md §10):
whether the render fits what the project's ResourceQuotas have left.

    openshift_quota.py <render> <resourcequotas.json> <our-pods.json>
    openshift_quota.py --self-test

<render> is the final render (after lib/openshift_postrender.py, so every
container has limits). <resourcequotas.json> is `kubectl get resourcequota -o
json` of the project; <our-pods.json> is `kubectl get pods -o json` of the pods
an earlier deploy of ours runs (label app.kubernetes.io/part-of in nextg,
nextgcore, nextgsim, nextg-epc), which this deploy replaces.

For each ResourceQuota and each of limits.cpu and limits.memory it sets a
hard value for: used - ours + render <= hard. "ours" counts our pods that are
not Succeeded or Failed. Every number is printed. Exit 0 when each fits, 1
naming each quota and resource that does not, 2 on unreadable input.

The static budget in openshift_postrender.py (OPENSHIFT_QUOTA_CPU/_MEMORY)
cannot see other tenants' pods (an in-cluster build held 6 CPU / 24Gi of a 16 /
64Gi quota on 2026-12-21); this reads what the quota itself counts. It does
not model a rolling update's surge: the static budget leaves room for that.
"""
import json
import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from openshift_postrender import cpu, memory, pod_limits, pod_spec, replicas  # noqa: E402

RESOURCES = (("limits.cpu", cpu, lambda v: f"{v / 1000:g}"),
             ("limits.memory", memory, lambda v: f"{v / 2**30:.2f}Gi"))


def render_limits(docs):
    """(millicores, bytes) the render's pods charge the quota."""
    mc = mb = 0.0
    for d in docs:
        if not isinstance(d, dict):
            continue
        spec = pod_spec(d)
        if spec is not None:
            c, m = pod_limits(spec)
            mc += c * replicas(d)
            mb += m * replicas(d)
    return mc, mb


def pod_spec_limits(spec):
    """pod_limits for a live pod, whose containers may lack a limit (counted 0)."""
    def filled(cs):
        out = []
        for c in cs or []:
            lim = (c.get("resources") or {}).get("limits") or {}
            out.append({"name": c.get("name"), "resources": {"limits": {
                "cpu": lim.get("cpu", "0"), "memory": lim.get("memory", "0")}}})
        return out
    return pod_limits({"containers": filled(spec.get("containers")),
                       "initContainers": filled(spec.get("initContainers"))})


def ours(pods):
    mc = mb = 0.0
    for p in pods.get("items") or []:
        if (p.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
            continue
        c, m = pod_spec_limits(p.get("spec") or {})
        mc += c
        mb += m
    return mc, mb


def check(docs, quotas, pods):
    """(ok, lines): one line per quota and resource it sets a hard value for."""
    want = render_limits(docs)
    mine = ours(pods)
    ok, lines = True, []
    for q in quotas.get("items") or []:
        name = q["metadata"]["name"]
        hard = (q.get("status") or {}).get("hard") or q["spec"].get("hard") or {}
        used = (q.get("status") or {}).get("used") or {}
        for i, (res, parse, show) in enumerate(RESOURCES):
            if res not in hard:
                continue
            h, u = parse(hard[res]), parse(used.get(res, "0"))
            total = u - mine[i] + want[i]
            fits = total <= h
            ok &= fits
            lines.append(f"ResourceQuota/{name} {res}: used {show(u)} - ours {show(mine[i])} "
                         f"+ render {show(want[i])} = {show(total)} of {show(h)}"
                         + ("" if fits else ": EXCEEDED"))
    if not lines:
        lines.append("no ResourceQuota sets limits.cpu or limits.memory in the project")
    return ok, lines


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) != 4:
        sys.stderr.write(__doc__)
        return 2
    try:
        with open(argv[1]) as f:
            docs = list(yaml.safe_load_all(f))
        with open(argv[2]) as f:
            quotas = json.load(f)
        with open(argv[3]) as f:
            pods = json.load(f)
        ok, lines = check(docs, quotas, pods)
    except (OSError, ValueError, KeyError, yaml.YAMLError) as e:
        print(f"openshift_quota: unreadable input: {e}", file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    return 0 if ok else 1


# --- self-test -----------------------------------------------------------------------------

def self_test():
    import unittest

    def dep(name, cpu_lim, mem_lim, n=1, init=None):
        spec = {"containers": [{"name": name, "resources": {"limits": {"cpu": cpu_lim, "memory": mem_lim}}}]}
        if init:
            spec["initContainers"] = [{"name": "i", "resources": {"limits": {"cpu": init[0], "memory": init[1]}}}]
        return {"kind": "Deployment", "metadata": {"name": name},
                "spec": {"replicas": n, "template": {"spec": spec}}}

    def quota(name, hard, used):
        return {"metadata": {"name": name}, "spec": {"hard": hard},
                "status": {"hard": hard, "used": used}}

    def pod(cpu_lim, mem_lim, phase="Running"):
        return {"spec": {"containers": [{"name": "c", "resources": {"limits": {"cpu": cpu_lim, "memory": mem_lim}}}]},
                "status": {"phase": phase}}

    render = [dep("amf", "2", "4Gi"), dep("smf", "500m", "1Gi", n=2), {"kind": "Service", "metadata": {"name": "s"}}]
    hard = {"limits.cpu": "16", "limits.memory": "64Gi"}

    class Quota(unittest.TestCase):
        def test_render_sum_counts_replicas_and_skips_non_pods(self):
            self.assertEqual(render_limits(render), (3000.0, 6 * 2**30))

        def test_init_container_counts_when_larger(self):
            self.assertEqual(render_limits([dep("x", "100m", "64Mi", init=("1", "1Gi"))]), (1000.0, 2**30))

        def test_fits(self):
            ok, lines = check(render, {"items": [quota("q", hard, {"limits.cpu": "6", "limits.memory": "24Gi"})]},
                              {"items": []})
            self.assertTrue(ok)
            self.assertEqual(lines[0], "ResourceQuota/q limits.cpu: used 6 - ours 0 + render 3 = 9 of 16")
            self.assertEqual(lines[1], "ResourceQuota/q limits.memory: used 24.00Gi - ours 0.00Gi "
                                       "+ render 6.00Gi = 30.00Gi of 64.00Gi")

        def test_another_tenant_leaves_too_little(self):
            ok, lines = check(render, {"items": [quota("q", hard, {"limits.cpu": "14", "limits.memory": "24Gi"})]},
                              {"items": []})
            self.assertFalse(ok)
            self.assertTrue(lines[0].endswith("= 17 of 16: EXCEEDED"), lines[0])
            self.assertFalse(lines[1].endswith("EXCEEDED"))

        def test_our_running_pods_are_replaced_not_counted_twice(self):
            used = {"limits.cpu": "14", "limits.memory": "24Gi"}
            pods = {"items": [pod("2", "4Gi"), pod("1", "2Gi"), pod("8", "8Gi", phase="Succeeded")]}
            ok, lines = check(render, {"items": [quota("q", hard, used)]}, pods)
            self.assertTrue(ok, lines)
            self.assertEqual(lines[0], "ResourceQuota/q limits.cpu: used 14 - ours 3 + render 3 = 14 of 16")

        def test_a_live_pod_without_limits_counts_zero(self):
            p = {"spec": {"containers": [{"name": "c"}]}, "status": {"phase": "Running"}}
            self.assertEqual(ours({"items": [p]}), (0.0, 0.0))

        def test_each_quota_is_checked_and_named(self):
            small = quota("small", {"limits.cpu": "2"}, {"limits.cpu": "0"})
            ok, lines = check(render, {"items": [quota("q", hard, {}), small]}, {"items": []})
            self.assertFalse(ok)
            self.assertEqual(len(lines), 3)
            self.assertTrue(lines[2].startswith("ResourceQuota/small limits.cpu:") and lines[2].endswith("EXCEEDED"))

        def test_no_limits_quota_passes_and_says_so(self):
            ok, lines = check(render, {"items": [quota("pods-only", {"pods": "10"}, {})]}, {"items": []})
            self.assertTrue(ok)
            self.assertEqual(lines, ["no ResourceQuota sets limits.cpu or limits.memory in the project"])

        def test_cli_exit_codes(self):
            import subprocess
            import tempfile
            d = tempfile.mkdtemp()
            r, q, p = (os.path.join(d, n) for n in ("r.yaml", "q.json", "p.json"))
            with open(r, "w") as f:
                yaml.safe_dump_all(render, f)
            with open(p, "w") as f:
                json.dump({"items": []}, f)
            for used, want in (({"limits.cpu": "1"}, 0), ({"limits.cpu": "15"}, 1)):
                with open(q, "w") as f:
                    json.dump({"items": [quota("q", hard, used)]}, f)
                out = subprocess.run([sys.executable, os.path.abspath(__file__), r, q, p],
                                     capture_output=True, text=True)
                self.assertEqual(out.returncode, want, out.stdout + out.stderr)
            with open(q, "w") as f:
                f.write("not json")
            out = subprocess.run([sys.executable, os.path.abspath(__file__), r, q, p],
                                 capture_output=True, text=True)
            self.assertEqual(out.returncode, 2)
            self.assertIn("unreadable input", out.stderr)

    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(Quota))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
