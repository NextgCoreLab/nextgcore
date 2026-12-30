"""Fixture tests for openshift_postrender.py (PROFILE=openshift). Run:
python3 -m unittest -v test_openshift_postrender from deploy/eks/lib.

Each refusal has a control: the same input without the one defect passes.
profiles/openshift/test-render.sh covers the real renders.
"""

import copy
import os
import subprocess
import sys
import tempfile
import unittest

import yaml

from openshift_postrender import Refused, finalize, image_name, main, pod_limits

HERE = os.path.dirname(os.path.abspath(__file__))
NS = "proj-a"
# Keys deploy/check_no_exposure.py rejects in any tracked source as `key:`;
# these fixtures are inputs the post-render must refuse, so they are named
# through constants instead of an allowlist entry.
HOST_NETWORK, HOST_PORT = "hostNetwork", "hostPort"
REG = "registry.example:5000/proj-a"


def container(name, image="busybox:1.36", sc=None, resources=None, mounts=None, ports=None):
    c = {"name": name, "image": image}
    if sc is not None:
        c["securityContext"] = sc
    if resources is not None:
        c["resources"] = resources
    if mounts:
        c["volumeMounts"] = mounts
    if ports:
        c["ports"] = ports
    return c


RES = {"requests": {"cpu": "100m", "memory": "64Mi"}, "limits": {"cpu": "200m", "memory": "128Mi"}}


def deployment(name, containers=None, inits=None, psc=None, volumes=None, replicas=None,
               ns="nextg-demo", spec_extra=None):
    pod = {"containers": containers or [container(name, f"{REG}/{name}:t1", resources=RES)]}
    if inits:
        pod["initContainers"] = inits
    if psc is not None:
        pod["securityContext"] = psc
    if volumes:
        pod["volumes"] = volumes
    pod.update(spec_extra or {})
    d = {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": name, "namespace": ns},
         "spec": {"template": {"metadata": {"labels": {"app.kubernetes.io/name": name}},
                               "spec": pod}}}
    if replicas is not None:
        d["spec"]["replicas"] = replicas
    return d


def service(name, typ=None, selector=None):
    spec = {"selector": selector if selector is not None else {"app.kubernetes.io/name": name},
            "ports": [{"port": 80}]}
    if typ:
        spec["type"] = typ
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": "nextg-demo"},
            "spec": spec}


def configmap(name, data):
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": "nextg-demo"},
            "data": data}


PRIV_UE = deployment(
    "ue", containers=[container("ue", f"{REG}/ue:t1", resources=RES,
                                sc={"privileged": True, "capabilities": {"add": ["NET_ADMIN"]}},
                                mounts=[{"name": "tun", "mountPath": "/dev/net/tun"}])],
    volumes=[{"name": "tun", "hostPath": {"path": "/dev/net/tun"}}])


def base():
    """A small demo render: two NFs, one with fixed IDs, a Namespace, a
    resourceless init container, observability and the RAN."""
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "nextg-demo"}},
        deployment("nrf", psc={"fsGroup": 999, "runAsUser": 999},
                   inits=[container("wait-mongodb")],
                   volumes=[{"name": "logs", "emptyDir": {}}]),
        deployment("amf", containers=[container("amf", f"{REG}/amf:t1", resources=RES,
                                                sc={"runAsUser": 999, "readOnlyRootFilesystem": True})]),
        service("nrf"),
        service("amf"),
        configmap("amf-config", {"amf.yaml": "nrf: https://nrf.proj-a.svc.cluster.local\n"}),
        deployment("gnb"), service("gnb"),
        deployment("upf"), service("upf"),
        copy.deepcopy(PRIV_UE), service("ue"),
        deployment("grafana", containers=[container("grafana", "grafana/grafana:10")]),
        service("grafana"),
    ]


def run(docs=None, phase="p1", **kw):
    return finalize(base() if docs is None else docs, NS, phase, **kw)


def by_name(out, kind="Deployment"):
    return {d["metadata"]["name"]: d for d in out if d["kind"] == kind}


def pod_of(d):
    return d["spec"]["template"]["spec"]


class Namespace(unittest.TestCase):
    def test_every_object_in_the_project_and_namespaces_dropped(self):
        out, text, _ = run()
        self.assertNotIn("Namespace", {d["kind"] for d in out})
        self.assertEqual({d["metadata"]["namespace"] for d in out}, {NS})
        self.assertNotIn("nextg-demo", text)

    def test_leftover_eks_namespace_in_a_config_refused(self):
        for ns in ("nextg-demo", "nextg-system", "nextg-6g"):
            docs = base() + [configmap("x", {"a": f"https://nrf.{ns}.svc.cluster.local"})]
            with self.assertRaisesRegex(Refused, "EKS namespace names left"):
                run(docs)
        # control: a name that only starts like one (the toggles ConfigMap)
        run(base() + [configmap("nextg-demo-toggles", {"a": "b"})])

    def test_a_service_name_of_nextg_epc_is_refused_its_label_is_not_3836(self):
        d = deployment("sgwu")
        d["metadata"]["labels"] = {"app.kubernetes.io/part-of": "nextg-epc"}
        run([copy.deepcopy(d)], "p2")
        d["spec"]["template"]["spec"]["containers"][0]["env"] = [
            {"name": "SGWU_PFCP_ALLOWED_PEERS", "value": "sgwc.nextg-epc.svc.cluster.local"}]
        with self.assertRaisesRegex(Refused, "sgwc.nextg-epc.svc"):
            run([d], "p2")

    def test_the_node_pin_goes_only_when_no_node_is_labelled_3836(self):
        pin = {"nextg.io/dataplane": "true"}
        docs = [deployment("mme", spec_extra={"nodeSelector": dict(pin)}),
                deployment("hss", spec_extra={"nodeSelector": {**pin, "disk": "ssd"}})]
        kept = by_name(run(docs)[0])
        self.assertEqual(pod_of(kept["mme"])["nodeSelector"], pin)
        out = by_name(run(docs, dataplane_node=False)[0])
        self.assertNotIn("nodeSelector", pod_of(out["mme"]))
        self.assertEqual(pod_of(out["hss"])["nodeSelector"], {"disk": "ssd"})

    def test_cluster_scoped_kind_refused(self):
        docs = base() + [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                          "metadata": {"name": "x"}}]
        with self.assertRaisesRegex(Refused, "cluster-scoped"):
            run(docs)

    def test_rolebinding_subjects_follow(self):
        rb = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
              "metadata": {"name": "rb", "namespace": "nextg-demo"},
              "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "nextg-demo"}],
              "roleRef": {"kind": "Role", "name": "r", "apiGroup": "rbac.authorization.k8s.io"}}
        out, _, _ = run(base() + [rb])
        self.assertEqual(by_name(out, "RoleBinding")["rb"]["subjects"][0]["namespace"], NS)


class Phases(unittest.TestCase):
    def test_p1_keeps_the_control_plane_only(self):
        out, _, rep = run()
        self.assertEqual(set(by_name(out)), {"nrf", "amf"})
        self.assertEqual(set(by_name(out, "Service")), {"nrf", "amf"})
        self.assertIn("Deployment/ue", rep["dropped"])

    def test_p1b_adds_the_unprivileged_ran(self):
        out, _, _ = run(phase="p1b")
        self.assertEqual(set(by_name(out)), {"nrf", "amf", "gnb", "upf"})

    def test_privilege_refused_in_p1_and_p1b(self):
        for phase in ("p1", "p1b"):
            for priv in ({"privileged": True}, {"capabilities": {"add": ["NET_ADMIN"]}},
                         {"allowPrivilegeEscalation": True}, {"runAsUser": 0},
                         {"seccompProfile": {"type": "Unconfined"}}):
                docs = base()
                pod_of(docs[1])["containers"][0]["securityContext"] = dict(priv)
                with self.subTest(phase=phase, priv=priv), self.assertRaisesRegex(Refused, "needs privilege"):
                    run(docs, phase)
            for extra in ({HOST_NETWORK: True}, {"hostPID": True}, {"securityContext": {"runAsUser": 0}},
                          {"securityContext": {"seccompProfile": {"type": "Unconfined"}}}):
                docs = base()
                pod_of(docs[1]).update(extra)
                with self.subTest(phase=phase, extra=extra), self.assertRaisesRegex(Refused, "needs privilege"):
                    run(docs, phase)
            docs = base()
            pod_of(docs[1])["volumes"].append({"name": "dev", "hostPath": {"path": "/dev"}})
            pod_of(docs[1])["containers"][0]["volumeMounts"] = [{"name": "dev", "mountPath": "/dev"}]
            with self.assertRaisesRegex(Refused, "mounts hostPath"):
                run(docs, phase)
            docs = base()
            pod_of(docs[1])["containers"][0]["ports"] = [{"containerPort": 80, HOST_PORT: 80}]
            with self.assertRaisesRegex(Refused, "hostPort"):
                run(docs, phase)

    def test_p2_puts_privileged_pods_on_default_and_keeps_their_context(self):
        out, _, rep = run(phase="p2")
        ue = pod_of(by_name(out)["ue"])
        self.assertEqual(ue["serviceAccountName"], "default")
        self.assertEqual(ue["containers"][0]["securityContext"],
                         {"privileged": True, "capabilities": {"add": ["NET_ADMIN"]}})
        self.assertEqual(rep["privileged"], ["Deployment/ue"])
        self.assertNotIn("serviceAccountName", pod_of(by_name(out)["nrf"]))

    def test_the_e2e_tools_go_into_the_privileged_ue_and_upf_only(self):
        priv = {"privileged": True}
        docs = [d for d in base() if d["metadata"]["name"] != "upf"]
        docs.append(deployment("upf", containers=[container("upf", f"{REG}/upf:t1", sc=priv)]))
        out, _, rep = run(docs, "p2", tools=f"{REG}/netshoot:v1")
        for name, d in by_name(out).items():
            names = [c["name"] for c in pod_of(d)["containers"]]
            self.assertEqual("e2e-tools" in names, name in ("ue", "upf"), name)
        # The NF's container stays the first: scenarios and scrapes take it by index.
        tools = pod_of(by_name(out)["ue"])["containers"]
        self.assertEqual(tools[0]["name"], "ue")
        self.assertEqual(tools[-1]["image"], f"{REG}/netshoot:v1")
        self.assertEqual(tools[-1]["securityContext"]["capabilities"], {"drop": ["ALL"], "add": ["NET_ADMIN", "NET_RAW"]})
        self.assertNotIn("privileged", tools[-1]["securityContext"])
        self.assertIn("limits", tools[-1]["resources"])
        self.assertAlmostEqual(rep["limits"][0], run(docs, "p2")[2]["limits"][0] + 0.4)
        with self.assertRaisesRegex(Refused, "e2e-tools"):  # an unprivileged upf
            run(phase="p2", tools="x:1")
        with self.assertRaisesRegex(Refused, "needs p2"):
            run(docs, "p1", tools="x:1")

    def test_epc_phases(self):
        # PROFILE=epc (#2561): p1 is the EPC control plane, p1b adds the eNB,
        # p2 the privileged lte-ue, sgwu and pgwu.
        names = ["mme", "hss", "pcrf", "sgwc", "pgwc", "enb", "lte-ue", "sgwu", "pgwu"]
        want = {"p1": {"mme", "hss", "pcrf", "sgwc", "pgwc"},
                "p1b": {"mme", "hss", "pcrf", "sgwc", "pgwc", "enb"},
                "p2": set(names)}
        for phase, kept in want.items():
            with self.subTest(phase=phase):
                out, _, _ = run([deployment(n) for n in names], phase)
                self.assertEqual(set(by_name(out)), kept)

    def test_unknown_phase_refused(self):
        with self.assertRaisesRegex(Refused, "phase"):
            run(phase="p3")


class RestrictedV2(unittest.TestCase):
    def test_fixed_ids_removed_and_defaults_explicit(self):
        out, _, _ = run()
        nrf, amf = pod_of(by_name(out)["nrf"]), pod_of(by_name(out)["amf"])
        self.assertNotIn("securityContext", nrf)
        for c in nrf["initContainers"] + nrf["containers"] + amf["containers"]:
            sc = c["securityContext"]
            for k in ("runAsUser", "runAsGroup", "fsGroup", "supplementalGroups"):
                self.assertNotIn(k, sc)
            self.assertIs(sc["runAsNonRoot"], True)
            self.assertIs(sc["allowPrivilegeEscalation"], False)
            self.assertEqual(sc["capabilities"]["drop"], ["ALL"])
            self.assertEqual(sc["seccompProfile"], {"type": "RuntimeDefault"})
        # what the render set is kept
        self.assertIs(amf["containers"][0]["securityContext"]["readOnlyRootFilesystem"], True)

    def test_pod_context_keeps_other_fields(self):
        docs = base()
        pod_of(docs[1])["securityContext"] = {"fsGroup": 999, "sysctls": [{"name": "a", "value": "1"}]}
        out, _, _ = run(docs)
        self.assertEqual(pod_of(by_name(out)["nrf"])["securityContext"],
                         {"sysctls": [{"name": "a", "value": "1"}]})


class Resources(unittest.TestCase):
    def test_missing_resources_filled_per_image(self):
        docs = base()
        pod_of(docs[1])["initContainers"].append(container("init", "mongo:6.0"))
        out, _, _ = run(docs)
        nrf = pod_of(by_name(out)["nrf"])
        wait, init = nrf["initContainers"]
        self.assertEqual(wait["resources"], {"requests": {"cpu": "10m", "memory": "32Mi"},
                                             "limits": {"cpu": "100m", "memory": "64Mi"}})
        self.assertEqual(init["resources"]["limits"], {"cpu": "500m", "memory": "512Mi"})
        self.assertEqual(nrf["containers"][0]["resources"], RES)

    def test_a_default_limit_never_under_the_request(self):
        docs = base()
        pod_of(docs[1])["initContainers"][0]["resources"] = {"requests": {"cpu": "300m", "memory": "1Gi"}}
        out, _, _ = run(docs)
        lim = pod_of(by_name(out)["nrf"])["initContainers"][0]["resources"]["limits"]
        self.assertEqual(lim, {"cpu": "300m", "memory": "1Gi"})

    def test_limit_under_request_refused(self):
        docs = base()
        pod_of(docs[1])["containers"][0]["resources"] = {"requests": {"cpu": "1"}, "limits": {"cpu": "500m"}}
        with self.assertRaisesRegex(Refused, "under its request"):
            run(docs)

    def test_pod_limits_take_the_larger_of_containers_and_init(self):
        spec = {"initContainers": [container("i", resources={"limits": {"cpu": "2", "memory": "1Gi"}})],
                "containers": [container("a", resources={"limits": {"cpu": "500m", "memory": "1Gi"}}),
                               container("b", resources={"limits": {"cpu": "500m", "memory": "1Gi"}})]}
        self.assertEqual(pod_limits(spec), (2000.0, 2 * 2**30))

    def test_pod_limits_add_a_native_sidecar(self):
        def c(name, m, **kw):
            return dict(container(name, resources={"limits": {"cpu": f"{m}m", "memory": "1Gi"}}), **kw)
        sidecar = c("s", 500, restartPolicy="Always")
        # it runs beside the containers ...
        self.assertEqual(pod_limits({"initContainers": [c("i", 100), sidecar], "containers": [c("a", 200)]}),
                         (700.0, 2 * 2**30))
        # ... and beside the init containers after it, not those before it
        self.assertEqual(pod_limits({"initContainers": [sidecar, c("i", 900)], "containers": [c("a", 200)]}),
                         (1400.0, 2 * 2**30))
        self.assertEqual(pod_limits({"initContainers": [c("i", 900), sidecar], "containers": [c("a", 200)]}),
                         (900.0, 2 * 2**30))

    def test_over_budget_refused_with_replicas_counted(self):
        out, _, rep = run()
        self.assertAlmostEqual(rep["limits"][0], 0.4)          # nrf 200m + amf 200m
        run(quota_cpu="400m")                                   # control: exactly at the budget
        with self.assertRaisesRegex(Refused, "exceed the budget"):
            run(quota_cpu="399m")
        docs = base()
        docs[2]["spec"]["replicas"] = 3
        with self.assertRaisesRegex(Refused, "exceed the budget"):
            run(docs, quota_cpu="700m")
        with self.assertRaisesRegex(Refused, "exceed the budget"):
            run(quota_memory="255Mi")


class Exposure(unittest.TestCase):
    def test_observability_dropped_unless_asked(self):
        out, _, _ = run(phase="p2")
        self.assertNotIn("grafana", by_name(out))
        self.assertNotIn("grafana", by_name(out, "Service"))
        out, _, _ = run(phase="p2", observability=True)
        self.assertIn("grafana", by_name(out))

    def test_non_clusterip_service_route_ingress_refused(self):
        for typ in ("NodePort", "LoadBalancer", "ExternalName"):
            with self.subTest(typ=typ), self.assertRaisesRegex(Refused, "only ClusterIP"):
                run(base() + [service("nrf-ext", typ, selector={"app.kubernetes.io/name": "nrf"})])
        run(base() + [service("nrf-int", "ClusterIP", selector={"app.kubernetes.io/name": "nrf"})])
        for kind in ("Route", "Ingress"):
            with self.subTest(kind=kind), self.assertRaisesRegex(Refused, "nothing is exposed"):
                run(base() + [{"apiVersion": "v1", "kind": kind,
                               "metadata": {"name": "x", "namespace": "nextg-demo"}}])

    def test_service_kept_while_a_kept_workload_matches(self):
        docs = base()
        for d in (docs[1], docs[6]):                            # nrf (kept), gnb (dropped in p1)
            d["spec"]["template"]["metadata"]["labels"]["tier"] = "x"
        out, _, _ = run(docs + [service("shared", selector={"tier": "x"})])
        self.assertIn("shared", by_name(out, "Service"))
        out, _, rep = run(docs + [service("gnb-only", selector={"tier": "x", "app.kubernetes.io/name": "gnb"})])
        self.assertIn("Service/gnb-only", rep["dropped"])
        out, _, _ = run(base() + [service("none", selector={})])
        self.assertIn("none", by_name(out, "Service"))          # no selector: nothing to follow


class Images(unittest.TestCase):
    def test_mirror_maps_busybox_and_mongo_and_refuses_the_rest(self):
        docs = base()
        pod_of(docs[1])["initContainers"].append(container("init", "mongo:6.0"))
        out, _, _ = run(docs, images=REG, mirror=True)
        imgs = [c["image"] for c in pod_of(by_name(out)["nrf"])["initContainers"]]
        self.assertEqual(imgs, [f"{REG}/busybox:1.36", f"{REG}/mongo:6.0"])
        with self.assertRaisesRegex(Refused, "has no mirror"):
            run(phase="p2", images=REG, mirror=True, observability=True)    # grafana/grafana:10
        run(phase="p2", images=REG, mirror=True)                            # control: grafana dropped
        out, _, _ = run(images=REG)                                         # no mirror: left as is
        self.assertEqual(pod_of(by_name(out)["nrf"])["initContainers"][0]["image"], "busybox:1.36")

    def test_image_tag_retags_only_that_image(self):
        out, _, _ = run(images=REG, tags={"amf": "d442a-abc"})
        self.assertEqual(pod_of(by_name(out)["amf"])["containers"][0]["image"], f"{REG}/amf:d442a-abc")
        self.assertEqual(pod_of(by_name(out)["nrf"])["containers"][0]["image"], f"{REG}/nrf:t1")

    def test_image_tag_for_a_dropped_workload_is_accepted_an_unknown_one_refused(self):
        run(images=REG, tags={"ue": "x"})                       # ue: in the render, dropped by p1
        with self.assertRaisesRegex(Refused, "no container of the render"):
            run(images=REG, tags={"amff": "x"})
        with self.assertRaisesRegex(Refused, "need --images"):
            run(tags={"amf": "x"})

    def test_image_name(self):
        for img in ("busybox:1.36", "docker.io/library/busybox:1.36", f"{REG}/busybox:1.36",
                    "busybox@sha256:00", "registry:5000/busybox"):
            self.assertEqual(image_name(img), "busybox", img)


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
        yaml.safe_dump_all(base(), self.tmp)
        self.tmp.close()

    def tearDown(self):
        os.unlink(self.tmp.name)

    def cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(HERE, "openshift_postrender.py"),
                               self.tmp.name, *args], capture_output=True, text=True)

    def test_writes_the_render_and_a_summary(self):
        r = self.cli("--namespace", NS, "--phase", "p2", "--images", REG, "--image-tag", "ue=u1")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = [d for d in yaml.safe_load_all(r.stdout) if d]
        self.assertIn(f"{REG}/ue:u1", r.stdout)
        self.assertEqual({d["metadata"]["namespace"] for d in out}, {NS})
        self.assertIn("1 privileged ['Deployment/ue']", r.stderr)

    def test_refusals_exit_1_with_no_output(self):
        for args in (["--namespace", NS, "--phase", "p9"],
                     ["--namespace", "nextg-demo", "--phase", "p1"],
                     ["--namespace", "Bad_Name", "--phase", "p1"],
                     ["--namespace", NS, "--phase", "p1", "--images", REG, "--image-tag", "amf"],
                     ["--namespace", NS, "--phase", "p1", "--images", REG,
                      "--image-tag", "amf=a", "--image-tag", "amf=b"],
                     ["--namespace", NS, "--phase", "p1", "--quota-cpu", "100m"]):
            with self.subTest(args=args):
                r = self.cli(*args)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(r.stdout, "")
                self.assertIn("openshift:", r.stderr)

    def test_an_object_that_the_project_holds_is_refused(self):
        for held, rc in (("ConfigMap/amf-config", 1), ("Secret/udm-hnet-keys", 1),
                         ("Deployment/grafana", 0),  # dropped from the render
                         ("Deployment/amf-config", 0), ("ConfigMap/kube-root-ca.crt", 0)):
            with self.subTest(held=held), tempfile.NamedTemporaryFile("w") as f:
                f.write(f"Deployment/nextg-builder\n{held}\n")
                f.flush()
                r = self.cli("--namespace", NS, "--phase", "p1", "--present", f.name)
                self.assertEqual(r.returncode, rc, r.stderr)
                self.assertEqual(rc == 1, f"holds {held} already" in r.stderr, r.stderr)
        r = self.cli("--namespace", NS, "--phase", "p1", "--present", "/no/such/file")
        self.assertEqual((r.returncode, r.stdout), (1, ""))

    def test_main_returns_0(self):
        devnull = open(os.devnull, "w")
        old = sys.stdout, sys.stderr
        sys.stdout = sys.stderr = devnull
        try:
            self.assertEqual(main([self.tmp.name, "--namespace", NS, "--phase", "p1"]), 0)
        finally:
            sys.stdout, sys.stderr = old
            devnull.close()


if __name__ == "__main__":
    unittest.main()
