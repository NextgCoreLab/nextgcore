#!/usr/bin/env python3
"""PLATFORM=openshift's last render step: a deploy-eks.sh render made fit for an
OpenShift project under the restricted-v2 SCC (specs/openshift-profile.md).

    openshift_postrender.py <render> --namespace NS --phase p1|p1b|p2
        [--observability] [--images REGISTRY/PREFIX [--mirror] [--image-tag NAME=TAG ...]]
        [--quota-cpu CORES] [--quota-memory QUANTITY] [--no-dataplane-node]
        [--e2e-tools IMAGE] [--present FILE]

The result goes to stdout, a summary to stderr. deploy-eks.sh calls it through
platforms/openshift's platform_postrender, after its own rewrites (advertise
addresses, storage, data plane, images, the SMF's nfInstanceId), so it sees
every container the apply will create. It is fail-closed: a render it cannot make fit is refused (exit
1, naming why), never applied half-fixed.

1. The project. Every object goes to NS (a RoleBinding's ServiceAccount
   subjects too); Namespace objects are dropped (a project is requested, not
   created). A cluster-scoped kind (ClusterRole, StorageClass, ...) is refused,
   and so is any namespace name of the EKS profiles (nextg-system, nextg-demo,
   nextg-6g, nextg-interworking, and Service names of nextg-epc) left in the
   output, in a field or inside a config.
2. The phase. p1: the control plane only (gnb, gnb-east, ue, the UPFs and the
   AF Job dropped, with their Services); p1b: p1 plus gnb, gnb-east and the
   UPFs; p2: everything. In p1 and p1b a workload left with privilege
   (privileged, added capabilities, hostPath, hostNetwork, hostPID, hostIPC,
   a hostPort) is refused: those phases must run under restricted-v2. In p2
   each such workload is put on the `default` ServiceAccount, which the
   privileged SCC is granted to, its securityContext kept as rendered (that
   SCC runs any UID; the data-plane UPF and the UE run as root).
3. restricted-v2, for every workload without privilege. Fixed runAsUser,
   runAsGroup, fsGroup and supplementalGroups are removed from the pod and its
   containers, so the SCC assigns them from the project's range (it refuses
   fixed ones outside it); writable paths come from the images (group 0,
   g=u) and from the volumes the render already has. Every container gets
   runAsNonRoot, allowPrivilegeEscalation false, capabilities drop ALL and the
   RuntimeDefault seccomp profile: restricted-v2's own settings, made explicit
   for the namespace's PodSecurity warnings.
4. Resources. The project's LimitRange gives a container without resources a
   2 CPU / 4Gi limit, which its quota (limits included) counts. Every container
   and init container gets requests and limits for cpu and memory; a missing
   request is 10m/32Mi, a missing limit 100m/64Mi for busybox (the wait and
   rewrite init containers) and 500m/512Mi for any other image (mongosh in
   the mongodb-init Job), never under the request. Then the summed limits of
   every pod (the larger of its containers' sum, native sidecars included, and its largest init
   container, times its replicas) must stay within --quota-cpu /
   --quota-memory.
5. Exposure. Observability (grafana, jaeger, prometheus, mongodb-exporter) is
   dropped unless --observability. A Service other than ClusterIP (or
   headless), a Route or an Ingress is refused.
6. Images, under --images REGISTRY/PREFIX (where deploy-eks.sh's rewrite put
   the NFs). --image-tag NAME=TAG retags REGISTRY/PREFIX/NAME, for an image
   whose build differs from its group's (a demo's senf or gnb); a NAME no
   container of the input render uses is refused (a phase may have dropped
   it: one set of tags serves every phase). --mirror reads busybox and mongo, the
   third-party images the core needs, from ImageStreams of the same names in
   the project, and then refuses any image outside REGISTRY/PREFIX.
7. Nodes, under --no-dataplane-node: no pod is bound to a node labelled
   nextg.io/dataplane, which a tenant cannot set.
8. Tools, under --e2e-tools IMAGE (p2 only): the pods of the Deployments ue and
   upf get a container `e2e-tools` with that image, which sleeps until
   e2e-internet.sh runs its tools in it. A tenant may not add the ephemeral
   container that the script uses elsewhere. Both pods are privileged already;
   a render where one is missing or is not is refused.
9. Not ours: --present FILE names what the project holds, a "Kind/name" a line.
   A render with one of these objects, or a deploy whose Secrets have the name of
   one, is refused: it would overwrite it, and the teardown would delete it.
"""

import argparse
import copy
import re
import sys

import yaml

PHASES = ("p1", "p1b", "p2")
# Dropped in p1; p1b adds back RAN_UNPRIVILEGED. The 5G RAN and UPFs, and
# PROFILE=epc's (#2561): the eNB runs unprivileged; lte-ue and the user-plane
# gateways sgwu and pgwu need privilege, so p2.
RAN_UNPRIVILEGED = {"gnb", "gnb-east", "upf", "upf-b", "enb"}
P1_DROPPED = RAN_UNPRIVILEGED | {"ue", "af", "lte-ue", "sgwu", "pgwu"}
OBSERVABILITY = {"grafana", "jaeger", "prometheus", "mongodb-exporter"}
WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
CLUSTER_SCOPED = {"Namespace", "ClusterRole", "ClusterRoleBinding", "StorageClass",
                  "PersistentVolume", "CustomResourceDefinition", "PriorityClass",
                  "IngressClass", "MutatingWebhookConfiguration",
                  "ValidatingWebhookConfiguration", "SecurityContextConstraints"}
# nextg-epc is also a label value of its workloads (part-of), so only its Service
# names count.
EKS_NAMESPACES = re.compile(r"(?<![\w-])nextg-(?:system|demo|6g|interworking|epc(?=\.))(?![\w/-])")
DATAPLANE_NODE = "nextg.io/dataplane"
FIXED_IDS = ("runAsUser", "runAsGroup", "fsGroup", "supplementalGroups")
DEFAULT_REQUESTS = {"cpu": "10m", "memory": "32Mi"}
DEFAULT_LIMITS = {"busybox": {"cpu": "100m", "memory": "64Mi"},
                  None: {"cpu": "500m", "memory": "512Mi"}}
MIRRORED = ("busybox", "mongo")
E2E_TOOLS_IN = ("ue", "upf")
# deploy-eks.sh makes these beside the render; teardown.sh deletes them by name
DEPLOY_SECRETS = ("udm-hnet-keys", "grafana-admin", "mongodb-exporter")


class Refused(Exception):
    pass


# --- quantities ----------------------------------------------------------------------

_MEM = {"": 1, "k": 10**3, "M": 10**6, "G": 10**9, "T": 10**12,
        "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40}


def cpu(q):
    """Millicores of a CPU quantity."""
    s = str(q)
    if s.endswith("m"):
        return float(s[:-1])
    return float(s) * 1000


def memory(q):
    """Bytes of a memory quantity."""
    m = re.fullmatch(r"([0-9.]+)([kMGT]i?|)", str(q))
    if not m:
        raise Refused(f"memory quantity {q!r} not understood")
    return float(m.group(1)) * _MEM[m.group(2)]


# --- pod templates ---------------------------------------------------------------------

def pod_spec(d):
    k = d.get("kind")
    if k == "Pod":
        return d.get("spec")
    if k == "CronJob":
        return d["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    if k in WORKLOADS:
        return d["spec"]["template"]["spec"]
    return None


def pod_labels(d):
    if d.get("kind") == "Pod":
        return d["metadata"].get("labels") or {}
    if d.get("kind") == "CronJob":
        return d["spec"]["jobTemplate"]["spec"]["template"].get("metadata", {}).get("labels") or {}
    return d["spec"]["template"].get("metadata", {}).get("labels") or {}


def containers(spec):
    return list(spec.get("initContainers") or []) + list(spec.get("containers") or [])


def privileges(spec):
    """What makes this pod need more than restricted-v2, as a list of reasons."""
    why = [f"pod {k}" for k in ("hostNetwork", "hostPID", "hostIPC") if spec.get(k)]
    psc = spec.get("securityContext") or {}
    if (psc.get("seccompProfile") or {}).get("type") == "Unconfined":
        why.append("pod seccomp Unconfined")
    if psc.get("runAsNonRoot") is False or psc.get("runAsUser") == 0:
        why.append("pod runs as root")
    host_vols = {v["name"] for v in spec.get("volumes") or [] if "hostPath" in v}
    for c in containers(spec):
        sc = c.get("securityContext") or {}
        if sc.get("privileged"):
            why.append(f"{c['name']} privileged")
        if (sc.get("capabilities") or {}).get("add"):
            why.append(f"{c['name']} adds {sc['capabilities']['add']}")
        if sc.get("allowPrivilegeEscalation"):
            why.append(f"{c['name']} allowPrivilegeEscalation")
        if (sc.get("seccompProfile") or {}).get("type") == "Unconfined":
            why.append(f"{c['name']} seccomp Unconfined")
        if sc.get("runAsNonRoot") is False or sc.get("runAsUser") == 0:
            why.append(f"{c['name']} runs as root")
        for m in c.get("volumeMounts") or []:
            if m["name"] in host_vols:
                why.append(f"{c['name']} mounts hostPath {m['mountPath']}")
        for p in c.get("ports") or []:
            if p.get("hostPort"):
                why.append(f"{c['name']} hostPort {p['hostPort']}")
    return why


def restrict(spec):
    """restricted-v2: no fixed IDs; the SCC's defaults made explicit."""
    psc = spec.get("securityContext")
    if psc:
        for k in FIXED_IDS:
            psc.pop(k, None)
        if not psc:
            spec.pop("securityContext")
    for c in containers(spec):
        sc = c.setdefault("securityContext", {})
        for k in FIXED_IDS:
            sc.pop(k, None)
        sc["runAsNonRoot"] = True
        sc.setdefault("allowPrivilegeEscalation", False)
        caps = sc.setdefault("capabilities", {})
        drop = caps.setdefault("drop", [])
        if "ALL" not in drop:
            drop.append("ALL")
        sc.setdefault("seccompProfile", {"type": "RuntimeDefault"})


def image_name(img):
    """busybox of busybox:1.36, of docker.io/library/busybox:1.36 or of
    REGISTRY/PREFIX/busybox:1.36."""
    return img.rsplit("/", 1)[-1].split("@", 1)[0].split(":", 1)[0]


def fill_resources(spec):
    for c in containers(spec):
        r = c.setdefault("resources", {})
        req, lim = r.setdefault("requests", {}), r.setdefault("limits", {})
        default = DEFAULT_LIMITS.get(image_name(c["image"]), DEFAULT_LIMITS[None])
        for res, parse in (("cpu", cpu), ("memory", memory)):
            req.setdefault(res, DEFAULT_REQUESTS[res])
            if res not in lim:
                lim[res] = default[res] if parse(default[res]) >= parse(req[res]) else req[res]
            if parse(lim[res]) < parse(req[res]):
                raise Refused(f"{c['name']}: {res} limit {lim[res]} under its request {req[res]}")


def pod_limits(spec):
    """(millicores, bytes) the quota charges one replica of this pod. A native
    sidecar (an init container with restartPolicy Always) runs beside the
    containers and every init container after it, so it adds to both."""
    out = []
    for res, parse in (("cpu", cpu), ("memory", memory)):
        def limit(c):
            return parse(c["resources"]["limits"][res])
        sidecars = init = 0
        for c in spec.get("initContainers") or []:
            if c.get("restartPolicy") == "Always":
                sidecars += limit(c)
                init = max(init, sidecars)
            else:
                init = max(init, sidecars + limit(c))
        out.append(max(sidecars + sum(map(limit, spec.get("containers") or [])), init))
    return tuple(out)


def replicas(d):
    k = d["kind"]
    if k in ("Deployment", "StatefulSet", "ReplicaSet"):
        return int(d["spec"].get("replicas", 1))
    if k == "Job":
        return int(d["spec"].get("parallelism", 1))
    return 1


# --- the steps ---------------------------------------------------------------------------

def set_images(spec, images, mirror, tags, where):
    for c in containers(spec):
        img = c["image"]
        if mirror and img.split(":", 1)[0] in MIRRORED:
            img = f"{images}/{img}"
        if img.startswith(images + "/"):
            name = image_name(img)
            if name in tags:
                img = f"{images}/{name}:{tags[name]}"
        elif mirror:
            raise Refused(f"{where}/{c['name']}: image {img} is not in {images}/ "
                          f"and has no mirror (only {', '.join(MIRRORED)} do)")
        c["image"] = img


def e2e_tools(image):
    """The container that e2e-internet.sh runs ip, ping, dig, curl and tshark in. It ends at
    once on SIGTERM, so that a pod that a scenario stops is gone as fast as without it."""
    return {"name": "e2e-tools", "image": image,
            "command": ["sh", "-c", "trap 'exit 0' TERM; sleep infinity & wait"],
            "resources": {"requests": {"cpu": "10m", "memory": "32Mi"},
                          "limits": {"cpu": "200m", "memory": "256Mi"}},
            "securityContext": {"runAsUser": 0, "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"], "add": ["NET_ADMIN", "NET_RAW"]}}}


def finalize(docs, namespace, phase, observability=False, images=None, mirror=False,
             tags=None, quota_cpu="14", quota_memory="56Gi", dataplane_node=True, tools=None):
    if phase not in PHASES:
        raise Refused(f"phase {phase!r}: one of {', '.join(PHASES)}")
    if tools and phase != "p2":
        raise Refused(f"--e2e-tools needs p2, not {phase}")
    tags = dict(tags or {})
    if (mirror or tags) and not images:
        raise Refused("--mirror and --image-tag need --images REGISTRY/PREFIX")
    used = {image_name(c["image"]) for d in docs if d and pod_spec(d) is not None
            for c in containers(pod_spec(d)) if images and c["image"].startswith(images + "/")}
    dropped = set() if phase == "p2" else (P1_DROPPED - (RAN_UNPRIVILEGED if phase == "p1b" else set()))
    if not observability:
        dropped |= OBSERVABILITY
    docs = [copy.deepcopy(d) for d in docs if d]

    # which workloads go, and the Services that only select them
    gone_labels = [pod_labels(d) for d in docs if d.get("kind") in WORKLOADS
                   and d["metadata"]["name"] in dropped]
    kept_labels = [pod_labels(d) for d in docs if d.get("kind") in WORKLOADS
                   and d["metadata"]["name"] not in dropped]

    def selects(sel, labels):
        return bool(sel) and all(labels.get(k) == v for k, v in sel.items())

    out, report = [], {"dropped": [], "privileged": [], "kept": [], "tools": []}
    for d in docs:
        kind, name = d.get("kind"), d.get("metadata", {}).get("name", "?")
        if kind == "Namespace":
            continue
        if kind in CLUSTER_SCOPED:
            raise Refused(f"{kind}/{name}: cluster-scoped, a project cannot hold it")
        if kind in ("Route", "Ingress"):
            raise Refused(f"{kind}/{name}: nothing is exposed outside the project")
        if kind in WORKLOADS and name in dropped:
            report["dropped"].append(f"{kind}/{name}")
            continue
        if kind == "Service":
            sel = d["spec"].get("selector") or {}
            if any(selects(sel, l) for l in gone_labels) and not any(selects(sel, l) for l in kept_labels):
                report["dropped"].append(f"Service/{name}")
                continue
            t = d["spec"].get("type", "ClusterIP")
            if t != "ClusterIP":
                raise Refused(f"Service/{name}: type {t}, only ClusterIP (or headless) is allowed")
        d["metadata"]["namespace"] = namespace
        if kind in ("RoleBinding",):
            for s in d.get("subjects") or []:
                if s.get("kind") == "ServiceAccount":
                    s["namespace"] = namespace
        spec = pod_spec(d)
        if spec is not None:
            why = privileges(spec)
            if why:
                if phase != "p2":
                    raise Refused(f"{kind}/{name} needs privilege in {phase}: {'; '.join(why)}")
                # the privileged SCC runs any UID: the pod's own (root for
                # the data-plane UPF and the UE) is kept as rendered
                spec["serviceAccountName"] = "default"
                report["privileged"].append(f"{kind}/{name}")
                if tools and kind == "Deployment" and name in E2E_TOOLS_IN:
                    spec["containers"].append(e2e_tools(tools))
                    report["tools"].append(name)
            else:
                restrict(spec)
                report["kept"].append(f"{kind}/{name}")
            if images:
                set_images(spec, images, mirror, tags, f"{kind}/{name}")
            fill_resources(spec)
            if not dataplane_node and DATAPLANE_NODE in (spec.get("nodeSelector") or {}):
                del spec["nodeSelector"][DATAPLANE_NODE]
                if not spec["nodeSelector"]:
                    del spec["nodeSelector"]
        out.append(d)
    if set(tags) - used:
        raise Refused(f"--image-tag for {sorted(set(tags) - used)}: no container of the render "
                      f"runs {images}/<that name>")

    if tools and sorted(report["tools"]) != sorted(E2E_TOOLS_IN):
        raise Refused(f"--e2e-tools: the render has privileged Deployments {report['tools']}, not {list(E2E_TOOLS_IN)}")

    # the quota, over what is left
    mc = mb = 0.0
    for d in out:
        spec = pod_spec(d)
        if spec is not None:
            c, m = pod_limits(spec)
            mc += c * replicas(d)
            mb += m * replicas(d)
    if mc > cpu(quota_cpu) or mb > memory(quota_memory):
        raise Refused(f"limits {mc / 1000:g} CPU / {mb / 2**30:.2f}Gi exceed the budget "
                      f"{quota_cpu} CPU / {quota_memory}")
    report["limits"] = (mc / 1000, mb / 2**30)

    text = yaml.safe_dump_all(out, default_flow_style=False, sort_keys=False)
    left = sorted(set(EKS_NAMESPACES.findall(text)))
    if left:
        hits = [l.strip() for l in text.splitlines() if EKS_NAMESPACES.search(l)][:5]
        raise Refused(f"EKS namespace names left in the render: {hits}")
    return out, text, report


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("render")
    ap.add_argument("--namespace", required=True)
    ap.add_argument("--phase", required=True)
    ap.add_argument("--observability", action="store_true")
    ap.add_argument("--images", default="")
    ap.add_argument("--mirror", action="store_true")
    ap.add_argument("--image-tag", action="append", default=[])
    ap.add_argument("--quota-cpu", default="14")
    ap.add_argument("--quota-memory", default="56Gi")
    ap.add_argument("--no-dataplane-node", action="store_true")
    ap.add_argument("--e2e-tools", default="")
    ap.add_argument("--present", default="")
    a = ap.parse_args(argv)
    # An EKS profile's namespace is refused by finalize's leftover check.
    if not re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", a.namespace):
        print(f"openshift: namespace {a.namespace!r} is not a namespace name", file=sys.stderr)
        return 1
    tags = {}
    for t in a.image_tag:
        m = re.fullmatch(r"([a-z0-9][-a-z0-9]*)=([\w][\w.-]{0,127})", t)
        if not m or m.group(1) in tags:
            print(f"openshift: --image-tag {t!r}: NAME=TAG, each NAME once", file=sys.stderr)
            return 1
        tags[m.group(1)] = m.group(2)
    try:
        docs = list(yaml.safe_load_all(open(a.render)))
        out, text, rep = finalize(docs, a.namespace, a.phase, a.observability, a.images or None,
                                a.mirror, tags, a.quota_cpu, a.quota_memory,
                                not a.no_dataplane_node, a.e2e_tools or None)
        if a.present:
            ours = {f"{d['kind']}/{d['metadata']['name']}" for d in out} | {f"Secret/{s}" for s in DEPLOY_SECRETS}
            with open(a.present) as f:
                there = sorted(ours & set(f.read().split()))
            if there:
                raise Refused(f"{a.namespace} holds {', '.join(there)} already, not of this deploy")
    except (Refused, OSError, KeyError, ValueError) as e:
        print(f"openshift: refused: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    print(f"  openshift {a.phase} in {a.namespace}: {len(rep['kept'])} restricted-v2 workloads, "
          f"{len(rep['privileged'])} privileged {rep['privileged']}, dropped {rep['dropped']}; "
          f"limits {rep['limits'][0]:g} CPU / {rep['limits'][1]:.2f}Gi", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
