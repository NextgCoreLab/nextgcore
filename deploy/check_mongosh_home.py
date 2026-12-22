#!/usr/bin/env python3
"""Every container that runs mongosh sets HOME to a writable directory (#2526).

mongosh keeps its config, history and logs under $HOME/.mongodb. The mongo
image's HOME is /data/db, which a UID the image does not own cannot write: on
an OpenShift project (an arbitrary UID) the mongodb-init Job logged
`EACCES: permission denied, mkdir '/data/db/.mongodb'`. Setting HOME=/tmp
works on EKS, kind and OpenShift alike.

  check_mongosh_home.py RENDER...   each file is a rendered manifest
                                    (`helm template`, `kubectl kustomize`,
                                    deploy-eks.sh DRY_RUN); every container or
                                    init container whose command starts with
                                    mongosh sets HOME to /tmp, and each file
                                    has at least one such container (a check
                                    that matched nothing would pass anything).
  check_mongosh_home.py --self-test synthetic manifests that must pass and fail.

Exit 0 when every file passes, 1 otherwise.
"""

import sys

import yaml

WANT_HOME = "/tmp"
POD_PATHS = {
    "Pod": ("spec",),
    "Job": ("spec", "template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
    "Deployment": ("spec", "template", "spec"),
    "StatefulSet": ("spec", "template", "spec"),
    "DaemonSet": ("spec", "template", "spec"),
    "ReplicaSet": ("spec", "template", "spec"),
}


def pod_spec(doc):
    path = POD_PATHS.get(doc.get("kind"))
    if path is None:
        return None
    node = doc
    for key in path:
        node = (node or {}).get(key)
    return node if isinstance(node, dict) else None


def runs_mongosh(container):
    cmd = (container.get("command") or []) + (container.get("args") or [])
    return bool(cmd) and str(cmd[0]).rsplit("/", 1)[-1] == "mongosh"


def problems(docs):
    """(number of mongosh containers, [problem, ...]) for one render."""
    found, out = 0, []
    for doc in docs:
        spec = pod_spec(doc)
        if spec is None:
            continue
        name = f"{doc['kind']}/{doc.get('metadata', {}).get('name', '?')}"
        for c in (spec.get("initContainers") or []) + (spec.get("containers") or []):
            if not runs_mongosh(c):
                continue
            found += 1
            home = [e.get("value") for e in c.get("env") or [] if e.get("name") == "HOME"]
            if home != [WANT_HOME]:
                out.append(f"{name} container {c.get('name')}: HOME is {home or 'unset'}, want [{WANT_HOME!r}]")
    return found, out


def check_file(path):
    with open(path) as f:
        docs = [d for d in yaml.safe_load_all(f) if isinstance(d, dict)]
    found, out = problems(docs)
    if found == 0:
        out.append("no container runs mongosh: the check matched nothing")
    return [f"{path}: {p}" for p in out]


def _job(env=None, command=("mongosh", "mongodb://db/x", "/s.js"), init=False):
    c = {"name": "init", "image": "mongo:6.0", "command": list(command)}
    if env is not None:
        c["env"] = env
    spec = {"initContainers" if init else "containers": [c]}
    return {"kind": "Job", "metadata": {"name": "mongodb-init"}, "spec": {"template": {"spec": spec}}}


def self_test():
    ok_env = [{"name": "HOME", "value": "/tmp"}]
    cases = [
        ("HOME=/tmp", [_job(ok_env)], True),
        ("HOME=/tmp, mongosh by path", [_job(ok_env, ("/usr/bin/mongosh", "x"))], True),
        ("HOME=/tmp in an init container", [_job(ok_env, init=True)], True),
        ("no env", [_job()], False),
        ("HOME elsewhere", [_job([{"name": "HOME", "value": "/data/db"}])], False),
        ("HOME twice", [_job(ok_env + ok_env)], False),
        ("HOME from a valueFrom", [_job([{"name": "HOME", "valueFrom": {"fieldRef": {"fieldPath": "x"}}}])], False),
        ("one of two mongosh containers unset", [_job(ok_env), _job()], False),
        ("no mongosh at all", [_job(ok_env, ("mongod",))], False),
    ]
    bad = 0
    for label, docs, want in cases:
        found, out = problems(docs)
        got = found > 0 and not out
        if got != want:
            bad += 1
            print(f"self-test FAIL: {label}: passed={got}, want {want} ({out})")
    print(f"self-test: {len(cases) - bad}/{len(cases)} cases as expected")
    return 0 if bad == 0 else 1


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if not argv or any(a.startswith("-") for a in argv):
        print(__doc__, file=sys.stderr)
        return 2
    out = [p for path in argv for p in check_file(path)]
    for p in out:
        print(p)
    if not out:
        print(f"mongosh HOME={WANT_HOME} in {len(argv)} render(s)")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
