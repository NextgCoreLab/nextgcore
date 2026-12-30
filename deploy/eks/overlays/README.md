# Demo overlays (nextgcore#1395, nextgsim#458)

Every demo runs on EKS from its own kustomize overlay here, in its own
namespace `nextg-demo`. None of them touches the shipped profiles: those carry no
`demo:` block, and CI fails if one appears (`deploy/check_no_demo_block.py`).

```
deploy/eks/overlays/
├── demo/               the demo-OFF base: the 6G profile, in nextg-demo
│   ├── kustomization.yaml
│   └── namespace.yaml
└── demo-<key>/         one demo: the base plus only that demo's changes
    ├── kustomization.yaml
    ├── toggles.yaml    the nextg-demo-toggles ConfigMap (below)
    ├── *.yaml          extra NFs, a second gNB, config patches (optional)
    └── scenario.sh     the demo's seeded acceptance run (optional, executable)
```

`verify-<component>/` is not a demo. It checks one component of the base core on
running pods, with stock images and the component's normal settings: no toggles,
no mode, no `demo:` block. See "Writing `verify-<component>/`" below.

**Why not `k8s/overlays/`?** The overlays include the 6G EKS profile, which
includes `k8s/`. kustomize rejects an overlay under `k8s/` that reaches `k8s/`:
"cycle detected: candidate root ... contains visited root".

## Running one

```bash
k8s/demo-check.sh off off           # the demo-off control (this directory's demo/)
k8s/demo-check.sh <key> <mode>      # deploy/eks/overlays/demo-<key>, mode <mode>
k8s/demo-check.sh <key> off         # demo-<key>'s topology and scenario, no demo: block
DEMO_VARIANT=<arm> k8s/demo-check.sh <key> <mode>   # a scenario arm that is not a mode
k8s/demo-check.sh verify-<component>                      # every check of verify-<component>
VERIFY_CASE=<case> k8s/demo-check.sh verify-<component>   # one of them
KIND_SKIP_INTERNET_TCP=true KUBE_CONTEXT=kind-<name> k8s/demo-check.sh <key> <mode>   # Docker Desktop kind
```

`<key> off` is a demo's own demo-off arm: the post-render drops the toggles
and refuses a `demo:` block anywhere, and demo-check makes the demo-off
assertions (no banner, no `[demo:` line, no `nextg_demo_enabled`). No demo can
register a mode named `off`: `nextgcore-demo` and `nextgsim-demo` refuse it. `DEMO_VARIANT` reaches `scenario.sh` (for
example a fault it injects), is recorded in `verdict.txt`, and the artefacts
go to `<key>/<mode>+<variant>/`.

`k8s/demo-check.sh` does the whole run:

1. deploys the overlay with `PROFILE=demo deploy/eks/deploy-eks.sh`;
2. runs the base e2e (`PROFILE=demo deploy/eks/e2e-internet.sh`) and the
   demo's `scenario.sh`, if it has one;
3. captures the logs, `/metrics`, events and images into
   `/tmp/eks-val/demos/<key>/<mode>/<UTC>/`;
4. prints PASS or FAIL, or VOID when the host slept during the run;
5. deletes the namespace.

Read its header for the knobs (`KUBE_CONTEXT`, `KEEP`, image tags).

**Local kind: the registry (#2343).** `deploy-eks.sh` points every image at
`${REGISTRY}/${REPO_PREFIX}/<name>:<tag>` (`REPO_PREFIX` defaults to `nextg`)
with `imagePullPolicy: Always`, so the kind nodes must pull from a registry;
`kind load docker-image` is not enough.
- With `REGISTRY` set to anything other than an ECR host (`*.amazonaws.com`),
  `deploy-eks.sh` and `build-and-push.sh` need no aws CLI and no AWS
  credentials. Unset, they default to the AWS account's ECR registry and ask
  aws for the account.
- kind's [local registry recipe](https://kind.sigs.k8s.io/docs/user/local-registry/)
  sets one up: a `registry:2` container on `127.0.0.1:5002`, joined to the
  `kind` network, and the containerd registry config on each node that sends
  `localhost:5002` to it. The cluster must be created with that recipe's
  `containerdConfigPatches`, which `k8s/kind-config.yaml` does not carry.
- `PLATFORM=kind deploy/eks/deploy-eks.sh` defaults `REGISTRY` to
  `localhost:5002` and MongoDB to an emptyDir (`platforms/kind`).
  `k8s/demo-check.sh` does not take `PLATFORM` yet: it sets
  `EPHEMERAL_STORAGE=true` itself, and takes `REGISTRY` from you.
- `REGISTRY=localhost:5002 ./build-and-push.sh` builds the profile's images
  and pushes them there with docker alone, at the tags `deploy-eks.sh` derives
  (`lib/image-tag.sh`). As for ECR, a tag already in the registry is not
  pushed again (`docker manifest inspect`, `--insecure` for a registry on this
  host, which is plain HTTP); `FORCE_PUSH=true` pushes it. A registry that
  needs a login takes `docker login <host>` first.

```bash
REGISTRY=localhost:5002 deploy/eks/build-and-push.sh
REGISTRY=localhost:5002 KUBE_CONTEXT=kind-<name> KIND_SKIP_INTERNET_TCP=true \
  k8s/demo-check.sh <key> <mode>
```

**Host sleep (#2336).** A host that sleeps freezes the cluster (kind's nodes,
inside Docker Desktop's VM on a Mac) for as long as it sleeps, and the run then
fails with a reason that looks like the demo's ("no PDU session"). Before the
teardown the script reads, with python3, how long the host has been asleep
since the run started: how far a kernel clock that runs during sleep has moved
ahead of one that stops (macOS `CLOCK_MONOTONIC_RAW` and `CLOCK_UPTIME_RAW`,
Linux `CLOCK_BOOTTIME` and `CLOCK_MONOTONIC`).
- `verdict.txt` records `host_sleep_s=<seconds>`, or `host_sleep_s=unknown (...)`
  when python3 cannot read the clocks, which changes nothing.
- When the host slept, the verdict is
  `VERDICT: VOID (environment: host slept <n> s during the run)` and the run
  exits 3, whether the checks passed or failed. Their `FAIL:` lines stay.
- A teardown that did not finish still fails the run, and so does a credential
  pattern left in an artefact (`VERDICT: FAIL (credential pattern left in an
  artefact)`, exit 1, #2415): the artefacts are on disk whatever the host did.

**Docker Desktop kind (#2325).** Docker Desktop delivers inbound internet TCP
to a kind node with bad checksums, so the base e2e's `curl https` fails there
on every profile, while ping, DNS and in-cluster TCP pass.
`KIND_SKIP_INTERNET_TCP=true` reports that one check as
`SKIPPED (environment)` instead of failing the run on it.
- It applies only when the curl is the e2e's only failure and got no HTTP
  response. The e2e must exit 1 with exactly one `FAIL` line, the curl https
  line with a result of `000` or a curl error (an HTTP status means TCP
  worked), `PASS` for ping and dig, and its own
  `e2e-internet PROFILE=<p>: FAIL (1 step(s))` summary, so an e2e that died
  part-way never passes. Any other e2e failure still fails the run.
- The script refuses the flag (exit 2, before deploying) unless every node of
  the cluster has a `kind://` providerID, so an EKS run can never skip the
  check. A node list it cannot read refuses too, with kubectl's error.
- Nothing is hidden. `e2e_rc=` and `e2e-internet.log` stay raw.
  `verdict.txt` adds three lines. The first is `SKIPPED (environment): ...`
  with its reason only when the rule held, `internet TCP: PASS (...)` when the
  e2e passed, and otherwise `internet TCP: NOT SKIPPED (rule not met: ...)`
  naming the first condition that failed. Then `internet_tcp_raw=` (the curl
  line as the e2e printed it) and `e2e_internet_tcp_only=`.
- `VERDICT:` is then the scenario verdict: every check except a skipped one.

## Writing `demo-<key>/`

`kustomization.yaml`:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../demo
  - toggles.yaml
  # - senfd.yaml          # an extra NF the demo needs, ClusterIP only
patches: []               # config or Deployment patches only this demo needs
```

`toggles.yaml`:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: nextg-demo-toggles
data:
  key: <key>                     # equals the directory's <key>
  targets: amf.yaml gnb.yaml     # config files (ConfigMap data keys) that get the block
```

### What the post-render does with the toggles

`deploy/eks/profiles/demo/demo_toggles.py` runs as the profile's post-render,
after the 6G profile's own. It merges this block into every target:

```yaml
demo:
  enabled: true
  <key>:
    enabled: true
    mode: <mode>      # from the run (demo-check.sh <key> <mode>), not the overlay
```

It then drops the toggles ConfigMap. So one overlay serves every mode.

### Validation

- **At render, by the post-render.** It refuses a mismatched key, a missing
  mode, a target that isn't in exactly one ConfigMap, or a config that already
  has a `demo:` block. It also refuses a `demo:` block anywhere in the demo-off
  render.
- **At startup, by the NF itself.** Whether the key and mode are valid is the
  NF's call: an unknown one fails startup (`nextgcore-demo`, `nextgsim-demo`),
  and `demo-check.sh` then reports a FAIL.

### Rules (the #458 convention)

- **ClusterIP only.** CI renders every `demo*` overlay through
  `deploy/check_no_exposure.py`. A NodePort, LoadBalancer, hostPort,
  hostNetwork or Ingress fails it.
- **A copied NF config declares what it changes (#2453).** A ConfigMap value is
  one string, so a patch of `nextgcore-configs` replaces each NF config it names
  whole. Copy the file from `k8s/manifests/configmap.yaml` and name every path
  you change in the overlay file's header, one line each:
  `# base-diff: nrf.yaml nrf.sbi.oauth2.cca_trusted_keys_dir`. CI
  (`deploy/check_overlay_config_copies.py`) fails on any other difference from
  the base, and on a declared path that no longer differs. So when the base
  changes, the copies have to be redone in the same PR.
- **No new runtime endpoint on a nextgcore NF.** Modes switch by config plus
  restart, which is a new `demo-check.sh` run.
- **`scenario.sh` contract.** It gets `NAMESPACE`, `DEMO_KEY`, `DEMO_MODE`,
  `DEMO_VARIANT` (empty unless set) and `OUT` in its environment, and `KUBECONFIG` points at the run's cluster. Exit 0
  means the demo's assertions held. Write anything it captures under `$OUT`.

## Writing `verify-<component>/`

- `kustomization.yaml` starts from `../demo`, like a demo's, without
  `toggles.yaml`. The post-render refuses a toggles ConfigMap and a `demo:` block.
- An added core NF gets its image in `profiles/demo/profile.env`, with no cargo
  feature.
- `scenario.sh` is required. `demo-check.sh` gives it `NAMESPACE`, `OUT` and
  `VERIFY_CASE`, and no `DEMO_*`. `VERIFY_CASE` names one case; `all`, the
  default, runs them one after the other. Each prints PASS or FAIL with what was
  seen, and the exit code is 0 only if all pass.
- `test-scenario.sh` is required: it shows, without a cluster, that each check
  fails on a wrong answer. CI runs it.
- Keys, certificates and tokens are made when the scenario runs. None is in the
  repository.
- The run makes the demo-off assertions, and its artefacts go to
  `/tmp/eks-val/demos/verify-<component>/<case>/<UTC>/`.

What the scripts share is in `deploy/eks/lib/verify.sh` (for `scenario.sh`) and
`deploy/eks/lib/verify-test.sh` (for `test-scenario.sh`); `verify-amf` uses both. A new overlay
should use them, and an older one can be moved onto them when it is changed anyway.

The AMF, AUSF, BSF, NSSF, PCF, SMF, UDM and UDR of `k8s/` listen on the address of their pod only:
`curl http://127.0.0.1:7777` is refused there. `sbi` (in `verify.sh`) and `own_sbi`
(`deploy/eks/lib/own-sbi.sh`) ask an NF in its pod at the right address.
`deploy/eks/lib/test_own_address.py` lists the scripts that ask 127.0.0.1 and fails when the NF
does not listen there.
