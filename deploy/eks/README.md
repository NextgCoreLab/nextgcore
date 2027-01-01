# NextG on EKS

An EKS-targeted deployment for the nextgcore 5G control/user plane plus the
nextgsim gNB/UE (PROFILE=5g), the nextgcore EPC plus the nextgsim LTE eNB/UE
(PROFILE=epc), both as one core with N26 between them (PROFILE=interworking), or
the 5G stack built with the 6G / research features (PROFILE=6g). This is a **lab / non-production** deployment. Read
"Known limitations" before pointing it at anything shared.

The existing `nextgcore/k8s/` manifests target **Kind** (`deploy.sh` calls
`kind create cluster` and `kind load docker-image`). This directory does not
replace them — it is a kustomize overlay on top of them plus the AWS
infrastructure they assume already exists.

```
deploy/eks/
├── cloudformation/
│   └── eks-cluster.yaml      VPC, EKS, node group, ECR, EBS CSI IRSA
├── kustomization.yaml        default entrypoint: includes profiles/5g
├── profiles/
│   ├── 5g/                   PROFILE=5g (default)
│   │   ├── kustomization.yaml  overlay (patches k8s/ + nextgsim/k8s/)
│   │   ├── patches/            per-concern strategic-merge patches
│   │   └── profile.env         namespace, images, features, rollout hooks
│   ├── epc/                  PROFILE=epc (nextg-epc): EPC + LTE eNB/UE
│   │   ├── kustomization.yaml  mongodb + epc.yaml + the unmodified compose configs
│   │   ├── epc.yaml            9 Deployments; 8 headless Services (not lte-ue)
│   │   ├── namespace.yaml      nextg-epc, pod-security privileged
│   │   ├── profile.env         namespace, images, features, rollout hooks
│   │   └── scripts/            epc-run.sh (entrypoint), epc-peers-check.sh (liveness)
│   ├── interworking/         PROFILE=interworking (nextg-interworking): 5g + epc as one core
│   │   ├── kustomization.yaml  ../5g + epc/ and the patches of both
│   │   ├── epc/                ../epc without its store, PCRF, PGW-C and PGW-U
│   │   ├── mme.yaml            the compose mme.yaml plus N26
│   │   ├── profile.env         sources ../5g/profile.env; the N26 switch
│   │   └── test-render.sh      self-test, no cluster
│   └── 6g/                   PROFILE=6g (nextg-6g): the 5g overlay, feature build
│       ├── kustomization.yaml  ../5g in namespace nextg-6g
│       ├── namespace.yaml      nextg-6g, pod-security privileged
│       └── profile.env         sources ../5g/profile.env; features, -6g tag, config
├── platforms/
│   ├── eks/platform.env      PLATFORM=eks (default): ECR, gp3, PSA labels
│   ├── kind/platform.env     PLATFORM=kind: localhost:5002, emptyDir MongoDB
│   └── openshift/            PLATFORM=openshift: a given project, restricted-v2
│       ├── platform.env        knobs and hooks (post-render, SCC, live quota)
│       ├── teardown.sh         removes what a deploy applied, never the project
│       └── test-render.sh      self-test, no cluster
├── e2e-internet.sh           UE -> internet check, PROFILE=5g|epc|6g
├── lib/image-tag.sh          git-SHA image tag, shared by both scripts
├── lib/profile.sh            PROFILE loader, shared by both scripts
├── lib/platform.sh           PLATFORM loader and hook contract (deploy-eks.sh)
├── build-and-push.sh         build the profile's images (12 for 5g and 6g, 9 for epc, 18 for interworking), push to ECR or REGISTRY
├── deploy-eks.sh             apply the overlay in dependency order
└── README.md
```

## Profiles

Both scripts take `PROFILE=<name>` (default `5g`) and read
`profiles/<name>/`:

- `kustomization.yaml`: the overlay `deploy-eks.sh` renders.
- `profile.env`: sourced bash (loaded by `lib/profile.sh`) that sets:

| Variable | Meaning |
|---|---|
| `PROFILE_NAMESPACE` | namespace the profile deploys into (required) |
| `PROFILE_NAMESPACE_MANIFEST` | repo-relative manifest that creates it; empty: `kubectl create namespace` |
| `PROFILE_POD_SECURITY` | forced `pod-security.kubernetes.io/enforce` level; empty: baseline, or privileged with `ENABLE_DATAPLANE=true` |
| `PROFILE_KUSTOMIZE_FLAGS` | extra `kubectl kustomize` flags |
| `PROFILE_CARGO_FEATURES` | cargo features the binaries are built with (informational) |
| `PROFILE_TAG_SUFFIX` | appended to the SHA-derived tags (not to an explicit `IMAGE_TAG`) |
| `PROFILE_CORE_NFS` | core images, `<image>:<binary>`, packaged with `Dockerfile.nf` |
| `PROFILE_SIM_IMAGES` | simulator images, `<image>:<Dockerfile>:<context>:<binary>[,...]`, relative to nextgsim |
| `PROFILE_ADVERTISE_NFS` | NFs whose advertised SBI address is rewritten to the pod IP |
| `PROFILE_HNET_SECRET` | `true`: create the `udm-hnet-keys` Secret |
| `PROFILE_DATAPLANE_DEPLOYMENT` / `_PATCH` | what `ENABLE_DATAPLANE=true` swaps in |
| `profile_postrender <file>` | in-place transform of the rendered manifests (before the generic rewrites) |
| `profile_rollout()` / `profile_summary()` | rollout waits after apply; closing summary |
| `profile_build_hint()` | build commands `build-and-push.sh` prints when binaries are missing (checked before any AWS call) |

`CORE_BIN_DIR=<dir>` makes `build-and-push.sh` package core binaries from a
directory other than `nextgcore/binaries/`, e.g. a feature build's own output.

`PROFILE=5g` renders byte-identically to the overlay before profiles existed,
and `build-and-push.sh` issues the same docker/aws commands.
`DRY_RUN=true` writes `rendered.dryrun.yaml` for 5g and
`rendered.dryrun.<profile>.yaml` for the others; a platform other than eks adds
its name (`rendered.dryrun.kind.yaml`, `rendered.dryrun.demo.openshift.yaml`).

## Platforms

A profile says WHAT is deployed; `PLATFORM=<name>` (default `eks`) says WHERE.
Despite its path, this directory serves EKS, kind and OpenShift clusters.
`deploy-eks.sh` loads `platforms/<name>/platform.env` (with `lib/platform.sh`)
after the profile. It never tests the platform's name itself: it calls the
platform's hooks.

| Platform | Registry default | MongoDB default | Namespace |
|---|---|---|---|
| `eks` | the account's ECR (needs the aws CLI and credentials) | gp3 PVCs (`EPHEMERAL_STORAGE=auto`) | created, Pod Security label |
| `kind` | `localhost:5002` (no aws) | emptyDir (`EPHEMERAL_STORAGE=true`) | created, Pod Security label |
| `openshift` | the cluster's internal registry, `REPO_PREFIX` the project | emptyDir (`EPHEMERAL_STORAGE=true`) | the project (`OPENSHIFT_PROJECT`), given: never created, labelled or deleted |

An env var always wins over a platform default, e.g. `PLATFORM=kind
REGISTRY=reg.example:5000`. On kind, the data-plane UPF still needs a node
labelled `nextg.io/dataplane=true`. A profile may not set a platform's knob:
`deploy-eks.sh` refuses one that does.

### PLATFORM=openshift

`PROFILE=demo PLATFORM=openshift OPENSHIFT_PROJECT=<project>` deploys into an
OpenShift project under the restricted-v2 SCC, with `KUBECONFIG` pointing at the
project's own kubeconfig. Every profile renders there. `platforms/openshift/
platform.env` documents the knobs:
- `OPENSHIFT_PHASE`: p1 is the control plane; p1b adds the RAN that needs no
  privilege; p2 is everything.
- `OPENSHIFT_IMAGE_MIRROR` and `OPENSHIFT_IMAGE_TAGS`;
- `OPENSHIFT_OBSERVABILITY`;
- the static limits budget `OPENSHIFT_QUOTA_CPU` / `_MEMORY`;
- `OPENSHIFT_DATAPLANE_NODE_LABELLED`.

Before anything is created, the run checks:
- the project exists;
- in p2, that the `default` ServiceAccount may use the privileged SCC;
- that the live ResourceQuotas have room for the render (a warning if the
  project user cannot read them).

A tenant can neither label nor list nodes, so the data-plane UPF's
`nextg.io/dataplane=true` pin is dropped, with a warning, unless
`OPENSHIFT_DATAPLANE_NODE_LABELLED=true` says a labelled node exists.
`platforms/openshift/teardown.sh` removes what a deploy applied, and nothing
else. `platforms/openshift/test-render.sh` is the self-test (no cluster).

`PROFILE=openshift` is the same deploy under its old name, kept for one release.
It warns, keeps its own SMF nfInstanceId, and refuses any `PLATFORM` but
openshift.

A `platform.env` sets its knob defaults (`REGISTRY`, `REPO_PREFIX`,
`EPHEMERAL_STORAGE`) as `${VAR:-default}` and defines:

| Hook | Required | Called |
|---|---|---|
| `platform_preflight` | yes | not on a DRY_RUN, before the confirmation (eks, kind: aws only for an ECR registry; openshift: the project is named, the p2 SCC) |
| `platform_namespace` | yes | the namespace step (eks, kind: create and label it, or check a given one exists) |
| `platform_privilege_check` | no-op default | after the namespace step, before any Secret or apply (openshift: the live ResourceQuotas) |
| `platform_postrender <file>` | no-op default | after `profile_finalize`, before the DRY_RUN exit and the apply (openshift: fit the render to the project, then save it for teardown) |
| `platform_dataplane_placement` | default `keep` | prints `keep` or `drop`: whether the data-plane UPF keeps its `nextg.io/dataplane=true` nodeSelector |
| `platform_summary` | no-op default | after `profile_summary` (openshift: the teardown command) |
| `platform_exec <deployment> <container> -- <command...>` | default: `kubectl exec` in the profile's namespace | by a demo's own scripts, not by `deploy-eks.sh` |

A missing required hook fails the load, before anything is rendered.

## PROFILE=epc

`profiles/epc/` is `docker/rust/docker-compose-epc.yml`, the nightly EPC
stage, in namespace `nextg-epc`:
- mongodb + the shared subscriber seed;
- hss, pcrf, sgwc, sgwu, mme;
- pgwc (`smfd`) and pgwu (`upfd`);
- nextgsim's LTE `enb` and `lte-ue`.

Every EPC Deployment (not mongodb or its init Job) has `nodeSelector: nextg.io/dataplane=true`, so
at least one node must carry that label (CloudFormation
`EnableDataPlanePrivileges=true` sets it on the node group; on an existing
cluster, `kubectl label node <n> nextg.io/dataplane=true`). On OpenShift the
selector is dropped, unless `OPENSHIFT_DATAPLANE_NODE_LABELLED=true`.

**Configs.** The compose configs are mounted unmodified, from their real
paths (hence `--load-restrictor LoadRestrictionsNone`).
`profiles/epc/scripts/epc-run.sh`, the entrypoint of every pod, maps each
compose address `172.24.0.N` to this pod's IP (its own node) or to the peer's
pod IP from a headless Service. Both nextgcore's EPC configs and nextgsim's
`IpAddr` fields need literal IPs. The Services use
`publishNotReadyAddresses`, so the HSS and MME, which name each other,
cannot deadlock.

**Restarted peers.** The resolution runs at every container start. The
liveness probe `epc-peers-check.sh` fails when a recorded peer's IP changes,
so a restarted peer does not strand its dependents.

**Why pod IPs, not ClusterIPs.** GTP-C, PFCP and GTP-U peers address each
other by advertised F-TEID/F-SEID addresses. Per-flow kube-proxy NAT on those
UDP flows clashes in conntrack.

**S1-MME is kernel SCTP**, as in the nightly. mmed and lte-enb must be
built with their `kernel-sctp` features, and the nodes need the `sctp` kernel
module. The mme Service's `s1ap` port is `protocol: SCTP`; `S1AP_PROTOCOL`
overrides it.

**Node prerequisite: the `sctp` module.** A container shares the node's
kernel, so this cannot be fixed in an image. Without it, mme fails to bind
36412. Load it on each `nextg.io/dataplane=true` node and persist it across
reboots:

```bash
# a fresh cluster has no nextg-epc yet; deploy-eks.sh re-applies this later
kubectl apply -f profiles/epc/namespace.yaml
# a one-shot pod: it runs and completes; delete the node-debugger-* pod kubectl names
kubectl debug node/<n> -n nextg-epc --profile=sysadmin --image=busybox -- \
  chroot /host sh -c 'modprobe sctp && echo sctp > /etc/modules-load.d/sctp.conf'
kubectl -n nextg-epc exec deploy/mme -- grep -w sctp /proc/modules   # after deploy
```

A newly launched node needs the same step (or launch-template userData).

The images are built from those binaries:

```bash
# mmed with kernel SCTP, next to the six default-build EPC binaries
(cd src && cargo build --release -p nextgcore-mmed --features kernel-sctp)
mkdir -p /tmp/epc-binaries && cp src/target/release/nextgcore-mmed /tmp/epc-binaries/
for b in sgwcd sgwud hssd pcrfd smfd upfd; do cp binaries/nextgcore-$b /tmp/epc-binaries/; done
# nextgsim LTE eNB (kernel SCTP) and UE, into nextgsim/binaries/ (gitignored)
(cd ../nextgsim && cargo build --release -p nextgsim-enb --features kernel-sctp --bin lte-enb \
   && cargo build --release -p nextgsim-lte-ue --bin lte-ue \
   && mkdir -p binaries && cp target/release/lte-enb target/release/lte-ue binaries/)

PROFILE=epc CORE_BIN_DIR=/tmp/epc-binaries ./build-and-push.sh
# EPHEMERAL_STORAGE=true where there is no EBS CSI driver / gp3 class (devtest1)
EPHEMERAL_STORAGE=true PROFILE=epc ./deploy-eks.sh
PROFILE=epc ./e2e-internet.sh
```

**Storage.** MongoDB uses the shared StatefulSet with a gp3 PVC. On a cluster
without the EBS CSI driver (no gp3 StorageClass), the PVC stays Pending and
mongodb never starts; deploy with `EPHEMERAL_STORAGE=true` (an emptyDir, so
the subscriber data does not survive mongodb-0 being recreated).

`PROFILE=epc ./e2e-internet.sh` checks, from the logs, S1 Setup, EMM-REGISTERED,
the same default-bearer EBI on the UE and the MME, and the same dedicated-bearer
EBI on both (the PGW-C's local PCC rule `rtp` in `docker/rust/configs/epc/pgwc.yaml`:
QCI 1 GBR, UDP port 5004, activated at every attach, #1336), then the same ping /
DNS / HTTPS / PGW-U counter steps as the 5G profile, on `lteuetun5` (the default
bearer: the rule's TFT matches none of that traffic).

**Restarting a pod.** Deleting any one of the nine pods in the table below
recovers with no manual restart; the next `e2e-internet.sh` passes. Measured on
devtest1 (nextgcore cc8f97a, nextgsim 4a35c79), one deletion at a time; the
time runs from the delete to the first e2e PASS, retrying every e2e run plus
10 s:

| deleted | PASS after | recovers | how |
|---|---|---|---|
| pgwu | 124 s | on its own | the PGW-C's PFCP heartbeat sees the new Recovery Time Stamp, sends a Delete Bearer Request (cause 8); the MME detaches the UE (re-attach required) and the UE re-attaches |
| sgwu | 124 s | on its own | sgwc liveness-restarts; the MME sees the SGW-C restart counter change on Echo, detaches (re-attach required), and the UE re-attaches |
| pgwc | 73 s | on the UE's next uplink | the pods that track pgwc (sgwc, pcrf, mme) liveness-restart; the mme restart loses the UE contexts, so the UE's Service Request is rejected #9, the eNB releases the UE, and the UE re-attaches |
| sgwc | 39 s | on the UE's next uplink | mme liveness-restarts; then as for pgwc |
| mme | 130 s | on the UE's next uplink | enb liveness-restarts, the UE loses the radio link and camps again idle; then as for pgwc |
| enb | 113 s | on its own | lte-ue liveness-restarts and attaches afresh |
| hss | 74 s | on the UE's next uplink | mme (which tracks hss) liveness-restarts, losing the UE contexts; then as for pgwc |
| pcrf | 28 s | on its own | nothing tracks pcrf; the attached UE's bearer is unaffected, and the fresh attach of the next row (lte-ue) succeeded after it |
| lte-ue | 28 s | on its own | the new UE attaches afresh |

The hss, pcrf and lte-ue rows were measured later, on the same images.

**mongodb-0 is not in the table.** With `EPHEMERAL_STORAGE=true` (as above) its
emptyDir goes with the pod, so the subscriber the one-shot `mongodb-init` Job
seeded is lost and the next attach fails authentication at the HSS. Recover with
`kubectl -n <ns> delete job mongodb-init` first, then re-run `deploy-eks.sh`,
which runs the Job again. The delete is needed because the finished Job lingers
for 300 s (`ttlSecondsAfterFinished`); within that window `kubectl apply` leaves
it as it is and nothing is re-seeded. On a gp3 PVC the data survives.

**A long-lived deployment hangs (#724).** upfd deadlocks at its first periodic
usage report. smfd provisions a 3600 s Measurement Period by default, so a
PGW-U (or 5G UPF) that has carried traffic stops answering PFCP about an hour
later. Every new attach then fails (S5 cause 106). Until a build with #724's fix
is deployed, delete the pgwu pod (PROFILE=epc) or the upf pod in `nextg-system`
(PROFILE=5g) to recover.

"On the UE's next uplink": an MME restart loses the UE contexts, and the UE
stays EMM-REGISTERED and idle until it has data to send. No paging or periodic
TAU brings it back sooner. An idle UE with nothing to send stays down.

**Privileges.** The namespace is `privileged`. sgwu and pgwu run privileged
with `/dev/net/tun`. lte-ue gets NET_ADMIN and `/dev/net/tun`. The sysctls
(`ip_forward`, loose `rp_filter`) are not on the kubelet's safe list, so a
privileged busybox init container writes them into the pod's network
namespace. No `hostNetwork`, NodePort or LoadBalancer is used.

## PROFILE=interworking

The 5GS and the EPC as one core, in namespace `nextg-interworking`, for the
interworking of TS 23.501 §5.17.2.

**Not run yet.** The profile was only rendered and checked without a cluster
(`profiles/interworking/test-render.sh`). No UE has used it so far.

- The NFs, the gNB and the UE of PROFILE=5g. `smf` is also the PGW-C, `upf` also
  the PGW-U. The Services `pgwc` and `pgwu` have their pods.
- `hss`, `mme`, `sgwc`, `sgwu`, `enb` and `lte-ue` of PROFILE=epc. The default
  bearer goes over sgwc and sgwu. There is one MongoDB, and no pcrf: the PCF has
  the policy.
- The HSS registers at the NRF and tells the UDM when a UE registers in EPS. Its
  certificate is issued with those of the other NFs.

| Setting | Meaning |
|---|---|
| `N26=true` (default) | N26 between `amf` (port 2123) and `mme` (port 2124), and EPS bearers for the PDU sessions |
| `N26=false` | interworking without N26: `AMF_N26_*`, `MME_N26_INTERWORKING`, `SMF_EPS_INTERWORKING` and `mme.n26` are all left out |
| `S1AP_PROTOCOL` | as in PROFILE=epc |

```bash
PROFILE=interworking ./build-and-push.sh    # names the build commands for what is missing
ENABLE_DATAPLANE=true PROFILE=interworking N26=true ./deploy-eks.sh
```

**The EPC needs the `sctp` kernel module on the node**: S1-MME is kernel SCTP and has
no other transport. How to look for it and load it: [Node prerequisite: the `sctp`
module](#profileepc). The nodes also need the label `nextg.io/dataplane=true`, as for
PROFILE=epc. On OpenShift use
`OPENSHIFT_PHASE=p2`. In `p1` and `p1b` there is no `sgwu`, and `sgwc` waits for it.

**Two UEs, one subscriber.** `ue` and `lte-ue` have the same IMSI. `lte-ue` has 0
replicas at first. Both at the same time are a wrong test: the
core sees one subscriber that registers in two places. To go from the 5GS to the EPC:

```bash
kubectl scale -n nextg-interworking deploy/ue --replicas=0
kubectl wait -n nextg-interworking --for=delete pod -l app.kubernetes.io/name=ue
kubectl scale -n nextg-interworking deploy/lte-ue --replicas=1
```

The other way round for the EPC to the 5GS. A deploy sets the replicas back. This
is a UE that attaches afresh. The simulators have no UE that moves between the
systems with its context, so the moves over N26 need another UE.

**When a pod is replaced.** The EPC's pods restart when a peer in the EPC has another
address (see PROFILE=epc). `amf` and `mme` have each other's Service name for N26 and
look it up while they run, so neither restarts for the other one, and the UEs stay
registered.

**Privileges.** As in PROFILE=epc and in PROFILE=5g with the data plane: `sgwu` and
`upf` are privileged, `ue` and `lte-ue` have what they have there.

## PROFILE=6g

`profiles/6g/` is the 5G profile (its overlay is the resource, and
`profile.env` sources `../5g/profile.env`) in namespace `nextg-6g`, with two
differences:

- **Binaries.** The core is built with the runtime 6G / research features of
  the NFs it runs: `nextgcore-amfd/ntn`, `nextgcore-smfd/compute-aware-upf`,
  `nextgcore-upfd/compute-aware-upf`, `nextgcore-pcfd/intent-loop`,
  `nextgcore-udmd/nes`. They go to their own directory (`CORE_BIN_DIR`,
  default `/tmp/6g-binaries`), never `nextgcore/binaries/`, and the images are
  tagged `<sha>-6g`. The gNB and UE are the default nextgsim build.
- **Config.** `profile_postrender` rewrites the `nextg-system` Service FQDNs
  to `nextg-6g` (and fails if one survives), and switches on the UDM's `nes`
  block (idle threshold 86400 s, so the UDM never suspends during a run;
  energy gauges on the pod's loopback, port 9091) and the PCF's `intent`
  block (slice SST 1, latency target 20 ms; no NWDAF is deployed, so the loop
  observes `unavailable` and holds the baseline policy).

```bash
cd src && export CARGO_TARGET_DIR=/tmp/tgt-rel-6g && cargo build --release \
  -p nextgcore-nrfd -p nextgcore-amfd -p nextgcore-smfd -p nextgcore-upfd \
  -p nextgcore-ausfd -p nextgcore-udmd -p nextgcore-udrd -p nextgcore-pcfd \
  -p nextgcore-nssfd -p nextgcore-bsfd \
  --features nextgcore-amfd/ntn --features nextgcore-smfd/compute-aware-upf \
  --features nextgcore-upfd/compute-aware-upf --features nextgcore-pcfd/intent-loop \
  --features nextgcore-udmd/nes
mkdir -p /tmp/6g-binaries && cp "$CARGO_TARGET_DIR"/release/nextgcore-{nrf,amf,smf,upf,ausf,udm,udr,pcf,nssf,bsf}d /tmp/6g-binaries/
cd ../deploy/eks
PROFILE=6g ./build-and-push.sh
ENABLE_DATAPLANE=true EPHEMERAL_STORAGE=true PROFILE=6g ./deploy-eks.sh
PROFILE=6g ./e2e-internet.sh
```

`PROFILE=6g ./e2e-internet.sh` runs the 5G steps, then a 6G feature smoke
that reads each feature's runtime signature from the running pods, so a
default build under a `-6g` tag fails it:

| feature | signature |
|---|---|
| udmd `nes` | `NES enabled:` in the udm log, and `energy_consumption_watts` served on the udm pod's 127.0.0.1:9091 |
| pcfd `intent-loop` | `intent-loop: intent translated` and `intent-loop: monitor` in the pcf log |
| upfd `compute-aware-upf` | the UPF's PFCP Heartbeat Requests carry Load Control Information (captured with tshark in a debug container on the smf pod) |

amfd `ntn` and smfd `compute-aware-upf` have no signature with this RAN and
one UPF (no NTN access, a pool of one); the run proves those builds still
register the UE and carry its traffic.

## Images are tagged by git SHA, not `:latest`

Both scripts derive the tag from `git rev-parse --short=12 HEAD` of the
repository each image is built from — nextgcore for the core NFs,
nextgsim for the simulator images (`gnb`/`ue`, or `lte-enb`/`lte-ue`), since
those are separate repos at separate commits. A dirty tree appends `-dirty`. Neither script passes the tag to
the other: both read the same two repos, so they agree by construction
(`lib/image-tag.sh`).

**Why this matters.** With a mutable `:latest`, the Deployment spec text
is identical before and after a rebuild, so `kubectl apply` writes no new
ReplicaSet and the running pods keep the **old** image — while the script
exits 0, prints `Deployed.`, and its `kubectl rollout status` loop passes
trivially against those stale pods. Observed on devtest1: the running AMF
was `sha256:1338b825` while the freshly pushed tag was `sha256:2665d4ca`,
so an E2E run was reporting on code that had never been deployed.
`imagePullPolicy: Always` does not save this — with no spec change no
container is restarted, so nothing is re-pulled.

After the rollout waits, `deploy-eks.sh` additionally asserts that every
running container's image is the one the manifests asked for, and fails
with the bottom-up `rollout restart` command if any pod is stale. A
rollout wait alone cannot detect this.

A rollout wait fails fast on a crash loop (#1651). Every wait
(`nextg_rollout_wait` in `lib/profile.sh`) checks the pods of the workload's
current revision every `NEXTG_ROLLOUT_POLL` seconds (a positive integer,
default 5). A container that is not Ready after more than
`NEXTG_ROLLOUT_RESTART_LIMIT` restarts (default 3) fails the deploy at once
with its last 20 log lines. That includes `CrashLoopBackOff`, which the kubelet
enters after the first exit, so a single transient crash is not counted. A
crash-looping prometheus, grafana or jaeger pod is reported but does not fail
the deploy. An INT or TERM to the deploy also stops the background wait. Without this check the deploy only failed when
every timeout had expired. The previous revision's pods are not counted, so a
deploy that replaces a crash-looping build is not failed by it. The rules are
in `lib/crashloop.py` (fixtures in `lib/test_crashloop.py`), and the wait has
its own self-test in `lib/test-rollout-wait.sh`.

To pin a release or redeploy an older build, set `IMAGE_TAG` on **both**
scripts; `IMAGE_TAG=latest` still works but warns.

## Peer addressing: Service names and NRF profiles, re-resolved by the NFs

Every peer is named by its Service or found through the NRF, and the process
that dials it re-resolves it. So a single pod restart (new pod IP) recovers on
its own, with no dependent restarted by hand:

| dialler -> peer | config | re-resolved |
|---|---|---|
| SMF -> UPF (PFCP) | `UPF_PFCP_ADDR=upf.<ns>.svc.cluster.local` | before every Association Setup attempt (#658) |
| gNB -> AMF (NGAP) | `amf_configs[].address: amf.<ns>.svc...` | on every reconnect, and every 5 s (nextgsim #286) |
| gNB -> UPF (GTP-U) | `upf_addr: upf.<ns>.svc...` | per PDU session (the SMF's UL tunnel address) |
| UE -> gNB (RLS) | `gnb_search_list: [gnb.<ns>.svc...]` | at start, every 5 s, on losing the cell (nextgsim #286) |
| SBI consumers -> producers, a new request | NRF discovery | from the discovery cache (kept current by the NRF's notifications, #668), else an NRF lookup. A transport failure to an endpoint the cache still names evicts that profile and resends the request once to another instance of the service (#664). |
| AMF -> SMF, an existing PDU session | the SMF that created the SM context (#669): its endpoint and its `nfInstanceId` | before every exchange: that same instance's current endpoint, from the discovery cache or one NRF lookup; when neither lists the instance, the recorded endpoint. A move found is recorded on the session (#2309). |

A PDU session's exchanges must reach the SMF holding its context, so they are
pinned to that SMF at creation (#669). Before #2309 the pin was the SMF pod's IP
alone. A re-created SMF pod registers under the same pinned `nfInstanceId`
(`NEXTGCORE_SMF_INSTANCE_ID`) at a new IP. The old pod's NRF deregistration had
already dropped its cached profile, so nothing was cached at the old IP, the #664
resend found nothing, and every exchange for the session waited out a connect
timeout to the dead pod. amfd now follows the instance ID, never another
instance. The instance is the one the CreateSMContext answer names in its
`3gpp-Sbi-Producer-Id` (#2330). For an SMF that names none, it is the one SMF the
discovery cache lists at the address that created the context.

A 404 CONTEXT_NOT_FOUND releases the session (see "SMF durable state") only when
it comes from the session's own SMF (#2312):

- **A session with a recorded SMF instance:** the answer's `3gpp-Sbi-Producer-Id`
  header (TS 29.500 §5.2.3.2.8) must name that instance. smfd names itself in
  every Nsmf_PDUSession answer. The producer's own word covers the case no
  endpoint check can: the discovery cache still names the instance at an IP that
  another SMF has taken, before the NRF reports the move.
- **A session without one:** its endpoint must be the configured `SMF_SBI_ADDR`
  target (the one-SMF topology without an NRF, when its SMF names no producer at
  Create: since #2330 a session records the instance its CreateSMContext answer
  names, NRF or not). It must not be one that several discovered SMFs shared when
  the session was created, nor one that several discovered SMFs serve now. The
  second check covers a session restored from a store record written before
  #2309, which records no sharing.

A 404 releases nothing in these cases:

- it names another producer, or none (an SMF that does not send the header: an
  smfd from before #2312, or another vendor's);
- it comes from an instance-less session's other address, for example the old
  pod IP of a session restored from a store record written before #2309;
- it comes from another instance after a #664 resend.

The UE then gets a failed re-activation and keeps the session.

Upgrade smfd before amfd, or both together. An amfd with #2312 does not trust a
404 without a `3gpp-Sbi-Producer-Id` for a session with a recorded SMF instance.
So until smfd is upgraded, a session its SMF lost is kept as a failed
re-activation instead of being released.

The producer check assumes each SMF's instance ID is unique in the network, as
TS 29.510 requires, and kept across restarts (#2331):

- **Unique:** a 404 from another SMF that carries the same ID is trusted. Every
  namespace of a cluster shares the pod network and reuses the others' pod IPs,
  so each runs its SMF under its own ID. deploy-eks.sh pins the profile's
  `PROFILE_SMF_INSTANCE_ID` (6g, demo) in the render, and issues the SMF's
  certificate (`urn:uuid:<id>`) for it; PROFILE=5g (`nextg-system`) keeps the
  base manifests' ID, the `smf` row of `docker/rust/certs/nf-identities.txt`.
  Set `SMF_INSTANCE_ID=<uuid v4>` for a second cluster on the same network.
  deploy-eks.sh refuses an ID another profile's namespace runs its SMF under
  (#2412): the `smf` row's on 6g or demo, and another profile's
  `PROFILE_SMF_INSTANCE_ID` on any. The first deploy after a change of ID issues
  a new nf-tls CA version, as any change of a certificate's identity does, so
  every NF in the namespace restarts once. In a stack that keeps amfd and smfd
  state across that restart, the PDU sessions alive at the change are then kept
  as failed re-activations, not released: the AMF recorded the old SMF ID, which
  never registers again, and the new SMF's 404s name the new one. The Helm
  chart derives each release's ID from `global.siteId`, the namespace and the
  release. Each compose stack runs its SMF under its own ID too
  (`SBI_TLS_IDS`, `docker/rust/certs/README.md`).
- **Kept across restarts:** a restarted smfd without durable state releases its
  predecessor's sessions only under the same, pinned ID. Without a pin smfd
  generates a new ID at each start, a new instance: its 404s name that ID, and the
  sessions are kept as failed re-activations. This holds in a one-SMF deployment
  without an NRF too, since its sessions record the instance their
  CreateSMContext answer names (#2330).

smfd refuses to start when its pinned ID (`NEXTGCORE_SMF_INSTANCE_ID`, or
`NEXTGCORE_NF_INSTANCE_ID`) is not a UUID version 4 (TS 29.571 §5.3.2), and
names the variable: it would otherwise register and answer under a
`3gpp-Sbi-Producer-Id` that TS 29.500 §5.2.3.2.8 does not allow.

The amf, gnb and upf Services are **headless** (`patches/headless-services.yaml`)
so the names resolve to pod IPs: that is what lets a moved pod be noticed, and
it keeps kube-proxy out of the NGAP/RLS/GTP-U UDP paths.

The gNB's own `link_ip`/`ngap_ip`/`gtp_ip` are still written from the pod IP by
an init container: the gNB advertises them in NGAP and GTP-U, and 0.0.0.0 is
not an address a peer can answer.

What a restart of each pod does now (validated on devtest1):
- **UPF**: the SMF re-resolves, sees the new Recovery Time Stamp, and releases
  each PDU session with 5GSM #39 "reactivation requested" (#667); the AMF
  delivers it (#666) and the UE re-establishes the session.
- **SMF**: without a state file, a graceful shutdown releases the PFCP
  association and sends each UE PDU Session Release Command #39, and the UE
  re-establishes its session (#718). With a state file that survives, the
  association is kept and the next smfd restores the sessions (#677). A new pod
  without the state (an `emptyDir` lost with its pod, the overlay removed) is
  covered in "SMF durable state" (#2309).
- **AMF**: the gNB notices the move, releases its UEs and re-runs NG Setup; the
  UE's Service Request is rejected #9 and it registers again (#675).
- **gNB**: the UE re-resolves the gNB name. A UE that attached to the OLD gNB pod
  during a rolling update is still being fixed in nextgsim (see that repo's
  open issues).

Before these fixes the simulator's config types were `IpAddr` and the SMF's
`UPF_PFCP_ADDR` a `SocketAddr`, so init containers wrote each peer's IP at pod
start, and `deploy-eks.sh` had to restart dependents whose peer had moved
(#436). A pod restarted later, outside the script, stranded its dependents.

## NGAP transport: UDP, deliberately

`--sctp-backend` defaults to `userspace` — sctp-proto over **UDP**
(`nextgcore-amfd/src/lib.rs:338`, parsed by `SctpBackend::parse` at
`ngap_path.rs:64`). Kernel SCTP needs the `kernel-sctp` build feature;
requesting `kernel` from a binary built without it is a hard startup error by
design (`ngap_path.rs:131-137`).

So port 38412 is declared `protocol: UDP` by default. That is correct for the
matched nextgsim gNB. `N2_DTLS=true` changes it, see the next section.

Two consequences worth stating plainly:

- **A third-party RAN cannot attach as deployed.** Real gNBs speak SCTP over
  IP proto 132. Interop needs `--sctp-backend kernel`, port 38412 declared
  `protocol: SCTP`, the `sctp` module on the node (see PROFILE=epc) and SCTP on
  the load balancer. It also needs an amfd built with `kernel-sctp`: the
  builder image (`docker/rust/Dockerfile.builder`, used by
  `docker/rust/build.sh` and CI) already builds amfd and mmed that way, but a
  plain `cargo build --release` does not.
- The Helm chart at `nextgcore/deploy/helm/` declares 38412 as `protocol: UDP`
  for the same reason (`amf.ngap.sctpBackend: kernel` makes it SCTP), and mounts a real config for all 10 NFs. Both gaps this
  section used to warn about are fixed (see #124). The chart deploys the
  **control plane only** — no gNB/UE, no monitoring — so prefer this overlay
  for a full EKS bring-up, and the chart when you want just a 5GC.

## DTLS on N2 (`N2_DTLS`)

Without it nothing protects N2: whoever is on the path between the gNB and the
AMF can read keys there, and whoever reaches port 38412 can act as a gNB. TS
33.501 §9.2 asks for DTLS over SCTP or IPsec.

```bash
N2_DTLS=true ./deploy-eks.sh                                  # any PROFILE with an AMF, any PLATFORM
kubectl -n <ns> logs deploy/amf | grep 'is under DTLS'
```

| `N2_DTLS` | What the AMF and its gNBs get |
|---|---|
| `auto` (default) | what the live AMF has; `false` on a fresh install. So a plain re-run does not take the protection away. |
| `true` | kernel SCTP, port 38412 as `protocol: SCTP`, and `mode: required` on both sides: an AMF or a gNB without DTLS is refused |
| `false` | plain SCTP over UDP |

`lib/n2_dtls.py` changes the render. Each gNB Deployment gets a certificate of
its own, and the AMF's `amf.ngap.security.gnbs` says which gNB ID it may have.
A render that it does not understand is refused (a second AMF, a gNB with two
AMFs, N2 security that is configured already).

- **Every node that can run the AMF or a gNB needs the `sctp` kernel module.**
  Load it as "Node prerequisite" under PROFILE=epc describes; a container cannot
  do it. On kind the nodes share the kernel of the Docker host, so load it there.
  On OpenShift only a cluster administrator can (a MachineConfig with
  `/etc/modules-load.d`, where the module is also on the default blacklist).
  Without it the AMF does not start with the kernel backend.
- **The network between the nodes must carry SCTP** (IP protocol 132). The security
  groups of `cloudformation/` do, since they allow every protocol between the nodes.
- **The images must have the `kernel-sctp` builds** of amfd and nr-gnb, as those of
  `docker/rust/Dockerfile.builder` have.
- **The certificates are for development.** `k8s/n2-tls-secrets.sh` makes a CA for N2
  alone and the Secrets `n2-tls-<deployment>-<version>`. The key of the CA is
  deleted at once. They are kept until one is missing or has less than 30 days left;
  then all are made anew, and the AMF and the gNBs roll together. For real use put
  certificates of the operator's PKI (TS 33.310 §6.1.3a) in Secrets with the same
  keys (`tls.crt`, `tls.key`, `ca.crt`).
- **IPsec instead:** where a security gateway or an encrypted pod network protects N2,
  leave `N2_DTLS=false` and set `external_protection: true` in `amf.ngap.security` and in
  the gNB's `n2_security`. No configuration here sets it, because none of these
  platforms gives that protection by itself.

`k8s/demo-check.sh verify-n2-dtls` checks it on running pods.

## Prerequisites

```bash
aws --version && kubectl version --client && docker --version
aws sts get-caller-identity          # must succeed
```

The binaries must be built first. They are not committed: `nextgcore/binaries/`
and `nextgsim/binaries/` are gitignored, and `build-and-push.sh` fails
listing whatever is missing, with the commands to build it, before any AWS
call (#716).

- `nextgcore/binaries/`: `cd src && cargo build --release`, then copy the
  daemons from `src/target/release/`. The workspace builds all 28 NF daemons
  plus `nextgcore-webui`; PROFILE=5g packages 10 of them, PROFILE=epc 7.
  PROFILE=epc: mmed must be the kernel-sctp build (see PROFILE=epc above); the
  default build starts but binds nothing on 36412.
- `nextgsim/binaries/nr-gnb`, `nr-ue` (PROFILE=5g), or `lte-enb`, `lte-ue`
  (PROFILE=epc, see above). Both profiles build from the nextgsim repo root,
  as nextgsim's own CI does: `Dockerfile.ue-local` also COPYs
  `scripts/nr-ue-deregister.sh` (nextgsim #373, #1099). `nr-cli` is optional;
  the UE image ships it when `binaries/nr-cli` is present.

## Deploy

```bash
# 1. Infrastructure (~15 min: EKS control plane is the slow part)
aws cloudformation deploy \
  --template-file cloudformation/eks-cluster.yaml \
  --stack-name nextg-eks \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
      ClusterName=nextg \
      AllowedAdminCidr=$(curl -s https://checkip.amazonaws.com)/32

# 2. Credentials
aws eks update-kubeconfig --region us-west-2 --name nextg

# 3. Images -> ECR (tagged by git SHA; see below)
./build-and-push.sh

# 4. Workload (derives the same SHA tags, so needs no tag argument)
./deploy-eks.sh
```

### Re-running against an existing install

`ENABLE_DATAPLANE` and `EPHEMERAL_STORAGE` default to `auto`: a re-run keeps
whatever the live install has (a privileged data-plane UPF, an emptyDir or
PVC MongoDB), and the confirmation prompt says so. A fresh install resolves
`auto` to `false`. Set either to `true`/`false` to change the mode on purpose.

MongoDB's `volumeClaimTemplates` are immutable, so switching its storage, or
its claim's size or class, means deleting and recreating the StatefulSet. The
script checks the rendered StatefulSet against the live one before applying
anything, and refuses unless `RECREATE_MONGODB=true` is set. On an emptyDir
install the recreate loses the subscriber data; a PVC install keeps its
claims.

## Verify

```bash
kubectl get pods -n nextg-system -o wide
kubectl logs -n nextg-system deploy/nrf | grep -i register   # NF registrations
kubectl logs -n nextg-system deploy/amf | grep -i ngap       # gNB association
kubectl logs -n nextg-system deploy/ue  | grep -i "5GMM\|REGISTERED"
```

Expected on a default (no data plane) deploy: all pods `Running`, 10 NFs
registered with the NRF, the gNB associated over NGAP, and the UE reaching
`MM_REGISTERED` with a PDU session established. **`ping` from the UE will not
work** — see below.

### UE to internet (`e2e-internet.sh`)

With the data plane on (`ENABLE_DATAPLANE=true`), check real traffic from the
UE through the PDU session:

```bash
PROFILE=5g ./e2e-internet.sh
```

It runs from an ephemeral `kubectl debug --target=ue --profile=netadmin`
netshoot container (no image change). It finds the UE's PDU-session interface
(`<tun>`: the first `uesimtun*` with an IPv4 address, since nextgsim names
them `<tun_name><N>`; `TUN=<name>` pins one) and prints PASS/FAIL for `ping -I
<tun> -c 10 <the node of each UPF pod>` (0% loss: every hop of the core, both
ways, nothing outside the cluster; `E2E_INCLUSTER_TARGET="<ip> ..."` replaces
the targets), `ping -I <tun> -c 10 8.8.8.8` (0% loss; a lossy burst is run once
more, only when the in-cluster ping passed, and both bursts' loss is printed,
tagged #2477), `dig @8.8.8.8 -b <UE IP>` (DNS through the
tunnel), `curl --interface <tun>` to the dig answer (200), and the UPF's
"Data plane stats" UL/DL counters (both must increase). A temporary policy
route (`from <UE IP> lookup 145`, `default dev <tun> table 145`) keeps every
UE-sourced packet, DNS included, in the tunnel; it is removed on exit. Exit 0
only when every step passes.

The in-cluster ping leaves the UPF's N6 with the UPF pod's address. On EKS
the node security groups must allow ICMP from it to the target node; when no
echo comes back, the step FAILs and says so. Point `E2E_INCLUSTER_TARGET` at
another in-cluster address that answers if they do not. The internet ping's
retry exists because loss beyond the cluster is not ours: under kind on a
Mac, the host's Wi-Fi drops about 1% of echoes (nextgcore#2477).

## The user plane does not work by default

`EnableDataPlanePrivileges=false` (the default) means the UPF runs with
`--no-dataplane`. That flag is real (`nextgcore-upfd/src/main.rs:132`) and the
UPF wrapper already falls back to it when TUN creation fails.

Signalling — NGAP, NAS, PFCP, SBI, registration, PDU session establishment —
all works. **User-plane forwarding does not**, so a UE `ping` fails.

To get a real data plane the UPF needs `privileged: true`, `NET_ADMIN`,
`SYS_ADMIN` and a hostPath mount of `/dev/net/tun` to create its `ogstun`
device, plus `net.ipv4.ip_forward=1` and an iptables MASQUERADE rule. On a
managed cluster that means:

- Pod Security Admission on `nextg-system` must be `privileged`, not
  `baseline`/`restricted`.
- The node must permit it (no restrictive Karpenter/Auto-mode policy).
- Note `docker/rust/Dockerfile.core` sets `USER nextgcore`, while
  `docker-compose.yml` runs the UPF as `user: root`. The Kind manifest sets
  neither, so the wrapper's `ip`/`iptables` calls run as a non-root user and
  fail even where the capabilities would have allowed them. The overlay's
  data-plane patch sets `runAsUser: 0` to fix that.

Enable with `EnableDataPlanePrivileges=true` on the stack **and**
`ENABLE_DATAPLANE=true ./deploy-eks.sh`. Treat it as a separate exercise from
control-plane bring-up.

## SMF durable state (optional, off by default)

By default smfd keeps its PFCP sessions, policy bindings and IPv4 allocations in
memory. A graceful SMF restart therefore releases its N4 association and sends
each UE a PDU Session Release Command #39, and the UE re-establishes its session
(devtest1: data path back in about 7-16 s). With a state file
(`NEXTGCORE_SMF_STATE_FILE` or `--state-file`), smfd keeps the association on
shutdown, and the next incarnation restores the sessions and asks the UPF to
retain them (PFCP Session Retention Information). No #39 is sent, and the UE
keeps its session.

The profiles leave it off. To try it, patch the running smf Deployment:

```bash
kubectl -n nextg-system patch deploy smf --type=json \
  --patch-file examples/smf-durable-state-emptydir.json
```

`examples/smf-durable-state-emptydir.json` adds an `emptyDir` at
`/var/lib/nextgcore-smf` and `NEXTGCORE_SMF_STATE_FILE=/var/lib/nextgcore-smf/state.json`.
An `emptyDir` survives a **container** restart in the same pod, but not pod
re-creation. Validated on devtest1 (run 4, nextgcore #1346) with
`kubectl exec deploy/smf -- sh -c 'kill -TERM 1'`:
- smfd logs `PFCP association kept on shutdown`, then `SMF durable state restored: 1 PFCP session(s) ...`;
- upfd logs `PFCP Session Retention Information ...: kept 1 session(s)`;
- the UE received no #39;
- the uplink, downlink and paging all worked.

**Surviving pod re-creation** (a delete, a node loss, a rollout) needs the state file on
a PersistentVolume. Replace the `emptyDir` with a `persistentVolumeClaim` from an
EBS-CSI (`ebs.csi.aws.com`, ReadWriteOnce, and the replica pinned to one) or EFS
(`efs.csi.aws.com`) StorageClass. devtest1 has neither: its only class, `gp2`, uses
the in-tree `kubernetes.io/aws-ebs` provisioner, which needs the EBS CSI driver
on current EKS. Installing one is a cluster and IAM change.

Remove the patch before re-running `deploy-eks.sh`. `kubectl apply` keeps fields
that `kubectl patch` added, so delete them with a JSON patch that removes the env
entry, the volume mount and the volume.

**Removing the patch, or re-creating the pod, loses the sessions.** Removing the
patch is a rollout, so the new smfd pod starts with no state. A pod re-created
over an `emptyDir` does too. The old smfd kept the PFCP association and sent no
#39, so at first nothing tells the UE. When the new smfd associates, upfd clears
the old association's sessions. amfd finds out at each session's next SMF
exchange: the DEACTIVATED of an AN release, a release the gNB reports, or the
ACTIVATING of a Service Request or registration update. The new smfd answers 404
CONTEXT_NOT_FOUND, naming itself as the producer (#2312), and amfd releases the
session locally. The Service Accept or Registration Accept then
carries a PDU session status IE without that session, so the UE releases it too
(TS 24.501 §5.6.1.4.1) and can establish a new one (#2309).

amfd reaches the new pod because it follows the SMF's `nfInstanceId`, which
`NEXTGCORE_SMF_INSTANCE_ID` pins, to the pod's new IP. It does not keep dialling
the IP where the session was created.

## UDR state file

udrd keeps the AMF and SMF registrations, policy, application and exposure data
and the change subscriptions in `NEXTGCORE_UDR_STATE_FILE`
(`/var/lib/nextgcore/udr-state.json`), and reads them back at start (#2965).
Without them it answers 404 for every registered UE until that UE registers
again, and data provisioned over the API is gone. The subscriber records are in
MongoDB either way.

`k8s/manifests/udr.yaml` mounts the PersistentVolumeClaim `udr-state`
(ReadWriteOnce, 1Gi) there, on `gp3` in these profiles. It follows MongoDB's
storage: with `EPHEMERAL_STORAGE=true`, the default on kind and OpenShift, it is an
`emptyDir`. That survives a restart of the container, not of the pod.

One udrd writes the file: one replica, strategy `Recreate`. Do not scale the
Deployment. What the section below says about `kubectl delete pod` and
`ReadWriteOncePod` holds here too. The first deploy with this replaces the udr
pod, which starts with no state once more. To run without it, take the variable
out in an overlay; udrd then warns at start.

## UDM durable state (optional, off by default)

By default udmd keeps its SDM subscriptions, its am-data subscriptions at the UDR
(the "legs") and the am-data changes waiting for an AMF in memory (#1836). A udmd
restart then loses them. The AMF's SDM subscription is gone without the AMF
knowing, and provisioning changes stop reaching it until the UE registers again.
The leg refresh and the AMF retry still work without a state file. Only the
restart is not survived.

With a state file (`NEXTGCORE_UDM_STATE_FILE` or `--state-file`), udmd writes all
of them before it answers, and restores them at start. Its first leg refresh then
re-points the UDR to the pod's new address.

The profiles leave it **off**, and udmd logs `no UDM state file ... lost on
restart` at start. The shipped Docker compose sets it on the `udm_state` volume.
Here, `UDM_DURABLE_STATE` turns it on (#1885):

```bash
UDM_DURABLE_STATE=pvc ./deploy-eks.sh        # a gp3 claim: survives pod re-creation
UDM_DURABLE_STATE=emptydir ./deploy-eks.sh   # no provisioner: container restarts only
DRY_RUN=true UDM_DURABLE_STATE=pvc ./deploy-eks.sh   # render only
```

| `UDM_DURABLE_STATE` | What the udm pod gets |
|---|---|
| `auto` (default) | The live udm Deployment's mode, so a plain re-run keeps the state file. A fresh install, or `DRY_RUN`, is `false`. |
| `false` | Memory-only, as before. |
| `pvc` | `components/udm-durable-state`: PersistentVolumeClaim `udm-state` (gp3, ReadWriteOnce, 1Gi) mounted at `/var/lib/nextgcore`, `NEXTGCORE_UDM_STATE_FILE=/var/lib/nextgcore/udm-state.json`, one replica, strategy `Recreate`. |
| `emptydir` | `k8s/components/udm-durable-state-emptydir`: the same mount and env on an `emptyDir`. |

Both are kustomize components over `k8s/manifests/udm.yaml`
(`k8s/components/udm-durable-state[-emptydir]`), so a plain `kubectl kustomize`
overlay can use them too. deploy-eks.sh adds them through a throwaway
kustomization over the profile, so no profile lists them. The pod's existing
`fsGroup: 999` makes the volume writable by the image's non-root `nextgcore`
user. No securityContext changes, and nothing is exposed.

**The trade-off.** An `emptyDir` lives as long as the pod. It survives a udmd
container restart (a crash, an OOM kill, a failed liveness probe). It does not
survive the pod being deleted, evicted, rescheduled or replaced by a rollout:
the new pod starts with no state, as with `false`. Surviving pod re-creation
needs `pvc`, which needs the EBS CSI driver behind the `gp3` class (the
CloudFormation template installs it). devtest1's only class, `gp2`, uses the
in-tree provisioner, so a `pvc` claim stays Pending there and the udm pod with
it.

**One writer per file.** The state is one udmd instance's. With `pvc` the
Deployment is pinned to one replica and `Recreate`, so a rollout stops the old
pod before the new one mounts the claim. Do not scale it: a second replica would
share the claim. `Recreate` covers rollouts only. A `kubectl delete pod` or a node
drain starts the replacement while the old pod terminates, and on the same node
a ReadWriteOnce claim lets both mount it for the grace period. A storage class
whose CSI driver supports `ReadWriteOncePod` closes that window: set
`accessModes: ["ReadWriteOncePod"]` in `components/udm-durable-state/pvc-gp3.yaml`
before the first apply, since a bound claim's access modes cannot change.

Turning it off again (`UDM_DURABLE_STATE=false`) removes the env, the mount and
the volume, but `kubectl apply` does not delete the `udm-state` claim. Delete it
yourself if the state should go. `auto` refuses a udm Deployment that a hand
`kubectl patch` gave the env or a `udm-state` volume this script did not render.
Remove the patch, or set the mode explicitly.

CI renders all of this offline (`deploy/check_nf_state_volume.py`): the base and
the default profiles carry no state volume, mount or env, and each mode carries
all three, for `k8s/`, the 5g and 6g profiles, and the Helm chart
(`udm.durableState`, see `deploy/helm/nextgcore/README.md`). The same script checks
the UDR's file, which is on in all of them.

## SMSF

`SMSF` says whether the core supports SMS over NAS. It is off in every profile: the AMF
then allows no UE to use it.

```bash
SMSF=true ./build-and-push.sh && SMSF=true ./deploy-eks.sh   # with SMS
./deploy-eks.sh                                              # without
DRY_RUN=true SMSF=true ./deploy-eks.sh                       # render only
```

| `SMSF` | What is deployed |
|---|---|
| `false`, or not set | No SMSF. One that runs is **not** removed, and not updated, see below. |
| `true` | The SMSF, its waiting messages on PersistentVolumeClaim `smsf-state` (ReadWriteOnce, 1Gi): `components/smsf` on EKS (gp3), `k8s/components/smsf` on the other platforms (the default class). `pvc` is the same. |
| `emptydir` | The same on an `emptyDir`, for a cluster without a volume provisioner: `k8s/components/smsf-emptydir`. |

Set it on **every** run, as the image tag: unlike `UDM_DURABLE_STATE` it is not taken from
what runs. The summary before the apply warns when an SMSF runs that this run leaves out.

- **The service centre.** `service_centre` in `k8s/components/smsf/configmap.yaml` is the
  number that each UE gets with a message. It is that of nextgsim; put your own.
- **Waiting messages.** The SMSF keeps a message whose receiver cannot be reached in
  `smsf-state.json`. With `emptydir` a pod that is deleted, evicted, rescheduled or
  replaced by a rollout loses them, and nobody is told.
- **What the file holds.** The text and the numbers of these messages, not encrypted, mode
  0600. A backup or a snapshot of the volume has them too.
- **One SMSF.** One replica, strategy `Recreate`. Do not scale it and do not run a second
  one: two SMSFs do not hand messages to each other.
- **Switching it off.** Deploy without `SMSF`, then delete it:
  `kubectl delete -n <namespace> deployment/smsf service/smsf configmap/smsf-config`.
  The claim stays with its messages until you delete `pvc/smsf-state` as well.

## Known limitations

Infrastructure (see `Outputs.Caveats` in the template):

- Public API endpoint enabled; defaults to `0.0.0.0/0` unless you override
  `AllowedAdminCidr`.
- Single NAT gateway — shared egress single point of failure.
- Node SG allows all protocols between nodes/pods. The 5G planes span UDP
  38412/4997/4998/2152/8805 and TCP 7777/9090 and pods talk pod-IP to pod-IP
  under the VPC CNI, so this is broad on purpose.
- Cluster admin granted to the account root principal. Narrow
  `DeployerAccessEntry` to a specific role.
- No KMS key for secrets encryption at rest.

Workload:

- **MongoDB is unauthenticated**, single replica, 8Gi gp3 EBS (or an emptyDir with `EPHEMERAL_STORAGE=true`), no backup. The init
  Job seeds a test subscriber's Ki/OPc. Those are test credentials from the
  Open5GS/UERANSIM defaults, but they are real key material in a ConfigMap —
  do not reuse on a shared cluster.
- The UDM's SUCI de-concealment private keys are moved into a Secret by this
  overlay (the Kind manifests reference `/etc/nextgcore/hnet/*.key` but never
  mount them, so the UDM crash-loops). A Secret is still base64, not
  encrypted — a real deployment wants KMS or an external secrets store.
- Grafana's admin password is in Secret `grafana-admin`, which `deploy-eks.sh`
  creates with a generated password when it is absent and never overwrites
  (#1100; no credential is in any manifest). To use your own password, create
  that Secret (key `password`) before the first deploy. To read it:
  `kubectl -n nextg-system get secret grafana-admin -o jsonpath='{.data.password}' | base64 -d`.
  Grafana, Prometheus, Jaeger and the NRF are ClusterIP Services, in the base
  manifests as on EKS (#1365); reach them with `kubectl port-forward`.
- Single replica per NF. The NFs hold per-UE state in a process-global context
  and the NRF is the source of truth for topology; `replicas: 2` has not been
  validated and is not expected to work.
- PROFILE=5g deploys 10 of nextgcore's 28 NFs (the 5G control + user
  plane). The EPC tier, with nextgsim's LTE eNB/UE, is PROFILE=epc (see above).
- A long-lived deployment hangs at upfd's first periodic usage report, in
  both profiles (#724; see "A long-lived deployment hangs" above).
- All 6G/AI features are off. That is the validated configuration: the
  nightly gate (`docker-build`, `docker-e2e`, `docker-e2e-epc` in
  `.github/workflows/ci.yml`) runs with every 6G flag disabled, and
  `e2e-internet.sh` is the on-cluster check.
