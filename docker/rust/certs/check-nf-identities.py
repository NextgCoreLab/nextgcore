#!/usr/bin/env python3
"""Fail when a compose stack pins an NF instance ID its certificate does not name.

The dev PKI (generate-dev-certs.sh) issues <name>.crt with the URI SAN
urn:uuid:<nfInstanceId> and the RFC 9310 NFTypes of its nf-identities.txt row
(TS 33.310 §6.1.3c.3). The NRF binds NFRegister / NFUpdate / NFDeregister to
that identity (#1611), so an NF that registers under any other ID is refused
once it talks to the NRF over mTLS (#1617). This check keeps the table and the
compose files in step:

1. In every docker/rust/docker-compose*.yml, a service named after a table row
   that sets NEXTGCORE_NF_INSTANCE_ID or NEXTGCORE_<TYPE>_INSTANCE_ID must set
   it to that row's nfInstanceId, and a per-type variable must be the one for
   the row's nfType. A stack's sbi-tls may give rows the stack's own ID
   (SBI_TLS_IDS="row=id ...", #2331); its services then pin, and its
   certificates name, that ID (rules 1 and 3), which must be a lower-case UUID
   version 4 and no other row's. No two stacks (docker-compose.yml and each
   file with a project name) run their SMF under one ID: an AMF releases a PDU
   session on its SMF's word (3gpp-Sbi-Producer-Id, #2312).
2. docker-compose.yml (the default stack) must pin every table row it runs,
   except the NFs that never register (SCP, SEPP).
3. A service that mounts a certificate volume tls-<name> (the stack's NRF
   clients, #1617 step d) presents <name>.crt to the NRF, so:
   - <name> is a table row, and the stack's sbi-tls service fills that volume
     (mounts it at /tls/<name>) and the service waits for it;
   - every UUID the service configures (its environment, its command, the
     host files it bind-mounts, and each file its entrypoint or command names
     in a volume the stack's `configs` service renders, read from that file's
     source, as are the files those name; #2337) is that row's nfInstanceId,
     and there is one:
     whatever pins its ID, the certificate names the same. There are two
     exceptions. One is a PEER TARGET (nextgsim#580/#596): the producer instance an NF asks
     the NRF for a token for (TS 29.510 targetNfInstanceId), under the key
     `ees_nf_instance_id`, or `nf_instance_id` directly in an `ees:` block
     (D443A's EAS and EEC naming the EES stand-in). It is exempt only where
     it is so named, and it must itself be a table row's ID. The other is a
     POLICY ENTRY of an EES (rows ees and ees-standin): the consumer that an
     entry of `ees.eas_policy` or `ees.eec_policy` names in `nf_instance_id`,
     and of a NEF (row nef): the AF that an entry of `nef.af_policy` or
     `nef.af_qos` names in `af`. Only that value is exempt, and it must be a
     row's ID; every other UUID of the EES's or NEF's config is still its own;
   - an NRF client other than the NRF names its pair and the trust anchor
     with NEXTGCORE_NRF_TLS_CLIENT_CERT / _KEY / NEXTGCORE_NRF_TLS_CA.
   And every volume sbi-tls itself fills, in any compose file, is mounted
   tls-<name>:/tls/<name> for a table row <name>. An overlay that only adds
   volumes to sbi-tls, for an NRF client outside this repo
   (docker-compose.sbi-roundtrip.yml), has no service of its own for the
   rules above to check; this keeps its names in step with the table.
   The table itself names no nfInstanceId twice.
4. Only sbi-tls mounts the host's certs/ directory (which may hold a host
   run's ca.key) or the sbi_pki volume (which holds the stack's CA key).
5. No NF -> NRF URI in the compose files or under configs/ is http://: every
   compose NRF serves TLS (#1617 step d), and an http:// NRF URI would put that
   NF's registration, heartbeats and token requests back on h2c. Checked are
   the `uri`s of an `nrf:` block, and any nrf-named flag, variable or key
   (--nrf-uri, NRF_URI, nrf_uri) set to an http:// value.

6. Kubernetes (k8s/, deploy/eks; --k8s): in each rendered kustomization, a
   pod that mounts a Secret nf-tls-<name> (k8s/nf-tls-secrets.sh issues it at
   deploy time) presents <name>.crt to the NRF, so:
   - <name> is a table row (or ca: the CA certificate alone, for a client
     that only discovers);
   - the container mounting it pins that row's nfInstanceId and no other
     UUID (its env, args, command and the ConfigMap keys it reads; a peer
     target and the policy entries of an EES or NEF as in rule 3 excepted, and
     checked to be rows), or, when
     one container hands several rows to processes of their own (the d443a
     EAS sidecar), each mounted row's ID is in what it configures. Two keys name
     an ID that is not the container's own (nextgsim#485), exempt at that key only:
     an NWDAF's nwdaf.demo_d446c.granted_instances, checked to be rows, and the
     one agent of agent_oauth.agents that has no identity (NO_IDENTITY_AGENT).
     The variable NEXTGCORE_SBI_TOKEN_ISSUERS (#2913) names the NRFs whose tokens the
     NF takes: its value is exempt, and each ID in it must be a row of type NRF;
   - a client other than the NRF names its pair and the CA with
     NEXTGCORE_NRF_TLS_CLIENT_CERT / _KEY / _CA (files <name>.crt, <name>.key,
     ca.crt) and sets NEXTGCORE_NRF_TLS_SERVER_NAME=nrf: the URIs dial the
     cluster FQDN or a ClusterIP, nrf.crt names DNS:nrf. An NF that dials another
     NRF (nrf-2) sets that one's name instead. The NRF that a client dials is a row
     of type NRF, and a client dials one NRF only. Two allowances: a host that is
     a shell variable ($...) is not compared, and in a Helm render the release name
     before the name of the Service is left out;
   - the key is mode 0400 or 0440, and a nextgcore image (non-root) reading it
     gets it through the pod's fsGroup with 0440;
   - an NRF's nrf.yaml serves TLS from its own Secret with client_auth optional;
   - a container that names an NRF URI outside a comment mounts an nf-tls
     Secret, or its own (next), and no NRF URI is http://. The NRF of a PLMN by its name in
     the home network domain (TS 23.003 §28.3.2.3.2) is reached through SEPPs, and has no
     certificate of this CA;
   - an NF whose NRF is in another deployment (the hss of the EPC profile,
     OWN_SBI) takes the settings from the ConfigMap <name>-sbi (envFrom) and the
     certificate from the Secret <name>-sbi-tls at /etc/nextgcore/tls. Both are
     made by hand, so both are optional and neither is committed; <name> is a
     table row, the key is readable as above, and settings that an overlay does
     render pin the row's ID and NEXTGCORE_NRF_TLS_SERVER_NAME=nrf;
   - nothing committed is an nf-tls Secret or holds a ca.key.
   Rule 5 also covers every file under k8s/, deploy/eks and deploy/helm,
   including scripts that curl the NRF (http://nrf..., any http://
   .../nnrf-... path). A recorded.* file of a verify-* overlay is not read: it
   holds the answers its self-test replays, and configures nothing.
   Under deploy/eks/overlays/verify-<name>/, and nowhere else, a line may name
   http://127.0.0.1:<port>: no other pod or host can be reached there, and a
   stand-in for an NRF in Perl has no TLS. Any other plaintext address on the
   line is refused as everywhere, localhost included.
   The other exception is deploy/eks/overlays/verify-update/0.1.0/*.yaml: the
   files of release 0.1.0, whose NRF has no TLS. verify-update runs that release
   to update it. There, and nowhere else, a line may name http://nrf:7777.

7. Helm (deploy/helm/nextgcore; --helm): the chart derives each NF's
   nfInstanceId and lists it in the rendered <release>-nf-identities
   ConfigMap, the table deploy/helm/nf-tls-secrets.sh issues the certificates
   from. In `helm template` renders:
   - the table is well formed (one UUID version 4 per row, no ID twice) and
     every row is a Deployment <release>-<row> whose container pins
     NEXTGCORE_<TYPE>_INSTANCE_ID (the row's nfType) to the row's ID;
   - rule 6 holds with that table (own Secret, IDs, NRF TLS env, 0440 +
     fsGroup, the NRF's nrf.yaml TLS with client_auth optional);
   - with ims.enabled=true the row pcscf is the container proxy of <release>-upf,
     with VOICE_AF_INSTANCE_ID, VOICE_NRF_URL and VOICE_NRF_TLS_NAME
     (docker/kamailio/entrypoint.sh) in place of the variables of an NF;
   - each NRF client runs one pod, Recreate (one ID, one certificate);
   - with global.nrfTls.secretVersion set, each pod mounts
     nf-tls-<row>-<version> and nothing else of nf-tls-*;
   - the chart refuses to render with an empty global.siteId and an unpinned
     ID, a non-https global.sbi.scheme, a malformed secretVersion or
     nfInstanceId, and replicas > 1, and renders with an empty siteId once
     every ID is pinned;
   - rule 5 holds over the rendered chart, NOTES.txt included (a templated
     http:// URL is only recognisable rendered). Every helm call is offline:
     `helm template` only, with KUBECONFIG pointing at an empty file, so no
     kube context (devtest1 included) is ever contacted; NOTES.txt is rendered
     by `helm template` from a copy of the chart that wraps it in a ConfigMap.

Usage: check-nf-identities.py [--self-test] [--k8s] [--helm]
"""

import glob
import json
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE_DIR = os.path.dirname(HERE)
TABLE = os.path.join(HERE, 'nf-identities.txt')
DEFAULT_STACK = 'docker-compose.yml'
NOT_REGISTERING = {'SCP', 'SEPP'}
ANY_VAR = 'NEXTGCORE_NF_INSTANCE_ID'
PIN_VAR = re.compile(r'^NEXTGCORE_([A-Z0-9_]+)_INSTANCE_ID$')
INIT = 'sbi-tls'
PKI_VOLUME = 'sbi_pki'
CERT_DIR = '/etc/nextgcore/certs'
TLS_VOLUME = re.compile(r'^tls-([a-z0-9-]+)$')
UUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
NRF_BLOCK = re.compile(r'^(\s*)(?:-\s+)?nrf:\s*(?:#.*)?$')
NRF_SETTING = re.compile(r'nrf[a-z0-9_-]*["\']?[ \t:=,]+["\']?http://', re.I)
NRF_PATH = re.compile(r'http://(?:nrf[.:]|[^\s"\'`]*/nnrf-)', re.I)
REPO_DIR = os.path.dirname(os.path.dirname(COMPOSE_DIR))
# Recorded answers of an overlay's self-test, which configure nothing.
RECORDED = re.compile(r'/overlays/verify-[a-z0-9-]+/recorded\.(txt|tsv)$')
# Rule 5's first exception: the pod's own loopback, in a verify overlay.
VERIFY_OVERLAY = re.compile(r'deploy/eks/overlays/verify-[a-z0-9-]+/')
PLAINTEXT = re.compile(r'http://', re.I)
OWN_LOOPBACK = re.compile(
    r'http://127\.0\.0\.1:(?:[0-9]+|\$[A-Za-z0-9_]+|\$\{[A-Za-z0-9_]+\})(?=[/"\'\s]|\Z)')
# The second: the NRF of release 0.1.0, in the files that verify-update starts that release with.
FILES_OF_0_1_0 = re.compile(r'deploy/eks/overlays/verify-update/0\.1\.0/[a-z]+\.yaml\Z')
NRF_OF_0_1_0 = re.compile(r'http://nrf:7777(?=["\'\s]|\Z)')
K8S_DIRS = ('k8s', os.path.join('deploy', 'eks'))
HELM_DIR = os.path.join('deploy', 'helm')
HELM_CHART = os.path.join(REPO_DIR, HELM_DIR, 'nextgcore')
HELM_RELEASE = 'ci'
HELM_VERSION = '0123456789abcdef'
UUID4 = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
CCA_DIR = '/etc/nextgcore/cca'
K8S_SECRET = re.compile(r'^nf-tls-([a-z0-9-]+)$')
OWN_SBI = {'hss': 'deploy/eks/profiles/epc'}
OWN_SBI_DIR = '/etc/nextgcore/tls'
OWN_SBI_CONFIG = re.compile(r'^([a-z0-9-]+)-sbi$')
OWN_SBI_SECRET = re.compile(r'^([a-z0-9-]+)-sbi-tls$')
COMMENT_LINE = re.compile(r'^[ \t]*#.*$', re.M)
K8S_URI = re.compile(r'(https?)://([^\s"\'/]*nrf[^\s"\'/]*)', re.I)
PLMN_NRF = re.compile(r'^nrf\.5gc\.mnc\d{3}\.mcc\d{3}\.3gppnetwork\.org(:\d+)?$', re.I)
# nextgsim#485: D446C's agent C (id, nf_instance_id) sends a token it made itself. It
# has no certificate and no row, because the demo shows that such a caller is refused.
NO_IDENTITY_AGENT = ('agent-c', 'd446c000-0485-4000-8000-00000000000c')
TOKEN_ISSUERS = 'NEXTGCORE_SBI_TOKEN_ISSUERS'
POD_KINDS = ('Deployment', 'StatefulSet', 'DaemonSet', 'Job')
INTERP = re.compile(r'\$\{[A-Za-z_][A-Za-z0-9_]*(?::?-([^}]*))?\}')


# The table names each nfType in the TS 29.510 §6.1.6.3.3 spelling the
# certificate carries, which nextgcore_sbi::NfType::to_str() also uses since
# #1680, so the instance-ID variable derives from it directly.
def type_env_var(nf_type):
    """nextgcore_sbi::nf_instance_id::type_env_var."""
    return 'NEXTGCORE_%s_INSTANCE_ID' % re.sub(r'[^A-Za-z0-9]', '_', nf_type)


def read_table(path):
    rows = {}
    with open(path) as f:
        for line in f:
            fields = line.split()
            if not fields or fields[0].startswith('#'):
                continue
            rows[fields[0]] = (fields[1], fields[2])
    return rows


def duplicate_ids(table):
    """Rule 3: an nfInstanceId on two rows (two certificates, one identity)."""
    by_id = {}
    for name, (_, nf_id) in sorted(table.items()):
        by_id.setdefault(nf_id.lower(), []).append(name)
    return ['certs/nf-identities.txt: rows %s all name urn:uuid:%s' % (', '.join(names), nf_id)
            for nf_id, names in sorted(by_id.items()) if len(names) > 1]


def environment(service):
    env = service.get('environment') or {}
    if isinstance(env, list):
        out = {}
        for item in env:
            key, _, value = str(item).partition('=')
            out[key] = value
        return out
    return {str(k): '' if v is None else str(v) for k, v in env.items()}


def mounts(service):
    """[(source, target)] of the service's volumes, short or long syntax."""
    out = []
    for v in service.get('volumes') or []:
        if isinstance(v, dict):
            out.append((str(v.get('source', '')), str(v.get('target', ''))))
        else:
            parts = interpolate(str(v)).split(':')
            if len(parts) >= 2:
                out.append((parts[0], parts[1]))
    return out


def interpolate(text):
    """${VAR:-default} -> default (the value with nothing set)."""
    return INTERP.sub(lambda m: m.group(1) or '', text)


def as_list(value):
    if value is None:
        return []
    return [value] if isinstance(value, str) else [str(v) for v in value]


# #2337: a demo stack's one-shot `configs` service (compose-render-configs.sh)
# copies host files into named volumes, moved onto the stack's /24s; its
# services mount those volumes instead of the files.
CONFIGS = 'configs'
CONTAINER_PATH = re.compile(r'/etc/[A-Za-z0-9_.@/-]*[A-Za-z0-9_@-]')


def rendered_source(services, volume, rel, read_file):
    """The host file the configs service copies to `rel` in `volume`, or None.
    Its command is NET [FROM=TO ...] then groups DEST [mkdir:DIR ...] SOURCE ...
    split by --; a file SOURCE lands at DEST/<its name>, a directory's contents
    under DEST, a later SOURCE over an earlier one."""
    init = services.get(CONFIGS) if isinstance(services, dict) else None
    if not isinstance(init, dict):
        return None
    binds = [(t.rstrip('/'), interpolate(s)) for s, t in mounts(init)
             if interpolate(s).startswith(('.', '/'))]
    dests = [t for s, t in mounts(init) if s == volume]
    if not dests:
        return None
    args = [interpolate(a) for a in as_list(init.get('command'))]
    while args and not args[0].startswith('/'):
        args.pop(0)
    groups, cur = [], []
    for a in args + ['--']:
        if a == '--':
            if cur:
                groups.append(cur)
            cur = []
        else:
            cur.append(a)
    for group in groups:
        if group[0] not in dests:
            continue
        for item in reversed(group[1:]):
            if item.startswith('mkdir:'):
                continue
            host = next((h + item[len(t):] for t, h in binds
                         if item == t or item.startswith(t + '/')), None)
            if host is None:
                continue
            if os.path.basename(item) == rel and read_file(host) is not None:
                return host
            if read_file(host + '/' + rel) is not None:
                return host + '/' + rel
    return None


def configured_texts(service, read_file, services=None):
    """The environment values, the command, the bind-mounted host files, and
    the rendered files the entrypoint or command names (and those name), as a
    list of texts."""
    parts = list(environment(service).values())
    parts += as_list(service.get('command'))
    for source, _ in mounts(service):
        source = interpolate(source)
        if source.startswith(('.', '/')):
            text = read_file(source)
            if text is not None:
                parts.append(text)
    if services:
        volumes = [(interpolate(s), t.rstrip('/')) for s, t in mounts(service)
                   if not interpolate(s).startswith(('.', '/'))]
        todo = CONTAINER_PATH.findall(
            '\n'.join(as_list(service.get('entrypoint')) + as_list(service.get('command'))))
        seen = set()
        while todo:
            path = todo.pop()
            if path in seen:
                continue
            seen.add(path)
            for volume, target in volumes:
                if not path.startswith(target + '/'):
                    continue
                host = rendered_source(services, volume, path[len(target) + 1:], read_file)
                text = read_file(host) if host else None
                if text is not None:
                    parts.append(text)
                    todo += CONTAINER_PATH.findall(text)
    return parts


# nextgsim#580/#596: a PEER TARGET nfInstanceId, the producer instance an NF asks
# the NRF for a token for (TS 29.510 targetNfInstanceId), not the NF's own.
PEER_TARGET = re.compile(r'^\s*ees_nf_instance_id:\s*["\']?(%s)["\']?\s*(?:#.*)?$' % UUID.pattern)
NF_ID_LINE = re.compile(r'^\s*nf_instance_id:\s*["\']?(%s)["\']?\s*(?:#.*)?$' % UUID.pattern)
BLOCK_KEY = re.compile(r'^\s*([A-Za-z0-9_-]+):\s*(?:#.*)?$')


def peer_target_lines(text):
    """[(line number, uuid)] of every peer target in `text`: `ees_nf_instance_id:
    <uuid>`, or `nf_instance_id: <uuid>` whose enclosing block (by indentation)
    is `ees:`. Line based, since what an NF reads is often a template or a
    shell heredoc rather than YAML: `oauth2.nf_instance_id`, the NF's own, is
    not one."""
    out, stack = [], []
    for n, line in enumerate(text.split('\n')):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        indent = len(line) - len(line.lstrip(' '))
        while stack and stack[-1][0] >= indent:
            stack.pop()
        m = PEER_TARGET.match(line)
        if m:
            out.append((n, m.group(1).lower()))
            continue
        m = NF_ID_LINE.match(line)
        if m and stack and stack[-1][1] == 'ees':
            out.append((n, m.group(1).lower()))
            continue
        b = BLOCK_KEY.match(line)
        if b:
            stack.append((indent, b.group(1)))
    return out


def without_peer_targets(text):
    """`text` without its peer-target lines, so their IDs are not read as the
    NF's own while the same ID anywhere else still is."""
    drop = {n for n, _ in peer_target_lines(text)}
    return '\n'.join(l for n, l in enumerate(text.split('\n')) if n not in drop)


def check_peer_targets(where, table, text):
    """Every peer target `text` names is a row of certs/nf-identities.txt: the
    NF asks for a token for an NF whose certificate names that ID."""
    ids = {want.lower() for _, want in table.values()}
    return ['%s names %s as a peer target (ees_nf_instance_id / ees.nf_instance_id), '
            'which no row of certs/nf-identities.txt has' % (where, u)
            for _, u in peer_target_lines(text) if u not in ids]


# The operator lists that name OTHER NFs: (rows whose config has the list, block,
# list, the key of an entry that holds the nfInstanceId).
POLICY_LISTS = (
    (('ees', 'ees-standin'), 'ees', 'eas_policy', 'nf_instance_id'),
    (('ees', 'ees-standin'), 'ees', 'eec_policy', 'nf_instance_id'),
    (('nef',), 'nef', 'af_policy', 'af'),
    (('nef',), 'nef', 'af_qos', 'af'),
)
# A template's placeholder (mode: @MODE@), which no YAML scalar may start with.
PLACEHOLDER = re.compile(r'@([A-Z][A-Z0-9_]*)@')


def policy_ids(row, text):
    """[(list path, value, start, end)] of the nfInstanceIds that the policy lists of
    `row` name in `text`, found by YAML structure; start and end are its place in
    `text`. A node is followed only where it is written, not through an alias, so an
    ID anchored at another key stays that key's. A text that is not YAML has none."""
    def children(node, key):
        if not isinstance(node, yaml.MappingNode):
            return []
        return [v for k, v in node.value if k.value == key
                and node.start_mark.index <= v.start_mark.index
                and v.end_mark.index <= node.end_mark.index]
    lists = [p for p in POLICY_LISTS if row in p[0]]
    if not lists:
        return []
    try:
        docs = list(yaml.compose_all(PLACEHOLDER.sub(r'_\1_', text), Loader=yaml.SafeLoader))
    except yaml.YAMLError:
        return []
    out = []
    for doc in docs:
        for _, block, name, key in lists:
            for policy in (p for b in children(doc, block) for p in children(b, name)):
                for entry in policy.value if isinstance(policy, yaml.SequenceNode) else []:
                    if not policy.start_mark.index <= entry.start_mark.index < policy.end_mark.index:
                        continue
                    out += [('%s.%s' % (block, name), v.value, v.start_mark.index, v.end_mark.index)
                            for v in children(entry, key) if isinstance(v, yaml.ScalarNode)]
    return out


def without_policy_ids(row, text):
    """`text` without the nfInstanceIds that `row`'s policy lists name, and nothing
    else: the same ID at any other key still counts as the NF's own."""
    for start, end in sorted({i[2:] for i in policy_ids(row, text)}, reverse=True):
        text = text[:start] + text[end:]
    return text


def check_policy_ids(where, row, table, texts):
    """Every consumer a policy list names is a row of certs/nf-identities.txt: no
    other NF can prove that identity, so the entry would admit nobody."""
    rows = {want.lower() for _, want in table.values()}
    return ['%s: %s names %s, which no row of certs/nf-identities.txt has' % (where, path, value)
            for t in texts for path, value, _, _ in policy_ids(row, t)
            if value.strip().lower() not in rows]


def depends_on(service):
    deps = service.get('depends_on') or {}
    return set(deps) if isinstance(deps, (dict, list)) else set()


def check_certificates(table, fname, services, read_file):
    """Rules 3 and 4 for one compose file."""
    errors = []
    init = services.get(INIT) if isinstance(services.get(INIT), dict) else {}
    filled = {t: s for s, t in mounts(init)}
    # What sbi-tls fills, checked on its own: an overlay may add only volumes.
    for target, source in sorted(filled.items()):
        if not target.startswith('/tls/'):
            continue
        row = target[len('/tls/'):]
        if source != 'tls-' + row:
            errors.append('%s: %s fills /tls/%s from %s, not tls-%s'
                          % (fname, INIT, row, source, row))
        if row not in table:
            errors.append('%s: %s fills /tls/%s, but certs/nf-identities.txt has no row %s'
                          % (fname, INIT, row, row))
    for name, service in sorted(services.items()):
        if not isinstance(service, dict):
            continue
        for source, target in mounts(service):
            if name == INIT:
                continue
            if os.path.normpath(interpolate(source)) in ('certs', './certs') \
                    or source.rstrip('/').endswith('/certs') and source.startswith('.'):
                errors.append('%s: service %s mounts the host certs/ directory at %s; only %s '
                              'may (it can hold a CA key), an NF mounts its own tls-<name> '
                              'volume' % (fname, name, target, INIT))
            if source == PKI_VOLUME:
                errors.append('%s: service %s mounts %s (the CA key); only %s may'
                              % (fname, name, PKI_VOLUME, INIT))
        if name == INIT:
            continue
        certs = [(TLS_VOLUME.match(s), t) for s, t in mounts(service) if TLS_VOLUME.match(s)]
        for m, target in certs:
            row = m.group(1)
            where = '%s: service %s (tls-%s)' % (fname, name, row)
            if row not in table:
                errors.append('%s: no row %s in certs/nf-identities.txt' % (where, row))
                continue
            nf_type, want = table[row]
            voice = voice_part(service) == 'proxy'
            if target != CERT_DIR and not voice:
                errors.append('%s is mounted at %s, not %s' % (where, target, CERT_DIR))
            if filled.get('/tls/' + row) != 'tls-' + row:
                errors.append('%s: %s does not fill it (mount tls-%s:/tls/%s there)'
                              % (where, INIT, row, row))
            if INIT not in depends_on(service):
                errors.append('%s does not depend on %s' % (where, INIT))
            texts = configured_texts(service, read_file, services)
            errors += check_peer_targets(where, table, '\n'.join(texts))
            errors += check_policy_ids(where, row, table, texts)
            ids = {u.lower() for t in texts
                   for u in UUID.findall(without_peer_targets(without_policy_ids(row, t)))}
            if not ids:
                errors.append('%s pins no nfInstanceId; its certificate names urn:uuid:%s'
                              % (where, want))
            for other in sorted(ids - {want}):
                errors.append('%s configures %s, but its certificate names urn:uuid:%s'
                              % (where, other, want))
            if nf_type == 'NRF':
                continue
            env = environment(service)
            if voice:
                errors += check_voice_proxy(where, table, row, target, env, '')
                continue
            for var, value in (('NEXTGCORE_NRF_TLS_CLIENT_CERT', '%s/%s.crt' % (CERT_DIR, row)),
                               ('NEXTGCORE_NRF_TLS_CLIENT_KEY', '%s/%s.key' % (CERT_DIR, row)),
                               ('NEXTGCORE_NRF_TLS_CA', '%s/ca.crt' % CERT_DIR)):
                if env.get(var) != value:
                    errors.append('%s: %s is %r, not %s' % (where, var, env.get(var), value))
        if len(certs) > 1:
            errors.append('%s: service %s mounts %d certificate volumes'
                          % (fname, name, len(certs)))
    return errors


def plaintext_nrf_uris(fname, text):
    """Rule 5: the lines of one file that point an NF at an http:// NRF."""
    errors = []
    block = None
    for num, line in enumerate(text.splitlines(), 1):
        code = line.split(' #')[0] if not line.lstrip().startswith('#') else ''
        if not code.strip():
            continue
        indent = len(code) - len(code.lstrip())
        if block is not None and indent <= block:
            block = None
        m = NRF_BLOCK.match(code)
        if m:
            block = len(m.group(1))
            continue
        if (block is not None and 'http://' in code) or NRF_SETTING.search(code) \
                or NRF_PATH.search(code):
            if VERIFY_OVERLAY.match(fname) \
                    and len(OWN_LOOPBACK.findall(code)) == len(PLAINTEXT.findall(code)):
                continue
            if FILES_OF_0_1_0.match(fname) \
                    and len(NRF_OF_0_1_0.findall(code)) == len(PLAINTEXT.findall(code)):
                continue
            errors.append('%s:%d: NRF URI over plaintext http:// (every shipped NRF serves '
                          'TLS, #1617): %s' % (fname, num, code.strip()))
    return errors


def stack_table(table, fname, services):
    """#2331: (`table` with the stack's own IDs, errors). A stack's sbi-tls may
    give rows their own nfInstanceId (SBI_TLS_IDS="row=id ...", which
    compose-tls-init.sh issues the certificates for); each must name a row, be a
    lower-case UUID version 4, and not be another row's ID."""
    init = services.get(INIT) if isinstance(services.get(INIT), dict) else {}
    own, errors = dict(table), []
    rows_by_id = {nf_id.lower(): row for row, (_, nf_id) in table.items()}
    for entry in environment(init).get('SBI_TLS_IDS', '').split():
        row, sep, nf_id = entry.partition('=')
        where = '%s: %s SBI_TLS_IDS %s' % (fname, INIT, entry)
        if not sep or row not in table:
            errors.append('%s names no row of certs/nf-identities.txt' % where)
        elif not UUID4.match(nf_id):
            errors.append('%s is not a lower-case UUID version 4 (TS 29.571 §5.3.2)' % where)
        elif rows_by_id.get(nf_id, row) != row:
            errors.append('%s is row %s\'s nfInstanceId' % (where, rows_by_id[nf_id]))
        else:
            own[row] = (table[row][0], nf_id)
    return own, errors


def standalone(fname, doc):
    """A stack of its own: the default one, or a file with a project name (the
    demo stacks). The others are overlays of the default stack."""
    return fname == DEFAULT_STACK or bool((doc or {}).get('name'))


def check(table, stacks, read_file=lambda path: None):
    """stacks: {file name: parsed compose document}. Returns error strings."""
    errors = []
    smf_stacks = {}
    for fname, doc in sorted(stacks.items()):
        services = (doc or {}).get('services') or {}
        own, errs = stack_table(table, fname, services)
        errors += errs
        for name, service in services.items():
            if name not in own or not isinstance(service, dict):
                continue
            nf_type, want = own[name]
            env = environment(service)
            pins = {k: v for k, v in env.items() if k == ANY_VAR or PIN_VAR.match(k)}
            for var, value in sorted(pins.items()):
                if var != ANY_VAR and var != type_env_var(nf_type):
                    errors.append('%s: service %s sets %s, but its nfType is %s (%s)'
                                  % (fname, name, var, nf_type, type_env_var(nf_type)))
                elif value.strip().lower() != want:
                    errors.append('%s: service %s pins %s=%s, but certs/%s.crt names '
                                  'urn:uuid:%s (certs/nf-identities.txt, or the stack\'s '
                                  'SBI_TLS_IDS)' % (fname, name, var, value, name, want))
            if fname == DEFAULT_STACK and not pins and nf_type not in NOT_REGISTERING:
                errors.append('%s: service %s does not pin its nfInstanceId; set %s: %s '
                              '(the ID certs/%s.crt names)'
                              % (fname, name, type_env_var(nf_type), want, name))
            if pins and nf_type == 'SMF' and standalone(fname, doc):
                smf_stacks.setdefault(want, []).append(fname)
        errors += check_certificates(own, fname, services, read_file)
    # #2331: an AMF releases a PDU session on its SMF's word (the
    # 3gpp-Sbi-Producer-Id, #2312), so no two stacks run an SMF under one ID.
    for nf_id, fnames in sorted(smf_stacks.items()):
        if len(fnames) > 1:
            errors.append('%s all run their SMF as %s; give each stack its own '
                          '(SBI_TLS_IDS, #2331)' % (', '.join(fnames), nf_id))
    return errors



def k8s_texts(container, pod, configmaps):
    """What one container configures, as a list of texts: env (with ConfigMap
    refs), args, command, and the ConfigMap keys it reads -- directly, or
    through an emptyDir that an init container fills from a ConfigMap (the
    rewrite-advertise-addr / resolve-dns pattern). Of a volume with `items` it
    reads those keys only."""
    parts = []
    for ref in env_from(container):
        parts += [str(x) for x in (configmaps.get(ref.get('name')) or {}).values()]
    for e in container.get('env') or []:
        if 'value' in e and e.get('name') != TOKEN_ISSUERS:
            parts.append(str(e['value']))
        ref = ((e.get('valueFrom') or {}).get('configMapKeyRef') or {})
        if ref:
            parts.append(str((configmaps.get(ref.get('name')) or {}).get(ref.get('key'), '')))
    for k in ('command', 'args'):
        v = container.get(k) or []
        parts += [v] if isinstance(v, str) else [str(x) for x in v]
    vols = {v.get('name'): v for v in pod.get('volumes') or []}

    def cm_keys(mount, subpath=None):
        cm = (vols.get(mount.get('name')) or {}).get('configMap')
        if not cm:
            return []
        data = configmaps.get(cm.get('name')) or {}
        if cm.get('items'):
            data = {i.get('path'): data.get(i.get('key'), '') for i in cm['items']}
        key = subpath or mount.get('subPath')
        return [str(data.get(key, ''))] if key else [str(x) for x in data.values()]
    for m in container.get('volumeMounts') or []:
        v = vols.get(m.get('name')) or {}
        if 'configMap' in v:
            parts += cm_keys(m)
        elif 'emptyDir' in v:
            for ic in pod.get('initContainers') or []:
                ims = ic.get('volumeMounts') or []
                if not any(x.get('name') == m.get('name') for x in ims):
                    continue
                for x in ims:
                    parts += cm_keys(x, m.get('subPath') if not x.get('subPath') else None)
    return parts


def env_from(container):
    """The configMapRefs of the container's envFrom."""
    return [e['configMapRef'] for e in container.get('envFrom') or [] if e.get('configMapRef')]


def k8s_text(container, pod, configmaps):
    return '\n'.join(k8s_texts(container, pod, configmaps))


def k8s_env(container):
    return {e.get('name'): str(e.get('value', '')) for e in container.get('env') or []
            if 'value' in e}


def check_token_issuers(where, table, env):
    """Each ID in NEXTGCORE_SBI_TOKEN_ISSUERS is that of an NRF."""
    nrfs = {nf_id.lower() for nf_type, nf_id in table.values() if nf_type == 'NRF'}
    issuers = [i.strip() for i in env.get(TOKEN_ISSUERS, '').split(',')]
    return ['%s: %s names %s, which no NRF row of certs/nf-identities.txt has'
            % (where, TOKEN_ISSUERS, i) for i in issuers if i and i.lower() not in nrfs]


def check_cca(where, env, mounted, cca, fs_group):
    """nf-tls-<nf>-cca, the key and certificate for client credentials assertions: beside
    nf-tls-<nf> alone, in a directory of its own, and both named to the NF."""
    errors = []
    names = {'NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE': '.key', 'NEXTGCORE_SBI_CCA_CERT_FILE': '.crt'}
    for (row, secret), m in cca:
        w = '%s (nf-tls-%s)' % (where, row)
        if [r + '-cca' for (r, _), _ in mounted] != [row]:
            errors.append('%s: not beside its own certificate nf-tls-%s' % (w, row[:-4]))
        if m.get('mountPath') != CCA_DIR or not m.get('readOnly'):
            errors.append('%s is not mounted readOnly at %s' % (w, CCA_DIR))
        if secret.get('defaultMode') != 0o440 or secret.get('items') or fs_group is None:
            errors.append('%s: the key is not mode 0440 for the pod\'s fsGroup' % w)
        for name, end in sorted(names.items()):
            if env.get(name) != '%s/%s%s' % (CCA_DIR, row, end):
                errors.append('%s: %s is %r' % (w, name, env.get(name)))
    return errors


def own_sbi(container, pod):
    """({row: configMapRef}, {row: (secret, mount)}) of an NF that has the settings for the NRF
    of another deployment in <row>-sbi and its certificate in <row>-sbi-tls."""
    configs, secrets = {}, {}
    for ref in env_from(container):
        m = OWN_SBI_CONFIG.match(ref.get('name') or '')
        if m:
            configs[m.group(1)] = ref
    vols = {v.get('name'): v.get('secret') or {} for v in pod.get('volumes') or []}
    for mount in container.get('volumeMounts') or []:
        secret = vols.get(mount.get('name')) or {}
        m = OWN_SBI_SECRET.match(secret.get('secretName') or '')
        if m:
            secrets[m.group(1)] = (secret, mount)
    return configs, secrets


def check_own_sbi(where, table, container, pod, configmaps):
    errors = []
    configs, secrets = own_sbi(container, pod)
    fs_group = (pod.get('securityContext') or {}).get('fsGroup')
    for row in sorted(set(configs) | set(secrets)):
        w = '%s (%s-sbi)' % (where, row)
        if row not in table:
            errors.append('%s: no row %s in certs/nf-identities.txt' % (w, row))
            continue
        if row not in configs or row not in secrets:
            errors.append('%s: the settings %s-sbi and the certificate %s-sbi-tls go together'
                          % (w, row, row))
            continue
        ref, (secret, mount) = configs[row], secrets[row]
        if not ref.get('optional') or not secret.get('optional'):
            errors.append('%s: both are made by hand, so both are optional' % w)
        if mount.get('mountPath') != OWN_SBI_DIR or not mount.get('readOnly'):
            errors.append('%s: the certificate is not mounted readOnly at %s' % (w, OWN_SBI_DIR))
        if secret.get('defaultMode') != 0o440 or secret.get('items') or fs_group is None:
            errors.append('%s: the key is not mode 0440 for the pod\'s fsGroup' % w)
        settings = configmaps.get(ref.get('name'))
        if settings is None:
            continue
        env = dict({k: str(v) for k, v in settings.items()}, **k8s_env(container))
        want = table[row][1]
        ids = {u.lower() for t in k8s_texts(container, pod, configmaps) for u in UUID.findall(t)}
        if ids != {want}:
            errors.append('%s configures the IDs %s, but its certificate names urn:uuid:%s'
                          % (w, sorted(ids), want))
        if env.get('NEXTGCORE_NRF_TLS_SERVER_NAME') != 'nrf':
            errors.append('%s: NEXTGCORE_NRF_TLS_SERVER_NAME is %r, not nrf'
                          % (w, env.get('NEXTGCORE_NRF_TLS_SERVER_NAME')))
    return errors


def missing_own_sbi(renders):
    """The rows of OWN_SBI that their kustomization does not have as that rule wants them."""
    errors = []
    for row, fname in sorted(OWN_SBI.items()):
        pods = [((d.get('spec') or {}).get('template') or {}).get('spec') or {}
                for d in renders.get(fname) or [] if d.get('kind') in POD_KINDS]
        found = [own_sbi(c, pod) for pod in pods for c in pod.get('containers') or []]
        if not any(row in configs and row in secrets for configs, secrets in found):
            errors.append('%s: no container reads %s-sbi and mounts %s-sbi-tls (OWN_SBI)'
                          % (fname, row, row))
    return errors


def check_nrf_server_name(where, table, uris, name, prefix):
    """The client expects the name of the NRF that its URIs dial (nrf without a URI), and that
    NRF is a row of type NRF. There is one name, so there can be one NRF. `prefix` is what the
    Services have before the row. A host that a script has in a variable is not known here."""
    dialled = sorted({re.split(r'[.:]', host)[0].removeprefix(prefix) for _, host in uris
                      if not host.startswith('$')}) or ['nrf']
    errors = ['%s dials the NRF %s, which is no row of type NRF in certs/nf-identities.txt'
              % (where, d) for d in dialled if table.get(d, ('',))[0] != 'NRF']
    if len(dialled) > 1:
        errors.append('%s dials %s with one NEXTGCORE_NRF_TLS_SERVER_NAME'
                      % (where, ' and '.join(dialled)))
    elif name != dialled[0]:
        errors.append('%s: NEXTGCORE_NRF_TLS_SERVER_NAME is %r, not %s' % (where, name, dialled[0]))
    return errors


def voice_part(container):
    """Which part of docker/kamailio (#3866) a container is, or None."""
    image = str(container.get('image', '')).rsplit('/', 1)[-1].split(':')[0].split('@')[0]
    args = container.get('args') or container.get('command')
    return args[0] if image == 'kamailio' and isinstance(args, list) else None


def check_voice_proxy(where, table, row, target, env, prefix):
    """The TLS proxy of the P-CSCF presents the certificate. Its entrypoint has names of its
    own for the directory, the ID and the name of the NRF, with these defaults."""
    errors = []
    want = env.get('VOICE_TLS_DIR') or '/etc/ims/tls'
    if target != want:
        errors.append('%s is mounted at %s, not %s' % (where, target, want))
    nf_type, nf_id = table[row]
    if nf_type != 'AF' or env.get('VOICE_AF_INSTANCE_ID') != nf_id:
        errors.append('%s: VOICE_AF_INSTANCE_ID is %r; its certificate names urn:uuid:%s of type %s'
                      % (where, env.get('VOICE_AF_INSTANCE_ID'), nf_id, nf_type))
    uris = K8S_URI.findall(env.get('VOICE_NRF_URL', ''))
    if [s for s, _ in uris] != ['https']:
        errors.append('%s: VOICE_NRF_URL is not one https URL of an NRF' % where)
        return errors
    name = env.get('VOICE_NRF_TLS_NAME') or uris[0][1].split(':')[0]
    return errors + [x.replace('NEXTGCORE_NRF_TLS_SERVER_NAME', 'VOICE_NRF_TLS_NAME')
                     for x in check_nrf_server_name(where, table, uris, name, prefix)]


def check_k8s(table, fname, docs, prefix=''):
    """Rule 6 for one rendered kustomization (a list of documents), or for one release of the
    chart, whose Services are <release>-<row>."""
    errors = []
    configmaps = {}
    for d in docs:
        if d.get('kind') == 'ConfigMap':
            configmaps[d['metadata']['name']] = d.get('data') or {}
        if d.get('kind') == 'Secret':
            name = d['metadata'].get('name', '')
            if K8S_SECRET.match(name) or OWN_SBI_SECRET.match(name) \
                    or 'ca.key' in (d.get('data') or {}) \
                    or 'ca.key' in (d.get('stringData') or {}):
                errors.append('%s: Secret %s is committed; nf-tls Secrets are issued at deploy '
                              'time (k8s/nf-tls-secrets.sh; <name>-sbi-tls by hand) and no CA key is '
                              'ever a Secret'
                              % (fname, name))
    for d in docs:
        if d.get('kind') not in POD_KINDS:
            continue
        pod = ((d.get('spec') or {}).get('template') or {}).get('spec') or {}
        where0 = '%s: %s/%s' % (fname, d['kind'], d['metadata'].get('name'))
        fs_group = (pod.get('securityContext') or {}).get('fsGroup')
        secrets = {}
        for v in pod.get('volumes') or []:
            m = K8S_SECRET.match(((v.get('secret') or {}).get('secretName')) or '')
            if m:
                secrets[v['name']] = (m.group(1), v['secret'])
            hp = ((v.get('hostPath') or {}).get('path')) or ''
            if 'certs' in hp:
                errors.append('%s: hostPath volume %s (%s); the certificates come from '
                              'nf-tls Secrets only' % (where0, v['name'], hp))
        for c in (pod.get('containers') or []) + (pod.get('initContainers') or []):
            where = '%s container %s' % (where0, c.get('name'))
            text = k8s_text(c, pod, configmaps)
            uris = K8S_URI.findall(COMMENT_LINE.sub('', text))
            for scheme, host in uris:
                if scheme.lower() == 'http':
                    errors.append('%s: NRF URI http://%s over plaintext (the NRF serves TLS, '
                                  '#1617)' % (where, host))
            mounted = [(secrets[m['name']], m) for m in c.get('volumeMounts') or []
                       if m.get('name') in secrets]
            errors += check_own_sbi(where, table, c, pod, configmaps)
            uris = [uri for uri in uris if not PLMN_NRF.match(uri[1])]
            if not mounted:
                # An init container that only copies a config is not a client.
                # Of the parts of voice only the proxy is one; the others share its settings.
                if c in (pod.get('containers') or []) and uris and not own_sbi(c, pod)[1] \
                        and voice_part(c) not in ('pcscf', 'icscf', 'scscf'):
                    errors.append('%s names an NRF URI but mounts no nf-tls Secret (its '
                                  'certificate, or nf-tls-ca to discover only)' % where)
                continue
            env = k8s_env(c)
            errors += check_token_issuers(where, table, env)
            cca = [x for x in mounted if x[0][0].endswith('-cca')]
            mounted = [x for x in mounted if x not in cca]
            errors += check_cca(where, env, mounted, cca, fs_group)
            if not mounted:
                continue
            errors += check_peer_targets(where, table, text)
            ids = {u.lower() for t in k8s_texts(c, pod, configmaps)
                   for u in UUID.findall(without_peer_targets(without_no_identity_agent(t)))}
            errors += check_no_identity_agent(where, table, text)
            image = str(c.get('image', ''))
            uid = (c.get('securityContext') or {}).get(
                'runAsUser', (pod.get('securityContext') or {}).get('runAsUser'))
            nonroot = image.split('/')[-2:-1] == ['nextgcore-rust'] or 'nextgcore-rust/' in image \
                or (uid is not None and uid != 0)
            for (row, secret), m in mounted:
                w = '%s (nf-tls-%s)' % (where, row)
                if row != 'ca' and row not in table:
                    errors.append('%s: no row %s in certs/nf-identities.txt' % (w, row))
                    continue
                modes = [secret.get('defaultMode')] + [
                    i.get('mode') for i in secret.get('items') or [] if str(i.get('key', '')).endswith('.key')]
                key_mode = next((x for x in reversed(modes) if x is not None), 0o644)
                if row != 'ca' and key_mode not in (0o400, 0o440):
                    errors.append('%s: the key is mode %o, not 0400 or 0440' % (w, key_mode))
                if row != 'ca' and nonroot and not (key_mode == 0o440 and fs_group is not None):
                    errors.append('%s: a non-root container reads the key only as mode 0440 '
                                  'through the pod\'s securityContext.fsGroup' % w)
                if not m.get('readOnly'):
                    errors.append('%s is not mounted readOnly' % w)
            rows = [r for (r, _), _ in mounted]
            if len(mounted) > 1:
                for (row, _), m in mounted:
                    if m.get('mountPath') != '%s/%s' % (CERT_DIR, row):
                        errors.append('%s (nf-tls-%s) is mounted at %s, not %s/%s (one '
                                      'directory per row)' % (where, row, m.get('mountPath'),
                                                              CERT_DIR, row))
                    if row in table and table[row][1] not in ids:
                        errors.append('%s (nf-tls-%s): urn:uuid:%s is not among the IDs it '
                                      'configures' % (where, row, table[row][1]))
                for u in sorted(ids - {table[r][1] for r in rows if r in table}):
                    errors.append('%s configures %s, which none of its certificates names'
                                  % (where, u))
                if env.get('NEXTGCORE_NRF_TLS_SERVER_NAME') != 'nrf':
                    errors.append('%s: NEXTGCORE_NRF_TLS_SERVER_NAME is %r, not nrf'
                                  % (where, env.get('NEXTGCORE_NRF_TLS_SERVER_NAME')))
                continue
            (row, _), m = mounted[0]
            if row not in table and row != 'ca':
                continue
            w = '%s (nf-tls-%s)' % (where, row)
            if voice_part(c) == 'proxy' and row != 'ca':
                voice = {}
                for ref in env_from(c):
                    voice.update(configmaps.get(ref.get('name')) or {})
                voice.update(env)
                errors += check_voice_proxy(w, table, row, m.get('mountPath'), voice, prefix)
                continue
            if m.get('mountPath') != CERT_DIR:
                errors.append('%s is mounted at %s, not %s' % (w, m.get('mountPath'), CERT_DIR))
            want_files = {'NEXTGCORE_NRF_TLS_CA': 'ca.crt'}
            if row == 'ca':
                for u in sorted(ids):
                    errors.append('%s configures %s but presents no certificate' % (w, u))
            else:
                nf_type, want = table[row]
                if nf_type == 'NRF':
                    # #2052: the IDs its nf_set_allowlist names are other NFs'.
                    # #2103 (R30 on #2064): exempt only where they are named, under
                    # nrf.nf_set_allowlist. Subtracting them by ID hid an allowlisted
                    # ID the NRF also configured anywhere else.
                    allowlist = nrf_allowlist(k8s_texts(c, pod, configmaps))
                    errors += check_nrf_allowlist(w, table, allowlist)
                    ids = {u.lower() for t in k8s_texts(c, pod, configmaps)
                           for u in UUID.findall(without_peer_targets(without_nrf_allowlist(t)))}
                if nf_type == 'NWDAF':
                    texts = k8s_texts(c, pod, configmaps)
                    errors += check_granted_instances(w, table, texts)
                    ids = {u.lower() for t in texts
                           for u in UUID.findall(without_peer_targets(without_granted_instances(t)))}
                if any(row in p[0] for p in POLICY_LISTS):
                    texts = k8s_texts(c, pod, configmaps)
                    errors += check_policy_ids(w, row, table, texts)
                    ids = {u.lower() for t in texts
                           for u in UUID.findall(without_peer_targets(without_policy_ids(row, t)))}
                if not ids:
                    errors.append('%s pins no nfInstanceId; its certificate names urn:uuid:%s'
                                  % (w, want))
                for u in sorted(ids - {want}):
                    errors.append('%s configures %s, but its certificate names urn:uuid:%s'
                                  % (w, u, want))
                if nf_type == 'NRF':
                    errors += check_k8s_nrf(w, row, k8s_texts(c, pod, configmaps))
                    continue
                want_files.update({'NEXTGCORE_NRF_TLS_CLIENT_CERT': row + '.crt',
                                   'NEXTGCORE_NRF_TLS_CLIENT_KEY': row + '.key'})
            for var, base in sorted(want_files.items()):
                if os.path.basename(env.get(var, '')) != base:
                    errors.append('%s: %s is %r, not <dir>/%s' % (w, var, env.get(var), base))
            errors += check_nrf_server_name(w, table, uris,
                                            env.get('NEXTGCORE_NRF_TLS_SERVER_NAME'), prefix)
    return errors


def nrf_allowlist(texts):
    """#2052: the `nrf.nf_set_allowlist` entries among the NRF's config texts, as
    [(nf_instance_id, nf_types or None)]. These IDs name the OTHER NFs the NRF
    lets claim an NF Set (the chart derives the AMF's), not the NRF itself."""
    out = []
    for text in texts:
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError:
            continue
        for doc in docs:
            nrf = doc.get('nrf') if isinstance(doc, dict) else None
            for entry in (nrf or {}).get('nf_set_allowlist') or [] if isinstance(nrf, dict) else []:
                if not isinstance(entry, dict):
                    continue
                types = entry.get('nf_types')
                for i in entry.get('nf_instance_ids') or []:
                    out.append((str(i).strip().lower(),
                                [str(t).strip().upper() for t in types] if types else None))
    return out


def without_yaml(text, drop):
    """`text` after `drop(document)` on each YAML mapping in it; `drop` removes a
    subtree and says whether it did. A text that is not YAML, or that `drop` leaves
    alone, is returned as is."""
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return text
    changed = [drop(d) for d in docs if isinstance(d, dict)]
    return yaml.safe_dump_all(docs) if any(changed) else text


def without_nrf_allowlist(text):
    """#2103: `text` with its `nrf.nf_set_allowlist` subtree removed, so the IDs only
    the allowlist names are not read as the NRF's own, while the same ID anywhere
    else still is."""
    def drop(doc):
        nrf = doc.get('nrf')
        return isinstance(nrf, dict) and nrf.pop('nf_set_allowlist', None) is not None
    return without_yaml(text, drop)


def granted_instances(doc):
    """nextgsim#485: `nwdaf.demo_d446c`, if it grants anybody, else None."""
    nwdaf = doc.get('nwdaf')
    demo = nwdaf.get('demo_d446c') if isinstance(nwdaf, dict) else None
    return demo if isinstance(demo, dict) and 'granted_instances' in demo else None


def without_granted_instances(text):
    """`text` without `nwdaf.demo_d446c.granted_instances`: the agents that the NWDAF
    serves, not itself. The same ID at any other key still counts as its own."""
    def drop(doc):
        demo = granted_instances(doc)
        return demo is not None and demo.pop('granted_instances', None) is not None
    return without_yaml(text, drop)


def check_granted_instances(where, table, texts):
    """Every agent the NWDAF grants is a row: the NRF gives a token to nobody else."""
    rows = {want.lower() for _, want in table.values()}
    granted = []

    def collect(doc):
        granted.extend((granted_instances(doc) or {}).get('granted_instances') or [])
    for t in texts:
        without_yaml(t, collect)
    return ['%s: nwdaf.demo_d446c.granted_instances names %s, which no row of '
            'certs/nf-identities.txt has' % (where, i)
            for i in granted if str(i).strip().lower() not in rows]


def without_no_identity_agent(text):
    """`text` without the `nf_instance_id` of NO_IDENTITY_AGENT in
    `agent_oauth.agents`, while that entry names no certificate and no key. Any other
    agent, and the same ID at any other key, still needs a certificate."""
    def drop(doc):
        oauth = doc.get('agent_oauth')
        agents = oauth.get('agents') if isinstance(oauth, dict) else None
        found = False
        for a in agents if isinstance(agents, list) else []:
            if isinstance(a, dict) and (a.get('id'), a.get('nf_instance_id')) == NO_IDENTITY_AGENT \
                    and set(a) == {'id', 'nf_instance_id', 'behaviour'}:
                del a['nf_instance_id']
                found = True
        return found
    return without_yaml(text, drop)


def check_no_identity_agent(where, table, text):
    """NO_IDENTITY_AGENT stays without a row, which a certificate would be issued from."""
    name, nf_id = NO_IDENTITY_AGENT
    return ['%s: %s (%s) must have no identity, but certs/nf-identities.txt has row %s'
            % (where, name, nf_id, row) for row, (_, want) in table.items()
            if want.lower() == nf_id and nf_id in text.lower()]


def check_nrf_allowlist(where, table, allowlist):
    """#2052: every NF instance an NRF allowlist entry names is a row of
    certs/nf-identities.txt of a type the entry admits, so the entry binds a set
    to an NF whose certificate names that ID."""
    by_id = {want.lower(): (row, nf_type) for row, (nf_type, want) in table.items()}
    errors = []
    for nf_id, types in allowlist:
        hit = by_id.get(nf_id)
        if hit is None:
            errors.append('%s: nrf.nf_set_allowlist names %s, which no row of '
                          'certs/nf-identities.txt has' % (where, nf_id))
        elif types is not None and hit[1].upper() not in types:
            errors.append('%s: nrf.nf_set_allowlist names %s (row %s, %s) for nf_types %s'
                          % (where, nf_id, hit[0], hit[1], types))
    return errors


def check_k8s_nrf(where, row, texts):
    """An NRF container's nrf.yaml serves TLS from its Secret, client auth optional."""
    want = {'enabled': True, 'cert': '%s/%s.crt' % (CERT_DIR, row),
            'key': '%s/%s.key' % (CERT_DIR, row), 'ca': CERT_DIR + '/ca.crt', 'client_auth': 'optional'}
    for chunk in texts:
        try:
            doc = yaml.safe_load(chunk)
        except yaml.YAMLError:
            continue
        servers = (((doc or {}).get('nrf') or {}).get('sbi') or {}).get('server') \
            if isinstance(doc, dict) else None
        if servers:
            tls = (servers[0] or {}).get('tls') or {}
            return ['%s: nrf.yaml nrf.sbi.server[0].tls.%s is %r, not %r'
                    % (where, k, tls.get(k), v) for k, v in want.items() if tls.get(k) != v]
    return ['%s: no nrf.yaml with nrf.sbi.server among what it reads' % where]


def k8s_renders():
    """{kustomization dir: [documents]} for every tracked kustomization under K8S_DIRS.

    Not a Component: it renders only inside an overlay, and that one is in the list."""
    import subprocess
    listed = subprocess.run(['git', '-C', REPO_DIR, 'ls-files', '--'] +
                            ['%s/*kustomization.yaml' % d for d in K8S_DIRS] +
                            ['%s/kustomization.yaml' % d for d in K8S_DIRS],
                            check=True, capture_output=True, text=True).stdout.split()
    out = {}
    for k in sorted(set(listed)):
        d = os.path.dirname(k)
        with open(os.path.join(REPO_DIR, k)) as f:
            if yaml.safe_load(f).get('kind') == 'Component':
                continue
        r = subprocess.run(['kubectl', 'kustomize', '--load-restrictor', 'LoadRestrictionsNone',
                            os.path.join(REPO_DIR, d)], capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit('check-nf-identities: kubectl kustomize %s failed:\n%s' % (d, r.stderr))
        out[d] = [x for x in yaml.safe_load_all(r.stdout) if isinstance(x, dict)]
    return out

def helm_table(release, docs):
    """The rendered <release>-nf-identities table: {row: (nfType, id)}, or an error string."""
    want = release + '-nf-identities'
    for d in docs:
        if d.get('kind') == 'ConfigMap' and (d.get('metadata') or {}).get('name') == want:
            rows, seen = {}, set()
            for line in ((d.get('data') or {}).get('nf-identities.txt') or '').splitlines():
                f = line.split()
                if not f:
                    continue
                if len(f) != 4 or not UUID4.match(f[2]) or f[0] in rows or f[2] in seen:
                    return '%s: malformed or repeated line %r' % (want, line)
                rows[f[0]] = (f[1], f[2])
                seen.add(f[2])
            return rows or '%s lists no NF' % want
    return 'no ConfigMap %s' % want


def helm_derived_id(site, namespace, release, nf):
    """_helpers.tpl nextgcore.nfInstanceId with nothing pinned: the AMF's is the
    #753 derivation, so an existing release keeps its AMF ID."""
    import hashlib
    h = hashlib.sha256(('%s/%s/%s/%s' % (site, namespace, release, nf)).encode()).hexdigest()
    return '%s-%s-4%s-8%s-%s' % (h[0:8], h[8:12], h[13:16], h[17:20], h[20:32])


def check_helm(release, docs, version=None, types=None, derived=None):
    """Rule 7 for one `helm template` render (a list of documents). types: the
    nfType of each row of nf-identities.txt, which the render's must match (it
    is what the daemon registers); derived: (siteId, namespace) when nothing is
    pinned, to check each ID is the documented derivation."""
    where = 'helm %s' % release
    table = helm_table(release, docs)
    if isinstance(table, str):
        return ['%s: %s' % (where, table)]
    errors = []
    for row, (nf_type, got) in sorted(table.items()):
        if types is not None and types.get(row) != nf_type:
            errors.append('%s: row %s has nfType %s; nf-identities.txt row %s registers as %s'
                          % (where, row, nf_type, row, types.get(row)))
        if derived is not None and got != helm_derived_id(derived[0], derived[1], release, row):
            errors.append('%s: row %s ID %s is not the derivation sha256(%s/%s/%s/%s)'
                          % (where, row, got, derived[0], derived[1], release, row))
    deps = {d['metadata'].get('name'): d for d in docs if d.get('kind') == 'Deployment'}
    for row, (nf_type, want) in sorted(table.items()):
        # The P-CSCF is in the pod of the UPF (#3866); check_voice_proxy has its ID.
        host = 'upf' if row == 'pcscf' else row
        d = deps.get('%s-%s' % (release, host))
        if d is None:
            errors.append('%s: row %s has no Deployment %s-%s' % (where, row, release, host))
            continue
        spec = d.get('spec') or {}
        pod = (spec.get('template') or {}).get('spec') or {}
        part = 'proxy' if row == 'pcscf' else row
        c = next((c for c in pod.get('containers') or [] if c.get('name') == part), None)
        var = 'VOICE_AF_INSTANCE_ID' if row == 'pcscf' else type_env_var(nf_type)
        got = k8s_env(c or {}).get(var)
        if got != want:
            errors.append('%s: Deployment %s-%s pins %s=%r, not the table\'s %s'
                          % (where, release, host, var, got, want))
        if nf_type != 'NRF' and (spec.get('replicas') != 1
                                 or (spec.get('strategy') or {}).get('type') != 'Recreate'):
            errors.append('%s: Deployment %s-%s must run one pod, strategy Recreate (one '
                          'nfInstanceId, one certificate)' % (where, release, host))
    if version is None:
        return errors + check_k8s(table, where, docs, release + '-')
    for name, d in sorted(deps.items()):
        row = name[len(release) + 1:]
        row = 'pcscf' if row == 'upf' else row
        for v in ((d.get('spec') or {}).get('template') or {}).get('spec', {}).get('volumes') or []:
            sn = (v.get('secret') or {}).get('secretName') or ''
            if sn.startswith('nf-tls-') and sn != 'nf-tls-%s-%s' % (row, version):
                errors.append('%s: Deployment %s mounts %s, not nf-tls-%s-%s'
                              % (where, name, sn, row, version))
    return errors


def helm_offline_env():
    """The environment of every helm call: no kube context to reach. KUBECONFIG
    names an empty file and no context or API server is set, so even a chart
    that did a `lookup` would see an empty cluster rather than devtest1."""
    import tempfile
    env = {k: v for k, v in os.environ.items()
           if k not in ('HELM_KUBECONTEXT', 'HELM_KUBEAPISERVER', 'HELM_KUBETOKEN')}
    fd, path = tempfile.mkstemp(prefix='check-nf-identities-kubeconfig-')
    os.close(fd)
    env['KUBECONFIG'] = path
    return env, path


def helm_template(release, sets, chart=None):
    import subprocess
    args = ['helm', 'template', release, chart or HELM_CHART, '-n', 'ns']
    for x in sets:
        args += ['--set', x]
    env, kubeconfig = helm_offline_env()
    try:
        return subprocess.run(args, capture_output=True, text=True, env=env)
    finally:
        os.unlink(kubeconfig)


NOTES_WRAPPER = """apiVersion: v1
kind: ConfigMap
metadata:
  name: check-nf-identities-notes
data:
  NOTES.txt: {{ include "check-nf-identities.notes" . | quote }}
"""


def helm_render_notes(sets):
    """NOTES.txt as `helm install` would print it, rendered offline: `helm
    template` does not render NOTES, so a copy of the chart defines its text as
    a named template and a ConfigMap includes it. (subprocess result, NOTES text)"""
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix='check-nf-identities-chart-')
    try:
        chart = os.path.join(tmp, 'nextgcore')
        shutil.copytree(HELM_CHART, chart)
        notes = os.path.join(chart, 'templates', 'NOTES.txt')
        with open(notes) as f:
            text = f.read()
        os.unlink(notes)
        with open(os.path.join(chart, 'templates', '_check-nf-identities-notes.tpl'), 'w') as f:
            f.write('{{- define "check-nf-identities.notes" -}}\n' + text + '\n{{- end -}}\n')
        with open(os.path.join(chart, 'templates', 'check-nf-identities-notes.yaml'), 'w') as f:
            f.write(NOTES_WRAPPER)
        r = helm_template(HELM_RELEASE, sets, chart)
        rendered = ''
        if r.returncode == 0:
            for d in yaml.safe_load_all(r.stdout):
                if isinstance(d, dict) and (d.get('metadata') or {}).get('name') == \
                        'check-nf-identities-notes':
                    rendered = (d.get('data') or {}).get('NOTES.txt') or ''
        return r, rendered
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


HELM_REFUSALS = [
    (['global.siteId='], 'global.siteId is empty'),
    (['global.siteId=ci', 'global.sbi.scheme=http'], 'the NRF serves TLS only'),
    (['global.siteId=ci', 'global.nrfTls.secretVersion=v1'], 'is not the 16 hex digits'),
    (['global.siteId=ci', 'udm.nfInstanceId=UDM-1'], 'is not a lower-case UUID version 4'),
    (['global.siteId=ci', 'ausf.replicas=2'], 'ausf.replicas > 1 is not supported'),
    (['global.siteId=ci', 'amf.replicas=2'], 'amf.replicas > 1 is not supported'),
    (['global.siteId=ci', 'nrf.replicas=2'], 'nrf.replicas > 1 is not supported'),
]


def helm_checks(table):
    """Rule 7 over the chart: two renders, each without and with voice, and the refusals."""
    errors = []
    types = {row: t for row, (t, _) in table.items()}
    versioned = ['global.siteId=ci', 'global.nrfTls.secretVersion=' + HELM_VERSION]
    voice = ['ims.enabled=true']
    for sets, version in ((['global.siteId=ci'], None), (versioned, HELM_VERSION),
                          (['global.siteId=ci'] + voice, None), (versioned + voice, HELM_VERSION)):
        r = helm_template(HELM_RELEASE, sets)
        if r.returncode != 0:
            errors.append('helm template %s failed:\n%s' % (' '.join(sets), r.stderr))
            continue
        docs = [x for x in yaml.safe_load_all(r.stdout) if isinstance(x, dict)]
        errors += check_helm(HELM_RELEASE, docs, version, types, ('ci', 'ns'))
    for sets, needle in HELM_REFUSALS:
        r = helm_template(HELM_RELEASE, sets)
        if r.returncode == 0:
            errors.append('helm template --set %s rendered; it must fail (%s)'
                          % (' --set '.join(sets), needle))
        elif needle not in r.stderr:
            errors.append('helm template --set %s failed for another reason: %s'
                          % (' --set '.join(sets), r.stderr.strip()))
    # Rule 5 over the rendered chart, NOTES included: a templated URL
    # (http://{{ ... }}/nnrf-...) is only recognisable once rendered, and
    # `helm template` does not render NOTES.txt. Offline (helm_render_notes).
    r, notes = helm_render_notes(['global.siteId=ci'])
    if r.returncode != 0:
        errors.append('helm template of the chart with NOTES.txt failed:\n%s' % r.stderr)
    elif 'nnrf-nfm' not in notes:
        errors.append('the rendered NOTES.txt is empty or names no NRF URL: %r' % notes[:200])
    else:
        errors += plaintext_nrf_uris('helm NOTES.txt (rendered)', notes)
        errors += plaintext_nrf_uris('helm template (manifests)',
                                     helm_template(HELM_RELEASE, ['global.siteId=ci']).stdout)
    # An empty siteId is fine once nothing is derived.
    pins = ['%s.nfInstanceId=6b1d7e3c-0000-4000-8000-%012x' % (nf, i) for i, nf in enumerate(
        'nrf amf smf ausf udm udr pcf nssf bsf smsf'.split())]
    r = helm_template(HELM_RELEASE, ['global.siteId='] + pins)
    if r.returncode != 0:
        errors.append('helm template with every nfInstanceId pinned and no siteId failed:\n%s'
                      % r.stderr)
    return errors


def self_test():
    table = {'amf': ('AMF', 'a'), 'scp': ('SCP', 's'), 'ees': ('AF', 'e')}
    ok = {DEFAULT_STACK: {'services': {
        'amf': {'environment': {'NEXTGCORE_AMF_INSTANCE_ID': 'A'}},
        'ees': {'environment': ['NEXTGCORE_NF_INSTANCE_ID=e']},
        'scp': {'environment': {}},
        'mongodb': {}}}}
    assert check(table, ok) == [], check(table, ok)
    cases = [
        ({'amf': {'environment': {'NEXTGCORE_AMF_INSTANCE_ID': 'b'}}}, 'names urn:uuid:a'),
        ({'amf': {'environment': {'NEXTGCORE_SMF_INSTANCE_ID': 'a'}}}, 'its nfType is AMF'),
        ({'amf': {'environment': {}}}, 'does not pin'),
    ]
    for services, needle in cases:
        errs = check(table, {DEFAULT_STACK: {'services': services}})
        assert len(errs) == 1 and needle in errs[0], (services, errs)
    # Another stack may leave an NF unpinned, but not pin it wrongly.
    assert check(table, {'docker-compose.other.yml': {'services': {'amf': {}}}}) == []
    errs = check(table, {'docker-compose.other.yml': {'services': {
        'amf': {'environment': ['NEXTGCORE_AMF_INSTANCE_ID=x']}}}})
    assert len(errs) == 1, errs
    # MB_SMF (TS 29.510 spelling, on the certificate and in NfType since #1680)
    # is pinned through NEXTGCORE_MB_SMF_INSTANCE_ID; the stack sets the new name.
    mb = {'mbsmf': ('MB_SMF', 'm')}
    assert check(mb, {DEFAULT_STACK: {'services': {
        'mbsmf': {'environment': {'NEXTGCORE_MB_SMF_INSTANCE_ID': 'm'}}}}}) == []
    errs = check(mb, {DEFAULT_STACK: {'services': {
        'mbsmf': {'environment': {'NEXTGCORE_MBSMF_INSTANCE_ID': 'm'}}}}})
    assert len(errs) == 1 and 'NEXTGCORE_MB_SMF_INSTANCE_ID' in errs[0], errs
    # Rule 3: a certificate volume names the row, is filled, and matches the pin.
    good_init = {'image': 'nrf', 'volumes': ['./certs:/opt/sbi-tls:ro', 'sbi_pki:/pki',
                                             'tls-amf:/tls/amf', 'tls-eec:/tls/eec']}
    nrf_env = {'NEXTGCORE_NRF_TLS_CLIENT_CERT': '/etc/nextgcore/certs/amf.crt',
               'NEXTGCORE_NRF_TLS_CLIENT_KEY': '/etc/nextgcore/certs/amf.key',
               'NEXTGCORE_NRF_TLS_CA': '/etc/nextgcore/certs/ca.crt'}
    table3 = dict(table, eec=('AF', '6b1d7e3c-0000-4000-8000-0000000471ec'),
                  amf=('AMF', '6b1d7e3c-0000-4000-8000-000000000af0'))
    amf = {'environment': dict(nrf_env, NEXTGCORE_AMF_INSTANCE_ID=table3['amf'][1]),
           'volumes': ['tls-amf:/etc/nextgcore/certs:ro'], 'depends_on': {INIT: {}}}
    files = {'./configs/ue-entry.sh': 'nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471ec\n'}
    eec = {'environment': {'NEXTGCORE_NRF_TLS_CLIENT_CERT': '/etc/nextgcore/certs/eec.crt',
                           'NEXTGCORE_NRF_TLS_CLIENT_KEY': '/etc/nextgcore/certs/eec.key',
                           'NEXTGCORE_NRF_TLS_CA': '/etc/nextgcore/certs/ca.crt'},
           'volumes': ['${X:-./configs}/ue-entry.sh:/e.sh:ro', 'tls-eec:/etc/nextgcore/certs:ro'],
           'depends_on': [INIT]}
    other = 'docker-compose.other.yml'
    ok3 = {other: {'services': {INIT: good_init, 'amf': amf, 'ue': eec}}}
    assert check(table3, ok3, files.get) == [], check(table3, ok3, files.get)

    def broken(service, change):
        doc = {INIT: dict(good_init), 'amf': dict(amf), 'ue': dict(eec)}
        doc[service] = dict(doc[service], **change)
        return check(table3, {other: {'services': doc}}, files.get)
    cases3 = [
        ('ue', {'volumes': ['tls-eec:/etc/nextgcore/certs:ro']}, 'pins no nfInstanceId'),
        ('amf', {'environment': dict(nrf_env, NEXTGCORE_NF_INSTANCE_ID='6b1d7e3c-0000-4000-8000-0000000005f0')},
         'configures 6b1d7e3c-0000-4000-8000-0000000005f0'),
        ('amf', {'volumes': ['tls-zzz:/etc/nextgcore/certs:ro']}, 'no row zzz'),
        ('amf', {'volumes': ['tls-amf:/etc/other:ro']}, 'not /etc/nextgcore/certs'),
        ('amf', {'depends_on': {'nrf': {}}}, 'does not depend on sbi-tls'),
        ('amf', {'environment': {'NEXTGCORE_AMF_INSTANCE_ID': table3['amf'][1]}},
         'NEXTGCORE_NRF_TLS_CLIENT_CERT'),
        (INIT, {'volumes': ['./certs:/opt/sbi-tls:ro', 'tls-eec:/tls/eec']}, 'does not fill it'),
        ('ue', {'volumes': eec['volumes'] + ['./certs:/etc/nextgcore/certs:ro']},
         'mounts the host certs/'),
        ('ue', {'volumes': eec['volumes'] + ['sbi_pki:/pki']}, 'mounts sbi_pki'),
    ]
    for service, change, needle in cases3:
        errs = broken(service, change)
        assert any(needle in e for e in errs), (service, change, errs)
    # #2337: a file a rendered volume holds is read from its source, when the
    # entrypoint names it, or a file so read does; other files there are not.
    rfiles = {'./configs/d/ue-entry.sh': 'sed x /etc/d/ue.yaml.in\n',
              './configs/d/ue.yaml.in': 'nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471ec\n',
              './configs/d/other.yaml': 'nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000005f0\n',
              './configs/e.sh': 'nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471ec\n'}
    render = {'image': 'nrf', 'command': ['${N:-172.23.0}', '10.60.0=${D:-10.60.0}', '/out/d',
                                          'mkdir:certs', '/src/d', '--', '/out/e', '/src/e.sh'],
              'volumes': ['./configs/d:/src/d:ro', './configs/e.sh:/src/e.sh:ro',
                          'configs-d:/out/d', 'configs-e:/out/e']}
    ue_r = dict(eec, entrypoint=['sh', '/etc/d/ue-entry.sh'],
                volumes=['configs-d:/etc/d:ro', 'tls-eec:/etc/nextgcore/certs:ro'])
    okr = {other: {'services': {INIT: good_init, CONFIGS: render, 'ue': ue_r}}}
    assert check(table3, okr, rfiles.get) == [], check(table3, okr, rfiles.get)
    ue_e = dict(ue_r, entrypoint=['sh', '/etc/e/e.sh'], volumes=['configs-e:/etc/e:ro',
                                                                 'tls-eec:/etc/nextgcore/certs:ro'])
    oke = {other: {'services': {INIT: good_init, CONFIGS: render, 'ue': ue_e}}}
    assert check(table3, oke, rfiles.get) == [], check(table3, oke, rfiles.get)
    for change, needle in (
            ({'entrypoint': ['sh', '/etc/d/other.yaml']}, 'configures 6b1d7e3c-0000-4000-8000-0000000005f0'),
            ({'entrypoint': ['sh', '/etc/d/none.sh']}, 'pins no nfInstanceId'),
            ({'volumes': ['configs-x:/etc/d:ro', 'tls-eec:/etc/nextgcore/certs:ro']},
             'pins no nfInstanceId')):
        doc = {other: {'services': {INIT: good_init, CONFIGS: render, 'ue': dict(ue_r, **change)}}}
        errs = check(table3, doc, rfiles.get)
        assert any(needle in e for e in errs), (change, errs)
    # nextgsim#580/#596: a peer target (the EES an EAS/EEC asks a token for) is
    # exempt where it is so named and is a row; anywhere else, or unknown, not.
    ees_id = '6b1d7e3c-0000-4000-8000-00000000471e'
    table3p = dict(table3, **{'ees-standin': ('EES', ees_id)})
    for name, text in (
            ('eec key', 'nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471ec\n'
                        'ees_nf_instance_id: %s\n' % ees_id),
            ('ees block', 'ees:\n  api_root: "http://e:7777"\n  nf_instance_id: "%s"\n'
                          '  oauth2:\n    nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471ec\n'
                          % ees_id)):
        f = {'./configs/ue-entry.sh': text}
        errs = check(table3p, ok3, f.get)
        assert errs == [], (name, errs)
    unknown = '6b1d7e3c-0000-4000-8000-0000000004ff'
    for name, text, needle in (
            ('unknown peer target',
             'nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471ec\n'
             'ees_nf_instance_id: %s\n' % unknown,
             'names %s as a peer target' % unknown),
            ('own-ID mismatch under oauth2, not ees',
             'ees:\n  nf_instance_id: "%s"\n  oauth2:\n    nf_instance_id: %s\n'
             % (ees_id, unknown),
             'configures %s, but its certificate names' % unknown),
            ('the peer ID outside a peer-target key',
             'nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471ec\nid: %s\n' % ees_id,
             'configures %s, but its certificate names' % ees_id)):
        f = {'./configs/ue-entry.sh': text}
        errs = check(table3p, ok3, f.get)
        assert any(needle in e for e in errs), (name, errs)
    # The policy lists of an EES name other NFs: each entry's nf_instance_id is exempt
    # there and must be a row. The template is read as it is, placeholder included.
    own, listed = 'NEXTGCORE_NF_INSTANCE_ID=' + ees_id, table3['eec'][1]
    ees_init = dict(good_init, volumes=good_init['volumes'] + ['tls-ees-standin:/tls/ees-standin'])
    policy = ('# the EES\nees:\n%%s  eas_policy:\n    - nf_instance_id: %s\n      eas_ids: [e]\n'
              '  eec_policy:\n    - ue_ids: [u]\n      nf_instance_id: "%s"\n%%s'
              'demo:\n  mode: @MODE@\n' % (listed, table3['amf'][1]))

    def ees_stack(text, env=own, row='ees-standin', table=table3p):
        service = {'environment': [env] + ['NEXTGCORE_NRF_TLS_%s=%s/%s' % (k, CERT_DIR, v) for k, v in (
            ('CLIENT_CERT', row + '.crt'), ('CLIENT_KEY', row + '.key'), ('CA', 'ca.crt'))],
                   'volumes': ['./ees.yaml.in:/e.in:ro', 'tls-%s:/etc/nextgcore/certs:ro' % row],
                   'depends_on': [INIT]}
        return check(table, {other: {'services': {INIT: ees_init, 'x': service}}},
                     {'./ees.yaml.in': text}.get)
    assert ees_stack(policy % ('', '')) == [], ees_stack(policy % ('', ''))
    # Two lists that are one node, through an alias.
    shared = 'ees:\n  eas_policy: &p\n    - nf_instance_id: %s\n  eec_policy: *p\n' % listed
    assert ees_stack(shared) == [], ees_stack(shared)
    not_own = 'configures %s, but its certificate names'
    for name, errs, needle in (
            ('a wrong own ID next to a policy',
             ees_stack(policy % ('', ''), 'NEXTGCORE_NF_INSTANCE_ID=' + unknown), not_own % unknown),
            ('an unknown policy ID', ees_stack((policy % ('', '')).replace(listed, unknown)),
             'ees.eas_policy names %s, which no row' % unknown),
            ('a policy ID that is not a UUID', ees_stack((policy % ('', '')).replace(listed, 'eec')),
             'ees.eas_policy names eec, which no row'),
            ('a listed ID under ees, outside the lists',
             ees_stack(policy % ('', '  oauth2:\n    nf_instance_id: %s\n' % listed)), not_own % listed),
            ('a listed ID outside ees',
             ees_stack(policy % ('', '') + 'eas_policy:\n  - nf_instance_id: %s\n' % listed), not_own % listed),
            ('a listed ID at another key of an entry',
             ees_stack((policy % ('', '')).replace('[e]', '[%s]' % listed)), not_own % listed),
            ('another ID after a listed one, in lists that are one node',
             ees_stack('ees:\n  eas_policy: &p [{nf_instance_id: %s, id: %s}]\n  eec_policy: *p\n'
                       % (listed, unknown)), not_own % unknown),
            ('an own ID that a policy names through an alias',
             ees_stack('ees:\n  own: &i %s\n  eas_policy:\n    - nf_instance_id: *i\n' % listed),
             not_own % listed),
            ('another NF\'s config', ees_stack(shared, 'NEXTGCORE_NF_INSTANCE_ID=' + table3['amf'][1], 'amf'),
             not_own % listed)):
        assert len(errs) == 1 and needle in errs[0], (name, errs)
    # The NEF's list: the AF is in `af`, and nowhere else.
    nef3 = dict(table3p, nef=('NEF', '6b1d7e3c-0000-4000-8000-000000000ef0'))
    af_policy = 'nef:\n  af_policy:\n    - af: %s\n      scs_as_ids: [%s]\n'
    for name, row, text, needle in (
            ('a listed AF', 'nef', af_policy % (listed, 'a'), None),
            ('an unknown AF', 'nef', af_policy % (unknown, 'a'), 'nef.af_policy names %s, which no row' % unknown),
            ('a listed AF in af_qos', 'nef', af_policy.replace('af_policy', 'af_qos') % (listed, 'a'), None),
            ('an unknown AF in af_qos', 'nef', af_policy.replace('af_policy', 'af_qos') % (unknown, 'a'),
             'nef.af_qos names %s, which no row' % unknown),
            ('a listed AF at another key of the entry', 'nef', af_policy % ('"%s"' % table3['amf'][1], listed),
             not_own % listed),
            ('the EES\'s key in the NEF\'s list', 'nef', 'nef: {af_policy: [{nf_instance_id: %s}]}\n' % listed,
             not_own % listed),
            ('the EES\'s list at the NEF', 'nef', shared, not_own % listed),
            ('the NEF\'s list at the EES', 'ees-standin', af_policy % (listed, 'a'), not_own % listed)):
        ees_init['volumes'] = good_init['volumes'] + ['tls-%s:/tls/%s' % (row, row)]
        errs = ees_stack(text, 'NEXTGCORE_NF_INSTANCE_ID=' + nef3[row][1], row, nef3)
        assert errs == [] if needle is None else len(errs) == 1 and needle in errs[0], (name, errs)
    # Rule 3, sbi-tls on its own: an overlay that only adds volumes to it.
    overlay = 'docker-compose.overlay.yml'
    assert check(table3, {overlay: {'services': {INIT: {'volumes': ['tls-eec:/tls/eec']}}}}) == []
    for vols, needle in (
            (['tls-zzz:/tls/zzz'], 'fills /tls/zzz, but certs/nf-identities.txt has no row zzz'),
            (['tls-eecx:/tls/eec'], 'fills /tls/eec from tls-eecx, not tls-eec'),
            (['tls-zzz:/tls/eec'], 'fills /tls/eec from tls-zzz, not tls-eec')):
        errs = check(table3, {overlay: {'services': {INIT: {'volumes': vols}}}})
        assert len(errs) == 1 and needle in errs[0], (vols, errs)
    # ... and the same in a stack whose own NFs are all right.
    errs = broken(INIT, {'volumes': good_init['volumes'] + ['tls-zzz:/tls/zzz']})
    assert errs == ['%s: %s fills /tls/zzz, but certs/nf-identities.txt has no row zzz'
                    % (other, INIT)], errs
    # The table names no nfInstanceId twice (case-insensitively).
    assert duplicate_ids(table3) == []
    errs = duplicate_ids(dict(table3, twin=('NEF', table3['eec'][1].upper())))
    assert len(errs) == 1 and 'rows eec, twin' in errs[0], errs
    # #2331: a stack's own IDs (its sbi-tls's SBI_TLS_IDS) are what its NFs pin and
    # its certificates name, and no two stacks run an SMF under one ID.
    t31 = {'smf': ('SMF', '6b1d7e3c-0000-4000-8000-0000000005f0'),
           'amf': ('AMF', '6b1d7e3c-0000-4000-8000-000000000af0')}
    own_id = '6b1d7e3c-0456-4000-8000-0000000005f0'
    base_smf = {'environment': {'NEXTGCORE_SMF_INSTANCE_ID': t31['smf'][1]}}
    base = {'services': {'smf': base_smf, 'amf': {'environment': {
        'NEXTGCORE_AMF_INSTANCE_ID': t31['amf'][1]}}}}

    def demo(spec, pin, name='nextg-demo-x'):
        return {'name': name, 'services': {
            INIT: {'environment': {'SBI_TLS_IDS': spec}},
            'smf': {'environment': {'NEXTGCORE_SMF_INSTANCE_ID': pin}}}}
    ok31 = {DEFAULT_STACK: base, 'docker-compose.stack-x.yml': demo('smf=' + own_id, own_id)}
    assert check(t31, ok31) == [], check(t31, ok31)
    for spec, pin, needle in (
            ('smf=' + own_id, t31['smf'][1], 'certs/smf.crt names urn:uuid:' + own_id),
            ('', t31['smf'][1], 'run their SMF as ' + t31['smf'][1]),
            ('smfx=' + own_id, own_id, 'smfx=%s names no row' % own_id),
            ('smf', own_id, 'SBI_TLS_IDS smf names no row'),
            ('smf=' + own_id.upper(), own_id, 'not a lower-case UUID version 4'),
            ('smf=' + t31['amf'][1], t31['amf'][1], "is row amf's nfInstanceId")):
        errs = check(t31, {DEFAULT_STACK: base, 'docker-compose.stack-x.yml': demo(spec, pin)})
        assert any(needle in e for e in errs), (spec, pin, errs)
    # Two demo stacks under one ID collide too; an overlay of the default stack,
    # which runs the default stack's SMF, does not.
    errs = check(t31, {'a.yml': demo('smf=' + own_id, own_id, 'a'),
                       'b.yml': demo('smf=' + own_id, own_id, 'b')})
    assert errs == ['a.yml, b.yml all run their SMF as %s; give each stack its own '
                    '(SBI_TLS_IDS, #2331)' % own_id], errs
    assert check(t31, {DEFAULT_STACK: base,
                       'docker-compose.overlay.yml': {'services': {'smf': base_smf}}}) == []
    # Rule 5: an http:// NRF URI, in a block or a setting, is refused.
    bad = {
        'nrf:\n  - uri: http://nrf:7777\n': ':2:',
        'amf:\n  sbi:\n    client:\n      nrf:\n        - uri: http://10.0.0.1:7777\n': ':5:',
        'command: ["--sbi-port", "7777", "--nrf-uri", "http://172.23.0.10:7777"]\n': ':1:',
        'command: --nrf-uri http://nrf:7777\n': ':1:',
        'environment:\n  NRF_URI: "http://nrf:7777"\n': ':2:',
        'cat <<EOF\nnrf_uri: http://nrf:7777\nEOF\n': ':2:',
    }
    for text, line in bad.items():
        errs = plaintext_nrf_uris('f', text)
        assert len(errs) == 1 and line in errs[0], (text, errs)
    good = [
        'nrf:\n  - uri: https://nrf:7777\nscp:\n  - uri: http://scp:7777\n',
        'client:\n  nrf:\n    - uri: https://nrf:7777\n  scp:\n    - uri: http://scp:7777\n',
        '# nrf: http://old:7777\n--nrf-uri https://172.23.0.10:7777 --udm-uri http://udm:7777\n',
        'nrf:\n  - uri: https://nrf:7777  # was http://nrf:7777\n',
    ]
    for text in good:
        assert plaintext_nrf_uris('f', text) == [], (text, plaintext_nrf_uris('f', text))
    # The pod's own loopback, in a verify overlay only.
    overlays = 'deploy/eks/overlays/'
    overlay = overlays + 'verify-x/run.sh'
    own = ['nrf:\n  - uri: http://127.0.0.1:7810\n', 'x --nrf-uri http://127.0.0.1:${port}\n',
           'NRF_URI="http://127.0.0.1:$port"\n', "nrf_uri='http://127.0.0.1:7810'\n",
           'curl http://127.0.0.1:7810/nnrf-disc/v1 "http://127.0.0.1:9/nnrf-nfm/v1"\n']
    for text in own:
        assert plaintext_nrf_uris(overlay, text) == [], text
        for fname in (overlays + 'demo-x/run.sh', overlays + 'verify-x.sh',
                      'deploy/eks/lib/verify-x/run.sh', 'k8s/overlays/verify-x/run.sh',
                      'k8s/nrf.yaml', 'deploy/helm/nextgcore/values.yaml', 'docker-compose.yml',
                      'docker/' + overlay, 'configs/amf.yaml'):
            assert len(plaintext_nrf_uris(fname, text)) == 1, (fname, text)
    for uri in ('http://localhost:7810', 'http://127.0.0.1.example:7810', 'http://127.0.0.1:80@nrf',
                'http://127.0.0.1@nrf:7810', 'http://127.0.0.2:7810', 'http://127.0.0.10:7810',
                'http://127.0.0.1', 'http://127.0.0.1/', 'http://127.0.0.1:', 'http://127.0.0.1:78x',
                'http://127.0.0.1:${port}@nrf', 'http://127.0.0.1:${a}${b}', 'http://127.0.0.1:${a:-1@nrf}',
                'http://127.0.0.1:$(port)', 'http://127.0.0.1:7810,http://127.0.0.1:9',
                'http://127.0.0.1:7810 http://10.0.0.1:7777', '"http://127.0.0.1:9" "http://nrf:7777"',
                '"http://127.0.0.1:9" "HTTP://nrf:7777"', 'http://nrf:7777 http://127.0.0.1:9'):
        for text in ('nrf-uri ' + uri, 'nrf:\n  - uri: ' + uri):
            assert len(plaintext_nrf_uris(overlay, text + '\n')) == 1, text
    # The NRF of release 0.1.0, in the files of that release only.
    old = 'nrf:\n  - uri: http://nrf:7777\n'
    assert plaintext_nrf_uris(overlays + 'verify-update/0.1.0/amf.yaml', old) == []
    for fname in (overlays + 'verify-update/amf.yaml', overlays + 'verify-update/0.1.0/start.sh',
                  overlays + 'verify-update/0.1.0/x/amf.yaml', overlays + 'verify-update/0x1.0/amf.yaml',
                  overlays + 'verify-x/0.1.0/amf.yaml', overlays + 'demo/0.1.0/amf.yaml',
                  'k8s/' + overlays + 'verify-update/0.1.0/amf.yaml', 'k8s/nrf.yaml', 'configs/amf.yaml'):
        assert len(plaintext_nrf_uris(fname, old)) == 1, fname
    for uri in ('http://nrf:7778', 'http://nrf:77770', 'http://nrf', 'http://nrf:7777@other', 'http://nrf.example:7777',
                'http://10.0.0.1:7777', 'http://nrf:7777 http://10.0.0.1:7777'):
        assert len(plaintext_nrf_uris(overlays + 'verify-update/0.1.0/amf.yaml', 'nrf:\n  - uri: %s\n' % uri)) == 1, uri
    assert RECORDED.search('/r/deploy/eks/overlays/verify-scp/recorded.txt')
    for path in ('verify-scp/scenario.sh', 'verify-scp/recorded.yaml', 'demo-x/recorded.txt'):
        assert not RECORDED.search('/r/deploy/eks/overlays/' + path), path
    # Rule 6: rendered Kubernetes documents.
    import copy
    t6 = {'amf': ('AMF', '6b1d7e3c-0000-4000-8000-000000000af0'),
          'nrf': ('NRF', '6b1d7e3c-0000-4000-8000-0000000000f0'),
          'eas-a': ('AF', '6b1d7e3c-0000-4000-8000-0000000471a1'),
          'eas-b': ('AF', '6b1d7e3c-0000-4000-8000-0000000471a2')}
    cm = {'kind': 'ConfigMap', 'metadata': {'name': 'cfg'}, 'data': {
        'amf.yaml': 'amf:\n  sbi:\n    client:\n      nrf:\n        - uri: https://nrf.ns.svc:7777\n',
        'nrf.yaml': yaml.safe_dump({'nrf': {'sbi': {'server': [{'address': '0.0.0.0', 'tls': {
            'enabled': True, 'cert': CERT_DIR + '/nrf.crt', 'key': CERT_DIR + '/nrf.key',
            'ca': CERT_DIR + '/ca.crt', 'client_auth': 'optional'}}]}}}),
        'eases': 'eas-a 6b1d7e3c-0000-4000-8000-0000000471a1\neas-b 6b1d7e3c-0000-4000-8000-0000000471a2\n'}}

    def dep(name, containers, volumes, fs=999):
        spec = {'containers': containers, 'volumes': volumes}
        if fs is not None:
            spec['securityContext'] = {'fsGroup': fs}
        return {'kind': 'Deployment', 'metadata': {'name': name},
                'spec': {'template': {'spec': spec}}}

    def tls_vol(row, mode=0o440, name='nf-tls'):
        return {'name': name, 'secret': {'secretName': 'nf-tls-' + row, 'defaultMode': mode}}
    tls_mount = {'name': 'nf-tls', 'mountPath': CERT_DIR, 'readOnly': True}
    cfg_vol = {'name': 'config', 'configMap': {'name': 'cfg'}}
    amf_env = [{'name': 'NEXTGCORE_AMF_INSTANCE_ID', 'value': t6['amf'][1]},
               {'name': 'NEXTGCORE_NRF_TLS_CA', 'value': CERT_DIR + '/ca.crt'},
               {'name': 'NEXTGCORE_NRF_TLS_CLIENT_CERT', 'value': CERT_DIR + '/amf.crt'},
               {'name': 'NEXTGCORE_NRF_TLS_CLIENT_KEY', 'value': CERT_DIR + '/amf.key'},
               {'name': 'NEXTGCORE_NRF_TLS_SERVER_NAME', 'value': 'nrf'}]
    amf_c = {'name': 'amf', 'image': 'nextgcore-rust/amf:latest', 'env': amf_env,
             'volumeMounts': [tls_mount, {'name': 'config', 'mountPath': '/etc/nextgcore/amf.yaml',
                                          'subPath': 'amf.yaml'}]}
    nrf_c = {'name': 'nrf', 'image': 'nextgcore-rust/nrf:latest',
             'env': [{'name': 'NEXTGCORE_NRF_INSTANCE_ID', 'value': t6['nrf'][1]}],
             'volumeMounts': [tls_mount, {'name': 'config', 'mountPath': '/etc/nextgcore/nrf.yaml',
                                          'subPath': 'nrf.yaml'}]}
    side = {'name': 'side', 'image': 'nextgsim-ue:latest',
            'env': [{'name': 'EASES', 'valueFrom': {'configMapKeyRef': {'name': 'cfg', 'key': 'eases'}}},
                    {'name': 'NEXTGCORE_NRF_TLS_SERVER_NAME', 'value': 'nrf'}],
            'volumeMounts': [{'name': 'a', 'mountPath': CERT_DIR + '/eas-a', 'readOnly': True},
                             {'name': 'b', 'mountPath': CERT_DIR + '/eas-b', 'readOnly': True}]}
    good6 = [cm, dep('amf', [amf_c], [tls_vol('amf'), cfg_vol]),
             dep('nrf', [nrf_c], [tls_vol('nrf'), cfg_vol]),
             dep('upf', [side], [tls_vol('eas-a', 0o400, 'a'), tls_vol('eas-b', 0o400, 'b')], None)]
    assert check_k8s(t6, 'r', good6) == [], check_k8s(t6, 'r', good6)

    def broken6(edit):
        docs = copy.deepcopy(good6)
        edit(docs)
        return check_k8s(t6, 'r', docs)
    def amf_env_set(var, value):
        return lambda d: [e.update(value=value) for e in d[1]['spec']['template']['spec']
                          ['containers'][0]['env'] if e['name'] == var]
    cases6 = [
        (amf_env_set('NEXTGCORE_AMF_INSTANCE_ID', '6b1d7e3c-0000-4000-8000-0000000005f0'),
         'configures 6b1d7e3c-0000-4000-8000-0000000005f0'),
        (amf_env_set('NEXTGCORE_NRF_TLS_CLIENT_KEY', CERT_DIR + '/smf.key'), 'NEXTGCORE_NRF_TLS_CLIENT_KEY'),
        (amf_env_set('NEXTGCORE_NRF_TLS_SERVER_NAME', 'nrf.ns.svc'), 'SERVER_NAME'),
        (lambda d: d[1]['spec']['template']['spec']['volumes'][0]['secret'].update(secretName='nf-tls-zzz'),
         'no row zzz'),
        (lambda d: d[1]['spec']['template']['spec'].pop('securityContext'), 'fsGroup'),
        (lambda d: d[1]['spec']['template']['spec']['volumes'][0]['secret'].update(defaultMode=0o444),
         'mode 444'),
        (lambda d: d[0]['data'].update({'amf.yaml': 'nrf:\n  - uri: http://nrf.ns.svc:7777\n'}),
         'over plaintext'),
        (lambda d: d[1]['spec']['template']['spec']['containers'][0].update(
            volumeMounts=d[1]['spec']['template']['spec']['containers'][0]['volumeMounts'][1:]),
         'mounts no nf-tls Secret'),
        (lambda d: d[0]['data'].update({'nrf.yaml': d[0]['data']['nrf.yaml'].replace('optional', 'required')}),
         'client_auth'),
        (lambda d: d[0]['data'].update({'eases': 'eas-a 6b1d7e3c-0000-4000-8000-0000000471a1\n'}),
         'urn:uuid:6b1d7e3c-0000-4000-8000-0000000471a2 is not among'),
        (lambda d: d[3]['spec']['template']['spec']['containers'][0]['volumeMounts'][1].update(
            mountPath=CERT_DIR), 'one directory per row'),
        (lambda d: d.append({'kind': 'Secret', 'metadata': {'name': 'nf-tls-amf'}, 'data': {}}),
         'is committed'),
        (lambda d: d.append({'kind': 'Secret', 'metadata': {'name': 'pki'}, 'data': {'ca.key': 'x'}}),
         'is committed'),
    ]
    for edit, needle in cases6:
        errs = broken6(edit)
        assert any(needle in e for e in errs), (needle, errs)

    # The issuers of the tokens that an NF takes are NRFs, and only there is an NRF's ID exempt.
    def amf_env_add(var, value):
        return lambda d: d[1]['spec']['template']['spec']['containers'][0]['env'].append(
            {'name': var, 'value': value})
    for value in (t6['nrf'][1], ' %s, ' % t6['nrf'][1].upper()):
        assert broken6(amf_env_add(TOKEN_ISSUERS, value)) == [], value
    for var, value, needle in (
            (TOKEN_ISSUERS, t6['nrf'][1] + ',' + t6['eas-a'][1], '%s names %s' % (TOKEN_ISSUERS, t6['eas-a'][1])),
            (TOKEN_ISSUERS, t6['amf'][1], '%s names %s' % (TOKEN_ISSUERS, t6['amf'][1])),
            (TOKEN_ISSUERS, 'nrf', TOKEN_ISSUERS + ' names nrf'),
            ('OTHER', t6['nrf'][1], 'configures ' + t6['nrf'][1])):
        errs = broken6(amf_env_add(var, value))
        assert len(errs) == 1 and needle in errs[0], (needle, errs)

    # A second NRF has its own names, and an NF that has only that NRF expects them.
    t2 = dict(t6, **{'nrf-2': ('NRF', '6b1d7e3c-0000-4000-8000-0000000000f2')})

    def second_nrf(edit=None):
        docs = copy.deepcopy(good6[:3])
        docs[0]['data'] = {k: v.replace('nrf.ns', 'nrf-2.ns').replace('/nrf.', '/nrf-2.')
                           for k, v in docs[0]['data'].items()}
        spec = docs[2]['spec']['template']['spec']
        spec['volumes'][0]['secret']['secretName'] = 'nf-tls-nrf-2'
        spec['containers'][0]['env'][0]['value'] = t2['nrf-2'][1]
        amf_env_set('NEXTGCORE_NRF_TLS_SERVER_NAME', 'nrf-2')(docs)
        if edit:
            edit(docs)
        return check_k8s(t2, 'r', docs)
    assert second_nrf() == [], second_nrf()
    # The release of the chart is before the row, and is no part of the name.
    for host, prefix, count in (('ci-nrf', 'ci-', 0), ('ci-nrf', '', 2), ('${nrf}', '', 0)):
        docs = copy.deepcopy(good6)
        docs[0]['data']['amf.yaml'] = docs[0]['data']['amf.yaml'].replace('//nrf.', '//%s.' % host)
        errs = check_k8s(t6, 'r', docs, prefix)
        assert len(errs) == count, (host, prefix, errs)
    for edit, needle in (
            (amf_env_set('NEXTGCORE_NRF_TLS_SERVER_NAME', 'nrf'), "SERVER_NAME is 'nrf', not nrf-2"),
            (lambda d: d[0]['data'].update({'amf.yaml': good6[0]['data']['amf.yaml']}),
             "SERVER_NAME is 'nrf-2', not nrf"),
            # One name cannot fit two NRFs.
            (lambda d: d[0]['data'].update({'amf.yaml': d[0]['data']['amf.yaml']
                                            + good6[0]['data']['amf.yaml'].replace('amf:', 'more:')}),
             'dials nrf and nrf-2 with one NEXTGCORE_NRF_TLS_SERVER_NAME'),
            (lambda d: d[0]['data'].update({'amf.yaml': d[0]['data']['amf.yaml'].replace(
                'nrf-2', 'nrf-3')}) or amf_env_set('NEXTGCORE_NRF_TLS_SERVER_NAME', 'nrf-3')(d),
             'dials the NRF nrf-3, which is no row of type NRF'),
            (lambda d: d[0]['data'].update({'nrf.yaml': d[0]['data']['nrf.yaml'].replace(
                'optional', 'none')}), 'client_auth'),
            (lambda d: d[0]['data'].update({'nrf.yaml': d[0]['data']['nrf.yaml'].replace(
                'nrf-2.key', 'nrf.key')}), "tls.key is '/etc/nextgcore/certs/nrf.key'")):
        errs = second_nrf(edit)
        assert len(errs) == 1 and needle in errs[0], (needle, errs)

    # A ConfigMap that several NFs share: each has the keys of its `items` only, and an example
    # in a comment configures nothing. The EPC profile, whose hss has an NRF only from
    # hss-sbi and its certificate from hss-sbi-tls.
    te = dict(t6, hss=('HSS', '6b1d7e3c-0000-4000-8000-000000000550'))
    nrf_uri = 'nrf:\n  - uri: https://nrf.ns.svc:7777\n'

    def epc_dep(name, volumes=(), **more):
        cfg = {'name': 't', 'configMap': {'name': 'epc', 'items': [
            {'key': name + '.yaml', 'path': name + '.yaml'}]}}
        c = {'name': name, 'image': 'nextgcore-rust/%s:latest' % name,
             'volumeMounts': [{'name': 't', 'mountPath': '/t'}]}
        c['volumeMounts'] += more.pop('volumeMounts', [])
        return dep(name, [dict(c, **more)], [cfg] + list(volumes))
    epc = [{'kind': 'ConfigMap', 'metadata': {'name': 'epc'}, 'data': {
               'mme.yaml': 'mme: {}\n# uri: https://nrf.ns.svc:7777\n', 'hss.yaml': '# nrf:\n  #   - uri: https://nrf.ns.svc:7777\n'}},
           epc_dep('mme'),
           epc_dep('hss', [{'name': 'sbi-tls', 'secret': {
                       'secretName': 'hss-sbi-tls', 'optional': True, 'defaultMode': 0o440}}],
                   envFrom=[{'configMapRef': {'name': 'hss-sbi', 'optional': True}}],
                   volumeMounts=[{'name': 'sbi-tls', 'mountPath': OWN_SBI_DIR, 'readOnly': True}])]
    settings = {'kind': 'ConfigMap', 'metadata': {'name': 'hss-sbi'}, 'data': {
        'HSS_NRF_URI': 'https://nrf.ns.svc:7777', 'NEXTGCORE_NRF_TLS_SERVER_NAME': 'nrf',
        'NEXTGCORE_HSS_INSTANCE_ID': te['hss'][1]}}

    def epc_with(edit=None, more=()):
        docs = copy.deepcopy(epc + list(more))
        if edit:
            edit(docs)
        return check_k8s(te, 'e', docs)

    def hss(docs):
        return docs[2]['spec']['template']['spec']
    assert epc_with() == [], epc_with()
    assert epc_with(more=[settings]) == [], epc_with(more=[settings])
    assert missing_own_sbi({OWN_SBI['hss']: epc}) == []
    for docs in ([], epc[:2]):
        assert len(missing_own_sbi({OWN_SBI['hss']: docs})) == 1, docs
    # An NRF in one NF's file is that NF's, not its neighbour's.
    errs = epc_with(lambda d: d[0]['data'].update({'mme.yaml': nrf_uri}))
    assert len(errs) == 1 and 'container mme names an NRF URI but mounts no' in errs[0], errs
    errs = epc_with(lambda d: d[0]['data'].update({'hss.yaml': nrf_uri}))
    assert errs == [], errs
    # The NRF of another PLMN, by its name in the home network domain, and not a like name.
    plmn_nrf = 'nrf:\n  other_nrf:\n    - uri: https://nrf.5gc.mnc070.mcc999.3gppnetwork.org:7443\n'
    for text, wanted in ((plmn_nrf, 0), (plmn_nrf.replace('https', 'http'), 1), (plmn_nrf + nrf_uri, 1),
                         (plmn_nrf.replace('.org', '.org.ns.svc'), 1)):
        errs = epc_with(lambda d: d[0]['data'].update({'mme.yaml': text}))
        assert len(errs) == wanted, (text, errs)
    epc_cases = [
        (lambda d: hss(d)['containers'][0].pop('envFrom'), (), 'go together'),
        (lambda d: hss(d)['containers'][0]['volumeMounts'].pop(), (), 'go together'),
        (lambda d: hss(d)['volumes'][1]['secret'].pop('optional'), (), 'both are optional'),
        (lambda d: hss(d)['containers'][0]['envFrom'][0]['configMapRef'].pop('optional'), (),
         'both are optional'),
        (lambda d: hss(d)['volumes'][1]['secret'].update(defaultMode=0o444), (), 'mode 0440'),
        (lambda d: hss(d).pop('securityContext'), (), 'fsGroup'),
        (lambda d: hss(d)['containers'][0]['volumeMounts'][1].update(mountPath='/x'), (),
         'not mounted readOnly at'),
        (lambda d: hss(d)['volumes'][1]['secret'].update(secretName='zzz-sbi-tls'), (), 'no row zzz'),
        (lambda d: d[3]['data'].update(NEXTGCORE_HSS_INSTANCE_ID=t6['amf'][1]), [settings],
         'its certificate names'),
        (lambda d: d[3]['data'].pop('NEXTGCORE_HSS_INSTANCE_ID'), [settings], 'its certificate names'),
        (lambda d: d[3]['data'].pop('NEXTGCORE_NRF_TLS_SERVER_NAME'), [settings], 'SERVER_NAME'),
        (lambda d: d[3]['data'].update(HSS_NRF_URI='http://nrf.ns.svc:7777'), [settings],
         'over plaintext'),
        (lambda d: d.append({'kind': 'Secret', 'metadata': {'name': 'hss-sbi-tls'}, 'data': {}}), (),
         'is committed'),
    ]
    for edit, more, needle in epc_cases:
        errs = epc_with(edit, more)
        assert any(needle in e for e in errs), (needle, errs)
    # #2931: the key for assertions, beside the NF's own certificate.
    def with_cca(d):
        spec = d[1]['spec']['template']['spec']
        spec['volumes'].append(tls_vol('amf-cca', name='cca'))
        spec['containers'][0]['volumeMounts'].append(
            {'name': 'cca', 'mountPath': CCA_DIR, 'readOnly': True})
        spec['containers'][0]['env'] += [
            {'name': 'NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE', 'value': CCA_DIR + '/amf-cca.key'},
            {'name': 'NEXTGCORE_SBI_CCA_CERT_FILE', 'value': CCA_DIR + '/amf-cca.crt'}]
    assert broken6(with_cca) == [], broken6(with_cca)
    for edit, needle in (
            (lambda s: s['volumes'][-1]['secret'].update(secretName='nf-tls-nrf-cca'), 'not beside'),
            (lambda s: s['volumes'][-1]['secret'].update(defaultMode=0o444), 'not mode 0440'),
            (lambda s: s['containers'][0]['volumeMounts'][-1].update(readOnly=False), 'readOnly'),
            (lambda s: s['containers'][0]['env'].pop(), 'NEXTGCORE_SBI_CCA_CERT_FILE')):
        def both(d, edit=edit):
            with_cca(d)
            edit(d[1]['spec']['template']['spec'])
        assert any(needle in e for e in broken6(both)), (needle, broken6(both))
    # nextgsim#580/#596, rule 6: the EAS sidecar's config names the EES as a peer
    # target (a row): exempt there; an unknown one, or the same ID elsewhere, not.
    t6p = dict(t6, **{'ees-standin': ('EES', '6b1d7e3c-0000-4000-8000-00000000471e')})
    def eases_with(extra):
        return lambda d: d[0]['data'].update({'eases': d[0]['data']['eases'] + extra})
    peer = 'ees:\n  nf_instance_id: "6b1d7e3c-0000-4000-8000-00000000471e"\n'
    docs = copy.deepcopy(good6)
    eases_with(peer)(docs)
    assert check_k8s(t6p, 'r', docs) == [], check_k8s(t6p, 'r', docs)
    for extra, needle in (
            ('ees_nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000004ff\n',
             'names 6b1d7e3c-0000-4000-8000-0000000004ff as a peer target'),
            ('peer: 6b1d7e3c-0000-4000-8000-00000000471e\n',
             'configures 6b1d7e3c-0000-4000-8000-00000000471e, which none')):
        docs = copy.deepcopy(good6)
        eases_with(extra)(docs)
        errs = check_k8s(t6p, 'r', docs)
        assert any(needle in e for e in errs), (needle, errs)
    # nextgsim#485: the agents an NWDAF grants, and the one agent without an identity.
    c_name, c_id = NO_IDENTITY_AGENT
    t485 = dict(t6, nwdaf=('NWDAF', '6b1d7e3c-0000-4000-8000-00000000fdaf'))
    a_id, no_row = t6['eas-a'][1], '6b1d7e3c-0000-4000-8000-0000000004ff'
    agent_a = {'id': 'agent-a', 'nf_instance_id': a_id, 'behaviour': 'client-credentials',
               'client_cert': CERT_DIR + '/eas-a/eas-a.crt'}
    agent_b = dict(agent_a, id='agent-b', nf_instance_id=t6['eas-b'][1])
    agent_c = {'id': c_name, 'nf_instance_id': c_id, 'behaviour': 'forged-bearer'}

    def d446c(granted=(a_id,), agents=(agent_a, agent_b, agent_c), nwdaf=None, gnb=None, table=t485):
        docs = copy.deepcopy(good6)
        docs[0]['data'].update({
            'nwdaf.yaml': yaml.safe_dump(dict({'nwdaf': {'demo_d446c': {
                'granted_instances': list(granted)}}}, **(nwdaf or {}))),
            'eases': yaml.safe_dump(dict({'agent_oauth': {'agents': list(agents)}}, **(gnb or {})))})
        c = copy.deepcopy(amf_c)
        c['env'] = [{'name': e['name'].replace('AMF', 'NWDAF'),
                     'value': e['value'].replace('amf.', 'nwdaf.').replace(*(t[1] for t in (t6['amf'], t485['nwdaf'])))}
                    for e in c['env']]
        c['volumeMounts'][1] = {'name': 'config', 'mountPath': '/etc/nextgcore/nwdaf.yaml',
                                'subPath': 'nwdaf.yaml'}
        docs.append(dep('nwdaf', [c], [tls_vol('nwdaf'), cfg_vol]))
        return check_k8s(table, 'r', docs)
    assert d446c() == [], d446c()
    for change, needle in (
            # Granted, but nobody the NRF knows.
            ({'granted': (a_id, no_row)}, 'granted_instances names %s' % no_row),
            # The granted ID at another key of the NWDAF is an ID of its own.
            ({'nwdaf': {'peer': a_id}}, 'configures %s, but its certificate' % a_id),
            ({'nwdaf': {'demo_d446c': {'granted_instances': [a_id]}}},
             'configures %s, but its certificate' % a_id),
            # The agent without an identity: not at another key, not under another
            # name, not with a certificate, and not another ID in its place.
            ({'gnb': {'peer': c_id}}, 'configures %s, which none' % c_id),
            ({'agents': (agent_a, agent_b, dict(agent_c, id='agent-d'))}, 'configures %s, which none' % c_id),
            ({'agents': (agent_a, agent_b, dict(agent_c, client_cert='/x.crt'))},
             'configures %s, which none' % c_id),
            ({'agents': (agent_a, agent_b, dict(agent_c, nf_instance_id=no_row))},
             'configures %s, which none' % no_row),
            ({'nwdaf': {'peer': c_id}}, 'configures %s, but its certificate' % c_id),
            ({'table': dict(t485, x=('AF', c_id))}, 'must have no identity')):
        errs = d446c(**change)
        assert len(errs) == 1 and needle in errs[0], (needle, errs)
    # Only an NWDAF grants: in the AMF's config the same key names an ID of its own.
    errs = broken6(lambda d: d[0]['data'].update({'amf.yaml': yaml.safe_dump(
        {'nwdaf': {'demo_d446c': {'granted_instances': [a_id]}}})}))
    assert len(errs) == 1 and 'configures %s, but its certificate' % a_id in errs[0], errs
    # The policy lists of an EES and a NEF, as in rule 3.
    tees = dict(t6, ees=('AF', '6b1d7e3c-0000-4000-8000-0000000000e5'),
                nef=('NEF', '6b1d7e3c-0000-4000-8000-000000000ef0'))

    def with6(row, config):
        docs = copy.deepcopy(good6)
        docs[0]['data'][row + '.yaml'] = yaml.safe_dump(config)
        c = copy.deepcopy(amf_c)
        c['env'] = [{'name': e['name'].replace('AMF', 'NF'),
                     'value': e['value'].replace('amf.', row + '.').replace(t6['amf'][1], tees[row][1])}
                    for e in c['env']]
        c['volumeMounts'][1] = {'name': 'config', 'mountPath': '/etc/nextgcore/%s.yaml' % row,
                                'subPath': row + '.yaml'}
        docs.append(dep(row, [c], [tls_vol(row), cfg_vol]))
        return check_k8s(tees, 'r', docs)

    def ees6(extra=None, listed=a_id):
        return with6('ees', {'ees': dict(
            {n: [{'nf_instance_id': i}] for n, i in (('eas_policy', listed), ('eec_policy', t6['eas-b'][1]))},
            **(extra or {}))})

    def nef6(listed=a_id, **more):
        return with6('nef', {'nef': {'af_policy': [dict(more, af=listed)]}})
    assert ees6() == [], ees6()
    assert nef6() == [], nef6()
    for errs, needle in (
            (ees6(listed=no_row), 'ees.eas_policy names %s, which no row' % no_row),
            (nef6(no_row), 'nef.af_policy names %s, which no row' % no_row),
            (nef6(nf_instance_id=no_row), 'configures %s, but its certificate' % no_row),
            (ees6({'peer': {'nf_instance_id': no_row}}), 'configures %s, but its certificate' % no_row),
            (ees6({'peer': {'nf_instance_id': a_id}}), 'configures %s, but its certificate' % a_id)):
        assert len(errs) == 1 and needle in errs[0], (needle, errs)
    # Only an EES has the lists: in the AMF's config their IDs are its own.
    errs = broken6(lambda d: d[0]['data'].update({'amf.yaml': yaml.safe_dump(
        {'ees': {'eas_policy': [{'nf_instance_id': a_id}]}})}))
    assert len(errs) == 1 and 'configures %s, but its certificate' % a_id in errs[0], errs
    # #2052: the NRF's nf_set_allowlist names the AMF's ID; that is not the NRF
    # configuring another identity, but it must name a row of a type it admits.
    def nrf_with(entries):
        def edit(d):
            cfg = yaml.safe_load(d[0]['data']['nrf.yaml'])
            cfg['nrf']['nf_set_allowlist'] = entries
            d[0]['data']['nrf.yaml'] = yaml.safe_dump(cfg)
        return edit
    amf_entry = {'nf_set_id': 'set001.region02.amfset.5gc.mnc070.mcc999',
                 'nf_types': ['AMF'], 'nf_instance_ids': [t6['amf'][1]]}
    assert broken6(nrf_with([amf_entry])) == [], broken6(nrf_with([amf_entry]))
    for entries, needle in [
            ([dict(amf_entry, nf_instance_ids=['6b1d7e3c-0000-4000-8000-0000000005f0'])],
             'which no row of'),
            ([dict(amf_entry, nf_types=['SMF'])], 'for nf_types'),
    ]:
        errs = broken6(nrf_with(entries))
        assert len(errs) == 1 and needle in errs[0], (needle, errs)
    # Outside the allowlist the NRF still may configure no other NF's ID.
    errs = broken6(lambda d: d[2]['spec']['template']['spec']['containers'][0]['env'].append(
        {'name': 'X', 'value': t6['amf'][1]}))
    assert any('configures ' + t6['amf'][1] in e for e in errs), errs
    # #2103 (R30 on #2064): even with that ID ALSO allowlisted. The exemption is the
    # allowlist's key path, not the ID: subtracting by ID hid this one.
    def allowlisted_and_elsewhere(d):
        nrf_with([amf_entry])(d)
        d[2]['spec']['template']['spec']['containers'][0]['env'].append(
            {'name': 'X', 'value': t6['amf'][1]})
    errs = broken6(allowlisted_and_elsewhere)
    assert any('configures ' + t6['amf'][1] in e for e in errs), errs
    # Rule 7: a Helm render, as rule 6 plus the rendered identity table.
    t7 = {'amf': t6['amf'], 'nrf': t6['nrf']}
    ids = {'kind': 'ConfigMap', 'metadata': {'name': 'r-nf-identities'}, 'data': {
        'nf-identities.txt': ''.join('%s %s %s -\n' % (k, v[0], v[1]) for k, v in t7.items())}}
    good7 = copy.deepcopy(good6[:3]) + [ids]
    good7[1]['metadata']['name'] = 'r-amf'
    good7[1]['spec'].update(replicas=1, strategy={'type': 'Recreate'})
    good7[2]['metadata']['name'] = 'r-nrf'
    assert check_helm('r', good7) == [], check_helm('r', good7)
    versioned = copy.deepcopy(good7)
    for d in versioned[1:3]:
        v = d['spec']['template']['spec']['volumes'][0]['secret']
        v['secretName'] += '-' + HELM_VERSION
    assert check_helm('r', versioned, HELM_VERSION) == [], check_helm('r', versioned, HELM_VERSION)

    def broken7(edit, version=None):
        docs = copy.deepcopy(versioned if version else good7)
        edit(docs)
        return check_helm('r', docs, version)
    amf7 = lambda d: d[1]['spec']['template']['spec']['containers'][0]['env'][0]
    cases7 = [
        (lambda d: amf7(d).update(name='NEXTGCORE_SMF_INSTANCE_ID'), None,
         'pins NEXTGCORE_AMF_INSTANCE_ID=None'),
        (lambda d: d[1]['spec'].pop('strategy'), None, 'strategy Recreate'),
        (lambda d: d[1]['spec'].update(replicas=2), None, 'one pod'),
        (lambda d: d[1]['metadata'].update(name='r-amf2'), None, 'no Deployment r-amf'),
        (lambda d: d[3]['data'].update({'nf-identities.txt': 'amf AMF %s -\nnrf NRF %s -\n'
                                        % (t6['amf'][1], t6['amf'][1])}), None, 'repeated'),
        (lambda d: d[3]['data'].update({'nf-identities.txt': 'amf AMF not-a-uuid -\n'}), None,
         'malformed'),
        (lambda d: d.pop(3), None, 'no ConfigMap r-nf-identities'),
        (lambda d: amf7(d).update(value=t6['nrf'][1]), None, 'pins NEXTGCORE_AMF_INSTANCE_ID'),
        (lambda d: d[1]['spec']['template']['spec'].pop('securityContext'), None, 'fsGroup'),
        (lambda d: d[2]['spec']['template']['spec']['volumes'][0]['secret'].update(
            secretName='nf-tls-amf-' + HELM_VERSION), HELM_VERSION, 'mounts nf-tls-amf-'),
        (lambda d: d[1]['spec']['template']['spec']['volumes'][0]['secret'].update(
            secretName='nf-tls-amf'), HELM_VERSION, 'mounts nf-tls-amf, not'),
    ]
    for edit, version, needle in cases7:
        errs = broken7(edit, version)
        assert any(needle in e for e in errs), (needle, errs)
    # The P-CSCF: the proxy of docker/kamailio, in the pod of the UPF.
    af = '6b1d7e3c-0000-4000-8000-0000000c5cf0'

    def voice(edit=lambda env, c, rows: None):
        docs = json.loads(json.dumps(good7))
        docs[3]['data']['nf-identities.txt'] += 'pcscf AF %s -\n' % af
        env = {'VOICE_AF_INSTANCE_ID': af, 'VOICE_NRF_URL': 'https://r-nrf.ns.svc:7777',
               'VOICE_NRF_TLS_NAME': 'nrf'}
        c = {'name': 'proxy', 'image': 'nextgcore-rust/kamailio:latest', 'args': ['proxy'],
             'volumeMounts': [{'name': 'nf-tls', 'mountPath': '/etc/ims/tls', 'readOnly': True}]}
        edit(env, c, docs)
        c['env'] = [{'name': k, 'value': v} for k, v in env.items()]
        other = {'name': 'pcscf', 'image': c['image'], 'args': ['pcscf'], 'env': c['env']}
        docs.append({'kind': 'Deployment', 'metadata': {'name': 'r-upf'}, 'spec': {
            'replicas': 1, 'strategy': {'type': 'Recreate'}, 'template': {'spec': {
                'securityContext': {'fsGroup': 999}, 'containers': [c, other],
                'volumes': [{'name': 'nf-tls', 'secret': {'secretName': 'nf-tls-pcscf',
                                                          'defaultMode': 0o440}}]}}}})
        return check_helm('r', docs)
    assert voice() == [], voice()
    for edit, needle in (
            (lambda env, c, d: env.update(VOICE_AF_INSTANCE_ID=t6['amf'][1]), 'VOICE_AF_INSTANCE_ID is'),
            (lambda env, c, d: env.pop('VOICE_NRF_TLS_NAME'), 'VOICE_NRF_TLS_NAME is'),
            (lambda env, c, d: env.update(VOICE_NRF_URL='http://r-nrf.ns.svc:7777'), 'not one https URL'),
            (lambda env, c, d: env.pop('VOICE_NRF_URL'), 'not one https URL'),
            (lambda env, c, d: env.update(VOICE_TLS_DIR='/tls'), 'is mounted at /etc/ims/tls, not /tls'),
            (lambda env, c, d: c.update(image='nextgcore-rust/other:latest'), 'NEXTGCORE_NRF_TLS_CA')):
        assert any(needle in e for e in voice(edit)), (needle, voice(edit))
    errs = check_helm('r', good7, types={'amf': 'SMF', 'nrf': 'NRF'})
    assert any('registers as SMF' in e for e in errs), errs
    errs = check_helm('r', good7, derived=('s', 'ns'))
    assert any('is not the derivation' in e for e in errs), errs
    # The derivation of #753 (the AMF ID a release already registered).
    assert helm_derived_id('ci', 'default', 't', 'amf') == '03380045-d486-4346-85eb-95c03918bf9f'
    print('check-nf-identities self-test: ok')


def main(argv):
    if argv[1:] == ['--self-test']:
        self_test()
        return 0
    flags = set(argv[1:])
    if not flags <= {'--k8s', '--helm'} or len(flags) != len(argv[1:]):
        print(__doc__, file=sys.stderr)
        return 2
    table = read_table(TABLE)
    stacks = {}
    for path in sorted(glob.glob(os.path.join(COMPOSE_DIR, 'docker-compose*.yml'))):
        with open(path) as f:
            stacks[os.path.basename(path)] = yaml.safe_load(f)
    if DEFAULT_STACK not in stacks:
        print('check-nf-identities: %s not found' % DEFAULT_STACK, file=sys.stderr)
        return 1
    def read_file(path):
        full = os.path.normpath(os.path.join(COMPOSE_DIR, path))
        if not os.path.isfile(full):
            return None
        with open(full, encoding='utf-8', errors='replace') as f:
            return f.read()
    errors = duplicate_ids(table) + check(table, stacks, read_file)
    shipped = sorted(glob.glob(os.path.join(COMPOSE_DIR, 'docker-compose*.yml'))) + sorted(
        p for p in glob.glob(os.path.join(COMPOSE_DIR, 'configs', '**', '*'), recursive=True)
        if os.path.isfile(p))
    for path in shipped:
        with open(path, encoding='utf-8', errors='replace') as f:
            errors += plaintext_nrf_uris(os.path.relpath(path, COMPOSE_DIR), f.read())
    k8s_files = sorted(p for d in K8S_DIRS + (HELM_DIR,)
                       for p in glob.glob(os.path.join(REPO_DIR, d, '**', '*'), recursive=True)
                       if os.path.isfile(p) and not p.endswith('.dryrun.yaml')
                       and '.dryrun.' not in os.path.basename(p)
                       and not RECORDED.search(p))
    for path in k8s_files:
        with open(path, encoding='utf-8', errors='replace') as f:
            errors += plaintext_nrf_uris(os.path.relpath(path, REPO_DIR), f.read())
    renders = k8s_renders() if '--k8s' in flags else {}
    for d, docs in sorted(renders.items()):
        errors += check_k8s(table, d, docs)
    if renders:
        errors += missing_own_sbi(renders)
    if '--helm' in flags:
        errors += helm_checks(table)
    for e in errors:
        print('check-nf-identities: ' + e, file=sys.stderr)
    if errors:
        return 1
    print('check-nf-identities: %d compose files agree with %d certificate identities; '
          'no http:// NRF URI in %d shipped files' % (len(stacks), len(table),
                                                      len(shipped) + len(k8s_files)))
    if renders:
        print('check-nf-identities: %d rendered kustomizations mount only their own nf-tls '
              'Secrets' % len(renders))
    if '--helm' in flags:
        print('check-nf-identities: the Helm chart pins the IDs of its rendered identity table, '
              'mounts only each NF\'s own nf-tls Secret and refuses %d bad value sets'
              % len(HELM_REFUSALS))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
