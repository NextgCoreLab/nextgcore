"""Give a deployment's SMF its own nfInstanceId (nextgcore#2331).

An AMF releases a PDU session when the session's SMF answers 404
CONTEXT_NOT_FOUND and names itself, in the 3gpp-Sbi-Producer-Id, as the
session's SMF instance (#2312). Every namespace of a cluster shares one pod
network, and a pod IP is reused across namespaces, so an SMF's instance ID must
be unique in the network (TS 29.510) and kept across restarts. The base
manifests pin one, the smf row of docker/rust/certs/nf-identities.txt; each
profile that deploys into another namespace names its own
(PROFILE_SMF_INSTANCE_ID), and deploy-eks.sh applies it to the render and to the
identity table k8s/nf-tls-secrets.sh issues the SMF's certificate from (its URI
SAN urn:uuid:<id> must be the ID the SMF registers under, TS 33.310 §6.1.3c.3).

An ID another namespace's SMF already runs under is refused too (#2412 m2):
deploy-eks.sh passes each one as WHO=ID (lib/profile.sh nextg_smf_ids_taken),
so SMF_INSTANCE_ID set on PROFILE=6g or demo to the smf row's ID (nextg-system's
SMF) or to the other profile's ID does not bring back the collision.

Usage:
  smf_instance_id.py table TABLE ID [WHO=ID ...]
                                           TABLE with the smf row's ID set to ID;
                                           refused if ID is one of the WHO=IDs
  smf_instance_id.py row TABLE             the smf row's ID
  smf_instance_id.py manifest RENDERED ID  RENDERED with the smf Deployment's
                                           NEXTGCORE_SMF_INSTANCE_ID set to ID
Each prints the result, or exits non-zero with the reason.
"""

import re
import sys

UUID4 = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
ROW = 'smf'
VAR = 'NEXTGCORE_SMF_INSTANCE_ID'


class Refused(Exception):
    pass


def check_id(nf_id):
    if not UUID4.match(nf_id):
        raise Refused('%s is not a lower-case UUID version 4 (TS 29.571 §5.3.2)' % nf_id)


def row_id(text):
    """The smf row's nfInstanceId in `text` (an identity table)."""
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0] == ROW:
            return fields[2]
    raise Refused('the identity table has no %s row' % ROW)


def table(text, nf_id, taken=()):
    """`text` (an identity table) with the smf row's nfInstanceId set to `nf_id`.
    `taken`: (who, id) pairs, the IDs other namespaces' SMFs run under."""
    check_id(nf_id)
    for who, other in taken:
        if other.lower() == nf_id:
            raise Refused('%s is the SMF instance ID of %s: an NF instance ID is unique in '
                          'the network (TS 29.510), and namespaces share one pod network'
                          % (nf_id, who))
    out, found = [], False
    for line in text.splitlines(keepends=True):
        fields = line.split()
        if fields and not fields[0].startswith('#') and len(fields) >= 3:
            if fields[0] == ROW:
                found = True
                line = line.replace(fields[2], nf_id, 1)
            elif fields[2].lower() == nf_id:
                raise Refused('%s is row %s\'s nfInstanceId' % (nf_id, fields[0]))
        out.append(line)
    if not found:
        raise Refused('the identity table has no %s row' % ROW)
    return ''.join(out)


def manifest(docs, nf_id):
    """`docs` (rendered documents) with the smf Deployment's container smf pinning
    `nf_id`; exactly one such Deployment."""
    check_id(nf_id)
    smf = [d for d in docs if isinstance(d, dict) and d.get('kind') == 'Deployment'
           and (d.get('metadata') or {}).get('name') == ROW]
    if len(smf) != 1:
        raise Refused('the render has %d smf Deployments, not 1' % len(smf))
    containers = smf[0]['spec']['template']['spec'].get('containers') or []
    cont = [c for c in containers if c.get('name') == ROW]
    if len(cont) != 1:
        raise Refused('the smf Deployment has no container smf')
    env = cont[0].setdefault('env', [])
    pins = [e for e in env if e.get('name') == VAR]
    if len(pins) > 1:
        raise Refused('the smf container sets %s %d times' % (VAR, len(pins)))
    if pins:
        pins[0].pop('valueFrom', None)
        pins[0]['value'] = nf_id
    else:
        env.append({'name': VAR, 'value': nf_id})
    return docs


def main(argv):
    if len(argv) == 3 and argv[1] == 'row':
        try:
            with open(argv[2]) as f:
                print(row_id(f.read()))
        except Refused as e:
            sys.exit('smf_instance_id: %s' % e)
        return
    if len(argv) < 4 or argv[1] not in ('table', 'manifest') \
            or (argv[1] == 'manifest' and len(argv) != 4) \
            or any('=' not in a for a in argv[4:]):
        sys.exit(__doc__)
    what, path, nf_id = argv[1:4]
    taken = [tuple(a.rsplit('=', 1)) for a in argv[4:]]
    try:
        if what == 'table':
            with open(path) as f:
                sys.stdout.write(table(f.read(), nf_id, taken))
        else:
            import yaml
            with open(path) as f:
                docs = [d for d in yaml.safe_load_all(f) if d]
            yaml.safe_dump_all(manifest(docs, nf_id), sys.stdout, default_flow_style=False)
    except Refused as e:
        sys.exit('smf_instance_id: %s' % e)


if __name__ == '__main__':
    main(sys.argv)
