#!/usr/bin/env bash
# n2-tls-secrets.sh: the Secrets for DTLS on N2 (#2688), as nf-tls-secrets.sh for the SBI.
#
#   n2-tls-secrets.sh <namespace> <manifest>        create or keep them; prints their version
#   n2-tls-secrets.sh --stamp <version> <manifest>  print the manifest that mounts this version
#
# A pod template that mounts the Secret n2-tls-<name> gets tls.crt, tls.key and ca.crt, issued by
# docker/rust/certs/generate-n2-certs.sh. The names in the cluster end with the version, the
# first 16 hex digits of the sha256 of ca.crt, and have the label nextg.io/n2-tls-ca. --stamp
# puts it into the pod templates, so that the AMF and its gNBs change the CA together.
#
# The key of the CA does not enter the cluster and is deleted at the end. So the newest version is
# kept while it has all the names and each certificate is good for 30 more days; otherwise a whole
# new one is made, and what running pods mount stays as it is. Versions that no pod uses any more
# can be deleted by their label.
set -euo pipefail
LABEL="nextg.io/n2-tls-ca"
DOMAIN="${N2_DOMAIN:-n2.example}"
MIN_VALIDITY=2592000
CERTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../docker/rust/certs" && pwd)"
say() { printf 'n2-tls-secrets: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }

if [[ "${1:-}" == --stamp ]]; then
  [[ $# -eq 3 && "$2" =~ ^[0-9a-f]{16}$ ]] || die "usage: $0 --stamp <version> <manifest>"
  exec python3 - "$2" "$3" "${LABEL}" <<'PY'
import re, sys, yaml
version, path, label = sys.argv[1:]
docs = [d for d in yaml.safe_load_all(open(path)) if d]
for d in docs:
    template = (d.get('spec') or {}).get('template') or {}
    for v in (template.get('spec') or {}).get('volumes') or []:
        secret = v.get('secret') or {}
        if re.fullmatch(r'n2-tls-[a-z0-9-]+', secret.get('secretName') or ''):
            secret['secretName'] += '-' + version
            template.setdefault('metadata', {}).setdefault('annotations', {})[label] = version
yaml.safe_dump_all(docs, sys.stdout, default_flow_style=False)
PY
fi

[[ $# -eq 2 ]] || die "usage: $0 <namespace> <manifest>"
NS="$1"
command -v openssl >/dev/null || die "openssl not found"
needed="$(python3 - "$2" <<'PY'
import re, sys, yaml
names = set()
for d in yaml.safe_load_all(open(sys.argv[1])):
    template = ((d or {}).get('spec') or {}).get('template') or {}
    for v in (template.get('spec') or {}).get('volumes') or []:
        m = re.fullmatch(r'n2-tls-([a-z0-9-]+)', (v.get('secret') or {}).get('secretName') or '')
        if m:
            names.add(m[1])
print(' '.join(sorted(names)))
PY
)"
[[ -n "${needed}" ]] || die "no pod template mounts an n2-tls-* Secret"
read -r -a names <<<"${needed}"

WORK="$(umask 077 && mktemp -d -t n2-tls-XXXXXX)"
trap 'rm -rf "${WORK:?}"' EXIT
kubectl get secrets -n "${NS}" -l "${LABEL}" -o json >"${WORK}/all.json" || die "cannot list the Secrets of ${NS}"
version="$(python3 - "${WORK}/all.json" "${WORK}/live" "${LABEL}" <<'PY'
import base64, json, os, sys
newest = ('', '')
items = json.load(open(sys.argv[1])).get('items') or []
for s in items:
    m = s['metadata']
    newest = max(newest, (m.get('creationTimestamp') or '', m['labels'][sys.argv[3]]))
for s in items:
    name, end = s['metadata']['name'], '-' + newest[1]
    if s['metadata']['labels'][sys.argv[3]] == newest[1] and name.startswith('n2-tls-') and name.endswith(end):
        d = os.path.join(sys.argv[2], name[len('n2-tls-'):-len(end)])
        os.makedirs(d, mode=0o700)
        for key, value in (s.get('data') or {}).items():
            with open(os.path.join(d, os.path.basename(key)), 'wb') as f:
                f.write(base64.b64decode(value))
print(newest[1])
PY
)"

good() { # NAME: the Secret of this name can stay
  local d="${WORK}/live/$1"
  [[ -s "${d}/ca.crt" && -s "${d}/tls.crt" && -s "${d}/tls.key" ]] || return 1
  [[ "$(sha256sum "${d}/ca.crt" | cut -c1-16)" == "${version}" ]] || return 1
  openssl verify -CAfile "${d}/ca.crt" "${d}/tls.crt" >/dev/null 2>&1 || return 1
  openssl x509 -in "${d}/ca.crt" -noout -checkend "${MIN_VALIDITY}" >/dev/null || return 1
  openssl x509 -in "${d}/tls.crt" -noout -checkend "${MIN_VALIDITY}" >/dev/null || return 1
  openssl x509 -in "${d}/tls.crt" -noout -text | grep -q "DNS:$1\.${DOMAIN}\$" || return 1
  [[ "$(openssl x509 -in "${d}/tls.crt" -noout -pubkey)" == "$(openssl pkey -in "${d}/tls.key" -pubout 2>/dev/null)" ]]
}
keep=yes
for name in "${names[@]}"; do
  [[ -n "${version}" ]] && good "${name}" || keep=no
done
if [[ "${keep}" == yes ]]; then
  say "kept version ${version}: ${needed}"
  echo "${version}"
  exit 0
fi

bash "${CERTS}/generate-n2-certs.sh" --out "${WORK}/pki" "${names[@]}" || die "no certificates"
version="$(sha256sum "${WORK}/pki/ca.crt" | cut -c1-16)"
for name in "${names[@]}"; do
  # create, not apply: apply would copy the key into an annotation.
  kubectl create secret generic "n2-tls-${name}-${version}" -n "${NS}" \
    --from-file="ca.crt=${WORK}/pki/ca.crt" --from-file="tls.crt=${WORK}/pki/${name}.crt" \
    --from-file="tls.key=${WORK}/pki/${name}.key" --dry-run=client -o yaml \
    | kubectl label --local -f - -o yaml "${LABEL}=${version}" app.kubernetes.io/part-of=nextgcore \
    | kubectl create -f - >/dev/null || die "could not create n2-tls-${name}-${version}; running pods keep what they have"
done
say "created version ${version}: ${needed}. These are DEVELOPMENT certificates."
echo "${version}"
