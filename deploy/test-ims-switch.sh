#!/usr/bin/env bash
# Voice over IMS is off until it is switched on (docs-book/src/configuration/ims.md): Docker
# Compose and the Helm chart. No cluster, no image.
#
#   off     nothing of it: no name, no setting, no object
#   on      each part of it, with settings that agree with each other
#   change  on adds the parts and changes only the NFs that need it
#   wrong   the chart refuses it
#
# With BASE=<a checkout of nextgcore>, "off" is also compared with that version, byte for byte.
# Needs helm, docker compose and python3 with PyYAML.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
T="$(cd "$(mktemp -d "${TMPDIR:-/tmp}/ims-switch.XXXXXX")" && pwd -P)"
trap 'rm -rf "${T:?}"' EXIT
fail() { echo "FAIL $*" >&2; exit 1; }

compose() { (cd "$1/docker/rust" && shift && GRAFANA_ADMIN_PASSWORD=unused docker compose "$@" config --no-path-resolution --format json); }
chart() { local c="$1"; shift; helm template t "$c/deploy/helm/nextgcore" -n ns --set global.siteId=ci "$@"; }
PROD=(--set global.sbiProfile=production --set smsf.enabled=true)
SECRET=(--set mongodb.enabled=false --set mongodb.uriSecret.name=db --set mongodb.uriSecret.key=uri)

compose . -f docker-compose.yml > "$T/c-off"
compose . -f docker-compose.yml -f docker-compose.ims.yml > "$T/c-on"
chart . > "$T/h-off"
chart . --set ims.enabled=false > "$T/h-false"
chart . --set ims.enabled=true > "$T/h-on"
chart . "${PROD[@]}" > "$T/h-prod-off"
chart . "${PROD[@]}" --set ims.enabled=true > "$T/h-prod-on"
chart . "${SECRET[@]}" --set ims.enabled=true > "$T/h-secret-on"
chart . --set ims.enabled=true --set ims.networkPolicy.enabled=false > "$T/h-nopolicy"
cmp "$T/h-off" "$T/h-false" || fail "the chart: ims.enabled=false is not the default"

if [[ -n "${BASE:-}" ]]; then
  compose "$BASE" -f docker-compose.yml | cmp - "$T/c-off" || fail "Compose without the file differs from $BASE"
  chart "$BASE" | cmp - "$T/h-off" || fail "the chart without ims.enabled differs from $BASE"
  chart "$BASE" "${PROD[@]}" | cmp - "$T/h-prod-off" || fail "the production chart without ims.enabled differs from $BASE"
  echo "ok   without voice the same bytes as $BASE"
fi

# iptables for the guard: no rule is there yet, and each new one goes into $LOG.
mkdir "$T/bin"
# shellcheck disable=SC2016  # for the stand-in
printf '#!/bin/sh\ncase "$*" in *" -C "*) exit 1 ;; esac\necho "$*" >> "$LOG"\n' > "$T/bin/iptables"
chmod +x "$T/bin/iptables"

python3 - "$T" <<'PY'
import json, os, re, subprocess, sys, yaml
T = sys.argv[1]
errors = []


def check(what, ok):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok:
        errors.append(what)


def objects(name):
    return {(d['kind'], d['metadata']['name']): d
            for d in yaml.safe_load_all(open('%s/%s' % (T, name))) if d}


def rules(script, **env):
    """What a guard script puts into iptables."""
    log = T + '/iptables.log'
    open(log, 'w').close()
    subprocess.run(['sh', '-c', script], check=True, stdout=subprocess.DEVNULL,
                   env=dict(env, PATH=T + '/bin:' + os.environ['PATH'], LOG=log))
    return sorted(open(log).read().splitlines())


def drop(addr, proto, port):
    return '-w -t raw -A PREROUTING -i ogstun %s-p %s --dport %s -j DROP' % (addr and '-d %s ' % addr, proto, port)


def guarded(addr):
    return sorted([drop('', 'tcp', 3868)] + [drop(addr, 'tcp', p) for p in (4060, 6060, 8443)]
                  + [drop(addr, 'udp', p) for p in (4060, 6060)])


REALM = 'ims.mnc070.mcc999.3gppnetwork.org'
PARTS = ['pcscf', 'proxy', 'icscf', 'scscf']
PEERS = ['icscf.' + REALM, 'scscf.' + REALM]

# --- Compose ---
off, on = (json.load(open('%s/c-%s' % (T, n))) for n in ('off', 'on'))
a, b = off['services'], on['services']
check('Compose, off: nothing of voice', not re.search(r'\bims\b|kamailio|cscf|voice', json.dumps(off).lower()))
check('Compose, on: adds the HSS and the four parts', sorted(set(b) - set(a)) == sorted(PARTS + ['hss'])
      and not set(a) - set(b))
check('Compose, on: changes amf, pcf, smf, upf and sbi-tls only',
      sorted(n for n in a if a[n] != b[n]) == ['amf', 'pcf', 'sbi-tls', 'smf', 'upf'])


def conf(nf, service):
    path = next(v['source'] for v in service['volumes'] if v['target'] == '/etc/nextgcore/%s.yaml' % nf)
    return yaml.safe_load(open('docker/rust/' + path))


upf = b['upf']['networks']['core']['ipv4_address']
env = b['proxy']['environment']
for nf, key, value in (('amf', 'ims_voice_over_ps', True), ('pcf', 'ims', True),
                       ('smf', 'ims', [{'dnn': env['VOICE_DNN'], 'p_cscf': [upf]}])):
    base, voice = conf(nf, a[nf]), conf(nf, b[nf])
    got = voice[nf].pop(key, None)
    check('Compose, on: %s-ims.yaml is %s.yaml with %s.%s' % (nf, nf, nf, key),
          key not in base[nf] and got == value and voice == base)
hss = conf('hss', b['hss'])
cx = hss['hss']
check('Compose, on: the HSS has the database of the UDR',
      hss['db_uri'] and hss['db_uri'] == conf('udr', b['udr'])['db_uri'])
check('Compose, on: the HSS serves Cx for the realm, to the two CSCFs at the address of the UPF',
      cx['diameter']['realm'] == cx['cx']['realm'] == REALM
      and cx['diameter']['connections'] == [{'identity': p, 'addr': upf} for p in PEERS]
      and cx['diameter']['identity'] == 'hss.' + REALM
      and 'hss.' + REALM in b['hss']['networks']['core']['aliases']
      and cx['diameter']['addr'] == b['hss']['networks']['core']['ipv4_address'])
check('Compose, on: the S-CSCF and the callback name are names of the UPF',
      cx['cx']['s_cscf'] == 'sip:scscf.%s:6060' % REALM
      and {'scscf.' + REALM, 'pcscf'} <= set(b['upf']['networks']['core']['aliases']))
pools = [s['subnet'] for s in conf('smf', b['smf'])['smf']['session'] if ':' not in s['subnet']]
for p in PARTS:
    e = b[p]['environment']
    check('Compose, on: %s runs beside the UPF, from an image that is not pulled' % p,
          b[p]['network_mode'] == 'service:upf' and b[p]['command'] == [p]
          and b[p]['pull_policy'] == b['hss']['pull_policy'] == 'never' and b[p]['cap_drop'] == ['ALL']
          and e['VOICE_REALM'] == REALM and e['VOICE_UE_NETS'] == ','.join(pools)
          and e['VOICE_CORE_NETS'] == upf + '/32'
          and {e['VOICE_' + k] for k in ('LISTEN_ADDR', 'SBI_ADDR', 'PCSCF_HOST', 'ICSCF_HOST')} == {upf})
check('Compose, on: the UPF starts with the guard and its own arguments',
      b['upf']['entrypoint'] == ['sh', '/ims/upf.sh'] and b['upf']['command'] == a['upf']['command']
      and b['upf']['environment']['VOICE_ADDR'] == upf)
check('Compose, on: the guard drops what is not for a UE',
      rules(open('docker/rust/scripts/ims-upf.sh').read().replace('exec /usr/local/bin/nf-binary', 'exec true'),
            VOICE_ADDR=upf) == guarded(upf))
check('Compose, on: no address twice', len({s['networks']['core']['ipv4_address'] for s in b.values()
      if (((s.get('networks') or {}).get('core')) or {}).get('ipv4_address')})
      == sum(1 for s in b.values() if (((s.get('networks') or {}).get('core')) or {}).get('ipv4_address')))
check('Compose, on: nothing new is published', not any(b[n].get('ports') for n in PARTS + ['hss']))

# --- the chart ---
NEW = {('Service', 'pcscf'), ('ConfigMap', 't-hss-config'), ('Deployment', 't-hss'), ('Service', 't-hss'),
       ('NetworkPolicy', 't-hss')}
for mode, scheme in (('', 'http'), ('prod-', 'https')):
    a, b = objects('h-%soff' % mode), objects('h-%son' % mode)
    n = 'the chart%s' % (', production' if mode else '')
    text = open('%s/h-%soff' % (T, mode)).read().lower()
    check(n + ', off: nothing of voice', not re.search(r'\bims\b|kamailio|cscf', text))
    check(n + ', on: adds the HSS, its policy and the Service of the P-CSCF', set(b) - set(a) == NEW and not set(a) - set(b))

    def plain(d):
        """Without the checksum of the one ConfigMap of all NFs."""
        d = json.loads(json.dumps(d))
        ((d.get('spec') or {}).get('template') or {}).get('metadata', {}).pop('annotations', None)
        return d
    check(n + ', on: changes the settings, the identities, pcf, smf and upf only',
          sorted(k for k in a if plain(a[k]) != plain(b[k])) == [
              ('ConfigMap', 't-configs'), ('ConfigMap', 't-nf-identities'),
              ('Deployment', 't-pcf'), ('Deployment', 't-smf'), ('Deployment', 't-upf')])
    ca, cb = (x[('ConfigMap', 't-configs')]['data'] for x in (a, b))
    check(n + ', on: changes amf.yaml, pcf.yaml and smf.yaml only',
          sorted(k for k in cb if ca.get(k) != cb[k]) == ['amf.yaml', 'pcf.yaml', 'smf.yaml'])
    for nf, key, value in (('amf', 'ims_voice_over_ps', True), ('pcf', 'ims', True),
                           ('smf', 'ims', [{'dnn': 'ims', 'p_cscf': ['PCSCF_ADDRESS']}])):
        x, y = (yaml.safe_load(c[nf + '.yaml']) for c in (ca, cb))
        check('%s, on: %s.%s, and nothing else in the file' % (n, nf, key), y[nf].pop(key, None) == value and x == y)

    def pod(name):
        return b[('Deployment', name)]['spec']['template']['spec']
    inits = [c['name'] for c in pod('t-smf')['initContainers']]
    check(n + ', on: the SMF gets the address after its settings are copied',
          inits.index('rewrite-advertise-addr') < inits.index('pcscf-address'))
    up = pod('t-upf')
    cs = {c['name']: c for c in up['containers']}
    check(n + ', on: the UPF is the first container, and the four parts follow',
          [c['name'] for c in up['containers']] == ['upf'] + PARTS
          and [c['args'] for c in up['containers'][1:]] == [[p] for p in PARTS])
    check(n + ', on: one pod of the UPF at a time, with the guard before it',
          b[('Deployment', 't-upf')]['spec']['strategy'] == {'type': 'Recreate'}
          and b[('Deployment', 't-upf')]['spec']['replicas'] == 1
          and [c['name'] for c in up['initContainers']] == ['ims-guard'])
    guard = up['initContainers'][0]
    check(n + ', on: the guard drops what is not for a UE, with the two capabilities that it needs',
          rules(guard['command'][2], POD_IP='10.1.0.7') == guarded('10.1.0.7')
          and guard['securityContext']['capabilities'] == {'drop': ['ALL'], 'add': ['NET_ADMIN', 'NET_RAW']})
    ids = [l.split() for l in b[('ConfigMap', 't-nf-identities')]['data']['nf-identities.txt'].splitlines()]
    check(n + ', on: the P-CSCF is in the table that its certificate comes from',
          [i[:3] for i in ids if i[1] == 'AF'] == [['pcscf', 'AF', next(
              e['value'] for e in cs['proxy']['env'] if e['name'] == 'VOICE_AF_INSTANCE_ID')]])
    check(n + ', on: the parts have no privilege', all(
        cs[p]['securityContext'] == {'runAsUser': 1000, 'runAsGroup': 1000, 'runAsNonRoot': True,
                                     'privileged': False, 'allowPrivilegeEscalation': False,
                                     'capabilities': {'drop': ['ALL']}} for p in PARTS))
    check(n + ', on: only the proxy has the key', [p for p in PARTS if cs[p].get('volumeMounts')] == ['proxy'])
    hss = yaml.safe_load(b[('ConfigMap', 't-hss-config')]['data']['hss.yaml'])
    udr = yaml.safe_load(cb['udr.yaml'])
    check(n + ', on: the HSS has the database of the UDR', hss['db_uri'] and hss['db_uri'] == udr.get('db_uri', hss['db_uri'])
          and hss['db_uri'] in open('%s/h-%soff' % (T, mode)).read())
    cx = hss['hss']
    env = {p: {e['name']: e.get('value') for e in cs[p]['env']} for p in PARTS}
    check(n + ', on: the HSS and the CSCFs have the same names', all(
        e['VOICE_REALM'] == cx['diameter']['realm'] == cx['cx']['realm'] == REALM
        and e['VOICE_HSS_HOST'] == cx['diameter']['identity'] == 't-hss.ns.svc.cluster.local'
        and cx['cx']['s_cscf'] == 'sip:%s:6060' % e['VOICE_SCSCF_HOST']
        and e['VOICE_SCSCF_HOST'] == 'pcscf.ns.svc.cluster.local'
        and e['VOICE_UE_NETS'] == '10.45.0.0/16' for e in env.values())
          and cx['diameter']['connections'] == [{'identity': p} for p in PEERS])
    pcf = {e['name']: e.get('value') for c in pod('t-pcf')['containers'] for e in c['env']}
    check(n + ', on: the proxy dials the PCF by %s, and the PCF has a certificate for the callbacks' % scheme,
          env['proxy']['VOICE_PCF_URL'] == scheme + '://t-pcf.ns.svc.cluster.local:7777'
          and {'NEXTGCORE_SBI_TLS_CA', 'NEXTGCORE_SBI_TLS_CLIENT_CERT', 'NEXTGCORE_SBI_TLS_CLIENT_KEY'} <= set(pcf)
          and pcf['NEXTGCORE_SBI_ADVERTISE'] == ('t-pcf.ns.svc.cluster.local' if mode else None))
    labels = b[('Deployment', 't-upf')]['spec']['template']['metadata']['labels']
    svc, pol = b[('Service', 'pcscf')]['spec'], b[('NetworkPolicy', 't-hss')]['spec']
    check(n + ', on: the Service of the P-CSCF is the pod of the UPF, before it is ready',
          svc['selector'].items() <= labels.items() and svc['clusterIP'] == 'None' and svc['publishNotReadyAddresses'])
    check(n + ', on: Cx is for the pod of the CSCFs only',
          pol['policyTypes'] == ['Ingress'] and len(pol['ingress']) == 1
          and pol['ingress'][0]['ports'] == [{'protocol': 'TCP', 'port': 3868}]
          and [f['podSelector']['matchLabels'] == svc['selector'] and len(f) for f in pol['ingress'][0]['from']] == [1]
          and pol['podSelector']['matchLabels'].items()
          <= b[('Deployment', 't-hss')]['spec']['template']['metadata']['labels'].items())
s = objects('h-secret-on')
c = s[('Deployment', 't-hss')]['spec']['template']['spec']['containers'][0]
check('the chart, on: a URI of the database in a Secret is in the HSS by reference only',
      c['args'][-2:] == ['--db-uri', '$(DB_URI)']
      and next(e for e in c['env'] if e['name'] == 'DB_URI')['valueFrom']['secretKeyRef'] == {'name': 'db', 'key': 'uri'}
      and 'db_uri' not in yaml.safe_load(s[('ConfigMap', 't-hss-config')]['data']['hss.yaml']))
check('the chart: the policy can be left out', set(objects('h-on')) - set(objects('h-nopolicy')) == {('NetworkPolicy', 't-hss')})
sys.exit(1 if errors else 0)
PY

# --- wrong values ---
refused() {  # WORDS ARGS...
  local words="$1"; shift
  if chart . "$@" > /dev/null 2> "$T/err"; then fail "the chart renders with $*"; fi
  grep -qF -- "$words" "$T/err" || { cat "$T/err" >&2; fail "the chart refuses $* without the words: $words"; }
}
for v in yes 1 True; do refused "ims.enabled must be true or false" --set-string "ims.enabled=$v"; done
refused "ims.enabled must be true or false" --set ims.enabled=1
refused "ims.enabled must be true or false" --set-string ims.enabled=false
on=(--set ims.enabled=true)
for nf in amf smf upf pcf udr udm ausf; do refused "needs $nf.enabled=true" "${on[@]}" --set "$nf.enabled=false"; done
refused "needs upf.dataPlane.enabled=true" "${on[@]}" --set upf.dataPlane.enabled=false
refused "needs upf.replicas=1" "${on[@]}" --set upf.replicas=2
refused "is not a DNN" "${on[@]}" --set 'ims.dnn=a b'
refused "is not a DNN" "${on[@]}" --set-string ims.dnn=5
refused "is not a domain" "${on[@]}" --set 'ims.realm=a_b'
refused "ims.networkPolicy.enabled must be true or false" "${on[@]}" --set-string ims.networkPolicy.enabled=no
refused "needs an IPv4 pool" "${on[@]}" --set-json 'global.session=[{"subnet":"2001:db8:cafe::/48","gateway":"2001:db8:cafe::1"}]'
echo "ok   the chart refuses wrong values"
