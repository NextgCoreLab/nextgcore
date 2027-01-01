#!/usr/bin/env bash
# Self-tests of verify-security, no cluster (CI runs every overlay's):
#   1. the render: every NF has the production profile, its own files, an address that its
#      certificate names, and the ID of the NRF of the base;
#   2. caller.sh prints no token, and its other certificate and its changed token are what they
#      are meant to be;
#   3. scenario.sh against cluster.py: every case passes, and each deviation fails its case with
#      what was seen. After each run, also one that is stopped, all is as before.
# Needs kubectl (kustomize only), openssl, and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"
export IDS="${here}/../../../../docker/rust/certs/nf-identities.txt"

render
python3 - "${T}/render.yaml" "${IDS}" "${T}" <<'PY' && ok "the render" || nok "the render"
import re, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
ids = {l.split()[0]: l.split()[2] for l in open(sys.argv[2]) if l.strip() and l[0] != '#'}
deployments = {d['metadata']['name']: d for d in docs if d['kind'] == 'Deployment'}
services = {d['metadata']['name'] for d in docs if d['kind'] == 'Service'}
maps = {d['metadata']['name']: d['data'] for d in docs if d['kind'] == 'ConfigMap'}
def env_of(name):
    env = {}
    for e in deployments[name]['spec']['template']['spec']['containers'][0]['env']:
        assert e['name'] not in env, f'{name}: {e["name"]} twice'
        # As Kubernetes does it: only what stands before.
        env[e['name']] = re.sub(r'\$\((\w+)\)', lambda m: str(env.get(m[1], m[0])), e['value']) if 'value' in e else None
    return env
def signs(name): # its assertions, with files of its own
    have = {e['name']: e.get('value') for e in deployments[name]['spec']['template']['spec']['containers'][0].get('env', [])}
    return [have.get(f'NEXTGCORE_SBI_CCA_{k}_FILE') for k in ('SIGNING_KEY', 'CERT')] == [f'/etc/nextgcore/cca/{name}-cca.{f}' for f in ('key', 'crt')]
signers = [n for n in deployments if signs(n)]
# What the model gives scenario.sh is what the cluster has.
for n in ('nrf', 'amf', 'ausf', 'gnb', 'ue'):
    with open(f'{sys.argv[3]}/{n}.yaml', 'w') as f:
        f.write(maps['nextgsim-configs' if n in ('gnb', 'ue') else 'nextgcore-configs'][f'{n}.yaml'])
with open(f'{sys.argv[3]}/signers', 'w') as f:
    f.write(' '.join(signers))
nfs = {n for n in deployments if n != 'upf' and any(e.get('name') == 'NEXTGCORE_SBI_PROFILE'
       for e in deployments[n]['spec']['template']['spec']['containers'][0].get('env', []))}
assert nfs == {'amf', 'ausf', 'bsf', 'mbsmf', 'nrf', 'nrf-2', 'nssf', 'pcf', 'scp', 'smf', 'udm', 'udr'}, nfs
for n in nfs:
    env, certs = env_of(n), '/etc/nextgcore/certs/'
    assert env['NEXTGCORE_SBI_PROFILE'] == 'production', n
    got = [env['NEXTGCORE_SBI_TLS_' + k] for k in ('CA', 'CERT', 'KEY', 'CLIENT_CERT', 'CLIENT_KEY')]
    assert got == [certs + f for f in ('ca.crt', n + '.crt', n + '.key', n + '.crt', n + '.key')], (n, got)
    assert n in services, n
    assert env.get('SMF_UDM') == ('1' if n == 'smf' else None), n # or it registers no session at the UDM
    if n not in ('nrf', 'nrf-2'):
        assert env['NEXTGCORE_SBI_ADVERTISE'] == n and env['NEXTGCORE_SBI_TOKEN_ISSUERS'] == ids['nrf'], n
    for k, v in env.items(): # a name of another NF is one that its certificate has
        if re.fullmatch('(AMF|AUSF|SMF|UDM|UDR)_SBI_ADDR', k) and v is not None:
            assert v == k.split('_')[0].lower(), (n, k, v)
assert env_of('nrf')['NEXTGCORE_NRF_INSTANCE_ID'] == ids['nrf']
assert env_of('mbsmf')['NEXTGCORE_MB_SMF_INSTANCE_ID'] == ids['mbsmf'] and deployments['mbsmf']['spec']['replicas'] == 0
# Each NF that the scenario puts behind the SCP has its own key and certificate for assertions, and
# both NRFs have the CA to check them.
assert set(signers) == {'amf', 'ausf', 'pcf', 'smf', 'udm'}, signers
for n in signers:
    spec = deployments[n]['spec']['template']['spec']
    assert [v['secret'] for v in spec['volumes'] if v['name'] == 'cca'] == [{'secretName': f'nf-tls-{n}-cca', 'defaultMode': 0o440}], n
    assert {'name': 'cca', 'mountPath': '/etc/nextgcore/cca', 'readOnly': True} in spec['containers'][0]['volumeMounts'], n
for name, file in (('nextgcore-configs', 'nrf.yaml'), ('nrf-2', 'nrf-2.yaml')):
    assert yaml.safe_load(maps[name][file])['nrf']['sbi']['oauth2'] == {'cca_trust_anchors': '/etc/nextgcore/certs/ca.crt'}, name
scp = deployments['scp']['spec']
args = scp['template']['spec']['containers'][0]['args']
assert scp['replicas'] == 0 and args[args.index('--nf-instance-id') + 1] == ids['scp'] and '--tls' in args
assert [args[i + 1] for i, a in enumerate(args) if a == '--plmn-id'] == ['999:70', '001:01']
# The second NRF has its own certificate and ID, and takes the AMF Set that the first one takes.
env = env_of('nrf-2')
assert env['NEXTGCORE_NRF_INSTANCE_ID'] == ids['nrf-2']
volumes = {v['name']: v for v in deployments['nrf-2']['spec']['template']['spec']['volumes']}
assert volumes['nf-tls']['secret']['secretName'] == 'nf-tls-nrf-2'
assert volumes['config']['configMap']['name'] == 'nrf-2'
own = yaml.safe_load(maps['nrf-2']['nrf-2.yaml'])
sets = [e for e in yaml.safe_load(maps['nextgcore-configs']['nrf.yaml'])['nrf']['nf_set_allowlist'] if ids['amf'] in e['nf_instance_ids']]
assert own['nrf']['nf_set_allowlist'] == sets and own['nrf']['sbi']['server'][0]['advertise'] == 'nrf-2'
front = deployments['nrf-front']['spec']['template']['spec']
assert front['containers'][0]['command'][-1] == 'https://nrf-2:7777' and front['volumes'][0]['secret']['secretName'] == 'nf-tls-nrf'
for n in ('nrf-2', 'nrf-front'):
    assert deployments[n]['spec']['replicas'] == 0 and n in services, n
pod = deployments['callers']['spec']['template']['spec']
(c,) = pod['containers']
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert not any('hostPath' in v for v in pod['volumes'])
mounts = {m['name']: m['mountPath'] for m in c['volumeMounts']}
secrets = {v['name']: v['secret']['secretName'] for v in pod['volumes'] if 'secret' in v}
assert secrets == {n: 'nf-tls-' + n for n in ('smf-2', 'amf-2', 'pcf', 'nef', 'sbi-rt-nef', 'nswof')}
assert all(mounts[n] == '/etc/nextgcore/certs/' + n and n in ids for n in secrets) and mounts['script'] == '/verify'
env = {e['name']: e['value'] for e in c['env']}
assert env['CALLER_IDS'].split() == [ids[n] for n in secrets] and env['NEXTGCORE_NRF_TLS_SERVER_NAME'] == 'nrf'
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

# --- caller.sh ---------------------------------------------------------------------------------
mkdir -p "${T}/caller"
sed "s|/tmp/callers|${T}/caller/own|; s|/etc/nextgcore/certs|${T}/caller/certs|" "${here}/caller.sh" >"${T}/caller/caller.sh"
cat >"${T}/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${CURLS}"
case "$*" in
  *targetNfType=PCF*) printf '{"error":"unauthorized_client"}\n400' ;;
  *oauth2/token*) printf '{"access_token":"%s","token_type":"Bearer"}\n200' "${TOKEN}" ;;
  *) printf 'body\n\n200\n' ;;
esac
STUB
chmod +x "${T}/bin/curl"
export CURLS="${T}/caller/curls"
caller() { PATH="${T}/bin:${PATH}" sh "${T}/caller/caller.sh" "$@"; }
own="${T}/caller/own"
said="$(TOKEN=eyJh.eyJi.AbC_-9 caller token smf-2 id SMF UDM nudm-uecm; TOKEN=eyJh.eyJi.xbC_-9 caller token amf-2 id AMF UDM nudm-uecm
  caller token nef id NEF PCF x; caller changed smf-2 UDM && cat "${own}/changed"; caller changed amf-2 UDM && cat "${own}/changed"
  caller ask smf-2 smf-2-UDM udm PUT a/b '{}' | xargs; caller ask - - udm GET a/b >/dev/null; caller ask foreign changed udm GET a/b >/dev/null
  caller ask smf-2 smf-2-UDM scp/udm GET a/b >/dev/null; caller ask smf-2 0-1:SMF:UDM:nudm-uecm scp GET a/b >/dev/null)"
want="token
token
400 unauthorized_client
Authorization: Bearer eyJh.eyJi.BbC_-9
Authorization: Bearer eyJh.eyJi.AbC_-9
body 200"
[[ "${said}" == "${want}" ]] && ! grep -q eyJ "${CURLS}" && ok "caller.sh: the tokens" || { nok "caller.sh: the tokens"; echo "${said}"; }
asks="$(tail -5 "${CURLS}" | sed "s|${T}/caller/||g")"
[[ "$(sed -n 1p <<<"${asks}")" == *"--cert certs/smf-2/smf-2.crt --key certs/smf-2/smf-2.key"*"-H @own/smf-2-UDM -H X-No-Discovery: -H 3gpp-Sbi-Target-apiRoot: -d {} https://udm:7777/a/b" \
  && "$(sed -n 2p <<<"${asks}")" != *--cert\ * && "$(sed -n 2p <<<"${asks}")" != *"-H @"* \
  && "$(sed -n 3p <<<"${asks}")" == *"--cert own/foreign.crt"*"-H @own/changed"* \
  && "$(sed -n 4p <<<"${asks}")" == *"-H @own/smf-2-UDM -H X-No-Discovery: -H 3gpp-Sbi-Target-apiRoot: https://udm:7777 https://scp:7777/a/b" \
  && "$(sed -n 5p <<<"${asks}")" == *"-H X-No-Token: -H @own/discovery -H 3gpp-Sbi-Target-apiRoot: https://scp:7777/a/b" \
  && "$(xargs <"${own}/discovery")" == "3gpp-Sbi-Discovery-requester-nf-instance-id: 0-1 3gpp-Sbi-Discovery-requester-nf-type: SMF \
3gpp-Sbi-Discovery-target-nf-type: UDM 3gpp-Sbi-Discovery-service-names: nudm-uecm" ]] \
  && ok "caller.sh: the requests" || { nok "caller.sh: the requests"; echo "${asks}"; }
[[ -z "$(caller foreign smf-2 0-1 2>&1)" ]] \
  && [[ "$(openssl verify -CAfile "${own}/foreign-ca.crt" "${own}/foreign.crt" 2>&1)" == *": OK" ]] \
  && openssl x509 -in "${own}/foreign.crt" -noout -text | grep -q 'URI:urn:uuid:0-1, DNS:smf-2' \
  && [[ -z "$(find "${own}" -type f -perm +077 2>/dev/null || find "${own}" -type f -perm /077)" ]] \
  && ok "caller.sh: the certificate of another CA" || nok "caller.sh: the certificate of another CA"
# The UE of the NSWO case, with a request and an answer that another implementation made from test
# set 1 of TS 35.208.
nswo_answers() { perl "${here}/nswo.pl" "$1" 999700000000001 <<<"$(printf '%s\n' "465b5ce8b199b49faa5f0a2ee238a6bc cd63cb71954a9f4e48a5994e37a02baf" "AQcAVDIBAAABBQAAI1U8vpY3qJ0hiuZNrke/NQIFAABV8yi0NXe5uUqf+sNU36+zGAEAARcDAAc1RzpOU1dPAAsFAAAgSy5O4d7XEEx5atTCrogC")" 2>/dev/null; }
[[ "$(nswo_answers 5G:NSWO | shasum -a 256)" == "d2f0e6b13cd95617ede56d3b9ba78e7bc5ed02c0f9f1bf97cc549d686ea5e4d4"* ]] && ok "nswo.pl: the answer and the MSK" || nok "nswo.pl: the answer and the MSK"
nswo_answers 5G:NSWA && nok "nswo.pl: a network without the key" || ok "nswo.pl: a network without the key"
rm "${T}/bin/curl"

# --- scenario.sh ---------------------------------------------------------------------------------
printf '#!/usr/bin/env bash\nexec python3 -S "%s/cluster.py" "$@"\n' "${here}" >"${T}/bin/kubectl"
chmod +x "${T}/bin/kubectl"
passes credentials registrations mbs-owner issuer scp nswo plmns amf-sender nrf-redirect
given_back() { python3 - "$1/stub/state.json" "${T}" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
files = {n: open(f'{sys.argv[2]}/{n}.yaml').read() for n in ('nrf', 'amf', 'ausf', 'gnb', 'ue')}
sys.exit(s['issuer'] != '6b1d7e3c-0000-4000-8000-0000000000f0' or s['pods']['mbsmf'] != 0 or s['pods']['scp'] != 0 or s['pods']['nrf-2'] or s['pods']['nrf-front'] or s['others'] or s['record']
         or any(v for e in s['relay'].values() for v in e.values()) or s['files'] != files or s['runs'] != files or not s['pods'].get('udm', 1) or s['profiles'] != [] or bool(s['old-key']))
PY
}
python3 -c 'import json, sys; sys.exit(json.load(open(sys.argv[1]))["hasty"])' "${T}/good/stub/state.json" \
  && ok "no UE starts again before it has its session" || nok "no UE starts again before it has its session"
given_back "${T}/good" && ok "all is as before" || nok "all is as before"
[[ -z "$(grep -rl eyJ "${T}/good/scenario")" ]] && ok "no token in the captures" || nok "no token in the captures"
# The files that it wrote are the ones of the base with these changes, and no other.
python3 - "${T}" "${T}/good/scenario" <<'PY' && ok "the files of the cases" || nok "the files of the cases"
import copy, sys, yaml
base, new = ({n: yaml.safe_load(open(f'{d}/{p}{n}.yaml')) for n in names} for d, p, names in (
    (sys.argv[1], '', ('nrf', 'amf', 'ausf', 'gnb', 'ue')), (sys.argv[2], 'two-', ('nrf', 'amf', 'ausf', 'gnb', 'ue'))))
with_scp = yaml.safe_load(open(sys.argv[2] + '/nrf-scp.yaml'))
want = copy.deepcopy(base)
second = lambda e: {**e, 'plmn_id': {'mcc': '001', 'mnc': '01'}}
want['nrf']['nrf']['serving'] += [second(e) for e in want['nrf']['nrf']['serving']]
for key in ('tai', 'plmn_support'):
    want['amf']['amf'][key] += [second(e) for e in want['amf']['amf'][key]]
want['ausf']['ausf']['serving_networks'] = ['999-70', '001-01']
want['gnb']['plmn'] = want['ue']['hplmn'] = {'mcc': 1, 'mnc': 1, 'long_mnc': False}
want['ue']['supi']['value'] = '001010000000001'
assert new == want
front = yaml.safe_load(open(sys.argv[2] + '/amf-front.yaml'))
nrf, = front['amf']['sbi']['client']['nrf']
assert nrf['uri'] == 'https://nrf-front:7777'
nrf['uri'] = base['amf']['amf']['sbi']['client']['nrf'][0]['uri']
assert front == base['amf']
sbi = want['nrf']['nrf']['sbi']
sbi['oauth2'] = {**sbi['oauth2'], 'trust_forwarded_client_cert': True, 'trusted_xfcc_terminators': ['urn:uuid:6b1d7e3c-0000-4000-8000-000000005c90']}
sbi['server'][0]['tls']['client_auth'] = 'required'
assert with_scp == want['nrf'], with_scp
PY
# The same for a run that is stopped while the UDM has the other ID.
mkdir -p "${T}/stopped/stub"
echo 1000 >"${T}/stopped/stub/clock"
PATH="${T}/bin:${PATH}" STUB="${T}/stopped/stub" FILES="${T}" FAULT=waits NAMESPACE=nextg-demo VERIFY_CASE=issuer VERIFY_POLL=0 \
  OUT="${T}/stopped" "${here}/scenario.sh" >"${T}/stopped/log" 2>&1 & stopped=$!
until [[ -e "${T}/stopped/stub/waits" ]] || ! kill -0 "${stopped}" 2>/dev/null; do sleep 0.1; done
given_back "${T}/stopped" && changed=no || changed=yes
kill -TERM "${stopped}"
: >"${T}/stopped/stub/go"
wait "${stopped}"
[[ "${changed}" == yes ]] && given_back "${T}/stopped" && ok "a run that is stopped" || { nok "a run that is stopped"; cat "${T}/stopped/log"; }

# <deviation> <case> <text>: with it that case fails, with this text.
cat >"${T}/faults" <<'FAULTS'
no-client-check credentials right=200 no-certificate=200
any-ca credentials other-CA=200
clear-too credentials no-TLS=200
no-token-check credentials no-token=200
no-signature-check credentials changed=200
any-holder credentials of-another=200
any-audience credentials for-the-AUSF=200/unreadable
any-service credentials other-service=200
any-type credentials PCF=token
any-name credentials other-name=token
nobody-gets-one credentials no-certificate=token
logs-a-token credentials tokens in the logs=1
no-openssl credentials no other certificate or token was made
no-registration registrations AMF=404 no
other-amf registrations AMF=200 no
other-smf registrations SMF=200 no
amf-by-amf registrations by-an-AMF=200
amf-by-smf registrations AMF by-an-AMF=403 end=403 by-an-SMF=200
smf-by-smf registrations SMF by-an-SMF=200
amf-ends registrations by-an-AMF=403 end=204
smf-ends registrations SMF by-an-SMF=403 end=204
query-counts registrations as-the-SMF=204
amf-changes registrations same=no/yes
smf-changes registrations same=yes/no
smf-stays registrations released: SMF=200
amf-goes registrations released: SMF=404 AMF=404
amf-stays registrations left: AMF=200
never-registers mbs-owner the MB-SMF is not registered
lists-all mbs-owner nef: list=200/no
lists-none mbs-owner nef: list=200/no
reads-all mbs-owner other=200
ends-all mbs-owner end-other=204
any-issuer issuer nrf-2: 200
other-claim issuer ACCESS_TOKEN_CLAIM_MISMATCH/aud
no-reject issuer refused=no
past-the-scp scp without the SCP: session=yes
not-by-the-scp scp the SCP found the UDM for: AMF=no SMF=no
scp-asks-nobody scp no-certificate=200
scp-takes-any-name scp other-name=200
nswo-for-all nswo not allowed: EAP_AKA_PRIME
other-msk nswo msk=other
kseaf-too nswo kSeaf=yes
amf-for-a-wlan nswo by-an-AMF: EAP_AKA_PRIME
nswof-for-the-5gs nswo for-the-5GS: EAP_AKA_PRIME
kausf-replaced nswo steered=no check-failed=yes
no-steering nswo steered=no check-failed=no
no-such-record nswo the record is not changed
not-seeded plmns no settings for two PLMNs
first-plmn-only plmns direct: 001-01=no 999-70=yes
first-plmn-by-the-scp plmns scp: 001-01=no 999-70=yes
old-registration plmns direct: 001-01=no 999-70=no
token-of-the-first plmns for 001-01: token 999-70=201 001-01=403
any-network plmns for 999-70: token 999-70=201 001-01=201
any-plmn plmns for 001-02: token
from-any-type amf-sender an-SMF=400
from-nobody amf-sender an-AMF=403
from-the-unlisted amf-sender without-its-profile=400
takes-the-ue amf-sender the UE: same=no
follows-any nrf-redirect not listed: refused=no registered=yes at-nrf-2=yes
says-nothing nrf-redirect not listed: refused=no registered=no
list-ignored nrf-redirect listed: registered=no
registers-elsewhere nrf-redirect listed: registered=yes at-nrf-2=no
no-heartbeat nrf-redirect missed=yes
asks-the-first nrf-redirect by-the-first=yes
FAULTS
ahead < <(while read -r fault name _; do echo "fault-${fault}|${name}|${fault}"; done <"${T}/faults")
while read -r fault name text; do
  d="fault-${fault}"
  grep "^FAIL ${name}: " "${T}/${d}/log" | grep -qF -- "${text}" && given_back "${T}/${d}" \
    && ok "${fault}: ${name} fails" || { nok "${fault}: ${name}"; cat "${T}/${d}/log"; }
done <"${T}/faults"
after_fault() { given_back "$1"; }
fails no-profile 'credentials registrations mbs-owner issuer scp nswo plmns amf-sender' 'the NRF answers 403 to the profile of'
# These two end in the middle, with the core down. It is back for the cases after them.
fails no-key 'scp plmns' 'amf does not start with'
stops restarted "containers restarted"
finish
