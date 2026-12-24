#!/usr/bin/env bash
# Self-tests of demo d446c-agent-oauth, no cluster (CI runs every overlay's):
#   1. chain.py --self-test: each arm's logs pass as that arm only, and fail once a
#      line is taken out or changed;
#   2. scenario.sh against a stub kubectl that serves those logs: every arm passes,
#      and the run fails on a private key where a public one belongs, a key published
#      for agent C, a trust store that never syncs, a second NWDAF, a service open to
#      a request with no token, a restarted pod, an outcome that never comes, the
#      wrong image and an arm that does not exist;
#   3. the revert patches apply, one for each arm that names one;
#   4. the render: what the scenario relies on, and no private key, no exposure and
#      nothing that needs a privilege in what this overlay adds.
# Needs kubectl (kustomize only) and python3 with PyYAML. With a nextgsim checkout
# beside nextgcore (or NEXTGSIM_DIR), also: gnb.yaml is nextgsim's plus the agents.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../../../.." && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
export REAL_KUBECTL
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

python3 -B "${here}/chain.py" --self-test && ok "chain.py self-test" || nok "chain.py self-test"
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"

# --- 2. scenario.sh ------------------------------------------------------------------
for a in granted deny-default no-producer off no-instance-map af-in-type-map no-verification; do
  mkdir -p "${T}/fix/${a}"
  python3 -B - "${here}" "${a}" "${T}/fix/${a}" <<'PY' || nok "the fixture ${a}"
import sys
sys.path.insert(0, sys.argv[1])
import chain
chain.write(sys.argv[3], chain.sample(sys.argv[2]))
PY
done
mkdir "${T}/bin"
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
# Serves STUB_FIX. State in STUB_DIR: up/<nf> per started NF, trust/ (the NRF pod's
# view of the trust store). STUB_IMAGE is the nwdaf image. STUB_BREAK: private |
# forger | nokey | nosync | second | open | restarted | pending.
shift 2 # -n NAMESPACE
echo "$*" >>"${STUB_DIR}/calls"
up() { [[ -e "${STUB_DIR}/up/$1" ]]; }
jwk() { # ID
  local d=""
  [[ "${STUB_BREAK:-}" == private && "$1" == *0b ]] && d='"d": "AAAA", '
  printf '{%s"crv": "P-256", "kid": "%s", "kty": "EC", "x": "AAAA", "y": "%s"}\n' "${d}" "$1" "${1: -4}"
}
case "$1" in
  scale)
    r="${*: -1}"; shift
    for d in "${@:1:$#-1}"; do
      if [[ "${r}" == --replicas=0 ]]; then rm -f "${STUB_DIR}/up/${d#*/}"; else touch "${STUB_DIR}/up/${d#*/}"; fi
    done ;;
  rollout) up "${3#*/}" ;;
  logs)
    f="${2#*/}"
    [[ "${f}" == nrf ]] || up "${f}" || exit 1
    if [[ "${STUB_BREAK:-}" == pending ]]; then sed 's/TokenRefused/Pending/' "${STUB_FIX}/${f}.log"; else cat "${STUB_FIX}/${f}.log"; fi ;;
  create) shift; exec "${REAL_KUBECTL}" create "$@" ;;
  replace)
    cat >"${STUB_DIR}/trust.yaml"
    [[ "${STUB_BREAK:-}" == nosync ]] && exit 0
    python3 - "${STUB_DIR}" <<'PY'
import sys, yaml
cm = yaml.safe_load(open(sys.argv[1] + '/trust.yaml'))
assert cm['metadata']['name'] == 'd446c-cca-trusted'
for k, v in cm['data'].items():
    open(f'{sys.argv[1]}/trust/{k}', 'w').write(v)
PY
    ;;
  get)
    case "$2 $3" in
      "deployment nwdaf") printf '%s' "${STUB_IMAGE}" ;;
      "pods -l")
        for f in "${STUB_DIR}"/up/*; do
          [[ -e "${f}" ]] || continue
          c=0; [[ "${STUB_BREAK:-}" == restarted && "${f##*/}" == gnb ]] && c=1
          if [[ "$*" == *"-o name" ]]; then echo "pod/${f##*/}"; else echo "${f##*/} ${c}"; fi
        done ;;
      *) echo "stub: $*" >&2; exit 1 ;;
    esac ;;
  exec)
    nf="${2#*/}"; shift 5; path="${*: -1}"; id="${path##*/}"; id="${id%.jwk}"
    [[ "${nf}" == nrf ]] || up "${nf}" || exit 1
    case "$1 ${path}" in
      "test /run/agents/public") [[ "${STUB_FIX##*/}" != off || "${STUB_BREAK:-}" == forger ]] ;;
      "test /run/agents/public/"*0b.jwk) [[ "${STUB_BREAK:-}" != nokey ]] ;;
      "test /run/cca/public/"* | "test /run/agents/public/"*) ;;
      "ls /run/agents/public")
        printf '%s.jwk\n' d446c000-0485-4000-8000-00000000000a d446c000-0485-4000-8000-00000000000b
        [[ "${STUB_BREAK:-}" != forger ]] || echo d446c000-0485-4000-8000-00000000000c.jwk ;;
      "cat /run/cca/public/"* | "cat /run/agents/public/"*) jwk "${id}" ;;
      "cat /etc/nextgcore/cca-trusted/"*) cat "${STUB_DIR}/trust/${path##*/}" ;;
      "curl "*/nnrf-disc/*)
        if ! up nwdaf; then echo '{"nfInstances": []}'
        elif [[ "${STUB_BREAK:-}" == second ]]; then echo '{"nfInstances": [{"nfInstanceId": "6b1d7e3c-0000-4000-8000-00000000fdaf"}, {"nfInstanceId": "x"}]}'
        else echo '{"nfInstances": [{"nfInstanceId": "6b1d7e3c-0000-4000-8000-00000000fdaf"}]}'; fi ;;
      "curl "*/nnrf-nfm/*) cat "${STUB_FIX}/profile.json" ;;
      "curl "*/metrics) cat "${STUB_FIX}/nwdaf-metrics.prom" ;;
      "curl "*/analytics*) [[ "${STUB_BREAK:-}" == open ]] && printf 200 || printf 401 ;;
      *) echo "stub: exec $*" >&2; exit 1 ;;
    esac ;;
  *) echo "stub: $*" >&2; exit 1 ;;
esac
STUB
# Time passes only in `sleep`, so a timeout is quick to reach.
cat >"${T}/bin/sleep" <<'STUB'
#!/usr/bin/env bash
echo $(($(cat "${STUB_DIR}/now") + $1)) >"${STUB_DIR}/now"
STUB
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
cat "${STUB_DIR}/now"
STUB
chmod +x "${T}/bin/"*

PLAIN=reg:5000/ns/nwdaf:demo-x
run() { # MODE VARIANT FIXTURE IMAGE [BREAK] -> rc, output in ${T}/out
  rm -rf "${T}/d" "${T}/o"; mkdir -p "${T}/d/up" "${T}/d/trust" "${T}/o"; echo 1000 >"${T}/d/now"
  touch "${T}/d/up/nwdaf" "${T}/d/up/gnb" # they came up with the deploy
  STUB_DIR="${T}/d" STUB_FIX="${T}/fix/$3" STUB_IMAGE="$4" STUB_BREAK="${5:-}" \
    PATH="${T}/bin:${PATH}" NAMESPACE=nextg-demo DEMO_KEY=d446c-agent-oauth DEMO_MODE="$1" DEMO_VARIANT="$2" \
    OUT="${T}/o" "${here}/scenario.sh" >"${T}/out" 2>&1
}
passes() { # WHAT, then run's arguments
  local what="$1"; shift
  run "$@" && ok "scenario ${what}" || nok "scenario ${what}: $(tail -3 "${T}/out")"
}
for a in granted deny-default off; do passes "${a}" "${a}" "" "${a}" "${PLAIN}"; done
passes no-producer granted no-producer no-producer "${PLAIN}"
passes no-instance-map granted no-instance-map no-instance-map "${PLAIN}-revert-485-instance-map"
passes af-in-type-map granted af-in-type-map af-in-type-map "${PLAIN}-revert-485-type-map"
passes no-verification granted no-verification no-verification "${PLAIN}-revert-485-verify-off"

run granted "" granted "${PLAIN}"
# The gNB starts only after the NRF pod sees the NWDAF's key.
first="$(grep -n 'exec deploy/nrf .* cat' "${T}/d/calls" | head -1 | cut -d: -f1)"
gnb="$(grep -n 'scale deployment/gnb --replicas=1' "${T}/d/calls" | cut -d: -f1)"
[[ -n "${first}" && -n "${gnb}" && "${first}" -lt "${gnb}" ]] \
  && ok "the agents start after the NWDAF is trusted" || nok "the gNB started at call ${gnb}, the sync check at ${first}"
got="$(cd "${T}/d/trust" && echo *)"
want="6b1d7e3c-0000-4000-8000-00000000fdaf.jwk d446c000-0485-4000-8000-00000000000a.jwk d446c000-0485-4000-8000-00000000000b.jwk"
[[ "${got}" == "${want}" ]] && ok "the NRF trusts the NWDAF, A and B, not C" || nok "trusted: ${got}"

refused() { # WHAT PATTERN, then run's arguments
  local what="$1" pattern="$2"; shift 2
  run "$@" && { nok "passes with ${what}"; return; }
  grep -q "FAIL: .*${pattern}" "${T}/out" && ok "fails with ${what}" || nok "${what}: $(tail -2 "${T}/out")"
}
refused "a private key in a published JWK" "not its public EC JWK" granted "" granted "${PLAIN}" private
grep -q '"d"' "${T}/d/trust.yaml" && nok "a private key reached the ConfigMap" || ok "and does not publish it"
grep -rqs '"d"' "${T}/o" && nok "the private key stays in the artefacts" || ok "and keeps no copy of it"
refused "a key published for agent C" "A and B only" granted "" granted "${PLAIN}" forger
refused "a key published with the demo off" "the demo is off" off "" off "${PLAIN}" forger
refused "a key agent B never publishes" "did not publish the JWK of each" granted "" granted "${PLAIN}" nokey
refused "a trust store that never syncs" "does not see the JWKs" granted "" granted "${PLAIN}" nosync
refused "a second NWDAF" "exactly the demo NWDAF" granted "" granted "${PLAIN}" second
refused "a service open to a request with no token" "expected 401" granted "" granted "${PLAIN}" open
refused "a restarted pod" "never restarted" granted "" granted "${PLAIN}" restarted
refused "an agent with no outcome" "do not hold" granted "" granted "${PLAIN}" pending
refused "deny-default's logs in granted" "do not hold" granted "" deny-default "${PLAIN}"
refused "granted's logs in deny-default" "do not hold" deny-default "" granted "${PLAIN}"
refused "granted's logs in a revert arm" "do not hold" granted no-instance-map granted "${PLAIN}-revert-485-instance-map"
refused "a revert arm on the plain image" "needs an nwdaf image" granted no-instance-map no-instance-map "${PLAIN}"
refused "a revert arm on another patch's image" "needs an nwdaf image" granted no-instance-map no-instance-map "${PLAIN}-revert-485-type-map"
refused "granted on a revert image" "must not run" granted "" granted "${PLAIN}-revert-485-type-map"
refused "an unknown variant" "no arm for" granted nonsense granted "${PLAIN}"
refused "a variant of deny-default" "no arm for" deny-default no-producer deny-default "${PLAIN}"

# --- 3. the revert patches -------------------------------------------------------------
patches=0
for p in "${here}"/reverts/*.patch; do
  name="$(basename "${p}" .patch)"
  git -C "${root}" apply --check "${p}" 2>"${T}/apply" && ok "${name} applies" || nok "${name}: $(cat "${T}/apply")"
  grep -q "REVERT=${name} " "${here}/scenario.sh" && ok "${name} has an arm" || nok "${name} has no arm"
  patches=$((patches + 1))
done
[[ "${patches}" == "$(grep -c 'REVERT=485-' "${here}/scenario.sh")" ]] && ok "every revert arm has a patch" || nok "${patches} patches"

# --- 4. the render ----------------------------------------------------------------------
SIM="${NEXTGSIM_DIR:-${root}/../nextgsim}"
python3 -B - "${T}/render.yaml" "${here}" "${SIM}/k8s/configmap.yaml" "${root}/docker/rust/certs/nf-identities.txt" <<'PY' && ok "the render" || nok "the render"
import os, re, sys, yaml
render, here, sim, identities = sys.argv[1:]
sys.path.insert(0, here)
import chain
docs = [d for d in yaml.safe_load_all(open(render)) if d]
get = lambda kind, name: next(d for d in docs if (d['kind'], d['metadata']['name']) == (kind, name))
bad = []
def want(what, got, expected):
    if got != expected:
        bad.append(f'{what}: {got!r}, expected {expected!r}')
scenario = open(f'{here}/scenario.sh').read()
for name, i in (('NWDAF_ID', chain.NWDAF), ('A_ID', chain.A), ('B_ID', chain.B)):
    want(f'scenario.sh {name}', f'\n{name}={i}\n' in scenario, True)
rows = {f[0]: f[1:3] for f in (l.split() for l in open(identities) if not l.startswith('#')) if f}
want('row agent-a', rows.get('agent-a'), ['AF', chain.A])
want('row agent-b', rows.get('agent-b'), ['AF', chain.B])
want('agent C has no row', [r for r, (_, i) in rows.items() if i == chain.C], [])

nwdaf = yaml.safe_load(get('ConfigMap', 'nwdaf-config')['data']['nwdaf.yaml'])['nwdaf']
want('granted', nwdaf['demo_d446c'], {'granted_instances': [chain.A]})
gnb = yaml.safe_load(get('ConfigMap', 'nextgsim-configs')['data']['gnb.yaml'])
if os.path.exists(sim):
    base = yaml.safe_load(next(d for d in yaml.safe_load_all(open(sim)) if d and d['kind'] == 'ConfigMap')['data']['gnb.yaml'])
    want("gnb.yaml without the agents is nextgsim's", {k: v for k, v in gnb.items() if k not in ('agent_enabled', 'agent_oauth')}, base)
want('agent_enabled', gnb['agent_enabled'], True)
oauth = gnb['agent_oauth']
want('agents', [(a['id'], a['nf_instance_id'], a['behaviour']) for a in oauth['agents']],
     [('agent-a', chain.A, 'client-credentials'), ('agent-b', chain.B, 'client-credentials'), ('agent-c', chain.C, 'forged-bearer')])
want('agent C has no key or certificate', sorted(oauth['agents'][2]), ['behaviour', 'id', 'nf_instance_id'])

deps = {n: get('Deployment', n)['spec'] for n in ('nwdaf', 'gnb', 'nrf')}
gnb_env = {e['name']: e.get('value') for e in deps['gnb']['template']['spec']['containers'][0]['env']}
want('the NRF name, agents and gNB', (oauth['nrf_server_name'], gnb_env['NEXTGCORE_NRF_TLS_SERVER_NAME']), ('nrf', 'nrf'))
mounts = {}
for n in ('nwdaf', 'gnb'):
    pod = deps[n]['template']['spec']
    # What scenario.sh selects, and names its containers.
    want(f'{n} label', deps[n]['template']['metadata']['labels']['app.kubernetes.io/name'], n)
    want(f'{n} container', pod['containers'][0]['name'], n)
    mounts[n] = {m['mountPath']: next(v for v in pod['volumes'] if v['name'] == m['name']) for m in pod['containers'][0]['volumeMounts']}
    want(f'{n} hostPath', [v['name'] for v in pod['volumes'] if 'hostPath' in v], [])
    for key in ('hostNetwork', 'hostPID', 'hostIPC'):
        want(f'{n} {key}', pod.get(key), None)
want('NWDAF Deployments', (deps['nwdaf']['replicas'], [d['metadata']['name'] for d in docs if d['kind'] == 'Deployment' and 'nwdaf' in d['metadata']['name']]), (1, ['nwdaf']))
volume = lambda n, path: next(v for m, v in mounts[n].items() if path.startswith(m + '/'))
want('the agents\' CA volume', volume('gnb', oauth['nrf_ca_cert']).get('secret', {}).get('secretName'), 'nf-tls-agent-a')
for a in oauth['agents'][:2]:
    want(f"{a['id']} CCA key volume", volume('gnb', a['cca_key_file']).get('emptyDir', {}).get('medium'), 'Memory')
    for k in ('client_cert', 'client_key'):
        want(f"{a['id']} {k}", volume('gnb', a[k]).get('secret', {}).get('secretName'), f"nf-tls-{a['id']}")
want('the public JWKs are in the pod only', volume('gnb', oauth['cca_public_jwk_dir'] + '/').get('emptyDir', {}).get('medium'), 'Memory')
want('scenario.sh reads them there', scenario.count(oauth['cca_public_jwk_dir'] + ' "$'), 1)
# A slow sync must fail as that, not as an agent that gave up: the agents ask for
# longer than the scenario waits, with a minute to spare for the gNB to become ready,
# and the scenario waits for their outcome for longer still.
seconds = lambda pattern: int(re.search(pattern, scenario, re.M).group(1))
waits = seconds(r'^JWK_S=(\d+)$') + seconds(r'^SYNC_S=(\d+)$')
outcome = seconds(r'^OUTCOME_S="\$\{D446C_TIMEOUT:-(\d+)\}"$')
if not waits + 60 <= oauth['trust_timeout_s'] < outcome:
    bad.append(f"trust_timeout_s {oauth['trust_timeout_s']}: not from {waits} + 60 up to below D446C_TIMEOUT {outcome}")
c = deps['nwdaf']['template']['spec']['containers'][0]
want('nwdaf instance ID', c['args'][c['args'].index('--nf-instance-id') + 1], chain.NWDAF)
env = {e['name']: e.get('value') for e in c['env']}
want('nwdaf requires a token', env['NEXTGCORE_SBI_OAUTH2_REQUIRE'], '1')
want('nwdaf CCA key volume', volume('nwdaf', env['NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE']).get('emptyDir', {}).get('medium'), 'Memory')
want('nwdaf Service', get('Service', 'nwdaf')['spec'].get('type', 'ClusterIP'), 'ClusterIP')
want('targets', get('ConfigMap', 'nextg-demo-toggles')['data']['targets'].split(), ['nwdaf.yaml', 'gnb.yaml'])
want('trust store at deploy', get('ConfigMap', 'd446c-cca-trusted').get('data') or {}, {})
nrf = yaml.safe_load(get('ConfigMap', 'nextgcore-configs')['data']['nrf.yaml'])
if nrf['nrf']['sbi']['oauth2']['cca_trusted_keys_dir'] not in {m['mountPath'] for m in deps['nrf']['template']['spec']['containers'][0]['volumeMounts']}:
    bad.append('the NRF reads its trust store where nothing is mounted')
for d in docs:
    if d['kind'] == 'ConfigMap' and re.search('PRIVATE KEY', str(d.get('data'))):
        bad.append(f'a private key in ConfigMap {d["metadata"]["name"]}')
print('\n'.join(bad))
sys.exit(bool(bad))
PY
echo "${n} checks, ${bad} failed"
[[ "${bad}" == 0 ]]
