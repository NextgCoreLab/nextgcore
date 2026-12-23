#!/usr/bin/env bash
# Self-tests of demo d445e-nwdaf-hfl, no cluster (CI runs every overlay's):
#   1. docker/rust/configs/demo-d445e/chain.py --self-test: each arm's logs pass
#      as that arm only, and fail once a line is taken out, moved or changed;
#   2. scenario.sh against a stub kubectl that replays those logs: every arm
#      passes, and the run fails on a private key where a public one belongs, a
#      trust store that never syncs, a service that takes a request with no
#      token, a restarted pod and an arm that does not exist;
#   3. the render: what the scenario and golden-digest rely on, and that no
#      private key and no exposure is in it.
# Needs kubectl (kustomize only) and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIGS="$(cd "${here}/../../../.." && pwd)/docker/rust/configs/demo-d445e"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
export REAL_KUBECTL
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

python3 "${CONFIGS}/chain.py" --self-test && ok "chain.py self-test" || nok "chain.py self-test"
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"

# --- 2. scenario.sh ------------------------------------------------------------------
mkdir "${T}/bin"
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
# Replays STUB_FIX. State in STUB_DIR: up/<nf> per started NF, trust/ (the NRF
# pod's view of the trust store), applied.json (client 2's rewritten config).
# STUB_BREAK: private | nosync | open | restarted.
shift 2 # -n NAMESPACE
echo "$*" >>"${STUB_DIR}/calls"
jwk() { # NF ID
  local d=""
  [[ "${STUB_BREAK:-}" == private && "$1" == nwdaf-fl-c1 ]] && d='"d": "AAAA", '
  printf '{%s"crv": "P-256", "kid": "%s", "kty": "EC", "x": "AAAA", "y": "%s"}\n' "${d}" "$2" "$1"
}
case "$1" in
  scale)
    r="${*: -1}"; shift
    for d in "${@:1:$#-1}"; do
      if [[ "${r}" == --replicas=0 ]]; then rm -f "${STUB_DIR}/up/${d#*/}"; else touch "${STUB_DIR}/up/${d#*/}"; fi
    done ;;
  rollout) [[ -e "${STUB_DIR}/up/${3#*/}" ]] ;;
  logs) [[ -e "${STUB_DIR}/up/${2#*/}" ]] && cat "${STUB_FIX}/${2#*/}.log" ;;
  create) shift; exec "${REAL_KUBECTL}" create "$@" ;;
  replace)
    if [[ "$3" != - ]]; then cp "$3" "${STUB_DIR}/applied.json"; exit; fi
    cat >"${STUB_DIR}/trust.yaml"
    [[ "${STUB_BREAK:-}" == nosync ]] && exit 0
    python3 - "${STUB_DIR}" <<'PY'
import sys, yaml
cm = yaml.safe_load(open(sys.argv[1] + '/trust.yaml'))
assert cm['metadata']['name'] == 'd445e-cca-trusted'
for k, v in cm['data'].items():
    open(f'{sys.argv[1]}/trust/{k}', 'w').write(v)
PY
    ;;
  get)
    case "$2 $3" in
      "configmap nwdaf-fl-c2-config")
        python3 - "${STUB_RENDER}" <<'PY'
import json, sys, yaml
print(json.dumps(next(d for d in yaml.safe_load_all(open(sys.argv[1]))
                      if d and d['kind'] == 'ConfigMap' and d['metadata']['name'] == 'nwdaf-fl-c2-config')))
PY
        ;;
      "pods -l")
        for f in "${STUB_DIR}"/up/*; do
          [[ -e "${f}" ]] || continue
          c=0; [[ "${STUB_BREAK:-}" == restarted && "${f##*/}" == nwdaf-fl-c1 ]] && c=1
          if [[ "$*" == *"-o name" ]]; then echo "pod/${f##*/}"; else echo "${f##*/} ${c}"; fi
        done ;;
      *) echo "stub: $*" >&2; exit 1 ;;
    esac ;;
  exec)
    nf="${2#*/}"; shift 5; path="${*: -1}"; id="${path##*/}"; id="${id%.jwk}"
    case "$1 ${path}" in
      "test /run/cca/public/"*) [[ -e "${STUB_DIR}/up/${nf}" ]] ;;
      "cat /run/cca/public/"*) jwk "${nf}" "${id}" ;;
      "cat /etc/nextgcore/cca-trusted/"*) cat "${STUB_DIR}/trust/${path##*/}" ;;
      "sh "*nnrf-disc*) cat "${STUB_FIX}/profiles.json" ;;
      "sh "*/v1/subscriptions) [[ "${STUB_BREAK:-}" == open ]] && printf 201 || printf 401 ;;
      *) echo "stub: exec $*" >&2; exit 1 ;;
    esac ;;
  *) echo "stub: $*" >&2; exit 1 ;;
esac
STUB
chmod +x "${T}/bin/kubectl"
# Time passes only in `sleep`, so a timeout is quick to reach.
cat >"${T}/bin/sleep" <<'STUB'
#!/usr/bin/env bash
echo $(($(cat "${STUB_DIR}/now") + $1)) >"${STUB_DIR}/now"
STUB
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
cat "${STUB_DIR}/now"
STUB
chmod +x "${T}/bin/sleep" "${T}/bin/date"

run() { # MODE VARIANT FIXTURE [BREAK] -> rc, output in ${T}/out
  rm -rf "${T}/d" "${T}/o"; mkdir -p "${T}/d/up" "${T}/d/trust" "${T}/o"; echo 1000 >"${T}/d/now"
  # The NWDAFs came up with the deploy.
  touch "${T}/d/up/nwdaf-fl-server" "${T}/d/up/nwdaf-fl-c1" "${T}/d/up/nwdaf-fl-c2"
  STUB_DIR="${T}/d" STUB_FIX="${CONFIGS}/fixtures/$3" STUB_RENDER="${T}/render.yaml" STUB_BREAK="${4:-}" \
    PATH="${T}/bin:${PATH}" NAMESPACE=nextg-demo DEMO_KEY=d445e-nwdaf-hfl DEMO_MODE="$1" DEMO_VARIANT="$2" \
    OUT="${T}/o" "${here}/scenario.sh" >"${T}/out" 2>&1
}
for a in federated local-only off; do
  run "${a}" "" "${a}" && ok "scenario ${a}" || nok "scenario ${a}: $(tail -3 "${T}/out")"
  [[ ! -e "${T}/d/applied.json" ]] && ok "scenario ${a} leaves client 2's config alone" || nok "scenario ${a} rewrote a config"
done
for a in delay-notified delay-silent c2-no-fl; do
  run federated "${a}" "${a}" && ok "scenario ${a}" || nok "scenario ${a}: $(tail -3 "${T}/out")"
  got="$(python3 - "${T}/d/applied.json" <<'PY'
import json, sys, yaml
cm = json.load(open(sys.argv[1]))
n = yaml.safe_load(cm['data']['nwdaf-fl-c2.yaml'])['nwdaf']
print(n.get('fl', {}).get('capability'), n.get('hfl_data', {}).get('delay'))
PY
)"
  case "${a}" in
    delay-notified) want="client {'round': 3, 'kind': 'notified', 'secs': 13}" ;;
    delay-silent) want="client {'round': 3, 'kind': 'silent', 'secs': 20}" ;;
    c2-no-fl) want="None None" ;;
  esac
  [[ "${got}" == "${want}" ]] && ok "scenario ${a} writes the variant" || nok "scenario ${a} wrote: ${got}"
done
run federated "" federated
# The consumer starts only after the NRF pod sees the three other keys.
first="$(grep -n 'exec deploy/nrf' "${T}/d/calls" | head -1 | cut -d: -f1)"
cons="$(grep -n 'scale deployment/nwdaf-hfl-consumer --replicas=1' "${T}/d/calls" | cut -d: -f1)"
[[ -n "${first}" && -n "${cons}" && "${first}" -lt "${cons}" ]] \
  && ok "the consumer starts after the trust store has synced" || nok "consumer at call ${cons}, sync check at ${first}"
[[ "$(find "${T}/d/trust" -type f | wc -l | tr -d ' ')" == 4 ]] && ok "four public keys trusted" || nok "not four keys trusted"
refused() { # WHAT PATTERN MODE VARIANT FIXTURE [BREAK]
  local what="$1" pattern="$2"; shift 2
  run "$@" && { nok "passes with ${what}"; return; }
  grep -q "FAIL: .*${pattern}" "${T}/out" && ok "fails with ${what}" || nok "${what}: $(tail -2 "${T}/out")"
}
refused "a private key in a published JWK" "not its public EC JWK" federated "" federated private
[[ ! -e "${T}/d/trust.yaml" ]] && ok "and publishes nothing" || nok "a private key reached the ConfigMap"
grep -rqs '"d"' "${T}/o" && nok "the private key stays in the artefacts" || ok "and keeps no copy of it"
refused "a trust store that never syncs" "does not see the JWKs" federated "" federated nosync
refused "a service open to a request with no token" "expected 401" federated "" federated open
refused "a restarted pod" "never restarted" federated "" federated restarted
refused "the local-only logs in federated" "chain does not hold" federated "" local-only
refused "a run that trained, in off" "chain does not hold" off "" federated
refused "an unknown variant" "no arm for" federated nonsense federated
refused "a variant of local-only" "no arm for" local-only delay-silent local-only

# --- 3. the render ----------------------------------------------------------------------
python3 - "${T}/render.yaml" "${CONFIGS}" "${here}/scenario.sh" <<'PY' && ok "the render" || nok "the render"
import re, sys, yaml
render, configs, scenario = sys.argv[1:]
docs = [d for d in yaml.safe_load_all(open(render)) if d]
get = lambda kind, name: next(d for d in docs if (d['kind'], d['metadata']['name']) == (kind, name))
sys.dont_write_bytecode = True
sys.path.insert(0, configs)
import chain
gold, bad = chain.golden(), []
def want(what, got, expected):
    if got != expected:
        bad.append(f'{what}: {got!r}, expected {expected!r}')
for nf in chain.NFS:
    cfg = yaml.safe_load(get('ConfigMap', f'{nf}-config')['data'][f'{nf}.yaml'])['nwdaf']
    want(f'{nf} seed', str(cfg['hfl_data']['seed']), gold['seed'])
    if nf == chain.SRV:
        want('target accuracy', str(cfg['fl']['target_accuracy']), gold['target_accuracy'])
        # The delays the variants write: 13 s need an extension that 20 s miss.
        want('max_response_time_s', cfg['fl']['max_response_time_s'], 10)
    dep = get('Deployment', nf)['spec']
    want(f'{nf} replicas', dep['replicas'], 0 if nf == chain.CONS else 1)
    pod = dep['template']['spec']
    c = pod['containers'][0]
    want(f'{nf} instance ID', c['args'][c['args'].index('--nf-instance-id') + 1], chain.IDS[nf])
    if chain.IDS[nf] not in open(scenario).read():
        bad.append(f'scenario.sh does not know {nf} as {chain.IDS[nf]}')
    env = {e['name']: e.get('value') for e in c['env']}
    want(f'{nf} requires a token', env['NEXTGCORE_SBI_OAUTH2_REQUIRE'], '1')
    cca = next(v for v in pod['volumes'] if v['name'] == 'cca')
    want(f'{nf} CCA volume', sorted(cca), ['emptyDir', 'name'])
    for k in ('NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE', 'NEXTGCORE_SBI_CCA_PUBLIC_JWK_DIR'):
        if not env[k].startswith('/run/cca/'):
            bad.append(f'{nf} {k} is outside the CCA volume')
    want(f'{nf} Service', get('Service', nf)['spec'].get('type', 'ClusterIP'), 'ClusterIP')
    for key in ('hostNetwork', 'hostPID', 'hostIPC'):
        want(f'{nf} {key}', pod.get(key), None)
    want(f'{nf} hostPath', [v['name'] for v in pod['volumes'] if 'hostPath' in v], [])
want('targets', get('ConfigMap', 'nextg-demo-toggles')['data']['targets'].split(), [f'{nf}.yaml' for nf in chain.NFS])
want('trust store at deploy', get('ConfigMap', 'd445e-cca-trusted').get('data') or {}, {})
nrf = yaml.safe_load(get('ConfigMap', 'nextgcore-configs')['data']['nrf.yaml'])
mount = {m['mountPath'] for m in get('Deployment', 'nrf')['spec']['template']['spec']['containers'][0]['volumeMounts']}
if nrf['nrf']['sbi']['oauth2']['cca_trusted_keys_dir'] not in mount:
    bad.append('the NRF reads its trust store where nothing is mounted')
for d in docs:
    if d['kind'] == 'ConfigMap' and re.search('PRIVATE KEY', str(d.get('data'))):
        bad.append(f'a private key in ConfigMap {d["metadata"]["name"]}')
print('\n'.join(bad))
sys.exit(bool(bad))
PY
echo "${n} checks, ${bad} failed"
[[ "${bad}" == 0 ]]
