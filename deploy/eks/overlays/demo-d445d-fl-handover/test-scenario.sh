#!/usr/bin/env bash
# Self-test of the D445D overlay (nextgsim#481), run by CI with the other
# overlays' test-scenario.sh. Needs kubectl (kustomize only), PyYAML, and nextgsim
# checked out beside nextgcore. No cluster, no network.
#
#   deploy/eks/overlays/demo-d445d-fl-handover/test-scenario.sh
#
#   1. checks.py --self-test: a complete run of every arm holds; every check fails,
#      and is the first to fail, on the same run with one thing wrong; an arm that
#      must fail does not hold when another check fails first, when none fails, or
#      when its check fails for another reason.
#   2. The render: the simulator configs are the base's but for the second gNB, the
#      neighbours and ue3's walk; the demo's key reaches ue3 alone; fl-config.sh
#      gives each mode its hold and its walk; the walk leaves time for the hold.
#   3. scenario.sh against a stand-in kubectl: what each arm does and in which
#      order, a rule that cannot be set, and that the rule and the key never stay
#      behind, on a signal, a failed delete or a failed step.
#
# shellcheck disable=SC2016,SC2034  # the conditions of section 3 are expanded by t's eval
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
eks="$(cd "${here}/../.." && pwd)"
bash -n "${here}/scenario.sh"
python3 "${here}/checks.py" --self-test

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
n=0
ok() { n=$((n + 1)); echo "ok ${n} - $1"; }
not_ok() { echo "not ok - $1" >&2; exit 1; }

# --- 2. the render ---------------------------------------------------------------------
kubectl kustomize "${eks}/overlays/demo-d445a-fl-t8" >"${work}/d445a.yaml"
for mode in handover no-handover rolling; do
  kubectl kustomize "${here}" >"${work}/${mode}.yaml"
  python3 "${eks}/profiles/demo/demo_toggles.py" "${work}/${mode}.yaml" demo-d445d-fl-handover d445d-fl-handover "${mode}"
done
python3 - "${work}" "${here}/scenario.sh" <<'PY'
import os, re, subprocess, sys, yaml
work = sys.argv[1]


def load(f):
    return [d for d in yaml.safe_load_all(open(f'{work}/{f}.yaml')) if d]


def data(docs, name):
    return next(d['data'] for d in docs if d['kind'] == 'ConfigMap' and d['metadata']['name'] == name)


def dep(docs, name):
    return next(d for d in docs if d['kind'] == 'Deployment' and d['metadata']['name'] == name)['spec']['template']['spec']


base = data(load('d445a'), 'nextgsim-configs')
gnb, ue = yaml.safe_load(base['gnb.yaml']), yaml.safe_load(base['ue.yaml'])
assert not {'sim_position', 'handover_neighbours'} & set(gnb), 'the base gNB has a place of its own now'
for mode in ('handover', 'no-handover', 'rolling'):
    docs = load(mode)
    sim = data(docs, 'nextgsim-configs')
    west, east, ue3 = (yaml.safe_load(sim[f]) for f in ('gnb.yaml', 'gnb-east.yaml', 'ue-3.yaml'))
    assert west == {**gnb, 'handover_neighbours': [{'nci': east['nci'], 'tac': east['tac']}]}, west
    assert east == {**gnb, 'nci': 32, 'sim_position': {'x': 120, 'y': 0, 'z': 0},
                    'handover_neighbours': [{'nci': west['nci'], 'tac': west['tac']}]}, east
    t8 = {'d445a-fl-t8': {'enabled': True, 'mode': 't8-exclusion'}}
    demo = ue3.pop('demo')
    assert demo == {'enabled': True, 'd445d-fl-handover': {'enabled': True, 'mode': mode}, **t8}, demo
    walk, start = ue3.pop('sim_movement'), ue3.pop('sim_position')
    search = ue3.pop('gnb_search_list')
    assert search == ue['gnb_search_list'] + ['gnb-east.nextg-system.svc.cluster.local'], search
    assert ue3 == {k: v for k, v in ue.items() if k != 'gnb_search_list'}, 'ue-3.yaml is not the base ue.yaml'
    # The key is ue3's alone; every config of D445A's run keeps D445A's block.
    n = 0
    for d in docs:
        for f, text in (d.get('data') or {}).items() if d['kind'] == 'ConfigMap' else ():
            if 'd445d-fl-handover:' in text and f != 'fl-config.sh':
                n += 1
                assert f == 'ue-3.yaml', f
    assert n == 1
    for name, f in (('nef-config', 'nef.yaml'), ('d445a-af', 'af.yaml'), ('nextgsim-configs', 'ue.yaml')):
        assert yaml.safe_load(data(docs, name)[f])['demo'] == {'enabled': True, **t8}, f
    # A3 needs 2 dB: past x = 62 with 1 dB per metre.
    crossing = walk['start_after_secs'] + (62 - start['x']) / walk['speed_mps']
    assert start == {'x': 35, 'y': 0, 'z': 0} and walk['target'] == {'x': 85, 'y': 0, 'z': 0}, (start, walk)
    t = dict(re.findall(r'^D445D_(\w+)_S=(\d+)', open(sys.argv[2]).read(), re.M))
    assert walk['start_after_secs'] == int(t['WALK']) >= 45, (walk, t)
    script = data(docs, 'd445d-ue-fl')['fl-config.sh']

    def run(env=None, config=None):
        open(f'{work}/in.yaml', 'w').write(config or sim['ue-3.yaml'])
        r = subprocess.run(['sh', '-c', script, 'sh', f'{work}/in.yaml', f'{work}/out.yaml'],
                           env={**os.environ, **(env or {})}, capture_output=True, text=True)
        return r, (yaml.safe_load(open(f'{work}/out.yaml')) if r.returncode == 0 else None)

    want = {'server': '10.46.0.10:7480', 'device': 'uesimtun0', 'member': 3, 'clients': 3, 'seed': 480,
            'idle_timeout_s': 1200}
    hold = {'hold_submit_round': 4, 'hold_timeout_s': 75} if mode != 'rolling' else {}
    r, out = run()
    assert r.returncode == 0, r.stderr
    assert out['fl'] == {**want, **hold} and out['federated_learning_enabled'] is True, out['fl']
    assert out['sim_movement']['start_after_secs'] == (86400 if mode == 'no-handover' else walk['start_after_secs']), out['sim_movement']
    assert out['demo'] == demo and out['sim_movement']['target'] == walk['target']
    # The handover fits between the walk's start and the end of the hold: 5 s for A3's
    # time to trigger and the signalling; the hold ends no earlier than its length
    # after ue3's start, less 1 s because the kubelet stamps that start in whole
    # seconds, and 2 s for scenario.sh's look every 2 s.
    if hold:
        ends = out['fl']['hold_timeout_s'] - 1 - 2
        assert crossing + 5 <= int(t['DUE']) < ends < int(t['GIVE_UP']), (crossing, t, ends)
    assert run({'FL_HOLD': 'off'})[1]['fl'] == want
    # Controls: another mode, no demo block, an fl: block already there.
    for bad in (sim['ue-3.yaml'].replace(f'mode: {mode}\n', 'mode: bogus\n'), base['ue.yaml'],
                sim['ue-3.yaml'] + 'fl: {}\n'):
        r, _ = run(config=bad)
        assert r.returncode == 1 and 'FATAL' in r.stderr, r
    # ue3 gets its own file and script; the image and everything else stay D445A's.
    was, now = dep(load('d445a'), 'ue-3'), dep(docs, 'ue-3')
    assert [c['name'] for c in now['initContainers']] == ['wait-gnb', 'd445a-fl-config'], now['initContainers']
    assert 'for h in gnb gnb-east;' in now['initContainers'][0]['command'][2]
    init = now['initContainers'][1]
    assert init['name'] == 'd445a-fl-config' and init['command'][1] == '/d445d/fl-config.sh', init
    assert {'name': 'FL_MEMBER', 'value': '3'} in init['env']
    m = [v for v in init['volumeMounts'] if v['mountPath'] == '/tmp/config-template/ue.yaml']
    assert len(m) == 1 and m[0]['subPath'] == 'ue-3.yaml', m
    c0, c1 = was['containers'][0], now['containers'][0]
    assert {k: v for k, v in c0.items() if k != 'env'} == {k: v for k, v in c1.items() if k != 'env'}
    assert 'nextgsim_ue::rrc::task=info' in c1['env'][0]['value'], c1['env']
    for g in ('gnb', 'gnb-east'):
        assert {'name': 'RUST_LOG', 'value': 'info'} in dep(docs, g)['containers'][0]['env'], g
PY
ok "the render: configs, demo blocks, ue3's hold and walk in every mode"

# --- 3. scenario.sh ------------------------------------------------------------------------
# The stand-in cluster writes each command to calls.log and keeps the rule in the
# file rule. Files in ${FAKE} make it misbehave.
mkdir "${work}/bin"
cat >"${work}/bin/kubectl" <<'SH'
#!/usr/bin/env bash
line="$*"
echo "${line//$'\n'/ }" >>"${FAKE}/calls.log"
[[ "${line}" == "-n nextg-demo "* ]] || { echo "stand-in kubectl: ${line}" >&2; exit 1; }
sent() { grep -q -- "$1" "${FAKE}/calls.log"; }
signal() { [[ ! -e "${FAKE}/signal-at-$1" ]] || kill -s "$(cat "${FAKE}/signal-at-$1")" "$(cat "${FAKE}/pid")"; }
line="${line#-n nextg-demo }"
case "${line}" in
  "get networkpolicy "*) if [[ -e "${FAKE}/policy" ]]; then echo networkpolicy/x; fi ;;
  *"name=gnb-east "*podIP*) echo 10.128.1.2 ;;
  *"name=gnb "*podIP*) echo 10.128.1.1 ;;
  *startedAt*) echo 2026-01-01T00:00:00Z ;;
  *"-- date +%s") echo 1767225605 ;;
  *"addr show uesimtun0"*)
    case "${line}" in *ue-3*) echo 10.45.0.4 ;; *ue-2*) echo 10.45.0.3 ;; *) echo 10.45.0.2 ;; esac ;;
  *"iptables -w 5 -I FORWARD 1 "*)
    [[ ! -e "${FAKE}/no-iptables" ]] || { echo "iptables: Permission denied" >&2; exit 4; }
    if [[ -e "${FAKE}/no-second-rule" && "${line}" != *192.0.2.1* ]]; then echo "iptables: busy" >&2; exit 4; fi
    echo "${line#*-d }" >"${FAKE}/rule"
    [[ "${line}" == *192.0.2.1* ]] || signal rule ;;
  *"iptables -w 5 -C FORWARD "*) [[ -e "${FAKE}/rule" ]] ;;
  *"iptables -w 5 -D FORWARD "*)
    [[ ! -e "${FAKE}/no-delete" || "${line}" == *192.0.2.1* ]] || exit 4
    rm "${FAKE}/rule" 2>/dev/null ;;
  *"iptables -w 5 -S FORWARD"*)
    echo "-P FORWARD ACCEPT"
    if [[ -e "${FAKE}/rule" ]]; then echo "-A FORWARD -d $(cut -d' ' -f1 "${FAKE}/rule") -i fl-up -o ogstun -j DROP"; fi ;;
  *"iptables -w 5 -nvxL FORWARD"*)
    echo "    pkts      bytes target     prot opt in     out     source               destination"
    echo "       0        0 DROP       6    --  *      *       10.45.0.0/16         10.46.0.10           tcp dpt:7481"
    echo "       9     9500 DROP       0    --  fl-up  ogstun  0.0.0.0/0            10.45.0.4" ;;
  *"cat /tmp/d445a/af.yaml") printf 'seed: 480\nholds: [{before_round: 4, until: member-excluded, timeout_s: 240}]\ndemo: {enabled: true, d445a-fl-t8: {enabled: true, mode: t8-exclusion}}\n' ;;
  *"cat >/tmp/d445a/af.yaml") cat >"${FAKE}/af.yaml" ;;
  *"cat >/tmp/d445a/cca/af.key") cat >/dev/null; signal key ;;
  *"cat >/tmp/d445a/start.tmp"*) cat >"${FAKE}/start" ;;
  *"tcpdump -Z root"*) [[ ! -e "${FAKE}/no-tcpdump" ]] || { echo "no permission"; exit 1; } ;;
  *"cat /tmp/d445a/n3.log") printf '40 packets captured\n40 packets received by filter\n0 packets dropped by kernel\n' ;;
  *"cat /tmp/d445a/n3.pcap") sent 'kill -INT' && echo pcap ;;
  "logs deploy/upf -c fl-af"*)
    for i in 1 2 3; do echo "member_joined member=ue${i} "; done
    echo "joined 3/3 members"; echo "round=5 done "; echo "all arms done" ;;
  "logs deploy/ue-3 "*)
    [[ -e "${FAKE}/no-hold-line" ]] || echo "[demo:d445d-fl-handover] round=4 update held for up to 75 s"
    [[ ! -e "${FAKE}/timed-out" ]] || echo "[demo:d445d-fl-handover] round=4 hold timed out after 75 s; sending" ;;
  "logs deploy/amf "*) [[ -e "${FAKE}/no-ho" ]] || echo "UE 3: PSI 1 handover COMPLETED at the SMF; the downlink is on the target" ;;
  "logs deploy/udm "*) printf 'forwarded to AMF\nforwarded to AMF\nforwarded to AMF\n' ;;
  "logs deploy/nef "*) sent nr-ue-deregister && echo "T8 delivery sub=nsub3 monitoringType=LOSS_OF_CONNECTIVITY" ;;
  "logs deploy/upf -c upf "*|"logs deploy/gnb "*|"logs deploy/gnb-east "*) echo x ;;
  *nr-cli*"demo metrics") echo 'nextg_demo_enabled{demo="d445d-fl-handover",mode="x"} 1' ;;
  *nr-cli*"fl-release "*) [[ ! -e "${FAKE}/no-release" ]] || { echo "nothing is held"; exit 1; } ;;
esac
SH
real_python="$(command -v python3)"
cat >"${work}/bin/python3" <<SH
#!/usr/bin/env bash
case "\$*" in
  *"cca.py keygen "*) echo "\$3" >"\${FAKE}/keys-dir"; echo secret >"\$3/\$4.key"; echo '{}' >"\$3/\$4.jwk" ;;
  *"/checks.py "*) echo "\$2" >"\${FAKE}/checked"; exit "\$(cat "\${FAKE}/checks-rc" 2>/dev/null || echo 0)" ;;
  *) exec "${real_python}" "\$@" ;;
esac
SH
chmod +x "${work}/bin/kubectl" "${work}/bin/python3"
# play NAME MODE VARIANT [FILE=TEXT...]: one run; its status in RC, its output in
# OUTPUT. The clock jumps 100 s at each look, so a wait that is not met ends at once.
play() {
  F="${work}/$1.fake" S="${work}/$1/scenario" OUTPUT="${work}/$1.out" RC=0
  local f
  mkdir -p "${F}"
  for f in "${@:4}"; do printf '%s\n' "${f#*=}" >"${F}/${f%%=*}"; done
  # shellcheck disable=SC2016  # expanded by the inner bash
  PATH="${work}/bin:${PATH}" FAKE="${F}" NAMESPACE=nextg-demo DEMO_MODE="$2" DEMO_VARIANT="$3" OUT="${work}/$1" \
    TMPDIR="${work}" bash -c 'echo $$ >"${FAKE}/pid"
      sleep() { :; }
      date() { if [[ "$*" == +%s ]]; then echo x >>"${FAKE}/clock"; echo $(($(wc -l <"${FAKE}/clock") * 100)); else command date "$@"; fi; }
      . "$1"; d445d_main; exit $?' _ "${here}/scenario.sh" >"${OUTPUT}" 2>&1 || RC=$?
}
called() { grep -qE -- "$1" "${F}/calls.log"; }
# Whether the first call matching $1 comes before the first matching $2.
before() {
  local a b
  a="$(grep -nE -m1 -- "$1" "${F}/calls.log" | cut -d: -f1)"; b="$(grep -nE -m1 -- "$2" "${F}/calls.log" | cut -d: -f1)"
  [[ -n "${a}" && -n "${b}" && "${a}" -lt "${b}" ]]
}
clean() { [[ ! -e "${F}/rule" ]] && { [[ ! -e "${F}/keys-dir" ]] || [[ ! -e "$(cat "${F}/keys-dir")" ]]; }; }
af() { "${real_python}" -c 'import sys, yaml; c = yaml.safe_load(open(sys.argv[1])); assert "holds" not in c, c; print(c["rounds"], c["round_interval_ms"], c["round_deadline_ms"], c["demo"]["d445a-fl-t8"]["mode"])' "${F}/af.yaml"; }
expect() { if "${@:2}"; then ok "$1"; else not_ok "$1: rc ${RC}, $(cat "${OUTPUT}")"; fi; }
t() { eval "$1"; }

RULE='-I FORWARD 1 -i fl-up -o ogstun -d 10\.45\.0\.4/32 -j DROP'
play ho handover ""
expect "handover: the checks of handover, and the run passes" t '[[ ${RC} == 0 && "$(cat "${F}/checked")" == handover ]] && clean'
expect "handover: the capture starts before the AF and ue3" t 'before "tcpdump -Z root" "start.tmp" && before "start.tmp" "scale deploy/ue-3"'
expect "handover: the release comes after the handover, then ue3 leaves" t \
  'before "logs deploy/amf" "fl-release 4" && before "fl-release 4" nr-ue-deregister && ! called iptables'
expect "handover: whole packets, on the interface of the route to gnb-east" t \
  'called "ip -4 route get .* -i \"[$]dev\" .* -s 0 .* _ 10[.]128[.]1[.]2$" && ! called "tcpdump.*-i any"'
expect "handover: tcpdump is stopped with SIGINT before the copy" t 'before "kill -INT" "cat /tmp/d445a/n3.pcap" && [[ "$(cat "${S}/n3.pcap")" == pcap ]] && grep -q "0 packets dropped by kernel" "${OUTPUT}"'
expect "handover: ten rounds, no pause, the AF's own holds gone" t '[[ "$(af)" == "10 0 90000 t8-exclusion" ]] && [[ "$(cat "${F}/start")" == nr-fl-server ]]'
expect "handover: the addresses and the demo's series are kept" t \
  'grep -qx "east 10.128.1.2" "${S}/gnb-ips.txt" && grep -qx "west 10.128.1.1" "${S}/gnb-ips.txt" && grep -qx "ue3 10.45.0.4" "${S}/ue-ips.txt" && grep -q "^nextg_demo_enabled{" "${work}/ho/metrics/ue-3.prom"'
play no no-handover ""
expect "no-handover: held and released, and the amf not asked for a handover" t \
  '[[ ${RC} == 0 && "$(cat "${F}/checked")" == no-handover ]] && called "fl-release 4" && ! before "logs deploy/amf" "fl-release 4"'
play roll rolling ""
expect "rolling: 160 rounds 0.5 s apart, nothing released" t \
  '[[ ${RC} == 0 && "$(cat "${F}/checked")" == rolling && "$(af)" == "160 500 90000 t8-exclusion" ]] && ! called fl-release'
play free handover no-hold
expect "no-hold: ue3 without its hold, nothing released, ue3 stays" t \
  '[[ ${RC} == 0 && "$(cat "${F}/checked")" == no-hold ]] && before "set env deploy/ue-3 -c d445a-fl-config FL_HOLD=off" "scale deploy/ue-3" && ! called "fl-release|nr-ue-deregister"'
expect "only no-hold takes the hold away" t '! grep -q FL_HOLD "${work}"/{ho,no,roll}.fake/calls.log'
play dl handover dl-blocked
expect "dl-blocked: probed before anything starts, set after the handover and before the release" t \
  '[[ ${RC} == 0 && "$(cat "${F}/checked")" == dl-blocked ]] && before "192.0.2.1" "scale deploy/ue-2" && before "logs deploy/amf" "${RULE}" && before "${RULE}" "fl-release 4"'
expect "dl-blocked: the record has the packets, and the rule is gone" t \
  '[[ "$(tr "\n" " " <"${S}/dl-block.txt")" == "state=set before_release=yes packets=9 " ]] && clean'
play late handover dl-blocked timed-out
expect "dl-blocked: a hold that ended by itself is not before the release" t 'grep -qx before_release=no "${S}/dl-block.txt"'
play cannot handover dl-blocked no-iptables
expect "dl-blocked: a rule that cannot be set is inconclusive, and nothing starts" t \
  '[[ ${RC} == 3 ]] && grep -q "INCONCLUSIVE, cannot set the rule: iptables: Permission denied" "${OUTPUT}" && grep -qx state=cannot-set "${S}/dl-block.txt" && ! called "scale|start.tmp" && [[ ! -e "${F}/checked" ]]'
play second handover dl-blocked no-second-rule
expect "dl-blocked: a rule that fails after the probe worked is a failed run" t '[[ ${RC} == 1 ]] && grep -q "rule on ue3 could not be set" "${OUTPUT}" && clean'
for sig in HUP:129 INT:130 TERM:143; do
  play "rule-${sig%:*}" handover dl-blocked "signal-at-rule=${sig%:*}"
  expect "SIG${sig%:*} right after the rule is set: rule and key go" t '[[ ${RC} == ${sig#*:} ]] && called "${RULE}" && clean'
  play "key-${sig%:*}" handover "" "signal-at-key=${sig%:*}"
  expect "SIG${sig%:*} with the key there: the key goes" t '[[ ${RC} == ${sig#*:} && -e "${F}/keys-dir" ]] && clean'
done
play stuck handover dl-blocked no-delete
expect "a rule that cannot be deleted fails the run and is named" t \
  '[[ ${RC} == 1 && -e "${F}/rule" ]] && grep -q "FAIL: the rule on 10.45.0.4 is still in the upf pod" "${OUTPUT}"'
# Each step that fails, fails the run, whatever checks.py says.
for f in "no-ho=no completed handover" "no-hold-line=does not hold its update" "no-release=fl-release" "no-tcpdump=the N3 capture did not start"; do
  play "step-${f%%=*}" handover "" "${f%%=*}="
  expect "a failed step fails the run: ${f#*=}" t '[[ ${RC} == 1 ]] && grep -q "FAIL: .*${f#*=}" "${OUTPUT}" && clean'
done
play red handover "" checks-rc=1
expect "failed checks fail the run" t '[[ ${RC} == 1 ]]'
play left handover "" policy
expect "D445A's policy left behind ends the run at once" t '[[ ${RC} == 1 && "$(wc -l <"${F}/calls.log" | tr -d " ")" == 1 ]]'
for v in "rolling no-hold" "no-handover dl-blocked" "handover bogus" "bogus "; do
  play "arm-${v// /-}" "${v% *}" "${v#* }"
  expect "no arm for ${v}" t '[[ ${RC} == 1 && ! -e "${F}/calls.log" ]] && grep -q "FAIL: no arm for" "${OUTPUT}"'
done
echo "1..${n} all passed"
