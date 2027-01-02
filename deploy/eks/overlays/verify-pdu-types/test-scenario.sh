#!/usr/bin/env bash
# Self-tests of verify-pdu-types, no cluster (CI runs every overlay's):
#   1. the render: what scenario.sh starts and changes is there, the UEs have no more rights than
#      the one of the base, and with a data plane the UPF runs start.sh and then its own wrapper;
#   2. frames.pl and start.sh, as far as that goes without the rights that they need;
#   3. scenario.sh against cluster.py, a kubectl with a small model of the UPF, its data networks,
#      the PCF and the UEs: every case passes, and each deviation fails its case with what was seen.
# Needs kubectl (kustomize only), perl, and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"
eks="${here}/../.."

render
python3 "${eks}/lib/upf_dataplane_swap.py" "${eks}/profiles/5g/patches/upf-dataplane.yaml" "${T}/render.yaml" upf >"${T}/dataplane.yaml" \
  && ok "the data plane" || nok "the data plane"
python3 - "${T}" "${here}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
T, here = sys.argv[1:]
docs = [d for d in yaml.safe_load_all(open(T + '/dataplane.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
pod = lambda name: get('Deployment', name)['spec']['template']['spec']
data = lambda name: get('ConfigMap', name)['data']
(base,) = pod('ue')['containers']
devices = lambda p: sorted(v['hostPath']['path'] for v in p['volumes'] if 'hostPath' in v)
for n in '12':
    d, p = get('Deployment', 'ue-' + n), pod('ue-' + n)
    (c,) = p['containers']
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0 and c['image'] == base['image'], n
    assert c['securityContext'] == base['securityContext'] and devices(p) == devices(pod('ue')) == ['/dev/net/tun'], n
    assert not p.get('hostNetwork') and [m['subPath'] for m in c['volumeMounts'] if 'subPath' in m] == [f'ue-{n}.yaml'], n
assert data('verify-pdu-types-ues') == {'ue-1.yaml': '', 'ue-2.yaml': ''}
# The UPF: start.sh where the data plane has the wrapper, and that of the base for it.
c, volumes = pod('upf')['containers'][0], {v['name']: v for v in pod('upf')['volumes']}
at = {m['mountPath']: volumes[m['name']] for m in c['volumeMounts']}
own = open(here + '/start.sh').read()
assert c['command'] == ['/bin/sh', '/scripts/wrapper.sh'] and at['/scripts']['configMap']['name'] == 'upf-wrapper'
assert data('upf-wrapper') == {'wrapper.sh': own}
assert at['/verify']['configMap']['name'] == 'verify-pdu-types' and set(data('verify-pdu-types')) == {'start.sh', 'base.sh'}
env = {e['name']: e.get('value') for e in c['env']}
subnet, dnn = env['UPF_UE_IPV6_SUBNETS'], env['UPF_ETHERNET_TAP'].split('=')
smf = yaml.safe_load(data('nextgcore-configs')['smf.yaml'])['smf']
# The SMF writes its sessions down, for the time of the pod.
(c,) = pod('smf')['containers']
(at,) = [m['name'] for m in c['volumeMounts'] if m['mountPath'] == '/state']
assert {'name': 'NEXTGCORE_SMF_STATE_FILE', 'value': '/state/smf.state'} in c['env']
assert {'name': at, 'emptyDir': {}} in pod('smf')['volumes']
assert subnet in [s['subnet'] for s in smf['session']] and dnn == ['factory', 'tap0'] and smf['mtu'] == 1400
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
open(T + '/base.sh', 'w').write(data('verify-pdu-types')['base.sh'])
# cluster.py gives scenario.sh what the cluster has.
for file, cm in ('amf.yaml', 'nextgcore-configs'), ('smf.yaml', 'nextgcore-configs'), ('ue.yaml', 'nextgsim-configs'):
    open(f'{T}/{file}', 'w').write(data(cm)[file])
PY

# start.sh with an `ip` that only writes down what it gets, twice as after a restart of the container.
mkdir -p "${T}/sys/net/ipv6/conf/"{all,default} "${T}/ip"
printf '#!/bin/sh\necho "$*" >>"%s/ip.log"\ncase "$*" in "link show"*) [ -e "%s/there" ] ;; esac\n' "${T}" "${T}" >"${T}/ip/ip"
chmod +x "${T}/ip/ip"
printf '%s\n' '      set_proc_sys() { echo "$1 $2"; }' '        set_proc_sys net/ipv6/conf/all/disable_ipv6 1' '      echo the wrapper' >"${T}/small.sh"
start() { PATH="${T}/ip:${PATH}" WRAPPER="$1" OWN="${T}/own.sh" PROC_SYS="$2" sh "${here}/start.sh" 2>&1; }
first="$(start "${T}/small.sh" "${T}/sys")"
adds="$(grep -c ' add ' "${T}/ip.log")"
touch "${T}/there"; : >"${T}/ip.log"
second="$(start "${T}/small.sh" "${T}/sys")"
[[ "${first}" == "${second}" && "${first}" == *$'\nnet/ipv6/conf/all/disable_ipv6 0\nthe wrapper' && "${adds}" == 1 ]] \
  && ! grep -q ' add ' "${T}/ip.log" && [[ "$(cat "${T}/sys/net/ipv6/conf/all/disable_ipv6")" == 0 ]] \
  && ok "start.sh, and again" || nok "start.sh, and again: ${first} / ${second}"
grep -qF 'a kernel without IPv6' <<<"$(start "${T}/base.sh" "${T}/none")" && ok "a node without IPv6" || nok "a node without IPv6"
sed -i.bak 's/disable_ipv6 1/disable_ipv6 2/' "${T}/small.sh"
grep -qF 'has not the line that turns IPv6 off' <<<"$(start "${T}/small.sh" "${T}/sys")" && ok "another wrapper" || nok "another wrapper"
sh -n "${T}/own.sh" && ok "the wrapper of the base is still a script" || nok "the wrapper of the base is still a script"

perl - "${here}/frames.pl" <<'PL' && ok "frames.pl reads G-PDUs" || nok "frames.pl reads G-PDUs"
use strict; use warnings;
my $source = do { local (@ARGV, $/) = $ARGV[0]; <> };
$source =~ s/^my %modes.*//ms;    # without the run
@ARGV = ();
no warnings; eval $source . <<'TEST'; die $@ if $@;
sub is { $_[0] eq $_[1] or die "$_[0], not $_[1]\n" }
sub gtp { my ($qfi, $p) = @_; return pack('CCnNnCC', 0x34, 255, 8 + length $p, 7, 0, 0, 0x85) . pack('CCCC', 1, 0, $qfi, 0) . $p }
my $udp = pack 'nnnn', 5004, 6000, 8, 0;
my $four = pack('CCnnnCCn', 0x45, 0, 28, 0, 0, 64, 17, 0) . 'x' x 8 . $udp;
my $six = pack('NnCC', 6 << 28, 8, 17, 64) . 'x' x 32 . $udp;
is(gpdu(gtp(5, $four)), 'qfi=5 udp 5004 6000');
is(gpdu(gtp(6, $six)), 'qfi=6 udp 5004 6000');
is(gpdu(gtp(1, "\x45" x 12 . "\x88\xb5" . $four)), 'qfi=1 eth 88b5');
is(gpdu(gtp(1, 'x' x 12 . pack('nnH4', 0x8100, 0x6007, '88b7') . 'x' x 46)), 'qfi=1 vlan 7 88b7');
is(gpdu(gtp(1, 'x' x 5)), 'qfi=1 other');
is(gpdu(pack('CCnN', 0x30, 255, 28, 7) . $four), 'qfi=none udp 5004 6000');
defined gpdu(pack('CCnN', 0x30, 1, 0, 0)) and die "an Echo Request\n";
is(sprintf('%04x', checksum(pack 'H*', '0001f203f4f5f6f7')), '220d');    # RFC 1071
is(mac(bytes('02-00-00-00-00-1f')), '02:00:00:00:00:1f');
TEST
PL

export OVERLAY="${here}"
printf '#!/usr/bin/env bash\nexec python3 -S "%s/cluster.py" "$@"\n' "${here}" >"${T}/bin/kubectl"
# A wait of whole seconds passes at once.
printf '#!/usr/bin/env bash\n[[ "$1" != *.* ]] || exec /bin/sleep "$1"\n' >"${T}/bin/sleep"
chmod +x "${T}/bin/kubectl" "${T}/bin/sleep"
read -ra cases <<<"$(awk '!/^#/ && NF {print $1}' "${here}/cases.txt" | xargs)"
passes "${cases[@]}"
# After every run, good or bad, the SMF and the AMF have their configuration, the SMF reads no subscription, and the first UE is there again.
given_back() { cmp -s "$1/stub/smf.yaml" "${T}/smf.yaml" && { [[ ! -e "$1/stub/amf.yaml" ]] || cmp -s "$1/stub/amf.yaml" "${T}/amf.yaml"; } && python3 -c 'import json, sys
pods = json.load(open(sys.argv[1] + "/stub/state.json"))["pods"]
sys.exit([pods[n] for n in ("ue", "ue-1", "ue-2")] != [1, 0, 0] or json.load(open(sys.argv[1] + "/stub/state.json"))["udm"])' "$1"; }
given_back "${T}/good" && ok "all is as before" || nok "all is as before"
# The same for a run that is stopped while the SMF reads the subscription.
mkdir -p "${T}/stopped/stub"
PATH="${T}/bin:${PATH}" STUB="${T}/stopped/stub" FILES="${T}" FAULT=waits NAMESPACE=nextg-demo VERIFY_CASE=subscription \
  VERIFY_POLL=0 OUT="${T}/stopped" "${here}/scenario.sh" >"${T}/stopped/log" 2>&1 & stopped=$!
until [[ -e "${T}/stopped/stub/waits" ]] || ! kill -0 "${stopped}" 2>/dev/null; do /bin/sleep 0.1; done
grep -q '"udm": true' "${T}/stopped/stub/state.json" && was_on=yes || was_on=no
kill -TERM "${stopped}"
: >"${T}/stopped/stub/go"
wait "${stopped}"
[[ "${was_on}" == yes ]] && given_back "${T}/stopped" && ok "a run that is stopped" || { nok "a run that is stopped"; cat "${T}/stopped/log"; }
python3 - "${T}/good/scenario" <<'PY' && ok "the settings of the SMF and the UEs" || nok "the settings of the SMF and the UEs"
import sys, yaml
read = lambda name: yaml.safe_load(open(f'{sys.argv[1]}/{name}'))
base, types, proxies, udm = (read(n + '.yaml')['smf'] for n in ('smf', 'smf-types', 'smf-proxies', 'smf-udm'))
want = [{'dnn': 'internet', 'allowed': ['IPV4V6']}, {'dnn': 'factory', 'allowed': ['ETHERNET']}]
assert types == dict(base, pdu_session_types=want), types
assert proxies == dict(types, ethernet=[{'dnn': 'factory', 'arp_proxy': True, 'nd_proxy': True}]), proxies
assert udm == dict(base, pdu_session_types=[want[0], {'dnn': 'factory', 'allowed': ['IPV4V6', 'ETHERNET']}]), udm
types['pdu_session_types'].append({'dnn': 'ims', 'allowed': ['IPV4V6']})
assert read('smf-no-ims.yaml')['smf'] == types
assert read('smf-ims.yaml')['smf'] == dict(types, ims=[{'dnn': 'ims', 'p_cscf': ['192.0.2.20', '2001:db8:20::20', '192.0.2.21']}])
amf = read('amf.yaml')
assert read('amf-voice.yaml') == dict(amf, amf=dict(amf['amf'], ims_voice_over_ps=True)) and 'ims_voice_over_ps' not in amf['amf']
ue = read('ue-2.yaml')
assert '999700000000202' in str(ue['supi']) and ue['sessions'] == [
    {'type': 'Ethernet', 's_nssai': {'sst': 1}, 'apn': 'factory', 'is_emergency': False}], ue['sessions']
PY

# FAULT CASE TEXT: with FAULT (see cluster.py), CASE fails, and TEXT is what was seen.
cat >"${T}/faults" <<'FAULTS'
no-session ethernet ue-1 has no session
no-tunnel ethernet the SMF is not ready
no-address ethernet ue-1 does not take the address
no-capture ethernet no capture: no packet socket
mtu ethernet mtu=1400
no-ping-192.0.2.1 ethernet host=0
no-ping-192.0.2.12 ethernet ue-2=0
untagged-in ethernet vlan-up=0/3
untagged-out ethernet vlan-down=0/3
tagged-lost-in ethernet vlan-up=1/0
tagged-lost-out ethernet vlan-down=1/0
floods ethernet others=1
long-lost ethernet longest=0
long-passes ethernet longer=3
interface-stays ethernet released=no
never-bound ethernet-flow created=500
no-flow ethernet-flow up=default down=default other=default/default rule=none
sdap ethernet-flow up=new down=new
out-on-default ethernet-flow up=default down=default other=default/default rule=yes
all-in-flow ethernet-flow other=default/new
no-rule ethernet-flow down=new other=default/default rule=none
other-rule ethernet-flow down=new other=default/default rule=none
rule-down-only ethernet-flow down=new other=default/default rule=none
rule-unconfirmed ethernet-flow rule=unconfirmed
no-state ethernet-flow rule=unreadable
mixed-taken ethernet-flow mixed=201/ flows=2
other-cause ethernet-flow mixed=400/OTHER
mixed-changes ethernet-flow flows=3
no-route ipv6-session route=;
no-prefix ipv6-session link-local=1 global=0
ipv4-too ipv6-session ipv6: link-local=1 global=1 ipv4=1
no-ipv4 ipv6-session ipv4v6: link-local=1 global=1 ipv4=0
no-ping-2001:db8:46::1 ipv6-session host=0
no-ping-10.45.0.1 ipv6-session host-ipv4=0
interface-stays ipv6-session ue-1 keeps its interface
rules-stay ipv6-session rules=1/1
silent arp-proxy on: answer=none
other-answer arp-proxy answer=02:00:00:00:00:99
never-answers arp-proxy on: answer=ue-1 state=CM-CONNECTED by-upf=0
nothing-learned arp-proxy on: answer=ue-1 state=CM-CONNECTED by-upf=0
paged-too arp-proxy on: answer=ue-1 state=CM-CONNECTED by-upf=1
not-counted arp-proxy on: answer=ue-1 state=CM-IDLE by-upf=0
always-answers arp-proxy off: answer=ue-1 state=CM-IDLE by-upf=1
not-paged arp-proxy off: answer=none state=CM-IDLE
stays-connected arp-proxy ue-1 does not stay idle
no-ping-fe80::11 nd-proxy host=0
no-ping-fe80::1 nd-proxy ue=0
never-answers nd-proxy answer=ue-1 state=CM-CONNECTED by-upf=0
paged-too nd-proxy answer=ue-1 state=CM-CONNECTED by-upf=1
no-objection nd-proxy refused=no state=CM-IDLE
dad-answered-by-upf nd-proxy refused=yes state=CM-IDLE by-upf=1
never-bound ipv6-flow created=500
no-ipv6-binding ipv6-flow ipv6: created=500
sdap ipv6-flow up=new down=new
out-on-default ipv6-flow up=default down=default other=default/default rule=yes
all-in-flow ipv6-flow other=default/new
no-rule ipv6-flow down=new other=default/default rule=none
other-rule ipv6-flow down=new other=default/default rule=none
rule-down-only ipv6-flow down=new other=default/default rule=none
rule-unconfirmed ipv6-flow rule=unconfirmed
no-state ipv6-flow rule=unreadable
no-change ipv6-flow disabled=404
gate-open ipv6-flow disabled=200 down=new
all-stopped ipv6-flow disabled=200 down=none other=none
stays-off ipv6-flow enabled=200 down=none
no-set-env subscription the SMF is not ready
sm-data-type subscription sm-data: IPV4V6
sm-data-limits subscription address=no tag=;
no-limits subscription other-tag=1/3
nothing-up subscription right=1/0
any-tag subscription other-tag=1/3
no-tag-passes subscription no-tag=1/3
any-address subscription other-address=1/3
nothing-down subscription down=0/0
any-tag-down subscription down-other-tag=1/3
not-told subscription told=no
changes-at-once subscription told=yes old=1/0 new=1/3
interface-stays subscription ue-1 keeps its interface
old-limits subscription again: old=1/3 new=1/0
any-type-Ipv4 subscription ipv4= ethernet=28
any-type-Ethernet subscription ipv4=28 ethernet=;
other-refusal subscription type 9: refused=28
no-warning subscription warnings=0
named subscription named=2
one-session ims ue-1 has not its 4 sessions
no-voice ims on: voice=not supported udm=HOMOGENEOUS_NON_SUPPORT tads=false
udm-not-told ims on: voice=supported udm=absent tads=true
no-tads ims on: voice=supported udm=HOMOGENEOUS_SUPPORT tads=false
no-answer ims on: voice=supported udm=unreadable tads=unreadable
no-restart-amf ims on: voice=not supported udm=absent tads=false
other-order ims /192.0.2.20,192.0.2.21,2001:db8:20::20/
any-version ims p-cscf=192.0.2.20,2001:db8:20::20,192.0.2.21/192.0.2.20,
any-dnn ims /192.0.2.20,192.0.2.21 working=4; without ims
no-data ims /none working=3; without ims: voice=absent p-cscf=absent working=3
no-prefix ims /none working=3; without ims
always-shown ims without ims: voice=supported p-cscf=192.0.2.20,
roamer-voice ims other PLMN: voice=supported udm=HOMOGENEOUS_SUPPORT tads=true
roamer-told ims other PLMN: voice=not supported udm=HOMOGENEOUS_SUPPORT tads=false
always-voice ims off: voice=supported udm=absent tads=true
always-told ims off: voice=not supported udm=HOMOGENEOUS_NON_SUPPORT
kept-addresses ims tads=false p-cscf=192.0.2.20/none/192.0.2.20/none
FAULTS
ahead < <(while read -r fault name _; do echo "fault-${fault}-${name}|${name}|${fault}"; done <"${T}/faults")
while read -r fault name text; do
  d="fault-${fault}-${name}"
  grep "^FAIL ${name}: " "${T}/${d}/log" | grep -qF -- "${text}" && given_back "${T}/${d}" \
    && ok "${fault}: ${name} fails" || { nok "${fault}: ${name}"; cat "${T}/${d}/log"; }
done <"${T}/faults"
stops_all <<'STOPS'
no-tap|the UPF has no TAP device
no-nr-cli|the gNB does not get nr-cli
restarted|containers restarted, or are not there: amf=0 gnb=0 pcf=0 smf=0 upf=1
gone-pcf|containers restarted, or are not there: amf=0 gnb=0 smf=0 upf=0
STOPS
# The last case leaves no UE behind, another one does.
run ue-restarted arp-proxy ue-restarted && nok "a UE that restarted" \
  || { grep -q 'containers restarted, or are not there: .* ue=1 ' "${T}/ue-restarted/log" && ok "a UE that restarted" || { nok "a UE that restarted"; cat "${T}/ue-restarted/log"; }; }
finish
