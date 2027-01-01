#!/usr/bin/env bash
# Self-tests of verify-charging-aaa, no cluster (CI runs every overlay's):
#   1. the render: what scenario.sh starts and changes is there, and nothing has more rights than
#      in the base;
#   2. chf.pl over HTTP/2, aaa.pl against a RADIUS client, and net.pl between two processes here;
#   3. scenario.sh against cluster.py, a kubectl with a small model of the SMF, the UPF, the PCF,
#      the CHF and the DN-AAA server: every case passes, and each deviation fails its case with what was seen.
# Needs kubectl (kustomize only), curl with HTTP/2, perl, and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
T = sys.argv[1]
docs = [d for d in yaml.safe_load_all(open(T + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
pod = lambda name: get('Deployment', name)['spec']['template']['spec']
data = lambda name: get('ConfigMap', name)['data']
paths = lambda p: sorted(v['hostPath']['path'] for v in p['volumes'] if 'hostPath' in v)
for name, base in ('ue-1', 'ue'), ('gnb-2', 'gnb'):
    d, p, b = get('Deployment', name), pod(name), pod(base)
    (c,), (o,) = p['containers'], b['containers']
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0 and c['image'] == o['image'], name
    assert c.get('securityContext') == o.get('securityContext') and paths(p) == paths(b), name
    assert not p.get('hostNetwork') and not p.get('securityContext'), name
assert data('verify-charging-aaa-sim') == {'ue-1.yaml': '', 'gnb-2.yaml': ''}
p = pod('chf')
(c,) = p['containers']
assert c['command'] == ['perl', '/verify/chf.pl'] and set(data('verify-charging-aaa')) == {'aaa.pl', 'chf.pl'}
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}} and not paths(p)
s = get('Service', 'chf')['spec']
assert s.get('type', 'ClusterIP') == 'ClusterIP' and [q['port'] for q in s['ports']] == [8000]
# The DN-AAA server is started when it has its Secret; the others start without it.
secret = lambda p: next(v['secret'] for v in p['volumes'] if v.get('secret', {}).get('secretName') == 'verify-dn-aaa')
keys = lambda p: [i['key'] for i in secret(p)['items']]
p = pod('aaa')
(c,) = p['containers']
assert get('Deployment', 'aaa')['spec']['replicas'] == 0 and c['command'] == ['perl', '/verify/aaa.pl'] and not paths(p)
assert c['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert keys(p) == ['shared', 'identity', 'password'] and not secret(p).get('optional')
assert keys(pod('smf')) == ['shared'] and keys(pod('ue-1')) == ['password', 'wrong']
assert secret(pod('smf'))['optional'] and secret(pod('ue-1'))['optional']
assert not any(d['kind'] == 'Secret' and d['metadata']['name'] == 'verify-dn-aaa' for d in docs)
(c,) = pod('smf')['containers']
assert {'name': 'NEXTGCORE_SMF_STATE_FILE', 'value': '/state/smf.state'} in c['env']
assert {'name': 'state', 'emptyDir': {}} in pod('smf')['volumes'] and pod('smf')['securityContext']['fsGroup']
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
# cluster.py gives scenario.sh what the cluster has.
for file, cm in ('smf.yaml', 'nextgcore-configs'), ('ue.yaml', 'nextgsim-configs'), ('gnb.yaml', 'nextgsim-configs'):
    open(f'{T}/{file}', 'w').write(data(cm)[file])
PY

# chf.pl: what it answers, that it writes no subscriber and no token, and its own request, for
# which a second chf.pl is the SMF: it answers 404, as the path is none of a CHF.
# Kubernetes sets <SERVICE>_PORT in every pod: neither script may take its port from there.
export CHF_PORT=tcp://10.0.0.1:8000 AAA_PORT=tcp://10.0.0.1:1812 AAA_SMF_PORT=tcp://10.0.0.1:3799
port=$((20000 + RANDOM % 9000))
until ! (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null && ! (exec 3<>"/dev/tcp/127.0.0.1/$((port + 1))") 2>/dev/null; do port=$((port + 2)); done
echo '{"grants": [{"grantedUnit": {"totalVolume": 1000000}, "volumeQuotaThreshold": 200000}]}' >"${T}/plan"
VERIFY_CHF_PORT="${port}" CHF_PLAN="${T}/plan" perl "${here}/chf.pl" >"${T}/chf.log" 2>&1 &
chf=$!
VERIFY_CHF_PORT="$((port + 1))" CHF_PLAN="${T}/none" perl "${here}/chf.pl" >"${T}/smf.log" 2>&1 &
smf=$!
trap 'kill "${chf}" "${smf}" 2>/dev/null; rm -rf "${T}"' EXIT
said() { local _; for _ in {1..100}; do grep -qE -- "$1" "${T}/chf.log" && return; sleep 0.1; done; return 1; }
charge() { curl -s --max-time 5 --http2-prior-knowledge -w ' %{http_code}\n' "http://127.0.0.1:${port}/nchf-convergedcharging/v3/chargingdata$1" -d "$2"; }
said '^plan$'
used='"multipleUnitUsage": [{"ratingGroup": 1, "requestedUnit": {}, "usedUnitContainer": [{"localSequenceNumber": 1, "totalVolume": 800000,
  "quotaManagementIndicator": "ONLINE_CHARGING", "triggers": [{"triggerType": "QUOTA_THRESHOLD"}]}]}]'
{
  charge '' '{"invocationSequenceNumber": 1, "subscriberIdentifier": "imsi-999700000000301", "notifyUri": "http://127.0.0.1:'"$((port + 1))"'/a-token", "multipleUnitUsage": [{"ratingGroup": 1, "requestedUnit": {}}]}'
  charge /1/update '{"invocationSequenceNumber": 2, "triggers": [{"triggerType": "QUOTA_THRESHOLD"}], '"${used}"'}'
  charge /1/update '{"invocationSequenceNumber": 2, "triggers": [{"triggerType": "QUOTA_THRESHOLD"}], '"${used}"'}'
  charge /2/update '{"invocationSequenceNumber": 2}'
  echo '{"down": 1}' >"${T}/plan"; said '^down$'
  charge /1/release '{"invocationSequenceNumber": 3}'
  echo '{"notify": 1}' >"${T}/plan"; said '^asked'
  charge /1/release '{"invocationSequenceNumber": 3}'
  echo '{"notify": 1, "id": 2}' >"${T}/plan"; sleep 1
} >"${T}/answers"
diff - "${T}/answers" <<'WANT' && ok "chf.pl answers" || nok "chf.pl answers"
{"invocationSequenceNumber":1,"invocationTimeStamp":null,"multipleUnitInformation":[{"grantedUnit":{"totalVolume":1000000},"ratingGroup":1,"resultCode":"SUCCESS","volumeQuotaThreshold":200000}]} 201
{"invocationSequenceNumber":2,"invocationTimeStamp":null,"multipleUnitInformation":[{"ratingGroup":1,"resultCode":"QUOTA_LIMIT_REACHED"}]} 200
{"invocationSequenceNumber":2,"invocationTimeStamp":null,"multipleUnitInformation":[{"ratingGroup":1,"resultCode":"QUOTA_LIMIT_REACHED"}]} 200
{"cause":"CHARGING_FAILED"} 404
 000
 204
WANT
diff - "${T}/chf.log" <<'WANT' && ok "chf.pl writes down what it gets" || nok "chf.pl writes down what it gets"
up
plan
create session=1 n=1 triggers=- asks=1
update session=1 n=2 triggers=QUOTA_THRESHOLD asks=1
used session=1 n=2 group=1 octets=800000 how=ONLINE_CHARGING why=QUOTA_THRESHOLD
again session=1 n=2
refused status=404
plan
down
plan
up
asked session=1 status=404
release session=1 n=3 triggers=- asks=-
plan
WANT
kill "${chf}" "${smf}"

# aaa.pl: MD5 and HMAC-MD5 with the values of RFC 1321 and RFC 2202, then as a server and as a client.
mkdir "${T}/secret"
printf 'a-shared-secret' >"${T}/secret/shared"; printf 'someone@office' >"${T}/secret/identity"; printf 'a-password' >"${T}/secret/password"
echo 'ambr=10,20 address=10.45.7.7 route=192.0.2.64/28' >"${T}/aaa.plan"
AAA_SECRETS="${T}/secret" AAA_PLAN="${T}/aaa.plan" VERIFY_AAA_PORT="${port}" VERIFY_AAA_SMF_PORT="$((port + 1))" perl "${here}/aaa.pl" >"${T}/aaa.log" 2>&1 &
aaa=$!
trap 'kill "${aaa}" 2>/dev/null; rm -rf "${T}"' EXIT
for _ in {1..50}; do grep -q ready "${T}/aaa.log" && break; sleep 0.1; done
perl - "${here}/aaa.pl" "${port}" "${T}/aaa.plan" >"${T}/aaa.txt" 2>&1 <<'PERL'
use strict; use warnings; use IO::Socket::INET;
my ($script, $port, $plan) = @ARGV;
require $script;
my $hex = sub { unpack 'H*', $_[0] };
print join(' ', map { $hex->(md5($_)) } '', 'message digest', '1234567890' x 8), "\n";
print join(' ', map { $hex->(hmac(@$_)) } ['Jefe', 'what do ya want for nothing?'], ["\xaa" x 80, 'Test Using Larger Than Block-Size Key - Hash Key First']), "\n";
my ($secret, $id, $server) = ('a-shared-secret', 0, IO::Socket::INET->new(Proto => 'udp', PeerAddr => '127.0.0.1', PeerPort => $port));
my $from;
my $read = sub { my ($s, $secs) = @_; vec(my $r = '', fileno $s, 1) = 1; select($r, undef, undef, $secs) or return; $from = recv $s, my $p, 4096, 0; $p };
my $ask = sub { my ($secret, @attributes) = @_;
    my $rest = join '', attribute(1, 'someone@office'), attribute(30, 'office'), attribute(44, '0A00000100000007'), @attributes;
    my ($head, $by) = (pack('CCn', 1, ++$id, 38 + length $rest), chr($id) x 16);
    send $server, $head . $by . attribute(80, hmac($secret, $head . $by . attribute(80, "\0" x 16) . $rest)) . $rest, 0;
    my $p = $read->($server, 1) // return;
    my $has = read_attributes($p);
    die 'not proven' unless is_proven($p, $has, $by, $secret) && md5(substr($p, 0, 4), $by, substr($p, 20), $secret) eq substr $p, 4, 16;
    return [ord $p, $has];
};
my $name = attribute(79, pack('CCnC', 2, 1, 19, 1) . 'someone@office');
my $login = sub { my ($password) = @_;
    my (undef, $c) = @{ $ask->($secret, $name) // return 'none' };
    my ($eap_id, $value) = (ord(substr $c->{79}, 1, 1), substr $c->{79}, 6);
    my $a = $ask->($secret, attribute(24, $c->{24}), attribute(79, pack('CCnCC', 2, $eap_id, 22, 4, 16) . md5(chr $eap_id, $password, $value)));
    return join ' ', $a->[0], ord $a->[1]{79}, map { $hex->($a->[1]{$_} // '') } 8, 22, 26;
};
print $login->('a-password'), "\n", $login->('another'), "\n", $ask->('other', $name) ? 'answered' : 'none', "\n";
my $smf = IO::Socket::INET->new(Proto => 'udp', LocalAddr => '127.0.0.1', LocalPort => $port + 1) or die "$!";
my $plan_is = sub { open my $f, '>', $plan or die; print $f "$_[0]\n"; close $f };
for (['coa=2,6', 44], ['disconnect', 42], ['disconnect forged x', 41]) {
    my ($words, $code) = @$_;
    $plan_is->($words);
    my $p = $read->($smf, 5) // die 'nothing came';
    my $has = read_attributes($p);
    my $good = is_proven($p, $has, "\0" x 16, $secret) && md5(substr($p, 0, 4), "\0" x 16, substr($p, 20), $secret) eq substr $p, 4, 16;
    print join(' ', ord $p, $good ? 'proven' : 'not-proven', $has->{44}, abs(time - unpack 'N', $has->{55}) < 60 ? 'now' : 'then', $hex->($has->{26} // '')), "\n";
    next unless $good;
    send $smf, signed($code, ord(substr $p, 1, 1), substr($p, 4, 16), $secret, $code == 42 ? attribute(101, pack 'N', 503) : ()), 0, $from;
}
$plan_is->('silent');
select undef, undef, undef, 5;
print $login->('a-password'), "\n";
PERL
diff - "${T}/aaa.txt" <<'WANT' && ok "aaa.pl answers and asks" || nok "aaa.pl answers and asks"
d41d8cd98f00b204e9800998ecf8427e f96b697d7cb7938d525a2f31aaf161d0 57edf4a22be3c955ac49da2e2107b67a
750c783e6ab0b503eaa86e310a5db738 6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd
2 3 0a2d0707 3139322e302e322e36342f323820302e302e302e302031 000028af74150300073130204d62707300073230204d627073
3 4   
none
43 proven 0A00000100000007 now 000028af741303000632204d627073000636204d627073
40 proven 0A00000100000007 now 
40 not-proven 0A00000100000007 now 
none
WANT
diff - "${T}/aaa.log" <<'WANT' && ok "aaa.pl writes down no identity, secret or password" || nok "aaa.pl writes down no identity, secret or password"
ready
identity user=known dnn=office
challenge
md5 user=known dnn=office
accept
identity user=known dnn=office
challenge
md5 user=known dnn=office
reject
dropped
coa answer=ack
disconnect answer=nak:503
disconnect answer=none
identity user=known dnn=office
unanswered
WANT
kill "${aaa}"

# net.pl, with other ports and without the interface of a session.
export NET_ADDRESSES=127.0.0.1,127.0.0.1,127.0.0.1 NET_PORT_SHIFT="$((port + 10))" NET_IFACE=- NET_PID="${T}/net.pid"
net() { perl - "$@" <"${here}/net.pl" 2>&1; }
for _ in {1..20}; do
  [[ "$(net hosts)" != ready ]] || break
  NET_PORT_SHIFT=$((20000 + RANDOM % 9000))
done
trap 'net stop; rm -rf "${T}"' EXIT
{
  net send a 1 300 1000 5004; net send a 302 310 1000 5005; sleep 0.5; net report a; net report b
  net get web.example 80; net get page.example 8080; net get nobody.example 80; net lookup page.example
  net open 127.0.0.1 443; net open 127.0.0.1 444; net ask 127.0.0.1 1; net behind 127.0.0.1; net ask 127.0.0.1 3; net stop; sleep 0.5; net open 127.0.0.1 443
} | xargs >"${T}/net.txt"
[[ "$(cat "${T}/net.txt")" == "sent 300 sent 9 309 300 0 0 200 200 none 127.0.0.1 yes no 0 ready 3 no" ]] \
  && ok "net.pl" || nok "net.pl: $(cat "${T}/net.txt")"
trap 'rm -rf "${T}"' EXIT

printf '#!/usr/bin/env bash\nexec python3 -S "%s/cluster.py" "$@"\n' "${here}" >"${T}/bin/kubectl"
printf '#!/usr/bin/env bash\n:\n' >"${T}/bin/sleep"
chmod +x "${T}/bin/kubectl" "${T}/bin/sleep"
read -ra cases <<<"$(awk '!/^#/ && NF {print $1}' "${here}/cases.txt" | xargs)"
passes "${cases[@]}"
# After every run, good or bad, all is as before: the configuration, the pods and the addresses.
given_back() {
  local f
  for f in smf.yaml gnb.yaml; do [[ ! -e "$1/stub/${f}" ]] || cmp -s "$1/stub/${f}" "${T}/${f}" || return 1; done
  [[ ! -s "$1/stub/ue-1.yaml" ]] || return 1
  python3 -c 'import json, sys
s = json.load(open(sys.argv[1] + "/stub/state.json"))
sys.exit([s["pods"].get(n, 0) for n in ("ue", "ue-1", "gnb-2", "aaa")] + [s["hosts"], s["env"], s["secret"]] != [1, 0, 0, 0, 0, "", None])' "$1"
}
given_back "${T}/good" && ok "all is as before" || nok "all is as before"
python3 - "${T}/good/scenario" <<'PY' && ok "the settings of the SMF, the gNBs and the UE" || nok "the settings of the SMF, the gNBs and the UE"
import sys, yaml
read = lambda name: yaml.safe_load(open(f'{sys.argv[1]}/{name}.yaml'))
base, offline, online = (read(n)['smf'] for n in ('smf', 'smf-offline', 'smf-online'))
base = dict(base, dns=['192.0.2.53'])
assert offline == dict(base, charging={'chf': 'http://chf:8000', 'volume_limit_bytes': 1000000}), offline
server = {'address': '10.0.0.9', 'secret_file': '/dn-aaa/shared'}
assert read('smf-aaa')['smf'] == dict(base, secondary_authentication=[{'dnn': 'office', 'when': 'always', 'dynamic_authorization': True, 'timeout_ms': 1000,
    'attempts': 2, 'servers': [server]}])
subscribed = read('smf-aaa')
subscribed['smf']['secondary_authentication'][0]['when'] = 'subscribed'
assert read('smf-aaa-subscribed') == subscribed
assert online == dict(base, charging={'chf': 'http://chf:8000', 'default_rating_group': 9, 'redirect_addresses': ['192.0.2.10'],
    'filter_lists': {'top-up': ['permit out 6 from 192.0.2.10 8080 to assigned']}}), online
gnb, one, two = (read(n) for n in ('gnb', 'gnb-1', 'gnb-2'))
assert one == dict(gnb, handover_neighbours=[{'nci': 0x30, 'tac': 1}]) and gnb['nci'] == 0x10
assert two == dict(gnb, nci=0x30, sim_position={'x': 120, 'y': 0, 'z': 0}, handover_neighbours=[{'nci': 0x10, 'tac': 1}])
assert '999700000000301' in str(read('ue-1')['supi'])
PY
! grep -rlE 'charging-notify|a-token' "${T}/good" >/dev/null && ok "no URI with a token is kept" || nok "no URI with a token is kept"
# Of the secret, the passwords and the identity nothing is kept, and the directory for them is gone.
[[ "$(grep -c . "${T}/good/stub/secrets")" == 4 ]] && ! grep -rqFf "${T}/good/stub/secrets" "${T}/good/scenario" "${T}/good/log" \
  && ok "no secret, password or identity is kept" || nok "no secret, password or identity is kept"

# FAULT CASE TEXT: with FAULT (see cluster.py), CASE fails, and TEXT is what was seen.
cat >"${T}/faults" <<'FAULTS'
no-session no-chf ue-1 has no session
no-sm-data no-chf the UDR does not take the policy data: 503
not-counted no-chf not-charged=1 counted=no
warns-twice no-chf not-charged=2
charged-anyway no-chf sessions=0/1
chf-not-asked offline the CHF got no session
no-handover offline ue-1 does not come to gnb-2
no-cell offline cell-change=no
no-limit offline volume-limit=0
number-lost offline numbers=gap
charged-too-much offline used=2604000/2600000
again-as-new offline used=3200000/2600000
interface-stays offline ue-1 keeps its interface
no-release offline the CHF got no release
stops-without-chf offline-away the CHF hears of nothing afterwards
never-back offline-away the CHF hears of nothing afterwards
usage-lost offline-away used=1700000/2700000
plan-ignored offline-away the CHF does not go away
no-threshold online thresholds=0 exhausted=3
quota-added online passed=3000
gap online in-a-row=no
goes-on online passed=5000
dropped-is-counted online used=
how online how=OFFLINE_CHARGING used=all
asked-404 online asked=404
asks-nothing online again=0
no-web redirect with a quota: web=none https=no
no-redirect redirect after it: web=none page=200
other-page redirect web=302:http://page.example:8080/x
no-page redirect page=none
https-passes redirect https=yes; after a restart
smf-stays redirect the SMF does not start again
lost-at-restart redirect after a restart: web=none page=none
open-after-restart redirect after a restart: web=200
still-online redirect offline-usage=no
web-passes restrict after it: web=200
dns-passes restrict dns=192.0.2.80
no-page restrict page=none
https-passes restrict page=200 https=yes
still-online restrict offline-usage=no
no-bdt transfer-policy the UDR does not take the transfer policy: 400
auth-swapped transfer-policy created=201 auth=TP_NOT_KNOWN; unknown: created=201 auth=none
no-group-at-pcf transfer-policy in the window: 5004:none
unknown-is-used transfer-policy 5005:77
policy-stays transfer-policy after it: 5004:77
group-stays transfer-policy group-77=200000 others=0
group-not-used transfer-policy group-77=0 others=200000
no-secret aaa-accept no Secret for the DN-AAA server
no-server aaa-accept the DN-AAA server does not start
not-asked aaa-accept in the request: server=none smf=none ue=none passed=20/20
asked-for-all aaa-accept ue-1 has no session: server=none smf=none
asks-twice aaa-accept when asked: server=dropped,identity
no-eap-result aaa-accept smf=accepted ue=none
result-not-counted aaa-accept counted=0
asked-for-all aaa-subscribed not asked for: server=identity,challenge
not-asked aaa-subscribed asked for: server=none smf=none
text-is-yes aaa-subscribed ue-1 gets no reject: server=identity
text-is-no aaa-subscribed ue-1 gets no reject: server=none
other-refusal aaa-subscribed cause=29
left-at-upf aaa-subscribed at-upf=1 warned=yes
no-warning aaa-subscribed warned=no
names-subscriber aaa-subscribed warned=with-the-subscriber
any-password aaa-wrong-password ue-1 gets no reject: server=identity,challenge,md5,accept
no-eap-result aaa-wrong-password smf=rejected ue=none
other-cause aaa-wrong-password cause=26
left-at-upf aaa-wrong-password at-upf=1
result-not-counted aaa-wrong-password counted=no
accepted-without aaa-no-credentials ue-1 gets no reject
not-asked aaa-no-credentials ue-1 gets no reject
open-without-server aaa-silent ue-1 gets no reject: server=identity,unanswered smf=no_server
left-at-upf aaa-silent at-upf=1
not-authorized aaa-authorizes address=10.45.0.2/24
no-route aaa-authorizes behind=0/5
nak aaa-authorizes answer=nak:503 now=none passed=2000
ack-alone aaa-authorizes answer=ack now=none passed=2000
not-at-upf aaa-authorizes now=2,6 passed=2000
all-stopped aaa-authorizes now=2,6 passed=0
upf-short-bucket aaa-authorizes now=2,6 passed=160
takes-forged aaa-ends wrong secret: answer=ack not-proven=0
result-not-counted aaa-ends not-proven=0
nak aaa-ends answer=nak:503 and ue-1 keeps its session
ack-alone aaa-ends answer=ack and ue-1 keeps its session
left-at-upf aaa-ends cause=29 at-upf=1
address-kept aaa-ends again: address=10.45.0.3
FAULTS
# Some at a time: JOBS, or 4.
running=0
while read -r fault name _; do
  run "fault-${fault}-${name}" "${name}" "${fault}" &
  running=$((running + 1))
  ((running % ${JOBS:-4})) || wait
done <"${T}/faults"
wait
while read -r fault name text; do
  d="fault-${fault}-${name}"
  grep "^FAIL ${name}: " "${T}/${d}/log" | grep -qF -- "${text}" && given_back "${T}/${d}" \
    && ok "${fault}: ${name} fails" || { nok "${fault}: ${name}"; cat "${T}/${d}/log"; }
done <"${T}/faults"
# Whoever polices the new rate, the gNB or the UPF alone, the case passes.
run upf-alone aaa-authorizes gnb-polices-nothing && ok "the UPF alone holds the new rate" \
  || { nok "the UPF alone holds the new rate"; cat "${T}/upf-alone/log"; }
stops no-dataplane "the UPF has no data plane"
stops no-hosts "no servers in the data network: no port 53"
stops restarted "containers restarted"
finish
