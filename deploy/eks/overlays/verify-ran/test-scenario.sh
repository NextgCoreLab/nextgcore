#!/usr/bin/env bash
# Self-tests of verify-ran, no cluster (CI runs every overlay's):
#   1. the render: what scenario.sh starts and changes is there, nothing is published;
#   2. each line of lines.txt is in the source of its program. Those of nextgsim are looked up
#      only with NEXTGSIM_SRC, a checkout of it;
#   3. wire.pl and pws.py by themselves;
#   4. scenario.sh against cluster.py, a kubectl with a small model of the gNB and the UE behind
#      it: every case passes, and each deviation fails its case with what was seen.
# Needs kubectl (kustomize only), perl, and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" "${here}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
T, here = sys.argv[1:]
docs = [d for d in yaml.safe_load_all(open(T + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
pod = lambda name: get('Deployment', name)['spec']['template']['spec']
for name in ('gnb', 'gnb2', 'ue'):
    d, p = get('Deployment', name + '-ran'), pod(name + '-ran')
    (c,), (base,) = p['containers'], pod(name.rstrip('2'))['containers']
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0
    assert p['shareProcessNamespace'] and not p.get('hostNetwork') and c['image'] == base['image'] and c['name'] == name
assert pod('amf')['shareProcessNamespace']
assert {'name': 'SMF_UDM', 'value': '1'} in pod('smf')['containers'][0]['env'] # or it does not ask the UDM
for name in ('gnb-ran', 'gnb2-ran'):
    s = get('Service', name)['spec']
    assert s['clusterIP'] == 'None' and s['selector'] == get('Deployment', name)['spec']['selector']['matchLabels']
assert get('ConfigMap', 'verify-ran')['data'] == {'gnb.yaml': '', 'gnb2.yaml': '', 'ue.yaml': '', 'ues': '1'}
# The two gNBs differ in their names only.
assert yaml.dump(get('Deployment', 'gnb2-ran')).replace('gnb2', 'gnb') == yaml.dump(get('Deployment', 'gnb-ran'))
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
# cluster.py gives scenario.sh what the cluster has.
for file, cm in ('amf.yaml', 'nextgcore-configs'), ('smf.yaml', 'nextgcore-configs'), ('pcf.yaml', 'nextgcore-configs'), ('gnb.yaml', 'nextgsim-configs'), ('ue.yaml', 'nextgsim-configs'):
    open(f'{T}/{file}', 'w').write(get('ConfigMap', cm)['data'][file])
PY

python3 - "${here}" "${NEXTGSIM_SRC:-}" <<'PY' && ok "the lines are in the sources" || nok "the lines are in the sources"
import glob, re, sys
here, sim = sys.argv[1:]
core, text, missing = here + '/../../../../src/bins/nextgcore-', {}, []
def source(who):
    if who not in text:
        roots = [f'{core}{who}d'] if who not in ('ue', 'gnb') else [f'{sim}/nextgsim-{who}', f'{sim}/nextgsim-common']
        files = [f for r in roots for f in glob.glob(r + '/src/**/*.rs', recursive=True)]
        assert files, f'no source of {who}'
        text[who] = re.sub(r'\\\n\s*', '', '\n'.join(open(f).read() for f in files))
    return text[who]
for line in open(here + '/lines.txt'):
    if line.startswith('#') or (line.split()[0] in ('ue', 'gnb') and not sim):
        continue
    who, name, words = line.rstrip('\n').split(None, 2)
    if words not in source(who):
        missing.append(f'{who} {name}')
print('# not in the source:', ', '.join(missing) or 'none', '' if sim else '(those of nextgsim not looked up)')
sys.exit(bool(missing))
PY

# wire.pl by itself: what the sender makes, the receiver counts. The rest needs a packet socket.
perl "${here}/wire.pl" sink 2 25001 >"${T}/sink.txt" & sink=$!
until grep -q listening "${T}/sink.txt" || ! kill -0 "${sink}" 2>/dev/null; do sleep 0.1; done
perl "${here}/wire.pl" send 4 4 127.0.0.1 127.0.0.1 25001 >/dev/null
wait "${sink}"
awk -F= '/^mbits=/ {n = $2} END {exit !(n > 3 && n < 5)}' "${T}/sink.txt" && ok "wire.pl sends and counts 4 Mbit/s" \
  || { nok "wire.pl sends and counts 4 Mbit/s"; cat "${T}/sink.txt"; }
# The kernel can give tap several packets of a flow as one.
python3 - "${here}" <<'PY' && ok "wire.pl takes joined packets apart" || nok "wire.pl takes joined packets apart"
import struct, subprocess, sys
def data(tsn, message, flags=3, ppid=60):
    return struct.pack('>BBHIHHI', 0, flags, 16 + len(message), tsn, 1, 0, ppid) + message + bytes(-len(message) % 4)
def sctp(*chunks, tag=7):
    return struct.pack('>HHII', 38412, 55475, tag, len(chunks)) + b''.join(chunks)
def gpdu(qfi, port):
    udp = struct.pack('>HHHH', 4000, port, 8, 0)
    ip = struct.pack('>BBHHHBBH', 0x45, 0, 28, 0, 0, 64, 17, 0) + bytes(8) + udp
    rest = bytes((0, 0, 0, 0x85, 1, 0, qfi, 0)) + ip
    return struct.pack('>BBHI', 0x34, 255, len(rest), 1) + rest
def said(port, *packets):
    out = subprocess.run(['perl', sys.argv[1] + '/wire.pl', 'read', str(port)], input=''.join(p.hex() + '\n' for p in packets),
                         stdout=subprocess.PIPE, check=True, text=True).stdout
    begin = f'in 10.0.0.1:{port} 10.0.0.2:55475 octets='
    assert all(line.startswith(begin) for line in out.splitlines()), out
    return [line[len(begin):].replace(' dscp=0', '') for line in out.splitlines()]
nas, setup, answer = b'\0\x04' + bytes(104), b'\0\x1d' + bytes(88), b'\x20\x1d' + bytes(37) # the first two as long as on a cluster
one, two, three = (f'ngap={k} hex={m.hex()}' for k, m in (('initiating/4', nas), ('initiating/29', setup), ('successful/29', answer)))
sack = struct.pack('>BBHIIHH', 3, 0, 16, 1, 9, 0, 0)
for got, want in (
        (said(38412, sctp(data(1, nas)), sctp(data(2, setup))), [f'136 {one}', f'120 {two}']),
        (said(38412, sctp(data(1, nas), data(2, setup))), [f'244 {one}', f'244 {two}']), # two chunks in one packet
        (said(38412, sctp(data(1, nas)) + sctp(data(2, setup))), [f'256 {one}', f'256 {two}']), # two packets that are joined
        (said(38412, sctp(sack) + sctp(data(1, answer)) + sctp(sack, data(2, setup))), [f'232 {three}', f'232 {two}']),
        (said(38412, sctp(data(1, nas)) + sctp(data(1, nas)) + sctp(data(2, setup))), [f'392 {one}', f'392 {two}']), # sent again
        (said(38412, sctp(data(1, nas[:50], 2)) + sctp(data(2, nas[50:], 1))), [f'164 {one}']), # a message in parts
        (said(38412, sctp(sack) + sctp(sack)), []),
        # Not certain, so not read: another association, a header without a chunk before it, a chunk that is cut.
        (said(38412, sctp(data(1, nas)) + sctp(data(2, setup), tag=8)), [f'256 {one}', '256 unread=120']),
        (said(38412, sctp() + sctp(data(1, nas))), ['148 unread=136']),
        (said(38412, sctp(data(1, nas)) + sctp(data(2, setup))[:-4]), [f'252 {one}', '252 unread=104']),
        (said(2152, gpdu(1, 4001) + gpdu(9, 4002), gpdu(5, 4003)),
         ['88 type=255 qfi=1 to=4001', '88 type=255 qfi=9 to=4002', '44 type=255 qfi=5 to=4003']),
        (said(2152, gpdu(1, 4001) + gpdu(9, 4002)[:-1]), ['87 type=255 qfi=1 to=4001', '87 unread=43']),
        (said(6001, b'abc'), ['3 hex=616263'])):
    assert got == want, (got, want)
PY
# Octets that the codec of nextgsim reads: a warning for TAC 1 of 999-70, and its cancellation.
python3 - "${here}" <<'PY' && ok "pws.py" || nok "pws.py"
import subprocess, sys
def ngap(*args):
    out = subprocess.run([sys.executable, sys.argv[1] + '/pws.py', *args], stdout=subprocess.PIPE, check=True).stdout
    return out.split(b'Content-Id: n2\r\n\r\n')[1].split(b'\r\n--ran--')[0].hex()
assert ngap('cancel', '0x1112', '0x3000', '1') == '0020001d000003002300021112005f00023000007a400a4000000099f907000001', ngap('cancel', '0x1112', '0x3000', '1')
written = ngap('write', '0x1112', '0x3000', '1', 'ran')
assert written.startswith('00330080880000070023000211') and '007b40560053' + '01' + '00720061006e' in written and written.endswith('06')
PY

export OVERLAY="${here}"
# A wait of whole seconds passes at once, on the clock of the runs.
cat >"${T}/bin/sleep" <<'STUB'
#!/usr/bin/env bash
[[ "$1" == *.* ]] && exec /bin/sleep "$1"
echo "$(($(cat "${STUB}/clock") + $1))" >"${STUB}/clock"
STUB
chmod +x "${T}/bin/sleep"
printf '#!/usr/bin/env bash\nexec python3 -S "%s/cluster.py" "$@"\n' "${here}" >"${T}/bin/kubectl"
chmod +x "${T}/bin/kubectl"
all="$(awk '!/^#/ && NF {print $1}' "${here}/cases.txt" | xargs)"
run good all && [[ "$(sed -nE 's/^PASS ([a-z0-9-]+): .*/\1/p' "${T}/good/log" | xargs)" == "${all}" ]] \
  && ok "every case passes" || nok "every case passes"
sed 's/^/# /' "${T}/good/log"
grep -qxF '[scenario] gnb-task-queues, after: ue-ran throttled in 7 of 80 periods, 3 receive buffer errors' "${T}/good/log" \
  && ok "the waits for the CPU" || nok "the waits for the CPU"
run nothing nothing && nok "an unknown case passed" \
  || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }
cmp "${T}/good/stub/amf.yaml" "${T}/amf.yaml" && cmp "${T}/good/stub/smf.yaml" "${T}/smf.yaml" \
  && cmp "${T}/good/stub/pcf.yaml" "${T}/pcf.yaml" \
  && ok "the NFs have their configurations back" || nok "the NFs have their configurations back"

# A case that ends in the middle, with the UPF off.
run left all upf-stays && nok "a case that ends in the middle passed"
[[ "$(sed -nE 's/^FAIL ([a-z0-9-]+): .*/\1/p' "${T}/left/log" | xargs)" == upf-loss ]] \
  && grep -qxF 'FAIL upf-loss: the UPF does not stop' "${T}/left/log" && grep -q '^PASS pcf-restart: ' "${T}/left/log" \
  && ok "an NF that a case leaves off is there for the next one" || { nok "an NF that a case leaves off"; cat "${T}/left/log"; }
# MongoDB refuses the first try to take a record back.
run once non-allowed-area record-kept-once && ok "what a case changes is taken back at the second try" \
  || { nok "what a case changes is taken back at the second try"; cat "${T}/once/log"; }

# A run that is stopped while the UE has a category and the PCF another configuration.
mkdir -p "${T}/stopped/stub"
echo 1000 >"${T}/stopped/stub/clock"
PATH="${T}/bin:${PATH}" STUB="${T}/stopped/stub" FILES="${T}" FAULT=waits NAMESPACE=nextg-demo VERIFY_CASE=rfsp-change \
  VERIFY_POLL=0 OUT="${T}/stopped" "${here}/scenario.sh" >"${T}/stopped/log" 2>&1 & stopped=$!
until [[ -e "${T}/stopped/stub/waits" ]] || ! kill -0 "${stopped}" 2>/dev/null; do /bin/sleep 0.1; done
cp "${T}/stopped/stub/pcf.yaml" "${T}/stopped/pcf-then.yaml"
kill -TERM "${stopped}"
: >"${T}/stopped/stub/go"
wait "${stopped}"
if ! cmp -s "${T}/stopped/pcf-then.yaml" "${T}/pcf.yaml" && cmp "${T}/stopped/stub/pcf.yaml" "${T}/pcf.yaml" \
  && python3 -c 'import json, sys; sys.exit(json.load(open(sys.argv[1]))["category"] is not False)' "${T}/stopped/stub/state.json"; then
  ok "a run that is stopped gives back the PCF and the category"
else
  nok "a run that is stopped gives back the PCF and the category"; cat "${T}/stopped/log"
fi

# FAULT CASE TEXT: with FAULT (see cluster.py), CASE fails, and TEXT is what was seen.
cat >"${T}/faults" <<'FAULTS'
+ue.auth-failure wrong-key failures=4
-ue.auth-rejected wrong-key rejected=0
secret wrong-key secrets=1
-gnb.overloaded overload overloaded=0
second.wait-time=1=1 overload wait-time=1 waited
impatient-ue overload waited=3
-gnb.not-overloaded overload stopped=0
-second.registered overload registered=0
unprotected-value congestion t3346=5
impatient congestion registrations=2
gnb.as-answer=3=INACTIVE as-security active=0 ping=3 active=0
-gnb.rekeyed as-security rekeyed=0
discards as-security failures=1
no-ping as-security ping=0
new-ran-id inactive-resume same-id=no
-ue.resume-fallback inactive-resume fallback=0
early-release inactive-resume released-after=70
-amf.old-connection old-connection released=0
one-stays-up old-connection deactivated=1
no-ping old-connection ping=0+0
stays-listed old-connection listed=yes
update-served old-connection goes-on=0 told=0 registered=1
-ue.network-dereg old-connection told=0
-ue.resumed inactive-paging resumed=0
-ue.default-nssai inactive-paging update=0
late-paging inactive-paging released-after=2
registration-barred access-barring at-registration=1
-ue.rrc-release access-barring idle: 0
-ue.barred access-barring barred=0 t390=wrong
long-t390 access-barring t390=wrong
one-silent access-barring ping=19
identity-1 access-barring identity-1=1
no-new-connection new-rrc-connection new=0 old-id-released=no
same-ran-id new-rrc-connection other-id=no
gnb.release-request=2=9 new-rrc-connection old-id-released=no
other-drb drb-setup-again drbs=4
reestablish drb-setup-again re-established=3
-gnb.path-switched path-switch-key ncc=none
old-ncc path-switch-key ue-ncc=0
up-unlimited ue-ambr up=19.8
down-unlimited ue-ambr down=19.8
no-dscp ue-ambr dscp=0
no-capture ue-ambr no capture
one-flow qos-rules flows=1
no-rates qos-rules rates=no
a-new-qfi qos-rules port-5001=2
all-to-new qos-rules port-5002=2
second-passes gtpu-extension-headers second=1
third-dropped gtpu-extension-headers third=0
no-notification gtpu-extension-headers notifications=0
+gnb.unknown-header gtpu-extension-headers errors=2
-gnb.path-down upf-loss down=0
-gnb.notify upf-loss notify=0
-gnb.drb-released upf-loss drb-released=0
no-delay satellite leo=4002 ping=5 delay=1.2-1.2
delay-stays satellite back=none ping=5 delay=240-1.2
ue-stays satellite moved=4002, as before
stays-near satellite geo=5328, as before
new-session satellite registered=2 released=1 session=other
no-ping satellite ping=0 delay=-
slow-loss amf-pause lost-after=1
gnb.ues-released=1=0 amf-pause released=0
one-less storm registered=199
timers storm timers=1
bad-list storm listed=invalid
gnb-dies gnb-task-queues gnb-restarts=1
ngap-down gnb-task-queues ngap-up=false
some-stay-away gnb-task-queues registered=280
no-text warnings text=no
shown-twice warnings shown=2
every-area warnings other-area=2
-amf.pws-answer warnings answers=0
-amf.pws-restart warnings restart=0
connected-update periodic-registration connected=3
early-update periodic-registration after=30
same-suci fresh-suci suci=1 registered=yes suci=1
synch sqn-restart synch-failures=
sqn-stays sqn-restart sqn=1,1,1
second-restart sqn-restart registered=yes registered=yes registered=no
slow-return network-rereg back-after=30
new-suci network-rereg protected=no
guti-stays network-rereg guti=yes
keys-stay network-rereg keys=yes
ue.session-failed=3=31 rereg-backoff refused=31
still-backs-off rereg-backoff requests=1
-ue.steering sor-upu steering=0
nssai-lost sor-upu new-slice=0
ack-refused sor-upu refused=2
type-kept session-type first=Ipv4v6
-ue.type-overridden session-type overridden=0
other-slice session-type third=Ipv4 overridden=2
ue.session-refused=2=38 session-type third=Ipv4 overridden=1
asks-early unknown-dnn-backoff requests=2
ue.session-failed=3=31 unknown-dnn-backoff cause=31
smf-refuses release-collision status=404
not-held release-collision status=204 commands=1 crossed=0
ue.release-command=3=36 release-collision commands=0
no-registration release-collision no registration of the SMF
registration-stays release-collision registrations=2
ims-only ursp components=no
ue.policy-rules=2=0 ursp rules=0
-ue.policy-reply ursp reply=0
t3502-missing t3502 sent=no
t3502-always t3502 without=yes
t3502-default t3502 after=never
exit-0 gnb-bind-failure exit=0
bind-unnamed gnb-bind-failure named=no
supi-taken config-checks refused=no
sent-anyway config-checks sent=1
-ue.unknown-key config-checks ue-warnings=0
-gnb.unknown-key config-checks gnb-warnings=0
restart config-checks containers restarted
no-handover n2-handover notified=0
-gnb2.ho-arrival n2-handover verified=0
ho-discards n2-handover failures=1
list-in-setup n2-handover in-setup=yes
no-list n2-handover in-request=no
n2-error n2-handover errors=1
-ue.moves cancel-for-release gnb2-ran is not stopped
-gnb.ho-required cancel-for-release no handover was asked for
-gnb.ho-interrupted cancel-for-release interrupted=0
-gnb.ho-cancelled cancel-for-release order=no
released-first cancel-for-release order=no
both-released cancel-for-release ping=0
a-new-drb qos-flows new-drb=1
-gnb.flows-remapped qos-flows remapped=0
ping-on-new qos-flows uplink=2
-gnb.path-switched qos-flows switched=0
switch-loses-flow qos-flows downlink=default+default
no-consumer location no consumer
last-known location current=false
target-half-asked location asked=1+0
still-in location presence=IN_AREA cell=000000030
old-cell location cell= ended
amf.location-control=2=other location asked=0+0
-ue.re-established srb2 re-established=no
-gnb.srb2 srb2 srb2=0
no-handover srb2 notified=0
tries-without-session srb2 re-establishing=1
not-taken forbidden-area applied=no
gnb-not-told forbidden-area told=no
setup-without forbidden-area in-setup=no
change-not-told forbidden-area applied=yes told=no
asks-anyway forbidden-area required=3
stays-forbidden forbidden-area notified=0
goes-anyway forbidden-area-amf refused=0
smf-asked forbidden-area-amf prepared=3
target-asked forbidden-area-amf requests=3
gnb.ho-failure=3=Unspecified forbidden-area-amf cause= prepared
not-taken rfsp-change 3: applied=no
index-not-told rfsp-change 3: applied=yes gnb=none pcf=3
pcf-not-told rfsp-change gnb=3 pcf=None
category-ignored rfsp-change category: gnb=4 pcf=4
subscribed-wins rfsp-change reported=yes gnb=5 pcf=7
-pcf.am-updated rfsp-change reported=no
category-stays rfsp-change without: gnb=7 pcf=7
gnb-silent rfsp-change unanswered=4
+ue.rrc-setup rfsp-change connections=2
loses rfsp-change lost=4
no-capture rfsp-change no capture
no-udr rfsp-change a subscriber keeps its category
gap forwarding lost=3
out-of-order forwarding reordered=7
-gnb2.forwarded forwarding forwarded=1
no-end-marker forwarding no-end-marker=2
long-gap no-forwarding lost=900
forwards-anyway no-forwarding forwarded=2
paged-at-both ng-removal at-the-first=1
-gnb.ng-removed ng-removal removed=0
-amf.ng-removed ng-removal agreed=0
asks-each-time non-allowed-area refused=3
paged-there non-allowed-area pages=3
-smf.paging-again non-allowed-area again=0
data-lost non-allowed-area arrived=0
keeps-associations pcf-restart lost=200
am-not-renewed pcf-restart applied=yes new=0 gnb=none
+amf.am-renewed pcf-restart new=2 gnb=3
index-not-told pcf-restart new=1 gnb=none pcf=3
sm-not-renewed pcf-restart session: new=0 ambr= ue=no pcf=404
smf.sm-renewed=4=1000000000 pcf-restart ambr=1000000000/20000000
-ue.ambr-changed pcf-restart ue=no pcf=200
category-ignored pcf-restart category: gnb=3 pcf=3
one-flow pcf-restart created=201 flows=1
+ue.rrc-setup pcf-restart connections=2
association-stays pcf-restart left: 404 200
record-kept non-allowed-area have not their records back
not-seeded config-checks the subscribers: seeded 12
FAULTS
fault_runs() { # each in a directory of its own, a few at a time
  local i=0 fault case _
  while read -r fault case _; do
    i=$((i + 1))
    run "fault-${i}" "${case}" "${fault}" </dev/null &
    ((i % ${JOBS:-4})) || wait
  done <"${T}/faults"
  wait
}
fault_runs
i=0
while read -r fault case text; do
  i=$((i + 1)) log="${T}/fault-${i}/log"
  if ! grep -q '^\[scenario\] PASS' "${log}" && grep -q '^\[scenario\] FAIL: ' "${log}" && grep -qF -- "${text}" "${log}"; then
    ok "${fault}: ${case} fails"
  else
    nok "${fault}: ${case} fails, ${text}"; cat "${log}"
  fi
done <"${T}/faults"
for c in ${all}; do
  grep -q " ${c} " "${T}/faults" || nok "no deviation for ${c}"
done
finish
