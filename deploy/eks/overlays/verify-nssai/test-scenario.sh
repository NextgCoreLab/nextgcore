#!/usr/bin/env bash
# Self-tests of verify-nssai, no cluster (CI runs every overlay's):
#   1. the render: what scenario.sh starts and changes is there, nothing is published, no node is
#      changed;
#   2. sbi.pl: header blocks of RFC 7541, and requests in pieces and out of order;
#   3. slices.py: a message of each kind that it reads;
#   4. scenario.sh against a stub kubectl with core.py behind it, which answers from the
#      configurations that scenario.sh writes: every case passes, and each deviation fails its cases
#      with what was seen.
# Needs kubectl (kustomize only), perl, and python3 with PyYAML.
# shellcheck disable=SC2015  # ok and nok never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify-test.sh
source "${here}/../../lib/verify-test.sh"

render
python3 - "${T}" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1] + '/render.yaml')) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
spec = lambda name: get('Deployment', name)['spec']['template']['spec']
one = lambda name: spec(name)['containers'][0]
for name in 'ue-nssai', 'nsacf':
    d = get('Deployment', name)
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0
    assert not any(spec(name).get(k) for k in ('hostNetwork', 'nodeSelector', 'hostPID'))
    paths = [v['hostPath']['path'] for v in spec(name)['volumes'] if 'hostPath' in v]
    assert paths == (['/dev/net/tun'] if name == 'ue-nssai' else [])
    assert not any(d['kind'] == 'Service' and d['metadata']['name'] == name for d in docs)
assert one('ue-nssai')['image'] == one('ue')['image'] and one('ue-nssai')['name'] == 'ue'
for name in 'gnb', 'nssf', 'smf':
    assert 'NET_RAW' in one(name)['securityContext']['capabilities']['add'], name
    assert name == 'gnb' or one(name)['securityContext']['runAsUser'] == 0, name
quotas = yaml.safe_load(get('ConfigMap', 'verify-nssai-nsacf')['data']['nsacf.yaml'])['nsacf']['slice_quotas']
assert [(q['sst'], q.get('plmn')) for q in quotas] == [(2, None), (1, {'mcc': '001', 'mnc': '01'})]
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
for of, names in ('nextgsim-configs', ('gnb', 'ue')), ('nextgcore-configs', ('amf', 'nssf')), ('verify-nssai-nsacf', ('nsacf',)):
    for f in names:
        open(f'{sys.argv[1]}/{f}.yaml', 'w').write(get('ConfigMap', of)['data'][f + '.yaml'])
PY

# --- sbi.pl --------------------------------------------------------------------------------------
# Its functions, without the socket, and what a client sends.
{
  sed '/^# AF_PACKET/,$d' "${here}/sbi.pl"
  cat <<'PERL'
sub is { my ($got, $want, $what) = @_; print $got eq $want ? "ok" : "no: $got", " $what\n" }
sub told { my ($h) = @_; join ' ', map { "$_=$h->{$_}" } sort keys %$h }
my $c = {};
# RFC 7541 C.4: three requests on one connection, in the Huffman code and with the table.
my $first = ':authority=www.example.com :method=GET :path=/ :scheme=http';
is(told(headers($c, pack 'H*', '828684418cf1e3c2e5f23a6ba0ab90f4ff')), $first, 'RFC 7541 C.4.1');
is(told(headers($c, pack 'H*', '828684be5886a8eb10649cbf')), "$first cache-control=no-cache", 'RFC 7541 C.4.2');
is(told(headers($c, pack 'H*', '828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf')),
    ':authority=www.example.com :method=GET :path=/index.html :scheme=https custom-key=custom-value', 'RFC 7541 C.4.3');

sub frame { my ($type, $flags, $id, $data) = @_; pack('CnCCN', 0, length $data, $type, $flags, $id) . $data }
sub text { my ($s) = @_; my $n = length $s; ($n < 127 ? chr $n : "\x7f" . chr($n - 127)) . $s }
my $query = 'nf-type=AMF&home-plmn-id=%7B%22mcc%22%3A%22001%22%7D';
my $select = "\x82\x04" . text("/nnssf-nsselection/v2/network-slice-information?$query");
my $create = "\x83\x04" . text('/nsmf-pdusession/v1/sm-contexts');
my $body = '{"supi":"imsi-1","sNssai":{"sst":5},"hplmnSnssai": {"sst":3}}';
my $sent = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . frame(4, 0, 0, '')
    . frame(1, 1, 1, substr $select, 0, 20) . frame(9, 4, 1, substr $select, 20)
    . frame(1, 4, 3, $create) . frame(0, 0, 3, substr $body, 0, 30) . frame(0, 1, 3, substr $body, 30)
    . frame(1, 4, 5, $create) . frame(0, 1, 5, '{"sNssai":{"sst":1}}')
    . frame(1, 5, 7, "\x82\x04" . text('/nnrf-disc/v1/nf-instances?q=1'));
my @seen;
{
    my $at = 0xFFFFFFF0; # it goes over the end of the sequence numbers
    segment('a:1', $at, 2, '');
    my @parts = map { [$at + 1 + $_, substr $sent, $_, 40] } map { 40 * $_ } 0 .. int(length($sent) / 40);
    $_->[0] &= 0xFFFFFFFF for @parts;
    segment('b:2', 7, 24, $sent); # it began before the capture
    segment('a:1', $_->[0], 24, $_->[1]) for @parts[1, 0, 1, 3, 2, 4 .. $#parts];
}
PERL
} >"${T}/sbi.pl"
perl "${T}/sbi.pl" 0 >"${T}/sbi.txt" 2>&1
while IFS= read -r line; do
  [[ "${line}" == ok* ]] && ok "sbi.pl: ${line#ok }" || nok "sbi.pl: ${line}"
done < <(head -3 "${T}/sbi.txt")
[[ "$(tail -n +4 "${T}/sbi.txt")" == 'select nf-type=AMF&home-plmn-id={"mcc":"001"}
create {"sst":5} {"sst":3}
create {"sst":1} none' ]] && ok "sbi.pl: requests in pieces" || { nok "sbi.pl: requests in pieces"; cat "${T}/sbi.txt"; }

# --- slices.py -----------------------------------------------------------------------------------
reads() { # LINE EXPECTED
  local got
  got="$(python3 "${here}/slices.py" <<<"$1")"
  [[ "${got}" == "$2" ]] && ok "slices.py: ${2:-nothing}" || nok "slices.py: '${got}', not '$2'"
}
nas() { # in|out PROCEDURE NAS: the line of wire.pl
  local n=$((${#3} / 2))
  printf '%s 10.0.0.2:38412 10.0.0.1:38412 dscp=0 ngap=initiating/%d hex=00%02x00%02x000001002600%02x%02x%s\n' \
    "$1" "$2" "$2" "$((n + 8))" "$((n + 1))" "${n}" "$3"
}
id=000d01000000000000000000000000
reads "$(nas out 15 "7e004179${id}2f0401010105")" 'request initial slices=1,5 default-configured=no'
reads "$(nas out 15 "7e00417a${id}5299f907000001922f09020102050200000a01")" 'request update slices=1:2,2/00000a:1 default-configured=yes'
reads "$(nas out 15 "7e00417a${id}2f0104")" 'unreadable procedure=15 IndexError'
reads "$(nas in 4 7e0201020304007e00443e)" 'reject cause=62'
reads "$(nas in 14 7e0201020304007e0042010115030205033106020503020201110411021103)" 'accept allowed=5:3 configured=5:3,2:1 rejected=2/area,3/area'
reads "$(nas in 14 7e0201020304007e00420101)" 'accept allowed=none configured=none rejected=none'
reads "$(nas in 14 7e0201020304007e0054)" ''
reads 'create {"sst":2,"sd":"00000A"} {"sst": 1}' 'session 2/00000a:1'
reads 'create {"sst":2} none' 'session 2'
reads 'in 10.0.0.1:38412 10.0.0.2:38412 octets=256 dscp=0 unread=120' 'unread octets=120 of 256'
reads 'create oops' 'unreadable request AttributeError'
reads 'select nf-type=AMF&slice-info-request-for-registration={"requestedNssai":[{"sst":2}],"defaultConfiguredSnssaiInd":true}&home-plmn-id={"mcc":"001","mnc":"01"}' \
  'query requested=2 default-configured=yes home=001-01'
reads 'select nf-type=AMF&slice-info-request-for-registration={}' 'query requested=none default-configured=no home=none'

# --- scenario.sh ---------------------------------------------------------------------------------
stub_kubectl <<'STUB'
core() { python3 "${CORE}/core.py" "$@" || { echo "core.py $1" >>"${STUB}/broken"; return 1; }; }
up() { # DEPLOYMENT: ue-nssai and nsacf are off at first
  local d=1; case "$1" in ue-nssai | nsacf) d=0 ;; esac
  [[ "$(cat "${STUB}/$1.replicas" 2>/dev/null || echo "${d}")" != 0 ]]
}
new_pod() { echo "$((1 + $(cat "${STUB}/$1.pod" 2>/dev/null || echo 0)))" >"${STUB}/$1.pod"; }
starts() { fault never-registers || core start; }
case "$*" in
  "get configmap "*) f="$*" f="${f##*.data.}"; cat "${FILES}/${f%%\\*}.yaml" ;;
  "patch configmap "*) fault stays && [[ "$3" == nextgcore-configs && "$*" != *nssai_mapping* && -e "${STUB}/state.json" ]] && exit 1
    patched "$@" ;;
  "get pod -l app.kubernetes.io/name=mongodb "*) echo mongodb-0 ;;
  *" mongosh "*) core subscriber "$*"; sed -nE "s/.*s\.imsi = '([0-9]+)'.*/seeded \1/p" <<<"$*" ;;
  "get pods -l app.kubernetes.io/name in "*)
    for a in ausf gnb nssf pcf smf udm udr; do echo "${a}=0 "; done
    fault restart && echo "amf=1 " || echo "amf=0 " ;;
  "get pods -l app.kubernetes.io/name="*) a="$*" a="${a#*name=}" a="${a%% *}"; if up "${a}"; then echo "pod/${a}-1"; fi ;;
  "scale deployment/"*) d="${2#deployment/}"; echo "${3#--replicas=}" >"${STUB}/${d}.replicas"; new_pod "${d}"
    if [[ "${d}" == ue-nssai ]]; then rm -f "${STUB}/state.json" "${STUB}/session" "${STUB}/rm-state"; ! up ue-nssai || starts; fi ;;
  "rollout restart deployment/"*) new_pod "${3#deployment/}" ;;
  "rollout status "*) ;;
  "logs deploy/"*) ;;
  "exec -i deploy/"*" -- perl - "*)
    cat >/dev/null
    nf="${3#deploy/}" at="$(cat "${STUB}/${3#deploy/}.pod" 2>/dev/null)"
    fault "no-capture-${nf}" && { echo "no packet socket: Operation not permitted"; exit 1; }
    [[ -n "${at}" ]] || { new_pod "${nf}"; at="$(cat "${STUB}/${nf}.pod")"; }
    # The UE that is there comes to the new cell.
    [[ "${nf}" != gnb ]] || ! up ue-nssai || fault no-update || touch "${STUB}/moving"
    of="${STUB}/capture-${nf}-${at}"
    : >>"${of}"
    from="$(wc -c <"${of}")"
    echo . >>"${STUB}/taps"
    [[ ! -e "${STUB}/moving" ]] || { core moves; rm "${STUB}/moving"; } &
    # What comes from now on, until the pod is another one.
    exec perl -e '$| = 1; my ($of, $from, $pod, $at) = @ARGV; open my $f, "<", $of or die; seek $f, $from, 0; print "tapping\n";
      while (1) { print while <$f>; seek $f, 0, 1; open my $p, "<", $pod; last if <$p> != $at; select undef, undef, undef, 0.03 }' \
      "${of}" "${from// /}" "${STUB}/${nf}.pod" "${at}" ;;
  "exec deploy/ue-nssai -c ue -- nr-cli --dump") echo ue0 ;;
  "exec deploy/ue-nssai -c ue -- nr-cli ue0 --exec status") echo "rm-state: \"$(cat "${STUB}/rm-state" 2>/dev/null || echo RM-DEREGISTERED)\"" ;;
  "exec deploy/ue-nssai -c ue -- nr-cli ue0 --exec deregister disable-5g") rm -f "${STUB}/rm-state" "${STUB}/session" ;;
  "exec deploy/ue-nssai -c ue -- nr-cli ue0 --exec enable-5gs") echo "Enabling 5GS services"; starts ;;
  *" ip -4 -o addr show "*) [[ ! -e "${STUB}/session" ]] || fault no-session || echo "3: uesimtun0 inet 10.45.0.7/16 scope global" ;;
  "exec deploy/upf -c upf -- ping "*" 10.45.0.7") fault no-ping && echo "10 packets transmitted, 0 received" || echo "10 packets transmitted, 9 received" ;;
  "exec deploy/nsacf -c nsacf -- curl "*"/slice-quotas/quota-"*) if up nsacf; then q="$*"; core counts "${q##*quota-}"; fi ;;
  *) echo "not known: $*" >&2; exit 1 ;;
esac
STUB
# A look waits for the captures that have begun, which go on beside the case, and for a UE that is on
# its way to another cell. A moment first, as the capture that is to begin may not have run yet.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
/bin/sleep 0.05
for _ in {1..1200}; do
  (($(cat "${OUT}"/scenario/*.wire 2>/dev/null | grep -c '^tapping') >= $(cat "${STUB}/taps" 2>/dev/null | wc -l))) \
    && [[ ! -e "${STUB}/moving" ]] && break
  /bin/sleep 0.05
done
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
export CORE="${here}"

settled() { # DIR: the base is as before, and nothing of the overlay runs
  local d="$1/stub" f
  [[ ! -e "${d}/broken" && "$(cat "${d}/ue.replicas" "${d}/amf.replicas" "${d}/ue-nssai.replicas" "${d}/nsacf.replicas" | xargs)" == "1 1 0 0" ]] || return 1
  for f in amf nssf gnb; do cmp -s "${d}/${f}.yaml" "${T}/${f}.yaml" || return 1; done
}
after_fault() { settled "$1"; }
passes home unserved update roamer same mapped
settled "${T}/good" && ok "the configurations and the UE of the base are back" || nok "the configurations and the UE of the base are back"

# With FAULT (see core.py and the stub) these cases fail and no other, and TEXT is what was seen.
fails_all <<'FAULTS'
not-configured|home unserved update roamer same mapped|accept allowed=1 configured=none rejected=none, query none; session=yes
nssf-not-told|unserved roamer same mapped|query requested=5 default-configured=no home=001-01
knows-itself|same mapped|accept allowed=2 configured=1,2 rejected=none, query none, session 2, ping=yes, counted 1 0
no-mapping|roamer same mapped|accept allowed=5 configured=5
smf-not-told|roamer same mapped|session 5, ping=yes
no-home-plmn|roamer same mapped|home=none
asks-at-home|home update|query requested=1 default-configured=yes home=none
asks-again|same|configured=none rejected=none, query requested=1 default-configured=no home=001-01
always-configured|home|again: request initial slices=1,2 default-configured=no, accept allowed=1,2 configured=1,2
not-indicated|home unserved update roamer same mapped|request update slices=1 default-configured=no
one-for-all|update|request update slices=1:1,2:2 default-configured=no
new-session|update|new sessions=1
not-counted|mapped|counted 0 0
not-split|home unserved update roamer same mapped|home: 2 line(s) of its capture were not read, see home.wire
no-ping|update roamer same mapped|ping=no
no-update|update same|no update in the other PLMN
no-session|home unserved update roamer same mapped|has no session
refused|home unserved update roamer same mapped|ue-nssai has not registered or has no session
never-registers|home unserved update roamer same mapped|no request, no accept
no-capture-gnb|home unserved update roamer same mapped|no capture at the gnb: no packet socket
no-capture-nssf|home unserved update roamer same mapped|no capture at the nssf: no packet socket
no-capture-smf|home unserved update roamer same mapped|no capture at the smf: no packet socket
FAULTS
after_fault() { :; }
stops restart "containers restarted, or are not there: amf=1"
finish
