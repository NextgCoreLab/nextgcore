#!/usr/bin/env bash
# Self-tests of verify-sms, no cluster (CI runs every overlay's):
#   1. the render: what scenario.sh starts and changes is there, nothing is published, no node is
#      changed;
#   2. sms.py: the texts, and each form of a text or a number that a log may not have;
#   3. scenario.sh against a stub kubectl with core.py behind it: every case passes, and each
#      deviation fails its cases with what was seen.
# Needs kubectl (kustomize only), and python3 with PyYAML.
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
for name in 'ue-a', 'ue-b', 'ue-c':
    d = get('Deployment', name)
    assert d['metadata']['namespace'] == 'nextg-demo' and d['spec']['replicas'] == 0
    assert d['spec']['selector']['matchLabels'] == {'app.kubernetes.io/name': name}
    ue = spec(name)['containers'][0]
    assert ue['image'] == spec('ue')['containers'][0]['image'] and ue['name'] == 'ue'
    assert [m['subPath'] for m in ue['volumeMounts'] if 'subPath' in m] == [name + '.yaml']
    assert f'{name}.yaml' in get('ConfigMap', 'verify-sms-ues')['data']
    assert [v['hostPath']['path'] for v in spec(name)['volumes'] if 'hostPath' in v] == ['/dev/net/tun']
    assert not any(spec(name).get(k) for k in ('hostNetwork', 'nodeSelector', 'hostPID'))
    assert not any(d['kind'] == 'Service' and d['metadata']['name'] == name for d in docs)
# deploy-eks.sh adds the SMSF, with its state on a claim or an emptyDir.
assert not any(d['metadata']['name'].startswith('smsf') for d in docs)
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
open(sys.argv[1] + '/ue.yaml', 'w').write(get('ConfigMap', 'nextgsim-configs')['data']['ue.yaml'])
PY

sed -n '/^  verify-sms)/,/;;/p' "${here}/../../profiles/demo/profile.env" | grep -qxF '    SMSF="${SMSF:-true}"' \
  && ok "the profile has the SMSF" || nok "the profile has the SMSF"

# --- sms.py --------------------------------------------------------------------------------------
python3 -B - "${here}" <<'PY' && ok "sms.py: the texts" || nok "sms.py: the texts"
import sys
sys.path.insert(0, sys.argv[1])
import sms
t = sms.texts()
units = lambda s: len(s.encode('utf-16-be')) // 2
assert 2 * 153 + 20 < len(sms.septets(t['latin'])) < 3 * 153 - 20
assert sms.septets(t['cyrillic']) is None and 2 * 67 + 5 < units(t['cyrillic']) < 3 * 67 - 5
# The first part ends in the middle of a character.
assert 0xD800 <= int.from_bytes(t['cyrillic'].encode('utf-16-be')[132:134], 'big') < 0xDC00
assert sms.septets(t['short']) is None and units(t['short']) <= 70
# TS 23.038 6.1.2.1: seven characters are in the octets of the well-known example "hellohello".
assert b''.join([b'', list(sms.packed('hellohello'))[0]]) == bytes.fromhex('E8329BFD4697D9EC37')[1:-1]
assert sms.swapped('15550100021').hex() == '5155100020f1' and sms.swapped('1234').hex() == '2143'
PY
leak() { # LINE EXPECTED
  local got
  printf 'text quokka in a log line\nnumber 15550100021\n' >"${T}/words"
  printf '%s\n' "$1" >"${T}/smsf.1"
  got="$(python3 -B "${here}/sms.py" leaks "${T}/words" "${T}/smsf.1")"
  [[ "${got}" == "$2" ]] && ok "sms.py: $2" || nok "sms.py: '${got}', not '$2'"
}
leak 'taken from +15550100021' 'smsf has a number (plain)'
leak 'TP-OA 0b915155101000f1' none
leak 'TP-OA 0b91 5155100020F1' 'smsf has a number (semi-octets in hex)'
leak 'address [145, 81, 85, 16, 0, 32, 241]' 'smsf has a number (semi-octets in decimal)'
leak 'the end: n a log line' 'smsf has a text (plain)'
leak 'the first octets: 71756f6b6b612069 6e2061 20 ...' 'smsf has a text (UTF-8 in hex)'
leak 'no: okka in a' none
leak 'UE 15550100 of 21' none

# --- scenario.sh -----------------------------------------------------------------------------------
stub_kubectl <<'STUB'
core() { python3 -B "${CORE}/core.py" "$@"; }
up() { # DEPLOYMENT: the UEs of the overlay are off at first
  local d=1; [[ "$1" != ue-? ]] || d=0
  [[ "$(cat "${STUB}/$1.replicas" 2>/dev/null || echo "${d}")" != 0 ]]
}
case "$*" in
  "get configmap nextgsim-configs "*) cat "${FILES}/ue.yaml" ;;
  "patch configmap verify-sms-ues "*) patched "$@" ;;
  "get pod -l app.kubernetes.io/name=mongodb "*) echo mongodb-0 ;;
  *" mongosh "*) core subscriber "$*" ;;
  "get deployment smsf -o jsonpath="*) fault no-sms && exit 0
    fault emptydir && echo '{"emptyDir":{},"name":"smsf-state"}' || echo '{"name":"smsf-state","persistentVolumeClaim":{"claimName":"smsf-state"}}' ;;
  "get pvc smsf-state "*) echo Pending ;;
  "exec deploy/smsf -c smsf -- sh -c kill 1") fault no-restart || { core restart; echo 1 >"${STUB}/smsf.restarts"; } ;;
  "get pods -l app.kubernetes.io/name in (smsf) "*) echo "smsf=$(cat "${STUB}/smsf.restarts" 2>/dev/null || echo 0) " ;;
  "get pods -l app.kubernetes.io/name in "*)
    for a in ausf gnb nrf pcf smf udm udr; do echo "${a}=0 "; done
    echo "smsf=$(cat "${STUB}/smsf.restarts" 2>/dev/null || echo 0) "
    fault restart && echo "amf=1 " || echo "amf=0 " ;;
  "get pods -l app.kubernetes.io/name="*) a="$*" a="${a#*name=}" a="${a%% *}"; if up "${a}"; then echo "pod/${a}-1"; fi ;;
  "scale deployment/"*) core scale "${2#deployment/}" "${3#--replicas=}"; echo "${3#--replicas=}" >"${STUB}/${2#deployment/}.replicas"
    [[ "${2#deployment/}" != smsf ]] || rm -f "${STUB}/smsf.restarts" ;;
  "rollout status deployment/smsf "*) ! fault pending ;;
  "rollout status "*) ;;
  "logs deploy/"*) a="${2#deploy/}"
    if [[ "${a}" != udr ]] || ! fault no-log; then echo "${a} ready"; cat "${STUB}/${a}.log" 2>/dev/null; fi ;;
  "exec deploy/smsf -c smsf -- curl "*"/metrics") core metrics ;;
  "exec deploy/udm -c udm -- curl "*"/metrics") core udm ;;
  "exec deploy/ue-b -c ue -- sh -c ip route "*" add"|"exec deploy/ue-b -c ue -- sh -c ip route "*" del") core route "${*: -1}" ;;
  "exec deploy/ue-b -c ue -- ping "*" -I uesimtun0 10.45.0.1") core user-data ;;
  "exec deploy/gnb -c gnb -- test -x /tmp/nr-cli") ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli --dump") echo gnb0 ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb0 --exec ue-list") printf -- '- ue_id: 1\n  amf_ngap_id: 7\n' ;;
  "exec deploy/gnb -c gnb -- /tmp/nr-cli gnb0 --exec ue-release 1") core release ;;
  "exec deploy/ue-"*" -- nr-cli --dump") echo ue0 ;;
  "exec deploy/ue-"*" -- nr-cli ue0 --exec "*) core cli "${2#deploy/}" "${*: -1}" ;;
  "exec deploy/ue-"*" ip -4 -o addr show "*) core address "${2#deploy/}" ;;
  "exec deploy/upf -c upf -- ping "*" 10.45.0.7") fault no-ping && echo "10 packets transmitted, 0 received" || echo "10 packets transmitted, 9 received" ;;
  *) echo "not known: $*" >&2; echo "$*" >>"${STUB}/broken"; exit 1 ;;
esac
STUB
export CORE="${here}"
settled() { # DIR: the UEs of the overlay are off, the SMSF and the first UE on
  [[ ! -e "$1/stub/broken" ]] \
    && [[ "$(cd "$1/stub" && cat ue-a.replicas ue-b.replicas ue-c.replicas smsf.replicas ue.replicas | xargs)" == "0 0 0 1 1" ]]
}
after_fault() { settled "$1"; }
ALL="connected idle long switched-off silent smsf-restart smsf-away no-subscription subscription unknown-number no-smsf not-asked"
# shellcheck disable=SC2086  # a word for each
passes ${ALL}
settled "${T}/good" && ok "the SMSF and the first UE are back" || nok "the SMSF and the first UE are back"

# With FAULT (see core.py and the stub) these cases fail and no other, and TEXT is what was seen.
fails_all <<FAULTS
two-copies|connected idle long switched-off silent smsf-restart smsf-away subscription|received: copies=2 parts=1 times=1
repeats|connected idle long switched-off silent smsf-restart smsf-away subscription|received: copies=1 parts=1 times=2
other-number|connected idle long switched-off silent smsf-restart smsf-away subscription|times=1 from another number
no-report|connected idle long switched-off silent smsf-restart smsf-away subscription|sent: accepted parts=1 report=waiting
report-failed|connected idle long switched-off silent smsf-restart smsf-away subscription|report=failed 46
not-paged|idle|pages: 0
pages-twice|idle|pages: 2
stays-connected|idle silent|ue-b is not idle
loses-a-part|long|latin: sent: accepted parts=3 report=waiting; received: not there, 2 other(s), without part [2] of 3
cuts-characters|long|cyrillic: sent: accepted parts=3 report=delivered; received: not there
latin-only|long|short: sent: accepted parts=1 report=delivered; received: not there
needs-the-receiver|switched-off smsf-restart|off: failed rp-cause 27
forgets-messages|smsf-restart|waiting=1 in a new pod=0
allows-all|no-subscription|ue-c: SMS allowed
other-cause|smsf-away no-subscription|it sends: failed 5gmm-cause 97
takes-all|no-subscription subscription unknown-number no-smsf not-asked|accepted parts=1 report=none waiting=1
no-smsf-seen|no-smsf|without: SMS allowed
no-sms-no-service|no-smsf|ue-a does not register without an SMSF
asks-for-all|not-asked|SMS in its status=yes, ping=yes, the SMSF was asked=1
no-ping|no-subscription subscription no-smsf not-asked|ping=no
text-in-log|connected idle long switched-off silent smsf-restart smsf-away no-subscription subscription unknown-number no-smsf not-asked|in a log: smsf has a text (plain)
ucs2-in-log|connected idle long switched-off silent smsf-restart smsf-away no-subscription subscription unknown-number no-smsf not-asked|amf has a text (UCS2 in hex)
bytes-in-log|connected idle long switched-off silent smsf-restart smsf-away no-subscription subscription unknown-number no-smsf not-asked|ue-b has a text (UTF-8 in decimal)
packed-in-log|connected idle long switched-off silent smsf-restart smsf-away no-subscription subscription unknown-number no-smsf not-asked|gnb has a text (7 bit in hex)
number-in-log|connected idle long switched-off silent smsf-restart smsf-away no-subscription subscription unknown-number no-smsf not-asked|udm has a number (plain)
address-in-log|connected idle long switched-off silent smsf-restart smsf-away no-subscription subscription unknown-number no-smsf not-asked|smsf has a number (semi-octets in hex)
no-log|${ALL}|udr has no log
no-metric|${ALL}|messages that wait at the SMSF before the case: none
never-registers|${ALL}|ue-a has not registered or has no session
FAULTS
# On an emptyDir the container starts anew. A new pod there would lose the message.
run on-emptydir all emptydir && grep -q '^PASS smsf-restart: .* waiting=1 in a new container=1; back: ' "${T}/on-emptydir/log" \
  && grep -qxF '[scenario] SKIP smsf-away: it needs an SMSF with a claim' "${T}/on-emptydir/log" \
  && ! grep -q '^[A-Z]* smsf-away:' "${T}/on-emptydir/log" && grep -qxF '[scenario] PASS: 11 case(s)' "${T}/on-emptydir/log" \
  && ok "every other case passes on an emptyDir" || { nok "every other case passes on an emptyDir"; cat "${T}/on-emptydir/log"; }
emptydir_fails() { # FAULT TEXT
  run "emptydir-$1" smsf-restart "emptydir $1" && nok "emptydir, $1: the run passed" \
    || { grep -qF -- "$2" "${T}/emptydir-$1/log" && ok "emptydir, $1: smsf-restart fails" || { nok "emptydir, $1"; cat "${T}/emptydir-$1/log"; }; }
}
emptydir_fails forgets-messages 'waiting=1 in a new container=0'
emptydir_fails no-restart 'the SMSF does not start again'
run emptydir-away smsf-away emptydir && nok "emptydir: smsf-away passed" \
  || { grep -qF 'smsf-away needs an SMSF with a claim: SMSF=true' "${T}/emptydir-away/log" && ok "emptydir: no smsf-away" || nok "emptydir: no smsf-away"; }
# What a pod said before it was stopped counts too.
fails_alone <<'FAULTS'
text-in-log|smsf-restart|in a log: smsf has a text (plain)
no-order|silent|orders=0; back: accepted parts=1 report=waiting waiting=1 received: nothing
not-reported|silent|orders=1; back: accepted parts=1 report=waiting waiting=1 received: nothing
order-stays|silent|activations=0 orders ended=0
registers-again|silent|activations=1
pages-on|silent|attempts from 2 to 4=no
no-user-data|silent|ue-b has no answer to its user data
takes-sms-away|smsf-away|without: ue-a cannot send: SMS is not allowed
old-address|smsf-away|with: SMS allowed, sent: failed 5gmm-cause 90
keeps-sms|subscription|withdrawn: ping=yes, SMS allowed, UEs at the SMSF=2
keeps-context|subscription|SMS not allowed, UEs at the SMSF=2
not-told|subscription|given: ping=yes, SMS not allowed, UEs at the SMSF=1, ue-a cannot send
no-new-attempt|switched-off|waiting=1 received: nothing
needs-the-receiver|switched-off|back: failed rp-cause 27 parts=1 report=waiting
asks-for-all|not-asked|the SMSF was asked=1
FAULTS
after_fault() { :; }
stops no-sms "no SMSF with a volume smsf-state: deploy with SMSF=true or SMSF=emptydir"
stops pending "Its claim: Pending. Without a default storage class: SMSF=emptydir"
stops restart "containers restarted, or are not there: amf=1"
finish
