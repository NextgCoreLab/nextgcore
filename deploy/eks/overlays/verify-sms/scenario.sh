#!/usr/bin/env bash
# The run of verify-sms, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order (#3865):
#
#   connected        ue-a sends to ue-b. ue-b has the text and the number of ue-a, once. ue-a has
#                    the message accepted, and the report that it was delivered.
#   idle             The same to ue-b in CM-IDLE: the AMF pages once.
#   long             A text of three parts in the 7 bit alphabet, a short one in other scripts, and
#                    one of three parts in these, with a character of two units at the end of a
#                    part. ue-b has each of them complete, and once.
#   switched-off     ue-b is off. The message is accepted and waits in the SMSF. ue-b registers and
#                    has it once; nothing waits any more, and the report comes.
#   silent           ue-b is registered and idle, and does not answer a page. The message waits, and
#                    the SMSF asks the UDM to be told when ue-b can be reached. After two attempts by
#                    time the next one is 5 min away. ue-b is heard again and sends user data, no
#                    message and no registration with SMS: it has the message within a minute, once,
#                    and the SMSF ends its order at the UDM.
#   smsf-restart     As switched-off, and the SMSF gets a new pod while the message waits. With its state on
#                    an emptyDir, which a new pod does not keep, only the container is started anew.
#   smsf-away        The SMSF is away for a while, and ue-a stays registered. It hears nothing of
#                    that: a message that it sends meanwhile comes back with cause #90, and the next
#                    one after that goes to the SMSF, whose pod has another address now. Not with an
#                    emptyDir, where the SMSF does not know ue-b any more.
#   no-subscription  ue-c asks for SMS and has no subscription to it. It registers without SMS, and
#                    has its session. What it sends all the same comes back with cause #90, and a
#                    message to it is refused with RP cause 21.
#   subscription     The subscription of ue-a to SMS ends while it is registered: ue-a has SMS no more,
#                    the SMSF forgets it, and a message to it is refused with RP cause 21. With the
#                    subscription back ue-a has SMS again without a new start, and a message goes. Its
#                    session stays all the time.
#   unknown-number   A message to a number that nobody has is refused with RP cause 1. None waits.
#   no-smsf          Without an SMSF ue-a registers without SMS, and has its session. With the SMSF
#                    back it registers again, and has SMS.
#   not-asked        A UE that does not ask for SMS, with a subscription to it, registers and has
#                    its session. The SMSF is not asked.
#
# ue-a and ue-b have a subscription to SMS, and stay on from case to case. The first UE is off.
# What a UE has sent and received is asked with nr-cli; see sms.py.
#
# Each case ends with a look at the logs of all NFs, of the gNB and of the three UEs: none may have
# a text or a number that the cases used, in any form that sms.py knows.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen; exit 0
# only if all pass. At the end no container may have restarted. Everything goes through kubectl
# inside the namespace: no port-forward, nothing published. Captures under $OUT/scenario/.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC2034  # verify.sh reads it
CASES="connected idle long switched-off silent smsf-restart smsf-away no-subscription subscription unknown-number no-smsf not-asked"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"

NUMBER_A=15550100021 NUMBER_B=15550100022 NUMBER_C=15550100023 NOBODY=15550100099
LOGS="amf ausf gnb nrf pcf smf smsf udm udr ue-a ue-b ue-c" # where a text or a number may not be
WAITING=smsf_messages_waiting ASKED=smsf_activations_total KNOWN=smsf_ue_contexts  # metrics of the SMSF

sms() { python3 "${here}/sms.py" "$@"; }
yes_if() { if "$@"; then printf yes; else printf no; fi; } # CMD...
state() { ue_cli "$1" status | sed -nE "s/^$2: \"?([A-Za-z -]+[A-Za-z])\"?.*/\1/p"; } # UE rm-state|cm-state|sms
registered() { [[ "$(state "$1" rm-state)" == RM-REGISTERED ]]; }
not_registered() { [[ "$(state "$1" rm-state)" == RM-DEREGISTERED ]]; }
idle() { [[ "$(state "$1" cm-state)" == CM-IDLE ]]; }
allowed() { [[ "$(state "$1" sms)" == allowed ]]; }
not_allowed() { [[ "$(state "$1" sms)" == "not allowed" ]]; }
metric() { # NAME: of the SMSF, the sum over its labels
  "${K[@]}" exec deploy/smsf -c smsf -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | awk -v name="$1" '{sub(/\{.*\}/, "", $1)} $1 == name {n += $2; there = 1} END {print there ? n : "none"}'
}
counted() { # NF REGEX: of its metrics, the sum of the lines with REGEX
  "${K[@]}" exec "deploy/$1" -c "$1" -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | awk -v re="$2" '$0 ~ re {n += $NF} END {print n + 0}'
}
asked() { local n; n="$(metric "${ASKED}")"; echo "${n/none/0}"; } # it is not there before the first one
waits() { [[ "$(metric "${WAITING}")" == "$1" ]]; } # N
knows() { [[ "$(metric "${KNOWN}")" == "$1" ]]; }   # N: UEs
at_nrf() { [[ "$(metric nextgcore_nrf_registered)" == 1 ]]; }
smsf_on() { scale smsf 1 && wait_for 60 at_nrf; } # until the AMF can find it

# --- the logs ----------------------------------------------------------------------------------
KEPT=0
keep_log() { # NF: what it has said, before its pod goes
  KEPT=$((KEPT + 1))
  "${K[@]}" logs "deploy/$1" --all-containers >"${S}/logs/$1.${KEPT}" 2>/dev/null
}
runs() { [[ -n "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name)" ]]; }
secret() { # text|number WORD: no log may have it
  grep -qxF -- "$1 $2" "${S}/secrets.txt" 2>/dev/null || printf '%s %s\n' "$1" "$2" >>"${S}/secrets.txt"
}
clean() { # the last check of each case
  local nf found
  for nf in ${LOGS}; do
    runs "${nf}" || continue
    "${K[@]}" logs "deploy/${nf}" --all-containers >"${S}/logs/${nf}.now" 2>/dev/null
    [[ -s "${S}/logs/${nf}.now" ]] || { seen+="; ${nf} has no log"; return 1; }
  done
  found="$(sms leaks "${S}/secrets.txt" "${S}"/logs/*)"
  [[ "${found}" == none ]] || { seen+="; in a log: ${found:-not known}"; return 1; }
}

# --- the UEs -----------------------------------------------------------------------------------
stop() { # DEPLOYMENT: until it has no pod
  ! runs "$1" || keep_log "$1"
  gone() { ! runs "$1"; }
  scale "$1" 0 && wait_for 90 gone "$1"
}
start() { # a|b|c JAVASCRIPT [SETTING]: this UE anew, its record changed by JAVASCRIPT
  local of=NUMBER_ imsi
  of+="$(tr abc ABC <<<"$1")" imsi="99970000000021$(tr abc 123 <<<"$1")"
  stop "ue-$1" && ue_file "${imsi}" >"${S}/ue-$1.yaml" <<<"${3:-}" && subscriber "${imsi}" "${!of}" "$2" \
    && patch_file verify-sms-ues "ue-$1.yaml" "${S}/ue-$1.yaml" && scale "ue-$1" 1 \
    && wait_for 120 registered "ue-$1" && wait_for 60 has_address "ue-$1" \
    || { seen="ue-$1 has not registered or has no session"; return 1; }
}
ASKS='sms: {enabled: true, service_centre: "+15550100000", storage: 100}'
with_sms() { # a|b: it is there and has SMS
  ! { runs "ue-$1" && registered "ue-$1" && allowed "ue-$1"; } || return 0
  start "$1" 's.sms = {mo: true, mt: true};' "${ASKS}" || return 1
  wait_for 30 allowed "ue-$1" || { seen="ue-$1: SMS $(state "ue-$1" sms)"; return 1; }
}
before_case() { # each case begins with the SMSF, ue-a and ue-b, whatever the one before has left
  local ue
  end_c
  runs smsf || smsf_on || { seen="the SMSF does not start"; return 1; }
  with_sms a && with_sms b || return 1
  wait_for 90 waits 0 || { seen="messages that wait at the SMSF before the case: $(metric "${WAITING}")"; return 1; }
  # One that has lost its state gets to know them with the next registration.
  wait_for 10 knows 2 || { for ue in ue-a ue-b; do leaves "${ue}" && returns "${ue}" && wait_for 30 allowed "${ue}"; done; }
  wait_for 30 knows 2 || { seen="UEs that the SMSF knows before the case: $(metric "${KNOWN}")"; return 1; }
}
leaves() { # UE
  ue_cli "$1" 'deregister disable-5g' >"${S}/deregister.txt"
  wait_for 60 not_registered "$1"
}
returns() { # UE
  enabled() { ue_cli "$1" enable-5gs | grep 'Enabling 5GS' >/dev/null; }
  wait_for 60 enabled "$1" && wait_for 90 registered "$1"
}
end_c() { ! runs ue-c || { leaves ue-c; stop ue-c; }; } # the SMSF forgets it, if it had SMS
release() { # UE: the gNB asks for the end of the connection of each UE that it has
  local id
  for id in $(gnb_ues gnb | awk '{print $1}'); do gnb_cli gnb "ue-release ${id}" >"${S}/ue-release.txt"; done
  wait_for 30 idle "$1"
}
ping_ue() { # UE: a packet from the UPF to it is answered within 20 s
  local ip
  ip="$(address "$1")"
  "${K[@]}" exec deploy/upf -c upf -- ping -c 10 -i 2 -W 2 "${ip%/*}" 2>&1 | tee "${S}/ping.txt" \
    | grep -E '[1-9][0-9]* (packets )?received' >/dev/null
}

# --- messages ----------------------------------------------------------------------------------
ID=""
send() { # UE NUMBER TEXT [OPTION]: ID is that of the message
  secret text "$3"
  ue_cli "$1" "sms-send --to +$2 ${4:+$4 }--text $3" >"${S}/send.txt"
  ID="$(sms id <"${S}/send.txt")"
  [[ "${ID}" != none ]] || { seen+="$1 cannot send: $(grep -vF -- "$3" "${S}/send.txt" | tail -1)"; return 1; }
}
sent() { ue_cli "$1" sms-list | sms sent "${ID}"; }                # UE: what became of this message
got() { ue_cli "$1" sms-list | sms got "$2" "$3"; }                # UE NUMBER TEXT
ends() { # UE: it has failed, or nothing more is to come
  local s; s="$(sent "$1")"
  [[ "${s}" == failed* || ("${s}" != sending* && "${s}" != *report=waiting && "${s}" != *report=trying) ]]
}
accepted() { [[ "$(sent "$1")" != sending* ]]; }
here_is() { [[ "$(got "$@")" == copies=* ]]; }
delivery() { # TEXT: from ue-a to ue-b, with a report. What both have of it, when it is there
  send ue-a "${NUMBER_B}" "$1" --report || return 1
  wait_for 90 here_is ue-b "${NUMBER_A}" "$1"
  wait_for 60 ends ue-a
  # A second copy would come after the first one.
  sleep "$((3 * POLL))"
  seen+="sent: $(sent ue-a); received: $(got ue-b "${NUMBER_A}" "$1")"
}
whole() { echo "sent: accepted parts=$1 report=delivered; received: copies=1 parts=$1 times=1"; } # PARTS

# --- the cases ---------------------------------------------------------------------------------
case_connected() {
  delivery 'quokka connected one' || return 1
  [[ "${seen}" == "$(whole 1)" ]] && clean
}
case_idle() {
  local from
  release ue-b || { seen="ue-b is not idle"; return 1; }
  from="$(log_of amf | wc -l)"
  delivery 'quokka idle two' || return 1
  seen+="; pages: $(log_of amf | tail -n "+$((from + 1))" | grep -cE 'Paging sent to [1-9]')"
  [[ "${seen}" == "$(whole 1); pages: 1" ]] && clean
}
case_long() {
  local name
  for name in latin short cyrillic; do
    seen+="${seen:+; }${name}: "
    delivery "$(sms text "${name}")" || return 1
  done
  [[ "${seen}" == "latin: $(whole 3); short: $(whole 1); cyrillic: $(whole 3)" ]] && clean
}
while_off() { # TEXT [CMD...]: it is sent while ue-b is off. CMD before ue-b is back
  local text="$1"; shift
  leaves ue-b || { seen="ue-b does not leave"; return 1; }
  send ue-a "${NUMBER_B}" "${text}" --report || return 1
  wait_for 60 accepted ue-a
  seen="off: $(sent ue-a) waiting=$(metric "${WAITING}")"
  "$@" || return 1
  returns ue-b || { seen+="; ue-b is not back"; return 1; }
  wait_for 30 allowed ue-b || { seen+="; ue-b is back: SMS $(state ue-b sms)"; return 1; }
  wait_for 120 here_is ue-b "${NUMBER_A}" "${text}"
  wait_for 60 ends ue-a
  wait_for 30 waits 0
  sleep "$((3 * POLL))"
  seen+="; back: $(sent ue-a) waiting=$(metric "${WAITING}") received: $(got ue-b "${NUMBER_A}" "${text}")"
}
OFF_AND_BACK='off: accepted parts=1 report=waiting waiting=1; back: accepted parts=1 report=delivered waiting=0 received: copies=1 parts=1 times=1'
case_switched-off() {
  while_off 'quokka off three' : || return 1
  [[ "${seen}" == "${OFF_AND_BACK}" ]] && clean
}
route() { # add|del: with the route, nothing that ue-b sends reaches the gNB
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/ue-b -c ue -- sh -c 'ip route "$0" blackhole "$(getent hosts gnb | awk "NR == 1 {print \$1}")"' "$1" >"${S}/route.txt" 2>&1
}
user_data() { # of ue-b, which the UPF answers
  "${K[@]}" exec deploy/ue-b -c ue -- ping -c 3 -W 2 -I uesimtun0 10.45.0.1 2>&1 | tee "${S}/uplink.txt" \
    | grep -E '[1-9][0-9]* (packets )?received' >/dev/null
}
tries() { counted smsf '^smsf_deliveries_total.result="failed"'; }
orders() { counted udm "^nextgcore_sbi_request_total.service=\"nudm-ee\",operation=\"$1 .*ee-subscriptions"; } # POST|DELETE
case_silent() {
  local text='quokka silent twelve' activations tried made ended
  release ue-b || { seen="ue-b is not idle"; return 1; }
  activations="$(asked)" tried="$(tries)" made="$(orders POST)" ended="$(orders DELETE)"
  route add || { seen="ue-b is still heard"; return 1; }
  send ue-a "${NUMBER_B}" "${text}" --report || { route del; return 1; }
  has_tried() { (($(tries) > tried)); }
  wait_for 60 has_tried
  wait_for 90 false # the second attempt by time is 60 s after the first one
  tried=$(($(tries) - tried))
  seen="silent: $(sent ue-a) waiting=$(metric "${WAITING}") attempts from 2 to 4=$(yes_if [ "${tried}" -ge 2 -a "${tried}" -le 4 ]) orders=$(($(orders POST) - made))"
  route del || { seen+="; ue-b is not heard again"; stop ue-b; return 1; }
  wait_for 60 user_data || { seen+="; ue-b has no answer to its user data"; return 1; }
  wait_for 60 here_is ue-b "${NUMBER_A}" "${text}"
  wait_for 30 ends ue-a
  ended_one() { (($(orders DELETE) > ended)); }
  wait_for 15 ended_one
  sleep "$((3 * POLL))"
  seen+="; back: $(sent ue-a) waiting=$(metric "${WAITING}") received: $(got ue-b "${NUMBER_A}" "${text}")"
  seen+=" activations=$(($(asked) - activations)) orders ended=$(($(orders DELETE) - ended))"
  [[ "${seen}" == "silent: accepted parts=1 report=waiting waiting=1 attempts from 2 to 4=yes orders=1; back: accepted parts=1 report=delivered waiting=0 received: copies=1 parts=1 times=1 activations=0 orders ended=1" ]] && clean
}
new_pod() { stop smsf && smsf_on; }
new_container() { # the SMSF ends as at a stop of its pod, and the kubelet starts it again
  keep_log smsf
  "${K[@]}" exec deploy/smsf -c smsf -- sh -c 'kill 1' >"${S}/kill.txt" 2>&1
  again() { [[ "$(restarts smsf)" == smsf=1 ]]; }
  wait_for 60 again && rolled smsf && wait_for 60 at_nrf
}
case_smsf-restart() {
  new_smsf() {
    "new_${KEEPS}" || { seen+="; the SMSF does not start again"; return 1; }
    seen+=" in a new ${KEEPS}=$(metric "${WAITING}")"
  }
  while_off 'quokka restart four' new_smsf || return 1
  # At the end of the run a container that has restarted is one that has crashed.
  [[ "${KEEPS}" == pod ]] || new_pod || { seen+="; the SMSF has no new pod"; return 1; }
  [[ "${seen}" == "${OFF_AND_BACK/=1; back/=1 in a new ${KEEPS}=1; back}" ]] && clean
}
case_smsf-away() {
  stop smsf || { seen="the SMSF does not stop"; return 1; }
  seen="without: "
  send ue-a "${NUMBER_B}" 'quokka away eight' || return 1
  wait_for 90 ends ue-a
  seen+="$(sent ue-a), SMS $(state ue-a sms)"
  smsf_on || { seen+="; the SMSF does not start again"; return 1; }
  seen+="; with: SMS $(state ue-a sms), "
  delivery 'quokka back nine' || return 1
  [[ "${seen}" == "without: failed 5gmm-cause 90 parts=1 report=none, SMS allowed; with: SMS allowed, $(whole 1)" ]] && clean
}
case_no-subscription() {
  start c '' "${ASKS}" || return 1
  seen="ue-c: SMS $(state ue-c sms), ping=$(yes_if ping_ue ue-c)"
  seen+="; it sends: "
  send ue-c "${NUMBER_B}" 'quokka without five' --force || return 1
  wait_for 90 ends ue-c
  seen+="$(sent ue-c)"
  seen+="; to it: "
  send ue-a "${NUMBER_C}" 'quokka refused six' || return 1
  wait_for 90 ends ue-a
  seen+="$(sent ue-a) waiting=$(metric "${WAITING}")"
  end_c
  [[ "${seen}" == "ue-c: SMS not allowed, ping=yes; it sends: failed 5gmm-cause 90 parts=1 report=none; to it: failed rp-cause 21 parts=1 report=none waiting=0" ]] && clean
}
subscription() { # UPDATE: of the record of ue-a, in JavaScript. The UDR looks for changes each 5 s
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval "
    print('changed ' + db.subscribers.updateOne({imsi: '999700000000211'}, $1).modifiedCount);" >"${S}/record.txt" 2>&1
  grep -qx 'changed 1' "${S}/record.txt" || { seen+="the record of ue-a is not changed"; return 1; }
}
case_subscription() {
  subscription '{$unset: {sms: 1}}' || return 1
  # The ping brings a UE that is idle back, which is told only then.
  seen="withdrawn: ping=$(yes_if ping_ue ue-a)"
  wait_for 60 not_allowed ue-a
  wait_for 30 knows 1
  seen+=", SMS $(state ue-a sms), UEs at the SMSF=$(metric "${KNOWN}"); to it: "
  send ue-b "${NUMBER_A}" 'quokka withdrawn ten' || return 1
  wait_for 90 ends ue-b
  seen+="$(sent ue-b); "
  subscription '{$set: {sms: {mo: true, mt: true}}}' || return 1
  seen+="given: ping=$(yes_if ping_ue ue-a)"
  wait_for 60 allowed ue-a
  wait_for 30 knows 2
  seen+=", SMS $(state ue-a sms), UEs at the SMSF=$(metric "${KNOWN}"), "
  delivery 'quokka given eleven' || return 1
  [[ "${seen}" == "withdrawn: ping=yes, SMS not allowed, UEs at the SMSF=1; to it: failed rp-cause 21 parts=1 report=none; given: ping=yes, SMS allowed, UEs at the SMSF=2, $(whole 1)" ]] && clean
}
case_unknown-number() {
  send ue-a "${NOBODY}" 'quokka nobody seven' || return 1
  wait_for 90 ends ue-a
  seen="$(sent ue-a) waiting=$(metric "${WAITING}")"
  [[ "${seen}" == "failed rp-cause 1 parts=1 report=none waiting=0" ]] && clean
}
case_no-smsf() {
  stop smsf || { seen="the SMSF does not stop"; return 1; }
  leaves ue-a && returns ue-a || { seen="ue-a does not register without an SMSF"; return 1; }
  wait_for 60 has_address ue-a
  seen="without: SMS $(state ue-a sms), ping=$(yes_if ping_ue ue-a)"
  smsf_on && leaves ue-a && returns ue-a || { seen+="; ue-a does not register again"; return 1; }
  wait_for 30 allowed ue-a
  seen+="; with: SMS $(state ue-a sms)"
  [[ "${seen}" == "without: SMS not allowed, ping=yes; with: SMS allowed" ]] && clean
}
case_not-asked() {
  local before
  before="$(asked)"
  start c 's.sms = {mo: true, mt: true};' || return 1
  seen="SMS in its status=$(yes_if [ -n "$(state ue-c sms)" ]), ping=$(yes_if ping_ue ue-c), the SMSF was asked=$(($(asked) - before))"
  end_c
  [[ "${seen}" == "SMS in its status=no, ping=yes, the SMSF was asked=0" ]] && clean
}

# --- the run -----------------------------------------------------------------------------------
mkdir -p "${S}/logs" && : >"${S}/secrets.txt" || die "cannot write ${S}"
for number in "${NUMBER_A}" "${NUMBER_B}" "${NUMBER_C}" "${NOBODY}"; do secret number "${number}"; done
# The gNB has no nr-cli: it gets the one of the first UE, before that is off.
gnb_cli gnb ue-list >"${S}/gnb.txt" || die "the gNB does not get nr-cli"
restore() {
  local rc=0 ue
  for ue in ue-a ue-b ue-c; do scale "${ue}" 0 || rc=1; done
  scale smsf 1 && scale ue 1 || rc=1
  return "${rc}"
}
trap 'restore || say "the SMSF or the first UE is not back"' EXIT
scale ue 0 || die "the first UE does not stop"
volume() { "${K[@]}" get deployment smsf -o "jsonpath={.spec.template.spec.volumes[?(@.name==\"smsf-state\")]$1}" 2>/dev/null; }
case "$(volume '')" in
  *persistentVolumeClaim*) KEEPS=pod ;;
  *emptyDir*) KEEPS=container ;;
  *) die "no SMSF with a volume smsf-state: deploy with SMSF=true or SMSF=emptydir" ;;
esac
say "the state of the SMSF lasts longer than its ${KEEPS}"
rolled smsf || die "the SMSF does not start. Its claim: $("${K[@]}" get pvc smsf-state -o 'jsonpath={.status.phase}' 2>/dev/null || echo none). Without a default storage class: SMSF=emptydir"

if [[ "${KEEPS}" == container ]]; then
  # Without its pod the SMSF has no state, and a message for ue-b would wait for its next registration.
  [[ "${CASE}" != smsf-away ]] || die "smsf-away needs an SMSF with a claim: SMSF=true"
  say "SKIP smsf-away: it needs an SMSF with a claim"
  CASES="${CASES/ smsf-away/}"
fi
run_cases
[[ "$(restarts amf ausf gnb nrf pcf smf smsf udm udr | tee "${S}/restarts.txt")" == "amf=0 ausf=0 gnb=0 nrf=0 pcf=0 smf=0 smsf=0 udm=0 udr=0" ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
[[ -z "${failed}" ]] || verdict
trap - EXIT
restore || die "the SMSF or the first UE is not back"
verdict
