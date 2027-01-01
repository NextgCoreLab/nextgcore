#!/usr/bin/env bash
# The run of verify-charging-aaa, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT
# set.
#
# cases.txt lists the cases and what must be seen in each. VERIFY_CASE is one of them, or `all`.
# They use ue-1, IMSI 999700000000301, and start it anew with the rule that they need. The first UE
# is off meanwhile. The SMF gets the CHF in smf.yaml (`smf.charging`), and the CHF is told by
# /tmp/plan in its pod what it grants (chf.pl). The steps of a case put what they see into `seen`,
# which cases.txt has an expression for.
#
# The cases aaa-* have no CHF. The UE's session is one of the DNN `office`, whose DN-AAA server
# (aaa.pl) authenticates it by RADIUS and EAP-MD5; /tmp/plan in its pod says what that authorizes. The
# secret, the identity and the password are made for each run and are in the Secret verify-dn-aaa until
# its end, and in no file under $OUT.
#
# The data network is in the UPF's pod: net.pl there has a DNS server, a web server, a page, and a
# counter of what the UE sends. So what the UPF let through is known without asking the UPF.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted, but for the SMF in the case
# redirect, and the SMF and the gNB get their configuration back.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/. None has a URI for a notification of the CHF, which has a token.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES="$(awk '!/^#/ && NF {print $1}' "${here}/cases.txt" | xargs)"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"

UE=999700000000301
WEB=192.0.2.80 PAGE=192.0.2.10 DNS=192.0.2.53 # as in net.pl
IFACE=uesimtun0
BEHIND=192.0.2.65 STATIC=10.45.7.7 # a host behind the UE, and the address that the DN-AAA server gives
NR_CLI_OF=ue-1

# --- inside the pods -------------------------------------------------------------------------
container() { case "$1" in ue-*) echo ue ;; gnb-*) echo gnb ;; *) echo "$1" ;; esac; }     # DEPLOYMENT
in_pod() { local d="$1"; shift; "${K[@]}" exec "deploy/${d}" -c "$(container "${d}")" -- "$@"; }
net() { # DEPLOYMENT MODE ...: net.pl there
  local d="$1"; shift
  "${K[@]}" exec -i "deploy/${d}" -c "$(container "${d}")" -- perl - "$@" <"${here}/net.pl" 2>&1 | tr -d '\r'
}
hosts() { # add|del: the addresses of the data network
  local a
  for a in "${WEB}" "${PAGE}" "${DNS}"; do in_pod upf ip addr "$1" "${a}/32" dev lo >>"${S}/hosts.txt" 2>&1; done
}
has_iface() { in_pod ue-1 ip link show "${IFACE}" >/dev/null 2>&1; }
no_iface() { in_pod ue-1 true && ! has_iface; }
metric() { # NF NAME [LABEL]: its value, 0 without it
  in_pod "$1" curl -s --max-time 10 http://127.0.0.1:9090/metrics \
    | awk -v m="$2" -v l="${3:-}" '$1 ~ "^" m "([{]|$)" && index($1, l) {n += $NF} END {print n + 0}'
}

# --- the traffic -----------------------------------------------------------------------------
traffic() { # RUN FROM TO RATE [PORT]: ue-1 sends these datagrams of the run
  net ue-1 send "$1" "$2" "$3" "$4" "${5:-5004}" >>"${S}/sent.txt"
  sleep 2
}
came() { net upf report "$1" | tee -a "${S}/came.txt" | awk 'NR == 1 {print $1}'; }     # RUN: how many
in_a_row() { net upf report "$1" | awk 'NR == 1 {print ($1 > 0 && $1 == $2) ? "yes" : "no"}'; } # RUN

# --- the CHF ---------------------------------------------------------------------------------
plans=0
plan() { # [MEMBERS]: of the JSON object that chf.pl reads
  plans=$((plans + 1))
  "${K[@]}" exec -i deploy/chf -c chf -- sh -c 'cat >/tmp/plan.new && mv /tmp/plan.new /tmp/plan' \
    <<<"{\"id\": \"$$-${SECONDS}-${plans}\"${1:+, $1}}" && sleep 1
}
charges() { log_of chf >"${S}/chf.txt"; }
sessions() { charges; grep -c '^create ' "${S}/chf.txt"; } # charging sessions until now
told() { charges; grep -qE -- "$1" "${S}/chf.txt"; }       # REGEX
opened() { # the case's charging session is there; `session` is its number at the CHF
  told '^create ' || return 1
  session="$(sed -nE 's/^create session=([0-9]+) .*/\1/p' "${S}/chf.txt" | tail -1)"
  [[ "${session}" -gt "${sessions_before}" ]]
}
of_session() { grep -E "^$1 session=${session}( |\$)" "${S}/chf.txt"; }                 # WHAT
count() { of_session "$1" | grep -cE -- "$2"; }                                         # WHAT REGEX
octets() { # [GROUP-REGEX]: that the CHF was told of
  of_session used | awk -v g="^group=(${1:-.*})\$" '$4 ~ g {sub(/octets=/, "", $5); n += $5} END {printf "%d\n", n}'
}
in_order() { # the sequence numbers of its requests are 1, 2, 3 ...
  of_session '(create|update|release)' | awk '{sub(/n=/, "", $3); if ($3 != NR) bad = 1} END {print (NR && !bad) ? "in-order" : "gap"}'
}
all_if() { if [[ "$1" == "$2" ]]; then echo all; else echo "$1/$2"; fi; } # OCTETS PASSED
asks_again() { # MEMBERS: the CHF grants this, and asks the SMF for a request
  local since
  charges; since="$(wc -l <"${S}/chf.txt")"
  plan "$1, \"notify\": 1"
  was_asked() { charges; tail -n "+$((since + 1))" "${S}/chf.txt" | grep -qE "^update session=${session} .*asks=[0-9]"; }
  wait_for 30 was_asked
  sleep 2
  tail -n "+$((since + 1))" "${S}/chf.txt" | sed -nE "s/^asked session=${session} status=(.*)/\1/p" | tail -1
}

# --- the SMF, the UE and its rules -----------------------------------------------------------
stop() { # DEPLOYMENT...: until they have no pod
  local d
  no_pod() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name)" ]]; }
  for d in "$@"; do scale "${d}" 0 || return 1; done
  for d in "$@"; do wait_for 90 no_pod "${d}" || return 1; done
}
smf_restarts=0
smf_is() { # NAME: the SMF runs with $S/NAME.yaml, smf-aaa* with the subscriptions of the UDM
  local udm=SMF_UDM-
  [[ "${SMF_NOW}" != "$1" ]] || return 0
  SMF_NOW="not known"
  [[ "$1" != smf-aaa* ]] || udm=SMF_UDM=1
  stop ue-1 && "${K[@]}" set env deployment/smf -c smf "${udm}" >/dev/null && patch_file nextgcore-configs smf.yaml "${S}/$1.yaml" && roll smf || return 1
  smf_restarts=0 SMF_NOW="$1"
}
charged_as() { # online|offline: what the PCF gets from the UDR for this UE
  local online=false offline=true
  [[ "$1" == offline ]] || online=true offline=false
  sbi 10 udr "nudr-dr/v2/policy-data/ues/imsi-${UE}/sm-data" -X PUT -d "{\"smPolicySnssaiData\": {\"01\": {\"snssai\": {\"sst\": 1},
    \"smPolicyDnnData\": {\"internet\": {\"dnn\": \"internet\", \"online\": ${online}, \"offline\": ${offline}}}}}}" -o /dev/null -w '%{http_code}' \
    | tee "${S}/sm-data.txt" | grep -qE '^20[14]$' || { seen+="the UDR does not take the policy data: $(cat "${S}/sm-data.txt")"; return 1; }
}
ue() { # SMF online|offline FLOW [LINE...]: ue-1 anew, until it has its session. FLOW is that of its one PCC rule; `-` is none
  local rules="[]" smf="$1" how="$2" flow="$3"; shift 3
  [[ "${flow}" == - ]] || rules="[{flow: [{direction: 3, description: '${flow}'}],
    qos: {index: 9, arp: {priority_level: 8, pre_emption_capability: 1, pre_emption_vulnerability: 1}}}]"
  smf_is "${smf}" || { seen+="the SMF is not ready"; return 1; }
  stop ue-1 || { seen+="ue-1 does not stop"; return 1; }
  charged_as "${how}" || return 1
  sessions_before="$(sessions)"
  printf '%s\n' "$@" | ue_file "${UE}" >"${S}/ue-1.yaml" \
    && subscriber "${UE}" 821000000301 "s.slice[0].session[0].pcc_rule = ${rules};" \
    && patch_file verify-charging-aaa-sim ue-1.yaml "${S}/ue-1.yaml" && scale ue-1 1 || { seen+="ue-1 did not start"; return 1; }
  wait_for 120 has_iface || { seen+="ue-1 has no session"; return 1; }
}
charged_ue() { # the same, and the CHF has the session
  ue "$@" || return 1
  wait_for 30 opened || { seen+="the CHF got no session"; return 1; }
}
ends() { # the UE releases the session, and the CHF has the last usage
  ue_cli ue-1 ps-release-all >"${S}/ps-release.txt"
  wait_for 60 no_iface || { seen+=" ue-1 keeps its interface"; return 1; }
  wait_for 90 told "^release session=${session} " || { seen+=" the CHF got no release"; return 1; }
}
ALL_IP='permit out ip from any to assigned'
FLOW="permit out 17 from ${WEB} 5004 to assigned"

# --- the cases -------------------------------------------------------------------------------
steps_no-chf() {
  plan
  ue smf offline "${FLOW}" || return
  traffic no-chf 1 100 50
  seen="passed=$(came no-chf) off=$(log_of smf | grep -c 'Charging is off: no CHF is configured')"
  seen+=" not-charged=$(log_of smf | grep -c 'has traffic of DNN internet charged, and there is no CHF for the session')"
  seen+=" counted=$([[ "$(metric smf smf_pcc_rules_not_charged_total)" -ge 1 ]] && echo yes || echo no)"
  seen+=" sessions=$(($(sessions) - sessions_before))/$(log_of smf | grep -c ': charged, Charging ID ')"
}
# Two gNBs 120 m from each other hand UEs over to each other. The UE is near gnb at first, and
# goes to gnb-2 90 s after its start.
two_cells() {
  local host
  host="$(sed -nE 's/^ *- "gnb\.([a-z0-9.-]+)"$/\1/p' "${S}/ue.yaml" | head -1)"
  WALK=("gnb_search_list: [\"gnb.${host}\", \"gnb-2.${host}\"]" 'sim_position: {x: 35, y: 0, z: 0}'
    'sim_route: {speed_mps: 2.5, start_after_secs: 90, waypoints: [{x: 85, y: 0, z: 0}]}')
  { cat "${S}/gnb.yaml"; echo 'handover_neighbours: [{nci: 0x000000030, tac: 1}]'; } >"${S}/gnb-1.yaml"
  { sed 's/^nci: .*/nci: 0x000000030/' "${S}/gnb.yaml"
    echo 'sim_position: {x: 120, y: 0, z: 0}'
    echo 'handover_neighbours: [{nci: 0x000000010, tac: 1}]'; } >"${S}/gnb-2.yaml"
  GNB_CHANGED=yes
  stop ue-1 && patch_file nextgsim-configs gnb.yaml "${S}/gnb-1.yaml" && roll gnb \
    && patch_file verify-charging-aaa-sim gnb-2.yaml "${S}/gnb-2.yaml" && scale gnb-2 1
}
at_gnb_2() { [[ -n "$(gnb_ues gnb-2)" ]]; }
steps_offline() {
  local n
  two_cells || { seen="the gNBs did not start"; return 1; }
  plan
  charged_ue smf-offline offline "${FLOW}" "${WALK[@]}" || return
  traffic offline 1 2500 500
  wait_for 180 at_gnb_2 || { seen="ue-1 does not come to gnb-2"; return 1; }
  sleep 5
  traffic offline 2501 2600 100
  ends || return
  n="$(came offline)"
  seen="passed=${n} opened=$(count create .) volume-limit=$(count update 'triggers=[A-Z_,]*VOLUME_LIMIT')"
  seen+=" cell-change=$([[ "$(count used 'why=[A-Z_,]*USER_LOCATION_CHANGE')" -ge 1 ]] && echo yes || echo no)"
  seen+=" released=$(count release .) numbers=$(in_order) used=$(all_if "$(octets)" "$((n * 1000))")"
}
steps_offline-away() {
  local n before
  plan
  charged_ue smf-offline offline "${FLOW}" || return
  traffic away 1 1500 500
  charges
  before="$(count update .)"
  plan '"down": 1'
  is_down() { charges; [[ "$(grep -xE 'up|down' "${S}/chf.txt" | tail -1)" == down ]]; }
  wait_for 10 is_down || { seen="the CHF does not go away"; return 1; }
  traffic away 1501 2700 500
  sleep 20
  n="$(came away)"
  plan
  back() { charges; [[ "$(count update .)" -gt "${before}" ]]; }
  wait_for 90 back || { seen="the CHF hears of nothing afterwards"; return 1; }
  ends || return
  seen="before=${before} passed=${n} meanwhile=$((n - 1500)) opened=$(count create .)"
  seen+=" volume-limit=$(count update 'triggers=[A-Z_,]*VOLUME_LIMIT') released=$(count release .) numbers=$(in_order)"
  seen+=" used=$(all_if "$(octets)" "$((n * 1000))")"
}
QUOTA='"grantedUnit": {"totalVolume": 1000000}'
steps_online() {
  local n again
  plan "\"grants\": [{${QUOTA}, \"volumeQuotaThreshold\": 200000}, {${QUOTA}, \"volumeQuotaThreshold\": 200000},
    {${QUOTA}, \"finalUnitIndication\": {\"finalUnitAction\": \"TERMINATE\"}}]"
  charged_ue smf-online online "${ALL_IP}" || return
  traffic online 1 5000 500
  n="$(came online)"
  traffic online-stopped 1 20 20
  seen="passed=${n} in-a-row=$(in_a_row online)"
  charges
  seen+=" thresholds=$(count used 'why=[A-Z_,]*QUOTA_THRESHOLD') exhausted=$(count used 'why=[A-Z_,]*QUOTA_EXHAUSTED')"
  seen+=" then=$(came online-stopped) asked=$(asks_again "\"grants\": [{${QUOTA}}]")"
  traffic online-again 1 100 50
  again="$(came online-again)"
  seen+=" again=${again}"
  ends || return
  seen+=" how=$(of_session used | sed -E 's/.* how=([^ ]+) .*/\1/' | sort -u | xargs) used=$(all_if "$(octets)" "$(((n + again) * 1000))")"
}
https() { net ue-1 open "${WEB}" 443; }
used_up() { # NAME: the UE sends until its last quota is used
  traffic "$1" 1 1200 400
  exhausted() { charges; [[ "$(count used 'why=[A-Z_,]*QUOTA_EXHAUSTED')" -ge 1 ]]; }
  wait_for 30 exhausted || { seen+="; the quota is not used up"; return 1; }
}
last_quota() { # NAME INDICATION: the UE has a last quota with this finalUnitIndication, and uses it
  plan "\"grants\": [{${QUOTA}, \"finalUnitIndication\": {$2}}]"
  charged_ue smf-online online "${ALL_IP}" || return 1
  seen="with a quota: web=$(net ue-1 get web.example 80) https=$(https); after it: "
  used_up "$1"
}
another_quota() { # ... and another one, and the usage between them has no quota
  seen+="; again: asked=$(asks_again "\"grants\": [{${QUOTA}}]")"
  seen+=" web=$(net ue-1 get web.example 80) https=$(https)"
  ends || return 1
  seen+=" offline-usage=$(of_session used | grep ' how=OFFLINE_CHARGING ' | grep -qv ' octets=0 ' && echo yes || echo no)"
}
smf_starts_again() { # the container, in the same pod
  local before
  before="$(restarts smf)"
  other() { [[ "$(restarts smf)" != "${before}" ]] && in_pod smf true 2>/dev/null; }
  ready() { sbi 5 smf none -o /dev/null; } # any answer
  in_pod smf sh -c 'kill -TERM 1' >"${S}/kill.txt" 2>&1
  smf_restarts=1
  wait_for 90 other && wait_for 90 ready && rolled smf && sleep 5
}
steps_redirect() {
  redirected() { seen+="web=$(net ue-1 get web.example 80) page=$(net ue-1 get page.example 8080) https=$(https)"; }
  last_quota redirect '"finalUnitAction": "REDIRECT", "redirectServer": {"redirectAddressType": "URL", "redirectServerAddress": "http://page.example:8080/"}' || return
  redirected
  smf_starts_again || { seen+="; the SMF does not start again"; return 1; }
  seen+="; after a restart: "
  redirected
  another_quota
}
steps_restrict() {
  last_quota restrict '"finalUnitAction": "RESTRICT_ACCESS", "filterIdList": ["top-up"]' || return
  seen+="web=$(net ue-1 get "${WEB}" 80) dns=$(net ue-1 lookup web.example) page=$(net ue-1 get "${PAGE}" 8080) https=$(https)"
  another_quota
}
app_session() { # NAME PORT REFERENCE: an AF asks for the flow of this port, `created=STATUS auth=...`
  local ip
  ip="$(address ue-1)" ip="${ip%/*}"
  sbi 20 pcf npcf-policyauthorization/v1/app-sessions -i -X POST -d "{\"ascReqData\": {\"notifUri\": \"http://127.0.0.1:1/af\",
    \"suppFeat\": \"0\", \"ueIpv4\": \"${ip}\", \"bdtRefId\": \"$3\", \"medComponents\": {\"1\": {\"medCompN\": 1, \"medType\": \"AUDIO\",
    \"fStatus\": \"ENABLED\", \"marBwUl\": \"2 Mbps\", \"marBwDl\": \"2 Mbps\", \"medSubComps\": {\"1\": {\"fNum\": 1, \"fDescs\": [
    \"permit out 17 from ${WEB} $2 to ${ip}\", \"permit in 17 from ${ip} to ${WEB} $2\"]}}}}}}" | tr -d '\r' >"${S}/$1.txt"
  printf 'created=%s auth=%s' "$(sed -nE '1s/^HTTP[^ ]* ([0-9]+).*/\1/p' "${S}/$1.txt")" \
    "$(sed -nE 's/.*"servAuthInfo": *"([A-Z_]+)".*/\1/p' "${S}/$1.txt" | grep . || echo none)"
}
RATING_GROUPS='
import json, sys
policy = json.load(sys.stdin)["policy"]
of = {}
for rule in (policy.get("pccRules") or {}).values():
    text = " ".join(f.get("flowDescription", "") for f in rule.get("flowInfos", []))
    for port in ("5004", "5005"):
        if f" {port}" in text:
            named = [policy["chgDecs"][c]["ratingGroup"] for c in rule.get("refChgData") or []]
            of[port] = named[0] if named else "none"
print(" ".join(f"{p}:{g}" for p, g in sorted(of.items())) or "none")'
rating_groups() { # what the PCF has for the flows of the AF: `PORT:GROUP ...`
  sbi 10 pcf "npcf-smpolicycontrol/v1/sm-policies/${policy:-none}" | python3 -c "${RATING_GROUPS}" 2>/dev/null || echo unknown
}
steps_transfer-policy() {
  local now policy window status
  plan
  charged_ue smf-online offline - || return
  policy="$(log_of smf | sed -nE 's/.*SM policy created: id=([^,]+),.*/\1/p' | tail -1)"
  now="$(in_pod pcf date +%s | tr -d '\r')"
  window="$(python3 -c 'import sys, time
print(*(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(sys.argv[1]) + s)) for s in (-60, 90)))' "${now:-0}")"
  status="$(sbi 10 udr nudr-dr/v2/policy-data/bdt-data/verify-charging -X PUT -o /dev/null -w '%{http_code}' -d "{\"aspId\": \"verify\",
    \"bdtRefId\": \"verify-charging\", \"transPolicy\": {\"transPolicyId\": 1, \"ratingGroup\": 77,
    \"recTimeInt\": {\"startTime\": \"${window% *}\", \"stopTime\": \"${window#* }\"}}}")"
  [[ "${status}" == 20[14] ]] || { seen="the UDR does not take the transfer policy: ${status}"; return 1; }
  seen="$(app_session af-known 5004 verify-charging)"
  seen+="; unknown: $(app_session af-unknown 5005 nothing-has-this-name)"
  sleep 5
  seen+="; in the window: $(rating_groups)"
  traffic window 1 100 50
  is_over() { [[ "$(rating_groups)" == 5004:none* ]]; }
  wait_for 150 is_over
  sleep 5
  seen+="; after it: $(rating_groups)"
  traffic no-window 1 100 50
  ends || return
  seen+="; passed=$(came window)/$(came no-window) group-77=$(octets 77) others=$(octets 9)"
}

# --- the DN-AAA server -----------------------------------------------------------------------
AAA="" # the address of its pod
random() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
aaa() { # a new secret and user, the server, and an SMF configuration with it
  local name
  [[ -z "${AAA}" ]] || return 0
  for name in shared password wrong; do random >"${P}/${name}"; done
  printf 'u%s@office.example' "$(random)" >"${P}/identity"
  "${K[@]}" delete secret verify-dn-aaa --ignore-not-found >/dev/null \
    && "${K[@]}" create secret generic verify-dn-aaa --from-file="${P}" >/dev/null || { seen="no Secret for the DN-AAA server"; return 1; }
  is_ready() { log_of aaa | grep -x ready >/dev/null; }
  scale aaa 1 && wait_for 60 is_ready || { seen="the DN-AAA server does not start"; return 1; }
  AAA="$("${K[@]}" get pods -l app.kubernetes.io/name=aaa -o jsonpath='{.items[0].status.podIP}')"
  settings '  secondary_authentication:' '    - dnn: office' '      when: always' '      dynamic_authorization: true' '      timeout_ms: 1000' \
    '      attempts: 2' '      servers:' "        - {address: ${AAA:-none}, secret_file: /dn-aaa/shared}" >"${S}/smf-aaa.yaml"
  sed 's/^      when: always$/      when: subscribed/' "${S}/smf-aaa.yaml" >"${S}/smf-aaa-subscribed.yaml"
}
aaa_plan() { # WORD...: see aaa.pl
  "${K[@]}" exec -i deploy/aaa -c aaa -- sh -c 'cat >/tmp/plan.new && mv /tmp/plan.new /tmp/plan' <<<"$* id=${SECONDS}-${RANDOM}" && sleep 1
}
since() { tail -n "+$(($1 + 1))"; }                                                     # LINES: without the first ones
aaa_did() { log_of aaa | since "${aaa_lines}"; }                                        # since the UE started
ue_said() { "${K[@]}" logs deploy/ue-1 -c ue 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
result() { log_of smf | since "${smf_lines}" | sed -nE "s/.*: secondary authentication for DNN $1: ([a-z_]+).*/\1/p" | head -1; } # DNN
cause() { ue_said | sed -nE "s/.*PDU Session $1: .*\(#([0-9]+)\).*/\1/p" | head -1; }      # Establishment Reject|Release Command
or_none() { grep . || echo none; }
how() { # DNN: how the authentication went at the server, the SMF and the UE
  printf 'server=%s smf=%s ue=%s' \
    "$(aaa_did | awk '{print $1} $1 ~ /^(accept|reject|unanswered)$/ {exit}' | paste -sd , - | or_none)" "$(result "$1" | or_none)" \
    "$(ue_said | sed -nE 's/.*Secondary authentication of PDU session [0-9]+: (EAP-[A-Za-z]+).*/\1/p' | head -1 | or_none)"
}
at_upf() { # N: the sessions there, which become N if the SMF is still busy with the last one
  has() { [[ "$(metric upf upf_pfcp_sessions)" == "$1" ]]; }
  wait_for 30 has "$1"
  metric upf upf_pfcp_sessions
}
passes() { traffic "$1" 1 20 20; printf '%s/20' "$(came "$1")"; }                       # RUN
AAA_SMF=smf-aaa ASKS="" # the SMF's configuration, and what the subscriber record has as secondary_auth
aaa_ue() { # DNN [MEMBERS]: ue-1 starts anew for a session of this DNN, with these secondary_auth
  local session="{type: Ipv4, s_nssai: {sst: 1, sd: null}, apn: $1, is_emergency: false${2:+, secondary_auth: {identity: 'IDENTITY', $2\}}}"
  aaa || return 1
  smf_is "${AAA_SMF}" || { seen+="the SMF is not ready"; return 1; }
  stop ue-1 || { seen+="ue-1 does not stop"; return 1; }
  aaa_lines="$(log_of aaa | wc -l)" smf_lines="$(log_of smf | wc -l)"
  ue_file "${UE}" <<<"sessions: [${session}]" >"${S}/ue-1.yaml" && sed "s/'IDENTITY'/$(cat "${P}/identity")/" "${S}/ue-1.yaml" >"${P}/ue-1.yaml" \
    && subscriber "${UE}" 821000000301 "const o = JSON.parse(JSON.stringify(s.slice[0].session[0])); o.name = 'office';${ASKS:+ o.secondary_auth = ${ASKS};} s.slice[0].session.push(o);" \
    && patch_file verify-charging-aaa-sim ue-1.yaml "${P}/ue-1.yaml" && scale ue-1 1 || { seen+="ue-1 did not start"; return 1; }
}
accepted() { aaa_ue "$@" && { wait_for 120 has_iface || { seen+="ue-1 has no session: $(how "$1")"; return 1; }; }; }
RIGHT='password_file: /dn-aaa/password'
steps_aaa-accept() {
  local before
  aaa_plan_first || return
  accepted office "${RIGHT}" || return
  before="$(metric smf smf_secondary_authentication_total '"accepted"')"
  seen="in the request: $(how office) passed=$(passes in-request) at-upf=$(at_upf 1)"
  accepted office "${RIGHT}, identity_in_request: false" || return
  seen+="; when asked: $(how office) passed=$(passes when-asked) at-upf=$(at_upf 1)"
  accepted internet || return
  seen+="; without a server: $(how internet) passed=$(passes no-server) at-upf=$(at_upf 1)"
  seen+="; counted=$(($(metric smf smf_secondary_authentication_total '"accepted"') - before))"
}
aaa_plan_first() { aaa && aaa_plan "$@"; } # what the server does from now on
refused() { # RESULT [MEMBERS]: the UE gets no session, and why
  local before
  smf_is smf-aaa || { seen="the SMF is not ready"; return 1; }
  before="$(metric smf smf_secondary_authentication_total "\"$1\"")"
  aaa_ue office "${2:-}" || return 1
  has_reject() { [[ -n "$(cause 'Establishment Reject')" ]]; }
  wait_for 120 has_reject || { seen="ue-1 gets no reject: $(how office)"; return 1; }
  seen="$(how office) cause=$(cause 'Establishment Reject')"
  seen+=" counted=$([[ "$(metric smf smf_secondary_authentication_total "\"$1\"")" -gt "${before}" ]] && echo yes || echo no)"
  seen+=" session=$(no_iface && echo no || echo yes) at-upf=$(at_upf 0)"
}
steps_aaa-subscribed() {
  local AAA_SMF=smf-aaa-subscribed ASKS="" udr_lines
  aaa_plan_first && accepted office "${RIGHT}" || return
  seen="not asked for: $(how office) passed=$(passes not-asked-for) at-upf=$(at_upf 1)"
  ASKS=true
  accepted office "${RIGHT}" || return
  seen+="; asked for: $(how office) passed=$(passes asked-for) at-upf=$(at_upf 1)"
  ASKS="'true'" udr_lines="$(log_of udr | wc -l)"
  aaa_ue office "${RIGHT}" || return
  has_reject() { [[ -n "$(cause 'Establishment Reject')" ]]; }
  wait_for 120 has_reject || { seen+="; ue-1 gets no reject: $(how office)"; return 1; }
  log_of udr | since "${udr_lines}" | grep 'its secondary_auth is neither true nor false' >"${S}/udr-warnings.txt"
  seen+="; a text: $(how office) cause=$(cause 'Establishment Reject') session=$(no_iface && echo no || echo yes) at-upf=$(at_upf 0)"
  seen+=" warned=$(if grep -q "${UE}" "${S}/udr-warnings.txt"; then echo with-the-subscriber; elif grep -q '"office"' "${S}/udr-warnings.txt"; then echo yes; else echo no; fi)"
}
steps_aaa-wrong-password() { aaa_plan_first && refused rejected 'password_file: /dn-aaa/wrong'; }
steps_aaa-no-credentials() { aaa_plan_first && refused not_possible; }
steps_aaa-silent() { aaa_plan_first silent && refused no_server "${RIGHT}"; }
asks() { # disconnect|coa=UP,DOWN [forged]: what the SMF answers to the server
  local before what="${1%%=*}"
  before="$(aaa_did | grep -c "^${what} ")"
  aaa_plan "$@"
  is_answered() { (($(aaa_did | grep -c "^${what} ") > before)); }
  wait_for 15 is_answered || { echo unsent; return; }
  aaa_did | sed -nE "s/^${what} answer=//p" | tail -1
}
steps_aaa-authorizes() {
  local n
  aaa_plan_first ambr=10,20 "address=${STATIC}" route=192.0.2.64/28 && accepted office "${RIGHT}" || return
  seen="address=$(address ue-1) down=$(ue_said | sed -nE 's/.*Establishment Accept: .* AMBR DL unit 6 value ([0-9]+).*/\1/p' | tail -1 | or_none)"
  # With strict reverse-path filtering the pod takes packets to this address only from where its route goes.
  { in_pod ue-1 ip addr add "${BEHIND}/32" dev lo && in_pod ue-1 ip route replace "${WEB}/32" dev "${IFACE}"; } >"${S}/behind.txt" 2>&1
  seen+=" behind=$([[ "$(net ue-1 behind "${BEHIND}")" == ready ]] && net upf ask "${BEHIND}" 5)/5"
  traffic up-to-10 1 2000 500
  seen+=" passed=$(came up-to-10); change: answer=$(asks coa=2,6)"
  has_ambr() { ue_said | grep -q 'Session-AMBR now DL'; }
  wait_for 60 has_ambr
  seen+=" now=$(ue_said | sed -nE 's/.*Session-AMBR now DL ([0-9]+) \(unit 6\) \/ UL ([0-9]+) \(unit 6\).*/\2,\1/p' | tail -1 | or_none)"
  sleep 3
  # 4 s at 4 Mbps with 2 Mbps allowed: 1000 of the 2000 packets, and the full bucket of who polices
  # first. The gNB holds the sum of the Session-AMBRs (nextgsim#890) with 65535 octets, about 65
  # packets: 1060 in all. A gNB that does not leaves it to the UPF, with an averaging window of 2 s
  # (TS 23.501 5.7.3.6), 500 packets: 1500 in all. With a bucket of 10 ms the UPF let 160 pass.
  traffic up-to-2 1 2000 500
  n="$(came up-to-2)"
  seen+=" passed=$( ((n >= 900 && n <= 1700)) && echo about-half || echo "${n}")"
}
steps_aaa-ends() {
  local before
  aaa_plan_first "address=${STATIC}" && accepted office "${RIGHT}" || return
  before="$(metric smf smf_dn_aaa_requests_total '"not_proven"')"
  seen="wrong secret: answer=$(asks disconnect forged) not-proven=$(($(metric smf smf_dn_aaa_requests_total '"not_proven"') - before))"
  seen+=" passed=$(passes still-there); right one: answer=$(asks disconnect)"
  wait_for 60 no_iface || { seen+=" and ue-1 keeps its session"; return 1; }
  seen+=" cause=$(cause 'Release Command') at-upf=$(at_upf 0)"
  aaa_plan "address=${STATIC}" && accepted office "${RIGHT}" || return
  seen+="; again: address=$(address ue-1)"
}

# --- the run ---------------------------------------------------------------------------------
wanted() { awk -v c="$1" '$1 == c {sub(/^[^ ]+ [^ ]+ /, ""); print; exit}' "${here}/cases.txt"; } # CASE
for c in ${CASES}; do
  eval "case_${c}() { steps_${c}; [[ \"\${seen}\" =~ \$(wanted ${c}) ]]; }"
done
SMF_NOW=smf GNB_CHANGED=no
for f in core:smf sim:gnb sim:ue; do
  config "nextg${f%:*}-configs" "${f#*:}.yaml" >"${S}/${f#*:}.yaml" && [[ -s "${S}/${f#*:}.yaml" ]] || die "no ${f#*:}.yaml"
done
[[ "$(grep -c '^smf:$' "${S}/smf.yaml")" == 1 && "$(grep -c '^  dns:$' "${S}/smf.yaml")" == 1 ]] || die "smf.yaml has not the lines that are needed"
settings() { # LINE...: smf.yaml with the UE's DNS server and these lines under `smf:`
  awk -v dns="${DNS}" -v more="$(printf '%s\\n' "$@")" '
    skip && /^    / {next}
    {skip = 0}
    /^  dns:$/ {print "  dns: [" dns "]"; skip = 1; next}
    {print}
    /^smf:$/ {printf "%s", more}' "${S}/smf.yaml"
}
CHF=('  charging:' '    chf: http://chf:8000')
settings "${CHF[@]}" '    volume_limit_bytes: 1000000' >"${S}/smf-offline.yaml"
settings "${CHF[@]}" '    default_rating_group: 9' "    redirect_addresses: [${PAGE}]" \
  "    filter_lists: {top-up: [\"permit out 6 from ${PAGE} 8080 to assigned\"]}" >"${S}/smf-online.yaml"
P="$(mktemp -d)" || die "no directory for the secrets"
restore() {
  net upf stop >/dev/null; hosts del
  smf_is smf && stop ue-1 gnb-2 aaa || return 1
  "${K[@]}" delete secret verify-dn-aaa --ignore-not-found >/dev/null || return 1
  : >"${P}/ue-1.yaml" && patch_file verify-charging-aaa-sim ue-1.yaml "${P}/ue-1.yaml" || return 1 # it has the identity
  rm -rf "${P}"
  [[ "${GNB_CHANGED}" == no ]] || { patch_file nextgsim-configs gnb.yaml "${S}/gnb.yaml" && roll gnb; } || return 1
  scale ue 1
}
rolled chf || die "the CHF is not there"
in_pod upf ip link show ogstun >"${S}/ogstun.txt" 2>&1 || die "the UPF has no data plane: $(tail -1 "${S}/ogstun.txt")"
trap 'restore || say "the SMF or the gNB has not its configuration back"' EXIT
hosts add
[[ "$(net upf hosts | tee "${S}/net.txt")" == ready ]] || die "no servers in the data network: $(tail -1 "${S}/net.txt")"
scale ue 0 || die "the first UE does not stop"

run_cases
charges
for nf in pcf smf upf; do log_of "${nf}" >"${S}/${nf}.log"; done
[[ "$(restarts aaa chf gnb gnb-2 pcf smf udr ue-1 upf | tee "${S}/restarts.txt")" =~ ^(aaa=0\ )?chf=0\ gnb=0\ pcf=0\ smf=${smf_restarts}\ udr=0\ (ue=0\ )?upf=0$ ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
[[ -z "${failed}" ]] || verdict
trap - EXIT
restore || die "the SMF or the gNB has not its configuration back"
verdict
