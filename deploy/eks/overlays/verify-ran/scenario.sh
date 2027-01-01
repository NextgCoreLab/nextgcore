#!/usr/bin/env bash
# The run of verify-ran, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one case of cases.txt, or `all` for each of them in that order. cases.txt says
# what each must show, cases.sh has the steps.
#
# Each case starts gnb-ran and ue-ran with the settings that it needs, so their logs are those of
# the case alone. A case with a handover starts gnb2-ran as well. A case may change the
# configuration of the AMF, the SMF or the PCF, which is taken back after it. The first UE of the
# base is off during the run, so that the AMF has the UEs of the case only.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no NF may have restarted by itself.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES="$(awk '!/^#/ && NF {print $1}' "${here}/cases.txt" | xargs)"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"

# --- logs ------------------------------------------------------------------------------------
# re WHO NAME [VALUE...]: the regular expression of that line of lines.txt. The VALUEs are for its
# {...}, in order; without one, anything may be there.
re() {
  local who="${1/second/ue}" name="$2" text out="" value; shift 2
  who="${who/gnb2/gnb}"
  text="$(awk -v w="${who}" -v n="${name}" '$1 == w && $2 == n {sub(/^[^ ]+ +[^ ]+ +/, ""); print; exit}' "${here}/lines.txt")"
  [[ -n "${text}" ]] || die "no line ${who} ${name} in lines.txt"
  literal() { sed 's/[][\.*^$()+?{}|]/\\&/g' <<<"$1"; }
  while [[ "${text}" == *"{"*"}"* ]]; do
    value=".*"
    if (($#)); then value="$1"; shift; fi
    out+="$(literal "${text%%\{*}")${value}"
    text="${text#*\}}"
  done
  printf '%s%s' "${out}" "$(literal "${text}")"
}
# log_of WHO: its log, with the time of each line. That of an NF begins with the case.
log_of() {
  case "$1" in
    ue | gnb | gnb2) "${K[@]}" logs --timestamps "deployment/$1-ran" -c "$1" 2>/dev/null ;;
    second) cat "${S}/second-ue.log" 2>/dev/null ;;
    *) "${K[@]}" logs --timestamps "deployment/$1" -c "$1" 2>/dev/null >"${S}/$1.log"
      local from
      from="$(cat "${S}/$1.from" 2>/dev/null || echo 0)"
      # Fewer lines than at the beginning of the case: another pod.
      (($(wc -l <"${S}/$1.log") >= from)) || from=0
      tail -n "+$((from + 1))" "${S}/$1.log" ;;
  esac
}
mark() { # NF...: their logs begin here
  local nf
  for nf; do "${K[@]}" logs "deployment/${nf}" -c "${nf}" 2>/dev/null | wc -l | tr -d ' ' >"${S}/${nf}.from"; done
}
new_log() { echo 0 >"${S}/$1.from"; } # NF: it runs in another pod now
lines() { # WHO NAME [VALUE...]
  local who="$1" pattern; shift
  pattern="$(re "${who}" "$@")" || return
  log_of "${who}" | grep -aE -- "${pattern}"
}
count() { lines "$@" | wc -l | tr -d ' '; }
seen_times() { (($(count "${@:2}") >= $1)); } # N WHO NAME [VALUE...]
await() { wait_for "$1" seen_times 1 "${@:2}"; } # SECS WHO NAME [VALUE...]
await_n() { wait_for "$1" seen_times "$2" "${@:3}"; } # SECS N WHO NAME [VALUE...]
clock() { sed -nE 's/^[^T]*T([0-9]+):([0-9]+):([0-9]+).*/\1 \2 \3/p' | awk '{print $1 * 3600 + $2 * 60 + $3}'; }
when() { lines "$@" | tail -1 | clock; } # WHO NAME [VALUE...]: the time of the last one, in seconds
in_order() { # WHO NAME...: whether the first of each of these lines came after the first of the one before
  local who="$1" at=0 next name; shift
  log_of "${who}" >"${S}/in-order.log"
  for name; do
    next="$(grep -anE -m 1 -- "$(re "${who}" "${name}")" "${S}/in-order.log" | cut -d: -f1)"
    ((${next:-0} > at)) || return 1
    at="${next}"
  done
}
since() { # FROM TO: the seconds between them, `never` without one
  [[ -n "$1" && -n "$2" ]] || { echo never; return; }
  echo "$((($2 - $1 + 86400) % 86400))"
}

# --- pods ------------------------------------------------------------------------------------
on() { # DEPLOYMENT CMD...: in its container of the same name
  local d="$1" c="${1%-ran}"; shift
  "${K[@]}" exec "deployment/${d}" -c "${c}" -- "$@"
}
wire() { "${K[@]}" exec -i "deployment/$1" -c "${1%-ran}" -- perl - "${@:2}" <"${here}/wire.pl" 2>&1; } # DEPLOYMENT MODE...
wire_bg() { # FILE DEPLOYMENT MODE...: goes on beside the case, which waits with `wait "${wired}"`
  local out="${S}/$1"; shift
  : >"${out}"
  wire "$@" >"${out}" & wired=$!
  begun "${out}" "${wired}"
}
begun() { # FILE PID: whether a program that goes on beside the case has written to FILE
  for _ in {1..150}; do
    [[ ! -s "$1" ]] || { ! grep -qE '^(no |cannot )' "$1"; return; }
    kill -0 "$2" 2>/dev/null || return 1
    sleep 0.2
  done
  return 1
}
signal() { # DEPLOYMENT PROCESS SIGNAL
  # shellcheck disable=SC2016  # expanded in the pod
  on "$1" sh -c 'for p in /proc/[0-9]*; do
      if [ "$(cat "$p/comm" 2>/dev/null)" = "$0" ]; then kill -s "$1" "${p#/proc/}" && echo sent; fi
    done' "$2" "$3" 2>&1 | grep -q sent
}
pods_of() { "${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name 2>/dev/null; }
gone() { [[ -z "$(pods_of "$1")" ]]; }
launch() { "${K[@]}" scale "deployment/$1" --replicas=1 >/dev/null; } # one that may not become ready
OFF="" # the NFs, and the gNB of the base, that a case has stopped
stop() {
  case "$1" in *-ran | ue) ;; *) OFF="${OFF/ $1/} $1" ;; esac
  scale "$1" 0 && wait_for 90 gone "$1"
}
restarts_of() { "${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o jsonpath='{.items[*].status.containerStatuses[*].restartCount}'; }
kill_ue() { # as a crash: the container starts again, with what is in /state
  local before
  before="$(restarts_of ue-ran)"
  back() { local n; n="$(restarts_of ue-ran)"; [[ -n "${n}" && "${n}" != "${before}" ]]; }
  signal ue-ran nr-ue KILL && wait_for 90 back
}
with() { # FILE LINE...: FILE, with each top-level `key: value` LINE in the place of that key
  local file="$1" keys; shift
  keys=" $(printf '%s\n' "$@" | sed 's/:.*//' | xargs) "
  awk -v keys="${keys}" '/^[^ #-]/ {k = $0; sub(/:.*/, "", k); drop = index(keys, " " k " ")} !drop' "${file}"
  printf '%s\n' "$@"
}

# --- the gNB and the UEs ---------------------------------------------------------------------
put_gnb() { with "${S}/gnb.yaml" 'nci: 0x000000020' "$@" >"${S}/gnb-ran.yaml" && patch_file verify-ran gnb.yaml "${S}/gnb-ran.yaml"; }
start_gnb() { # [LINE...]: gnb-ran with these settings, until NG is up
  stop ue-ran && stop gnb2-ran && stop gnb-ran && put_gnb "$@" && scale gnb-ran 1 && await 90 gnb ng-setup || { seen="gnb-ran did not start"; return 1; }
}
start_gnb2() { # LINE...: gnb2-ran, with these settings
  with "${S}/gnb.yaml" "$@" >"${S}/gnb2-ran.yaml" && patch_file verify-ran gnb2.yaml "${S}/gnb2-ran.yaml" \
    && scale gnb2-ran 1 && await 90 gnb2 ng-setup || { seen="gnb2-ran did not start"; return 1; }
}
# Two gNBs, 120 m from each other, that hand UEs over to each other: gnb-ran at x 0 with PCI 32,
# gnb2-ran at x 120 with PCI 48. A UE at x 62 or more is better served by gnb2-ran, one at x 58 or
# less by gnb-ran.
start_gnbs() { # TAC-OF-GNB2 [LINE...]: the LINEs are for gnb-ran
  local tac="$1"; shift
  first_gnb "${tac}" "$@" && other_gnb "${tac}"
}
first_gnb() { start_gnb "handover_neighbours: [{nci: 0x000000030, tac: $1}]" "${@:2}"; } # the same, one after the other
other_gnb() { start_gnb2 'nci: 0x000000030' "tac: $1" 'sim_position: {x: 120, y: 0, z: 0}' 'handover_neighbours: [{nci: 0x000000020, tac: 1}]'; }
# The UE's settings for them. It is at x 35 for AFTER seconds, counted from its start, and then goes
# to each X in turn.
walk() { # AFTER M/S X...: sets `walk`
  local x to="" host
  host="$(sed -nE 's/.*"gnb\.([^"]+)".*/\1/p' "${S}/ue.yaml" | head -1)"
  for x in "${@:3}"; do to+="${to:+, }{x: ${x}, y: 0, z: 0}"; done
  walk=("gnb_search_list: [\"gnb.${host}\", \"gnb2-ran.${host}\"]" 'sim_position: {x: 35, y: 0, z: 0}'
    "sim_route: {speed_mps: $2, start_after_secs: $1, waypoints: [${to}]}")
}
ue_config() { # SUBSCRIBER [LINE...]
  local id="$1"; shift
  with "${S}/ue.yaml" "supi: {supi_type: Imsi, value: \"99970000000${id}\"}" "$@" | sed 's/"gnb\./"gnb-ran./'
}
start_ues() { # COUNT SUBSCRIBER [LINE...]: ue-ran with COUNT UEs from SUBSCRIBER on
  local n="$1"; shift
  stop ue-ran && ue_config "$@" >"${S}/ue-ran.yaml" && patch_file verify-ran ue.yaml "${S}/ue-ran.yaml" \
    && printf '%s' "${n}" >"${S}/ues" && patch_file verify-ran ues "${S}/ues" && scale ue-ran 1 || { seen="ue-ran did not start"; return 1; }
}
start_ue() { # SUBSCRIBER [LINE...]: one UE, until it has its session
  start_ues 1 "$@" || return 1
  wait_for 120 has_session || { seen="the UE has no session"; return 1; }
}
second_ue() { # SECS SUBSCRIBER COUNT [LINE...]: more UEs, a process of its own in ue-ran's pod
  local secs="$1" id="$2" n="$3"; shift 3
  ue_config "${id}" 'tun_name: "second"' "$@" >"${S}/second-ue.yaml"
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec -i deployment/ue-ran -c ue -- sh -c 'cat >/tmp/second.yaml && exec timeout "$0" nr-ue -c /tmp/second.yaml -n "$1"' \
    "${secs}" "${n}" <"${S}/second-ue.yaml" >"${S}/second-ue.log" 2>&1 &
  begun "${S}/second-ue.log" $! || { seen="the second nr-ue did not start"; return 1; }
}
addresses() { on ue-ran ip -4 -o addr show 2>/dev/null | awk -v t="${1:-uesimtun}" 'index($2, t) == 1 {sub(/\/.*/, "", $4); print $2, $4}'; }
has_session() { [[ -n "$(addresses)" ]]; }
no_session() { [[ -z "$(addresses)" ]]; }
ue_address() { addresses "$@" | awk 'NR == 1 {print $2}'; }
ping_dn() { # [COUNT [TUN]]: how many of the pings to the data network are answered
  local tun
  tun="$(addresses "${2:-}" | awk 'NR == 1 {print $1}')"
  on ue-ran ping -c "${1:-3}" -W 5 -I "${tun:-none}" 10.45.0.1 2>/dev/null | received
}
received() { sed -nE 's/.* ([0-9]+) (packets )?received.*/\1/p' | grep . || echo 0; }
dn_pings() { on upf ping -c 3 -W 5 "$1" 2>/dev/null | received; } # ADDRESS
answered() { (($(ping_dn 1) == 1)); }
cli() { on ue-ran nr-cli "$1" --exec "${*:2}" 2>&1; } # NODE COMMAND: ue0 is the first UE
gnb_node() { [[ -n "${node:-}" ]] || node="$(on gnb-ran /ran/nr-cli --dump 2>/dev/null | head -1 | tr -d '\r')"; }
nb_cli() { gnb_node; on gnb-ran /ran/nr-cli "${node:-none}" --exec "$*" 2>&1; }
ids() { nb_cli ue-list | awk -v k="$1:" '$1 == "-" {sub(/^ *- */, "")} $1 == k {print $2}'; } # ue_id, ran_ngap_id or amf_ngap_id
ue_id() { ids ue_id | head -1; }
sessions() { # the PSIs of the UE
  cli ue0 ps-list | awk '/^pdu-sessions:/ {on = 1; next} /^[^ -]/ {on = 0} on && $1 == "-" {print $2}'
}
release_ue() { # by the gNB, until the UE is idle
  local n
  n="$(count ue rrc-released)"
  nb_cli "ue-release $(ue_id)" >/dev/null
  await_n 30 $((n + 1)) ue rrc-released
}
suspend_ue() { # [T380]
  local n
  n="$(count ue suspended)"
  nb_cli "ue-suspend $(ue_id) ${1:-}" >/dev/null
  await_n 30 $((n + 1)) ue suspended
}

# --- the core --------------------------------------------------------------------------------
changed_files="" changed_env=() # NF, and `NF NAME`
nf_with() { # NF SED-EXPRESSION: its configuration, changed
  sed -E "$2" "${S}/$1.yaml" >"${S}/$1-case.yaml"
  if cmp -s "${S}/$1.yaml" "${S}/$1-case.yaml"; then seen="$1.yaml has not what the case changes"; return 1; fi
  changed_files+=" $1"
  patch_file nextgcore-configs "$1.yaml" "${S}/$1-case.yaml" && roll "$1" || { seen="the $1 did not start"; return 1; }
  new_log "$1"
}
nf_env() { # NF NAME=VALUE...
  local nf="$1" v; shift
  for v; do changed_env+=("${nf} ${v%%=*}"); done
  "${K[@]}" set env "deployment/${nf}" "$@" >/dev/null && rolled "${nf}" || { seen="the ${nf} did not start"; return 1; }
  new_log "${nf}"
}
nfs_back() { # also those that a case which failed in the middle has left off
  local nf one
  for nf in ${OFF}; do scale "${nf}" 1 || return 1; done
  OFF=""
  for nf in ${changed_files}; do patch_file nextgcore-configs "${nf}.yaml" "${S}/${nf}.yaml" && roll "${nf}" || return 1; done
  changed_files=""
  for one in ${changed_env[@]+"${changed_env[@]}"}; do
    "${K[@]}" set env "deployment/${one% *}" "${one#* }-" >/dev/null && rolled "${one% *}" || return 1
  done
  changed_env=()
}
registered_ues() { # as the AMF counts them
  on amf curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | awk '$1 ~ /^amf_registered_ue_count/ {n += $2} END {print n + 0}'
}
are_registered() { (($(registered_ues) == $1)); }
post() { # NF URL JSON [CURL-ARGUMENT...]: the status of the answer
  on "$1" curl -s -o /dev/null -w '%{http_code}' --http2-prior-knowledge --max-time 20 \
    -H 'Content-Type: application/json' --data "$3" "${@:4}" "$2" 2>/dev/null
}
own_post() { # NF PATH JSON [CURL-ARGUMENT...]: the same, at the SBI of that NF itself
  own_sbi "$1" "$2" -o /dev/null -w '%{http_code}' --max-time 20 -H 'Content-Type: application/json' --data "$3" "${@:4}" 2>/dev/null
}
from_json() { python3 -c 'import json, sys
try: print(eval(sys.argv[1], {"d": json.load(sys.stdin)}))
except Exception: print("")' "$1"; } # EXPRESSION over d
dereg_uri() { # SUBSCRIBER REGISTRATION: what the UDM has as its deregCallbackUri
  sbi 20 udm "nudm-uecm/v1/imsi-99970000000$1/registrations/$2" | from_json 'd["deregCallbackUri"]'
}
deregister() { # SUBSCRIBER REASON: by the network, as the UDM asks for it; the status of the AMF
  local uri
  uri="$(dereg_uri "$1" amf-3gpp-access)"
  post udm "${uri:-http://127.0.0.1:1/}" "{\"deregReason\": \"$2\", \"accessType\": \"3GPP_ACCESS\"}"
}
mongo() { # JAVASCRIPT: its last line
  "${K[@]}" exec "${MONGO_POD}" -- mongosh --quiet nextgcore --eval "$1" 2>&1 | tail -1
}
# The UDR sees a change of the record within 5 s, and tells the UDM, which tells the AMF.
am_data() { # SUBSCRIBER JSON: the `am_data` of the record, and whether the AMF applied the change
  local n; n="$(count amf sdm-applied)"
  : >"${S}/am-data"
  mongo "db.subscribers.updateOne({imsi: \"99970000000$1\"}, {\$set: {am_data: $2}}); print('set');" >"${S}/am-data.txt"
  await_n 30 $((n + 1)) amf sdm-applied && echo yes || echo no
}
am_data_back() { # the records without it, if a case changed one
  [[ -e "${S}/am-data" ]] || return 0
  # shellcheck disable=SC2016  # `$unset` is mongosh's operator
  [[ "$(mongo 'db.subscribers.updateMany({imsi: /^9997000000010/}, {$unset: {am_data: 1}}); print("unset");')" == unset ]] \
    && rm "${S}/am-data"
}
category() { # SUBSCRIBER [NAME]: its subscriber category at the UDR, none without a NAME
  printf '%s' "$1" >"${S}/category"
  [[ "$(own_post udr "nudr-dr/v2/policy-data/ues/imsi-99970000000$1/am-data" "{\"subscCats\": [${2:+\"$2\"}]}" -X PUT)" =~ ^20[014]$ ]] || return
  [[ -n "${2:-}" ]] || rm "${S}/category"
}
category_back() { [[ ! -e "${S}/category" ]] || category "$(cat "${S}/category")"; } # if a case left one

# --- set-up ----------------------------------------------------------------------------------
for f in core:amf core:smf core:pcf sim:gnb sim:ue; do
  config "nextg${f%:*}-configs" "${f#*:}.yaml" >"${S}/${f#*:}.yaml" && [[ -s "${S}/${f#*:}.yaml" ]] || die "no ${f#*:}.yaml"
done
grep -q '^nci: ' "${S}/gnb.yaml" || die "gnb.yaml has no nci"
grep -q '"gnb\.' "${S}/ue.yaml" || die "ue.yaml does not name the gNB's Service"
MONGO_POD="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
# Copies of the first subscriber. 1002 has a UE-AMBR of 10 Mbit/s; 1003 IPv4 only on SST 1, and both
# versions on SST 2; 1004 an address of its own, so that it has one session at a time; 1005 any DNN.
# shellcheck disable=SC2016  # `$set` is mongosh's operator, not a shell expansion
seeded="$(mongo '
  const base = db.subscribers.findOne({imsi: "999700000000001"}, {_id: 0});
  const copy = (id) => {
    const s = JSON.parse(JSON.stringify(base));
    delete s.created;
    return Object.assign(s, {imsi: "99970000000" + id, msisdn: ["82100000" + id]});
  };
  const all = [];
  for (let id = 1001; id <= 1030; id++) all.push(copy(id));
  for (let id = 2001; id <= 2300; id++) all.push(copy(id));
  const rate = {value: 10, unit: 2};
  all[1].ambr = {uplink: rate, downlink: rate};
  const both = JSON.parse(JSON.stringify(all[2].slice[0]));
  all[2].slice[0].session[0].type = 1;
  all[2].slice.push({...both, sst: 2, default_indicator: false});
  all[3].slice[0].session[0].ue = {ipv4: "10.99.0.7"};
  all[4].slice[0].session.push({...all[4].slice[0].session[0], name: "*"});
  db.subscribers.bulkWrite(all.map((s) => ({replaceOne: {filter: {imsi: s.imsi}, replacement: s, upsert: true}})));
  print("seeded " + all.length);')"
[[ "${seeded}" == "seeded 330" ]] || die "the subscribers: ${seeded}"
stop ue || die "the UE of the base does not stop"

# --- the cases -------------------------------------------------------------------------------
# Each case_* sets `seen`. cases.txt says what it must be.
# shellcheck source=cases.sh
source "${here}/cases.sh"
# shellcheck source=cases-pcf-restart.sh
source "${here}/cases-pcf-restart.sh"
# shellcheck source=cases-old-connection.sh
source "${here}/cases-old-connection.sh"

finish() {
  local rc=0
  stop ue-ran; stop gnb-ran; stop gnb2-ran
  signal amf nf-binary CONT
  nfs_back || rc=1
  scale ue 1 || rc=1
  am_data_back || say "the subscribers keep their am_data"
  category_back || say "a subscriber keeps its category"
  return "${rc}"
}
trap 'finish || say "an NF has not its configuration back"' EXIT
: >"${S}/results.txt"
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  printf '%s\n' "${c}" >"${S}/case" # where a run is, or was stopped
  seen="" node="" wired=""
  mark amf udm smf pcf
  "case_${c//-/_}"
  must="$(sed -nE "s/^${c} [^ ]+ //p" "${here}/cases.txt")"
  if [[ "${seen}" =~ ${must} ]]; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
  mkdir -p "${S}/${c}"
  for who in ue gnb gnb2 amf smf pcf; do log_of "${who}" >"${S}/${c}/${who}.log"; done
  # The cases after it need all of this, so it is tried more than once.
  wait_for 120 am_data_back || die "after ${c}: the subscribers have not their records back"
  wait_for 120 category_back || die "after ${c}: a subscriber keeps its category"
  wait_for 120 nfs_back || die "after ${c}: an NF has not its configuration back"
done
r="$(restarts amf smf udm pcf)"
[[ "${r}" == "amf=0 pcf=0 smf=0 udm=0" ]] || die "containers restarted, or are not there: ${r}"
trap - EXIT
finish || die "an NF has not its configuration back"
verdict
