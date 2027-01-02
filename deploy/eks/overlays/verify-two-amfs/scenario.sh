#!/usr/bin/env bash
# The run of verify-two-amfs, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one case of cases.txt, or `all` for each of them in that order. cases.txt says
# what each must show, cases.sh has the steps.
#
# Each case starts both AMFs, the gNBs and the UE with the settings that it needs, so their logs are
# those of the case alone. The gNB and the UE of the base are off during the run, so that the AMFs
# have the gNBs and UEs of the case only. In space, in metres: gNB 0 is at x = 0 and gNB 1 at x = 100,
# and a UE hears each with one dB less for each metre.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no NF may have restarted by itself.
#
# Every NF has the `production` SBI profile, so they talk over mutual TLS and with access tokens. What
# a case asks an NF itself goes with the certificate of another NF, from the pod of that one.
# Not here: an AMF without a client certificate, as an NF does not start without one in that profile.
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
# {...}, in order; without one, anything may be there. WHO is ue, gnb-N or an NF.
re() {
  local who="$1" name="$2" text out="" value; shift 2
  case "${who}" in gnb-*) who=gnb ;; amf-2) who=amf ;; esac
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
smf_from=0
smf_lines() { "${K[@]}" logs deployment/smf -c smf 2>/dev/null | wc -l | tr -d ' '; }
log_of() { # WHO: its log. That of the SMF goes on from case to case: here from the start of the AMFs on
  case "$1" in
    ue) "${K[@]}" logs deployment/ue-two -c ue 2>/dev/null ;;
    gnb-*) "${K[@]}" logs "gnb-two-${1#gnb-}" -c gnb 2>/dev/null ;;
    smf) "${K[@]}" logs deployment/smf -c smf 2>/dev/null | tail -n "+$((smf_from + 1))" ;;
    *) "${K[@]}" logs "deployment/$1" -c "$1" 2>/dev/null ;;
  esac
}
lines() { # WHO NAME [VALUE...]
  local who="$1" pattern; shift
  pattern="$(re "${who}" "$@")" || return
  log_of "${who}" | grep -aE -- "${pattern}"
}
count() { lines "$@" | wc -l | tr -d ' '; }
seen_times() { (($(count "${@:2}") >= $1)); } # N WHO NAME [VALUE...]
await() { wait_for "$1" seen_times 1 "${@:2}"; } # SECS WHO NAME [VALUE...]
await_n() { wait_for "$1" seen_times "$2" "${@:3}"; } # SECS N WHO NAME [VALUE...]
yes_no() { if "$@"; then echo yes; else echo no; fi; }
# last_of KEY WHO NAME [VALUE...]: the word after `KEY=` or `KEY: ` in the last of these lines
last_of() { lines "${@:2}" | tail -1 | sed -nE "s/.*$1[=:] ?([A-Za-z_0-9-]+).*/\1/p" | grep . || echo none; }

# --- pods ------------------------------------------------------------------------------------
target() { [[ "$1" == gnb-two ]] && echo "statefulset/$1" || echo "deployment/$1"; }
on() { # DEPLOYMENT|gnb-N CMD...
  local pod="deployment/$1" c="${1%-two}"; [[ "$1" != gnb-* ]] || { pod="gnb-two-${1#gnb-}" c=gnb; }; shift
  "${K[@]}" exec "${pod}" -c "${c}" -- "$@"
}
signal() { # DEPLOYMENT|gnb-N PROCESS SIGNAL
  # shellcheck disable=SC2016  # expanded in the pod
  on "$1" sh -c 'for p in /proc/[0-9]*; do
      if [ "$(cat "$p/comm" 2>/dev/null)" = "$0" ]; then kill -s "$1" "${p#/proc/}" && echo sent; fi
    done' "$2" "$3" 2>&1 | grep -q sent
}
gone() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name 2>/dev/null)" ]]; }
size() { "${K[@]}" scale "$(target "$1")" "--replicas=$2" >/dev/null; }
up() { "${K[@]}" rollout status "$(target "$1")" --timeout=300s >/dev/null; }
stop() { size "$1" 0 && wait_for 90 gone "$1"; }
start() { size "$1" "${2:-1}" && up "$1"; }
restarts_of() { "${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o jsonpath='{.items[*].status.containerStatuses[*].restartCount}'; }
kill_ue() { # as a crash: the container starts again, with what is in /state
  local before
  before="$(restarts_of ue-two)"
  back() { local n; n="$(restarts_of ue-two)"; [[ -n "${n}" && "${n}" != "${before}" ]]; }
  signal ue-two nr-ue KILL && wait_for 90 back
}
with() { # FILE LINE...: FILE, with each top-level `key: value` LINE in the place of that key
  local file="$1" keys; shift
  keys=" $(printf '%s\n' "$@" | sed 's/:.*//' | xargs) "
  awk -v keys="${keys}" '/^[^ #-]/ {k = $0; sub(/:.*/, "", k); drop = index(keys, " " k " ")} !drop' "${file}"
  printf '%s\n' "$@"
}

# --- the AMFs --------------------------------------------------------------------------------
# The second AMF has the settings of the first one but for its name and where it is: in an AMF Set and
# a tracking area of its own, or beside the first one, with another AMF Pointer.
OWN_SET='s/^( *set:) 1$/\1 2/; s/^( *tac:) 1$/\1 2/'
SAME_SET='s/^( *)set: 1$/&\
\1pointer: 1/'
BOTH='s/^( *)integrity_order: .*/&\
\1horizontal_derivation_at_handover: true/'
changed_env=""
id_of() { awk -v nf="$1" '$1 == nf {print $3}' "${here}/../../../../docker/rust/certs/nf-identities.txt"; } # NF: its instance ID
edit() { # FILE SED-EXPRESSION: changed in place, and it must change something
  [[ -n "$2" ]] || return 0
  sed -E "$2" "$1" >"$1.new"
  if cmp -s "$1" "$1.new"; then seen="amf.yaml has not what the case changes: $2"; return 1; fi
  mv "$1.new" "$1"
}
amfs() { # WHERE FIRST SECOND [NAME=VALUE...]: both anew. FIRST and SECOND change their settings
  local v
  stop ue-two && stop gnb-two && stop amf && stop amf-2 || { seen="the pods of the last case do not stop"; return 1; }
  cp "${S}/amf.yaml" "${S}/amf-first.yaml" && cp "${S}/amf.yaml" "${S}/amf-second.yaml"
  edit "${S}/amf-first.yaml" "$2" && edit "${S}/amf-second.yaml" 's/^( *amf_name:).*/\1 nextgcore-amf2/' \
    && edit "${S}/amf-second.yaml" "$1" && edit "${S}/amf-second.yaml" "$3" || return
  patch_file nextgcore-configs amf.yaml "${S}/amf-first.yaml" && patch_file verify-two-amfs amf.yaml "${S}/amf-second.yaml" || return
  for v in "${@:4}"; do changed_env+=" ${v%%=*}"; done
  (($# < 4)) || "${K[@]}" set env deployment/amf deployment/amf-2 "${@:4}" >/dev/null || return
  smf_from="$(smf_lines)"
  size amf 1 && size amf-2 1 && up amf && up amf-2 || { seen="the AMFs did not start"; return 1; }
}
env_back() { # what `amfs` set for the case
  local v
  local -a names=()
  for v in ${changed_env}; do
    if [[ "${v}" == NEXTGCORE_SBI_ADVERTISE ]]; then
      "${K[@]}" set env deployment/amf-2 "${v}=amf-2" >/dev/null || return
    else names+=("${v}-"); fi
  done
  ((${#names[@]} == 0)) || "${K[@]}" set env deployment/amf deployment/amf-2 "${names[@]}" >/dev/null || return
  changed_env=""
}
ask_as() { # NF TYPE PEER PEER-TYPE PATH [CURL ARGS]: what PEER answers to NF. The token stays in its pod
  local nf="$1" type="$2" peer="$3" peer_type="$4" path="$5"; shift 5
  # shellcheck disable=SC2016  # expanded in the pod
  on "${nf}" sh -c '
    nf="$1" id="$2" type="$3" peer="$4" peer_type="$5" path="$6"; shift 6
    certs=/etc/nextgcore/certs
    as() { curl -s --http2 --max-time 20 --cacert "${certs}/ca.crt" --cert "${certs}/${nf}.crt" --key "${certs}/${nf}.key" "$@"; }
    as -d grant_type=client_credentials -d "nfInstanceId=${id}" -d "nfType=${type}" -d "targetNfType=${peer_type}" \
      -d "scope=${path%%/*}" https://nrf:7777/oauth2/token | sed -nE "s/.*\"access_token\": ?\"([^\"]+)\".*/Authorization: Bearer \1/p" \
      | as -H @- "$@" "https://${peer}:7777/${path}"' \
    ask-as "${nf}" "$(id_of "${nf}")" "${type}" "${peer}" "${peer_type}" "${path}" "$@" 2>/dev/null
}
ues_at() { # AMF: how many UEs are registered there
  on "$1" curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | awk '$1 ~ /^amf_registered_ue_count/ {n += $2} END {print n + 0}'
}
has_ues() { [[ "$(ues_at "$1")" == "$2" ]]; } # AMF N
ues() { # of both, once they are FIRST and SECOND or after a while
  wait_for 40 has_ues amf "$1"; wait_for 40 has_ues amf-2 "$2"
  echo "first=$(ues_at amf) second=$(ues_at amf-2)"
}
which_amf() { sed -E 's/.*6b1d7e3c-0000-4000-8000-000000000af0.*/first/; s/.*6b1d7e3c-0000-4000-8000-000000000af2.*/second/' | grep . || echo none; }
at() { # the AMF that the UDM has for the UE
  ask_as udm UDM udr UDR nudr-dr/v2/subscription-data/imsi-999700000001001/context-data/amf-3gpp-access \
    | from_json 'd["amfInstanceId"]' | which_amf
}
is_at() { [[ "$(at)" == "$1" ]]; }
settled_at() { wait_for 40 is_at "$1"; at; }
smf_has() { lines smf serving | tail -1 | grep -oE 'serving AMF is now [0-9a-f-]+' | which_amf; } # the AMF of the last update
from_json() { python3 -c 'import json, sys
try: print(eval(sys.argv[1], {"d": json.load(sys.stdin)}))
except Exception: print("")' "$1"; } # EXPRESSION over d
mongo() { # JAVASCRIPT: its last line
  "${K[@]}" exec "${MONGO_POD}" -- mongosh --quiet nextgcore --eval "$1" 2>&1 | tail -1
}

# --- the gNBs and the UEs --------------------------------------------------------------------
gnbs=0
gnb() { # LINE...: the next gNB, with these settings
  local n="${gnbs}" x=$((gnbs * 100)) address="${AMF_HOST}"
  [[ "${n}" != 1 ]] || address="${AMF_HOST/amf./amf-2.}"
  with "${S}/gnb.yaml" "nci: $((256 * (n + 1)))" "tac: $((n + 1))" "sim_position: {x: ${x}, y: 0, z: 0}" \
    "amf_configs: [{address: ${address}, port: 38412}]" >"${S}/gnb-base.yaml"
  with "${S}/gnb-base.yaml" "$@" >"${S}/gnb-${n}.yaml"
  patch_file verify-two-amfs "gnb-${n}.yaml" "${S}/gnb-${n}.yaml" || return
  gnbs=$((gnbs + 1))
}
start_gnbs() { # those of `gnb`; each has its AMF, but for one that begins with `# off`
  local n
  start gnb-two "${gnbs}" || { seen="the gNBs did not start"; return 1; }
  for ((n = 0; n < gnbs; n++)); do
    grep -qx '# off' "${S}/gnb-${n}.yaml" || await 90 "gnb-${n}" ng-setup || { seen="gNB ${n} has no AMF"; return 1; }
  done
}
start_ues() { # COUNT [LINE...]: from subscriber 1001 on
  local n="$1" i list=""; shift
  for ((i = 0; i < gnbs; i++)); do list+="${list:+, }\"gnb-two-${i}.gnb-two.${DOMAIN}\""; done
  with "${S}/ue.yaml" 'supi: {supi_type: Imsi, value: "999700000001001"}' "gnb_search_list: [${list}]" "$@" >"${S}/ue-two.yaml"
  patch_file verify-two-amfs ue.yaml "${S}/ue-two.yaml" && printf '%s' "${n}" >"${S}/ues" \
    && patch_file verify-two-amfs ues "${S}/ues" && start ue-two || { seen="ue-two did not start"; return 1; }
}
start_ue() { # [LINE...]: one UE, until it has its session
  start_ues 1 "$@" || return 1
  wait_for 120 has_session || { seen="the UE has no session"; return 1; }
}
route() { # MPS X,Y...: 45 s after its start the UE goes there. A comma and a minus sign are all it needs
  local speed="$1" p all=""; shift
  for p; do all+="${all:+, }{x: ${p%,*}, y: ${p#*,}, z: 0}"; done
  echo "sim_route: {speed_mps: ${speed}, start_after_secs: 45, waypoints: [${all}]}"
}
addresses() { on ue-two ip -4 -o addr show 2>/dev/null | awk 'index($2, "uesimtun") == 1 {sub(/\/.*/, "", $4); print $2, $4}'; }
has_session() { [[ -n "$(addresses)" ]]; }
ue_address() { addresses | awk 'NR == 1 {print $2}'; }
received() { sed -nE 's/.* ([0-9]+) (packets )?received.*/\1/p' | grep . || echo 0; }
ping_dn() { # how many of three pings to the data network are answered
  local tun
  tun="$(addresses | awk 'NR == 1 {print $1}')"
  on ue-two ping -c 3 -W 5 -I "${tun:-none}" 10.45.0.1 2>/dev/null | received
}
answered() { (($(ping_dn) > 0)); }
cli() { on ue-two nr-cli ue0 --exec "$*" 2>&1; }
sessions() { cli ps-list | awk '/^pdu-sessions:/ {on = 1; next} /^[^ -]/ {on = 0} on && $1 == "-"' | grep -c .; }
gnb_cli_of() { # N COMMAND
  local node
  node="$(on "gnb-$1" /two/nr-cli --dump 2>/dev/null | head -1 | tr -d '\r')"
  on "gnb-$1" /two/nr-cli "${node:-none}" --exec "$2" 2>&1
}
release_ue() { # by gNB 0, until the UE is idle
  local n id
  n="$(count ue rrc-released)"
  id="$(gnb_cli_of 0 ue-list | awk '$1 == "-" {sub(/^ *- */, "")} $1 == "ue_id:" {print $2; exit}')"
  gnb_cli_of 0 "ue-release ${id:-0}" >/dev/null
  await_n 30 $((n + 1)) ue rrc-released || { seen="the UE is not idle"; return 1; }
}

# --- set-up ----------------------------------------------------------------------------------
for f in core:amf sim:gnb sim:ue; do
  config "nextg${f%:*}-configs" "${f#*:}.yaml" >"${S}/${f#*:}.yaml" && [[ -s "${S}/${f#*:}.yaml" ]] || die "no ${f#*:}.yaml"
done
AMF_HOST="$(sed -nE 's/^ *- address: *(amf\.[a-z0-9.-]+)$/\1/p' "${S}/gnb.yaml")"
DOMAIN="$(sed -nE 's/^ *- "gnb\.([a-z0-9.-]+)"$/\1/p' "${S}/ue.yaml")"
[[ -n "${AMF_HOST}" ]] || die "gnb.yaml does not name the AMF's Service"
[[ -n "${DOMAIN}" ]] || die "ue.yaml does not name the gNB's Service"
MONGO_POD="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
# Copies of the first subscriber, which have SST 2 and SMS as well. A UE that does not ask for SMS has none.
seeded="$(mongo '
  const base = db.subscribers.findOne({imsi: "999700000000001"}, {_id: 0});
  const all = [];
  for (let id = 1001; id <= 1030; id++) {
    const s = JSON.parse(JSON.stringify(base));
    delete s.created;
    s.slice.push({...JSON.parse(JSON.stringify(s.slice[0])), sst: 2, default_indicator: false});
    s.sms = {mo: true, mt: true};
    all.push(Object.assign(s, {imsi: "99970000000" + id, msisdn: ["82100000" + id]}));
  }
  db.subscribers.bulkWrite(all.map((s) => ({replaceOne: {filter: {imsi: s.imsi}, replacement: s, upsert: true}})));
  print("seeded " + all.length);')"
[[ "${seeded}" == "seeded 30" ]] || die "the subscribers: ${seeded}"
size ue 0 && size gnb 0 && wait_for 90 gone ue && wait_for 90 gone gnb || die "the UE and the gNB of the base do not stop"

# --- the cases -------------------------------------------------------------------------------
# Each case_* sets `seen`. cases.txt says what it must be.
# shellcheck source=cases.sh
source "${here}/cases.sh"

NSACFS="nsacf nsacf-north nsacf-south"
areas_on="" smf_changed=""
areas_back() { # what `areas` did
  local nf rc=0
  [[ -z "${areas_on}" ]] || for nf in ${NSACFS}; do stop "${nf}" || rc=1; done
  [[ -z "${smf_changed}" ]] || { patch_file nextgcore-configs smf.yaml "${S}/smf.yaml" && roll smf || rc=1; }
  areas_on="" smf_changed=""
  return "${rc}"
}
nssf_changed=""
is_registered() { # NF: at the NRF
  on "$1" curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null | grep -x 'nextgcore_nrf_registered 1' >/dev/null
}
nssf_names_second() { # the AMF Set of the second AMF
  config nextgcore-configs nssf.yaml >"${S}/nssf.yaml" \
    && awk '{print} /^nssf:$/ {print "  amf_set_id: \"999-70-02-002\""}' "${S}/nssf.yaml" >"${S}/nssf-set.yaml" || return
  grep -q '^  amf_set_id: ' "${S}/nssf-set.yaml" || { seen="nssf.yaml has not what the case changes"; return 1; }
  nssf_changed=1
  patch_file nextgcore-configs nssf.yaml "${S}/nssf-set.yaml" && roll nssf && wait_for 90 is_registered nssf
}
nssf_back() { # what `nssf_names_second` did
  [[ -n "${nssf_changed}" ]] || return 0
  patch_file nextgcore-configs nssf.yaml "${S}/nssf.yaml" && roll nssf && nssf_changed=""
}
finish() {
  signal smf nf-binary CONT; signal amf-2 nf-binary CONT
  stop ue-two; stop gnb-two; stop mbsmf; stop smsf; stop amf-2; stop amf
  local rc=0
  env_back || rc=1
  areas_back || rc=1
  nssf_back || rc=1
  patch_file nextgcore-configs amf.yaml "${S}/amf.yaml" && start amf || rc=1
  size gnb 1; size ue 1
  return "${rc}"
}
trap 'finish || say "the AMF has not its configuration back"' EXIT
: >"${S}/results.txt"
restarted=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  printf '%s\n' "${c}" >"${S}/case" # where a run is, or was stopped
  seen="" gnbs=0
  "case_${c//-/_}"
  must="$(sed -nE "s/^${c} [^ ]+ //p" "${here}/cases.txt")"
  if [[ "${seen}" =~ ${must} ]]; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
  mkdir -p "${S}/${c}"
  for who in ue amf amf-2 smf udm pcf ${areas_on:+${NSACFS}} $(for ((n = 0; n < gnbs; n++)); do echo "gnb-${n}"; done); do log_of "${who}" >"${S}/${c}/${who}.log"; done
  signal smf nf-binary CONT; signal amf-2 nf-binary CONT
  r="$(restarts amf amf-2 smf udm pcf)"
  [[ "${r}" == "amf-2=0 amf=0 pcf=0 smf=0 udm=0" ]] || restarted+=" [${c}: ${r}]"
  env_back || die "after ${c}: the AMFs have not their environment back"
  areas_back || die "after ${c}: the SMF has not its configuration back"
  nssf_back || die "after ${c}: the NSSF has not its configuration back"
done
[[ -z "${restarted}" ]] || die "containers restarted, or are not there:${restarted}"
trap - EXIT
finish || die "the AMF has not its configuration back"
verdict
