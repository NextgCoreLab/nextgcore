#!/usr/bin/env bash
# The run of verify-nssai, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   home       #4033  A UE of this PLMN that asks for slices of its default configured NSSAI gets a
#                     Configured NSSAI with all that it is subscribed to. The NSSF is not asked. At
#                     its next registration it asks for those, and gets no Configured NSSAI.
#   unserved   #4033  It asks for a slice that the AMF does not serve too. The question for the NSSF
#                     says that this is the default configured NSSAI, and the UE gets the Configured
#                     NSSAI of the answer.
#   update     #4033  A registered UE comes into its home PLMN, for which it has no Configured
#                     NSSAI, and says so in its registration update. It gets one, the NSSF is not
#                     asked, and its session goes on.
#   roamer     #4033  The same for a UE of another PLMN, with a slice that the NSSF maps to one of
#                     its home PLMN: the NSSF is asked, and the UE gets the slices with their mapping.
#   same       #4041  The slice of a roamer has the same value in its home PLMN, and the NSSF has no
#                     mapping. The UE and the SMF get it as its own mapping. An update with the same
#                     slice does not ask the NSSF again.
#   mapped     #4041  The NSSF maps SST 2 to SST 1 of the home PLMN, and the roamer is subscribed to
#               #4020 both. SST 2 stands for SST 1 in the Allowed NSSAI and at the SMF, and the NSACF
#                     counts the UE for SST 2 of this PLMN and SST 1 of its home PLMN.
#
# They use ue-nssai with a subscriber and a home PLMN for each, and start the AMF anew. The first
# UE is off. A capture at the gNB, with NAS not ciphered, has what the UE says and gets. One at the
# NSSF and one at the SMF have what the AMF asks them; see sbi.pl and slices.py. The UE has to be
# one that sends the Network slicing indication (nextgsim #1104).
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen; exit 0
# only if all pass. At the end no container may have restarted, and the NFs get their
# configuration back. Everything goes through kubectl inside the namespace: no port-forward,
# nothing published. Captures under $OUT/scenario/.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC2034  # verify.sh reads it
CASES="home unserved update roamer same mapped"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"

yes_if() { if "$@"; then printf yes; else printf no; fi; } # CMD...
status() { ue_cli ue-nssai status | sed -nE "s/^$1: \"?([A-Z-]+)\"?.*/\1/p"; } # rm-state|cm-state
registered() { [[ "$(status rm-state)" == RM-REGISTERED ]]; }
not_registered() { [[ "$(status rm-state)" == RM-DEREGISTERED ]]; }
stop() { # DEPLOYMENT: until it has no pod
  no_pod() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name)" ]]; }
  scale "$1" 0 && wait_for 90 no_pod "$1"
}

# --- what is seen ----------------------------------------------------------------------------
WIRE=/dev/null FROM=0 # the lines of slices.py of this case, and how many `mark` has passed
tap() { # NF PROGRAM ARGS...: lines about slices, until end_taps or for 15 minutes
  local nf="$1" program="$2" before; shift 2
  before="$(grep -c '^tapping' "${WIRE}")"
  "${K[@]}" exec -i "deploy/${nf}" -c "${nf}" -- perl - "$@" <"${program}" 2>&1 \
    | python3 "${here}/slices.py" >>"${WIRE}" &
  tapping() { (($(grep -c '^tapping' "${WIRE}") > before)); }
  wait_for 60 tapping || { seen="no capture at the ${nf}: $(tail -1 "${WIRE}")"; return 1; }
}
end_taps() { # captures are the only jobs of the scenario
  # shellcheck disable=SC2046  # a word for each
  { kill $(jobs -p) && wait; } 2>/dev/null
  WIRE=/dev/null
}
mark() { FROM="$(wc -l <"${WIRE}")"; }
wire() { tail -n "+$((FROM + 1))" "${WIRE}" | grep "^$1 "; } # KIND
said() { wire "$1" >/dev/null; }
last() { wire "$1" | tail -1 | grep . || echo "no $1"; }
queries() { wire query | sed 's/^query //' | paste -sd+ - | grep . || echo none; }
both() { echo "$(last request), $(last accept), query $(queries)"; }

# --- the network -----------------------------------------------------------------------------
GNB_NOW=gnb NSSF_NOW=nssf
gnb_is() { # NAME: the gNB runs with $S/NAME.yaml, and is captured
  if [[ "${GNB_NOW}" != "$1" ]]; then
    GNB_NOW="not known"
    patch_file nextgsim-configs gnb.yaml "${S}/$1.yaml" && roll gnb && GNB_NOW="$1" || return 1
  fi
  tap gnb "${here}/../verify-ran/wire.pl" tap 900 38412
}
core_is() { # CASE NSSF AMF GNB: they run with these files of $S, and all captures are there
  seen="the core did not start"
  end_taps
  WIRE="${S}/$1.wire" FROM=0
  : >"${WIRE}"
  # The AMF last: its connections to the NSSF and to the SMF have to begin in the captures.
  stop ue-nssai && stop amf || return 1
  if [[ "${NSSF_NOW}" != "$2" ]]; then
    NSSF_NOW="not known"
    patch_file nextgcore-configs nssf.yaml "${S}/$2.yaml" && roll nssf && NSSF_NOW="$2" || return 1
  fi
  tap nssf "${here}/sbi.pl" 900 && tap smf "${here}/sbi.pl" 900 || return 1
  patch_file nextgcore-configs amf.yaml "${S}/$3.yaml" && scale amf 1 && gnb_is "$4" || return 1
  seen=""
}
start_ue() { # MCC MNC NUMBER SLICES SESSION [JAVASCRIPT]: ue-nssai with this home PLMN, default
  # configured NSSAI and session, all SSTs. JAVASCRIPT gives the subscriber `s` its slices after
  # SST 1. NUMBER is another one in each case: the UDM says when the slices of a subscriber
  # changed, and then the UE gets a Configured NSSAI in any case.
  local ue slices="" sst
  ue="$1$2$(printf '%010d' "$3")"
  for sst in $4; do slices+="{sst: ${sst}, sd: null}, "; done
  ue_file "${ue}" >"${S}/ue-nssai.yaml" <<SETTINGS && subscriber "${ue}" "821000000$3" "${6:-}" \
    && patch_file verify-nssai-ue ue.yaml "${S}/ue-nssai.yaml" && scale ue-nssai 1 \
    && wait_for 120 registered && wait_for 60 has_address ue-nssai || { seen="ue-nssai has not registered or has no session: $(both)"; return 1; }
hplmn: {mcc: $((10#$1)), mnc: $((10#$2)), long_mnc: false}
configured_nssai: {slices: [${slices%, }]}
sessions: [{type: Ipv4, s_nssai: {sst: $5, sd: null}, apn: internet, is_emergency: false}]
supported_algs: {nia1: true, nia2: true, nia3: true, nea1: false, nea2: false, nea3: false}
SETTINGS
}
again() { # ue-nssai leaves and registers anew
  enabled() { ue_cli ue-nssai enable-5gs | grep 'Enabling 5GS' >/dev/null; }
  ue_cli ue-nssai 'deregister disable-5g' >"${S}/deregister.txt"
  wait_for 60 not_registered && wait_for 60 enabled && wait_for 90 registered
}
moves_to() { # GNB: the cell is another one, so the UE updates its registration
  mark
  gnb_is "$1" && wait_for 120 said accept
}
ping_ue() { # a packet from the UPF to the UE is answered within 20 s
  local ip
  ip="$(address ue-nssai)"
  "${K[@]}" exec deploy/upf -c upf -- ping -c 10 -i 2 -W 2 "${ip%/*}" 2>&1 | tee "${S}/ping.txt" \
    | grep -E '[1-9][0-9]* (packets )?received' >/dev/null
}
also() { printf 's.slice.push({...s.slice[0], sst: %s, default_indicator: false}); ' "$@"; } # SST...
counted() { # the UEs that the NSACF counts for its two slices
  local q
  for q in 1 2; do
    "${K[@]}" exec deploy/nsacf -c nsacf -- curl -s --http2-prior-knowledge --max-time 5 \
      "http://127.0.0.1:7790/nnsacf-nsac/v1/slice-quotas/quota-${q}" 2>/dev/null \
      | python3 -c 'import json, sys; print(json.load(sys.stdin)["currentUes"])' 2>/dev/null || echo -
  done | xargs
}

# --- the cases -------------------------------------------------------------------------------
case_home() {
  core_is home nssf amf-slices gnb-slices && start_ue 999 70 101 1 1 "$(also 2)" || return 1
  seen="$(both)"
  mark; again || { seen+="; not registered again"; return 1; }
  seen+="; again: $(both)"
  [[ "${seen}" == "request initial slices=1 default-configured=yes, accept allowed=1 configured=1,2 rejected=none, query none; again: request initial slices=1,2 default-configured=no, accept allowed=1,2 configured=none rejected=none, query none" ]]
}
case_unserved() {
  core_is unserved nssf amf-slices gnb-slices && start_ue 999 70 102 "1 3" 1 "$(also 3)" || return 1
  seen="$(both)"
  [[ "${seen}" == "request initial slices=1,3 default-configured=yes, accept allowed=1 configured=1,3 rejected=3/area, query requested=1,3 default-configured=yes home=none" ]]
}
case_update() { # a UE of 999-71 registers in 999-70 first
  core_is update nssf amf-slices gnb-slices && start_ue 999 71 103 1 1 "$(also 2)" || return 1
  moves_to gnb-71 || { seen="no update in the other PLMN: $(both)"; return 1; }
  seen="$(both); session=$(yes_if ping_ue) new sessions=$(wire session | grep -c .)"
  [[ "${seen}" == "request update slices=1 default-configured=yes, accept allowed=1 configured=1,2 rejected=none, query none; session=yes new sessions=0" ]]
}
case_roamer() {
  core_is roamer nssf-maps amf-slices gnb-slices && start_ue 001 01 104 5 5 "s.slice[0].sst = 3;" || return 1
  seen="$(both), $(last session), ping=$(yes_if ping_ue)"
  [[ "${seen}" == "request initial slices=5 default-configured=yes, accept allowed=5:3 configured=5:3 rejected=none, query requested=5 default-configured=yes home=001-01, session 5:3, ping=yes" ]]
}
case_same() {
  core_is same nssf amf-slices gnb-slices && start_ue 001 01 105 1 1 || return 1
  seen="$(both), $(last session), ping=$(yes_if ping_ue)"
  moves_to gnb-area || { seen+="; no update"; return 1; }
  seen+="; moved: $(both), ping=$(yes_if ping_ue)"
  [[ "${seen}" == "request initial slices=1 default-configured=yes, accept allowed=1:1 configured=1:1 rejected=none, query requested=1 default-configured=yes home=001-01, session 1:1, ping=yes; moved: request update slices=1:1 default-configured=no, accept allowed=1:1 configured=none rejected=none, query none, ping=yes" ]]
}
case_mapped() {
  scale nsacf 1 || { seen="the NSACF did not start"; return 1; }
  core_is mapped nssf-maps amf-counts gnb-slices && start_ue 001 01 106 2 2 "$(also 2)" || return 1
  seen="$(both), $(last session), ping=$(yes_if ping_ue), counted $(counted)"
  stop ue-nssai && scale nsacf 0
  [[ "${seen}" == "request initial slices=2 default-configured=yes, accept allowed=2:1 configured=2:1 rejected=none, query requested=2 default-configured=yes home=001-01, session 2:1, ping=yes, counted 1 1" ]]
}

# --- set-up ----------------------------------------------------------------------------------
for nf in amf nssf; do config nextgcore-configs "${nf}.yaml" >"${S}/${nf}.yaml" || die "no ${nf}.yaml"; done
config nextgsim-configs gnb.yaml >"${S}/gnb.yaml" || die "no gnb.yaml"
[[ "$(grep -c '^  tai:$' "${S}/amf.yaml") $(grep -c '^  plmn_support:$' "${S}/amf.yaml") $(grep -c '^        - sst: 1$' "${S}/amf.yaml") $(grep -c '^amf:$' "${S}/amf.yaml")" == "1 1 1 1" \
  && "$(grep -c '^nssf:$' "${S}/nssf.yaml") $(grep -c '^  mnc: 70$' "${S}/gnb.yaml") $(grep -c '^tac: 1$' "${S}/gnb.yaml") $(grep -c '^  - sst: 1$' "${S}/gnb.yaml")" == "1 1 1 1" ]] \
  || die "amf.yaml, nssf.yaml or gnb.yaml has not the lines to change"
# Two PLMNs with a tracking area of the gNB each, and another area in the first one. SST 3 is not served.
awk '{print}
  /^  tai:$/ {print "    - {plmn_id: {mcc: \"999\", mnc: \"71\"}, tac: 1}\n    - {plmn_id: {mcc: \"999\", mnc: \"70\"}, tac: 2}"}
  /^  plmn_support:$/ {print "    - {plmn_id: {mcc: \"999\", mnc: \"71\"}, s_nssai: [{sst: 1}, {sst: 2}]}"}
  /^        - sst: 1$/ {print "        - sst: 2\n        - sst: 5"}' "${S}/amf.yaml" >"${S}/amf-slices.yaml"
sed 's/^amf:$/&\n  nsac_home_plmns: [{mcc: "001", mnc: "01"}]/' "${S}/amf-slices.yaml" >"${S}/amf-counts.yaml"
sed 's/^nssf:$/&\n  nssai_mapping:\n    - {home_plmn: {mcc: "001", mnc: "01"}, serving: {sst: 5}, home: {sst: 3}}\n    - {home_plmn: {mcc: "001", mnc: "01"}, serving: {sst: 2}, home: {sst: 1}}/' \
  "${S}/nssf.yaml" >"${S}/nssf-maps.yaml"
sed 's/^  - sst: 1$/  - {sst: 2, sd: null}\n  - {sst: 5, sd: null}\n&/' "${S}/gnb.yaml" >"${S}/gnb-slices.yaml"
sed 's/^  mnc: 70$/  mnc: 71/' "${S}/gnb-slices.yaml" >"${S}/gnb-71.yaml"
sed 's/^tac: 1$/tac: 2/' "${S}/gnb-slices.yaml" >"${S}/gnb-area.yaml"
restore() {
  local rc=0
  end_taps
  scale ue-nssai 0 && scale nsacf 0 || rc=1
  patch_file nextgcore-configs nssf.yaml "${S}/nssf.yaml" && roll nssf || rc=1
  patch_file nextgcore-configs amf.yaml "${S}/amf.yaml" && scale amf 1 && roll amf || rc=1
  patch_file nextgsim-configs gnb.yaml "${S}/gnb.yaml" && roll gnb || rc=1
  scale ue 1 || rc=1
  return "${rc}"
}
trap 'restore || say "the NFs have not their configuration back"' EXIT
scale ue 0 || die "the first UE does not stop"

run_cases
end_taps
unread wire
log_of amf >"${S}/amf.log"
[[ "$(restarts amf ausf gnb nssf pcf smf udm udr | tee "${S}/restarts.txt")" == "amf=0 ausf=0 gnb=0 nssf=0 pcf=0 smf=0 udm=0 udr=0" ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
[[ -z "${failed}" ]] || verdict
trap - EXIT
restore || die "the NFs have not their configuration back"
verdict
