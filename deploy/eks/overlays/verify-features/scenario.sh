#!/usr/bin/env bash
# The run of verify-features, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order. SNPN is the NID 7AB01234567; what the
# AMF serves is AMF_SNPN_ALLOWED_NIDS. sim is nextgsim.
#
#   snpn          sim#844   The AMF serves SNPN, and cell and UE are of it. The gNB names the NID
#                 sim#942   in NG SETUP REQUEST, INITIAL UE MESSAGE and each UPLINK NAS TRANSPORT.
#                 #2936     The serving network name at the UDM ends in the NID, and the UE
#                 #2937     registers, so it has the same RES*. Its REGISTRATION REQUEST has no IEI
#                           A6, A7 or A9, and no NID IE: it has no 5G-GUTI of another SNPN.
#   snpn-refused  #2937     The same with the NID 00000000000: 5GMM cause #75, no authentication.
#   plmn-cell     #2937     The AMF serves SNPN, and the cell has no NID: cause #15, no
#                           authentication. A UE of another PLMN tries this one too, as its own is
#                 sim#1107  not there, and is refused in the same way. Then it is asked to register
#                           for emergency services, and does from the same cell, with null
#                           algorithms.
#   redcap        sim#943   A RedCap UE: INITIAL UE MESSAGE has the RedCap Indication, and the SMF
#                 #2936     lowers the Session-AMBR. Neither for another UE at the same gNB. The
#                           RAT type is in verify-core / rat.
#   mint          #2936     The second subscription of a UE registers for disaster roaming of the
#                           PLMN 001-01: registration type 7 and the IE for that PLMN (16), which
#                           the AMF reads. The accept has bit 7 of the registration result, the
#                           metric counts one, and the UDM has the AMF of that subscription. The
#                           first subscription has none of these.
#   plmn          sim#844   No NID anywhere: the serving network name has none, and the UE registers.
#   redcap-change #4045     Another Session-AMBR for a RedCap UE: see cases-redcap-change.sh.
#
# Each case starts gnb-features and ue-features anew, and the AMF, so that wire.pl of verify-ran
# captures the NG SETUP REQUEST at the gNB. n2.py says at once what counts in the messages, and only
# that is kept. The gNB and the UE of the base are off during the run. AS security is on in all cases,
# which needs a gNB and a UE of nextgsim with #1082 and #1084.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted, and the AMF has its
# environment back.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC2034  # verify.sh reads it
CASES="snpn snpn-refused plmn-cell redcap mint plmn"
# shellcheck source=cases-redcap-change.sh
source "${here}/cases-redcap-change.sh"
SNPN=7AB01234567 UE=999700000000111 SECOND=999700000000112
NAME=5G:mnc070.mcc999.3gppnetwork.org
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"

yes_if() { if "$@"; then printf yes; else printf no; fi; } # CMD...
ue_log() { "${K[@]}" logs deploy/ue-features -c ue 2>/dev/null; }
mark() { UDM_FROM="$(log_of udm | wc -l)" SMF_FROM="$(log_of smf | wc -l)"; } # since_* begin here
since_udm() { log_of udm | tail -n "+$((UDM_FROM + 1))"; }
since_smf() { log_of smf | tail -n "+$((SMF_FROM + 1))"; }
names() { since_udm | sed -nE 's/.*Generate Auth Data: SNN=([^ ]+).*/\1/p' | sort -u | xargs; }
registered() { # [N]: so many registrations of ue-features
  (($(ue_log | grep -c 'Received Registration Accept: UE is now') >= ${1:-1}))
}
rejected() { ue_log | grep -E 'Registration Reject: cause ' >/dev/null; }
lowered() { since_smf | grep 'RedCap UE: session-AMBR reduced from UL/DL' >/dev/null; }

pods() { "${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name | grep -c .; } # DEPLOYMENT
pods_are() { [[ "$(pods "$1")" == "$2" ]]; }                                      # DEPLOYMENT N
stop() { scale "$1" 0 && wait_for 90 pods_are "$1" 0; }                           # DEPLOYMENT
serve() { # [NIDS]: a new AMF, which serves these
  local setting="AMF_SNPN_ALLOWED_NIDS=${1:-}"
  [[ -n "${1:-}" ]] || setting=AMF_SNPN_ALLOWED_NIDS- # removes it
  if [[ "${NIDS}" == "${1:-}" ]]; then
    roll amf || return 1
  else
    "${K[@]}" set env deployment/amf "${setting}" >/dev/null && NIDS="${1:-}" && rolled amf || return 1
  fi
  wait_for 90 pods_are amf 1
}

gnb_file() { # [NID]: with AS security, so the UE takes the network of the cell from SIB1
  awk '!/^(nci|as_security_enabled|si_broadcast_period_ms):/' <<<"${GNB_BASE}"
  printf 'nci: 0x000000020\nas_security_enabled: true\n'
  [[ -z "${1:-}" ]] || in_snpn "$1"
}
in_snpn() { printf 'snpn_config: {nid: "%s"}\n' "$1"; } # NID: settings of a gNB or a UE
n2() { grep -E "^$1( |\$)" "${N2}"; }                                 # MESSAGE: its lines of the capture
of() { n2 "$1" | sed -nE "s/.* $2=([^ ]*).*/\1/p" | sort -u | xargs; } # MESSAGE KEY: its values
with_ie() { n2 initial | grep -E " ies=([0-9A-F,]*,)?$1(,|\$)"; }     # IEI: the requests that have it
has() { "$@" >/dev/null; }                                            # CMD...
forget() { # what the capture has had, but for what was not read
  local kept
  kept="$(grep '^unread' "${N2}")"
  printf '%s' "${kept:+${kept}$'\n'}" >"${N2}"
}
start() { # NAME [NIDS [NID-OF-THE-CELL]]: the AMF and the gNB, with NG set up while the capture runs
  N2="${S}/$1.n2"
  stop ue-features && stop gnb-features && gnb_file "${3:-}" >"${S}/gnb.yaml" \
    && patch_file verify-features gnb.yaml "${S}/gnb.yaml" && scale gnb-features 1 \
    || { seen="gnb-features did not start"; return 1; }
  : >"${N2}"
  "${K[@]}" exec -i deploy/gnb-features -c gnb -- perl - tap 900 38412 <"${here}/../verify-ran/wire.pl" 2>&1 \
    | python3 "${here}/n2.py" >>"${N2}" &
  wait_for 60 has n2 tapping || { seen="no capture: $(cat "${N2}")"; return 1; }
  serve "${2:-}" || { seen="the AMF did not start"; return 1; }
  wait_for 180 has n2 setup || { seen="the gNB has not set NG up"; return 1; }
}
start_ue() { # ue-features anew, with these settings from stdin
  ue_file "${UE}" | sed 's/"gnb\./"gnb-features./' >"${S}/ue.yaml" && stop ue-features && mark \
    && patch_file verify-features ue.yaml "${S}/ue.yaml" && scale ue-features 1 \
    || { seen="ue-features did not start"; return 1; }
}

# Each case_* sets `seen`, and returns 0 if that is what must be seen.
case_snpn() {
  start snpn "${SNPN}" "${SNPN}" && start_ue <<<"$(in_snpn "${SNPN}")" || return 1
  wait_for 120 registered
  seen="setup=$(of setup nid) initial=$(of initial nid) uplink=$(of uplink nid) type=$(of initial type)"
  seen+=" private=$(yes_if has with_ie 'A[679]') nid-ie=$(yes_if has with_ie 32) name=$(names) registered=$(yes_if registered)"
  [[ "${seen}" == "setup=${SNPN} initial=${SNPN} uplink=${SNPN} type=1 private=no nid-ie=no name=${NAME}:${SNPN} registered=yes" ]]
}
refused() {
  wait_for 120 rejected
  seen="initial=$(of initial nid) type=$(of initial type) cause=$(of reject cause) names=$(names) registered=$(yes_if registered)"
}
case_snpn-refused() {
  start snpn-refused "${SNPN}" 00000000000 && start_ue <<<"$(in_snpn 00000000000)" || return 1
  refused
  [[ "${seen}" == "initial=00000000000 type=1 cause=75 names= registered=no" ]]
}
case_plmn-cell() {
  start plmn-cell "${SNPN}" && start_ue </dev/null || return 1
  refused
  forget
  start_ue <<'YAML' || return 1
supi: {supi_type: Imsi, value: "001010000000111"}
hplmn: {mcc: 1, mnc: 1, long_mnc: false}
sessions: []
YAML
  wait_for 120 rejected && ue_cli ue-features emergency-register >"${S}/emergency.txt" && wait_for 90 registered
  seen+="; visitor: initial=$(of initial nid) types=$(of initial type) cause=$(of reject cause) accepted=$(yes_if has n2 accept) registered=$(yes_if registered)"
  [[ "${seen}" == "initial=none type=1 cause=15 names= registered=no; visitor: initial=none types=1 4 cause=15 accepted=yes registered=yes" ]]
}
case_redcap() {
  local setting all=""
  start redcap || return 1
  for setting in true false; do
    forget
    start_ue <<<"redcap: ${setting}" || return 1
    wait_for 120 registered && wait_for 60 has_address ue-features
    all+="redcap ${setting}: indication=$(of initial redcap) lowered=$(yes_if lowered) session=$(yes_if has_address ue-features); "
  done
  seen="${all}"
  [[ "${seen}" == "redcap true: indication=yes lowered=yes session=yes; redcap false: indication=no lowered=no session=yes; " ]]
}
counted() { # the registrations for disaster roaming, as the new AMF counts them
  "${K[@]}" exec deploy/amf -c amf -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | awk '$1 == "amf_registration_requests_total{type=\"disaster_roaming_initial\"}" {n = $2} END {print n + 0}'
}
case_mint() {
  start mint || return 1
  # NEA0, so that the capture can read the accepts.
  start_ue <<YAML || return 1
sessions: []
supported_algs: {nia1: true, nia2: true, nia3: true, nea1: false, nea2: false, nea3: false}
mint_config: {enabled: true, secondary_supis: ["${SECOND}"], simultaneous_registration: true, disaster_roaming: true, disaster_plmn: {mcc: 1, mnc: 1, long_mnc: false}}
YAML
  wait_for 120 registered 2
  seen="types=$(of initial type) with-plmn=$(with_ie 16 | sed -nE 's/.* type=([0-9]).*/\1/p' | sort -u | xargs)"
  seen+=" read=$(log_of amf | sed -nE 's/.*PLMN with the disaster condition: ([^ ]+).*/\1/p' | sort -u | xargs)"
  seen+=" private=$(yes_if has with_ie 'A[679]') accepts=$(of accept disaster) counted=$(counted)"
  seen+=" udm=$(sbi 20 udm "nudm-uecm/v1/imsi-${SECOND}/registrations/amf-3gpp-access" | grep -c amfInstanceId)"
  [[ "${seen}" == "types=1 7 with-plmn=7 read=001-01 private=no accepts=no yes counted=1 udm=1" ]]
}
case_plmn() {
  start plmn && start_ue </dev/null || return 1
  wait_for 120 registered
  seen="setup=$(of setup nid) initial=$(of initial nid) uplink=$(of uplink nid) name=$(names) registered=$(yes_if registered)"
  [[ "${seen}" == "setup=none initial=none uplink=none name=${NAME} registered=yes" ]]
}

# --- set-up ----------------------------------------------------------------------------------
NIDS="" N2=/dev/null
GNB_BASE="$(config nextgsim-configs gnb.yaml)"
grep -q '^nci: ' <<<"${GNB_BASE}" || die "gnb.yaml has no nci"
finish() {
  local rc=0
  # A capture ends with the pod of its gNB.
  stop ue-features && stop gnb-features && wait || rc=1
  [[ -z "${NIDS}" ]] || serve || rc=1
  scale gnb 1 && scale ue 1 || rc=1
  return "${rc}"
}
subscriber "${UE}" 821000000111 '' && subscriber "${SECOND}" 821000000112 '' || die "the subscribers are not there"
trap 'finish || say "the AMF, the gNB or the UE of the base is not back"' EXIT
stop ue && stop gnb || die "the gNB and the UE of the base do not stop"

run_cases
unread n2
log_of amf >"${S}/amf.log"
ue_log >"${S}/ue.log"
r="$(restarts amf ausf smf udm udr gnb-features ue-features)"
[[ "${r}" == "amf=0 ausf=0 gnb=0 smf=0 udm=0 udr=0 ue=0" ]] || die "containers restarted, or are not there: ${r}"
[[ -z "${failed}" ]] || verdict
trap - EXIT
finish || die "the AMF, the gNB or the UE of the base is not back"
verdict
