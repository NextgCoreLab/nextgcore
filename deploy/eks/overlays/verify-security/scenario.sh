#!/usr/bin/env bash
# The run of verify-security, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   credentials    #63    The UDM answers an NF with its certificate and its token. It does not
#                  #1665  with no certificate, with one of another CA, without TLS, without a
#                  #2912  token, with a changed one, with that of another NF, for another NF type
#                         or for another service. The NRF gives no token to an NF type that has no
#                         business with the UDM, nor in the name of another NF. No log has a token.
#   registrations  #2775  The UE of the base has a session: its AMF and its SMF are registered at
#                         the UDM. A second AMF, a second SMF and an SMF at the registration of
#                         the AMF get 403, and nothing has changed. The registration of the SMF
#                         ends with the session, and that of the AMF when the UE leaves.
#   mbs-owner      #3121  Two consumers create an MBS session each. Each sees its own only, and
#                         gets 403 for the other one.
#   issuer         #2913  Every NF takes the tokens of the NRF of the base only. The UDM is told
#                         the ID of another NRF: it refuses them for their `iss`, and the UE does
#                         not register until the UDM has the first ID again.
#   scp            #2775  The core sends its requests through an SCP. The registrations are the
#                         same, begin and end the same, and the other NFs get the same 403 there.
#                         Then the SCP also finds the producers and asks for the tokens. It takes
#                         no request without a certificate, nor one in the name of another NF.
#   nswo           #2657  An NSWOF authenticates the UE of the base for a WLAN: 403 unless its record
#                         allows that, then it gets the MSK that the UE has, and no KSEAF. An AMF
#                         gets 403 for it, and the NSWOF for the 5GS. The UE still accepts a
#                         steering of roaming, so the KAUSF of its registration has stayed.
#   plmns          #3286  The core serves a second PLMN, 001-01, and the gNB and the UE move there
#                         and back, the UE with a subscriber of each PLMN. It registers in both:
#                         first directly, then with an SCP that finds the producers. An AMF of both
#                         PLMNs gets a token for each, with which the AUSF authenticates a UE of
#                         that PLMN and not of the other one, and none for a third PLMN. A session
#                         in the second PLMN is not checked. Its subscriber stays in the database.
#   amf-sender     #2823  The AMF takes a UE from an AMF only, and from one that the NRF lists: 403 to
#                  #3274  an SMF, and to an AMF whose profile has gone. The UE stays where it is.
#                         The requests have no UE context in them, so no UE moves: verify-two-amfs has
#                         the UEs that go from one AMF to the other.
#   nrf-redirect   #3360  The NRF of the AMF answers each request with 307 to a second NRF. The AMF
#                  #3950  registers at none while that one is not in NEXTGCORE_NRF_OTHER_INSTANCES,
#                         and there when it is; its heartbeats go straight there. Only the AMF
#                         moves, so no UE registers meanwhile.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen; exit 0
# only if all pass and no container has restarted. Before each case and at the end, also of a run
# that is stopped, the NFs have their settings back and the callers have left the NRF. Everything
# goes through kubectl inside the namespace: no port-forward, nothing published. Captures, which
# have no token, under $OUT/scenario/.
set -uo pipefail
CASES="credentials registrations mbs-owner issuer scp nswo plmns amf-sender nrf-redirect"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"
IDS="${here}/../../../../docker/rust/certs/nf-identities.txt"
BASE=(amf ausf bsf nrf nssf pcf smf udm udr)
REGISTRATIONS="nudm-uecm/v1/imsi-${FIRST_UE}/registrations"
SECOND_UE=001010000000001 # of the PLMN 001-01
MBS=nmbsmf-mbssession/v1/mbs-sessions

# --- the callers ---------------------------------------------------------------------------------
call() { "${K[@]}" exec deploy/callers -c callers -- sh /verify/caller.sh "$@" </dev/null 2>/dev/null; }
id_of() { awk -v n="$1" '$1 == n {print $3}' "${IDS}"; }                                    # NF
as() { awk -v n="$1" '$1 == n {print $1, $3, $2}' "${IDS}"; }                              # NF: with its ID and type
token() { # NF PEER SERVICE [NF] [PLMN]: what the NRF says to a request with the certificate of the last NF
  local who
  read -ra who <<<"$(as "$1")"
  call token "${4:-$1}" "${who[@]:1}" "$2" "$3" ${5:+"$5"}
}
enter() { # NF PEER SERVICE [PLMN...]: it has a profile, of these PLMNs, and a token
  local who got
  read -ra who <<<"$(as "$1")"
  got="$(call register "${who[@]}" "${@:4}")"
  [[ "${got}" == 20[01] ]] || { seen+="the NRF answers ${got:-nothing} to the profile of $1"; return 1; }
  got="$(token "${@:1:3}")"
  [[ "${got}" == token ]] || { seen+="the NRF gives $1 no token for $3: ${got:-nothing}"; return 1; }
}
ask() { # NAME CERTIFICATE TOKEN HOST METHOD PATH [BODY]: the status; $S/NAME.json and .location
  local name="$1"; shift
  call ask "$@" >"${S}/answer.txt"
  sed '$d' "${S}/answer.txt" | sed '$d' >"${S}/${name}.json"
  sed '$d' "${S}/answer.txt" | tail -1 >"${S}/${name}.location"
  tail -1 "${S}/answer.txt" | grep . || echo none
}
get() { # NAME EXPRESSION of the answer `d`
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "${S}/$1.json" "$2" 2>/dev/null || echo unreadable
}
answers() { [[ "$(ask "$@")" == "${status}" ]]; } # as ask, until `status`

# --- the core ------------------------------------------------------------------------------------
stop() { # DEPLOYMENT: until it has no pod
  no_pod() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name)" ]]; }
  scale "$1" 0 && wait_for 90 no_pod "$1"
}
registered() { # NF: at the NRF. Not `grep -q`: that leaves at the line, and kubectl fails with the rest
  "${K[@]}" exec "deploy/$1" -c "$1" -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | grep -x 'nextgcore_nrf_registered 1' >/dev/null
}
ISSUER="" # of the UDM, while it is not that of the base
issuer() { # ID: the UDM takes the tokens of this NRF
  ISSUER="$1"
  stop udm && "${K[@]}" set env deployment/udm "NEXTGCORE_SBI_TOKEN_ISSUERS=$1" >/dev/null && scale udm 1 \
    && wait_for 60 registered udm || { seen+="the UDM does not start with the issuer $1"; return 1; }
  [[ "$1" != "$(id_of nrf)" ]] || ISSUER=""
}
RELAYED="" # while the core sends its requests through the SCP
CORE=(amf ausf pcf smf udm)
core_env() { # NAME=VALUE...: at each NF of the core, which then is at the NRF again
  local nf
  "${K[@]}" set env "${CORE[@]/#/deployment/}" "$@" >/dev/null || return
  for nf in "${CORE[@]}"; do rolled "${nf}" && wait_for 60 registered "${nf}" || { seen+="${nf} does not start with $*"; return 1; }; done
}
nrf_is() { # FILE NF...: the NRF runs with $S/FILE. It has no state file, so it then knows no NF and has
           # another key. The NFs come back by themselves (#3963), but at different times: these start
           # again here, so that the case goes on with all of them
  local nf
  patch_file nextgcore-configs nrf.yaml "${S}/$1" && roll nrf || return
  for nf in "${@:2}"; do roll "${nf}" && wait_for 60 registered "${nf}" || { seen+="${nf} does not start again; "; return 1; }; done
}
through_scp() { # own|scp: the NFs find the producers themselves, or the SCP does
  RELAYED=yes
  stop scp && scale scp 1 || { seen+="the SCP does not start"; return 1; }
  if [[ "$1" == scp ]]; then
    # The NRF takes the certificate of a consumer from this SCP, and requests over TLS with a
    # certificate only, as it must for that under the production profile.
    config nextgcore-configs nrf.yaml >"${S}/nrf.yaml"
    sed -e 's/client_auth: optional/client_auth: required/' -e "s/^    oauth2:\$/&\\
      trust_forwarded_client_cert: true\\
      trusted_xfcc_terminators: [\"urn:uuid:$(id_of scp)\"]/" "${S}/nrf.yaml" >"${S}/nrf-scp.yaml"
    [[ "$(grep -cE 'client_auth: required|trusted_xfcc_terminators' "${S}/nrf-scp.yaml")" == 2 ]] && nrf_is nrf-scp.yaml bsf nssf udr \
      || { seen+="the NRF does not start with the SCP as a terminator"; return 1; }
    core_env NEXTGCORE_SBI_SCP=https://scp:7777 NEXTGCORE_SBI_SCP_DISCOVERY=scp || return 1
  else
    core_env NEXTGCORE_SBI_SCP=https://scp:7777 || return 1
  fi
  roll ue # it registers at the new AMF
}
directly() { # the NFs of the base as they were
  local rc=0
  [[ ! -s "${S}/nrf-scp.yaml" ]] || nrf_is nrf.yaml bsf nssf udr || rc=1
  core_env NEXTGCORE_SBI_SCP- NEXTGCORE_SBI_SCP_DISCOVERY- && roll ue || rc=1
  scale scp 0 || rc=1
  ((rc)) || RELAYED=""
  return "${rc}"
}
passed_on() { # RESOURCE: the SCP chose the UDM for this registration. It does not log the subscriber
  yes_if in_log scp "SCP: PUT (https?://[^/ ]+)?/nudm-uecm/v1/[^/ ]+/registrations/$1 -> .*\\(producer $(id_of udm),"
}
PLMNS="" # while the core or its UE has the settings of two PLMNs
with_second() { # FILE KEY: FILE of the base, where the list KEY has its entry for 001-01 too
  python3 - "$@" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
entries = re.search(rf'^  {sys.argv[2]}:\n((?:    .*\n)+)', text, re.M)
second, n = re.subn(r'mcc: "999"(\s+)mnc: "70"', r'mcc: "001"\1mnc: "01"', entries[1])
assert n == 1, entries[1]
print(text[:entries.end()] + second + text[entries.end():], end='')
PY
}
two_plmns() {
  local nf
  for nf in nrf amf ausf; do config nextgcore-configs "${nf}.yaml" >"${S}/one-${nf}.yaml"; done
  for nf in gnb ue; do config nextgsim-configs "${nf}.yaml" >"${S}/one-${nf}.yaml"; done
  with_second "${S}/one-nrf.yaml" serving >"${S}/two-nrf.yaml" \
    && with_second "${S}/one-amf.yaml" tai >"${S}/two-tai.yaml" \
    && with_second "${S}/two-tai.yaml" plmn_support >"${S}/two-amf.yaml" \
    && sed 's/^ausf:$/&\
  serving_networks: ["999-70", "001-01"]/' "${S}/one-ausf.yaml" >"${S}/two-ausf.yaml" \
    && sed -E 's/^(  mcc:) 999$/\1 1/; s/^(  mnc:) 70$/\1 1/' "${S}/one-gnb.yaml" >"${S}/two-gnb.yaml" \
    && ue_file "${SECOND_UE}" >"${S}/two-ue.yaml" <<<'hplmn: {mcc: 1, mnc: 1, long_mnc: false}' \
    && subscriber "${SECOND_UE}" 821000000301 "" || { seen+="no settings for two PLMNs"; return 1; }
  PLMNS=yes
  core_of two
}
core_of() { # one|two: the NFs with the files for so many PLMNs
  local nf
  for nf in amf ausf; do patch_file nextgcore-configs "${nf}.yaml" "${S}/$1-${nf}.yaml" || return; done
  nrf_is "$1-nrf.yaml" udr udm ausf pcf bsf nssf smf amf
}
ue_of() { # one|two: the gNB and the UE are in the first or in the second PLMN
  local nf
  for nf in gnb ue; do patch_file nextgsim-configs "${nf}.yaml" "${S}/$1-${nf}.yaml" && roll "${nf}" || return; done
}
one_plmn() { core_of one && ue_of one && PLMNS=""; }
registers() { # one|two IMSI: whether the UE does, there. An older registration does not count
  local at="nudm-uecm/v1/imsi-$2/registrations/amf-3gpp-access" before
  time_of() { ask "$1" smf-2 smf-2-UDM udm GET "${at}" >/dev/null; get "$1" 'd["registrationTime"] + " " + d["amfInstanceId"]'; }
  before="$(time_of before)"
  ue_of "$1" || return
  anew() { local now; now="$(time_of now)"; [[ "${now}" == *" $(id_of amf)" && "${now}" != "${before}" ]]; }
  yes_if wait_for 120 anew
}
in_both() { # the UE, in the second PLMN and then in the first
  enter smf-2 UDM nudm-uecm || return 1
  seen+="001-01=$(registers two "${SECOND_UE}") 999-70=$(registers one "${FIRST_UE}")"
}
REDIRECTED="" # while the NRF of the AMF is nrf-front
redirected() { # it is
  config nextgcore-configs amf.yaml >"${S}/amf-own.yaml"
  sed -E 's#https://nrf\.[a-z0-9.-]+:7777#https://nrf-front:7777#' "${S}/amf-own.yaml" >"${S}/amf-front.yaml"
  [[ "$(grep -c 'https://nrf-front:7777' "${S}/amf-front.yaml")" == 1 ]] || { seen+="amf.yaml has not one NRF"; return 1; }
  REDIRECTED=yes
  scale nrf-2 1 && scale nrf-front 1 || { seen+="the second NRF does not start"; return 1; }
  patch_file nextgcore-configs amf.yaml "${S}/amf-front.yaml" && roll amf || { seen+="the AMF does not start"; return 1; }
}
other_nrfs() { # =URI|-: the AMF has this list, or none
  "${K[@]}" set env deployment/amf "NEXTGCORE_NRF_OTHER_INSTANCES$1" >/dev/null && rolled amf
}
own_nrf() { # the AMF as it was, and the UE at the new one
  local nf rc=0
  other_nrfs - && patch_file nextgcore-configs amf.yaml "${S}/amf-own.yaml" && roll amf && wait_for 60 registered amf && roll ue || rc=1
  for nf in nrf-front nrf-2; do scale "${nf}" 0 || rc=1; done
  ((rc)) || REDIRECTED=""
  return "${rc}"
}
RECORD="" # while the record of the UE of the base has more than before
record() { # JAVASCRIPT: an update of that record
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval \
    "print('matched ' + db.subscribers.updateOne({imsi: '${FIRST_UE}'}, $1).matchedCount)" 2>&1 | grep -x 'matched 1' >/dev/null
}
ue_keys() { # `K OPc` of the UE of the base, in hex
  config nextgsim-configs ue.yaml | sed -nE 's/^(key|op): \[(.*)\].*/\2/p' | sed 's/0x//g; s/[, ]//g' | tr A-F a-f | xargs
}
nswo() { # NF NETWORK-NAME: caller.sh nswo for the UE of the base
  ue_keys | "${K[@]}" exec -i deploy/callers -c callers -- sh /verify/caller.sh nswo "$@" "${FIRST_UE}" 2>/dev/null
}
ue_ready() { # the UE of the base has its session, anew unless it has one. It may have just started
  wait_for 40 has_address ue || { roll ue && wait_for 180 has_address ue; } || { seen+="the UE has no session"; return 1; }
}
yes_if() { if "$@"; then echo yes; else echo no; fi; }
restore() {
  local nf rc=0
  [[ -z "${ISSUER}" ]] || { issuer "$(id_of nrf)" && roll ue; } || rc=1
  [[ -z "${RELAYED}" ]] || directly || rc=1
  [[ -z "${PLMNS}" ]] || one_plmn || rc=1
  [[ -z "${REDIRECTED}" ]] || own_nrf || rc=1
  [[ -z "${RECORD}" ]] || record "{\$unset: {'security.nswoAllowed': '', sor_info: ''}}" && RECORD="" || rc=1
  scale mbsmf 0 || rc=1
  for nf in smf-2 amf-2 nef sbi-rt-nef nswof; do call leave "${nf}" "$(id_of "${nf}")" >/dev/null; done
  return "${rc}"
}
before_case() { # a case that failed may have left the NFs as it had them
  restore || { seen+="${seen:+; }the NFs have not their settings back"; return 1; }
}

# --- the cases -----------------------------------------------------------------------------------
case_credentials() {
  local at="${REGISTRATIONS}/amf-3gpp-access" nf n=0
  ue_ready && enter smf-2 UDM nudm-uecm && enter amf-2 AUSF nausf-auth && enter amf-2 UDM nudm-sdm || return 1
  call foreign smf-2 "$(id_of smf-2)" && call changed smf-2 UDM || { seen="no other certificate or token was made"; return 1; }
  seen="right=$(ask right smf-2 smf-2-UDM udm GET "${at}") no-certificate=$(ask no-certificate - smf-2-UDM udm GET "${at}")"
  seen+=" other-CA=$(ask other-ca foreign smf-2-UDM udm GET "${at}") no-TLS=$(call plain udm "${at}")"
  seen+=" no-token=$(ask no-token smf-2 - udm GET "${at}") changed=$(ask changed smf-2 changed udm GET "${at}")"
  seen+=" of-another=$(ask of-another amf-2 smf-2-UDM udm GET "${at}")"
  seen+=" for-the-AUSF=$(ask for-ausf amf-2 amf-2-AUSF udm GET "${at}")/$(get for-ausf 'd["invalidParams"][0]["param"]')"
  seen+=" other-service=$(ask other-service amf-2 amf-2-UDM udm GET "${at}") again=$(ask again smf-2 smf-2-UDM udm GET "${at}")"
  seen+="; NRF: PCF=$(token pcf UDM nudm-uecm) other-name=$(token smf-2 UDM nudm-uecm amf-2)"
  seen+=" no-certificate=$(token smf-2 UDM nudm-uecm -)"
  for nf in "${BASE[@]}"; do n=$((n + $(log_of "${nf}" | grep -cE 'eyJ[A-Za-z0-9_-]{10}'))); done
  seen+="; tokens in the logs=${n}"
  [[ "${seen}" == "right=200 no-certificate=000 other-CA=000 no-TLS=000 no-token=401 changed=401 of-another=401 \
for-the-AUSF=403/aud other-service=403 again=200; NRF: PCF=400 unauthorized_client other-name=400 invalid_client \
no-certificate=400 invalid_client; tokens in the logs=0" ]]
}
registrations() { # HOST: of the UE of the base, and what others may do to them at udm or scp/udm
  local amf="${REGISTRATIONS}/amf-3gpp-access" smf="${REGISTRATIONS}/smf-registrations/1" smf_id status
  local reader=(smf-2 smf-2-UDM udm GET)
  smf_id="$("${K[@]}" get deployment smf -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="NEXTGCORE_SMF_INSTANCE_ID")].value}')"
  ue_ready && enter smf-2 UDM nudm-uecm && enter amf-2 UDM nudm-uecm || return 1
  seen+="AMF=$(ask amf "${reader[@]}" "${amf}") $(yes_if [ "$(get amf 'd["amfInstanceId"]')" = "$(id_of amf)" ])"
  seen+=" SMF=$(ask smf "${reader[@]}" "${smf}") $(yes_if [ "$(get smf 'd["smfInstanceId"]')" = "${smf_id}" ])"
  seen+="; refused: AMF by-an-AMF=$(ask r1 amf-2 amf-2-UDM "$1" PUT "${amf}" "$(cat "${S}/amf.json")")"
  seen+=" end=$(ask r2 amf-2 amf-2-UDM "$1" PATCH "${amf}" "{\"guami\":$(get amf 'json.dumps(d["guami"])'),\"purgeFlag\":true}")"
  seen+=" by-an-SMF=$(ask r3 smf-2 smf-2-UDM "$1" PUT "${amf}" "$(cat "${S}/amf.json")")"
  seen+=" SMF by-an-SMF=$(ask r4 smf-2 smf-2-UDM "$1" PUT "${smf}" "$(cat "${S}/smf.json")")"
  seen+=" end=$(ask r5 smf-2 smf-2-UDM "$1" DELETE "${smf}") as-the-SMF=$(ask r6 smf-2 smf-2-UDM "$1" DELETE "${smf}?smf-instance-id=${smf_id}")"
  ask amf-after "${reader[@]}" "${amf}" >/dev/null
  ask smf-after "${reader[@]}" "${smf}" >/dev/null
  seen+=" same=$(yes_if cmp -s "${S}/amf.json" "${S}/amf-after.json")/$(yes_if cmp -s "${S}/smf.json" "${S}/smf-after.json")"
  status=404
  ue_cli ue ps-release-all >"${S}/ps-release.txt"
  wait_for 60 answers released "${reader[@]}" "${smf}"
  seen+="; released: SMF=$(ask released "${reader[@]}" "${smf}") AMF=$(ask amf-released "${reader[@]}" "${amf}")"
  ue_cli ue 'deregister normal' >"${S}/deregister.txt"
  wait_for 60 answers left "${reader[@]}" "${amf}"
  seen+="; left: AMF=$(ask left "${reader[@]}" "${amf}")"
  roll ue && ue_ready || return 1
}
REGISTERED="AMF=200 yes SMF=200 yes; refused: AMF by-an-AMF=403 end=403 by-an-SMF=403 SMF by-an-SMF=403 end=403 \
as-the-SMF=403 same=yes/yes; released: SMF=404 AMF=200; left: AMF=404"
case_registrations() {
  registrations udm && [[ "${seen}" == "${REGISTERED}" ]]
}
case_mbs-owner() {
  local nf n=0 own other session=()
  scale mbsmf 1 && wait_for 60 registered mbsmf || { seen="the MB-SMF is not registered"; return 1; }
  for nf in nef sbi-rt-nef; do
    enter "${nf}" MB_SMF nmbsmf-mbssession || return 1
    n=$((n + 1))
    seen+="${seen:+ }$(ask "created-${n}" "${nf}" "${nf}-MB_SMF" mbsmf POST "${MBS}" '{"mbsSession":{"tmgiAllocReq":true,"serviceType":"MULTICAST"}}')"
    session+=("$(sed 's|.*/||' "${S}/created-${n}.location")")
  done
  n=0
  for nf in nef sbi-rt-nef; do
    own="${session[n]:-none}" other="${session[1 - n]:-none}" n=$((n + 1))
    seen+="; ${nf}: list=$(ask "list-${n}" "${nf}" "${nf}-MB_SMF" mbsmf GET "${MBS}")"
    seen+="/$(yes_if [ "$(get "list-${n}" '" ".join(s["mbsSessionId"] for s in d["mbsSessions"])')" = "${own}" ])"
    seen+=" own=$(ask "own-${n}" "${nf}" "${nf}-MB_SMF" mbsmf GET "${MBS}/${own}") other=$(ask "other-${n}" "${nf}" "${nf}-MB_SMF" mbsmf GET "${MBS}/${other}")"
    seen+=" end-other=$(ask "end-other-${n}" "${nf}" "${nf}-MB_SMF" mbsmf DELETE "${MBS}/${other}")"
  done
  seen+="; end: $(ask end-1 nef nef-MB_SMF mbsmf DELETE "${MBS}/${session[0]}") $(ask end-2 sbi-rt-nef sbi-rt-nef-MB_SMF mbsmf DELETE "${MBS}/${session[1]}")"
  [[ "${seen}" == "201 201; nef: list=200/yes own=200 other=403 end-other=403; \
sbi-rt-nef: list=200/yes own=200 other=403 end-other=403; end: 204 204" ]]
}
case_issuer() {
  local at="${REGISTRATIONS}/amf-3gpp-access" rejected
  enter smf-2 UDM nudm-uecm || return 1
  seen="nrf-2: "
  issuer "$(id_of nrf-2)" || return 1
  seen+="$(ask iss smf-2 smf-2-UDM udm GET "${at}") $(get iss 'd["cause"]')/$(get iss 'd["invalidParams"][0]["param"]')"
  roll ue || return 1
  rejected=$(yes_if wait_for 90 in_log ue 'Registration Reject: cause')
  seen+=" UE: refused=${rejected} session=$(yes_if has_address ue)"
  issuer "$(id_of nrf)" || return 1
  roll ue && ue_ready || return 1
  seen+="; nrf: $(ask back smf-2 smf-2-UDM udm GET "${at}") UE: session=yes"
  [[ "${seen}" == "nrf-2: 403 ACCESS_TOKEN_CLAIM_MISMATCH/iss UE: refused=yes session=no; nrf: 200 UE: session=yes" ]]
}

case_scp() {
  local way at="${REGISTRATIONS}/amf-3gpp-access" mine all=""
  mine="$(id_of smf-2):SMF:UDM:nudm-uecm"
  for way in own scp; do
    seen=""
    through_scp "${way}" || return 1
    registrations scp/udm || return 1
    seen+="; no-certificate=$(ask scp-1 - smf-2-UDM scp/udm GET "${at}")"
    if [[ "${way}" == own ]]; then
      # The SCP has no line for these requests.
      stop scp && roll ue || return 1
      seen+="; without the SCP: session=$(yes_if wait_for 40 has_address ue)"
    else
      seen+=" found=$(ask scp-2 smf-2 "${mine}" scp GET "${at}") other-name=$(ask scp-3 amf-2 "${mine}" scp GET "${at}") $(get scp-3 'd["cause"]')"
      seen+="; the SCP found the UDM for: AMF=$(passed_on amf-3gpp-access) SMF=$(passed_on smf-registrations/1)"
    fi
    all+="${all:+ | }${way}: ${seen}"
  done
  seen="${all}"
  directly || return 1
  [[ "${seen}" == "own: ${REGISTERED}; no-certificate=000; without the SCP: session=no | \
scp: ${REGISTERED}; no-certificate=000 found=200 other-name=403 ACCESS_TOKEN_DENIED; the SCP found the UDM for: AMF=yes SMF=yes" ]]
}
case_nswo() {
  local steered
  ue_ready && enter nswof AUSF nausf-auth && enter amf-2 AUSF nausf-auth || return 1
  seen="not allowed: $(nswo nswof 5G:NSWO)"
  RECORD=yes
  record "{\$set: {'security.nswoAllowed': true}}" || { seen+="; the record is not changed"; return 1; }
  allowed() { [[ "$(nswo nswof 5G:NSWO)" != 403* ]]; }
  wait_for 30 allowed
  seen+="; allowed: $(nswo nswof 5G:NSWO) by-an-AMF: $(nswo amf-2 5G:NSWO) for-the-5GS: $(nswo nswof 5G:mnc070.mcc999.3gppnetwork.org)"
  record "{\$set: {sor_info: {steeringContainer: [{plmnId: {mcc: '001', mnc: '01'}, accessTechList: ['NR']}, {plmnId: {mcc: '001', mnc: '02'}, accessTechList: ['NR']}], ackInd: true}}}" \
    || { seen+="; the record is not changed"; return 1; }
  steered=$(yes_if wait_for 60 in_log ue 'Steering of roaming: 2 preferred PLMN')
  seen+="; the UE: steered=${steered} check-failed=$(yes_if in_log ue 'fails the security check') session=$(yes_if has_address ue)"
  [[ "${seen}" == "not allowed: 403 AUTHENTICATION_REJECTED; allowed: EAP_AKA_PRIME AUTHENTICATION_SUCCESS msk=same kSeaf=no \
by-an-AMF: 403 for-the-5GS: 403 SERVING_NETWORK_NOT_AUTHORIZED; the UE: steered=yes check-failed=no session=yes" ]]
}
case_plmns() {
  local plmn network at=nausf-auth/v1/ue-authentications
  ue_ready && two_plmns || return 1
  seen="direct: "
  in_both && enter amf-2 AUSF nausf-auth 999-70 001-01 || return 1
  for plmn in 999-70 001-01; do
    seen+="; for ${plmn}: $(token amf-2 AUSF nausf-auth amf-2 "${plmn}")"
    for network in 999-70 001-01; do
      seen+=" ${network}=$(ask auth amf-2 amf-2-AUSF ausf POST "${at}" "{\"supiOrSuci\":\"suci-0-${network}-0-0-0-0000000001\",\
\"servingNetworkName\":\"5G:mnc0${network#*-}.mcc${network%-*}.3gppnetwork.org\"}")"
      [[ "$(get auth 'd["status"]')" != 403 ]] || seen+=" $(get auth 'd["cause"]')"
    done
  done
  rm -f "${S}/auth.json"
  seen+="; for 001-02: $(token amf-2 AUSF nausf-auth amf-2 001-02) | scp: "
  through_scp scp && in_both || return 1
  directly && one_plmn && ue_ready || return 1
  [[ "${seen}" == "direct: 001-01=yes 999-70=yes; for 999-70: token 999-70=201 001-01=403 SERVING_NETWORK_NOT_AUTHORIZED; \
for 001-01: token 999-70=403 SERVING_NETWORK_NOT_AUTHORIZED 001-01=201; for 001-02: 400 invalid_request | \
scp: 001-01=yes 999-70=yes" ]]
}
case_amf-sender() {
  local at="namf-comm/v1/ue-contexts/imsi-${FIRST_UE}" amf="${REGISTRATIONS}/amf-3gpp-access"
  local reader=(smf-2 smf-2-UDM udm GET)
  ue_ready && enter smf-2 UDM nudm-uecm && ask stays "${reader[@]}" "${amf}" >/dev/null \
    && enter smf-2 AMF namf-comm && enter amf-2 AMF namf-comm || return 1
  # The AMF looks at who sends it before it reads the body. For one that it takes, that one is wrong.
  seen="an-SMF=$(ask s1 smf-2 smf-2-AMF amf PUT "${at}" '{}') $(get s1 'd["error"]["cause"]')"
  seen+=" an-AMF=$(ask s2 amf-2 amf-2-AMF amf PUT "${at}" '{}') $(get s2 'd["error"]["cause"]')"
  call leave amf-2 "$(id_of amf-2)" >/dev/null
  seen+=" without-its-profile=$(ask s3 amf-2 amf-2-AMF amf PUT "${at}" '{}') $(get s3 'd["error"]["cause"]')"
  ask stays-after "${reader[@]}" "${amf}" >/dev/null
  seen+="; the UE: same=$(yes_if cmp -s "${S}/stays.json" "${S}/stays-after.json") session=$(yes_if has_address ue)"
  [[ "${seen}" == "an-SMF=403 HANDOVER_FAILURE an-AMF=400 MANDATORY_IE_MISSING \
without-its-profile=403 HANDOVER_FAILURE; the UE: same=yes session=yes" ]]
}
case_nrf-redirect() {
  local nf amf there to=https://nrf-2:7777
  amf="$(id_of amf)" there="NF ${amf} \\(AMF\\) registered"
  redirected || return 1
  seen="not listed: refused=$(yes_if wait_for 60 in_log amf "not following a 307 redirect of the NRF to ${to}")"
  seen+=" registered=$(yes_if wait_for 20 registered amf) at-nrf-2=$(yes_if in_log nrf-2 "${there}")"
  other_nrfs "=${to}" || { seen+="; the AMF does not start with the list"; return 1; }
  seen+="; listed: registered=$(yes_if wait_for 60 registered amf) at-nrf-2=$(yes_if in_log nrf-2 "${there}")"
  # The NRF wants a heartbeat every 10 s.
  seen+=" missed=$(yes_if wait_for 60 in_log nrf-2 "NF instance ${amf} missed heartbeat")"
  seen+=" by-the-first=$(yes_if in_log nrf-front '^PATCH ') registered=$(yes_if registered amf)"
  for nf in nrf-front nrf-2; do log_of "${nf}" >"${S}/${nf}.log"; done
  own_nrf && ue_ready || return 1
  [[ "${seen}" == "not listed: refused=yes registered=no at-nrf-2=no; \
listed: registered=yes at-nrf-2=yes missed=no by-the-first=no registered=yes" ]]
}

for nf in callers "${BASE[@]}"; do rolled "${nf}" || die "${nf} did not become ready"; done
trap 'restore || say "the NFs have not their settings back"' EXIT
trap 'exit 1' INT TERM
run_cases
for nf in "${BASE[@]}"; do log_of "${nf}" >"${S}/${nf}.log"; done
trap - EXIT
restore || die "the NFs have not their settings back"
[[ "$(restarts callers "${BASE[@]}" | tee "${S}/restarts.txt")" == "amf=0 ausf=0 bsf=0 callers=0 nrf=0 nssf=0 pcf=0 smf=0 udm=0 udr=0" ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
verdict
