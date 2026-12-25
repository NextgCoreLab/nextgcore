#!/usr/bin/env bash
# The run of verify-amf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
#
# The AMF gets a second slice: it serves SST 1 and SST 2 with SD 00000A. The subscriber of
# ue-slice has SST 1 (default), SST 2 with SD 00000A and SST 3. The UE asks for SST 2 with SD
# 00000A, SST 3 and SST 9, and for a PDU session on each of the first two.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   allowed   #2794  The Allowed NSSAI of ue-slice is SST 2 with SD 00000A only, and SST 9, which
#                    is not subscribed, is rejected for the PLMN. SST 3 is rejected too, because
#                    the AMF does not serve it. The first UE, which asks for SST 1, gets SST 1.
#   nssf      #2815  The NSSF is asked for ue-slice, whose SST 3 the AMF does not serve, and not
#                    for the first UE.
#   session   #2793  The session of ue-slice is on SST 2 with SD 00000A, and the UE has its
#                    address.
#   refused   #2793  The session on SST 3 is sent back to the UE, and no SMF is asked for it.
#   reach     #2827  The first UE is released by the gNB. Asked for its reachability, the AMF pages
#             #2828  it and answers when it is back. Released again, it is paged for its current
#                    location, and not for the last known one.
#   transfer  #2819  The context of the first UE, asked for as another AMF does, names its session
#                    with the slice and the DNN, its AMBR and its security capability.
#   moved     #2820  Told that the first UE moved, the AMF does nothing before it has transferred
#                    the context. After that it drops the UE and releases the named session at the
#                    SMF.
#   emergency #2803  ue-slice without its USIM registers for emergency services with its IMEISV,
#             #2730  unauthenticated, and its emergency session has an address: the SMF serves it
#                    without a SUPI.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted, and the AMF gets its
# configuration back.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="allowed nssf session refused reach transfer moved emergency"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

wait_for() { # SECS CMD...: until CMD succeeds
  local end=$(($(date +%s) + $1)); shift
  until "$@"; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}
amf_log() { "${K[@]}" logs deploy/amf -c amf 2>/dev/null; }
logged() { amf_log | grep -qE -- "$1"; }
selections() { # the slice selections the NSSF answered with 200, or `none`
  "${K[@]}" exec deploy/amf -c amf -- curl -sf --max-time 5 http://nssf:9090/metrics 2>/dev/null \
    | awk '$1 == "nssf_selections_total{result=\"success\"}" {v = $2} END {print (v == "" ? "none" : v)}'
}
as_other_amf() { # OPERATION BODY: the answer to another AMF that asks for the first UE
  "${K[@]}" exec deploy/amf -c amf -- curl -s --http2-prior-knowledge --max-time 10 \
    -H 'Content-Type: application/json' --data "$2" \
    "http://127.0.0.1:7777/namf-comm/v1/ue-contexts/imsi-999700000000001/$1" 2>/dev/null
}
transfer() { as_other_amf transfer '{"reason": "MOBI_REG_UE_VALIDATED", "accessType": "3GPP_ACCESS"}'; }
patch_file() { # CONFIGMAP KEY FILE
  "${K[@]}" patch configmap "$1" --type merge \
    -p "$(python3 -c 'import json, sys; print(json.dumps({"data": {sys.argv[1]: open(sys.argv[2]).read()}}))' "$2" "$3")" >/dev/null
}
roll_amf() {
  "${K[@]}" rollout restart deployment/amf >/dev/null && "${K[@]}" rollout status deployment/amf --timeout=300s >/dev/null
}

# --- set-up ----------------------------------------------------------------------------------
"${K[@]}" get configmap nextgcore-configs -o jsonpath='{.data.amf\.yaml}' >"${S}/amf.yaml" \
  && [[ "$(grep -cE '^ *- sst: 1$' "${S}/amf.yaml")" == 1 ]] || die "amf.yaml has not the one slice SST 1"
restore() { patch_file nextgcore-configs amf.yaml "${S}/amf.yaml" && roll_amf; }
awk '{print} /^ *- sst: 1$/ {i = $0; sub(/-.*/, "", i); print i "- sst: 2"; print i "  sd: 10"}' \
  "${S}/amf.yaml" >"${S}/amf-two-slices.yaml"

# The first UE's configuration, with its own SUPI, slices and sessions.
"${K[@]}" get configmap nextgsim-configs -o jsonpath='{.data.ue\.yaml}' >"${S}/ue.yaml" || die "no ue.yaml"
{
  awk '/^[^ #]/ {drop = ($0 ~ /^(sessions|configured_nssai):/)} !drop' "${S}/ue.yaml" \
    | sed 's/999700000000001/999700000000003/'
  cat <<'YAML'
sessions:
  - {type: Ipv4, s_nssai: {sst: 2, sd: [0, 0, 10]}, apn: "internet", is_emergency: false}
  - {type: Ipv4, s_nssai: {sst: 3, sd: null}, apn: "internet", is_emergency: false}
configured_nssai:
  slices:
    - {sst: 2, sd: [0, 0, 10]}
    - {sst: 3, sd: null}
    - {sst: 9, sd: null}
YAML
} >"${S}/ue-slice.yaml"
grep -q 999700000000003 "${S}/ue-slice.yaml" || die "ue.yaml has not the SUPI 999700000000001"

MONGO_POD="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
# shellcheck disable=SC2016  # `$set` is mongosh's operator, not a shell expansion
"${K[@]}" exec "${MONGO_POD:-none}" -- mongosh --quiet nextgcore --eval '
  const s = db.subscribers.findOne({imsi: "999700000000001"}, {_id: 0});
  const one = s.slice[0];
  s.imsi = "999700000000003"; s.msisdn = ["821000000003"];
  s.slice = [
    {...one, sst: 1, default_indicator: true},
    {...one, sst: 2, sd: "00000A", default_indicator: false},
    {...one, sst: 3, default_indicator: false},
  ];
  db.subscribers.updateOne({imsi: s.imsi}, {$set: s}, {upsert: true});
  print("seeded " + s.slice.length + " slices");' >"${S}/seed.txt" 2>&1
grep -q '^seeded 3 slices' "${S}/seed.txt" || die "the subscriber of ue-slice: $(tail -1 "${S}/seed.txt")"

trap 'restore || say "the AMF has not its configuration back"' EXIT
patch_file nextgcore-configs amf.yaml "${S}/amf-two-slices.yaml" && roll_amf || die "the AMF did not start with two slices"
# The restart ended the first UE's registration; it registers again on its own or is started again.
"${K[@]}" rollout restart deployment/ue >/dev/null && "${K[@]}" rollout status deployment/ue --timeout=300s >/dev/null \
  || die "the first UE did not start"
wait_for 180 logged 'Allowed NSSAI \[1\]' || say "the first UE has not registered on SST 1"
before="$(selections)"
patch_file verify-amf-ue ue.yaml "${S}/ue-slice.yaml" && "${K[@]}" scale deployment/ue-slice --replicas=1 >/dev/null \
  && "${K[@]}" rollout status deployment/ue-slice --timeout=300s >/dev/null || die "ue-slice did not start"
wait_for 180 logged 'its S-NSSAI is not in the Allowed NSSAI'
wait_for 60 logged 'CreateSMContext for .* on S-NSSAI 2/00000a'
amf_log >"${S}/amf.log"
after="$(selections)"

# --- the cases -------------------------------------------------------------------------------
# The registration of ue-slice is the one in which SST 9 is rejected.
LINE='UE ([0-9]+): Allowed NSSAI \[([^]]*)\], rejected for the PLMN \[([^]]*)\], for the registration area \[([^]]*)\]'
[[ "$(grep -E "${LINE}" "${S}/amf.log" | grep -E '\[([^]]*, )?9(, [^]]*)?\]' | tail -1)" =~ ${LINE} ]]
ue="${BASH_REMATCH[1]:-none}" allowed="${BASH_REMATCH[2]:-}" plmn="${BASH_REMATCH[3]:-}" area="${BASH_REMATCH[4]:-}"

# Each case_* sets `seen`, and returns 0 if that is what must be seen.
case_allowed() {
  local first
  first="$(grep -cE 'Allowed NSSAI \[1\], rejected for the PLMN \[\], for the registration area \[\]' "${S}/amf.log")"
  seen="ue-slice: allowed=[${allowed}] plmn=[${plmn}] area=[${area}]; first UE on SST 1: ${first}"
  [[ "${allowed}" == 2/00000a && ", ${plmn}, " == *", 9, "* && ", ${plmn}, ${area}, " == *", 3, "* ]] && ((first >= 1))
}
case_nssf() {
  seen="selections=${before}->${after} unanswered=$(grep -c 'No slice selection from the NSSF' "${S}/amf.log")"
  # The series is not there before the first one.
  [[ "${before}" =~ ^(none|0)$ && "${after}" =~ ^[1-9] && "${seen}" == *"unanswered=0" ]]
}
sessions() { # the slices the AMF asked an SMF for, for ue-slice
  sed -nE "s/.*UE ${ue}: CreateSMContext for .* on S-NSSAI ([^,]*), off .*/\1/p" "${S}/amf.log" | sort -u | xargs
}
has_address() { address="$("${K[@]}" exec deploy/ue-slice -c ue -- ip -4 -o addr show uesimtun0 2>/dev/null | awk '{print $4}')"; [[ -n "${address}" ]]; }
case_session() {
  local address
  wait_for 120 has_address
  seen="slices=$(sessions) address=${address:-none}"
  [[ "${seen}" == "slices=2/00000a address="[0-9]* ]]
}
case_refused() {
  local back
  back="$(grep -cE "UE ${ue}: 5GSM message for PSI=[0-9]+ not forwarded .*its S-NSSAI is not in the Allowed NSSAI" "${S}/amf.log")"
  seen="sent back=${back} slices=$(sessions)"
  ((back >= 1)) && [[ " $(sessions) " != *" 3 "* ]]
}

about_first_ue() { # PATH BODY: the answer of the AMF; an idle UE is paged for it
  "${K[@]}" exec deploy/amf -c amf -- curl -s --http2-prior-knowledge --max-time 40 \
    -H 'Content-Type: application/json' --data "$2" "http://127.0.0.1:7777/$1" 2>/dev/null
}
location() { about_first_ue namf-loc/v1/imsi-999700000000001/provide-loc-info "$1" | tee "${S}/location.json"; }
is_idle() { local last; last="$(location '{}')"; [[ "${last}" == *currentLoc* && "${last}" != *ratType* ]]; }
release_first_ue() { # at the gNB: its context is the one that is not ue-slice's
  local id
  gnb_cli() { "${K[@]}" exec deploy/gnb -c gnb -- /tmp/nr-cli "$@" 2>&1; }
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/ue -c ue -- sh -c 'cat "$(command -v nr-cli)"' 2>/dev/null \
    | "${K[@]}" exec -i deploy/gnb -c gnb -- sh -c 'cat >/tmp/nr-cli && chmod +x /tmp/nr-cli' || return 1
  node="$(gnb_cli --dump | head -1 | tr -d '\r')"
  gnb_cli "${node:-none}" --exec ue-list >"${S}/ue-list.txt"
  id="$(awk -v other="${ue}" '$1 == "-" {sub(/^ *- */, "")} $1 == "ue_id:" {id = $2} $1 == "amf_ngap_id:" && $2 != other {print id}' "${S}/ue-list.txt")"
  [[ "${id}" =~ ^[0-9]+$ ]] || return 1
  gnb_cli "${node}" --exec "ue-release ${id}" >"${S}/ue-release.txt"
  wait_for 30 is_idle
}
case_reach() {
  local node answer
  release_first_ue || { seen="the first UE is not idle"; return 1; }
  answer="$(about_first_ue namf-mt/v1/ue-contexts/imsi-999700000000001/ue-reachind '{"reachability": "REACHABLE"}' | tee "${S}/reachind.json")"
  seen="reachability=$(sed -nE 's/.*"(reachability|cause)": *"([A-Z_]+)".*/\2/p' <<<"${answer}")"
  release_first_ue || { seen+=", and then the first UE is not idle"; return 1; }
  answer="$(location '{"reqCurrentLoc": true}')"
  seen+=" currentLoc=$(sed -nE 's/.*"currentLoc": *(true|false).*/\1/p' <<<"${answer}")"
  [[ "${seen}" == "reachability=REACHABLE currentLoc=true" ]]
}

case_transfer() {
  transfer >"${S}/transfer.json"
  seen="$(python3 - "${S}/transfer.json" 2>&1 <<'PY' | tail -1
import base64, json, sys
ue = json.load(open(sys.argv[1]))["ueContext"]
session, = ue["sessionContextList"]
capability = base64.b64decode(ue["mmContextList"][0]["ueSecurityCapability"], validate=True)
print(f"sst={session['sNssai']['sst']} dnn={session['dnn']} capability={capability[:2].hex()}",
      f"ambr={'yes' if ue['subUeAmbr']['uplink'].endswith(' bps') else 'no'}")
PY
)"
  [[ "${seen}" == "sst=1 dnn=internet capability=2e04 ambr=yes" ]]
}
case_moved() {
  local psi early late released
  local update='"transferStatus": "TRANSFERRED", "pcfReselectedInd": true'
  complete() { python3 -c 'import json, sys; print(json.load(sys.stdin)["regStatusTransferComplete"])' 2>/dev/null; }
  # A context that case transfer left open is taken back first.
  as_other_amf transfer-update '{"transferStatus": "NOT_TRANSFERRED"}' >/dev/null
  early="$(as_other_amf transfer-update "{${update}}" | complete)"
  psi="$(transfer | python3 -c 'import json, sys; print(json.load(sys.stdin)["ueContext"]["sessionContextList"][0]["pduSessionId"])' 2>/dev/null)"
  late="$(as_other_amf transfer-update "{${update}, \"toReleaseSessionList\": [${psi:-0}]}" | complete)"
  gone() { logged "another AMF serves it: its context is removed, PDU sessions released at their SMFs: \\[${psi}\\]"; }
  wait_for 60 gone && released=yes || released=no
  seen="before a transfer=${early:-none} after it=${late:-none} session ${psi:-none} released=${released}"
  [[ -n "${psi}" && "${early}" == False && "${late}" == True && "${released}" == yes ]] && [[ "$(transfer)" == *CONTEXT_NOT_FOUND* ]]
}
case_emergency() {
  local address="" node id="" line='EMERGENCY registration from UE ([0-9]+) continuing UNAUTHENTICATED'
  # Its one session is an emergency session, which names no slice and no DNN.
  awk '/^[^ #]/ {drop = /^sessions:/} !drop; END {print "sessions:\n  - {type: Ipv4, s_nssai: null, apn: null, is_emergency: true}"}' \
    "${S}/ue-slice.yaml" >"${S}/ue-emergency.yaml"
  patch_file verify-amf-ue ue.yaml "${S}/ue-emergency.yaml" && "${K[@]}" rollout restart deployment/ue-slice >/dev/null \
    && "${K[@]}" rollout status deployment/ue-slice --timeout=300s >/dev/null || { seen="ue-slice did not start again"; return 1; }
  wait_for 120 has_address
  node="$("${K[@]}" exec deploy/ue-slice -c ue -- nr-cli --dump 2>/dev/null | head -1 | tr -d '\r')"
  ue_cli() { "${K[@]}" exec deploy/ue-slice -c ue -- nr-cli "${node:-none}" --exec "$1" 2>&1; }
  no_address() { ! has_address; }
  ue_cli 'deregister remove-sim' >"${S}/remove-sim.txt"
  wait_for 60 no_address || { seen="the session outlived the USIM: ${address}"; return 1; }
  called() { ue_cli emergency-register | tee "${S}/emergency-register.txt" | grep -q 'Initiating emergency registration'; }
  wait_for 60 called
  unauthenticated() { [[ "$(amf_log | grep -E "${line}" | tail -1)" =~ ${line} ]] && id="${BASH_REMATCH[1]}"; }
  wait_for 60 unauthenticated
  created() { logged "UE ${id:-none}: CreateSMContext for PDU session establishment"; }
  wait_for 60 created && wait_for 60 has_address
  seen="registered by PEI: ${id:+yes} session at the SMF: $(created && echo yes || echo no) address=${address:-none}"
  [[ "${seen}" == "registered by PEI: yes session at the SMF: yes address="[0-9]* ]]
}

: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  seen=""
  if "case_${c}"; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
done
"${K[@]}" get pods -l 'app.kubernetes.io/name in (amf,nssf,ue-slice)' \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' >"${S}/restarts.txt"
restarts="$(tr ' ' '\n' <"${S}/restarts.txt" | sort -u | xargs)"
[[ "${restarts}" == "amf=0 nssf=0 ue=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
trap - EXIT
restore || die "the AMF has not its configuration back"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
