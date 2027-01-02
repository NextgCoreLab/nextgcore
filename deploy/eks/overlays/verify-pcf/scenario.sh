#!/usr/bin/env bash
# The run of verify-pcf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# In the pod verify-pcf, peer.pl starts the PCF of the image and is everything around it: the NRF,
# the UDR, and the AMF with a UE behind it. VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   changed-rules   #2840, #2855  A UE that registers again gets the rules that changed, nothing when
#                                 nothing did, and the deletion of a section the policy has no more.
#                                 The sections are filed under the home PLMN although the UE roams.
#   updates         #2857, #2858, #2859  An update with only a new AMF sends the UE nothing, the
#                                 answers name the PCF's own triggers, and no update or delete of the
#                                 AMF is notified back. The PCF ends the association when asked to.
#                   #4036         An update with the trigger UE_POLICY sends nothing while the UE has
#                                 confirmed its policy as it is, and the section when it has changed.
#   no-answer       #2856         A UE that does not answer gets the command five times, the same one.
#   ue-away         #2860         The AMF cannot reach the UE and takes no subscription: the PCF tries
#                                 again by itself.
#   udr-down        #2860         Rules that could not be read are sent when the UDR is back.
#   failed-page     #2861         The AMF paged the UE in vain: no retransmission until the UE is
#                                 connected, then one more command.
#   registers-again #2841         A UE registers again and the AMF deletes the old AM policy
#                                 association: a change of the data still reaches the new one.
#   consumers       #2871         A TSCTSF and a PCF may use the policy authorization service.
#   ue-qos          #2848         A UE asks for QoS: each request gets a rule of its own with its packet
#                                 filter, within the 5QIs and rates it may have, and is deleted again.
#   af-events       #2843, #2875, #2876  The gate an AF closes is closed in what the SMF gets, not for
#                                 RTCP. The AF learns of a rate that is not kept, of the serving
#                                 network and of the access type.
#                   #2872         The notification has the complete URI of the subscription.
#   signalling-path #3866         With `pcf.ims` a P-CSCF subscribes to the state of the signalling path
#                                 and the SMF gets nothing. It names the SIP flows: a rule with 5QI 5.
#                                 Both P-CSCF sessions learn that the path is lost. An SDP offer
#                                 installs nothing, the answer does.
#   pc-events       #2865, #2866  A consumer of policy control events gets the current value at once,
#                                 one report when it asks for one, none for another slice, and none
#                                 after the end it set. What the PCF does not serve is refused.
#                   #2868         Consumers that do not answer do not delay the answer to the SMF.
#   bsf-binding     #2870, #3158  A session set up without a BSF gets its binding when there is one, and
#                                 again when the BSF has lost it. Up to two and a half minutes.
#                   #2869         An IPv6 session is registered with its prefix, an Ethernet session
#                                 with the MAC address that the SMF is asked to report.
#   policy-kept     #2862, #2863  The UDR gets the sections the UE has confirmed. After a restart of
#                                 the PCF the AMF uses the UE policy association as before, and a
#                                 change of the policy reaches the UE.
#   am-policy       #2864         The AM policy follows the policy data of the subscriber: a category
#                                 of the configuration gives another RFSP index, and an area to report
#                                 on is asked for. Without them the subscribed RFSP index is back.
#   policy-array    #2966         One notification of the UDR with changes of two subscribers reaches
#                                 both; one with a deletion alone reaches its subscriber. The body of
#                                 an older UDR is still taken.
#   usage-limit     #2873         Two PDU sessions share the usage limit of a subscriber. What the SMF
#                                 reports is taken off in the UDR and gives the next threshold. When
#                                 the rest of one session uses the limit up, the other is stopped.
#   moved-address   #2852         An address goes from one PDU session to another: an AF that asks for it
#                                 gets the session that has it now, and the BSF names it once.
#   udr-data-set    #3599         The PCF asks no UDR that has no policy data, also not when an SCP
#                                 searches. When no other is left, the local default applies.
#   lost-subscription #4002       The UDR has lost the subscription of the PCF, and the policy data
#                                 changes meanwhile: the AMF and the SMF are told once, after the PCF
#                                 has subscribed again. Without a change nobody is told.
#   locations       #4145          The Location of each resource that the PCF creates is its whole URI.
#
# cases.txt has the answers. A case that fails does not stop the others. Each prints PASS or FAIL
# with what was seen; exit 0 only if all pass. At the end no container may have restarted.
#
# All of it is on the loopback of one pod. T3501 is one second. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="changed-rules updates no-answer ue-away udr-down failed-page registers-again consumers ue-qos af-events signalling-path pc-events bsf-binding policy-kept am-policy policy-array usage-limit moved-address udr-data-set"
CASES+=" lost-subscription locations"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"
in_pod() { "${K[@]}" exec deploy/verify-pcf -c pcf -- "$@" </dev/null; }

# judge CASE: `wrong` is empty if $S/CASE.txt has the lines of CASE in cases.txt and no others.
judge() {
  local want line n=0
  wrong=""
  exec 3<"${S}/$1.txt"
  while read -r want; do
    n=$((n + 1))
    IFS= read -r line <&3 || line="no line ${n}"
    [[ "${line}" =~ ^${want}$ ]] || wrong+="; got '${line}', want '${want}'"
  done < <(sed -n "s/^$1 //p" "${here}/cases.txt")
  while IFS= read -r line <&3; do wrong+="; got '${line}' too"; done
  exec 3<&-
  ((n > 0)) || wrong="; nothing about it in cases.txt"
}

"${K[@]}" rollout status deployment/verify-pcf --timeout=180s >/dev/null || die "verify-pcf did not become ready"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  in_pod perl /verify/peer.pl "${c}" dir=/tmp/verify-pcf >"${S}/${c}.txt" 2>"${S}/${c}.err"
  rc=$?
  in_pod cat /tmp/verify-pcf/pcf.log >"${S}/${c}.pcf.log" 2>/dev/null
  judge "${c}"
  ((rc == 0)) || wrong+="; peer.pl ended with ${rc}"
  if [[ -z "${wrong}" ]]; then
    v="PASS ${c}: $(paste -sd '|' "${S}/${c}.txt" | sed 's/|/ | /g')"
  else
    v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"
  fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
restarts="$("${K[@]}" get pods -l app.kubernetes.io/name=verify-pcf \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' | tr ' ' '\n' | sort -u | xargs)"
[[ "${restarts}" == "pcf=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
