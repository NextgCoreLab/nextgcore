#!/usr/bin/env bash
# The run of verify-smf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# In the pod verify-smf, peer.pl starts the SMF of the image and is everything around it: the AMF
# with its UEs and gNB, the PCF, the UDM, an event consumer and the UPFs. VERIFY_CASE is one of
# these cases, or `all`, in this order:
#
#   upf-away           #2658  The UPF hears nothing while a UE releases its session: the deletion is
#                             kept, with the address, until the UPF has confirmed it.
#   silent-upf         #3169  The answer to a session establishment is lost: the UE is refused, and
#                             the UPF keeps no session of it. The same with the SMF killed, or the
#                             UPF restarted, before that is cleaned up.
#   stray-complete     #2659  PDU SESSION RELEASE COMPLETE with a PTI that is not in use: 5GSM
#                             STATUS #47, and the session goes on.
#   pcf-ends           #2735  The PCF terminates the policy association: a connected UE gets a
#                             release command, an idle one is not paged, and both sessions end.
#   second-create      #2729  A create for a session that is there replaces it and the older AMF is
#                             told. An emergency create waits for a hanging one 5 s at most.
#   no-supi            #2730  The emergency session of a UE without an authenticated SUPI goes by its
#                             PEI. The UDM hears nothing. Without a PEI it is refused.
#   event-targets      #2718  Subscriptions by UE, DNN and slice hear of their sessions only.
#   events             #2719  Three subscriptions of a consumer that never answers do not hold up a
#                      #2720  session. ONE_TIME, ImmeRep and expiry.
#   subscription       #2731  A DNN or session type that is not subscribed is refused, and so is a
#                             session when the UDM does not answer. A running one stays.
#   secondary-auth     #2670  A subscription that asks for a secondary authentication, for a DNN without
#                             a DN-AAA server: no session, and one warning for each such DNN. The
#                             server itself is in verify-charging-aaa.
#   dns-delete         #3050  The DNS context of a session is deleted at the EASDF that has it, when
#                             the NRF lists another one first by then. That EASDF is overloaded at
#                             first, and asked again.
#   admission          #2669  An address pool for each DNN. A barred subscriber's sessions are
#                      #2973  the AMF's to release, and new ones are refused until the bar is lifted.
#   up-security        #2666  The Security Indication at the create and at a Service Request. A gNB
#                             that cannot do it leads to the release of the session.
#   modification       #2660  The command that answers a UE's modification request is sent again
#                      #2661  after 16 s without an answer. A request during a release is ignored.
#   failed-activation  #2662  The UPF does not take the gNB's tunnel: the next downlink packet pages
#                             the UE, and the next Service Request restores the session.
#   ran-refusal        #2663  The gNB refuses a modification: the UPF gets the QoS of before, and
#                             the UE's command is not sent again.
#   pcc-gate           #2877  A PCC rule with closed gates is closed at the UPF, and
#                      #3155  opened again. The PCF hears of each rule that it asked about.
#   not-charged        #2737  A PCC rule that the PCF has charged is counted, as the SMF has no
#                             charging, and the log names the PCF and DNN once.
#   uplink-rule        #2665  A PCC rule for what the UE sends has an uplink PDR, on the F-TEID of
#                             the session, from the start or by a later decision.
#   qos-flow           #2665  A PCC rule with a guaranteed bit rate gets a QoS flow at the UPF, the
#                             gNB and the UE. One that the gNB does not take is gone again, and the
#                             PCF is told.
#                      #3156  The PCF hears when the gNB cannot keep the rate, and when it can again.
#   ue-qos             #2740  A UE that asks for a QoS rule gets it once the PCF agrees, and a reject
#                             when it does not or when the request is malformed.
#   policy-access      #2721  The PCF gets the PLMN, access, location, GPSI, PEI and AMF of the UE with
#                      #2722  the create, and hears of a new cell, PLMN and AMF when it asked for
#                      #2727  that. It is asked for its policy before the revalidation time, also when
#                             the SMF was killed meanwhile.
#   iupf-unanswered    #3229  The answer of the I-UPF is lost: the session goes through the PSA, and
#                             the I-UPF keeps no session of it.
#   limits             #3258  global.max.ue is 2: 1100 UEs one after the other get a session, and a
#                             third at once is refused, until one of the others has left.
#   older-upf          #3259  A UPF with a short UP Function Features IE is used, and is asked for
#                      #3260  an F-TEID with the CH and V4 flags alone.
#   two-pcfs           #2724  The NRF lists the PCFs in another order after the sessions are there:
#                      #3266  their requests still go to the PCF that has the policy association.
#                             Without it they wait for it, or go to a PCF of the same set. 20
#                             sessions share its connections.
#                      #3724  The profile of the SMF has the configured network slice instances.
#                      #3008  It asks the NRF for the NSACF of its NSAC service area, and then for
#                             the one of the entire PLMN.
#   state-file         #3232  100 creates at once with 1000 and with 10,000 sessions, the state file
#                      #3237  on a cluster volume: 95 % take less than 0.5 s. p95_without is the
#                      #3261  same without a state file; if that takes 0.5 s, nothing was measured.
#                             A session is still there after SIGKILL right behind its 201, and a
#                             handover after 3 s.
#   log-identities     #3323  The log at its default level has no SUPI and no PEI. Each of the three
#                             UEs has a name of its own in it.
#   edge-dns           #3326  The EASDF gets a DNS context as TS 29.556 has it, and its reports are
#                      #3059  taken until the session ends. Its address is the UE's first DNS
#                             server; without a context only those of the configuration are given.
#   usage              #3157  The PCF gives a session a limit. The UPF gets a URR for it, its report
#                             goes to the PCF until that takes it, once, and the answer's next
#                             threshold to the UPF. The end of the session reports the rest.
#   pcf-choice         #2725  The PCF is one for the DNN of the session. While the NRF fails (#2726),
#                             the PCFs known from before are used, and there is no local policy. A PCF
#                             that is overloaded is asked again, and only its refusal is one of the
#                             subscriber (#2728).
#   pcf-busy           #3535  The PCF asks for 20 s of rest: the UE has to wait about so long, not 10
#                             minutes, and has its session then.
#   default-qos        #2723  The PCF gets the subscribed default QoS with the session and when it
#                             changes, and the UE and the gNB what the PCF makes of it.
#   gbr-default        #2741  The 5QI of the default QoS flow is the PCF's, whatever the DNN is called. A
#                             GBR one has its bit rates at the UPF, the gNB and the UE, and is refused
#                             without them. Without a PCF the configuration can give a DNN one.
#   eps-move           #2736  The EPS PDN connection of a session is the IE of TS 29.274 that an MME
#                             reads. With its default bearer kept back the session is refused, and
#                             without an EPS bearer ID there is no PDN connection.
#   ipv6               #2668  Sessions with an IPv6 prefix, alone or beside an IPv4 address: the same
#                      #3052  prefix at the PCF, the UPF and in the Router Advertisements to the UE.
#                             No IPv6 for a DNN without it, nor through a UPF that loses what is for
#                             the SMF, until a newer one is there. Ethernet and Unstructured are
#                      #2672  refused as unknown types.
#   ethernet           #3509  A DNN with Ethernet sessions: no address, the filters for the allowed MAC
#                             address and VLAN at the UPF, and the PCF hears of the addresses in use.
#                             Refused elsewhere, and for a short time without a UPF for the frames.
#   charging           #2737  The CHF that serves the subscriber, of two at the NRF, hears of a session,
#                             of its usage at the volume limit, again as it did not take that, and of
#                             the rest at the end. Without a CHF that answers a session is there as fast.
#   charging-kept      #2737  The CHF of a session goes away: another one goes on with it. No CHF is
#                             there when the session ends, and the SMF is killed: the last usage is
#                             reported when a CHF is back.
#   charging-online    #2737  The UPF gets a quota of 0 for online traffic, then the one of the CHF. When
#                             it is used up the SMF reports it, and as the CHF gives no more the quota
#                             is 0 again.
#   framed-routes      #3563  The networks behind a UE go from its subscription to the UPF and the PCF.
#                             One that another UE has is left out. A new session of the UE ends the
#                             older one that has them, a change of them too, and a UPF that refuses
#                             them gets the session without.
#   tsc                #2507  A rule for a TSC flow and the containers for the ports and the bridge
#                             come in one decision: both reach a UPF with the TSCU feature. One
#                             without it gets the rule alone, and the log says so. The rule goes,
#                             the session stays.
#   state-volume       #3232  An SMF starts with the state file of an older one and has its sessions. Groups
#                             of 100 creates until the file is written whole: none waits long, and a
#                             write takes as long at the end as at the start. The pod is deleted during
#                             more creates: the next one has each session whose create was answered.
#                             The other cases have the pod before that, this one is the last.
#
# These cases check the messages of the SMF. They carry no user traffic but Router Solicitations. cases.txt has the
# answers. A case that fails does not stop the others. Each prints PASS or FAIL with what was
# seen, or INVALID if peer.pl alone was too slow for a measurement; exit 0 only if all pass. At the
# end the container may not have restarted.
#
# All of it is on the loopback of one pod. Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="upf-away silent-upf stray-complete pcf-ends second-create no-supi event-targets events subscription dns-delete not-charged"
CASES+=" admission up-security modification failed-activation ran-refusal pcc-gate uplink-rule qos-flow ue-qos policy-access iupf-unanswered"
CASES+=" limits older-upf two-pcfs state-file log-identities edge-dns usage pcf-choice pcf-busy default-qos gbr-default eps-move"
CASES+=" ipv6"
CASES+=" ethernet"
CASES+=" charging"
CASES+=" charging-kept"
CASES+=" charging-online"
CASES+=" framed-routes"
CASES+=" secondary-auth"
CASES+=" tsc"
CASES+=" state-volume"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"
in_pod() { "${K[@]}" exec deploy/verify-smf -c smf -- "$@" </dev/null; }

peer() { in_pod perl /verify/peer.pl "$1" dir=/tmp/verify-smf state=/state/smf-state.json; } # CASE
smf_log() { in_pod sh -c 'cat /tmp/verify-smf/smf.log; rm -f /tmp/verify-smf/smf.log' 2>/dev/null; }
of_pods() { "${K[@]}" get pods -l app.kubernetes.io/name=verify-smf -o jsonpath="$1" | tr ' ' '\n' | sort -u | xargs; } # JSONPATH
restarts() { of_pods '{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}'; }
names() { of_pods '{range .items[*]}{.metadata.name} {end}'; }

# The second half of state-volume: the pod is deleted during creates, and the next one is asked for the sessions.
# Its restarts are read before, as they go with it.
delete_during_creates() {
  local before now load tries=0 f="${S}/state-volume-load"
  before="$(names)" now="$(restarts)"
  [[ "${now}" == "smf=0" ]] || { echo "error=restarts_before:${now// /,}"; return 1; }
  peer state-volume-load >"${f}.txt" 2>"${f}.err" &
  load=$!
  until grep -q '^answered=' "${f}.txt"; do
    kill -0 "${load}" 2>/dev/null && ((++tries < 240)) || { echo "error=no_creates"; kill "${load}" 2>/dev/null; return 1; }
    sleep "${VERIFY_POLL:-0.5}"
  done
  "${K[@]}" delete pod "${before}" --wait=true --timeout=120s >/dev/null || { echo "error=not_deleted"; kill "${load}" 2>/dev/null; return 1; }
  wait "${load}"
  "${K[@]}" rollout status deployment/verify-smf --timeout=300s >/dev/null || { echo "error=no_next_pod"; return 1; }
  now="$(names)"
  echo "load=$(grep -q '^load=ended' "${f}.txt" && echo ended || echo cut) pod=$([[ -n "${now}" && "${now}" != "${before}" ]] && echo new || echo "${now:-none}")"
  peer state-volume-after 2>"${S}/state-volume-after.err"
}

# judge CASE: `wrong` is empty if $S/CASE.txt has the lines of cases.txt and no others. A line with
# control=too-slow says nothing about the SMF, and is in `invalid`.
judge() {
  local want line n=0
  wrong="" invalid=""
  exec 3<"${S}/$1.txt"
  while read -r want; do
    n=$((n + 1))
    IFS= read -r line <&3 || line="no line ${n}"
    if [[ "${line}" == *" control=too-slow "* ]]; then invalid+=" | ${line}"; continue; fi
    [[ "${line}" =~ ^${want}$ ]] || wrong+="; got '${line}', want '${want}'"
  done < <(sed -n "s/^$1 //p" "${here}/cases.txt")
  while IFS= read -r line <&3; do wrong+="; got '${line}' too"; done
  exec 3<&-
  ((n > 0)) || wrong="; nothing about it in cases.txt"
}

"${K[@]}" rollout status deployment/verify-smf --timeout=180s >/dev/null || die "verify-smf did not become ready"
: >"${S}/results.txt"
failed="" unmeasured=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  peer "${c}" >"${S}/${c}.txt" 2>"${S}/${c}.err"
  rc=$?
  smf_log >"${S}/${c}.smf.log"
  if [[ "${c}" == state-volume && "${rc}" == 0 ]]; then
    delete_during_creates >>"${S}/${c}.txt"
    rc=$?
    smf_log >"${S}/${c}-after.smf.log"
  fi
  judge "${c}"
  ((rc == 0)) || wrong+="; peer.pl ended with ${rc}"
  if [[ -z "${wrong}" && -n "${invalid}" ]]; then
    v="INVALID ${c}: too slow without a state file: ${invalid# | }" unmeasured+=" ${c}"
  elif [[ -z "${wrong}" ]]; then
    v="PASS ${c}: $(paste -sd '|' "${S}/${c}.txt" | sed 's/|/ | /g')"
  else
    v="FAIL ${c}: ${wrong#; }" failed+=" ${c}"
  fi
  printf '%s\n' "${v}" | tee -a "${S}/results.txt"
done
restarted="$(restarts)"
[[ "${restarted}" == "smf=0" ]] || die "the container restarted, or is not there: ${restarted}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
[[ -z "${unmeasured}" ]] || die "not an error of the SMF, but no valid measurement:${unmeasured}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
