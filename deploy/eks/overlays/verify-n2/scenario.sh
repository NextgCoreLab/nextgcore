#!/usr/bin/env bash
# The run of verify-n2, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   no-setup    #3141  A peer that connects, answers heartbeats and never sends NG Setup gets a
#                      SHUTDOWN after amf.ngap.setup_timeout_ms (30 s), and
#                      amf_ng_setup_timeouts_total{setup="none"} counts it once.
#   handshake   #2674  200 INITs without a COOKIE ECHO are all answered. A cookie with one
#                      altered bit gets no answer, one older than 60 s an ERROR "Stale Cookie"
#                      (cause 3), a fresh one a COOKIE ACK. The AMF reports one association.
#   restart     #2674  A peer that connects again from the same address and port: the AMF ends
#                      the old association first and then reports the new one.
#   lost-gnb    #2673  The gNB's process is stopped (SIGSTOP), so it answers nothing: within
#                      120 s the AMF gives it up ("timed out", not closed or aborted) and
#                      amf_gnb_count is 0. Its pod is deleted, and the new gNB sets NG up.
#   refused-gnb #3141  The AMF serves another TAC, so the gNB is refused. The AMF ends two of
#                      its associations, one after the other, so the gNB has come back after the
#                      first. Then the AMF gets its TAC back, and the gNB sets NG up.
#   additional  #2689  A peer whose first message is a RAN CONFIGURATION UPDATE with a Global RAN Node
#                      ID and a TA list, as a gNB begins a second association: RAN CONFIGURATION
#                      UPDATE FAILURE, "message not compatible with receiver state".
#   take-back   #3198  n2-gnb, a second gNB, has peer.pl as its AMF, which answers no NG Setup, so
#                      the gNB sends it a second time after some seconds. peer.pl reports that one
#                      in a gap block and then takes it back (RFC 9260 section 6.2.1): within 90 s
#                      the gNB sends it again, with the same TSN and the same bytes. Needs a gNB
#                      whose sctp-proto is nextgcore f82b0bc4 or later.
#   mbs         #3235  peer.pl is gNB 77 and sets a broadcast MBS session up that is made at the
#               #3253  AMF for its cell. It goes and comes back: it gets the Setup Request again.
#               #2838  An N2MessageTransfer reaches it as MULTICAST SESSION ACTIVATION REQUEST. It
#                      answers, and asks for the release of the broadcast session: it gets the
#                      Release Request, and the AMF has the session no more (404).
#   mbs-delivery #3412 gNB 77 asks for the shared delivery of two multicast sessions. No MB-SMF has
#                      the first: DISTRIBUTION SETUP FAILURE, "unknown MBS Session ID". The AMF
#                      finds the MB-SMF of the second one at the NRF: RESPONSE. The gNB releases
#                      it, and the MB-SMF knows that no gNB is left.
#   early       #2678  A peer whose first message is an INITIAL UE MESSAGE: ERROR INDICATION,
#                      "message not compatible with receiver state", and nothing for the UE.
#   overload    #2680  The AMF is started congested: OVERLOAD START follows the NG SETUP RESPONSE.
#   transfer    #2686  gNB 77 sends a SON Configuration Transfer for gNB 78, which gets it as it is.
#   stop        #2685  The AMF is restarted: gNB 77 gets the AMF STATUS INDICATION with its GUAMI, and
#                      after it the SHUTDOWN.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="no-setup handshake restart lost-gnb refused-gnb additional take-back mbs mbs-delivery early overload transfer stop"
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
# metric SERIES: its value at the AMF, or `none`.
metric() {
  "${K[@]}" exec deploy/amf -c amf -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null \
    | awk -v s="$1" '$1 == s {v = $2} END {print (v == "" ? "none" : v)}'
}
is() { [[ "$(metric "$1")" == "$2" ]]; }
# peer NAME ARGUMENT...: peer.pl in n2-peer, its lines into $S/NAME.txt. The name of an AMF that
# has just started again has no address for some seconds: then it is started again, up to 20 times.
peer() {
  local name="$1" i; shift
  for i in {1..20}; do
    "${K[@]}" exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 "$@" >"${S}/${name}.txt" 2>"${S}/${name}.err"
    grep -q 'Bad hostname' "${S}/${name}.err" || return 0
    [[ "${i}" == 20 ]] || sleep "${POLL}"
  done
}
# field NAME LINE KEY: the value of KEY in the first line of $S/NAME.txt that starts with LINE.
field() {
  awk -v line="$2" -v key="$3" 'index($0, line) == 1 {
    for (i = 1; i <= NF; i++) if (index($i, key "=") == 1) { print substr($i, length(key) + 2); exit }
  }' "${S}/$1.txt"
}
# mark: from here on new_log gives the lines that are new.
mark() { lines="$(amf_log | wc -l)"; }
new_log() { amf_log | tail -n +$((lines + 1)); }
setups() { amf_log | grep -c 'NG Setup successful for gNB'; }
more_setups() { (($(setups) > $1)); }
roll_amf() {
  "${K[@]}" rollout restart deployment/amf >/dev/null && "${K[@]}" rollout status deployment/amf --timeout=300s >/dev/null
}

# Each case_* sets `seen`, and returns 0 if that is what must be seen.
NONE='amf_ng_setup_timeouts_total{setup="none"}'
REFUSED='amf_ng_setup_timeouts_total{setup="refused"}'

case_no-setup() {
  local before after end secs complete
  before="$(metric "${NONE}")"
  peer no-setup wait 60
  after="$(metric "${NONE}")"
  end="$(field no-setup end= end)" secs="$(field no-setup end= after)" complete="$(field no-setup end= complete)"
  seen="end=${end:-none} after=${secs:-?}s complete=${complete:-no} timeouts=${before}->${after}"
  [[ "${end}" == SHUTDOWN && "${complete}" == yes && "${secs}" -ge 25 && "${secs}" -le 45 ]] \
    && [[ "${before}" != none && "${after}" == $((before + 1)) ]]
}

case_handshake() {
  local port reported
  mark
  peer handshake handshake 200 62
  port="$(field handshake cookie=fresh port)"
  sleep "${POLL}"
  new_log | grep -F 'New gNB connection from ' >"${S}/handshake.amf"
  reported="$(sed -E 's/.*connection from [^ ]*:([0-9]+) .*/\1/' "${S}/handshake.amf" | xargs)"
  seen="answered=$(field handshake inits= answered) altered=$(field handshake cookie=altered answer)"
  seen+=" old=$(field handshake cookie=old answer) fresh=$(field handshake cookie=fresh answer)"
  seen+=" port=${port:-none} associations-from=${reported:-none}"
  [[ "${seen}" == "answered=200 altered=none old=ERROR-3 fresh=COOKIE-ACK port=${port} associations-from=${port}" && -n "${port}" ]]
}

case_restart() {
  local port
  mark
  peer restart restart
  port="$(field restart connect= port)"
  sleep "${POLL}"
  # The two associations of the peer's port, in the order of the AMF's log.
  new_log | awk -v port=":${port:-none} " '
    /New gNB connection from / && index($0, port) {
      id = $0; sub(/.*association: /, "", id); sub(/\).*/, "", id)
      known[id] = ++n; printf "%snew%d", (out++ ? "," : ""), n
    }
    / disconnected \(association [0-9]+\): / {
      id = $0; sub(/.*\(association /, "", id); why = id; sub(/\).*/, "", id); sub(/^[0-9]+\): /, "", why)
      if (id in known) printf "%send%d(%s)", (out++ ? "," : ""), known[id], why
    }' >"${S}/restart.amf"
  seen="connects=$(grep -c '^connect=COOKIE-ACK ' "${S}/restart.txt") amf=$(cat "${S}/restart.amf")"
  [[ "${seen}" == "connects=2 amf=new1,end1(restarted by the peer),new2"* ]]
}

# Stops nr-gnb, which then answers nothing, its SCTP included, and keeps its socket, which is
# what the pod's probes look at. A signal that ends it would let it close the association.
STOP_GNB='for d in /proc/[0-9]*; do
  [ "$(cat "$d/comm" 2>/dev/null)" = nr-gnb ] || continue
  kill -STOP "${d#/proc/}" && sleep 1 && grep "^State:" "$d/status"
done'
case_lost-gnb() {
  local id start secs reason state setups_before pod ok=0
  id="$(amf_log | sed -nE 's/.*NG Setup successful for gNB .*\(association ([0-9]+)\).*/\1/p' | tail -1)"
  if [[ -z "${id}" ]] || ! is amf_gnb_count 1; then
    seen="before: association ${id:-none}, amf_gnb_count $(metric amf_gnb_count)"
    return 1
  fi
  pod="$("${K[@]}" get pods -l app.kubernetes.io/name=gnb -o name | head -1)"
  state="$("${K[@]}" exec deploy/gnb -c gnb -- sh -c "${STOP_GNB}" 2>"${S}/lost-gnb.err")"
  if [[ "${state}" =~ ^State:[[:space:]]+T[[:space:]] ]]; then
    start="$(date +%s)"
    wait_for 120 is amf_gnb_count 0
    secs=$(($(date +%s) - start))
    reason="$(amf_log | sed -nE "s/.* disconnected \(association ${id}\): (.*)/\1/p" | head -1)"
    seen="amf_gnb_count=$(metric amf_gnb_count) after ${secs}s, association ${id} ended: ${reason:-no}"
    [[ "${seen}" == "amf_gnb_count=0 "* && "${reason}" == "timed out" ]] || ok=1
  else
    seen="the gNB was not stopped: ${state:-no process nr-gnb}" ok=1
  fi
  # Whatever was seen, the gNB is started again: refused-gnb needs it.
  setups_before="$(setups)"
  "${K[@]}" delete "${pod:-pod/none}" --grace-period=0 --force >/dev/null 2>&1
  if wait_for 180 more_setups "${setups_before}"; then
    seen+=", back: yes"
  else
    seen+=", back: no" ok=1
  fi
  return "${ok}"
}

CONFIG="${S}/amf.yaml"
patch_config() { # FILE
  "${K[@]}" patch configmap nextgcore-configs --type merge \
    -p "$(python3 -c 'import json, sys; print(json.dumps({"data": {"amf.yaml": open(sys.argv[1]).read()}}))' "$1")" >/dev/null
}
refused_twice() {
  local n
  n="$(metric "${REFUSED}")"
  [[ "${n}" =~ ^[0-9]+$ ]] && ((n >= 2))
}
case_refused-gnb() {
  local ends ok=0
  "${K[@]}" get configmap nextgcore-configs -o jsonpath='{.data.amf\.yaml}' >"${CONFIG}" \
    && [[ "$(grep -cE '^ *tac: 1$' "${CONFIG}")" == 1 ]] || { seen="amf.yaml has not the one TAC 1"; return 1; }
  sed -E 's/^( *tac:) 1$/\1 2/' "${CONFIG}" >"${S}/amf-tac2.yaml"
  patch_config "${S}/amf-tac2.yaml" && roll_amf || { seen="the AMF did not start with TAC 2"; ok=1; }
  if ((ok == 0)); then
    # 30 s for each association, 2 s before the gNB connects again, and its name lookup.
    wait_for 150 refused_twice || ok=1
    amf_log >"${S}/refused-gnb.amf"
    ends="$(grep -oE 'association [0-9]+\) disconnected: every NG Setup within' "${S}/refused-gnb.amf" | sort -u | grep -c .)"
    ((ends >= 2)) || ok=1
    seen="TAC 2: refused=$(metric "${REFUSED}") associations ended=${ends} set up=$(setups)"
    [[ "${seen}" == *" set up=0" ]] || ok=1
  fi
  # Whatever was seen, the AMF gets its configuration back.
  if patch_config "${CONFIG}" && roll_amf && wait_for 120 more_setups 0; then
    seen+=", TAC 1: set up"
  else
    seen+=", TAC 1: not set up" ok=1
  fi
  return "${ok}"
}

# Global RAN Node ID: gNB 77 of PLMN 999-70. Supported TA List: TAC 1 with S-NSSAI 1.
UPDATE=002300200000020066000d00000000010099f90700000008001b40080099f9071000004d
UPDATE_FAILURE=40230008000001000f400166
case_additional() {
  peer additional message "${UPDATE}" 20
  seen="connect=$(field additional connect= connect) answer=$(field additional answer= answer)"
  [[ "${seen}" == "connect=COOKIE-ACK answer=${UPDATE_FAILURE}" ]]
}

case_take-back() {
  "${K[@]}" exec deploy/n2-gnb -c peer -- perl /verify/peer.pl 127.0.0.1 38412 take-back 90 \
    >"${S}/take-back.txt" 2>"${S}/take-back.err"
  "${K[@]}" logs deploy/n2-gnb -c gnb >"${S}/take-back.gnb" 2>/dev/null
  seen="connect=$(field take-back connect= connect) second=$(field take-back second ngap)"
  seen+=" again=$(field take-back again= again) same=$(field take-back again= same)"
  # 0015 is an initiatingMessage of the procedure NG Setup (21).
  [[ "${seen}" == "connect=COOKIE-ACK second=0015 again=yes same=yes" ]] || {
    seen+=" end=$(field take-back again= end)"
    return 1
  }
  seen+=" after=$(field take-back again= after)s"
}

# gNB 77 again, as an NG SETUP REQUEST, and what it says of the MBS session with the TMGI 003235.
GNB_SETUP=00150025000003001b00080099f9071000004d0066000d00000000010099f907000000080015400140
SET_UP=2044000e000001012b00070000323599f907
ACTIVATED=2047000e000001012b40070000323599f907
RELEASE_REQUIRED=004b0014000002012b00070000323599f907000f40020580
RELEASED=2043000e000001012b00070000323599f907
PLMN='"plmnId": {"mcc": "999", "mnc": "70"}'
SESSION='"mbsSessionId": {"tmgi": {"mbsServiceId": "003235", '"${PLMN}"'}}'
n2_info() { printf '"n2MbsSmInfo": {"ngapIeType": "%s", "ngapData": {"contentId": "n2"}}' "$1"; }
# mbs_sbi PATH JSON [HEX]: POSTs JSON, and HEX as its N2 container. The answer, then its status.
# The AMF listens on the address of its pod only (lib/own-sbi.sh); perl makes the body there.
mbs_sbi() {
  "${K[@]}" exec deploy/amf -c amf -- sh -c 'perl -e '\''
      $h = "\r\nContent-Type: application/";
      print "--b${h}json\r\n\r\n$ARGV[0]\r\n--b${h}vnd.3gpp.ngap\r\nContent-Id: n2\r\n\r\n", pack("H*", $ARGV[1]), "\r\n--b--\r\n"
    '\'' "$2" "$3" | curl -s --http2-prior-knowledge --max-time 5 -w " %{http_code}" \
      -H "Content-Type: multipart/related; boundary=b" --data-binary @- "http://$(hostname -i | cut -d" " -f1):7777/$1"' \
    mbs-sbi "$1" "$2" "${3:-}" 2>/dev/null
}
# ngap NAME: the messages that peer.pl got, each as its type and procedure code.
ngap() { awk '/^ngap=/ {printf "%s%s", (n++ ? "," : ""), substr($1, 6, 4)}' "${S}/$1.txt"; }
got() { [[ ",$(ngap "$1")," == *",$2,"* ]]; }
mbs_gone() { after="$(mbs_sbi "namf-mbs-bc/v1/mbs-contexts/$1/update" '{}')"; [[ "${after}" == *" 404" ]]; }
case_mbs() {
  local pid area created ref transfer node after=""
  peer mbs-first gnb 60 "${GNB_SETUP}" "0044=${SET_UP},end" &
  pid=$!
  wait_for 30 got mbs-first 2015
  # Cell 0 of gNB 77: the gNB of the demo base does not get the session.
  area='"mbsServiceArea": {"ncgiList": [{"tai": {'"${PLMN}"', "tac": "000001"}, "cellList": [{'"${PLMN}"', "nrCellId": "00004d000"}]}]}'
  created="$(mbs_sbi namf-mbs-bc/v1/mbs-contexts \
    "{${SESSION}, ${area}, $(n2_info MBS_SES_REQ), \"notifyUri\": \"http://127.0.0.1:9/mbs\", \"snssai\": {\"sst\": 1}}" \
    0000010129000700020000091c00 | tee "${S}/mbs-create.json")"
  wait "${pid}"
  ref="$(sed -nE 's/.*"mbsContextRef": ?"([^"]*)".*/\1/p' "${S}/mbs-create.json")"
  peer mbs-again gnb 60 "${GNB_SETUP}" "0044=${SET_UP}" "0047=${ACTIVATED},${RELEASE_REQUIRED}" "0043=${RELEASED},end" &
  pid=$!
  wait_for 30 got mbs-again 0044
  node='{'"${PLMN}"', "gNbId": {"bitLength": 24, "gNBValue": "00004D"}}'
  transfer="$(mbs_sbi namf-mbs-comm/v1/n2-messages/transfer \
    "{${SESSION}, $(n2_info MBS_SES_ACT_REQ), \"ranNodeIdList\": [${node}]}" 0000323599f907 | tee "${S}/mbs-transfer.json")"
  wait "${pid}"
  [[ -z "${ref}" ]] || wait_for 20 mbs_gone "${ref}"
  seen="create=${created##* } first=$(ngap mbs-first) again=$(ngap mbs-again)"
  seen+=" transfer=$(sed -nE 's/.*"result": ?"([^"]*)".*/\1/p' <<<"${transfer}") after=${after##* }"
  [[ "${seen}" == "create=201 first=2015,0044 again=2015,0044,0047,0043 transfer=N2_INFO_TRANSFER_INITIATED after=404" ]]
}

# The session 003412 is made at the MB-SMF, 003413 is not. Its Setup and Release from gNB 77, and the
# beginning of what it gets: the session ID, then the transfer or the cause.
TMGI='"mbsSessionId": {"tmgi": {"mbsServiceId": "003412", '"${PLMN}"'}}'
UNKNOWN=0045001a000002012b00070000341399f907012d0008070000341399f907
SETUP=0045001a000002012b00070000341299f907012d0008070000341299f907
RELEASE=00460022000003012b00070000341299f907012c000a090000341299f9070000000f40020000
at_mbsmf() { "${K[@]}" exec deploy/mbsmf -c mbsmf -- curl -s --http2-prior-knowledge --max-time 5 "$@" 2>/dev/null; }
left() { "${K[@]}" logs deploy/mbsmf -c mbsmf 2>/dev/null | grep -c 'ContextUpdate AMF release .*last holder gone'; }
one_left() { (($(left) == $1 + 1)); }
case_mbs-delivery() {
  local created before gone=no
  before="$(left)"
  created="$(at_mbsmf -w ' %{http_code}' -H 'Content-Type: application/json' \
    -d "{\"mbsSession\": {${TMGI}, \"serviceType\": \"MULTICAST\"}}" \
    http://127.0.0.1:7777/nmbsmf-mbssession/v1/mbs-sessions | tee "${S}/mbs-delivery-create.json")"
  peer mbs-delivery gnb 60 "${GNB_SETUP}" "2015=${UNKNOWN}" "4045=${SETUP}" "2045=${RELEASE}" "2046=end"
  wait_for 10 one_left "${before}" && gone=yes
  seen="create=${created##* } got=$(ngap mbs-delivery) gone=${gone}"
  [[ "${seen}" == "create=201 got=2015,4045,2045,2046 gone=yes" ]]
}

# A REGISTRATION REQUEST from a gNB that has not set NG up, and the ERROR INDICATION for its RAN UE.
INITIAL_UE=000f40410000040055000200050026001c1b7e004109000d0199f907f0ff000000000000102e02f0f02f0201010079000f4099f907000051200099f907000074005a400118
EARLY=0009400e000002005540020005000f400166
case_early() {
  peer early message "${INITIAL_UE}" 20
  seen="connect=$(field early connect= connect) answer=$(field early answer= answer)"
  [[ "${seen}" == "connect=COOKIE-ACK answer=${EARLY}" ]]
}

set_congestion() { # `=1`, or `-` to end it
  "${K[@]}" set env deployment/amf -c amf "AMF_NAS_CONGESTION$1" >/dev/null \
    && "${K[@]}" rollout status deployment/amf --timeout=300s >/dev/null
}
case_overload() {
  local ok=0
  if set_congestion '=1'; then
    peer overload gnb 30 "${GNB_SETUP}" 0016=end
    seen="got=$(ngap overload)"
  else
    seen="the AMF did not start congested"
  fi
  [[ "${seen}" == "got=2015,0016" ]] || ok=1
  # Whatever was seen, the AMF gets its environment back.
  if set_congestion -; then seen+=" back=yes"; else seen+=" back=no" ok=1; fi
  return "${ok}"
}

# gNB 78, and what gNB 77 sends to it. The value ends with an extension of a later release.
GNB_78="${GNB_SETUP/00004d/00004e}"
SON=4027200099f9071000004e0099f9070000010099f9071000004d0099f907000001000000ffee00012a
case_transfer() {
  local pid same=no
  peer transfer-to gnb 60 "${GNB_78}" 0006=end &
  pid=$!
  wait_for 30 got transfer-to 2015
  peer transfer-from gnb 30 "${GNB_SETUP}" "2015=0030402e0000010063${SON},end"
  wait "${pid}"
  grep -q "^ngap=0006402e0000010062${SON} " "${S}/transfer-to.txt" && same=yes
  seen="from=$(ngap transfer-from) to=$(ngap transfer-to) same=${same}"
  [[ "${seen}" == "from=2015 to=2015,0006 same=yes" ]]
}

# The GUAMI of the demo base, without a backup AMF.
STATUS=0001400f00000100780008000099f907020040
case_stop() {
  local pid guami=no
  peer stop gnb 120 "${GNB_SETUP}" 0001= &
  pid=$!
  wait_for 30 got stop 2015
  amf_log >"${S}/stop.amf"
  roll_amf || { wait "${pid}"; seen="the AMF did not start again"; return 1; }
  wait "${pid}"
  grep -q "^ngap=${STATUS} " "${S}/stop.txt" && guami=yes
  seen="got=$(ngap stop) guami=${guami} end=$(field stop end= end)"
  [[ "${seen}" == "got=2015,0001 guami=yes end=SHUTDOWN" ]]
}

"${K[@]}" rollout status deployment/n2-gnb --timeout=180s >/dev/null || die "n2-gnb did not become ready"
"${K[@]}" rollout status deployment/n2-peer --timeout=180s >/dev/null || die "n2-peer did not become ready"
"${K[@]}" rollout status deployment/mbsmf --timeout=180s >/dev/null || die "mbsmf did not become ready"
wait_for 60 is amf_gnb_count 1 || die "the gNB has not set NG up before the first case"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  seen=""
  if "case_${c}"; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
done
amf_log >"${S}/amf.log"
"${K[@]}" get pods -l 'app.kubernetes.io/name in (amf,gnb,mbsmf,n2-peer,n2-gnb)' \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' >"${S}/restarts.txt"
# A pod that is still ending is listed too: each container once, unless their counts differ.
restarts="$(tr ' ' '\n' <"${S}/restarts.txt" | sort -u | xargs)"
[[ "${restarts}" == "amf=0 gnb=0 mbsmf=0 peer=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
