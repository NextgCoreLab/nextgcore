#!/usr/bin/env bash
# Self-tests of verify-n2, no cluster (CI runs every overlay's):
#   1. peer.pl against a small SCTP server that checks its packets, and as the AMF of a small
#      client;
#   2. scenario.sh against a stub kubectl. What peer.pl and the AMF say about it is recorded
#      from an amfd on loopback; the lines about the gNB are written after amfd's source. It
#      passes, one case can be run alone, and each case fails, alone, on every answer that is
#      not the one it needs;
#   3. the render: no privilege, no published port, no toggles, and the script in the pod.
# Needs kubectl (kustomize only), perl and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stubs expand later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

# --- 1. peer.pl ------------------------------------------------------------------------------
cat >"${T}/server.py" <<'PY'
# One association: INIT ACK, COOKIE ACK, a heartbeat, then SHUTDOWN. Any packet that is not as
# it must be ends the server, and the peer sees no answer.
import socket, struct, sys

def crc32c(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = crc >> 1 ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF

assert crc32c(b'123456789') == 0xE3069283
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 0))
s.settimeout(20)
print(s.getsockname()[1], flush=True)
COOKIE = bytes(range(61))  # a length that needs padding

def take(tag, kind):
    p, peer = s.recvfrom(65535)
    assert struct.unpack('<I', p[8:12])[0] == crc32c(p[:8] + bytes(4) + p[12:]), 'checksum'
    assert struct.unpack('!I', p[4:8])[0] == tag and p[12] == kind and len(p) % 4 == 0, p
    return p[16:12 + struct.unpack('!H', p[14:16])[0]], peer

def give(peer, tag, kind, value=b''):
    p = struct.pack('!HHII', 5000, 5000, tag, 0) + struct.pack('!BBH', kind, 0, 4 + len(value))
    p += value + bytes(-len(value) % 4)
    s.sendto(p[:8] + struct.pack('<I', crc32c(p)) + p[12:], peer)

init, peer = take(0, 1)
tag, window = struct.unpack('!II', init[:8])
assert tag and window >= 1500 and len(init) == 16
param = struct.pack('!HH', 7, 4 + len(COOKIE)) + COOKIE + bytes(-len(COOKIE) % 4)
give(peer, tag, 2, struct.pack('!IIHHI', 77, 65536, 2, 2, 9) + struct.pack('!HH', 0xC000, 4) + param)
assert take(77, 10)[0] == COOKIE
give(peer, tag, 11)
give(peer, tag, 4, b'\0\1\0\7abc')
assert take(77, 5)[0] == b'\0\1\0\7abc'
give(peer, tag, 7, struct.pack('!I', 0))
take(77, 8)
give(peer, tag, 14)
PY
python3 "${T}/server.py" >"${T}/port" 2>"${T}/server.err" &
server=$!
for _ in $(seq 50); do [[ -s "${T}/port" ]] && break; sleep 0.1; done
perl "${here}/peer.pl" 127.0.0.1 "$(cat "${T}/port")" wait 15 >"${T}/peer" 2>&1
wait "${server}" && ok "the server took every packet of peer.pl" || { nok "a packet of peer.pl"; cat "${T}/server.err"; }
grep -qE '^connect=COOKIE-ACK port=[0-9]+$' "${T}/peer" && grep -qE '^end=SHUTDOWN after=[0-9] complete=yes heartbeats=1$' "${T}/peer" \
  && ok "peer.pl tells how the association ended" || { nok "peer.pl"; cat "${T}/peer"; }

# One message, whose first packet is lost, and its answer.
cat >"${T}/answer.py" <<'PY'
import sys
exec(open(sys.argv[1]).read().split("give(peer, tag, 4, ")[0])
assert take(77, 0) == take(77, 0)
give(peer, tag, 3, struct.pack('!IIHH', 1, 65536, 0, 0))
give(peer, tag, 4, b'\0\1\0\7abc')
assert take(77, 5)[0] == b'\0\1\0\7abc'
give(peer, tag, 0, struct.pack('!IHHI', 9, 0, 0, 60) + b'\x40\x23x')
assert take(77, 6)[0] == b''
PY
sed -i.bak 's/^    return p\[16:12/    assert kind or (p[13], p[16:28]) == (3, struct.pack("!IHHI", 1, 0, 0, 60)), p\n&/' "${T}/server.py"
: >"${T}/port"
python3 "${T}/answer.py" "${T}/server.py" >"${T}/port" 2>"${T}/server.err" &
server=$!
for _ in $(seq 50); do [[ -s "${T}/port" ]] && break; sleep 0.1; done
perl "${here}/peer.pl" 127.0.0.1 "$(cat "${T}/port")" message 00230001ab 15 >"${T}/peer" 2>&1
wait "${server}" && grep -qxF 'answer=402378 taken=yes' "${T}/peer" && ok "message: sent until it is taken, and its answer" \
  || { nok "message"; cat "${T}/server.err" "${T}/peer"; }

# A gNB: messages before their turn and twice, a rule for one of them, and two answers that are
# lost at first.
cat >"${T}/rules.py" <<'PY'
import sys
exec(open(sys.argv[1]).read().split("give(peer, tag, 4, ")[0])
def data(tsn, body): give(peer, tag, 0, struct.pack('!IHHI', tsn, 0, 0, 60) + body)
def taken(tsn): assert take(77, 3)[0] == struct.pack('!IIHH', tsn, 65536, 0, 0)
def said(tsn, body): assert take(77, 0)[0] == struct.pack('!IHHI', tsn, 0, tsn - 1, 60) + body
said(1, b'\x00\x15first')
give(peer, tag, 3, struct.pack('!IIHH', 1, 65536, 0, 0))
data(10, b'\x00\x44ab')
taken(8)
data(9, b'\x20\x15')
taken(9)
data(9, b'\x20\x15')
taken(9)
data(10, b'\x00\x44ab')
taken(10)
for _ in range(2):
    said(2, b'\x20\x44')
    said(3, b'\x00\x4b!')
give(peer, tag, 3, struct.pack('!IIHH', 3, 65536, 0, 0))
data(11, b'\x00\x44')
taken(11)
data(12, b'\x00\x43')
taken(12)
said(4, b'\x20\x43')
give(peer, tag, 3, struct.pack('!IIHH', 4, 65536, 0, 0))
assert take(77, 6)[0] == b''
PY
sed -i.bak 's/^    assert kind or .*//' "${T}/server.py"
: >"${T}/port"
python3 "${T}/rules.py" "${T}/server.py" >"${T}/port" 2>"${T}/server.err" &
server=$!
for _ in $(seq 50); do [[ -s "${T}/port" ]] && break; sleep 0.1; done
perl "${here}/peer.pl" 127.0.0.1 "$(cat "${T}/port")" gnb 15 00156669727374 0044=2044,004b21 0043=2043,end 0047=2047 >"${T}/peer" 2>&1
wait "${server}" && ok "gnb: the server took every packet of peer.pl" || { nok "gnb: a packet of peer.pl"; cat "${T}/server.err"; }
[[ "$(sed 's/ .*//' "${T}/peer" | xargs)" == "connect=COOKIE-ACK ngap=2015 ngap=00446162 ngap=0044 ngap=0043 end=done" ]] \
  && grep -qE '^end=done after=[0-9] unanswered=1$' "${T}/peer" && ok "gnb: each message once, and its answers" || { nok "gnb"; cat "${T}/peer"; }

# The other side: a gNB that sends two messages, and the second again once it is taken back. HOW
# is what goes otherwise.
cat >"${T}/client.py" <<'PY'
import socket, struct, sys, time
src = open(sys.argv[1]).read().split('assert crc32c(b')[0]
exec(src)
port, how = int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.5)

def give(tag, kind, value):
    p = struct.pack('!HHII', 5000, 5000, tag, 0) + struct.pack('!BBH', kind, 3 if kind == 0 else 0, 4 + len(value))
    p += value + bytes(-len(value) % 4)
    s.sendto(p[:8] + struct.pack('<I', crc32c(p)) + p[12:], ('127.0.0.1', port))

def take(kind):
    p = s.recv(65535)
    assert struct.unpack('<I', p[8:12])[0] == crc32c(p[:8] + bytes(4) + p[12:]), 'checksum'
    assert struct.unpack('!I', p[4:8])[0] == 7 and p[12] == kind, p
    return p[16:12 + struct.unpack('!H', p[14:16])[0]]

LAST = 0xFFFFFFFF  # the second message is TSN 0
for _ in range(40):
    give(0, 1, struct.pack('!IIHHI', 7, 65536, 2, 2, LAST))
    try:
        ack = take(2)
        break
    except (socket.timeout, ConnectionRefusedError):
        time.sleep(0.1)
tag = struct.unpack('!I', ack[:4])[0]
assert ack[16:18] == b'\0\7'
give(tag, 10, ack[20:16 + struct.unpack('!H', ack[18:20])[0]])
take(11)
data = lambda tsn, body: give(tag, 0, struct.pack('!IHHI', tsn, 0, 0, 60) + body)
held = lambda: struct.unpack('!IIHH', take(3)[:12])[0::2]
data(LAST, b'\0\x15first')
assert held() == (LAST - 1, 0)
data(0, b'\0\x15second')
gap = take(3)
assert gap[:4] == struct.pack('!I', LAST - 1) and gap[8:] == struct.pack('!HHHH', 1, 0, 2, 2), gap
assert held() == (LAST - 1, 0)
data(LAST, b'\0\x15first')
assert held() == (LAST - 1, 0)
data(1, b'\0\x15second')  # a third message with the bytes of the second
assert held() == (LAST - 1, 0)
if how != 'silent':
    data(0, b'\0\x15second' if how == 'good' else b'\0\x15SECOND')
assert take(6) == b''
PY
for how in good altered silent; do
  port="$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
  # The client's last wait is shorter than the peer's when it stays silent.
  sed 's/^assert take(6)/s.settimeout(20)\n&/' "${T}/client.py" >"${T}/client-${how}.py"
  python3 "${T}/client-${how}.py" "${T}/server.py" "${port}" "${how}" 2>"${T}/client.err" &
  client=$!
  perl "${here}/peer.pl" 127.0.0.1 "${port}" take-back 3 >"${T}/take-back" 2>&1
  wait "${client}" && ok "take-back, ${how}: the client took every packet of peer.pl" \
    || { nok "take-back, ${how}: a packet of peer.pl"; cat "${T}/client.err"; }
  case "${how}" in
    good) want='again=yes same=yes' ;;
    altered) want='again=yes same=no' ;;
    silent) want='again=no same=no' ;;
  esac
  grep -qE '^second after=[0-9] ngap=0015 bytes=8$' "${T}/take-back" && grep -qE "^${want} after=[0-9] others=3 end=none\$" "${T}/take-back" \
    && ok "take-back, ${how}: ${want}" || { nok "take-back, ${how}"; cat "${T}/take-back"; }
done

# --- 2. scenario.sh --------------------------------------------------------------------------
mkdir "${T}/bin"
# Each call is 10 s later than the one before, so that a wait that fails ends at once.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
# The AMF is a log and two counters; ${FAULT} is what goes otherwise.
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" == "-n nextg-demo" ]] || { echo "namespace: $*" >&2; exit 1; }
shift 2
log() { echo "[2026-12-24T16:21:08.366Z INFO  nextgcore_amfd::ngap_path] $*" >>"${STUB}/amf.log"; }
fault() { [[ " ${FAULT} " == *" $1 "* ]]; }
count() { echo $(($(cat "${STUB}/$1") + 1)) >"${STUB}/$1"; }
new() { log "New gNB connection from 10.0.0.$1 (gNB ID: $2, association: $2)"; }
end() { log "gNB $1 disconnected (association $1): $2"; }
set_up() { new 9:38412 "$1"; log "NG Setup successful for gNB 16 (association $1)"; echo 1 >"${STUB}/gnbs"; }
refuse() {
  new 9:38412 "$1"
  log "NG Setup failed for association $1: cause group=4, cause=4"
  log "gNB 10.0.0.9:38412 (association $1) disconnected: every NG Setup within 30s was refused, the last one with Unknown PLMN or SNPN: the AMF serves none of the gNB's TAIs. Check its configuration and the AMF's"
  end "$1" closed
}
start_amf() {
  : >"${STUB}/amf.log"; echo 0 >"${STUB}/none"; echo 0 >"${STUB}/refused"; echo 0 >"${STUB}/gnbs"
  if grep -q '"amf.yaml": ".*tac: 2' "${STUB}/patch" 2>/dev/null; then
    if fault tac2-served; then set_up 1; return; fi
    refuse 1; echo 1 >"${STUB}/refused"
    fault gnb-stays-out || { refuse 2; echo 2 >"${STUB}/refused"; }
  elif [[ -e "${STUB}/patch" ]] && fault not-corrected; then
    refuse 1
  else
    set_up 1
  fi
}
[[ -e "${STUB}/amf.log" ]] || start_amf
case "$*" in
  "rollout status deployment/"*) ;;
  "rollout restart deployment/amf") start_amf ;;
  "logs deploy/amf -c amf") cat "${STUB}/amf.log" ;;
  "exec deploy/amf -c amf -- curl "*/metrics)
    echo '# TYPE amf_gnb_count gauge'
    echo "amf_gnb_count $(cat "${STUB}/gnbs")"
    fault no-metric || for s in none refused; do echo "amf_ng_setup_timeouts_total{setup=\"${s}\"} $(cat "${STUB}/${s}")"; done
    ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 wait 60")
    new 7:62657 2
    echo 'connect=COOKIE-ACK port=62657'
    if fault kept; then echo 'end=none after=60 complete=no heartbeats=11'; exit; fi
    if fault aborted; then echo 'end=ABORT after=31 complete=no heartbeats=4'; else
      if fault early; then echo 'end=SHUTDOWN after=2 complete=yes heartbeats=0'; else echo 'end=SHUTDOWN after=31 complete=yes heartbeats=4'; fi
    fi
    fault not-counted || count none
    end 2 closed ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 restart")
    new 7:49245 3
    fault restart-kept || fault restart-late || end 3 "$(fault restart-reason && echo closed || echo 'restarted by the peer')"
    new 7:49245 4
    fault restart-late && end 3 'restarted by the peer'
    end 4 'aborted by peer'
    echo 'connect=COOKIE-ACK port=49245'
    fault restart-refused && { echo 'connect=none port=49245'; exit 1; }
    echo 'connect=COOKIE-ACK port=49245' ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 handshake 200 62")
    fault inits && echo 'inits=200 answered=120' || echo 'inits=200 answered=200'
    fault altered && { echo 'cookie=altered answer=COOKIE-ACK port=62974'; new 7:62974 5; } || echo 'cookie=altered answer=none port=62974'
    fault old && { echo 'cookie=old answer=COOKIE-ACK port=54947'; new 7:54947 6; } || echo 'cookie=old answer=ERROR-3 port=54947'
    fault fresh && { echo 'cookie=fresh answer=none port=63561'; exit; }
    echo 'cookie=fresh answer=COOKIE-ACK port=63561'
    fault init-kept && new 7:50001 7
    new 7:63561 8
    end 8 'aborted by peer' ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 message 000f"*" 20")
    echo 'connect=COOKIE-ACK port=52553'
    if fault ue-served; then echo 'answer=00044029000003 taken=yes'; else echo 'answer=0009400e000002005540020005000f400166 taken=no'; fi ;;
  "set env deployment/amf -c amf AMF_NAS_CONGESTION=1") fault not-congested && exit 1; start_amf ;;
  "set env deployment/amf -c amf AMF_NAS_CONGESTION-") fault stays-congested && exit 1; start_amf ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 gnb 30 "*" 0016=end")
    # The AMF has just started again. These are the words of the run on a cluster.
    echo x >>"${STUB}/asked"
    if fault no-address || [[ "$(grep -c . "${STUB}/asked")" -le 2 ]]; then
      echo "no socket to amf:38412: IO::Socket::INET: Bad hostname 'amf'" >&2; exit 1
    fi
    echo 'ngap=201500340000040001 after=0'
    fault not-told && { echo 'end=none after=30 unanswered=1'; exit; }
    echo 'ngap=001640080000010009400162 after=0' ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 gnb 60 "*"00004e"*" 0006=end")
    echo 'ngap=201500340000040001 after=0'
    fault not-passed-on && exit
    end=2a; fault altered-son && end=
    echo "ngap=0006402e00000100624027200099f9071000004e0099f9070000010099f9071000004d0099f907000001000000ffee0001${end} after=2" ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 gnb 30 "*"00004d"*" 2015=0030402e00000100634027200099f9071000004e0099f9070000010099f9071000004d0099f907000001000000ffee00012a,end")
    echo 'ngap=201500340000040001 after=0' ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 gnb 120 "*" 0001=")
    echo 'ngap=201500340000040001 after=0'
    fault silent-stop || echo "ngap=0001400f000001007800080000$(fault other-guami && echo 00f110 || echo 99f907)020040 after=5"
    fault no-shutdown && echo 'end=none after=120 unanswered=0' || echo 'end=SHUTDOWN after=6 unanswered=0' ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 message "*" 20")
    fault no-peer && { echo 'connect=none port=50700'; exit 1; }
    echo 'connect=COOKIE-ACK port=50700'
    if fault accepted; then echo 'answer=20230003000000 taken=yes'
    elif fault no-answer; then echo 'answer=none taken=yes'
    else echo 'answer=40230008000001000f400166 taken=yes'; fi ;;
  "exec deploy/mbsmf -c mbsmf -- curl "*'"mbsServiceId": "003412"'*'"serviceType": "MULTICAST"'*" http://127.0.0.1:7777/nmbsmf-mbssession/v1/mbs-sessions")
    fault no-session && echo '{"status":500} 500' || echo '{"mbsSession":{}} 201' ;;
  "logs deploy/mbsmf -c mbsmf") cat "${STUB}/mbsmf.log" 2>/dev/null || true ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 gnb 60 "*" 4045="*)
    echo 'connect=COOKIE-ACK port=59206'
    echo 'ngap=20150027000004 after=0'
    fault wrong-smf && { echo 'ngap=20450021000002 after=0'; echo 'end=none after=61 unanswered=1'; exit; }
    echo 'ngap=40450022000003 after=1'
    if fault no-session || fault no-delivery; then echo 'ngap=40450022000003 after=1'; echo 'end=none after=61 unanswered=2'; exit; fi
    echo 'ngap=20450021000002 after=1'
    fault gnb-left || echo '[INFO nextgcore_mbsmfd] ContextUpdate AMF release (TMGI [00, 34, 12]): last holder gone' >>"${STUB}/mbsmf.log"
    echo 'ngap=2046000e000001 after=1'
    echo 'end=done after=1 unanswered=0' ;;
  "exec deploy/n2-peer -c peer -- perl /verify/peer.pl amf 38412 gnb 60 "*)
    echo 'connect=COOKIE-ACK port=50725'
    echo 'ngap=20150027000004 after=0'
    if [[ "$*" != *" 0047="* ]]; then
      fault never-set-up || echo 'ngap=00440037000004 after=3'
    else
      fault not-restored || echo 'ngap=00440037000004 after=0'
      fault not-relayed || echo 'ngap=0047001a000002 after=2'
      fault not-released || echo 'ngap=00430013000002 after=2'
    fi
    echo 'end=done after=3 unanswered=0' ;;
  "exec deploy/amf -c amf -- sh -c "*" mbs-sbi namf-mbs-bc/v1/mbs-contexts {"*'"nrCellId": "00004d000"'*" 0000010129000700020000091c00")
    fault never-set-up && { echo '{"status":500} 500'; exit; }
    echo '{"mbsContextRef":"39441106-1","operationStatus":"MBS_SESSION_START_COMPLETE"} 201' ;;
  "exec deploy/amf -c amf -- sh -c "*" mbs-sbi namf-mbs-comm/v1/n2-messages/transfer {"*'"gNBValue": "00004D"'*" 0000323599f907")
    fault not-relayed && echo '{"result":"N2_NOT_SENT"} 200' || echo '{"result":"N2_INFO_TRANSFER_INITIATED"} 200' ;;
  "exec deploy/amf -c amf -- sh -c "*" mbs-sbi namf-mbs-bc/v1/mbs-contexts/39441106-1/update {} ")
    fault context-kept && echo ' 204' || echo '{"status":404} 404' ;;
  "logs deploy/n2-gnb -c gnb") echo 'Sent NG Setup Request to AMF 0' ;;
  "exec deploy/n2-gnb -c peer -- perl /verify/peer.pl 127.0.0.1 38412 take-back 90")
    fault no-gnb && { echo 'connect=none'; exit 1; }
    echo 'connect=COOKIE-ACK'
    fault one-setup && { echo 'again=no same=no after=90 others=5 end=none'; exit; }
    fault other-message && echo 'second after=7 ngap=000f bytes=60' || echo 'second after=7 ngap=0015 bytes=60'
    if fault not-again; then echo 'again=no same=no after=90 others=8 end=none'
    elif fault gave-up; then echo 'again=no same=no after=31 others=4 end=ABORT'
    elif fault other-bytes; then echo 'again=yes same=no after=2 others=1 end=none'
    else echo 'again=yes same=yes after=2 others=1 end=none'; fi ;;
  "get pods -l app.kubernetes.io/name=gnb -o name") echo pod/gnb-1 ;;
  "exec deploy/gnb -c gnb -- sh -c "*"kill -STOP "*)
    fault no-process && exit
    fault runs-on && { printf 'State:\tS (sleeping)\n'; exit; }
    printf 'State:\tT (stopped)\n'
    fault gnb-kept && exit
    end 1 "$(fault gnb-closed && echo closed || echo 'timed out')"; echo 0 >"${STUB}/gnbs" ;;
  "delete pod/gnb-1 --grace-period=0 --force") fault gnb-gone || set_up 9 ;;
  "get configmap nextgcore-configs -o jsonpath={.data.amf\\.yaml}")
    printf 'amf:\n  tai:\n    - plmn_id:\n        mcc: "999"\n        mnc: "70"\n      tac: 1\n'
    fault two-tacs && printf '    - tac: 1\n      tac: 1\n' || true ;;
  "patch configmap nextgcore-configs --type merge -p "*) echo "${*: -1}" >"${STUB}/patch"; echo "${*: -1}" >>"${STUB}/patches" ;;
  "get pods -l app.kubernetes.io/name in (amf,gnb,mbsmf,n2-peer,n2-gnb) -o jsonpath="*)
    # The AMF's old pod is still ending.
    fault restarted && printf 'amf=0 amf=1 gnb=0 mbsmf=0 peer=0 ' || printf 'amf=0 amf=0 gnb=0 mbsmf=0 peer=0 ' ;;
  *) echo "unexpected: kubectl $*" >&2; exit 1 ;;
esac
STUB
chmod +x "${T}/bin/date" "${T}/bin/kubectl"

run() { # NAME CASE [FAULT]
  mkdir -p "${T}/$1/stub"
  echo 1000 >"${T}/$1/stub/clock"
  PATH="${T}/bin:${PATH}" STUB="${T}/$1/stub" FAULT="${3:-}" NAMESPACE=nextg-demo VERIFY_CASE="$2" VERIFY_POLL=0 \
    OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
fails() { # FAULT CASE TEXT: with FAULT, all cases but CASE pass, and TEXT is what was seen
  local d="fault-$1"
  if run "${d}" all "$1"; then nok "$1: the run passed"; cat "${T}/${d}/log"; return; fi
  if [[ "$(grep '^FAIL ' "${T}/${d}/log" | cut -d: -f1)" == "FAIL $2" && "$(grep -c '^PASS ' "${T}/${d}/log")" == 12 ]] \
    && grep -qF -- "$3" "${T}/${d}/log"; then ok "$1: $2 fails, and no other"; else nok "$1"; cat "${T}/${d}/log"; fi
}
run good all && [[ "$(grep -c '^PASS ' "${T}/good/log")" == 13 ]] && grep -qxF '[scenario] PASS: 13 case(s)' "${T}/good/log" \
  && ok "every case passes" || { nok "every case passes"; cat "${T}/good/log"; }
sed 's/^/# /' "${T}/good/log"
[[ "$(grep -c 'tac: 2' "${T}/good/stub/patches")" == 1 ]] && tail -1 "${T}/good/stub/patches" | grep -qF 'tac: 1' \
  && ok "the AMF gets its configuration back" || nok "the AMF's configuration"
for c in no-setup handshake restart lost-gnb refused-gnb additional take-back mbs mbs-delivery early overload transfer stop; do
  run "alone-${c}" "${c}" && [[ "$(grep '^PASS ' "${T}/alone-${c}/log" | cut -d: -f1)" == "PASS ${c}" ]] \
    && ok "${c} alone" || { nok "${c} alone"; cat "${T}/alone-${c}/log"; }
done
while IFS='|' read -r f c text; do fails "${f}" "${c}" "${text}"; done <<'FAULTS'
kept|no-setup|end=none after=60s complete=no timeouts=0->0
aborted|no-setup|end=ABORT after=31s
early|no-setup|end=SHUTDOWN after=2s
not-counted|no-setup|end=SHUTDOWN after=31s complete=yes timeouts=0->0
inits|handshake|answered=120
altered|handshake|altered=COOKIE-ACK
old|handshake|old=COOKIE-ACK
fresh|handshake|fresh=none
init-kept|handshake|associations-from=50001 63561
restart-kept|restart|amf=new1,new2
restart-late|restart|amf=new1,new2,end1
restart-reason|restart|end1(closed)
restart-refused|restart|connects=1
gnb-kept|lost-gnb|association 1 ended: no, back: yes
gnb-closed|lost-gnb|association 1 ended: closed, back: yes
no-process|lost-gnb|the gNB was not stopped: no process nr-gnb, back: yes
runs-on|lost-gnb|the gNB was not stopped: State:
gnb-gone|lost-gnb|back: no
gnb-stays-out|refused-gnb|refused=1 associations ended=1
tac2-served|refused-gnb|set up=1
not-corrected|refused-gnb|TAC 1: not set up
two-tacs|refused-gnb|has not the one TAC 1
no-peer|additional|connect=none answer=
accepted|additional|answer=20230003000000
no-answer|additional|answer=none
no-gnb|take-back|connect=none second= again=
one-setup|take-back|second= again=no
other-message|take-back|second=000f
not-again|take-back|again=no same=no end=none
gave-up|take-back|again=no same=no end=ABORT
other-bytes|take-back|again=yes same=no
never-set-up|mbs|create=500 first=2015 again=
not-restored|mbs|again=2015,0047
not-relayed|mbs|again=2015,0044,0043 transfer=N2_NOT_SENT
not-released|mbs|again=2015,0044,0047 transfer=
context-kept|mbs|after=204
no-session|mbs-delivery|create=500
wrong-smf|mbs-delivery|got=2015,2045 gone=no
no-delivery|mbs-delivery|got=2015,4045,4045 gone=no
gnb-left|mbs-delivery|got=2015,4045,2045,2046 gone=no
ue-served|early|answer=00044029000003
not-congested|overload|the AMF did not start congested back=yes
no-address|overload|got= back=yes
not-told|overload|got=2015 back=yes
stays-congested|overload|got=2015,0016 back=no
not-passed-on|transfer|to=2015 same=no
altered-son|transfer|to=2015,0006 same=no
silent-stop|stop|got=2015 guami=no end=SHUTDOWN
other-guami|stop|got=2015,0001 guami=no
no-shutdown|stop|guami=yes end=none
FAULTS
run no-metric all no-metric && nok "no metric: the run passed" || {
  [[ "$(grep '^FAIL ' "${T}/no-metric/log" | cut -d: -f1 | xargs)" == "FAIL no-setup FAIL refused-gnb" ]] \
    && ok "without the metric no-setup and refused-gnb fail" || { nok "no metric"; cat "${T}/no-metric/log"; }
}
run restarted restart restarted && nok "a restarted container: the run passed" || {
  grep -qF 'containers restarted, or are not there: amf=0 amf=1' "${T}/restarted/log" && ok "a restarted container fails the run" || nok "a restarted container"
}
run nothing nothing && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

# --- 3. the render -----------------------------------------------------------------------------
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 - "${T}/render.yaml" "${here}/peer.pl" <<'PY' && ok "the render" || nok "the render"
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
get = lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
assert get('ConfigMap', 'verify-n2-peer')['data']['peer.pl'] == open(sys.argv[2]).read()
d = get('Deployment', 'n2-peer')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
(c,) = pod['containers']
assert 'securityContext' not in c and 'ports' not in c and 'securityContext' not in pod
assert c['image'] == get('Deployment', 'amf')['spec']['template']['spec']['containers'][0]['image']
assert not any(d['kind'] == 'Service' and d['metadata']['name'] == 'n2-peer' for d in docs)
assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
gnb = get('Deployment', 'gnb')['spec']['template']['spec']
# lost-gnb: the gNB is not PID 1, and no probe notices that it is stopped.
assert gnb['shareProcessNamespace'] is True and [c['name'] for c in gnb['containers']] == ['gnb']
for probe in ('livenessProbe', 'readinessProbe'):
    assert gnb['containers'][0][probe]['exec']['command'][2] == "grep -qi ':1385' /proc/net/udp", probe
# take-back: the stock gNB, and nothing of it leaves the pod.
d = get('Deployment', 'n2-gnb')
pod = d['spec']['template']['spec']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork') and 'securityContext' not in pod
g, p = pod['containers']
assert g['image'] == gnb['containers'][0]['image'] and p['image'] == c['image']
assert not any(k in x for x in (g, p) for k in ('securityContext', 'ports'))
assert not any(d['kind'] == 'Service' and d['spec'].get('selector', {}).get('app.kubernetes.io/name') == 'n2-gnb' for d in docs)
conf = yaml.safe_load(get('ConfigMap', 'verify-n2-gnb')['data']['n2-gnb.yaml'])
base = yaml.safe_load(get('ConfigMap', 'nextgsim-configs')['data']['gnb.yaml'])
own = {'link_ip', 'ngap_ip', 'gtp_ip'}
assert {conf[k] for k in own} == {'127.0.0.1'} and conf['amf_configs'] == [{'address': '127.0.0.1', 'port': 38412}]
assert all(conf[k] == base[k] for k in base if k not in own | {'amf_configs', 'upf_addr'}) and conf['upf_addr'] is None
# mbs-delivery: an MB-SMF that the NRF knows by its certificate, and that nothing else reaches.
d = get('Deployment', 'mbsmf')
pod = d['spec']['template']['spec']
(m,) = pod['containers']
assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork')
assert m['securityContext'] == {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}
assert [v['secret']['secretName'] for v in pod['volumes']] == ['nf-tls-mbsmf']
assert not any(d['kind'] == 'Service' and d['spec'].get('selector', {}).get('app.kubernetes.io/name') == 'mbsmf' for d in docs)
# What refused-gnb changes, and what the gNB then has.
amf = yaml.safe_load(get('ConfigMap', 'nextgcore-configs')['data']['amf.yaml'])['amf']
# stop: the GUAMI that the gNB is told.
(guami,) = amf['guami']
assert guami == {'plmn_id': {'mcc': '999', 'mnc': '70'}, 'amf_id': {'region': 2, 'set': 1}}
assert [t['tac'] for t in amf['tai']] == [1] and 'setup_timeout_ms' not in amf['ngap']
assert yaml.safe_load(get('ConfigMap', 'nextgsim-configs')['data']['gnb.yaml'])['tac'] == 1
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
