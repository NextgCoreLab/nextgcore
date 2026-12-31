#!/usr/bin/env bash
# Self-tests of verify-upf, no cluster (CI runs every overlay's):
#   1. peer.pl against a small UPF that checks its packets: what it sends, and that it reads the
#      DSCP of what it gets (on Linux);
#   2. scenario.sh against a stub kubectl. What peer.pl says there is recorded from its runs
#      against upfd's data plane and PFCP server in one process, but for the DSCPs (of part 1)
#      and the counts of two-smfs, which one host cannot give. Every case passes, one can be run
#      alone, and each case fails, alone, on every answer that is not the one it needs;
#   3. the render: verify-upf is the base UPF under another name, the peers have no privilege,
#      no port is published, no toggles.
# Needs kubectl (kustomize only), perl and python3 with PyYAML.
# shellcheck disable=SC2015,SC2016  # ok and nok never fail; the stub expands later
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
eks="$(cd "${here}/../.." && pwd)"
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }

# --- 1. peer.pl ------------------------------------------------------------------------------
cat >"${T}/upf.py" <<'PY'
# PFCP and GTP-U as far as the cases `address`, `dscp` and `throughput` need them. A packet that is not as it
# must be ends the UPF, and peer.pl gets no answer.
import http.server, select, socket, struct, threading

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    return s

def ies(d):
    at, out = 0, []
    while at < len(d):
        t, l = struct.unpack('!HH', d[at:at + 4])
        assert at + 4 + l <= len(d), 'an IE is cut'
        out.append((t, d[at + 4:at + 4 + l]))
        at += 4 + l
    return out

def one(d, t):
    return next((v for k, v in ies(d) if k == t), None)

def ie(t, v):
    return struct.pack('!HH', t, len(v)) + v

packets = {'ul': 0, 'dl': 0}

class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(('upf_dataplane_ul_packets_total %(ul)d\nupf_dataplane_dl_packets_total %(dl)d\n' % packets
            + 'upf_dataplane_dropped_packets_total 0\nupf_gtpu_socket_dropped_packets_total 0\n'
            + 'upf_tun_dropped_packets_total 0\n'
            + 'upf_dataplane_dropped_packets_by_reason_total{reason="queue_full"} 0\n').encode())
    def log_message(self, *a):
        pass

n4, n3 = udp(), udp()
metrics = http.server.HTTPServer(('127.0.0.1', 0), Metrics)
threading.Thread(target=metrics.serve_forever, daemon=True).start()
print(n4.getsockname()[1], n3.getsockname()[1], metrics.server_port, flush=True)
ME = socket.inet_aton('127.0.0.1')
fars, pdrs, nat, last = {}, {}, {}, 0

def apply(far, parameters):
    for t, v in ies(parameters):
        if t == 84:
            assert v[:2] == b'\1\0' and v[6:] == ME
            far['teid'] = v[2:6]
        elif t == 30:
            assert v[1] == 0xFC
            far['tos'] = v[0]

def pfcp(p, peer):
    global last
    kind, length = struct.unpack('!BH', p[1:4])
    assert length == len(p) - 4
    has_seid = p[0] & 1
    assert p[0] == (0x21 if has_seid else 0x20) and has_seid == (kind >= 50)
    seq, body = p[12:15] if has_seid else p[4:7], p[16 if has_seid else 8:]
    assert int.from_bytes(seq, 'big') > last, 'a sequence number again'
    last = int.from_bytes(seq, 'big')
    answer, seid = ie(19, b'\1'), b''
    if kind in (5, 9):
        assert one(body, 60) == b'\0' + ME and (kind == 9 or len(one(body, 96)) == 4)
    elif kind == 50:
        assert p[4:12] == bytes(8)
        cp = one(body, 57)
        assert cp[0] == 2 and cp[9:] == ME
        seid = cp[1:9]
        teids = b''
        for t, v in ies(body):
            if t == 3:
                far = fars[one(v, 108)] = {'tos': 0}
                assert one(v, 44) == b'\2\0'
                apply(far, one(v, 4))
        for t, v in ies(body):
            if t != 1:
                continue
            pdi, far = one(v, 2), fars[one(v, 108)]
            if one(pdi, 21) is not None:
                assert one(pdi, 21) == b'\5'
                teid = struct.pack('!I', 0x9000 + len(pdrs))
                pdrs[teid] = far
                teids += ie(8, ie(56, one(v, 56)) + ie(21, b'\1' + teid + ME))
            else:
                pdrs[one(pdi, 93)[1:]] = far
        answer += ie(57, b'\2' + struct.pack('!Q', 77) + ME) + teids
    else:
        assert kind == 52 and p[4:12] == struct.pack('!Q', 77)
        seid = bytes(8)
        for t, v in ies(body):
            assert t == 10
            apply(fars[one(v, 108)], one(v, 11))
    rest = seid + seq + b'\0' + answer
    n4.sendto(bytes([p[0], kind + 1]) + struct.pack('!H', len(rest)) + rest, peer)

def tunnel(far, inner):
    n3.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, far['tos'])
    # With a downlink PDU Session Container of QFI 9.
    rest = b'\0\0\0\x85\1\0\x09\0' + inner
    n3.sendto(b'\x34\xff' + struct.pack('!H', len(rest)) + far['teid'] + rest, ('127.0.0.1', 2152))

def uplink(p):
    assert p[0] == 0x34 and p[1] == 255 and struct.unpack('!H', p[2:4])[0] == len(p) - 8
    assert p[8:16] == b'\0\0\0\x85\1\x10\x09\0'
    far, ip = pdrs[p[4:8]], p[16:]
    total = sum(struct.unpack('!10H', ip[:20]))
    assert total % 0xFFFF == 0 and struct.unpack('!H', ip[2:4])[0] == len(ip), 'the IP header'
    if 'teid' in far:
        return tunnel(far, ip)
    port, length = struct.unpack('!HH', ip[22:26])
    assert length == len(ip) - 20 and ip[16:20] == ME
    s = nat.setdefault((ip[12:16], port), udp())
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, ip[1])
    s.sendto(ip[28:], ('127.0.0.1', port))

while True:
    for s in select.select([n4, n3] + [s for s in nat.values()], [], [], 30)[0]:
        p, peer = s.recvfrom(65535)
        if s is n4:
            pfcp(p, peer)
        elif s is n3:
            uplink(p)
            packets['ul'] += 1
        else:
            packets['dl'] += 1
            ue = next(k for k, v in nat.items() if v is s)[0]
            tunnel(pdrs[ue], b'\x45' + bytes(11) + ME + ue + bytes(8) + p)
PY
upf_run() { # CASE [ARGUMENT...]: peer.pl against the small UPF, its lines into $T/told
  : >"${T}/ports"
  python3 "${T}/upf.py" >"${T}/ports" 2>"${T}/upf.err" &
  local upf=$! pfcp gtpu metrics
  for _ in $(seq 100); do [[ -s "${T}/ports" ]] && break; sleep 0.1; done
  read -r pfcp gtpu metrics <"${T}/ports"
  perl "${here}/peer.pl" "$1" 127.0.0.1 "pfcp=${pfcp}" "gtpu=${gtpu}" "metrics=${metrics}" "${@:2}" >"${T}/told" 2>"${T}/told.err"
  kill "${upf}" 2>/dev/null
  wait "${upf}" 2>/dev/null
}
upf_told() { # CASE LINE
  upf_run "$1"
  [[ "$(cat "${T}/told")" == "$2" && ! -s "${T}/told.err" ]] && ok "peer.pl $1: $2" \
    || { nok "peer.pl $1"; cat "${T}/told" "${T}/told.err" "${T}/upf.err"; }
}
upf_told address "fteid=127.0.0.1 upf=127.0.0.1 ping=yes"
if [[ "$(uname -s)" == Linux ]]; then
  upf_told dscp "ping=yes n3=8 updated=10 n6=10 n9=18 teids=101,101"
else
  upf_told dscp "ping=yes n3=none updated=none n6=none n9=none teids=101,101"
fi
# The small UPF counts no drops, so what it cannot follow is lost before it: limit=path, or sender.
for dir in ul dl; do
  upf_run throughput "dir=${dir}" ues=3 secs=1 probe=0.2
  python3 - "${T}/told" "$(uname -s)" <<'PY' && [[ ! -s "${T}/told.err" ]] && ok "peer.pl throughput ${dir}: $(xargs <"${T}/told")" || { nok "peer.pl throughput ${dir}"; cat "${T}/told" "${T}/told.err" "${T}/upf.err"; }
import sys
r = dict(f.split('=') for f in open(sys.argv[1]).read().split())
assert r['ping'] == 'yes' and r['limit'] in ('path', 'sender') and r['senders'] == '4'
n = {k: int(r[k]) for k in ('offered', 'forwarded', 'elsewhere', 'offered_pps', 'pps')}
assert 0 < n['forwarded'] <= n['offered'] and n['forwarded'] + n['elsewhere'] == n['offered']
assert n['pps'] == n['forwarded'] and n['offered_pps'] == n['offered']
# What nobody reads is counted all the same, on Linux.
assert r['arrived'] == str(n['forwarded']) if sys.argv[2] == 'Linux' else r['arrived'] == 'none'
PY
done
perl "${here}/peer.pl" nothing 127.0.0.1 >"${T}/told" 2>&1 && nok "an unknown case of peer.pl passed" \
  || { grep -qF 'no case nothing' "${T}/told" && ok "an unknown case of peer.pl" || nok "an unknown case of peer.pl"; }

# --- 2. scenario.sh --------------------------------------------------------------------------
mkdir "${T}/bin"
# Each call is 10 s later than the one before, so that a wait that fails ends at once.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
# ${FAULT} is `CASE|FROM|TO`: the lines of CASE have TO in the place of FROM.
cat >"${T}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" == "-n nextg-demo" ]] || { echo "namespace: $*" >&2; exit 1; }
shift 2
IFS='|' read -r where from to <<<"${FAULT}"
tell() { # CASE LINE
  local line="$2"
  [[ "$1" != "${where}" ]] || line="${line//"${from}"/${to}}"
  printf '%s\n' "${line}"
}
case "$*" in
  "rollout status deployment/"*) ;;
  "set "*" deployment/verify-upf -c upf "*) echo "$2 ${!#}" >>"${STUB}/set" ;;
  "exec deploy/"*" -c peer -- perl /verify/peer.pl fteid verify-upf") echo fteid=10.0.0.5 ;;
  *"peer.pl address verify-upf") tell n3-address "fteid=10.0.0.5 upf=10.0.0.5 ping=yes" ;;
  "exec deploy/verify-upf -c upf -- sh -c nproc") tell nproc 16 ;;
  "exec deploy/verify-upf -c upf -- sh -c "*"--tun-ifname verifytun --tun-ip 10.47.3.1 --tun-prefix 24"*" 40")
    tell nat-rule "POSTROUTING -s 10.47.3.0/24 ! -o verifytun -j MASQUERADE" ;;
  *"peer.pl address verify-upf pfcp=18805 gtpu=12152 ue=10.47.3.7") tell nat "fteid=10.0.0.5 upf=10.0.0.5 ping=yes" ;;
  "exec deploy/verify-upf -c upf -- sh -c "*"peer.pl fteid 127.0.0.11 me=127.0.0.13"*) tell n3-two "fteid=127.0.0.12" ;;
  "exec deploy/verify-upf -c upf -- sh -c "*"--gtpu-addr 0.0.0.0 2>&1"*)
    tell n3-none 'Error: --gtpu-addr 0.0.0.0 binds every interface, and is no address a GTP-U peer can send to: give the N3 address with --gtpu-advertise-addr, or bind it with --gtpu-addr'
    tell n3-none exit=1 ;;
  *"peer.pl idle-wake verify-upf") tell idle-wake "ping=yes reports=1 idle=0 woken=yes teid=101 after=yes" ;;
  *"peer.pl error-indication verify-upf") tell error-indication "foreign=0 unmatched=1 own=1 session=a" ;;
  *"peer.pl flood verify-upf") tell flood "sent=1000 dropped=1000"; touch "${STUB}/flood" ;;
  "logs deploy/verify-upf -c upf")
    n="$(sed -n 's/^env UPF_WORKERS=*//p' "${STUB}/set" | tail -1)" why=UPF_WORKERS
    if [[ "${n}" == - ]]; then
      cpus="$(sed -n 's/^resources --limits=cpu=//p' "${STUB}/set" | tail -1)"
      ((cpus <= $(tell nproc 16))) || cpus="$(tell nproc 16)"
      n=$((cpus < 4 ? cpus : 4)) why="the default with ${cpus} CPU(s)"
    fi
    tell workers "2026-12-24T10:00:00Z  INFO nextgcore_upfd::workers: Forwarding with ${n} worker(s): ${why}"
    seq 40
    [[ ! -e "${STUB}/flood" ]] || seq "$(tell flood-log 1)" ;;
  *"peer.pl end-marker verify-upf") tell end-marker "gnb=GGGE psa=GE unknown=0" ;;
  *"peer.pl path-switch verify-upf") tell path-switch "ping=yes old=GGGE new=GGG third=GGG markers=1" ;;
  *"peer.pl dscp verify-upf") tell dscp "ping=yes n3=8 updated=10 n6=10 n9=18 teids=101,101" ;;
  *"peer.pl rule-ies verify-upf") tell rule-ies "create=73 rule=000002 sessions=0 ping=yes update=73 far=0100000002 after=yes" ;;
  *"peer.pl malformed-messages verify-upf")
    tell malformed-messages "ping=yes version=11:none:none header=51:68:none ie=51:68:7 rule=51:66:2 sessions=0 told=8d0185 unknown=1 malformed=2 passed=0 after=yes" ;;
  *"peer.pl pdr-order verify-upf") tell pdr-order "ping=yes behind=yes before=no removed=yes rest=no forwards=yes none=no unknown=1" ;;
  *"peer.pl zero-quota verify-upf") tell zero-quota "ping=yes stopped=yes trigger=000200 after=yes" ;;
  *"peer.pl n4mb verify-upf") tell n4mb "sent=3 got=3 errors=0" ;;
  *"peer.pl smf-tunnel verify-upf")
    tell smf-tunnel "bare=73:0100000004 interface=73:000006 solicitation=501 foreign=none spoofed=1 answer=101 qfi=9 passed=25 limited=75" ;;
  "exec deploy/verify-upf -c upf -- sh -c perl -MIO::Socket::INET"*) ;;
  *"peer.pl framed-routes verify-upf echo=10.45.0.1")
    tell framed-routes "behind=yes other=no spoofed=1 second=73:000002:0099 routes=1 missing=0 after=0" ;;
  "exec deploy/verify-upf -c upf -- sh -c ip -4 route show exact 203.0.113.0/24 | wc -l") tell framed-left 0 ;;
  *"peer.pl tsc verify-upf") tell tsc "ping=yes flows=9,5 containers=1 echoed=00ca0003f1f2f300c5000400000007,010a0002e1e2 without_port=67:197 after=9,5" ;;
  *"peer.pl report-refused verify-upf") tell report-refused "first=332 second=664 deleted=65 refused=2 unknown=1" ;;
  *"peer.pl dl-buffer verify-upf")
    tell dl-buffer "ping=yes+yes reports=5,9 idle=0 flushed=5:2,9:2 bytes=136 counted=136"
    tell dl-buffer "held=6420 later=0 expired=5 late=0" ;;
  *"peer.pl ddn-lost verify-upf") tell ddn-lost "ping=yes ignored=6 again=yes got=yes" ;;
  *"peer.pl idle-latency verify-upf")
    tell idle-latency "ping=yes sent=100 got=100 median=0.33 max=0.65"
    tell idle-latency "upf_gtpu_socket_dropped_packets_total=0 upf_tun_dropped_packets_total=0"
    touch "${STUB}/latency" ;;
  *"peer.pl throughput verify-upf dir="*)
    tell "${*: -2:1}-${*: -1}" "ping=yes"
    tell "${*: -2:1}-${*: -1}" "senders=2 offered=3000000 forwarded=1900000 arrived=1899990 queue_full=900000 kernel=199000 dropped=900001 elsewhere=999 limit=upf offered_pps=300000 pps=190000" ;;
  "exec deploy/verify-upf -c upf -- sh -c cat /proc/1/stat")
    ticks=60
    [[ ! -e "${STUB}/latency" ]] || ticks="$(tell cpu 95)"
    echo "1 (nf-binary) S 0 1 1 0 -1 4194560 1 0 0 0 ${ticks} 20 0 0 20 0 9 0 1 1 1" ;;
  "exec deploy/upf-peer -c peer -- perl /verify/peer.pl smf-a verify-upf secs=150")
    tell smf-a "up=2d91b40f547 ping=yes"
    while read -r line; do tell smf-a "${line}"; done <<'LINES'
associations=1 sessions=1
associations=2 sessions=1
associations=2 sessions=2
associations=1 sessions=1
associations=2 sessions=2
associations=1 sessions=1
sent=300 lost=0
LINES
    ;;
  "exec deploy/upf-peer-b -c peer -- perl /verify/peer.pl smf-b verify-upf up=2d91b40f547") tell smf-b1 "ping=yes deletion=65 unauthorized=1" ;;
  "exec deploy/upf-peer-b -c peer -- perl /verify/peer.pl smf-b verify-upf") tell smf-b2 "ping=yes deletion=none unauthorized=0" ;;
  *"peer.pl report-burst verify-upf") tell report-burst "sessions=200 reported=200 twice=0 without_room_path=0 without_room_error_indication=0" ;;
  *"peer.pl path-failure verify-upf") tell path-failure "ping=yes echoes=5 failed=1 recovered=1" ;;
  *"peer.pl restart verify-upf")
    tell restart "ready=yes ping=yes"
    tell restart "silent=59 teid=other seid=other after=yes" ;;
  "exec deploy/verify-upf -c upf -- sh -c kill -TERM 1") touch "${STUB}/killed" ;;
  "get pods -l app.kubernetes.io/name in (verify-upf,upf-peer,upf-peer-b) -o jsonpath="*)
    [[ ! -e "${STUB}/killed" ]] && upf=0 || upf=1
    printf 'peer=0 peer=0 %s ' "$(tell restarts "upf=${upf}")" ;;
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
CASES="default-workers n3-address nat idle-wake error-indication end-marker path-switch dscp rule-ies malformed-messages pdr-order zero-quota n4mb"
CASES+=" smf-tunnel"
CASES+=" framed-routes"
CASES+=" tsc"
CASES+=" report-refused dl-buffer ddn-lost idle-latency two-smfs report-burst path-failure restart"
all="$(wc -w <<<"${CASES}" | xargs)"
f=0
fails() { # CASE FAULT: with FAULT, all cases but CASE pass. throughput is not in `all`
  f=$((f + 1))
  local d="fault-${f}" what=all pass=$((all - 1))
  [[ "$1" != throughput ]] || what=throughput pass=0
  if run "${d}" "${what}" "$2"; then nok "$2: the run passed"; cat "${T}/${d}/log"; return; fi
  if [[ "$(grep '^FAIL ' "${T}/${d}/log" | cut -d: -f1)" == "FAIL $1" && "$(grep -c '^PASS ' "${T}/${d}/log")" == "${pass}" ]]; then
    ok "$1 fails, and no other: $2"
  else nok "$1: $2"; cat "${T}/${d}/log"; fi
}
run good all && [[ "$(grep -c '^PASS ' "${T}/good/log")" == "${all}" ]] && grep -qxF "[scenario] PASS: ${all} case(s), 1 worker(s), CPU limit 1" "${T}/good/log" \
  && ok "every case passes" || { nok "every case passes"; cat "${T}/good/log"; }
sed 's/^/# /' "${T}/good/log"
! grep -q throughput "${T}/good/log" && ok "all does not run throughput" || nok "all runs throughput"
for c in ${CASES} throughput; do
  run "alone-${c}" "${c}" && [[ "$(grep '^PASS ' "${T}/alone-${c}/log" | cut -d: -f1)" == "PASS ${c}" ]] \
    && ok "${c} alone" || { nok "${c} alone"; cat "${T}/alone-${c}/log"; }
done
# The case that must fail, and the fault. An empty line of peer.pl is one that did not come.
while IFS=' ' read -r c fault; do fails "${c}" "${fault}"; done <<'FAULTS'
default-workers workers|with 2|with 1
default-workers workers|with 2|with 4
default-workers workers|the default with 2 CPU(s)|UPF_WORKERS
n3-address n3-address|fteid=10.0.0.5|fteid=0.0.0.0
n3-address n3-address|ping=yes|ping=no
n3-address n3-two|127.0.0.12|127.0.0.11
n3-address n3-none|exit=1|exit=124
n3-address n3-none|exit=1|exit=0
n3-address n3-none|--gtpu-advertise-addr|an address
nat nat|ping=yes|ping=no
nat nat-rule|10.47.3.0/24|10.47.0.0/24
nat nat-rule|-s 10.47.3.0/24|
idle-wake idle-wake|reports=1|reports=0
idle-wake idle-wake|idle=0|idle=1
idle-wake idle-wake|woken=yes teid=101|woken=no teid=none
idle-wake idle-wake|after=yes|after=no
error-indication error-indication|foreign=0 unmatched=1|foreign=1 unmatched=0
error-indication error-indication|own=1 session=a|own=0 session=none
error-indication error-indication|session=a|session=b
error-indication flood|dropped=1000|dropped=990
error-indication flood-log|1|1000
end-marker end-marker|gnb=GGGE|gnb=GGG
end-marker end-marker|gnb=GGGE|gnb=GGEG
end-marker end-marker|psa=GE|psa=G
end-marker end-marker|unknown=0|unknown=1
path-switch path-switch|old=GGGE|old=GGG
path-switch path-switch|markers=1|markers=2
path-switch path-switch|new=GGG|new=none
dscp dscp|n3=8|n3=46
dscp dscp|updated=10|updated=8
dscp dscp|n6=10|n6=0
dscp dscp|n9=18|n9=0
dscp dscp|teids=101,101|teids=101,none
rule-ies rule-ies|create=73 rule=000002 sessions=0|create=1 rule=none sessions=1
rule-ies rule-ies|update=73 far=0100000002|update=1 far=none
rule-ies rule-ies|after=yes|after=no
malformed-messages malformed-messages|version=11:none:none|version=none
malformed-messages malformed-messages|header=51:68:none ie=51:68:7|header=51:1:none ie=51:1:none
malformed-messages malformed-messages|rule=51:66:2|rule=51:1:none
malformed-messages malformed-messages|sessions=0|sessions=3
malformed-messages malformed-messages|told=8d0185|told=none
malformed-messages malformed-messages|unknown=1|unknown=none
malformed-messages malformed-messages|malformed=2 passed=0|malformed=0 passed=1
malformed-messages malformed-messages|after=yes|after=no
pdr-order pdr-order|behind=yes|behind=no
pdr-order pdr-order|before=no|before=yes
pdr-order pdr-order|removed=yes|removed=no
pdr-order pdr-order|forwards=yes|forwards=no
pdr-order pdr-order|none=no unknown=1|none=no unknown=0
zero-quota zero-quota|stopped=yes|stopped=no
zero-quota zero-quota|trigger=000200|trigger=none
zero-quota zero-quota|after=yes|after=no
n4mb n4mb|got=3 errors=0|got=0 errors=3
smf-tunnel smf-tunnel|bare=73:0100000004|bare=1:none
smf-tunnel smf-tunnel|interface=73:000006|interface=1:none
smf-tunnel smf-tunnel|solicitation=501|solicitation=none
smf-tunnel smf-tunnel|foreign=none spoofed=1|foreign=501 spoofed=0
smf-tunnel smf-tunnel|answer=101 qfi=9|answer=none qfi=none
smf-tunnel smf-tunnel|qfi=9|qfi=none
smf-tunnel smf-tunnel|passed=25 limited=75|passed=100 limited=0
smf-tunnel smf-tunnel|limited=75|limited=none
framed-routes framed-routes|behind=yes|behind=no
framed-routes framed-routes|other=no spoofed=1|other=yes spoofed=0
framed-routes framed-routes|second=73:000002:0099|second=1:none:none
framed-routes framed-routes|second=73:000002:0099|second=73:000002:none
framed-routes framed-routes|routes=1 missing=0|routes=1 missing=1
framed-routes framed-routes|after=0|after=1
framed-routes framed-left|0|1
tsc tsc|flows=9,5|flows=9,9
tsc tsc|containers=1|containers=69
tsc tsc|,010a0002e1e2|
tsc tsc|without_port=67:197|without_port=1:none
tsc tsc|after=9,5|after=6,5
report-refused report-refused|second=664|second=332
report-refused report-refused|second=664|second=none
report-refused report-refused|deleted=65|deleted=1
report-refused report-refused|refused=2|refused=0
dl-buffer dl-buffer|reports=5,9|reports=5
dl-buffer dl-buffer|flushed=5:2,9:2|flushed=9:4
dl-buffer dl-buffer|counted=136|counted=0
dl-buffer dl-buffer|later=0 expired=5|later=6420 expired=0
dl-buffer dl-buffer|late=0|late=5
ddn-lost ddn-lost|again=yes|again=no
ddn-lost ddn-lost|got=yes|got=no
idle-latency idle-latency|got=100|got=99
idle-latency idle-latency|median=0.33|median=5.20
idle-latency idle-latency|upf_tun_dropped_packets_total=0|upf_tun_dropped_packets_total=none
idle-latency cpu|95|2000
throughput dir=ul-ues=1|forwarded=1900000|forwarded=0
throughput dir=ul-ues=64|arrived=1899990|arrived=0
throughput dir=dl-ues=1|arrived=1899990|arrived=1900011
throughput dir=dl-ues=64|kernel=199000|kernel=300000
throughput dir=dl-ues=64|dropped=900001|dropped=800000
throughput dir=ul-ues=1|kernel=199000|kernel=none
throughput dir=ul-ues=1|ping=yes|error=the_UPF_does_not_answer_PFCP_message_5
two-smfs smf-a|lost=0|lost=3
two-smfs smf-a|associations=2 sessions=2|associations=1 sessions=1
two-smfs smf-a|associations=1 sessions=1|associations=2 sessions=2
two-smfs smf-b1|deletion=65 unauthorized=1|deletion=1 unauthorized=0
two-smfs smf-b1|ping=yes|ping=no
two-smfs smf-b2|ping=yes|error=the_UPF_does_not_answer_PFCP_message_5
report-burst report-burst|reported=200|reported=100
report-burst report-burst|twice=0|twice=1
report-burst report-burst|without_room_path=0|without_room_path=none
path-failure path-failure|failed=1|failed=0
path-failure path-failure|recovered=1|recovered=0
restart restart|silent=59|silent=0
restart restart|silent=59|silent=none
restart restart|teid=other|teid=same
restart restart|seid=other|seid=same
restart restart|ready=yes ping=yes|error=the_UPF_does_not_answer_PFCP_message_5
FAULTS
run restarted n4mb 'restarts|upf=0|upf=1' && nok "a restarted container: the run passed" || {
  grep -qF 'containers restarted, or are not there: peer=0 upf=1' "${T}/restarted/log" && ok "a restarted container fails the run" || nok "a restarted container"
}
sets() { xargs <"${T}/$1/stub/set"; }
own="env UPF_WORKERS- resources --limits=cpu"
[[ "$(sets good)" == "${own}=1 ${own}=2 ${own}=1" ]] && ok "the UPF's own number of workers" || nok "the settings: $(sets good)"
four="env UPF_WORKERS=4 resources --limits=cpu=4"
VERIFY_WORKERS=4 VERIFY_CPU=4 run four all && [[ "$(sets four)" == "${four} ${own}=2 ${four}" ]] \
  && grep -qxF "[scenario] PASS: ${all} case(s), 4 worker(s), CPU limit 4" "${T}/four/log" && ok "every case with four workers" || { nok "every case with four workers"; cat "${T}/four/log"; }
VERIFY_WORKERS=4 run ignored n4mb 'workers|with 4|with 1' && nok "a UPF that ignores the setting passed" || {
  grep -qF 'the UPF has 1 worker(s), not 4' "${T}/ignored/log" && ok "a UPF that ignores the setting fails the run" || nok "a UPF that ignores the setting"
}
# CPU limit, CPUs of the node, the workers it must have by itself.
while read -r cpu node must; do
  VERIFY_CPU="${cpu}" run "own-${cpu}-${node}" n4mb "nproc|16|${node}" \
    && grep -qxF "[scenario] PASS: 1 case(s), ${must} worker(s), CPU limit ${cpu}" "${T}/own-${cpu}-${node}/log" \
    && ok "limit ${cpu}, node ${node}: ${must} worker(s)" || { nok "limit ${cpu}, node ${node}"; cat "${T}/own-${cpu}-${node}/log"; }
done <<'OWN'
1 16 1
2 16 2
4 16 4
8 16 4
8 3 3
OWN
VERIFY_CPU=8 run own-old n4mb 'workers|with 4|with 1' && nok "a UPF with 1 worker for 8 CPUs passed" || {
  grep -qF 'the UPF has 1 worker(s), not 4' "${T}/own-old/log" && ok "a UPF with 1 worker for 8 CPUs fails the run" || nok "a UPF with 1 worker for 8 CPUs"
}
run own-limit n4mb 'workers|with 1|with 4' && nok "a UPF that ignores its CPU limit passed" || {
  grep -qF 'the UPF has 4 worker(s), not 1' "${T}/own-limit/log" && ok "a UPF that ignores its CPU limit fails the run" || nok "a UPF that ignores its CPU limit"
}
run own-node default-workers 'nproc|16|1' && nok "a node with 1 CPU passed" || {
  grep -qF 'the node has only 1 CPU(s) for it' "${T}/own-node/log" && ok "a node with 1 CPU cannot show the default" || nok "a node with 1 CPU"
}
for w in 0 65 four; do
  VERIFY_WORKERS="${w}" run "workers-${w}" n4mb && nok "VERIFY_WORKERS=${w} passed" || { grep -qF 'is not 1 to 64' "${T}/workers-${w}/log" && ok "VERIFY_WORKERS=${w} is refused" || nok "VERIFY_WORKERS=${w}"; }
done
run nothing nothing && nok "an unknown case passed" || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }

# --- 3. the render -----------------------------------------------------------------------------
"${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
python3 "${eks}/lib/upf_dataplane_swap.py" "${eks}/profiles/5g/patches/upf-dataplane.yaml" "${T}/render.yaml" \
  "$(DEMO_OVERLAY=verify-upf bash -c 'source "$1/lib/profile.sh" && nextg_load_profile demo >/dev/null && echo "${PROFILE_DATAPLANE_DEPLOYMENT}"' - "${eks}")" \
  >"${T}/swapped.yaml" && ok "both UPFs get the data plane" || nok "both UPFs get the data plane"
python3 - "${T}/render.yaml" "${T}/swapped.yaml" "${here}/peer.pl" <<'PY' && ok "the render" || nok "the render"
import copy, sys, yaml
def load(path):
    docs = [d for d in yaml.safe_load_all(open(path)) if d]
    return docs, lambda kind, name: next(d for d in docs if d['kind'] == kind and d['metadata']['name'] == name)
for path in sys.argv[1:3]:
    docs, get = load(path)
    assert get('ConfigMap', 'verify-upf-peer')['data']['peer.pl'] == open(sys.argv[3]).read()
    base = copy.deepcopy(get('Deployment', 'upf')['spec']['template']['spec'])
    own = copy.deepcopy(get('Deployment', 'verify-upf')['spec']['template']['spec'])
    (b,), (o,) = base['containers'], own['containers']
    # verify-upf is the base UPF, but for who may set up an association and the script.
    assert {'name': 'script', 'configMap': {'name': 'verify-upf-peer'}} in own['volumes']
    own['volumes'] = [v for v in own['volumes'] if v['name'] != 'script']
    o['volumeMounts'] = [m for m in o['volumeMounts'] if m['name'] != 'script']
    peers = next(e for e in o['env'] if e['name'] == 'UPF_PFCP_ALLOWED_PEERS')
    assert [p.split('.')[0] for p in peers['value'].split(',')] == ['upf-peer', 'upf-peer-b']
    smf = next(e for e in b['env'] if e['name'] == 'UPF_PFCP_ALLOWED_PEERS')
    assert {p.split('.', 1)[1] for p in peers['value'].split(',')} == {smf['value'].split('.', 1)[1]}
    peers['value'] = smf['value']
    for spec, c in ((base, b), (own, o)):
        c['env'] = sorted(c['env'], key=lambda e: e['name'])
        c['ports'] = sorted(({'protocol': 'TCP', **p} for p in c['ports']), key=str)
        c['volumeMounts'] = sorted(c['volumeMounts'], key=str)
        spec['volumes'] = sorted(spec['volumes'], key=str)
    assert own == base, (own, base)
    for name in ('upf-peer', 'upf-peer-b'):
        d = get('Deployment', name)
        pod = d['spec']['template']['spec']
        assert d['metadata']['namespace'] == 'nextg-demo' and not pod.get('hostNetwork') and 'securityContext' not in pod
        (c,) = pod['containers']
        assert 'securityContext' not in c and 'ports' not in c
        assert c['image'] == get('Deployment', 'amf')['spec']['template']['spec']['containers'][0]['image']
    # Each name is one pod's address, and the base UPF's Service has only the base UPF.
    for name in ('verify-upf', 'upf-peer', 'upf-peer-b', 'upf'):
        labels = get('Deployment', name)['spec']['template']['metadata']['labels']
        s = get('Service', name)['spec']
        assert s['clusterIP'] == 'None' and s['selector'] == {'app.kubernetes.io/name': name}
        assert labels['app.kubernetes.io/name'] == name
    assert not any(d['metadata']['name'] == 'nextg-demo-toggles' for d in docs)
PY

echo "1..${n}"
[[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
