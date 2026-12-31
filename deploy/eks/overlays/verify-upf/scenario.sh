#!/usr/bin/env bash
# The run of verify-upf, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# peer.pl, in the pod upf-peer, is the SMF, the gNB and the data network of verify-upf, a second
# UPF beside the base one. VERIFY_CASE is one of these cases, or `all`, in this order
# and without throughput:
#
#   default-workers   #2766  Without a setting and with a CPU limit of 2, the UPF forwards with 2
#                            workers and says that it is the default. It gets a new pod for that,
#                            and another one with the settings of the run. Not here: that it is 4
#                            at most, which needs a limit above 4 (VERIFY_CPU=8).
#   n3-address        #2742  The F-TEIDs carry the UPF's N3 address: that of the pod, and with
#                            PFCP and GTP-U on two addresses the GTP-U one. With --gtpu-addr
#                            0.0.0.0 alone the UPF ends and names --gtpu-advertise-addr.
#   nat               #2767  A UPF with a pool of a /24 and no rule of a wrapper: its own NAT rule
#                            names that pool, and what a UE sends to N6 is answered.
#   idle-wake         #2743  An Update FAR with the Apply Action alone (BUFF, later FORW): one
#                            report, the buffered packet arrives, on the same tunnel.
#   error-indication  #2744  One that names the TEID of another gNB's tunnel ends nothing and is
#                     #2762  counted; one for the own tunnel gives one report, for that session.
#                            1000 G-PDUs on an unknown TEID: all counted, few lines in the log.
#   end-marker        #2745  As an I-UPF it sends an End Marker on, once and behind the G-PDUs,
#                            each way; one on an unknown TEID gets no answer.
#   path-switch       #2761  SNDEM in an Update FAR: one End Marker on the old tunnel behind its
#                            G-PDUs. A wake-up at another gNB sends none.
#   dscp              #2757  The DSCP of the FAR on N3 and N9, a new one without a new tunnel,
#                            and the UE's own one on N6.
#   rule-ies          #2756  A rule with an IE that the UPF does not apply is refused by name,
#                            and changes nothing.
#   malformed-messages #2753 A PFCP message of version 2, a cut one, one with a cut IE and a PDR
#                     #2754  without a PDI: the SMF is told what is wrong, and gets no session. A
#                     #2755  G-PDU with an unknown extension header that the UPF must know: the
#                     #2764  gNB is told which it knows. That one and two with an extension header
#                            that does not fit are counted and not forwarded.
#   pdr-order         #3267  Uplink PDRs added to a session and removed: the one with the highest
#                            precedence takes the packet, not the last one added. When the last
#                            one is gone, the TEID is unknown.
#   zero-quota        #2758  A Time Quota of 0 stops the traffic and is reported, a new one
#                            lets it go on.
#   n4mb              #2759  A session with no UE address, as an MB-SMF sets it up, forwards.
#   smf-tunnel        #2668  A UE's Router Solicitation goes to the SMF on its tunnel, and the
#                            answer to the gNB. One with the prefix of another UE is dropped, and
#                            of 100 at once most are. Rules that lack the tunnel are refused.
#   framed-routes     #3563  A host in a network behind the UE talks to a server in the UPF's pod,
#                            one outside of it is dropped. A second session with the same route
#                            is refused by that IE. At the end the kernel has no route left.
#   tsc               #2507  The containers for a port and for the bridge come beside the rule of a
#                            TSC flow: they are echoed and the rule stays. One for a port without
#                            its number is refused, and so is the rule that came with it.
#   report-refused    #2763  A usage report refused with cause 64: the next one carries its usage
#                            too. Refused with cause 65: the session is deleted.
#   dl-buffer         #2748  Two QoS flows of an idle UE: one report each, their packets arrive
#                     #2750  with their own QFI, and are counted. Packets that nobody asks for
#                     #2751  are dropped after 60 s. Not the limit of all buffers together,
#                            256 MB by default: that is left to the unit tests.
#   ddn-lost          #2749  The SMF hears no report for 20 s: it is told again, with no new
#                            packet, and the UE gets the one it waits for.
#   idle-latency      #2766  One downlink packet a second: how long from the data network to the
#                            gNB, and how much CPU time the UPF takes meanwhile.
#   throughput        #2766  Packets of 64 bytes, up and down, of 1 UE and of 64: how many are
#                            offered, forwarded, arrive and are lost where, for 10 s each. It
#                            fails if none are forwarded or the counters do not add up, not
#                            below a rate. limit=sender: the UPF kept up with all that was sent,
#                            so the rate is not the UPF's. limit=path: lost before the UPF.
#                            Only when it is named, not in `all`: it sends with up to 4 CPUs for
#                            about a minute through a network that others use too.
#   two-smfs          #2760  Two SMFs with a session each. B may not delete A's session. B goes
#                            without a word: its association and session end, A's traffic loses
#                            nothing. B comes back.
#   report-burst      #3242  200 Error Indications at once: each session is reported once.
#   path-failure      #3242  The gNB answers no Echo Request: one path failure is reported, and
#                            one recovery when it answers again. Takes about 5 minutes.
#   restart           #2746  The UPF restarts while the gNB sends on the old TEID: no Error
#                     #2747  Indication for 60 s, then one. Another TEID and SEID than before.
#
# Not here, for it needs the real SMF, AMF or gNB: that smfd asks for the End Marker of a
# handover (demo-d441d-predictive-ho checks it), that a new 5QI from the PCF gives a new DSCP,
# that two reports give one paging, and that mbsmfd's own N4mb messages are taken.
#
# VERIFY_WORKERS=N gives the UPF N forwarding workers (#2766) for the cases, 1 to 64; without it
# the UPF has the number it takes by itself, one for each CPU of its limit and 4 at most; another
# number ends the run. VERIFY_CPU=N is its CPU limit, 1 without it as in the base: to compare
# numbers of workers, give both runs the same limit, of 4 or more.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted, but for the UPF in
# `restart`. All goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="default-workers n3-address nat idle-wake error-indication end-marker path-switch dscp rule-ies malformed-messages pdr-order zero-quota n4mb"
CASES+=" smf-tunnel"
CASES+=" framed-routes"
CASES+=" tsc"
CASES+=" report-refused dl-buffer ddn-lost idle-latency two-smfs report-burst path-failure restart"
NAMED="throughput" # not in `all`
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}"
say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} ${NAMED} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES} ${NAMED}"
WORKERS="${VERIFY_WORKERS:-}" CPU="${VERIFY_CPU:-1}"
[[ -z "${WORKERS}" ]] || { [[ "${WORKERS}" =~ ^[1-9][0-9]?$ ]] && ((WORKERS <= 64)); } || die "VERIFY_WORKERS=${WORKERS} is not 1 to 64"
[[ "${CPU}" =~ ^[1-9][0-9]?$ ]] || die "VERIFY_CPU=${CPU} is not a number of CPUs"
mkdir -p "${S}" || die "cannot write ${S}"

wait_for() { # SECS CMD...: until CMD succeeds
  local end=$(($(date +%s) + $1)); shift
  until "$@"; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}
upf_log() { "${K[@]}" logs deploy/verify-upf -c upf 2>/dev/null; }
upf_sh() { "${K[@]}" exec deploy/verify-upf -c upf -- sh -c "$1"; }
# peer CASE [ARGUMENT...]: peer.pl in upf-peer, or in the pod ${POD}. Its lines go into
# $S/NAME.txt, where NAME is ${AS} or CASE, and in one line into `told`.
peer() {
  local name="${AS:-$1}" rc
  "${K[@]}" exec "deploy/${POD:-upf-peer}" -c peer -- perl /verify/peer.pl "$1" verify-upf "${@:2}" \
    >"${S}/${name}.txt" 2>"${S}/${name}.err"
  rc=$?
  told="$(xargs <"${S}/${name}.txt")"
  return "${rc}"
}
# as_told CASE LINE: what peer.pl tells is LINE.
as_told() {
  peer "$1"
  seen="${told}"
  [[ "${told}" == "$2" ]]
}
# field KEY TEXT: its value in `key=value` pairs.
field() { tr ' ' '\n' <<<"$2" | sed -n "s/^$1=//p" | head -1; }
number() { [[ "$1" =~ ^[0-9]+$ ]]; }

# The UPF with WORKERS forwarding workers, none for the number it takes by itself, and a limit of
# CPUS. A deployment that has these values already does not restart.
set_upf() { # WORKERS CPUS
  "${K[@]}" set env deployment/verify-upf -c upf "UPF_WORKERS${1:+=}${1:--}" >/dev/null || die "cannot set UPF_WORKERS"
  "${K[@]}" set resources deployment/verify-upf -c upf "--limits=cpu=$2" >/dev/null || die "cannot set the CPU limit"
  "${K[@]}" rollout status deployment/verify-upf --timeout=180s >/dev/null || die "verify-upf did not become ready"
  # The UPF looks the names of its allowed peers up every 10 s.
  wait_for 90 answers || die "verify-upf gives upf-peer no session: ${told}"
  forwarding="$(upf_log | grep -o 'Forwarding with [0-9]* worker.*' | tail -1)"
  workers="$(sed -nE 's/^Forwarding with ([0-9]+) .*/\1/p' <<<"${forwarding}")"
}
answers() { AS=first peer fteid; }
answers_b() { POD=upf-peer-b AS=first-b peer fteid; }
# own_workers CPUS: how many the UPF must take by itself with that limit. A node can have fewer CPUs.
own_workers() {
  local n="$1" cpus
  cpus="$(upf_sh nproc 2>/dev/null)"
  if number "${cpus}" && ((cpus < n)); then n="${cpus}"; fi
  echo "$((n < 4 ? n : 4))"
}

# Each case_* sets `seen`, and returns 0 if that is what must be seen.

case_default-workers() {
  local must
  set_upf "" 2
  must="$(own_workers 2)"
  seen="limit=2 workers=${workers:-none}, ${forwarding#*: }"
  [[ "${must}" == 2 ]] || seen+=", and the node has only ${must} CPU(s) for it"
  set -- "${workers}" "${forwarding}"
  set_upf "${WORKERS}" "${CPU}"
  [[ "${must}" == 2 && "$1" == 2 && "$2" == *": the default with 2 CPU(s)" ]]
}

# A second upfd in the pod, on loopback, for as long as peer.pl asks it for a session.
# Its end takes some seconds, and case nat needs its metrics port.
# The upf image has perl as the amf one does: both are Dockerfile.nf on Dockerfile.core.
TWO_ADDRESSES='export UPF_PFCP_ALLOWED_PEERS=127.0.0.13 UPF_METRICS_PORT=9099
/usr/local/bin/nf-binary -c /etc/nextgcore/upf.yaml --pfcp-addr 127.0.0.11 --gtpu-addr 127.0.0.12 --no-dataplane >/dev/null 2>&1 &
sleep 3
perl /verify/peer.pl fteid 127.0.0.11 me=127.0.0.13
kill $!; wait $!'
NO_ADDRESS='export UPF_METRICS_PORT=9099
timeout 10 /usr/local/bin/nf-binary -c /etc/nextgcore/upf.yaml --pfcp-addr 127.0.0.11 --gtpu-addr 0.0.0.0 2>&1
echo "exit=$?"'
case_n3-address() {
  local two none exit
  peer address
  two="$(upf_sh "${TWO_ADDRESSES}" 2>"${S}/n3-address-two.err")"
  none="$(upf_sh "${NO_ADDRESS}" 2>&1)"
  printf '%s\n' "${none}" >"${S}/n3-address-none.txt"
  exit="$(field exit "${none}")"
  none="$(grep -c -- '--gtpu-advertise-addr' <<<"${none}")"
  seen="${told}, two addresses: ${two:-nothing}, 0.0.0.0: exit=${exit:-none} named=$((none > 0))"
  [[ -n "$(field upf "${told}")" && "$(field fteid "${told}")" == "$(field upf "${told}")" && "$(field ping "${told}")" == yes ]] \
    && [[ "${two}" == "fteid=127.0.0.12" && "${none}" != 0 ]] && number "${exit}" && ((exit != 0 && exit != 124))
}

# A third upfd in the pod, beside the one of the pod, with other ports, a TUN device and a pool of
# its own, that the rule of wrapper.sh does not cover. Its rule does not go with it.
OWN_POOL='export UPF_METRICS_PORT=9099
/usr/local/bin/nf-binary -c /etc/nextgcore/upf.yaml --pfcp-addr "${POD_IP}" --pfcp-port 18805 --gtpu-addr "${POD_IP}" --gtpu-port 12152 \
  --tun-ifname verifytun --tun-ip 10.47.3.1 --tun-prefix 24 >/tmp/own-pool.log 2>&1 &
upf=$!
sleep "$0"
kill "${upf}"; wait "${upf}"
iptables -t nat -S POSTROUTING | sed -n "/ verifytun /{s/^-A //;p;}" | tee /tmp/own-pool.rules
while read -r rule; do iptables -t nat -D ${rule}; done </tmp/own-pool.rules'
case_nat() {
  local pid rules
  "${K[@]}" exec deploy/verify-upf -c upf -- sh -c "${OWN_POOL}" "${VERIFY_NAT_SECS:-40}" >"${S}/nat-rules.txt" 2>"${S}/nat.err" &
  pid=$!
  # It looks up the names of its allowed peers before it takes an association.
  own_pool() { peer address pfcp=18805 gtpu=12152 ue=10.47.3.7 && [[ "$(field ping "${told}")" == yes ]]; }
  wait_for 20 own_pool
  seen="ping=$(field ping "${told}")"
  wait "${pid}"
  rules="$(sort -u "${S}/nat-rules.txt")"
  seen+=" rule: ${rules:-none}"
  [[ "${seen}" == "ping=yes rule: POSTROUTING -s 10.47.3.0/24 ! -o verifytun -j MASQUERADE" ]]
}

case_idle-wake() { as_told idle-wake "ping=yes reports=1 idle=0 woken=yes teid=101 after=yes"; }

case_error-indication() {
  local indications before lines
  peer error-indication
  indications="${told}"
  before="$(upf_log | wc -l)"
  peer flood
  sleep "${POLL}"
  lines=$(($(upf_log | wc -l) - before))
  seen="${indications}, flood: ${told} log-lines=${lines}"
  [[ "${indications}" == "foreign=0 unmatched=1 own=1 session=a" && "${told}" == "sent=1000 dropped=1000" ]] \
    && ((lines >= 0 && lines <= 20))
}

case_end-marker() { as_told end-marker "gnb=GGGE psa=GE unknown=0"; }
case_path-switch() { as_told path-switch "ping=yes old=GGGE new=GGG third=GGG markers=1"; }
case_dscp() { as_told dscp "ping=yes n3=8 updated=10 n6=10 n9=18 teids=101,101"; }
# 73: Rule creation/modification Failure. The Failed Rule IDs are PDR 2 and FAR 2.
case_rule-ies() { as_told rule-ies "create=73 rule=000002 sessions=0 ping=yes update=73 far=0100000002 after=yes"; }
# PFCP answers are TYPE:CAUSE:OFFENDING-IE. 8d0185: the list has the PDU Session Container alone.
case_malformed-messages() {
  as_told malformed-messages "ping=yes version=11:none:none header=51:68:none ie=51:68:7 rule=51:66:2 sessions=0 told=8d0185 unknown=1 malformed=2 passed=0 after=yes"
}
# The added PDRs drop until the last-but-one step, so `no` means that one of them took the packet.
case_pdr-order() { as_told pdr-order "ping=yes behind=yes before=no removed=yes rest=no forwards=yes none=no unknown=1"; }
# TIMQU is the second bit of the second octet.
case_zero-quota() { as_told zero-quota "ping=yes stopped=yes trigger=000200 after=yes"; }
case_n4mb() { as_told n4mb "sent=3 got=3 errors=0"; }

# 20 at once, and 10 a second for the 0.5 s and more that it takes.
case_smf-tunnel() {
  local passed limited
  peer smf-tunnel
  seen="${told}"
  passed="$(field passed "${told}")" limited="$(field limited "${told}")"
  number "${passed}" && number "${limited}" && ((passed >= 20 && passed <= 60 && passed + limited == 100)) \
    && [[ "${told}" == "bare=73:0100000004 interface=73:000006 solicitation=501 foreign=none spoofed=1 answer=101 qfi=9 passed="* ]]
}

# It answers on the UPF's address for the UEs, for a minute.
ECHO='perl -MIO::Socket::INET -e '"'"'alarm 60;
$s = IO::Socket::INET->new(LocalAddr => "10.45.0.1", LocalPort => 5003, Proto => "udp") or die $@;
while (defined($from = recv $s, $p, 1500, 0)) { send $s, "pong-$p", 0, $from }'"'"' >/dev/null 2>&1 &'
case_framed-routes() {
  local left
  upf_sh "${ECHO}"
  peer framed-routes echo=10.45.0.1
  sleep "${POLL}"
  left="$(upf_sh 'ip -4 route show exact 203.0.113.0/24 | wc -l' | xargs)"
  seen="${told} left=${left:-none}"
  # 0099: the Offending IE is the Framed-Route.
  [[ "${left}" == 0 && "${told}" == "behind=yes other=no spoofed=1 second=73:000002:0099 routes=1 missing=0 after=0" ]]
}

# 67: Conditional IE missing, and 197 is the NW-TT Port Number.
case_tsc() { as_told tsc "ping=yes flows=9,5 containers=1 echoed=00ca0003f1f2f300c5000400000007,010a0002e1e2 without_port=67:197 after=9,5"; }

case_report-refused() {
  local first second
  peer report-refused
  seen="${told}"
  first="$(field first "${told}")" second="$(field second "${told}")"
  number "${first}" && number "${second}" && ((first > 0 && second > first)) \
    && [[ "${told}" == *" deleted=65 refused=2 unknown=1" ]]
}

case_dl-buffer() {
  local bytes held
  peer dl-buffer
  seen="${told}"
  bytes="$(field bytes "${told}")" held="$(field held "${told}")"
  number "${bytes}" && number "${held}" && ((bytes > 0 && held >= 5000)) \
    && [[ "${told}" == "ping=yes+yes reports=5,9 idle=0 flushed=5:2,9:2 bytes=${bytes} counted=${bytes} held=${held} later=0 expired=5 late=0" ]]
}

case_ddn-lost() {
  local ignored
  peer ddn-lost
  seen="${told}"
  ignored="$(field ignored "${told}")"
  number "${ignored}" && ((ignored >= 4)) && [[ "${told}" == "ping=yes ignored=${ignored} again=yes got=yes" ]]
}

# The CPU time of the UPF until now, in hundredths of a second.
cpu() { upf_sh 'cat /proc/1/stat' 2>/dev/null | awk '{print $14 + $15}'; }
# Both bounds are wide: the numbers are for a comparison of two images on the same cluster.
case_idle-latency() {
  local before after median
  before="$(cpu)"
  peer idle-latency
  after="$(cpu)"
  median="$(field median "${told}")"
  if ! number "${before}" || ! number "${after}"; then
    seen="${told}, CPU time: ${before:-none} ${after:-none}"
    return 1
  fi
  seen="${told}, CPU time: $((after - before)) centiseconds"
  [[ "${told}" == "ping=yes sent=100 got=100 median="* ]] && ((after - before <= 300)) \
    && awk -v m="${median}" 'BEGIN {exit !(m > 0 && m <= 5)}' \
    && number "$(field upf_gtpu_socket_dropped_packets_total "${told}")" \
    && number "$(field upf_tun_dropped_packets_total "${told}")"
}

# adds_up: what `told` counts. A few packets more may come from the UPF's own kernel.
adds_up() {
  local k offered forwarded arrived
  for k in offered forwarded arrived queue_full kernel dropped; do
    number "$(field "${k}" "${told}")" || return 1
  done
  [[ "${told}" == "ping=yes senders="* ]] || return 1
  offered="$(field offered "${told}")" forwarded="$(field forwarded "${told}")" arrived="$(field arrived "${told}")"
  ((forwarded > 0 && arrived > 0 && arrived <= forwarded + 10)) \
    && ((forwarded + $(field dropped "${told}") + $(field kernel "${told}") <= offered + 10)) \
    && (($(field queue_full "${told}") <= $(field dropped "${told}")))
}
case_throughput() {
  local dir ues all="" good=0
  for dir in ul dl; do
    for ues in 1 64; do
      AS="throughput-${dir}-${ues}" peer throughput "dir=${dir}" "ues=${ues}"
      all+="${all:+; }${dir} ${ues} UE: ${told}"
      if adds_up; then good=$((good + 1)); fi
    done
  done
  seen="${all}"
  ((good == 4))
}

told_up() { grep -q '^up=[0-9a-f]* ping=' "${S}/two-smfs-a.txt"; }
# The associations and sessions that A saw, one after the other.
counts() { sed -nE 's/^associations=(.*) sessions=(.*)$/\1+\2/p' "${S}/two-smfs-a.txt" | xargs; }
b_is_gone() { [[ "$(counts)" =~ 2\+2.*\ 1\+1$ ]]; }
case_two-smfs() {
  local a first second secs
  : >"${S}/two-smfs-a.txt"
  "${K[@]}" exec deploy/upf-peer -c peer -- perl /verify/peer.pl smf-a verify-upf secs=150 \
    >"${S}/two-smfs-a.txt" 2>"${S}/two-smfs-a.err" &
  a=$!
  wait_for 30 told_up
  POD=upf-peer-b AS=two-smfs-b1 peer smf-b "up=$(field up "$(xargs <"${S}/two-smfs-a.txt")")"
  first="${told}"
  secs="$(date +%s)"
  wait_for 80 b_is_gone
  secs=$(($(date +%s) - secs))
  POD=upf-peer-b AS=two-smfs-b2 peer smf-b
  second="${told}"
  wait "${a}"
  told="$(xargs <"${S}/two-smfs-a.txt")"
  seen="B: ${first}, gone after ${secs}s, back: ${second}, A: ping=$(field ping "${told}")"
  seen+=" lost=$(field lost "${told}") of $(field sent "${told}"), associations+sessions: $(counts)"
  # An association and its session need not be counted in the same moment.
  [[ "${first}" == "ping=yes deletion=65 unauthorized=1" && "${second}" == "ping=yes deletion=none unauthorized=0" ]] \
    && [[ "$(field ping "${told}")" == yes && "$(field lost "${told}")" == 0 ]] \
    && [[ "$(counts)" =~ ^1\+1\ (2\+1\ )?2\+2\ (2\+1\ |1\+2\ )?1\+1\ (2\+1\ )?2\+2(\ |$) ]]
}

case_report-burst() {
  as_told report-burst "sessions=200 reported=200 twice=0 without_room_path=0 without_room_error_indication=0"
}

case_path-failure() {
  local echoes
  peer path-failure
  seen="${told}"
  echoes="$(field echoes "${told}")"
  number "${echoes}" && ((echoes >= 4)) && [[ "${told}" == "ping=yes echoes=${echoes} failed=1 recovered=1" ]]
}

told_ready() { grep -q '^ready=yes' "${S}/restart.txt"; }
case_restart() {
  local p silent
  : >"${S}/restart.txt"
  "${K[@]}" exec deploy/upf-peer -c peer -- perl /verify/peer.pl restart verify-upf \
    >"${S}/restart.txt" 2>"${S}/restart.err" &
  p=$!
  if wait_for 60 told_ready; then
    upf_log >"${S}/restart-before.log"
    upf_sh 'kill -TERM 1' >/dev/null 2>&1
    restarted=1
  fi
  wait "${p}"
  told="$(xargs <"${S}/restart.txt")"
  seen="${told}"
  silent="$(field silent "${told}")"
  # The UPF answers PFCP a moment after its start, from which the 60 s count.
  number "${silent}" && ((silent >= 50 && silent <= 75)) \
    && [[ "${told}" == "ready=yes ping=yes silent=${silent} teid=other seid=other after=yes" ]]
}

for d in upf-peer upf-peer-b; do
  "${K[@]}" rollout status "deployment/${d}" --timeout=180s >/dev/null || die "${d} did not become ready"
done
set_upf "${WORKERS}" "${CPU}"
if [[ "${CASE}" == all || "${CASE}" == two-smfs ]]; then
  wait_for 90 answers_b || die "verify-upf gives upf-peer-b no session: ${told}"
fi
must="${WORKERS:-$(own_workers "${CPU}")}"
[[ "${workers}" == "${must}" ]] || die "the UPF has ${workers:-no} worker(s), not ${must}"
: >"${S}/results.txt"
failed="" restarted=0
[[ "${CASE}" == all ]] || CASES="${CASE}"
for c in ${CASES}; do
  seen="" told=""
  if "case_${c}"; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
done
upf_log >"${S}/verify-upf.log"
"${K[@]}" get pods -l 'app.kubernetes.io/name in (verify-upf,upf-peer,upf-peer-b)' \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' >"${S}/restarts.txt"
restarts="$(tr ' ' '\n' <"${S}/restarts.txt" | sort -u | xargs)"
[[ "${restarts}" == "peer=0 upf=${restarted}" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s), ${workers:-?} worker(s), CPU limit ${CPU}"
