#!/usr/bin/env bash
# The run of verify-pdu-types, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
#
# cases.txt lists the cases and what must be seen in each. VERIFY_CASE is one of them, or `all`.
# They use ue-1 and ue-2, IMSI 999700000000201 and 999700000000202, and start them anew with the
# sessions that they need. The first UE is off meanwhile. The SMF gets the session types that it
# may give: IPv4, IPv6 and IPv4v6 for the DNN `internet`, Ethernet for the DNN `factory`. Only in
# the case `subscription` it reads the subscription too. The case `ims` has its own sessions, and
# settings of the AMF.
# The steps of a case put what they see into `seen`, which cases.txt has an expression for.
#
# The hosts in the data networks are addresses of the UPF's pod (start.sh). An idle UE is asked for
# with one ARP request or Neighbour Solicitation alone, for a ping would wake it too.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted, and the SMF and the AMF get
# their configuration back.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES="$(awk '!/^#/ && NF {print $1}' "${here}/cases.txt" | xargs)"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"

HOST=192.0.2.1 HOST_LINK=fe80::1 # in the Ethernet network
HOST4=10.45.0.1 HOST6=2001:db8:46::1 UES6=2001:db8:cafe:   # for the sessions of the DNN `internet`
IFACE=uesimtun0

# --- inside the pods -------------------------------------------------------------------------
container() { case "$1" in ue-*) echo ue ;; *) echo "$1" ;; esac; }                        # DEPLOYMENT
in_pod() { local d="$1"; shift; "${K[@]}" exec "deploy/${d}" -c "$(container "${d}")" -- "$@"; }
wire() { # DEPLOYMENT MODE ...: frames.pl there
  local d="$1"; shift
  "${K[@]}" exec -i "deploy/${d}" -c "$(container "${d}")" -- perl - "$@" <"${here}/frames.pl" 2>&1
}
watch() { # FILE DEPLOYMENT MODE ...: the same in the background, once it is ready; `wait "${watched}"`
  local f="${S}/$1" _; shift
  : >"${f}"
  wire "$@" >"${f}" &
  watched=$!
  for _ in {1..100}; do
    grep -qx ready "${f}" && return
    sleep 0.2
  done
  seen+="no capture: $(tail -1 "${f}")"
  return 1
}
pings() { # DEPLOYMENT PING ARGS: how many of 3 were answered
  local d="$1"; shift
  in_pod "${d}" ping -c 3 -W 2 "$@" 2>&1 | tee -a "${S}/pings.txt" | sed -nE 's/.*, ([0-9]+) (packets )?received.*/\1/p' | tail -1
}
mac() { in_pod "$1" cat "/sys/class/net/$2/address" | tr -d '\r'; } # DEPLOYMENT INTERFACE
has_iface() { in_pod "$1" ip link show "${IFACE}" >/dev/null 2>&1; }
no_iface() { in_pod "$1" true && ! has_iface "$1"; }
metric() { # NF NAME: its value, 0 without it
  in_pod "$1" curl -s --max-time 10 http://127.0.0.1:9090/metrics | awk -v m="$2" '$1 ~ "^" m "([{]|$)" {n += $NF} END {print n + 0}'
}

# --- the SMF and the UEs ---------------------------------------------------------------------
stop() { # DEPLOYMENT...: until they have no pod
  local d
  no_pod() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name)" ]]; }
  for d in "$@"; do scale "${d}" 0 || return 1; done
  for d in "$@"; do wait_for 90 no_pod "${d}" || return 1; done
}
reads_subscription() { # yes|no: whether the SMF does
  [[ "${SMF_READS}" != "$1" ]] || return 0
  local setting=SMF_UDM-
  [[ "$1" == no ]] || setting="SMF_UDM=1"
  SMF_READS="not known"
  "${K[@]}" set env deployment/smf "${setting}" >/dev/null && rolled smf || return 1
  SMF_READS="$1"
}
smf_is() { # NAME: the SMF runs with $S/NAME.yaml, and has its UPF for IPv6
  [[ "${SMF_NOW}" != "$1" ]] || return 0
  SMF_NOW="not known"
  ipv6_works() { [[ "$(metric smf smf_upf_cp_tunnel_works)" == 1 ]]; }
  stop ue-1 ue-2 && patch_file nextgcore-configs smf.yaml "${S}/$1.yaml" \
    && reads_subscription "$([[ "$1" == smf-udm ]] && echo yes || echo no)" && roll smf || return 1
  [[ "$1" == smf ]] || wait_for 120 ipv6_works || return 1
  SMF_NOW="$1"
}
record() { # N [MEMBERS]: the subscriber of ue-N; MEMBERS are those of its DNN `factory`
  subscriber "99970000000020$1" "82100000020$1" "
    const one = s.slice[0].session[0];
    s.slice[0].session = [{...one, name: 'internet', default_dnn_indicator: true},
                          {...one, name: 'factory', default_dnn_indicator: false${2:+, $2}}];"
}
start_ue() { # N TYPE DNN: ue-N asks for this session
  ue_file "99970000000020$1" >"${S}/ue-$1.yaml" <<<"sessions: [{type: $2, s_nssai: {sst: 1}, apn: $3, is_emergency: false}]" \
    && patch_file verify-pdu-types-ues "ue-$1.yaml" "${S}/ue-$1.yaml" && scale "ue-$1" 1 || { seen+="ue-$1 did not start"; return 1; }
}
ues() { # SMF TYPE [TYPE]: ue-1 and ue-2 anew with a session of this type, until they have it
  local n=0 type d
  smf_is "$1" || { seen+="the SMF is not ready"; return 1; }
  stop ue-1 ue-2 || { seen+="the UEs do not stop"; return 1; }
  shift
  for type in "$@"; do
    n=$((n + 1))
    record "${n}" && start_ue "${n}" "${type}" "$([[ "${type}" == Ethernet ]] && echo factory || echo internet)" || return 1
  done
  for ((d = 1; d <= n; d++)); do wait_for 120 has_iface "ue-${d}" || { seen+="ue-${d} has no session"; return 1; }; done
}
with_address() { # DEPLOYMENT ADDRESS...: on the interface of its Ethernet session; it sends nothing by itself
  local d="$1"; shift
  # shellcheck disable=SC2016  # expanded in the pod
  in_pod "${d}" sh -c 'i="$1" six=/proc/sys/net/ipv6/conf/$1; shift
    [ ! -d "$six" ] || { echo 1 >"$six/disable_ipv6"; echo 0 >"$six/accept_ra"; echo 10 >"$six/dad_transmits"; }
    for a; do case "$a" in *:*) echo 0 >"$six/disable_ipv6"; ip address add "$a" dev "$i" nodad ;; *) ip address add "$a" dev "$i" ;; esac || exit 1; done' \
    sh "${IFACE}" "$@" >>"${S}/addresses.txt" 2>&1 || { seen+="${d} does not take the address"; return 1; }
}
state() { ue_cli "$1" status | sed -nE 's/^cm-state: "?([A-Z-]+)"?.*/\1/p'; } # DEPLOYMENT
idle() { [[ "$(state ue-1)" == CM-IDLE ]]; }
to_idle() { # the gNB asks for the end of each connection; then ue-1 stays idle for 5 s
  local id
  # An entry that was used is checked some seconds later, which would wake the UE.
  in_pod upf ip neigh flush dev tap0 >>"${S}/addresses.txt" 2>&1
  in_pod ue-1 ip neigh flush dev "${IFACE}" >>"${S}/addresses.txt" 2>&1
  for _ in 1 2 3; do
    for id in $(gnb_ues gnb | awk '{print $1}'); do gnb_cli gnb "ue-release ${id}" >>"${S}/ue-release.txt"; done
    wait_for 30 idle && sleep 5 && idle && return
  done
  seen+="ue-1 does not stay idle"
  return 1
}

# --- the AF ----------------------------------------------------------------------------------
af() { # NAME METHOD URI BODY: prints the status; the answer with its headers into $S/NAME.txt
  "${K[@]}" exec -i deploy/pcf -c pcf -- curl -s -i --http2-prior-knowledge --max-time 20 -X "$2" \
    -H "Content-Type: application/$([[ "$2" == PATCH ]] && echo merge-patch+json || echo json)" \
    --data-binary @- "http://pcf:7777/npcf-policyauthorization/v1/$3" <<<"$4" 2>/dev/null | tr -d '\r' >"${S}/$1.txt"
  sed -nE '1s/^HTTP[^ ]* ([0-9]+).*/\1/p' "${S}/$1.txt"
}
session_of() { sed -nE 's/^location: .*\/(app-sessions\/[^/ ]+)$/\1/Ip' "${S}/$1.txt"; } # NAME
cause_of() { sed -nE 's/.*"cause": *"([A-Z_]+)".*/\1/p' "${S}/$1.txt"; }                   # NAME
flow() { # NAME ADDRESS-MEMBER ADDRESS DESCRIPTIONS: asks for a flow of 1 Mbit/s for them
  af "$1" POST app-sessions "{\"ascReqData\": {\"notifUri\": \"http://127.0.0.1:1/af\", \"suppFeat\": \"0\", \"$2\": \"$3\",
    \"medComponents\": {\"1\": {\"medCompN\": 1, \"medType\": \"AUDIO\", \"fStatus\": \"ENABLED\", \"marBwUl\": \"1 Mbps\", \"marBwDl\": \"1 Mbps\",
      \"medSubComps\": {\"1\": {\"fNum\": 1, $4}}}}}}"
}
flows() { ue_cli "$1" status | tee "${S}/status-$1.txt" | grep -cE '^ *(- )?qfi:'; }       # DEPLOYMENT
two_flows() { [[ "$(flows "$1")" == 2 ]]; }
default_of() { # DEPLOYMENT: the QFI with the 5QI 9
  awk '{sub(/^ *(- )?/, "")} $1 == "qfi:" {q = $2} $0 == "five-qi: 9" {print q; exit}' "${S}/status-$1.txt"
}
qfi() { # DEPLOYMENT WAY WHAT: `new`, `default`, or the QFIs that WHAT has in the capture of N3
  local got
  got="$(sed -nE "s/^$2 qfi=([0-9a-z]+) $3\$/\1/p" "${S}/n3.txt" | sort -u | xargs)"
  if [[ -n "${got}" && "${got}" == "$(default_of "$1")" ]]; then echo default
  elif [[ "${got}" =~ ^[0-9]+$ ]]; then echo new
  else echo "${got:-none}"; fi
}

rule() { # DEPLOYMENT FLOW: `yes` when the UE has confirmed a QoS rule of its new flow with an uplink filter for FLOW
  # The SMF's file has a line for each write: a checksum, and the records that changed.
  in_pod smf cat /state/smf.state | python3 -c 'import json, sys
ue, flow, default, out = sys.argv[1:]
held = {}
for line in sys.stdin:
    for op in json.loads(line.split(" ", 1)[1]):
        if op["t"] == "policyBinding":
            held[op["k"]] = op.get("v")
if not held:
    sys.exit("no session is written down")
own = [b for b in held.values() if b and b["supi"] == "imsi-99970000000020" + ue[-1]]
rules = [(r, b) for b in own for r in b["pcc_sdf"] if r["flow"] and str(r["flow"]["qfi"]) != default]
json.dump([{"rule": r, "unconfirmed": b["qos_unsynced"]} for r, b in rules], open(out, "w"), indent=1)
fits = [(r, b) for r, b in rules if r["ue"] and any(f["uplink"] and flow in f["flow"] for f in r["ue"]["filters"])]
print("none" if not fits else "unconfirmed" if all(r["ue"]["qri"] in b["qos_unsynced"]["ueRules"] for r, b in fits) else "yes")
' "$1" "$2" "$(default_of "$1")" "${S}/rule-$1.json" 2>"${S}/rule-error.txt" || echo unreadable
}

# --- the cases -------------------------------------------------------------------------------
steps_ethernet() {
  local one mtu bad n3 up
  : >"${S}/pings.txt"
  ues smf-types Ethernet Ethernet && with_address ue-1 192.0.2.11/24 && with_address ue-2 192.0.2.12/24 || return
  mtu="$(in_pod ue-1 cat "/sys/class/net/${IFACE}/mtu" | tr -d '\r')"
  seen="mtu=${mtu} host=$(pings ue-1 "${HOST}") ue-2=$(pings ue-1 192.0.2.12)"
  one="$(mac ue-1 "${IFACE}")"
  # Frames of VLAN 7: the tag is there on N3, and they arrive.
  watch n3.txt upf n3 12 || return
  n3="${watched}"
  watch up.txt upf frames tap0 10 || return
  up="${watched}"
  watch down.txt ue-1 frames "${IFACE}" 8 || return
  wire ue-1 send "${IFACE}" "$(mac upf tap0)" 88b7 3 7 >"${S}/sent.txt"
  wire upf send tap0 "${one}" 88b8 3 7 >>"${S}/sent.txt"
  wait "${n3}" "${up}" "${watched}"
  seen+=" vlan-up=$(sort -u "${S}/n3.txt" | grep -c '^in .* vlan 7 88b7$')/$(grep -c ' 88b7$' "${S}/up.txt")"
  seen+=" vlan-down=$(sort -u "${S}/n3.txt" | grep -c '^out .* vlan 7 88b8$')/$(grep -c ' 88b8$' "${S}/down.txt")"
  watch frames.txt ue-2 frames "${IFACE}" 10 || return
  pings ue-1 "${HOST}" >/dev/null
  wait "${watched}"
  # Without the address of UE 1 nothing was looked for.
  [[ "${one}" == *:*:*:*:*:* ]] && bad="$(awk -v to="${one}" '$2 == to' "${S}/frames.txt" | grep -c .)"
  # The interface of the host lets 1400 octets through, that of the UE those of its MTU.
  seen+=" others=${bad:-unknown} longest=$(pings upf -M 'do' -s $((mtu - 28)) 192.0.2.11) longer=$(pings upf -M 'do' -s $((mtu - 27)) 192.0.2.11)"
  ue_cli ue-1 ps-release-all >"${S}/ps-release.txt"
  seen+=" released=$(wait_for 60 no_iface ue-1 && echo yes || echo no)"
}
steps_ethernet-flow() {
  local ue host udp='permit out 17 from' in='permit in 17 from'
  ues smf-types Ethernet Ipv4 && with_address ue-1 192.0.2.11/24 || return
  # The PCF knows the session by the MAC address, once the UE has used it.
  pings ue-1 "${HOST}" >/dev/null
  ue="$(mac ue-1 "${IFACE}")" host="$(mac upf tap0)"
  local own="${ue//:/-}" far="${host//:/-}"
  asked() { status="$(flow eth-flow ueMac "${own}" "\"ethfDescs\": [
    {\"ethType\": \"88B5\", \"fDir\": \"DOWNLINK\", \"sourceMacAddr\": \"${far}\", \"destMacAddr\": \"${own}\"},
    {\"ethType\": \"88B5\", \"fDir\": \"UPLINK\", \"sourceMacAddr\": \"${own}\", \"destMacAddr\": \"${far}\"}]")"; [[ "${status}" == 201 ]]; }
  local status=none
  wait_for 30 asked
  wait_for 30 two_flows ue-1
  seen="ethernet: created=${status}"
  watch n3.txt upf n3 15 || return
  wire upf send tap0 "${ue}" 88b5 3 >"${S}/sent.txt"
  wire upf send tap0 "${ue}" 88b6 3 >>"${S}/sent.txt"
  wire ue-1 send "${IFACE}" "${host}" 88b5 3 >>"${S}/sent.txt"
  wire ue-1 send "${IFACE}" "${host}" 88b6 3 >>"${S}/sent.txt"
  wait "${watched}"
  seen+=" up=$(qfi ue-1 in 'eth 88b5') down=$(qfi ue-1 out 'eth 88b5') other=$(qfi ue-1 in 'eth 88b6')/$(qfi ue-1 out 'eth 88b6') rule=$(rule ue-1 "\"ethertype\":$((16#88B5))")"
  status="$(flow eth-mixed ueMac "${own}" '"ethfDescs": [{"ethType": "88B7"}], "fDescs": ["permit out 17 from 192.0.2.1 5006 to any"]')"
  sleep 5
  seen+=" mixed=${status:-none}/$(cause_of eth-mixed) flows=$(flows ue-1)"

  ue="$(address ue-2)" ue="${ue%/*}"
  status="$(flow ip-flow ueIpv4 "${ue}" "\"fDescs\": [\"${udp} ${HOST4} 5004 to ${ue}\", \"${in} ${ue} to ${HOST4} 5004\"]")"
  wait_for 30 two_flows ue-2
  seen+="; ip: created=${status:-none}"
  udp_both_ways ue-2 "${HOST4}" "${ue}" || return
  seen+=" up=$(qfi ue-2 in 'udp 6000 5004') down=$(qfi ue-2 out 'udp 5004 6000') other=$(qfi ue-2 in 'udp 6000 5005')/$(qfi ue-2 out 'udp 5005 6000') rule=$(rule ue-2 "${HOST4} 5004")"
  status="$(flow ip-mixed ueIpv4 "${ue}" "\"ethfDescs\": [{\"ethType\": \"88B7\"}], \"fDescs\": [\"${udp} ${HOST4} 5006 to ${ue}\"]")"
  sleep 5
  seen+=" mixed=${status:-none}/$(cause_of ip-mixed) flows=$(flows ue-2)"
}
udp_both_ways() { # DEPLOYMENT HOST UE: the ports 5004 and 5005 of the host with 6000 of the UE, seen on N3
  local port
  watch n3.txt upf n3 15 || return
  : >"${S}/sent.txt"
  for port in 5004 5005; do
    wire upf udp "$2" "${port}" "$3" 6000 3 >>"${S}/sent.txt"
    wire "$1" udp "$3" 6000 "$2" "${port}" 3 >>"${S}/sent.txt"
  done
  wait "${watched}"
}
addresses() { in_pod "$1" ip -o address show dev "${IFACE}" 2>/dev/null | tr -d '\r'; }                      # DEPLOYMENT
address6() { addresses "$1" | sed -nE "s|.* inet6 (${UES6}[0-9a-f:]+)/.*|\1|p" | head -1; } # DEPLOYMENT
has_address6() { [[ -n "$(address6 "$1")" ]]; }
own_addresses() { # DEPLOYMENT
  local all
  wait_for 60 has_address6 "$1"
  all="$(addresses "$1")"
  printf 'link-local=%s global=%s ipv4=%s' "$(grep -c ' inet6 fe80:' <<<"${all}")" "$(grep -c " inet6 ${UES6}" <<<"${all}")" "$(grep -c ' inet ' <<<"${all}")"
}
steps_ipv6-session() {
  local d rules=()
  : >"${S}/pings.txt"
  ues smf-types Ipv6 Ipv4v6 || return
  seen="route=$(in_pod upf ip -6 route show 2001:db8:cafe::/48 | sed -nE 's/.* dev ([^ ]+) .*/\1/p')"
  seen+="; ipv6: $(own_addresses ue-1) host=$(pings ue-1 -6 -I "${IFACE}" "${HOST6}")"
  seen+="; ipv4v6: $(own_addresses ue-2) host=$(pings ue-2 -6 -I "${IFACE}" "${HOST6}") host-ipv4=$(pings ue-2 -4 -I "${IFACE}" "${HOST4}")"
  for d in ue-1 ue-2; do
    ue_cli "${d}" ps-release-all >"${S}/ps-release.txt"
    wait_for 60 no_iface "${d}" || { seen+="; ${d} keeps its interface"; return 1; }
    # The rules of a system without sessions look into these three tables.
    in_pod "${d}" sh -c 'ip rule && ip -6 rule' >"${S}/rules-${d}.txt" || { seen+="; no rules read"; return 1; }
    rules+=("$(grep -vcE 'lookup (local|main|default)' "${S}/rules-${d}.txt")")
  done
  seen+="; rules=${rules[0]}/${rules[1]}"
}
who() { case "$1" in "$2") echo ue-1 ;; *) echo "${1:-nothing}" ;; esac; } # ANSWER MAC-OF-UE-1
by_upf() { echo $(($(metric upf "$1") - $2)); }                             # METRIC BEFORE
asks() { # QUESTION FROM TO METRIC: the host asks for the address of the idle ue-1
  local before one answer
  before="$(metric upf "$4")" one="$(mac ue-1 "${IFACE}")"
  to_idle || return
  answer="$(wire upf "$1" tap0 "$2" "$3" 15 | tail -1)"
  sleep 3
  seen+="answer=$(who "${answer}" "${one:-none}") state=$(state ue-1) by-upf=$(by_upf "$4" "${before}")"
}
steps_arp-proxy() {
  local smf
  for smf in smf-proxies smf-types; do
    seen+="$([[ "${smf}" == smf-proxies ]] && echo 'on: ' || echo '; off: ')"
    ues "${smf}" Ethernet Ethernet && with_address ue-1 192.0.2.11/24 && with_address ue-2 192.0.2.12/24 || return
    # The UPF learns the address from an answer of the UE to a request of the host, which every UE
    # has got. A host that has an entry for the UE from an earlier case would not ask.
    in_pod upf ip neigh flush dev tap0 >>"${S}/addresses.txt" 2>&1
    pings upf 192.0.2.11 >/dev/null
    in_pod upf ip neigh show dev tap0 >"${S}/neighbours-${smf}.txt" 2>&1
    asks arp "${HOST}" 192.0.2.11 upf_ethernet_arp_answers_total || return
  done
}
steps_nd-proxy() {
  local before
  ues smf-proxies Ethernet Ethernet && with_address ue-1 fe80::11/64 && with_address ue-2 fe80::12/64 || return
  # The UPF learns the address from an answer of the UE to the host.
  in_pod upf ip neigh flush dev tap0 >>"${S}/addresses.txt" 2>&1
  seen="host=$(pings upf "fe80::11%tap0") ue=$(pings ue-1 "${HOST_LINK}%${IFACE}") "
  asks ns "${HOST_LINK}" fe80::11 upf_ethernet_nd_answers_total || return
  before="$(metric upf upf_ethernet_nd_answers_total)"
  in_pod ue-2 ip address add fe80::11/64 dev "${IFACE}" >>"${S}/addresses.txt" 2>&1
  refused() { addresses ue-2 | grep ' fe80::11/' | grep -q dadfailed; }
  seen+="; same address: refused=$(wait_for 20 refused && echo yes || echo no) state=$(state ue-1)"
  seen+=" by-upf=$(by_upf upf_ethernet_nd_answers_total "${before}")"
}
steps_ipv6-flow() {
  local d ue uri status=none
  ues smf-types Ipv4v6 Ipv6 || return
  changes() { status="$(af "$1" PATCH "${uri:-none}" "{\"ascReqData\": {\"medComponents\": {\"1\": {\"medCompN\": 1, \"fStatus\": \"$2\"}}}}")"; }
  for d in ue-1 ue-2; do
    wait_for 60 has_address6 "${d}"
    ue="$(address6 "${d}")"
    status="$(flow "flow-${d}" ueIpv6 "${ue}" "\"fDescs\": [\"permit out 17 from ${HOST6} 5004 to ${ue}\", \"permit in 17 from ${ue} to ${HOST6} 5004\"]")"
    wait_for 30 two_flows "${d}"
    seen+="$([[ "${d}" == ue-1 ]] && echo 'ipv4v6:' || echo '; ipv6:') created=${status:-none}"
    udp_both_ways "${d}" "${HOST6}" "${ue}" || return
    seen+=" up=$(qfi "${d}" in 'udp 6000 5004') down=$(qfi "${d}" out 'udp 5004 6000') other=$(qfi "${d}" in 'udp 6000 5005')/$(qfi "${d}" out 'udp 5005 6000') rule=$(rule "${d}" "${HOST6} 5004")"
    [[ "${d}" == ue-1 ]] || continue
    uri="$(session_of flow-ue-1)"
    changes disable DISABLED
    sleep 5
    udp_both_ways "${d}" "${HOST6}" "${ue}" || return
    seen+=" disabled=${status:-none} down=$(qfi "${d}" out 'udp 5004 6000') other=$(qfi "${d}" out 'udp 5005 6000')"
    changes enable ENABLED
    sleep 5
    udp_both_ways "${d}" "${HOST6}" "${ue}" || return
    seen+=" enabled=${status:-none} down=$(qfi "${d}" out 'udp 5004 6000')"
  done
}
limits() { # ADDRESS: the members of an Ethernet session with it and the VLAN tag 7
  printf "type: 5, allowed_mac_addresses: ['%s'], allowed_vlan_tags: [{vlanTagValue: '0007', vid: '007'}]" "$1"
}
sm_data() { sbi 20 udm "nudm-sdm/v2/imsi-99970000000020$1/sm-data"; } # N
has_limits() { # ADDRESS: what the UDM has for ue-1
  sm_data 1 | python3 -c 'import json, sys
c = json.load(sys.stdin)[0]["dnnConfigurations"]["factory"]
print(",".join(c["pduSessionTypes"]["allowedSessionTypes"]),
      "address=" + ("yes" if c.get("allowedMacAddresses") == [sys.argv[1].replace(":", "-")] else "no"),
      "tag=" + ",".join(t["vlanTagValue"] for t in c.get("vlanTagAllowed", [])))' "$1" 2>/dev/null || echo unreadable
}
now_allowed() { [[ "$(has_limits "$1")" == *" address=yes "* ]]; } # ADDRESS
told() { in_pod smf true && (($(log_of smf | grep -c 'Nudm_SDM_Notification for ref=') > $1)); } # N
through() { # [NAME SOURCE VLAN]...: three frames of each kind from ue-1, whether they are on N3 / at the host
  local n3 up type i=0 host all=("$@")
  host="$(mac upf tap0)"
  watch n3.txt upf n3 25 || return
  n3="${watched}"
  watch up.txt upf frames tap0 22 || return
  up="${watched}"
  : >"${S}/sent.txt"
  while (($#)); do
    wire ue-1 send "${IFACE}" "${host}" "88d$((i++))" 3 "$3" "$2" >>"${S}/sent.txt"
    shift 3
  done
  wait "${n3}" "${up}"
  for ((i = 0; i < ${#all[@]} / 3; i++)); do
    type="88d${i}"
    [[ "${all[3 * i + 2]}" == none ]] && host="eth ${type}" || host="vlan ${all[3 * i + 2]} ${type}"
    seen+=" ${all[3 * i]}=$(sort -u "${S}/n3.txt" | grep -c "^in .* ${host}\$")/$(grep -c " ${type}\$" "${S}/up.txt")"
  done
  return 0 # a count of 0 is no failure
}
gsm_cause() { "${K[@]}" logs "deploy/$1" -c ue 2>/dev/null | sed -nE 's/.*PDU Session Establishment Reject: cause .*\(#([0-9]+)\).*/\1/p' | sort -u | xargs; } # DEPLOYMENT
is_refused() { [[ -n "$(gsm_cause "$1")" ]] && no_iface "$1"; }
warnings() { log_of udr | grep 'DNN "factory" of a subscriber record is not served'; }
steps_subscription() {
  local old=02:00:5e:00:03:01 new=02:00:5e:00:03:02 n n3
  smf_is smf-udm && stop ue-1 ue-2 || { seen="the SMF is not ready"; return 1; }
  record 1 "$(limits "${old}")" && start_ue 1 Ethernet factory || return
  wait_for 120 has_iface ue-1 || { seen="ue-1 has no session"; return 1; }
  seen="sm-data: $(has_limits "${old}"); first:"
  through right "${old}" 7 other-tag "${old}" 8 no-tag "${old}" none other-address "$(mac ue-1 "${IFACE}")" 7 || return
  # The UPF has seen the allowed address, and sends frames for it to the UE.
  watch n3.txt upf n3 12 || return
  n3="${watched}"
  watch down.txt ue-1 frames "${IFACE}" 10 || return
  wire upf send tap0 "${old}" 88d8 3 7 >"${S}/sent.txt"
  wire upf send tap0 "${old}" 88d9 3 8 >>"${S}/sent.txt"
  wait "${n3}" "${watched}"
  seen+=" down=$(sort -u "${S}/n3.txt" | grep -c '^out .* vlan 7 88d8$')/$(grep -c ' 88d8$' "${S}/down.txt")"
  seen+=" down-other-tag=$(sort -u "${S}/n3.txt" | grep -c '^out .* 88d9$')/$(grep -c ' 88d9$' "${S}/down.txt")"

  n="$(log_of smf | grep -c 'Nudm_SDM_Notification for ref=')"
  record 1 "$(limits "${new}")" || return
  seen+="; changed: sm-data=$(wait_for 20 now_allowed "${new}" && echo yes || echo no) told=$(wait_for 60 told "${n}" && echo yes || echo no)"
  sleep 5
  through old "${old}" 7 new "${new}" 7 || return
  ue_cli ue-1 ps-release-all >"${S}/ps-release.txt"
  wait_for 60 no_iface ue-1 || { seen+="; ue-1 keeps its interface"; return 1; }
  ue_cli ue-1 'ps-establish --type Ethernet --apn factory --sst 1' >"${S}/ps-establish.txt"
  wait_for 60 has_iface ue-1 || { seen+="; ue-1 has no new session"; return 1; }
  seen+="; again:"
  through old "${old}" 7 new "${new}" 7 || return

  stop ue-1 && start_ue 1 Ipv4 factory && record 2 'type: 3' && start_ue 2 Ethernet factory || return
  wait_for 90 is_refused ue-1
  wait_for 90 is_refused ue-2
  seen+="; ipv4=$(gsm_cause ue-1) ethernet=$(gsm_cause ue-2)"

  stop ue-1 ue-2 && record 1 'type: 9' && start_ue 1 Ethernet factory || return
  wait_for 90 is_refused ue-1
  seen+="; type 9: refused=$(gsm_cause ue-1)"
  # Nobody else reads while the UE is off.
  stop ue-1 || return
  sleep 15
  n="$(warnings | grep -c .)"
  sm_data 1 >"${S}/sm-data.json"
  sleep 2
  seen+=" warnings=$(($(warnings | grep -c .) - n)) named=$(warnings | grep -cE '9997000000002|8210000002')"
}
amf_is() { # NAME: the AMF runs with $S/NAME.yaml
  [[ "${AMF_NOW}" != "$1" ]] || return 0
  AMF_NOW="not known"
  stop ue-1 ue-2 && patch_file nextgcore-configs amf.yaml "${S}/$1.yaml" && roll amf && AMF_NOW="$1"
}
ims_ue() { # N IMSI TYPES [SETTINGS]: ue-N with sessions of these types to `ims`, and one to `internet` after three
  local type list="" n=0 file="${S}/ue-$1.yaml"
  session_to() { printf '  - {type: %s, s_nssai: {sst: 1}, apn: %s, is_emergency: false}\n' "$1" "$2"; }
  for type in $3; do list+="$(session_to "${type}" ims)"$'\n'; n=$((n + 1)); done
  ((n < 3)) || list+="$(session_to Ipv4 internet)"$'\n' n=4
  subscriber "$2" "82100000020$1" "
    const one = s.slice[0].session[0];
    s.slice[0].session = [{...one, name: 'internet', default_dnn_indicator: true},
                          {...one, name: 'ims', default_dnn_indicator: false}];" \
    && ue_file "$2" >"${file}" <<<"sessions:"$'\n'"${list}${4:-}" \
    && patch_file verify-pdu-types-ues "ue-$1.yaml" "${file}" && scale "ue-$1" 1 \
    && wait_for 180 has_sessions "ue-$1" "${n}" || { seen+="ue-$1 has not its ${n} sessions"; return 1; }
}
has_sessions() { # DEPLOYMENT N; the status goes into $S/status-DEPLOYMENT.txt
  [[ "$(ue_cli "$1" status | tee "${S}/status-$1.txt" \
    | awk '/^[^-]/ {on = $1 == "pdu-sessions:"} on && /^- / {n++} END {print n + 0}')" == "$2" ]]
}
told_to_ue() { # DEPLOYMENT: the voice indicator and, for each session, the P-CSCF, from its last status
  python3 - "${S}/status-$1.txt" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
voice = re.search(r'^ims-voice: (.+)$', text, re.M)
block = re.search(r'^p-cscf:\n((?:[- ].*\n?)+)', text, re.M)
sessions = re.split(r'^- ', block[1], flags=re.M)[1:] if block else []
lists = [','.join(a.strip('"\'') for a in re.findall(r'^ +- (\S+)$', s, re.M)) or 'none' for s in sessions]
print('voice=' + (voice[1].strip() if voice else 'absent'), 'p-cscf=' + ('/'.join(lists) or 'absent'))
PY
}
told_to_core() { # IMSI: what the UDM and who asks for the domain of a call get
  member() { python3 -c 'import json, sys
v = json.load(sys.stdin)
print(json.dumps(v.get(sys.argv[2], "absent")).strip("\"") if sys.argv[1] in v else "unreadable")' "$@" 2>/dev/null || echo unreadable; }
  printf 'udm=%s tads=%s' "$(sbi 20 udm "nudm-uecm/v1/imsi-$1/registrations/amf-3gpp-access" | member amfInstanceId imsVoPs)" \
    "$(sbi 20 amf "namf-mt/v1/ue-contexts/imsi-$1?info-class=TADS" | member accessType supportVoPS)"
}
working() { # DEPLOYMENT: how many of its four sessions carry a ping
  local n=0 IFACE way
  prefixes() { [[ "$(in_pod "$1" ip -o address show 2>/dev/null | grep -c " inet6 ${UES6}")" == 2 ]]; }
  wait_for 60 prefixes "$1"
  for IFACE in uesimtun{0..3}; do
    if has_address6 "$1"; then way=(-6 -I "${IFACE}" "${HOST6}"); else way=(-4 -I "${IFACE}" "${HOST4}"); fi
    [[ "$(pings "$1" "${way[@]}")" == 3 ]] && n=$((n + 1))
  done
  echo "${n}"
}
steps_ims() {
  local one=999700000000201 two=999700000000202 other=001010000000202 on='ims: {enabled: true}' told
  local kinds='Ipv4 Ipv6 Ipv4v6'
  : >"${S}/pings.txt"
  amf_is amf-voice && smf_is smf-ims || { seen="the AMF or the SMF is not ready"; return 1; }
  ims_ue 1 "${one}" "${kinds}" "${on}" && ims_ue 2 "${two}" "${kinds}" || return
  told="$(told_to_ue ue-1)"
  seen="on: ${told% p-cscf=*} $(told_to_core "${one}") p-cscf=${told##* p-cscf=} working=$(working ue-1)"
  seen+="; without ims: $(told_to_ue ue-2) working=$(working ue-2); "
  stop ue-2 && ims_ue 2 "${other}" Ipv4 "hplmn: {mcc: 1, mnc: 1, long_mnc: false}"$'\n'"${on}" || return
  told="$(told_to_ue ue-2)"
  seen+="other PLMN: ${told% p-cscf=*} $(told_to_core "${other}") p-cscf=${told##* p-cscf=}; "
  amf_is amf && smf_is smf-no-ims || { seen+="the AMF or the SMF is not ready"; return 1; }
  ims_ue 1 "${one}" "${kinds}" "${on}" || return
  told="$(told_to_ue ue-1)"
  seen+="off: ${told% p-cscf=*} $(told_to_core "${one}") p-cscf=${told##* p-cscf=} working=$(working ue-1)"
}
# --- the run ---------------------------------------------------------------------------------
wanted() { awk -v c="$1" '$1 == c {sub(/^[^ ]+ [^ ]+ /, ""); print; exit}' "${here}/cases.txt"; } # CASE
for c in ${CASES}; do
  eval "case_${c}() { steps_${c}; [[ \"\${seen}\" =~ \$(wanted ${c}) ]]; }"
done
SMF_NOW=smf SMF_READS=no AMF_NOW=amf
config nextgcore-configs smf.yaml >"${S}/smf.yaml" || die "no smf.yaml"
[[ "$(grep -c '^smf:$' "${S}/smf.yaml")" == 1 ]] && grep -q "subnet: ${UES6}:/48" "${S}/smf.yaml" \
  || die "smf.yaml has not the lines that are needed"
types() { # [SETTING...]: smf.yaml with the session types, and settings for Ethernet
  local extra="" x
  for x in "$@"; do extra+=", ${x}"; done
  awk -v extra="${extra}" '{print} /^smf:$/ {
    print "  pdu_session_types:"
    print "    - {dnn: internet, allowed: [IPV4V6]}"
    print "    - {dnn: factory, allowed: [ETHERNET]}"
    if (extra != "") print "  ethernet: [{dnn: factory" extra "}]"}' "${S}/smf.yaml"
}
types >"${S}/smf-types.yaml"
types 'arp_proxy: true' 'nd_proxy: true' >"${S}/smf-proxies.yaml"
sed 's/^    - {dnn: factory, .*/&\n    - {dnn: ims, allowed: [IPV4V6]}/' "${S}/smf-types.yaml" >"${S}/smf-no-ims.yaml"
sed 's/^smf:$/&\n  ims: [{dnn: ims, p_cscf: [192.0.2.20, "2001:db8:20::20", 192.0.2.21]}]/' "${S}/smf-no-ims.yaml" >"${S}/smf-ims.yaml"
config nextgcore-configs amf.yaml >"${S}/amf.yaml" && [[ "$(grep -c '^amf:$' "${S}/amf.yaml")" == 1 ]] \
  || die "amf.yaml has not the line that is needed"
sed 's/^amf:$/&\n  ims_voice_over_ps: true/' "${S}/amf.yaml" >"${S}/amf-voice.yaml"
# The subscription alone says what `factory` has.
sed 's/allowed: \[ETHERNET\]/allowed: [IPV4V6, ETHERNET]/' "${S}/smf-types.yaml" >"${S}/smf-udm.yaml"
restore() { amf_is amf && smf_is smf && stop ue-1 ue-2 && scale ue 1; }
# The gNB has no nr-cli: it gets the one of the first UE, before that is off.
gnb_cli gnb ue-list >"${S}/gnb.txt" || die "the gNB does not get nr-cli"
in_pod upf ip link show tap0 >"${S}/tap0.txt" 2>&1 || die "the UPF has no TAP device: $(tail -1 "${S}/tap0.txt")"
trap 'restore || say "the SMF or the AMF has not its configuration back"' EXIT
scale ue 0 || die "the first UE does not stop"

run_cases
for nf in amf pcf smf upf; do log_of "${nf}" >"${S}/${nf}.log"; done
# The case `subscription` leaves no UE behind.
restarts amf gnb pcf smf ue-1 ue-2 upf >"${S}/restarts.txt"
grep -qxE 'amf=0 gnb=0 pcf=0 smf=0 (ue=0 )?upf=0' "${S}/restarts.txt" \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
[[ -z "${failed}" ]] || verdict
trap - EXIT
restore || die "the SMF or the AMF has not its configuration back"
verdict
