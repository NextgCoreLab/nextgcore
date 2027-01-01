#!/usr/bin/env bash
# The run of verify-core, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
#
# The cases are in cases-*.sh, one file for a part of the core, each with a list of its cases
# and what they show. VERIFY_CASE is one of them, or `all`. They use ue-core, IMSI
# 999700000000101, and start it anew with the subscriber and the settings that they need. The
# first UE is off meanwhile, so that ue-core is the only one in the logs.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted, and the NFs get their
# configuration back.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/.
# shellcheck disable=SC2034,SC2154  # shared with cases-*.sh and lib/verify.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES=""
UE=999700000000101 UDM=http://udm:7777 UDR=http://udr:7777/nudr-dr/v2
# shellcheck source=cases-amf.sh
source "${here}/cases-amf.sh"
# shellcheck source=cases-udm.sh
source "${here}/cases-udm.sh"
# shellcheck source=cases-slice.sh
source "${here}/cases-slice.sh"
# shellcheck source=cases-smf.sh
source "${here}/cases-smf.sh"
# shellcheck source=cases-n2.sh
source "${here}/cases-n2.sh"
# shellcheck source=cases-power.sh
source "${here}/cases-power.sh"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"

# --- what the cases share --------------------------------------------------------------------
yes_if() { if "$@"; then printf yes; else printf no; fi; } # CMD...
ue_log() { "${K[@]}" logs deploy/ue-core -c ue 2>/dev/null; }
mark() { # from here on is what since_<name> gives
  AMF_FROM="$(log_of amf | wc -l)" UE_FROM="$(ue_log | wc -l)" GNB_FROM="$(log_of gnb | wc -l)"
  UDM_FROM="$(log_of udm | wc -l)" SMF_FROM="$(log_of smf | wc -l)" PCF_FROM="$(log_of pcf | wc -l)"
  N2_FROM="$(wc -l <"${N2}")"
  return 0 # a log that is not there yet has no lines
}
since_amf() { log_of amf | tail -n "+$((AMF_FROM + 1))"; }
since_ue() { ue_log | tail -n "+$((UE_FROM + 1))"; }
since_gnb() { log_of gnb | tail -n "+$((GNB_FROM + 1))"; }
since_udm() { log_of udm | tail -n "+$((UDM_FROM + 1))"; }
since_smf() { log_of smf | tail -n "+$((SMF_FROM + 1))"; }
since_pcf() { log_of pcf | tail -n "+$((PCF_FROM + 1))"; }
said() { "since_$1" | grep -E -- "$2" >/dev/null; } # amf|ue|gnb|udm|smf|pcf|n2 REGEX; reads all, so no SIGPIPE
times() { "since_$1" | grep -cE -- "$2"; }          # amf|ue|gnb|udm|smf|pcf REGEX
at_least() { (($(times "$2" "$3") >= $1)); }        # N amf|ue|gnb|udm|smf|pcf REGEX

state() { ue_cli "${2:-ue-core}" status | sed -nE "s/^$1: \"?([A-Z-]+)\"?.*/\1/p"; } # rm-state|cm-state [DEPLOYMENT]
registered() { [[ "$(state rm-state)" == RM-REGISTERED ]]; }
not_registered() { [[ "$(state rm-state)" == RM-DEREGISTERED ]]; }
idle() { [[ "$(state cm-state "$@")" == CM-IDLE ]]; } # [DEPLOYMENT]
OFF="" # the NFs that were stopped
stop() { # DEPLOYMENT: until it has no pod
  case "$1" in ue-core | smf-nsi-* | nrf-2) ;; *) OFF="${OFF/ $1/} $1" ;; esac
  no_pod() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name)" ]]; }
  scale "$1" 0 && wait_for 90 no_pod "$1"
}
SLICE_NFS="" # those of slice-nfs.yaml that a case has started
CATEGORY=""  # what the UDR has of ue-core
before_case() { # a case that failed in the middle may have left NFs off or on, or a setting
  local nf
  for nf in ${OFF}; do scale "${nf}" 1 || { seen="${nf}, which a case before has stopped, does not start"; return 1; }; done
  OFF=""
  for nf in ${SLICE_NFS}; do stop "${nf}" || { seen="${nf}, which a case before has started, does not stop"; return 1; }; done
  SLICE_NFS=""
  [[ -z "${CATEGORY}" ]] || category || say "ue-core keeps its category of a case before"
  gnb_is gnb || { seen="the gNB does not get its configuration back"; return 1; }
}
start_ue() { # [JAVASCRIPT]: ue-core anew, its settings from stdin, its record changed by JAVASCRIPT
  ue_file "${UE}" >"${S}/ue-core.yaml" && stop ue-core && subscriber "${UE}" 821000000101 "${1:-}" \
    && patch_file verify-core-ue ue.yaml "${S}/ue-core.yaml" && mark && UE_FROM=0 && scale ue-core 1
}
fresh() { # [JAVASCRIPT]: the same, and it has registered and has its session
  start_ue "$@" || { seen="ue-core did not start"; return 1; }
  wait_for 120 registered && wait_for 60 has_address ue-core || { seen="ue-core has not registered or has no session"; return 1; }
}
leave() { # KIND of `deregister`
  ue_cli ue-core "deregister $1" >"${S}/deregister.txt"
  wait_for 60 not_registered
}
again() { # ue-core leaves, and registers anew without a restart, which would forget its SQN
  enabled() { ue_cli ue-core enable-5gs | grep 'Enabling 5GS' >/dev/null; }
  leave disable-5g && wait_for 60 enabled && wait_for 90 registered
}
release() { # [DEPLOYMENT]: the gNB asks for the end of the connection of each UE that it has
  local id
  for id in $(gnb_ues gnb | awk '{print $1}'); do gnb_cli gnb "ue-release ${id}" >"${S}/ue-release.txt"; done
  wait_for 30 idle "$@"
}
ping_to() { # ADDRESS: a packet from the UPF to it is answered within 20 s
  "${K[@]}" exec deploy/upf -c upf -- ping -c 10 -i 2 -W 2 "$1" 2>&1 | tee "${S}/ping.txt" \
    | grep -E '[1-9][0-9]* (packets )?received' >/dev/null
}
ping_ue() { # [DEPLOYMENT]: the same to the UE's session
  local ip
  ip="$(address "${1:-ue-core}")"
  ping_to "${ip%/*}"
}
mute() { # what ue-core sends does not reach the gNB any more, until it is started anew
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/ue-core -c ue -- sh -c 'ip route add blackhole "$(getent hosts gnb | awk "NR == 1 {print \$1}")"' >"${S}/mute.txt" 2>&1
}
record() { # UPDATE: of ue-core's record, in JavaScript
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval "
    print('changed ' + db.subscribers.updateOne({imsi: '${UE}'}, $1).matchedCount);" >"${S}/record.txt" 2>&1
  grep -qx 'changed 1' "${S}/record.txt"
}
ask() { # NAME URL [CURL ARGS]: from the PCF's pod; the body into $S/NAME.json, the status printed
  local name="$1" url="$2"; shift 2
  "${K[@]}" exec deploy/pcf -c pcf -- curl -s --http2-prior-knowledge --max-time 40 -w '\n%{http_code}' \
    -H 'Content-Type: application/json' "$@" "${url}" </dev/null >"${S}/${name}.txt" 2>/dev/null
  sed '$d' "${S}/${name}.txt" >"${S}/${name}.json"
  tail -1 "${S}/${name}.txt"
}
get() { # NAME EXPR: EXPR of the answer NAME, as Python with the document in `d`
  python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(eval(sys.argv[2]))
except (ValueError, KeyError, IndexError, TypeError):
    print("none")' "${S}/$1.json" "$2"
}
amf_is() { # NAME [THRESHOLD]: the AMF runs with $S/NAME.yaml and this congestion threshold
  [[ "${AMF_NOW}" != "$*" ]] || return 0
  AMF_NOW="not known"
  local threshold=AMF_NAS_CONGESTION_THRESHOLD
  [[ -n "${2:-}" ]] && threshold+="=$2" || threshold+=- # `NAME-` removes it
  patch_file nextgcore-configs amf.yaml "${S}/$1.yaml" \
    && "${K[@]}" set env deployment/amf "${threshold}" >/dev/null && roll amf && AMF_NOW="$*"
}

# --- set-up ----------------------------------------------------------------------------------
AMF_NOW=amf UDM_NOW=udm NSSF_NOW=nssf GNB_NOW=gnb OTHERS_NOW=""
for nf in amf nssf pcf udm; do config nextgcore-configs "${nf}.yaml" >"${S}/${nf}.yaml" || die "no ${nf}.yaml"; done
restore() {
  local rc=0
  end_capture
  before_case || rc=1
  scale udr 1 && scale udm 1 && udm_is udm || rc=1
  restore_slices || rc=1
  amf_is amf || rc=1
  patch_file nextgcore-configs pcf.yaml "${S}/pcf.yaml" && roll pcf || rc=1
  scale ue-core 0 && scale ue 1 || rc=1
  return "${rc}"
}
set_up_amf || die "amf.yaml or pcf.yaml has not the lines to change"
set_up_udm || die "udm.yaml has not the line to change"
set_up_slices || die "amf.yaml, nssf.yaml or gnb.yaml has not the lines to change"
# The gNB has no nr-cli: it gets the one of the first UE, before that is off.
gnb_cli gnb ue-list >"${S}/gnb.txt" || die "the gNB does not get nr-cli"
trap 'restore || say "the NFs have not their configuration back"' EXIT
patch_file nextgcore-configs pcf.yaml "${S}/pcf-core.yaml" && roll pcf || die "the PCF did not start with the categories"
scale ue 0 && amf_is amf-core || die "the AMF did not start"

run_cases
end_capture
unread n2
log_of amf >"${S}/amf.log"
[[ "$(restarts amf ausf gnb nssf pcf smf udm udr | tee "${S}/restarts.txt")" == "amf=0 ausf=0 gnb=0 nssf=0 pcf=0 smf=0 udm=0 udr=0" ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
[[ -z "${failed}" ]] || verdict
trap - EXIT
restore || die "the NFs have not their configuration back"
verdict
