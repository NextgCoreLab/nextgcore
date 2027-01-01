#!/usr/bin/env bash
# The run of verify-exposure, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
#
# The cases are in cases-*.sh, each file with a list of its cases and what they show. VERIFY_CASE
# is one of them, or `all`. They use ue-exposure, IMSI 999700000000111, and start it anew with
# the subscriber that they need. The first UE of the base stays on and is not changed, but for
# address-again, the last case, which needs a new session for it.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted and the NEF and the SMF may
# have ended only when a case stopped them, and the NFs get their configuration back.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/. No access token is among them.
# shellcheck disable=SC2034,SC2154  # shared with cases-*.sh and lib/verify.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES=""
# shellcheck source=cases-nef.sh
source "${here}/cases-nef.sh"
# shellcheck source=cases-ees.sh
source "${here}/cases-ees.sh"
# shellcheck source=cases-udm-restart.sh
source "${here}/cases-udm-restart.sh"
# shellcheck source=cases-udm-lost.sh
source "${here}/cases-udm-lost.sh"
# shellcheck source=cases-address-again.sh
source "${here}/cases-address-again.sh"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"
UE=999700000000111 MSISDN=821000000111
AF=6b1d7e3c-0000-4000-8000-0000000480af # of probe-af.crt

# --- what the cases share --------------------------------------------------------------------
yes_if() { if "$@"; then printf yes; else printf no; fi; } # CMD...
mark() { # from here on is what `since` gives, of the NFs that the cases read
  local nf
  for nf in af amf nef udm; do log_of "${nf}" | wc -l | tr -d ' ' >"${S}/${nf}.from"; done
}
since() { # NF: the lines of its log since the mark, or all of them if it runs in a new pod
  local from
  from="$(cat "${S}/$1.from")"
  log_of "$1" >"${S}/$1.log"
  (($(wc -l <"${S}/$1.log") >= from)) || from=0
  tail -n "+$((from + 1))" "${S}/$1.log"
}
times() { since "$1" | grep -cE -- "$2"; }          # NF REGEX
said() { (($(times "$1" "$2") > 0)); }              # NF REGEX
at_least() { (($(times "$2" "$3") >= $1)); }        # N NF REGEX
evaluate() { # EXPR: of the JSON document on stdin, `d`, in Python
  python3 -c '
import json, re, sys
try:
    d = json.load(sys.stdin)
    print(eval(sys.argv[1]))
except (ValueError, KeyError, IndexError, TypeError, AttributeError):
    print("none")' "$1"
}
get() { evaluate "$2" <"${S}/$1.json"; } # NAME EXPR: of the answer NAME
got() { # EXPR: of the notifications that the AF has got since the mark, the list `d`
  since af | sed -n 's/^got //p' | python3 -c '
import json, sys
print(json.dumps([json.loads(line) for line in sys.stdin]))' | evaluate "$1"
}
# The reports of T8, and the ends of a consent, among those.
REPORTS='[r for n in d for r in n.get("monitoringEventReports", [])]'
REVOKED='[r for n in d for r in n.get("consentsRevoked", [])]'
some_got() { [[ "$(got "len($1)")" =~ ^[1-9] ]]; } # EXPR

answer() { # NAME POD SCRIPT...: a request that SCRIPT sends in the pod; the body into $S/NAME.json, the status printed
  local name="$1" pod="$2"; shift 2
  "${K[@]}" exec "deploy/${pod}" -c "${pod}" -- sh "$@" </dev/null >"${S}/${name}.txt" 2>/dev/null
  tail -2 "${S}/${name}.txt" | head -1 | tr -d '\r' >"${S}/${name}.location"
  sed '$d' "${S}/${name}.txt" | sed '$d' >"${S}/${name}.json"
  tail -1 "${S}/${name}.txt"
}
ask() { # NAME AF METHOD PATH [BODY]: an AF asks the NEF
  local name="$1"; shift
  answer "${name}" af /af/af.sh ask "$@"
}
id_of() { sed 's|.*/||' "${S}/$1.location"; } # NAME: the last part of its Location
t8() { # MONITORING_TYPE [MEMBERS]: a T8 subscription of the AF for ue-exposure
  printf '{"msisdn":"%s","monitoringType":"%s","notificationDestination":"http://af:7780/","monitorExpireTime":"2099-01-01T00:00:00Z"%s}' \
    "${MSISDN}" "$1" "${2:-}"
}
T8="/3gpp-monitoring-event/v1/${AF}/subscriptions"
token() { # [ROW]: the access token of an AF, probe-af without an argument
  [[ "$("${K[@]}" exec deploy/af -c af -- sh /af/af.sh token "${1:-probe-af}" </dev/null 2>/dev/null)" == token ]]
}

nef_ends() { log_of nef | grep -c '^the NEF has ended$'; }
nef_off() {
  local before
  before="$(nef_ends)"
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/nef -c nef -- sh -c 'touch /tmp/off; kill "$(cat /tmp/nf.pid)"' || return 1
  NEF_STOPS=$((NEF_STOPS + 1)) NEF_OFF=yes
  nef_ended() { (($(nef_ends) > before)); }
  wait_for 30 nef_ended
}
nef_on() { # [CONFIGURATION]: a file of verify-exposure-nef, or as it was
  local before
  before="$(log_of nef | grep -c 'NextGCore NEF ready')"
  "${K[@]}" exec deploy/nef -c nef -- sh -c "${1:+echo $1 >/tmp/config; }rm -f /tmp/off" || return 1
  nef_ready() { (($(log_of nef | grep -c 'NextGCore NEF ready') > before)); }
  wait_for 60 nef_ready && NEF_OFF=no
}
nef_is() { # CONFIGURATION: the NEF runs with it, and the AF has a token
  if [[ "${NEF_NOW}" != "$1" ]]; then
    NEF_NOW="not known"
    { nef_off && nef_on "$1"; } || { seen="the NEF did not start with $1.yaml"; return 1; }
    NEF_NOW="$1"
  fi
  token || { seen="the AF has no token"; return 1; }
}

gone() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name)" ]]; } # APP
off() { scale "$1" 0 && wait_for 90 gone "$1"; }                                     # DEPLOYMENT
state() { ue_cli ue-exposure status | sed -nE "s/^$1: \"?([A-Z-]+)\"?.*/\1/p"; }     # rm-state|cm-state
registered() { [[ "$(state rm-state)" == RM-REGISTERED ]]; }
not_registered() { [[ "$(state rm-state)" == RM-DEREGISTERED ]]; }
idle() { [[ "$(state cm-state)" == CM-IDLE ]]; }
fresh() { # [JAVASCRIPT]: ue-exposure anew, registered, its record changed by JAVASCRIPT
  # shellcheck disable=SC2015  # any step that fails
  off ue-exposure && ue_file "${UE}" >"${S}/ue-exposure.yaml" <<<'gnb_search_list: ["gnb", "gnb-2"]' \
    && subscriber "${UE}" "${MSISDN}" "${1:-}" \
    && patch_file verify-exposure-ue ue.yaml "${S}/ue-exposure.yaml" && scale ue-exposure 1 \
    && wait_for 120 registered || { seen="ue-exposure has not registered"; return 1; }
}
leave() { # ue-exposure deregisters
  ue_cli ue-exposure "deregister disable-5g" >"${S}/deregister.txt"
  wait_for 60 not_registered
}
release() { # the gNB asks for the end of the connection of each UE that it has
  local id
  for id in $(gnb_ues gnb | awk '{print $1}'); do gnb_cli gnb "ue-release ${id}" >"${S}/ue-release.txt"; done
  wait_for 30 idle
}
record() { # UPDATE: of ue-exposure's record, in JavaScript
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval "
    print('changed ' + db.subscribers.updateOne({imsi: '${UE}'}, $1).matchedCount);" >"${S}/record.txt" 2>&1
  grep -qx 'changed 1' "${S}/record.txt" || { seen+="the record is not changed"; return 1; }
}
udr_is() { # NAME: the UDR runs with $S/NAME.yaml
  [[ "${UDR_NOW}" != "$1" ]] || return 0
  UDR_NOW="not known"
  patch_file nextgcore-configs udr.yaml "${S}/$1.yaml" && roll udr && UDR_NOW="$1"
}
before_case() { # a case that failed in the middle may have left NFs off, or the further ones on
  seen="what a case before has changed is not back"
  scale gnb-2 0 && scale udr-2 0 && scale udm 1 && scale udr 1 && udr_is udr || return 1
  [[ "${NEF_OFF}" == no ]] || nef_on || return 1
  seen=""
}

# --- set-up ----------------------------------------------------------------------------------
NEF_NOW=nef NEF_OFF=no NEF_STOPS=0 UDR_NOW=udr
{ config nextgcore-configs amf.yaml >"${S}/amf.yaml" && config nextgcore-configs udr.yaml >"${S}/udr.yaml"; } \
  || die "no amf.yaml or udr.yaml"
[[ "$(grep -c '^      tac: 1$' "${S}/amf.yaml") $(grep -c '^udr:$' "${S}/udr.yaml")" == "1 1" ]] \
  || die "amf.yaml or udr.yaml has not the lines to change"
awk '{print} /^      tac: 1$/ {print "    - {plmn_id: {mcc: \"999\", mnc: \"70\"}, tac: 2}"}' "${S}/amf.yaml" >"${S}/amf-two-areas.yaml"
awk '{print} /^udr:$/ {
  print "  served_subscribers:"
  print "    group_id: verify-1"
  print "    supi_ranges: [{pattern: \"^imsi-99970[0-9]+$\"}]"
  print "    gpsi_ranges: [{pattern: \"^msisdn-[2-9][0-9]+$\"}]"}' "${S}/udr.yaml" >"${S}/udr-1.yaml"
restore() {
  local rc=0
  patch_file nextgcore-configs amf.yaml "${S}/amf.yaml" && roll amf || rc=1
  scale udm 1 && scale udr 1 && udr_is udr || rc=1
  scale ue-exposure 0 && scale gnb-2 0 && scale udr-2 0 || rc=1
  base_ue || rc=1
  return "${rc}"
}
# The gNB has no nr-cli: it gets the one of the first UE.
gnb_cli gnb ue-list >"${S}/gnb.txt" || die "the gNB does not get nr-cli"
trap 'restore || say "the NFs have not their configuration back"' EXIT
patch_file nextgcore-configs amf.yaml "${S}/amf-two-areas.yaml" && roll amf || die "the AMF did not start with two tracking areas"
rolled af && rolled ees && rolled nef && wait_for 60 in_log nef 'NextGCore NEF ready' || die "the AF, the EES or the NEF did not start"

run_cases
for nf in amf nef udm; do log_of "${nf}" >"${S}/${nf}.log"; done
[[ "$(restarts af amf bsf ees gnb nef pcf smf udm udr upf | tee "${S}/restarts.txt")" == "af=0 amf=0 bsf=0 ees=0 gnb=0 nef=0 pcf=0 smf=0 udm=0 udr=0 upf=0" ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
[[ "$(nef_ends)" == "${NEF_STOPS}" ]] || die "the NEF has ended $(nef_ends) times, and was stopped ${NEF_STOPS} times"
[[ "$(smf_ends)" == "${SMF_STOPS}" ]] || die "the SMF has ended $(smf_ends) times, and was stopped ${SMF_STOPS} times"
[[ -z "${failed}" ]] || verdict
trap - EXIT
restore || die "the NFs have not their configuration back"
verdict
