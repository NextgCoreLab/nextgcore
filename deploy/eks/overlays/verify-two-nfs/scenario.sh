#!/usr/bin/env bash
# The run of verify-two-nfs, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is a case of cases.sh, or `all`. The scenario.sh of verify-scp-nfs is this one, with
# cases of its own in CASES_FILE.
#
# Each case starts the core anew with the files that it needs, then further NFs and one or two
# UEs. What an NF was asked is read from its metrics (counts.py), which name no subscriber. The UE
# of the base is off during the run, so that each request belongs to a UE of the case.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen; exit 0
# only if all pass. At the end the NFs have their files and their environment back.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published.
# Captures under $OUT/scenario/.
# shellcheck disable=SC2034,SC2154  # shared with cases.sh and lib/verify.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
before_case() { :; } # a file of cases may have another one, and name FURTHER NFs and pods to LOG
# shellcheck source=cases.sh
source "${CASES_FILE:-${here}/cases.sh}"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"
BASE=(nrf udr udm ausf nssf pcf bsf smf amf)                             # in the order of their start
# shellcheck disable=SC2206  # the words of FURTHER are names
SECOND=(ausf-2 udm-2 udr-2 udr-3 pcf-2 smf-2 easdf easdf-2 easdf-3 nef ${FURTHER:-}) # none runs between two cases
IDS="${here}/../../../../docker/rust/certs/nf-identities.txt"

# --- NFs -------------------------------------------------------------------------------------
id_of() { # NF
  # Each namespace has an SMF with an ID of its own (PROFILE_SMF_INSTANCE_ID).
  if [[ "$1" == smf ]]; then echo "${SMF_ID}"; else awk -v n="$1" '$1 == n {print $3}' "${IDS}"; fi
}
gone() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name 2>/dev/null)" ]]; }
down() { # DEPLOYMENT...: no pod is left
  local d
  for d; do "${K[@]}" scale "deployment/${d}" --replicas=0 >/dev/null || return; done
  for d; do wait_for 90 gone "${d}" || { seen="${d} is still there"; return 1; }; done
}
nf() { # NF LINE...: its file is that of the first NF of its type, with LINEs in its section
  local name="$1" type="${1%-[0-9]}" line; shift
  if [[ -e "${S}/base/${type}.yaml" ]]; then cp "${S}/base/${type}.yaml" "${S}/now/${name}.yaml"
  else printf '%s:\n  sbi:\n    server:\n      - address: 0.0.0.0\n        port: 7777\n    client:\n      nrf:\n        - uri: %s\n' \
    "${type}" "${NRF}" >"${S}/now/${name}.yaml"; fi
  for line; do
    awk -v at="${type}:" -v new="  ${line}" '{print} $0 == at {print new; n++} END {exit n != 1}' \
      "${S}/now/${name}.yaml" >"${S}/new.yaml" && mv "${S}/new.yaml" "${S}/now/${name}.yaml" \
      || die "no section '${type}:' for ${name}"
  done
}
change() { # NF SED-EXPRESSION: of the file that the case has for it; something must change
  sed -E "$2" "${S}/now/$1.yaml" >"${S}/new.yaml"
  ! cmp -s "${S}/new.yaml" "${S}/now/$1.yaml" || die "$1.yaml has not what the case changes: $2"
  mv "${S}/new.yaml" "${S}/now/$1.yaml"
}
with_env() { # NF NAME=VALUE...: for this case
  local d="$1" v; shift
  for v; do env_set+=("${d} ${v%%=*}"); done
  "${K[@]}" set env "deployment/${d}" "$@" >/dev/null
}
env_back() {
  local e
  for e in ${env_set[@]+"${env_set[@]}"}; do
    "${K[@]}" set env "deployment/${e% *}" "${e#* }-" >/dev/null || return
  done
  env_set=()
}
registered() { # NF
  case "$1" in
    dccf | lmf) in_log "$1" ' registered with NRF successfully' ;; # they have no metrics
    *) [[ "$(metric "$1" nextgcore_nrf_registered)" == 1 ]] ;;
  esac
}
start() { # NF...: further ones, with the files that the case has for them
  local d
  for d; do
    [[ -e "${S}/now/${d}.yaml" ]] || nf "${d}"
    patch_file verify-two-nfs "${d}.yaml" "${S}/now/${d}.yaml" && scale "${d}" 1 || { seen="${d} did not start"; return 1; }
  done
  for d; do wait_for 60 registered "${d}" || { seen="${d} is not registered"; return 1; }; done
}
anew() { # DEPLOYMENT: a new pod, also when the last case has taken it down
  "${K[@]}" rollout restart "deployment/$1" >/dev/null && scale "$1" 1
}
core() { # [NF...]: the NFs of the base anew, then these further ones
  local d
  for d in "${BASE[@]}"; do
    [[ -e "${S}/now/${d}.yaml" ]] || cp "${S}/base/${d}.yaml" "${S}/now/${d}.yaml"
    patch_file nextgcore-configs "${d}.yaml" "${S}/now/${d}.yaml" && anew "${d}" || { seen="${d} did not start"; return 1; }
  done
  for d in "${BASE[@]:1}"; do wait_for 90 registered "${d}" || { seen="${d} is not registered"; return 1; }; done
  start "$@" && gnb_ready
}
gnb_ready() { # the gNB has the AMF of now
  roll gnb && wait_for 90 in_log gnb 'Received NG Setup Response' || { seen="the gNB has no AMF"; return 1; }
}
# A further NF ends at once, without a farewell to the NRF, and stays down until `revive`. PID 1
# of its container is the shell, so the pod and its address stay.
is_silent() { ! metrics "$1" >/dev/null; }
kill_nf() { # NF
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec "deploy/$1" -c "$1" -- sh -c ': >/state/off; kill -s KILL "$(cat /state/nf.pid)"' >/dev/null 2>&1 \
    && wait_for 20 is_silent "$1" || { seen="$1 does not end"; return 1; }
}
revive() { # NF
  "${K[@]}" exec "deploy/$1" -c "$1" -- rm /state/off >/dev/null 2>&1 && wait_for 60 registered "$1" \
    || { seen="$1 does not start again"; return 1; }
}
at_nrf() { # NF PATH [CURL ARGS]: a request of this NF to the NRF. It shows its own certificate
  local d="$1" path="$2"; shift 2
  "${K[@]}" exec "deploy/${d}" -c "${d}" -- curl -s --http2 --max-time 10 --cacert /etc/nextgcore/certs/ca.crt \
    --cert "/etc/nextgcore/certs/${d}.crt" --key "/etc/nextgcore/certs/${d}.key" "$@" "https://nrf:7777/${path}" 2>/dev/null
}
priority() { # NF N: in its profile at the NRF
  local id status
  id="$(id_of "$1")"
  [[ -n "${id}" ]] || die "no instance ID of $1 is known"
  status="$(at_nrf "$1" "nnrf-nfm/v1/nf-instances/${id}" -o /dev/null -w '%{http_code}' -X PATCH \
    -H 'Content-Type: application/json-patch+json' -d "[{\"op\":\"add\",\"path\":\"/priority\",\"value\":$2}]")"
  [[ "${status}" == 20[04] ]] || { seen="the NRF answers $1 ${status:-nothing} for its priority"; return 1; }
}

# --- what they were asked --------------------------------------------------------------------
metrics() { "${K[@]}" exec "deploy/$1" -c "$1" -- curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null; } # NF
metric() { metrics "$1" | awk -v m="$2" '$1 == m {print $2}'; } # NF NAME[{LABELS}]
mark() { # NF...: `asked` counts from here on
  local d
  for d; do metrics "${d}" >"${S}/${d}.mark"; done
}
asked() { # NF REGEX: how often, of `<service> <METHOD> <path> <status>`
  metrics "$1" >"${S}/$1.metrics"
  python3 "${here}/counts.py" "${S}/$1.mark" "${S}/$1.metrics" "$2"
}
was_asked() { (($(asked "$1" "$2") >= ${3:-1})); } # NF REGEX [TIMES]
each() { # REGEX NF...: `1/0`, how often each of them
  local rx="$1" d out=""; shift
  for d; do out+="/$(asked "${d}" "${rx}")"; done
  echo "${out#/}"
}
which_of() { # REGEX NF...: the names of those that were asked, or `none`
  local rx="$1" d out=""; shift
  for d; do if was_asked "${d}" "${rx}"; then out+="+${d}"; fi; done
  echo "${out:-+none}" | cut -c2-
}
settled() { sleep "${SETTLE}"; } # for what must not come

# --- subscribers and UEs -------------------------------------------------------------------------------------
mongo() { # JAVASCRIPT
  "${K[@]}" exec "$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')" -- \
    mongosh --quiet nextgcore --eval "$1" 2>&1 | tail -1
}
in_second_db() { # IMSI MSISDN: a copy of the first subscriber, in SECOND_DB only
  local answer
  answer="$(mongo "const s = db.subscribers.findOne({imsi: '${FIRST_UE}'}, {_id: 0}); s.imsi = '$1'; s.msisdn = ['$2'];
    db.subscribers.deleteOne({imsi: s.imsi}); const other = db.getSiblingDB('${SECOND_DB}');
    other.subscribers.replaceOne({imsi: s.imsi}, s, {upsert: true}); print('seeded ' + s.imsi)")"
  [[ "${answer}" == "seeded $1" ]] || { seen="the subscriber $1: ${answer}"; return 1; }
}
ue() { # DEPLOYMENT IMSI [LINE...]: that UE, with these settings
  local d="$1" imsi="$2"; shift 2
  down "${d}" && printf '%s\n' "$@" | ue_file "${imsi}" >"${S}/${d}.yaml" \
    && patch_file verify-two-nfs "${d}.yaml" "${S}/${d}.yaml" && scale "${d}" 1 \
    || { seen="${seen:-${d} did not start}"; return 1; }
}
log_of_ue() { "${K[@]}" logs "deploy/$1" -c ue 2>/dev/null; }
said() { (($(log_of_ue "$1" | grep -cE -- "$2") >= ${3:-1})); } # DEPLOYMENT REGEX [TIMES]
active() { wait_for "${3:-90}" said "$1" 'PDU Session [0-9]+ is now ACTIVE' "${2:-1}"; } # DEPLOYMENT [TIMES SECS]
yes_no() { if "$@"; then echo yes; else echo no; fi; }
leave() { ue_cli "$1" 'deregister normal' >"${S}/$1-leaves.txt"; } # DEPLOYMENT: a deregistration

# --- the run ---------------------------------------------------------------------------------
SETTLE="${VERIFY_SETTLE:-8}"
env_set=()
mkdir -p "${S}/base"
for d in "${BASE[@]}"; do
  config nextgcore-configs "${d}.yaml" >"${S}/base/${d}.yaml" && [[ -s "${S}/base/${d}.yaml" ]] || die "no ${d}.yaml"
done
config nextgsim-configs gnb.yaml >"${S}/base-gnb.yaml" && [[ -s "${S}/base-gnb.yaml" ]] || die "no gnb.yaml"
NRF="$(sed -nE 's/^ *- uri: (https:.*)$/\1/p' "${S}/base/udm.yaml" | head -1)"
[[ "${NRF}" == https://nrf.*:7777 ]] || die "udm.yaml does not name the NRF"
SMF_ID="$("${K[@]}" get deployment smf -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="NEXTGCORE_SMF_INSTANCE_ID")].value}')"
[[ -n "${SMF_ID}" ]] || die "the SMF has no NEXTGCORE_SMF_INSTANCE_ID"
finish() { # the core as it was
  local d rc=0
  down ue-1 ue-2 "${SECOND[@]}" || rc=1
  env_back || rc=1
  patch_file nextgsim-configs gnb.yaml "${S}/base-gnb.yaml" || rc=1
  for d in "${BASE[@]}"; do
    patch_file nextgcore-configs "${d}.yaml" "${S}/base/${d}.yaml" && anew "${d}" || rc=1
  done
  [[ "$(mongo "db.getSiblingDB('${SECOND_DB}').dropDatabase().ok")" == 1 ]] || rc=1
  roll gnb && "${K[@]}" scale deployment/ue --replicas=1 >/dev/null || rc=1
  return "${rc}"
}
clean() { # nothing of the last case is left
  rm -rf "${S:?}/now" "${S:?}"/*.mark
  mkdir -p "${S}/now"
  down ue-1 ue-2 "${SECOND[@]}" && env_back && patch_file nextgsim-configs gnb.yaml "${S}/base-gnb.yaml"
}
down ue || die "the UE of the base does not stop"
trap 'finish || say "the core has not its files back"' EXIT
: >"${S}/results.txt"
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  seen=""
  if clean && before_case && "case_${c//-/_}"; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
  mkdir -p "${S}/${c}"
  for f in "${S}"/now/*.yaml; do
    d="$(basename "${f}" .yaml)"
    log_of "${d}" >"${S}/${c}/${d}.log"
    metrics "${d}" >"${S}/${d}.metrics"
    python3 "${here}/counts.py" "${S}/${d}.mark" "${S}/${d}.metrics" >"${S}/${c}/${d}.asked"
  done
  for d in ue-1 ue-2; do log_of_ue "${d}" >"${S}/${c}/${d}.log"; done
  for d in ${LOG:-}; do log_of "${d}" >"${S}/${c}/${d}.log"; done
done
trap - EXIT
finish || die "the core has not its files back"
verdict
