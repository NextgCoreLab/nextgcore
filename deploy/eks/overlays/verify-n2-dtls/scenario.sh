#!/usr/bin/env bash
# The run of verify-n2-dtls, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
# VERIFY_CASE is one of these cases, or `all`, in this order. #2688, TS 33.501 §9.2:
#
#   required     gnb and n2-gnb (gNB 2) set NG up with their own certificates. The AMF counts both
#                associations as DTLS and none as without, and the node's kernel has both.
#   wrong-ca     n2-gnb has a certificate with the right name from another CA. The AMF refuses the
#                handshake, and gNB 2 does not set NG up.
#   other-gnb    n2-gnb has the certificate of gnb. The handshake is good, but this certificate may
#                not be gNB 2: its NG Setup is refused.
#   plain-gnb    n2-gnb is gNB 3 and has no DTLS. With the mode `required` it is refused. With
#                `allowed` it is served, and the AMF says that its N2 is not protected.
#   amf-restart  The AMF is restarted. Both gNBs come back under DTLS on their own, and the UE,
#                started again, registers through it.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen;
# exit 0 only if all pass. At the end no container may have restarted.
#
# This does not look at the packets: what the kernel and the AMF say is taken for it, and that a
# gNB without DTLS is refused. Everything goes through kubectl inside the namespace. Needs openssl.
# Captures under $OUT/scenario/.
set -uo pipefail
: "${NAMESPACE:?}" "${OUT:?}"
CASE="${VERIFY_CASE:-all}"
CASES="required wrong-ca other-gnb plain-gnb amf-restart"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}"
CERTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../docker/rust/certs" && pwd)"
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
above() { # SERIES VALUE
  local v
  v="$(metric "$1")"
  [[ "${v}" =~ ^[0-9]+$ && "$2" =~ ^[0-9]+$ ]] && ((v > $2))
}
assocs() { printf 'amf_n2_dtls_associations_total{result="%s"}' "$1"; }
REFUSED=amf_n2_identity_refused_total
REGISTERED=fivegs_amffunction_rm_reginitsucc
set_up() { amf_log | grep -c "NG Setup successful for gNB $1 "; }
secret_of() { "${K[@]}" get deployment "$1" -o 'jsonpath={.spec.template.spec.volumes[?(@.name=="n2-tls")].secret.secretName}'; }
roll_amf() {
  "${K[@]}" rollout restart deployment/amf >/dev/null && "${K[@]}" rollout status deployment/amf --timeout=300s >/dev/null
}
start_gnb() { # CONFIG SECRET
  "${K[@]}" patch deployment n2-gnb --type strategic -p '{"spec": {"replicas": 1, "template": {"spec": {"volumes": [
    {"name": "config", "configMap": {"items": [{"key": "'"$1"'", "path": "gnb.yaml"}]}},
    {"name": "n2-tls", "secret": {"secretName": "'"$2"'"}}]}}}}' >/dev/null \
    && "${K[@]}" rollout status deployment/n2-gnb --timeout=180s >/dev/null
}
# stop_gnb NAME: keeps its log, and ends it.
stop_gnb() {
  "${K[@]}" logs deploy/n2-gnb -c gnb >"${S}/$1.gnb" 2>/dev/null
  "${K[@]}" scale deployment/n2-gnb --replicas=0 >/dev/null && wait_for 120 is amf_gnb_count 1
}

# Each case_* sets `seen`, and returns 0 if that is what must be seen.
case_required() {
  local ok=0
  start_gnb dtls-gnb.yaml "${OWN}" && wait_for 90 is amf_gnb_count 2 || ok=1
  "${K[@]}" exec deploy/amf -c amf -- cat /proc/net/sctp/assocs >"${S}/required.assocs" 2>&1
  seen="gnbs=$(metric amf_gnb_count) gNB-2=$(set_up 2) without=$(metric "$(assocs without_dtls)")"
  seen+=" kernel=$(grep -cw 38412 "${S}/required.assocs") dtls=$(metric "$(assocs dtls)")"
  [[ "${seen}" == "gnbs=2 gNB-2=1 without=0 kernel=2 dtls="* ]] && above "$(assocs dtls)" 1 || ok=1
  stop_gnb required || { seen+=", n2-gnb did not end"; ok=1; }
  return "${ok}"
}

# refused NAME SERIES CONFIG SECRET ID N: SERIES rises, and gNB ID, which has set NG up N times,
# does not do it again.
refused() {
  local before after ok=0
  before="$(metric "$2")"
  start_gnb "$3" "$4" && wait_for 90 above "$2" "${before}" || ok=1
  after="$(metric "$2")"
  seen="refused=${before}->${after} gnbs=$(metric amf_gnb_count) set-up=$(set_up "$5")"
  [[ "${seen}" == *" gnbs=1 set-up=${6}" ]] || ok=1
  stop_gnb "$1" || { seen+=", n2-gnb did not end"; ok=1; }
  return "${ok}"
}
case_wrong-ca() {
  local ok=0 set_up_before d="${S}/other-ca"
  set_up_before="$(set_up 2)"
  # The CA that n2-gnb trusts is the right one, so that the AMF is the one that refuses.
  rm -rf "${d:?}" && "${CERTS}/generate-n2-certs.sh" --out "${d}" n2-gnb \
    && "${K[@]}" get secret "${OWN}" -o 'jsonpath={.data.ca\.crt}' | openssl base64 -d -A >"${d}/right-ca.crt" \
    && [[ -s "${d}/right-ca.crt" ]] \
    && "${K[@]}" create secret generic n2-gnb-other-ca --from-file="ca.crt=${d}/right-ca.crt" \
      --from-file="tls.crt=${d}/n2-gnb.crt" --from-file="tls.key=${d}/n2-gnb.key" >/dev/null \
    && "${K[@]}" label secret n2-gnb-other-ca nextg.io/scenario=verify-n2-dtls >/dev/null \
    || { seen="no certificate of another CA"; ok=1; }
  rm -rf "${d:?}"
  ((ok)) || refused wrong-ca "$(assocs failed)" dtls-gnb.yaml n2-gnb-other-ca 2 "${set_up_before}" || ok=1
  "${K[@]}" delete secret n2-gnb-other-ca --ignore-not-found >/dev/null
  return "${ok}"
}
case_other-gnb() {
  local of_gnb
  of_gnb="$(secret_of gnb)"
  [[ -n "${of_gnb}" ]] || { seen="gnb has no certificate"; return 1; }
  refused other-gnb "${REFUSED}" dtls-gnb.yaml "${of_gnb}" 2 "$(set_up 2)"
}

CONFIG="${S}/amf.yaml"
patch_config() { # FILE
  "${K[@]}" patch configmap nextgcore-configs --type merge \
    -p "$(python3 -c 'import json, sys; print(json.dumps({"data": {"amf.yaml": open(sys.argv[1]).read()}}))' "$1")" >/dev/null
}
case_plain-gnb() {
  local ok=0 required
  "${K[@]}" get configmap nextgcore-configs -o jsonpath='{.data.amf\.yaml}' >"${CONFIG}" \
    && [[ "$(grep -c '"mode": "required"' "${CONFIG}")" == 1 ]] || { seen="amf.yaml has not the one mode required"; return 1; }
  refused plain-gnb "$(assocs failed)" plain-gnb.yaml "${OWN}" 3 "$(set_up 3)" || ok=1
  required="${seen}"
  sed 's/"mode": "required"/"mode": "allowed"/' "${CONFIG}" >"${S}/amf-allowed.yaml"
  if patch_config "${S}/amf-allowed.yaml" && roll_amf && start_gnb plain-gnb.yaml "${OWN}"; then
    wait_for 120 is amf_gnb_count 2 || ok=1
    seen="gnbs=$(metric amf_gnb_count) without=$(metric "$(assocs without_dtls)")"
    seen+=" warned=$(amf_log | grep -c 'gNB 3 on association [0-9]* does not use DTLS')"
    [[ "${seen}" == "gnbs=2 without=1 warned=1" ]] || ok=1
    seen="required: ${required}; allowed: ${seen}"
    stop_gnb plain-gnb-allowed || { seen+=", n2-gnb did not end"; ok=1; }
  else
    seen="required: ${required}; allowed: the AMF or n2-gnb did not start" ok=1
  fi
  # Whatever was seen, the AMF gets its configuration back.
  patch_config "${CONFIG}" && roll_amf && wait_for 120 is amf_gnb_count 1 || { seen+=", required again: no"; ok=1; }
  return "${ok}"
}

case_amf-restart() {
  local ok=0
  start_gnb dtls-gnb.yaml "${OWN}" && wait_for 90 is amf_gnb_count 2 || { seen="gNB 2 has not set NG up"; ok=1; }
  if ((ok == 0)); then
    roll_amf && wait_for 180 is amf_gnb_count 2 || ok=1
    "${K[@]}" rollout restart deployment/ue >/dev/null && "${K[@]}" rollout status deployment/ue --timeout=300s >/dev/null || ok=1
    wait_for 180 above "${REGISTERED}" 0 || ok=1
    seen="gnbs=$(metric amf_gnb_count) without=$(metric "$(assocs without_dtls)") registered=$(metric "${REGISTERED}")"
    [[ "${seen}" == "gnbs=2 without=0 registered="* ]] && above "$(assocs dtls)" 1 || ok=1
  fi
  stop_gnb amf-restart || { seen+=", n2-gnb did not end"; ok=1; }
  return "${ok}"
}

wait_for 90 is amf_gnb_count 1 || die "the gNB has not set NG up before the first case"
OWN="$(secret_of n2-gnb)"
[[ -n "${OWN}" ]] || die "n2-gnb has no certificate: was this deployed with N2_DTLS=true?"
: >"${S}/results.txt"
failed=""
for c in ${CASES}; do
  [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
  seen=""
  if "case_${c}"; then v=PASS; else v=FAIL failed+=" ${c}"; fi
  printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
done
amf_log >"${S}/amf.log"
"${K[@]}" get pods -l 'app.kubernetes.io/name in (amf,gnb)' \
  -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' >"${S}/restarts.txt"
# A pod that is still ending is listed too: each container once, unless their counts differ.
restarts="$(tr ' ' '\n' <"${S}/restarts.txt" | sort -u | xargs)"
[[ "${restarts}" == "amf=0 gnb=0" ]] || die "containers restarted, or are not there: ${restarts}"
[[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
say "PASS: $(grep -c . "${S}/results.txt") case(s)"
