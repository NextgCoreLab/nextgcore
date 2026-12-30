#!/usr/bin/env bash
# The run of verify-helm, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
#
# It stops the NFs of the base, starts mongodb-auth, a MongoDB with access control, and installs the
# Helm chart as the release `chart` in the same namespace, with mongodb.enabled=false, the URI in the
# Secret that mongodb.uriSecret names, and the UE context store of the AMF. The gNB of the base gets
# the AMF of the release. VERIFY_CASE is one of these cases, or `all`, in this order:
#
#   seed     #3159  The seed Job has completed: the subscriber of the values is in the database, which
#                   answers nobody without the password.
#   ready    #3159  The UDR, the PCF and the AMF are ready, and each has opened the database.
#   session  #3159  The UE of the base registers and has a PDU session, with the Session-AMBR that its
#                   record in this database has, and the UPF reaches it.
#   store    #3159  The AMF has stored the context of the UE in the database.
#   secret   #3159  The password is in no ConfigMap, no pod or workload, no event, no log of a
#                   container of the release, and not in what helm keeps of the release. The same
#                   search finds it in the Secret.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen; exit 0
# only if all pass and no container of the release has restarted. At the end the release, its
# Secrets and the database are gone, and the NFs of the base run again.
#
# The password is random for each run. It goes through files that only the user can read, outside
# $OUT, never through an argument. Everything goes through kubectl and helm inside the namespace: no
# port-forward, nothing published. Captures under $OUT/scenario/.
# shellcheck disable=SC2034,SC2154  # shared with lib/verify.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES="seed ready session store secret"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"
HELM="${here}/../../../helm" RELEASE=chart SECRET=verify-helm-db JOB=chart-mongodb-init
NFS="nrf amf smf upf ausf udm udr pcf nssf bsf"

chart_log() { "${K[@]}" logs "deploy/${RELEASE}-$1" -c "$1" 2>/dev/null; } # NF
db() { # JAVASCRIPT: as the NFs, with the URI of the Secret
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec deploy/mongodb-auth -- sh -c 'exec mongosh --quiet "$DB_URI" --eval "$1"' db "$1" 2>&1
}
save() { # NAME: stdin into $S/NAME, unless it holds the password
  cat >"${P}/$1"
  [[ "$(python3 "${here}/leaks.py" "${P}/secret" "${P}/$1")" == *=0 ]] || echo "not kept: the password is in it" >"${P}/$1"
  mv "${P}/$1" "${S}/$1"
}
stop() { # DEPLOYMENT...: until they have no pod
  local name
  no_pod() { [[ -z "$("${K[@]}" get pods -l "app.kubernetes.io/name=$1" -o name)" ]]; }
  for name in "$@"; do scale "${name}" 0 || return 1; done
  for name in "$@"; do wait_for 120 no_pod "${name}" || return 1; done
}

# --- the cases -------------------------------------------------------------------------------
ATTACHED=""
attach() { # the UE of the base on this core, once; its record has a Session-AMBR of its own
  [[ "${ATTACHED}" != yes ]] || return 0
  [[ -z "${ATTACHED}" ]] || { seen="the UE is not on this core"; return 1; }
  ATTACHED=no
  db "print('changed ' + db.subscribers.updateOne({imsi: '${FIRST_UE}'}, {\$set: {'slice.0.session.0.ambr':
    {uplink: {value: 37, unit: 2}, downlink: {value: 73, unit: 2}}}}).matchedCount)" >"${S}/ambr.txt"
  grep -qx 'changed 1' "${S}/ambr.txt" || { seen="the record of the UE is not changed: $(tail -1 "${S}/ambr.txt")"; return 1; }
  scale ue 1 && wait_for 180 has_address ue || { seen="the UE has no session"; return 1; }
  ATTACHED=yes
}
case_seed() {
  local done_
  done_="$(python3 -c '
import json, sys
print(json.load(open(sys.argv[1])).get("status", {}).get("succeeded", 0))' "${S}/job.json" 2>/dev/null)"
  "${K[@]}" exec deploy/mongodb-auth -- mongosh --quiet mongodb://127.0.0.1:27017/nextgcore \
    --eval 'db.subscribers.countDocuments({})' >"${S}/no-password.txt" 2>&1
  seen="job=${done_:-none} subscribers=$(db "db.subscribers.countDocuments({imsi: '${FIRST_UE}'})" | tail -1)"
  seen+=" without-password=$(grep -q 'requires authentication' "${S}/no-password.txt" && echo refused || echo answered)"
  [[ "${seen}" == "job=1 subscribers=1 without-password=refused" ]]
}
case_ready() {
  local nf line opened=""
  seen=""
  for nf in udr pcf amf; do
    seen+="${nf}=$("${K[@]}" get deployment "${RELEASE}-${nf}" -o jsonpath='{.status.availableReplicas}') "
    line="MongoDB URI: 'mongodb://\\*\\*\\*@mongodb-auth\\."
    [[ "${nf}" != amf ]] || line='UE context storage armed'
    chart_log "${nf}" | grep -E -- "${line}" >/dev/null && opened+=",${nf}"
  done
  seen+="opened=${opened#,}"
  [[ "${seen}" == "udr=1 pcf=1 amf=1 opened=udr,pcf,amf" ]]
}
case_session() {
  local ip
  attach || return
  ip="$(address ue)" ip="${ip%/*}"
  "${K[@]}" logs deploy/ue -c ue >"${S}/ue.log" 2>/dev/null
  # TS 24.501 §9.11.4.14: unit 1 is 1 kbps, each next one 4 times the one before; 6 is 1 Mbps.
  seen="address=${ip:+yes} down=$(sed -nE 's/.*Establishment Accept: .* AMBR DL unit ([0-9]+) value ([0-9]+).*/\1 \2/p' "${S}/ue.log" | tail -1 \
    | awk '{k = $1 < 6 ? 4 ^ ($1 - 1) : 1000 * 4 ^ ($1 - 6); printf "%d", $2 * k}')kbps"
  "${K[@]}" exec "deploy/${RELEASE}-upf" -c upf -- ping -c 10 -i 1 -W 2 "${ip:-none}" >"${S}/ping.txt" 2>&1
  seen+=" ping=$(grep -qE '[1-9][0-9]* (packets )?received' "${S}/ping.txt" && echo yes || echo no)"
  [[ "${seen}" == "address=yes down=73000kbps ping=yes" ]]
}
case_store() {
  attach || return
  # shellcheck disable=SC2329  # called through wait_for
  stored() { [[ "$(db "db.amf_ue_contexts.countDocuments({_id: /${FIRST_UE}\$/, record: {\$ne: null}})" | tail -1)" == 1 ]]; }
  seen="contexts=$(wait_for 60 stored && echo 1 || echo none)"
  [[ "${seen}" == "contexts=1" ]]
}
case_secret() {
  local pod c n=0 found
  attach || return
  rm -f "${P}"/seen/*
  "${K[@]}" get configmaps -o json >"${P}/seen/configmaps.json" \
    && "${K[@]}" get pods,deployments,replicasets,statefulsets,jobs -o json >"${P}/seen/workloads.json" \
    && cat "${S}/job.json" >>"${P}/seen/workloads.json" \
    && "${K[@]}" get events -o json >"${P}/seen/events.json" \
    && helm get all "${RELEASE}" -n "${NAMESPACE}" >"${P}/seen/release.txt" \
    && "${K[@]}" get secret "${SECRET}" -o json >"${P}/seen/secret.json" || { seen="the cluster was not read"; return 1; }
  cp "${P}/seed" "${P}/seen/logs.txt"
  while read -r pod c; do
    "${K[@]}" logs "${pod}" -c "${c}" >>"${P}/seen/logs.txt" 2>/dev/null && n=$((n + 1))
  done < <("${K[@]}" get pods -l "app.kubernetes.io/name in (mongodb-auth,${NFS// /,})" \
    -o jsonpath='{range .items[*]}{.metadata.name}{" "}{range .spec.initContainers[*]}{.name}{" "}{end}{range .spec.containers[*]}{.name}{" "}{end}{"\n"}{end}' \
    | awk '{for (i = 2; i <= NF; i++) print $1, $i}')
  found="$(python3 "${here}/leaks.py" "${P}/secret" "${P}"/seen/*)" || { seen="${found:-the search failed}"; return 1; }
  # Eleven pods with a container each, and what runs before eight or more of the NFs.
  seen="logs-of=$( ((n >= 19)) && echo all || echo "${n}") $(sed -E 's/secret=[1-9][0-9]*/secret=found/' <<<"${found}")"
  [[ "${seen}" == "logs-of=all configmaps=0 events=0 logs=0 release=0 secret=found workloads=0" ]]
}

# --- set-up ----------------------------------------------------------------------------------
command -v helm >/dev/null || die "helm is needed"
"${K[@]}" get deployments -o json >"${S}/base.json" || die "the Deployments are not read"
umask 077
P="$(mktemp -d)" || die "no directory for the password"
mkdir "${P}/secret" "${P}/seen"
RUNNING=() VERSION=""
restore() {
  local rc=0 name
  helm status "${RELEASE}" -n "${NAMESPACE}" >/dev/null 2>&1 \
    && { helm uninstall "${RELEASE}" -n "${NAMESPACE}" --wait --timeout 5m >"${S}/uninstall.txt" 2>&1 || rc=1; }
  # A hook of helm is not of the release, and the Secrets of the certificates are not either.
  "${K[@]}" delete job "${JOB}" --ignore-not-found >/dev/null || rc=1
  [[ -z "${VERSION}" ]] || "${K[@]}" delete secret -l "nextg.io/nf-tls-ca=${VERSION}" >/dev/null || rc=1
  stop ue gnb mongodb-auth || rc=1
  "${K[@]}" delete secret "${SECRET}" --ignore-not-found >/dev/null || rc=1
  rm -rf "${P}"
  patch_file nextgsim-configs gnb.yaml "${S}/gnb.yaml" || rc=1
  for name in ${RUNNING[@]+"${RUNNING[@]}"}; do "${K[@]}" scale "deployment/${name}" --replicas=1 >/dev/null || rc=1; done
  for name in ${RUNNING[@]+"${RUNNING[@]}"}; do rolled "${name}" || rc=1; done
  scale gnb 1 && scale ue 1 || rc=1
  return "${rc}"
}
python3 "${here}/values.py" "${S}/base.json" >"${S}/values.yaml" || die "no values for the release"
config nextgsim-configs gnb.yaml >"${S}/gnb.yaml" && grep -qE 'address: amf\.' "${S}/gnb.yaml" || die "gnb.yaml has not the address of the AMF"
sed -E "s/: (amf|upf)\./: ${RELEASE}-\1./" "${S}/gnb.yaml" >"${S}/gnb-chart.yaml"
while read -r name; do RUNNING+=("${name}"); done < <(python3 -c '
import json, sys
for d in json.load(open(sys.argv[1]))["items"]:
    if (d["metadata"].get("labels") or {}).get("app.kubernetes.io/part-of") == "nextgcore" and d["spec"].get("replicas", 1):
        print(d["metadata"]["name"])' "${S}/base.json")
[[ " ${RUNNING[*]} " == *" nrf "*" udr "* ]] || die "the NFs of the base do not run"

trap 'restore || say "the base is not as it was"' EXIT
# The Services of the base select by the name of the NF, so they lead to the NFs of the release while
# those of the base are off. The gNB waits for `amf` before it starts, which is then the AMF of the release.
stop ue gnb "${RUNNING[@]}" || die "the base does not stop"
half() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16; }
one="$(half)" two="$(half)"
[[ "${#one}${#two}" == 1616 ]] || die "no random password"
printf '%s' "$(half)$(half)" >"${P}/secret/root"
printf '%s@/%s' "${one}" "${two}" >"${P}/secret/password"
printf 'mongodb://nextgcore:%s%%40%%2F%s@mongodb-auth.%s.svc.cluster.local:27017/nextgcore' "${one}" "${two}" "${NAMESPACE}" >"${P}/secret/uri"
unset one two
"${K[@]}" delete secret "${SECRET}" --ignore-not-found >/dev/null \
  && "${K[@]}" create secret generic "${SECRET}" --from-file="${P}/secret" >/dev/null \
  && "${K[@]}" label secret "${SECRET}" nextg.io/scenario=verify-helm >/dev/null || die "no Secret for the database"
scale mongodb-auth 1 || die "the database does not start"
VERSION="$("${HELM}/nf-tls-secrets.sh" "${RELEASE}" "${NAMESPACE}" -f "${S}/values.yaml" 2>"${S}/tls.txt")" \
  && [[ "${VERSION}" =~ ^[0-9a-f]{16}$ ]] || die "no certificates: $(tail -1 "${S}/tls.txt")"
helm install "${RELEASE}" "${HELM}/nextgcore" -n "${NAMESPACE}" -f "${S}/values.yaml" \
  --set-string "global.nrfTls.secretVersion=${VERSION}" --wait --timeout 10m >"${P}/install" 2>&1
installed=$?
save install.txt <"${P}/install"
# The Job goes away 5 minutes after its end.
"${K[@]}" get job "${JOB}" -o json >"${S}/job.json" 2>/dev/null
"${K[@]}" logs "job/${JOB}" >"${P}/seed" 2>/dev/null
save seed.log <"${P}/seed"
"${K[@]}" get pods -o wide >"${S}/pods.txt" 2>&1
[[ "${installed}" == 0 ]] || { for nf in ${NFS}; do chart_log "${nf}" | save "${nf}.log"; done; die "the chart is not installed: $(grep . "${S}/install.txt" | tail -1)"; }
patch_file nextgsim-configs gnb.yaml "${S}/gnb-chart.yaml" && scale gnb 1 || die "the gNB does not start"

run_cases
for nf in ${NFS}; do chart_log "${nf}" | save "${nf}.log"; done
# shellcheck disable=SC2086  # names of NFs
[[ "$(restarts ${NFS} | tee "${S}/restarts.txt")" == "amf=0 ausf=0 bsf=0 nrf=0 nssf=0 pcf=0 smf=0 udm=0 udr=0 upf=0" ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
[[ -z "${failed}" ]] || verdict
trap - EXIT
restore || die "the base is not as it was"
verdict
