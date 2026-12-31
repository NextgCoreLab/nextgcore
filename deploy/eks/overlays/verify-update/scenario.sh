#!/usr/bin/env bash
# The run of verify-update, called by k8s/demo-check.sh with NAMESPACE, VERIFY_CASE and OUT set.
#
# It stops the NFs of the base and starts 0.1.0 in the same namespace: a MongoDB on a volume with the
# subscribers of 0.1.0 and an added one, the ten NFs, the gNB and the UE, each with the image of
# FROM_TAG (default 0.1.0) and the files of that release. With the UE in a PDU session it stops them
# all and the database, and starts the database again on the volume and the base on it: the files of
# this release, as they are needed for an update, with its gNB and its UE. VERIFY_CASE is one of these
# cases, or `all`, in this order; each needs the whole update first:
#
#   before    On 0.1.0 the UE had a PDU session, reached by the UPF, with the Session-AMBR of 100 Mbit/s
#             that 0.1.0 gives everybody.
#   session   After the update the UE registers and has a PDU session, reached by the UPF, with the
#             Session-AMBR of 1 Gbit/s that its record has.
#   added     So does the added subscriber, with the 73 Mbit/s of its own record.
#   kept      No value of any subscriber is gone or another one, and the SQN went on from where 0.1.0
#             had left it.
#
# A case that fails does not stop the others. Each prints PASS or FAIL with what was seen; exit 0 only
# if all pass and no NF has restarted. At the end the pods of 0.1.0 are gone, `mongodb` leads to the
# database of the base again, and the base runs as before. The volume goes with the deployment.
#
# Everything goes through kubectl inside the namespace: no port-forward, nothing published. No key of a
# subscriber is in a capture: records.js prints hashes. Captures under $OUT/scenario/.
# shellcheck disable=SC2034,SC2154  # shared with lib/verify.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASES="before session added kept"
# shellcheck source=../../lib/verify.sh
source "${here}/../../lib/verify.sh"
FROM_TAG="${FROM_TAG:-0.1.0}" MARK=nextg.io/scenario=verify-update FILES_OF_OLD=verify-update-0-1-0
NFS="nrf amf smf upf ausf udm udr pcf nssf bsf" ADDED=999700000000102

db() { "${K[@]}" exec deploy/mongodb-update -- mongosh --quiet nextgcore --eval "$1" 2>&1; } # JAVASCRIPT
lead_to() { # APP: the pods that the Service `mongodb` leads to
  "${K[@]}" patch service mongodb -p "{\"spec\":{\"selector\":{\"app.kubernetes.io/name\":\"$1\"}}}" >/dev/null
}
gone() { [[ -z "$("${K[@]}" get pods -l "$1" -o name)" ]]; } # SELECTOR
stop() { # DEPLOYMENT...: until they have no pod
  local name
  for name in "$@"; do scale "${name}" 0 || return 1; done
  for name in "$@"; do wait_for 120 gone "app.kubernetes.io/name=${name#old-}" || return 1; done
}
start() { # DEPLOYMENT...: all at once
  local name
  for name in "$@"; do "${K[@]}" scale "deployment/${name}" --replicas=1 >/dev/null || return 1; done
  for name in "$@"; do rolled "${name}" || { seen_of "${name}"; return 1; }; done
}
seen_of() { say "$1 is not ready: $("${K[@]}" logs "deploy/$1" -c "${1#old-}" --tail=3 2>&1 | tail -1 | cut -c1-300)"; } # DEPLOYMENT
records() { db "$(cat "${here}/records.js")" >"${S}/$1.txt" && grep "^${FIRST_UE} security.sqn " "${S}/$1.txt" >/dev/null; } # NAME
session_of() { # UE-DEPLOYMENT INTERFACE UPF-DEPLOYMENT NAME: what the UE has, for `seen`
  local ip
  ip="$(address "$1" "$2")" ip="${ip%/*}"
  "${K[@]}" logs "deploy/$1" -c ue >"${S}/ue-$4.log" 2>/dev/null
  "${K[@]}" exec "deploy/$3" -c upf -- ping -c 10 -i 1 -W 2 "${ip:-none}" >"${S}/ping-$4.txt" 2>&1
  # TS 24.501 §9.11.4.14: the units are 1, 4, 16, 64 and 256 kbps, the same of Mbps from 6, of Gbps from 11.
  printf 'address=%s down=%skbps ping=%s' "${ip:+yes}" \
    "$(sed -nE 's/.*Establishment Accept: .* AMBR DL unit ([0-9]+) value ([0-9]+).*/\1 \2/p' "${S}/ue-$4.log" | tail -1 \
      | awk '{printf "%d", $2 * 1000 ^ int(($1 - 1) / 5) * 4 ^ (($1 - 1) % 5)}')" \
    "$(grep -E '[1-9][0-9]* (packets )?received' "${S}/ping-$4.txt" >/dev/null && echo yes || echo no)"
}

# --- the cases -------------------------------------------------------------------------------
UE_NOW=""
as_ue() { # IMSI: the UE of the base with this SUPI and a session
  [[ "${UE_NOW}" != "$1" ]] || return 0
  UE_NOW=""
  stop ue || { seen="the UE does not stop"; return 1; }
  sed "s/${FIRST_UE}/$1/" "${S}/ue.yaml" >"${S}/ue-now.yaml" && patch_file nextgsim-configs ue.yaml "${S}/ue-now.yaml" \
    || { seen="no file for the UE"; return 1; }
  start ue && wait_for 180 has_address ue || { seen="the UE has no session"; return 1; }
  UE_NOW="$1"
}
case_before() {
  seen="${BEFORE}"
  [[ "${seen}" == "address=yes down=100000kbps ping=yes" ]]
}
case_session() {
  as_ue "${FIRST_UE}" || return
  seen="$(session_of ue uesimtun0 upf session)"
  [[ "${seen}" == "address=yes down=1000000kbps ping=yes" ]]
}
case_added() {
  as_ue "${ADDED}" || return
  seen="$(session_of ue uesimtun0 upf added)"
  [[ "${seen}" == "address=yes down=73000kbps ping=yes" ]]
}
case_kept() {
  # Without a registration on this release there is nothing that could have changed the records.
  [[ -n "${UE_NOW}" ]] || as_ue "${FIRST_UE}" || return
  records after || { seen="the records are not read"; return 1; }
  seen="$(python3 "${here}/records.py" "${S}/before.txt" "${S}/after.txt" "${FIRST_UE}" 2>"${S}/not-kept.txt")"
  [[ "${seen}" == "subscribers=3 lost=0 changed=0 sqn=on" ]]
}

# --- set-up ----------------------------------------------------------------------------------
"${K[@]}" get deployments -o json >"${S}/base.json" || die "the Deployments are not read"
python3 "${here}/old.py" "${S}/base.json" "${FROM_TAG}" >"${S}/old.json" || die "no Deployments for ${FROM_TAG}"
config nextgsim-configs ue.yaml >"${S}/ue.yaml" && grep "${FIRST_UE}" "${S}/ue.yaml" >/dev/null || die "ue.yaml has not the SUPI ${FIRST_UE}"
RUNNING=() OLD=()
while read -r name; do RUNNING+=("${name}"); done < <(python3 -c '
import json, sys
for d in json.load(open(sys.argv[1]))["items"]:
    if (d["metadata"].get("labels") or {}).get("app.kubernetes.io/part-of") == "nextgcore" and d["spec"].get("replicas", 1):
        print(d["metadata"]["name"])' "${S}/base.json")
[[ " ${RUNNING[*]} " == *" nrf "*" udr "* ]] || die "the NFs of the base do not run"
for name in ${NFS} gnb ue; do OLD+=("old-${name}"); done

remove_old() {
  "${K[@]}" delete deployments -l "${MARK}" --ignore-not-found >/dev/null \
    && "${K[@]}" delete configmap "${FILES_OF_OLD}" --ignore-not-found >/dev/null && wait_for 120 gone "${MARK}"
}
restore() {
  local rc=0
  remove_old || rc=1
  stop ue gnb "${RUNNING[@]}" mongodb-update || rc=1
  lead_to mongodb || rc=1
  patch_file nextgsim-configs ue.yaml "${S}/ue.yaml" || rc=1
  start "${RUNNING[@]}" && start gnb && start ue || rc=1
  return "${rc}"
}
trap 'restore || say "the base is not as it was"' EXIT

# The Services select by the name of the NF, so they lead to the pods of 0.1.0 while the base is off.
remove_old || die "the pods of an earlier run stay"
stop ue gnb "${RUNNING[@]}" || die "the base does not stop"
"${K[@]}" create configmap "${FILES_OF_OLD}" --from-file="${here}/0.1.0" >/dev/null \
  && "${K[@]}" create -f "${S}/old.json" >/dev/null || die "the Deployments of ${FROM_TAG} are not made"
lead_to mongodb-update && start mongodb-update || die "the database does not start"
# The volume may have the records of an earlier run.
db 'db.dropDatabase()' >/dev/null && db "$(cat "${here}/0.1.0/mongo-init.js")" >"${S}/seed.txt" \
  && grep 'initialization completed' "${S}/seed.txt" >/dev/null || die "the database is not seeded: $(tail -1 "${S}/seed.txt")"
db "const s = db.subscribers.findOne({imsi: '${FIRST_UE}'}, {_id: 0});
  s.imsi = '${ADDED}'; s.msisdn = ['821000000102'];
  s.slice[0].session[0].ambr = {uplink: {value: 37, unit: 2}, downlink: {value: 73, unit: 2}};
  db.subscribers.insertOne(s);
  print('added ' + db.subscribers.countDocuments({}));" >"${S}/added.txt"
grep -x 'added 3' "${S}/added.txt" >/dev/null || die "no subscriber added: $(tail -1 "${S}/added.txt")"

say "starting ${FROM_TAG}"
# In the order of its manifests, but the UPF before the SMF, which needs its address.
start old-nrf && start old-udr old-udm old-ausf old-pcf old-nssf old-bsf old-upf && start old-smf \
  && start old-amf && start old-gnb && start old-ue && wait_for 180 has_address old-ue uesimtun
came_up=$?
for name in amf smf upf gnb ue; do "${K[@]}" logs "deploy/old-${name}" -c "${name}" >"${S}/old-${name}.log" 2>/dev/null; done
"${K[@]}" get pods -o wide >"${S}/pods-before.txt" 2>&1
[[ "${came_up}" == 0 ]] || die "the UE has no session on ${FROM_TAG}: nothing to update"
BEFORE="$(session_of old-ue uesimtun old-upf before)"

say "stopping ${FROM_TAG}, and the database"
stop old-ue old-gnb "${OLD[@]}" || die "${FROM_TAG} does not stop"
records before || die "the records are not read: $(tail -1 "${S}/before.txt")"
remove_old && stop mongodb-update && start mongodb-update || die "the database does not start again"

say "starting this release on the same volume"
start "${RUNNING[@]}" && start gnb || die "this release does not start on the database of ${FROM_TAG}"
"${K[@]}" get pods -o wide >"${S}/pods-after.txt" 2>&1

run_cases
for name in amf smf upf; do log_of "${name}" >"${S}/${name}.log"; done
# shellcheck disable=SC2086  # names of NFs
[[ "$(restarts ${NFS} | tee "${S}/restarts.txt")" == "amf=0 ausf=0 bsf=0 nrf=0 nssf=0 pcf=0 smf=0 udm=0 udr=0 upf=0" ]] \
  || die "containers restarted, or are not there: $(cat "${S}/restarts.txt")"
[[ -z "${failed}" ]] || verdict
trap - EXIT
restore || die "the base is not as it was"
verdict
