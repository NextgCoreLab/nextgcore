#!/usr/bin/env bash
# Self-test of compose-render-configs.sh (#2337): a stack's configs moved to its
# own /24, run on the shipped configs/5gc and on nextgsim's config/ (at
# NEXTGSIM_DIR, default ../../../nextgsim; skipped when absent):
#
#   NET=172.23.0                 the copies are byte for byte the sources
#   NET=10.77.3, configs/5gc     no 172.23.0.x left; each file is its source with
#                                172.23.0. -> 10.77.3.; mount points made;
#                                0644 files, 0755 directories
#   NET=10.77.3, nextgsim config the whole tree, no 172.23.0.x left, gnb.yaml's
#                                ngap_ip and ue-n2ho.yaml's gNB search list moved
#   boundaries                   1172.23.0.5 and 10.172.23.0.5 stay; a binary
#                                file stays
#   re-render on another NET     a file gone from the source goes from DEST
#   two groups (--)              both filled
#   refused                      NET not a.b.c; a missing source (DEST kept);
#                                a missing DEST
# Needs bash (3.2 or later) and coreutils or BSD userland only.
# shellcheck disable=SC2016,SC2034,SC2329  # check() evals its single-quoted conditions
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUT="${HERE}/compose-render-configs.sh"
SIM="${NEXTGSIM_DIR:-${HERE}/../../../nextgsim}/config"
T="$(mktemp -d)"; trap 'rm -rf "${T}"' EXIT

bad=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; sed 's/^/     | /' "${T}/err"; bad=1; fi; }
render() { "${BASH}" "${SUT}" "$@" >"${T}/out" 2>"${T}/err"; rc=$?; }
fresh() { rm -rf "${T:?}/${1:?}"; mkdir -p "${T}/$1"; }
# The NF configs docker-compose.demo-n2ho.yml mounts.
NFS="nrf ausf udm udr pcf nssf bsf amf smf upf"
srcs=(); for nf in ${NFS}; do srcs+=("${HERE}/configs/5gc/${nf}.yaml"); done
left() { grep -rlE '(^|[^0-9.])172\.23\.0\.' "$1"; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

fresh 5gc
render 172.23.0 "${T}/5gc" "${srcs[@]}"
same=1; for nf in ${NFS}; do cmp -s "${HERE}/configs/5gc/${nf}.yaml" "${T}/5gc/${nf}.yaml" || same=0; done
check "NET=172.23.0: the 10 NF configs byte for byte, none rewritten" \
  '[[ ${rc} == 0 && ${same} == 1 && $(ls "${T}/5gc" | wc -l) -eq 10 ]] && grep -q "(0 rewritten)" "${T}/out"'

fresh 5gc
render 10.77.3 "${T}/5gc" mkdir:certs mkdir:hnet "${srcs[@]}"
same=1; for nf in ${NFS}; do
  sed 's/172\.23\.0\./10.77.3./g' "${HERE}/configs/5gc/${nf}.yaml" | cmp -s - "${T}/5gc/${nf}.yaml" || same=0
done
check "NET=10.77.3: no 172.23.0.x left in the NF configs" '[[ ${rc} == 0 && -z "$(left "${T}/5gc")" ]]'
check "NET=10.77.3: each NF config is its source with 172.23.0. moved, nothing else" '[[ ${same} == 1 ]]'
check "NET=10.77.3: nrf.yaml advertises 10.77.3.10, udr.yaml's db_uri is mongodb://10.77.3.2" \
  'grep -q "advertise: 10.77.3.10$" "${T}/5gc/nrf.yaml" && grep -q "^db_uri: mongodb://10.77.3.2/nextgcore$" "${T}/5gc/udr.yaml"'
check "mount points certs/ and hnet/ made, empty" \
  '[[ -d ${T}/5gc/certs && -d ${T}/5gc/hnet && -z "$(ls -A "${T}/5gc/certs")" && -z "$(ls -A "${T}/5gc/hnet")" ]]'
check "files 0644, directories 0755" \
  '[[ $(mode "${T}/5gc/amf.yaml") == 644 && $(mode "${T}/5gc/certs") == 755 && $(mode "${T}/5gc") == 755 ]]'

if [[ -f "${SIM}/gnb.yaml" ]]; then
  fresh sim
  render 10.77.3 "${T}/sim" "${SIM}"
  check "nextgsim config: the whole tree copied, no 172.23.0.x left" \
    '[[ ${rc} == 0 && $(find "${T}/sim" -type f | wc -l) -eq $(find "${SIM}" -type f | wc -l) && -z "$(left "${T}/sim")" ]]'
  check "nextgsim config: gnb.yaml's ngap_ip and ue-n2ho.yaml's search list moved" \
    'grep -q "^ngap_ip: 10.77.3.100" "${T}/sim/gnb.yaml" && grep -q "\"10.77.3.102\"" "${T}/sim/ue-n2ho.yaml"'
  fresh sim
  render 172.23.0 "${T}/sim" "${SIM}"
  check "nextgsim config, NET=172.23.0: byte for byte" '[[ ${rc} == 0 ]] && diff -r "${SIM}" "${T}/sim" >/dev/null'
else
  echo "skip nextgsim cases: no ${SIM}/gnb.yaml (NEXTGSIM_DIR)"
fi

mkdir -p "${T}/src"
printf 'a: 1172.23.0.5\nb: 10.172.23.0.5\nc: x172.23.0.9,172.23.0.10\nd: 172.23.0.0/24\n' >"${T}/src/edge.yaml"
printf '172.23.0.7\000bin' >"${T}/src/blob.bin"
fresh e
render 10.77.3 "${T}/e" "${T}/src"
check "boundaries: 1172.23.0.5 and 10.172.23.0.5 stay, x172.23.0.9,172.23.0.10 and 172.23.0.0/24 move" \
  '[[ "$(cat "${T}/e/edge.yaml")" == "$(printf "a: 1172.23.0.5\nb: 10.172.23.0.5\nc: x10.77.3.9,10.77.3.10\nd: 10.77.3.0/24")" ]]'
check "a binary file is copied as it is" 'cmp -s "${T}/src/blob.bin" "${T}/e/blob.bin"'

rm "${T}/src/blob.bin"
render 10.77.4 "${T}/e" "${T}/src"
check "re-rendered on 10.77.4: the file gone from the source is gone, the rest moved" \
  '[[ ${rc} == 0 && ! -e ${T}/e/blob.bin ]] && grep -q "^d: 10.77.4.0/24$" "${T}/e/edge.yaml"'

fresh g1; fresh g2
render 10.77.3 "${T}/g1" "${HERE}/configs/5gc/amf.yaml" -- "${T}/g2" mkdir:certs "${HERE}/configs/5gc/smf.yaml"
check "two groups: each DEST filled from its own sources" \
  '[[ ${rc} == 0 && -f ${T}/g1/amf.yaml && ! -e ${T}/g1/smf.yaml && -f ${T}/g2/smf.yaml && -d ${T}/g2/certs ]]'

for n in 10.77 10.77.3.0 256.1.1 10.77.3/24; do
  render "${n}" "${T}/g1" "${HERE}/configs/5gc/amf.yaml"
  check "NET=${n}: refused" '[[ ${rc} == 1 ]] && grep -qF "NET '"'"'${n}'"'"' is not the first three octets of a /24" "${T}/err"'
done
render 10.77.3 "${T}/g1" "${T}/no-such.yaml"
check "a missing source: refused, DEST kept" '[[ ${rc} == 1 && -f ${T}/g1/amf.yaml ]] && grep -q "no-such.yaml does not exist" "${T}/err"'
render 10.77.3 "${T}/no-such-dir" "${HERE}/configs/5gc/amf.yaml"
check "a missing DEST: refused" '[[ ${rc} == 1 ]] && grep -q "is not a directory" "${T}/err"'

[[ ${bad} == 0 ]] && echo "compose-render-configs self-test ok"
exit "${bad}"
