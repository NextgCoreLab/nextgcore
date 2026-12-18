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
#   re-render under running NFs  each mkdir: directory is the same directory
#                                (inode) and emptied, so a volume mounted on it
#                                stays mounted (#2463); a changed source is
#                                re-rendered; a stray file goes; a file where a
#                                mkdir: directory goes becomes the directory
#   two groups (--)              both filled
#   FROM=TO moves (d443a's dn)   configs/demo-d443a with 172.23.0 and 10.60.0
#                                moved: neither left, each file its source with
#                                both moved; two /24s swapped are each moved
#                                once; a move onto itself is none (byte for byte)
#   refused                      NET not a.b.c; a missing source (DEST kept);
#                                a missing DEST; FROM=TO not a.b.c=d.e.f; a /24
#                                moved twice; two /24s moved onto one;
#                                mkdir:DIR not one path component (DEST kept)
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

inode() { stat -c %i "$1" 2>/dev/null || stat -f %i "$1"; }
fresh m
printf 'nrf: 172.23.0.10\n' >"${T}/src/m.yaml"
render 10.77.3 "${T}/m" mkdir:certs mkdir:hnet mkdir:cca-trusted "${T}/src/m.yaml"
i1="$(inode "${T}/m/certs") $(inode "${T}/m/hnet") $(inode "${T}/m/cca-trusted")"
touch "${T}/m/certs/stray.crt" "${T}/m/stray.yaml"; rm -rf "${T}/m/hnet"; touch "${T}/m/hnet"
printf 'nrf: 172.23.0.11\n' >"${T}/src/m.yaml"
render 10.77.3 "${T}/m" mkdir:certs mkdir:hnet mkdir:cca-trusted "${T}/src/m.yaml"
i2="$(inode "${T}/m/certs") $(inode "${T}/m/hnet") $(inode "${T}/m/cca-trusted")"
check "re-render: certs/ and cca-trusted/ the same directories (inode), so their mounts stay (#2463)" \
  '[[ ${rc} == 0 && "${i1%% *}" == "${i2%% *}" && "${i1##* }" == "${i2##* }" ]]'
check "re-render: the mkdir: directories emptied, a stray file gone, a file at hnet made the directory" \
  '[[ -z "$(ls -A "${T}/m/certs")" && ! -e ${T}/m/stray.yaml && -d ${T}/m/hnet && -z "$(ls -A "${T}/m/hnet")" ]]'
check "re-render: a changed source re-rendered" '[[ "$(cat "${T}/m/m.yaml")" == "nrf: 10.77.3.11" ]]'
for m in mkdir:a/b mkdir:.. mkdir:. mkdir: mkdir:/certs; do
  render 10.77.3 "${T}/m" "${m}" "${T}/src/m.yaml"
  check "${m}: refused, DEST kept" \
    '[[ ${rc} == 1 && -f ${T}/m/m.yaml ]] && grep -qF "'"'"'${m}'"'"': DIR is one path component" "${T}/err"'
done

fresh g1; fresh g2
render 10.77.3 "${T}/g1" "${HERE}/configs/5gc/amf.yaml" -- "${T}/g2" mkdir:certs "${HERE}/configs/5gc/smf.yaml"
check "two groups: each DEST filled from its own sources" \
  '[[ ${rc} == 0 && -f ${T}/g1/amf.yaml && ! -e ${T}/g1/smf.yaml && -f ${T}/g2/smf.yaml && -d ${T}/g2/certs ]]'

fresh d
render 10.77.3 10.60.0=10.78.3 "${T}/d" "${HERE}/configs/demo-d443a"
same=1; for f in "${HERE}"/configs/demo-d443a/*; do
  sed -e 's/172\.23\.0\./10.77.3./g' -e 's/10\.60\.0\./10.78.3./g' "${f}" | cmp -s - "${T}/d/${f##*/}" || same=0
done
check "FROM=TO: configs/demo-d443a on 10.77.3 and 10.78.3, no 172.23.0.x or 10.60.0.x left" \
  '[[ ${rc} == 0 && -z "$(left "${T}/d")" ]] && ! grep -rqE "(^|[^0-9.])10\.60\.0\." "${T}/d" && grep -q "10.60.0.0/24 -> 10.78.3.0/24" "${T}/out"'
check "FROM=TO: each file its source with both /24s moved, nothing else" '[[ ${same} == 1 ]]'
printf 'core 172.23.0.5 dn 10.60.0.7\n' >"${T}/src/edge.yaml"
fresh e
render 10.60.0 10.60.0=172.23.0 "${T}/e" "${T}/src/edge.yaml"
check "two /24s swapped: each address moved once" '[[ ${rc} == 0 && "$(cat "${T}/e/edge.yaml")" == "core 10.60.0.5 dn 172.23.0.7" ]]'
fresh d
render 172.23.0 10.60.0=10.60.0 "${T}/d" "${HERE}/configs/demo-d443a"
check "FROM=TO onto itself with NET=172.23.0: byte for byte, none rewritten" \
  '[[ ${rc} == 0 ]] && diff -r "${HERE}/configs/demo-d443a" "${T}/d" >/dev/null && grep -q "(0 rewritten)" "${T}/out"'
render 10.77.3 10.60.0=10.77.3 "${T}/d" "${HERE}/configs/demo-d443a"
check "two /24s onto one: refused" '[[ ${rc} == 1 ]] && grep -q "would both move to 10.77.3.0/24" "${T}/err"'
render 10.77.3 172.23.0=10.77.4 "${T}/d" "${HERE}/configs/demo-d443a"
check "a /24 moved twice: refused" '[[ ${rc} == 1 ]] && grep -q "172.23.0 is moved twice" "${T}/err"'
for m in 10.60=10.78.3 10.60.0=10.78 10.60.0=; do
  render 10.77.3 "${m}" "${T}/d" "${HERE}/configs/demo-d443a"
  check "FROM=TO ${m}: refused" '[[ ${rc} == 1 ]] && grep -qF "'"'"'${m}'"'"' is not FROM=TO" "${T}/err"'
done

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
