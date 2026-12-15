#!/usr/bin/env bash
# Self-test of compose-tls-init.sh's SBI_TLS_IDS handling (#2331, #2412 m1),
# with --print-table (the identity table it would issue from) and one refused
# run that would otherwise issue the PKI:
#   unset                      the table as shipped
#   smf=<a new ID>             the smf row names it; every other row unchanged
#   smf=<its own row's ID>     accepted (nothing changes)
#   smf=<the amf row's ID>     refused, naming amf and smf, in either case of hex
#   smf=<X> ausf=<X>           refused: two rows, one ID
#   smf=<A> smf=<B>            refused: smf named twice
#   no-such=<X>, smf, =<X>     refused (no row; not <row>=<id>), as before
#   a refused run              exit 1 before generate-dev-certs.sh: /pki stays empty
#   SBI_TLS_NET=10.77.3        every 172.23.0.x address on 10.77.3.x, nothing else
#                              changed; with SBI_TLS_IDS too, the smf row has both
#   SBI_TLS_NET=172.23.0       the table as shipped
#   SBI_TLS_NET not a.b.c      refused (10.77, 10.77.3.0, 300.1.2, 10.77.3/24)
# Needs bash (3.2 or later) and coreutils or BSD userland only; no openssl,
# no root, no Docker.
# shellcheck disable=SC2016,SC2034,SC2329  # check() evals its single-quoted conditions
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUT="${HERE}/compose-tls-init.sh"
T="$(mktemp -d)"; trap 'rm -rf "${T}"' EXIT
mkdir -p "${T}/pki" "${T}/tls/smf"

bad=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; sed 's/^/     | /' "${T}/err"; bad=1; fi; }
# table [SBI_TLS_IDS]: --print-table into ${T}/out, stderr into ${T}/err, rc.
table() {
  if [[ $# -gt 0 ]]; then
    env -u SBI_TLS_NET SBI_TLS_IDS="$1" SBI_TLS_SRC="${HERE}" "${BASH}" "${SUT}" --print-table >"${T}/out" 2>"${T}/err"
  else
    env -u SBI_TLS_IDS -u SBI_TLS_NET SBI_TLS_SRC="${HERE}" "${BASH}" "${SUT}" --print-table >"${T}/out" 2>"${T}/err"
  fi
  rc=$?
}
id_of() { awk -v r="$1" '$1 == r && NF >= 3 { print $3 }' "$2"; }
# The table's rows other than smf, as "<row> <id>" lines.
others() { awk '$1 !~ /^#/ && NF >= 3 && $1 != "smf" { print $1, $3 }' "$1"; }

AMF="$(id_of amf "${HERE}/nf-identities.txt")"
SMF="$(id_of smf "${HERE}/nf-identities.txt")"
NEW=6b1d7e3c-2412-4000-8000-0000000005f0
NEW2=6b1d7e3c-2413-4000-8000-0000000005f0
[[ -n "${AMF}" && -n "${SMF}" ]] || { echo "no amf or smf row in nf-identities.txt"; exit 1; }

table
check "unset: the table as shipped" '[[ ${rc} == 0 ]] && cmp -s "${T}/out" "${HERE}/nf-identities.txt"'

table "smf=${NEW}"
check "smf=<a new ID>: the smf row names it" '[[ ${rc} == 0 && $(id_of smf "${T}/out") == "${NEW}" ]]'
check "smf=<a new ID>: every other row unchanged" \
  '[[ "$(others "${T}/out")" == "$(others "${HERE}/nf-identities.txt")" ]]'

table "smf=${SMF}"
check "smf=<its own row's ID>: accepted, the table unchanged" \
  '[[ ${rc} == 0 && $(id_of smf "${T}/out") == "${SMF}" && "$(others "${T}/out")" == "$(others "${HERE}/nf-identities.txt")" ]]'

table "smf=${AMF}"
check "smf=<the amf row's ID>: refused, naming amf and smf" \
  '[[ ${rc} == 1 ]] && grep -q "sbi-tls: rows amf and smf would both name urn:uuid:${AMF} " "${T}/err"'
table "smf=$(printf '%s' "${AMF}" | tr 'a-f' 'A-F')"
check "smf=<the amf row's ID in upper case>: refused as the same ID" \
  '[[ ${rc} == 1 ]] && grep -q "sbi-tls: rows amf and smf would both name" "${T}/err"'

table "smf=${NEW} ausf=${NEW}"
check "smf=<X> ausf=<X>: refused, naming both rows" \
  '[[ ${rc} == 1 ]] && grep -qE "sbi-tls: rows (ausf and smf|smf and ausf) would both name urn:uuid:${NEW} " "${T}/err"'

table "smf=${NEW} smf=${NEW2}"
check "smf=<A> smf=<B>: refused, smf named twice" \
  '[[ ${rc} == 1 ]] && grep -qx "sbi-tls: SBI_TLS_IDS names smf twice" "${T}/err"'

table "no-such=${NEW}"
check "a name with no row: refused" \
  '[[ ${rc} == 1 ]] && grep -qx "sbi-tls: SBI_TLS_IDS names no-such, which has no row in nf-identities.txt" "${T}/err"'
for e in smf "=${NEW}" "smf="; do
  table "${e}"
  check "entry '${e}': refused as not <row>=<nfInstanceId>" \
    '[[ ${rc} == 1 ]] && grep -qF "sbi-tls: SBI_TLS_IDS entry '"'"'${e}'"'"' is not <row>=<nfInstanceId>" "${T}/err"'
done

# SBI_TLS_NET (#2337): nettable NET [SBI_TLS_IDS].
nettable() {
  env -u SBI_TLS_IDS SBI_TLS_NET="$1" ${2:+SBI_TLS_IDS="$2"} SBI_TLS_SRC="${HERE}" \
    "${BASH}" "${SUT}" --print-table >"${T}/out" 2>"${T}/err"
  rc=$?
}
# Data rows as "<row> <type> <id> <addresses>", single-spaced.
rows() { awk '$1 !~ /^#/ && NF >= 3 { print $1, $2, $3, $4 }' "$1"; }
nettable 10.77.3
check "SBI_TLS_NET=10.77.3: the nrf row's address is 10.77.3.10, no 172.23.0.x left" \
  '[[ ${rc} == 0 ]] && awk '"'"'$1 == "nrf" { exit !($4 == "10.77.3.10") }'"'"' "${T}/out" && ! rows "${T}/out" | grep -q "172\.23\.0\."'
check "SBI_TLS_NET=10.77.3: every row's name, type and ID, and every other address, unchanged" \
  '[[ "$(rows "${T}/out")" == "$(rows "${HERE}/nf-identities.txt" | sed "s/ 172\.23\.0\./ 10.77.3./; s/,172\.23\.0\./,10.77.3./g")" ]]'
nettable 10.77.3 "smf=${NEW}"
check "SBI_TLS_NET with SBI_TLS_IDS: the smf row has the stack's ID and the moved address" \
  '[[ ${rc} == 0 ]] && awk -v id="${NEW}" '"'"'$1 == "smf" { exit !($3 == id && $4 == "10.77.3.4") }'"'"' "${T}/out"'
nettable 172.23.0
check "SBI_TLS_NET=172.23.0: the table as shipped" '[[ ${rc} == 0 ]] && cmp -s "${T}/out" "${HERE}/nf-identities.txt"'
for n in 10.77 10.77.3.0 300.1.2 10.77.3/24; do
  nettable "${n}"
  check "SBI_TLS_NET=${n}: refused" \
    '[[ ${rc} == 1 ]] && grep -qF "sbi-tls: SBI_TLS_NET '"'"'${n}'"'"' is not the first three octets of a /24 (a.b.c)" "${T}/err"'
done

# A real run, refused: nothing reaches generate-dev-certs.sh.
SBI_TLS_IDS="smf=${AMF}" SBI_TLS_SRC="${HERE}" SBI_TLS_PKI="${T}/pki" SBI_TLS_OUT="${T}/tls" \
  "${BASH}" "${SUT}" >"${T}/out" 2>"${T}/err"; rc=$?
check "a refused run: exit 1, no certificate issued" \
  '[[ ${rc} == 1 && -z "$(ls -A "${T}/pki")" && -z "$(ls -A "${T}/tls/smf")" ]] && grep -q "rows amf and smf" "${T}/err"'

[[ ${bad} == 0 ]] && echo "compose-tls-init self-test ok"
exit "${bad}"
