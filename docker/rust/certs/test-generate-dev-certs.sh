#!/usr/bin/env bash
# Self-test of generate-dev-certs.sh (#1617), and that it runs under bash 3.2,
# macOS's /bin/bash, which has no associative arrays (#2426):
#   the shipped table      every row issued: chain, URN, NFTypes, exactly its
#                          SANs; keys 0600, certificates 0644
#   a re-run               every row "already current", the CA kept
#   one row's ID changed   that row re-issued with the new ID, the others kept
#   amf and amf-2          each certificate carries its own row (names are
#                          compared whole, not as prefixes)
#   --loopback, "-", a,b   localhost/127.0.0.1 added; no IP; both IPs
#   --cca NF               a second certificate, for assertions; none without it
#   refused tables         a name twice, a malformed line, a bad UUID, NF type
#                          or name, no row: exit 1 before any key is written
#
# GEN_BASH is the bash that runs generate-dev-certs.sh (default: this one).
# GEN_BASH_MAJOR=3 makes the test fail unless GEN_BASH is bash 3, so a run
# meant to prove 3.2 cannot pass on a later bash. Needs openssl.
#
#   bash test-generate-dev-certs.sh                       # this bash
#   GEN_BASH=/bin/bash GEN_BASH_MAJOR=3 bash test-generate-dev-certs.sh   # macOS
# shellcheck disable=SC2016,SC2034,SC2329  # check() evals its single-quoted conditions
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUT="${HERE}/generate-dev-certs.sh"
GEN_BASH="${GEN_BASH:-${BASH}}"
T="$(mktemp -d)"; trap 'rm -rf "${T}"' EXIT

major="$("${GEN_BASH}" -c 'echo "${BASH_VERSINFO[0]}"')"
if [[ -n "${GEN_BASH_MAJOR:-}" && "${major}" != "${GEN_BASH_MAJOR}" ]]; then
  echo "FAIL ${GEN_BASH} is bash ${major}, not ${GEN_BASH_MAJOR}"; exit 1
fi
echo "# generate-dev-certs.sh under ${GEN_BASH} ($("${GEN_BASH}" -c 'echo "${BASH_VERSION}"'))"

bad=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; sed 's/^/     | /' "${T}/out" | tail -15; bad=1; fi; }
# gen DIR [ARG...]: run the generator into DIR; output in ${T}/out, rc.
gen() { local d="$1"; shift; "${GEN_BASH}" "${SUT}" --out "${d}" "$@" >"${T}/out" 2>&1; rc=$?; }
row() { awk -v r="$1" '$1 == r { print $'"$2"' }' "$3"; }
names() { awk '$1 !~ /^#/ && NF >= 4 { print $1 }' "$1"; }
san() { openssl x509 -in "$1" -noout -text | grep -A1 "Subject Alternative Name" | tail -1 | sed 's/^ *//'; }
# want_san NAME ID ADDRS [loopback]: the subjectAltName NAME's row asks for.
want_san() {
  local s="URI:urn:uuid:$2, DNS:$1, DNS:nextgcore-$1" ip
  [[ -n "${4:-}" ]] && s="${s}, DNS:localhost, IP Address:127.0.0.1"
  if [[ "$3" != "-" ]]; then for ip in ${3//,/ }; do s="${s}, IP Address:${ip}"; done; fi
  printf '%s' "${s}"
}
types_hex() { printf '30%02x16%02x' $(( ${#1} + 2 )) ${#1}; printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }
der_hex() { openssl x509 -in "$1" -outform DER | od -An -v -tx1 | tr -d ' \n'; }
# shellcheck disable=SC2012  # one known file name
mode() { ls -ln "$1" | cut -c1-10; }
# row_ok DIR TABLE NAME [loopback]: NAME.crt chains to DIR/ca.crt and carries
# exactly its row's URN, NFTypes and SANs.
row_ok() {
  local c="$1/$3.crt" id type ips
  id="$(row "$3" 3 "$2")"; type="$(row "$3" 2 "$2")"; ips="$(row "$3" 4 "$2")"
  openssl verify -CAfile "$1/ca.crt" "${c}" >/dev/null 2>&1 \
    && [[ "$(san "${c}")" == "$(want_san "$3" "${id}" "${ips}" "${4:-}")" ]] \
    && [[ "$(der_hex "${c}")" == *"$(types_hex "${type}")"* ]]
}
all_rows_ok() {
  local n
  for n in $(names "$2"); do row_ok "$1" "$2" "${n}" || { echo "row ${n} wrong" >>"${T}/out"; return 1; }; done
}
modes_ok() {
  local f
  for f in "$1"/*.key; do [[ "$(mode "${f}")" == -rw------- ]] || return 1; done
  for f in "$1"/*.crt; do [[ "$(mode "${f}")" == -rw-r--r-- ]] || return 1; done
}

IDS="${HERE}/nf-identities.txt"
ROWS="$(names "${IDS}" | wc -l | tr -d ' ')"

gen "${T}/a"
check "the shipped table: ${ROWS} rows issued, each with its URN, NFTypes and exactly its SANs" \
  '[[ ${rc} == 0 ]] && [[ "$(ls "${T}/a"/*.crt | wc -l | tr -d " ")" == $((ROWS + 1)) ]] && all_rows_ok "${T}/a" "${IDS}"'
check "the shipped table: keys 0600, certificates 0644" 'modes_ok "${T}/a"'

ca="$(cksum <"${T}/a/ca.crt")"
gen "${T}/a"
check "a re-run: every row already current, the CA kept" \
  '[[ ${rc} == 0 && "$(grep -c "already current" "${T}/out")" == "${ROWS}" && "$(cksum <"${T}/a/ca.crt")" == "${ca}" ]]'

NEW=6b1d7e3c-2426-4000-8000-0000000000aa
awk -v id="${NEW}" '$1 == "smf" { $3 = id } { print }' "${IDS}" >"${T}/smf.txt"
gen "${T}/a" --ids "${T}/smf.txt"
check "smf's ID changed: smf re-issued with it, every other row kept" \
  '[[ ${rc} == 0 && "$(grep -c "already current" "${T}/out")" == $((ROWS - 1)) ]] && grep -q "smf.crt does not carry" "${T}/out" && all_rows_ok "${T}/a" "${T}/smf.txt" && [[ "$(row smf 3 "${T}/smf.txt")" == "${NEW}" ]]'

cat >"${T}/prefix.txt" <<'EOF'
# a name that is another's prefix, and the longer one first
amf-2 AMF 6b1d7e3c-2426-4000-8000-000000000002 10.77.3.2
amf AMF 6b1d7e3c-2426-4000-8000-000000000001 10.77.3.1
amf-20 AMF 6b1d7e3c-2426-4000-8000-000000000020 -
EOF
gen "${T}/p" --ids "${T}/prefix.txt"
check "amf, amf-2, amf-20: each certificate carries its own row" \
  '[[ ${rc} == 0 ]] && all_rows_ok "${T}/p" "${T}/prefix.txt"'

cat >"${T}/addr.txt" <<'EOF'
nrf NRF 6b1d7e3c-2426-4000-8000-000000000010 10.77.3.10,10.77.4.10
nef NEF 6b1d7e3c-2426-4000-8000-000000000011 -
EOF
gen "${T}/l" --ids "${T}/addr.txt" --loopback
check "--loopback: localhost/127.0.0.1 on every row; a,b: both IPs; -: no IP" \
  '[[ ${rc} == 0 ]] && row_ok "${T}/l" "${T}/addr.txt" nrf loopback && row_ok "${T}/l" "${T}/addr.txt" nef loopback && grep -q "WARN: --loopback" "${T}/out"'
gen "${T}/l" --ids "${T}/addr.txt"
check "without --loopback again: both rows re-issued without it" \
  '[[ ${rc} == 0 && "$(grep -c "re-issuing" "${T}/out")" == 2 ]] && all_rows_ok "${T}/l" "${T}/addr.txt"'

# --cca NF: the certificate and the key for client credentials assertions.
check "without --cca: no certificate for assertions" '! ls "${T}/a"/*-cca.* >/dev/null 2>&1'
cca_ok() {  # cca_ok DIR TABLE NAME
  local c="$1/$3-cca.crt" text der
  openssl verify -CAfile "$1/ca.crt" "${c}" >/dev/null 2>&1 || return 1
  text="$(openssl x509 -in "${c}" -noout -text)"; der="$(der_hex "${c}")"
  [[ "$(san "${c}")" == "URI:urn:uuid:$(row "$3" 3 "$2")" ]] \
    && [[ "${der}" == *"$(types_hex "$(row "$3" 2 "$2")")"* ]] \
    && [[ "${der}" == *0603551d25040c300a06082b06010505070325* ]] \
    && grep -q "prime256v1" <<<"${text}" && ! grep -q "Key Encipherment" <<<"${text}" \
    && grep -q "BEGIN PRIVATE KEY" "$1/$3-cca.key" \
    && [[ "$(openssl x509 -in "${c}" -noout -pubkey)" == "$(openssl pkey -in "$1/$3-cca.key" -pubout)" ]]
}
gen "${T}/a" --ids "${T}/smf.txt" --cca amf --cca smf
check "--cca amf, smf: P-256, id-kp-jwt alone, the ID and type of the row, no name or address; the others kept" \
  '[[ ${rc} == 0 && "$(grep -c "already current" "${T}/out")" == "${ROWS}" && "$(ls "${T}/a"/*-cca.crt | wc -l | tr -d " ")" == 2 ]] && cca_ok "${T}/a" "${T}/smf.txt" amf && cca_ok "${T}/a" "${T}/smf.txt" smf'
check "--cca: keys 0600, certificates 0644, no key in the output" \
  'modes_ok "${T}/a" && ! grep -q "PRIVATE KEY" "${T}/out"'
gen "${T}/a" --ids "${T}/smf.txt" --cca amf --cca smf
check "--cca again: both already current" \
  '[[ ${rc} == 0 && "$(grep -c "already current" "${T}/out")" == $((ROWS + 2)) ]]'
gen "${T}/a" --cca amf --cca smf
check "--cca after the ID changed: the one of smf re-issued" \
  '[[ ${rc} == 0 ]] && grep -q "amf-cca.crt already current" "${T}/out" && cca_ok "${T}/a" "${IDS}" smf'
rm -rf "${T}/r"; gen "${T}/r" --cca zzz
check "refused: --cca for a name that is not in the table" \
  '[[ ${rc} == 1 ]] && grep -q "no such row" "${T}/out" && ! ls "${T}/r"/*.key >/dev/null 2>&1'

# refused TABLE-LINE WANT NAME: exit 1, WANT in the output, no key written.
refused() {
  { echo "nrf NRF 6b1d7e3c-2426-4000-8000-000000000010 -"; printf '%s\n' "$1"; } >"${T}/bad.txt"
  rm -rf "${T}/r"
  want="$2"
  gen "${T}/r" --ids "${T}/bad.txt"
  check "refused: $3" '[[ ${rc} == 1 ]] && grep -qF -- "${want}" "${T}/out" && ! ls "${T}/r"/*.key >/dev/null 2>&1'
}
refused "nrf NRF 6b1d7e3c-2426-4000-8000-000000000012 -" "nrf appears twice" "a name twice"
refused "amf AMF 6b1d7e3c-2426-4000-8000-000000000013" "malformed line" "a line with no addresses"
refused "amf AMF 6b1d7e3c-2426-4000-8000-000000000013 - extra" "malformed line" "a line with a fifth field"
refused "amf AMF 6B1D7E3C-2426-4000-8000-000000000013 -" "is not a lower-case UUID version 4" "an upper-case UUID"
refused "amf amf 6b1d7e3c-2426-4000-8000-000000000013 -" "is not an NF type" "a lower-case NF type"
refused "Amf AMF 6b1d7e3c-2426-4000-8000-000000000013 -" "a cert name is lower-case" "an upper-case name"
printf '# nothing\n\n' >"${T}/empty.txt"
rm -rf "${T}/r"; gen "${T}/r" --ids "${T}/empty.txt"
check "refused: a table with no row" '[[ ${rc} == 1 ]] && grep -q "no NF in" "${T}/out" && ! ls "${T}/r"/*.key >/dev/null 2>&1'

[[ ${bad} == 0 ]] && echo "test-generate-dev-certs: all passed under bash ${major}"
exit "${bad}"
