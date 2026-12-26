#!/usr/bin/env bash
# generate-dev-certs.sh — Generate the dev SBI PKI for NextGCore
#
# Generates:
#   ca.crt / ca.key          — Self-signed root CA (dev only, 10-year validity)
#   <nf>.crt / <nf>.key      — Per-NF TLS client+server certificates signed by the CA
#
# Each NF certificate follows the NF TLS client and server certificate profile
# of TS 33.310 §6.1.3c.3 (Table 6.1.3c.3-1), so the NRF can verify who is
# registering (TS 33.501 §13.1.0, §5.9.2.2; nextgcore #1611, #1617):
#   - subjectAltName URI-ID  urn:uuid:<nfInstanceId>   (from nf-identities.txt)
#   - RFC 9310 NFTypes       <nfType>                  (from nf-identities.txt)
#   - subjectAltName DNS-IDs and IPs of this NF only (loopback only with
#     --loopback, see below)
#   - keyUsage               critical, digitalSignature
#   - extendedKeyUsage       serverAuth, clientAuth (an NF is both)
#   - subjectKeyIdentifier / authorityKeyIdentifier (RFC 5280 method 1)
#   - validity               3 years or less
#
# Usage:
#   ./generate-dev-certs.sh                 # Generate into this directory
#   ./generate-dev-certs.sh --out DIR       # Generate into DIR
#   ./generate-dev-certs.sh --clean [...]   # Remove existing certs first
#   ./generate-dev-certs.sh --ids FILE      # Use another identity table
#   ./generate-dev-certs.sh --loopback      # Also name localhost/127.0.0.1
#   ./generate-dev-certs.sh --cca NF [...]  # Also issue NF-cca.crt and NF-cca.key
#
# --cca issues a second certificate for a row of the table, once for each --cca: it
# belongs to the key with which the NF signs client credentials assertions (TS 33.501
# §13.3.8; NEXTGCORE_SBI_CCA_CERT_FILE and NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE). It has
# the NF's URI-ID and NFTypes, a P-256 key, the extended key usage id-kp-jwt and no other
# (TS 33.310 Table 6.1.3c.3-2), and no DNS name or address, so it is not good for TLS.
#
# --loopback adds DNS:localhost and IP:127.0.0.1 to EVERY NF certificate, so
# any NF's certificate then passes as the server for a peer addressed by
# loopback. It is for a single dev host whose NFs dial each other on
# 127.0.0.1, and it WARNs. Without it, a TLS client on the same host dials the
# NF by its name (DNS:<nf>), or names it explicitly (NEXTGCORE_NRF_TLS_SERVER_NAME).
#
# Private keys are written 0600. The CA has pathLenConstraint 0, so it cannot
# certify a sub-CA. A CA issued without it is re-issued, with every NF
# certificate.
#
# Re-running keeps the CA and every NF certificate that already carries the
# URN and NFTypes its table entry names. A certificate that does not (one
# issued before #1617, or for an ID that has since changed) is re-issued:
# keeping it would leave that NF unable to prove its identity to the NRF.
#
# WARNING: These certificates are for local development only.
#          Never use them in production.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

OUT_DIR="$SCRIPT_DIR"
IDS_FILE="$SCRIPT_DIR/nf-identities.txt"
CLEAN=0
LOOPBACK=0
CCA_LIST=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --clean) CLEAN=1; shift ;;
        --out)   OUT_DIR="${2:?--out needs a directory}"; shift 2 ;;
        --ids)   IDS_FILE="${2:?--ids needs a file}"; shift 2 ;;
        --loopback) LOOPBACK=1; shift ;;
        --cca)   CCA_LIST+=("${2:?--cca needs the name of an NF}"); shift 2 ;;
        -h|--help) sed -n '2,51p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }
[[ -f "$IDS_FILE" ]] || { echo "identity table not found: $IDS_FILE" >&2; exit 1; }
mkdir -p "$OUT_DIR"
IDS_FILE="$(cd "$(dirname "$IDS_FILE")" && pwd)/$(basename "$IDS_FILE")"
cd "$OUT_DIR"
# Every private key this script writes is readable by its owner only.
umask 077

if [[ "$LOOPBACK" == 1 ]]; then
    echo "WARN: --loopback: every NF certificate also names DNS:localhost and" \
         "IP:127.0.0.1, so any NF's certificate passes as the server of a peer" \
         "addressed by loopback. Single-host dev use only." >&2
fi

# ---- Config ----------------------------------------------------------------
CA_DAYS=3650       # dev root CA
DAYS=1095          # NF certificates: "3 years or less" (TS 33.310 Table 6.1.3c.3-1)
KEY_BITS=2048
COUNTRY="US"
# Subject O is the home domain name (TS 33.310 Table 6.1.3c.3-1, TS 23.003
# §28.2); the shipped configs use PLMN 999/70.
HOME_DOMAIN="${HOME_DOMAIN:-5gc.mnc070.mcc999.3gppnetwork.org}"
# RFC 9310 id-pe-nftype
NFTYPES_OID="1.3.6.1.5.5.7.1.34"
# RFC 9509 id-kp-jwt
JWT_OID="1.3.6.1.5.5.7.3.37"
# ---------------------------------------------------------------------------

# The identity table, one entry per index: NF_LIST[i] is the cert name,
# NF_TYPES[i] / NF_IDS[i] / NF_ADDRS[i] its nfType, nfInstanceId and
# addresses. Indexed arrays rather than `declare -A`: the script runs under
# macOS's /bin/bash 3.2 too (k8s/nf-tls-secrets.sh, #2426).
NF_LIST=()
NF_TYPES=()
NF_IDS=()
NF_ADDRS=()

# nf_lookup NAME: set NF_TYPE, NF_ID and NF_IPS to NAME's entry; 1 if none.
# Names are compared whole (amf is not amf-2).
nf_lookup() {
    local i=0
    while [[ $i -lt ${#NF_LIST[@]} ]]; do
        if [[ "${NF_LIST[$i]}" == "$1" ]]; then
            NF_TYPE="${NF_TYPES[$i]}"; NF_ID="${NF_IDS[$i]}"; NF_IPS="${NF_ADDRS[$i]}"
            return 0
        fi
        i=$((i + 1))
    done
    return 1
}
while read -r name type id ips rest; do
    [[ -z "${name:-}" || "$name" == \#* ]] && continue
    if [[ -z "${ips:-}" || -n "${rest:-}" ]]; then
        echo "malformed line in $IDS_FILE: $name ${type:-} ${id:-} ${ips:-} ${rest:-}" >&2; exit 1
    fi
    if ! [[ "$name" =~ ^[a-z0-9-]+$ ]]; then
        echo "$name: a cert name is lower-case letters, digits and -" >&2; exit 1
    fi
    if ! [[ "$id" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
        echo "$name: $id is not a lower-case UUID version 4 (TS 29.571 §5.3.2)" >&2; exit 1
    fi
    if ! [[ "$type" =~ ^[A-Z0-9_]{1,32}$ ]]; then
        echo "$name: $type is not an NF type (RFC 9310: IA5String, 1-32 characters)" >&2; exit 1
    fi
    if nf_lookup "$name"; then
        echo "$name appears twice in $IDS_FILE" >&2; exit 1
    fi
    NF_TYPES+=("$type")
    NF_IDS+=("$id")
    NF_ADDRS+=("$ips")
    NF_LIST+=("$name")
done < "$IDS_FILE"
[[ ${#NF_LIST[@]} -gt 0 ]] || { echo "no NF in $IDS_FILE" >&2; exit 1; }
# ${a[@]+...}: an empty array is unset for bash 3.2.
for NF in ${CCA_LIST[@]+"${CCA_LIST[@]}"}; do
    nf_lookup "$NF" || { echo "--cca $NF: no such row in $IDS_FILE" >&2; exit 1; }
    ! nf_lookup "${NF}-cca" || { echo "--cca $NF: ${NF}-cca is a row of its own" >&2; exit 1; }
done

if [[ "$CLEAN" == 1 ]]; then
    echo "Removing existing certificates..."
    rm -f ca.crt ca.key ca.srl ./*.crt ./*.key ./*.csr ./*.ext
fi

# Whether ca.crt is a CA that cannot certify a sub-CA (pathlen:0).
ca_is_current() {
    [[ -f ca.crt && -f ca.key ]] || return 1
    openssl x509 -in ca.crt -noout -text 2>/dev/null \
        | grep -A1 "Basic Constraints" | grep -q "CA:TRUE, pathlen:0"
}

if ca_is_current; then
    echo "CA certificate already exists (use --clean to regenerate)"
else
    if [[ -f ca.crt ]]; then
        echo "   ca.crt has no pathlen:0 (or no key): re-issuing the CA and every NF certificate"
    fi
    echo "==> Generating CA key and self-signed certificate"
    # A config file rather than -addext, which OpenSSL 1.0.x lacks.
    cat > ca.ext <<EXTEOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
C = ${COUNTRY}
O = ${HOME_DOMAIN}
CN = NextGCore Dev CA
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EXTEOF
    openssl genrsa -out ca.key ${KEY_BITS} 2>/dev/null
    openssl req -new -x509 -days ${CA_DAYS} -sha256 \
        -key ca.key \
        -out ca.crt \
        -config ca.ext
    rm -f ca.ext
    echo "   CA certificate: ca.crt"
    echo "   CA private key: ca.key"
fi

# The DER of the NFTypes payload naming exactly one type:
# SEQUENCE { IA5String <nfType> }, as lower-case hex.
nf_types_der_hex() {
    local t="$1"
    printf '30%02x16%02x' $(( ${#t} + 2 )) ${#t}
    printf '%s' "$t" | od -An -v -tx1 | tr -d ' \n'
}

# The subjectAltName of <nf>.crt as `openssl x509 -text` prints it.
expected_san() {
    local NF="$1" ip san
    nf_lookup "$NF"
    san="URI:urn:uuid:${NF_ID}, DNS:${NF}, DNS:nextgcore-${NF}"
    if [[ "$LOOPBACK" == 1 ]]; then san+=", DNS:localhost, IP Address:127.0.0.1"; fi
    if [[ "${NF_IPS}" != "-" ]]; then
        for ip in ${NF_IPS//,/ }; do san+=", IP Address:${ip}"; done
    fi
    printf '%s' "$san"
}

# Whether <nf>.crt was issued by the current CA and already carries the
# identity its table entry names.
cert_is_current() {
    local NF="$1" text der_hex
    [[ -f "${NF}.crt" && -f "${NF}.key" ]] || return 1
    openssl verify -CAfile ca.crt "${NF}.crt" >/dev/null 2>&1 || return 1
    text="$(openssl x509 -in "${NF}.crt" -noout -text 2>/dev/null)" || return 1
    # The subjectAltName must be exactly this NF's (see generate_nf_cert).
    [[ "$(grep -A1 "Subject Alternative Name" <<<"$text" | tail -1 | sed 's/^ *//')" \
        == "$(expected_san "$NF")" ]] || return 1
    grep -q "TLS Web Client Authentication" <<<"$text" || return 1
    nf_lookup "$NF"
    der_hex="$(openssl x509 -in "${NF}.crt" -outform DER | od -An -v -tx1 | tr -d ' \n')"
    [[ "$der_hex" == *"$(nf_types_der_hex "${NF_TYPE}")"* ]] || return 1
}

generate_nf_cert() {
    local NF="$1" idx ip
    if cert_is_current "$NF"; then
        echo "   ${NF}.crt already current (skipping)"
        return
    fi
    nf_lookup "$NF"
    if [[ -f "${NF}.crt" ]]; then
        echo "   ${NF}.crt does not carry urn:uuid:${NF_ID}, NFTypes ${NF_TYPE} and exactly its SANs, or another CA issued it: re-issuing"
    fi

    {
        cat <<EXTEOF
[v3_nf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = @alt_names
${NFTYPES_OID} = ASN1:SEQUENCE:nf_types
[nf_types]
nfType.1 = IA5STRING:${NF_TYPE}
[alt_names]
URI.1 = urn:uuid:${NF_ID}
DNS.1 = ${NF}
DNS.2 = nextgcore-${NF}
EXTEOF
        idx=1
        if [[ "$LOOPBACK" == 1 ]]; then
            echo "DNS.3 = localhost"
            echo "IP.1 = 127.0.0.1"
            idx=2
        fi
        # Only this NF's own addresses: a certificate naming every NF's
        # address would let any NF pass as any other NF's server.
        if [[ "${NF_IPS}" != "-" ]]; then
            for ip in ${NF_IPS//,/ }; do
                echo "IP.${idx} = ${ip}"; idx=$((idx + 1))
            done
        fi
    } > "${NF}.ext"

    openssl genrsa -out "${NF}.key" ${KEY_BITS} 2>/dev/null
    # A CN-ID, when present, must be one of the subjectAltName values (TS 33.310
    # §6.1.3c.3 NOTE); DNS.1 is the NF's service name.
    openssl req -new \
        -key "${NF}.key" \
        -out "${NF}.csr" \
        -subj "/C=${COUNTRY}/O=${HOME_DOMAIN}/CN=${NF}"
    openssl x509 -req -days ${DAYS} -sha256 \
        -in "${NF}.csr" \
        -CA ca.crt -CAkey ca.key -CAcreateserial \
        -out "${NF}.crt" \
        -extfile "${NF}.ext" \
        -extensions v3_nf 2>/dev/null
    rm -f "${NF}.csr" "${NF}.ext"
    cert_is_current "$NF" || { echo "${NF}.crt was issued without its identity" >&2; exit 1; }
    nf_lookup "$NF"
    echo "   ${NF}.crt (urn:uuid:${NF_ID}, NFTypes ${NF_TYPE})"
}

# Whether <nf>-cca.crt was issued by the current CA for the entry of <nf>.
cca_cert_is_current() {
    local C="$1-cca" text der_hex
    [[ -f "${C}.crt" && -f "${C}.key" ]] || return 1
    openssl verify -CAfile ca.crt "${C}.crt" >/dev/null 2>&1 || return 1
    text="$(openssl x509 -in "${C}.crt" -noout -text 2>/dev/null)" || return 1
    nf_lookup "$1"
    [[ "$(grep -A1 "Subject Alternative Name" <<<"$text" | tail -1 | sed 's/^ *//')" \
        == "URI:urn:uuid:${NF_ID}" ]] || return 1
    der_hex="$(openssl x509 -in "${C}.crt" -outform DER | od -An -v -tx1 | tr -d ' \n')"
    # The extended key usage with id-kp-jwt alone, by its DER: OpenSSL versions name it
    # differently.
    [[ "$der_hex" == *"0603551d25040c300a06082b06010505070325"* ]] || return 1
    [[ "$der_hex" == *"$(nf_types_der_hex "${NF_TYPE}")"* ]] || return 1
}

generate_cca_cert() {
    local C="$1-cca"
    if cca_cert_is_current "$1"; then
        echo "   ${C}.crt already current (skipping)"
        return
    fi
    nf_lookup "$1"
    cat > "${C}.ext" <<EXTEOF
[v3_cca]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = ${JWT_OID}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = URI:urn:uuid:${NF_ID}
${NFTYPES_OID} = ASN1:SEQUENCE:nf_types
[nf_types]
nfType.1 = IA5STRING:${NF_TYPE}
EXTEOF
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
        -pkeyopt ec_param_enc:named_curve -out "${C}.key" 2>/dev/null
    openssl req -new -key "${C}.key" -out "${C}.csr" \
        -subj "/C=${COUNTRY}/O=${HOME_DOMAIN}"
    openssl x509 -req -days ${DAYS} -sha256 -in "${C}.csr" \
        -CA ca.crt -CAkey ca.key -CAcreateserial \
        -out "${C}.crt" -extfile "${C}.ext" -extensions v3_cca 2>/dev/null
    rm -f "${C}.csr" "${C}.ext"
    cca_cert_is_current "$1" || { echo "${C}.crt was issued without its identity" >&2; exit 1; }
    echo "   ${C}.crt (urn:uuid:${NF_ID}, NFTypes ${NF_TYPE}, for signing assertions)"
}

echo ""
echo "==> Generating per-NF certificates"
for NF in "${NF_LIST[@]}"; do
    generate_nf_cert "${NF}"
done
for NF in ${CCA_LIST[@]+"${CCA_LIST[@]}"}; do
    generate_cca_cert "${NF}"
done

rm -f ca.srl
# Keys kept from an earlier run (before the 0600 umask) are tightened too.
chmod 600 ./*.key
# Certificates are public material: the umask made them 0600 too, which a
# container user other than their owner could not read (#1690 review m4).
chmod 644 ./*.crt

echo ""
echo "==> Certificate summary ($(pwd)):"
echo "    CA:          ca.crt  (trust anchor)"
for NF in "${NF_LIST[@]}"; do
    nf_lookup "$NF"
    EXPIRY=$(openssl x509 -noout -enddate -in "${NF}.crt" 2>/dev/null | cut -d= -f2)
    echo "    ${NF}:  ${NF}.crt  ${NF_TYPE} urn:uuid:${NF_ID}  (expires: ${EXPIRY})"
done
echo ""
echo "    To verify an NRF that serves TLS:"
echo "    openssl s_client -connect localhost:7777 -verify_hostname nrf -CAfile ca.crt -verify_return_error < /dev/null"
