#!/bin/bash
# entrypoint.sh pcscf|icscf|scscf|proxy
#
# Fills in the templates from the environment, checks the result, and runs the part.
# `proxy` is the TLS side of the P-CSCF and shares its loopback (the same pod).
#
#   VOICE_REALM         the IMS domain (TS 23.003 clause 13.2)           pcscf icscf scscf
#   VOICE_LISTEN_ADDR   the address that the CSCF listens on             pcscf icscf scscf
#   VOICE_UE_NETS       the pools of the DNN for voice, a,b              all
#   VOICE_CORE_NETS     where the CSCFs are, a,b                         pcscf icscf scscf
#   VOICE_PCSCF_HOST    name or address, default pcscf.$VOICE_REALM      pcscf icscf scscf
#   VOICE_ICSCF_HOST    default icscf.$VOICE_REALM                       pcscf icscf scscf
#   VOICE_SCSCF_HOST    default scscf.$VOICE_REALM; the HSS has the same pcscf icscf scscf
#   VOICE_HSS_HOST      name, default hss.$VOICE_REALM                   icscf scscf
#   VOICE_HSS_PORT      default 3868                                     icscf scscf
#   VOICE_DIAMETER_ID   Origin-Host, default <part>.$VOICE_REALM; the HSS    icscf scscf
#                       takes Cx from the peers that it knows by this name
#   VOICE_DNN           default ims                                      pcscf
#   VOICE_AF_INSTANCE_ID  the NF instance ID in the certificate          pcscf proxy
#   VOICE_SBI_ADDR      the address for the callbacks of the PCF         pcscf proxy
#   VOICE_CALLBACK_HOST the name in the certificate, default pcscf       pcscf
#   VOICE_NRF_URL       https://host:port                                proxy
#   VOICE_NRF_TLS_NAME  the name in the certificate of the NRF, default the    proxy
#                       host of VOICE_NRF_URL
#   VOICE_PCF_URL       https://host:port                                proxy
#   VOICE_TLS_DIR       ca.crt, pcscf.crt and pcscf.key, default /etc/ims/tls  proxy
#   VOICE_RUN_DIR       a directory that may be written, default /tmp/ims  all
#   VOICE_CHECK=true    check only, and end
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROLE="${1:-}"
die() { printf 'entrypoint.sh: %s\n' "$*" >&2; exit 1; }
case "$ROLE" in pcscf|icscf|scscf|proxy) ;; *) die "say pcscf, icscf, scscf or proxy" ;; esac

octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
is_v4() { [[ "$1" =~ ^($octet\.){3}$octet$ ]]; }
# The eight groups of an IPv6 address, or nothing when it is none.
v6_groups() {
  local a="$1" left right g out=() n
  [[ "$a" == *:* && "$a" =~ ^[0-9A-Fa-f:]+$ && "$a" != *:::* && "$a" != *::*::* ]] || return 1
  left="${a%%::*}"; right=""
  [[ "$a" == *::* ]] && right="${a#*::}"
  local l=() r=()
  IFS=: read -ra l <<<"$left"; IFS=: read -ra r <<<"$right"
  n=$((8 - ${#l[@]} - ${#r[@]}))
  if [[ "$a" == *::* ]]; then ((n >= 1)) || return 1; else ((n == 0)) || return 1; fi
  out=(${l[@]+"${l[@]}"}); while ((n-- > 0)); do out+=(0); done; out+=(${r[@]+"${r[@]}"})
  for g in "${out[@]}"; do [[ "$g" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1; done
  echo "${out[@]}"
}
is_v6() { v6_groups "$1" >/dev/null; }
is_name() { [[ ${#1} -le 253 && "$1" =~ ^$label(\.$label)*$ && ! "$1" =~ ^[0-9.]+$ ]]; }
in_uri() { if is_v6 "$1"; then printf '[%s]' "$1"; else printf '%s' "$1"; fi; }

# A network with bits behind its prefix matches nothing in Kamailio: refuse it here.
net() {
  local a="${1%/*}" p="${1##*/}" bits=() g i v=0 size
  [[ "$1" == */* && "$p" =~ ^[0-9]{1,3}$ ]] || return 1
  if is_v4 "$a"; then size=8; IFS=. read -ra bits <<<"$a"; ((p <= 32)) || return 1
  else size=16; read -ra bits <<<"$(v6_groups "$a")"; ((${#bits[@]} == 8 && p <= 128)) || return 1
  fi
  for i in "${!bits[@]}"; do
    g="${bits[$i]}"; if ((size == 16)); then v=$((16#$g)); else v=$((10#$g)); fi
    local keep=$((p - i * size)); ((keep < 0)) && keep=0; ((keep > size)) && keep=$size
    (((v & ((1 << (size - keep)) - 1)) == 0)) || return 1
  done
}

need() { [[ -n "${!1:-}" ]] || die "$1 is not set"; }
host() { is_name "${!1}" || is_v4 "${!1}" || is_v6 "${!1}" || die "$1 is neither a name nor an address"; }
addr() { need "$1"; is_v4 "${!1}" || is_v6 "${!1}" || die "$1 is not an IP address"; }
port() { if ! [[ "${!1}" =~ ^[0-9]{1,5}$ ]] || ((10#${!1} < 1 || 10#${!1} > 65535)); then die "$1 is not a port"; fi; }
nets() {
  local n list=(); need "$1"; IFS=, read -ra list <<<"${!1}"
  [[ ${#list[@]} -gt 0 && "${!1}" != *, ]] || die "$1 is not a list of networks"
  for n in "${list[@]}"; do net "$n" || die "$1: $n is not a network (address of the network/prefix)"; done
}

RUN="${VOICE_RUN_DIR:-/tmp/ims}"
TLS_DIR="${VOICE_TLS_DIR:-/etc/ims/tls}"
for v in RUN TLS_DIR; do [[ "${!v}" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "$v is not a plain path"; done
umask 077
RUN="$RUN/$ROLE"
mkdir -p "$RUN"

SED=()
put() { SED+=(-e "s|@$1@|$2|g"); }
put ROLE "$ROLE"; put RUN "$RUN"; put TLS_DIR "$TLS_DIR"
nets VOICE_UE_NETS; put UE_NETS "$VOICE_UE_NETS"; put UE_NETS_SP "${VOICE_UE_NETS//,/ }"

if [[ "$ROLE" == pcscf || "$ROLE" == proxy ]]; then
  need VOICE_AF_INSTANCE_ID
  [[ "$VOICE_AF_INSTANCE_ID" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || die "VOICE_AF_INSTANCE_ID is not a UUID in lower case"
  put AF_INSTANCE_ID "$VOICE_AF_INSTANCE_ID"
  addr VOICE_SBI_ADDR; put SBI_LISTEN "$(in_uri "$VOICE_SBI_ADDR")"
fi

if [[ "$ROLE" == proxy ]]; then
  for p in NRF PCF; do
    v="VOICE_${p}_URL"; need "$v"; url="${!v%/}"
    [[ "$url" =~ ^(https?)://(\[([0-9A-Fa-f:]+)\]|([A-Za-z0-9.-]+)):([0-9]+)$ ]] || die "$v is not http(s)://host:port"
    scheme="${BASH_REMATCH[1]}"; h="${BASH_REMATCH[3]}${BASH_REMATCH[4]}"; n="${BASH_REMATCH[5]}"
    host h; port n
    put "${p}_AUTHORITY" "$(in_uri "$h"):$n"
    put "${p}_ADDR" "$(in_uri "$h"):$n"
    if [[ "$scheme" == https ]]; then
      if [[ "$p" == NRF && -n "${VOICE_NRF_TLS_NAME:-}" ]]; then h="$VOICE_NRF_TLS_NAME"; host VOICE_NRF_TLS_NAME; fi
      sni=""; if is_name "$h"; then sni=" sni str($h)"; fi
      put "${p}_TLS" "ssl crt $RUN/af.pem ca-file $TLS_DIR/ca.crt verify required verifyhost $h$sni alpn h2 ssl-min-ver TLSv1.2"
    else put "${p}_TLS" "proto h2"
    fi
  done
  for f in ca.crt pcscf.crt pcscf.key; do [[ -r "$TLS_DIR/$f" ]] || die "$TLS_DIR/$f is not readable"; done
  san="$(openssl x509 -in "$TLS_DIR/pcscf.crt" -noout -ext subjectAltName 2>/dev/null)" || die "$TLS_DIR/pcscf.crt is not a certificate"
  # The NRF and the PCF compare the two (TS 33.501 clause 13.1.0).
  grep -qE "URI:urn:uuid:$VOICE_AF_INSTANCE_ID(,|$)" <<<"$san" || die "the certificate does not name VOICE_AF_INSTANCE_ID"
  cat "$TLS_DIR/pcscf.crt" "$TLS_DIR/pcscf.key" > "$RUN/af.pem"
  files=(haproxy.cfg)
else
  need VOICE_REALM; is_name "$VOICE_REALM" || die "VOICE_REALM is not a domain"
  addr VOICE_LISTEN_ADDR; nets VOICE_CORE_NETS
  put REALM "$VOICE_REALM"; put LISTEN "$(in_uri "$VOICE_LISTEN_ADDR")"; put CORE_NETS "$VOICE_CORE_NETS"
  for p in PCSCF ICSCF SCSCF; do
    v="VOICE_${p}_HOST"; d="${p,,}.$VOICE_REALM"; printf -v "$v" '%s' "${!v:-$d}"; host "$v"
    put "${p}_HOST" "$(in_uri "${!v}")"
  done
  files=(common.cfg "$ROLE.cfg")
  if [[ "$ROLE" == pcscf ]]; then
    VOICE_DNN="${VOICE_DNN:-ims}"; is_name "$VOICE_DNN" || die "VOICE_DNN is not a DNN"
    VOICE_CALLBACK_HOST="${VOICE_CALLBACK_HOST:-pcscf}"; host VOICE_CALLBACK_HOST
    put DNN "$VOICE_DNN"; put CALLBACK_HOST "$(in_uri "$VOICE_CALLBACK_HOST")"
    # Kamailio can give the NRF an IPv4 address only.
    if is_v4 "$VOICE_SBI_ADDR"; then put NF_IPV4 "$VOICE_SBI_ADDR"; else SED+=(-e '/@NF_IPV4@/d'); fi
  else
    VOICE_HSS_HOST="${VOICE_HSS_HOST:-hss.$VOICE_REALM}"; is_name "$VOICE_HSS_HOST" || die "VOICE_HSS_HOST is not a name"
    VOICE_HSS_PORT="${VOICE_HSS_PORT:-3868}"; port VOICE_HSS_PORT
    VOICE_DIAMETER_ID="${VOICE_DIAMETER_ID:-$ROLE.$VOICE_REALM}"; is_name "$VOICE_DIAMETER_ID" || die "VOICE_DIAMETER_ID is not a name"
    put HSS_HOST "$VOICE_HSS_HOST"; put HSS_PORT "$VOICE_HSS_PORT"; put DIAMETER_ID "$VOICE_DIAMETER_ID"
    files+=(core-side.cfg cdp.xml)
  fi
fi

# Only the log lines of our own scripts carry this word, which is new at each start.
MARK="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
put MARK "$MARK"
for f in "${files[@]}"; do
  sed "${SED[@]}" "$HERE/templates/$f" > "$RUN/$f"
  if grep -nE '@[A-Z_0-9]+@' "$RUN/$f" >&2; then die "$f has a value that was not filled in"; fi
done

if [[ "$ROLE" == proxy ]]; then
  haproxy -c -q -f "$RUN/haproxy.cfg" || die "haproxy refuses haproxy.cfg"
  [[ "${VOICE_CHECK:-false}" != true ]] || exit 0
  exec haproxy -db -f "$RUN/haproxy.cfg"
fi

# The HSS names the S-CSCF, so the tables of the I-CSCF stay empty. It opens them anyway.
if [[ "$ROLE" == icscf ]]; then
  rm -f "$RUN/icscf.db"
  sqlite3 "$RUN/icscf.db" \
    "CREATE TABLE nds_trusted_domains (id INTEGER PRIMARY KEY, trusted_domain TEXT);
     CREATE TABLE s_cscf (id INTEGER PRIMARY KEY, name TEXT, s_cscf_uri TEXT);
     CREATE TABLE s_cscf_capabilities (id INTEGER PRIMARY KEY, id_s_cscf INTEGER, capability INTEGER);"
fi

kam=(/opt/kamailio/sbin/kamailio -DD -E -m 64 -M 8 -Y "$RUN" -f "$RUN/$ROLE.cfg")
# Before there is any traffic, the whole text of a fault may be shown.
"${kam[@]}" -c > "$RUN/check.txt" 2>&1 || { cat "$RUN/check.txt" >&2; die "Kamailio refuses $ROLE.cfg"; }
[[ "${VOICE_CHECK:-false}" != true ]] || exit 0

# Kamailio writes whole SIP messages, numbers and answers of the PCF into some of its
# lines. So of its own lines only the level and the place in its source are shown. The
# lines of our scripts are shown as they are: they hold fixed text and codes.
exec 3> >(trap '' TERM INT; exec sed -u -nE \
  -e "s/^.*$MARK (.*)\$/$ROLE: \1/p;t" \
  -e "s/^ *[0-9]+\([0-9]+\) (ALERT|BUG|CRITICAL|ERROR|WARNING): ([a-z_0-9<>]+) \[([A-Za-z0-9_\/.-]+:[0-9]+)\]:.*\$/$ROLE: \1 \2 \3/p")
filter=$!
"${kam[@]}" >&3 2>&3 &
pid=$!
exec 3>&-
trap 'kill -TERM "$pid" 2>/dev/null || true' TERM INT
rc=0; wait "$pid" || rc=$?
while kill -0 "$pid" 2>/dev/null; do rc=0; wait "$pid" || rc=$?; done
wait "$filter" || true
exit "$rc"
