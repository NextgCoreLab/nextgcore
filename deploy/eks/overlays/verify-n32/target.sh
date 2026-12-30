#!/usr/bin/env bash
# The home NF `udm` of verify-n32 (sepp.yaml): target.sh PORT LOCATION.
#
# The SBI is HTTP/2 over TLS, and no NF of the core redirects or tells what it got. So
# openssl does TLS (client certificate required, ALPN h2) and this script the few HTTP/2
# frames (RFC 9113) of one request per connection. It logs
#
#   [target] request: <n> bytes sha256=<hash of the body>
#
# and before the hash, for a multipart body, parts=<hash of the body without its
# delimiters>, as a SEPP in PRINS mode writes a new boundary; then, if URIs are in the body,
#
#   [target] uris: <scheme, host and port of each>
#
# and answers by the text in the body: redirect-307 and redirect-308 with that status and
# LOCATION, anything else with 204. The headers of the request are not read.
set -uo pipefail
PORT="${1:?}" LOCATION="${2:?}"
PKI="${PKI:-/etc/nextgcore/pki}" WORK="${WORK:-/work}"
cd "${WORK}" || exit 1
server=""
trap '[[ -z "${server}" ]] || kill "${server}" 2>/dev/null; exit 0' TERM INT

# frame TYPE FLAGS STREAM PAYLOAD: one frame, all in hexadecimal.
frame() { printf '%06x%s%s%08x%s' $((${#4} / 2)) "$1" "$2" "$3" "$4"; }
hex() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }
# field NAME-INDEX VALUE: a literal header field with a name of the static table (RFC
# 7541 §6.2.2, Appendix A), its value below 127 bytes.
field() { printf '%s%02x%s' "$1" "${#2}" "$(hex "$2")"; }

# complete: whether the request in `got` is, then its STREAM, and its body in `body`.
complete() {
  local b at=24 len type flags
  # shellcheck disable=SC2207  # numbers
  b=($(od -An -v -tu1 got))
  : >body
  while ((at + 9 <= ${#b[@]})); do
    len=$((b[at] << 16 | b[at + 1] << 8 | b[at + 2])) type=${b[at + 3]} flags=${b[at + 4]}
    STREAM=$(((b[at + 5] & 127) << 24 | b[at + 6] << 16 | b[at + 7] << 8 | b[at + 8]))
    at=$((at + 9))
    ((at + len <= ${#b[@]})) || return 1
    ((type != 0 || len == 0)) || tail -c +$((at + 1)) got | head -c "${len}" >>body
    # DATA or HEADERS with END_STREAM.
    if ((type <= 1 && flags & 1)); then return 0; fi
    at=$((at + len))
  done
  return 1
}

# parts: " parts=<hash>" of a multipart body.
parts() {
  local mark="" at=0 next
  IFS= read -r mark <body 2>/dev/null
  mark="${mark%$'\r'}"
  [[ "${mark}" == --?* ]] || return 0
  printf ' parts=%s' "$({
    # shellcheck disable=SC2013  # numbers
    for next in $(LC_ALL=C grep -aboF -e "${mark}" body | cut -d: -f1); do
      ((next == at)) || tail -c +$((at + 1)) body | head -c $((next - at))
      at=$((next + ${#mark}))
    done
    tail -c +$((at + 1)) body
  } | openssl dgst -sha256 -r | cut -d' ' -f1)"
}

answer() {
  local status=204 headers
  if grep -aq redirect-307 body; then status=307; elif grep -aq redirect-308 body; then status=308; fi
  headers="$(field 08 "${status}")"
  [[ "${status}" == 204 ]] || headers+="$(field 0f1f "${LOCATION}")"
  # SETTINGS, its acknowledgement, HEADERS with END_STREAM and END_HEADERS, and GOAWAY:
  # the next request has a new connection.
  # shellcheck disable=SC2059,SC2001  # the escapes are the bytes
  printf "$(sed 's/../\\x&/g' <<<"$(frame 04 00 0 '')$(frame 04 01 0 '')$(frame 01 05 "${STREAM}" "${headers}")$(
    frame 07 00 0 "$(printf '%08x%08x' "${STREAM}" 0)")")"
}

rm -f in; mkfifo in || exit 1
exec 3<>in
echo "[target] listening on ${PORT}"
while :; do
  : >got
  openssl s_server -accept "127.0.0.1:${PORT}" -naccept 1 -quiet -alpn h2 -cert "${PKI}/udm.crt" -key "${PKI}/udm.key" \
    -CAfile "${PKI}/home-ca.crt" -Verify 1 -verify_return_error <in >got 2>err &
  server=$!
  answered=0
  while kill -0 "${server}" 2>/dev/null; do
    if ((answered == 0)) && [[ -s got ]] && complete; then
      echo "[target] request: $(wc -c <body | tr -d ' ') bytes$(parts) sha256=$(openssl dgst -sha256 -r body | cut -d' ' -f1)"
      uris="$(grep -aoE 'https?://[^/"]+' body | xargs)"
      [[ -z "${uris}" ]] || echo "[target] uris: ${uris}"
      answer >&3
      answered=1
    elif ((answered > 0 && ++answered > 20)); then
      kill "${server}"   # the client keeps the connection
    fi
    sleep 0.1
  done
  wait "${server}" 2>/dev/null
  # A port that cannot be opened, or a refused client.
  ((answered > 0)) || { echo "[target] no request: $(tail -n 1 err)"; sleep 0.5; }
done
