#!/usr/bin/env bash
# compose-tls-init.sh — the certificate source of the compose stacks (#1617).
#
# Run by each stack's one-shot `sbi-tls` service, as root, before any NF:
#
#   1. generate-dev-certs.sh issues the dev PKI into /pki, a volume only this
#      service mounts. The CA key never leaves it. Re-running keeps every
#      certificate that is still current (the generator's own rule), so a
#      `docker compose up` after a `down` (without -v) reuses the same PKI.
#   2. Every directory mounted under /tls is one NF's volume, named after its
#      nf-identities.txt row: /tls/<name> gets ca.crt, <name>.crt (0444) and
#      <name>.key (0400), the key owned by the user that NF's container runs as
#      and by nobody else's. The NF mounts only its own volume, read-only, at
#      /etc/nextgcore/certs. One NF's container cannot read another's key.
#
# The owner of a key is the image's `nextgcore` user unless SBI_TLS_OWNERS
# names another uid for that volume: "name=uid[:gid] name=uid[:gid] ..."
# (a nextgsim sidecar that drops to its own uid, for example).
#
# A directory under /tls with no row in the table fails the run, so a typo in
# a compose file stops the stack instead of starting an NF without its
# certificate.
#
# SBI_TLS_IDS="name=nfInstanceId name=nfInstanceId ..." gives this stack its own
# ID for those rows (#2331): the certificate names it instead of the row's, and
# the NF's compose service pins the same value. An NF instance ID is unique in
# the network (TS 29.510), and an AMF releases a PDU session on its SMF's word
# (#2312), so each stack runs its SMF under its own ID. A name with no row, a
# name given twice, an ID another row of the table holds (or two names given
# one ID), or an ID that is not a lower-case UUID version 4, fails the run,
# before anything is issued (#2412 m1).
#
# SBI_TLS_NET=<a.b.c> moves the table's 172.23.0.0/24 addresses (the IP SANs
# of the base stack's NFs) to a.b.c.0/24, for a stack whose network is not
# 172.23.0.0/24 (docker-compose.demo-n2ho.yml's DEMO_N2HO_NET, #2337). Unset or
# 172.23.0, the table is used as it is. Not three octets: the run fails.
#
# compose-tls-init.sh --print-table prints the identity table with
# SBI_TLS_IDS and SBI_TLS_NET applied, or the refusal, and exits; it issues
# nothing (test-compose-tls-init.sh). Runs under bash 3.2 too.
set -euo pipefail

SRC="${SBI_TLS_SRC:-/opt/sbi-tls}"
PKI="${SBI_TLS_PKI:-/pki}"
OUT="${SBI_TLS_OUT:-/tls}"

# own_id <row>: the nfInstanceId SBI_TLS_IDS gives <row>, or nothing.
own_id() {
    local entry
    for entry in ${SBI_TLS_IDS:-}; do
        if [[ "${entry%%=*}" == "$1" ]]; then
            printf '%s' "${entry#*=}"
            return
        fi
    done
}

# The identity table with SBI_TLS_IDS applied, on stdout. Exits 1 on an entry
# that is malformed, names a row twice or names no row, and on an ID two rows
# would hold: an NF instance ID is unique in the network (TS 29.510), and a
# second certificate naming it would let that NF act as the first (#2412 m1).
# No associative arrays, so bash 3.2 runs it too.
stack_table() {
    local entry name line id lid held addrs seen=" " used=" " ids=" "
    local net="${SBI_TLS_NET:-172.23.0}" octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    if ! [[ "$net" =~ ^$octet\.$octet\.$octet$ ]]; then
        echo "sbi-tls: SBI_TLS_NET '$net' is not the first three octets of a /24 (a.b.c)" >&2
        exit 1
    fi
    for entry in ${SBI_TLS_IDS:-}; do
        name="${entry%%=*}"
        if [[ "$entry" != *=* || -z "$name" || -z "${entry#*=}" || "$name" == *" "* ]]; then
            echo "sbi-tls: SBI_TLS_IDS entry '$entry' is not <row>=<nfInstanceId>" >&2
            exit 1
        fi
        if [[ "$seen" == *" $name "* ]]; then
            echo "sbi-tls: SBI_TLS_IDS names $name twice" >&2
            exit 1
        fi
        seen="$seen$name "
    done
    while IFS= read -r line; do
        read -r -a f <<<"$line"
        if [[ ${#f[@]} -ge 3 && "${f[0]}" != \#* ]]; then
            id="$(own_id "${f[0]}")"
            addrs="${f[3]:-}"
            if [[ "$net" != 172.23.0 && ",$addrs" == *,172.23.0.* ]]; then
                addrs="$(printf '%s' ",$addrs" | sed "s/,172\.23\.0\./,$net./g")"
                addrs="${addrs#,}"
            fi
            if [[ -n "$id" || "$addrs" != "${f[3]:-}" ]]; then
                [[ -n "$id" ]] && used="$used${f[0]} " || id="${f[2]}"
                printf '%s %s %s %s\n' "${f[0]}" "${f[1]}" "$id" "$addrs"
            else
                id="${f[2]}"
                printf '%s\n' "$line"
            fi
            # ids: " <lower-case id>=<row> ..." for every row so far.
            lid="$(printf '%s' "$id" | tr 'A-F' 'a-f')"
            if [[ "$ids" == *" $lid="* ]]; then
                held="${ids#* "$lid="}"
                echo "sbi-tls: rows ${held%% *} and ${f[0]} would both name urn:uuid:$id (with SBI_TLS_IDS=\"$SBI_TLS_IDS\"); an NF instance ID is unique in the network (TS 29.510), so give each row its own" >&2
                exit 1
            fi
            ids="$ids$lid=${f[0]} "
        else
            printf '%s\n' "$line"
        fi
    done < "$SRC/nf-identities.txt"
    for name in $seen; do
        if [[ "$used" != *" $name "* ]]; then
            echo "sbi-tls: SBI_TLS_IDS names $name, which has no row in nf-identities.txt" >&2
            exit 1
        fi
    done
}

if [[ "${1:-}" == --print-table ]]; then
    stack_table
    exit 0
fi

TABLE="$SRC/nf-identities.txt"
if [[ -n "${SBI_TLS_IDS:-}" || -n "${SBI_TLS_NET:-}" ]]; then
    TABLE="$(mktemp)"
    trap 'rm -f "$TABLE"' EXIT
    stack_table > "$TABLE"
    [[ -z "${SBI_TLS_IDS:-}" ]] || echo "sbi-tls: this stack's own nfInstanceIds: $SBI_TLS_IDS"
    [[ "${SBI_TLS_NET:-172.23.0}" == 172.23.0 ]] || echo "sbi-tls: addresses on $SBI_TLS_NET.0/24 instead of 172.23.0.0/24"
fi

# generate-dev-certs.sh refuses an ID that is not a lower-case UUID version 4.
bash "$SRC/generate-dev-certs.sh" --ids "$TABLE" --out "$PKI" >/dev/null

default_owner="$(id -u nextgcore):$(id -g nextgcore)"
owner_of() {
    local name="$1" entry
    for entry in ${SBI_TLS_OWNERS:-}; do
        if [[ "${entry%%=*}" == "$name" ]]; then
            local o="${entry#*=}"
            [[ "$o" == *:* ]] || o="$o:$o"
            printf '%s' "$o"
            return
        fi
    done
    printf '%s' "$default_owner"
}

# put SRC DEST MODE OWNER
put() {
    if cmp -s "$1" "$2" && [[ "$(stat -c '%a %u:%g' "$2")" == "${3#0} $4" ]]; then
        return
    fi
    install -m "$3" -o "${4%%:*}" -g "${4#*:}" "$1" "$2.new"
    mv -f "$2.new" "$2"
}

n=0
for dir in "$OUT"/*/; do
    [[ -d "$dir" ]] || continue
    name="$(basename "$dir")"
    if [[ ! -f "$PKI/$name.crt" || ! -f "$PKI/$name.key" ]]; then
        echo "sbi-tls: /tls/$name has no row in nf-identities.txt (no $name.crt)" >&2
        exit 1
    fi
    owner="$(owner_of "$name")"
    # Only this NF's files: anything else in its volume (a renamed row) goes.
    find "$dir" -mindepth 1 -maxdepth 1 \
        ! -name ca.crt ! -name "$name.crt" ! -name "$name.key" -exec rm -rf {} +
    # compose re-runs this service on every `up`, possibly while the NFs run:
    # an unchanged file is left alone, a changed one replaced in one rename.
    put "$PKI/ca.crt" "$dir/ca.crt" 0444 0:0
    put "$PKI/$name.crt" "$dir/$name.crt" 0444 0:0
    put "$PKI/$name.key" "$dir/$name.key" 0400 "$owner"
    chown root:root "$dir"
    chmod 0755 "$dir"
    echo "sbi-tls: $name: $name.crt, $name.key (owner $owner, 0400), ca.crt"
    n=$((n + 1))
done
[[ "$n" -gt 0 ]] || { echo "sbi-tls: no NF volume mounted under $OUT" >&2; exit 1; }
echo "sbi-tls: $n NF certificate volumes ready"
