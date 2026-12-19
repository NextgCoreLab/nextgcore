#!/usr/bin/env bash
# check-demo-nets.sh: every compose demo stack runs on /24s of its own (#2337).
#
# Each demo stack below takes its networks' /24s from variables (the first three
# octets, a.b.c; unset, the defaults, the base stack's 172.23.0.0/24 for core),
# and its `configs` service renders the configs its services read onto them
# (compose-render-configs.sh). With two copies of every stack modelled at once,
# each with its own project name, /24s and image tag
# (docker compose -p <stack>-<a|b> config), this fails unless:
#
#   1. no model names a default /24 or an address on it (172.23.0.x, or the
#      stack's other defaults: d443a's 10.60.0.x, d445a's 10.46.0.x, d443f's
#      10.61.0.x and 10.62.0.x), the configs service's command aside (it names
#      the /24s it moves);
#   2. no two models share a project, network or volume name, or a subnet;
#      each network is on one of its copy's /24s (<net>.0/24, gateway <net>.1),
#      and so is every static address;
#   3. every nextgcore-rust/ and nextgsim- image is at its copy's tag;
#   4. sbi-tls issues the certificates on the copy's core /24: SBI_TLS_NET is
#      set to it, and certs/compose-tls-init.sh --print-table under it names
#      no 172.23.0.x;
#   5. what the copy's configs service renders (its command, run here on this
#      checkout's files) names no default /24's address, and every file under
#      /etc/ that a service's entrypoint or command names in a rendered volume
#      is rendered;
#   6. every host file a service bind-mounts names no default /24's address
#      outside a comment (a script the stack does not render takes its
#      addresses from the environment);
#   7. an override adds no route off the host: every network of its merged
#      model is `internal`;
# and, unset, each stack is on its default /24s.
#
# A file that overrides another stack's (`x-nextg-overlay-of: <file>`: d442a on
# n2ho, nextgsim#469; d442s on d442a, nextgsim#451) is modelled merged with the
# whole chain, bottom first, with the bottom stack's variables. A chain that
# names a missing file or loops fails the check.
#
# Usage: check-demo-nets.sh [--self-test] [--dir DIR] [STACK ...]
#   STACK   n2ho, d443a, d445a, d443f, d442a or d442s (default: all six)
#   --dir   the docker/rust directory (default: this script's)
#   --self-test   run the check on planted mistakes, one at a time, each must
#                 fail it, then on the files as they are, which must pass
# Needs docker compose (config only: nothing runs), jq and nextgsim's config/
# (NEXTGSIM_DIR, default ../../../nextgsim). Runs under bash 3.2 too.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# stack_vars <stack>: its variables, core's first, each VAR=default.
stack_vars() {
    case "$1" in
        n2ho) echo "DEMO_N2HO_NET=172.23.0" ;;
        d442a | d442s) echo "DEMO_N2HO_NET=172.23.0" ;;
        d443a) echo "DEMO_D443A_NET=172.23.0 DEMO_D443A_DN_NET=10.60.0" ;;
        d445a) echo "DEMO_D445A_NET=172.23.0 DEMO_D445A_FL_NET=10.46.0" ;;
        d443f) echo "DEMO_D443F_NET=172.23.0 DEMO_D443F_DN_A_NET=10.61.0 DEMO_D443F_DN_B_NET=10.62.0" ;;
        *) return 1 ;;
    esac
}
ALL_STACKS="n2ho d443a d445a d443f d442a d442s"

# overlay_chain <dir> <file>: the files `docker compose -f` takes for <file>,
# the bottom of its x-nextg-overlay-of chain first, one a line. Fails, naming
# the file, on a missing file or a loop.
overlay_chain() {
    local dir="$1" f="$2" chain="" seen="|" base
    while :; do
        [[ -f "${dir}/${f}" ]] || { echo "x-nextg-overlay-of names a missing ${f}" >&2; return 1; }
        case "${seen}" in *"|${f}|"*) echo "x-nextg-overlay-of loops at ${f}" >&2; return 1 ;; esac
        seen="${seen}${f}|"
        chain="${f}${chain:+
${chain}}"
        base="$(sed -n 's/^x-nextg-overlay-of: *//p' "${dir}/${f}")"
        [[ -n "${base}" ]] || break
        f="${base}"
    done
    printf '%s\n' "${chain}"
}

# The default /24s of every stack, as one ERE: an address on one of them, or
# the /24 itself (a.b.c, as a variable's value).
default_re() {
    local s v d alts=""
    for s in ${ALL_STACKS}; do
        for v in $(stack_vars "${s}"); do
            d="$(printf '%s' "${v#*=}" | sed 's/\./\\./g')"
            case "|${alts}|" in *"|${d}|"*) ;; *) alts="${alts:+${alts}|}${d}" ;; esac
        done
    done
    printf '(^|[^0-9.])(%s)(\\.[0-9]|[^.0-9]|$)' "${alts}"
}

# check DIR WORK STACK...: the checks above, in the scratch directory WORK.
fail=0
err() { echo "check-demo-nets: $*" >&2; fail=1; }
check() {
    local dir="$1" T="$2"; shift 2
    local stacks="$*" k=0 s copy v i nets net model sub gw n svc addr img
    fail=0
    local sim="${NEXTGSIM_DIR:-${dir}/../../../nextgsim}"
    [[ -d "${sim}/config" ]] || { echo "check-demo-nets: no ${sim}/config (NEXTGSIM_DIR)" >&2; return 2; }
    sim="$(cd "${sim}" && pwd)"
    local re; re="$(default_re)"
    rm -rf "${T:?}"/*; : >"${T}/names"; : >"${T}/subnets"; : >"${T}/reads"; : >"${T}/copies"

    for s in ${stacks}; do
        k=$((k + 1))
        local file="${dir}/docker-compose.demo-${s}.yml" fargs=() chain f
        [[ -f "${file}" ]] || { err "${s}: no ${file}"; continue; }
        # An override after the files it overrides (x-nextg-overlay-of, followed).
        chain="$(overlay_chain "${dir}" "${file##*/}" 2>&1)" || { err "${s}: ${chain}"; continue; }
        while IFS= read -r f; do fargs+=(-f "${dir}/${f}"); done <<<"${chain}"
        local profiles=()
        while IFS= read -r p; do [[ -z "${p}" ]] || profiles+=(--profile "${p}"); done \
            < <(NEXTGSIM_DIR="${sim}" docker compose "${fargs[@]}" config --profiles)
        for copy in a b d; do
            # Each copy's /24s: 10.(77+i).(10k+1 or 2) for its i-th variable; d unset.
            nets="" ; local envs=() unset=() i=0
            for v in $(stack_vars "${s}"); do
                unset+=(-u "${v%%=*}")
                if [[ "${copy}" == d ]]; then net="${v#*=}"
                else net="10.$((77 + i)).$((10 * k + $([[ ${copy} == a ]] && echo 1 || echo 2)))"
                     envs+=("${v%%=*}=${net}"); fi
                nets="${nets:+${nets} }${net}"; i=$((i + 1))
            done
            model="${T}/${s}-${copy}.json"
            if [[ "${copy}" == d ]]; then
                env "${unset[@]}" NEXTGSIM_DIR="${sim}" docker compose "${fargs[@]}" \
                    ${profiles[@]+"${profiles[@]}"} config --format json >"${model}" \
                    || { err "${s}: docker compose config failed (unset)"; continue; }
                subnets="$(jq -r '[.networks[].ipam.config[]? | .subnet] | sort | join(" ")' "${model}")"
                local want=""; for net in ${nets}; do want="${want:+${want} }${net}.0/24"; done
                # shellcheck disable=SC2086  # one /24 a word
                want="$(printf '%s\n' ${want} | sort | xargs)"
                [[ "${subnets}" == "${want}" ]] || err "${s}, unset: on ${subnets}, not the defaults ${want}"
                continue
            fi
            env "${envs[@]}" NEXTGCORE_TAG="t${copy}${k}" NEXTGSIM_TAG="t${copy}${k}" \
                NEXTGSIM_DIR="${sim}" docker compose -p "${s}-${copy}" "${fargs[@]}" \
                ${profiles[@]+"${profiles[@]}"} config --format json >"${model}" \
                || { err "${s}-${copy}: docker compose config failed"; continue; }
            echo "${s}-${copy}: ${envs[*]}" >>"${T}/copies"
            # 1. no default /24's address (the configs command names the ones it moves)
            if jq 'del(.services.configs.command)' "${model}" | grep -nE "${re}" >"${T}/hits"; then
                err "${s}-${copy} (${envs[*]}) still names a default /24's address:"
                sed 's/^/    /' "${T}/hits" >&2
            fi
            # 2. names, subnets, addresses
            jq -r --arg m "${s}-${copy}" '.name, (.networks // {} | .[].name), (.volumes // {} | .[].name)
                | "\(.) \($m)"' "${model}" >>"${T}/names"
            jq -r --arg m "${s}-${copy}" '.networks // {} | to_entries[] | .key as $n
                | .value.ipam.config[]? | "\(.subnet) \(.gateway) \($n) \($m)"' "${model}" >>"${T}/subnets"
            while read -r sub gw n _; do
                local on=0
                for net in ${nets}; do [[ "${sub} ${gw}" == "${net}.0/24 ${net}.1" ]] && on=1; done
                [[ ${on} == 1 ]] || err "${s}-${copy}: network ${n} is on ${sub} (gateway ${gw}), not one of ${nets}"
            done < <(grep " ${s}-${copy}\$" "${T}/subnets")
            while read -r svc addr; do
                local on=0
                for net in ${nets}; do [[ "${addr}" == "${net}".* ]] && on=1; done
                [[ ${on} == 1 ]] || err "${s}-${copy}: ${svc} is at ${addr}, not on ${nets}"
            done < <(jq -r '.services | to_entries[] | .key as $s | .value.networks // {}
                            | .[] | .ipv4_address // empty | "\($s) \(.)"' "${model}")
            # 3. image tags
            while read -r svc img; do
                [[ "${img}" == *":t${copy}${k}" ]] || err "${s}-${copy}: ${svc} runs ${img}, not at tag t${copy}${k}"
            done < <(jq -r '.services | to_entries[] | "\(.key) \(.value.image // "")"' "${model}" \
                     | awk '$2 ~ /^(nextgcore-rust\/|nextgsim-)/')
            # 4. certificates
            net="${nets%% *}"
            local tls; tls="$(jq -r '.services["sbi-tls"].environment.SBI_TLS_NET // ""' "${model}")"
            if [[ "${tls}" != "${net}" ]]; then
                err "${s}-${copy}: sbi-tls has SBI_TLS_NET='${tls}', not ${net}: its certificates would name 172.23.0.x"
            elif SBI_TLS_SRC="${dir}/certs" SBI_TLS_NET="${tls}" "${BASH}" "${dir}/certs/compose-tls-init.sh" \
                    --print-table >"${T}/table" 2>&1; then
                grep -E '(^|[^0-9.])172\.23\.0\.' "${T}/table" >"${T}/hits" \
                    && { err "${s}-${copy}: the certificate table still names 172.23.0.x:"; sed 's/^/    /' "${T}/hits" >&2; }
            else
                err "${s}-${copy}: compose-tls-init.sh --print-table failed: $(cat "${T}/table")"
            fi
            # 5. what the configs service renders
            local out="${T}/render/${s}-${copy}" args=() a
            if [[ "$(jq -r '.services.configs // empty | .entrypoint[-1]' "${model}")" != */compose-render-configs.sh ]]; then
                err "${s}-${copy}: no configs service running compose-render-configs.sh"
            else
                jq -r '.services.configs.volumes[] | "\(.type) \(.source) \(.target)"' "${model}" >"${T}/cmounts"
                while IFS= read -r a; do
                    while read -r ty src tgt; do
                        if [[ "${a}" == "${tgt}" || "${a}" == "${tgt}/"* ]]; then
                            if [[ "${ty}" == bind ]]; then a="${src}${a#"${tgt}"}"
                            else a="${out}/${src}${a#"${tgt}"}"; mkdir -p "${out}/${src}"; fi
                            break
                        fi
                    done <"${T}/cmounts"
                    args+=("${a}")
                done < <(jq -r '.services.configs.command[]' "${model}")
                if ! "${BASH}" "${dir}/compose-render-configs.sh" "${args[@]}" >"${T}/rlog" 2>&1; then
                    err "${s}-${copy}: the configs service's command fails: $(cat "${T}/rlog")"
                elif grep -rnE "${re}" "${out}" >"${T}/hits"; then
                    err "${s}-${copy}: its rendered configs still name a default /24's address:"
                    sed 's/^/    /' "${T}/hits" >&2
                fi
                # Each /etc/ path a service names, in a volume the configs service fills.
                while read -r svc path; do
                    local hit=""
                    while read -r src tgt; do
                        if [[ "${path}" == "${tgt}/"* ]] && grep -q " ${src} " <(sed 's/$/ /' "${T}/cmounts"); then
                            hit="${src}"; [[ -f "${out}/${src}/${path#"${tgt}"/}" ]] \
                                || err "${s}-${copy}: ${svc} reads ${path}, which the configs service does not render into ${src}"
                        fi
                    done < <(jq -r --arg s "${svc}" '.services[$s].volumes[]? | select(.type == "volume")
                                                     | "\(.source) \(.target)"' "${model}")
                    [[ -z "${hit}" ]] || echo "${svc} ${path} ${hit}" >>"${T}/reads"
                done < <(jq -r '.services | to_entries[] | select(.key != "configs") | .key as $s
                                | ((.value.entrypoint // []) + (.value.command // [])) | .[]
                                | scan("/etc/[A-Za-z0-9_./-]*[A-Za-z0-9_-]") | "\($s) \(.)"' "${model}" | sort -u)
            fi
            # 6. bind-mounted host files
            while read -r svc src; do
                [[ -e "${src}" ]] || { err "${s}-${copy}: ${svc} bind-mounts ${src}, which does not exist"; continue; }
                if grep -rnIE "${re}" "${src}" | grep -vE '^([^:]*:)?[0-9]+:[[:space:]]*(#|//)' >"${T}/hits"; then
                    err "${s}-${copy}: ${svc} bind-mounts ${src}, which names a default /24's address (render it, or take it from the environment):"
                    sed 's/^/    /' "${T}/hits" >&2
                fi
            done < <(jq -r '.services | to_entries[] | select(.key != "configs" and .key != "sbi-tls") | .key as $s
                            | .value.volumes[]? | select(.type == "bind") | "\($s) \(.source)"' "${model}" | sort -u)
            # 7. an override's networks (a chain of more than one file)
            if [[ ${#fargs[@]} -gt 2 ]]; then
                jq -r '.networks // {} | to_entries[] | select(.value.internal != true) | .key' "${model}" >"${T}/hits"
                [[ ! -s "${T}/hits" ]] \
                    || err "${s}-${copy}: networks not internal (a route off the host): $(tr '\n' ' ' <"${T}/hits")"
            fi
        done
    done
    local dup
    dup="$(awk '{print $1}' "${T}/names" | sort | uniq -d | tr '\n' ' ')"
    [[ -z "${dup}" ]] || err "two copies share these names: ${dup% }"
    dup="$(awk '{print $1}' "${T}/subnets" | sort | uniq -d | tr '\n' ' ')"
    [[ -z "${dup}" ]] || err "two networks share these subnets: ${dup% }"
    if [[ ${fail} == 0 ]]; then
        sed 's/^/check-demo-nets: ok /' "${T}/copies"
        echo "check-demo-nets: ${stacks// /, }: two copies each, no shared name, subnet or tag, no default /24" \
             "left ($(wc -l <"${T}/reads" | tr -d ' ') rendered files read); unset, each on its defaults"
    fi
    return "${fail}"
}

# shellcheck disable=SC2016  # the plants are python, ${...} is compose's
self_test() {
    local rc bad=0 T="${WORK}/self"
    # A copy of docker/rust whose compose files can be edited: the rest linked.
    mkdir -p "${T}/docker/rust" "${T}/work"
    ln -s "${HERE}/../../docs" "${T}/docs"
    for f in "${HERE}"/* ; do
        case "${f##*/}" in docker-compose.demo-*.yml) ;; *) ln -s "${f}" "${T}/docker/rust/${f##*/}" ;; esac
    done
    local sim="${NEXTGSIM_DIR:-${HERE}/../../../nextgsim}"
    export NEXTGSIM_DIR; NEXTGSIM_DIR="$(cd "${sim}" && pwd)"
    reset() { cp "${HERE}"/docker-compose.demo-*.yml "${T}/docker/rust/"; }
    # plant <stack> <python expression on s> <expected message> <name>
    plant() {
        local stack="$1" expr="$2" want="$3" name="$4" f="${T}/docker/rust/docker-compose.demo-$1.yml"
        reset
        python3 -c 'import sys
p = sys.argv[1]; s = open(p).read(); n = eval(sys.argv[2])
assert n != s, "the plant changed nothing"
open(p, "w").write(n)' "${f}" "${expr}" || { echo "FAIL ${name}: could not plant"; bad=1; return; }
        rc=0; check "${T}/docker/rust" "${T}/work" "${stack}" >"${T}/out" 2>&1 || rc=$?
        if [[ ${rc} == 1 ]] && grep -qF -- "${want}" "${T}/out"; then echo "ok   ${name}"
        else echo "FAIL ${name} (rc ${rc}, wanted: ${want})"; sed 's/^/     | /' "${T}/out"; bad=1; fi
    }
    plant n2ho 's.replace("      UDM_SBI_PORT: \"7777\"\n", "      UDM_SBI_PORT: \"7777\"\n      PLANTED: 172.23.0.9\n", 1)' \
        "still names a default /24's address" "a literal 172.23.0.9 in a service's environment"
    plant d443a 's.replace("        - subnet: ${DEMO_D443A_DN_NET:-10.60.0}.0/24", "        - subnet: 10.60.0.0/24", 1)' \
        "still names a default /24's address" "d443a's dn subnet written as 10.60.0.0/24"
    plant n2ho 's.replace("      SBI_TLS_NET: ${DEMO_N2HO_NET:-172.23.0}\n", "", 1)' \
        "sbi-tls has SBI_TLS_NET=''" "n2ho's SBI_TLS_NET line removed"
    plant d445a 's.replace("      SBI_TLS_NET: ${DEMO_D445A_NET:-172.23.0}\n", "      SBI_TLS_NET: 172.23.0\n", 1)' \
        "sbi-tls has SBI_TLS_NET='172.23.0'" "d445a's SBI_TLS_NET pinned to 172.23.0"
    plant d443a 's.replace("      - configs-d443a:/etc/d443a:ro\n    networks:\n      core:\n        ipv4_address: ${DEMO_D443A_NET:-172.23.0}.100", "      - ./configs/demo-d443a/gnb.yaml:/etc/d443a/gnb.yaml:ro\n    networks:\n      core:\n        ipv4_address: ${DEMO_D443A_NET:-172.23.0}.100", 1)' \
        "gnb bind-mounts" "d443a's gNB bind-mounting its gnb.yaml, not the rendered one"
    plant d445a 's.replace("/etc/nextgcore/nef.yaml >/tmp/nef.yaml", "/etc/nextgcore/nef.yaml.in >/tmp/nef.yaml", 1)' \
        "nef reads /etc/nextgcore/nef.yaml.in, which the configs service does not render" "d445a's nefd reading a file the configs service does not render"
    plant d445a 's.replace("      - /src/d445a/nef.yaml\n", "", 1)' \
        "which the configs service does not render" "d445a's configs service not rendering nef.yaml"
    plant d443a 's.replace("  configs-d443a:\n", "  configs-d443a:\n    name: d443a-configs\n", 1)' \
        "two copies share these names: d443a-configs" "a volume with a fixed name"
    plant d445a 's.replace("${NEXTGSIM_IMAGE_PREFIX:-nextgsim}-gnb:${NEXTGSIM_TAG:-latest}", "nextgsim-gnb:rb-slot4", 1)' \
        "gnb runs nextgsim-gnb:rb-slot4" "a hard-coded image tag"
    plant n2ho 's.replace("      - ${DEMO_N2HO_NET:-172.23.0}\n      - /out/5gc", "      - 172.23.0\n      - /out/5gc", 1)' \
        "its rendered configs still name a default /24's address" "n2ho's configs service rendering onto 172.23.0"
    plant d443a 's.replace("      EAS_CORE_NET: ${DEMO_D443A_NET:-172.23.0}\n", "      EAS_CORE_NET: 172.23.0\n", 1)' \
        "still names a default /24's address" "an EAS's core /24 pinned to 172.23.0"
    plant d442a 's.replace("x-nextg-overlay-of: docker-compose.demo-n2ho.yml\n", "", 1)' \
        "docker compose config failed" "d442a without its x-nextg-overlay-of line (rendered alone)"
    plant d442a 's.replace("        ipv4_address: ${DEMO_N2HO_NET:-172.23.0}.40", "        ipv4_address: 172.23.0.40", 1)' \
        "still names a default /24's address" "d442a's senf at a literal 172.23.0.40"
    plant d442a 's + "\nnetworks:\n  core:\n    internal: false\n"' \
        "networks not internal" "d442a making n2ho's core network routable"
    plant d442s 's.replace("x-nextg-overlay-of: docker-compose.demo-d442a.yml\n", "", 1)' \
        "docker compose config failed" "d442s without its x-nextg-overlay-of line (rendered alone)"
    plant d442s 's.replace("x-nextg-overlay-of: docker-compose.demo-d442a.yml\n", "x-nextg-overlay-of: docker-compose.demo-d442s.yml\n", 1)' \
        "x-nextg-overlay-of loops at docker-compose.demo-d442s.yml" "d442s naming itself as its base"
    plant d442s 's + "\nnetworks:\n  core:\n    internal: false\n"' \
        "networks not internal" "d442s making n2ho's core network routable, two files down"
    reset
    rc=0
    # shellcheck disable=SC2086  # the stack list
    check "${T}/docker/rust" "${T}/work" ${ALL_STACKS} >"${T}/out" 2>&1 || rc=$?
    if [[ ${rc} == 0 ]]; then echo "ok   the files as they are pass"
    else echo "FAIL the files as they are (rc ${rc})"; sed 's/^/     | /' "${T}/out"; bad=1; fi
    [[ ${bad} == 0 ]] && echo "check-demo-nets self-test ok"
    return "${bad}"
}

dir="${HERE}" stacks=() selftest=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --self-test) selftest=true ;;
        --dir) dir="${2:?--dir DIR}"; shift ;;
        -*) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' >&2; exit 2 ;;
        *) stack_vars "$1" >/dev/null || { echo "check-demo-nets: no stack $1 (${ALL_STACKS})" >&2; exit 2; }
           stacks+=("$1") ;;
    esac
    shift
done
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
if ${selftest}; then self_test; exit; fi
# shellcheck disable=SC2206  # the stack list
[[ ${#stacks[@]} -gt 0 ]] || stacks=(${ALL_STACKS})
mkdir -p "${WORK}/check"
check "${dir}" "${WORK}/check" "${stacks[@]}"
