# shellcheck shell=bash
# What the scenario.sh of the verify overlays share. A scenario.sh sets CASES, defines a
# function case_<name> for each of them, and sources this file:
#
#   CASES="one two"
#   source "$(dirname "${BASH_SOURCE[0]}")/../../lib/verify.sh"
#   case_one() { seen="what was seen"; [[ "${seen}" == "what must be seen" ]]; }
#   run_cases                 # PASS or FAIL for each case, the names of the failed in `failed`; a
#                             # script may define before_case, without which a case does not run
#
# It needs NAMESPACE and OUT, and takes VERIFY_CASE (`all`, or one case) and VERIFY_POLL (the
# seconds between two looks). It gives CASE, K (kubectl in the namespace), S (where the captures
# go) and the functions below. Everything goes through kubectl inside the namespace: no
# port-forward, nothing published, nothing on a node.
: "${NAMESPACE:?}" "${OUT:?}" "${CASES:?}"
CASE="${VERIFY_CASE:-all}"
K=(kubectl -n "${NAMESPACE}")
S="${OUT}/scenario"
POLL="${VERIFY_POLL:-3}"
FIRST_UE=999700000000001 # the subscriber of the base's UE
# shellcheck source=deploy/eks/lib/own-sbi.sh
source "$(dirname "${BASH_SOURCE[0]}")/own-sbi.sh"

say() { printf '[scenario] %s\n' "$*"; }
die() { printf '[scenario] FAIL: %s\n' "$*"; exit 1; }
[[ "${CASE}" == all || " ${CASES} " == *" ${CASE} "* ]] || die "no case '${CASE}': all ${CASES}"
mkdir -p "${S}" || die "cannot write ${S}"

wait_for() { # SECS CMD...: until CMD succeeds
  local end=$(($(date +%s) + $1)); shift
  until "$@"; do
    (($(date +%s) < end)) || return 1
    sleep "${POLL}"
  done
}

# --- the cluster -----------------------------------------------------------------------------
config() { "${K[@]}" get configmap "$1" -o jsonpath="{.data.${2//./\\.}}"; } # CONFIGMAP KEY
patch_file() { # CONFIGMAP KEY FILE
  "${K[@]}" patch configmap "$1" --type merge \
    -p "$(python3 -c 'import json, sys; print(json.dumps({"data": {sys.argv[1]: open(sys.argv[2]).read()}}))' "$2" "$3")" >/dev/null
}
rolled() { "${K[@]}" rollout status "deployment/$1" --timeout=300s >/dev/null; }             # DEPLOYMENT
roll() { "${K[@]}" rollout restart "deployment/$1" >/dev/null && rolled "$1"; }              # DEPLOYMENT
scale() { "${K[@]}" scale "deployment/$1" "--replicas=$2" >/dev/null && { [[ "$2" == 0 ]] || rolled "$1"; }; } # DEPLOYMENT N
log_of() { "${K[@]}" logs "deploy/$1" -c "$1" 2>/dev/null; }                                 # NF
in_log() { log_of "$1" | grep -E -- "$2" >/dev/null; } # NF REGEX. Not `-q`: that leaves at the first match, and kubectl fails
sbi() { # SECS NF PATH [CURL ARGS]: the body of the answer of the NF, asked in its own pod
  local secs="$1" nf="$2" path="$3"; shift 3
  own_sbi "${nf}" "${path}" --max-time "${secs}" -H 'Content-Type: application/json' "$@" 2>/dev/null
}

# --- subscribers and UEs ---------------------------------------------------------------------
# These return 1 and say why on stderr, so that a caller in `$(...)` can end the run itself.
subscriber() { # IMSI MSISDN JAVASCRIPT: a copy of the first UE's record, `s`, changed by JAVASCRIPT
  local pod
  pod="$("${K[@]}" get pod -l app.kubernetes.io/name=mongodb -o jsonpath='{.items[0].metadata.name}')"
  "${K[@]}" exec "${pod:-none}" -- mongosh --quiet nextgcore --eval "
  const s = db.subscribers.findOne({imsi: '${FIRST_UE}'}, {_id: 0});
  s.imsi = '$1'; s.msisdn = ['$2'];
  $3
  db.subscribers.replaceOne({imsi: s.imsi}, s, {upsert: true});
  print('seeded ' + s.imsi);" >"${S}/seed-$1.txt" 2>&1
  grep -qx "seeded $1" "${S}/seed-$1.txt" || { echo "the subscriber $1: $(tail -1 "${S}/seed-$1.txt")" >&2; return 1; }
}
ue_file() { # IMSI: the first UE's file with this SUPI and, from stdin, other top-level settings
  local base extra
  base="$(config nextgsim-configs ue.yaml)" extra="$(cat)"
  grep -q "${FIRST_UE}" <<<"${base}" || { echo "ue.yaml has not the SUPI ${FIRST_UE}" >&2; return 1; }
  awk 'NR == FNR {if (/^[a-z_0-9]+:/) {sub(/:.*/, ""); given[$0] = 1} next}
    /^[^ #]/ {key = $0; sub(/:.*/, "", key); drop = key in given} !drop' \
    <(printf '%s\n' "${extra}") <(printf '%s\n' "${base}") | sed "s/${FIRST_UE}/$1/"
  printf '%s\n' "${extra}"
}
address() { # DEPLOYMENT [INTERFACE]: the IPv4 address of a UE's session
  "${K[@]}" exec "deploy/$1" -c ue -- ip -4 -o addr show "${2:-uesimtun0}" 2>/dev/null | awk '{print $4}'
}
has_address() { [[ -n "$(address "$@")" ]]; }
no_address() { [[ -z "$(address "$@")" ]]; }
ue_cli() { # DEPLOYMENT COMMAND: of nr-cli, to the UE of that pod
  local node
  node="$("${K[@]}" exec "deploy/$1" -c ue -- nr-cli --dump 2>/dev/null | head -1 | tr -d '\r')"
  "${K[@]}" exec "deploy/$1" -c ue -- nr-cli "${node:-none}" --exec "$2" 2>&1
}
NR_CLI_OF=ue # the UE whose pod runs, for the next one
gnb_cli() { # DEPLOYMENT COMMAND: of nr-cli, to that gNB, whose image has none: the UE's is copied there
  local node
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec "deploy/$1" -c gnb -- test -x /tmp/nr-cli 2>/dev/null \
    || "${K[@]}" exec "deploy/${NR_CLI_OF}" -c ue -- sh -c 'cat "$(command -v nr-cli)"' 2>/dev/null \
    | "${K[@]}" exec -i "deploy/$1" -c gnb -- sh -c 'cat >/tmp/nr-cli && chmod +x /tmp/nr-cli' || return 1
  node="$("${K[@]}" exec "deploy/$1" -c gnb -- /tmp/nr-cli --dump 2>&1 | head -1 | tr -d '\r')"
  "${K[@]}" exec "deploy/$1" -c gnb -- /tmp/nr-cli "${node:-none}" --exec "$2" 2>&1
}
gnb_ues() { # DEPLOYMENT: `<ue id at the gNB> <AMF UE NGAP ID>` for each UE that the gNB has
  gnb_cli "$1" ue-list | tee "${S}/ue-list.txt" \
    | awk '$1 == "-" {sub(/^ *- */, "")} $1 == "ue_id:" {id = $2} $1 == "amf_ngap_id:" {print id, $2}'
}

# --- the run ---------------------------------------------------------------------------------
failed=""
run_cases() {
  local c v
  : >"${S}/results.txt"
  for c in ${CASES}; do
    [[ "${CASE}" == all || "${CASE}" == "${c}" ]] || continue
    seen=""
    if { ! declare -F before_case >/dev/null || before_case; } && "case_${c}"; then v=PASS; else v=FAIL failed+=" ${c}"; fi
    printf '%s %s: %s\n' "${v}" "${c}" "${seen}" | tee -a "${S}/results.txt"
  done
}
restarts() { # APP...: `<container>=<restarts>` of their pods, each once, without the tools that a
  # platform puts beside the ue and the upf (platforms/openshift/platform.env)
  local IFS=,
  "${K[@]}" get pods -l "app.kubernetes.io/name in ($*)" \
    -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.name}={.restartCount} {end}{end}' \
    | tr ' ' '\n' | sed '/^e2e-tools=/d' | sort -u | IFS=' ' xargs
}
unread() { # SUFFIX: of each case that failed, what the reader of its capture, $S/CASE.SUFFIX, could not read
  local c n
  for c in ${failed}; do
    n="$(grep -cs '^unread' "${S}/${c}.$1")" && say "${c}: ${n} line(s) of its capture were not read, see ${c}.$1"
  done
}
verdict() { # the last line of a run
  [[ -z "${failed}" ]] || die "not every case gave what it must:${failed}"
  say "PASS: $(grep -c . "${S}/results.txt") case(s)"
}
