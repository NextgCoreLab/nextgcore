# shellcheck shell=bash
# What the test-scenario.sh of the verify overlays share: a run of scenario.sh against a stub
# kubectl, without a cluster. test-scenario.sh sets `here`, sources this file, writes the stub
# with `stub_kubectl <<'STUB'` and ends with `finish`.
#
# A stub gets the arguments after `-n <namespace>`, STUB (a directory for its state), FILES (T)
# and `fault NAME`, true in a run that was started with this fault.
# shellcheck disable=SC2015  # ok and nok never fail
REAL_KUBECTL="$(command -v kubectl)" || { echo "kubectl is needed" >&2; exit 1; }
T="$(mktemp -d)" || exit 1
trap 'rm -rf "${T}"' EXIT
n=0 bad=0
ok() { n=$((n + 1)); echo "ok ${n} - $*"; }
nok() { n=$((n + 1)); bad=$((bad + 1)); echo "not ok ${n} - $*"; }
render() { # into $T/render.yaml
  names
  # shellcheck disable=SC2154  # set by test-scenario.sh
  "${REAL_KUBECTL}" kustomize "${here}" >"${T}/render.yaml" && ok "the overlay renders" || nok "the overlay renders"
}
names() { # A function that a case defines for itself would replace one of the run for the cases after it
  local own shared twice
  functions() { cat "$@" | sed -nE 's/^( *[a-z_0-9]+)\(\).*/\1/p'; }
  own="$(functions "${here}"/[!t]*.sh)"
  shared="$(functions "${here}/../../lib/verify.sh")"
  twice="$({ grep '^[a-z]' <<<"${own}" | sort | uniq -d
    grep '^ ' <<<"${own}" | tr -d ' ' | grep -xFf <(printf '%s\n' "${own}" "${shared}" | grep '^[a-z]'); } | sort -u | xargs)"
  [[ -z "${twice}" ]] && ok "no function of a case replaces another one" || nok "defined twice: ${twice}"
}

mkdir "${T}/bin"
# Each call is 10 s later than the one before, so that a wait that fails ends at once.
cat >"${T}/bin/date" <<'STUB'
#!/usr/bin/env bash
t=$(($(cat "${STUB}/clock") + 10)); echo "${t}" | tee "${STUB}/clock"
STUB
chmod +x "${T}/bin/date"
# A request of own_sbi comes to the answers as `-- curl ... http://10.0.0.9:7777/PATH`.
stub_kubectl() { # the answers, a `case "$*"`, from stdin
  {
    cat <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" == "-n nextg-demo" ]] || { echo "namespace: $*" >&2; exit 1; }
shift 2
fault() { [[ " ${FAULT} " == *" $1 "* ]]; }
patched() { # the arguments of a `patch configmap`: its files into $STUB
  python3 -c 'import json, sys
for k, v in json.loads(sys.argv[2])["data"].items(): open(sys.argv[1] + "/" + k, "w").write(v)' "${STUB}" "${*: -1}"
}
if [[ "$*" == *" -- sh -c "*" own-sbi "* ]]; then
  pod=()
  while [[ "$1" != -- ]]; do pod+=("$1"); shift; done
  shift 5; path="$1"; shift
  set -- "${pod[@]}" -- curl -s --http2-prior-knowledge "$@" "http://10.0.0.9:7777/${path}"
fi
STUB
    cat
  } >"${T}/bin/kubectl"
  chmod +x "${T}/bin/kubectl"
}
run() { # NAME CASE [FAULT]: in the directory $T/NAME. One that `ahead` has made gives its exit status
  if [[ -e "${T}/$1/made" ]]; then
    [[ "$(cat "${T}/$1/made")" == "$2|${3:-}" ]] && return "$(cat "${T}/$1/status")"
    nok "two runs with the name $1"; return 1
  fi
  mkdir -p "${T}/$1/stub"
  echo 1000 >"${T}/$1/stub/clock"
  PATH="${T}/bin:${PATH}" STUB="${T}/$1/stub" FILES="${T}" FAULT="${3:-}" NAMESPACE=nextg-demo VERIFY_CASE="$2" \
    VERIFY_POLL=0 OUT="${T}/$1" "${here}/scenario.sh" >"${T}/$1/log" 2>&1
}
ahead() { # NAME|CASE|FAULT from stdin: these runs, JOBS or 4 at a time, for the calls of `run` after it
  local i=0 w name case fault runs=() workers=()
  while IFS='|' read -r name case fault; do
    # A directory of its own for each, or the state of one run would be that of another.
    mkdir "${T}/${name}" 2>/dev/null || { nok "two runs with the name ${name}"; continue; }
    runs+=("${name}|${case}|${fault}")
  done
  for ((w = 0; w < ${JOBS:-4}; w++)); do
    for ((i = w; i < ${#runs[@]}; i += ${JOBS:-4})); do
      IFS='|' read -r name case fault <<<"${runs[i]}"
      run "${name}" "${case}" "${fault}" </dev/null
      echo $? >"${T}/${name}/status"
      echo "${case}|${fault}" >"${T}/${name}/made"
    done &
    workers+=($!)
  done
  wait "${workers[@]}"
}
fails_alone() { # FAULT|CASE|TEXT from stdin: with FAULT, CASE fails when it is run alone, and TEXT is what was seen
  local fault case text d list
  list="$(cat)"
  ahead < <(while IFS='|' read -r fault case text; do echo "${fault}-${case}|${case}|${fault}"; done <<<"${list}")
  while IFS='|' read -r fault case text; do
    d="${T}/${fault}-${case}"
    grep -q "^FAIL ${case}: " "${d}/log" && grep -qF -- "${text}" "${d}/log" && after_fault "${d}" \
      && ok "${fault}: ${case} fails" || { nok "${fault}: ${case} fails, ${text}"; cat "${d}/log"; }
  done <<<"${list}"
}
fails_all() { # FAULT|CASES|TEXT from stdin: `fails` for each
  local fault cases text list
  list="$(cat)"
  ahead < <(while IFS='|' read -r fault cases text; do echo "fault-${fault}|all|${fault}"; done <<<"${list}")
  while IFS='|' read -r fault cases text; do fails "${fault}" "${cases}" "${text}"; done <<<"${list}"
}
stops_all() { # FAULT|TEXT from stdin: `stops` for each
  local fault text list
  list="$(cat)"
  ahead < <(while IFS='|' read -r fault text; do echo "${fault}|all|${fault}"; done <<<"${list}")
  while IFS='|' read -r fault text; do stops "${fault}" "${text}"; done <<<"${list}"
}
passes() { # every case passes, together and alone, and no other name does
  local c cases="$*"
  ahead < <(echo 'good|all|'; for c in "$@"; do echo "alone-${c}|${c}|"; done; echo 'nothing|nothing|')
  run good all && [[ "$(sed -nE 's/^PASS ([a-z0-9-]+): .*/\1/p' "${T}/good/log" | xargs)" == "${cases}" ]] \
    && grep -qxF "[scenario] PASS: $# case(s)" "${T}/good/log" \
    && ok "every case passes" || { nok "every case passes"; cat "${T}/good/log"; }
  sed 's/^/# /' "${T}/good/log"
  for c in "$@"; do
    run "alone-${c}" "${c}" && [[ "$(grep '^PASS ' "${T}/alone-${c}/log" | cut -d: -f1)" == "PASS ${c}" ]] \
      && ok "${c} alone" || { nok "${c} alone"; cat "${T}/alone-${c}/log"; }
  done
  run nothing nothing && nok "an unknown case passed" \
    || { grep -qF "no case 'nothing'" "${T}/nothing/log" && ok "an unknown case" || nok "an unknown case"; }
}
after_fault() { :; } # DIR: what else must hold after a run with a fault; a test may replace it
fails() { # FAULT CASES TEXT: with FAULT, CASES fail and no other, and TEXT is what was seen
  local d="fault-$1"
  if run "${d}" all "$1"; then nok "$1: the run passed"; cat "${T}/${d}/log"; return; fi
  if [[ "$(sed -nE 's/^FAIL ([a-z0-9-]+): .*/\1/p' "${T}/${d}/log" | xargs)" == "$2" ]] \
    && grep -qF -- "$3" "${T}/${d}/log" && after_fault "${T}/${d}"; then ok "$1: only $2 fails"; else nok "$1"; cat "${T}/${d}/log"; fi
}
stops() { # FAULT TEXT: with FAULT the run as a whole fails, with TEXT
  run "$1" all "$1" && nok "$1: the run passed" \
    || { grep -qF -- "$2" "${T}/$1/log" && ok "$1 fails the run" || { nok "$1"; cat "${T}/$1/log"; }; }
}
finish() {
  echo "1..${n}"
  [[ "${bad}" == 0 ]] || { echo "${bad} self-test(s) failed"; exit 1; }
}
