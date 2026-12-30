# shellcheck shell=bash
# The runs of scenario.sh in the self-tests of verify-two-nfs and verify-scp-nfs, sourced by their
# test-scenario.sh after lib/verify-test.sh. A model cluster in python3 is the kubectl.
#
#   fails FAULT CASES TEXT   with FAULT each of CASES fails, with TEXT in one of them
#   test_cases NAME...       every case passes, together and alone, and the faults do what was said.
#                            After every run the base has its files, its environment and its pods
#                            back, and MORE_PODS run
# shellcheck disable=SC2015,SC2154  # ok and nok never fail; T is lib/verify-test.sh's
as_before() { # DIR: the base has its files, its environment and its pods back
  # shellcheck disable=SC2086  # the words of MORE_PODS are names
  python3 - "$1/stub" "${T}" ${MORE_PODS:-} <<'PY'
import json, os, sys
stub, files, *more = sys.argv[1:]
state = json.load(open(stub + '/state.json'))
for f in ('nrf', 'udr', 'udm', 'ausf', 'nssf', 'pcf', 'bsf', 'smf', 'amf', 'gnb'):
    path = f'{stub}/{f}.yaml'
    assert not os.path.exists(path) or open(path).read() == open(f'{files}/{f}.yaml').read(), f
assert not any(state['env'].values()), state['env']
assert {n for n, up in state['pods'].items() if up} == {'nrf', 'udr', 'udm', 'ausf', 'nssf', 'pcf', 'bsf', 'smf', 'amf', 'gnb', 'ue', *more}
assert not any(db == 'verify_two_nfs' for db, _ in state['subscribers'])
assert not os.path.exists(stub + '/unexpected'), open(stub + '/unexpected').read()
PY
}
faults=()
fails() { faults+=("$1|$2|$3"); }

# All of these runs take minutes one after the other: some at a time, and `run` gives what came out
test_cases() {
  local c d f fault of text good logs
  ahead < <(
    echo 'stays|all|stays'
    for f in "${faults[@]}"; do
      IFS='|' read -r fault of _ <<<"${f}"
      for c in ${of}; do echo "fault-${fault}-${c}|${c}|${fault}"; done
    done
  )
  passes "$@"
  as_before "${T}/good" && ok "the base is as before" || nok "the base is not as before"
  for f in "${faults[@]}"; do
    IFS='|' read -r fault of text <<<"${f}"
    good=yes logs=()
    for c in ${of}; do
      d="${T}/fault-${fault}-${c}" logs+=("${T}/fault-${fault}-${c}/log")
      grep -q "^FAIL ${c}: " "${d}/log" && [[ "$(cat "${d}/status")" != 0 ]] && as_before "${d}" || good=no
    done
    [[ "${good}" == yes ]] && grep -qF -- "${text}" "${logs[@]}" && ok "${fault}: ${of} fails" || { nok "${fault}"; cat "${logs[@]}"; }
  done
  stops stays 'the UE of the base does not stop'
}
