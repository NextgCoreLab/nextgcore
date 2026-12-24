# shellcheck shell=bash
# The cases of d442a_restart_ue (scenario.sh, nextgcore#2617), sourced by this
# overlay's test-scenario.sh and by demo-d442s-sense-to-connect's, whose
# scenario calls the same function. Uses the caller's expect, edit, T and ROOT.
#
# A stub kubectl serves senfd's log, one read at a time, and writes every call
# down. The new UE may start only once senfd has dropped the old drone's track:
#   dropped late: obj=5 is lost at the third read; the UE starts after it, and a
#     track that opened meanwhile (a false alarm's) is not waited for;
#   never dropped: the run fails, naming obj=5, and the UE is started again;
#   never existed, and a senfd restarted since (its earlier life's open track is
#     only in the previous container's log): no wait, one read;
#   not confirmed yet: waited for until senfd holds no track; held for good, or
#     no metric to read, it fails;
#   the old pod never gone, senfd's log unreadable: it fails, and in the first
#     case the UE is not started.
# Controls: without the wait, and with the UE started before it, the order check
# fails. The log lines and the metric are held to senfd's source, and the run
# body to one restart, after the config is replaced.

ue_restart_stub() {
  mkdir -p "${T}/ue-bin"
  cat >"${T}/ue-bin/kubectl" <<'SH'
#!/usr/bin/env bash
st="${STUB_DIR}"
echo "$*" >>"${st}/calls"
case "$*" in
  *" scale deployment/ue --replicas="[01]) ;;
  *" wait --for=delete pod -l app.kubernetes.io/name=ue "*) [[ "${STUB_CASE}" != pod-stays ]] || exit 1 ;;
  *" get pods -l app.kubernetes.io/name=ue -o name") echo pod/ue-old ;;
  *" logs senf-1 -c senf --timestamps")
    n=$(( $(cat "${st}/reads") + 1 )); echo "${n}" >"${st}/reads"
    [[ "${STUB_CASE}" != no-log ]] || exit 1
    p="2026-12-23T01:00:0${n}Z [INFO] nextgcore_senfd::tracking:"
    echo "2026-12-23T01:00:00Z [INFO] nextgcore_senfd: SENF started with no track state mode=Honest origin=set"
    case "${STUB_CASE}" in
      late | never)
        echo "${p} track obj=4 confirmed (seneId west)"; echo "${p} track obj=4 lost"
        echo "${p} track obj=5 confirmed (seneId west)"
        [[ ${n} -lt 2 ]] || echo "${p} track obj=6 confirmed (seneId east)"
        [[ "${STUB_CASE}" != late || ${n} -lt 3 ]] || echo "${p} track obj=5 lost" ;;
    esac ;;
  *" logs senf-1 -c senf --previous --timestamps") echo "2026-12-23T00:59:00Z track obj=5 confirmed (seneId west)" ;;
  *" exec senf-1 -c senf -- curl "*)
    held=0
    case "${STUB_CASE}" in
      tentative) [[ "$(cat "${st}/reads")" -ge 3 ]] || held=1 ;;
      tentative-stays) held=1 ;;
      no-metric) exit 7 ;;
    esac
    printf '# TYPE senf_tracker_tracks gauge\nsenf_tracker_tracks %s\nsenf_tracker_tracks_started_total 9\n' "${held}" ;;
  *" rollout status deployment/ue "*) ;;
  *" get pods -l app.kubernetes.io/name=ue -o jsonpath="*) echo "ue-new " ;;
  *) echo "stub kubectl: $*" >&2; exit 1 ;;
esac
SH
  chmod +x "${T}/ue-bin/kubectl"
}

# ue_restart <scenario.sh> <case> <reads of senfd's log, or -> <text said>:
# d442a_restart_ue on the stub, then the order of its calls.
# shellcheck disable=SC2329,SC2030,SC2031,SC2034  # called through expect; the subshell's own state
ue_restart() {
  (
    # shellcheck source=/dev/null
    . "$1"
    export STUB_DIR="${T}/ue-stub" STUB_CASE="$2" PATH="${T}/ue-bin:${PATH}"
    mkdir -p "${STUB_DIR}"; echo 0 >"${STUB_DIR}/reads"; : >"${STUB_DIR}/calls"
    K=(kubectl -n ns); S="${STUB_DIR}"; SENF_POD=senf-1; UE_POD=""; UE_UP_MS=""; UE_UP_RFC=""
    RELAY_PID=""; RELAY_DROPS=0; PARKED_TRACK_WAIT_S=2
    # The late cases need three reads, not three polls' worth of time.
    [[ "$2" != late && "$2" != tentative ]] || PARKED_TRACK_WAIT_S=30
    sleep() { command sleep 0.2; }
    capture() { :; }
    # `die` exits this subshell; ue_restart_dies reads the file.
    d442a_restart_ue >"${STUB_DIR}/out" 2>&1
    [[ "${UE_POD}" == ue-new && "${UE_UP_MS}" =~ ^[0-9]{13}$ && "${UE_UP_RFC}" == 20*Z ]] \
      || { echo "UE_POD '${UE_POD}' UE_UP_MS '${UE_UP_MS}' UE_UP_RFC '${UE_UP_RFC}'"; exit 1; }
    grep -qF -- "$4" "${STUB_DIR}/out" || { echo "said nothing of '$4'"; exit 1; }
    python3 - "${STUB_DIR}/calls" "$3" <<'PY'
import sys
calls = open(sys.argv[1]).read().splitlines()
at = lambda part: [i for i, c in enumerate(calls) if part in c]
stop, start = at("--replicas=0"), at("--replicas=1")
gone, reads = at(" wait --for=delete "), at(" logs senf-1 ")
assert len(stop) == len(start) == len(gone) == 1, calls
assert reads, "senfd's log was not read"
assert stop[0] < gone[0] < reads[0] and reads[-1] < start[0], f"out of order: {calls}"
assert not at("--previous"), "read senfd's earlier life"
assert len(reads) == int(sys.argv[2]), f"{len(reads)} reads of senfd's log, want {sys.argv[2]}"
print(f"the old UE stopped, its pod gone, senfd's log read {len(reads)} time(s), then the new UE started")
PY
  )
}

# ue_restart_dies <scenario.sh> <case> <text> <restarts of the UE>: it dies, saying the text.
# shellcheck disable=SC2329  # called through expect
ue_restart_dies() {
  local out n
  if out="$(ue_restart "$1" "$2" - "" 2>&1)"; then echo "passed: ${out##*$'\n'}"; return 1; fi
  out="$(cat "${T}/ue-stub/out")"
  grep -F -- "[scenario] FAIL: " <<<"${out}" | grep -qF -- "$3" || { echo "failed, but not on '$3': ${out}"; return 1; }
  n="$(grep -c -- '--replicas=1' "${T}/ue-stub/calls")"
  [[ "${n}" == "$4" ]] || { echo "the UE started ${n} time(s), want $4"; return 1; }
  echo "${out##*$'\n'}"
}

# shellcheck disable=SC2329  # called through expect
ue_restart_source() {   # <tracking.rs>
  local want
  for want in '"track obj={id} confirmed (' '"track obj={id} lost"' 'senf_tracker_tracks {held}'; do
    grep -qF -- "${want}" "$1" || { echo "senfd's tracking.rs no longer writes ${want}"; return 1; }
  done
  echo "senfd writes the lines and the metric the wait reads"
}

# shellcheck disable=SC2329  # called through expect
ue_restart_wiring() {   # <scenario.sh>
  python3 - "$1" <<'PY'
import sys
s = open(sys.argv[1]).read()
assert "rollout restart deployment/ue" not in s, "the UE is restarted without the wait"
body = s[s.index('[[ "${BASH_SOURCE[0]}" == "${0}" ]] || return 0'):]
order = ['nextgsim-configs-unparked.json" >/dev/null', "\nd442a_restart_ue\n", "relay_start 1"]
at = [body.find(o) for o in order]
assert -1 not in at and at == sorted(at), f"missing or out of order: {list(zip(order, at))}"
assert body.count("\nd442a_restart_ue\n") == 1, "more than one restart"
print("wiring: the config replaced, d442a_restart_ue once, then the truth relay")
PY
}

# ue_restart_cases <scenario.sh> <the scenario.sh that defines d442a_restart_ue>
ue_restart_cases() {
  local sc="$1" c
  ue_restart_stub
  expect pass "UE restart: senfd's lines" ue_restart_source "${ROOT}/src/bins/nextgcore-senfd/src/tracking.rs"
  expect pass "UE restart: the track dropped late" ue_restart "${sc}" late 3 "(obj=5)"
  expect pass "UE restart: never dropped" ue_restart_dies "${sc}" never "no 'track obj=<n> lost' for the open track obj=5" 1
  expect pass "UE restart: no old track, or senfd restarted" ue_restart "${sc}" none 1 "senfd holds no track"
  expect pass "UE restart: a track not confirmed yet" ue_restart "${sc}" tentative 3 "senfd holds no track"
  expect pass "UE restart: an unconfirmed track held for good" ue_restart_dies "${sc}" tentative-stays "senfd holds 1 unconfirmed track(s)" 1
  expect pass "UE restart: no metric to read" ue_restart_dies "${sc}" no-metric "senfd holds an unknown number of unconfirmed track(s)" 1
  expect pass "UE restart: senfd's log unreadable" ue_restart_dies "${sc}" no-log "cannot be read" 1
  expect pass "UE restart: the old pod never gone" ue_restart_dies "${sc}" pod-stays "the parked UE's pod did not go away" 0
  c="${T}/ue-restart-control.sh"
  cp "$2" "${c}"
  # shellcheck disable=SC2016  # the edit's text, not an expansion
  edit "${c}" 's = s.replace("  if ! wait_for \"${PARKED_TRACK_WAIT_S}\" d442a_parked_track_dropped; then", "  if false; then", 1)'
  expect fail "UE restart control: no wait" ue_restart "${c}" late 3 ""
  cp "$2" "${c}"
  # shellcheck disable=SC2016  # the edit's text, not an expansion
  edit "${c}" 's = s.replace("  gone_at=", "  \"${K[@]}\" scale deployment/ue --replicas=1\n  gone_at=", 1)'
  expect fail "UE restart control: started before the wait" ue_restart "${c}" late 3 ""
  expect pass "UE restart wiring" ue_restart_wiring "${sc}"
  cp "${sc}" "${c}"
  # shellcheck disable=SC2016  # the edit's text, not an expansion
  edit "${c}" 's = s.replace("\nd442a_restart_ue\n", "\n\"${K[@]}\" rollout restart deployment/ue\n", 1)'
  expect fail "UE restart wiring control: a plain rollout restart" ue_restart_wiring "${c}"
}
