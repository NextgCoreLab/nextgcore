#!/usr/bin/env bash
# The cascade arms of demo d443a-edge-budget (nextgsim#474), sourced by
# scenario.sh's d443a_main, whose helpers and locals these functions use.
#
# The UE classifies 200 committed held-out samples with a small model. The ones
# it is not sure about go to the EAS eesd selects, unless eesd's budget is above
# the UE's own 25 ms: then the UE keeps its answer. Nothing of this is in the
# overlay as rendered. scenario.sh sets it on the deployed objects for the run:
#   upf/she-eas          D443A_INFER_PORT: a third relay route per EAS
#   the EASes            --infer <the large model's sha256>
#   ue/d443a-eec-config  EEC_CASCADE_SHA256, EEC_CASCADE_TAU: the eec.cascade block
#   ees-config           deadline_ms 15 -> 60, so that in Act B eesd still selects
#                        and the decline is the UE's
#
# Acts, one capture directory and one batch number each:
#   a        1  policy cascade: the unsure samples go to eas-local
#   a-ue     2  policy ue-only (baseline)
#   a-all    3  policy always-offload (baseline)
#   a-switch 4  always-offload, set to ue-only while it runs
#   a2       5  policy cascade under Act 2's delay: they go to eas-regional
#   b        6  policy cascade under Act 3's delay: they stay, reason=deadline
# Arms (cascade.py's ACTS and REVERT_TARGET say the same):
#   cascade                   every act
#   cascade-tau0              tau 0: act a must fail
#   cascade-small-sha         another hash at the UE: act a must fail
#   cascade-large-sha         another hash at the EASes: act a must fail
#   cascade-static-eas        a and a2, on a ue image built with nextgsim's
#                             scripts/demo/reverts/d443a-cascade-static-eas.patch:
#                             act a2 must fail
#   cascade-no-deadline-gate  a and b, with d443a-cascade-no-deadline-gate.patch:
#                             act b must fail
# test-cascade.sh drives these functions against a stub kubectl.

# nextgsim's nextgsim-semantic/data/d443a-cascade/manifest.json.
D443A_SMALL_SHA=f891bbbe25b4a76a9db0309df5aa4bcbfd6175cbb2a30ce7d55c3e6e04848eb1
D443A_LARGE_SHA=91c720c5d5d1bc958db8863e8e50a496dc699eaf14f21772a9d32fe8638dd5d3
D443A_TAU=88

# A code-revert arm runs only on a ue image whose tag names its patch, and every
# other arm only on one whose tag names none.
d443a_cascade_image_ok() {   # arm image
  local want="" tag="${2##*/}"
  tag="${tag%%@*}"; if [[ "${tag}" == *:* ]]; then tag="${tag##*:}"; else tag=""; fi
  case "$1" in cascade-static-eas|cascade-no-deadline-gate) want="revert-d443a-$1" ;; esac
  if [[ -n "${want}" ]]; then
    [[ "${tag}" == *"${want}" ]] || { echo "arm $1 needs a ue image tagged *${want}, got ${2:-none}"; return 1; }
  else
    [[ -n "$2" && "${tag}" != *revert* ]] || { echo "arm $1 must not run on ue image ${2:-none}"; return 1; }
  fi
}

d443a_cascade_setup() {
  local image why small="${D443A_SMALL_SHA}" large="${D443A_LARGE_SHA}" tau="${D443A_TAU}"
  [[ "${DELAY}" == relay ]] || { bad "the cascade arms need delay=relay, not ${DELAY}"; return 1; }
  image="$("${K[@]}" get deploy/ue -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null)"
  why="$(d443a_cascade_image_ok "${ARM}" "${image}")" || { bad "${why}"; return 1; }
  case "${ARM}" in
    cascade-tau0) tau=0 ;;
    # Each side given the other's hash.
    cascade-small-sha) small="${D443A_LARGE_SHA}" ;;
    cascade-large-sha) large="${D443A_SMALL_SHA}" ;;
  esac
  # shellcheck disable=SC2034  # scenario.sh reads both
  EAS_ROUTES=3 EAS_ARGS=" --infer ${large}"
  printf 'ue_image=%s\ndeadline_ms=60\n' "${image}" >>"${S}/meta.txt"
  "${K[@]}" set env deploy/upf -c she-eas D443A_INFER_PORT=9474 >/dev/null || bad "she-eas env"
  upf_rolled
  ees_config_edit 're.sub(r"(?m)^([ \t]*deadline_ms:[ \t]*)15[ \t]*$", r"\g<1>60", y)' cascade \
    && grep -q 'deadline_ms: 60' "${S}/ees-config.cascade.yaml" || bad "ees-config deadline_ms 60"
  # Restarts the UE, after smfd and upfd are associated again.
  "${K[@]}" set env deploy/ue -c d443a-eec-config "EEC_CASCADE_SHA256=${small}" "EEC_CASCADE_TAU=${tau}" >/dev/null \
    || bad "ue cascade env"
}

d443a_cascade_batch() {   # act batch policy: run it, with the UPF's counters around it
  local a="${S}/$1" out
  mkdir -p "${a}"
  scrape upf upf >"${a}/upf-before.prom"
  out="$(ue_cli "she-offload cascade batch=$2 policy=$3")"
  printf '%s\n' "${out}" >"${a}/cli.txt"
  if [[ "${out}" == *"batch=$2 started"* ]]; then
    if [[ "$1" == a-switch ]]; then
      sleep 1
      ue_cli "she-offload policy ue-only" >>"${a}/cli.txt"
    fi
    wait_for 300 has_in ue ue "CASCADE-(SUMMARY|ABORT) batch=$2 " || bad "batch $2 did not end within 300 s"
  elif [[ "${ARM}" != cascade-small-sha ]]; then
    bad "the UE did not start batch $2: ${out}"
  fi
  scrape upf upf >"${a}/upf-after.prom"
  snapshot "$1"
}

d443a_cascade_acts() {
  d443a_cascade_batch a 1 cascade
  if [[ "${ARM}" == cascade ]]; then
    d443a_cascade_batch a-ue 2 ue-only
    d443a_cascade_batch a-all 3 always-offload
    d443a_cascade_batch a-switch 4 always-offload
  fi
  if [[ "${ARM}" == cascade || "${ARM}" == cascade-static-eas ]]; then
    act2_delay on
    d443a_cascade_batch a2 5 cascade
    act2_delay off
  fi
  if [[ "${ARM}" == cascade || "${ARM}" == cascade-no-deadline-gate ]]; then
    act3_delay on
    d443a_cascade_batch b 6 cascade
    act3_delay off
  fi
  record_relays
  echo "failures=${FAILS}" >>"${S}/meta.txt"
  say "done, ${FAILS} driver failure(s); verdict from cascade.py"
  python3 "${HERE}/cascade.py" "${ARM}" "${S}" | tee "${S}/analyze.txt"
  local rc=${PIPESTATUS[0]}
  (( rc == 0 )) || FAILS=$((FAILS+1))
}
