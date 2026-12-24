#!/usr/bin/env bash
# Self-test of the cascade arms (nextgsim#474): no cluster, no network.
#
# 1. cascade.py --self-test.
# 2. The arms scenario.sh accepts, cascade.sh's acts per arm and cascade.py's.
# 3. The ue image each arm may run on.
# 4. d443a_cascade_setup: what it sets for each arm, and what it refuses.
# 5. ue-eec.yaml: no cascade block by default, a valid one with the arm's env.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
t="$(mktemp -d)"; trap 'rm -rf "${t}"' EXIT
nok() { echo "not ok - cascade: $*"; exit 1; }
bash -n "${here}/cascade.sh"
python3 "${here}/cascade.py" --self-test

# shellcheck source=/dev/null
source "${here}/cascade.sh"
# d443a_main's helpers and locals, as far as cascade.sh uses them.
# shellcheck disable=SC2034  # read by the sourced functions
S="${t}/s" HERE="${t}" K=(k) DELAY=relay FAILS=0
mkdir -p "${S}" "${t}"
: >"${S}/meta.txt"
IMAGE=reg:5000/ns/ue:demo-x STARTED=true
k() {
  echo "$*" >>"${t}/k.log"
  case "$*" in *jsonpath=*image*) printf '%s' "${IMAGE}" ;; esac
}
say() { :; }
bad() { echo "$*" >>"${t}/bad"; FAILS=$((FAILS+1)); }
wait_for() { shift; "$@"; }
has_in() { return 0; }
scrape() { echo "upf_dataplane_ul_bytes_total 1"; }
sleep() { :; }
snapshot() { echo "snapshot $1" >>"${t}/acts"; }
ue_cli() {
  echo "$1" >>"${t}/acts"
  if [[ "${STARTED}" == true ]]; then echo "ok $(sed -n 's/.*\(batch=[0-9]*\).*/\1/p' <<<"$1") started: 200 sample(s)"; else echo "ERROR: cascade refused: small weights"; fi
}
act2_delay() { echo "act2 $1" >>"${t}/acts"; }
act3_delay() { echo "act3 $1" >>"${t}/acts"; }
record_relays() { :; }
upf_rolled() { echo upf_rolled >>"${t}/k.log"; }
ees_config_edit() {   # scenario.sh's, on the overlay's own ees.yaml
  echo ees_config_edit >>"${t}/k.log"
  python3 -c 'import re,sys,yaml
y=next(x for x in yaml.safe_load_all(open(sys.argv[1])) if x and x["metadata"]["name"]=="ees-config")["data"]["ees.yaml"]
print(eval(sys.argv[2]))' "${here}/ees.yaml" "$1" >"${S}/ees-config.${2}.yaml"
}

# 2. The arms
arms="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); sys.dont_write_bytecode = True
import cascade; print(*cascade.ARMS)' "${here}")"
for a in ${arms}; do
  [[ "$(grep -oE "(^|[ |])${a}:measured-budget[|)]" "${here}/scenario.sh" | wc -l | tr -d ' ')" == 1 ]] \
    || nok "scenario.sh does not take arm ${a} in measured-budget"
  [[ "$(grep -cE "^#   ${a} " "${here}/cascade.sh")" == 1 ]] || nok "cascade.sh's header does not list ${a}"
done
[[ "$(grep -oE 'cascade[a-z0-9-]*:measured-budget' "${here}/scenario.sh" | wc -l | tr -d ' ')" == "$(wc -w <<<"${arms}" | tr -d ' ')" ]] \
  || nok "scenario.sh takes a cascade arm cascade.py does not have"
printf 'import sys\nprint("scored", *sys.argv[1:])\n' >"${t}/cascade.py"
for ARM in ${arms}; do
  STARTED=true; [[ "${ARM}" != cascade-small-sha ]] || STARTED=false
  : >"${t}/acts"; FAILS=0
  out="$(d443a_cascade_acts; echo "FAILS=${FAILS}")"
  [[ "${out}" == "scored ${ARM} ${S}"$'\n'"FAILS=0" ]] || nok "${ARM}: ${out} $(cat "${t}/bad" 2>/dev/null)"
  python3 - "${here}" "${ARM}" "${t}/acts" <<'PY' || nok "${ARM}: the acts differ from cascade.py's"
import re, sys
sys.path.insert(0, sys.argv[1]); sys.dont_write_bytecode = True
import cascade as c
want = []
for act in c.ACTS[sys.argv[2]][1:]:
    around = {'a2': 'act2', 'b': 'act3'}.get(act)
    want += [f'{around} on'] * bool(around)
    want.append(f'she-offload cascade batch={c.BATCH[act]} policy={c.POLICY.get(act, "always-offload")}')
    want += ['she-offload policy ue-only'] * (act == 'a-switch')
    want += [f'snapshot {act}'] + [f'{around} off'] * bool(around)
got = open(sys.argv[3]).read().splitlines()
sys.exit(got != want and f'got {got}\nwant {want}')
PY
done
ARM=cascade STARTED=false; d443a_cascade_batch a 1 cascade
(( FAILS == 1 )) || nok "a batch the UE did not start is no failure"
echo "ok - each cascade arm runs the acts its verdict reads, and a batch that does not start fails the run"

# 3. The images
for ARM in ${arms}; do
  case "${ARM}" in
    cascade-static-eas|cascade-no-deadline-gate) good="demo-x-revert-d443a-${ARM}"; wrong="demo-x demo-x-revert-other latest" ;;
    *) good=demo-x; wrong="demo-x-revert-d443a-cascade-static-eas" ;;
  esac
  d443a_cascade_image_ok "${ARM}" "reg:5000/ns/ue:${good}" >/dev/null || nok "${ARM}: image ${good} refused"
  for w in ${wrong}; do
    ! d443a_cascade_image_ok "${ARM}" "reg:5000/ns/ue:${w}" >/dev/null || nok "${ARM} accepted ue image ${w}"
  done
  ! d443a_cascade_image_ok "${ARM}" "" >/dev/null || nok "${ARM} accepted no image"
done
echo "ok - a code-revert arm runs only on a ue image tagged with its patch, the others on one with none"

# 4. The setup
for ARM in ${arms}; do
  : >"${t}/k.log"; FAILS=0 IMAGE=ue:demo-x small="${D443A_SMALL_SHA}" large="${D443A_LARGE_SHA}" tau=88
  EAS_ROUTES=2 EAS_ARGS=""
  case "${ARM}" in
    cascade-static-eas|cascade-no-deadline-gate) IMAGE="ue:demo-x-revert-d443a-${ARM}" ;;
    cascade-tau0) tau=0 ;;
    cascade-small-sha) small="${D443A_LARGE_SHA}" ;;
    cascade-large-sha) large="${D443A_SMALL_SHA}" ;;
  esac
  d443a_cascade_setup && (( FAILS == 0 )) || nok "${ARM}: setup failed: $(cat "${t}/bad")"
  [[ "${EAS_ROUTES}|${EAS_ARGS}" == "3| --infer ${large}" ]] || nok "${ARM}: ${EAS_ROUTES}|${EAS_ARGS}"
  want="set env deploy/upf -c she-eas D443A_INFER_PORT=9474
upf_rolled
ees_config_edit
set env deploy/ue -c d443a-eec-config EEC_CASCADE_SHA256=${small} EEC_CASCADE_TAU=${tau}"
  [[ "$(tail -n +2 "${t}/k.log")" == "${want}" ]] || nok "${ARM}: $(cat "${t}/k.log")"
  [[ "$(diff "${S}/ees-config.cascade.yaml" <(python3 -c 'import sys,yaml
print(next(x for x in yaml.safe_load_all(open(sys.argv[1])) if x and x["metadata"]["name"]=="ees-config")["data"]["ees.yaml"])' "${here}/ees.yaml") | grep -c '^[<>]')" == 2 ]] \
    || nok "the ees-config edit changes more than deadline_ms"
done
# shellcheck disable=SC2034  # read by d443a_cascade_setup
for bad_case in 'netem ue:demo-x' 'relay ue:demo-x-revert-y'; do
  : >"${t}/k.log"; ARM=cascade DELAY="${bad_case% *}" IMAGE="${bad_case#* }"
  ! d443a_cascade_setup || nok "setup went on with ${bad_case}"
  ! grep -q 'set env' "${t}/k.log" || nok "setup changed the cluster with ${bad_case}"
done
echo "ok - the setup sets each arm's hashes, threshold, infer port and eesd's deadline, and refuses netem or a wrong image"

# 5. The UE's block
mkdir "${t}/bin"
printf '#!/bin/sh\necho "Address: 10.0.0.7"\n' >"${t}/bin/nslookup"; chmod +x "${t}/bin/nslookup"
python3 -c 'import sys,yaml
d=yaml.safe_load(open(sys.argv[1]))["data"]["eec-config.sh"]
open(sys.argv[2],"w").write(d.replace("/etc/nextgsim/ue.yaml", sys.argv[3]))' "${here}/ue-eec.yaml" "${t}/eec.sh" "${t}/ue.yaml"
eec() {   # [VAR=value...]: the UE's config with the block added
  printf 'tun_name: uesimtun\n' >"${t}/ue.yaml"
  env PATH="${t}/bin:${PATH}" NAMESPACE=x "$@" sh "${t}/eec.sh" "${t}/ue.yaml" >/dev/null || nok "eec-config.sh"
  python3 -c 'import json,sys,yaml; e=yaml.safe_load(open(sys.argv[1]))["eec"]; print(json.dumps(e.get("cascade")), e["oauth2"]["register"])' "${t}/ue.yaml"
}
[[ "$(eec)" == 'null True' ]] || nok "the default eec block has a cascade: $(eec)"
[[ "$(eec EEC_CASCADE_SHA256="${D443A_SMALL_SHA}" EEC_CASCADE_TAU=88)" \
   == "{\"small_sha256\": \"${D443A_SMALL_SHA}\", \"tau_percent\": 88} True" ]] || nok "the cascade block: $(cat "${t}/ue.yaml")"
echo "ok - the UE gets a cascade block only with the arm's env"
