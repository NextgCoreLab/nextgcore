#!/bin/sh
# A UE of the D443F compose stack (nextgsim#476). UE_ROLE picks which:
#   tenant  the session that loads upf-b first (#476 G3): nextgsim's
#           config/ue.yaml as IMSI 999700000000002 (seeded with the default
#           stack's subscribers, docs/assets/webui/mongo-init.js). No EEC.
#   demo    the UE whose session the demo is about: config/ue.yaml (IMSI
#           999700000000001) with she_enabled, D443A's EEC client (eec:, IP
#           literals: every EEC socket is bound to uesimtun0, so names are not
#           resolved) naming both EASes, and D443A's demo: block in `static`.
# Neither starts with the stack (the compose profile `ues`): the check starts
# ue-tenant, then ue, each after its LCI gate.
set -eu
: "${UE_ROLE:?}"
f=/tmp/ue.yaml
case "${UE_ROLE}" in
tenant)
  sed 's/^  value: "999700000000001"$/  value: "999700000000002"/' /etc/nextgsim/ue.yaml >"$f"
  grep -q '^  value: "999700000000002"$' "$f" || { echo "ue-entry: no IMSI line to set in ue.yaml" >&2; exit 1; }
  ;;
demo)
  sed 's/^she_enabled:.*/she_enabled: true/' /etc/nextgsim/ue.yaml >"$f"
  grep -q '^she_enabled: true' "$f" || echo 'she_enabled: true' >>"$f"
  if grep -qE '^(eec|demo):' "$f"; then echo "ue.yaml already has eec: or demo:" >&2; exit 1; fi
  cat >>"$f" <<YAML

eec:
  ees: "http://172.23.0.31:7777"
  device: uesimtun0
  eec_id: eec-d443f-ue1
  ac_id: ac-d443f
  eass: [eas-a, eas-b]
  req_comp: 100
  deadline_ms: 15
  job_port: 9471
  # The EES stand-in's nfInstanceId (ees-entry.sh): the EEC's token names it
  # (targetNfInstanceId, nextgsim#596; no token for the type "EES", #1753).
  ees_nf_instance_id: 6b1d7e3c-0000-4000-8000-00000000471e
  oauth2:
    nrf: "https://172.23.0.10:7777"
    nf_instance_id: 6b1d7e3c-0000-4000-8000-0000000471ec
    cca_key_file: /var/lib/d443f/keys/eec.key
    public_jwk_dir: /var/lib/d443f/cca
    register: true
demo:
  enabled: true
  d443a-edge-budget:
    enabled: true
    mode: static
YAML
  mkdir -p /var/lib/d443f/keys
  ;;
*) echo "ue-entry: UE_ROLE is tenant or demo, not ${UE_ROLE}" >&2; exit 1 ;;
esac
exec nr-ue -c "$f"
