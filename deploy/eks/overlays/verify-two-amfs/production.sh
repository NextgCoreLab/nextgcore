# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154  # `seen` is read by scenario.sh, which sets the others
# The cases production-* of cases.txt, for scenario.sh: every NF has the `production` SBI profile, so
# they talk over mutual TLS and with access tokens. The base mounts the certificates of each NF
# already; here the environment of the Deployments changes, and comes back after the last of these
# cases.
PRODUCTION=(nrf udr udm ausf nssf pcf bsf smf amf amf-2)
in_production=""
environment() { # NF [NAME=VALUE...]: what it has in the profile, with these changes, for a JSON patch
  python3 - "${S}" "$@" <<'PY'
import json, re, sys
base, nf, *changes = sys.argv[1:]
env = {e['name']: e for e in json.load(open(f'{base}/environment-{nf}.json'))}
nrf = {e['name']: e.get('value') for e in json.load(open(f'{base}/environment-nrf.json'))}
certs = '/etc/nextgcore/certs/'
new = {'NEXTGCORE_SBI_PROFILE': 'production', 'NEXTGCORE_SBI_TLS_CA': certs + 'ca.crt'}
for name, end in (('CERT', 'crt'), ('KEY', 'key'), ('CLIENT_CERT', 'crt'), ('CLIENT_KEY', 'key')):
    new['NEXTGCORE_SBI_TLS_' + name] = f'{certs}{nf}.{end}'
if nf != 'nrf':
    # The names in the certificates are the short ones of the Services.
    new['NEXTGCORE_SBI_ADVERTISE'] = nf
    new['NEXTGCORE_SBI_TOKEN_ISSUERS'] = nrf['NEXTGCORE_NRF_INSTANCE_ID']
for name in env:
    other = re.fullmatch('(AUSF|SMF|UDM|UDR)_SBI_ADDR', name)
    if other:
        new[name] = other[1].lower()
new.update(change.split('=', 1) for change in changes)
env.update((name, {'name': name, 'value': value}) for name, value in new.items())
print(json.dumps(list(env.values())))
PY
}
give_environment() { # NF, with the environment on stdin
  "${K[@]}" patch deployment "$1" --type json \
    -p "[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/env\",\"value\":$(cat)}]" >/dev/null
}
is_registered() { # NF: at the NRF
  on "$1" curl -sf --max-time 5 http://127.0.0.1:9090/metrics 2>/dev/null | grep -qx 'nextgcore_nrf_registered 1'
}
all_run() { # after a change at all of them. `amfs` starts the AMFs
  local nf
  up nrf || return
  for nf in "${PRODUCTION[@]:1:7}"; do up "${nf}" && wait_for 90 is_registered "${nf}" || { seen="${nf} is not at the NRF"; return 1; }; done
}
into_production() {
  local nf
  [[ -z "${in_production}" ]] || return 0
  for nf in "${PRODUCTION[@]}"; do
    "${K[@]}" get deployment "${nf}" -o json | python3 -c '
import json, sys
print(json.dumps(json.load(sys.stdin)["spec"]["template"]["spec"]["containers"][0]["env"]))' >"${S}/environment-${nf}.json" \
      || { seen="the environment of ${nf} cannot be read"; return 1; }
  done
  in_production=yes
  for nf in "${PRODUCTION[@]:0:8}"; do environment "${nf}" | give_environment "${nf}" || return; done
  all_run
}
out_of_production() {
  local nf
  [[ -n "${in_production}" ]] || return 0
  for nf in "${PRODUCTION[@]}"; do give_environment "${nf}" <"${S}/environment-${nf}.json" || return; done
  all_run && in_production=""
}
production_amfs() { # [NAME=VALUE...]: both are off, and have the profile; the second one with these changes
  stop amf && stop amf-2 && into_production && environment amf | give_environment amf \
    && environment amf-2 "$@" | give_environment amf-2 || { seen="${seen:-the profile cannot be set}"; return 1; }
}
case_production_handover() {
  production_amfs && amfs "${OWN_SET}" '' '' && neighbours && start_ue "$(route 5 100,0)" 'state_file: /state/ue.json' || return
  seen="ping=$(ping_dn)"
  handed_over 1
  seen+=" handed-over=$(count ue handed-over)"
  wait_for 40 answered
  # The UDR answers nobody without a certificate, so not what the UDM has, as in the case handover.
  seen+=" ping=$(ping_dn) smf-has=$(smf_has) guti-set=$(guti_set) challenges=$(challenges) $(ues 0 1)"
}
case_production_other_amf() {
  production_amfs NEXTGCORE_SBI_ADVERTISE=amf && amfs "${OWN_SET}" '' '' && neighbours && start_ue "$(route 5 70,0)" || return
  await 120 gnb-0 preparation-failed
  sleep 10
  seen="registered=$(yes_no is_registered amf-2) refused=$(count gnb-0 preparation-failed)"
  seen+=" not-given=$(yes_no seen_times 1 amf handover-failed '[0-9]+' "AMF $(id_of_second) was not given the UE: ")"
  seen+=" handed-over=$(count ue handed-over) ping=$(ping_dn) $(ues 1 0)"
}
id_of_second() { python3 -c '
import json, sys
print(next(e["value"] for e in json.load(open(sys.argv[1])) if e["name"] == "NEXTGCORE_AMF_INSTANCE_ID"))' "${S}/environment-amf-2.json"; }
case_production_slices() {
  # As amf-of-slices, but the second AMF knows the first one by its certificate.
  production_amfs && nssf_names_second && roll nssf && wait_for 90 is_registered nssf || { seen="${seen:-the NSSF does not start}"; return; }
  amfs 's/^( *set:) 1$/\1 2/' '' "${SST_2}"'
s/^( *)amf_name: .*/&\
\1relative_capacity: 1/' \
    && both_at_gnb 'nssai: [{sst: 1, sd: null}, {sst: 2, sd: null}]' \
    && start_ue 'configured_nssai: {slices: [{sst: 1, sd: null}, {sst: 2, sd: null}, {sst: 3, sd: null}]}' || return
  wait_for 40 answered
  seen="passed-on=$(count amf passed-on) taken=$(count amf-2 passed-to-it) $(selected amf-2) ping=$(ping_dn) $(ues 0 1)"
}
