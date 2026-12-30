# shellcheck shell=bash disable=SC2154  # scenario.sh's
# The cases of the EES, sourced by scenario.sh.
#
#   nearby    #3709  The EEC of ue-exposure, which is in tracking area 1, subscribes to the EASs of
#                    an application. It is told of one that serves area 1 and not of one for area 2,
#                    and that the first one is gone when its area moves to 2. While the NEF is off
#                    it is told only of the end of a third one for area 1. No registration of an EAS
#                    waits for the NEF: each is answered within two seconds.
CASES+=" nearby"

ees() { # NAME eec|eas METHOD PATH [BODY]: a request in the pod of the EES, as `ask`
  local name="$1"; shift
  answer "${name}" ees /ees/ees.sh ask "$@"
}
case_nearby() {
  local path=/eees-easregistration/v1/registrations name id
  eas() { # FQDN TAC: the registration of an EAS that serves the tracking area
    printf '{"easProf":{"easId":"verify-eas","endPt":{"fqdn":"%s"},"svcArea":{"topServAr":{"tais":[{"plmnId":{"mcc":"999","mnc":"70"},"tac":"%s"}]}}}}' "$1" "$2"
  }
  told() { # the EASs of the notifications since the mark, one that is gone with a `-`
    got '" ".join(("-" if e.get("statusVal") == "DISABLED" else "") + e["endPt"]["fqdn"]
      for n in d for f in n.get("discoveredEas", []) for e in [f["eas"]])'
  }
  told_of() { [[ " $(told) " == *" $1 "* ]]; } # EAS
  nef_is nef && fresh || return 1
  mark
  seen="EEC: $(ees eec eec POST /eees-eecregistration/v1/registrations "{\"eecId\":\"eec-1\",\"ueId\":\"msisdn-${MSISDN}\"}")"
  seen+=" $(ees nearby eec POST /eees-easdiscovery/v1/subscriptions "{\"eecId\":\"eec-1\",\"ueId\":\"msisdn-${MSISDN}\",\"easEventType\":\"EAS_AVAILABILITY_CHANGE\",\"notificationDestination\":\"http://af:7780/\",\"easDiscoveryFilter\":{\"easChars\":[{\"easId\":\"verify-eas\"}]}}")"
  seen+="; EAS: $(ees first eas POST "${path}" "$(eas first 000001)")"
  wait_for 40 told_of first
  seen+=" $(ees second eas POST "${path}" "$(eas second 000002)")"
  seen+=" $(ees moved eas PATCH "${path}/$(id_of first)" "$(eas first 000002)")"
  wait_for 40 told_of -first
  seen+=" told=$(told)"

  nef_off || { nef_on; seen+="; the NEF is not off"; return 1; }
  ((POLL == 0)) || sleep 35 # the EES uses a location for 30 s
  seen+="; no NEF: $(ees third eas POST "${path}" "$(eas third 000001)")"
  seen+=" $(ees gone eas DELETE "${path}/$(id_of third)")"
  # The notifications of a subscription stay in order: after this one none is left of the third.
  wait_for 60 told_of -third
  seen+=" told=$(told)"
  id="$(id_of nearby)"
  for name in first second; do ees end eas DELETE "${path}/$(id_of "${name}")" >/dev/null; done
  ees end eec DELETE "/eees-easdiscovery/v1/subscriptions/${id:-none}" >/dev/null
  nef_on || { seen+="; the NEF did not start"; return 1; }
  [[ "${seen}" == "EEC: 201 201; EAS: 201 201 200 told=first -first; no NEF: 201 204 told=first -first -third" ]]
}
