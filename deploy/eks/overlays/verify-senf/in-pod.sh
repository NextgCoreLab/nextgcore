# Run by scenario.sh with `sh -s CASE` in the pod of the SenF, as its AF and its SenEs.
# Prints lines `NAME VALUE` for scenario.sh to compare. The SenEs are 90 m of range at 0 m
# (west), 250 m (east) and 5000 m (out) east of the origin; the area reaches 350 m.
set -u
base=http://127.0.0.1:7820
send() { # METHOD PATH BODY [CURL OPTION...]
  m="$1" p="$2" b="$3"
  shift 3
  curl -sS --max-time 10 --http2-prior-knowledge -X "$m" -H 'content-type: application/json' \
    --data-raw "$b" "$@" "$base$p"
}
at() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }
subscription() { # MORE-MEMBERS
  now="$(date +%s)"
  printf '{"afId":"verify-af","notificationTargetAddress":"http://127.0.0.1:8090/notify","notificationCorrelationId":"verify","sensingType":"OBJECT_TRACKING","targetSensingArea":{"shape":"POLYGON","pointList":[{"lon":126.974,"lat":37.5625},{"lon":126.982,"lat":37.5625},{"lon":126.982,"lat":37.5705},{"lon":126.974,"lat":37.5705}]},"sensingTimeWindow":{"start":"%s","end":"%s"},"reportingMode":{"type":"PERIODIC","periodMs":1000}%s}' \
    "$(at "$((now - 5))")" "$(at "$((now + 300))")" "$1"
}
api=/nsenf-sensing/v1/subscriptions
subscribe() { # MORE-MEMBERS: the status and the headers and body
  send POST "$api" "$(subscription "$1")" -i | tr -d '\r'
}
sigma='{"rangeM":0.5,"azDeg":0.3,"elDeg":0.3}'
setup() { # SENE EAST NCI
  send POST /sen2/v0/setup "{\"seneId\":\"$1\",\"nci\":\"$3\",\"positionEnuM\":{\"e\":$2,\"n\":0.0,\"u\":10.0},\"sensingRangeM\":90.0,\"sigma\":$sigma}" >/dev/null
}
report() { # SENE SEQ DETECTIONS
  send POST /sen2/v0/reports "{\"seneId\":\"$1\",\"seq\":$2,\"tMs\":$(date +%s%3N),\"detections\":[$3]}"
}
state() { sed -n 's/.*"state":"\([A-Z]*\)".*/\1/p'; }
confirmed() {
  curl -sS --max-time 10 http://127.0.0.1:9090/metrics | sed -n 's/^senf_tracker_tracks_confirmed_total //p'
}
case "$1" in
  altitude)
    subscribe ',"altitudeRange":{"min":0,"max":120}' >/tmp/verify-senf
    echo "status $(sed -n '1s/^[^ ]* \([0-9]*\).*/\1/p' /tmp/verify-senf)"
    echo "cause $(sed -n 's/.*"cause":"\([A-Z_]*\)".*/\1/p' /tmp/verify-senf)"
    ;;
  notch)
    # The opening of the U that notch-af may use, then the arm west of it.
    for area in notch arm; do
      east=126.982
      [ "$area" = notch ] || east=126.970
      subscription '' | sed "s/verify-af/notch-af/;s/126\.982/$east/g" >/tmp/verify-body
      send POST "$api" "$(cat /tmp/verify-body)" -i | tr -d '\r' >/tmp/verify-senf
      echo "$area $(sed -n '1s/^[^ ]* \([0-9]*\).*/\1/p' /tmp/verify-senf)"
      # The answer has no newline at its end, and GNU sed adds none.
      cause="$(sed -n 's/.*"cause":"\([A-Z_]*\)".*/\1/p' /tmp/verify-senf)"
      [ -z "$cause" ] || echo "cause $cause"
      location="$(sed -n 's/^[Ll]ocation: //p' /tmp/verify-senf)"
      [ -z "$location" ] || send DELETE "$location" '' >/dev/null
    done
    ;;
  areas)
    before="$(confirmed)"
    subscribe '' >/tmp/verify-senf
    location="$(sed -n 's/^[Ll]ocation: //p' /tmp/verify-senf)"
    setup west 0.0 000000010
    setup east 250.0 000000020
    setup out 5000.0 000000030
    i=0
    while [ "$i" -lt 25 ]; do
      # West sees one still object, the other two see nothing.
      west="$(report west "$i" "{\"detectionId\":0,\"rangeM\":60.0,\"azDeg\":40.0,\"elDeg\":20.0,\"sigma\":$sigma}" | state)"
      east="$(report east "$i" '' | state)"
      out="$(report out "$i" '' | state)"
      i=$((i + 1))
      sleep 0.2
    done
    echo "west $west"
    echo "east $east"
    echo "out $out"
    echo "tracked $(($(confirmed) - before))"
    [ -z "$location" ] || send DELETE "$location" '' >/dev/null
    ;;
esac
