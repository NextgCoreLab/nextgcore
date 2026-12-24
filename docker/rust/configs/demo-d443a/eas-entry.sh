#!/bin/sh
# One EAS sidecar of the D443A compose stack (nextgsim#471): its config, routes
# to the UEs (10.45.0.0/16) and to core (eesd, the NRF) through the UPF on dn,
# its emulated distance (nr-delay-relay, or netem), then nr-she-eas as its own uid (EAS_UID: 65531,
# 65532, 65533) with no capabilities. Its CCA key is created on first use, as
# that uid, in this container's /tmp (it never leaves the container), and its
# public JWK published into the NRF's trusted directory (the d443a_cca volume).
# That directory is shared and sticky: an EAS cannot replace another's JWK, but
# one that starts first could take another's file name (labelled: compose only;
# on EKS each EAS publishes into a directory of its own).
# The stack's two /24s come from the compose file (#2337), not from here:
# EAS_CORE_NET is core's (a.b.c: eesd at .31, the NRF at .10), EAS_DN_NET dn's
# (the UPF at .2, the bridge gateway at .1). This script is bind-mounted, not
# rendered: check-compose-isolation.py reads it for the guard's invocation, and
# the netem preflight runs an EAS with --no-deps (no configs service).
set -eu
: "${EAS_DIST_MS:?}" "${EAS_UID:?}" "${EAS_ID:?}" "${EAS_IP:?}" "${EAS_MR:?}" "${EAS_AVL:?}" "${EAS_NF_ID:?}" "${D443A_MODE:?}"
: "${EAS_CORE_NET:?}" "${EAS_DN_NET:?}"
# dn is not `internal` (the compose file's networks, #580): no route off the host
# all the same, enforced here (no default route, the bridge gateway prohibited,
# no IPv4 or IPv6 route off the host, else this EAS does not run).
sh /etc/d443a/dn-isolate.sh "${EAS_ID}" "${EAS_DN_NET}.1"
ip route replace 10.45.0.0/16 via "${EAS_DN_NET}.2"
# eesd and the NRF on core, through the UPF (which masquerades dn -> core).
ip route replace "${EAS_CORE_NET}.0/24" via "${EAS_DN_NET}.2"
# The emulated distance (labelled), added to the round trip, so upfd's STAMP
# one-way N6 delay is half of it (local 4 -> 2 ms, regional 6 -> 3, cloud
# 40 -> 20, the plan's Act 1 values). Act 2 changes eas-local's to 20 ms (the
# compose file's act commands).
bind=""
case "${D443_NETEM:-relay}" in
  relay)
    # Userspace, nothing asked of the host (#2571), as in the Kubernetes overlay's
    # sidecar: nr-delay-relay owns this EAS's two dn ports, adds half the distance
    # each way and forwards to the EAS, which binds loopback. It runs as the EAS's
    # uid + 100 with no capabilities. The EAS sees a client a.b.c.d as 127.b.c.d.
    # It lives in this container so that both share one network namespace over a
    # restart; if it exits, the healthcheck fails (its control socket is gone).
    half=$((EAS_DIST_MS / 2))
    [ $((EAS_DIST_MS % 2)) -eq 0 ] || half="${half}.5"
    ruid=$((EAS_UID + 100))
    route() {  # name port
      echo "name=${EAS_ID}-$1,proto=udp,listen=${EAS_IP}:$2,target=127.0.0.1:$2,delay_ms=${half}"
    }
    port() { sed -n "s/^$1: *\([0-9][0-9]*\).*/\1/p" /etc/d443a/eas.yaml.in; }
    ( NO_COLOR=1 setpriv --reuid="${ruid}" --regid="${ruid}" --clear-groups --inh-caps=-all --no-new-privs \
        nr-delay-relay --route "$(route stamp "$(port stamp_port)")" --route "$(route job "$(port job_port)")" \
        --control 127.0.0.1:9479 --src-map loopback24 || true
      echo "D443A ${EAS_ID}: FATAL: nr-delay-relay exited" >&2 ) &
    n=0
    until nr-delay-relay ctl --control 127.0.0.1:9479 --timeout-ms 300 stats >/dev/null 2>&1; do
      n=$((n + 1))
      [ "${n}" -lt 20 ] || { echo "D443A ${EAS_ID}: FATAL: nr-delay-relay did not start" >&2; exit 1; }
      sleep 0.2
    done
    echo "D443A ${EAS_ID}: delay emulated in userspace relay, ${half} ms each way"
    bind="bind_address: 127.0.0.1"
    ;;
  required)
    # netem on this EAS's egress toward the UPF, the whole distance one way.
    # Fails loudly, by name, without NET_ADMIN or the host's sch_netem (#580).
    sh /etc/d443a/netem-preflight.sh "${EAS_ID}"
    tc qdisc add dev eth0 root netem delay "${EAS_DIST_MS}ms"
    ;;
  *) echo "D443A ${EAS_ID}: D443_NETEM=\"${D443_NETEM}\": relay or required" >&2; exit 1 ;;
esac
# The shared JWK directory, sticky and world-writable like /tmp, so each EAS uid
# publishes its own public JWK there (no CHOWN in this container).
chmod 1777 /var/lib/d443a/cca
sed -e "s/@EAS@/$EAS_ID/g" -e "s/@IP@/$EAS_IP/" -e "s/@MR@/$EAS_MR/" -e "s/@AVL@/$EAS_AVL/" \
    -e "s/@ID@/$EAS_NF_ID/" -e "s/@MODE@/$D443A_MODE/" -e "s/@CORE@/$EAS_CORE_NET/g" \
    /etc/d443a/eas.yaml.in >/tmp/eas.yaml
[ -z "${bind}" ] || echo "${bind}" >>/tmp/eas.yaml
echo $$ >/tmp/eas.pid
# shellcheck disable=SC2086  # EAS_ARGS is a flag list (--load 5, --no-kpi-patch)
exec setpriv --reuid="${EAS_UID}" --regid="${EAS_UID}" --clear-groups --inh-caps=-all \
  --no-new-privs nr-she-eas -c /tmp/eas.yaml ${EAS_ARGS:-}
