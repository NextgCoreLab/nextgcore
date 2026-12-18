#!/bin/sh
# One EAS sidecar of the D443F compose stack (nextgsim#476), behind its own UPF:
# eas-a on dn-a behind upf-a, eas-b on dn-b behind upf-b. Its config, its routes
# to the UEs (10.45.0.0/16) and to core (eesd, the NRF) through its UPF, then
# nr-she-eas as its own uid (EAS_UID: 65531, 65532) with no capabilities. As in
# D443A, its CCA key is created on first use in this container's /tmp and its
# public JWK published into the NRF's trusted directory (the d443f_cca volume,
# shared and sticky: labelled, compose only).
#
# The load file (#476 P4): nr-she-eas writes its compute load to
# /run/d443f/eas-load (atomically, on change, and refreshes its ts every
# --refresh-s s) on a volume of its own that its UPF mounts read-only. The
# d443f-load-dirs service gives the directory to EAS_UID first (0755), so only
# this EAS writes it.
#
# No netem (unlike D443A): both EASes are one hop behind their UPF, so their
# compute load is the only difference between them.
#
# The stack's /24s come from the compose file (#2337): EAS_CORE_NET is core's
# (a.b.c: eesd at .31, the NRF at .10), EAS_DN_NET this EAS's dn (its UPF at .2,
# the bridge gateway at .1). Bind-mounted, not rendered: check-compose-isolation.py
# reads it for the guard's invocation.
set -eu
: "${EAS_UID:?}" "${EAS_ID:?}" "${EAS_IP:?}" "${EAS_AVL:?}" "${EAS_NF_ID:?}" "${D443F_MODE:?}"
: "${EAS_CORE_NET:?}" "${EAS_DN_NET:?}"
# dn-a and dn-b are not `internal` (the compose file's networks, #580): no route
# off the host all the same, enforced here.
sh /etc/d443f/dn-isolate.sh "${EAS_ID}" "${EAS_DN_NET}.1"
ip route replace 10.45.0.0/16 via "${EAS_DN_NET}.2"
ip route replace "${EAS_CORE_NET}.0/24" via "${EAS_DN_NET}.2"
load_dir=/run/d443f
owner="$(stat -c %u "${load_dir}")"
if [ "${owner}" != "${EAS_UID}" ]; then
  echo "eas-entry ${EAS_ID}: ${load_dir} is owned by uid ${owner}, not ${EAS_UID} (d443f-load-dirs)" >&2
  exit 1
fi
chmod 1777 /var/lib/d443f/cca
sh /etc/d443f/d443f-mode.sh /etc/d443f/eas.yaml.in >/tmp/eas.yaml.mode
sed -e "s/@EAS@/$EAS_ID/g" -e "s/@IP@/$EAS_IP/" -e "s/@AVL@/$EAS_AVL/" \
    -e "s/@ID@/$EAS_NF_ID/" -e "s/@CORE@/$EAS_CORE_NET/g" \
    /tmp/eas.yaml.mode >/tmp/eas.yaml
# nr-she-eas refuses --load-file unless the d443f demo is on (#476 P4): with
# D443F_MODE=off the EAS is D443A's alone and exports no load.
load_args=""
if [ "${D443F_MODE}" != off ]; then
  load_args="--load-file ${load_dir}/eas-load --refresh-s 5"
fi
echo $$ >/tmp/eas.pid
# shellcheck disable=SC2086  # load_args and EAS_ARGS are flag lists (--load 5)
exec setpriv --reuid="${EAS_UID}" --regid="${EAS_UID}" --clear-groups --inh-caps=-all \
  --no-new-privs nr-she-eas -c /tmp/eas.yaml ${load_args} ${EAS_ARGS:-}
