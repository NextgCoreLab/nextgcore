#!/usr/bin/env bash
# The UPF's wrapper.sh sets forwarding through /proc/sys and refuses to start
# when a value does not read back (#2529).
#
#   k8s/test-upf-wrapper.sh [RENDER...]
#
# Each RENDER is a manifest holding a ConfigMap with a `wrapper.sh` key
# (default k8s/manifests/upf.yaml; CI also passes the Helm chart's `helm
# template`). The script is run under sh with stubbed ip, iptables, sysctl (as
# absent from the image: it fails) and UPF binary, and a fake /proc/sys:
#
#   ok             ip_forward and disable_ipv6 start at 0: both read 1, the UPF starts
#   no ipv6        no net/ipv6 tree (IPv6 off in the kernel): the UPF starts
#   fwd ignored    ip_forward takes the write but reads back empty: no start, FATAL
#   fwd unwritable ip_forward cannot be written: no start, FATAL
#   v6 ignored     disable_ipv6 reads back empty: no start, FATAL
#
# Needs python3 with PyYAML. Exit 0 when every case passes.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $# -gt 0 ]] || set -- "${HERE}/manifests/upf.yaml"

T="$(mktemp -d)"
trap 'rm -rf "${T}"' EXIT
fails=0
ok() { echo "ok   $*"; }
nok() { echo "FAIL $*"; fails=$((fails + 1)); }

mkdir -p "${T}/bin"
cat >"${T}/bin/ip" <<'EOF'
#!/bin/sh
exit 0
EOF
cat >"${T}/bin/iptables" <<'EOF'
#!/bin/sh
exit 0
EOF
cat >"${T}/bin/sysctl" <<'EOF'
#!/bin/sh
echo "sysctl: not in this image" >&2
exit 127
EOF
cat >"${T}/bin/id" <<'EOF'
#!/bin/sh
echo 0
EOF
cat >"${T}/bin/nf-binary" <<'EOF'
#!/bin/sh
echo "UPF-STARTED $*"
EOF
chmod +x "${T}/bin/"*

for render in "$@"; do
  name="$(basename "${render}")"
  src="${T}/wrapper.orig.sh"
  python3 - "${render}" >"${src}" <<'PY' || { nok "${name}: no ConfigMap with wrapper.sh"; continue; }
import sys, yaml
found = [d["data"]["wrapper.sh"] for d in yaml.safe_load_all(open(sys.argv[1]))
         if d and d.get("kind") == "ConfigMap" and "wrapper.sh" in (d.get("data") or {})]
if len(found) != 1:
    sys.exit(1)
sys.stdout.write(found[0])
PY
  # The substitutions must take: a test that ran against the real /proc/sys
  # would pass or fail for reasons of the host.
  if ! grep -q '/proc/sys/' "${src}" || ! grep -q '/usr/local/bin/nf-binary' "${src}"; then
    nok "${name}: wrapper.sh writes no /proc/sys path or execs no /usr/local/bin/nf-binary"
    continue
  fi

  run() {   # run <case>: a fresh fake /proc/sys, prepared by the case
    local c="$1" d="${T}/${name}-$1"
    rm -rf "${d}"; mkdir -p "${d}/sys/net/ipv4" "${d}/sys/net/ipv6/conf/all"
    echo 0 >"${d}/sys/net/ipv4/ip_forward"
    echo 0 >"${d}/sys/net/ipv6/conf/all/disable_ipv6"
    case "${c}" in
      no-ipv6) rm -rf "${d}/sys/net/ipv6" ;;
      fwd-ignored) rm -f "${d}/sys/net/ipv4/ip_forward"; ln -s /dev/null "${d}/sys/net/ipv4/ip_forward" ;;
      fwd-unwritable) rm -f "${d}/sys/net/ipv4/ip_forward"; mkdir "${d}/sys/net/ipv4/ip_forward" ;;
      v6-ignored) rm -f "${d}/sys/net/ipv6/conf/all/disable_ipv6"; ln -s /dev/null "${d}/sys/net/ipv6/conf/all/disable_ipv6" ;;
    esac
    sed -e "s|/proc/sys|${d}/sys|g" -e "s|/usr/local/bin/nf-binary|${T}/bin/nf-binary|g" "${src}" >"${d}/wrapper.sh"
    if grep -q '/proc/sys' "${d}/wrapper.sh"; then echo "unsubstituted /proc/sys" >"${d}/err"; return 99; fi
    PATH="${T}/bin:/usr/bin:/bin" POD_IP=10.0.0.5 sh "${d}/wrapper.sh" >"${d}/out" 2>"${d}/err"
  }
  d="${T}/${name}"

  run ok; rc=$?
  [[ ${rc} == 0 ]] && grep -q '^UPF-STARTED ' "${d}-ok/out" \
    && [[ "$(cat "${d}-ok/sys/net/ipv4/ip_forward")" == 1 && "$(cat "${d}-ok/sys/net/ipv6/conf/all/disable_ipv6")" == 1 ]] \
    && ok "${name}: ok: ip_forward=1 and disable_ipv6=1, the UPF starts" \
    || nok "${name}: ok: rc ${rc}, ip_forward $(cat "${d}-ok/sys/net/ipv4/ip_forward"), err: $(tr '\n' ' ' <"${d}-ok/err")"

  run no-ipv6; rc=$?
  [[ ${rc} == 0 ]] && grep -q '^UPF-STARTED ' "${d}-no-ipv6/out" && [[ "$(cat "${d}-no-ipv6/sys/net/ipv4/ip_forward")" == 1 ]] \
    && ok "${name}: no ipv6 tree: the UPF starts with ip_forward=1" \
    || nok "${name}: no ipv6 tree: rc ${rc}, err: $(tr '\n' ' ' <"${d}-no-ipv6/err")"

  for c in fwd-ignored:net/ipv4/ip_forward fwd-unwritable:net/ipv4/ip_forward v6-ignored:net/ipv6/conf/all/disable_ipv6; do
    k="${c%%:*}"; key="${c#*:}"
    run "${k}"; rc=$?
    [[ ${rc} != 0 && ${rc} != 99 ]] && ! grep -q 'UPF-STARTED' "${d}-${k}/out" \
      && grep -q "FATAL: .*/${key} reads '' after writing 1" "${d}-${k}/err" \
      && ok "${name}: ${k}: refused (rc ${rc}), no UPF start" \
      || nok "${name}: ${k}: rc ${rc}, out: $(tr '\n' ' ' <"${d}-${k}/out"), err: $(tr '\n' ' ' <"${d}-${k}/err")"
  done
done

[[ ${fails} == 0 ]] && echo "upf wrapper: all cases pass" || echo "upf wrapper: ${fails} case(s) failed"
exit $(( fails > 0 ))
