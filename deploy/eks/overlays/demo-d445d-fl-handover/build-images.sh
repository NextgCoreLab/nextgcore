#!/usr/bin/env bash
# Build and push the D445D images for a cluster run (nextgsim#481): D445A's
# build-images.sh (../demo-d445a-fl-t8/build-images.sh says what it needs) with
# this overlay's name in the tags. nr-ue is built with
# --features demo-d445d-fl-handover; every other binary is D445A's. Then:
#   CORE_IMAGE_TAG=<core tag> SIM_IMAGE_TAG=<sim tag> \
#     k8s/demo-check.sh d445d-fl-handover handover
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
D445_OVERLAY=demo-d445d-fl-handover exec "${HERE}/../demo-d445a-fl-t8/build-images.sh" "$@"
