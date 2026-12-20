#!/usr/bin/env bash
# Build and push the D442S images for a cluster run (nextgsim#451 K): D442A's
# build-images.sh (C8, ../demo-d442a-senf-tracking/build-images.sh --help) for
# this overlay. senfd gets demo-d442s-sense-to-connect from profiles/demo/
# profile.env, nr-gnb the same feature (both imply demo-d442a-senf-tracking),
# and every image the tag demo-d442s-sense-to-connect-<nextgcore sha8>-<nextgsim sha8>.
# The AF and the UE (with nr-cli) are D442A's. Then:
#   CORE_IMAGE_TAG=<tag> SIM_IMAGE_TAG=<tag> SIM_SHA=<nextgsim sha> \
#     k8s/demo-check.sh d442s-sense-to-connect hints
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
D442_OVERLAY=demo-d442s-sense-to-connect exec "${HERE}/../demo-d442a-senf-tracking/build-images.sh" "$@"
