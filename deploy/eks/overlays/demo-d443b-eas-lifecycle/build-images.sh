#!/usr/bin/env bash
# Build and push the images of demo d443b-eas-lifecycle (nextgsim#472): D443A's
# build-images.sh (../demo-d443a-edge-budget/build-images.sh, whose header lists
# its inputs) for this overlay. The binaries need this demo's feature as well:
#   nextgcore-eesd   demo-d443a-edge-budget,demo-d443b-eas-lifecycle
#   nr-ue, nr-she-eas   demo-d443b-eas-lifecycle (it implies D443A's)
# and every tag is demo-d443b-eas-lifecycle-<sha>.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
D443_KEY=d443b-eas-lifecycle exec "${HERE}/../demo-d443a-edge-budget/build-images.sh" "$@"
