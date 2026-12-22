#!/usr/bin/env bash
# PROFILE=openshift's teardown, kept for the alias's release (#2561): the
# teardown is platforms/openshift/teardown.sh, with the same arguments.
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")/../../platforms/openshift" && pwd)/teardown.sh" "$@"
