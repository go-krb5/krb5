#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Builds images and runs the tests of one implementation. The run.sh of each implementation calls this.
#
# Usage:
#   run.sh <name>[,<name>...] [flags of go test]
#
# The first name is that of the directory with the tests. The others are images which they need too, and are built first.
#
# INTEROP_IMAGES is the prefix of the names of the images, so that two checkouts can each have their own.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

IFS=, read -r NAME NEEDS <<<"$1"
shift

export INTEROP_IMAGES="${INTEROP_IMAGES:-go-krb5-interop}"
export INTEROP_RUN="${NAME}-$$"

cleanup() {
  # The tests remove their containers, unless they were interrupted.
  docker ps -aq --filter "label=interop.run=${INTEROP_RUN}" | xargs -r docker rm -f >/dev/null
}

trap cleanup EXIT

for IMAGE in ${NEEDS//,/ } "${NAME}"; do
  docker build --build-arg "IMAGES=${INTEROP_IMAGES}" -t "${INTEROP_IMAGES}-${IMAGE}" -f "${IMAGE}/Dockerfile" .
done

go test -count=1 -timeout 30m "$@" "./${NAME}"
