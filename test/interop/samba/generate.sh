#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Regenerates the fixtures in test/fixtures/samba with Samba in a container.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

IMAGE="${INTEROP_IMAGES:-go-krb5-interop}-samba-fixtures"
OUT="${PWD%/*}/fixtures/samba"

mkdir -p "${OUT}"
docker build -q --target fixtures -t "${IMAGE}" -f samba/Dockerfile . >/dev/null
docker run --rm -v "${OUT}:/out" "${IMAGE}"
