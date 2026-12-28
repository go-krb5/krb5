#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Regenerates the JSON files in test/fixtures/mit with MIT krb5 in a container. Arguments name the fixtures to write, such
# as "crypto kdc"; the default is all of them.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

IMAGE="${INTEROP_IMAGES:-go-krb5-interop}-mit-fixtures"
OUT="${PWD%/*}/fixtures/mit"

mkdir -p "${OUT}"
docker build -q --target fixtures -t "${IMAGE}" -f mit/Dockerfile . >/dev/null
docker run --rm -v "${OUT}:/out" "${IMAGE}" "$@"
