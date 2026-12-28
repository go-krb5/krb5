#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Regenerates the fixtures in test/fixtures/mit with MIT krb5 in a container. Arguments name the fixtures to write,
# such as "crypto kdc"; the default is all of them.
set -eu

dir=$(cd "$(dirname "$0")" && pwd)
out="${dir}/../../fixtures/mit"

mkdir -p "${out}"
docker build -q -t go-krb5-mit-fixtures -f "${dir}/Dockerfile.base" "${dir}" >/dev/null
docker run --rm -v "${out}:/out" go-krb5-mit-fixtures "$@"
