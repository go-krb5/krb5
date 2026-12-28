#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Regenerates the fixtures in test/fixtures/samba with Samba in a container.
set -eu

dir=$(cd "$(dirname "$0")" && pwd)
out="${dir}/../../fixtures/samba"

mkdir -p "${out}"
docker build -q -t go-krb5-samba-fixtures -f "${dir}/Dockerfile.fixtures" "${dir}" >/dev/null
docker run --rm -v "${out}:/out" go-krb5-samba-fixtures
