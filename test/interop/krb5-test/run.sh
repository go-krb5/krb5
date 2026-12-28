#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs the tests which need the servers of go-krb5/krb5-test. It takes the flags of go test. See README.md.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

go test -count=1 "$@" .
