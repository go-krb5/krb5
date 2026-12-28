#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs the tests with Kerberos.NET. It takes the flags of go test.

set -euo pipefail

exec "$(dirname "${BASH_SOURCE[0]}")/../internal/run.sh" kerberosnet "$@"
