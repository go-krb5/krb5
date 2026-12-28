#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs the tests with MIT krb5 and its LDAP database. It takes the flags of go test. The image of MIT krb5 has the KDC.

set -euo pipefail

exec "$(dirname "${BASH_SOURCE[0]}")/../internal/run.sh" mit-ldap,mit "$@"
