#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs the interoperability tests, one implementation after the other. A failure doesn't keep the next ones from running.
#
# Usage:
#   run.sh             Run all of them, except for krb5-test, which needs servers that no container here has.
#   run.sh <name>...   Run those of the named directories, such as "mit samba".

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

if [[ $# -eq 0 ]]; then
  for SCRIPT in */run.sh; do
    NAME="$(dirname "${SCRIPT}")"

    # internal/run.sh is what the others call.
    [[ "${NAME}" == internal || "${NAME}" == krb5-test ]] || set -- "$@" "${NAME}"
  done
fi

FAILED=()

for NAME in "$@"; do
  echo "==> ${NAME}"
  "./${NAME}/run.sh" || FAILED+=("${NAME}")
done

if [[ ${#FAILED[@]} -ne 0 ]]; then
  echo "failed: ${FAILED[*]}" >&2
  exit 1
fi
