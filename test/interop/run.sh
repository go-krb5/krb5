#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Builds the images and runs the interoperability tests, one implementation after the other. Arguments name the
# implementations, such as "mit samba"; the default is all of them. A failure doesn't keep the next ones from running.
set -eu

cd "$(dirname "$0")"
[ $# -gt 0 ] || set -- mit mit-ldap heimdal samba kerby kerberosnet java httpd openldap postgresql sspi-rs impacket

for name in "$@"; do
  case ${name} in
    mit|mit-ldap|heimdal|samba|kerby|kerberosnet|java|httpd|openldap|postgresql|sspi-rs|impacket) ;;
    *) echo "unknown implementation: ${name} (mit, mit-ldap, heimdal, samba, kerby, kerberosnet, java, httpd, openldap, postgresql, sspi-rs or impacket)" >&2; exit 2 ;;
  esac
done

failed=

for name in "$@"; do
  echo "=== ${name}"
  if ! ./build.sh "${name}" || ! INTEROP=1 go test -count=1 -run "/^${name}\$" ./internal/suite; then
    failed="${failed} ${name}"
  fi
done

[ -z "${failed}" ] || { echo "failed:${failed}" >&2; exit 1; }
