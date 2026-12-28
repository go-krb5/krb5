#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Builds the images that the interoperability tests run. Arguments name the implementations, such as "mit samba"; the
# default is all of them. INTEROP_IMAGES is the prefix of the names of the images, so that two checkouts can each have
# their own.
set -eu

images=${INTEROP_IMAGES:-go-krb5-interop}

cd "$(dirname "$0")"
[ $# -gt 0 ] || set -- mit mit-ldap heimdal samba kerby kerberosnet java httpd openldap postgresql sspi-rs impacket

for name in "$@"; do
  # Samba is also tested with a realm of MIT krb5 that it trusts.
  case ${name} in
    mit|mit-ldap|samba|java|httpd|openldap|postgresql|sspi-rs|impacket) docker build -t "${images}-mit-base" -f mit/Dockerfile.base mit; docker build --build-arg "IMAGES=${images}" -t "${images}-mit" -f mit/Dockerfile . ;;
  esac
  [ "${name}" = mit ] || docker build --build-arg "IMAGES=${images}" -t "${images}-${name}" -f "${name}/Dockerfile" .
done
