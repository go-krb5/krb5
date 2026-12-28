# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# MIT krb5 with its database in OpenLDAP, which S4U2Proxy needs.
ARG IMAGES=go-krb5-interop
FROM ${IMAGES}-mit

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils \
 && rm -rf /var/lib/apt/lists/* \
 && if dpkg -l | grep -q 'libkrb5-3\|libgssapi-krb5'; then echo "a system krb5 library is installed" >&2; exit 1; fi

ENV KDB_MODULE=ldap
