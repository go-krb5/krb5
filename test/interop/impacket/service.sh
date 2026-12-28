#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Creates the principal of the directory, which the LDAP client of Impacket asks for.
set -eu

kadmin.local -q 'addprinc -randkey ldap/web.interop.test' >/dev/null
kadmin.local -q 'ktadd -norandkey -k /var/krb5/service.keytab ldap/web.interop.test' >/dev/null
