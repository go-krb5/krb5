#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs a KDC of Kerberos.NET for INTEROP.TEST.
set -eu

ip=$(hostname -i)
mkdir -p /var/krb5

cat > /etc/krb5.conf <<EOF
[libdefaults]
 default_realm = INTEROP.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 dns_canonicalize_hostname = false
 rdns = false
 forwardable = true
 allow_weak_crypto = true
[realms]
 INTEROP.TEST = {
  kdc = ${ip}:88
 }
[domain_realm]
 .interop.test = INTEROP.TEST
EOF

# The web server uses the GSS-API of MIT krb5, which only sees variables that are set before .NET starts.
export KRB5_KTNAME=/var/krb5/service.keytab
exec dotnet /opt/peer/peer.dll kdc
