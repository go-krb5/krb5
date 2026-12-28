#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs a KDC of Apache Kerby for INTEROP.TEST.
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
[capaths]
 INTEROP.TEST = {
  INTEROP.TEST = .
 }
EOF

exec java -cp '/src:/opt/kerby/*' Kdc "${ip}"
