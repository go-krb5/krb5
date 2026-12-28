#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Starts slapd with an entry whose description is far longer than a buffer of the security layer.
set -eu

dir=/var/krb5
base=dc=interop,dc=test
mkdir -p ${dir}/directory
kadmin.local -q 'addprinc -randkey ldap/web.interop.test' >/dev/null
kadmin.local -q "ktadd -norandkey -k ${dir}/service.keytab ldap/web.interop.test" >/dev/null

cat > ${dir}/slapd-service.conf <<EOF
include /etc/ldap/schema/core.schema
modulepath /usr/lib/ldap
moduleload back_mdb
sasl-host web.interop.test
sasl-realm INTEROP.TEST
access to * by users read by anonymous auth
database mdb
suffix ${base}
directory ${dir}/directory
EOF

slapadd -f ${dir}/slapd-service.conf <<EOF
dn: ${base}
objectClass: dcObject
objectClass: organization
o: interop
dc: interop
description: $(yes body | head -n 20000 | tr '\n' ' ')
EOF

KRB5_KTNAME=${dir}/service.keytab KRB5_CONFIG=/etc/krb5.conf slapd -h ldap:/// -f ${dir}/slapd-service.conf
