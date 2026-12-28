#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs an MIT krb5 KDC for PARTNER.TEST, which trusts INTEROP.TEST and is trusted by it, whatever KDC that has.
set -eu

dir=/var/krb5
export KRB5_KDC_PROFILE=${dir}/kdc.conf
mkdir -p ${dir}

cat > /etc/krb5.conf <<EOF
[libdefaults]
 default_realm = PARTNER.TEST
 dns_lookup_kdc = false
 dns_canonicalize_hostname = false
 rdns = false
[realms]
 PARTNER.TEST = {
  kdc = $(hostname -i):88
 }
[domain_realm]
 .partner.test = PARTNER.TEST
 .interop.test = INTEROP.TEST
EOF

cat > ${dir}/kdc.conf <<EOF
[kdcdefaults]
 kdc_ports = 88
 kdc_tcp_ports = 88
[realms]
 PARTNER.TEST = {
  database_name = ${dir}/PARTNER.TEST
  key_stash_file = ${dir}/PARTNER.TEST.stash
  supported_enctypes = aes256-cts:normal aes128-cts:normal
 }
EOF

kdb5_util create -s -P master -r PARTNER.TEST >/dev/null

k() { kadmin.local -q "$*" >/dev/null; }

k 'addprinc +requires_preauth -pw Passw0rd-partner partner'
k 'addprinc -randkey HTTP/web.partner.test'
k "ktadd -norandkey -k ${dir}/service.keytab HTTP/web.partner.test"
k 'addprinc -pw Passw0rd-trust krbtgt/INTEROP.TEST@PARTNER.TEST'
k 'addprinc -pw Passw0rd-trust krbtgt/PARTNER.TEST@INTEROP.TEST'
cp ${dir}/service.keytab /etc/krb5.keytab

krb5kdc
echo ready
exec sleep infinity
