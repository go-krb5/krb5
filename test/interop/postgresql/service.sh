#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Starts PostgreSQL, which takes only users of the realm.
set -eu

dir=/var/krb5
kadmin.local -q 'addprinc -randkey postgres/web.interop.test' >/dev/null
kadmin.local -q "ktadd -norandkey -k ${dir}/service.keytab postgres/web.interop.test" >/dev/null
chmod 644 ${dir}/service.keytab

data=$(echo /etc/postgresql/*/main)
printf 'local all all peer\nhost all all all gss include_realm=0 krb_realm=INTEROP.TEST\n' > "${data}/pg_hba.conf"
cat >> "${data}/postgresql.conf" <<EOF
listen_addresses = '*'
krb_server_keyfile = '${dir}/service.keytab'
gss_accept_delegation = on
EOF

unset KRB5_CONFIG KRB5_KDC_PROFILE
cp ${dir}/krb5.conf /etc/krb5.conf
service postgresql start >/dev/null
su postgres -c 'createuser user && createdb -O user user'
