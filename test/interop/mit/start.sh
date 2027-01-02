#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs an MIT krb5 KDC for INTEROP.TEST on port 88, and one for FAR.TEST and HUB.TEST on port 8888. FAR.TEST only trusts
# INTEROP.TEST through HUB.TEST, which isn't on the hierarchical path between the two.
set -eu

ip=$(hostname -i)
dir=/var/krb5
export KRB5_CONFIG=${dir}/krb5.conf KRB5_KDC_PROFILE=${dir}/kdc.conf
mkdir -p ${dir}

cat > ${dir}/krb5.conf <<EOF
[libdefaults]
 default_realm = INTEROP.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 dns_canonicalize_hostname = false
 rdns = false
 forwardable = true
 allow_des3 = true
 allow_rc4 = true
 allow_weak_crypto = true
[realms]
 INTEROP.TEST = {
  kdc = ${ip}:88
  admin_server = ${ip}:749
  kpasswd_server = ${ip}:464
 }
 FAR.TEST = {
  kdc = ${ip}:8888
 }
 HUB.TEST = {
  kdc = ${ip}:8888
 }
[domain_realm]
 .interop.test = INTEROP.TEST
EOF

/pki.sh ${dir}/pki

# Only the KDC of the realms on the way knows the path, so that of INTEROP.TEST can't check it.
{ cat ${dir}/krb5.conf; printf '[capaths]\n FAR.TEST = {\n  INTEROP.TEST = HUB.TEST\n }\n'; } > ${dir}/krb5-far.conf

# The LDAP module has the attribute that S4U2Proxy needs, which the default one has no place for.
module=${KDB_MODULE:-}
base=dc=interop,dc=test

realm() {
  cat <<EOF
 $1 = {
  database_name = ${dir}/$1
  key_stash_file = ${dir}/$1.stash
${module:+  database_module = ${module}
}  pkinit_identity = FILE:${dir}/pki/kdc.pem,${dir}/pki/kdc.key
  pkinit_anchors = FILE:${dir}/pki/ca.pem
  pkinit_require_freshness = true
  acl_file = ${dir}/kadm5.acl
  max_renewable_life = 7d
  reject_bad_transit = false
  supported_enctypes = aes256-cts:normal aes128-cts:normal aes256-sha2:normal aes128-sha2:normal des3-cbc-sha1:normal rc4-hmac:normal camellia256-cts:normal camellia128-cts:normal
 }
EOF
}

{ printf '[kdcdefaults]\n kdc_ports = 88\n kdc_tcp_ports = 88\n[realms]\n'; realm INTEROP.TEST; realm FAR.TEST; realm HUB.TEST; } > ${dir}/kdc.conf
{ printf '[kdcdefaults]\n kdc_ports = 8888\n kdc_tcp_ports = 8888\n[realms]\n'; realm FAR.TEST; realm HUB.TEST; } > ${dir}/kdc-far.conf

# Two more KDCs for INTEROP.TEST, on the ports 8889 and 8890. A client can only prove its key to them with SPAKE, and the second
# one sends its challenge first.
{
  sed 's/^\[libdefaults\]/&\n spake_preauth_groups = edwards25519/' ${dir}/krb5.conf
  printf '[plugins]\n kdcpreauth = {\n  disable = encrypted_timestamp\n  disable = encrypted_challenge\n }\n'
} > ${dir}/krb5-spake.conf
{ printf '[kdcdefaults]\n kdc_ports = 8889\n kdc_tcp_ports = 8889\n[realms]\n'; realm INTEROP.TEST; } > ${dir}/kdc-spake.conf
{
  printf '[kdcdefaults]\n spake_preauth_kdc_challenge = edwards25519\n kdc_ports = 8890\n kdc_tcp_ports = 8890\n[realms]\n'
  realm INTEROP.TEST
} > ${dir}/kdc-spake-challenge.conf
echo 'admin@INTEROP.TEST *' > ${dir}/kadm5.acl

ldap() {
  mkdir -p ${dir}/ldap /run/slapd
  cat > ${dir}/slapd.conf <<EOF
include /etc/ldap/schema/core.schema
include /usr/local/share/krb5/kerberos.schema
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile ${dir}/slapd.pid
database mdb
suffix ${base}
directory ${dir}/ldap
rootdn cn=admin,${base}
rootpw master
index krbPrincipalName eq,pres,sub
EOF
  slapd -h ldapi:/// -f ${dir}/slapd.conf
  ldapadd -x -H ldapi:/// -D cn=admin,${base} -w master >/dev/null <<EOF
dn: ${base}
objectClass: dcObject
objectClass: organization
o: interop
dc: interop
EOF
  for f in ${dir}/kdc.conf ${dir}/kdc-far.conf ${dir}/kdc-spake.conf ${dir}/kdc-spake-challenge.conf; do
    cat >> "${f}" <<EOF
[dbmodules]
 ldap = {
  db_library = kldap
  ldap_kerberos_container_dn = cn=krb5,${base}
  ldap_kdc_dn = cn=admin,${base}
  ldap_kadmind_dn = cn=admin,${base}
  ldap_service_password_file = ${dir}/ldap.stash
  ldap_servers = ldapi:///
 }
EOF
  done
  printf 'master\nmaster\n' | kdb5_ldap_util stashsrvpw -f ${dir}/ldap.stash cn=admin,${base} >/dev/null
}

create() {
  case ${module} in
    ldap) kdb5_ldap_util -D cn=admin,${base} -w master -H ldapi:/// create -s -P master -r "$1" >/dev/null ;;
    *) kdb5_util create -s -P master -r "$1" >/dev/null ;;
  esac
}

[ "${module}" != ldap ] || ldap

k() { r=$1; shift; kadmin.local -r "${r}" -q "$*" >/dev/null; }

for r in INTEROP.TEST FAR.TEST HUB.TEST; do
  create ${r}
done

k INTEROP.TEST 'addprinc +requires_preauth -pw Passw0rd-user user'
k INTEROP.TEST 'addprinc -pw Passw0rd-plain plain'
k INTEROP.TEST 'addprinc +requires_preauth -pw Passw0rd-admin admin'
k INTEROP.TEST 'addprinc +requires_preauth -pw Passw0rd-chuser chuser'
k INTEROP.TEST 'addprinc +requires_preauth +needchange -pw Passw0rd-expired expired'
k INTEROP.TEST 'addprinc -randkey WELLKNOWN/ANONYMOUS'
k INTEROP.TEST 'addprinc -randkey HTTP/web.interop.test'
k INTEROP.TEST 'modprinc +ok_to_auth_as_delegate +ok_as_delegate HTTP/web.interop.test'
k INTEROP.TEST 'alias alias@INTEROP.TEST user@INTEROP.TEST'
k INTEROP.TEST "ktadd -norandkey -k ${dir}/service.keytab HTTP/web.interop.test"
k INTEROP.TEST "ktadd -norandkey -k ${dir}/user.keytab user"

if [ "${module}" = ldap ]; then
  k INTEROP.TEST 'addprinc -randkey cifs/file.interop.test'
  ldapmodify -x -H ldapi:/// -D cn=admin,${base} -w master >/dev/null <<EOF
dn: krbPrincipalName=HTTP/web.interop.test@INTEROP.TEST,cn=INTEROP.TEST,cn=krb5,${base}
changetype: modify
add: krbAllowedToDelegateTo
krbAllowedToDelegateTo: cifs/file.interop.test@INTEROP.TEST
EOF
fi

k FAR.TEST 'addprinc +requires_preauth -pw Passw0rd-far far'
k FAR.TEST 'addprinc -pw far-hub krbtgt/HUB.TEST@FAR.TEST'
k HUB.TEST 'addprinc -pw far-hub krbtgt/HUB.TEST@FAR.TEST'
k HUB.TEST 'addprinc -pw hub-interop krbtgt/INTEROP.TEST@HUB.TEST'
k INTEROP.TEST 'addprinc -pw hub-interop krbtgt/INTEROP.TEST@HUB.TEST'

KRB5_CONFIG=${dir}/krb5-far.conf KRB5_KDC_PROFILE=${dir}/kdc-far.conf krb5kdc -r FAR.TEST -r HUB.TEST -P ${dir}/far.pid
krb5kdc -r INTEROP.TEST -P ${dir}/kdc.pid
for n in spake spake-challenge; do
  KRB5_CONFIG=${dir}/krb5-spake.conf KRB5_KDC_PROFILE=${dir}/kdc-${n}.conf krb5kdc -r INTEROP.TEST -P ${dir}/${n}.pid
done
kadmind

# The tests limit the encryption types of the clients in this copy, which the KDC doesn't read.
cp ${dir}/krb5.conf /etc/krb5.conf
cp ${dir}/service.keytab /etc/krb5.keytab
[ ! -x /service.sh ] || /service.sh
klist -V
echo ready
exec sleep infinity
