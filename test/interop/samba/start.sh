#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs a Samba Active Directory domain controller for INTEROP.TEST. The clients in the container are those of MIT krb5.
set -eu

ip=$(hostname -i)
mkdir -p /var/krb5
rm -f /etc/samba/smb.conf

# The extended attributes are kept in a file, since containers can't set those of the security namespace.
samba-tool domain provision --realm=INTEROP.TEST --domain=INTEROP --server-role=dc --dns-backend=NONE \
  --adminpass=Passw0rd-admin --host-name=dc --host-ip="$ip" --option="posix:eadb=/var/lib/samba/private/eadb.tdb" >/dev/null 2>&1

cat > /etc/krb5.conf <<EOF
[libdefaults]
 default_realm = INTEROP.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 dns_canonicalize_hostname = false
 rdns = false
 forwardable = true
 allow_rc4 = true
[realms]
 INTEROP.TEST = {
  kdc = $ip:88
  admin_server = $ip
  kpasswd_server = $ip:464
 }
[domain_realm]
 .interop.test = INTEROP.TEST
EOF

t() { samba-tool "$@" >/dev/null; }

t domain passwordsettings set --min-pwd-age=0 --history-length=0
for p in user plain chuser expired web; do
  t user create $p Passw0rd-$p
done
t user setexpiry --noexpiry web
t user setpassword expired --newpassword=Passw0rd-expired --must-change-at-next-login

t spn add HTTP/web.interop.test web
t spn add cifs/file.interop.test user
t delegation for-any-protocol web on
t delegation add-service web cifs/file.interop.test

# All encryption types that the domain controller has, where the default for services leaves out AES.
cat > /tmp/mod.ldif <<EOF
dn: CN=plain,CN=Users,DC=interop,DC=test
changetype: modify
replace: userAccountControl
userAccountControl: 4194816

dn: CN=web,CN=Users,DC=interop,DC=test
changetype: modify
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 28

dn: CN=web,CN=Users,DC=interop,DC=test
changetype: modify
replace: userAccountControl
userAccountControl: 17367552
EOF
ldbmodify -H /var/lib/samba/private/sam.ldb /tmp/mod.ldif >/dev/null
t domain exportkeytab /var/krb5/service.keytab --principal=HTTP/web.interop.test
t domain exportkeytab /var/krb5/user.keytab --principal=user
cp /var/krb5/service.keytab /etc/krb5.keytab

# The tests limit the encryption types of the clients in /etc/krb5.conf, which the domain controller must not read.
cp /etc/krb5.conf /var/krb5/krb5.conf
KRB5_CONFIG=/var/krb5/krb5.conf samba --foreground --no-process-group --debug-stdout >/var/log/samba.log 2>&1 &
i=0
until echo Passw0rd-user | KRB5CCNAME=/tmp/ready kinit user >/dev/null 2>&1; do
  i=$((i+1)); [ $i -lt 60 ] || { tail -50 /var/log/samba.log >&2; exit 1; }
  sleep 1
done
samba --version
echo ready
wait
