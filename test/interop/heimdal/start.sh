#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Runs a Heimdal KDC and kpasswdd for INTEROP.TEST.
set -eu

ip=$(hostname -i)
dir=/var/lib/heimdal-kdc
mkdir -p ${dir} /var/krb5

/pki.sh /var/krb5/pki

cat > /etc/krb5.conf <<EOF
[libdefaults]
 default_realm = INTEROP.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 dns_canonicalize_hostname = false
 forwardable = true
 allow_weak_crypto = true
[realms]
 INTEROP.TEST = {
  kdc = ${ip}:88
  admin_server = ${ip}:749
  kpasswd_server = ${ip}:464
 }
[domain_realm]
 .interop.test = INTEROP.TEST
[kadmin]
 default_keys = aes256-cts-hmac-sha1-96:pw-salt aes128-cts-hmac-sha1-96:pw-salt aes256-cts-hmac-sha384-192:pw-salt aes128-cts-hmac-sha256-128:pw-salt des3-cbc-sha1:pw-salt arcfour-hmac-md5:pw-salt
[kdc]
 database = {
  dbname = ${dir}/heimdal
  acl_file = ${dir}/kadmind.acl
  mkey_file = ${dir}/m-key
 }
 enable-pkinit = yes
 allow-anonymous = yes
 pkinit_identity = FILE:/var/krb5/pki/kdc.pem,/var/krb5/pki/kdc.key
 pkinit_anchors = FILE:/var/krb5/pki/ca.pem
 pkinit_principal_in_certificate = yes
[password_quality]
 min_length = 8
 policies = builtin:minimum-length
EOF

echo "admin@INTEROP.TEST all" | tee /etc/heimdal-kdc/kadmind.acl > ${dir}/kadmind.acl
k() { kadmin.heimdal -l "$@" >/dev/null; }
add() { k add --use-defaults "$@"; }

kstash --random-key >/dev/null 2>&1
k init --realm-max-ticket-life=1d --realm-max-renewable-life=7d INTEROP.TEST

for p in user plain admin chuser expired; do
  add --password=Passw0rd-${p} ${p}
  k modify --attributes=requires-pre-auth ${p}
done
k modify --attributes=-requires-pre-auth plain
k modify --attributes=requires-pre-auth,requires-pw-change expired
k modify --alias=alias@INTEROP.TEST user
add --random-key HTTP/web.interop.test
add --random-key cifs/file.interop.test
k modify --attributes=trusted-for-delegation,ok-as-delegate --constrained-delegation=cifs/file.interop.test@INTEROP.TEST HTTP/web.interop.test
k ext_keytab -k /var/krb5/service.keytab HTTP/web.interop.test
k ext_keytab -k /var/krb5/user.keytab user
cp /var/krb5/service.keytab /etc/krb5.keytab

kdc=$(command -v kdc || echo /usr/lib/heimdal-servers/kdc)
kpasswdd=$(command -v kpasswdd || echo /usr/lib/heimdal-servers/kpasswdd)
${kdc} --addresses="${ip}" &
kdc_pid=$!
${kpasswdd} &
kpasswdd_pid=$!

# Port 88 is 0058, on TCP and UDP, and 464 is 01D0, which kpasswdd only has on UDP. The state of a TCP listener is 0A.
listening() {
  grep -q ':0058 [0-9A-F:]* 0A ' /proc/net/tcp && grep -q ':0058 ' /proc/net/udp && grep -q ':01D0 ' /proc/net/udp
}
i=0
until listening; do
  i=$((i+1))
  if [ ${i} -gt 60 ] || ! kill -0 ${kdc_pid} || ! kill -0 ${kpasswdd_pid}; then
    echo "the KDC or kpasswdd did not start" >&2
    exit 1
  fi
  sleep 0.5
done
kinit.heimdal --version 2>&1 | head -1
echo ready
wait
