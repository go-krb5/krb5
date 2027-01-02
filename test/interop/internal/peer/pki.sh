#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Makes the certificates for PKINIT in the given directory: that of the KDC, and for the user "user" one with an RSA key and
# one with an elliptic curve. That of the "stranger" has the same name, but is from an authority that nobody trusts.
#
# With "windows" that of the KDC only has its host name, like those of Active Directory.
set -eu

dir=$1
kdc=${2:-}
realm=INTEROP.TEST
mkdir -p "${dir}"
cd "${dir}"

cat > pki.cnf <<EOF
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[kdc]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = 1.3.6.1.5.2.3.5
subjectAltName = otherName:1.3.6.1.5.2.2;SEQUENCE:kdc_name
[windows]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,1.3.6.1.5.2.3.5
subjectAltName = DNS:dc.interop.test,DNS:interop.test
[kdc_name]
realm = EXP:0,GeneralString:${realm}
name = EXP:1,SEQUENCE:kdc_principal
[kdc_principal]
type = EXP:0,INTEGER:2
name = EXP:1,SEQUENCE:kdc_components
[kdc_components]
1 = GeneralString:krbtgt
2 = GeneralString:${realm}
[user]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth,1.3.6.1.5.2.3.4,1.3.6.1.4.1.311.20.2.2
subjectAltName = @user_names
[user_names]
otherName.1 = 1.3.6.1.5.2.2;SEQUENCE:user_name
otherName.2 = 1.3.6.1.4.1.311.20.2.3;UTF8:user@interop.test
[user_name]
realm = EXP:0,GeneralString:${realm}
name = EXP:1,SEQUENCE:user_principal
[user_principal]
type = EXP:0,INTEGER:1
name = EXP:1,SEQUENCE:user_components
[user_components]
1 = GeneralString:user
EOF

key() {
  case $1 in
    rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 ;;
    ec) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 ;;
  esac 2>/dev/null
}

authority() {
  key rsa > "$1.key"
  openssl req -x509 -new -key "$1.key" -out "$1.pem" -days 30 -subj "/CN=$1" -config pki.cnf -extensions ca
}

# name, algorithm, section, subject, authority
certificate() {
  key "$2" > "$1.key"
  openssl req -new -key "$1.key" -subj "/$4" -config pki.cnf |
    openssl x509 -req -CA "$5.pem" -CAkey "$5.key" -set_serial "0x$(openssl rand -hex 8)" -days 30 -extfile pki.cnf -extensions "$3" -out "$1.pem" 2>/dev/null
}

authority ca
authority other
certificate kdc rsa "${kdc:-kdc}" CN=dc.interop.test ca
certificate user rsa user CN=user ca
certificate user-ec ec user CN=user ca
certificate stranger rsa user CN=user other
chmod 644 ./*.key
