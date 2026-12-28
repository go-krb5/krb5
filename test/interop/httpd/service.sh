#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Starts Apache httpd, which start.sh of MIT krb5 does when there is this file.
set -eu

mkdir -p /var/krb5/delegated
chown www-data /var/krb5/delegated /var/krb5/service.keytab
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 -subj /CN=web.interop.test -keyout /var/krb5/web.key -out /var/krb5/web.crt 2>/dev/null
apachectl start
