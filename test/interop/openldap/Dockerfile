# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# OpenLDAP and Cyrus SASL of Debian, with the KDC and the GSS-API of the image of MIT krb5, which come first for the
# loader.
ARG IMAGES=go-krb5-interop
FROM ${IMAGES}-mit

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ldap-utils libsasl2-modules-gssapi-mit slapd \
 && rm -rf /var/lib/apt/lists/* \
 && ldd /usr/lib/x86_64-linux-gnu/sasl2/libgssapiv2.so | grep -q /usr/local/lib/libgssapi_krb5.so

COPY openldap/service.sh /service.sh
