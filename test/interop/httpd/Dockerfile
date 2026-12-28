# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# curl and mod_auth_gssapi of Debian, with the KDC and the GSS-API of the image of MIT krb5, which come first for the
# loader.
ARG IMAGES=go-krb5-interop
FROM ${IMAGES}-mit

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2 curl libapache2-mod-auth-gssapi openssl \
 && rm -rf /var/lib/apt/lists/* \
 && ldd /usr/lib/apache2/modules/mod_auth_gssapi.so | grep -q /usr/local/lib/libgssapi_krb5.so \
 && a2enmod -q auth_gssapi cgid ssl && a2dissite -q 000-default

COPY httpd/site.conf /etc/apache2/sites-enabled/interop.conf
COPY httpd/echo /usr/lib/cgi-bin/echo
COPY httpd/httppeer /usr/local/bin/httppeer
COPY httpd/service.sh /service.sh
