# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# MIT krb5 from source, rather than from a distribution, so that the version is known and current.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS build

ARG KRB5_VERSION=1.22.3
ARG KRB5_SHA256=fe90af8441ad9fa9b064b8e53077cefb782a96f8a68276b031dc54af1789ff0b

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl gcc g++ make bison libc6-dev libldap-dev libssl-dev python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

# Both are hosts of MIT. kerberos.org often doesn't answer.
RUN for url in https://web.mit.edu/kerberos/dist https://kerberos.org/dist; do \
      curl -fsSL --retry 3 --retry-connrefused --connect-timeout 20 -o /tmp/krb5.tar.gz "$url/krb5/${KRB5_VERSION%.*}/krb5-${KRB5_VERSION}.tar.gz" && break; \
    done \
 && echo "$KRB5_SHA256  /tmp/krb5.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/krb5.tar.gz -C /tmp \
 && cd /tmp/krb5-${KRB5_VERSION}/src \
 && ./configure --prefix=/usr/local --disable-rpath --without-system-verto --with-ldap >/dev/null \
 && make -j"$(nproc)" >/dev/null \
 && make install >/dev/null \
 && install -D -m 644 -t /usr/local/share/krb5 plugins/kdb/ldap/libkdb_ldap/kerberos.schema \
 && rm -rf /tmp/krb5* \
 && apt-get purge -y --auto-remove curl \
 && if dpkg -l | grep -q 'libkrb5-3\|libgssapi-krb5'; then echo "a system krb5 library is still installed" >&2; exit 1; fi \
 && ldconfig

# What generate.sh runs.
FROM build AS fixtures

COPY mit/generate/ /src/
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /src/requirements.txt

RUN gcc -Wall -Werror -o /usr/local/bin/gssgen /src/gssgen.c $(krb5-config --cflags --libs gssapi) \
 && gcc -Wall -Werror -o /usr/local/bin/mitfix /src/mitfix.c $(krb5-config --cflags --libs gssapi)

ENTRYPOINT ["/opt/venv/bin/python", "/src/generate.py", "/out"]

# What the tests run, and the images of others are built from.
FROM build

COPY internal/peer/gsspeer.c /src/
RUN gcc -Wall -Werror -o /usr/local/bin/gsspeer /src/gsspeer.c $(krb5-config --cflags --libs gssapi)

COPY mit/start.sh mit/partner.sh internal/peer/pki.sh /
ENTRYPOINT ["/start.sh"]
