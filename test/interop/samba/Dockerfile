# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# What generate.sh runs.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS fixtures

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-samba \
 && rm -rf /var/lib/apt/lists/*

COPY samba/generate.py /src/

ENTRYPOINT ["python3", "/src/generate.py", "/out"]

# What the tests run.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc libc6-dev krb5-user ldb-tools libkrb5-dev openssl python3-samba samba samba-ad-dc samba-ad-provision samba-dsdb-modules winbind \
 && rm -rf /var/lib/apt/lists/*

COPY internal/peer/gsspeer.c /src/
RUN gcc -Wall -Werror -o /usr/local/bin/gsspeer /src/gsspeer.c $(krb5-config --cflags --libs gssapi)

COPY samba/trust.py /usr/local/bin/trust
COPY samba/start.sh internal/peer/pki.sh /
ENTRYPOINT ["/start.sh"]
