# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

FROM debian:trixie-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc libc6-dev krb5-user ldb-tools libkrb5-dev python3-samba samba samba-ad-dc samba-ad-provision samba-dsdb-modules winbind \
 && rm -rf /var/lib/apt/lists/*

COPY internal/peer/gsspeer.c /src/
RUN gcc -Wall -Werror -o /usr/local/bin/gsspeer /src/gsspeer.c $(krb5-config --cflags --libs gssapi)

COPY samba/trust.py /usr/local/bin/trust
COPY samba/start.sh /start.sh
ENTRYPOINT ["/start.sh"]
