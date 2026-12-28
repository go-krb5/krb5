# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev heimdal-kdc heimdal-clients heimdal-kcm heimdal-multidev \
 && rm -rf /var/lib/apt/lists/*

COPY internal/peer/gsspeer.c /src/
RUN gcc -Wall -Werror -DHEIMDAL -o /usr/local/bin/gsspeer /src/gsspeer.c $(krb5-config.heimdal --cflags --libs gssapi)

COPY heimdal/start.sh /start.sh
ENTRYPOINT ["/start.sh"]
