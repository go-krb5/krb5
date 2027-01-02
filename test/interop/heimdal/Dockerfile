# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev heimdal-kdc heimdal-clients heimdal-kcm heimdal-multidev openssl \
 && rm -rf /var/lib/apt/lists/*

COPY internal/peer/gsspeer.c /src/
RUN gcc -Wall -Werror -DHEIMDAL -o /usr/local/bin/gsspeer /src/gsspeer.c $(krb5-config.heimdal --cflags --libs gssapi)

COPY heimdal/start.sh internal/peer/pki.sh /
ENTRYPOINT ["/start.sh"]
