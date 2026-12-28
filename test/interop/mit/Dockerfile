# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# The MIT krb5 of the fixtures, which mit/Dockerfile.base builds from source. build.sh gives it a name of its own, so that it can't
# replace the image of mit/generate.sh while that runs.
ARG IMAGES=go-krb5-interop
FROM ${IMAGES}-mit-base

COPY internal/peer/gsspeer.c /src/
RUN gcc -Wall -Werror -o /usr/local/bin/gsspeer /src/gsspeer.c $(krb5-config --cflags --libs gssapi)

COPY mit/start.sh mit/partner.sh /
ENTRYPOINT ["/start.sh"]
