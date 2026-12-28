# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# The realm is that of MIT krb5, since the JDK has no KDC.
ARG IMAGES=go-krb5-interop
FROM ${IMAGES}-mit

RUN apt-get update \
 && apt-get install -y --no-install-recommends default-jdk-headless \
 && rm -rf /var/lib/apt/lists/*

COPY internal/peer/GssPeer.java java/HttpPeer.java java/jaas.conf /src/
COPY java/gsspeer java/httppeer /usr/local/bin/
RUN javac -d /src /src/*.java && java -version 2>/etc/java-version
