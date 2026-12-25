# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# The realm is that of MIT krb5, since the JDK has no KDC.
FROM go-krb5-interop-mit

RUN apt-get update \
 && apt-get install -y --no-install-recommends default-jdk-headless \
 && rm -rf /var/lib/apt/lists/*

COPY peer/GssPeer.java java/jaas.conf java/gsspeer /src/
RUN javac -d /src /src/GssPeer.java && mv /src/gsspeer /usr/local/bin/gsspeer && java -version 2>/etc/java-version
