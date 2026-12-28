# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# The GSS-API of Kerby uses internals of the JDK that newer versions don't have.
FROM maven:3-eclipse-temurin-8@sha256:828a9894009a9f6b62389a1b9b830f5202ec0ec3c5e188da0b0ab2562567afb8

COPY kerby/pom.xml /src/
RUN mvn -q -B -f /src/pom.xml dependency:copy-dependencies -DoutputDirectory=/opt/kerby

COPY internal/peer/GssPeer.java kerby/*.java kerby/jaas.conf /src/
RUN javac -cp '/opt/kerby/*' -d /src /src/*.java

COPY kerby/gsspeer kerby/kinit /usr/local/bin/
COPY kerby/start.sh /start.sh
ENTRYPOINT ["/start.sh"]
