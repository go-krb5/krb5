# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60

COPY kerberosnet/peer.csproj kerberosnet/packages.lock.json /src/
RUN dotnet restore --locked-mode /src

COPY kerberosnet/*.cs /src/
RUN dotnet publish --no-restore -o /opt/peer /src

COPY kerberosnet/gsspeer kerberosnet/httppeer kerberosnet/kinit /usr/local/bin/
COPY kerberosnet/start.sh /start.sh
ENTRYPOINT ["/start.sh"]
