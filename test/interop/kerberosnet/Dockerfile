# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

FROM mcr.microsoft.com/dotnet/sdk:10.0

COPY kerberosnet/peer.csproj /src/
RUN dotnet restore /src

COPY kerberosnet/*.cs /src/
RUN dotnet publish --no-restore -o /opt/peer /src

COPY kerberosnet/gsspeer kerberosnet/httppeer kerberosnet/kinit /usr/local/bin/
COPY kerberosnet/start.sh /start.sh
ENTRYPOINT ["/start.sh"]
