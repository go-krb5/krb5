# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

FROM mcr.microsoft.com/dotnet/sdk:11.0@sha256:d50f6bd1a60bcc7a16eb0ea542e5663a7ddba5308a35f106c53e5c4465873831

COPY kerberosnet/peer.csproj kerberosnet/packages.lock.json /src/
RUN dotnet restore --locked-mode /src

COPY kerberosnet/*.cs /src/
RUN dotnet publish --no-restore -o /opt/peer /src

COPY kerberosnet/gsspeer kerberosnet/httppeer kerberosnet/kinit /usr/local/bin/
COPY kerberosnet/start.sh /start.sh
ENTRYPOINT ["/start.sh"]
