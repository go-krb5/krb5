# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-samba \
 && rm -rf /var/lib/apt/lists/*

COPY generate.py /src/

ENTRYPOINT ["python3", "/src/generate.py", "/out"]
