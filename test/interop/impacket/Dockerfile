# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# The realm is that of MIT krb5, since Impacket has no KDC.
ARG IMAGES=go-krb5-interop
FROM ${IMAGES}-mit

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/impacket \
 && /opt/impacket/bin/pip install --no-cache-dir impacket==0.13.1

COPY impacket/peer.py /opt/impacket/peer.py
COPY impacket/gsspeer impacket/kinit /usr/local/sbin/
COPY impacket/service.sh /service.sh
