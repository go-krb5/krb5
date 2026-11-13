FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gcc libc6-dev libkrb5-dev krb5-kdc krb5-admin-server krb5-user \
      python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir k5test

COPY gssgen.c generate.py /src/

RUN gcc -Wall -Werror -o /usr/local/bin/gssgen /src/gssgen.c $(krb5-config --cflags --libs gssapi)

ENTRYPOINT ["/opt/venv/bin/python", "/src/generate.py"]
