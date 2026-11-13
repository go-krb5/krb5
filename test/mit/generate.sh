#!/bin/sh
# Regenerates gssapi/testdata/mit_tokens.json with MIT krb5 in a container.
set -eu

dir=$(cd "$(dirname "$0")" && pwd)

docker build -q -t go-krb5-mit-fixtures "$dir" >/dev/null
docker run --rm go-krb5-mit-fixtures > "$dir/../../gssapi/testdata/mit_tokens.json"
