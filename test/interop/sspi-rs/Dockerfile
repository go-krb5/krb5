# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

ARG IMAGES=go-krb5-interop

FROM rust:1.97-slim-trixie AS build

COPY sspi-rs/Cargo.toml sspi-rs/Cargo.lock /src/
COPY sspi-rs/src /src/src
RUN cargo build --locked --release --manifest-path /src/Cargo.toml

# The realm is that of MIT krb5, since sspi-rs has no KDC.
FROM ${IMAGES}-mit

COPY --from=build /src/target/release/gsspeer /usr/local/libexec/gsspeer
COPY sspi-rs/gsspeer /usr/local/bin/
