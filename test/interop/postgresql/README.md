<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# PostgreSQL

[PostgreSQL](https://www.postgresql.org) can authenticate users with Kerberos, and encrypt the connection with it instead of TLS. It uses the
GSS-API of [MIT krb5](../mit/README.md) here.

No spec violations were found.

## Version 17.12

Tested with the version of Debian 13 and with MIT krb5 1.22.3: a client for the server, and a service for `psql`. With all six encryption types,
both only authenticated, or [encrypted the connection](https://www.postgresql.org/docs/17/protocol-flow.html#PROTOCOL-FLOW-GSSAPI) as well, with queries and results longer than a packet. Credentials
were delegated in both directions.

After the answer to `GSSENCRequest`, the packets are those of `gssapi.SecureConn`:

```go
session, err := gssapi.NewSecurityLayerSession(key, gssapi.SecurityLayerConfidentiality, true, 16380,
	gssapi.InitialSendSequenceNumber(send), gssapi.InitialReceiveSequenceNumber(receive),
)
conn = gssapi.NewSecureConn(conn, session)
```

The [test](../internal/suite/postgres_test.go) shows all of the steps.

### Things to know

- **Packets have at most 16384 bytes with their length,** so the size for `gssapi` is 16380. The server and `psql` close the connection otherwise.
- **The tokens are those of Kerberos without SPNEGO.**
- **The server only takes delegated credentials** with `gss_accept_delegation = on`, and `psql` only delegates them with `gssdelegation=1`.
