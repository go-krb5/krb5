<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# OpenLDAP

[OpenLDAP](https://www.openldap.org) authenticates with Kerberos through [Cyrus SASL](https://www.cyrusimap.org/sasl/), which can also protect the
connection. Both use the GSS-API of [MIT krb5](../mit/README.md) here.

No spec violations were found.

## Version 2.6.10 with Cyrus SASL 2.1.28

Tested with the versions of Debian 13 and with MIT krb5 1.22.3: a client for `slapd`, and a service for `ldapwhoami`. With all six encryption
types, both sides negotiated each of the security layers with the mechanism `GSSAPI` ([RFC 4752](https://datatracker.ietf.org/doc/html/rfc4752)): none, signed
and encrypted. The client also used `GSS-SPNEGO`. Requests and replies were longer than a buffer.

`GSSAPI` has the tokens of Kerberos without SPNEGO, and the application negotiates the layer with
[Wrap tokens that are only signed](https://datatracker.ietf.org/doc/html/rfc4752#section-3.1). The [test](../internal/suite/ldap_test.go) shows all of the steps. `GSS-SPNEGO` needs less:

```go
s := spnego.SPNEGOClient(cl, "ldap/ldap.example.org", spnego.MutualAuthentication())

// Send the token of s.InitSecContext in a bind request, and give the credentials in the response to s.VerifyMutual.

session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 65536,
	gssapi.MaxReceiveBufferSize(0), // Without this, long replies are refused.
)
conn = gssapi.NewSecureConn(conn, session)
```

### Things to know

- **Set `gssapi.MaxReceiveBufferSize` with `GSS-SPNEGO`.** Neither side says how much it can receive with this mechanism. `slapd` closes the
  connection if a buffer has more than 65536 bytes, but sends slightly longer ones itself. With `GSSAPI` both sides say it, and `slapd` keeps to that.
- **RC4 needs `gssapi.AllowReplayableIntegrity`** with `GSSAPI`, also to encrypt, as the layer is negotiated with messages that are only signed.
- **The sequence numbers continue** after the negotiation, which takes one message in each direction.
