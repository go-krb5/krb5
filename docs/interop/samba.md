<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Samba

[Samba](https://www.samba.org) can be an Active Directory domain controller, with a KDC that is based on Heimdal.

Where Samba departs from the specifications, this page would say **spec violation**. None were found.

## Version 4.22.11

Tested as a KDC with `client`, and as both sides of the GSS-API with `spnego` and `service`, with AES-SHA1 and RC4, which are what it has. This was
the package of Debian 13, whose GSS-API is that of MIT krb5 1.21.3. Everything works without settings. The library also reads the PAC
structures that it writes: see [test/samba](../../test/samba/README.md).

```go
h := spnego.SPNEGOKRB5Authenticate(handler, kt) // GetADCredentials of the credentials has the groups.
```

### Things to know

#### Allowed, but good to know

- **Services get RC4 tickets** unless `msDS-SupportedEncryptionTypes` of the account names AES, which was set for these tests. Call
  `crypto.RegisterDeprecatedRC4HMAC` if you can't change that. [RFC 8429 Section 7](https://datatracker.ietf.org/doc/html/rfc8429#section-7) recommends to have them off.
- **Pre-authentication is always asked for,** also from users who are set to not need it. [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3) leaves that to the KDC.
- **A service that impersonates users logs in as its account,** such as `web`, and not as `HTTP/web.interop.test`.
