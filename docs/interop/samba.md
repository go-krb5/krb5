<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Samba

[Samba](https://www.samba.org) can be an Active Directory domain controller, with a KDC that is based on Heimdal.

Where Samba departs from the specifications, this page says **spec violation** and links to the section. Everything else is allowed.

## Version 4.22.11

Tested as a KDC with `client`, and as both sides of the GSS-API with `spnego` and `service`, with AES-SHA1 and RC4, which are what it has. This was
the package of Debian 13, whose GSS-API is that of MIT krb5 1.21.3. Everything works without settings. The library also reads the PAC
structures that it writes: see [test/samba](../../test/samba/README.md).

```go
h := spnego.SPNEGOKRB5Authenticate(handler, kt) // GetADCredentials of the credentials has the groups.
```

It was also tested with a trust in both directions with a realm of [MIT krb5](mit.md) 1.22.3. Users of the domain could use services of that
realm: the client got tickets by itself, also without knowing which realm the service is in, and services saw `user@INTEROP.TEST`. Users of the
MIT realm couldn't use services of the domain.

### Things to know

#### Spec violations

- **The KDC refers clients to another realm that didn't ask for that.** The library follows it, so `canonicalize = true` isn't needed to find
  services of trusted realms. Set it anyway if other KDCs are on the way, as MIT krb5 needs it.

  **Spec violation:** without `canonicalize`, only a request for a ticket-granting ticket may get one for another server:
  [RFC 6806 Section 9](https://datatracker.ietf.org/doc/html/rfc6806#section-9) and [RFC 4120 Section 3.3.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.3.3).

#### Allowed, but good to know

- **Services get RC4 tickets** unless `msDS-SupportedEncryptionTypes` of the account names AES, which was set for these tests. Call
  `crypto.RegisterDeprecatedRC4HMAC` if you can't change that. [RFC 8429 Section 7](https://datatracker.ietf.org/doc/html/rfc8429#section-7) recommends to have them off.
- **Pre-authentication is always asked for,** also from users who are set to not need it. [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3) leaves that to the KDC.
- **A service that impersonates users logs in as its account,** such as `web`, and not as `HTTP/web.interop.test`.
- **Users of an MIT realm that it trusts are refused,** with `KRB_ERR_GENERIC`, or with `KDC_ERR_TGT_REVOKED` if their ticket has no PAC. The KDC
  needs a PAC with logon information from the other side, which MIT krb5 doesn't write. No setting of this library changes that.
- **`samba-tool` only makes trusts with other domain controllers.** One with an MIT realm needs the LSA interface, as in
  [trust.py](../../test/interop/samba/trust.py), and has to be of the type for a Windows domain. The KDC ignores those of the type for MIT realms.
