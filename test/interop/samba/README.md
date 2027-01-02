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
structures that it writes: see [the fixtures](#fixtures).

```go
h := spnego.SPNEGOKRB5Authenticate(handler, kt) // GetADCredentials of the credentials has the groups.
```

It was also tested with a forest trust between two domains of Samba, with AES. In both directions, users could use the services of the other domain and
delegate their credentials, without settings. `GetADCredentials` has their domain, their groups there, and the domain local groups of the
service's domain that they are in:

```go
creds.Realm()                                // The realm of the user, such as PARTNER.TEST.
creds.GetADCredentials().LogonDomainName     // Its short name, such as PARTNER. A user name is only unique together with one of these.
creds.GetADCredentials().GroupMembershipSIDs // The groups of both domains.
```

And with a trust in both directions with a realm of [MIT krb5](../mit/README.md) 1.22.3. Users of the domain could use services of that
realm: the client got tickets by itself, also without knowing which realm the service is in, and services saw `user@INTEROP.TEST`. Users of the
MIT realm couldn't use services of the domain.

### Things to know

#### Spec violations

- **The KDC refers clients to another realm that didn't ask for that.** The library follows it, so `canonicalize = true` isn't needed to find
  services of trusted realms. Set it anyway if other KDCs are on the way, as MIT krb5 needs it.

  **Spec violation:** without `canonicalize`, only a request for a ticket-granting ticket may get one for another server:
  [RFC 6806 Section 9](https://datatracker.ietf.org/doc/html/rfc6806#section-9) and [RFC 4120 Section 3.3.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.3.3).
- **Users of an MIT realm that it trusts are refused,** with `KDC_ERR_TGT_REVOKED` if their ticket has no PAC. With the PAC of MIT krb5 it is
  `KRB_ERR_GENERIC`, as that has no logon information, which is a [violation of MIT krb5](../mit/README.md#spec-violations). No setting of this library
  changes that.

  **Spec violation:** they get a ticket, without a PAC if no user of the domain is set for them: [MS-KILE Section 3.3.5.7.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/be1b20cd-b320-41f7-851c-4991538f4029).

- **The signature of its PKINIT reply has a wrong version and tag** where it identifies its certificate. The library reads it.

  **Spec violation:** the version is 3, and the tag of the identifier is implicit: [RFC 5652 Section 5.3](https://datatracker.ietf.org/doc/html/rfc5652#section-5.3).

#### Allowed, but good to know

- **`client.NewAnonymous` doesn't work,** as the domain has no such principal: `KDC_ERR_C_PRINCIPAL_UNKNOWN`. Use the keytab of a computer for
  `client.FASTArmor`.
- **Use `client.PKINITHosts` to log in with a certificate,** with the name of the domain, if that of the domain controller only has its host name. That
  is so with those of an Active Directory certificate authority. Like [Heimdal](../heimdal/README.md), it only has RSA certificates and the group with 2048 bits.
- **Services get RC4 tickets** unless `msDS-SupportedEncryptionTypes` of the account names AES, which was set for these tests. Call
  `crypto.RegisterDeprecatedRC4HMAC` if you can't change that. [RFC 8429 Section 7](https://datatracker.ietf.org/doc/html/rfc8429#section-7) recommends to have them off.
- **Pre-authentication is always asked for,** also from users who are set to not need it. [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3) leaves that to the KDC.
- **A service that impersonates users logs in as its account,** such as `web`, and not as `HTTP/web.interop.test`.
- **`samba-tool` only makes trusts with other domain controllers.** One with an MIT realm needs the LSA interface, as in
  [trust.py](trust.py), and has to be of the type for a Windows domain. The KDC ignores those of the type for MIT realms.

## Fixtures

[generate.sh](generate.sh) writes `test/fixtures/samba/pac.json` with the Python bindings of Samba, for the parts of a PAC that MIT krb5
doesn't write. It needs nothing but Docker.
