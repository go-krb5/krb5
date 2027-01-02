<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Heimdal

[Heimdal](https://github.com/heimdal/heimdal) is an implementation of Kerberos with a KDC and a GSS-API of its own. Samba and macOS come with versions
of it.

Where Heimdal departs from the RFCs, this page says **spec violation** and links to the section. Everything else is allowed.

## Version 7.8.0

Tested as a KDC with `client`, and as both sides of the GSS-API with `spnego` and `service`, with all six encryption types that both have.
This was the package of Debian 13, `7.8.git20221117`. Everything works without settings, once RC4 and triple DES are [registered](../README.md#settings).

### Things to know

#### Spec violations

- **Don't set `udp_preference_limit = 1`** if passwords are to be changed. `kpasswdd` doesn't listen on TCP, and with that setting the client
  doesn't try UDP. With any other, it falls back to UDP.

  **Spec violation:** the service is on both: [RFC 3244 Section 2](https://datatracker.ietf.org/doc/html/rfc3244#section-2).
- **The salt comes as `PA-PW-SALT`** in the reply to a login, even though the client asks for AES. The library reads it there.

  **Spec violation:** it has to be `PA-ETYPE-INFO2` if the client lists such an encryption type: [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3).

- **Use `client.AcceptNonconformingFAST`** with `client.FASTArmor`. The KDC doesn't strengthen the key of its reply, so whoever records it can guess
  the password offline, as without FAST. Its encrypted challenge has the key that is meant for the client's. It has no FAST
  for service tickets either. This is version 7.8; later ones weren't tried.

  **Spec violation:** the KDC has to strengthen the key, and its challenge has a key of its own: [RFC 6113 Section 5.4.6](https://datatracker.ietf.org/doc/html/rfc6113#section-5.4.6).
- **A wrong password is `KRB_AP_ERR_BAD_INTEGRITY` with FAST**, rather than `KDC_ERR_PREAUTH_FAILED`.
- **Use AES for FAST.** The KDC can't read a request whose armor has a triple DES key, which that of MIT krb5 can.

- **The signature of its PKINIT reply has a wrong version and tag** where it identifies its certificate. The library reads it.

  **Spec violation:** the version is 3, and the tag of the identifier is implicit: [RFC 5652 Section 5.3](https://datatracker.ietf.org/doc/html/rfc5652#section-5.3).

- **Use AES for separate signatures.** Those of `GSS_GetMIC` with triple DES have 2 bytes too many, and the library refuses them. Encrypted and
  signed messages with triple DES work.

  **Spec violation:** the token ends with the checksum: [RFC 1964 Section 1.2.1](https://datatracker.ietf.org/doc/html/rfc1964#section-1.2.1).

#### Allowed, but good to know

- **`client.NewAnonymous` needs `allow-anonymous = yes`** in the `[kdc]` section. Its tickets are also good for `client.FASTArmor`.
- **PKINIT only works with RSA certificates and the groups with 1024 and 2048 bits.** This package has neither elliptic curves nor the group with 4096
  bits. It has no key derivation of [RFC 8636](https://datatracker.ietf.org/doc/html/rfc8636) and no freshness tokens either. A certificate
  that it refuses is `KRB_AP_ERR_BAD_INTEGRITY`, and the reason is only in its log.
- **Aliases need `canonicalize = true`.** Without it the KDC says that there is no such client. [RFC 6806 Section 6](https://datatracker.ietf.org/doc/html/rfc6806#section-6) allows that.
- **Without mutual authentication, its messages start from number 0,** where those of the others start from the number of the client. Give
  `NewSecurityLayerSession` the option `gssapi.InitialReceiveSequenceNumber(0)`, or use `spnego.MutualAuthentication`, which needs no option. No
  RFC says what the number is then.
- **RC4 is `arcfour-hmac-md5`** in its configuration. The library knows that name and `arcfour-hmac`.
