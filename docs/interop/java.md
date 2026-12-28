<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# OpenJDK

[OpenJDK](https://openjdk.org) has an implementation of the client side of Kerberos and of the GSS-API in Java, in the module `java.security.jgss`.

Where OpenJDK departs from the RFCs, this page says **spec violation** and links to the section. Everything else is allowed.

## Version 21.0.13.1

Tested as both sides of the GSS-API with `spnego` and `service`, with all six encryption types. It has no KDC, so the tickets came from
[MIT krb5](mit.md), and services need the setting for that.

### Things to know

#### Spec violations

- **Set `gssapi.SequenceNumbersOf32Bits` for very long contexts.** Its messages continue from number 0 after 4294967295. The first number is
  random, so that can also happen sooner. This is from its source, as the tests don't send that many.

  **Spec violation:** the numbers have 64 bits: [RFC 4121 Section 4.2.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.1).

#### Allowed, but good to know

- **Channel bindings have address types of 255** if a program sets them without addresses. Set `InitiatorAddrType` and `AcceptorAddrType` of
  `gssapi.ChannelBinding` to 255 then. [RFC 2744 Section 3.11](https://datatracker.ietf.org/doc/html/rfc2744#section-3.11) has that value for no address. The bindings of TLS that the JDK makes itself have 0, as the
  constructors of `gssapi` do.
- **RC4 and triple DES** need `allow_weak_crypto = true` in the `krb5.conf` of the JDK. An acceptor also needs `permitted_enctypes` to name
  them. [RFC 8429 Section 7](https://datatracker.ietf.org/doc/html/rfc8429#section-7) recommends to have them off.
