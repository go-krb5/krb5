<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# OpenJDK

[OpenJDK](https://openjdk.org) has an implementation of the client side of Kerberos and of the GSS-API in Java, in the module `java.security.jgss`.

Where OpenJDK departs from the RFCs, this page would say **spec violation**. None were found.

## Version 21.0.13.1

Tested as both sides of the GSS-API with `spnego` and `service`, with all six encryption types. It has no KDC, so the tickets came from
[MIT krb5](mit.md), and services need the setting for that.

### Things to know

#### Allowed, but good to know

- **RC4 and triple DES** need `allow_weak_crypto = true` in the `krb5.conf` of the JDK. An acceptor also needs `permitted_enctypes` to name
  them. [RFC 8429 Section 7](https://datatracker.ietf.org/doc/html/rfc8429#section-7) recommends to have them off.
