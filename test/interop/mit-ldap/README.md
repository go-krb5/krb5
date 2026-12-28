<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# MIT krb5 with LDAP

[MIT krb5](../mit/README.md) with its database in OpenLDAP rather than DB2. Only that has a place for what S4U2Proxy needs: the names of the
services that a service may get tickets for, in `krbAllowedToDelegateTo` on its entry.

## Version 1.22.3

Everything is tested as with [the other database](../mit/README.md#version-1223), and is the same. A service can also impersonate a user to another
service with `Impersonate` of `client.Client`. No other settings are needed, and no other violations were found.
