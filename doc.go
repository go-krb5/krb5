// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

/*
Package krb5 provides a Kerberos 5 implementation for Go.

This is a pure Go implementation and does not have dependencies on native libraries.

Features include:

# Server Side

HTTP handler wrapper implements SPNEGO Kerberos authentication.

HTTP handler wrapper decodes Microsoft AD PAC authorization data.

# Client Side

Client that can authenticate to an SPNEGO Kerberos authenticated web service.

Ability to change client's password.

# General

Kerberos libraries for custom integration.

Parsing Keytab files.

Parsing krb5.conf files.
*/
package krb5
