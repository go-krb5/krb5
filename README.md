<!--
SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
SPDX-FileCopyrightText: 2025 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Kerberos Network Authentication Service V5 (Kerberos 5)

<p align="center">
  <a href="https://pkg.go.dev/github.com/go-krb5/krb5"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Reference" src="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-krb5/krb5/actions/workflows/go.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fgo-krb5%2Fkrb5%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=dark&size=sm&variant=outline"><img alt="Build" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fgo-krb5%2Fkrb5%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-krb5/krb5/tags"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fgo-krb5%2Fkrb5.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=dark&size=sm&variant=outline"><img alt="GitHub Tag" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fgo-krb5%2Fkrb5.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-krb5/krb5/blob/master/go.mod"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fgo-krb5%2Fkrb5.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Version" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fgo-krb5%2Fkrb5.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://codecov.io/gh/go-krb5/krb5"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fgo-krb5%2Fkrb5.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=dark&size=sm&variant=outline"><img alt="Codecov" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fgo-krb5%2Fkrb5.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/go-krb5/krb5"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fgo-krb5%2Fkrb5.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=dark&size=sm&variant=outline"><img alt="OpenSSF Scorecard" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fgo-krb5%2Fkrb5.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/go-krb5/krb5/license.svg?logo=apache&logoColor=%23d22128&mode=dark&size=sm&variant=outline"><img alt="License" src="https://shieldcn.dev/github/go-krb5/krb5/license.svg?logo=apache&logoColor=%23d22128&mode=light&size=sm&variant=outline"></picture></a>
</p>

<p align="center">
  <img src=".github/assets/gopher.svg" alt="A three-headed Go gopher, after Cerberus, in front of a shield, with flames on its heads and spiked collars, holding out a golden ticket" width="280">
</p>

This library is a client and service of [Kerberos 5](https://datatracker.ietf.org/doc/html/rfc4120) for Go, with SPNEGO authentication for HTTP. It is written purely in Go,
so it needs neither cgo nor a Kerberos library of the platform. It is a fork of
[gokrb5](https://github.com/jcmturner/gokrb5), and [BREAKING.md](BREAKING.md) says what has changed since.

## Installation

```shell
go get github.com/go-krb5/krb5
```

The API may change until v1.0.0: before then a minor version, such as v0.2.0, may have breaking changes.

## Usage

### Client

A client logs in with a password, a keytab or a credential cache. The SPNEGO client wraps an `http.Client`, and
authenticates when a server asks for it:

```go
cfg, err := config.Load("/etc/krb5.conf")

cl := client.NewWithPassword("user", "EXAMPLE.COM", password, cfg)
defer cl.Destroy()

err = cl.Login()

resp, err := spnego.NewClient(cl, httpClient, "HTTP/web.example.com").Get("https://web.example.com/")
```

A client can also log in with a keytab, or with a certificate and its private key, such as those of a smart card:

```go
anchors := x509.NewCertPool() // Of the certificate authority that issues the certificates of the KDCs.
anchors.AppendCertsFromPEM(ca)

cl, err := client.NewWithCertificate("user", "EXAMPLE.COM", certificate, anchors, cfg,
	client.PKINITHosts("example.com"), // Active Directory needs this, with the name of its domain.
)
```

### Service

A handler which is wrapped only gets requests which are authenticated, and finds who sent them in the context:

```go
kt, err := keytab.Load("/etc/http.keytab")

handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	creds := r.Context().Value(spnego.CTXKey).(*credentials.Credentials)

	fmt.Fprintf(w, "Hello %s of %s\n", creds.UserName(), creds.Domain())
})

http.Handle("/", spnego.SPNEGOKRB5Authenticate(handler, kt))
```

## Documentation

The official documentation of this library is its
[Go package documentation](https://pkg.go.dev/github.com/go-krb5/krb5). This README is only an overview.

| Document                                                                         | Has                                                                                                            |
| -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| [Interoperability](test/interop/README.md)                                       | What the library was tested with, the settings which each implementation needs, and how to run the tests       |
| [OWASP ASVS](https://pkg.go.dev/github.com/go-krb5/krb5#hdr-OWASP_ASVS)          | For an audit: the requirements which are met, the defaults to change, and what is left for the application     |
| [Specification Ledger](LEDGER.md)                                                | How each section of the specifications and each requirement of ASVS is met, and what is missing                |
| [Breaking Changes](BREAKING.md)                                                  | What to change when upgrading, or when migrating from gokrb5                                                   |
| [To Do](TODO.md)                                                                 | What is planned                                                                                                |

## Interoperability

The library is tested with MIT krb5, Heimdal, Samba, Apache Kerby, Kerberos.NET, OpenJDK, sspi-rs, Impacket, Apache
httpd, curl, OpenLDAP and PostgreSQL, as a client, a service or both. The
[interoperability documentation](test/interop/README.md) has the versions, the results and the settings that each needs.

## Security

- A name is only unique within its realm. Identify a user by both, with `UserName` and `Domain` of the credentials.
- A service doesn't bind the authentication to the TLS connection by default, so it can be relayed. See
  `RequireChannelBinding` of the `service` package.
- The replay cache is in the memory of one process, so another instance doesn't refuse a token that this one has seen.
- A client with a password uses SPAKE if the KDC offers it, so that whoever records the login can't guess the password
  offline. Set `disable_encrypted_timestamp` for the realm in `krb5.conf` if its KDCs all have SPAKE, as an attacker on the
  network can otherwise hide the offer.
- A client that logs in with a certificate doesn't check whether that of the KDC was revoked. See
  `VerifyPKINITCertificate` of the `client` package.
- Delegating a credential gives the service complete use of the client's identity. See
  [Credential Delegation](https://pkg.go.dev/github.com/go-krb5/krb5/spnego#hdr-Credential_Delegation).

[OWASP ASVS](https://pkg.go.dev/github.com/go-krb5/krb5#hdr-OWASP_ASVS) in the package documentation has the defaults to
change, and what is left for the application.

## Go Version Support Policy

This library officially supports only the versions of go listed below. Other versions of go are not supported and are not
tested. This rule applies at the time of a published release.

- go 1.27
- go 1.26

This library is intended to be used with [Go Toolchains](https://go.dev/doc/toolchain) as indicated by the `toolchain`
directive in the `go.mod`. Go's own [compatibility promise](https://go.dev/doc/go1compat) usually makes upgrading the
toolchain painless.

This library handles a critical element of security in dependent projects, so we prefer security over backwards
compatibility wherever the two conflict.

## Feature Support

Legend: ✅ supported, 🟡 partially supported, ❌ not supported.

### Specifications

| Specification                                                                                                                   | Status | Notes                                                                                               |
| ------------------------------------------------------------------------------------------------------------------------------- | :----: | --------------------------------------------------------------------------------------------------- |
| [RFC 4120: The Kerberos Network Authentication Service (V5)](https://datatracker.ietf.org/doc/html/rfc4120)                     |   ✅   | The client and the service; there is no KDC                                                         |
| [RFC 3961: Encryption and Checksum Specifications for Kerberos 5](https://datatracker.ietf.org/doc/html/rfc3961)                |   ✅   | See the [encryption types](#encryption-and-checksum-types)                                          |
| [RFC 3962: AES Encryption for Kerberos 5](https://datatracker.ietf.org/doc/html/rfc3962)                                        |   ✅   |                                                                                                     |
| [RFC 8009: AES Encryption with HMAC-SHA2 for Kerberos 5](https://datatracker.ietf.org/doc/html/rfc8009)                         |   ✅   |                                                                                                     |
| [RFC 4757: The RC4-HMAC Kerberos Encryption Types](https://datatracker.ietf.org/doc/html/rfc4757)                               |   🟡   | Only when registered, and without `rc4-hmac-exp`                                                    |
| [RFC 6803: Camellia Encryption for Kerberos 5](https://datatracker.ietf.org/doc/html/rfc6803)                                   |   🟡   | Only when registered                                                                                |
| [RFC 6806: Kerberos Principal Name Canonicalization and Cross-Realm Referrals](https://datatracker.ietf.org/doc/html/rfc6806)   |   ✅   |                                                                                                     |
| [RFC 6113: A Generalized Framework for Kerberos Pre-Authentication](https://datatracker.ietf.org/doc/html/rfc6113)              |   🟡   | The client; FAST with a ticket as the armor, and without authentication sets                        |
| [RFC 4556: Public Key Cryptography for Initial Authentication (PKINIT)](https://datatracker.ietf.org/doc/html/rfc4556)          |   🟡   | The client, with Diffie-Hellman; not with public key encryption                                     |
| [RFC 5349: Elliptic Curve Cryptography Support for PKINIT](https://datatracker.ietf.org/doc/html/rfc5349)                       |   ✅   | P-256, P-384 and P-521                                                                              |
| [RFC 8062: Anonymity Support for Kerberos](https://datatracker.ietf.org/doc/html/rfc8062)                                       |   🟡   | Anonymous PKINIT of the client, such as for FAST. Services can refuse anonymous clients             |
| [RFC 8070: PKINIT Freshness Extension](https://datatracker.ietf.org/doc/html/rfc8070)                                           |   ✅   | The client                                                                                          |
| [RFC 8636: PKINIT Algorithm Agility](https://datatracker.ietf.org/doc/html/rfc8636)                                             |   ✅   | The client, with SHA-2                                                                              |
| [RFC 9588: Kerberos SPAKE Pre-Authentication](https://datatracker.ietf.org/doc/html/rfc9588)                                    |   🟡   | The client, with edwards25519 and without a second factor                                           |
| [RFC 3244: Kerberos Change Password and Set Password Protocols](https://datatracker.ietf.org/doc/html/rfc3244)                  |   ✅   | The client                                                                                          |
| [RFC 4121: The Kerberos Version 5 GSS-API Mechanism: Version 2](https://datatracker.ietf.org/doc/html/rfc4121)                  |   ✅   | Including the delegation of credentials                                                             |
| [RFC 1964: The Kerberos Version 5 GSS-API Mechanism](https://datatracker.ietf.org/doc/html/rfc1964)                             |   🟡   | The messages of RC4 and triple DES keys, only when these are registered                             |
| [RFC 4178: The Simple and Protected GSS-API Negotiation Mechanism (SPNEGO)](https://datatracker.ietf.org/doc/html/rfc4178)      |   ✅   | Kerberos is the only mechanism                                                                      |
| [RFC 4559: SPNEGO-based Kerberos and NTLM HTTP Authentication](https://datatracker.ietf.org/doc/html/rfc4559)                   |   🟡   | Kerberos only; no NTLM                                                                              |
| [RFC 4752: The Kerberos V5 ("GSSAPI") SASL Mechanism](https://datatracker.ietf.org/doc/html/rfc4752)                            |   🟡   | The security layers; the SASL exchange is left to the application                                   |
| [RFC 5929: Channel Bindings for TLS](https://datatracker.ietf.org/doc/html/rfc5929)                                             |   🟡   | `tls-server-end-point` and `tls-unique`; no `tls-unique-for-telnet`                                 |
| [RFC 9266: Channel Bindings for TLS 1.3](https://datatracker.ietf.org/doc/html/rfc9266)                                         |   ✅   | `tls-exporter`                                                                                      |
| [MS-PAC: Privilege Attribute Certificate Data Structure](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/) |   🟡   | Decoded for a service, which verifies the server signature; the signature of the KDC is not checked |
| [MS-SFU: Service for User and Constrained Delegation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/)    |   ✅   | S4U2Self and S4U2Proxy, as a client                                                                 |

### Encryption and Checksum Types

A type which is deprecated is only used after the application registers it, with `crypto.RegisterDeprecatedRC4HMAC` or
`crypto.RegisterDeprecatedDes3CbcSha1Kd`. Those of Camellia aren't deprecated, but need `crypto.RegisterCamellia`.

| Type                           | Status | Encryption ID | Checksum ID | Specifications       | Notes                                         |
| ------------------------------ | :----: | :-----------: | :---------: | -------------------- | --------------------------------------------- |
| `des-cbc-crc`                  |   ❌   | 1             | 1           | [RFC3961], [RFC6649] | Deprecated and insecure                       |
| `des-cbc-md4`                  |   ❌   | 2             | 3           | [RFC3961], [RFC6649] | Deprecated and insecure                       |
| `des-cbc-md5`                  |   ❌   | 3             | 8           | [RFC3961], [RFC6649] | Deprecated and insecure                       |
| `des3-cbc-md5`                 |   ❌   | 5             | 8           | [RFC3961], [RFC8429] | Deprecated and insecure                       |
| `des3-cbc-sha1`                |   ❌   | 7             | 13          | [RFC3961], [RFC8429] | Deprecated and insecure                       |
| `dsaWithSHA1-CmsOID`           |   ❌   | 9             | 10          | [RFC3961]            |                                               |
| `md5WithRSAEncryption-CmsOID`  |   ❌   | 10            | 7           | [RFC3961]            |                                               |
| `sha1WithRSAEncryption-CmsOID` |   ❌   | 11            | 14          | [RFC3961]            |                                               |
| `rc2CBC-EnvOID`                |   ❌   | 12            | N/A         | [RFC3961]            |                                               |
| `rsaEncryption-EnvOID`         |   ❌   | 13            | N/A         | [RFC3961]            |                                               |
| `rsaES-OAEP-ENV-OID`           |   ❌   | 14            | N/A         | [RFC3961]            |                                               |
| `des-ede3-cbc-Env-OID`         |   ❌   | 15            | N/A         | [RFC3961]            |                                               |
| `des3-cbc-sha1-kd`             |   🟡   | 16            | 12          | [RFC3961], [RFC8429] | Deprecated and insecure; only when registered |
| `aes128-cts-hmac-sha1-96`      |   ✅   | 17            | 15          | [RFC3962]            |                                               |
| `aes256-cts-hmac-sha1-96`      |   ✅   | 18            | 16          | [RFC3962]            |                                               |
| `aes128-cts-hmac-sha256-128`   |   ✅   | 19            | 19          | [RFC8009]            |                                               |
| `aes256-cts-hmac-sha384-192`   |   ✅   | 20            | 20          | [RFC8009]            |                                               |
| `rc4-hmac`                     |   🟡   | 23            | -138        | [RFC4757], [RFC8429] | Deprecated and insecure; only when registered |
| `rc4-hmac-exp`                 |   ❌   | 24            | -138        | [RFC4757], [RFC6649] | Deprecated and insecure                       |
| `camellia128-cts-cmac`         |   🟡   | 25            | 17          | [RFC6803]            | Only when registered                          |
| `camellia256-cts-cmac`         |   🟡   | 26            | 18          | [RFC6803]            | Only when registered                          |

[RFC3961]: https://datatracker.ietf.org/doc/html/rfc3961
[RFC3962]: https://datatracker.ietf.org/doc/html/rfc3962
[RFC8009]: https://datatracker.ietf.org/doc/html/rfc8009
[RFC4757]: https://datatracker.ietf.org/doc/html/rfc4757
[RFC6649]: https://datatracker.ietf.org/doc/html/rfc6649
[RFC8429]: https://datatracker.ietf.org/doc/html/rfc8429
[RFC6803]: https://datatracker.ietf.org/doc/html/rfc6803

## Development

- `scripts/lint.sh` runs the linters of the lint workflow.
- `test/interop/run.sh` runs the [interoperability tests](test/interop/README.md), which need Docker.
- `test/interop/mit/generate.sh` and `test/interop/samba/generate.sh` make the [fixtures](test/fixtures/README.md) again.

## License

[Apache-2.0](LICENSE)

Some of the fixtures, which only tests use, are under other licenses: the ASN.1 vectors of MIT krb5 are under the BSD
2-Clause license, and an example from MS-PAC is under the terms of the Microsoft Open Specifications.

## Thanks

The mascot is based on the Go gopher, designed by [Renée French](https://reneefrench.blogspot.com/) and licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
