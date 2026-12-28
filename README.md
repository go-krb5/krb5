<!--
SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
SPDX-FileCopyrightText: 2025 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# krb5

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

This library is a Kerberos 5 client and service for Go, with SPNEGO authentication for HTTP. It is written purely in Go,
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

## Credential Delegation

RFC 4121 Section 4.1.1 lets a client forward a ticket-granting ticket to the service it authenticates to, so the
service can act as the client against a third party. This library implements both halves.

`gssapi.ContextFlagDeleg` forwards unconditionally. `gssapi.ContextFlagDelegPolicy` forwards only where the KDC
said the service may receive it, by setting `OK-AS-DELEGATE` on the service ticket; where the two disagree the
policy flag wins, and a service ticket that is not in the client's cache is treated as not permitted. Prefer the
policy flag against Active Directory, where `OK-AS-DELEGATE` reflects whether the account is trusted for
delegation. Note that neither flag reports back whether forwarding actually happened, since this library has no
`ret_flags` equivalent.

As an initiator, request it with `gssapi.ContextFlagDeleg` or, for the SPNEGO client, the `spnego.Delegation()`
option:

```go
s := spnego.SPNEGOClient(cl, spn, spnego.Delegation())
```

This requires a forwardable TGT: set `forwardable = true` in the `libdefaults` section of `krb5.conf` before
authenticating, or the KDC will refuse to issue the forwarded ticket. This library defaults the setting to `false`.
Delegating grants the service complete use of the client's identity, as RFC 4120 Section 2.6 describes, so request it
only against services trusted with that. If the TGT is not forwardable the failure is local and matchable:
`errors.Is(err, client.ErrNotForwardable)`.

Note that a forwarded ticket is obtained fresh for every token created, because the credential is bound to the
service it is delegated to and is deliberately not cached. Each token creation therefore costs one extra TGS exchange
with the KDC, and for the SPNEGO HTTP client that is one extra KDC round trip per request.

As an acceptor, a delegated credential arriving on an AP_REQ is attached to the `*credentials.Credentials` that
`service.VerifyAPREQ` returns. Retrieve it with `credentials.DelegatedCredentials()` and load it into a client with
`client.NewFromCCache`, where `conf` is the `*config.Config` the service was built with:

```go
if cc, ok := creds.DelegatedCredentials(); ok {
    delegated, err := client.NewFromCCache(cc, conf)
    if err != nil {
        return err
    }

    // Act as the client with delegated.
}
```

The principal named inside that credential cache is asserted by the peer, not vouched for by the KDC: it comes from
the `pname` and `prealm` of the delegated `KRB_CRED`, whereas the identity in `creds` comes from the KDC-sealed
encrypted part of the ticket. Nothing compares the two, matching MIT's `rd_cred.c`. A forged ticket is useless
without the matching session key, so this is not a way to impersonate anyone, but a service that authorises on
`creds.UserName()` and then acts through the delegated cache may be acting as a different principal than the one it
authorised. Compare them yourself if that matters to your authorisation model.

## Documentation

The official documentation of this library is its
[Go package documentation](https://pkg.go.dev/github.com/go-krb5/krb5). This README is only an overview.

| Document                                                                         | Has                                                                                                            |
| -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| [Interoperability](docs/interop/README.md)                                       | What the library was tested with, the settings which each implementation needs, and how to run the tests       |
| [OWASP ASVS](https://pkg.go.dev/github.com/go-krb5/krb5#hdr-OWASP_ASVS)          | For an audit: the requirements which are met, the defaults to change, and what is left for the application     |
| [Breaking Changes](BREAKING.md)                                                  | What to change when upgrading, or when migrating from gokrb5                                                   |
| [References](REFERENCE.md)                                                       | The specifications, and other reading                                                                          |
| [To Do](TODO.md)                                                                 | What is planned                                                                                                |

## Interoperability

The library is tested with MIT krb5, Heimdal, Samba and OpenJDK, both as a client and as a service. The
[interoperability documentation](docs/interop/README.md) has the versions, the results and the settings, and the tests
are in [test/interop](test/interop).

## Go Version Support Policy

This library officially supports the versions of go which the go maintainers support, which are currently **go 1.27**
and **go 1.26**. When a new minor version of go is released, the oldest one usually stays supported until the first
patch release of the new one. These rules apply at the time of a published release.

Changing the supported versions of go is **_never_** considered a breaking change of this library. A version which is no
longer supported may fail to build it.

This library handles a critical element of security in dependent projects, so we prefer security over backwards
compatibility wherever the two conflict. Go's own compatibility guarantees usually make upgrading the toolchain
painless.

## Feature Support

Legend: ✅ supported, 🟡 partially supported or not enabled by default, ❌ not supported.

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
| [RFC 6113: A Generalized Framework for Kerberos Pre-Authentication](https://datatracker.ietf.org/doc/html/rfc6113)              |   ❌   | FAST is not implemented                                                                             |
| [RFC 4556: Public Key Cryptography for Initial Authentication (PKINIT)](https://datatracker.ietf.org/doc/html/rfc4556)          |   ❌   |                                                                                                     |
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

## License

[Apache-2.0](LICENSE)

The mascot is based on the Go gopher, designed by [Renée French](https://reneefrench.blogspot.com/) and licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
