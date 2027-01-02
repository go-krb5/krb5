<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# MIT krb5

[MIT krb5](https://web.mit.edu/kerberos/) is the reference implementation of Kerberos, with a KDC, and the GSS-API of most Linux distributions.

Where MIT krb5 departs from the RFCs, this page says **spec violation** and links to the section. Everything else is allowed.

## Version 1.22.3

Tested as a KDC with `client`, and as both sides of the GSS-API with `spnego` and `service`, with all eight encryption types that both have.
The library also reads what it recorded: see [the fixtures](#fixtures).

```go
h := spnego.SPNEGOKRB5Authenticate(handler, kt,
	service.AcceptPACWithoutLogonInfo(true), // Without this, all tickets of its KDC are refused.
)
```

Its KDC was tested with both of its databases, DB2 and LDAP. S4U2Proxy needs LDAP, where `krbAllowedToDelegateTo` on the entry of a service names
the services that it may get tickets for. Everything else is the same with both.

### Things to know

#### Spec violations

- **Set `service.AcceptPACWithoutLogonInfo` for services.** The KDC puts a PAC in every ticket, but without the logon information that says
  who the user is in a Windows domain. The user has no groups then. That is also so for users of a Windows domain that it trusts, whose groups
  it leaves out.

  **Spec violation:** a PAC has to have that: [MS-PAC Section 2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/3341cfa2-6ef5-42e0-b7bc-4544884bf399).

- **The nonce of its PKINIT reply is that of the request body**, not that of the `PKAuthenticator`. The client gives both the same one.

  **Spec violation:** it has to be that of the `PKAuthenticator`: [RFC 4556 Section 3.2.3.1](https://datatracker.ietf.org/doc/html/rfc4556#section-3.2.3.1).

#### Allowed, but good to know

- **`client.NewAnonymous` needs the principal `WELLKNOWN/ANONYMOUS`** in the realm, which `addprinc -randkey` makes. Its tickets are also good for
  `client.FASTArmor`. RFC 8636 doesn't say which realm the key derivation has then. MIT krb5 takes `WELLKNOWN:ANONYMOUS`, and so does the library.
- **PKINIT works with every group and curve, and with required freshness tokens.** The KDC refuses the group with 1024 bits by default, and the
  client then takes one that the KDC lists. It has the key derivation of [RFC 8636](https://datatracker.ietf.org/doc/html/rfc8636), so
  `client.RequirePKINITKeyDerivation` can be set.
- **SPAKE has to be turned on for its KDC**, with `spake_preauth_groups = edwards25519` in `[libdefaults]` of its `krb5.conf`. The client then
  uses it for passwords and keytabs, with and without FAST ([RFC 9588](https://datatracker.ietf.org/doc/html/rfc9588)). The library has no other group, so a KDC
  without `edwards25519` gets an encrypted timestamp. `disable_encrypted_timestamp = true` for the realm in the `krb5.conf` of the client prevents that.
- **Other realms need `service.PermitTransitedRealms`** if the KDC of the service didn't check the way there, which is so with
  `reject_bad_transit = false`. The library then accepts realms on the hierarchical path between the two, and
  those that the setting names. This follows from
  [RFC 4120 Section 2.7](https://datatracker.ietf.org/doc/html/rfc4120#section-2.7), and `service.AcceptUncheckedTransitedRealms` turns it off, with the risk that its documentation describes.
- **An alias keeps its name** unless `canonicalize = true` is set. With it, `Client.Principal` returns the real name, and services see that
  either way: [RFC 6806 Section 6](https://datatracker.ietf.org/doc/html/rfc6806#section-6).
- **`allow_rc4` and `allow_des3`** have to be set in its `krb5.conf` for these encryption types. [RFC 8429 Section 7](https://datatracker.ietf.org/doc/html/rfc8429#section-7) recommends to have them off.
- **Camellia needs `crypto.RegisterCamellia`** in the application. MIT krb5 permits it by default, but a KDC only has such keys if
  `supported_enctypes` names the types.
- **`starttime` is missing** from tickets that start right away, and `authtime` is the start. [RFC 4120 Section 5.3](https://datatracker.ietf.org/doc/html/rfc4120#section-5.3) allows that.
- **S4U2Proxy needs the LDAP database.** With DB2 its KDC refuses it, as nothing can allow a service to use it. S4U2Self works with both.
- **Aliases in other realms** can't be created, so its KDC never refers a client that logs in to another realm.
- **A trust with Samba** works for the users of Samba only: see [Samba](../samba/README.md).

## Fixtures

[generate.sh](generate.sh) records fixtures with MIT krb5, so that what this library reads and produces is checked against
a real peer rather than only against itself. The container builds MIT krb5 from a release tarball, pinned by version
and SHA-256 in the [Dockerfile](Dockerfile), rather than using a distribution package, so that the fixtures follow current MIT
behavior.

It rebuilds the container and writes the JSON files in `test/fixtures/mit`, or only those that it is given:

```shell
test/interop/mit/generate.sh crypto kdc
```

| Fixture           | What MIT krb5 recorded                                                                                     |
|:------------------|:-----------------------------------------------------------------------------------------------------------|
| `tokens.json`     | `gss_wrap`, `gss_wrap_iov` and `gss_get_mic` tokens for each encryption type, with and without DCE style    |
| `config.json`     | What the profile library and `krb5_init_context` make of a set of `krb5.conf` files, and durations          |
| `ccache.json`     | Credential caches of each file format written by `kinit` and `kvno`, and their contents                    |
| `keytab.json`     | A keytab written by `kadmin.local ktadd` and its entries, and string-to-key results                        |
| `principals.json` | `krb5_parse_name_flags` and `krb5_unparse_name` results for a set of principal names                       |
| `contexts.json`   | GSS-API and SPNEGO context establishment tokens, with the service and `krbtgt` keytabs                    |
| `messages.json`   | `krb5_mk_priv`, `krb5_mk_safe` and `krb5_mk_1cred` messages with the keys that protect them                |
| `crypto.json`     | Encryption, checksums, `krb5_c_prf` and `krb5_c_fx_cf2_simple` for each encryption type                    |
| `kdc.json`        | AS and TGS exchanges with a KDC for each encryption type, with aliases and salts                           |
| `kpasswd.json`    | Password changes with `kpasswd`, with the keys that protect them                                           |

`generate/gssgen.c` produces the Wrap and MIC tokens and `mitfix.c` everything else; `generate.py` runs them in throwaway realms
created with [k5test](https://pypi.org/project/k5test/). Keys, confounders and timestamps are random, so every run
produces different bytes, and the tests only depend on what MIT krb5 produces, not on particular values. The realm
that issues the tickets in `ccache.json` and `contexts.json` gives them a lifetime of ten years, so that the tests can
use them without a KDC.
