<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Interoperability

What this library has been tried with, and what to know when you use it with each. Every page has a section for each version that was
tested. The pages mark each **spec violation**, with a link to the section of the RFC. Other versions may differ.

[Spec issues](spec-issues.md) lists everything that was found, and which side it is on.

## KDCs, for `client`

| KDC                       | Versions | Login | Password changes            | Impersonation        | Other realms                |
| ------------------------- | -------- | ----- | --------------------------- | -------------------- | --------------------------- |
| [MIT krb5](mit.md)        | 1.22.3   | Yes   | Yes                         | S4U2Self only[^1]    | Yes                         |
| [Heimdal](heimdal.md)     | 7.8.0    | Yes   | Yes, but only over UDP      | Yes                  | Not tried                   |
| [Samba](samba.md)         | 4.22.11  | Yes   | Yes                         | Yes                  | Not tried                   |

[^1]: S4U2Proxy needs the LDAP database of MIT krb5, which wasn't set up.

With each of them, the client logged in with every encryption type that both have, with a password and with a keytab, over UDP and TCP,
and then got a service ticket. It asked for renewable tickets and for canonicalization, used a credential cache that `kinit` had written,
changed its own password, one that had expired, and that of another user as an administrator.

## GSS-API peers, for `spnego`, `gssapi` and `service`

| Peer                  | Versions  | As a client of theirs | As a service for theirs            |
| --------------------- | --------- | --------------------- | ---------------------------------- |
| [MIT krb5](mit.md)    | 1.22.3    | Yes                   | With a setting                     |
| [Heimdal](heimdal.md) | 7.8.0     | Yes                   | Yes                                |
| [Samba](samba.md)     | 4.22.11   | Yes                   | Yes, with the user from the PAC    |
| [OpenJDK](java.md)    | 21.0.13.1 | Yes                   | With the setting for the KDC       |

With each of them and every encryption type, both sides authenticated each other, exchanged encrypted messages in both directions and
delegated credentials. As a service, this library took Kerberos tokens and SPNEGO tokens. The tickets for OpenJDK came from the KDC of MIT
krb5, and the GSS-API of the domain controller was that of MIT krb5 1.21.3.

## Settings

By default the library does as the RFCs say, including what they only recommend. These need something else:

| With                                  | Setting                                       | Without it                                                  |
| ------------------------------------- | --------------------------------------------- | ----------------------------------------------------------- |
| [MIT krb5](mit.md)                    | `service.AcceptPACWithoutLogonInfo`           | **Services refuse the tickets** of its KDC                  |
| [MIT krb5](mit.md)                    | `service.PermitTransitedRealms`               | Services refuse clients that came through a realm that isn't on the hierarchical path, if the KDC didn't check it |
| [Heimdal](heimdal.md)                 | `udp_preference_limit` other than 1           | Passwords can't be changed                                  |
| All, for RC4 without mutual authentication | `gssapi.AllowSharedKeystream`, which has a warning, except with [Heimdal](heimdal.md) | Messages can't be encrypted. Use `spnego.MutualAuthentication` rather than this setting |
| All, for RC4 messages that are only signed | `gssapi.AllowReplayableIntegrity`, which has a warning | Messages can only be encrypted. Negotiate the confidentiality layer rather than this setting |
| All, for RC4 and triple DES           | `crypto.RegisterDeprecatedRC4HMAC` and `crypto.RegisterDeprecatedDes3CbcSha1Kd` | These encryption types aren't used |

## Do it yourself

The tests need Go and Docker on Linux, and nothing else. They start the containers and remove them again:

```sh
test/interop/build.sh
INTEROP=1 go test -count=1 ./test/interop
```

Without `-count=1`, Go can repeat an earlier result instead of testing an image that was built again.

If a run is interrupted, its containers can be left behind. This removes those of every run, so don't use it during another one:

```sh
docker ps -aq --filter label=go-krb5-interop | xargs -r docker rm -f
```

To test one implementation, name it: `test/interop/build.sh samba`, and `-run '/samba'`.

To try something by hand, start a container. It has the realm `INTEROP.TEST` and prints `ready` when the KDC runs:

```sh
docker run -d --name kdc go-krb5-interop-mit
docker logs kdc
docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' kdc
```

Use that address in the `krb5.conf` of your program:

```ini
[libdefaults]
 default_realm = INTEROP.TEST
 dns_lookup_kdc = false
[realms]
 INTEROP.TEST = {
  kdc = 172.17.0.2:88
  kpasswd_server = 172.17.0.2:464
 }
[domain_realm]
 .interop.test = INTEROP.TEST
```

| What                  | Value                                                                                                     |
| --------------------- | --------------------------------------------------------------------------------------------------------- |
| Users                 | `user`, `plain`, `chuser` and `expired`, whose passwords are `Passw0rd-` and their name                   |
| Administrator         | `admin`, or `Administrator` with Samba, with `Passw0rd-admin`                                             |
| Service               | `HTTP/web.interop.test`, with the keytab `/var/krb5/service.keytab` in the container                      |
| Keytab of `user`      | `/var/krb5/user.keytab`                                                                                   |
| Peer of the GSS-API   | `gsspeer`, which [gsspeer.c](../../test/interop/peer/gsspeer.c) describes. It reads and writes tokens with their length in front |

`docker rm -f kdc` removes it.

## Not tried yet

- Microsoft Active Directory. Samba behaves much like it, but isn't the same.
- FAST ([RFC 6113](https://datatracker.ietf.org/doc/html/rfc6113)) and PKINIT ([RFC 4556](https://datatracker.ietf.org/doc/html/rfc4556)), which this library doesn't implement.
- Referrals of a client to its own realm. MIT krb5 refuses to set them up, so only the tests of `client` have them.
