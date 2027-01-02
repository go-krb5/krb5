<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Interoperability

What this library has been tried with, and what to know when you use it with each. Every page has a section for each version that was
tested. The pages mark each **spec violation**, with a link to the section of the RFC. Other versions may differ.

[Spec issues](SPEC_ISSUES.md) lists everything that was found, and which side it is on.

## KDCs, for `client`

| KDC                       | Versions | Login | Password changes            | Impersonation        | Other realms                |
| ------------------------- | -------- | ----- | --------------------------- | -------------------- | --------------------------- |
| [MIT krb5](mit/README.md)        | 1.22.3   | Yes   | Yes                         | Yes, with LDAP[^1]   | Yes                         |
| [Heimdal](heimdal/README.md)     | 7.8.0    | Yes   | Yes, but only over UDP      | Yes                  | Not tried                   |
| [Samba](samba/README.md)         | 4.22.11  | Yes   | Yes                         | Yes                  | Yes, with Samba, and with MIT krb5[^2] |
| [Apache Kerby](kerby/README.md)  | 2.1.2    | Yes   | It has no service for them  | It doesn't have it   | Not tried                   |
| [Kerberos.NET](kerberosnet/README.md) | 4.6.168 | Yes, over TCP | It has no service for them | It doesn't have it | Not tried               |

[^1]: S4U2Proxy needs the LDAP database of MIT krb5. With its other database only S4U2Self works.
[^2]: With MIT krb5, users of Samba can use services of the MIT realm, but not the other way around.

With each of them, the client logged in with every encryption type that both have, with a password and with a keytab, over UDP and TCP,
and then got a service ticket. It asked for renewable tickets and for canonicalization, and used a credential cache that the other
implementation had written. It renewed and forwarded its ticket, got one for another user with user-to-user authentication, and checked
passwords for HTTP Basic authentication. Each of them read a keytab, and all but Apache Kerby a credential cache, that this library had
written. Wrong passwords and unknown names were refused. With MIT krb5,
Heimdal and Samba it also logged in with a certificate ([RFC 4556](https://datatracker.ietf.org/doc/html/rfc4556)), with and without FAST, and with MIT
krb5 and Heimdal as an anonymous client. With MIT krb5 it used SPAKE ([RFC 9588](https://datatracker.ietf.org/doc/html/rfc9588)), which the others don't have. Where the KDC has a service for it, the client changed its own password, one that had expired, and that of another user as an administrator.

## GSS-API peers, for `spnego`, `gssapi` and `service`

| Peer                  | Versions  | As a client of theirs | As a service for theirs            |
| --------------------- | --------- | --------------------- | ---------------------------------- |
| [MIT krb5](mit/README.md)    | 1.22.3    | Yes                   | With a setting                     |
| [Heimdal](heimdal/README.md) | 7.8.0     | Yes                   | Yes                                |
| [Samba](samba/README.md)     | 4.22.11   | Yes                   | Yes, with the user from the PAC    |
| [Apache Kerby](kerby/README.md) | 2.1.0  | With settings, and only AES | With settings, and only AES  |
| [Kerberos.NET](kerberosnet/README.md) | 4.6.168 | With a setting, and without messages | Only up to the reply, without messages |
| [OpenJDK](java/README.md)    | 21.0.13.1 | Yes                   | With the setting for the KDC       |
| [sspi-rs](sspi-rs/README.md) | 0.24.0    | Yes, and only AES     | With settings, and only AES        |
| [Impacket](impacket/README.md) | 0.13.1  | It has no services    | With settings                      |

With each of them and every encryption type, except as the pages of Apache Kerby, Kerberos.NET, sspi-rs and Impacket say, both sides authenticated each other, exchanged encrypted messages in both directions and
delegated credentials. The messages were also of different
sizes, sent a second time, only signed, or had a separate signature, and the keys were the subkeys of either side. Channel bindings had to match. As a service,
this library took Kerberos tokens and SPNEGO tokens. The tickets for OpenJDK, sspi-rs and Impacket came from the KDC of MIT
krb5, and the GSS-API of the domain controller was that of MIT krb5 1.21.3.

## Web clients and servers, for `spnego`

| Peer                                       | Versions          | As a client of theirs | As a service for theirs |
| ------------------------------------------ | ----------------- | --------------------- | ----------------------- |
| [Apache httpd](httpd/README.md) with mod_auth_gssapi | 2.4.72, 1.6.4  | Yes                   | It is only a server     |
| [curl](httpd/README.md)                           | 8.14.1            | It is only a client   | Yes                     |
| [.NET](kerberosnet/README.md#web-client-and-server-of-net), with ASP.NET Core | 10.0 | Yes   | Yes                     |
| [OpenJDK](java/README.md)                         | 21.0.13.1         | It has no server      | Yes                     |

Each of them used `Negotiate` authentication ([RFC 4559](https://datatracker.ietf.org/doc/html/rfc4559)) with `spnego.NewClient` or `spnego.SPNEGOKRB5Authenticate`, over HTTP and
HTTPS, and sent the body of a request again after the challenge. Over HTTPS, this library required the channel binding of the certificate
(`tls-server-end-point`, [RFC 5929 Section 4](https://datatracker.ietf.org/doc/html/rfc5929#section-4)) from the clients. **The servers don't check it:** they accept a wrong one. The
tickets were AES-256 ones of the KDC of MIT krb5, or of Kerberos.NET for .NET.

## Applications, for `spnego` and `gssapi`

| Peer                                       | Versions          | As a client of theirs | As a service for theirs |
| ------------------------------------------ | ----------------- | --------------------- | ----------------------- |
| [OpenLDAP](openldap/README.md) with Cyrus SASL    | 2.6.10, 2.1.28    | Yes                   | Yes                     |
| [PostgreSQL](postgresql/README.md)                | 17.12             | Yes                   | Yes                     |
| [LDAP client of Impacket](impacket/README.md)     | 0.13.1            | It is only a client   | With settings           |

The first two authenticated and protected their connection with every encryption type of MIT krb5, whose KDC and GSS-API they used. These have a protocol
of their own around the tokens, which the tests implement as far as they need it.

## Settings

By default the library does as the RFCs say, including what they only recommend. These need something else:

| With                                  | Setting                                       | Without it                                                  |
| ------------------------------------- | --------------------------------------------- | ----------------------------------------------------------- |
| [MIT krb5](mit/README.md)                    | `service.AcceptPACWithoutLogonInfo`           | **Services refuse the tickets** of its KDC                  |
| [MIT krb5](mit/README.md)                    | `service.PermitTransitedRealms`               | Services refuse clients that came through a realm that isn't on the hierarchical path, if the KDC didn't check it |
| [Apache Kerby](kerby/README.md)              | `spnego.AcceptAPRepUnderSubkey` and `spnego.AcceptorSequenceFromInitiator` | Clients refuse its reply, and then its messages |
| [Apache Kerby](kerby/README.md)              | `service.AcceptMissingGSSAPIChecksum`, `service.AnswerWithoutMutualRequest`, `gssapi.InitialReceiveSequenceNumber` and `gssapi.SequenceNumbersOf32Bits` | **Services refuse its tokens**, then it waits for a reply, and then its messages are refused |
| [Kerberos.NET](kerberosnet/README.md)        | `spnego.AcceptUnframedAPRep`                  | Clients refuse its reply                                    |
| [Kerberos.NET](kerberosnet/README.md)        | `spnego.AcceptAPRepUnderSubkey` with `spnego.InitiatorSubkey` | Clients refuse its reply               |
| [OpenJDK](java/README.md)                    | Address types of 255 in `gssapi.ChannelBinding` | Channel bindings that a program sets don't match, except those of TLS |
| [OpenLDAP](openldap/README.md)               | `gssapi.MaxReceiveBufferSize`, with `GSS-SPNEGO` | Long replies are refused                                 |
| [sspi-rs](sspi-rs/README.md)                 | `service.AssertAcceptorSubkey` and `service.IgnoreNetBIOSTicketAddresses` | Its clients refuse the reply, and **services refuse its tickets** |
| [Impacket](impacket/README.md)               | `service.AcceptUnframedAPReq` and `gssapi.AcceptorSubkey`, with its LDAP client | **Services refuse its token**, and then its messages |
| [Impacket](impacket/README.md)               | `service.AssertAcceptorSubkey`, with `getKerberosType1` | Its AES messages are refused          |
| [Samba](samba/README.md), and Active Directory | `client.PKINITHosts`, with certificates    | Clients don't trust the certificate of its KDC, if that only has a host name |
| [Heimdal](heimdal/README.md)                 | `udp_preference_limit` other than 1           | Passwords can't be changed                                  |
| All, for RC4 without mutual authentication | `gssapi.AllowSharedKeystream`, which has a warning, except with [Heimdal](heimdal/README.md) | Messages can't be encrypted. Use `spnego.MutualAuthentication` rather than this setting |
| All, for RC4 messages that are only signed | `gssapi.AllowReplayableIntegrity`, which has a warning | Messages can only be encrypted. Negotiate the confidentiality layer rather than this setting |
| All, for RC4 and triple DES           | `crypto.RegisterDeprecatedRC4HMAC` and `crypto.RegisterDeprecatedDes3CbcSha1Kd` | These encryption types aren't used |
| [MIT krb5](mit/README.md), for Camellia      | `crypto.RegisterCamellia`                     | These encryption types aren't used                          |

## Running the tests

The tests need Go and Docker on Linux, and nothing else. Each directory has those of one implementation:

```shell
test/interop/run.sh                          # all of them, one after the other
test/interop/run.sh mit samba                # those of some directories
test/interop/samba/run.sh -v -run TestTrust  # those of one, with flags of go test
```

They build the images, and remove the containers again, also when they are interrupted. The shared tests are in
[internal/suite](internal/suite). To have images with other names, such as for a second checkout, set `INTEROP_IMAGES` to a prefix
other than `go-krb5-interop`.

This directory is a Go module of its own, so `go test ./...` in the root of the repository doesn't run them. Within this module, they don't
run with `go test -short`. Without it, they fail if Docker or an image is missing.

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
| Certificates          | Those of `user` and `user-ec`, and of the authority `ca`, in `/var/krb5/pki` of `mit`, `heimdal` and `samba`  |
| Peer of the GSS-API   | `gsspeer`, which [gsspeer.c](internal/peer/gsspeer.c) describes. It reads and writes tokens with their length in front |
| Web client            | `httppeer` with a URL, in the images `httpd`, `java` and `kerberosnet`. It sends its standard input          |
| Web server            | Ports 80 and 443, in the images `httpd` and `kerberosnet`                                                    |

`docker rm -f kdc` removes it.

## Not tried yet

- Microsoft Active Directory. Samba behaves much like it, but isn't the same. [krb5-test](krb5-test/README.md) has tests with it, which need servers of your own.
- Trusts between other implementations than MIT krb5 and Samba, and those that lead through more than two domains of Samba.
- The DCE style of RPC in Windows networks, which this library doesn't implement.
- Certificates from a smart card, and of Active Directory itself.
- Referrals of a client to its own realm. MIT krb5 refuses to set them up, so only the tests of `client` have them.
