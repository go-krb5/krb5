<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Kerberos.NET

[Kerberos.NET](https://github.com/dotnet/Kerberos.NET) is an implementation of Kerberos in C#, with a client, a library for services, and one to build a KDC with.

Where Kerberos.NET departs from the RFCs, this page says **spec violation** and links to the section. Everything else is allowed.

## Version 4.6.168

Tested on Linux with .NET 10, as a KDC with `client`, and as both sides of the context with `spnego` and `service`, with the four encryption types
of AES. It can't protect messages, so only the authentication was tested.

```go
s := spnego.SPNEGOClient(cl, "HTTP/web.interop.test",
	spnego.MutualAuthentication(),
	spnego.AcceptUnframedAPRep(), // Without this, the reply of its services is refused.
)
```

Services need no setting for its clients.

### Things to know

#### Spec violations

- **Set `spnego.AcceptUnframedAPRep` for clients** that authenticate its services. What it gives as the reply is a bare AP-REP.

  **Spec violation:** all tokens have the framing of the GSS-API: [RFC 4121 Section 4.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.1). With SPNEGO it is in a `NegTokenResp`: [RFC 4178 Section 4.2.2](https://datatracker.ietf.org/doc/html/rfc4178#section-4.2.2).
- **Its client can't read the reply of a SPNEGO service,** neither from this library nor from others. Without mutual authentication it doesn't need
  to. Otherwise the program has to take the AP-REP out of the reply without `NegotiationToken`, as [Peer.cs](../../test/interop/kerberosnet/Peer.cs) does.

  **Spec violation:** `negState` is an `ENUMERATED`, not an `INTEGER`: [RFC 4178 Section 4.2.2](https://datatracker.ietf.org/doc/html/rfc4178#section-4.2.2).
- **Its KDC only listens on TCP.** The client falls back to TCP, so nothing has to be set. `udp_preference_limit = 1` avoids the attempt.

  **Spec violation:** a KDC has to accept UDP: [RFC 4120 Section 7.2.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.2.1).

- **Set `spnego.AcceptAPRepUnderSubkey` if you use `spnego.InitiatorSubkey`.** Its services encrypt the reply with the subkey.

  **Spec violation:** the subkey isn't used for that: [RFC 4120 Section 3.2.5](https://datatracker.ietf.org/doc/html/rfc4120#section-3.2.5).
- **Its KDC only renews a ticket once.** The new ticket has a new time of login, and can't be renewed. The client logs in again when it ends.

  **Spec violation:** everything but the end and the key stay the same: [RFC 4120 Section 2.3](https://datatracker.ietf.org/doc/html/rfc4120#section-2.3).
- **User-to-user authentication doesn't work.** The KDC answers with a ticket for `plain/INTEROP.TEST` when the client asks for one for `plain`, which
  the library refuses.

  **Spec violation:** the ticket is for the server that was asked for: [RFC 4120 Section 3.3.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.3.3).
- **Forwarded tickets aren't marked,** so services can't tell. They work.

  **Spec violation:** they have the flag `FORWARDED`: [RFC 4120 Section 2.6](https://datatracker.ietf.org/doc/html/rfc4120#section-2.6).
- **A wrong password gives another error,** `KRB_ERR_GENERIC`. `Login` fails either way.

  **Spec violation:** it is `KDC_ERR_PREAUTH_FAILED`: [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3).

#### Allowed, but good to know

- **`KdcServiceListener` stops to answer everyone** once a client has closed its connection. The tests have a listener of their own because of that.
  It is fixed in the source, but not yet in a release.
- **RC4 doesn't work on Linux,** as .NET has no MD4 there.
- **The reply repeats the sequence number of the client.** [RFC 4120 Section 3.2.4](https://datatracker.ietf.org/doc/html/rfc4120#section-3.2.4) recommends a random one.
- **It has no messages,** no service to change passwords, and no S4U2Self or S4U2Proxy in its KDC.
- **Logins without preauthentication** weren't tried.

## Web client and server of .NET

`HttpClient` and the `Negotiate` authentication of ASP.NET Core don't use Kerberos.NET. On Linux they use the GSS-API of the system, which was
MIT krb5 1.20.1 here, with .NET 10 and version 10.0.16 of `Microsoft.AspNetCore.Authentication.Negotiate`. Both work without any setting. The tickets
came from the KDC of Kerberos.NET.

- **The server doesn't check channel bindings.** It accepts a wrong one, so they don't protect against a relay there.
- **Set `KRB5_KTNAME` before the server starts.** A variable that the program sets itself doesn't reach the GSS-API.
