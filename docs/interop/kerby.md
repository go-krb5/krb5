<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Apache Kerby

[Apache Kerby](https://directory.apache.org/kerby/) is an implementation of Kerberos in Java, with a KDC, a client and a GSS-API. Apache Hadoop uses its KDC in tests.

Where Apache Kerby departs from the RFCs, this page says **spec violation** and links to the section. Everything else is allowed.

## Version 2.1.2

Tested as a KDC with `client`, and as both sides of the GSS-API with `spnego` and `service`, with AES. The KDC was also tested with RC4 and triple
DES. The GSS-API is that of version 2.1.0, the newest that is on Maven Central. Its code is the same in 2.1.2. It needs Java 8, as it uses
parts of the JDK that newer versions have closed.

The KDC works without settings. The GSS-API needs these. Give them only to clients and services that talk to it:

```go
// A client of a service that uses Kerby.
s := spnego.SPNEGOClient(cl, "HTTP/web.interop.test",
	spnego.MutualAuthentication(),
	spnego.AcceptAPRepUnderSubkey(),        // Without this, its reply is refused, and it fails to make one.
	spnego.AcceptorSequenceFromInitiator(), // Without this, its messages are refused.
)

// A service for clients that use Kerby.
h := spnego.SPNEGOKRB5Authenticate(handler, kt,
	service.AcceptMissingGSSAPIChecksum(true), // Without this, its tokens are refused.
	service.AnswerWithoutMutualRequest(true),  // Without this, it waits for a reply that doesn't come.
)

// The messages from those clients.
session, err := gssapi.NewSecurityLayerSession(key, gssapi.SecurityLayerConfidentiality, false, 0,
	gssapi.InitialReceiveSequenceNumber(math.MaxUint32), // Without this, any first number is accepted.
	gssapi.SequenceNumbersOf32Bits(),                    // Without this, its second message is refused.
)
```

### Things to know

#### Spec violations

- **Don't use its GSS-API to find out who a client is.** In a service, `GSSContext.getSrcName` returns the name of the service itself, whoever
  the client is. No setting of this library can change that.

  **Spec violation:** it is the authenticated name of the client: [RFC 2743 Section 2.2.2](https://datatracker.ietf.org/doc/html/rfc2743#section-2.2.2).
- **Set `service.AcceptMissingGSSAPIChecksum` for services.** Its client doesn't send the checksum that has the flags, the channel binding and
  the delegated credentials, so there are none of these. Services that require a channel binding still refuse it.

  **Spec violation:** the checksum is required, and so is the sequence number, which isn't sent either: [RFC 4121 Section 4.1.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.1.1). Its messages start from 4294967295.
- **Set `gssapi.SequenceNumbersOf32Bits` for services.** The second message of its client has the number 0.

  **Spec violation:** the numbers have 64 bits: [RFC 4121 Section 4.2.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.1).
- **Set `service.AnswerWithoutMutualRequest` for services.** Its client waits for a reply even though it didn't ask for one.

  **Spec violation:** a client that wants a reply sets `MUTUAL-REQUIRED`: [RFC 4120 Section 3.2.4](https://datatracker.ietf.org/doc/html/rfc4120#section-3.2.4).
- **Set `spnego.AcceptAPRepUnderSubkey` for clients.** Its service encrypts the reply with the subkey of the client, and fails if there is none.
  The setting sends one.

  **Spec violation:** the subkey isn't used for that: [RFC 4120 Section 3.2.5](https://datatracker.ietf.org/doc/html/rfc4120#section-3.2.5). The service also sends the subkey back as its own, but its messages don't have
  the flag for that: [RFC 4121 Section 4.2.2](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.2). The setting covers both.
- **Set `spnego.AcceptorSequenceFromInitiator` for clients.** The service sends the number 0 in its reply, but its messages start from the number
  of the client.

  **Spec violation:** they start from the one in the reply: [RFC 4120 Section 5.5.1](https://datatracker.ietf.org/doc/html/rfc4120#section-5.5.1).
- **Use AES for messages.** Those with RC4 can't be read by either side. There is no setting for it, as RC4 shouldn't be used anyway.

  **Spec violation:** the checksum of these messages has 8 bytes, not 16: [RFC 4757 Section 7.3](https://datatracker.ietf.org/doc/html/rfc4757#section-7.3).

- **Its KDC lets a ticket be renewed forever.** Each renewal moves the time that renewals end at, and the time of the login. Whoever steals such a
  ticket can keep it. Don't let it issue renewable tickets where that matters.

  **Spec violation:** both stay the same: [RFC 4120 Section 2.3](https://datatracker.ietf.org/doc/html/rfc4120#section-2.3).
- **User-to-user authentication doesn't work.** The KDC ignores the request for it, and encrypts the ticket with the key of the service.

  **Spec violation:** it is encrypted with the session key of the additional ticket: [RFC 4120 Section 3.3.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.3.3).
- **Forwarded tickets aren't marked,** so services can't tell. They work.

  **Spec violation:** they have the flag `FORWARDED`: [RFC 4120 Section 2.6](https://datatracker.ietf.org/doc/html/rfc4120#section-2.6).
- **A wrong password gives another error,** `KRB_AP_ERR_BAD_INTEGRITY`. `Login` fails either way.

  **Spec violation:** it is `KDC_ERR_PREAUTH_FAILED`: [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3).

#### Allowed, but good to know

- **Messages with triple DES** can't be read by either side. Kerby derives a key for them, where MIT krb5, Heimdal and OpenJDK use the session
  key as it is. No RFC has this format.
- **It has no AES with SHA-2,** no S4U2Self or S4U2Proxy, no service to change passwords, and no delegation in its GSS-API.
- **It doesn't notice when a message is sent again.** [RFC 2743 Section 1.2.3](https://datatracker.ietf.org/doc/html/rfc2743#section-1.2.3) has that as optional.
- **Its client wants `[capaths]`,** even for a service in its own realm: `INTEROP.TEST = { INTEROP.TEST = . }`.
- **Names of the form `HTTP@web.interop.test`** aren't translated. Give it `HTTP/web.interop.test@INTEROP.TEST`.
- **Preauthentication is on or off for the whole KDC,** so logins without it weren't tried.
