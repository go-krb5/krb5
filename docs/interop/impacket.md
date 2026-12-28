<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Impacket

[Impacket](https://github.com/fortra/impacket) is a collection of Python classes for the protocols of Windows networks, with its own Kerberos client. It has no
services.

Where Impacket departs from the RFCs, this page says **spec violation** and links to the section. Everything else is allowed.

## Version 0.13.1

Tested with Python 3.13, as a client of `service` with `spnego` and `gssapi`: the token of `getKerberosType1` with the messages of its GSS-API classes, and
its LDAP client with and without encryption. The encryption types were `aes256-cts-hmac-sha1-96`, `aes128-cts-hmac-sha1-96` and RC4, which are all that it has
for messages. The tickets came from the KDC of [MIT krb5](mit.md), through `kinit` and `kvno`. Impacket read a credential cache that this library had written, and
the other way around.

The LDAP client needs this for `GSS-SPNEGO`. Encrypted messages use the session key of the ticket:

```go
s := spnego.SPNEGOService(kt,
	service.AcceptUnframedAPReq(true), // Without this, its token is refused.
)

session, err := gssapi.NewSecurityLayerSession(ticket.DecryptedEncPart.Key, gssapi.SecurityLayerConfidentiality, false, 0,
	gssapi.InitialReceiveSequenceNumber(0),
	gssapi.AcceptorSubkey(), // Without this, its messages are refused, except with RC4.
)
```

The [test](../../test/interop/ldap_test.go) shows all of the steps.

### Things to know

#### Spec violations

- **Set `service.AcceptUnframedAPReq` for its LDAP client.** The token in SPNEGO is a bare AP-REQ. That of `getKerberosType1` is complete.

  **Spec violation:** all tokens have the framing of the GSS-API: [RFC 4121 Section 4.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.1).
- **Give `gssapi.AcceptorSubkey` for the messages of its LDAP client.** They always say that they use the subkey of the service, but they use the session key.

  **Spec violation:** only messages with that subkey have the flag: [RFC 4121 Section 4.2.2](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.2).
- **It can't get service tickets from the KDCs of MIT krb5 and Samba,** which answer with `KRB_AP_ERR_INAPP_CKSUM`. Get them with another program, and
  Impacket takes them from the credential cache in `KRB5CCNAME`.

  **Spec violation:** the authenticator of a TGS-REQ has a checksum of the request: [RFC 4120 Section 5.2.7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.7.1).
- **It can't save the ticket of a login with Samba** in a credential cache, as the reply has no start time.

  **Spec violation:** the start time is optional: [RFC 4120 Section 5.4.2](https://datatracker.ietf.org/doc/html/rfc4120#section-5.4.2).

#### Allowed, but good to know

- **It can't log in with MIT krb5,** which gives the encrypted part of the reply the tag of a TGS-REP.
  [RFC 4120 Section 5.4.2](https://datatracker.ietf.org/doc/html/rfc4120#section-5.4.2) says that clients may accept that, as this library does.
- **Set `service.AssertAcceptorSubkey` with `getKerberosType1`,** as its AES messages say that they use the subkey of the service. RC4 doesn't need it.
- **`getKerberosType3` can't read the reply.** It is for the DCE style of RPC, which has no framing, and which this library doesn't have.
  [peer.py](../../test/interop/impacket/peer.py) reads the reply with other classes of Impacket.
- **It doesn't notice when a message is sent again,** or out of order. [RFC 2743 Section 1.2.3](https://datatracker.ietf.org/doc/html/rfc2743#section-1.2.3) has that as optional.
- **It only reads encrypted messages.**
