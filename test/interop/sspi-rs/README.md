<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# sspi-rs

[sspi-rs](https://github.com/Devolutions/sspi-rs) is an implementation in Rust of the Security Support Provider Interface of Windows, with its own Kerberos
and SPNEGO, for clients and services.

Where sspi-rs departs from the RFCs, this page says **spec violation** and links to the section. Everything else is allowed.

## Version 0.24.0

Tested on Linux, as both sides of the context with `spnego`, `gssapi` and `service`, with tickets of the KDC of [MIT krb5](../mit/README.md) and the encryption
types `aes256-cts-hmac-sha1-96` and `aes128-cts-hmac-sha1-96`, which are the only ones that it has. Clients need no setting for its services.
Services do:

```go
s := spnego.SPNEGOService(kt,
	service.AssertAcceptorSubkey(true),         // Without this, its clients refuse the reply.
	service.IgnoreNetBIOSTicketAddresses(true), // Without this, its tickets are refused.
)
```

### Things to know

#### Spec violations

- **Set `service.AssertAcceptorSubkey` for its clients.** They refuse a reply without a subkey, with "missing sub-key in ap_req".

  **Spec violation:** the subkey is optional: [RFC 4120 Section 5.5.2](https://datatracker.ietf.org/doc/html/rfc4120#section-5.5.2).
- **The address in its tickets isn't padded.** It asks for tickets with the name of the computer as a NetBIOS address, as the program gives it.

  **Spec violation:** such an address has 16 octets, of which the last is NUL: [RFC 4120 Section 7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.1).
- **Its services don't check channel bindings,** even if the program gives them some. A wrong one is accepted, so they don't protect against a
  relay there.

  **Spec violation:** a mismatch prevents the context: [RFC 2743 Section 2.2.2](https://datatracker.ietf.org/doc/html/rfc2743#section-2.2.2).

#### Allowed, but good to know

- **Set `service.IgnoreNetBIOSTicketAddresses` for its clients.** The KDC of MIT krb5 puts the address that they ask for in the ticket, and
  [RFC 4120 Section 3.2.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.2.3) has the service refuse a ticket if none of its addresses is that of the client. No
  connection comes from a NetBIOS address. With the setting, IP addresses in a ticket are still checked.
- **It doesn't notice when a message is sent again,** or out of order. [RFC 2743 Section 1.2.3](https://datatracker.ietf.org/doc/html/rfc2743#section-1.2.3) has that as optional.
  Its messages have the right sequence numbers.
- **It encrypts every message.** It reads ones that are only signed, but can't make them, nor separate signatures.
- **It can't delegate credentials.** Its services accept a client that does, but don't get the credentials.
