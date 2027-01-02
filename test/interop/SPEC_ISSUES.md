<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Spec issues

What was found when this library was tested with [other implementations](README.md) and with the examples in the specifications, and which side
each issue is on.

## This library

All of these are fixed. The tests name the section that they check.

| Issue | Specification | Package |
| ----- | ------------- | ------- |
| A TGS-REQ named the client | [RFC 4120 Section 5.4.1](https://datatracker.ietf.org/doc/html/rfc4120#section-5.4.1) | `messages` |
| Empty `padata` and `addresses` were sent rather than left out | [RFC 4120 Section 5.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-5.1.3) | `messages` |
| `KDCOptions` shorter than 32 bits were padded at the front | [RFC 4120 Section 5.2.8](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.8) | `messages` |
| `EncTGSRepPart` had the tag of `EncASRepPart` | [RFC 4120 Section 5.4.2](https://datatracker.ietf.org/doc/html/rfc4120#section-5.4.2) | `messages` |
| Tickets were created with transited encoding 0 | [RFC 4120 Section 7.5.5](https://datatracker.ietf.org/doc/html/rfc4120#section-7.5.5) | `messages` |
| A ticket without a start time was refused | [RFC 4120 Section 5.3](https://datatracker.ietf.org/doc/html/rfc4120#section-5.3) | `messages` |
| Realms transited weren't checked, so any realm on the way could claim to be a client of another | [RFC 4120 Section 2.7](https://datatracker.ietf.org/doc/html/rfc4120#section-2.7) | `messages` |
| A salt in `PA-PW-SALT` of an error was used | [RFC 4120 Section 5.2.7.3](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.7.3) | `client` |
| The key was made with the first entry of `ETYPE-INFO2`, whatever its encryption type | [RFC 4120 Section 5.2.7.5](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.7.5) | `crypto` |
| The salt in the error that asks for preauthentication was forgotten if the reply had none, so clients with another salt or a canonicalized name couldn't log in | [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3) | `client` |
| Service names had the type of a user | [RFC 4120 Section 6.2](https://datatracker.ietf.org/doc/html/rfc4120#section-6.2) | `client` |
| `HostAddress` was given as text rather than octets | [RFC 4120 Section 7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.1) | `types` |
| Link-local addresses were sent to the KDC | [RFC 4120 Section 7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.1) | `types` |
| Password changes had an address of type 0 | [RFC 4120 Section 7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.1) | `kadmin` |
| A client name that the KDC canonicalized was refused, or used wrongly after that | [RFC 6806 Section 6](https://datatracker.ietf.org/doc/html/rfc6806#section-6) | `client` |
| A client that was referred to another realm couldn't get tickets there | [RFC 6806 Section 7](https://datatracker.ietf.org/doc/html/rfc6806#section-7) | `client` |
| A reply without the checksum of the request was accepted, and one without `PA-FX-FAST` refused | [RFC 6806 Section 11](https://datatracker.ietf.org/doc/html/rfc6806#section-11) | `messages` |
| Key usage 9 was translated to 8 for RC4 | [RFC 4757 Section 3](https://datatracker.ietf.org/doc/html/rfc4757#section-3) | `crypto` |
| Random keys for triple DES had no parity, so MIT krb5 refused them | [RFC 3961 Section 6.3](https://datatracker.ietf.org/doc/html/rfc3961#section-6.3) | `types` |
| The pseudo-random function of RC4 was that of another encryption type | [RFC 4757 Section 5](https://datatracker.ietf.org/doc/html/rfc4757#section-5) | `crypto` |
| The pseudo-random function of AES and triple DES used too much of the hash | [RFC 3961 Section 5.3](https://datatracker.ietf.org/doc/html/rfc3961#section-5.3) | `crypto` |
| Random keys for RC4 were hashed | [RFC 6113 Appendix A](https://datatracker.ietf.org/doc/html/rfc6113#appendix-A) | `crypto` |
| RC4 and triple DES messages had the format for AES, which no one else could read | [RFC 4121 Section 1](https://datatracker.ietf.org/doc/html/rfc4121#section-1) | `gssapi` |
| A token without the checksum of the GSS-API was accepted | [RFC 4121 Section 4.1.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.1.1) | `spnego` |
| Password changes weren't sent over the other transport if one failed | [RFC 3244 Section 2](https://datatracker.ietf.org/doc/html/rfc3244#section-2) | `client` |
| The flags of `NTLM_SUPPLEMENTAL_CREDENTIAL` were reversed, and hashes that weren't set were left out | [MS-PAC Section 2.6.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/39f588d6-21e3-4e09-a9f2-d8f7b9b998bf) | `pac` |
| `PAC_CREDENTIAL_DATA` couldn't be decoded | MS-PAC Section 2.6.2 | `pac` |

Three more aren't about a specification:

- The basic authenticator of `service` didn't compare the session key of the ticket with that of the reply.
- It also ignored `service.AcceptPACWithoutLogonInfo` and `service.DecodePAC`, so it couldn't be used with the KDC of MIT krb5.
- Times that a ticket doesn't have were written to a credential cache as a date in 2042 rather than as 0, so Heimdal took the ticket for one that isn't valid yet.

These aren't violations, but are missing: message protection for the acceptor of a context in `spnego`, which has to be set up with `gssapi`, and a context without SPNEGO, which the `GSSAPI` mechanism of SASL and PostgreSQL need. [Its test](internal/suite/peer.go) builds one from the token of `spnego`.

## Others

| Implementation | Issue | Specification | What to do |
| -------------- | ----- | ------------- | ---------- |
| [MIT krb5](mit/README.md#spec-violations) | The PAC has no logon information | [MS-PAC Section 2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/3341cfa2-6ef5-42e0-b7bc-4544884bf399) | `service.AcceptPACWithoutLogonInfo` |
| [MIT krb5](mit/README.md#spec-violations) | The nonce of a PKINIT reply is that of the request body | [RFC 4556 Section 3.2.3.1](https://datatracker.ietf.org/doc/html/rfc4556#section-3.2.3.1) | Nothing |
| [Heimdal](heimdal/README.md#spec-violations) | `kpasswdd` doesn't listen on TCP | [RFC 3244 Section 2](https://datatracker.ietf.org/doc/html/rfc3244#section-2) | Nothing, unless `udp_preference_limit` is 1 |
| [Heimdal](heimdal/README.md#spec-violations) | The salt is in `PA-PW-SALT` | [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3) | Nothing |
| [Heimdal](heimdal/README.md#spec-violations) | The key of a reply with FAST isn't strengthened, and its encrypted challenge has the key of the client's | [RFC 6113 Section 5.4.6](https://datatracker.ietf.org/doc/html/rfc6113#section-5.4.6) | `client.AcceptNonconformingFAST` |
| [Heimdal](heimdal/README.md#spec-violations) | The signature of a PKINIT reply has a wrong version and tag | [RFC 5652 Section 5.3](https://datatracker.ietf.org/doc/html/rfc5652#section-5.3) | Nothing |
| [Samba](samba/README.md#spec-violations) | The signature of a PKINIT reply has a wrong version and tag | [RFC 5652 Section 5.3](https://datatracker.ietf.org/doc/html/rfc5652#section-5.3) | Nothing |
| [Apache Kerby](kerby/README.md#spec-violations) | The authenticator has no checksum of the GSS-API and no sequence number | [RFC 4121 Section 4.1.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.1.1) | `service.AcceptMissingGSSAPIChecksum`, and `gssapi.InitialReceiveSequenceNumber(math.MaxUint32)` |
| [Apache Kerby](kerby/README.md#spec-violations) | The client waits for an AP-REP that it didn't ask for | [RFC 4120 Section 3.2.4](https://datatracker.ietf.org/doc/html/rfc4120#section-3.2.4) | `service.AnswerWithoutMutualRequest` |
| [Apache Kerby](kerby/README.md#spec-violations) | The AP-REP is encrypted with the subkey of the client | [RFC 4120 Section 3.2.5](https://datatracker.ietf.org/doc/html/rfc4120#section-3.2.5) | `spnego.AcceptAPRepUnderSubkey` |
| [Apache Kerby](kerby/README.md#spec-violations) | The service sends a subkey, but its messages don't have the flag for it | [RFC 4121 Section 4.2.2](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.2) | `spnego.AcceptAPRepUnderSubkey` |
| [Apache Kerby](kerby/README.md#spec-violations) | The messages of the service don't start from the sequence number in its AP-REP | [RFC 4120 Section 5.5.1](https://datatracker.ietf.org/doc/html/rfc4120#section-5.5.1) | `spnego.AcceptorSequenceFromInitiator` |
| [Apache Kerby](kerby/README.md#spec-violations) | The service gets its own name as that of the client | [RFC 2743 Section 2.2.2](https://datatracker.ietf.org/doc/html/rfc2743#section-2.2.2) | Nothing helps. Don't use its GSS-API to find out who a client is |
| [Apache Kerby](kerby/README.md#spec-violations) | RC4 messages have a checksum of 16 bytes rather than 8 | [RFC 4757 Section 7.3](https://datatracker.ietf.org/doc/html/rfc4757#section-7.3) | Use AES |
| [Kerberos.NET](kerberosnet/README.md#spec-violations) | The AP-REP has neither the framing of the GSS-API nor that of SPNEGO | [RFC 4121 Section 4.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.1) | `spnego.AcceptUnframedAPRep` |
| [Kerberos.NET](kerberosnet/README.md#spec-violations) | `negState` is an `INTEGER` rather than an `ENUMERATED` | [RFC 4178 Section 4.2.2](https://datatracker.ietf.org/doc/html/rfc4178#section-4.2.2) | Its client has to take the AP-REP out of the reply without `NegotiationToken` |
| [Kerberos.NET](kerberosnet/README.md#spec-violations) | The KDC doesn't listen on UDP | [RFC 4120 Section 7.2.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.2.1) | Nothing, as the client falls back to TCP |
| [Heimdal](heimdal/README.md#spec-violations) | `GSS_GetMIC` with triple DES gives 2 bytes too many | [RFC 1964 Section 1.2.1](https://datatracker.ietf.org/doc/html/rfc1964#section-1.2.1) | Use AES |
| [OpenJDK](java/README.md#spec-violations) | Sequence numbers only have 32 bits | [RFC 4121 Section 4.2.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.1) | `gssapi.SequenceNumbersOf32Bits`, for very long contexts |
| [Apache Kerby](kerby/README.md#spec-violations) | Sequence numbers only have 32 bits | [RFC 4121 Section 4.2.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.1) | `gssapi.SequenceNumbersOf32Bits` |
| [Apache Kerby](kerby/README.md#spec-violations) | Each renewal moves the end of renewals and the time of the login, so a ticket can be renewed forever | [RFC 4120 Section 2.3](https://datatracker.ietf.org/doc/html/rfc4120#section-2.3) | Don't issue renewable tickets where that matters |
| [Apache Kerby](kerby/README.md#spec-violations) | A ticket for user-to-user authentication is encrypted with the key of the service | [RFC 4120 Section 3.3.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.3.3) | Nothing helps |
| [Apache Kerby](kerby/README.md#spec-violations) | Forwarded tickets don't have the flag for it | [RFC 4120 Section 2.6](https://datatracker.ietf.org/doc/html/rfc4120#section-2.6) | Nothing |
| [Apache Kerby](kerby/README.md#spec-violations) | A wrong password gives `KRB_AP_ERR_BAD_INTEGRITY` | [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3) | Nothing |
| [Kerberos.NET](kerberosnet/README.md#spec-violations) | The AP-REP is encrypted with the subkey of the client | [RFC 4120 Section 3.2.5](https://datatracker.ietf.org/doc/html/rfc4120#section-3.2.5) | `spnego.AcceptAPRepUnderSubkey` |
| [Kerberos.NET](kerberosnet/README.md#spec-violations) | A renewed ticket has a new time of login and can't be renewed again | [RFC 4120 Section 2.3](https://datatracker.ietf.org/doc/html/rfc4120#section-2.3) | Nothing, as the client logs in again |
| [Kerberos.NET](kerberosnet/README.md#spec-violations) | A ticket for user-to-user authentication names another server | [RFC 4120 Section 3.3.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.3.3) | Nothing helps |
| [Kerberos.NET](kerberosnet/README.md#spec-violations) | Forwarded tickets don't have the flag for it | [RFC 4120 Section 2.6](https://datatracker.ietf.org/doc/html/rfc4120#section-2.6) | Nothing |
| [Kerberos.NET](kerberosnet/README.md#spec-violations) | A wrong password gives `KRB_ERR_GENERIC` | [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3) | Nothing |
| [Samba](samba/README.md#spec-violations) | The KDC refers clients to another realm that didn't set `canonicalize` | [RFC 6806 Section 9](https://datatracker.ietf.org/doc/html/rfc6806#section-9) | Nothing |
| [Samba](samba/README.md#spec-violations) | Users of a trusted realm whose tickets have no PAC are refused | [MS-KILE Section 3.3.5.7.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/be1b20cd-b320-41f7-851c-4991538f4029) | Nothing helps |
| [sspi-rs](sspi-rs/README.md#spec-violations) | The client refuses an AP-REP without a subkey | [RFC 4120 Section 5.5.2](https://datatracker.ietf.org/doc/html/rfc4120#section-5.5.2) | `service.AssertAcceptorSubkey` |
| [sspi-rs](sspi-rs/README.md#spec-violations) | NetBIOS addresses aren't padded and don't end with NUL | [RFC 4120 Section 7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.1) | Nothing. `service.IgnoreNetBIOSTicketAddresses` ignores them |
| [sspi-rs](sspi-rs/README.md#spec-violations) | The service ignores the channel bindings of the program | [RFC 2743 Section 2.2.2](https://datatracker.ietf.org/doc/html/rfc2743#section-2.2.2) | Nothing helps |
| [Impacket](impacket/README.md#spec-violations) | The AP-REQ of the LDAP client doesn't have the framing of the GSS-API | [RFC 4121 Section 4.1](https://datatracker.ietf.org/doc/html/rfc4121#section-4.1) | `service.AcceptUnframedAPReq` |
| [Impacket](impacket/README.md#spec-violations) | The messages of the LDAP client have the flag for a subkey of the service that there isn't | [RFC 4121 Section 4.2.2](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.2) | `gssapi.AcceptorSubkey` |
| [Impacket](impacket/README.md#spec-violations) | A TGS-REQ has no checksum in its authenticator | [RFC 4120 Section 5.2.7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.7.1) | Get the ticket with another program |
| [Impacket](impacket/README.md#spec-violations) | A reply without a start time can't be saved | [RFC 4120 Section 5.4.2](https://datatracker.ietf.org/doc/html/rfc4120#section-5.4.2) | Log in with another program |

## The specifications

[RFC 4757 Section 7.3](https://datatracker.ietf.org/doc/html/rfc4757#section-7.3) contradicts the implementations, and in part itself. The library does what MIT krb5, Heimdal and OpenJDK do:

- The checksum of a wrap token has the salt 15 there. All of them use 13, which is also what [RFC 4757 Section 3](https://datatracker.ietf.org/doc/html/rfc4757#section-3) has for these messages.
- The direction in the sequence number is `ff` for the initiator there, as in [RFC 4757 Section 7.2](https://datatracker.ietf.org/doc/html/rfc4757#section-7.2). All of them have `00` for the initiator and
  `ff` for the acceptor, as [RFC 1964 Section 1.2.1.2](https://datatracker.ietf.org/doc/html/rfc1964#section-1.2.1.2) says.
- The key of an encrypted message only depends on the session key and the sequence number there, so both ends encrypt with the same keystream
  if they start from the same number, as all but Heimdal do without mutual authentication. The library refuses to encrypt with RC4 then, unless
  `gssapi.AllowSharedKeystream` is given.
- The checksum doesn't cover the sequence number and the direction there, so RC4 messages that are only signed can be replayed by someone
  who can change the traffic. The library refuses to only sign messages with RC4, unless `gssapi.AllowReplayableIntegrity` is given.
- No RFC has the algorithm numbers for triple DES. All of them use those of the expired `draft-raeburn-cat-gssapi-krb5-3des`.
