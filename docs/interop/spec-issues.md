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
| Service names had the type of a user | [RFC 4120 Section 6.2](https://datatracker.ietf.org/doc/html/rfc4120#section-6.2) | `client` |
| `HostAddress` was given as text rather than octets | [RFC 4120 Section 7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.1) | `types` |
| Link-local addresses were sent to the KDC | [RFC 4120 Section 7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.1) | `types` |
| Password changes had an address of type 0 | [RFC 4120 Section 7.1](https://datatracker.ietf.org/doc/html/rfc4120#section-7.1) | `kadmin` |
| A client name that the KDC canonicalized was refused, or used wrongly after that | [RFC 6806 Section 6](https://datatracker.ietf.org/doc/html/rfc6806#section-6) | `client` |
| A client that was referred to another realm couldn't get tickets there | [RFC 6806 Section 7](https://datatracker.ietf.org/doc/html/rfc6806#section-7) | `client` |
| A reply without the checksum of the request was accepted, and one without `PA-FX-FAST` refused | [RFC 6806 Section 11](https://datatracker.ietf.org/doc/html/rfc6806#section-11) | `messages` |
| Key usage 9 was translated to 8 for RC4 | [RFC 4757 Section 3](https://datatracker.ietf.org/doc/html/rfc4757#section-3) | `crypto` |
| The pseudo-random function of RC4 was that of another encryption type | [RFC 4757 Section 5](https://datatracker.ietf.org/doc/html/rfc4757#section-5) | `crypto` |
| The pseudo-random function of AES and triple DES used too much of the hash | [RFC 3961 Section 5.3](https://datatracker.ietf.org/doc/html/rfc3961#section-5.3) | `crypto` |
| Random keys for RC4 were hashed | [RFC 6113 Appendix A](https://datatracker.ietf.org/doc/html/rfc6113#appendix-A) | `crypto` |
| RC4 and triple DES messages had the format for AES, which no one else could read | [RFC 4121 Section 1](https://datatracker.ietf.org/doc/html/rfc4121#section-1) | `gssapi` |
| Password changes weren't sent over the other transport if one failed | [RFC 3244 Section 2](https://datatracker.ietf.org/doc/html/rfc3244#section-2) | `client` |
| The flags of `NTLM_SUPPLEMENTAL_CREDENTIAL` were reversed, and hashes that weren't set were left out | [MS-PAC Section 2.6.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/39f588d6-21e3-4e09-a9f2-d8f7b9b998bf) | `pac` |
| `PAC_CREDENTIAL_DATA` couldn't be decoded | MS-PAC Section 2.6.2 | `pac` |

One more isn't about a specification: the basic authenticator of `service` didn't compare the session key of the ticket with that of the reply.

These aren't violations, but are missing: FAST ([RFC 6113](https://datatracker.ietf.org/doc/html/rfc6113)), and message protection for the acceptor of a context in `spnego`, which has to be set up with `gssapi`.

## Others

| Implementation | Issue | Specification | What to do |
| -------------- | ----- | ------------- | ---------- |
| [MIT krb5](mit.md#spec-violations) | The PAC has no logon information | [MS-PAC Section 2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/3341cfa2-6ef5-42e0-b7bc-4544884bf399) | `service.AcceptPACWithoutLogonInfo` |
| [Heimdal](heimdal.md#spec-violations) | `kpasswdd` doesn't listen on TCP | [RFC 3244 Section 2](https://datatracker.ietf.org/doc/html/rfc3244#section-2) | Nothing, unless `udp_preference_limit` is 1 |
| [Heimdal](heimdal.md#spec-violations) | The salt is in `PA-PW-SALT` | [RFC 4120 Section 3.1.3](https://datatracker.ietf.org/doc/html/rfc4120#section-3.1.3) | Nothing |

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
