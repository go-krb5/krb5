// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

/*
Package krb5 provides a Kerberos 5 implementation for Go.

This is a pure Go implementation and does not have dependencies on native libraries.

Features include:

# Server Side

HTTP handler wrapper implements SPNEGO Kerberos authentication.

HTTP handler wrapper decodes Microsoft AD PAC authorization data.

# Client Side

Client that can authenticate to an SPNEGO Kerberos authenticated web service.

Ability to change client's password.

# General

Kerberos libraries for custom integration.

Parsing Keytab files.

Parsing krb5.conf files.

# OWASP ASVS

The OWASP Application Security Verification Standard (ASVS) is a list of security requirements for applications. This
section is for whoever audits an application that uses this library. It says which requirements the library takes care
of and where, which defaults to change, and what is left for the application. An application doesn't meet ASVS because
it uses this library: the standard is about the whole application.

The project reviewed the library against version 5.0.0 of the standard and wrote what it found next to the code. This
is a review by the project itself. It is not a certification, and nobody else has confirmed it.

This section covers all packages of the module. They are named by the last part of their path, so crypto.DeleteEType is
in github.com/go-krb5/krb5/crypto. Names in lower case with underscores, such as dns_lookup_kdc, are relations of the
libdefaults section of krb5.conf.

## Reading the comments

A comment has the identifier of the requirement, its level, a status, and a sentence about what the code does or lacks.
It is about the line, function or type that follows it. There are four statuses:

  - FULL: the code meets the requirement, or does its part of it.
  - PARTIAL: a part of it is missing, or it depends on a setting, which the comment names.
  - NONE: the code doesn't meet it. The comment says so if a specification or file format leaves no other choice.
  - SCOPE: the application has to do it.

This one is in the crypto package:

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the checksums are compared in constant time.

Each requirement has its own comment, with the full identifier, so that searching for it finds every place that has to
do with the requirement. Run this in the root of the repository:

	grep -rnwF --include='*.go' 'v5.0.0-11.2.4' .

One requirement can have several statuses, since code in one place can meet what code in another doesn't. Read all of
the results before deciding.

The comments for the RFCs and the specifications of Microsoft have the same form, such as RFC4120 §3.1.5 (MUST / FULL).
LEDGER.md in the repository is generated from all of them. It has every requirement of ASVS and every section of the
specifications, with the reason for each that no code refers to.

## What the library takes care of

These are met by default, as far as a library can. The exceptions are in the lists further down, also for some of these.

  - Tokens (9.1.1, 9.1.3, 9.2.1 to 9.2.4): a service only accepts a ticket that decrypts with its own key, is for it,
    and is within its validity time, with 5 minutes of clock skew. The key comes from the keytab, never from the token.
    A client doesn't check the end time of a ticket that a KDC gives it.
  - Identity (6.8.1 to 6.8.3): the realms that a client was authenticated through are checked, the signature that the
    service can verify on a PAC is verified, and service.VerifyAPREQ refuses a replay to the same process. That needs
    service.KeytabPrincipal if names in the keytab share a key, see Defaults to change.
  - Cryptography (9.1.2, 11.2.5, 11.3.1, 11.3.3, 11.5.1): only registered encryption types are used, and RC4 and triple
    DES aren't registered. Integrity is verified before plaintext is returned. Random values are from crypto/rand.
  - Input (1.4.1, 1.4.2, 1.5.2, 2.2.1): lengths and counts in messages, keytabs and credential caches are checked before
    they are used.
  - Failure (16.5.1 to 16.5.3): spnego.SPNEGOKRB5Authenticate rejects what it can't authenticate, and gives the client a
    generic message.
  - TLS (12.1.1, 12.3.2): the SPNEGO client leaves TLS to net/http, whose defaults are TLS 1.2 or later and validated
    certificates.

These settings give up part of that. An audit should look for each of them:

  - crypto.RegisterDeprecatedRC4HMAC and crypto.RegisterDeprecatedDes3CbcSha1Kd (11.2.3, 11.3.2, 11.3.5, 11.4.1,
    11.4.4). Deriving a triple DES key from a password isn't constant-time either (11.2.4).
  - crypto.RegisterCamellia (11.2.1, 11.3.2, 11.3.5, 11.4.1). The cipher is an implementation of this project.
  - crypto.AllowIterationCountsBelowDefault (11.4.4).
  - gssapi.AllowSharedKeystream (11.3.4) and gssapi.AllowReplayableIntegrity (4.1.5).
  - gssapi.SequenceNumbersOf32Bits (4.1.5), after 2^32 messages.
  - gssapi.SecurityLayerNone and gssapi.SecurityLayerIntegrity, which don't encrypt (12.3.1). Use them only over TLS.
  - AcceptUncheckedTransitedRealms in service and messages (6.8.1). PermitTransitedRealms names the realms to trust
    instead.
  - service.AcceptPACWithoutLogonInfo and pac.AllowMissingLogonInfo (2.2.1). Tickets of MIT krb5 need the first when the
    PAC is decoded. service.DecodePAC(false) avoids it, and then nothing in the PAC is verified or used (6.8.2).
  - service.AcceptUnframedAPReq (2.2.1).
  - service.AcceptMissingGSSAPIChecksum (2.2.1). Such a client has no channel binding, but one that is required is still
    checked.
  - IgnoreTicketAddressesWithoutClientAddress in service and messages, and service.IgnoreNetBIOSTicketAddresses (8.2.4).
  - service.MaxClockSkew and clockskew, with more than 5 minutes (9.2.1).

## Defaults to change

These defaults are for interoperability, or because the library can't know what the application needs. The most likely
to matter are first.

  - 6.8.3: the names of one Active Directory account share a key. The name in a ticket isn't protected, so a ticket and
    authenticator that were captured can be replayed once for each other name in the keytab that has the same key. Set
    service.KeytabPrincipal, which makes the replay cache use that name.
  - 16.3.1, 16.3.2, 16.3.3, 16.3.4: nothing is logged. Set service.Logger and client.Logger. These don't log everything:
    the application has to log failed logins of a client, the results of service.VerifyAPREQ and
    service.KRB5BasicAuthenticator, and its decisions on what a user may do.
  - 12.3.5: a service doesn't bind authentication to the TLS connection, so it can be relayed. Give
    service.RequireChannelBinding the result of gssapi.NewChannelBindingTLSServerEndPoint and check the error, since a
    nil binding turns the check off. service.RequireChannelBindingSupport isn't enough. Clients send a binding with
    spnego.ChannelBindingTLSServerEndPoint, or with spnego.ChannelBinding to be sure that there is one.
  - 12.3.5: Kerberos doesn't authenticate the server to a SPNEGO client. Give spnego.NewClient
    spnego.TokenOptions(spnego.MutualAuthentication()).
  - 12.3.5, 13.2.4: a SPNEGO client without a configured service name asks DNS for the name of the host, as MIT krb5
    does. Set dns_canonicalize_hostname = false, or give spnego.NewClient the service name.
  - 1.3.6, 13.2.4: DNS names the KDCs of a realm that isn't configured, also when the realm comes from a referral or
    from the user name given to service.KRB5BasicAuthenticator. List the KDCs and set dns_lookup_kdc = false.
  - 11.2.3, 11.3.5, 11.4.1: the encryption types with HMAC-SHA1 are enabled and asked for first, as in MIT krb5. If
    every KDC and peer has those of RFC 8009, call crypto.DeleteEType with etypeID.AES128_CTS_HMAC_SHA1_96 and
    etypeID.AES256_CTS_HMAC_SHA1_96, and crypto.DeleteChecksumEType with chksumtype.HMAC_SHA1_96_AES128 and
    chksumtype.HMAC_SHA1_96_AES256, before the configuration is loaded. Otherwise put the types of RFC 8009 first in
    permitted_enctypes, which only changes what the client asks for. With client.AssumePreAuthentication, also set
    preferred_preauth_types, whose first value is used as the encryption type: 20 is aes256-cts-hmac-sha384-192.
  - 11.3.2: AES-128 is enabled, which ASVS counts as legacy. To only have AES-256, also delete
    etypeID.AES128_CTS_HMAC_SHA256_128 and chksumtype.HMAC_SHA256_128_AES128.
  - 12.2.1, 15.3.2: a SPNEGO client follows redirects, also from HTTPS to HTTP, and to any host if it has no service
    name. Set CheckRedirect of the http.Client given to spnego.NewClient.
  - 13.2.6: the http.Client that spnego.NewClient makes when it gets none has no timeout. Give it one with Timeout set.
  - 13.3.1: the default credential cache is a file in /tmp. Set default_ccache_name = KCM: to use a KCM daemon.
  - 12.3.1: messages to a KDC aren't in an encrypted connection. Kerberos encrypts the secrets in them, but not the
    names of the client and the service. If that matters, supply an encrypted transport with client.UseDialer.
  - 13.2.2: delegation is off, but spnego.Delegation gives the ticket to a service whether or not the KDC trusts it with
    that. Pass gssapi.ContextFlagDelegPolicy to spnego.NewKRB5TokenAPREQ instead. See Credential Delegation in the
    documentation of spnego.
  - 8.2.4: tickets aren't tied to the address of the client. Set noaddresses = false in the client and
    service.RequireHostAddr in the service. Clients behind NAT can't authenticate then.

## Not met

No setting solves these. Consider them as risks of using Kerberos or this library. The first group can't be avoided, as
a specification or file format leaves no other choice:

  - 11.3.2, 11.4.4: Kerberos has no encryption type with an approved mode such as GCM. The KDC chooses the iterations of
    PBKDF2, and the defaults of 4096 and 32768 are far below what ASVS asks for. Service accounts with random keys don't
    depend on this.
  - 7.4.1: a ticket that was issued stays valid until it expires, since Kerberos has no revocation. Short lifetimes,
    which the KDC decides, limit this.
  - 11.5.1: nonces and sequence numbers have 32 bits or less. The keys protect the messages, not these numbers.
  - 11.4.1, 11.4.3: channel bindings are hashed with MD5, and impersonation with S4U2Self uses HMAC-MD5. The data for
    the latter is also joined without separators (1.1.2).
  - 13.3.1: keytabs and credential cache files have unencrypted keys.
  - 6.4.6: an administrator who sets the password of another user chooses it.
  - 11.4.2: the NTLM credential in a PAC has LM and NT hashes.

The library could do better with these:

  - 6.3.1, 9.1.1: FAST isn't implemented. Whoever records a login can guess the password offline, and errors of the KDC
    aren't authenticated.
  - 6.3.3: neither PKINIT nor OTP is implemented, so a password or key is the only factor.
  - 11.7.2, 13.3.3, 14.2.7: keys and passwords are in the memory of the process, and aren't overwritten after use.
  - 2.2.1: a ticket with authorization data that the library doesn't know, and that isn't marked as optional, is
    accepted. Such data can restrict what the ticket is for.
  - 9.1.2, 9.2.1: a client doesn't check that a reply has an encryption type it asked for, nor the end time of the
    ticket. A forged error can make it choose a weaker type that is registered.
  - 7.4.1, 15.4.3: a renewal that is in progress can make a session of a destroyed client.Client valid again, and
    destroying one can block.
  - 6.8.4: the credentials don't say how the client authenticated to the KDC, or when.
  - 16.5.3: parts of a PAC that can't be decoded, such as the claims, are only logged.
  - 1.4.2, 11.3.4: the sequence number of a gssapi.SecurityLayerSession wraps without an error. With RC4 that is after
    2^32 messages, and the keystream repeats.
  - 5.2.1: the sizes of keytab and credential cache files aren't limited.
  - 11.2.1: the ciphertext stealing for AES is an implementation of this project.
  - 6.8.3, 15.2.2: the replay cache is in the memory of one process and has no limit. A replay to another instance, or
    after a restart, isn't detected. TLS keeps tokens from being recorded.
  - 9.1.2: permitted_enctypes doesn't limit what is accepted. Only crypto.DeleteEType and crypto.DeleteChecksumEType do.
  - 2.2.3, 6.8.2, 9.1.2: the client information in a PAC isn't compared with the ticket, the signature of the KDC isn't
    checked, and neither is that the checksum type is the one of the key.
  - 13.2.2: a service can't refuse a ticket that a client delegates to it.
  - 13.2.6: service.KRB5BasicAuthenticator ignores the client settings it is given.
  - 15.4.1: changing the password or destroying a client.Client isn't safe while other goroutines use it. Neither is
    sharing a spnego.Client between goroutines, or changing a credentials.Credentials that is shared.

## Controls which the application owns

The library can't do these, or leaves them to the application:

  - 12.2.1: serve and request only HTTPS. The SPNEGO handler and client also work over HTTP.
  - 3.5.1, 3.5.3, 7.6.2: protect against cross-site requests, for example with http.CrossOriginProtection, since a
    browser can authenticate without the user noticing.
  - 2.4.1, 6.3.1: limit the rate of requests and logins, and set lockout in the KDC.
  - 15.2.2: lower MaxHeaderBytes of the http.Server to what the largest ticket needs. The time to decode nested
    authorization data grows with the square of its size.
  - 7.3.2: check credentials.Credentials.Expired on every request that a service.SessionMgr has a session for, because
    the handler doesn't. Credentials from service.KRB5BasicAuthenticator have no end time, so limit those yourself.
  - 3.3.1 to 3.3.4, 7.2.3, 7.3.1: have the service.SessionMgr use secure cookies, 128 bits of entropy in its own
    identifiers, and an inactivity timeout.
  - 7.2.4, 7.4.1, 7.4.2, 7.4.3, 7.4.5: end sessions in the session manager on a new login, on logout, when a user is
    disabled, when a password changes, and when an administrator asks for it.
  - 1.5.2, 9.1.1: keep sessions in the server, or authenticate and encrypt them, before they reach the library.
  - 6.8.1: identify a user by the name and the realm together, with credentials.Credentials.UserName and
    credentials.Credentials.Domain.
  - 2.2.3, 8.3.3: compare the principal and realm of the cache that credentials.Credentials.DelegatedCredentials returns
    with the user that was authenticated, before acting with it.
  - 13.3.2: give keytabs and credential caches only to the account that needs them. The library doesn't check their
    permissions.
  - 14.2.6, 16.2.5: never format or log a keytab.Keytab or a types.EncryptionKey, which prints the keys. The session
    identifier is in the log of the SPNEGO handler and in the output of credentials.Credentials.JSON.
  - 16.2.1, 16.2.4, 16.4.1: give the [log.Logger] a writer that adds the time and encodes control characters. Names from
    clients are logged as they are.
  - 16.3.1: log each result of service.KRB5BasicAuthenticator, which doesn't.
  - 6.3.8, 16.5.1: don't send errors of the library to a peer. They can say whether a user exists, and those for tokens
    in gssapi have the correct checksum, with which a peer could forge a token.
  - 6.2.1, 6.2.4, 6.2.12: check the length of a new password, and look for common and breached ones, before
    client.Client.ChangePasswd or client.Client.SetPasswd, or set a policy in the KDC.
  - 14.3.2: set Cache-Control: no-store in the handler for sensitive responses.
  - 4.2.5: make sure that servers accept the header of users in many groups, whose tickets are large. The SPNEGO client
    doesn't check its length.
  - 15.3.4: behind a proxy, set RemoteAddr of the request to the address of the client if its address matters.
  - 4.1.5, 9.1.1: use a gssapi.SecurityLayerSession for messages. With gssapi.WrapToken and gssapi.MICToken on their
    own, call Verify and check the sequence number.
  - 2.2.3, 4.1.5: check the time, sequence number and addresses of a messages.KRBPriv, and don't rely on a
    messages.KRBSafe, whose checksum nothing in the library verifies.
  - 1.5.3, 2.2.1: parse names from users with types.ParsePrincipalName, which refuses ambiguous ones.
*/
package krb5
