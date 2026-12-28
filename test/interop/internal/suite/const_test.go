// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"bytes"
	"math"
	"slices"
	"strings"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
)

const (
	realm            = "INTEROP.TEST"
	servicePrincipal = "HTTP/web.interop.test"
	ldapBase         = "dc=interop,dc=test"
	proxied          = "cifs/file.interop.test"
	hostname         = "HTTP@web.interop.test"

	ldapService     = "ldap/web.interop.test"
	postgresService = "postgres/web.interop.test"

	partnerRealm   = "PARTNER.TEST"
	partnerService = "HTTP/web.partner.test"

	ldapCompareTrue        = 6
	ldapSASLBindInProgress = 14

	postgresGSSENCRequest = 80877104
	postgresProtocol      = 3 << 16
	postgresMaxToken      = 16384 - 4

	aes256     = "aes256-cts-hmac-sha1-96"
	aes128     = "aes128-cts-hmac-sha1-96"
	aes256sha2 = "aes256-cts-hmac-sha384-192"
	aes128sha2 = "aes128-cts-hmac-sha256-128"
	des3       = "des3-cbc-sha1"
	rc4        = "arcfour-hmac-md5"

	camellia256 = "camellia256-cts-cmac"
	camellia128 = "camellia128-cts-cmac"
)

var (
	everyEType = []string{aes256, aes128, aes256sha2, aes128sha2, des3, rc4}

	// Only the library of MIT krb5 has RFC 6803 among these.
	mitETypes = append(slices.Clone(everyEType), camellia256, camellia128)

	webBody = strings.Repeat("body ", 20000)

	spnegoMutual = spnego.MutualAuthentication()

	layerNames = map[gssapi.SecurityLayer]string{gssapi.SecurityLayerConfidentiality: "Confidentiality", gssapi.SecurityLayerIntegrity: "Integrity"}

	messageSizes = [][]byte{[]byte("one"), {}, bytes.Repeat([]byte{0x02}, 16), bytes.Repeat([]byte{0x03}, 17), bytes.Repeat([]byte{0x04}, 70000), []byte("last")}

	implementations = []implementation{
		{name: "mit", etypes: mitETypes, kdc: true, passwords: true, ccache: true, aliases: true, transited: true, s4u2self: true},
		{name: "mit-ldap", etypes: mitETypes, kdc: true, passwords: true, ccache: true, aliases: true, transited: true, s4u2self: true, s4u2proxy: true},
		{name: "heimdal", etypes: everyEType, kdc: true, passwords: true, ccache: true, aliases: true, s4u2self: true, s4u2proxy: true, passwordOverUDP: true, startsAtZero: true, longMIC: true},
		{name: "samba", etypes: []string{aes256, aes128, rc4}, kdc: true, passwords: true, ccache: true, s4u2self: true, s4u2proxy: true, pac: true, trusts: true},
		{
			name: "kerby", refusal: "KRB_AP_ERR_BAD_INTEGRITY", changesRenewal: true, withoutUserToUser: true, withoutForwarded: true, etypes: []string{aes256, aes128, des3, rc4}, kdc: true, ccache: true, withoutDelegation: true, withoutLegacyMessages: true, withoutCache: true, withoutChannelBinding: true, ignoresReplays: true, reports: servicePrincipal + "@" + realm + "||hello",
			initiator:     []spnego.KRB5TokenOption{spnego.AcceptAPRepUnderSubkey(), spnego.AcceptorSequenceFromInitiator()},
			acceptor:      []func(*service.Settings){service.AcceptMissingGSSAPIChecksum(true), service.AnswerWithoutMutualRequest(true)},
			acceptorLayer: []gssapi.SecurityLayerOption{gssapi.InitialReceiveSequenceNumber(math.MaxUint32), gssapi.SequenceNumbersOf32Bits()},
		},
		{
			name: "kerberosnet", webClient: true, webServer: true, refusal: "KRB_ERR_GENERIC", changesRenewal: true, withoutUserToUser: true, withoutForwarded: true, etypes: []string{aes256, aes128, aes256sha2, aes128sha2}, kdc: true, ccache: true, pac: true, withoutMessages: true, withoutChannelBinding: true, withoutDelegation: true,
			initiator: []spnego.KRB5TokenOption{spnego.AcceptUnframedAPRep()},
			subkey:    []spnego.KRB5TokenOption{spnego.AcceptAPRepUnderSubkey()},
		},
		{name: "java", etypes: everyEType, limitsETypes: true, bindingAddressType: 255, webClient: true, webDelegates: true},
		{name: "httpd", application: true, webClient: true, webServer: true, webDelegation: true},
		{
			name: "sspi-rs", etypes: []string{aes256, aes128}, withoutLegacyMessages: true, withoutDelegation: true, ignoresDelegation: true, withoutCache: true, withoutMICs: true, ignoresBindings: true, ignoresReplays: true,
			acceptor: []func(*service.Settings){service.IgnoreNetBIOSTicketAddresses(true), service.AssertAcceptorSubkey(true)},
		},
		{
			name: "impacket", etypes: []string{aes256, aes128, rc4}, ccache: true, withoutAcceptor: true, withoutDelegation: true, withoutChannelBinding: true, withoutIntegrityOnly: true, withoutMICs: true, ignoresReplays: true, ldapSearch: true,
			acceptor: []func(*service.Settings){service.AssertAcceptorSubkey(true), service.AcceptUnframedAPReq(true)},
		},
		{name: "openldap", application: true, ldap: true},
		{name: "postgresql", application: true, postgres: true},
	}
)
