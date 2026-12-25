// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/trtype"
	"github.com/go-krb5/krb5/types"
)

// The encodings are the examples of RFC 4120 Section 3.3.3.2, and the realms those that the text says they stand for.
func TestExpandTransited(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		client   string
		server   string
		expected []string
		err      string
	}{
		{
			name:     "ShouldPrependDomainStyleNames",
			have:     "EDU,MIT.,ATHENA.,WASHINGTON.EDU,CS.",
			client:   "A.EXAMPLE",
			server:   "B.EXAMPLE",
			expected: []string{"EDU", "MIT.EDU", "ATHENA.MIT.EDU", "WASHINGTON.EDU", "CS.WASHINGTON.EDU"},
		},
		{
			name:     "ShouldLeaveOutEndpoints",
			have:     "EDU,MIT.,WASHINGTON.EDU",
			client:   "ATHENA.MIT.EDU",
			server:   "CS.WASHINGTON.EDU",
			expected: []string{"EDU", "MIT.EDU", "WASHINGTON.EDU"},
		},
		{
			name:     "ShouldAppendX500StyleNames",
			have:     "/COM,/HP,/APOLLO, /COM/DEC",
			client:   "A.EXAMPLE",
			server:   "B.EXAMPLE",
			expected: []string{"/COM", "/COM/HP", "/COM/HP/APOLLO", "/COM/DEC"},
		},
		{
			name:     "ShouldExpandAPathWithoutNames",
			have:     ",",
			client:   "ATHENA.MIT.EDU",
			server:   "CS.WASHINGTON.EDU",
			expected: []string{"MIT.EDU", "EDU", "WASHINGTON.EDU"},
		},
		{
			name:     "ShouldExpandNullSubfieldsInBothHierarchies",
			have:     ",EDU, /COM,",
			client:   "ATHENA.MIT.EDU",
			server:   "/COM/HP/APOLLO",
			expected: []string{"MIT.EDU", "EDU", "/COM", "/COM/HP"},
		},
		{
			name:     "ShouldExpandX500StyleNamesWithoutALeadingSlash",
			have:     ",",
			client:   "C=US/O=EXAMPLE/OU=CS",
			server:   "C=US/O=EXAMPLE/OU=EE",
			expected: []string{"C=US/O=EXAMPLE"},
		},
		{
			name:     "ShouldNotSplitX500StyleNamesAtPeriods",
			have:     ",",
			client:   "C=US/O=EXAMPLE.COM/OU=CS",
			server:   "C=US/O=EXAMPLE.COM",
			expected: nil,
		},
		{
			name:   "ShouldNotTakeOtherStylesForX500",
			have:   ",",
			client: "NAMETYPE:A=B/C",
			server: "NAMETYPE:A=B/D",
			err:    `it leaves out the realms between "NAMETYPE:A=B/C" and "NAMETYPE:A=B/D", which have no common hierarchy`,
		},
		{
			name:     "ShouldUnquoteSpecialCharacters",
			have:     `A\,B,C\\D,E\.`,
			client:   "A.EXAMPLE",
			server:   "B.EXAMPLE",
			expected: []string{"A,B", `C\D`, "E."},
		},
		{
			name:   "ShouldRefuseNullSubfieldWithoutCommonHierarchy",
			have:   ",EDU",
			client: "A.EXAMPLE",
			server: "B.EXAMPLE",
			err:    `it leaves out the realms between "A.EXAMPLE" and "EDU", which have no common hierarchy`,
		},
		{
			name:   "ShouldRefuseUnfinishedQuote",
			have:   `EDU\`,
			client: "A.EXAMPLE",
			server: "B.EXAMPLE",
			err:    "it ends in a quoting character",
		},
		{
			name:   "ShouldRefuseTooLong",
			have:   string(make([]byte, maxTransitedLength+1)),
			client: "A.EXAMPLE",
			server: "B.EXAMPLE",
			err:    "the field is too long",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := expandTransited(tc.have, tc.client, tc.server)

			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestVerifyTransitedShouldRefuseATicketThatIsNotDecrypted(t *testing.T) {
	assert.ErrorContains(t, new(Ticket).VerifyTransited(), "has not been decrypted")
}

// RFC 4120 Section 2.7.
func TestVerifyTransited(t *testing.T) {
	testCases := []struct {
		name     string
		have     TransitedEncoding
		client   string
		checked  bool
		opts     []VerifyOption
		expected int32
	}{
		{
			name:   "ShouldAcceptTicketOfTheSameRealm",
			client: "EE.EXAMPLE.COM",
		},
		{
			name:   "ShouldAcceptRealmsThatShareAKey",
			client: "ELSEWHERE.ORG",
		},
		{
			name:   "ShouldAcceptHierarchicalPath",
			have:   TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS, Contents: []byte("EXAMPLE.COM")},
			client: "CS.EXAMPLE.COM",
		},
		{
			name:     "ShouldRefuseOtherPath",
			have:     TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS, Contents: []byte("EXAMPLE.COM,HUB.ORG")},
			client:   "CS.EXAMPLE.COM",
			expected: errorcode.KRB_AP_PATH_NOT_ACCEPTED,
		},
		{
			name:    "ShouldAcceptOtherPathTheKDCChecked",
			have:    TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS, Contents: []byte("HUB.ORG")},
			client:  "CS.EXAMPLE.COM",
			checked: true,
		},
		{
			name:   "ShouldAcceptPermittedRealm",
			have:   TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS, Contents: []byte("HUB.ORG")},
			client: "CS.EXAMPLE.COM",
			opts:   []VerifyOption{PermitTransitedRealms("HUB.ORG")},
		},
		{
			name:     "ShouldRefuseRealmThatIsNotTheOnePermitted",
			have:     TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS, Contents: []byte("HUB.ORG,EVIL.ORG")},
			client:   "CS.EXAMPLE.COM",
			opts:     []VerifyOption{PermitTransitedRealms("HUB.ORG")},
			expected: errorcode.KRB_AP_PATH_NOT_ACCEPTED,
		},
		{
			name:     "ShouldRefuseUnknownEncoding",
			have:     TransitedEncoding{TRType: 2, Contents: []byte("EXAMPLE.COM")},
			client:   "CS.EXAMPLE.COM",
			expected: errorcode.KRB_AP_PATH_NOT_ACCEPTED,
		},
		{
			name:   "ShouldAcceptAnythingWhenNotChecking",
			have:   TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS, Contents: []byte("EVIL.ORG")},
			client: "CS.EXAMPLE.COM",
			opts:   []VerifyOption{AcceptUncheckedTransitedRealms()},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var o verifyOptions

			for _, opt := range tc.opts {
				opt(&o)
			}

			req := APReq{Ticket: Ticket{
				Realm:            "EE.EXAMPLE.COM",
				DecryptedEncPart: EncTicketPart{Flags: types.NewKrbFlags(), CRealm: tc.client, Transited: tc.have},
			}}

			if tc.checked {
				types.SetFlag(&req.Ticket.DecryptedEncPart.Flags, flags.TransitedPolicyChecked)
			}

			err := req.Ticket.verifyTransited(&o)

			if tc.expected == 0 {
				assert.NoError(t, err)
				return
			}

			var krberr KRBError

			require.ErrorAs(t, err, &krberr)
			assert.Equal(t, tc.expected, krberr.ErrorCode)
		})
	}
}
