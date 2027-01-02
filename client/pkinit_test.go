// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/cms"
	"github.com/go-krb5/krb5/internal/pkinit/pkinittest"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// RFC 4556 Section 3.2, and RFC 8070 Sections 2.1, 2.3 and 7.
func TestPKINITLogin(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	cookie := types.PAData{PADataType: patype.PA_FX_COOKIE, PADataValue: []byte("cookie")}

	kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
		if n%2 == 1 {
			return krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, types.PADataSequence{cookie, token(byte(n))})
		}

		return pkinitGrant(t, ca, req, nil)
	})

	cl := pkinitClient(t, kdc.addr, ca)
	require.NoError(t, cl.Login())
	require.NoError(t, cl.Login())

	reqs := kdc.seen()
	require.Len(t, reqs, 4)

	for i, req := range reqs {
		signed := i%2 == 1

		assert.Equal(t, 1, countPAData(req.PAData, patype.PA_REQ_ENC_PA_REP))
		assert.Equal(t, signed, req.PAData.Contains(patype.PA_PK_AS_REQ))
		assert.Equal(t, signed, req.PAData.Contains(patype.PA_FX_COOKIE))
		assert.Equal(t, !signed, req.PAData.Contains(patype.PA_AS_FRESHNESS))

		if signed {
			assert.Equal(t, token(byte(i)).PADataValue, openPKINIT(t, req).AuthPack.PKAuthenticator.FreshnessToken)
		}
	}
}

// RFC 4556 Section 3.2.2, RFC 8070 Sections 2.4 and 2.5 and MS-PKCA Section 2.2.3.
func TestPKINITLoginAfterAnError(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)

	required := krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, types.PADataSequence{token(1)})
	curve := groupsError(t, false)
	checksum := krbErrorReply(t, errorcode.KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED, nil)
	digest := krbErrorReply(t, errorcode.KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED, nil)
	withoutToken := krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, types.PADataSequence{})
	grant := []byte(nil)

	testCases := []struct {
		name     string
		have     [][]byte
		settings []func(*Settings)
		tokens   []string
		expected string
	}{
		{name: "NoToken", have: [][]byte{krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, types.PADataSequence{}), grant}, tokens: []string{"-", ""}},
		{name: "NoErrorData", have: [][]byte{krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_FAILED, nil), grant}, tokens: []string{"-", ""}},
		{name: "ExpiredToken", have: [][]byte{required, krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_EXPIRED, types.PADataSequence{token(2)}), grant}, tokens: []string{"-", "token 1", "token 2"}},
		{name: "ExpiredWithoutAToken", have: [][]byte{required, krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_EXPIRED, nil), required, grant}, tokens: []string{"-", "token 1", "-", "token 1"}},
		{name: "ExpiredTwice", have: [][]byte{required, krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_EXPIRED, types.PADataSequence{token(2)}), krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_EXPIRED, types.PADataSequence{token(3)})}, tokens: []string{"-", "token 1", "token 2"}, expected: "KDC_ERR_PREAUTH_EXPIRED"},
		{name: "OtherGroup", have: [][]byte{required, curve, grant}, tokens: []string{"-", "token 1", "token 1"}},
		{name: "OtherGroupInPAData", have: [][]byte{required, groupsError(t, true), grant}, tokens: []string{"-", "token 1", "token 1"}},
		{name: "OtherGroupTwice", have: [][]byte{required, curve, curve}, tokens: []string{"-", "token 1", "token 1"}, expected: "KDC_ERR_KEY_TOO_WEAK"},
		{name: "OtherGroupIsNotAccepted", have: [][]byte{required, curve}, settings: []func(*Settings){PKINITGroups(PKINITGroupMODP2048, PKINITGroupP384)}, tokens: []string{"-", "token 1"}, expected: "KDC_ERR_KEY_TOO_WEAK"},
		{name: "Refused", have: [][]byte{required, required}, tokens: []string{"-", "token 1"}, expected: "KDC_ERR_PREAUTH_REQUIRED"},
		{name: "RefusedCertificate", have: [][]byte{required, krbErrorReply(t, errorcode.KDC_ERR_CANT_VERIFY_CERTIFICATE, nil)}, tokens: []string{"-", "token 1"}, expected: "KDC_ERR_CANT_VERIFY_CERTIFICATE"},
		{name: "Assumed", have: [][]byte{grant}, settings: []func(*Settings){AssumePreAuthentication(true)}, tokens: []string{""}},
		{name: "AssumedWithoutTheToken", have: [][]byte{krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_FAILED, types.PADataSequence{token(1)}), grant}, settings: []func(*Settings){AssumePreAuthentication(true)}, tokens: []string{"", "token 1"}},
		{name: "AssumedAndRefused", have: [][]byte{krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_FAILED, nil)}, settings: []func(*Settings){AssumePreAuthentication(true)}, tokens: []string{""}, expected: "KDC_ERR_PREAUTH_FAILED"},
		{name: "OtherChecksum", have: [][]byte{withoutToken, checksum, grant}, tokens: []string{"-", "", "PAChecksum2"}},
		{name: "OtherDigest", have: [][]byte{withoutToken, digest, grant}, tokens: []string{"-", "", "PAChecksum2"}},
		{name: "OtherChecksumTwice", have: [][]byte{withoutToken, checksum, checksum}, tokens: []string{"-", "", "PAChecksum2"}, expected: "KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED"},
		{name: "OtherChecksumAndGroup", have: [][]byte{withoutToken, checksum, curve, grant}, tokens: []string{"-", "", "PAChecksum2", "PAChecksum2"}},
		{name: "OtherChecksumWithAToken", have: [][]byte{required, checksum}, tokens: []string{"-", "token 1"}, expected: "KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED"},
		{name: "AssumedWithAnotherChecksum", have: [][]byte{checksum, grant}, settings: []func(*Settings){AssumePreAuthentication(true)}, tokens: []string{"", "PAChecksum2"}},
		{name: "AssumedWithAnotherGroup", have: [][]byte{curve, grant}, settings: []func(*Settings){AssumePreAuthentication(true)}, tokens: []string{"", ""}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
				if b := tc.have[n-1]; b != nil {
					return b
				}

				return pkinitGrant(t, ca, req, nil)
			})

			err := pkinitClient(t, kdc.addr, ca, tc.settings...).Login()
			if tc.expected == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.expected)
			}

			if tc.tokens == nil {
				return
			}

			var tokens []string

			for _, req := range kdc.seen() {
				if !req.PAData.Contains(patype.PA_PK_AS_REQ) {
					tokens = append(tokens, "-")

					continue
				}

				actual := openPKINIT(t, req).AuthPack.PKAuthenticator

				token := string(actual.FreshnessToken)
				if len(actual.PAChecksum2.Checksum) > 0 && token == "" {
					token = "PAChecksum2"
				}

				assert.Equal(t, token != "", len(actual.PAChecksum2.Checksum) > 0)

				tokens = append(tokens, token)
			}

			assert.Equal(t, tc.tokens, tokens)
		})
	}
}

// RFC 4556 Section 3.2, RFC 8070 Section 2 and RFC 6113 Sections 5.4.2 and 5.4.3.
func TestPKINITLoginWithFAST(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	cookie := types.PAData{PADataType: patype.PA_FX_COOKIE, PADataValue: []byte("cookie")}

	testCases := []struct {
		name     string
		have     func(g *grant)
		expected string
		err      error
	}{
		{name: "Valid", have: func(*grant) {}},
		{name: "Unstrengthened", have: func(g *grant) { g.strengthen = types.EncryptionKey{} }},
		{name: "NoFAST", have: func(g *grant) { g.plain = true }, err: messages.ErrNoFAST},
		{name: "NoPKINIT", have: func(g *grant) { g.pkinit, g.longTerm = nil, types.EncryptionKey{} }, expected: errWithoutPKINIT.Error()},
		{name: "OtherKey", have: func(g *grant) { g.longTerm.KeyValue = make([]byte, 32) }, expected: "error decrypting"},
		{name: "OtherRequest", have: func(g *grant) { g.altered = true }, expected: "the request may have been altered"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
				x := openFAST(t, req)

				if n == 1 {
					return x.refuse(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, types.PADataSequence{cookie, token(1)})
				}

				inner := messages.ASReq{KDCReqFields: messages.KDCReqFields{PAData: x.inner.PAData, ReqBody: x.inner.ReqBody}}
				pa, key := pkinitReply(t, ca, openPKINIT(t, inner), req, nil)

				return x.grant(t, func(g *grant) {
					g.challenge, g.pkinit, g.longTerm = "", &pa, key
					tc.have(g)
				})
			})

			host := fastClient(t, kdc.addr).settings.armor
			err := pkinitClient(t, kdc.addr, ca, FASTArmor(host)).Login()

			switch {
			case tc.err != nil:
				require.ErrorIs(t, err, tc.err)
			case tc.expected != "":
				require.ErrorContains(t, err, tc.expected)
			default:
				require.NoError(t, err)
			}

			reqs := kdc.seen()
			require.GreaterOrEqual(t, len(reqs), 2)

			for i, req := range reqs[:2] {
				assert.Len(t, req.PAData, 1, "only PA-FX-FAST is outside")

				x := openFAST(t, req)
				assert.Equal(t, i == 1, x.inner.PAData.Contains(patype.PA_PK_AS_REQ))
				assert.Equal(t, i == 1, x.inner.PAData.Contains(patype.PA_FX_COOKIE))
				assert.False(t, x.inner.PAData.Contains(patype.PA_ENCRYPTED_CHALLENGE))
			}
		})
	}
}

// A KDC that needs no pre-authentication answers the first request, with a key that only the password has.
func TestPKINITLoginWithoutPreAuthentication(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)

	testCases := []struct {
		name     string
		ignores  bool
		expected string
	}{
		{name: "AnswersPKINIT"},
		{name: "IgnoresPKINIT", ignores: true, expected: "did not use the certificate"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte {
				if tc.ignores || !req.PAData.Contains(patype.PA_PK_AS_REQ) {
					return asRepReply(t, req, "")
				}

				return pkinitGrant(t, ca, req, nil)
			})

			err := pkinitClient(t, kdc.addr, ca).Login()
			assert.Len(t, kdc.seen(), 2)

			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}

// RFC 4556 Section 3.2.4.
func TestPKINITLoginChecksTheReply(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	other := pkinittest.NewAuthority(t, "other", nil)
	errRevoked := errors.New("the certificate was revoked")

	testCases := []struct {
		name     string
		have     func(r *pkinittest.Reply)
		key      func(key *types.EncryptionKey)
		settings []func(*Settings)
		expected string
		err      error
	}{
		{name: "UntrustedKDC", have: func(r *pkinittest.Reply) { r.Signer = other.KDC(t, asRealm) }, err: ErrUntrustedKDC},
		{name: "KDCOfAnotherRealm", have: func(r *pkinittest.Reply) { r.Signer = ca.KDC(t, "OTHER.COM") }, err: ErrUntrustedKDC},
		{name: "ConfiguredHost", have: func(r *pkinittest.Reply) { r.Signer = hostKDC(t, ca) }, settings: []func(*Settings){PKINITHosts("dc.example.com")}},
		{name: "HostThatIsNotConfigured", have: func(r *pkinittest.Reply) { r.Signer = hostKDC(t, ca) }, err: ErrUntrustedKDC},
		{name: "AcceptedCertificate", settings: []func(*Settings){VerifyPKINITCertificate(func([][]*x509.Certificate) error { return nil })}},
		{name: "RefusedCertificate", settings: []func(*Settings){VerifyPKINITCertificate(func([][]*x509.Certificate) error { return errRevoked })}, err: errRevoked},
		{name: "RefusedCertificateIsUntrusted", settings: []func(*Settings){VerifyPKINITCertificate(func([][]*x509.Certificate) error { return errRevoked })}, err: ErrUntrustedKDC},
		{name: "OldKeyDerivation", have: func(r *pkinittest.Reply) { r.KDF = nil }},
		{name: "OldKeyDerivationIsRefused", have: func(r *pkinittest.Reply) { r.KDF = nil }, settings: []func(*Settings){RequirePKINITKeyDerivation(true)}, expected: "RFC 8636"},
		{name: "OtherKey", key: func(key *types.EncryptionKey) { key.KeyValue[0] ^= 1 }, expected: "error decrypting"},
		{name: "OtherEncryptionType", key: func(key *types.EncryptionKey) {
			*key = types.EncryptionKey{KeyType: etypeID.AES128_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 16)}
		}, expected: "encryption type 17, which was not asked for"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte {
				return pkinitGrant(t, ca, req, func(r *pkinittest.Reply, key *types.EncryptionKey) {
					if r != nil && tc.have != nil {
						tc.have(r)
					}

					if key != nil && tc.key != nil {
						tc.key(key)
					}
				})
			})

			err := pkinitClient(t, kdc.addr, ca, append(tc.settings, AssumePreAuthentication(true))...).Login()

			switch {
			case tc.err != nil:
				assert.ErrorIs(t, err, tc.err)
			case tc.expected != "":
				assert.ErrorContains(t, err, tc.expected)
			default:
				assert.NoError(t, err)
			}
		})
	}
}

func TestNewWithCertificateRefusesWhatItCannotUse(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	valid := ca.Client(t, asUser)

	testCases := []struct {
		name     string
		have     tls.Certificate
		anchors  *x509.CertPool
		expected string
	}{
		{name: "NoKey", have: tls.Certificate{Certificate: valid.Certificate}, anchors: ca.Pool(), expected: "can't sign"},
		{name: "NoCertificate", have: tls.Certificate{PrivateKey: valid.PrivateKey}, anchors: ca.Pool(), expected: "no certificate"},
		{name: "MalformedCertificate", have: tls.Certificate{PrivateKey: valid.PrivateKey, Certificate: [][]byte{{1}}}, anchors: ca.Pool(), expected: "error parsing the certificate"},
		{name: "NoAnchors", have: valid, expected: "no trust anchors"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewWithCertificate(asUser, asRealm, tc.have, tc.anchors, asClient(t, "").Config)
			assert.ErrorContains(t, err, tc.expected)
		})
	}

	t.Run("KeyOfAnotherCertificate", func(t *testing.T) {
		t.Parallel()

		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		cl, err := NewWithCertificate(asUser, asRealm, tls.Certificate{PrivateKey: key, Certificate: valid.Certificate}, ca.Pool(), asClient(t, "").Config, AssumePreAuthentication(true))
		require.NoError(t, err)
		assert.ErrorContains(t, cl.Login(), "not that of the key")
	})
}

func pkinitClient(t *testing.T, kdcAddr string, ca *pkinittest.Authority, settings ...func(*Settings)) *Client {
	t.Helper()

	cl, err := NewWithCertificate(asUser, asRealm, ca.Client(t, asUser), ca.Pool(), asClient(t, kdcAddr).Config, settings...)
	require.NoError(t, err)
	t.Cleanup(cl.Destroy)

	return cl
}

func openPKINIT(t *testing.T, req messages.ASReq) *pkinittest.Request {
	t.Helper()

	body, err := req.ReqBody.Marshal()
	require.NoError(t, err)

	return pkinittest.Open(t, paValue(req.PAData, patype.PA_PK_AS_REQ), body)
}

// The edit is called once with the reply and once with its key.
func pkinitGrant(t *testing.T, ca *pkinittest.Authority, req messages.ASReq, edit func(r *pkinittest.Reply, key *types.EncryptionKey)) []byte {
	t.Helper()

	pa, key := pkinitReply(t, ca, openPKINIT(t, req), req, edit)

	return asRepWithKey(t, req, key, types.PADataSequence{pa})
}

func pkinitReply(t *testing.T, ca *pkinittest.Authority, x *pkinittest.Request, req messages.ASReq, edit func(r *pkinittest.Reply, key *types.EncryptionKey)) (types.PAData, types.EncryptionKey) {
	t.Helper()

	_, err := x.Signed.Verify(false)
	require.NoError(t, err)

	reply := x.Answer(t, ca.KDC(t, asRealm))
	if edit != nil {
		edit(reply, nil)
	}

	sent, err := req.Marshal()
	require.NoError(t, err)

	value, key := reply.Seal(t, pkinittest.Exchange{
		Realm: asRealm, CName: req.ReqBody.CName.NameString, SName: req.ReqBody.SName.NameString, ASReq: sent, EType: etypeID.AES256_CTS_HMAC_SHA1_96,
	})
	if edit != nil {
		edit(nil, &key)
	}

	return types.PAData{PADataType: patype.PA_PK_AS_REP, PADataValue: value}, key
}

func hostKDC(t *testing.T, ca *pkinittest.Authority) *cms.Signer {
	t.Helper()

	return ca.Issue(t, &x509.Certificate{
		KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{pkinittest.OIDKPKdc}, DNSNames: []string{"dc.example.com"},
	})
}

func token(n byte) types.PAData {
	return types.PAData{PADataType: patype.PA_AS_FRESHNESS, PADataValue: []byte{'t', 'o', 'k', 'e', 'n', ' ', '0' + n}}
}

// The KDC wants P-256.
func groupsError(t *testing.T, padata bool) []byte {
	t.Helper()

	params, err := asn1.Marshal([][]asn1.ObjectIdentifier{{pkinittest.OIDCurve, pkinittest.OIDP256}})
	require.NoError(t, err)

	if padata {
		return krbErrorReply(t, errorcode.KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED, types.PADataSequence{{PADataType: patype.TD_DH_PARAMETERS, PADataValue: params}})
	}

	var e messages.KRBError

	require.NoError(t, e.Unmarshal(krbErrorReply(t, errorcode.KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED, nil)))

	e.EData, err = asn1tools.Marshal(types.TypedDataSequence{{DataType: patype.TD_DH_PARAMETERS, DataValue: params}})
	require.NoError(t, err)

	b, err := e.Marshal()
	require.NoError(t, err)

	return b
}
