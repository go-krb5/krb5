// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

func TestMITWrapTokensUnwrap(t *testing.T) {
	for _, f := range mitFixtures(t) {
		if f.Protocol != 1 {
			continue
		}

		t.Run(f.name(), func(t *testing.T) {
			for i, tok := range f.Tokens {
				if tok.Kind == mitKindMIC {
					continue
				}

				token := tok.bytes(t)

				session, err := NewSecurityLayerSession(f.key(), tok.layer(), tok.Sender != mitSenderInitiator, 0,
					append(f.options(tok), InitialReceiveSequenceNumber(binary.BigEndian.Uint64(token[8:16])))...)
				require.NoError(t, err)

				got, err := session.Unwrap(token)
				require.NoError(t, err, "token %d: %s from the %s", i, tok.Kind, tok.Sender)
				assert.Equal(t, tok.message(t), got, "token %d", i)
			}
		})
	}
}

func TestMITMICTokensVerify(t *testing.T) {
	for _, f := range mitFixtures(t) {
		if f.Protocol != 1 {
			continue
		}

		t.Run(f.name(), func(t *testing.T) {
			for i, tok := range f.Tokens {
				if tok.Kind != mitKindMIC {
					continue
				}

				fromAcceptor := tok.Sender != mitSenderInitiator

				var mt MICToken

				require.NoError(t, mt.Unmarshal(tok.bytes(t), fromAcceptor), "token %d", i)

				assert.Equal(t, f.HaveAcceptorSubkey, mt.Flags&MICTokenFlagAcceptorSubkey != 0, "token %d", i)

				mt.Payload = tok.message(t)

				usage := uint32(keyusage.GSSAPI_INITIATOR_SIGN)
				if fromAcceptor {
					usage = keyusage.GSSAPI_ACCEPTOR_SIGN
				}

				ok, err := mt.Verify(f.key(), usage)
				require.NoError(t, err, "token %d", i)
				assert.True(t, ok, "token %d", i)
			}
		})
	}
}

func TestMITTokensConsumeOneSequenceNumberEach(t *testing.T) {
	for _, f := range mitFixtures(t) {
		if f.Protocol != 1 {
			continue
		}

		t.Run(f.name(), func(t *testing.T) {
			next := map[string]uint64{}

			for i, tok := range f.Tokens {
				seq := binary.BigEndian.Uint64(tok.bytes(t)[8:16])

				if want, ok := next[tok.Sender]; ok {
					assert.Equal(t, want, seq, "token %d: %s from the %s", i, tok.Kind, tok.Sender)
				}

				next[tok.Sender] = seq + 1
			}
		})
	}
}

func TestMITTokenLayoutsMatchTheSession(t *testing.T) {
	for _, f := range mitFixtures(t) {
		if f.Protocol != 1 {
			continue
		}

		t.Run(f.name(), func(t *testing.T) {
			for i, tok := range f.Tokens {
				if tok.Kind == mitKindMIC {
					continue
				}

				theirs := tok.bytes(t)

				session, err := NewSecurityLayerSession(f.key(), tok.layer(), tok.Sender == mitSenderInitiator, 0,
					append(f.options(tok), InitialSendSequenceNumber(binary.BigEndian.Uint64(theirs[8:16])))...)
				require.NoError(t, err)

				ours, err := session.Wrap(tok.message(t))
				require.NoError(t, err)

				name := fmt.Sprintf("token %d: %s from the %s, conf %t", i, tok.Kind, tok.Sender, tok.Conf)

				assert.Equal(t, theirs[:4], ours[:4], "%s: token ID, flags and filler", name)
				assert.Equal(t, binary.BigEndian.Uint16(theirs[4:6]), binary.BigEndian.Uint16(ours[4:6]), "%s: EC", name)
				assert.Equal(t, binary.BigEndian.Uint16(theirs[6:8]), binary.BigEndian.Uint16(ours[6:8]), "%s: RRC", name)
				assert.Equal(t, theirs[8:16], ours[8:16], "%s: sequence number", name)
				assert.Len(t, ours, len(theirs), name)

				if !tok.Conf {
					assert.Equal(t, theirs, ours, name)
				}
			}
		})
	}
}

func TestMITUsesRFC4121TokensOnlyForTheNewerEncryptionTypes(t *testing.T) {
	for _, f := range mitFixtures(t) {
		t.Run(f.name(), func(t *testing.T) {
			rfc4121 := f.EncType != 16 && f.EncType != 23

			assert.Equal(t, rfc4121, f.Protocol == 1)

			for i, tok := range f.Tokens {
				b := tok.bytes(t)

				if rfc4121 {
					assert.Equal(t, byte(0x04), b[1], "token %d", i)
				} else {
					assert.Equal(t, byte(0x60), b[0], "token %d is not framed as RFC 1964 describes", i)
				}
			}
		})
	}
}

func TestMITRFC1964TokensAreRefused(t *testing.T) {
	for _, f := range mitFixtures(t) {
		if f.Protocol != 0 {
			continue
		}

		t.Run(f.name(), func(t *testing.T) {
			require.NotEmpty(t, f.Tokens)

			for i, tok := range f.Tokens {
				b := tok.bytes(t)
				fromAcceptor := tok.Sender != mitSenderInitiator

				var (
					wt WrapToken
					mt MICToken
				)

				assert.NotPanics(t, func() {
					assert.Error(t, wt.Unmarshal(b, fromAcceptor), "token %d", i)
					assert.Error(t, mt.Unmarshal(b, fromAcceptor), "token %d", i)
				}, "token %d", i)
			}
		})
	}
}

const (
	mitKindMIC         = "mic"
	mitKindWrapIOV     = "wrap_iov"
	mitSenderInitiator = "initiator"
)

type mitFixtureFile struct {
	MITKrb5  string       `json:"mit_krb5"`
	Fixtures []mitFixture `json:"fixtures"`
}

type mitFixture struct {
	Context            string     `json:"context"`
	EncType            int32      `json:"enctype"`
	EncTypeName        string     `json:"enctype_name"`
	DCE                bool       `json:"dce"`
	Protocol           int        `json:"protocol"`
	HaveAcceptorSubkey bool       `json:"have_acceptor_subkey"`
	CtxKey             mitKey     `json:"ctx_key"`
	AcceptorSubkey     mitKey     `json:"acceptor_subkey"`
	Tokens             []mitToken `json:"tokens"`
}

type mitKey struct {
	Type  int32  `json:"type"`
	Value string `json:"value"`
}

type mitToken struct {
	Sender  string `json:"sender"`
	Kind    string `json:"kind"`
	Conf    bool   `json:"conf"`
	Message string `json:"message"`
	Token   string `json:"token"`
}

func mitFixtures(t *testing.T) []mitFixture {
	t.Helper()

	b, err := os.ReadFile("../test/testdata/mit/tokens.json")
	require.NoError(t, err)

	var file mitFixtureFile

	require.NoError(t, json.Unmarshal(b, &file))
	require.NotEmpty(t, file.Fixtures)

	return file.Fixtures
}

func (f mitFixture) name() string {
	return f.EncTypeName + "/" + f.Context
}

func (f mitFixture) key() types.EncryptionKey {
	k := f.CtxKey
	if f.HaveAcceptorSubkey {
		k = f.AcceptorSubkey
	}

	v, err := hex.DecodeString(k.Value)
	if err != nil {
		panic(err)
	}

	// MIT krb5 gives the keys of RFC 1964 tokens an encryption type of its own.
	if f.Protocol == 0 {
		k.Type = f.EncType
	}

	return types.EncryptionKey{KeyType: k.Type, KeyValue: v}
}

func (f mitFixture) options(tok mitToken) []SecurityLayerOption {
	var opts []SecurityLayerOption

	if f.HaveAcceptorSubkey {
		opts = append(opts, AcceptorSubkey())
	}

	switch {
	case tok.Kind != mitKindWrapIOV:
	case f.DCE:
		opts = append(opts, DCEStyle())
	default:
		opts = append(opts, RotateTrailer())
	}

	return opts
}

func (tok mitToken) layer() SecurityLayer {
	if tok.Conf {
		return SecurityLayerConfidentiality
	}

	return SecurityLayerIntegrity
}

func (tok mitToken) bytes(t *testing.T) []byte {
	t.Helper()

	b, err := hex.DecodeString(tok.Token)
	require.NoError(t, err)

	return b
}

func (tok mitToken) message(t *testing.T) []byte {
	t.Helper()

	b, err := hex.DecodeString(tok.Message)
	require.NoError(t, err)

	if b == nil {
		b = []byte{}
	}

	return b
}
