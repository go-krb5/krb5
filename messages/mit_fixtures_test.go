// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/types"
)

func TestMITKRBPrivDecrypts(t *testing.T) {
	t.Parallel()

	for _, k := range mitMessageKeys(t) {
		t.Run(k.name(), func(t *testing.T) {
			t.Parallel()

			for i, m := range k.messagesOf(mitKindPriv) {
				var p KRBPriv

				require.NoError(t, p.Unmarshal(m.bytes(t)), "message %d", i)

				assert.Equal(t, iana.PVNO, p.PVNO, "message %d", i)
				assert.Equal(t, msgtype.KRB_PRIV, p.MsgType, "message %d", i)
				assert.Equal(t, k.KeyType, p.EncPart.EType, "message %d", i)

				require.NoError(t, p.DecryptEncPart(k.key(t)), "message %d", i)

				plain, err := crypto.DecryptEncPart(p.EncPart, k.key(t), keyusage.KRB_PRIV_ENCPART)
				require.NoError(t, err, "message %d", i)

				fields := mitFields(t, plain, asn1apptag.EncKrbPrivPart)

				assert.Equal(t, m.privFieldTags(), sortedTags(fields), "message %d: %s mode", i, m.Mode)
				assert.Equal(t, m.Payload, string(p.DecryptedEncPart.UserData), "message %d", i)
				assert.Equal(t, mitSenderAddress(), p.DecryptedEncPart.SAddress, "message %d", i)
				assert.Equal(t, mitRecipientAddress(), p.DecryptedEncPart.RAddress, "message %d", i)

				m.assertReplayFields(t, i, fields, 1, 2, 3, p.DecryptedEncPart.Timestamp, p.DecryptedEncPart.Usec,
					p.DecryptedEncPart.SequenceNumber)
			}
		})
	}
}

func TestMITKRBPrivEncPartOmitsTheKVNO(t *testing.T) {
	t.Parallel()

	for _, k := range mitMessageKeys(t) {
		t.Run(k.name(), func(t *testing.T) {
			t.Parallel()

			for i, m := range k.messagesOf(mitKindPriv) {
				outer := mitFields(t, m.bytes(t), asn1apptag.KRBPriv)
				require.Contains(t, outer, 3, "message %d", i)

				enc := mitFields(t, outer[3].FullBytes, 0)
				assert.Equal(t, []int{0, 2}, sortedTags(enc), "message %d", i)
			}
		})
	}
}

func TestMITKRBPrivDoesNotDecryptUnderOtherKeyUsages(t *testing.T) {
	t.Parallel()

	for _, k := range mitMessageKeys(t) {
		t.Run(k.name(), func(t *testing.T) {
			t.Parallel()

			for i, m := range k.messagesOf(mitKindPriv) {
				var p KRBPriv

				require.NoError(t, p.Unmarshal(m.bytes(t)), "message %d", i)

				_, err := crypto.DecryptEncPart(p.EncPart, k.key(t), keyusage.KRB_CRED_ENCPART)
				assert.Error(t, err, "message %d", i)
			}
		})
	}
}

func TestMITKRBSafeVerifies(t *testing.T) {
	t.Parallel()

	for _, k := range mitMessageKeys(t) {
		t.Run(k.name(), func(t *testing.T) {
			t.Parallel()

			et, err := crypto.GetEType(k.KeyType)
			require.NoError(t, err)

			for i, m := range k.messagesOf(mitKindSafe) {
				var s KRBSafe

				require.NoError(t, s.Unmarshal(m.bytes(t)), "message %d", i)

				assert.Equal(t, iana.PVNO, s.PVNO, "message %d", i)
				assert.Equal(t, msgtype.KRB_SAFE, s.MsgType, "message %d", i)
				assert.Equal(t, et.GetHashID(), s.Cksum.CksumType, "message %d", i)

				outer := mitFields(t, m.bytes(t), asn1apptag.KRBSafe)
				require.Contains(t, outer, 2, "message %d", i)

				body := outer[2].FullBytes
				signed := mitSafeWithZeroChecksum(t, m.bytes(t))

				cet, err := crypto.GetChecksumEType(s.Cksum.CksumType)
				require.NoError(t, err, "message %d", i)

				assert.True(t, cet.VerifyChecksum(k.key(t).KeyValue, signed, s.Cksum.Checksum, keyusage.KRB_SAFE_CHKSUM),
					"message %d", i)
				assert.False(t, cet.VerifyChecksum(k.key(t).KeyValue, signed, s.Cksum.Checksum, keyusage.KRB_PRIV_ENCPART),
					"message %d", i)
				assert.False(t, cet.VerifyChecksum(k.key(t).KeyValue, body, s.Cksum.Checksum, keyusage.KRB_SAFE_CHKSUM),
					"message %d", i)

				zeroed := s
				zeroed.Cksum = types.Checksum{Checksum: []byte{}}

				ours, err := asn1tools.Marshal(zeroed)
				require.NoError(t, err, "message %d", i)

				assert.Equal(t, signed, asn1tools.AddASNAppTag(ours, asn1apptag.KRBSafe),
					"message %d: the decoded message re-encodes to the bytes MIT checksummed", i)

				fields := mitFields(t, body, 0)

				assert.Equal(t, m.privFieldTags(), sortedTags(fields), "message %d: %s mode", i, m.Mode)
				assert.Equal(t, m.Payload, string(s.SafeBody.UserData), "message %d", i)
				assert.Equal(t, mitSenderAddress(), s.SafeBody.SAddress, "message %d", i)
				assert.Equal(t, mitRecipientAddress(), s.SafeBody.RAddress, "message %d", i)

				m.assertReplayFields(t, i, fields, 1, 2, 3, s.SafeBody.Timestamp, s.SafeBody.Usec,
					s.SafeBody.SequenceNumber)
			}
		})
	}
}

func TestMITKRBCredDecrypts(t *testing.T) {
	t.Parallel()

	for _, k := range mitMessageKeys(t) {
		t.Run(k.name(), func(t *testing.T) {
			t.Parallel()

			msg := k.Cred.bytes(t)

			var c KRBCred

			require.NoError(t, c.Unmarshal(msg))

			assert.Equal(t, iana.PVNO, c.PVNO)
			assert.Equal(t, msgtype.KRB_CRED, c.MsgType)
			assert.Equal(t, k.KeyType, c.EncPart.EType)

			outer := mitFields(t, msg, asn1apptag.KRBCred)
			require.Contains(t, outer, 2)
			require.Contains(t, outer, 3)

			assert.Equal(t, []int{0, 2}, sortedTags(mitFields(t, outer[3].FullBytes, 0)))

			rawTickets := mitSequenceOf(t, outer[2].FullBytes)
			require.Len(t, rawTickets, 1)
			assert.Equal(t, k.Cred.ticket(t), rawTickets[0].FullBytes)

			require.Len(t, c.Tickets, 1)

			tkt, err := c.Tickets[0].Marshal()
			require.NoError(t, err)
			assert.Equal(t, k.Cred.ticket(t), tkt)

			require.NoError(t, c.DecryptEncPart(k.key(t)))

			plain, err := crypto.DecryptEncPart(c.EncPart, k.key(t), keyusage.KRB_CRED_ENCPART)
			require.NoError(t, err)

			fields := mitFields(t, plain, asn1apptag.EncKrbCredPart)

			assert.Equal(t, []int{0, 2, 3, 4, 5}, sortedTags(fields))

			part := c.DecryptedEncPart

			assert.False(t, part.Timestamp.IsZero())
			assert.GreaterOrEqual(t, part.Usec, 0)
			assert.Less(t, part.Usec, 1000000)
			assert.Equal(t, mitSenderAddress(), part.SAddress)
			assert.Equal(t, mitRecipientAddress(), part.RAddress)

			require.Len(t, part.TicketInfo, 1)

			info := part.TicketInfo[0]

			assert.Equal(t, k.Cred.SessionKeyType, info.Key.KeyType)
			assert.Equal(t, k.Cred.sessionKey(t), info.Key.KeyValue)
			assert.Equal(t, k.Cred.Client.Realm, info.PRealm)
			assert.Equal(t, k.Cred.Client.name(), info.PName)
			assert.Equal(t, k.Cred.Server.Realm, info.SRealm)
			assert.Equal(t, k.Cred.Server.name(), info.SName)
			assert.Equal(t, k.Cred.Flags, mitFlags(t, info.Flags))
			assert.True(t, info.PName.Equal(k.Cred.Client.name()))
			assert.Equal(t, k.Cred.Client.Unparsed, info.PName.PrincipalNameString()+"@"+info.PRealm)
			assert.Equal(t, k.Cred.Server.Unparsed, info.SName.PrincipalNameString()+"@"+info.SRealm)

			cc, err := c.CCache()
			require.NoError(t, err)

			creds := cc.GetEntries()
			require.Len(t, creds, 1)
			assert.Equal(t, k.Cred.ticket(t), creds[0].Ticket)
			assert.Equal(t, k.Cred.sessionKey(t), creds[0].Key.KeyValue)
			assert.Equal(t, k.Cred.Flags, mitFlags(t, creds[0].TicketFlags))
		})
	}
}

func TestKRBPrivBuiltWithMITKeyMatchesMITLayout(t *testing.T) {
	t.Parallel()

	for _, k := range mitMessageKeys(t) {
		t.Run(k.name(), func(t *testing.T) {
			t.Parallel()

			for i, m := range k.messagesOf(mitKindPriv) {
				part := EncKrbPrivPart{
					UserData: []byte(m.Payload),
					SAddress: mitSenderAddress(),
					RAddress: mitRecipientAddress(),
				}

				if m.Mode == mitModeTime {
					part.Timestamp = time.Now().UTC().Truncate(time.Second)
					part.Usec = 123456
				}

				p := NewKRBPriv(part)

				require.NoError(t, p.EncryptEncPart(k.key(t)), "message %d", i)

				b, err := p.Marshal()
				require.NoError(t, err, "message %d", i)

				outer := mitFields(t, b, asn1apptag.KRBPriv)
				require.Contains(t, outer, 3, "message %d", i)

				theirs := mitFields(t, mitFields(t, m.bytes(t), asn1apptag.KRBPriv)[3].FullBytes, 0)

				assert.Equal(t, sortedTags(theirs), sortedTags(mitFields(t, outer[3].FullBytes, 0)),
					"message %d: the enc-part carries the fields MIT's does", i)

				var actual KRBPriv

				require.NoError(t, actual.Unmarshal(b), "message %d", i)
				assert.Equal(t, k.KeyType, actual.EncPart.EType, "message %d", i)

				plain, err := crypto.DecryptEncPart(actual.EncPart, k.key(t), keyusage.KRB_PRIV_ENCPART)
				require.NoError(t, err, "message %d", i)

				var mitPriv KRBPriv

				require.NoError(t, mitPriv.Unmarshal(m.bytes(t)), "message %d", i)

				mitPlain, err := crypto.DecryptEncPart(mitPriv.EncPart, k.key(t), keyusage.KRB_PRIV_ENCPART)
				require.NoError(t, err, "message %d", i)

				assert.Equal(t, sortedTags(mitFields(t, mitPlain, asn1apptag.EncKrbPrivPart)),
					sortedTags(mitFields(t, plain, asn1apptag.EncKrbPrivPart)), "message %d: %s mode", i, m.Mode)

				require.NoError(t, actual.DecryptEncPart(k.key(t)), "message %d", i)
				assert.Equal(t, m.Payload, string(actual.DecryptedEncPart.UserData), "message %d", i)
			}
		})
	}
}

func TestKRBCredBuiltWithMITKeyMatchesMITLayout(t *testing.T) {
	t.Parallel()

	for _, k := range mitMessageKeys(t) {
		t.Run(k.name(), func(t *testing.T) {
			t.Parallel()

			var theirs KRBCred

			require.NoError(t, theirs.Unmarshal(k.Cred.bytes(t)))
			require.NoError(t, theirs.DecryptEncPart(k.key(t)))

			c, err := NewKRBCred(theirs.Tickets, theirs.DecryptedEncPart.TicketInfo, k.key(t))
			require.NoError(t, err)

			b, err := c.Marshal()
			require.NoError(t, err)

			outer := mitFields(t, b, asn1apptag.KRBCred)
			require.Contains(t, outer, 2)
			require.Contains(t, outer, 3)

			mitOuter := mitFields(t, k.Cred.bytes(t), asn1apptag.KRBCred)

			assert.Equal(t, sortedTags(mitOuter), sortedTags(outer))
			assert.Equal(t, sortedTags(mitFields(t, mitOuter[3].FullBytes, 0)),
				sortedTags(mitFields(t, outer[3].FullBytes, 0)))
			assert.Equal(t, mitOuter[2].FullBytes, outer[2].FullBytes)

			var actual KRBCred

			require.NoError(t, actual.Unmarshal(b))
			assert.Equal(t, k.KeyType, actual.EncPart.EType)

			plain, err := crypto.DecryptEncPart(actual.EncPart, k.key(t), keyusage.KRB_CRED_ENCPART)
			require.NoError(t, err)

			mitPlain, err := crypto.DecryptEncPart(theirs.EncPart, k.key(t), keyusage.KRB_CRED_ENCPART)
			require.NoError(t, err)

			fields := mitFields(t, plain, asn1apptag.EncKrbCredPart)
			mitEnc := mitFields(t, mitPlain, asn1apptag.EncKrbCredPart)

			require.Contains(t, fields, 0)
			assert.Equal(t, []int{0}, sortedTags(fields))

			infos := mitSequenceOf(t, fields[0].FullBytes)
			mitInfos := mitSequenceOf(t, mitEnc[0].FullBytes)

			require.Len(t, infos, 1)
			require.Len(t, mitInfos, 1)

			assert.Equal(t, sortedTags(mitFields(t, mitInfos[0].FullBytes, 0)),
				sortedTags(mitFields(t, infos[0].FullBytes, 0)))

			require.NoError(t, actual.DecryptEncPart(k.key(t)))
			require.Len(t, actual.DecryptedEncPart.TicketInfo, 1)

			info := actual.DecryptedEncPart.TicketInfo[0]

			assert.Equal(t, k.Cred.sessionKey(t), info.Key.KeyValue)
			assert.Equal(t, k.Cred.Client.name(), info.PName)
			assert.Equal(t, k.Cred.Server.name(), info.SName)
			assert.Equal(t, k.Cred.Flags, mitFlags(t, info.Flags))
		})
	}
}

type mitMessagesFile struct {
	Generator string          `json:"generator"`
	MIT       string          `json:"mit_krb5"`
	Keys      []mitMessageKey `json:"keys"`
}

type mitMessageKey struct {
	KeyType  int32        `json:"key_type"`
	Key      string       `json:"key"`
	Messages []mitMessage `json:"messages"`
	Cred     mitCred      `json:"cred"`
}

type mitMessage struct {
	Kind    string `json:"kind"`
	Mode    string `json:"mode"`
	Payload string `json:"payload"`
	Message string `json:"message"`
}

type mitCred struct {
	Message        string       `json:"message"`
	Ticket         string       `json:"ticket"`
	SessionKeyType int32        `json:"session_key_type"`
	SessionKey     string       `json:"session_key"`
	Client         mitPrincipal `json:"client"`
	Server         mitPrincipal `json:"server"`
	Flags          uint32       `json:"flags"`
}

type mitPrincipal struct {
	Type       int32    `json:"type"`
	Realm      string   `json:"realm"`
	Components []string `json:"components"`
	Unparsed   string   `json:"unparsed"`
}

func mitMessageKeys(t *testing.T) []mitMessageKey {
	t.Helper()

	b, err := os.ReadFile("../test/testdata/mit/messages.json")
	require.NoError(t, err)

	var file mitMessagesFile

	require.NoError(t, json.Unmarshal(b, &file))
	require.NotEmpty(t, file.Keys)

	return file.Keys
}

func (k mitMessageKey) name() string {
	return fmt.Sprintf("enctype-%d", k.KeyType)
}

func (k mitMessageKey) key(t *testing.T) types.EncryptionKey {
	t.Helper()

	v, err := hex.DecodeString(k.Key)
	require.NoError(t, err)

	return types.EncryptionKey{KeyType: k.KeyType, KeyValue: v}
}

func (k mitMessageKey) messagesOf(kind string) []mitMessage {
	var out []mitMessage

	for _, m := range k.Messages {
		if m.Kind == kind {
			out = append(out, m)
		}
	}

	return out
}

func (m mitMessage) bytes(t *testing.T) []byte {
	t.Helper()

	b, err := hex.DecodeString(m.Message)
	require.NoError(t, err)

	return b
}

func (m mitMessage) privFieldTags() []int {
	if m.Mode == mitModeTime {
		return []int{0, 1, 2, 4, 5}
	}

	return []int{0, 4, 5}
}

func (m mitMessage) assertReplayFields(t *testing.T, i int, fields map[int]asn1.RawValue, tsTag, usecTag, seqTag int,
	ts time.Time, usec int, seq int64) {
	t.Helper()

	switch m.Mode {
	case mitModeTime:
		require.Contains(t, fields, tsTag, "message %d", i)
		require.Contains(t, fields, usecTag, "message %d", i)

		var (
			expectedTS   time.Time
			expectedUsec int
		)

		_, err := asn1.UnmarshalWithParams(fields[tsTag].FullBytes, &expectedTS, "generalized")
		require.NoError(t, err, "message %d", i)

		_, err = asn1.Unmarshal(fields[usecTag].FullBytes, &expectedUsec)
		require.NoError(t, err, "message %d", i)

		assert.False(t, ts.IsZero(), "message %d", i)
		assert.True(t, expectedTS.Equal(ts), "message %d: timestamp %v, MIT sent %v", i, ts, expectedTS)
		assert.Equal(t, expectedUsec, usec, "message %d", i)
		assert.GreaterOrEqual(t, usec, 0, "message %d", i)
		assert.Less(t, usec, 1000000, "message %d", i)
		assert.Zero(t, seq, "message %d", i)
	case mitModeSeq:
		var expected int64

		if raw, ok := fields[seqTag]; ok {
			_, err := asn1.Unmarshal(raw.FullBytes, &expected)
			require.NoError(t, err, "message %d", i)
		}

		assert.Equal(t, expected, seq, "message %d", i)
		assert.True(t, ts.IsZero(), "message %d", i)
		assert.Zero(t, usec, "message %d", i)
	default:
		require.Failf(t, "unexpected mode", "message %d: unknown mode %q", i, m.Mode)
	}
}

func (c mitCred) bytes(t *testing.T) []byte {
	t.Helper()

	b, err := hex.DecodeString(c.Message)
	require.NoError(t, err)

	return b
}

func (c mitCred) ticket(t *testing.T) []byte {
	t.Helper()

	b, err := hex.DecodeString(c.Ticket)
	require.NoError(t, err)

	return b
}

func (c mitCred) sessionKey(t *testing.T) []byte {
	t.Helper()

	b, err := hex.DecodeString(c.SessionKey)
	require.NoError(t, err)

	return b
}

func (p mitPrincipal) name() types.PrincipalName {
	return types.PrincipalName{NameType: p.Type, NameString: p.Components}
}

func mitSenderAddress() types.HostAddress {
	return types.HostAddress{AddrType: addrtype.IPv4, Address: []byte{127, 0, 0, 1}}
}

func mitRecipientAddress() types.HostAddress {
	return types.HostAddress{AddrType: addrtype.IPv4, Address: []byte{127, 0, 0, 2}}
}

func mitFlags(t *testing.T, f asn1.BitString) uint32 {
	t.Helper()

	require.GreaterOrEqual(t, len(f.Bytes), 4)

	return binary.BigEndian.Uint32(f.Bytes[:4])
}

func mitSafeWithZeroChecksum(t *testing.T, b []byte) []byte {
	t.Helper()

	var content []byte

	for _, f := range mitFieldTLVs(t, b, asn1apptag.KRBSafe) {
		if f.Tag != 3 {
			content = append(content, f.FullBytes...)
		}
	}

	content = append(content, 0xa3, 0x0b, 0x30, 0x09, 0xa0, 0x03, 0x02, 0x01, 0x00, 0xa1, 0x02, 0x04, 0x00)

	seq, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: content})
	require.NoError(t, err)

	app, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: asn1apptag.KRBSafe, IsCompound: true,
		Bytes: seq})
	require.NoError(t, err)

	return app
}

func mitFields(t *testing.T, b []byte, appTag int) map[int]asn1.RawValue {
	t.Helper()

	fields := map[int]asn1.RawValue{}

	for _, field := range mitFieldTLVs(t, b, appTag) {
		var inner asn1.RawValue

		r, err := asn1.Unmarshal(field.Bytes, &inner)
		require.NoError(t, err)
		require.Empty(t, r)

		fields[field.Tag] = inner
	}

	return fields
}

func mitFieldTLVs(t *testing.T, b []byte, appTag int) []asn1.RawValue {
	t.Helper()

	var rv asn1.RawValue

	rest, err := asn1.Unmarshal(b, &rv)
	require.NoError(t, err)
	require.Empty(t, rest)

	if appTag != 0 {
		require.Equal(t, asn1.ClassApplication, rv.Class)
		require.Equal(t, appTag, rv.Tag)

		rest, err = asn1.Unmarshal(rv.Bytes, &rv)
		require.NoError(t, err)
		require.Empty(t, rest)
	}

	require.Equal(t, asn1.ClassUniversal, rv.Class)
	require.Equal(t, asn1.TagSequence, rv.Tag)

	var fields []asn1.RawValue

	for rem := rv.Bytes; len(rem) > 0; {
		var field asn1.RawValue

		rem, err = asn1.Unmarshal(rem, &field)
		require.NoError(t, err)
		require.Equal(t, asn1.ClassContextSpecific, field.Class)

		fields = append(fields, field)
	}

	return fields
}

func mitSequenceOf(t *testing.T, b []byte) []asn1.RawValue {
	t.Helper()

	var rv asn1.RawValue

	rest, err := asn1.Unmarshal(b, &rv)
	require.NoError(t, err)
	require.Empty(t, rest)
	require.Equal(t, asn1.TagSequence, rv.Tag)

	var out []asn1.RawValue

	for rem := rv.Bytes; len(rem) > 0; {
		var e asn1.RawValue

		rem, err = asn1.Unmarshal(rem, &e)
		require.NoError(t, err)

		out = append(out, e)
	}

	return out
}

func sortedTags(fields map[int]asn1.RawValue) []int {
	tags := make([]int, 0, len(fields))

	for tag := range fields {
		tags = append(tags, tag)
	}

	sort.Ints(tags)

	return tags
}
