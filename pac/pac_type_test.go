// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"log"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/types"
)

func TestPACTypeVerify(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/active-directory/pac.hex"))
	require.NoError(t, err)

	var pac PACType

	require.NoError(t, pac.Unmarshal(b))

	b, _ = hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/syshttp.keytab.hex"))
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	pn, _ := types.ParseSPNString("sysHTTP")

	key, _, err := kt.GetEncryptionKey(pn, "TEST.GOKRB5", 2, 18)
	require.NoError(t, err)

	w := bytes.NewBufferString("")
	l := log.New(w, "", 0)

	require.NoError(t, pac.ProcessPACInfoBuffers(key, l))

	testCases := []struct {
		name     string
		have     func(p *PACType)
		expected string
	}{
		{name: "Valid", have: func(p *PACType) {}},
		{name: "InvalidServerChecksum", have: func(p *PACType) {
			checksum := *p.ServerChecksum
			checksum.Signature = bytes.Clone(checksum.Signature)
			checksum.Signature[0] ^= 0xFF
			p.ServerChecksum = &checksum
		}, expected: "PAC service checksum verification failed"},
		{name: "NoKerbValidationInfo", have: func(p *PACType) { p.KerbValidationInfo = nil }, expected: "PAC Info Buffers does not contain a KerbValidationInfo"},
		{name: "NoServerChecksum", have: func(p *PACType) { p.ServerChecksum = nil }, expected: "PAC Info Buffers does not contain a ServerChecksum"},
		{name: "NoKDCChecksum", have: func(p *PACType) { p.KDCChecksum = nil }, expected: "PAC Info Buffers does not contain a KDCChecksum"},
		{name: "NoClientInfo", have: func(p *PACType) { p.ClientInfo = nil }, expected: "PAC Info Buffers does not contain a ClientInfo"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := pac
			tc.have(&p)

			ok, err := p.verify(key, processOptions{})

			if tc.expected == "" {
				require.NoError(t, err)
				assert.True(t, ok)

				return
			}

			assert.EqualError(t, err, tc.expected)
			assert.False(t, ok)
		})
	}
}

// MS-PAC Section 2.8.4.
func TestPACTypeVerifyShouldRequireTheChecksumTypeOfTheKey(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		key      int32
		have     int32
		expected string
	}{
		{name: "SameType", key: etypeID.AES256_CTS_HMAC_SHA384_192, have: chksumtype.HMAC_SHA384_192_AES256},
		{name: "WeakerType", key: etypeID.AES256_CTS_HMAC_SHA384_192, have: chksumtype.HMAC_SHA256_128_AES128, expected: "the server checksum of the PAC has the type 19, but the key needs 20"},
		{name: "StrongerType", key: etypeID.AES128_CTS_HMAC_SHA256_128, have: chksumtype.HMAC_SHA384_192_AES256, expected: "the server checksum of the PAC has the type 20, but the key needs 19"},
		{name: "UnknownType", key: etypeID.AES256_CTS_HMAC_SHA384_192, have: 9999, expected: "unknown or unsupported checksum type: 9999"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			et, err := crypto.GetEType(tc.key)
			require.NoError(t, err)

			key := types.EncryptionKey{KeyType: tc.key, KeyValue: bytes.Repeat([]byte{0x42}, et.GetKeyByteSize())}
			data := []byte("the PAC with its signatures zeroed")

			// The checksum itself is always correct for its type.
			var signature []byte

			if cet, err := crypto.GetChecksumEType(tc.have); err == nil {
				signature, err = cet.GetChecksumHash(key.KeyValue, data, keyusage.KERB_NON_KERB_CKSUM_SALT)
				require.NoError(t, err)
			}

			p := PACType{
				KerbValidationInfo: &KerbValidationInfo{},
				ServerChecksum:     &SignatureData{SignatureType: uint32(tc.have), Signature: signature},
				KDCChecksum:        &SignatureData{},
				ClientInfo:         &ClientInfo{},
				ZeroSigData:        data,
			}

			ok, err := p.verify(key, processOptions{})

			if tc.expected == "" {
				require.NoError(t, err)
				assert.True(t, ok)

				return
			}

			require.EqualError(t, err, tc.expected)
			assert.False(t, ok)
		})
	}
}

func TestPACTypeUnmarshalRejectsBufferOutsideData(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		total  int
		size   uint32
		offset uint64
	}{
		{"OffsetBeyondTheData", 64, 0xFFFF, 0xFFFFFF},
		{"OffsetWithinTheDataButSizeRunsPastTheEnd", 64, 0xFFFF, 24},
		{"OffsetAtTheVeryEndOfTheAddressSpace", 64, 8, ^uint64(0)},
		{"OffsetAndSizeSumWraps", 64, 0xFFFFFFFF, ^uint64(0) - 16},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var pac PACType

			err := pac.Unmarshal(pacWithBuffer(tc.total, infoTypeKerbValidationInfo, tc.size, tc.offset))
			assert.ErrorContains(t, err, "lies outside the PAC")
		})
	}
}

func TestProcessPACInfoBuffersRejectsInvalidBuffers(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		have        InfoBuffer
		zeroSigData []byte
		expected    string
	}{
		{
			name:        "BufferOutsideData",
			have:        InfoBuffer{ULType: infoTypeKerbValidationInfo, CBBufferSize: 0xFFFF, Offset: 0xFFFFFF},
			zeroSigData: make([]byte, 64),
			expected:    "lies outside the PAC",
		},
		{
			name:     "ShortZeroSigData",
			have:     InfoBuffer{ULType: infoTypePACServerSignatureData, CBBufferSize: 20, Offset: 24},
			expected: "must be the same length",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pac := PACType{
				CBuffers:    1,
				Data:        make([]byte, 64),
				ZeroSigData: tc.zeroSigData,
				Buffers:     []InfoBuffer{tc.have},
			}

			w := bytes.NewBufferString("")

			require.NotPanics(t, func() {
				err := pac.ProcessPACInfoBuffers(types.EncryptionKey{}, log.New(w, "", 0))
				assert.ErrorContains(t, err, tc.expected)
			})
		})
	}
}

func TestPACTypeVerifyShouldAcceptAMissingLogonInfoOnlyWhenAllowed(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/active-directory/pac.hex"))
	require.NoError(t, err)

	var pac PACType

	require.NoError(t, pac.Unmarshal(b))

	b, err = hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/syshttp.keytab.hex"))
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	pn, _ := types.ParseSPNString("sysHTTP")

	key, _, err := kt.GetEncryptionKey(pn, "TEST.GOKRB5", 2, 18)
	require.NoError(t, err)

	require.NoError(t, pac.ProcessPACInfoBuffers(key, nil))

	pac.KerbValidationInfo = nil

	ok, err := pac.verify(key, processOptions{})
	assert.False(t, ok)
	assert.Error(t, err)

	var o processOptions

	AllowMissingLogonInfo()(&o)

	ok, err = pac.verify(key, o)
	assert.True(t, ok)
	assert.NoError(t, err)

	pac.ServerChecksum.Signature[0] ^= 0xFF

	ok, err = pac.verify(key, o)
	assert.False(t, ok)
	assert.Error(t, err)
}

func TestProcessPACInfoBuffersWithNilLogger(t *testing.T) {
	t.Parallel()

	b := make([]byte, 32)

	binary.LittleEndian.PutUint32(b[0:4], 1)
	binary.LittleEndian.PutUint32(b[4:8], 0)
	binary.LittleEndian.PutUint32(b[8:12], infoTypeUPNDNSInfo)
	binary.LittleEndian.PutUint32(b[12:16], 8)
	binary.LittleEndian.PutUint64(b[16:24], 24)

	var pac PACType

	require.NoError(t, pac.Unmarshal(b))

	require.NotPanics(t, func() {
		assert.Error(t, pac.ProcessPACInfoBuffers(types.EncryptionKey{}, nil))
	})
}

func TestPACTypeUnmarshalRejectsImplausibleBufferCount(t *testing.T) {
	b := make([]byte, 32)
	binary.LittleEndian.PutUint32(b[0:4], 0xFFFFFFFF)

	var pac PACType

	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	err := pac.Unmarshal(b)

	runtime.ReadMemStats(&after)

	assert.ErrorContains(t, err, "declares 4294967295 info buffers")

	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20),
		"the buffer count was allocated before it was validated")
}

func pacWithBuffer(total int, ulType, size uint32, offset uint64) []byte {
	b := make([]byte, total)

	binary.LittleEndian.PutUint32(b[0:4], 1)
	binary.LittleEndian.PutUint32(b[4:8], 0)
	binary.LittleEndian.PutUint32(b[8:12], ulType)
	binary.LittleEndian.PutUint32(b[12:16], size)
	binary.LittleEndian.PutUint64(b[16:24], offset)

	return b
}
