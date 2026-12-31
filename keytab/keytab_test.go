// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package keytab

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/types"
)

func TestMain(m *testing.M) {
	crypto.RegisterDeprecatedRC4HMAC()

	os.Exit(m.Run())
}

func TestUnmarshal(t *testing.T) {
	t.Parallel()

	b, _ := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/testuser1.keytab.hex"))
	kt := New()

	require.NoError(t, kt.Unmarshal(b))

	assert.Equal(t, uint8(2), kt.version)
	assert.Equal(t, uint32(1), kt.Entries[0].KVNO)
	assert.Equal(t, uint8(1), kt.Entries[0].KVNO8)
	assert.Equal(t, time.Unix(1505669592, 0), kt.Entries[0].Timestamp)
	assert.Equal(t, int32(17), kt.Entries[0].Key.KeyType)
	assert.Equal(t, "698c4df8e9f60e7eea5a21bf4526ad25", hex.EncodeToString(kt.Entries[0].Key.KeyValue))
	assert.Equal(t, int16(1), kt.Entries[0].Principal.NumComponents)
	assert.Equal(t, int32(1), kt.Entries[0].Principal.NameType)
	assert.Equal(t, "TEST.GOKRB5", kt.Entries[0].Principal.Realm)
	assert.Equal(t, "testuser1", kt.Entries[0].Principal.Components[0])
}

func TestMarshal(t *testing.T) {
	t.Parallel()

	b, _ := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/testuser1.keytab.hex"))
	kt := New()

	require.NoError(t, kt.Unmarshal(b))

	mb, err := kt.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)

	require.NoError(t, kt.Unmarshal(mb))
}

func TestLoad(t *testing.T) {
	t.Parallel()

	f := "test/fixtures/mit/testuser1.testtab"
	cwd, _ := os.Getwd()

	dir := os.Getenv("TRAVIS_BUILD_DIR")
	if dir != "" {
		f = dir + "/" + f
	} else if filepath.Base(cwd) == "keytab" {
		f = "../" + f
	}

	kt, err := Load(f)
	require.NoError(t, err)

	assert.Equal(t, uint8(2), kt.version)
	assert.Equal(t, 12, len(kt.Entries), "keytab entry count not as expected: %+v", *kt)

	for _, e := range kt.Entries {
		assert.Equal(t, "TEST.GOKRB5", e.Principal.Realm)

		assert.Equal(t, int32(1), e.Principal.NameType)

		assert.Equal(t, int16(1), e.Principal.NumComponents)

		require.Len(t, e.Principal.Components, 1)

		assert.Equal(t, "testuser1", e.Principal.Components[0])

		assert.False(t, e.Timestamp.IsZero())

		assert.NotZero(t, e.KVNO)

		assert.NotZero(t, e.KVNO8)
	}
}

func TestReadBytes(t *testing.T) {
	testCases := []struct {
		name     string
		have     int
		expected string
	}{
		{name: "PastTheEnd", have: 1, expected: "keytab is 0 bytes, cannot read 1 at offset 0"},
		{name: "NegativeSize", have: -1, expected: "-1 cannot be less than zero"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var endian binary.ByteOrder = binary.BigEndian

			p := 0

			_, err := readBytes(nil, &p, tc.have, &endian)
			assert.EqualError(t, err, tc.expected)
		})
	}
}

func TestUnmarshalPotentialPanics(t *testing.T) {
	testCases := []struct {
		name     string
		have     []byte
		expected string
	}{
		{name: "Nil", have: nil, expected: "byte array is less than 2 bytes: 0"},
		{name: "Empty", have: []byte{}, expected: "byte array is less than 2 bytes: 0"},
		{name: "OtherFirstByte", have: []byte{4}, expected: "byte array is less than 2 bytes: 1"},
		{name: "FirstByteOnly", have: []byte{5}, expected: "byte array is less than 2 bytes: 1"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.EqualError(t, New().Unmarshal(tc.have), tc.expected)
		})
	}
}

func TestBadKeytabs(t *testing.T) {
	badPayloads := make([]string, 0, 2)
	badPayloads = append(badPayloads, "BQIwMDAwMDA=")
	badPayloads = append(badPayloads, "BQIAAAAwAAEACjAwMDAwMDAwMDAAIDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw")

	for i, v := range badPayloads {
		decodedKt, _ := base64.StdEncoding.DecodeString(v)
		parsedKt := new(Keytab)
		assert.Error(t, parsedKt.Unmarshal(decodedKt), "invalid keytab %d", i)
	}

	decodedKt, _ := base64.StdEncoding.DecodeString("BQKAAAAA")
	parsedKt := new(Keytab)
	assert.NoError(t, parsedKt.Unmarshal(decodedKt))
}

func TestKeytabEntries(t *testing.T) {
	testCases := []struct {
		name      string
		principal string
		password  string
		kvno      uint8
		expected  string
	}{
		{name: "User", principal: "user", password: "hello123", kvno: 31, expected: "BQIAAABGAAEAC0VYQU1QTEUuT1JHAAR1c2VyAAAAAV5ePQAfABIAIG6I6ys5Me8XyS54Ck7kIfFBH/WxBOP3W1DdE/ntBPnGAAAAHwAAADYAAQALRVhBTVBMRS5PUkcABHVzZXIAAAABXl49AB8AEQAQm7fVug9VRBJVhEGjHyN3EgAAAB8AAAA2AAEAC0VYQU1QTEUuT1JHAAR1c2VyAAAAAV5ePQAfABcAEBENDFHhRNNvt+T54BL7uIgAAAAf"},
		{name: "Service", principal: "HTTP/www.example.org", password: "hello456", kvno: 10, expected: "BQIAAABXAAIAC0VYQU1QTEUuT1JHAARIVFRQAA93d3cuZXhhbXBsZS5vcmcAAAABXl49ggoAEgAgOCSpM5CdiZQn1+rUtLtt6sTrg5Saw1DXJMai7vDWJ0QAAAAKAAAARwACAAtFWEFNUExFLk9SRwAESFRUUAAPd3d3LmV4YW1wbGUub3JnAAAAAV5ePYIKABEAEDpczoDyER1jscz0RWkThCMAAAAKAAAARwACAAtFWEFNUExFLk9SRwAESFRUUAAPd3d3LmV4YW1wbGUub3JnAAAAAV5ePYIKABcAELP27YfH0Th5rD+GtJkQmXQAAAAK"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			expected, err := base64.StdEncoding.DecodeString(tc.expected)
			require.NoError(t, err)

			ktutil := new(Keytab)

			require.NoError(t, ktutil.Unmarshal(expected))

			kt := New()

			for _, et := range []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC} {
				require.NoError(t, kt.AddEntry(tc.principal, "EXAMPLE.ORG", tc.password, ktutil.Entries[0].Timestamp, tc.kvno, et))
			}

			actual, err := kt.Marshal()
			require.NoError(t, err)

			assert.Equal(t, expected, actual)
		})
	}
}

func TestKeytabGetEncryptionKey(t *testing.T) {
	princ := "HTTP/princ.test.gokrb5"
	realm := "TEST.GOKRB5"

	kt := New()
	require.NoError(t, kt.AddEntry(princ, realm, "abcdefg", time.Unix(100, 0), 1, 18))
	require.NoError(t, kt.AddEntry(princ, realm, "abcdefg", time.Unix(200, 0), 2, 18))
	require.NoError(t, kt.AddEntry(princ, realm, "abcdefg", time.Unix(300, 0), 3, 18))
	require.NoError(t, kt.AddEntry(princ, realm, "abcdefg", time.Unix(400, 0), 4, 18))
	require.NoError(t, kt.AddEntry(princ, realm, "abcdefg", time.Unix(350, 0), 5, 18))
	require.NoError(t, kt.AddEntry("HTTP/other.test.gokrb5", realm, "abcdefg", time.Unix(500, 0), 5, 18))

	pn := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, princ)

	_, kvno, err := kt.GetEncryptionKey(pn, realm, 0, 18)
	require.NoError(t, err)

	assert.Equal(t, 5, kvno)

	_, kvno, err = kt.GetEncryptionKey(pn, realm, 3, 18)
	require.NoError(t, err)

	assert.Equal(t, 3, kvno)
}

func TestKeytabGetEncryptionKeyWithIdenticalTimestamps(t *testing.T) {
	t.Parallel()

	princ := "HTTP/princ.test.gokrb5"
	realm := "TEST.GOKRB5"
	ts := time.Unix(1000, 0)

	kt := New()
	require.NoError(t, kt.AddEntry(princ, realm, "abcdefg", ts, 1, 18))
	require.NoError(t, kt.AddEntry(princ, realm, "abcdefg", ts, 2, 18))
	require.NoError(t, kt.AddEntry(princ, realm, "abcdefg", ts, 3, 18))

	pn := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, princ)

	_, kvno, err := kt.GetEncryptionKey(pn, realm, 0, 18)

	require.NoError(t, err)
	assert.Equal(t, 3, kvno)
}

func TestUnmarshalErrorsShouldNotContainKeyMaterial(t *testing.T) {
	t.Parallel()

	kt := New()
	require.NoError(t, kt.AddEntry("HTTP/host.test.gokrb5", "TEST.GOKRB5", "passwordvalue",
		time.Now().UTC(), 1, etypeID.AES256_CTS_HMAC_SHA1_96))

	b, err := kt.Marshal()
	require.NoError(t, err)

	key := kt.Entries[0].Key.KeyValue
	require.Len(t, key, 32)

	var errs int

	for n := 1; n < len(b); n++ {
		var actual Keytab

		err := actual.Unmarshal(b[:n])
		if err == nil {
			continue
		}

		errs++

		assert.NotContains(t, err.Error(), string(key[:8]),
			"the error from a keytab truncated to %d bytes carries the entry's key", n)
	}

	require.Positive(t, errs, "the truncated keytabs must produce errors for this to be testing anything")
}

func TestFormattingShouldNotPrintKeys(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/testuser1.keytab.hex"))
	require.NoError(t, err)

	kt := New()
	require.NoError(t, kt.Unmarshal(b))

	key := kt.Entries[0].Key.KeyValue

	testCases := []struct {
		name string
		have any
	}{
		{name: "Keytab", have: *kt},
		{name: "Pointer", have: kt},
		{name: "Entries", have: kt.Entries},
	}

	for _, tc := range testCases {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X"} {
			t.Run(tc.name+verb, func(t *testing.T) {
				t.Parallel()

				actual := fmt.Sprintf(verb, tc.have)

				assert.NotContains(t, strings.ToLower(actual), hex.EncodeToString(key))
				assert.NotContains(t, actual, strings.Trim(fmt.Sprintf("%d", key), "[]"))
				assert.NotContains(t, actual, strings.TrimPrefix(fmt.Sprintf("%#v", key), "[]byte"))
			})
		}
	}

	assert.Contains(t, kt.String(), "testuser1@TEST.GOKRB5")
}

func TestReaderErrorsShouldNotContainTheBuffer(t *testing.T) {
	t.Parallel()

	var endian binary.ByteOrder = binary.BigEndian

	const secret = "SUPER-SECRET-KEY-MATERIAL"

	b := []byte(secret)

	testCases := []struct {
		name string
		have func(p *int) error
	}{
		{name: "ReadInt8", have: func(p *int) error { _, err := readInt8(b, p, &endian); return err }},
		{name: "ReadInt16", have: func(p *int) error { _, err := readInt16(b, p, &endian); return err }},
		{name: "ReadInt32", have: func(p *int) error { _, err := readInt32(b, p, &endian); return err }},
		{name: "ReadBytes", have: func(p *int) error { _, err := readBytes(b, p, len(b), &endian); return err }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := len(b)

			err := tc.have(&p)

			require.Error(t, err)
			assert.NotContains(t, err.Error(), secret, "the error carries the buffer it was reading")
		})
	}
}

func TestUnmarshalRefusesAnEntryLongerThanTheKeytab(t *testing.T) {
	t.Parallel()

	var kt Keytab

	require.NotPanics(t, func() {
		assert.Error(t, kt.Unmarshal([]byte{0x05, 0x02, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0}))
	})
}

func TestUnmarshalStopsAtAHolePastTheEndOfTheKeytab(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		b    []byte
	}{
		{"MaxInt32", []byte{0x05, 0x02, 0x80, 0x00, 0x00, 0x01, 0, 0, 0, 0}},
		{"EndingJustBelowMaxInt32", []byte{0x05, 0x02, 0x80, 0x00, 0x00, 0x06, 0, 0, 0, 0}},
		{"MinInt32", []byte{0x05, 0x02, 0x80, 0x00, 0x00, 0x00, 0, 0, 0, 0}},
		{"PastTheEnd", []byte{0x05, 0x02, 0xff, 0xff, 0xff, 0xf0, 0, 0, 0, 0}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var kt Keytab

			require.NotPanics(t, func() {
				_ = kt.Unmarshal(tc.b)
			})
			assert.Empty(t, kt.Entries)
		})
	}
}

func TestMarshalRefusesWhatTheFormatCannotHold(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     func(e *entry)
		expected string
	}{
		{name: "LongestName", have: func(e *entry) { e.Principal.Components = []string{strings.Repeat("a", math.MaxInt16)} }},
		{name: "LongestKey", have: func(e *entry) { e.Key.KeyValue = make([]byte, math.MaxInt16) }},
		{name: "TooLongName", have: func(e *entry) { e.Principal.Components = []string{strings.Repeat("a", math.MaxInt16+1)} }, expected: "name of 32768 bytes is longer than a keytab can hold"},
		{name: "TooLongRealm", have: func(e *entry) { e.Principal.Realm = strings.Repeat("a", math.MaxInt16+1) }, expected: "name of 32768 bytes is longer than a keytab can hold"},
		{name: "TooLongKey", have: func(e *entry) { e.Key.KeyValue = make([]byte, math.MaxInt16+1) }, expected: "key of 32768 bytes is longer than a keytab can hold"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kt := New()
			require.NoError(t, kt.AddEntry("user", "TEST.GOKRB5", "password", time.Unix(1700000000, 0), 1, etypeID.AES256_CTS_HMAC_SHA1_96))

			tc.have(&kt.Entries[0])

			b, err := kt.Marshal()

			if tc.expected != "" {
				require.EqualError(t, err, tc.expected)

				return
			}

			require.NoError(t, err)

			actual := New()
			require.NoError(t, actual.Unmarshal(b))
			assert.Equal(t, kt.Entries[0].Principal, actual.Entries[0].Principal)
			assert.Equal(t, kt.Entries[0].Key, actual.Entries[0].Key)
		})
	}
}

func TestAddEntryRefusesTooManyComponents(t *testing.T) {
	t.Parallel()

	kt := New()
	err := kt.AddEntry(strings.Repeat("a/", math.MaxInt16), "TEST.GOKRB5", "password", time.Unix(1700000000, 0), 1, etypeID.AES256_CTS_HMAC_SHA1_96)

	require.EqualError(t, err, "principal has 32768 components, more than a keytab can hold")
	assert.Empty(t, kt.Entries)
}

func TestUnmarshalKeepsATimestampAfter2038(t *testing.T) {
	t.Parallel()

	ts := time.Date(2040, time.January, 1, 0, 0, 0, 0, time.UTC)

	kt := New()
	require.NoError(t, kt.AddEntry("HTTP/host.test.gokrb5", "TEST.GOKRB5", "passwordvalue", ts, 1, etypeID.AES256_CTS_HMAC_SHA1_96))

	b, err := kt.Marshal()
	require.NoError(t, err)

	var back Keytab

	require.NoError(t, back.Unmarshal(b))
	require.Len(t, back.Entries, 1)
	assert.True(t, ts.Equal(back.Entries[0].Timestamp), "timestamp %v", back.Entries[0].Timestamp)
}
