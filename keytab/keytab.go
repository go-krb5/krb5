// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package keytab implements Kerberos keytabs: https://web.mit.edu/kerberos/krb5-latest/doc/formats/keytab_file_format.html.
package keytab

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/types"
)

const (
	keytabFirstByte byte = 05
)

// Keytab struct.
//
// UNAVOIDABLE MISS ASVS v5.0.0-13.3.1: Secrets should be in a vault. The format has the long-term keys unencrypted.
//
// MISS ASVS v5.0.0-13.3.3: Operations with secrets should be in an isolated module. The keys are kept in the memory of
// the process.
type Keytab struct {
	version uint8
	Entries []entry
}

// Keytab entry struct.
type entry struct {
	Principal principal
	Timestamp time.Time
	KVNO8     uint8
	Key       types.EncryptionKey
	KVNO      uint32
}

func (e entry) String() string {
	return fmt.Sprintf("% 4d %s %-56s %2d %-64x",
		e.KVNO8,
		e.Timestamp.Format("02/01/06 15:04:05"),
		e.Principal.String(),
		e.Key.KeyType,
		// MISS ASVS v5.0.0-14.2.6, v5.0.0-16.2.5: Secrets should not be output or logged. This prints the whole key, as
		// does anything that formats the keytab with %v or %s.
		e.Key.KeyValue,
	)
}

// Keytab entry principal struct.
type principal struct {
	NumComponents int16 `json:"-"`
	Realm         string
	Components    []string
	NameType      int32
}

func (p principal) String() string {
	return fmt.Sprintf("%s@%s", strings.Join(p.Components, "/"), p.Realm)
}

// New creates new, empty Keytab type.
func New() *Keytab {
	var e []entry

	return &Keytab{
		version: 2,
		Entries: e,
	}
}

// GetEncryptionKey returns the EncryptionKey from the Keytab for the newest entry with the required kvno, etype and matching principal.
// If the kvno is zero then the latest kvno will be returned. The kvno is also returned.
//
// ASVS v5.0.0-9.1.3: Tickets are only decrypted with keys from this preconfigured source, which have to match the name,
// realm, version and encryption type.
//
// ASVS v5.0.0-9.2.3: A ticket for a service that has no key here is refused.
func (kt *Keytab) GetEncryptionKey(princName types.PrincipalName, realm string, kvno int, etype int32) (types.EncryptionKey, int, error) {
	var (
		key   types.EncryptionKey
		t     time.Time
		kv    int
		found bool
	)

	for _, k := range kt.Entries {
		if k.Principal.Realm != realm || k.Key.KeyType != etype {
			continue
		}

		if kvno != 0 && k.KVNO != uint32(kvno) {
			continue
		}

		if !k.Principal.equal(princName) {
			continue
		}

		// The highest key version wins, and the timestamp only breaks a tie between entries that share one.
		// Selecting on the timestamp alone returns an arbitrary entry for a keytab written in a single
		// operation, because ktutil and kadmin ktadd give every entry of one the same timestamp.
		//
		// ASVS v5.0.0-11.2.2, v5.0.0-13.3.4: Keys can be replaced without an interruption, as several versions can
		// exist and the latest is used by default.
		if found && (int(k.KVNO) < kv || (int(k.KVNO) == kv && !k.Timestamp.After(t))) {
			continue
		}

		key, kv, t, found = k.Key, int(k.KVNO), k.Timestamp, true
	}

	if !found {
		return key, 0, fmt.Errorf("matching key not found in keytab. Looking for %q realm: %v kvno: %v etype: %v", princName.PrincipalNameString(), realm, kvno, etype)
	}

	return key, kv, nil
}

// equal reports whether the principal names the same components as the PrincipalName given. RFC 4120 Section 6.2
// makes the name type insignificant when comparing principal names, so only the components are compared.
//
// ASVS v5.0.0-15.3.5: Names are only equal when all of their components are.
func (p principal) equal(n types.PrincipalName) bool {
	if len(p.Components) != len(n.NameString) {
		return false
	}

	for i, c := range p.Components {
		if n.NameString[i] != c {
			return false
		}
	}

	return true
}

// Create a new Keytab entry.
func newEntry() entry {
	var b []byte

	return entry{
		Principal: newPrincipal(),
		Timestamp: time.Time{},
		KVNO8:     0,
		Key: types.EncryptionKey{
			KeyType:  0,
			KeyValue: b,
		},
		KVNO: 0,
	}
}

func (kt Keytab) String() string {
	var s string

	s = `KVNO Timestamp         Principal                                                ET Key
---- ----------------- -------------------------------------------------------- -- ----------------------------------------------------------------
`
	for _, entry := range kt.Entries {
		s += entry.String() + "\n"
	}

	return s
}

// AddEntry adds an entry to the keytab. The password should be provided in plain text and it will be converted using the defined enctype to be stored.
//
// MISS ASVS v5.0.0-11.4.4: Keys from passwords should have current stretching parameters. This uses the default
// iterations of the encryption type, 4096 for those of RFC 3962 and 32768 for those of RFC 8009. Use random keys
// instead.
func (kt *Keytab) AddEntry(principalName, realm, password string, ts time.Time, kvno uint8, encType int32) error {
	princ, _ := types.ParseSPNString(principalName)

	key, _, err := crypto.GetKeyFromPassword(password, princ, realm, encType, types.PADataSequence{})
	if err != nil {
		return err
	}

	ktep := newPrincipal()

	ktep.NumComponents = int16(len(princ.NameString))
	if kt.version == 1 {
		ktep.NumComponents += 1
	}

	ktep.Realm = realm
	ktep.Components = princ.NameString
	ktep.NameType = princ.NameType

	e := newEntry()
	e.Principal = ktep
	e.Timestamp = ts
	e.KVNO8 = kvno
	e.KVNO = uint32(kvno)
	e.Key = key

	kt.Entries = append(kt.Entries, e)

	return nil
}

// Create a new principal.
func newPrincipal() principal {
	var c []string

	return principal{
		NumComponents: 0,
		Realm:         "",
		Components:    c,
		NameType:      0,
	}
}

// Load a Keytab file into a Keytab type.
//
// MISS ASVS v5.0.0-13.3.2: Access to secrets should have the least privilege. The file is read without checking its
// owner and permissions.
func Load(ktPath string) (*Keytab, error) {
	kt := new(Keytab)

	b, err := os.ReadFile(ktPath)
	if err != nil {
		return kt, err
	}

	err = kt.Unmarshal(b)

	return kt, err
}

// Marshal keytab into byte slice.
func (kt *Keytab) Marshal() ([]byte, error) {
	b := []byte{keytabFirstByte, kt.version}
	for _, e := range kt.Entries {
		eb, err := e.marshal(int(kt.version))
		if err != nil {
			return b, err
		}

		b = append(b, eb...)
	}

	return b, nil
}

// Write the keytab bytes to io.Writer.
// Returns the number of bytes written.
func (kt *Keytab) Write(w io.Writer) (int, error) {
	b, err := kt.Marshal()
	if err != nil {
		return 0, fmt.Errorf("error marshaling keytab: %w", err)
	}

	return w.Write(b)
}

// Unmarshal byte slice of Keytab data into Keytab type.
//
// ASVS v5.0.0-1.4.1, v5.0.0-1.5.2: Every length is checked against the data that remains before it is used.
func (kt *Keytab) Unmarshal(b []byte) error {
	if len(b) < 2 {
		return fmt.Errorf("byte array is less than 2 bytes: %d", len(b))
	}

	if b[0] != keytabFirstByte {
		return errors.New("invalid keytab data. First byte does not equal 5")
	}

	kt.version = b[1]
	// ASVS v5.0.0-2.2.1: Only known versions of the format are accepted.
	if kt.version != 1 && kt.version != 2 {
		return errors.New("invalid keytab data. Keytab version is neither 1 nor 2")
	}

	// Version 1 of the file format uses native byte order for integer representations. Version 2 always uses big-endian byte order.
	var endian binary.ByteOrder

	endian = binary.BigEndian
	if kt.version == 1 && isNativeEndianLittle() {
		endian = binary.LittleEndian
	}

	n := 2

	l, err := readInt32(b, &n, &endian)
	if err != nil {
		return err
	}

	for l != 0 {
		if l < 0 {
			l *= -1
			n += int(l)
		} else {
			if n < 0 {
				return fmt.Errorf("%d can't be less than zero", n)
			}

			// ASVS v5.0.0-1.4.1, v5.0.0-1.4.2: An entry cannot extend beyond the data, and the check cannot overflow.
			if int(l) > len(b)-n {
				return fmt.Errorf("keytab is %d bytes, cannot read an entry of %d at offset %d", len(b), l, n)
			}

			eb := b[n : n+int(l)]
			n += int(l)
			ke := newEntry()

			var (
				p   int
				err error
			)

			if err = parsePrincipal(eb, &p, kt, &ke, &endian); err != nil {
				return err
			}

			if ke.Timestamp, err = readTimestamp(eb, &p, &endian); err != nil {
				return err
			}

			rei8, err := readInt8(eb, &p, &endian)
			if err != nil {
				return err
			}

			ke.KVNO8 = uint8(rei8)

			rei16, err := readInt16(eb, &p, &endian)
			if err != nil {
				return err
			}

			ke.Key.KeyType = int32(rei16)

			if rei16, err = readInt16(eb, &p, &endian); err != nil {
				return err
			}

			kl := int(rei16)

			if ke.Key.KeyValue, err = readBytes(eb, &p, kl, &endian); err != nil {
				return err
			}

			// The 32-bit key version overrides the 8-bit key version.
			// If at least 4 bytes are left after the other fields are read and they are non-zero
			// this indicates the 32-bit version is present.
			if len(eb)-p >= 4 {
				ri32, err := readInt32(eb, &p, &endian)
				if err != nil {
					return err
				}

				ke.KVNO = uint32(ri32)
			}

			if ke.KVNO == 0 {
				// Handles if the value from the last 4 bytes was zero and also if there are not the 4 bytes present. Makes sense to put the same value here as KVNO8.
				ke.KVNO = uint32(ke.KVNO8)
			}

			// Add the entry to the keytab.
			kt.Entries = append(kt.Entries, ke)
		}

		// Check if there are still 4 bytes left to read
		// Also check that n is greater than zero.
		//
		// ASVS v5.0.0-1.4.2: A hole with an invalid length ends the parsing.
		if n < 0 || n > len(b) || len(b[n:]) < 4 {
			break
		}

		// Read the size of the next entry.
		if l, err = readInt32(b, &n, &endian); err != nil {
			return err
		}
	}

	return nil
}

func (e entry) marshal(v int) (b []byte, err error) {
	pb, err := e.Principal.marshal(v)
	if err != nil {
		return b, err
	}

	b = append(b, pb...)

	var endian binary.ByteOrder = binary.BigEndian

	if v == 1 && isNativeEndianLittle() {
		endian = binary.LittleEndian
	}

	t := make([]byte, 9)
	endian.PutUint32(t[0:4], uint32(e.Timestamp.Unix()))

	t[4] = e.KVNO8

	endian.PutUint16(t[5:7], uint16(e.Key.KeyType))
	// MISS ASVS v5.0.0-1.4.2: Conversions should be checked for overflow. A longer key would be written with a wrong
	// length.
	endian.PutUint16(t[7:9], uint16(len(e.Key.KeyValue)))

	b = append(b, t...)

	buf := new(bytes.Buffer)

	if err = binary.Write(buf, endian, e.Key.KeyValue); err != nil {
		return b, err
	}

	b = append(b, buf.Bytes()...)

	t = make([]byte, 4)
	endian.PutUint32(t, e.KVNO)

	b = append(b, t...)

	t = make([]byte, 4)
	endian.PutUint32(t, uint32(len(b)))

	b = append(t, b...)

	return b, nil
}

// Parse the Keytab bytes of a principal into a Keytab entry's principal.
func parsePrincipal(b []byte, p *int, kt *Keytab, ke *entry, e *binary.ByteOrder) error {
	var err error

	ke.Principal.NumComponents, err = readInt16(b, p, e)
	if err != nil {
		return err
	}

	if kt.version == 1 {
		// In version 1 the number of components includes the realm. Minus 1 to make consistent with version 2.
		ke.Principal.NumComponents--
	}

	lenRealm, err := readInt16(b, p, e)
	if err != nil {
		return err
	}

	realmB, err := readBytes(b, p, int(lenRealm), e)
	if err != nil {
		return err
	}

	ke.Principal.Realm = string(realmB)
	for i := 0; i < int(ke.Principal.NumComponents); i++ {
		l, err := readInt16(b, p, e)
		if err != nil {
			return err
		}

		compB, err := readBytes(b, p, int(l), e)
		if err != nil {
			return err
		}

		ke.Principal.Components = append(ke.Principal.Components, string(compB))
	}

	if kt.version != 1 {
		// Name Type is omitted in version 1.
		ke.Principal.NameType, err = readInt32(b, p, e)
		if err != nil {
			return err
		}
	}

	return nil
}

func (p principal) marshal(v int) ([]byte, error) {
	// var b []byte.
	b := make([]byte, 2)

	var endian binary.ByteOrder

	endian = binary.BigEndian
	if v == 1 && isNativeEndianLittle() {
		endian = binary.LittleEndian
	}

	// MISS ASVS v5.0.0-1.4.2: Conversions should be checked for overflow. The count is written as it is, even if it
	// isn't the number of components.
	endian.PutUint16(b[0:], uint16(p.NumComponents))

	realm, err := marshalString(p.Realm, v)
	if err != nil {
		return b, err
	}

	b = append(b, realm...)

	for _, c := range p.Components {
		cb, err := marshalString(c, v)
		if err != nil {
			return b, err
		}

		b = append(b, cb...)
	}

	if v != 1 {
		t := make([]byte, 4)
		endian.PutUint32(t, uint32(p.NameType))
		b = append(b, t...)
	}

	return b, nil
}

func marshalString(s string, v int) ([]byte, error) {
	sb := []byte(s)
	b := make([]byte, 2)

	var endian binary.ByteOrder

	endian = binary.BigEndian
	if v == 1 && isNativeEndianLittle() {
		endian = binary.LittleEndian
	}

	// MISS ASVS v5.0.0-1.4.2: Conversions should be checked for overflow. A name of more than 65535 bytes is written
	// with a wrong length.
	endian.PutUint16(b[0:], uint16(len(sb)))

	buf := new(bytes.Buffer)

	err := binary.Write(buf, endian, sb)
	if err != nil {
		return b, err
	}

	b = append(b, buf.Bytes()...)

	return b, err
}

// Read bytes representing a timestamp.
func readTimestamp(b []byte, p *int, e *binary.ByteOrder) (time.Time, error) {
	t, err := readBytes(b, p, 4, e)
	if err != nil {
		return time.Time{}, err
	}

	return time.Unix(int64((*e).Uint32(t)), 0), nil
}

// Read bytes representing an eight bit integer.
//
// ASVS v5.0.0-1.4.1: The offset is checked before the data is read.
func readInt8(b []byte, p *int, e *binary.ByteOrder) (i int8, err error) {
	if *p < 0 {
		return 0, fmt.Errorf("%d cannot be less than zero", *p)
	}

	if (*p + 1) > len(b) {
		return 0, fmt.Errorf("keytab is %d bytes, cannot read %d at offset %d", len(b), 1, *p)
	}

	buf := bytes.NewBuffer(b[*p : *p+1])

	if err = binary.Read(buf, *e, &i); err != nil {
		return 0, fmt.Errorf("error reading bytes: %w", err)
	}

	*p++

	return
}

// Read bytes representing a sixteen bit integer.
//
// ASVS v5.0.0-1.4.1: The offset is checked before the data is read.
func readInt16(b []byte, p *int, e *binary.ByteOrder) (i int16, err error) {
	if *p < 0 {
		return 0, fmt.Errorf("%d cannot be less than zero", *p)
	}

	if (*p + 2) > len(b) {
		return 0, fmt.Errorf("keytab is %d bytes, cannot read %d at offset %d", len(b), 2, *p)
	}

	buf := bytes.NewBuffer(b[*p : *p+2])

	if err = binary.Read(buf, *e, &i); err != nil {
		return 0, fmt.Errorf("error reading bytes: %w", err)
	}

	*p += 2

	return
}

// Read bytes representing a thirty two bit integer.
//
// ASVS v5.0.0-1.4.1: The offset is checked before the data is read.
func readInt32(b []byte, p *int, e *binary.ByteOrder) (i int32, err error) {
	if *p < 0 {
		return 0, fmt.Errorf("%d cannot be less than zero", *p)
	}

	if (*p + 4) > len(b) {
		return 0, fmt.Errorf("keytab is %d bytes, cannot read %d at offset %d", len(b), 4, *p)
	}

	buf := bytes.NewBuffer(b[*p : *p+4])

	if err = binary.Read(buf, *e, &i); err != nil {
		return 0, fmt.Errorf("error occurred performing binary read: %w", err)
	}

	*p += 4

	return
}

// ASVS v5.0.0-1.4.1, v5.0.0-1.4.2: Negative lengths and reads beyond the data are refused.
func readBytes(b []byte, p *int, s int, e *binary.ByteOrder) ([]byte, error) {
	if s < 0 {
		return nil, fmt.Errorf("%d cannot be less than zero", s)
	}

	i := *p + s

	if i > len(b) {
		return nil, fmt.Errorf("keytab is %d bytes, cannot read %d at offset %d", len(b), s, *p)
	}

	buf := bytes.NewBuffer(b[*p:i])

	r := make([]byte, s)

	if err := binary.Read(buf, *e, &r); err != nil {
		return nil, err
	}

	*p += s

	return r, nil
}

func isNativeEndianLittle() bool {
	var (
		x = 0x012345678
		// MISS ASVS v5.0.0-1.4.1: Memory-safe operations should be used. This has no need of unsafe, as encoding/binary
		// has the native byte order. It only reads a local variable, so it isn't exploitable.
		p  = unsafe.Pointer(&x)
		bp = (*[4]byte)(p)
	)

	var endian bool

	if bp[0]&0xff == 0x78&0xff {
		endian = true
	}

	return endian
}

// JSON return information about the keys held in the keytab in a JSON format.
//
// ASVS v5.0.0-14.2.6, v5.0.0-16.2.5: The values of the keys are left out.
func (kt *Keytab) JSON() (data string, err error) {
	var b []byte

	if b, err = json.MarshalIndent(kt, "", "  "); err != nil {
		return "", err
	}

	return string(b), nil
}
