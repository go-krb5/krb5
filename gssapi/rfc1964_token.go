// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"bytes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // RFC 1964 tokens of triple DES keys need it.
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // RFC 4757 Section 7 needs it.
	"crypto/rand"
	"crypto/rc4" //nolint:gosec // RFC 4757 Section 7 needs it.
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/rfc4757"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

// UsesRFC1964Tokens reports whether per-message tokens protected with a key of the encryption type have the format of
// RFC 1964 Section 1.2, which RFC 4757 Section 7 adapts to RC4-HMAC, rather than that of RFC 4121 Section 4.2.
//
// RFC 4121 Section 1 has its own formats used with the "newer" encryption types, and with the others only "provided that
// the initiator and acceptor know from the context establishment that they can both process these new token formats".
// Nothing in the establishment says so, and no other implementation reads them with those keys.
//
// RFC4121 §1 (MUST / FULL): the newer encryption types always have the new tokens.
// RFC4121 §1 (MAY / FULL): the older ones never have them, as a peer isn't known to support that.
// RFC4121 §6 (RECOMMENDED / FULL): the older ones never have them, as a peer isn't known to support that.
// RFC4121 §6 (SHOULD / FULL): the older ones never have them, as a peer isn't known to support that.
//
// See https://www.rfc-editor.org/rfc/rfc4121#section-1.
func UsesRFC1964Tokens(encType int32) bool {
	switch encType {
	case etypeID.DES3_CBC_SHA1_KD, etypeID.RC4_HMAC, etypeID.RC4_HMAC_EXP:
		return true
	default:
		return false
	}
}

// NewRFC1964MIC returns the token GSS_GetMIC emits over the payload for a key that UsesRFC1964Tokens, as RFC 1964 Section
// 1.2.1 and RFC 4757 Section 7.2 describe it.
func NewRFC1964MIC(payload []byte, key types.EncryptionKey, fromAcceptor bool, seq uint32) ([]byte, error) {
	c, err := newRFC1964Cipher(key)
	if err != nil {
		return nil, err
	}

	// RFC4757 §7.2 (INFO / FULL): the header is 01 01, 11 00 and four times ff.
	//
	// RFC1964 §1.2.1 (INFO / PARTIAL): the token has this format, but the algorithms are those of RC4 and triple DES.
	// Those of DES aren't supported.
	header := append([]byte{0x01, 0x01}, c.signAlg()...)
	header = append(header, 0xFF, 0xFF, 0xFF, 0xFF)

	// RFC1964 §1.2.1.1 (INFO / PARTIAL): the checksum is over the first 8 bytes of the header and the data. The
	// algorithms for DES aren't supported.
	checksum, err := c.checksum(rc4UsageMIC, header, payload)
	if err != nil {
		return nil, err
	}

	return frameRFC1964(header, c.sequence(checksum, plainSequence(c, fromAcceptor, seq), true), checksum)
}

// VerifyRFC1964MIC verifies a token that GSS_GetMIC emitted over the payload for a key that UsesRFC1964Tokens, and returns
// its sequence number.
//
// ASVS v5.0.0-9.1.1 (L1 / FULL): the checksum is verified before the sequence number is returned.
func VerifyRFC1964MIC(token, payload []byte, key types.EncryptionKey, fromAcceptor bool) (seq uint32, err error) {
	c, err := newRFC1964Cipher(key)
	if err != nil {
		return 0, err
	}

	header, encSeq, checksum, body, err := parseRFC1964(c, token, 0x01)
	if err != nil {
		return 0, err
	}

	if len(body) != 0 || !bytes.Equal(header[4:], []byte{0xFF, 0xFF, 0xFF, 0xFF}) {
		return 0, errors.New("malformed RFC 1964 MIC token")
	}

	expected, err := c.checksum(rc4UsageMIC, header, payload)
	if err != nil {
		return 0, err
	}

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the checksums are compared in constant time.
	// RFC4757 §7.2 (INFO / FULL): the eight octets of the checksum are compared.
	if !hmac.Equal(expected, checksum) {
		return 0, errors.New("the checksum of the RFC 1964 MIC token does not verify")
	}

	return readSequence(c, c.sequence(checksum, encSeq, false), fromAcceptor)
}

// ASVS v5.0.0-11.3.5 (L3 / NONE): the checksum is over the plaintext, which RFC 1964 fixes.
func wrapRFC1964(message []byte, key types.EncryptionKey, fromAcceptor, sealed bool, seq uint32) ([]byte, error) {
	c, err := newRFC1964Cipher(key)
	if err != nil {
		return nil, err
	}

	// RFC4757 §7.3 (INFO / FULL): the header is 02 01, 11 00, 10 00 or ff ff if the message is not encrypted, and ff
	// ff.
	//
	// RFC1964 §1.2.2 (INFO / PARTIAL): the token has this format, but the algorithms are those of RC4 and triple DES.
	// Those of DES aren't supported.
	header := append([]byte{0x02, 0x01}, c.signAlg()...)

	if sealed {
		header = append(append(header, c.sealAlg()...), 0xFF, 0xFF)
	} else {
		header = append(header, 0xFF, 0xFF, 0xFF, 0xFF)
	}

	// RFC 1964 Section 1.2.2.3 and RFC 4757 Section 7.3: a confounder, and padding of at least one octet.
	//
	// RFC4757 §7.3 (INFO / FULL): RC4 always has one octet of padding, whose value is 1.
	//
	// RFC1964 §1.2.2.3 (INFO / PARTIAL): there is a confounder, and padding of 1 to 8 bytes for triple DES. Its key
	// isn't combined with the constant F0, and DES isn't supported.
	pad := c.padding() - len(message)%c.padding()
	body := make([]byte, confounderLen, confounderLen+len(message)+pad)

	// ASVS v5.0.0-11.5.1 (L2 / PARTIAL): the confounder is from crypto/rand, but RFC 1964 fixes it at 64 bits.
	if _, err = rand.Read(body); err != nil {
		return nil, fmt.Errorf("could not generate a confounder: %w", err)
	}

	body = append(body, message...)
	body = append(body, bytes.Repeat([]byte{byte(pad)}, pad)...) //nolint:gosec // G115: at most eight.

	// RFC4757 §7.3 (INFO / FULL): the checksum is of the header, the confounder and the padded message before they are
	// encrypted.
	//
	// RFC1964 §1.2.2.1 (INFO / PARTIAL): the checksum is over the first 8 bytes of the header and the padded data. The
	// algorithms for DES aren't supported.
	checksum, err := c.checksum(rc4UsageWrap, header, body)
	if err != nil {
		return nil, err
	}

	plain := plainSequence(c, fromAcceptor, seq)

	if sealed {
		c.crypt(plain, body, true)
	}

	return frameRFC1964(header, c.sequence(checksum, plain, true), checksum, body)
}

func unwrapRFC1964(token []byte, key types.EncryptionKey, fromAcceptor bool) (message []byte, sealed bool, seq uint32, err error) {
	c, err := newRFC1964Cipher(key)
	if err != nil {
		return nil, false, 0, err
	}

	header, encSeq, checksum, data, err := parseRFC1964(c, token, 0x02)
	if err != nil {
		return nil, false, 0, err
	}

	switch {
	case !bytes.Equal(header[6:], []byte{0xFF, 0xFF}):
		return nil, false, 0, errors.New("unexpected filler in the RFC 1964 wrap token")
	case bytes.Equal(header[4:6], c.sealAlg()):
		sealed = true
	case !bytes.Equal(header[4:6], []byte{0xFF, 0xFF}):
		return nil, false, 0, fmt.Errorf("unexpected sealing algorithm %x in the RFC 1964 wrap token", header[4:6])
	}

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length is checked before the data is decrypted.
	if len(data) <= confounderLen || len(data)%c.padding() != 0 {
		return nil, false, 0, fmt.Errorf("the body of the RFC 1964 wrap token cannot have %d bytes", len(data))
	}

	plain := c.sequence(checksum, encSeq, false)
	body := bytes.Clone(data)

	if sealed {
		c.crypt(plain, body, false)
	}

	expected, err := c.checksum(rc4UsageWrap, header, body)
	if err != nil {
		return nil, false, 0, err
	}

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the checksums are compared in constant time.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the checksum over the plaintext is verified before the message is returned.
	// RFC4757 §7.3 (INFO / FULL): the eight octets of the checksum are compared.
	if !hmac.Equal(expected, checksum) {
		return nil, false, 0, errors.New("the checksum of the RFC 1964 wrap token does not verify")
	}

	if seq, err = readSequence(c, plain, fromAcceptor); err != nil {
		return nil, false, 0, err
	}

	// ASVS v5.0.0-11.2.5 (L3 / FULL): the padding is only read after the checksum has been verified, so it is no
	// oracle.
	pad := int(body[len(body)-1])
	if pad == 0 || pad > c.padding() || pad > len(body)-confounderLen {
		return nil, false, 0, fmt.Errorf("invalid padding of %d bytes in the RFC 1964 wrap token", pad)
	}

	return body[confounderLen : len(body)-pad], sealed, seq, nil
}

func rfc1964Overhead(key types.EncryptionKey) (int, error) {
	c, err := newRFC1964Cipher(key)
	if err != nil {
		return 0, err
	}

	// The tag and up to five octets of length, the mechanism, the header, the sequence number and the confounder.
	return 6 + 11 + 8 + 8 + c.checksumLen() + confounderLen + c.padding(), nil
}

// RFC1964 §1.1 (MUST / FULL): these tokens have the framing of the GSS-API too.
func frameRFC1964(parts ...[]byte) ([]byte, error) {
	b, err := asn1tools.Marshal(OIDKRB5.OID())
	if err != nil {
		return nil, fmt.Errorf("could not marshal the mechanism of the RFC 1964 token: %w", err)
	}

	return asn1tools.AddASNAppTag(append(b, bytes.Join(parts, nil)...), 0), nil
}

func parseRFC1964(c rfc1964Cipher, token []byte, id byte) (header, seq, checksum, body []byte, err error) {
	var (
		raw asn1.RawValue
		oid asn1.ObjectIdentifier
	)

	rest, err := asn1.Unmarshal(token, &raw)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("could not read the RFC 1964 token: %w", err)
	}

	if len(rest) != 0 || raw.Class != asn1.ClassApplication || raw.Tag != 0 || !raw.IsCompound {
		return nil, nil, nil, nil, errors.New("the RFC 1964 token does not have the framing of the GSS-API")
	}

	b, err := asn1.Unmarshal(raw.Bytes, &oid)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("could not read the mechanism of the RFC 1964 token: %w", err)
	}

	if !oid.Equal(OIDKRB5.OID()) && !oid.Equal(OIDMSLegacyKRB5.OID()) {
		return nil, nil, nil, nil, fmt.Errorf("the RFC 1964 token is of mechanism %s, not Kerberos", oid)
	}

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length is checked before the fields are read.
	if len(b) < 16+c.checksumLen() {
		return nil, nil, nil, nil, fmt.Errorf("the RFC 1964 token of %d bytes is too short", len(b))
	}

	if b[0] != id || b[1] != 0x01 {
		return nil, nil, nil, nil, fmt.Errorf("wrong Token ID. Expected %02x01, was %x", id, b[:2])
	}

	// ASVS v5.0.0-9.1.2 (L1 / FULL): the peer cannot choose another algorithm than that of the key.
	// RFC6649 §5 (SHOULD / FULL): the DES algorithms for signing are refused, and there is no key that would use them.
	if !bytes.Equal(b[2:4], c.signAlg()) {
		return nil, nil, nil, nil, fmt.Errorf("unexpected signing algorithm %x in the RFC 1964 token", b[2:4])
	}

	n := 16 + c.checksumLen()

	return b[:8], b[8:16], b[16:n], b[n:], nil
}

// RFC1964 §1.2.1.2 (INFO / FULL): the number is followed by the direction four times, which readSequence verifies.
// RFC1964 §1.2.2.2 (INFO / FULL): the number is followed by the direction four times, which readSequence verifies.
func plainSequence(c rfc1964Cipher, fromAcceptor bool, seq uint32) []byte {
	b := c.byteOrder().AppendUint32(nil, seq)

	// RFC4757 §7.2 (INFO / PARTIAL): the four octets after the number are ff if the initiator sends the token there.
	// Here they are ff for the acceptor, as in RFC 1964 and other implementations.
	// RFC4757 §7.3 (INFO / PARTIAL): the same goes for wrap tokens.
	if fromAcceptor {
		return append(b, 0xFF, 0xFF, 0xFF, 0xFF)
	}

	return append(b, 0, 0, 0, 0)
}

func readSequence(c rfc1964Cipher, plain []byte, fromAcceptor bool) (uint32, error) {
	seq := c.byteOrder().Uint32(plain)

	// ASVS v5.0.0-9.2.2 (L2 / FULL): a message cannot be reflected to its sender.
	if !hmac.Equal(plain, plainSequence(c, fromAcceptor, seq)) {
		return 0, errors.New("the RFC 1964 token is not from the other end of the context")
	}

	return seq, nil
}

type rfc1964ByteOrder interface {
	binary.ByteOrder
	binary.AppendByteOrder
}

type rfc1964Cipher interface {
	signAlg() []byte
	sealAlg() []byte
	checksumLen() int
	padding() int
	byteOrder() rfc1964ByteOrder
	// checksum signs the header and the data.
	checksum(usage uint32, header, data []byte) ([]byte, error)
	// sequence encrypts or decrypts the sequence number field.
	sequence(checksum, seq []byte, encrypt bool) []byte
	// crypt encrypts or decrypts the body of a wrap token in place.
	crypt(seq, body []byte, encrypt bool)
}

// ASVS v5.0.0-9.1.2 (L1 / FULL): RC4 and triple DES keys are refused unless the application has registered their
// encryption types.
func newRFC1964Cipher(key types.EncryptionKey) (rfc1964Cipher, error) {
	if _, err := crypto.GetEType(key.KeyType); err != nil {
		return nil, fmt.Errorf("could not use the key for an RFC 1964 token: %w", err)
	}

	switch key.KeyType {
	// RFC6649 §5 (SHOULD / PARTIAL): RC4-HMAC-EXP should not be implemented. Its tokens are, but they are only used if
	// an application registers an implementation of the encryption type, which the library does not have.
	case etypeID.RC4_HMAC, etypeID.RC4_HMAC_EXP:
		if len(key.KeyValue) != md5.Size {
			return nil, fmt.Errorf("an RC4 key cannot have %d bytes", len(key.KeyValue))
		}

		return rc4Token{key: key.KeyValue, export: key.KeyType == etypeID.RC4_HMAC_EXP}, nil
	case etypeID.DES3_CBC_SHA1_KD:
		// RFC3961 §5.1 (MUST / NONE): a base key should only be used to derive others. Here it encrypts the tokens
		// itself, as the other implementations have it for triple DES.
		block, err := des.NewTripleDESCipher(key.KeyValue) //nolint:gosec // See the import.
		if err != nil {
			return nil, fmt.Errorf("could not use the triple DES key: %w", err)
		}

		return des3Token{key: key, block: block}, nil
	default:
		return nil, fmt.Errorf("encryption type %d does not use RFC 1964 tokens", key.KeyType)
	}
}

// ASVS v5.0.0-11.2.3 (L2 / NONE): known biases of RC4 leave it with less than 128 bits of security. RFC 4757 fixes it,
// and it is only used after crypto.RegisterDeprecatedRC4HMAC.
// ASVS v5.0.0-11.3.2 (L1 / NONE): RC4 is a disallowed cipher. RFC 4757 fixes it, and it is only used after
// crypto.RegisterDeprecatedRC4HMAC.
type rc4Token struct {
	key    []byte
	export bool
}

// RFC8429 §7 (SHOULD / PARTIAL): this signing algorithm should not be implemented. It is only used if an application
// registers RC4-HMAC.
func (rc4Token) signAlg() []byte { return []byte{0x11, 0x00} }

// RFC8429 §7 (SHOULD / PARTIAL): this sealing algorithm should not be implemented. It is only used if an application
// registers RC4-HMAC.
func (rc4Token) sealAlg() []byte { return []byte{0x10, 0x00} }

func (rc4Token) checksumLen() int { return 8 }

func (rc4Token) padding() int { return 1 }

// RFC4757 §7.1 (INFO / FULL): the sequence number is big-endian for RC4.
func (rc4Token) byteOrder() rfc1964ByteOrder { return binary.BigEndian }

func (c rc4Token) checksum(usage uint32, header, data []byte) ([]byte, error) {
	// ASVS v5.0.0-11.4.1 (L1 / NONE): RFC 4757 fixes MD5 and HMAC-MD5 for the checksum.
	// ASVS v5.0.0-11.4.3 (L2 / NONE): RFC 4757 shortens the checksum to 64 bits, and the data is hashed with MD5 first,
	// which isn't collision resistant.
	h := md5.New() //nolint:gosec // See the import.
	h.Write(binary.LittleEndian.AppendUint32(nil, usage))
	h.Write(header)
	h.Write(data)

	// RFC4757 §7.2 (INFO / FULL): the first eight octets of the HMAC with the signing key are the checksum.
	return rfc4757.HMAC(rfc4757.HMAC(c.key, []byte("signaturekey\x00")), h.Sum(nil))[:8], nil
}

func (c rc4Token) sequence(checksum, seq []byte, _ bool) []byte {
	// RFC4757 §7.2 (INFO / FULL): the sequence number is encrypted with a key derived from the checksum.
	return rc4XOR(rfc4757.HMAC(c.derive(c.key), checksum), bytes.Clone(seq))
}

func (c rc4Token) crypt(seq, body []byte, _ bool) {
	// RFC4757 §7.3 (INFO / FULL): the key for the confounder and the message is derived from the session key, with
	// every octet changed by 0xF0, and the sequence number.
	//
	// RFC1964 §1.2 (INFO / PARTIAL): the key to encrypt with is combined with the constant F0. That of triple DES
	// isn't.
	local := make([]byte, len(c.key))
	for i, b := range c.key {
		local[i] = b ^ 0xF0
	}

	rc4XOR(rfc4757.HMAC(c.derive(local), seq[:4]), body)
}

func (c rc4Token) derive(key []byte) []byte {
	if !c.export {
		return rfc4757.HMAC(key, []byte{0, 0, 0, 0})
	}

	// ASVS v5.0.0-11.2.3 (L2 / NONE): this is the export variant, which only has 40 bits of the key. RFC 4757 fixes it,
	// and the library never registers it.
	k := rfc4757.HMAC(key, []byte("fortybits\x00\x00\x00\x00\x00"))
	// RFC4757 §7.2 (INFO / PARTIAL): nine octets are set to 0xAB, as in section 5, where this section has seven.
	// RFC4757 §7.3 (INFO / PARTIAL): the same goes for wrap tokens.
	copy(k[7:], bytes.Repeat([]byte{0xAB}, 9))

	return k
}

func rc4XOR(key, b []byte) []byte {
	// The key is always an MD5 hash, and so of a valid size.
	if c, err := rc4.NewCipher(key); err == nil { //nolint:gosec // See the import.
		c.XORKeyStream(b, b)
	}

	return b
}

// ASVS v5.0.0-11.2.3 (L2 / NONE): triple DES has 112 bits of security. RFC 1964 tokens have no other cipher for these
// keys, which are only used after crypto.RegisterDeprecatedDes3CbcSha1Kd.
// ASVS v5.0.0-11.3.2 (L1 / NONE): triple DES is a disallowed cipher. It is only used after
// crypto.RegisterDeprecatedDes3CbcSha1Kd.
type des3Token struct {
	key   types.EncryptionKey
	block cipher.Block
}

// RFC8429 §7 (SHOULD / PARTIAL): this signing algorithm should not be implemented. It is only used if an application
// registers triple DES.
func (des3Token) signAlg() []byte { return []byte{0x04, 0x00} }

// RFC8429 §7 (SHOULD / PARTIAL): this sealing algorithm should not be implemented. It is only used if an application
// registers triple DES.
func (des3Token) sealAlg() []byte { return []byte{0x02, 0x00} }

func (des3Token) checksumLen() int { return 20 }

func (des3Token) padding() int { return des.BlockSize }

func (des3Token) byteOrder() rfc1964ByteOrder { return binary.LittleEndian }

func (c des3Token) checksum(_ uint32, header, data []byte) ([]byte, error) {
	et, err := crypto.GetEType(c.key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("could not get the encryption type of the key: %w", err)
	}

	return et.GetChecksumHash(c.key.KeyValue, append(bytes.Clone(header), data...), keyusage.GSSAPI_ACCEPTOR_SIGN)
}

func (c des3Token) sequence(checksum, seq []byte, encrypt bool) []byte {
	out := bytes.Clone(seq)
	c.cbc(checksum[:des.BlockSize], out, encrypt)

	return out
}

func (c des3Token) crypt(_, body []byte, encrypt bool) {
	// ASVS v5.0.0-11.3.4 (L3 / FULL): the initial vector is all zeros, and the random confounder is the first block and
	// takes its place.
	c.cbc(make([]byte, des.BlockSize), body, encrypt) //nolint:gosec // RFC 1964 Section 1.2.2.3 has an IV of zero, and a confounder.
}

func (c des3Token) cbc(iv, b []byte, encrypt bool) {
	if encrypt {
		cipher.NewCBCEncrypter(c.block, iv).CryptBlocks(b, b)
	} else {
		cipher.NewCBCDecrypter(c.block, iv).CryptBlocks(b, b)
	}
}
