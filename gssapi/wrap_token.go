// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

// RFC 4121, section 4.2.6.2.

// WrapToken represents a GSS API Wrap token, as defined in RFC 4121.
// It contains the header fields, the payload and the checksum, and provides
// the logic for converting to/from bytes plus computing and verifying checksums.
type WrapToken struct {
	// const GSS Token ID: 0x0504.
	// contains three flags: acceptor, sealed, acceptor subkey.
	Flags byte

	// const Filler: 0xFF.
	// checksum length. big-endian.
	EC uint16

	// right rotation count. big-endian.
	RRC uint16

	// sender's sequence number. big-endian.
	SndSeqNum uint64

	// your data! :).
	Payload []byte

	// authenticated checksum of { payload | header }.
	Checksum []byte
}

func getGssWrapTokenId() *[2]byte {
	return &[2]byte{0x05, 0x04}
}

// Marshal the WrapToken into a byte slice.
// The payload should have been set and the checksum computed, otherwise an error is returned.
func (wt *WrapToken) Marshal() ([]byte, error) {
	if wt.Checksum == nil {
		return nil, errors.New("checksum has not been set")
	}

	if wt.Payload == nil {
		return nil, errors.New("payload has not been set")
	}

	pldOffset := HdrLen
	chkSOffset := HdrLen + len(wt.Payload)

	bytes := make([]byte, chkSOffset+int(wt.EC))
	copy(bytes[0:], getGssWrapTokenId()[:])
	// RFC4121 §4.2.2 (MUST / PARTIAL): reserved bits aren't cleared if the caller has set them. The library doesn't set
	// them.
	bytes[2] = wt.Flags
	bytes[3] = FillerByte
	binary.BigEndian.PutUint16(bytes[4:6], wt.EC)
	binary.BigEndian.PutUint16(bytes[6:8], wt.RRC)
	binary.BigEndian.PutUint64(bytes[8:16], wt.SndSeqNum)
	copy(bytes[pldOffset:], wt.Payload)
	copy(bytes[chkSOffset:], wt.Checksum)

	// RFC 4121 Section 4.2.5 rotates everything after the header right by RRC octets. Recording the count in the
	// header without performing the rotation would describe a token this did not produce.
	copy(bytes[HdrLen:], rotate(bytes[HdrLen:], int(wt.RRC)))

	return bytes, nil
}

// SetChecksum uses the passed encryption key and key usage to compute the checksum over the payload and
// the header, and sets the Checksum field of this WrapToken.
// If the payload has not been set or the checksum has already been set, an error is returned.
func (wt *WrapToken) SetChecksum(key types.EncryptionKey, keyUsage uint32) error {
	if wt.Payload == nil {
		return errors.New("payload has not been set")
	}

	if wt.Checksum != nil {
		return errors.New("checksum has already been computed")
	}

	chkSum, cErr := wt.computeChecksum(key, keyUsage)
	if cErr != nil {
		return cErr
	}

	wt.Checksum = chkSum

	return nil
}

func (wt *WrapToken) computeChecksum(key types.EncryptionKey, keyUsage uint32) ([]byte, error) {
	if wt.Payload == nil {
		return nil, errors.New("cannot compute checksum with uninitialized payload")
	}
	// Build a slice containing { payload | header }.
	checksumMe := make([]byte, HdrLen+len(wt.Payload))
	// RFC4121 §4.2.4 (MUST / FULL): the checksum is over the data and then the header, in which EC and RRC are zero.
	copy(checksumMe[0:], wt.Payload)
	copy(checksumMe[len(wt.Payload):], getChecksumHeader(wt.Flags, wt.SndSeqNum))

	encType, err := crypto.GetEType(key.KeyType)
	if err != nil {
		return nil, err
	}

	return encType.GetChecksumHash(key.KeyValue, checksumMe, keyUsage)
}

// RFC4121 §4.2.6.2 (MUST / FULL): a Wrap token has these fields.
func wrapTokenHeader(flags byte, ec, rrc uint16, senderSeqNum uint64) []byte {
	header := make([]byte, HdrLen)
	copy(header[0:], getGssWrapTokenId()[:])
	header[2] = flags
	header[3] = FillerByte
	binary.BigEndian.PutUint16(header[4:6], ec)
	binary.BigEndian.PutUint16(header[6:8], rrc)
	binary.BigEndian.PutUint64(header[8:16], senderSeqNum)

	return header
}

func getChecksumHeader(flags byte, senderSeqNum uint64) []byte {
	return wrapTokenHeader(flags, 0, 0, senderSeqNum)
}

// Verify computes the token's checksum with the provided key and usage,
// and compares it to the checksum present in the token.
// In case of any failure, (false, Err) is returned, with Err an explanatory error.
//
// ASVS v5.0.0-4.1.5 (L3 / FULL): the payload and the header are verified with a keyed checksum.
func (wt *WrapToken) Verify(key types.EncryptionKey, keyUsage uint32) (bool, error) {
	computed, cErr := wt.computeChecksum(key, keyUsage)
	if cErr != nil {
		return false, cErr
	}

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the checksums are compared in constant time.
	if !hmac.Equal(computed, wt.Checksum) {
		return false, fmt.Errorf(
			// ASVS v5.0.0-16.5.1 (L2 / NONE): the error has the correct checksum of what the peer sent, so a peer that
			// gets to see it can forge a token.
			"checksum mismatch. Computed: %s, Contained in token: %s",
			hex.EncodeToString(computed), hex.EncodeToString(wt.Checksum))
	}

	return true, nil
}

// Unmarshal bytes into the corresponding WrapToken.
// If expectFromAcceptor is true, we expect the token to have been emitted by the gss acceptor,
// and will check the according flag, returning an error if the token does not match the expectation.
//
// ASVS v5.0.0-1.4.1 (L2 / FULL): the length is checked before the header is read.
// ASVS v5.0.0-1.5.2 (L2 / FULL): the token ID, direction, flags and filler all have to be as expected.
// ASVS v5.0.0-9.1.1 (L1 / SCOPE): the checksum isn't verified here. Call Verify before the token is used, and check the
// sequence number.
func (wt *WrapToken) Unmarshal(b []byte, expectFromAcceptor bool) error {
	// Check if we can read a whole header.
	if len(b) < 16 {
		return errors.New("bytes shorter than header length")
	}
	// Is the Token ID correct?
	if !bytes.Equal(getGssWrapTokenId()[:], b[0:2]) {
		return fmt.Errorf("wrong Token ID. Expected %s, was %s",
			hex.EncodeToString(getGssWrapTokenId()[:]),
			hex.EncodeToString(b[0:2]))
	}
	// Check the acceptor flag.
	flags := b[2]

	isFromAcceptor := flags&0x01 == 1
	// ASVS v5.0.0-9.2.2 (L2 / FULL): a message cannot be reflected to its sender.
	if isFromAcceptor && !expectFromAcceptor {
		return errors.New("unexpected acceptor flag is set: not expecting a token from the acceptor")
	}

	if !isFromAcceptor && expectFromAcceptor {
		return errors.New("expected acceptor flag is not set: expecting a token from the acceptor, not the initiator")
	}

	if flags&FlagSealed != 0 {
		return errors.New("wrap token is confidentiality protected: its payload is encrypted and this type cannot decrypt it, use SecurityLayerSession")
	}

	// Check the filler byte.
	if b[3] != FillerByte {
		return fmt.Errorf("unexpected filler byte: expecting 0xFF, was %s ", hex.EncodeToString(b[3:4]))
	}

	checksumL := binary.BigEndian.Uint16(b[4:6])
	rrc := binary.BigEndian.Uint16(b[6:8])

	// RFC 4121 Section 4.2.5 rotates everything after the header right by RRC octets, and requires that a
	// receiver "be able to interpret all possible rotation count values, including rotation counts greater than
	// the length of the token".
	data := unrotate(b[HdrLen:], int(rrc))

	// Sanity check on the checksum length.
	//
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the checksum cannot be longer than the data.
	if int(checksumL) > len(data) {
		return fmt.Errorf("inconsistent checksum length: %d bytes to parse, checksum length is %d", len(b), checksumL)
	}

	wt.Flags = flags
	wt.EC = checksumL
	wt.RRC = rrc
	wt.SndSeqNum = binary.BigEndian.Uint64(b[8:16])
	wt.Payload = data[:len(data)-int(checksumL)]
	wt.Checksum = data[len(data)-int(checksumL):]

	return nil
}

// NewInitiatorWrapToken builds a new initiator token (acceptor flag will be set to 0) and computes the authenticated checksum.
// Other flags are set to 0, and the RRC and sequence number are initialized to 0.
// Note that in certain circumstances you may need to provide a sequence number that has been defined earlier.
// This is currently not supported.
//
// RFC4121 §6 (RECOMMENDED / NONE): this uses the new format with RC4 and triple DES keys too.
func NewInitiatorWrapToken(payload []byte, key types.EncryptionKey) (*WrapToken, error) {
	encType, err := crypto.GetEType(key.KeyType)
	if err != nil {
		return nil, err
	}

	token := WrapToken{
		Flags: 0x00,
		EC:    uint16(encType.GetHMACBitLength() / 8), //nolint:gosec // G115: a few octets.
		RRC:   0,
		// ASVS v5.0.0-4.1.5 (L3 / PARTIAL): the token is signed, but always has the sequence number zero, so the
		// receiver cannot detect a replay. Use SecurityLayerSession instead.
		//
		// RFC4121 §4.2.1 (MUST / NONE): the number has to increase with every token. It is always zero here.
		SndSeqNum: 0,
		Payload:   payload,
	}

	if err := token.SetChecksum(key, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, err
	}

	return &token, nil
}
