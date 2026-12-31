// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// ChecksumLgthError reports a checksum whose Lgth field declares a Bnd width other than the 16 RFC 4121 Section
// 4.1.1 fixes. Lgth is the width of Bnd, so any other value moves Flags and every field after it: the layout
// cannot be interpreted at all, not merely its Bnd. Reading the documented offsets anyway would report whatever
// happened to sit there as though it were the real Flags.
type ChecksumLgthError struct {
	Lgth uint32
}

// Error describes the offending length.
func (e ChecksumLgthError) Error() string {
	return fmt.Sprintf("declares a Bnd length of %d rather than %d", e.Lgth, ChecksumBndLgth)
}

// AuthenticatorChecksum is the GSS-API authenticator checksum of RFC 4121 Section 4.1.1, carried in the AP_REQ
// authenticator under checksum type chksumtype.GSSAPI. It conveys the context establishment flags, the channel
// bindings hash, and optionally a delegated credential.
//
//	Octet          Field   Meaning
//	0..3           Lgth    octets in Bnd; always ChecksumBndLgth
//	4..19          Bnd     MD5 of the RFC 1964 Section 1.1.1 channel bindings structure
//	20..23         Flags   context establishment flags, little-endian
//	24..25         DlgOpt  ChecksumDlgOpt; present if and only if GSS_C_DELEG_FLAG is set
//	26..27         Dlgth   length of Deleg; present if and only if GSS_C_DELEG_FLAG is set
//	28..28+Dlgth   Deleg   a KRB_CRED message
//	trailing       Exts    extensions
//
// Every integer is little-endian.
type AuthenticatorChecksum struct {
	// Bnd is the channel bindings hash. Sixteen zero bytes mean no channel bindings.
	Bnd [16]byte

	// Flags are the context establishment flags. GSS_C_DELEG_FLAG is derived from Deleg by Marshal.
	Flags uint32

	// Deleg is a marshaled KRB_CRED, or nil when no credential is delegated.
	Deleg []byte

	// Exts is carried verbatim and never interpreted. RFC 4121 Section 4.1.1 requires that acceptors which do not
	// understand the extensions ignore any octets past Deleg, so they are preserved rather than rejected.
	//
	// RFC6542 §3.1 (MUST / NONE): there must be no more than one extension of a type. They are neither parsed nor
	// checked.
	Exts []byte
}

// Delegated reports whether GSS_C_DELEG_FLAG is set in Flags.
func (c *AuthenticatorChecksum) Delegated() bool {
	return c.Flags&ContextFlagDeleg != 0
}

// Mutual reports whether GSS_C_MUTUAL_FLAG is set in Flags, which is how RFC 4121 Section 4.1.1.1 has an initiator
// ask to be told who it is talking to.
//
// This is the request an acceptor can trust: the checksum sits inside the authenticator, which is encrypted under
// the ticket's session key, so only the initiator could have set it. The MUTUAL-REQUIRED AP option of RFC 4120
// Section 5.5.1 carries the same request in the clear, where anyone on the path can add or strip it.
func (c *AuthenticatorChecksum) Mutual() bool {
	return c.Flags&ContextFlagMutual != 0
}

// Marshal returns the checksum in the RFC 4121 Section 4.1.1 layout.
//
// The delegation flag is derived from Deleg rather than trusted from Flags: a non-empty Deleg sets it, and the flag
// set with an empty Deleg returns ErrDelegationMissing. That is the malformed checksum this type exists to make
// unrepresentable. Clearing the flag instead would be a silent downgrade the caller could not observe.
//
// Flags outside the set RFC 4121 Section 4.1.1.1 permits are cleared, as that section requires of senders. See
// checksumFlagMask for which survive and why clearing them costs a caller nothing.
func (c *AuthenticatorChecksum) Marshal() ([]byte, error) {
	// RFC8062 §6 (MUST / NONE): ContextFlagAnon is cleared without an error, and the token is made with the identity of
	// the client, where an initiator that asked for anonymity must not send one.
	//
	// RFC4121 §4.1.1.1 (MUST / FULL): flags that aren't defined are cleared, other than those reserved for vendors.
	flags := c.Flags & checksumFlagMask

	switch {
	// ASVS v5.0.0-1.4.2 (L2 / FULL): the length is checked before it is converted to 16 bits.
	// ASVS v5.0.0-2.2.1 (L1 / FULL): a credential that is too long is refused.
	case len(c.Deleg) > ChecksumMaxDelegLen:
		return nil, fmt.Errorf("%w: %d octets exceeds the %d octet interoperable maximum",
			ErrDelegationTooLarge, len(c.Deleg), ChecksumMaxDelegLen)
	case len(c.Deleg) > 0:
		flags |= ContextFlagDeleg
	case flags&ContextFlagDeleg != 0:
		return nil, fmt.Errorf("%w: RFC 4121 Section 4.1.1 makes DlgOpt, Dlgth and Deleg present if and only if GSS_C_DELEG_FLAG is set", ErrDelegationMissing)
	}

	n := ChecksumMinLen
	if len(c.Deleg) > 0 {
		n = ChecksumDelegMinLen + len(c.Deleg)
	}

	// RFC4121 §4.1.1 (MUST / FULL): the fields have this layout, and those for delegation are only there with the flag.
	// RFC1964 §1.1.1 (MUST / FULL): the fields have this layout, and those for delegation are only there with the flag.
	b := make([]byte, n, n+len(c.Exts))

	binary.LittleEndian.PutUint32(b[:4], ChecksumBndLgth)
	copy(b[4:20], c.Bnd[:])
	binary.LittleEndian.PutUint32(b[20:24], flags)

	if len(c.Deleg) > 0 {
		binary.LittleEndian.PutUint16(b[24:26], ChecksumDlgOpt)
		//nolint:gosec // G115: len(c.Deleg) is bounded by ChecksumMaxDelegLen in the switch above.
		binary.LittleEndian.PutUint16(b[26:28], uint16(len(c.Deleg)))
		copy(b[ChecksumDelegMinLen:], c.Deleg)
	}

	return append(b, c.Exts...), nil
}

// Unmarshal parses the checksum, resetting the receiver first.
//
// Its strictness is deliberately asymmetric. A checksum too short to hold Lgth, Bnd and Flags leaves the receiver
// zeroed and returns no error, because acceptors parse every checksum in order to discover whether delegation is
// claimed and parsing more often must not reject more often: whether an uninterpretable checksum matters is the
// caller's decision, not this parser's. Once the checksum is long enough and claims delegation, every defect in the
// delegation fields is an error.
//
// ASVS v5.0.0-1.4.1 (L2 / FULL): every length is checked against the data before it is used.
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to these fixed fields, and what follows them is kept but not
// read.
func (c *AuthenticatorChecksum) Unmarshal(b []byte) error {
	*c = AuthenticatorChecksum{}

	if len(b) < ChecksumMinLen {
		return nil
	}

	// ASVS v5.0.0-2.2.1 (L1 / FULL): another length is refused, since the fields after it would then be misread.
	if lgth := binary.LittleEndian.Uint32(b[:4]); lgth != ChecksumBndLgth {
		return ChecksumLgthError{Lgth: lgth}
	}

	copy(c.Bnd[:], b[4:20])
	// RFC4121 §4.1.1.1 (MUST / FULL): flags that aren't known are kept but ignored.
	c.Flags = binary.LittleEndian.Uint32(b[20:24])

	rest := b[ChecksumMinLen:]

	if c.Delegated() {
		if len(b) < ChecksumDelegMinLen {
			return fmt.Errorf("%w: %d octets is too short to carry the delegation fields", ErrDelegationMalformed, len(b))
		}

		if opt := binary.LittleEndian.Uint16(b[24:26]); opt != ChecksumDlgOpt {
			return fmt.Errorf("%w: carries delegation option identifier %d rather than %d",
				ErrDelegationMalformed, opt, ChecksumDlgOpt)
		}

		dlgth := int(binary.LittleEndian.Uint16(b[26:28]))
		// ASVS v5.0.0-1.4.1 (L2 / FULL): the credential cannot extend beyond the data.
		if ChecksumDelegMinLen+dlgth > len(b) {
			return fmt.Errorf("%w: declares a Deleg length of %d with only %d octets remaining",
				ErrDelegationMalformed, dlgth, len(b)-ChecksumDelegMinLen)
		}

		c.Deleg = bytes.Clone(b[ChecksumDelegMinLen : ChecksumDelegMinLen+dlgth]) //nolint:gosec // G602: the length is checked above.
		rest = b[ChecksumDelegMinLen+dlgth:]
	}

	// RFC4121 §4.1.1 (MUST / FULL): extensions are ignored. They are only kept for the caller.
	if len(rest) > 0 {
		c.Exts = bytes.Clone(rest)
	}

	return nil
}
