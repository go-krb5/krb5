// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/go-krb5/x/rpc/mstypes"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

// PACType implements: https://msdn.microsoft.com/en-us/library/cc237950.aspx
//
// MS-PAC §2.3 (INFO / FULL): the header and the array of buffers behind it are decoded.
// MS-PAC §2.14 (INFO / NONE): a buffer with the attributes of the PAC is ignored, so whether the client asked for the
// PAC is not known.
// MS-PAC §2.15 (INFO / NONE): a buffer with the SID of the requestor is ignored, so it is not available to the
// application.
// MS-PAC §2.16 (INFO / NONE): a buffer with the GUID of the requestor is ignored, so it is not available to the
// application.
type PACType struct {
	CBuffers           uint32
	Version            uint32
	Buffers            []InfoBuffer
	Data               []byte
	KerbValidationInfo *KerbValidationInfo
	CredentialsInfo    *CredentialsInfo
	ServerChecksum     *SignatureData
	KDCChecksum        *SignatureData
	ClientInfo         *ClientInfo
	S4UDelegationInfo  *S4UDelegationInfo
	UPNDNSInfo         *UPNDNSInfo
	ClientClaimsInfo   *ClientClaimsInfo
	DeviceInfo         *DeviceInfo
	DeviceClaimsInfo   *DeviceClaimsInfo
	ZeroSigData        []byte
}

// InfoBuffer implements the PAC Info Buffer: https://msdn.microsoft.com/en-us/library/cc237954.aspx
type InfoBuffer struct {
	ULType       uint32 // A 32-bit unsigned integer in little-endian format that describes the type of data present in the buffer contained at Offset.
	CBBufferSize uint32 // A 32-bit unsigned integer in little-endian format that contains the size, in bytes, of the buffer in the PAC located at Offset.
	Offset       uint64 // A 64-bit unsigned integer in little-endian format that contains the offset to the beginning of the buffer, in bytes, from the beginning of the PACTYPE structure. The data offset MUST be a multiple of eight. The following sections specify the format of each type of element.
}

// ASVS v5.0.0-1.4.1 (L2 / FULL): a buffer has to lie within the data.
// ASVS v5.0.0-1.4.2 (L2 / FULL): the size is subtracted rather than added, so the check cannot overflow.
func (i InfoBuffer) bounds(n int) (start, end int, ok bool) {
	if n < 0 || i.Offset > uint64(n) || uint64(i.CBBufferSize) > uint64(n)-i.Offset {
		return 0, 0, false
	}

	return int(i.Offset), int(i.Offset) + int(i.CBBufferSize), true //nolint:gosec // G115: checked above.
}

func (i InfoBuffer) outsideErr(n, index int) error {
	return fmt.Errorf("PAC info buffer %d of type %d lies outside the PAC: offset %d, size %d, PAC is %d bytes",
		index, i.ULType, i.Offset, i.CBBufferSize, n)
}

// Unmarshal bytes into the PACType struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (pac *PACType) Unmarshal(b []byte) (err error) {
	pac.Data = b
	zb := make([]byte, len(b))
	copy(zb, b)
	pac.ZeroSigData = zb
	r := mstypes.NewReader(bytes.NewReader(b))

	pac.CBuffers, err = r.Uint32()
	if err != nil {
		return err
	}

	// MS-PAC §2.3 (MUST / NONE): a version other than zero is accepted.
	pac.Version, err = r.Uint32()
	if err != nil {
		return err
	}

	// ASVS v5.0.0-1.4.2 (L2 / FULL): the numbers are compared as signed 64-bit ones, so neither is changed by a
	// conversion.
	// ASVS v5.0.0-15.2.2 (L2 / FULL): memory is only allocated for as many buffers as the data can hold.
	if maxBuffers := (len(b) - pacHeaderLen) / infoBufferLen; int64(pac.CBuffers) > int64(maxBuffers) {
		return fmt.Errorf("PAC declares %d info buffers, which %d bytes cannot hold: at most %d fit",
			pac.CBuffers, len(b), maxBuffers)
	}

	buf := make([]InfoBuffer, pac.CBuffers)
	for i := range buf {
		buf[i].ULType, err = r.Uint32()
		if err != nil {
			return
		}

		buf[i].CBBufferSize, err = r.Uint32()
		if err != nil {
			return
		}

		buf[i].Offset, err = r.Uint64()
		if err != nil {
			return
		}

		// ASVS v5.0.0-1.4.1 (L2 / FULL): every buffer is checked to be within the data.
		// ASVS v5.0.0-2.2.1 (L1 / FULL): a PAC with a buffer outside of it is refused.
		// MS-PAC §2 (INFO / NONE): buffers which overlap are accepted.
		// MS-PAC §2.3 (MUST / NONE): a buffer which is not on an 8-byte boundary is accepted.
		// MS-PAC §2.4 (MUST / NONE): an offset which is not a multiple of eight is accepted.
		if _, _, ok := buf[i].bounds(len(b)); !ok {
			return buf[i].outsideErr(len(b), i)
		}
	}

	pac.Buffers = buf

	return nil
}

// ProcessOption configures ProcessPACInfoBuffers.
type ProcessOption func(*processOptions)

type processOptions struct {
	allowMissingLogonInfo bool
	client                *ticketClient
}

type ticketClient struct {
	name     types.PrincipalName
	realm    string
	authTime time.Time
}

// VerifyClient compares the client information of the PAC with the name, the realm and the authentication time of the
// client in the ticket that has the PAC. Without it only the presence of that information is checked.
// messages.Ticket.GetPACType gives this option.
//
// MS-PAC Section 2.7 has the information "used to verify that the PAC corresponds to the client of the ticket".
//
// The name can have the realm after an "@", as MS-SFU Section 3.2.5.1.1 describes for tickets of other realms.
//
// MS-PAC §2.7 (INFO / PARTIAL): the client isn't compared unless this is given. Ticket.GetPACType always gives it, but
// code that calls ProcessPACInfoBuffers itself has to do so.
// ASVS v5.0.0-2.2.3 (L2 / PARTIAL): without this, a PAC that isn't of the client in the ticket is accepted.
func VerifyClient(name types.PrincipalName, realm string, authTime time.Time) ProcessOption {
	return func(o *processOptions) {
		o.client = &ticketClient{name: name, realm: realm, authTime: authTime}
	}
}

// AllowMissingLogonInfo accepts a PAC that carries no logon information (KERB_VALIDATION_INFO) buffer. Without it such
// a PAC is refused.
//
// This is an interoperability option, not part of the specification. MS-PAC Section 2.4 requires the buffer: "PAC
// structures MUST contain one buffer of this type", https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/3341cfa2-6ef5-42e0-b7bc-4544884bf399
//
// MIT krb5 KDCs from release 1.20 issue a PAC in every ticket with the client information, the checksums and no logon
// information, so a service that decodes PACs refuses every ticket from such a realm unless this is set. A PAC
// accepted this way has a nil KerbValidationInfo.
//
// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): a PAC without logon information is refused unless this is given. An application
// which gives it accepts one without the groups of the user.
// MS-PAC §2.4 (MUST / NONE): with this option, which is off by default, a PAC without logon information is accepted.
func AllowMissingLogonInfo() ProcessOption {
	return func(o *processOptions) {
		o.allowMissingLogonInfo = true
	}
}

// ProcessPACInfoBuffers processes the PAC Info Buffers.
//
// Reference: https://msdn.microsoft.com/en-us/library/cc237954.aspx
func (pac *PACType) ProcessPACInfoBuffers(key types.EncryptionKey, l *log.Logger, opts ...ProcessOption) error { //nolint:gocyclo // One case per buffer type, unchanged by the options.
	var o processOptions

	for _, opt := range opts {
		opt(&o)
	}

	if l == nil {
		l = discardLogger
	}

	if len(pac.ZeroSigData) != len(pac.Data) {
		return fmt.Errorf("PAC signature scratch buffer is %d bytes and the PAC is %d bytes; they must be the same length",
			len(pac.ZeroSigData), len(pac.Data))
	}

	for i, buf := range pac.Buffers {
		start, end, ok := buf.bounds(len(pac.Data))
		if !ok {
			return buf.outsideErr(len(pac.Data), i)
		}

		p := make([]byte, buf.CBBufferSize)
		copy(p, pac.Data[start:end])

		// MS-PAC §2.4 (MUST / FULL): a type that is not known is ignored. Among these are the ticket and extended KDC
		// checksums, the attributes, and the SID and GUID of the requestor.
		// MS-PAC §2.4 (MUST / FULL): only the first buffer of a type is used.
		switch buf.ULType {
		case infoTypeKerbValidationInfo:
			if pac.KerbValidationInfo != nil {
				continue
			}

			var k KerbValidationInfo

			err := k.Unmarshal(p)
			if err != nil {
				return fmt.Errorf("error processing KerbValidationInfo: %w", err)
			}

			pac.KerbValidationInfo = &k
		// MS-PAC §2.6 (INFO / NONE): the credentials for other protocols are skipped and not given to the client, since
		// there is no PKINIT.
		case infoTypeCredentials:
			// Currently PAC parsing is only useful on the service side in krb5
			// The CredentialsInfo are only useful when krb5 has implemented RFC4556 and only applied on the client side.
			// Skipping CredentialsInfo - will be revisited under RFC4556 implementation.
			continue
			// if pac.CredentialsInfo != nil {
			//	//Must ignore subsequent buffers of this type
			//	continue
			//}
			// var k CredentialsInfo
			// err := k.Unmarshal(p, key) // The encryption key used is the AS reply key only available to the client.
			// if err != nil {
			//	return fmt.Errorf("error processing CredentialsInfo: %w", err)
			//}
			// pac.CredentialsInfo = &k.
		case infoTypePACServerSignatureData:
			if pac.ServerChecksum != nil {
				continue
			}

			var k SignatureData

			zb, err := k.Unmarshal(p)
			copy(pac.ZeroSigData[start:end], zb)

			if err != nil {
				return fmt.Errorf("error processing ServerChecksum: %w", err)
			}

			pac.ServerChecksum = &k
		case infoTypePACKDCSignatureData:
			if pac.KDCChecksum != nil {
				continue
			}

			var k SignatureData

			zb, err := k.Unmarshal(p)
			copy(pac.ZeroSigData[start:end], zb)

			if err != nil {
				return fmt.Errorf("error processing KDCChecksum: %w", err)
			}

			pac.KDCChecksum = &k
		case infoTypePACClientInfo:
			if pac.ClientInfo != nil {
				continue
			}

			var k ClientInfo

			err := k.Unmarshal(p)
			if err != nil {
				return fmt.Errorf("error processing ClientInfo: %w", err)
			}

			pac.ClientInfo = &k
		case infoTypeS4UDelegationInfo:
			if pac.S4UDelegationInfo != nil {
				continue
			}

			var k S4UDelegationInfo

			err := k.Unmarshal(p)
			if err != nil {
				// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): the failure is only logged if a logger is given.
				// ASVS v5.0.0-16.5.3 (L2 / PARTIAL): a failure isn't returned, so the PAC is accepted without the
				// services that the user was delegated through. The same goes for the buffers with names, claims and
				// the device.
				// MS-PAC §2.9 (INFO / NONE): delegation information that cannot be read is dropped, so the ticket looks
				// as if it was not delegated.
				l.Printf("could not process S4U_DelegationInfo: %v", err)
				continue
			}

			pac.S4UDelegationInfo = &k
		case infoTypeUPNDNSInfo:
			if pac.UPNDNSInfo != nil {
				// Must ignore subsequent buffers of this type.
				continue
			}

			var k UPNDNSInfo

			err := k.Unmarshal(p)
			if err != nil {
				// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): the failure is only logged if a logger is given.
				l.Printf("could not process UPN_DNSInfo: %v", err)
				continue
			}

			pac.UPNDNSInfo = &k
		case infoTypePACClientClaimsInfo:
			if pac.ClientClaimsInfo != nil || len(p) < 1 {
				// Must ignore subsequent buffers of this type.
				continue
			}

			var k ClientClaimsInfo

			err := k.Unmarshal(p)
			if err != nil {
				// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): the failure is only logged if a logger is given.
				l.Printf("could not process ClientClaimsInfo: %v", err)
				continue
			}

			pac.ClientClaimsInfo = &k
		case infoTypePACDeviceInfo:
			if pac.DeviceInfo != nil {
				// Must ignore subsequent buffers of this type.
				continue
			}

			var k DeviceInfo

			err := k.Unmarshal(p)
			if err != nil {
				// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): the failure is only logged if a logger is given.
				l.Printf("could not process DeviceInfo: %v", err)
				continue
			}

			pac.DeviceInfo = &k
		case infoTypePACDeviceClaimsInfo:
			if pac.DeviceClaimsInfo != nil {
				// Must ignore subsequent buffers of this type.
				continue
			}

			var k DeviceClaimsInfo

			err := k.Unmarshal(p)
			if err != nil {
				// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): the failure is only logged if a logger is given.
				l.Printf("could not process DeviceClaimsInfo: %v", err)
				continue
			}

			pac.DeviceClaimsInfo = &k
		}
	}

	// ASVS v5.0.0-16.5.3 (L2 / FULL): a PAC that doesn't verify is an error, although its fields have been filled in by
	// then.
	if ok, err := pac.verify(key, o); !ok {
		return err
	}

	return nil
}

// ASVS v5.0.0-6.8.2 (L2 / PARTIAL): the signature with the key of the service has to be present and valid. That of the
// KDC only has to be present, as only the KDC can verify it, so any service with the same key could have made the PAC.
func (pac *PACType) verify(key types.EncryptionKey, o processOptions) (bool, error) {
	// Interoperability with MIT krb5 1.20 and later when allowed, not MS-PAC Section 2.4, which requires the buffer:
	// https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/3341cfa2-6ef5-42e0-b7bc-4544884bf399
	//
	// MS-PAC §2.4 (MUST / FULL): there has to be a buffer with the logon information, unless AllowMissingLogonInfo is
	// used.
	if pac.KerbValidationInfo == nil && !o.allowMissingLogonInfo {
		return false, errors.New("PAC Info Buffers does not contain a KerbValidationInfo")
	}

	// MS-PAC §2.4 (MUST / FULL): there has to be a buffer with the server checksum.
	if pac.ServerChecksum == nil {
		return false, errors.New("PAC Info Buffers does not contain a ServerChecksum")
	}

	// MS-PAC §2.4 (MUST / FULL): there has to be a buffer with the KDC checksum.
	// MS-PAC §2.8.5 (INFO / NONE): the KDC signature only has to be there. It is not verified, as only the KDC has the
	// key.
	if pac.KDCChecksum == nil {
		return false, errors.New("PAC Info Buffers does not contain a KDCChecksum")
	}

	// MS-PAC §2.4 (MUST / FULL): there has to be a buffer with the client information.
	// MS-PAC §2.4 (MUST / NONE): there should also be a buffer with the SID of the requestor. A PAC without it is
	// accepted, since the KDC removes it from service tickets (MS-KILE §3.3.5.7.9).
	if pac.ClientInfo == nil {
		return false, errors.New("PAC Info Buffers does not contain a ClientInfo")
	}

	// MS-PAC §2.8.4 (MUST / PARTIAL): the signature type has to be registered, but is not limited to those of MS-PAC
	// §2.8.
	signatureType := int32(pac.ServerChecksum.SignatureType) //nolint:gosec // G115: the same 32 bits, which MS-PAC has as a signed number.

	etype, err := crypto.GetChecksumEType(signatureType)
	if err != nil {
		return false, err
	}

	want, err := crypto.GetEType(key.KeyType)
	if err != nil {
		return false, fmt.Errorf("could not get the encryption type of the key for the server checksum of the PAC: %w", err)
	}

	// ASVS v5.0.0-9.1.2 (L1 / FULL): the type of the checksum has to be the one of the key, so the PAC can't choose a
	// weaker one.
	//
	// MS-PAC §2.8.4 (INFO / FULL): the signature type has to be the one of the key. The exception for DES keys doesn't
	// apply, as DES is not supported.
	// RFC3961 §4 (INFO / FULL): the checksum type has to be the one that is associated with the key.
	if signatureType != want.GetHashID() {
		return false, fmt.Errorf("the server checksum of the PAC has the type %d, but the key needs %d", signatureType, want.GetHashID())
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the signature is verified before the PAC is used.
	// MS-PAC §2.8.4 (INFO / FULL): the server signature is verified with the key of the service over the whole PAC,
	// with only the signatures of the server and the KDC zeroed.
	// MS-PAC §2.8.4 (MUST / FULL): the key usage number is KERB_NON_KERB_CKSUM_SALT.
	// MS-KILE §3.1.5.9 (INFO / FULL): this key usage number is used for data outside of Kerberos, as is 16.
	// MS-PAC §4.1.1 (INFO / FULL): a PAC whose server signature is not valid is refused.
	if ok := etype.VerifyChecksum(key.KeyValue,
		pac.ZeroSigData,
		pac.ServerChecksum.Signature,
		keyusage.KERB_NON_KERB_CKSUM_SALT); !ok {
		return false, errors.New("PAC service checksum verification failed")
	}

	if o.client != nil {
		if err = pac.ClientInfo.verify(o.client); err != nil {
			return false, err
		}
	}

	return true, nil
}
