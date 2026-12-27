// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"fmt"
	"io"
	"log"
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/trtype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/pac"
	"github.com/go-krb5/krb5/types"
)

// Reference: https://www.ietf.org/rfc/rfc4120.txt
// Section: 5.3.

// marshalTicket is the wire form of a Ticket: the four fields RFC 4120 Section 5.3 defines, and nothing else.
//
// Ticket itself carries DecryptedEncPart for the convenience of callers, and that field must take no part in the
// encoding in either direction. Marshalling it appends the plaintext, session key and all, to a ticket about to go
// on the wire; unmarshalling into it lets a peer append an element and have it read back as a decrypted part the
// KDC never sealed. Tagging it optional does not keep it out of the SEQUENCE, it only makes it skippable, which is
// why the separation has to be a distinct type. Every other message in this package has the same twin.
//
// ASVS v5.0.0-14.2.6, v5.0.0-15.3.3: Only these fields are ever sent or read, so the session key isn't sent and a peer
// cannot set the decrypted part.
type marshalTicket struct {
	TktVNO int `asn1:"explicit,tag:0"`

	Realm string `asn1:"general,explicit,tag:1"`

	SName types.PrincipalName `asn1:"explicit,tag:2"`

	EncPart types.EncryptedData `asn1:"explicit,tag:3"`
}

// Ticket implements the Kerberos ticket.
type Ticket struct {
	TktVNO int `asn1:"explicit,tag:0"`

	Realm string `asn1:"general,explicit,tag:1"`

	SName types.PrincipalName `asn1:"explicit,tag:2"`

	EncPart types.EncryptedData `asn1:"explicit,tag:3"`

	// Filled in by Decrypt and DecryptEncPart, and deliberately untagged: this type is never handed to the asn1
	// encoder, marshalTicket is. Note that no struct tag would exclude it if it were, this fork having no "-"
	// param, which is what made the previous "optional" tag misleading rather than protective.
	DecryptedEncPart EncTicketPart
}

// EncTicketPart is the encrypted part of the Ticket.
type EncTicketPart struct {
	Flags             asn1.BitString          `asn1:"explicit,tag:0"`
	Key               types.EncryptionKey     `asn1:"explicit,tag:1"`
	CRealm            string                  `asn1:"general,explicit,tag:2"`
	CName             types.PrincipalName     `asn1:"explicit,tag:3"`
	Transited         TransitedEncoding       `asn1:"explicit,tag:4"`
	AuthTime          time.Time               `asn1:"generalized,explicit,tag:5"`
	StartTime         time.Time               `asn1:"generalized,explicit,optional,tag:6"`
	EndTime           time.Time               `asn1:"generalized,explicit,tag:7"`
	RenewTill         time.Time               `asn1:"generalized,explicit,optional,tag:8"`
	CAddr             types.HostAddresses     `asn1:"explicit,optional,tag:9"`
	AuthorizationData types.AuthorizationData `asn1:"explicit,optional,tag:10"`
}

// TransitedEncoding part of the ticket's encrypted part.
type TransitedEncoding struct {
	TRType   int32  `asn1:"explicit,tag:0"`
	Contents []byte `asn1:"explicit,tag:1"`
}

// NewTicket creates a new Ticket instance.
func NewTicket(cname types.PrincipalName, crealm string, sname types.PrincipalName, srealm string, flags asn1.BitString, sktab *keytab.Keytab, eTypeID int32, kvno int, authTime, startTime, endTime, renewTill time.Time) (Ticket, types.EncryptionKey, error) {
	etype, err := crypto.GetEType(eTypeID)
	if err != nil {
		return Ticket{}, types.EncryptionKey{}, krberror.Errorf(err, krberror.EncryptingError, "error getting etype for new ticket")
	}

	// ASVS v5.0.0-11.5.1, v5.0.0-11.6.1: Every ticket has a new random session key.
	sessionKey, err := types.GenerateEncryptionKey(etype)
	if err != nil {
		return Ticket{}, types.EncryptionKey{}, krberror.Errorf(err, krberror.EncryptingError, "error generating session key")
	}

	etp := EncTicketPart{
		Flags:     flags,
		Key:       sessionKey,
		CRealm:    crealm,
		CName:     cname,
		Transited: TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS},
		AuthTime:  authTime,
		StartTime: startTime,
		EndTime:   endTime,
		RenewTill: renewTill,
	}

	b, err := asn1tools.Marshal(etp)
	if err != nil {
		return Ticket{}, types.EncryptionKey{}, krberror.Errorf(err, krberror.EncodingError, "error marshalling ticket encpart")
	}

	b = asn1tools.AddASNAppTag(b, asn1apptag.EncTicketPart)

	skey, _, err := sktab.GetEncryptionKey(sname, srealm, kvno, eTypeID)
	if err != nil {
		return Ticket{}, types.EncryptionKey{}, krberror.Errorf(err, krberror.EncryptingError, "error getting encryption key for new ticket")
	}

	ed, err := crypto.GetEncryptedData(b, skey, keyusage.KDC_REP_TICKET, kvno)
	if err != nil {
		return Ticket{}, types.EncryptionKey{}, krberror.Errorf(err, krberror.EncryptingError, "error encrypting ticket encpart")
	}

	tkt := Ticket{
		TktVNO:  iana.PVNO,
		Realm:   srealm,
		SName:   sname,
		EncPart: ed,
	}

	return tkt, sessionKey, nil
}

// Unmarshal bytes b into a Ticket struct.
//
// The receiver is replaced rather than filled in, so that unmarshalling one ticket over another does not leave the
// previous ticket's decrypted part behind for a caller to read as though it belonged to this one.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (t *Ticket) Unmarshal(b []byte) error {
	var m marshalTicket

	if _, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%d", asn1apptag.Ticket)); err != nil {
		return err
	}

	// ASVS v5.0.0-15.3.3: The value is replaced, so nothing of an earlier ticket is mistaken for part of this one.
	*t = Ticket{
		TktVNO:  m.TktVNO,
		Realm:   m.Realm,
		SName:   m.SName,
		EncPart: m.EncPart,
	}

	return nil
}

// Marshal the Ticket.
func (t *Ticket) Marshal() ([]byte, error) {
	b, err := asn1tools.Marshal(marshalTicket{
		TktVNO:  t.TktVNO,
		Realm:   t.Realm,
		SName:   t.SName,
		EncPart: t.EncPart,
	})
	if err != nil {
		return nil, err
	}

	b = asn1tools.AddASNAppTag(b, asn1apptag.Ticket)

	return b, nil
}

// Unmarshal bytes b into the EncTicketPart struct.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (t *EncTicketPart) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, t, fmt.Sprintf("application,explicit,tag:%d", asn1apptag.EncTicketPart))
	return err
}

// unmarshalTicket returns a ticket from the bytes provided.
func unmarshalTicket(b []byte) (t Ticket, err error) {
	err = t.Unmarshal(b)
	return
}

// UnmarshalTicketsSequence returns a slice of Tickets from a raw ASN1 value.
func unmarshalTicketsSequence(in asn1.RawValue) ([]Ticket, error) {
	// This is a workaround to a asn1 decoding issue in golang - https://github.com/golang/go/issues/17321. It's not pretty I'm afraid
	// We pull out raw values from the larger raw value (that is actually the data of the sequence of raw values) and track our position moving along the data.
	b := in.Bytes
	// Ignore the head of the asn1 stream (1 byte for tag and those for the length) as this is what tells us its a sequence but we're handling it ourselves.
	p := 1 + asn1tools.GetNumberBytesInLengthHeader(in.Bytes)

	var (
		tkts []Ticket
		raw  asn1.RawValue
	)

	// ASVS v5.0.0-1.4.1: The position never passes the end of the data.
	for p < (len(b)) {
		_, err := asn1.UnmarshalWithParams(b[p:], &raw, fmt.Sprintf("application,tag:%d", asn1apptag.Ticket))
		if err != nil {
			return nil, fmt.Errorf("unmarshalling sequence of tickets failed getting length of ticket: %w", err)
		}

		t, err := unmarshalTicket(b[p:])
		if err != nil {
			return nil, fmt.Errorf("unmarshalling sequence of tickets failed: %w", err)
		}

		p += len(raw.FullBytes)

		tkts = append(tkts, t)
	}

	// MarshalTicketSequence(tkts).

	return tkts, nil
}

// MarshalTicketSequence marshals a slice of Tickets returning an ASN1 raw value containing the ticket sequence.
func MarshalTicketSequence(tkts []Ticket) (asn1.RawValue, error) {
	raw := asn1.RawValue{
		Class:      2,
		IsCompound: true,
	}
	if len(tkts) < 1 {
		// There are no tickets to marshal.
		return raw, nil
	}

	var btkts []byte

	for i, t := range tkts {
		b, err := t.Marshal()
		if err != nil {
			return raw, fmt.Errorf("error marshaling ticket number %d in sequence of tickets", i+1)
		}

		btkts = append(btkts, b...)
	}
	// The ASN1 wrapping consists of 2 bytes:
	// 1st byte -> Identifier Octet - In this case an OCTET STRING (ASN TAG
	// 2nd byte -> The length (this will be the size indicated in the input bytes + 2 for the additional bytes we add here.
	// Application Tag:
	// | Byte:       | 8                            | 7                          | 6                                         | 5 | 4 | 3 | 2 | 1             |
	// | Value:      | 0                            | 1                          | 1                                         | From the RFC spec 4120        |
	// | Explanation | Defined by the ASN1 encoding rules for an application tag | A value of 1 indicates a constructed type | The ASN Application tag value |.
	btkts = append(asn1tools.MarshalLengthBytes(len(btkts)), btkts...)
	btkts = append([]byte{byte(32 + asn1.TagSequence)}, btkts...)
	raw.Bytes = btkts
	// If we need to create the full bytes then identifier octet is "context-specific" = 128 + "constructed" + 32 + the wrapping explicit tag (11)
	// fmt.Fprintf(os.Stderr, "mRaw fb: %v\n", raw.FullBytes).
	return raw, nil
}

// DecryptEncPart decrypts the encrypted part of the ticket.
// The sname argument can be used to specify which service principal's key should be used to decrypt the ticket.
// If nil is passed as the sname then the service principal specified within the ticket it used.
//
// ASVS v5.0.0-9.1.3, v5.0.0-9.2.3: A ticket is only accepted when it is encrypted with a key of this service in the
// keytab.
func (t *Ticket) DecryptEncPart(keytab *keytab.Keytab, sname *types.PrincipalName) error {
	if sname == nil {
		sname = &t.SName
	}

	key, _, err := keytab.GetEncryptionKey(*sname, t.Realm, t.EncPart.KVNO, t.EncPart.EType)
	if err != nil {
		return NewKRBError(t.SName, t.Realm, errorcode.KRB_AP_ERR_NOKEY, fmt.Sprintf("Could not get key from keytab: %v", err))
	}

	return t.Decrypt(key)
}

// Decrypt decrypts the encrypted part of the ticket using the key provided.
func (t *Ticket) Decrypt(key types.EncryptionKey) error {
	// ASVS v5.0.0-9.1.1, v5.0.0-11.3.3: The integrity of the ticket is verified before its contents are used.
	//
	// ASVS v5.0.0-9.2.2: The key usage has other messages with the same key fail to decrypt as a ticket.
	b, err := crypto.DecryptEncPart(t.EncPart, key, keyusage.KDC_REP_TICKET)
	if err != nil {
		return fmt.Errorf("error decrypting Ticket EncPart: %w", err)
	}

	var denc EncTicketPart

	err = denc.Unmarshal(b)
	if err != nil {
		return fmt.Errorf("error unmarshalling encrypted part: %w", err)
	}

	t.DecryptedEncPart = denc

	return nil
}

// discardLogger stands in for a nil *log.Logger. Writing to a nil one dereferences its mutex and panics rather
// than discarding, and callers reach here holding whatever service.Settings.Logger returned, which is nil unless
// a logger was configured.
//
// DEFAULT MISS ASVS v5.0.0-16.3.4: Failures should be logged. Without a logger these messages are discarded.
var discardLogger = log.New(io.Discard, "", 0)

// GetPACType returns a Microsoft PAC that has been extracted from the ticket and processed.
func (t *Ticket) GetPACType(keytab *keytab.Keytab, sname *types.PrincipalName, l *log.Logger, opts ...pac.ProcessOption) (bool, pac.PACType, error) {
	if l == nil {
		l = discardLogger
	}

	var isPAC bool

	for _, ad := range t.DecryptedEncPart.AuthorizationData {
		if ad.ADType != adtype.ADIfRelevant {
			continue
		}

		var ad2 types.AuthorizationData

		if err := ad2.Unmarshal(ad.ADData); err != nil {
			// ASVS v5.0.0-16.3.4: Unexpected errors are logged.
			l.Printf("PAC authorization data could not be unmarshaled: %v", err)
			continue
		}

		// AD-IF-RELEVANT is a container: RFC 4120 Section 5.2.6.1 defines its contents as an AuthorizationData
		// sequence, and nothing requires the PAC to be the first element of it. The sequence is therefore
		// scanned rather than indexed, which also means an empty one is simply skipped: a zero length SEQUENCE
		// OF decodes to no elements rather than to an error, so indexing it would read past the end.
		for _, ade := range ad2 {
			if ade.ADType != adtype.ADWin2KPAC {
				continue
			}

			isPAC = true

			var p pac.PACType

			if err := p.Unmarshal(ade.ADData); err != nil {
				return isPAC, p, fmt.Errorf("error unmarshalling PAC: %w", err)
			}

			if sname == nil {
				sname = &t.SName
			}

			key, _, err := keytab.GetEncryptionKey(*sname, t.Realm, t.EncPart.KVNO, t.EncPart.EType)
			if err != nil {
				return isPAC, p, NewKRBError(t.SName, t.Realm, errorcode.KRB_AP_ERR_NOKEY, fmt.Sprintf("Could not get key from keytab: %v", err))
			}

			err = p.ProcessPACInfoBuffers(key, l, opts...)

			return isPAC, p, err
		}
	}

	return isPAC, pac.PACType{}, nil
}

// Valid checks it the ticket is currently valid. Max duration passed endtime passed in as argument.
//
// ASVS v5.0.0-9.2.1: A ticket is only accepted between its start and end times, with the clock skew allowed.
func (t *Ticket) Valid(d time.Duration) (bool, error) {
	// Check for future tickets or invalid tickets.
	time := time.Now().UTC()
	if t.DecryptedEncPart.StartTime.Sub(time) > d || types.IsFlagSet(&t.DecryptedEncPart.Flags, flags.Invalid) {
		return false, NewKRBError(t.SName, t.Realm, errorcode.KRB_AP_ERR_TKT_NYV, "service ticket provided is not yet valid")
	}

	// Check for expired ticket.
	if time.Sub(t.DecryptedEncPart.EndTime) > d {
		return false, NewKRBError(t.SName, t.Realm, errorcode.KRB_AP_ERR_TKT_EXPIRED, "service ticket provided has expired")
	}

	return true, nil
}
