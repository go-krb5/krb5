// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package cms

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
)

// SignedData is content that may be signed. Nothing of it can be trusted before Verify has returned the certificate of
// the signer, and that certificate has been verified.
type SignedData struct {
	ContentType asn1.ObjectIdentifier
	Content     []byte

	// Certificates are those that came with the content, in any order.
	Certificates []*x509.Certificate

	signers []signerInfo
}

// Parse decodes a ContentInfo with a SignedData.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to fixed types.
func Parse(b []byte) (*SignedData, error) {
	var (
		info contentInfo
		sd   signedData
	)

	if err := unmarshal(b, &info); err != nil {
		return nil, err
	}

	// RFC5652 §3 (MUST / FULL): another content type is refused.
	if !info.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("%w: the content type is %s", errMalformed, info.ContentType)
	}

	if err := unmarshal(info.Content.Bytes, &sd); err != nil {
		return nil, err
	}

	s := &SignedData{ContentType: sd.EncapContentInfo.EContentType, Content: sd.EncapContentInfo.EContent, signers: sd.SignerInfos}

	// RFC5652 §10.2.2 (SHOULD / FULL): anything other than an X.509 certificate is skipped.
	// RFC5652 §5.1 (MAY / PARTIAL): any number of certificates is accepted. CRLs in the message are ignored, and a digest
	// algorithm that isn't among those of the SignedData is not an error.
	for rest := sd.Certificates.Bytes; len(rest) > 0; {
		var raw asn1.RawValue

		next, err := asn1.Unmarshal(rest, &raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errMalformed, err)
		}

		rest = next

		if raw.Class != asn1.ClassUniversal {
			continue
		}

		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errMalformed, err)
		}

		s.Certificates = append(s.Certificates, cert)
	}

	return s, nil
}

// Verify returns the certificate whose key has signed the content. It is one of those that came with the content, or one
// of the known ones. Whether to trust it is up to the caller.
//
// RFC4556 §3.2.4 (MUST / PARTIAL): the signature is verified as RFC 5652 has it. Nothing uses it yet.
func (s *SignedData) Verify(allowSHA1 bool, known ...*x509.Certificate) (*x509.Certificate, error) {
	if len(s.signers) == 0 {
		return nil, ErrUnsigned
	}

	// RFC4556 §3.2.3.1 (MUST / PARTIAL): there is a single signer. Nothing uses it yet.
	if len(s.signers) > 1 {
		return nil, fmt.Errorf("%w: it has %d signers", errMalformed, len(s.signers))
	}

	info := s.signers[0]

	// RFC5652 §5.6 (MAY / FULL): the key is that of a certificate, which the caller validates.
	cert, err := info.certificate(slices.Concat(known, s.Certificates))
	if err != nil {
		return nil, err
	}

	d, algorithm, err := info.algorithm()
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-11.4.3 (L2 / PARTIAL): a hash without collision resistance is refused, unless it is allowed.
	if d.hash == crypto.SHA1 && !allowSHA1 {
		return nil, ErrSHA1
	}

	attrs, err := info.attributes(s.ContentType, hash(d.hash, s.Content))
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the signature is over the attributes, which have the digest and type of the content.
	if err = cert.CheckSignature(algorithm, attrs, info.Signature); err != nil {
		return nil, fmt.Errorf("the signature of the content is invalid: %w", err)
	}

	return cert, nil
}

// RFC5652 §5.3 (MUST / FULL): a signer can be identified by issuer and serial number, or by the identifier of its key.
// RFC5652 §5.1 (MUST / FULL): a SignerInfo with another version is refused with an error.
func (i *signerInfo) certificate(certs []*x509.Certificate) (*x509.Certificate, error) {
	var matches func(cert *x509.Certificate) bool

	switch {
	case i.Version == versionIssuerAndSerialNumber && i.SID.Class == asn1.ClassUniversal:
		var id issuerAndSerialNumber

		if err := unmarshal(i.SID.FullBytes, &id); err != nil {
			return nil, err
		}

		matches = func(cert *x509.Certificate) bool {
			return bytes.Equal(cert.RawIssuer, id.Issuer.FullBytes) && cert.SerialNumber.Cmp(id.SerialNumber) == 0
		}
	case i.Version == versionSubjectKeyIdentifier && i.SID.Class == asn1.ClassContextSpecific && i.SID.Tag == 0:
		matches = func(cert *x509.Certificate) bool {
			return len(cert.SubjectKeyId) > 0 && bytes.Equal(cert.SubjectKeyId, i.SID.Bytes)
		}
	default:
		return nil, fmt.Errorf("%w: the signer has version %d, which does not go with how it is identified", errMalformed, i.Version)
	}

	for _, cert := range certs {
		if matches(cert) {
			return cert, nil
		}
	}

	return nil, errors.New("the certificate of the signer is missing")
}

// RFC5652 §5.1 (MUST / FULL): a signature algorithm that isn't implemented is refused with an error.
func (i *signerInfo) algorithm() (digest, x509.SignatureAlgorithm, error) {
	for _, d := range digests {
		if !i.DigestAlgorithm.Algorithm.Equal(d.oid) {
			continue
		}

		switch id := i.SignatureAlgorithm.Algorithm; {
		case id.Equal(oidRSA), id.Equal(d.rsa):
			return d, d.withRSA, nil
		case id.Equal(d.ecdsa):
			return d, d.withECDSA, nil
		}
	}

	return digest{}, x509.UnknownSignatureAlgorithm, fmt.Errorf("the signature algorithm %s with the digest %s is not supported", i.SignatureAlgorithm.Algorithm, i.DigestAlgorithm.Algorithm)
}

// Returns the attributes as they are signed.
func (i *signerInfo) attributes(contentType asn1.ObjectIdentifier, sum []byte) ([]byte, error) {
	// RFC5652 §5.3 (MUST / FULL): a signature without signed attributes is refused, as the content is never id-data.
	if len(i.SignedAttrs.FullBytes) == 0 {
		return nil, fmt.Errorf("%w: it has no signed attributes", errMalformed)
	}

	signed := retag(i.SignedAttrs.FullBytes, asn1.TagSet|0x20)

	var attrs []attribute

	if rest, err := asn1.UnmarshalWithParams(signed, &attrs, "set"); err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("%w: its signed attributes can't be read", errMalformed)
	}

	var (
		ct asn1.ObjectIdentifier
		md []byte
	)

	// RFC5652 §5.6 (MUST / FULL): the digest is calculated here and has to be that of the attribute. The type of the
	// content has to be that of the attribute as well.
	// RFC5652 §11.1 (MUST / FULL): the attribute has to be there once, with one value.
	// RFC5652 §11.2 (MUST / FULL): the attribute has to be there once, with one value.
	if err := single(attrs, oidContentType, &ct); err != nil {
		return nil, err
	}

	if err := single(attrs, oidMessageDigest, &md); err != nil {
		return nil, err
	}

	if !ct.Equal(contentType) {
		return nil, fmt.Errorf("the signature is for content of type %s rather than %s", ct, contentType)
	}

	if subtle.ConstantTimeCompare(md, sum) != 1 {
		return nil, errors.New("the content is not what was signed")
	}

	return signed, nil
}

func single(attrs []attribute, id asn1.ObjectIdentifier, v any) error {
	var found []asn1.RawValue

	for _, a := range attrs {
		if !a.Type.Equal(id) {
			continue
		}

		if found != nil || len(a.Values) != 1 {
			return fmt.Errorf("%w: the signed attribute %s has more or less than one value", errMalformed, id)
		}

		found = a.Values
	}

	if found == nil {
		return fmt.Errorf("%w: the signed attribute %s is missing", errMalformed, id)
	}

	return unmarshal(found[0].FullBytes, v)
}

func unmarshal(b []byte, v any) error {
	rest, err := asn1.Unmarshal(b, v)
	if err != nil {
		return fmt.Errorf("%w: %w", errMalformed, err)
	}

	if len(rest) > 0 {
		return fmt.Errorf("%w: there are %d octets after it", errMalformed, len(rest))
	}

	return nil
}
