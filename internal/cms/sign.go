// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package cms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// Signer is who signs the content.
type Signer struct {
	// Key signs, and can be in hardware.
	Key crypto.Signer

	// Certificates are that of the key, and then those that lead from it to a trust anchor.
	Certificates []*x509.Certificate
}

// Sign returns a ContentInfo with the content in a SignedData. Without a signer it isn't signed.
//
// RFC5652 §3 (MUST / FULL): SignedData is in a ContentInfo with the type id-signedData.
func Sign(contentType asn1.ObjectIdentifier, content []byte, signer *Signer) ([]byte, error) {
	// RFC5652 §5.2 (MUST / PARTIAL): content without a signer keeps its type and is included, as RFC 8062 has it, rather
	// than being id-data and left out.
	sd := signedData{
		Version:          versionSignedData,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{},
		EncapContentInfo: encapContentInfo{EContentType: contentType, EContent: content},
		SignerInfos:      []signerInfo{},
	}

	if signer != nil {
		info, err := signer.sign(contentType, content)
		if err != nil {
			return nil, err
		}

		sd.DigestAlgorithms = append(sd.DigestAlgorithms, info.DigestAlgorithm)
		sd.SignerInfos = append(sd.SignerInfos, info)
		sd.Certificates = signer.certificates()
	}

	b, err := asn1.Marshal(sd)
	if err != nil {
		return nil, fmt.Errorf("error marshaling the SignedData: %w", err)
	}

	return asn1.Marshal(contentInfo{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: b},
	})
}

// RFC4556 §3.2.1 (MUST / PARTIAL): the certificates of the client are included, except for self-signed ones, which a root
// is. Nothing uses them yet.
func (s *Signer) certificates() asn1.RawValue {
	var b []byte

	for i, cert := range s.Certificates {
		if i > 0 && string(cert.RawIssuer) == string(cert.RawSubject) {
			continue
		}

		b = append(b, cert.Raw...)
	}

	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: b}
}

func (s *Signer) sign(contentType asn1.ObjectIdentifier, content []byte) (info signerInfo, err error) {
	if s.Key == nil || len(s.Certificates) == 0 {
		return info, errors.New("there is no key or certificate to sign with")
	}

	d, algorithm, err := signatureAlgorithm(s.Key.Public())
	if err != nil {
		return info, err
	}

	if public, ok := s.Certificates[0].PublicKey.(interface{ Equal(x crypto.PublicKey) bool }); !ok || !public.Equal(s.Key.Public()) {
		return info, errors.New("the first certificate is not that of the key")
	}

	sid, err := asn1.Marshal(issuerAndSerialNumber{Issuer: asn1.RawValue{FullBytes: s.Certificates[0].RawIssuer}, SerialNumber: s.Certificates[0].SerialNumber})
	if err != nil {
		return info, err
	}

	attrs, err := signedAttributes(contentType, hash(d.hash, content))
	if err != nil {
		return info, err
	}

	// RFC5652 §5.4 (MUST / FULL): the digest is over the attributes with the tag of a SET, rather than that of the field.
	// RFC5652 §5.5 (MUST / FULL): the signature is in an OCTET STRING.
	signature, err := s.Key.Sign(rand.Reader, hash(d.hash, attrs), d.hash)
	if err != nil {
		return info, fmt.Errorf("error signing the content: %w", err)
	}

	// RFC5652 §5.3 (MUST / FULL): the version is 1 for a signer that is identified by issuer and serial number, and the
	// attributes are in DER and include the content type and the digest.
	// RFC5652 §5.3 (MAY / FULL): a signer is always identified by issuer and serial number.
	// RFC5652 §5.3 (SHOULD / FULL): the digest algorithm is among those of the SignedData.
	return signerInfo{
		Version:            versionIssuerAndSerialNumber,
		SID:                asn1.RawValue{FullBytes: sid},
		DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: d.oid},
		SignedAttrs:        asn1.RawValue{FullBytes: retag(attrs, asn1.ClassContextSpecific<<6|0x20)},
		SignatureAlgorithm: algorithm,
		Signature:          signature,
	}, nil
}

// RFC5652 §10.1.2 (INFO / FULL): RSA and ECDSA have the identifiers that are usual in CMS.
// RFC5349 §3 (MUST / FULL): a key for ECDSA signs with the hash that is as strong as its curve.
func signatureAlgorithm(public crypto.PublicKey) (digest, pkix.AlgorithmIdentifier, error) {
	switch key := public.(type) {
	case *rsa.PublicKey:
		return digests[0], pkix.AlgorithmIdentifier{Algorithm: oidRSA, Parameters: asn1.NullRawValue}, nil
	case *ecdsa.PublicKey:
		d := digests[0]

		switch size := key.Curve.Params().BitSize; {
		case size > 384:
			d = digests[2]
		case size > 256:
			d = digests[1]
		}

		return d, pkix.AlgorithmIdentifier{Algorithm: d.ecdsa}, nil
	default:
		return digest{}, pkix.AlgorithmIdentifier{}, fmt.Errorf("a key of type %T can't sign, only RSA and ECDSA can", public)
	}
}

func signedAttributes(contentType asn1.ObjectIdentifier, sum []byte) ([]byte, error) {
	ct, err := asn1.Marshal(contentType)
	if err != nil {
		return nil, err
	}

	md, err := asn1.Marshal(sum)
	if err != nil {
		return nil, err
	}

	// RFC5652 §11.1 (MUST / FULL): the content type is a signed attribute with one value.
	// RFC5652 §11.2 (MUST / FULL): the message digest is a signed attribute with one value.
	return asn1.MarshalWithParams([]attribute{
		{Type: oidContentType, Values: []asn1.RawValue{{FullBytes: ct}}},
		{Type: oidMessageDigest, Values: []asn1.RawValue{{FullBytes: md}}},
	}, "set")
}

func hash(h crypto.Hash, b []byte) []byte {
	d := h.New()
	d.Write(b)

	return d.Sum(nil)
}

func retag(b []byte, tag byte) []byte {
	return append([]byte{tag}, b[1:]...)
}
