// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"time"

	krbasn1 "github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/types"
)

// Policy is what the client accepts from the KDC.
type Policy struct {
	// Anchors are the certificate authorities that can issue the certificates of the KDCs.
	Anchors *x509.CertPool

	// Hosts are the DNS names of KDCs whose certificates don't name the realm.
	Hosts []string

	// AllowSHA1 accepts signatures of the KDC with SHA-1. Those in certificates are always refused.
	AllowSHA1 bool

	// RequireKDF refuses the key derivation of RFC 4556.
	RequireKDF bool

	// VerifyCertificate has the last word on a certificate that is valid otherwise, such as for its revocation. Each of the
	// chains has the certificate of the KDC first and one of the Anchors last.
	VerifyCertificate func(chains [][]*x509.Certificate) error
}

// RFC4556 §3.2.4 (MUST / PARTIAL): the certificate is validated up to one of the trust anchors, and has to name the ticket
// granting service of the realm in id-pkinit-san. Otherwise it has to have a host name that the client is configured with, as
// well as id-pkinit-KPKdc and digitalSignature. Its revocation is only checked by VerifyCertificate.
// RFC4556 §3.3 (MUST / FULL): the path can have any of the certificates in the reply.
// RFC4556 §4 (MUST / FULL): the trust anchors are only used for this, so that an authority is never trusted with KDCs by
// default.
// MS-PKCA §3.1.5 (INFO / FULL): a certificate without id-pkinit-san is accepted with a configured host name.
// MS-PKCA §3.1.5.1 (SHOULD / PARTIAL): the configured name can be that of the domain, with id-pkinit-KPKdc. The certificate
// of a computer that logs in is not checked, as the KDC does that.
// RFC4556 §C (INFO / PARTIAL): a certificate of Windows has no id-pkinit-san, and needs a configured host name. Those without
// id-pkinit-KPKdc are refused.
func (p Policy) verifyCertificate(cert *x509.Certificate, others []*x509.Certificate, realm string, now time.Time) ([][]*x509.Certificate, error) {
	intermediates := x509.NewCertPool()
	for _, c := range others {
		intermediates.AddCert(c)
	}

	names, err := principalNames(cert)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUntrustedKDC, err)
	}

	// A critical extension that only has such names is unknown to crypto/x509.
	leaf := *cert
	leaf.UnhandledCriticalExtensions = slices.DeleteFunc(slices.Clone(cert.UnhandledCriticalExtensions), oidSubjectAltName.Equal)

	// A nil pool would mean the certificate authorities of the system.
	if p.Anchors == nil {
		return nil, fmt.Errorf("%w: there are no trust anchors", ErrUntrustedKDC)
	}

	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: p.Anchors, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUntrustedKDC, err)
	}

	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("%w: its key is not for signatures", ErrUntrustedKDC)
	}

	tgs := types.PrincipalName{NameString: []string{tgsName, realm}}

	if slices.ContainsFunc(names, func(n krb5PrincipalName) bool { return n.Realm == realm && n.Name.Equal(tgs) }) {
		return chains, nil
	}

	if !slices.ContainsFunc(p.Hosts, func(host string) bool { return cert.VerifyHostname(host) == nil }) {
		return nil, fmt.Errorf("%w: it names neither the ticket granting service of %s nor a host that is configured", ErrUntrustedKDC, realm)
	}

	if !slices.ContainsFunc(cert.UnknownExtKeyUsage, oidKPKdc.Equal) || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("%w: it is not one of a KDC", ErrUntrustedKDC)
	}

	return chains, nil
}

func (p Policy) verifyChains(chains [][]*x509.Certificate) error {
	if p.VerifyCertificate == nil {
		return nil
	}

	if err := p.VerifyCertificate(chains); err != nil {
		return fmt.Errorf("%w: %w", ErrUntrustedKDC, err)
	}

	return nil
}

func principalNames(cert *x509.Certificate) ([]krb5PrincipalName, error) {
	var names []krb5PrincipalName

	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}

		var general []asn1.RawValue

		if err := unmarshal(ext.Value, &general); err != nil {
			return nil, err
		}

		for _, g := range general {
			name, ok, err := principalName(g)
			if err != nil {
				return nil, err
			}

			if ok {
				names = append(names, name)
			}
		}
	}

	return names, nil
}

// An otherName is a SEQUENCE with the implicit tag 0.
func principalName(general asn1.RawValue) (name krb5PrincipalName, ok bool, err error) {
	if general.Class != asn1.ClassContextSpecific || general.Tag != 0 {
		return name, false, nil
	}

	var (
		id    asn1.ObjectIdentifier
		value asn1.RawValue
	)

	rest, err := asn1.Unmarshal(general.Bytes, &id)
	if err != nil || !id.Equal(oidSAN) {
		return name, false, err
	}

	// The value has the explicit tag 0.
	if err = unmarshal(rest, &value); err != nil {
		return name, false, err
	}

	_, err = krbasn1.Unmarshal(value.Bytes, &name, krbasn1.WithUnmarshalAllowTypeGeneralString(true))

	return name, err == nil, err
}
